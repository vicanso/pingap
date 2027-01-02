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

//! Admin HTTP router, body reader, query parameter utilities, audit logging,
//! and security response headers.

use super::assets::static_file;
use super::auth::{
    Identity, attach_totp_headers, refuse_without_credentials,
    request_authority, verify_totp_for_request,
};
use super::configs_api::parse_request_entry_condition;
use super::debug_api::recent_events_response;
use super::ops_api::{
    admin_traffic_snapshot, certificates_json, clear_traffic_response,
    convert_config_response, docker_containers_response,
    local_ca_cert_response, lookup_cache_response, portal_response,
    purge_cache_response, test_webhook_response, upstreams_status_json,
};
use super::{AdminServe, ErrorResponse, LOG_TARGET};
use crate::process::restart_now;
use bytes::{BufMut, Bytes, BytesMut};
use http::{HeaderValue, Method, StatusCode, header};
use pingap_config::CATEGORY_BASIC;
use pingap_core::{Ctx, HttpResponse};
use pingora::proxy::Session;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use tracing::{error, info, warn};
use urlencoding::decode;

#[derive(Serialize, Deserialize, Debug)]
struct AesParams {
    category: String,
    key: String,
    data: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct AesResp {
    value: String,
}

/// The largest request body the API reads. A whole configuration with its
/// certificates and keys inline is far below it; without a limit a request
/// was read into memory for as long as it kept coming.
pub(super) const MAX_BODY_SIZE: usize = 8 * 1024 * 1024;

pub(in crate::plugin) async fn get_request_body(
    session: &mut Session,
) -> pingora::Result<BytesMut> {
    let too_large = || {
        pingap_core::new_internal_error(
            413,
            format!("the request body is larger than {MAX_BODY_SIZE} bytes"),
        )
    };
    // What says so itself is turned away before any of it is read.
    let declared = session
        .req_header()
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    if declared.is_some_and(|len| len > MAX_BODY_SIZE) {
        return Err(too_large());
    }
    let mut buf = BytesMut::with_capacity(4096);
    while let Some(value) = session.read_request_body().await? {
        if buf.len() + value.len() > MAX_BODY_SIZE {
            return Err(too_large());
        }
        buf.put(value.as_ref());
    }
    Ok(buf)
}

pub(in crate::plugin) fn query_param<'a>(
    query: Option<&'a str>,
    key: &str,
) -> Option<Cow<'a, str>> {
    query.unwrap_or_default().split('&').find_map(|pair| {
        if pair.is_empty() {
            return None;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        (k == key).then(|| decode(v).unwrap_or(Cow::Borrowed(v)))
    })
}

pub(in crate::plugin) fn is_dry_run_query(query: Option<&str>) -> bool {
    query_param(query, "dry_run").is_some_and(|val| {
        let trimmed = val.trim();
        trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
    })
}

pub(in crate::plugin) fn config_error_response(
    err: &pingora::Error,
) -> HttpResponse {
    let status = match err.etype() {
        pingora::ErrorType::HTTPStatus(code) => StatusCode::from_u16(*code)
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let message = match &err.context {
        Some(context) => context.as_str().to_string(),
        None => err.to_string(),
    };
    HttpResponse::try_from_json_status(&ErrorResponse { message }, status)
        .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
}

/// The API route of an admin path (prefix already removed): `/api/basic`
/// gives `/basic`. `None` for everything else, which is a static file.
///
/// Both the authentication and the router go by this one answer. They used
/// to decide separately - the router also took `/configs/...` without the
/// `/api` prefix, authentication exempted any non-`/api` path ending in
/// `.js`, `.css` or `.png` - so `GET /configs/x.js` returned the whole
/// configuration to anyone.
pub(super) fn api_route(path: &str) -> Option<&str> {
    let route = path.strip_prefix("/api")?;
    (route.is_empty() || route.starts_with('/')).then_some(route)
}

fn get_method_path(session: &Session) -> (Method, String) {
    let req_header = session.req_header();
    let method = req_header.method.clone();
    let path = req_header.uri.path();
    (method, path.to_string())
}

async fn handle_mcp_route(
    plugin: &AdminServe,
    session: &mut Session,
    identity: &Identity,
    ip: &str,
    method: &Method,
) -> pingora::Result<HttpResponse> {
    if !plugin.enable_mcp {
        return Ok(HttpResponse::not_found("MCP endpoint is not enabled"));
    }
    if *method != Method::POST {
        return Ok(HttpResponse {
            status: StatusCode::METHOD_NOT_ALLOWED,
            headers: Some(vec![(
                header::ALLOW,
                HeaderValue::from_static("POST"),
            )]),
            body: Bytes::from_static(b"Method Not Allowed"),
            ..Default::default()
        });
    }
    super::super::admin_mcp::handle_mcp_request(plugin, session, identity, ip)
        .await
}

pub(in crate::plugin) async fn handle_request_admin(
    plugin: &AdminServe,
    session: &mut Session,
    ctx: &mut Ctx,
) -> pingora::Result<Option<HttpResponse>> {
    let header = session.req_header_mut();
    // Before the target is rewritten below, which leaves only the path.
    let authority = request_authority(header);
    let path = header.uri.path();
    // What is left always starts with `/`. Cutting `plugin.path` by length
    // took the leading `/` along when the admin is mounted at `/`, and let
    // `/pingapfoo` through for a prefix of `/pingap`.
    let prefix = plugin.path.trim_end_matches('/');
    let Some(rest) = path
        .strip_prefix(prefix)
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
    else {
        // Not under the prefix, so not the admin's to answer: on a server
        // shared with an application, `/pingapple` belongs to that.
        return Ok(None);
    };
    let mut new_path = rest.to_string();
    if !prefix.is_empty() && new_path.is_empty() {
        new_path = format!("{path}/");
        if let Some(query) = header.uri.query() {
            new_path = format!("{new_path}?{query}");
        }
        let resp = HttpResponse::redirect(&new_path)?;
        return Ok(Some(resp));
    }
    if let Some(query) = header.uri.query() {
        new_path = format!("{new_path}?{query}");
    }
    // ignore parse error
    if let Ok(uri) = new_path.parse::<http::Uri>() {
        header.set_uri(uri);
    }
    let (method, path) = get_method_path(session);
    // Everything outside `/api` is an embedded file of the UI: public, and
    // needed before the user can log in.
    let Some(route) = api_route(&path) else {
        let gzip = session
            .req_header()
            .headers
            .get(header::ACCEPT_ENCODING)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                pingap_plugin::accepts_encoding(value, "gzip")
            });
        return Ok(Some(static_file(&path, gzip)));
    };
    if method == Method::POST && route == "/logout" {
        let headers = super::super::admin_security::build_totp_logout_headers(
            &super::super::admin_security::admin_cookie_path(&plugin.path),
            ctx.conn.tls_version.is_some(),
        );
        return Ok(Some(HttpResponse {
            status: StatusCode::NO_CONTENT,
            headers: Some(headers),
            ..Default::default()
        }));
    }
    if !plugin.has_credentials()
        && let Some(reason) = refuse_without_credentials(
            session.req_header(),
            &authority,
            ctx.conn.server_addr.as_deref(),
        )
    {
        warn!(
            target: LOG_TARGET,
            path,
            host = authority,
            origin = pingap_core::get_req_header_value(
                session.req_header(),
                "origin"
            ),
            "{reason}"
        );
        return Ok(Some(HttpResponse {
            status: StatusCode::FORBIDDEN,
            body: Bytes::from_static(reason.as_bytes()),
            ..Default::default()
        }));
    }
    // Failed logins are counted by an address the client cannot choose:
    // the client ip behind trusted proxies, the peer's own without them.
    // The client ip alone is, without trusted proxies, whatever
    // `X-Forwarded-For` says, and a new address with every guess was never
    // locked out.
    //
    // The lock stands in front of the API only. Checked ahead of the
    // routing it also took the pages of the UI away, and on a server
    // shared with an application the paths that are not the admin's.
    let ip = pingap_core::ensure_verified_client_ip(session, ctx).to_string();
    let ip = ip.as_str();
    if !plugin.ip_fail_limit.validate(ip) {
        return Ok(Some(HttpResponse {
            status: StatusCode::FORBIDDEN,
            body: Bytes::from_static(b"Forbidden, too many failures"),
            ..Default::default()
        }));
    }
    let (identity, auth_method, account_secret) =
        match plugin.auth_validate_with_method(session.req_header()) {
            Ok(result) => result,
            Err(rejection) => {
                // A failed login is one that was tried. A request without
                // credentials - the page polling before the login, or after
                // its token ran out - is turned away and not counted: ten of
                // those locked the administrator out, and anyone who could
                // make their browser send ten requests could do it for them.
                if rejection.counts_as_a_failed_login() {
                    plugin.ip_fail_limit.inc(ip);
                }
                return Ok(Some(HttpResponse {
                    status: StatusCode::UNAUTHORIZED,
                    body: Bytes::from_static(rejection.message()),
                    ..Default::default()
                }));
            },
        };
    let totp_headers = match verify_totp_for_request(
        plugin,
        session.req_header(),
        &identity,
        auth_method,
        &account_secret,
        ctx.conn.tls_version.is_some(),
        ip,
    ) {
        Ok(headers) => headers,
        Err(resp) => return Ok(Some(resp)),
    };
    let path = route.to_string();
    // What changes something: the configuration, or the process. Each of
    // these leaves a line in the log that says who it was.
    let is_write = is_write_request(&method, &path);
    if is_write && identity.read_only {
        audit(&identity, ip, &method, &path, StatusCode::FORBIDDEN);
        let mut resp = HttpResponse {
            status: StatusCode::FORBIDDEN,
            body: Bytes::from_static(b"Forbidden, this account is read-only"),
            ..Default::default()
        };
        attach_totp_headers(&mut resp, totp_headers);
        return Ok(Some(resp));
    }
    if path == "/mcp" {
        let mut resp =
            handle_mcp_route(plugin, session, &identity, ip, &method).await?;
        attach_totp_headers(&mut resp, totp_headers);
        return Ok(Some(resp));
    }
    let params: Vec<String> = path
        .split('/')
        .map(|item| decode(item).unwrap_or_default().to_string())
        .collect();
    let mut category = "";
    if params.len() >= 3 {
        category = &params[2];
    }
    let resp = if path.starts_with("/configs") {
        match method {
            Method::POST => {
                if category == "import" {
                    plugin.import_config(session, false).await
                } else if category == "diff" {
                    plugin.import_config(session, true).await
                } else if category == "batch" && params.len() == 3 {
                    plugin.batch_config(session).await
                } else if category == "quick-site" {
                    plugin.create_quick_site(session).await
                } else if category == "apply-plugin-preset" {
                    plugin.apply_plugin_preset(session).await
                } else if category == "snapshots" {
                    plugin.create_snapshot(session).await
                } else if params.len() < 4 {
                    Err(pingap_core::new_internal_error(
                        400,
                        "Url is invalid(no name)",
                    ))
                } else {
                    plugin.update_config(session, category, &params[3]).await
                }
            },
            Method::DELETE => {
                if params.len() < 4 {
                    Err(pingap_core::new_internal_error(
                        400,
                        "Url is invalid(no name)",
                    ))
                } else {
                    match parse_request_entry_condition(session.req_header()) {
                        Ok(condition) => {
                            let dry_run = is_dry_run_query(
                                session.req_header().uri.query(),
                            );
                            plugin
                                .remove_config_with_condition(
                                    category,
                                    &params[3],
                                    dry_run,
                                    condition.as_ref(),
                                )
                                .await
                        },
                        Err(e) => Err(e),
                    }
                }
            },
            _ => {
                if params.len() >= 4
                    && (!params[3].is_empty()
                        || matches!(category, CATEGORY_BASIC | "pingap"))
                {
                    plugin
                        .get_config_entry(
                            category,
                            &params[3],
                            identity.read_only,
                        )
                        .await
                } else {
                    plugin.get_config(category, identity.read_only).await
                }
            },
        }
        .unwrap_or_else(|err| config_error_response(&err))
    } else if path.starts_with("/config-history") {
        // The name segment is optional in the url but not in the code below,
        // so reject a short url instead of indexing past the end of `params`.
        let Some(name) = params.get(3).cloned() else {
            return Err(pingap_core::new_internal_error(
                400,
                "Url is invalid(no name)",
            ));
        };
        let val = plugin
            .config_history_json(category, &name, identity.read_only)
            .await?;
        HttpResponse::try_from_json(&val)
            .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
    } else if path == "/basic" {
        let basic_info = plugin.basic_info_json(identity.read_only).await?;
        HttpResponse::try_from_json(&basic_info)
            .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
    } else if path == "/traffic" {
        let raw_window =
            query_param(session.req_header().uri.query(), "window");
        let Some(window) =
            pingap_performance::TrafficWindow::parse(raw_window.as_deref())
        else {
            return Ok(Some(HttpResponse::bad_request(
                "invalid window, expected 15m, 1h, 24h or 7d",
            )));
        };
        HttpResponse::try_from_json(&admin_traffic_snapshot(window))
            .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
    } else if path == "/traffic/clear" && method == Method::POST {
        clear_traffic_response()
    } else if path == "/restart" && method == Method::POST {
        if let Err(e) = restart_now().await {
            error!(target: LOG_TARGET, error = e.to_string(), "Restart fail");
            HttpResponse::bad_request(e.to_string())
        } else {
            HttpResponse::no_content()
        }
    } else if path == "/aes" {
        let buf = get_request_body(session).await?;
        let params: AesParams = serde_json::from_slice(buf.as_ref())
            .map_err(|e| pingap_core::new_internal_error(400, e))?;
        let value = if params.category == "encrypt" {
            pingap_util::aes_encrypt(&params.key, &params.data)
        } else {
            pingap_util::aes_decrypt(&params.key, &params.data)
        }
        .map_err(|e| pingap_core::new_internal_error(400, e))?;
        HttpResponse::try_from_json(&AesResp { value })
            .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
    } else if path == "/certificates" {
        let certs = plugin.runtime().map(|rt| rt.certificate_provider());
        HttpResponse::try_from_json(&certificates_json(certs.as_deref()))
            .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
    } else if path == "/certificates/local-ca" && method == Method::GET {
        local_ca_cert_response(None).await
    } else if path == "/certificates/preflight" && method == Method::POST {
        super::super::admin_cert_preflight::handle_cert_preflight_request(
            session,
            &plugin.manager,
            plugin.capabilities().http_challenge_listener,
            identity.read_only,
        )
        .await?
    } else if path == "/docker/containers" && method == Method::GET {
        docker_containers_response(&plugin.manager, identity.read_only).await
    } else if path == "/upstreams/status" && method == Method::GET {
        let ups = plugin.runtime().map(|rt| rt.upstream_provider());
        HttpResponse::try_from_json(&upstreams_status_json(ups.as_deref()))
            .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
    } else if path == "/cache/status" && method == Method::GET {
        HttpResponse::try_from_json(
            &super::super::admin_cache::cache_status_json(&plugin.manager),
        )
        .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
    } else if path == "/cache/lookup" && method == Method::POST {
        lookup_cache_response(&plugin.manager, session, identity.read_only)
            .await
            .unwrap_or_else(|err| config_error_response(&err))
    } else if path == "/cache/purge" && method == Method::POST {
        purge_cache_response(&plugin.manager, session)
            .await
            .unwrap_or_else(|err| config_error_response(&err))
    } else if path == "/debug/route-match" && method == Method::POST {
        plugin
            .simulate_route_match(session)
            .await
            .unwrap_or_else(|err| config_error_response(&err))
    } else if path == "/debug/events" && method == Method::GET {
        recent_events_response(session)
            .unwrap_or_else(|err| config_error_response(&err))
    } else if path == "/debug/requests" && method == Method::GET {
        super::super::admin_live::handle_get_requests(
            session.req_header().uri.query(),
            identity.read_only,
        )
    } else if path == "/debug/requests/stream" && method == Method::GET {
        super::super::admin_live::handle_requests_stream(
            session,
            ctx,
            identity.read_only,
            &totp_headers,
        )
        .await?
    } else if path == "/bans" && method == Method::GET {
        super::super::admin_live::handle_get_bans()
    } else if path == "/bans" && method == Method::POST {
        super::super::admin_live::handle_post_ban(session).await?
    } else if path.starts_with("/bans/") && method == Method::DELETE {
        super::super::admin_live::handle_delete_ban(
            path.strip_prefix("/bans/").unwrap_or_default(),
        )
    } else if path == "/notifications/test" && method == Method::POST {
        test_webhook_response(plugin, session).await
    } else if path == "/portal" && method == Method::GET {
        let ups = plugin.runtime().map(|rt| rt.upstream_provider());
        portal_response(&plugin.manager, ups.as_ref(), session).await
    } else if path == "/backup" && matches!(method, Method::GET | Method::POST)
    {
        super::super::admin_backup::handle_backup_request(
            session,
            &plugin.manager,
        )
        .await?
    } else if path == "/backup/auto" && method == Method::GET {
        super::super::admin_backup::handle_auto_backup_status_request(
            &plugin.manager,
        )
        .await
    } else if path == "/backup/auto/run" && method == Method::POST {
        super::super::admin_backup::handle_auto_backup_run_request(
            &plugin.manager,
        )
        .await
    } else if path == "/backup/auto/download" && method == Method::GET {
        super::super::admin_backup::handle_auto_backup_download_request(
            session,
            &plugin.manager,
            identity.read_only,
        )
        .await
    } else if path == "/backup/auto/restore" && method == Method::POST {
        super::super::admin_backup::handle_auto_backup_restore_request(
            session,
            &plugin.manager,
            identity.read_only,
        )
        .await?
    } else if path == "/restore" && method == Method::POST {
        super::super::admin_backup::handle_restore_request(
            session,
            &plugin.manager,
        )
        .await?
    } else if path == "/convert-config" && method == Method::POST {
        convert_config_response(session)
            .await
            .unwrap_or_else(|err| config_error_response(&err))
    } else {
        HttpResponse::not_found("Not Found")
    };
    let mut resp = resp;
    attach_totp_headers(&mut resp, totp_headers);
    if is_write {
        let log_status = if resp.status.as_u16() >= 900 {
            ctx.state.status.unwrap_or(StatusCode::OK)
        } else {
            resp.status
        };
        audit(&identity, ip, &method, &path, log_status);
    }
    Ok(Some(resp))
}

/// Whether a request to the API changes something: an entry of the
/// configuration, all of it (an import), or the process (a restart).
/// `/aes` is a `POST` that only computes.
pub(super) fn is_write_request(method: &Method, route: &str) -> bool {
    if *method == Method::GET
        && matches!(route, "/backup" | "/backup/auto/download")
    {
        return true;
    }
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
        && (route.starts_with("/configs")
            || route == "/restart"
            || route == "/cache/purge"
            || route == "/traffic/clear"
            || route == "/notifications/test"
            || route == "/bans"
            || route.starts_with("/bans/")
            || route == "/backup"
            || route == "/backup/auto/run"
            || route == "/backup/auto/restore"
            || route == "/restore")
}

/// One line for one change through the admin: who, from where, what, and
/// how it ended. A change that was refused is one too.
pub(in crate::plugin) fn audit(
    identity: &Identity,
    ip: &str,
    method: &Method,
    route: &str,
    status: StatusCode,
) {
    info!(
        target: LOG_TARGET,
        user = identity.name,
        ip,
        method = method.as_str(),
        path = route,
        status = status.as_u16(),
        "admin audit"
    );
}

/// What goes with every answer of the admin, pages and API alike. None
/// of it is for another site to show in a frame, where a click on that
/// site's page can be made a click on a button here; a file is what its
/// type says and nothing a browser guesses; and the address of a page,
/// which names entries of the configuration, is not told to the sites it
/// links to.
pub(in crate::plugin) fn security_headers() -> Vec<pingap_core::HttpHeader> {
    [
        ("x-frame-options", "DENY"),
        ("content-security-policy", "frame-ancestors 'none'"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
    ]
    .into_iter()
    .map(|(name, value)| {
        (
            http::HeaderName::from_static(name),
            http::HeaderValue::from_static(value),
        )
    })
    .collect()
}
