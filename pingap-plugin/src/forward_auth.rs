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
    Error, get_duration_conf, get_hash_key, get_str_conf, get_str_slice_conf,
};
use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderName, HeaderValue, StatusCode};
use pingap_config::PluginConf;
use pingap_core::{
    Ctx, HttpResponse, Plugin, PluginStep, RequestPluginResult,
    ensure_client_ip, get_host, protect_from_connection_header,
};
use pingora::proxy::Session;
use std::borrow::Cow;
use std::time::Duration;
use tracing::{debug, error};

type Result<T, E = Error> = std::result::Result<T, E>;

const CATEGORY: &str = "forward_auth";
/// Maximum non-2xx auth response body relayed to the client (256 KiB).
const MAX_AUTH_ERROR_BODY_SIZE: usize = 256 * 1024;

/// Original request headers that must not reach the auth service: they
/// describe the client connection or a body the bodiless `GET` subrequest
/// does not have. `Content-Length` from a `POST` used to be forwarded, so
/// the auth service waited for a body that never came, and `Host` would
/// replace the auth URL's own.
const REQUEST_HEADERS_NOT_FORWARDED: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
    "expect",
];

/// Auth response headers that are not relayed to the client: pingap frames
/// the relayed response itself, and hop-by-hop headers belong to the
/// subrequest's connection.
const RESPONSE_HEADERS_NOT_RELAYED: &[&str] = &[
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
];

/// The headers that describe the original request to the auth service.
/// pingap writes them itself, so the client's own copies are not forwarded.
/// They used to be, in front of pingap's: a client sending
/// `X-Forwarded-Uri: /public` had the auth service decide about a path
/// other than the one it was asking for.
const FORWARDED_HEADERS: &[&str] = &[
    "x-forwarded-method",
    "x-forwarded-uri",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-for",
    // The client's address under its other names. `X-Real-IP` is written by
    // pingap too; `Forwarded` is only removed.
    "x-real-ip",
    "forwarded",
];

fn is_listed(name: &str, list: &[&str]) -> bool {
    list.iter().any(|item| item.eq_ignore_ascii_case(name))
}

/// ForwardAuth delegates authentication to an external HTTP service, similar to
/// nginx's `auth_request` or Traefik's ForwardAuth.
///
/// For each request it issues a `GET` to `auth_url`, forwarding the original
/// request headers (or a configured subset) plus `X-Forwarded-Method/Uri/Host/
/// For`. A `2xx` response allows the request (optionally copying selected auth
/// response headers onto the upstream request); any other status is relayed
/// back to the client verbatim (e.g. a `302` to a login page or a `401`).
///
/// # Configuration
/// - `auth_url`: external auth endpoint (required)
/// - `request_headers`: original headers to forward (empty = all)
/// - `add_headers`: auth response headers to copy onto the upstream request on success
/// - `timeout`: per-request timeout (default 10s)
pub struct ForwardAuth {
    plugin_step: PluginStep,
    client: reqwest::Client,
    auth_url: String,
    /// Original request header names to forward; empty means forward all.
    request_headers: Vec<HeaderName>,
    /// Auth-response header names to copy onto the upstream request on success.
    add_headers: Vec<HeaderName>,
    hash_value: String,
}

/// The header names listed under `key`.
///
/// An entry that is not a header name - `X Bad`, `X-User:` - used to load
/// and then match nothing: in `add_headers` what the auth service said
/// under that name never reached the upstream, in `request_headers` the
/// header was never sent to the auth service, and neither was reported.
fn get_header_names(value: &PluginConf, key: &str) -> Result<Vec<HeaderName>> {
    get_str_slice_conf(value, key)
        .iter()
        .map(|name| {
            HeaderName::from_bytes(name.trim().as_bytes()).map_err(|_| {
                Error::Invalid {
                    category: CATEGORY.to_string(),
                    message: format!("{key}: {name:?} is not a header name"),
                }
            })
        })
        .collect()
}

impl TryFrom<&PluginConf> for ForwardAuth {
    type Error = Error;
    fn try_from(value: &PluginConf) -> Result<Self> {
        let hash_value = get_hash_key(value);

        let auth_url = get_str_conf(value, "auth_url");
        if auth_url.is_empty() {
            return Err(Error::Invalid {
                category: CATEGORY.to_string(),
                message: "auth_url is required".to_string(),
            });
        }
        // Validate the URL up front so `-t` catches typos.
        reqwest::Url::parse(&auth_url).map_err(|e| Error::Invalid {
            category: CATEGORY.to_string(),
            message: format!("invalid auth_url: {e}"),
        })?;

        let timeout = get_duration_conf(value, "timeout")
            .unwrap_or(Duration::from_secs(10));
        // The auth service's answer is the decision, redirects included:
        // with reqwest's default policy a `302` to the login page was
        // followed, and whatever that page returned (a `200` for a login
        // form) became the verdict, letting the request through.
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| Error::Invalid {
                category: CATEGORY.to_string(),
                message: e.to_string(),
            })?;

        Ok(Self {
            hash_value,
            plugin_step: PluginStep::Request,
            client,
            auth_url,
            request_headers: get_header_names(value, "request_headers")?,
            add_headers: get_header_names(value, "add_headers")?,
        })
    }
}

impl ForwardAuth {
    pub fn new(params: &PluginConf) -> Result<Self> {
        debug!(
            params = pingap_config::masked_toml(params),
            "new forward auth plugin"
        );
        Self::try_from(params)
    }
}

#[async_trait]
impl Plugin for ForwardAuth {
    #[inline]
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_value)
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

        // Phase 1: build the auth subrequest from the current request. Only
        // immutable borrows here; the builder owns copies so no borrow is held
        // across the await below.
        let mut builder = self.client.get(&self.auth_url);
        {
            let req_header = session.req_header();
            for (name, value) in req_header.headers.iter() {
                if is_listed(name.as_str(), REQUEST_HEADERS_NOT_FORWARDED)
                    || is_listed(name.as_str(), FORWARDED_HEADERS)
                {
                    continue;
                }
                if self.request_headers.is_empty()
                    || self.request_headers.contains(name)
                {
                    builder = builder.header(name.as_str(), value.as_bytes());
                }
            }
            let uri = req_header
                .uri
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/");
            // The scheme the client used, the way `$scheme` sees it.
            let proto = if ctx.conn.tls_version.is_some() {
                "https"
            } else {
                "http"
            };
            builder = builder
                .header("x-forwarded-method", req_header.method.as_str())
                .header("x-forwarded-uri", uri)
                .header(
                    "x-forwarded-host",
                    get_host(req_header).unwrap_or_default(),
                )
                .header("x-forwarded-proto", proto);
        }
        let client_ip = ensure_client_ip(session, ctx);
        builder = builder
            .header("x-forwarded-for", client_ip)
            .header("x-real-ip", client_ip);

        // Phase 2: call the auth service.
        let mut resp = match builder.send().await {
            Ok(resp) => resp,
            Err(e) => {
                // Without the url, which is the configured `auth_url`
                // and may have a credential in it.
                error!(
                    category = CATEGORY,
                    error = %e.without_url(),
                    "forward auth subrequest failed"
                );
                return Ok(RequestPluginResult::Respond(HttpResponse {
                    status: StatusCode::BAD_GATEWAY,
                    body: Bytes::from_static(b"Forward auth request failed"),
                    ..Default::default()
                }));
            },
        };

        let status = StatusCode::from_u16(resp.status().as_u16())
            .unwrap_or(StatusCode::FORBIDDEN);

        // Success: copy the configured auth-response headers onto the upstream
        // request, then continue.
        if status.is_success() {
            let mut to_add = vec![];
            for name in &self.add_headers {
                if let Some(value) = resp.headers().get(name.as_str())
                    && let Ok(value) = HeaderValue::from_bytes(value.as_bytes())
                {
                    to_add.push((name.clone(), value));
                }
            }
            let req_header = session.req_header_mut();
            // These headers are the auth service's word to the upstream,
            // and only its word: one it did not return is removed. Left in
            // place, a client's own `X-User-Id: admin` reached the upstream
            // as if the auth service had vouched for it (including `_`/`-`
            // folded forms such as `X_User_Id`).
            crate::claims::strip_claim_headers(req_header, &self.add_headers);
            for (name, value) in to_add {
                let _ = req_header.insert_header(name, value);
            }
            // And they reach it: a client that named one of them in its
            // `Connection` had it taken off the request again further on,
            // so the upstream saw a request the auth service had said
            // nothing about.
            protect_from_connection_header(req_header, &self.add_headers);
            // Drain small response bodies so reqwest/hyper can return the
            // socket to the keep-alive pool instead of closing it on drop.
            let mut drained = 0usize;
            while let Ok(Some(chunk)) = resp.chunk().await {
                drained += chunk.len();
                if drained >= 64 * 1024 {
                    break;
                }
            }
            return Ok(RequestPluginResult::Continue);
        }

        // Otherwise relay the auth server's decision to the client (status,
        // headers such as Location / WWW-Authenticate / Set-Cookie, and body).
        let mut headers = vec![];
        for (name, value) in resp.headers().iter() {
            if is_listed(name.as_str(), RESPONSE_HEADERS_NOT_RELAYED) {
                continue;
            }
            if let (Ok(n), Ok(v)) = (
                HeaderName::from_bytes(name.as_str().as_bytes()),
                HeaderValue::from_bytes(value.as_bytes()),
            ) {
                headers.push((n, v));
            }
        }
        let mut body = bytes::BytesMut::new();
        while let Ok(Some(chunk)) = resp.chunk().await {
            let remaining = MAX_AUTH_ERROR_BODY_SIZE.saturating_sub(body.len());
            if remaining == 0 {
                break;
            }
            let take = chunk.len().min(remaining);
            body.extend_from_slice(&chunk[..take]);
            if body.len() >= MAX_AUTH_ERROR_BODY_SIZE {
                break;
            }
        }
        Ok(RequestPluginResult::Respond(HttpResponse {
            status,
            headers: (!headers.is_empty()).then_some(headers),
            body: body.freeze(),
            ..Default::default()
        }))
    }
}

register_plugin!("forward_auth", ForwardAuth);

#[cfg(test)]
mod tests {
    use super::ForwardAuth;
    use pingap_config::PluginConf;
    use pingap_core::{Ctx, Plugin, PluginStep, RequestPluginResult};
    use pingora::proxy::Session;
    use pretty_assertions::assert_eq;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_test::io::Builder;

    /// A one-request HTTP server that records the request head it received
    /// and answers with `response`.
    async fn spawn_auth_server(
        response: &'static str,
    ) -> (String, Arc<Mutex<String>>) {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let received = Arc::new(Mutex::new(String::new()));
        let recorder = received.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let recorder = recorder.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let mut head = String::new();
                    while !head.contains("\r\n\r\n") {
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        head.push_str(&String::from_utf8_lossy(&buf[..n]));
                    }
                    *recorder.lock().unwrap() = head;
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        (addr, received)
    }

    /// The auth service sees the original headers minus the ones that
    /// describe the client's connection or body, plus the forwarded set.
    #[tokio::test]
    async fn test_forward_auth_subrequest_headers() {
        let (addr, received) = spawn_auth_server(
            "HTTP/1.1 200 OK\r\nX-User-Id: 42\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let plugin = ForwardAuth::try_from(
            &toml::from_str::<PluginConf>(&format!(
                "category = \"forward_auth\"\nauth_url = \"http://{addr}/verify\"\nadd_headers = [\"X-User-Id\"]\n"
            ))
            .unwrap(),
        )
        .unwrap();
        let input = "POST /dashboard?x=1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nConnection: keep-alive\r\nCookie: session=abc\r\n\r\nhello";
        let mock_io = Builder::new().read(input.as_bytes()).build();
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
        // The success header was copied onto the upstream request.
        assert_eq!(
            "42",
            session.req_header().headers.get("X-User-Id").unwrap()
        );

        let head = received.lock().unwrap().to_ascii_lowercase();
        assert_eq!(
            true,
            head.starts_with("get /verify http/1.1\r\n"),
            "{head}"
        );
        // Each entry is matched at the start of a line, so `host:` cannot
        // be satisfied by `x-forwarded-host:`.
        for expected in [
            "cookie: session=abc",
            "x-forwarded-method: post",
            "x-forwarded-uri: /dashboard?x=1",
            "x-forwarded-host: example.com",
            "x-forwarded-proto: http",
            "x-forwarded-for: ",
            &format!("host: {addr}"),
        ] {
            assert_eq!(
                true,
                head.contains(&format!("\r\n{expected}")),
                "{expected}: {head}"
            );
        }
        for unexpected in [
            "content-length: 5",
            "connection: keep-alive",
            "host: example.com",
        ] {
            assert_eq!(
                false,
                head.contains(&format!("\r\n{unexpected}")),
                "{unexpected}: {head}"
            );
        }
    }

    /// Regression: what the client says about itself is not what the auth
    /// service is told, and not what the upstream gets on its behalf.
    #[tokio::test]
    async fn test_forward_auth_ignores_client_supplied_headers() {
        // The auth service returns one of the two configured headers.
        let (addr, received) = spawn_auth_server(
            "HTTP/1.1 200 OK\r\nX-User-Id: 42\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let plugin = ForwardAuth::try_from(
            &toml::from_str::<PluginConf>(&format!(
                "category = \"forward_auth\"\nauth_url = \"http://{addr}/verify\"\nadd_headers = [\"X-User-Id\", \"X-User-Role\"]\n"
            ))
            .unwrap(),
        )
        .unwrap();
        let input = [
            "GET /admin HTTP/1.1",
            "Host: example.com",
            "X-Forwarded-Uri: /public",
            "X-Forwarded-Method: OPTIONS",
            "X-Forwarded-Host: trusted.example",
            "X-Forwarded-Proto: https",
            "X-Forwarded-For: 6.6.6.6",
            "X-Real-IP: 7.7.7.7",
            "Forwarded: for=8.8.8.8",
            "X-User-Id: 1",
            "X-User-Role: admin",
            "Cookie: session=abc",
            "Connection: keep-alive, X-User-Id",
            "\r\n",
        ]
        .join("\r\n");
        let mock_io = Builder::new().read(input.as_bytes()).build();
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

        // The auth service is told about the real request, once.
        let head = received.lock().unwrap().to_ascii_lowercase();
        for expected in [
            "x-forwarded-method: get",
            "x-forwarded-uri: /admin",
            "x-forwarded-host: example.com",
            "x-forwarded-proto: http",
            "cookie: session=abc",
        ] {
            assert_eq!(
                true,
                head.contains(&format!("\r\n{expected}\r\n")),
                "{expected}: {head}"
            );
        }
        for name in [
            "x-forwarded-method",
            "x-forwarded-uri",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-forwarded-for",
            "x-real-ip",
        ] {
            assert_eq!(
                1,
                head.matches(&format!("\r\n{name}:")).count(),
                "{name}: {head}"
            );
        }
        // The address is the one pingap resolved, under both names.
        assert_eq!(true, head.contains("\r\nx-real-ip: 6.6.6.6\r\n"), "{head}");
        assert_eq!(false, head.contains("\r\nforwarded:"), "{head}");
        // `X-Forwarded-For` is pingap's client ip. Which address that is
        // follows `basic.trusted_proxies`, the same as everywhere else.
        for unexpected in [
            "/public",
            "options",
            "trusted.example",
            "7.7.7.7",
            "8.8.8.8",
        ] {
            assert_eq!(
                false,
                head.contains(unexpected),
                "{unexpected}: {head}"
            );
        }

        // The upstream gets what the auth service returned, and nothing in
        // place of what it did not return.
        let headers = &session.req_header().headers;
        assert_eq!("42", headers.get("X-User-Id").unwrap());
        assert_eq!(1, headers.get_all("X-User-Id").iter().count());
        assert_eq!(None, headers.get("X-User-Role"));
        // And it does get it. A header named in the client's `Connection`
        // is removed again on the way to the upstream: the client's
        // `Connection: X-User-Id` must not be what decides that for the
        // word of the auth service.
        assert_eq!("keep-alive", headers.get("Connection").unwrap());
    }

    #[tokio::test]
    async fn test_forward_auth_strips_underscore_folded_client_headers() {
        let (addr, _) =
            spawn_auth_server("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
        let plugin = ForwardAuth::try_from(
            &toml::from_str::<PluginConf>(&format!(
                "category = \"forward_auth\"\nauth_url = \"http://{addr}/verify\"\nadd_headers = [\"X-User-Id\"]\n"
            ))
            .unwrap(),
        )
        .unwrap();
        let input = [
            "GET /admin HTTP/1.1",
            "Host: example.com",
            "X_User_Id: spoofed",
            "X-Keep-Me: ok",
            "\r\n",
        ]
        .join("\r\n");
        let mock_io = Builder::new().read(input.as_bytes()).build();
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

        let headers = &session.req_header().headers;
        assert_eq!(None, headers.get("X_User_Id"));
        assert_eq!(None, headers.get("X-User-Id"));
        assert_eq!("ok", headers.get("X-Keep-Me").unwrap());
    }

    /// Anything but 2xx is relayed: status, headers and body, minus the
    /// framing and hop-by-hop headers.
    #[tokio::test]
    async fn test_forward_auth_relays_rejection() {
        let (addr, _) = spawn_auth_server(
            "HTTP/1.1 302 Found\r\nLocation: /login\r\nConnection: close\r\nContent-Length: 6\r\n\r\ndenied",
        )
        .await;
        let plugin = ForwardAuth::try_from(
            &toml::from_str::<PluginConf>(&format!(
                "category = \"forward_auth\"\nauth_url = \"http://{addr}/verify\"\n"
            ))
            .unwrap(),
        )
        .unwrap();
        let mock_io = Builder::new()
            .read(b"GET /dashboard HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .build();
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
        let RequestPluginResult::Respond(resp) = result else {
            panic!("a rejection must be relayed");
        };
        assert_eq!(302, resp.status.as_u16());
        assert_eq!(b"denied".as_ref(), resp.body.as_ref());
        let headers: Vec<String> = resp
            .headers
            .unwrap_or_default()
            .iter()
            .map(|(name, value)| {
                format!("{name}: {}", value.to_str().unwrap_or_default())
            })
            .collect();
        assert_eq!(vec!["location: /login".to_string()], headers);
    }

    #[tokio::test]
    async fn test_forward_auth_caps_non_2xx_error_body_at_256_kib() {
        let oversized_len = super::MAX_AUTH_ERROR_BODY_SIZE + 1024;
        let payload = "E".repeat(oversized_len);
        let response = Box::leak(
            format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Length: {oversized_len}\r\n\r\n{payload}"
            )
            .into_boxed_str(),
        );
        let (addr, _) = spawn_auth_server(response).await;
        let plugin = ForwardAuth::try_from(
            &toml::from_str::<PluginConf>(&format!(
                "category = \"forward_auth\"\nauth_url = \"http://{addr}/verify\"\n"
            ))
            .unwrap(),
        )
        .unwrap();
        let mock_io = Builder::new()
            .read(b"GET /dashboard HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .build();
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
        let RequestPluginResult::Respond(resp) = result else {
            panic!("403 rejection must be relayed");
        };
        assert_eq!(403, resp.status.as_u16());
        assert_eq!(super::MAX_AUTH_ERROR_BODY_SIZE, resp.body.len());

        // Multi-chunk chunked 403 crossing 256 KiB mid-chunk caps cleanly at exact limit.
        let chunk_half = super::MAX_AUTH_ERROR_BODY_SIZE / 2 + 512;
        let c_hex = format!("{chunk_half:x}");
        let c_body_a = "A".repeat(chunk_half);
        let c_body_b = "B".repeat(chunk_half);
        let chunked_resp = Box::leak(
            format!(
                "HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n{c_hex}\r\n{c_body_a}\r\n{c_hex}\r\n{c_body_b}\r\n0\r\n\r\n"
            )
            .into_boxed_str(),
        );
        let (addr_c, _) = spawn_auth_server(chunked_resp).await;
        let plugin_c = ForwardAuth::try_from(
            &toml::from_str::<PluginConf>(&format!(
                "category = \"forward_auth\"\nauth_url = \"http://{addr_c}/verify\"\n"
            ))
            .unwrap(),
        )
        .unwrap();
        let mock_c = Builder::new()
            .read(b"GET /dashboard HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .build();
        let mut sess_c = Session::new_h1(Box::new(mock_c));
        sess_c.read_request().await.unwrap();
        let RequestPluginResult::Respond(resp_c) = plugin_c
            .handle_request(
                PluginStep::Request,
                &mut sess_c,
                &mut Ctx::default(),
            )
            .await
            .unwrap()
        else {
            panic!("chunked 403 rejection must be relayed");
        };
        assert_eq!(403, resp_c.status.as_u16());
        assert_eq!(super::MAX_AUTH_ERROR_BODY_SIZE, resp_c.body.len());
        assert_eq!(true, resp_c.body.starts_with(c_body_a.as_bytes()));
    }

    #[test]
    fn test_forward_auth_params() {
        // Valid config.
        let plugin = ForwardAuth::try_from(
            &toml::from_str::<PluginConf>(
                r#"
category = "forward_auth"
auth_url = "http://127.0.0.1:9000/verify"
request_headers = ["authorization", "cookie"]
add_headers = ["x-auth-user"]
timeout = "5s"
"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!("http://127.0.0.1:9000/verify", plugin.auth_url);
        assert_eq!(vec!["authorization", "cookie"], plugin.request_headers);
        assert_eq!(vec!["x-auth-user"], plugin.add_headers);

        // Regression: an entry that is not a header name loaded, and was
        // then passed over on every request without a word.
        for (key, name) in [
            ("add_headers", "X Bad"),
            ("add_headers", "X-User:"),
            ("request_headers", "Cook ie"),
            ("request_headers", ""),
        ] {
            let err = ForwardAuth::try_from(
                &toml::from_str::<PluginConf>(&format!(
                    "auth_url = \"http://127.0.0.1:9000/verify\"\n{key} = [\"X-Fine\", \"{name}\"]\n"
                ))
                .unwrap(),
            )
            .err()
            .unwrap();
            assert_eq!(
                format!(
                    "Plugin forward_auth invalid, message: {key}: {name:?} is not a header name"
                ),
                err.to_string()
            );
        }
        // Whatever case it is written in, and with space around it.
        let plugin = ForwardAuth::try_from(
            &toml::from_str::<PluginConf>(
                "auth_url = \"http://127.0.0.1:9000/verify\"\nadd_headers = [\" X-User-Id \"]\n",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(vec!["x-user-id"], plugin.add_headers);

        // Missing auth_url is rejected.
        let err = ForwardAuth::try_from(
            &toml::from_str::<PluginConf>(r#"category = "forward_auth""#)
                .unwrap(),
        )
        .err()
        .unwrap();
        assert_eq!(
            "Plugin forward_auth invalid, message: auth_url is required",
            err.to_string()
        );

        // Malformed auth_url is rejected.
        let err = ForwardAuth::try_from(
            &toml::from_str::<PluginConf>(
                r#"
category = "forward_auth"
auth_url = "not a url"
"#,
            )
            .unwrap(),
        )
        .err()
        .unwrap();
        assert_eq!(true, err.to_string().contains("invalid auth_url"));
    }

    #[tokio::test]
    async fn test_forward_auth_reuses_keepalive_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let accepts_counter = accepts.clone();
        let requests_counter = requests.clone();

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                accepts_counter.fetch_add(1, Ordering::Relaxed);
                let requests_counter = requests_counter.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let mut pending = Vec::new();
                    loop {
                        while !pending.windows(4).any(|w| w == b"\r\n\r\n") {
                            let n = match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => n,
                            };
                            pending.extend_from_slice(&buf[..n]);
                        }
                        let Some(end) =
                            pending.windows(4).position(|w| w == b"\r\n\r\n")
                        else {
                            return;
                        };
                        pending.drain(..end + 4);
                        requests_counter.fetch_add(1, Ordering::Relaxed);
                        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
                        if stream.write_all(resp).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        let plugin = ForwardAuth::try_from(
            &toml::from_str::<PluginConf>(&format!(
                "category = \"forward_auth\"\nauth_url = \"http://{addr}/verify\"\n"
            ))
            .unwrap(),
        )
        .unwrap();

        for _ in 0..5 {
            let mock_io = Builder::new()
                .read(b"GET /api HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .build();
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

        assert_eq!(5, requests.load(Ordering::Relaxed));
        assert_eq!(1, accepts.load(Ordering::Relaxed));
    }
}
