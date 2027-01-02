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

use super::super::plugins::cached_body_ends_unsaid;
use super::super::{Server, get_start_time};
use super::*;
use crate::cache::{cache_variance, vary_header_names};
use async_trait::async_trait;
use bytes::Bytes;
use http::StatusCode;
use pingap_core::{
    CacheInfo, Ctx, LocationInstance, Plugin, PluginProvider, PluginStep,
    RequestPluginResult, ResponsePluginResult, UpstreamInfo,
    UpstreamStatusOutcome, new_internal_error,
};
use pingora::apps::HttpServerOptions;
use pingora::cache::NoCacheReason;
use pingora::cache::key::CacheHashKey;
use pingora::cache::{CacheKey, RespCacheable};
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::proxy::{ProxyHttp, Session, http_proxy};
use pingora::server::configuration;
use pingora::upstreams::peer::HttpPeer;
use pretty_assertions::assert_eq;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime};
use tokio_test::io::Builder;

#[tokio::test]
async fn test_cache_key_callback() {
    let server = new_server();

    let headers = ["Host: GitHub.com:8443"].join("\r\n");
    let input_header =
        format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let key = server
        .cache_key_callback(
            &session,
            &mut Ctx {
                cache: Some(Box::new(CacheInfo {
                    namespace: Some("pingap".to_string()),
                    keys: Some(vec!["ss".to_string()]),
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
        .unwrap();
    // The namespace is folded into the primary (unframed) and repeated
    // in user_tag for the storage layer. The host is part of the key
    // over HTTP/1.1 too, in lower case and without its port.
    assert_eq!(
        key.primary_key_str(),
        Some("pingapss:GET:github.com/vicanso/pingap?size=1")
    );
    assert_eq!(key.user_tag(), "pingap");
    assert_eq!(key.variance(), None);
}

#[tokio::test]
async fn test_response_cache_filter() {
    let server = new_server();

    let headers = [""].join("\r\n");
    let input_header =
        format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let mut upstream_response =
        ResponseHeader::build_no_case(200, None).unwrap();
    upstream_response
        .append_header("Content-Type", "application/json")
        .unwrap();
    let result = server
        .response_cache_filter(
            &session,
            &upstream_response,
            &mut Ctx {
                cache: Some(Box::new(CacheInfo {
                    keys: Some(vec!["ss".to_string()]),
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(0, result.unwrap_meta().stale_while_revalidate_sec());

    let mut upstream_response =
        ResponseHeader::build_no_case(200, None).unwrap();
    upstream_response
        .append_header(
            "Cache-Control",
            "max-age=60, stale-while-revalidate=120",
        )
        .unwrap();
    let result = server
        .response_cache_filter(
            &session,
            &upstream_response,
            &mut Ctx {
                cache: Some(Box::new(CacheInfo {
                    keys: Some(vec!["ss".to_string()]),
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
        .unwrap();
    let meta = result.unwrap_meta();
    assert_eq!(120, meta.stale_while_revalidate_sec());
    let now = std::time::SystemTime::now();
    assert!(meta.serve_stale_while_revalidate(
        now.checked_add(Duration::from_secs(61)).unwrap()
    ));
    assert!(!meta.serve_stale_while_revalidate(
        now.checked_add(Duration::from_secs(181)).unwrap()
    ));

    // HTTP/1.1 sessions may serve stale during revalidation. The
    // HTTP/2 lock-writer exclusion is only exercised end-to-end: pingora
    // exposes no public h2 Session constructor for unit tests.
    let mut ctx = Ctx::default();
    assert!(server.should_serve_stale(&mut session, &mut ctx, None));
    let upstream_error =
        pingora::Error::new_up(pingora::ErrorType::ConnectError);
    assert!(server.should_serve_stale(
        &mut session,
        &mut ctx,
        Some(&upstream_error)
    ));
    let downstream_error =
        pingora::Error::new_down(pingora::ErrorType::ConnectionClosed);
    assert!(!server.should_serve_stale(
        &mut session,
        &mut ctx,
        Some(&downstream_error)
    ));

    let mut upstream_response =
        ResponseHeader::build_no_case(200, None).unwrap();
    upstream_response
        .append_header("Cache-Control", "no-cache")
        .unwrap();
    let result = server
        .response_cache_filter(
            &session,
            &upstream_response,
            &mut Ctx {
                cache: Some(Box::new(CacheInfo {
                    keys: Some(vec!["ss".to_string()]),
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(false, result.is_cacheable());

    let mut upstream_response =
        ResponseHeader::build_no_case(200, None).unwrap();
    upstream_response
        .append_header("Cache-Control", "no-store")
        .unwrap();
    let result = server
        .response_cache_filter(
            &session,
            &upstream_response,
            &mut Ctx {
                cache: Some(Box::new(CacheInfo {
                    keys: Some(vec!["ss".to_string()]),
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(false, result.is_cacheable());

    let mut upstream_response =
        ResponseHeader::build_no_case(200, None).unwrap();
    upstream_response
        .append_header("Cache-Control", "private, max-age=100")
        .unwrap();
    let result = server
        .response_cache_filter(
            &session,
            &upstream_response,
            &mut Ctx {
                cache: Some(Box::new(CacheInfo {
                    keys: Some(vec!["ss".to_string()]),
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(false, result.is_cacheable());
}

#[tokio::test]
async fn test_response_cache_filter_vary_star() {
    let server = new_server();
    let mock_io = Builder::new()
        .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut upstream_response =
        ResponseHeader::build_no_case(200, None).unwrap();
    upstream_response
        .append_header("Cache-Control", "max-age=60")
        .unwrap();
    upstream_response.append_header("Vary", "*").unwrap();
    let result = server
        .response_cache_filter(
            &session,
            &upstream_response,
            &mut Ctx {
                cache: Some(Box::default()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(false, result.is_cacheable());
}

/// Whether `response_cache_filter` stores a response with these
/// headers and status, for a request with these headers.
async fn is_cacheable(
    request_headers: &[&str],
    status: u16,
    response_headers: &[(&'static str, &'static str)],
    max_ttl: Option<Duration>,
) -> bool {
    let server = new_server();
    let mut request = "GET /vicanso/pingap HTTP/1.1\r\n".to_string();
    for header in request_headers {
        request.push_str(header);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    let mock_io = Builder::new().read(request.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut upstream_response =
        ResponseHeader::build_no_case(status, None).unwrap();
    for (name, value) in response_headers {
        upstream_response.append_header(*name, *value).unwrap();
    }
    server
        .response_cache_filter(
            &session,
            &upstream_response,
            &mut Ctx {
                cache: Some(Box::new(CacheInfo {
                    max_ttl,
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
        .unwrap()
        .is_cacheable()
}

/// A response that belongs to one client is not stored for the next:
/// one that sets a cookie, and one to a request with credentials
/// unless the origin marks it shareable.
#[tokio::test]
async fn test_response_cache_filter_keeps_private_responses_out() {
    let fresh = ("Cache-Control", "max-age=60");
    assert_eq!(true, is_cacheable(&[], 200, &[fresh], None).await);

    // Set-Cookie, whatever else the response says
    for headers in [
        vec![("Set-Cookie", "sid=1")],
        vec![fresh, ("Set-Cookie", "sid=1")],
        vec![
            ("Cache-Control", "public, max-age=60"),
            ("Set-Cookie", "a=1"),
        ],
    ] {
        assert_eq!(
            false,
            is_cacheable(&[], 200, &headers, None).await,
            "{headers:?}"
        );
    }

    // Authorization on the request
    let auth = ["Authorization: Bearer token"];
    assert_eq!(false, is_cacheable(&auth, 200, &[], None).await);
    assert_eq!(false, is_cacheable(&auth, 200, &[fresh], None).await);
    for shareable in [
        "public, max-age=60",
        "s-maxage=60",
        "max-age=60, must-revalidate",
    ] {
        assert_eq!(
            true,
            is_cacheable(&auth, 200, &[("Cache-Control", shareable)], None)
                .await,
            "{shareable}"
        );
    }
    // The `max_ttl` cap writes an `s-maxage` of its own; that is not
    // the origin's permission.
    assert_eq!(
        false,
        is_cacheable(
            &auth,
            200,
            &[("Cache-Control", "max-age=3600")],
            Some(Duration::from_secs(60))
        )
        .await
    );
}

/// Without a lifetime from the origin, only the heuristically
/// cacheable statuses get the one second default.
#[tokio::test]
async fn test_response_cache_filter_default_freshness_by_status() {
    for status in [200, 204, 301, 404, 410] {
        assert_eq!(
            true,
            is_cacheable(&[], status, &[], None).await,
            "{status}"
        );
    }
    for status in [302, 307, 401, 403, 500, 502, 503, 504] {
        assert_eq!(
            false,
            is_cacheable(&[], status, &[], None).await,
            "{status}"
        );
        // the origin can still ask for it
        assert_eq!(
            true,
            is_cacheable(&[], status, &[("Cache-Control", "max-age=10")], None)
                .await,
            "{status} with max-age"
        );
    }
}

/// A plugin that stops a response of the upstream for the proxy to
/// answer its status (`error_page` with `intercept`): what the
/// upstream answered is on record all the same, the plugins are still
/// there to be asked for the page, and the page is the location's.
#[tokio::test]
async fn test_upstream_status_answered_by_the_location() {
    use pingap_core::UpstreamInstance;

    #[derive(Default)]
    struct Recorder {
        responses: std::sync::Mutex<Vec<u16>>,
        failures: AtomicUsize,
    }
    impl UpstreamInstance for Recorder {
        fn on_transport_failure(&self, _address: &str) {
            self.failures.fetch_add(1, Ordering::Relaxed);
        }
        fn on_response(&self, _address: &str, status: StatusCode) {
            self.responses.lock().unwrap().push(status.as_u16());
        }
        fn completed(&self) -> i32 {
            0
        }
    }
    struct Intercepts;
    #[async_trait]
    impl Plugin for Intercepts {
        fn handle_upstream_response(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            upstream_response: &mut ResponseHeader,
        ) -> pingora::Result<pingap_core::ResponsePluginResult> {
            if upstream_response.status.is_success() {
                return Ok(pingap_core::ResponsePluginResult::Unchanged);
            }
            Err(pingap_core::new_upstream_status_error(
                upstream_response.status,
            ))
        }
        fn error_page(
            &self,
            _session: &Session,
            status: StatusCode,
            message: &str,
        ) -> Option<(http::HeaderValue, Bytes)> {
            Some((
                http::HeaderValue::from_static("text/plain"),
                Bytes::from(format!(
                    "own page {} [{message}]",
                    status.as_u16()
                )),
            ))
        }
    }
    let server = new_server();
    let peer = HttpPeer::new("127.0.0.1:5000", false, String::new());
    let answered = async |status: u16| {
        let (mut session, client) = new_duplex_session(
            "GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n",
        )
        .await;
        let recorder = Arc::new(Recorder::default());
        let mut ctx = Ctx::default();
        ctx.state.proxying = true;
        ctx.upstream.upstream_instance = Some(recorder.clone());
        ctx.upstream.address = "127.0.0.1:5000".into();
        let plugins: Vec<pingap_core::NamedPlugin> =
            vec![("pages".into(), Arc::new(Intercepts))];
        ctx.plugins = Some(Arc::from(plugins));
        let mut resp = ResponseHeader::build(status, None).unwrap();
        let result = server
            .upstream_response_filter(&mut session, &mut resp, &mut ctx)
            .await;
        // Whatever the plugin said of it, the upstream has answered.
        let status = StatusCode::from_u16(status).unwrap();
        assert_eq!(Some(status), ctx.upstream.status);
        assert_eq!(Some(status), ctx.state.status);
        assert_eq!(vec![status.as_u16()], *recorder.responses.lock().unwrap());
        assert_eq!(true, ctx.plugins.is_some());
        let Err(error) = result else {
            return None;
        };
        // The way of every error of a request that is being proxied.
        let error = server.error_while_proxy(
            &peer,
            &mut session,
            error,
            &mut ctx,
            false,
        );
        assert_eq!(true, pingap_core::is_upstream_status_error(&error));
        // It is an answer: not tried again, no failure of the
        // backend, and no reason for a stale response of the cache.
        assert_eq!(false, error.retry());
        assert_eq!(0, recorder.failures.load(Ordering::Relaxed));
        assert_eq!(true, ctx.attempt().failed_addresses().is_empty());
        assert_eq!(
            false,
            server.should_serve_stale(&mut session, &mut ctx, Some(&error))
        );
        let result = server.fail_to_proxy(&mut session, &error, &mut ctx).await;
        drop(session);
        assert_eq!(false, result.can_reuse_downstream);
        Some((result.error_code, read_response(client).await))
    };
    assert_eq!(None, answered(200).await);
    let (code, response) = answered(503).await.unwrap();
    assert_eq!(503, code);
    assert_eq!(true, response.starts_with("HTTP/1.1 503"), "{response}");
    assert_eq!(
        true,
        response.ends_with("own page 503 [Service Unavailable]"),
        "{response}"
    );
    assert_eq!(
        true,
        response.to_lowercase().contains("connection: close"),
        "{response}"
    );
    // A `4xx` has the message that was written for the client, and
    // that is the reason of the status here: not what the error was
    // wrapped in on its way, which names the peer.
    let (code, response) = answered(404).await.unwrap();
    assert_eq!(404, code);
    assert_eq!(
        true,
        response.ends_with("own page 404 [Not Found]"),
        "{response}"
    );
    assert_eq!(false, response.contains("127.0.0.1:5000"), "{response}");
}

/// Where the body of a response from the cache ends without
/// `response_body_filter` being told: for a stored response that is
/// sent after the upstream was asked. Not for one that is read
/// straight from the cache, which ends like any other - told twice,
/// a plugin would write its last piece twice.
#[tokio::test]
async fn test_cached_body_ends_unsaid() {
    use pingora::cache::CachePhase;
    for (phase, stale_for_status, expected) in [
        // confirmed by a `304`
        (CachePhase::Revalidated, false, true),
        (
            CachePhase::RevalidatedNoCache(NoCacheReason::OriginNotCache),
            false,
            true,
        ),
        // stale for a `5xx` of the upstream
        (CachePhase::Stale, true, true),
        // stale for an upstream that could not be reached: read as
        // a hit is
        (CachePhase::Stale, false, false),
        (CachePhase::Hit, false, false),
        (CachePhase::StaleUpdating, false, false),
        (CachePhase::Miss, false, false),
        (CachePhase::Expired, false, false),
        (CachePhase::Bypass, false, false),
        (
            CachePhase::Disabled(NoCacheReason::NeverEnabled),
            false,
            false,
        ),
    ] {
        assert_eq!(
            expected,
            cached_body_ends_unsaid(phase, stale_for_status),
            "{phase:?} {stale_for_status}"
        );
    }

    // A failed connection the stale response is answered for is not
    // that case: `proxy_cache_hit` reads it, and says where it ends.
    let server = new_server();
    let mock_io = Builder::new()
        .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    let refused = pingora::Error::new_up(pingora::ErrorType::ConnectRefused);
    assert_eq!(
        true,
        server.should_serve_stale(&mut session, &mut ctx, Some(&refused))
    );
    assert_eq!(false, ctx.state.stale_for_status);
}

/// The cookie of a `sticky` upstream goes on the response to the
/// client.
#[tokio::test]
async fn test_sticky_cookie_of_the_response() {
    let server = new_server();
    let mock_io = Builder::new()
        .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    // The cookie: next to those of the upstream, once, and marked
    // for https only where the client came by it.
    for (tls, expected) in [
        (
            None,
            "route=00000000000000ab; Path=/; HttpOnly; SameSite=Lax",
        ),
        (
            Some("TLSv1.3".to_string()),
            "route=00000000000000ab; Path=/; HttpOnly; SameSite=Lax; Secure",
        ),
    ] {
        let mut ctx = Ctx::default();
        ctx.conn.tls_version = tls.map(std::borrow::Cow::Owned);
        ctx.upstream.sticky_cookie = Some("route=00000000000000ab".to_string());
        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.append_header("Set-Cookie", "session=abc").unwrap();
        server
            .response_filter(&mut session, &mut resp, &mut ctx)
            .await
            .unwrap();
        let cookies: Vec<&str> = resp
            .headers
            .get_all("Set-Cookie")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(vec!["session=abc", expected], cookies);
        assert_eq!(None, ctx.upstream.sticky_cookie);
    }
    // The cookie is that of an attempt. One that failed sets none:
    // a stale response of the cache that is answered in its place
    // would keep the client on the backend that has just failed.
    let peer = HttpPeer::new("127.0.0.1:9", false, String::new());
    for connected in [false, true] {
        let mut ctx = Ctx::default();
        ctx.upstream.sticky_cookie = Some("route=00000000000000ab".to_string());
        let error = pingora::Error::new_up(pingora::ErrorType::ConnectRefused);
        if connected {
            server.error_while_proxy(
                &peer,
                &mut session,
                error,
                &mut ctx,
                false,
            );
        } else {
            server.fail_to_connect(&mut session, &peer, &mut ctx, error);
        }
        assert_eq!(None, ctx.upstream.sticky_cookie, "{connected}");
    }
    // Nor does a `5xx` of the backend that a stale response is
    // answered for: pingora asks about that one straight from the
    // response header, and neither of the two above is called.
    let mut ctx = Ctx::default();
    ctx.upstream.sticky_cookie = Some("route=00000000000000ab".to_string());
    let status = pingora::Error::create(
        pingora::ErrorType::HTTPStatus(503),
        pingora::ErrorSource::Upstream,
        None,
        None,
    );
    assert_eq!(
        true,
        server.should_serve_stale(&mut session, &mut ctx, Some(&status))
    );
    assert_eq!(None, ctx.upstream.sticky_cookie);
    // And that is the stale answer whose end pingora does not say.
    assert_eq!(true, ctx.state.stale_for_status);
    // What is no error of the upstream is no reason for a stale
    // response, and leaves the cookie alone.
    ctx.upstream.sticky_cookie = Some("route=00000000000000ab".to_string());
    let refused = new_internal_error(503, "no backend");
    assert_eq!(
        false,
        server.should_serve_stale(&mut session, &mut ctx, Some(&refused))
    );
    assert_eq!(true, ctx.upstream.sticky_cookie.is_some());
    // An upstream that keeps nobody anywhere sets none.
    let mut resp = ResponseHeader::build(200, None).unwrap();
    server
        .response_filter(&mut session, &mut resp, &mut Ctx::default())
        .await
        .unwrap();
    assert_eq!(false, resp.headers.contains_key("Set-Cookie"));
}

/// Which failures send the retry of a request to another backend:
/// those of the backend, not those of one connection to it.
#[tokio::test]
async fn test_failed_backend_is_remembered_for_the_retry() {
    use pingora::upstreams::peer::HttpPeer;
    use pingora::{Error, ErrorType, RetryType};
    let server = new_server();
    let peer = HttpPeer::new("127.0.0.1:9", false, String::new());
    let failed_after = async |etype: ErrorType,
                              retry: RetryType,
                              reused: bool| {
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.upstream.address = "127.0.0.1:9".into();
        let mut e = Error::new_up(etype);
        e.retry = retry;
        let e =
            server.error_while_proxy(&peer, &mut session, e, &mut ctx, reused);
        (e.retry(), ctx.attempt().failed_addresses().to_vec())
    };
    let remembered = vec!["127.0.0.1:9".to_string()];
    let none: Vec<String> = vec![];

    // A connection that is retried because the backend failed it.
    assert_eq!(
        (true, remembered.clone()),
        failed_after(ErrorType::ReadError, RetryType::Decided(true), false)
            .await
    );
    // A connection that had been kept and was closed in the meantime:
    // the backend is as good as it was.
    assert_eq!(
        (true, none.clone()),
        failed_after(ErrorType::ReadError, RetryType::ReusedOnly, true).await
    );
    // Regression: so is one whose HTTP/2 connection is being retired
    // (GOAWAY, a refused stream), or that is to be asked by HTTP/1.1.
    // The retry was sent elsewhere, off the backend a hash keeps the
    // client on.
    for etype in [
        ErrorType::H2Error,
        ErrorType::H2Downgrade,
        ErrorType::InvalidH2,
    ] {
        assert_eq!(
            (true, none.clone()),
            failed_after(etype.clone(), RetryType::Decided(true), true).await,
            "{etype:?}"
        );
    }
    // What is not tried again leaves nothing to remember.
    assert_eq!(
        (false, none.clone()),
        failed_after(ErrorType::ReadError, RetryType::Decided(false), false)
            .await
    );
}

/// A cache whose key is made of a part of the query asks the upstream
/// with that part. The request itself stays as the client sent it,
/// which is what the access log shows.
#[tokio::test]
async fn test_upstream_is_asked_with_the_query_of_the_cache_key() {
    let server = new_server();
    let mock_io = Builder::new()
        .read(b"GET /list?utm_source=mail&p%61ge=2&a=1 HTTP/1.1\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut upstream_request = session.req_header().clone();
    let mut ctx = Ctx::default();
    ctx.cache.get_or_insert_default().key_query = Some("a=1".to_string());
    server
        .upstream_request_filter(&mut session, &mut upstream_request, &mut ctx)
        .await
        .unwrap();
    assert_eq!("/list?a=1", upstream_request.uri.to_string());
    assert_eq!(
        "/list?utm_source=mail&p%61ge=2&a=1",
        session.req_header().uri.to_string()
    );

    // No cache, or one without a rule for the query: as it came.
    for cache in [None, Some(Box::default())] {
        let mut upstream_request = session.req_header().clone();
        let mut ctx = Ctx {
            cache,
            ..Default::default()
        };
        server
            .upstream_request_filter(
                &mut session,
                &mut upstream_request,
                &mut ctx,
            )
            .await
            .unwrap();
        assert_eq!(
            "/list?utm_source=mail&p%61ge=2&a=1",
            upstream_request.uri.to_string()
        );
    }
}

/// The timeouts of a location are on the peer its request is served
/// through, and with the connector of an upstream that connects in a
/// way of its own (`send_proxy_protocol`).
///
/// Regression: they were set on the peer after the upstream had made
/// it. pingora asks such a connector for a connection and reads no
/// time to connect from the peer, so the connector went by the
/// upstream's - or by none, and a backend that did not answer was
/// waited for as long as the kernel waits.
#[tokio::test]
async fn test_location_timeouts_reach_the_connection() {
    for (option, sends) in [("", false), ("send_proxy_protocol = \"v2\"", true)]
    {
        let toml_data = format!(
            r#"
[upstreams.charts]
addrs = ["127.0.0.1:5000"]
connection_timeout = "30s"
{option}

[locations.lo]
upstream = "charts"
path = "/"
connection_timeout = "2s"
read_timeout = "7s"

[servers.test]
addr = "127.0.0.1:6188"
"#
        );
        let server = new_server_from(&toml_data, None);
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: a.test\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();
        let peer = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        assert_eq!(
            Some(Duration::from_secs(2)),
            peer.options.connection_timeout
        );
        assert_eq!(Some(Duration::from_secs(7)), peer.options.read_timeout);
        assert_eq!(sends, peer.options.custom_l4.is_some(), "{option}");
        if let Some(connector) = &peer.options.custom_l4 {
            let connector = format!("{connector:?}");
            assert_eq!(
                true,
                connector.contains("connection_timeout: Some(2s)"),
                "{connector}"
            );
        }
        server.logging(&mut session, None, &mut ctx).await;
    }
}

/// Regression: pingora asks for the peer again when a reused
/// connection turns out to be dead, without a failed connect in
/// between. Told apart by the count of those, the second call looked
/// like a first: the upstream's processing count went up twice and
/// came down once, and the body sent again was added to what was
/// counted of it the first time.
#[tokio::test]
async fn test_retry_is_counted_once() {
    let server = new_server();
    let upstream = server.upstream_provider.get("charts").unwrap();
    let mock_io = Builder::new()
        .read(b"POST /vicanso/pingap HTTP/1.1\r\nContent-Length: 4\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    server
        .early_request_filter(&mut session, &mut ctx)
        .await
        .unwrap();
    server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    assert_eq!(1, upstream.stats().processing);
    server
        .request_body_filter(
            &mut session,
            &mut Some(Bytes::from_static(b"body")),
            true,
            &mut ctx,
        )
        .await
        .unwrap();
    assert_eq!(4, ctx.state.payload_size);

    // The retry: the same request, the same context, no failed connect.
    assert_eq!(0, ctx.upstream.retries);
    server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    assert_eq!(1, upstream.stats().processing);
    assert_eq!(0, ctx.state.payload_size);

    server.logging(&mut session, None, &mut ctx).await;
    assert_eq!(0, upstream.stats().processing);
}

/// A request the upstream cannot take goes to the fallback of its
/// location: one it could not connect to with no retry set, one whose
/// retries have all failed, one that the upstream has no backend for.
/// It is counted in processing on the upstream it goes to, and taken
/// off the one it leaves.
#[tokio::test]
async fn test_fallback_upstream() {
    use pingora::upstreams::peer::{HttpPeer, Peer};
    use pingora::{Error, ErrorType};
    let new_request = async |server: &Server| {
        let mock_io = Builder::new()
            .read(b"POST /vicanso/pingap HTTP/1.1\r\nContent-Length: 4\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();
        (session, ctx)
    };
    let failed_connect = |server: &Server,
                          session: &mut Session,
                          ctx: &mut Ctx| {
        let peer =
            HttpPeer::new(ctx.upstream.address.as_ref(), false, String::new());
        server
            .fail_to_connect(
                session,
                &peer,
                ctx,
                Error::new_up(ErrorType::ConnectRefused),
            )
            .retry()
    };

    let server = new_server_from(
        &TEST_TOML.replace(
            "upstream = \"charts\"",
            "upstream = \"charts\"\nfallback_upstream = \"diving\"",
        ),
        None,
    );
    let charts = server.upstream_provider.get("charts").unwrap();
    let diving = server.upstream_provider.get("diving").unwrap();
    // The connection could not be made, and no retry is set: once to
    // the fallback, whatever the method.
    let (mut session, mut ctx) = new_request(&server).await;
    let peer = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    assert_eq!("127.0.0.1:5000", peer.address().to_string());
    assert_eq!(
        (1, 0),
        (charts.stats().processing, diving.stats().processing)
    );
    assert_eq!(true, failed_connect(&server, &mut session, &mut ctx));
    assert_eq!(true, ctx.attempt().is_on_fallback());
    assert_eq!(None, ctx.upstream.fallback_from);
    let peer = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    assert_eq!("127.0.0.1:5001", peer.address().to_string());
    assert_eq!("diving", &*ctx.upstream.name);
    // the upstream it left, for the dashboard
    assert_eq!(Some("charts"), ctx.upstream.fallback_from.as_deref());
    // and still that one when the attempt on the fallback is retried
    // (a kept connection it had closed)
    server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    assert_eq!(Some("charts"), ctx.upstream.fallback_from.as_deref());
    assert_eq!(
        (0, 1),
        (charts.stats().processing, diving.stats().processing)
    );
    assert_eq!(
        (0, 1),
        (charts.stats().processing, diving.stats().processing)
    );
    // and no further: the fallback has no fallback
    assert_eq!(false, failed_connect(&server, &mut session, &mut ctx));
    server.logging(&mut session, None, &mut ctx).await;
    assert_eq!(
        (0, 0),
        (charts.stats().processing, diving.stats().processing)
    );

    // With a retry: the upstream's one backend has failed the request,
    // and the retry goes to the fallback instead of to it again.
    let server = new_server_from(
        &TEST_TOML.replace(
            "upstream = \"charts\"",
            "upstream = \"charts\"\nfallback_upstream = \"diving\"\nmax_retries = 1",
        ),
        None,
    );
    let (mut session, mut ctx) = new_request(&server).await;
    server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    assert_eq!(true, failed_connect(&server, &mut session, &mut ctx));
    assert_eq!(false, ctx.attempt().is_on_fallback());
    let peer = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    assert_eq!("127.0.0.1:5001", peer.address().to_string());
    assert_eq!(true, ctx.attempt().is_on_fallback());
    assert_eq!(1, ctx.upstream.retries);

    // The fallback has no backend either: the retry goes to the
    // upstream's backend again, as without a fallback, and not to a 503.
    let server = new_server_from(
        &TEST_TOML
            .replace(
                "upstream = \"charts\"",
                "upstream = \"charts\"\nfallback_upstream = \"diving\"\nmax_retries = 1",
            )
            .replace(
                "addrs = [\"127.0.0.1:5001\"]",
                "addrs = [\"127.0.0.1:5001\"]\nenable_backend_stats = true\ncircuit_break_max_consecutive_failures = 1",
            ),
        None,
    );
    let charts = server.upstream_provider.get("charts").unwrap();
    let diving = server.upstream_provider.get("diving").unwrap();
    pingap_core::UpstreamInstance::on_transport_failure(
        diving.as_ref(),
        "127.0.0.1:5001",
    );
    let (mut session, mut ctx) = new_request(&server).await;
    server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    assert_eq!(true, failed_connect(&server, &mut session, &mut ctx));
    let peer = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    assert_eq!("127.0.0.1:5000", peer.address().to_string());
    assert_eq!(
        ("charts", false),
        (&*ctx.upstream.name, ctx.attempt().is_on_fallback())
    );
    assert_eq!(
        (1, 0),
        (charts.stats().processing, diving.stats().processing)
    );
    server.logging(&mut session, None, &mut ctx).await;
    assert_eq!(
        (0, 0),
        (charts.stats().processing, diving.stats().processing)
    );

    // No backend to be had: the circuit of the one there is is open.
    let server = new_server_from(
        &TEST_TOML
            .replace(
                "upstream = \"charts\"",
                "upstream = \"charts\"\nfallback_upstream = \"diving\"",
            )
            .replace(
                "addrs = [\"127.0.0.1:5000\"]",
                "addrs = [\"127.0.0.1:5000\"]\nenable_backend_stats = true\ncircuit_break_max_consecutive_failures = 1",
            ),
        None,
    );
    let charts = server.upstream_provider.get("charts").unwrap();
    pingap_core::UpstreamInstance::on_transport_failure(
        charts.as_ref(),
        "127.0.0.1:5000",
    );
    let (mut session, mut ctx) = new_request(&server).await;
    let peer = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    assert_eq!("127.0.0.1:5001", peer.address().to_string());
    assert_eq!(0, charts.stats().processing);
    assert_eq!(Some("charts"), ctx.upstream.fallback_from.as_deref());

    // Without a fallback, as before: no retry set, none made.
    let server = new_server();
    let (mut session, mut ctx) = new_request(&server).await;
    server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    assert_eq!(false, failed_connect(&server, &mut session, &mut ctx));
    assert_eq!(false, ctx.attempt().is_on_fallback());
}

/// Regression: the ids of a request were set on the response in
/// `upstream_response_filter`, ahead of the cache. Stored with the
/// response, they were what every later hit carried: the ids of the
/// request that had filled the cache. They are set on the way out.
#[tokio::test]
async fn test_request_id_is_not_stored_with_the_response() {
    let server = new_server();
    let mock_io = Builder::new()
        .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    ctx.state.request_id = Some("first".to_string());

    // What the cache stores is the header as this filter leaves it.
    let mut resp = ResponseHeader::build_no_case(200, None).unwrap();
    server
        .upstream_response_filter(&mut session, &mut resp, &mut ctx)
        .await
        .unwrap();
    assert_eq!(false, resp.headers.contains_key("x-request-id"));

    // A hit comes back through `response_filter` only, with the stored
    // header and the context of the request it answers.
    let mut hit_ctx = Ctx::default();
    hit_ctx.state.request_id = Some("second".to_string());
    server
        .response_filter(&mut session, &mut resp, &mut hit_ctx)
        .await
        .unwrap();
    assert_eq!("second", resp.headers.get("x-request-id").unwrap());
}

/// The upstream's processing count is only taken back for a request
/// that was counted: a 503 for want of a backend used to push it one
/// below the truth each time.
#[tokio::test]
async fn test_no_backend_keeps_upstream_processing_straight() {
    // a port nothing listens on, so the health check fails
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let toml =
        TEST_TOML.replace("127.0.0.1:5000", &format!("127.0.0.1:{port}"));
    let server = new_server_from(&toml, None);
    let upstream = server.upstream_provider.get("charts").unwrap();
    async fn run(server: &Server) -> (Ctx, bool) {
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();
        let found = server.upstream_peer(&mut session, &mut ctx).await.is_ok();
        let counted = ctx.upstream.upstream_instance.is_some();
        server.logging(&mut session, None, &mut ctx).await;
        (ctx, found && counted)
    }

    // A request that gets a peer is counted, and uncounted when logged.
    let (ctx, counted) = run(&server).await;
    assert_eq!(true, counted);
    assert_eq!(Some(0), ctx.upstream.processing_count);
    assert_eq!(0, upstream.stats().processing);

    // No backend left: 503, and nothing to take back.
    let _ = upstream.run_health_check().await;
    for _ in 0..3 {
        let (ctx, counted) = run(&server).await;
        assert_eq!(false, counted);
        assert_eq!(None, ctx.upstream.processing_count);
        assert_eq!("charts", &*ctx.upstream.name);
    }
    assert_eq!(0, upstream.stats().processing);
}

#[test]
fn test_cache_variance() {
    let request = |accept_encoding: Option<&str>, accept: Option<&str>| {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        if let Some(value) = accept_encoding {
            req.append_header("Accept-Encoding", value).unwrap();
        }
        if let Some(value) = accept {
            req.append_header("Accept", value).unwrap();
        }
        req
    };
    let response = |vary: &[&str]| {
        let mut resp = ResponseHeader::build(200, None).unwrap();
        for value in vary {
            resp.append_header("Vary", *value).unwrap();
        }
        resp
    };

    // No Vary: nothing varies, the single-slot behaviour stays.
    assert_eq!(
        None,
        cache_variance(
            &response(&[]).headers,
            &request(Some("gzip"), None),
            None
        )
    );

    // The same headers give the same variance, different values differ,
    // and a missing header is a value of its own.
    let vary_resp = response(&["Accept-Encoding, Accept"]);
    let resp = &vary_resp.headers;
    let gzip = cache_variance(resp, &request(Some("gzip"), None), None);
    assert_eq!(true, gzip.is_some());
    assert_eq!(
        gzip,
        cache_variance(resp, &request(Some("gzip"), None), None)
    );
    assert_ne!(gzip, cache_variance(resp, &request(Some("br"), None), None));
    assert_ne!(gzip, cache_variance(resp, &request(None, None), None));
    assert_ne!(
        gzip,
        cache_variance(resp, &request(Some("gzip"), Some("text/html")), None)
    );

    // Header names are case-insensitive and may be split over several
    // Vary headers.
    assert_eq!(
        gzip,
        cache_variance(
            &response(&["accept-encoding", "ACCEPT"]).headers,
            &request(Some("gzip"), None),
            None
        )
    );

    // An allow list drops the headers it does not name: Accept no longer
    // splits the cache, an unlisted-only Vary varies nothing.
    let allowed = vec!["accept-encoding".to_string()];
    assert_eq!(
        cache_variance(resp, &request(Some("gzip"), None), Some(&allowed)),
        cache_variance(
            resp,
            &request(Some("gzip"), Some("text/html")),
            Some(&allowed)
        )
    );
    assert_eq!(
        None,
        cache_variance(
            &response(&["Cookie"]).headers,
            &request(Some("gzip"), None),
            Some(&allowed)
        )
    );

    // Multi-line request headers for a Vary header join with `, ` matching
    // a single combined header line (RFC 9111 §4.1).
    let mut multi_req = RequestHeader::build("GET", b"/", None).unwrap();
    multi_req.append_header("Accept-Encoding", "gzip").unwrap();
    multi_req.append_header("Accept-Encoding", "br").unwrap();
    let single_req = request(Some("gzip, br"), None);
    assert_eq!(
        cache_variance(resp, &single_req, Some(&allowed)),
        cache_variance(resp, &multi_req, Some(&allowed))
    );
    assert_ne!(
        cache_variance(resp, &request(Some("gzip"), None), Some(&allowed)),
        cache_variance(resp, &multi_req, Some(&allowed))
    );

    // Non-UTF-8 sibling bytes in `Vary` must not hide `*` or valid tokens.
    let mut vary_star_non_utf8 = ResponseHeader::build(200, None).unwrap();
    vary_star_non_utf8
        .append_header(
            http::header::VARY,
            http::HeaderValue::from_bytes(b"*, \xff").unwrap(),
        )
        .unwrap();
    assert_eq!(
        vec!["*"],
        vary_header_names(&vary_star_non_utf8.headers).collect::<Vec<_>>()
    );

    let mut vary_ae_non_utf8 = ResponseHeader::build(200, None).unwrap();
    vary_ae_non_utf8
        .append_header(
            http::header::VARY,
            http::HeaderValue::from_bytes(b"Accept-Encoding, \xff").unwrap(),
        )
        .unwrap();
    assert_eq!(
        vec!["Accept-Encoding"],
        vary_header_names(&vary_ae_non_utf8.headers).collect::<Vec<_>>()
    );
    assert_eq!(
        cache_variance(
            &response(&["Accept-Encoding"]).headers,
            &request(Some("gzip"), None),
            None,
        ),
        cache_variance(
            &vary_ae_non_utf8.headers,
            &request(Some("gzip"), None),
            None,
        )
    );
    assert_ne!(
        cache_variance(
            &vary_ae_non_utf8.headers,
            &request(Some("gzip"), None),
            None,
        ),
        cache_variance(
            &vary_ae_non_utf8.headers,
            &request(Some("br"), None),
            None,
        )
    );
}

/// A backend that takes the connection and then fails the request is
/// reported to its statistics, once, and only when this request is
/// what failed.
#[tokio::test]
async fn test_error_while_proxy_reports_to_the_backend() {
    use pingap_core::UpstreamInstance;
    use pingora::{Error, ErrorType, RetryType};

    #[derive(Default)]
    struct Recorder(AtomicUsize);
    impl UpstreamInstance for Recorder {
        fn on_transport_failure(&self, _address: &str) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn on_response(&self, _address: &str, _status: StatusCode) {}
        fn completed(&self) -> i32 {
            0
        }
    }

    let server = new_server();
    let peer = HttpPeer::new("127.0.0.1:5000", false, String::new());
    // Returns how often the failure was reported, and whether the
    // request is retried.
    let run = async |method: &str,
                     e: Box<Error>,
                     status: Option<StatusCode>,
                     reused: bool| {
        let mock_io = Builder::new()
            .read(format!("{method} / HTTP/1.1\r\n\r\n").as_bytes())
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let recorder = Arc::new(Recorder::default());
        let mut ctx = Ctx::default();
        ctx.upstream.upstream_instance = Some(recorder.clone());
        ctx.upstream.status = status;
        let e =
            server.error_while_proxy(&peer, &mut session, e, &mut ctx, reused);
        (recorder.0.load(Ordering::Relaxed), e.retry())
    };
    let timeout = || Error::new(ErrorType::ReadTimedout).into_up();
    let closed = || {
        let mut e = Error::new(ErrorType::ConnectionClosed).into_up();
        e.retry = RetryType::ReusedOnly;
        e
    };

    // The backend never answered.
    assert_eq!((1, false), run("GET", timeout(), None, false).await);
    assert_eq!((1, false), run("GET", timeout(), None, true).await);
    // It closed a fresh connection before answering.
    assert_eq!((1, false), run("GET", closed(), None, false).await);
    // A reused connection it had already closed says nothing about the
    // backend, retried (GET) or not (POST).
    assert_eq!((0, true), run("GET", closed(), None, true).await);
    assert_eq!((0, false), run("POST", closed(), None, true).await);
    // On a fresh connection the same error is the backend's doing.
    assert_eq!((1, false), run("POST", closed(), None, false).await);
    // The response header came, `on_response` has counted it.
    assert_eq!(
        (0, false),
        run("GET", timeout(), Some(StatusCode::OK), false).await
    );
    // The client's doing.
    assert_eq!(
        (0, false),
        run(
            "GET",
            Error::new(ErrorType::ReadError).into_down(),
            None,
            false
        )
        .await
    );
}

#[tokio::test]
async fn test_error_while_proxy_respects_retry_budget_and_window() {
    use pingora::upstreams::peer::HttpPeer;
    use pingora::{Error, ErrorType, RetryType};

    let server = new_server();
    let peer = HttpPeer::new("127.0.0.1:5000", false, String::new());
    let new_session = async || {
        let mock_io = Builder::new()
            .read(b"GET /retry HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        session
    };
    let make_err = |etype: ErrorType, retry: RetryType| {
        let mut e = Error::new_up(etype);
        e.retry = retry;
        e
    };

    // `max_retries = Some(0)` refuses backend error retries immediately.
    let mut session = new_session().await;
    let mut ctx = Ctx::default();
    ctx.upstream.address = "127.0.0.1:5000".into();
    ctx.upstream.max_retries = Some(0);
    let e = server.error_while_proxy(
        &peer,
        &mut session,
        make_err(ErrorType::ReadError, RetryType::Decided(true)),
        &mut ctx,
        false,
    );
    assert_eq!(false, e.retry());
    assert_eq!(0, ctx.upstream.retries);
    assert_eq!(true, ctx.attempt().failed_addresses().is_empty());

    // `max_retries = Some(1)` permits one retry and rejects the second.
    let mut ctx = Ctx::default();
    ctx.upstream.address = "127.0.0.1:5000".into();
    ctx.upstream.max_retries = Some(1);
    let e1 = server.error_while_proxy(
        &peer,
        &mut session,
        make_err(ErrorType::ReadError, RetryType::Decided(true)),
        &mut ctx,
        false,
    );
    assert_eq!(true, e1.retry());
    assert_eq!(1, ctx.upstream.retries);
    assert_eq!(
        &["127.0.0.1:5000".to_string()][..],
        ctx.attempt().failed_addresses()
    );

    let e2 = server.error_while_proxy(
        &peer,
        &mut session,
        make_err(ErrorType::ReadError, RetryType::Decided(true)),
        &mut ctx,
        false,
    );
    assert_eq!(false, e2.retry());
    assert_eq!(1, ctx.upstream.retries);

    // Retry budget is shared with `fail_to_connect`.
    let mut ctx = Ctx::default();
    ctx.upstream.address = "127.0.0.1:5000".into();
    ctx.upstream.max_retries = Some(1);
    let e_conn = server.fail_to_connect(
        &mut session,
        &peer,
        &mut ctx,
        Error::new_up(ErrorType::ConnectRefused),
    );
    assert_eq!(true, e_conn.retry());
    assert_eq!(1, ctx.upstream.retries);
    let e_proxy = server.error_while_proxy(
        &peer,
        &mut session,
        make_err(ErrorType::ReadError, RetryType::Decided(true)),
        &mut ctx,
        false,
    );
    assert_eq!(false, e_proxy.retry());
    assert_eq!(1, ctx.upstream.retries);

    // `connection_only` (stale pooled connection & H2 connection errors)
    // stays allowed within window even when `max_retries = Some(0)`.
    for (etype, retry, reused) in [
        (ErrorType::ReadError, RetryType::ReusedOnly, true),
        (ErrorType::H2Error, RetryType::Decided(true), true),
    ] {
        let mut ctx = Ctx::default();
        ctx.upstream.address = "127.0.0.1:5000".into();
        ctx.upstream.max_retries = Some(0);
        let e = server.error_while_proxy(
            &peer,
            &mut session,
            make_err(etype, retry),
            &mut ctx,
            reused,
        );
        assert_eq!(true, e.retry());
        assert_eq!(0, ctx.upstream.retries);
    }

    // Expired `max_retry_window` stops both normal and `connection_only` retries.
    let mut ctx = Ctx::default();
    ctx.upstream.address = "127.0.0.1:5000".into();
    ctx.upstream.max_retries = Some(3);
    ctx.upstream.max_retry_window = Some(Duration::from_millis(5));
    tokio::time::sleep(Duration::from_millis(15)).await;
    let e_expired = server.error_while_proxy(
        &peer,
        &mut session,
        make_err(ErrorType::ReadError, RetryType::Decided(true)),
        &mut ctx,
        false,
    );
    assert_eq!(false, e_expired.retry());
    assert_eq!(0, ctx.upstream.retries);

    let e_stale_expired = server.error_while_proxy(
        &peer,
        &mut session,
        make_err(ErrorType::ConnectionClosed, RetryType::ReusedOnly),
        &mut ctx,
        true,
    );
    assert_eq!(false, e_stale_expired.retry());
}

#[tokio::test]
async fn test_should_retry_upstream_status() {
    let toml = TEST_TOML.replace(
        "upstream = \"charts\"",
        "upstream = \"charts\"\nretry_status_codes = \"502,503\"\nmax_retries = 2",
    );
    let server = new_server_from(&toml, None);
    let loc = server.location_provider.get("lo").unwrap();

    let make_session = async |raw: &str| {
        let mock_io = Builder::new().read(raw.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        session
    };

    let make_ctx = |loc: Arc<Location>,
                    retries: u8,
                    max_retries: Option<u8>,
                    window: Option<Duration>| Ctx {
        upstream: UpstreamInfo {
            location_instance: Some(loc),
            retries,
            max_retries,
            max_retry_window: window,
            ..Default::default()
        },
        ..Default::default()
    };

    let check_retry = |session: &Session,
                       mut ctx: Ctx,
                       status: StatusCode,
                       now: Instant|
     -> bool {
        matches!(
            ctx.attempt_mut().evaluate_status_at(session, status, now),
            UpstreamStatusOutcome::Abort { error, .. } if error.retry()
        )
    };

    // Idempotent methods match configured codes within budget; others do not.
    for method in ["GET", "HEAD", "PUT", "DELETE"] {
        let session =
            make_session(&format!("{method} /x HTTP/1.1\r\nHost: a\r\n\r\n"))
                .await;
        let now = Instant::now();
        assert!(
            check_retry(
                &session,
                make_ctx(loc.clone(), 0, Some(2), None),
                StatusCode::BAD_GATEWAY,
                now,
            ),
            "{method} 502"
        );
        assert!(
            check_retry(
                &session,
                make_ctx(loc.clone(), 0, Some(2), None),
                StatusCode::SERVICE_UNAVAILABLE,
                now,
            ),
            "{method} 503"
        );
        assert!(
            !check_retry(
                &session,
                make_ctx(loc.clone(), 0, Some(2), None),
                StatusCode::INTERNAL_SERVER_ERROR,
                now,
            ),
            "{method} 500"
        );
    }

    // POST is non-idempotent and never retried by status.
    let post_session = make_session(
        "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    assert!(!check_retry(
        &post_session,
        make_ctx(loc.clone(), 0, Some(2), None),
        StatusCode::SERVICE_UNAVAILABLE,
        Instant::now(),
    ));

    // Budget exhaustion: `max_retries = None` defaults to 1, `Some(0)` disables,
    // `Some(2)` permits retries 0 and 1 and stops at 2.
    let get_session = make_session("GET /x HTTP/1.1\r\nHost: a\r\n\r\n").await;
    let now = Instant::now();
    assert!(check_retry(
        &get_session,
        make_ctx(loc.clone(), 0, None, None),
        StatusCode::SERVICE_UNAVAILABLE,
        now,
    ));
    assert!(!check_retry(
        &get_session,
        make_ctx(loc.clone(), 1, None, None),
        StatusCode::SERVICE_UNAVAILABLE,
        now,
    ));
    assert!(!check_retry(
        &get_session,
        make_ctx(loc.clone(), 0, Some(0), None),
        StatusCode::SERVICE_UNAVAILABLE,
        now,
    ));
    assert!(check_retry(
        &get_session,
        make_ctx(loc.clone(), 1, Some(2), None),
        StatusCode::SERVICE_UNAVAILABLE,
        now,
    ));
    assert!(!check_retry(
        &get_session,
        make_ctx(loc.clone(), 2, Some(2), None),
        StatusCode::SERVICE_UNAVAILABLE,
        now,
    ));

    // Expired retry window stops retries.
    let expired_ctx =
        make_ctx(loc.clone(), 0, Some(2), Some(Duration::from_millis(5)));
    let expired_at = expired_ctx.timing.created_at + Duration::from_millis(20);
    assert!(!check_retry(
        &get_session,
        expired_ctx,
        StatusCode::SERVICE_UNAVAILABLE,
        expired_at,
    ));

    // Subrequests never retry by status.
    let mut sub_session =
        make_session("GET /x HTTP/1.1\r\nHost: a\r\n\r\n").await;
    sub_session.subrequest_ctx =
        Some(Box::new(pingora::proxy::subrequest::Ctx::builder().build()));
    assert!(!check_retry(
        &sub_session,
        make_ctx(loc.clone(), 0, Some(2), None),
        StatusCode::SERVICE_UNAVAILABLE,
        Instant::now(),
    ));

    // Once downstream response headers are written, status retry stops.
    let (mut written_session, _client) =
        new_duplex_session("GET /x HTTP/1.1\r\nHost: a\r\n\r\n").await;
    let hdr = ResponseHeader::build(200, None).unwrap();
    written_session
        .as_mut()
        .write_response_header(Box::new(hdr))
        .await
        .unwrap();
    assert!(!check_retry(
        &written_session,
        make_ctx(loc, 0, Some(2), None),
        StatusCode::SERVICE_UNAVAILABLE,
        Instant::now(),
    ));
}

#[tokio::test]
async fn test_upstream_status_retry_flow_and_no_fallback_spillover() {
    use pingap_core::UpstreamInstance;
    use pingora::upstreams::peer::Peer;

    #[derive(Default)]
    struct Recorder {
        responses: std::sync::Mutex<Vec<(String, u16)>>,
        failures: AtomicUsize,
    }
    impl UpstreamInstance for Recorder {
        fn on_transport_failure(&self, _address: &str) {
            self.failures.fetch_add(1, Ordering::Relaxed);
        }
        fn on_response(&self, address: &str, status: StatusCode) {
            self.responses
                .lock()
                .unwrap()
                .push((address.to_string(), status.as_u16()));
        }
        fn completed(&self) -> i32 {
            0
        }
    }
    struct CountRespPlugin(Arc<AtomicUsize>);
    impl Plugin for CountRespPlugin {
        fn handle_upstream_response(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            _upstream_response: &mut ResponseHeader,
        ) -> pingora::Result<ResponsePluginResult> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(ResponsePluginResult::Unchanged)
        }
    }

    // Two backends in `charts`, plus `fallback_upstream = "diving"`.
    let toml = TEST_TOML
        .replace(
            "addrs = [\"127.0.0.1:5000\"]",
            "addrs = [\"127.0.0.1:5000\", \"127.0.0.1:5002\"]",
        )
        .replace(
            "upstream = \"charts\"",
            "upstream = \"charts\"\nfallback_upstream = \"diving\"\nretry_status_codes = \"502,503\"\nmax_retries = 1",
        );
    let plugin_calls = Arc::new(AtomicUsize::new(0));
    let server = new_server_from(
        &toml,
        Some(Arc::new(CountingPluginProvider {
            plugin: Arc::new(CountRespPlugin(plugin_calls.clone())),
        })),
    );
    let (mut session, _client) =
        new_duplex_session("GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
            .await;
    let mut ctx = Ctx::default();
    server
        .early_request_filter(&mut session, &mut ctx)
        .await
        .unwrap();

    let peer1 = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    let addr1 = peer1.address().to_string();
    let recorder = Arc::new(Recorder::default());
    ctx.upstream.upstream_instance = Some(recorder.clone());
    ctx.timing.upstream_processing =
        Some(get_start_time(&ctx.timing.created_at));
    ctx.timing.upstream_first_body = ctx.timing.upstream_processing;

    // Attempt 1 returns 503 -> retried, plugin skipped, `on_response` recorded.
    let mut resp503 = ResponseHeader::build(503, None).unwrap();
    let err = server
        .upstream_response_filter(&mut session, &mut resp503, &mut ctx)
        .await
        .unwrap_err();
    assert_eq!(&pingora::ErrorSource::Upstream, err.esource());
    assert_eq!(&pingora::ErrorType::HTTPStatus(503), err.etype());
    assert!(err.retry());
    assert_eq!(Some(StatusCode::SERVICE_UNAVAILABLE), ctx.upstream.status);
    assert_eq!(None, ctx.state.status);
    assert_eq!(None, ctx.timing.upstream_processing);
    assert_eq!(None, ctx.timing.upstream_first_body);
    assert_eq!(0, plugin_calls.load(Ordering::Relaxed));
    assert_eq!(
        vec![(addr1.clone(), 503)],
        *recorder.responses.lock().unwrap()
    );

    // `error_while_proxy` commits the pending status retry, skips `on_transport_failure`,
    // spends 1 budget slot, and remembers `addr1` as failed.
    let err =
        server.error_while_proxy(&peer1, &mut session, err, &mut ctx, false);
    assert!(err.retry());
    assert_eq!(1, ctx.upstream.retries);
    assert_eq!(0, recorder.failures.load(Ordering::Relaxed));
    assert_eq!(&[addr1.clone()][..], ctx.attempt().failed_addresses());

    // `upstream_peer` must pick the other `charts` backend, NEVER `diving` fallback.
    let peer2 = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    let addr2 = peer2.address().to_string();
    assert_ne!(addr1, addr2);
    assert_ne!("127.0.0.1:5001", addr2);
    assert!(!ctx.attempt().is_on_fallback());
    assert_eq!("charts", &*ctx.upstream.name);

    // Attempt 2 returns 200 -> plugin runs once, final `ctx.state.status` is 200.
    ctx.timing.upstream_processing =
        Some(get_start_time(&ctx.timing.created_at));
    let mut resp200 = ResponseHeader::build(200, None).unwrap();
    server
        .upstream_response_filter(&mut session, &mut resp200, &mut ctx)
        .await
        .unwrap();
    assert_eq!(Some(StatusCode::OK), ctx.state.status);
    assert_eq!(Some(StatusCode::OK), ctx.upstream.status);
    assert_eq!(2, plugin_calls.load(Ordering::Relaxed));

    // Even with a single backend in `charts` + `fallback_upstream = "diving"`,
    // locking to primary after a status retry prevents spillover to `diving`!
    let single_toml = TEST_TOML.replace(
        "upstream = \"charts\"",
        "upstream = \"charts\"\nfallback_upstream = \"diving\"\nretry_status_codes = \"503\"",
    );
    let single_server = new_server_from(&single_toml, None);
    let (mut s_single, _c_single) =
        new_duplex_session("GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
            .await;
    let mut ctx_single = Ctx::default();
    single_server
        .early_request_filter(&mut s_single, &mut ctx_single)
        .await
        .unwrap();
    let p1 = single_server
        .upstream_peer(&mut s_single, &mut ctx_single)
        .await
        .unwrap();
    let mut r503 = ResponseHeader::build(503, None).unwrap();
    let e_status = single_server
        .upstream_response_filter(&mut s_single, &mut r503, &mut ctx_single)
        .await
        .unwrap_err();
    let e_status = single_server.error_while_proxy(
        &p1,
        &mut s_single,
        e_status,
        &mut ctx_single,
        false,
    );
    assert!(e_status.retry());
    assert_eq!(1, ctx_single.upstream.retries);
    let p2 = single_server
        .upstream_peer(&mut s_single, &mut ctx_single)
        .await
        .unwrap();
    assert_eq!("127.0.0.1:5000", p2.address().to_string());
    assert!(!ctx_single.attempt().is_on_fallback());
    assert_eq!("charts", &*ctx_single.upstream.name);

    // Attempt 2 also returning 503 exhausts default budget (1) and passes 503 through.
    single_server
        .upstream_response_filter(&mut s_single, &mut r503, &mut ctx_single)
        .await
        .unwrap();
    assert_eq!(
        Some(StatusCode::SERVICE_UNAVAILABLE),
        ctx_single.state.status
    );

    // Exhausted status budget refuses to enter PendingStatusRetry, leaving
    // failed_addresses empty and keeping non-retryable status errors non-retryable.
    let mut exhausted_ctx = Ctx::default();
    exhausted_ctx.upstream.location_instance = single_server
        .location_provider
        .get("lo")
        .map(|l| l as Arc<dyn LocationInstance>);
    exhausted_ctx.upstream.address = "127.0.0.1:5000".into();
    exhausted_ctx.upstream.retries = 1;
    let mut r503_exhausted = ResponseHeader::build(503, None).unwrap();
    single_server
        .upstream_response_filter(
            &mut s_single,
            &mut r503_exhausted,
            &mut exhausted_ctx,
        )
        .await
        .unwrap();
    assert_eq!(
        Some(StatusCode::SERVICE_UNAVAILABLE),
        exhausted_ctx.upstream.status
    );
    assert!(exhausted_ctx.attempt().failed_addresses().is_empty());
    assert!(!exhausted_ctx.attempt().is_on_fallback());
}

#[tokio::test]
async fn test_min_uses_and_stale_defaults_in_response_cache_filter() {
    let server = new_server();
    let mock_io = Builder::new()
        .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let mut resp = ResponseHeader::build_no_case(200, None).unwrap();
    resp.append_header("Cache-Control", "max-age=60").unwrap();

    // `min_uses_blocked = true` returns `Uncacheable(NoCacheReason::Deferred)`.
    let blocked = server
        .response_cache_filter(
            &session,
            &resp,
            &mut Ctx {
                cache: Some(Box::new(CacheInfo {
                    min_uses_blocked: true,
                    stale_if_error: Some(Duration::from_secs(90)),
                    stale_while_revalidate: Some(Duration::from_secs(45)),
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(matches!(
        blocked,
        RespCacheable::Uncacheable(NoCacheReason::Deferred)
    ));

    // `min_uses_blocked = false` stores with dynamic `stale_*` defaults when
    // origin omits those directives (for both `Cache-Control` and `default_ttl`).
    let stored_cc = server
        .response_cache_filter(
            &session,
            &resp,
            &mut Ctx {
                cache: Some(Box::new(CacheInfo {
                    min_uses_blocked: false,
                    stale_if_error: Some(Duration::from_secs(90)),
                    stale_while_revalidate: Some(Duration::from_secs(45)),
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap_meta();
    assert_eq!(45, stored_cc.stale_while_revalidate_sec());
    assert_eq!(90, stored_cc.stale_if_error_sec());

    let bare_resp = ResponseHeader::build_no_case(200, None).unwrap();
    let stored_own = server
        .response_cache_filter(
            &session,
            &bare_resp,
            &mut Ctx {
                cache: Some(Box::new(CacheInfo {
                    default_ttl: Some(Duration::from_secs(5)),
                    stale_if_error: Some(Duration::from_secs(75)),
                    stale_while_revalidate: Some(Duration::from_secs(25)),
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap_meta();
    assert_eq!(25, stored_own.stale_while_revalidate_sec());
    assert_eq!(75, stored_own.stale_if_error_sec());
}

#[tokio::test]
async fn test_should_serve_stale_use_stale_and_non_5xx_interception() {
    use pingap_core::CacheUseStale;
    use pingora::cache::{CacheMeta, HitStatus, MemCache, Storage};

    static MEM_CACHE: LazyLock<MemCache> = LazyLock::new(MemCache::new);

    let server = new_server();
    let (mut session, _client) =
        new_duplex_session("GET /items/1 HTTP/1.1\r\nHost: a.test\r\n\r\n")
            .await;

    let upstream_status = |code: u16| {
        pingora::Error::create(
            pingora::ErrorType::HTTPStatus(code),
            pingora::ErrorSource::Upstream,
            None,
            None,
        )
    };

    // Updating and error mask checks via `Server::should_serve_stale`.
    let mut ctx = Ctx {
        cache: Some(Box::new(CacheInfo {
            use_stale: Some(
                CacheUseStale::ERROR
                    | CacheUseStale::HTTP_503
                    | CacheUseStale::HTTP_429,
            ),
            ..Default::default()
        })),
        ..Default::default()
    };
    assert!(!server.should_serve_stale(&mut session, &mut ctx, None));
    assert!(server.should_serve_stale(
        &mut session,
        &mut ctx,
        Some(&pingora::Error::new_up(pingora::ErrorType::ConnectRefused))
    ));
    assert!(!server.should_serve_stale(
        &mut session,
        &mut ctx,
        Some(&pingora::Error::new_up(pingora::ErrorType::ReadTimedout))
    ));
    assert!(server.should_serve_stale(
        &mut session,
        &mut ctx,
        Some(&upstream_status(503))
    ));
    assert!(ctx.state.stale_for_status);
    ctx.state.stale_for_status = false;
    assert!(server.should_serve_stale(
        &mut session,
        &mut ctx,
        Some(&upstream_status(429))
    ));
    assert!(ctx.state.stale_for_status);
    assert!(!server.should_serve_stale(
        &mut session,
        &mut ctx,
        Some(&upstream_status(502))
    ));

    // Seed an expired cache entry with `stale_if_error = 60s` so
    // `session.cache.can_serve_stale_error()` is true.
    let key = CacheKey::new("GET:a.test/items/1", "");
    let now = SystemTime::now();
    let fresh_until = now.checked_sub(Duration::from_secs(5)).unwrap();
    let cached_resp = ResponseHeader::build(200, None).unwrap();
    let meta = CacheMeta::new(fresh_until, now, 0, 60, cached_resp);
    let span = pingora::cache::trace::Span::inactive().handle();
    let mut miss = MEM_CACHE
        .get_miss_handler(&key, &meta, &span)
        .await
        .unwrap();
    miss.write_body(Bytes::from_static(b"stale-body"), true)
        .await
        .unwrap();
    miss.finish().await.unwrap();
    let (found_meta, hit_handler) =
        MEM_CACHE.lookup(&key, &span).await.unwrap().unwrap();

    session.cache.enable(&*MEM_CACHE, None, None, None, None);
    session.cache.set_cache_key(key);
    session
        .cache
        .cache_found(found_meta, hit_handler, HitStatus::Expired);
    assert!(session.cache.can_serve_stale_error());

    // `429` allowed by `use_stale` intercepts before plugins and returns
    // non-retryable upstream HTTPStatus(429) error for `handle_stale_if_error`.
    let mut resp429 = ResponseHeader::build(429, None).unwrap();
    let err = server
        .upstream_response_filter(&mut session, &mut resp429, &mut ctx)
        .await
        .unwrap_err();
    assert_eq!(&pingora::ErrorSource::Upstream, err.esource());
    assert_eq!(&pingora::ErrorType::HTTPStatus(429), err.etype());
    assert!(!err.retry());
    assert_eq!(Some(StatusCode::TOO_MANY_REQUESTS), ctx.upstream.status);
    assert_eq!(None, ctx.state.status);

    // `403` NOT in `use_stale` proceeds normally.
    let mut resp403 = ResponseHeader::build(403, None).unwrap();
    server
        .upstream_response_filter(&mut session, &mut resp403, &mut ctx)
        .await
        .unwrap();
    assert_eq!(Some(StatusCode::FORBIDDEN), ctx.state.status);
}

#[tokio::test]
async fn test_status_retry_clears_upstream_status_for_circuit_breaker() {
    use pingap_core::UpstreamInstance;
    use pingora::upstreams::peer::Peer;

    #[derive(Default)]
    struct Recorder {
        responses: std::sync::Mutex<Vec<(String, u16)>>,
        transport_failures: std::sync::Mutex<Vec<String>>,
    }
    impl UpstreamInstance for Recorder {
        fn on_transport_failure(&self, address: &str) {
            self.transport_failures
                .lock()
                .unwrap()
                .push(address.to_string());
        }
        fn on_response(&self, address: &str, status: StatusCode) {
            self.responses
                .lock()
                .unwrap()
                .push((address.to_string(), status.as_u16()));
        }
        fn completed(&self) -> i32 {
            0
        }
    }

    let toml = TEST_TOML
        .replace(
            "addrs = [\"127.0.0.1:5000\"]",
            "addrs = [\"127.0.0.1:5000\", \"127.0.0.1:5002\"]",
        )
        .replace(
            "upstream = \"charts\"",
            "upstream = \"charts\"\nretry_status_codes = \"503\"\nmax_retries = 1",
        );
    let server = new_server_from(&toml, None);

    // (a) Attempt 1 returns 503 (retried) -> attempt 2 hits transport error before headers.
    let (mut session, _client) =
        new_duplex_session("GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
            .await;
    let mut ctx = Ctx::default();
    server
        .early_request_filter(&mut session, &mut ctx)
        .await
        .unwrap();

    let peer1 = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    let addr1 = peer1.address().to_string();
    let recorder = Arc::new(Recorder::default());
    ctx.upstream.upstream_instance = Some(recorder.clone());

    let mut resp503 = ResponseHeader::build(503, None).unwrap();
    let err1 = server
        .upstream_response_filter(&mut session, &mut resp503, &mut ctx)
        .await
        .unwrap_err();
    assert_eq!(Some(StatusCode::SERVICE_UNAVAILABLE), ctx.upstream.status);

    let err1 =
        server.error_while_proxy(&peer1, &mut session, err1, &mut ctx, false);
    assert!(err1.retry());
    assert_eq!(None, ctx.upstream.status);
    assert!(recorder.transport_failures.lock().unwrap().is_empty());

    let peer2 = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    let addr2 = peer2.address().to_string();
    assert_ne!(addr1, addr2);
    ctx.upstream.upstream_instance = Some(recorder.clone());

    let err2 = pingora::Error::new(pingora::ErrorType::ReadTimedout).into_up();
    let err2 =
        server.error_while_proxy(&peer2, &mut session, err2, &mut ctx, false);
    assert!(!err2.retry());
    assert_eq!(vec![addr2], *recorder.transport_failures.lock().unwrap());
    assert_eq!(vec![(addr1, 503)], *recorder.responses.lock().unwrap());

    // (b) When retry budget denies retrying, `ctx.upstream.status` stays `Some(503)`.
    let (mut session_b, _client_b) =
        new_duplex_session("GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
            .await;
    let mut ctx_b = Ctx::default();
    ctx_b.upstream.retries = 1;
    ctx_b.upstream.max_retries = Some(1);
    ctx_b.upstream.location_instance = server
        .location_provider
        .get("lo")
        .map(|l| l as Arc<dyn LocationInstance>);
    let mut resp503_b = ResponseHeader::build(503, None).unwrap();
    server
        .upstream_response_filter(&mut session_b, &mut resp503_b, &mut ctx_b)
        .await
        .unwrap();
    assert_eq!(Some(StatusCode::SERVICE_UNAVAILABLE), ctx_b.upstream.status);
    let mut non_retry = pingora::Error::explain(
        pingora::ErrorType::HTTPStatus(503),
        "retryable upstream status",
    );
    non_retry.as_up();
    non_retry.set_retry(false);
    let err_b = server.error_while_proxy(
        &peer1,
        &mut session_b,
        non_retry,
        &mut ctx_b,
        false,
    );
    assert!(!err_b.retry());
    assert_eq!(Some(StatusCode::SERVICE_UNAVAILABLE), ctx_b.upstream.status);
}

#[tokio::test]
async fn test_slow_outlier_header_latency_ejection_end_to_end() {
    use pingora::apps::ServerApp;
    use pingora::protocols::GetSocketDigest;
    use pingora::protocols::l4::stream::Stream as L4Stream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn spawn_backend<F, Fut>(handler: F) -> String
    where
        F: Fn(tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send,
    {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let h = handler.clone();
                tokio::spawn(async move {
                    h(stream).await;
                });
            }
        });
        addr
    }

    async fn read_http_request_end(stream: &mut tokio::net::TcpStream) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        let mut body_expected: Option<usize> = None;
        let mut header_end = 0usize;
        loop {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if body_expected.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = pos + 4;
                let head = String::from_utf8_lossy(&buf[..pos]);
                let len = head
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                body_expected = Some(len);
            }
            if let Some(len) = body_expected
                && buf.len() >= header_end + len
            {
                break;
            }
        }
    }

    async fn send_raw_and_read(
        proxy_addr: std::net::SocketAddr,
        raw_req: Vec<u8>,
        slow_second_half: Option<Vec<u8>>,
    ) -> String {
        let mut client =
            tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(&raw_req).await.unwrap();
        if let Some(rest) = slow_second_half {
            tokio::time::sleep(Duration::from_millis(120)).await;
            client.write_all(&rest).await.unwrap();
        }
        let mut out = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = client.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&tmp[..n]);
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    // 1. Slow response headers (> 80ms) still serve full body to the client,
    //    and trip the consecutive-failure breaker so subsequent requests
    //    route only to the healthy peer.
    let slow_header_hits = Arc::new(AtomicU64::new(0));
    let slow_hits_clone = slow_header_hits.clone();
    let slow_addr = spawn_backend(move |mut stream| {
        let hits = slow_hits_clone.clone();
        async move {
            read_http_request_end(&mut stream).await;
            hits.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(130)).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nslow-head",
                )
                .await;
        }
    })
    .await;

    let fast_addr = spawn_backend(move |mut stream| async move {
        read_http_request_end(&mut stream).await;
        let _ = stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nfast-peer",
            )
            .await;
    })
    .await;

    let toml_ejection = format!(
        r#"
[upstreams.pool]
addrs = ["{slow_addr}", "{fast_addr}"]
backend_slow_threshold = "80ms"
circuit_break_max_consecutive_failures = 1
circuit_break_open_duration = "30s"

[locations.lo]
upstream = "pool"
path = "/"

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#,
    );
    let server = new_server_from(&toml_ejection, None);
    let up = server.upstream_provider.get("pool").unwrap();
    let conf = Arc::new(configuration::ServerConf::default());
    let mut http_logic = http_proxy(&conf, server);
    http_logic.server_options = Some(HttpServerOptions::default());
    let app = Arc::new(http_logic);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let proxy_task = tokio::spawn(async move {
        while let Ok((accepted, _)) = listener.accept().await {
            let app = app.clone();
            let rx = rx.clone();
            tokio::spawn(async move {
                let mut stream = L4Stream::from(accepted);
                #[cfg(unix)]
                {
                    use std::os::unix::io::AsRawFd;
                    let fd = stream.as_raw_fd();
                    stream.set_socket_digest(
                        pingora::protocols::SocketDigest::from_raw_fd(fd),
                    );
                }
                let _ = app.process_new(Box::new(stream), &rx).await;
            });
        }
    });

    let get_req =
        b"GET /test HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n".to_vec();
    let mut saw_slow_ok = false;
    let mut routed_to_fast_after_open = 0u32;
    for _ in 0..5 {
        let resp = send_raw_and_read(proxy_addr, get_req.clone(), None).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        if resp.ends_with("slow-head") {
            saw_slow_ok = true;
        } else if saw_slow_ok && resp.ends_with("fast-peer") {
            routed_to_fast_after_open += 1;
        }
    }
    assert!(
        saw_slow_ok,
        "slow backend response should still succeed for caller"
    );
    assert!(routed_to_fast_after_open >= 2);
    assert_eq!(1, slow_header_hits.load(Ordering::Relaxed));
    assert_eq!(Some(&1), up.stats().circuit_states.get(&slow_addr));
    let slow_events = pingap_core::recent_events(
        Some(pingap_core::RecentEventKind::Slow),
        50,
    );
    assert!(
        slow_events.iter().any(|ev| {
            ev.category.as_deref() == Some("pool")
                && ev.status == Some(200)
                && ev.uri.as_deref() == Some("/test")
                && ev.message.contains(&slow_addr)
                && ev.message.contains("exceeded threshold 80ms")
        }),
        "expected Slow RecentEvent for {slow_addr}: {slow_events:?}"
    );
    proxy_task.abort();

    // 2. Fast headers + slow streaming body, slow client upload, and
    //    103 Early Hints + fast final 200 OK must NOT trip circuit breaker.
    let stream_addr = spawn_backend(move |mut stream| async move {
        read_http_request_end(&mut stream).await;
        let _ = stream
            .write_all(
                b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n",
            )
            .await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        let _ = stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nhello \r\n",
            )
            .await;
        tokio::time::sleep(Duration::from_millis(130)).await;
        let _ = stream.write_all(b"6\r\nstream\r\n0\r\n\r\n").await;
    })
    .await;

    let toml_stream = format!(
        r#"
[upstreams.stream_up]
addrs = ["{stream_addr}"]
backend_slow_threshold = "80ms"
circuit_break_max_consecutive_failures = 1
circuit_break_open_duration = "30s"

[locations.lo]
upstream = "stream_up"
path = "/"

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#,
    );
    let server2 = new_server_from(&toml_stream, None);
    let up2 = server2.upstream_provider.get("stream_up").unwrap();
    let mut http_logic2 = http_proxy(&conf, server2);
    http_logic2.server_options = Some(HttpServerOptions::default());
    let app2 = Arc::new(http_logic2);
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr2 = listener2.local_addr().unwrap();
    let (_tx2, rx2) = tokio::sync::watch::channel(false);
    let proxy_task2 = tokio::spawn(async move {
        while let Ok((accepted, _)) = listener2.accept().await {
            let app = app2.clone();
            let rx = rx2.clone();
            tokio::spawn(async move {
                let mut stream = L4Stream::from(accepted);
                #[cfg(unix)]
                {
                    use std::os::unix::io::AsRawFd;
                    let fd = stream.as_raw_fd();
                    stream.set_socket_digest(
                        pingora::protocols::SocketDigest::from_raw_fd(fd),
                    );
                }
                let _ = app.process_new(Box::new(stream), &rx).await;
            });
        }
    });

    // Streaming response with 103 Early Hints and 130ms body gap.
    let resp_stream = send_raw_and_read(proxy_addr2, get_req, None).await;
    assert!(resp_stream.contains("hello "), "{resp_stream}");
    assert!(resp_stream.contains("stream"), "{resp_stream}");
    assert_ne!(Some(&1), up2.stats().circuit_states.get(&stream_addr));
    assert_eq!(
        1,
        up2.stats()
            .backend_stats
            .get(&stream_addr)
            .unwrap()
            .total_requests
    );
    assert_eq!(
        0.0,
        up2.stats()
            .backend_stats
            .get(&stream_addr)
            .unwrap()
            .failure_rate_percent
    );

    // Slow client upload (120ms pause before second chunk of POST body).
    let post_head = b"POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello".to_vec();
    let post_tail = b"world".to_vec();
    let resp_post =
        send_raw_and_read(proxy_addr2, post_head, Some(post_tail)).await;
    assert!(resp_post.contains("hello "), "{resp_post}");
    assert_ne!(Some(&1), up2.stats().circuit_states.get(&stream_addr));
    assert_eq!(
        2,
        up2.stats()
            .backend_stats
            .get(&stream_addr)
            .unwrap()
            .total_requests
    );
    assert_eq!(
        0.0,
        up2.stats()
            .backend_stats
            .get(&stream_addr)
            .unwrap()
            .failure_rate_percent
    );
    let stream_up_slow_events: Vec<_> = pingap_core::recent_events(
        Some(pingap_core::RecentEventKind::Slow),
        50,
    )
    .into_iter()
    .filter(|ev| ev.category.as_deref() == Some("stream_up"))
    .collect();
    assert!(
        stream_up_slow_events.is_empty(),
        "streaming body / slow client upload must not emit Slow events: {stream_up_slow_events:?}"
    );
    proxy_task2.abort();
}

#[tokio::test]
async fn test_upstream_attempt_hook_retries_post_without_penalizing_backend() {
    struct MockCredHook {
        attempt: usize,
        seen_prepare: Arc<parking_lot::Mutex<Vec<String>>>,
        seen_status: Arc<parking_lot::Mutex<Vec<String>>>,
    }
    impl pingap_core::UpstreamAttemptHook for MockCredHook {
        fn prepare_upstream_request(
            &mut self,
            upstream_name: &str,
            upstream_request: &mut RequestHeader,
        ) -> pingora::Result<()> {
            self.seen_prepare.lock().push(upstream_name.to_string());
            self.attempt += 1;
            let value = if self.attempt == 1 {
                "Bearer k1"
            } else {
                "Bearer k2"
            };
            let _ = upstream_request.insert_header("authorization", value);
            Ok(())
        }

        fn on_upstream_status(
            &mut self,
            upstream_name: &str,
            status: StatusCode,
        ) -> pingap_core::UpstreamAttemptAction {
            self.seen_status.lock().push(upstream_name.to_string());
            if status == StatusCode::TOO_MANY_REQUESTS && self.attempt == 1 {
                pingap_core::UpstreamAttemptAction::RetryWithFreshCredential
            } else {
                pingap_core::UpstreamAttemptAction::None
            }
        }
    }

    let server = new_server();
    let req = "POST /v1/chat/completions HTTP/1.1\r\nHost: api.example\r\nContent-Length: 2\r\n\r\n{}";
    let mock_io = Builder::new().read(req.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let seen_prepare = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let seen_status = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mut ctx = Ctx::default();
    ctx.upstream.name = "openai_primary".into();
    ctx.upstream.address = "127.0.0.1:9000".into();
    ctx.push_upstream_attempt_hook(Box::new(MockCredHook {
        attempt: 0,
        seen_prepare: seen_prepare.clone(),
        seen_status: seen_status.clone(),
    }));

    // Attempt 1 header mutation sets `Bearer k1`.
    let mut up_req1 =
        RequestHeader::build("POST", b"/v1/chat/completions", None).unwrap();
    server
        .upstream_request_filter(&mut session, &mut up_req1, &mut ctx)
        .await
        .unwrap();
    assert_eq!("Bearer k1", up_req1.headers.get("authorization").unwrap());

    // Attempt 1 receives 429 -> hook triggers retryable status error.
    let mut resp429 = ResponseHeader::build(429, None).unwrap();
    let err = server
        .upstream_response_filter(&mut session, &mut resp429, &mut ctx)
        .await
        .unwrap_err();
    assert_eq!(true, err.retry());

    // `error_while_proxy` allows retrying POST and does not blame backend IP.
    let peer = HttpPeer::new(("127.0.0.1", 9000), false, String::new());
    let err =
        server.error_while_proxy(&peer, &mut session, err, &mut ctx, false);
    assert_eq!(true, err.retry());
    assert_eq!(1, ctx.upstream.retries);
    assert_eq!(true, ctx.attempt().failed_addresses().is_empty());

    // Attempt 2 header mutation injects `Bearer k2`.
    let mut up_req2 =
        RequestHeader::build("POST", b"/v1/chat/completions", None).unwrap();
    server
        .upstream_request_filter(&mut session, &mut up_req2, &mut ctx)
        .await
        .unwrap();
    assert_eq!("Bearer k2", up_req2.headers.get("authorization").unwrap());

    // Failover / upstream switch passes the new upstream name to hooks.
    ctx.upstream.name = "openai_fallback".into();
    let mut up_req3 =
        RequestHeader::build("POST", b"/v1/chat/completions", None).unwrap();
    server
        .upstream_request_filter(&mut session, &mut up_req3, &mut ctx)
        .await
        .unwrap();
    let mut resp200 = ResponseHeader::build(200, None).unwrap();
    server
        .upstream_response_filter(&mut session, &mut resp200, &mut ctx)
        .await
        .unwrap();
    assert_eq!(
        vec![
            "openai_primary".to_string(),
            "openai_primary".to_string(),
            "openai_fallback".to_string(),
        ],
        *seen_prepare.lock()
    );
    assert_eq!(
        vec!["openai_primary".to_string(), "openai_fallback".to_string(),],
        *seen_status.lock()
    );
}

#[tokio::test]
async fn test_upstream_attempt_hook_receives_upstream_name_across_failover() {
    struct ScopedMockHook {
        events: Arc<parking_lot::Mutex<Vec<(String, String)>>>,
    }
    impl pingap_core::UpstreamAttemptHook for ScopedMockHook {
        fn prepare_upstream_request(
            &mut self,
            upstream_name: &str,
            upstream_request: &mut RequestHeader,
        ) -> pingora::Result<()> {
            self.events
                .lock()
                .push(("prepare".to_string(), upstream_name.to_string()));
            if upstream_name == "charts" {
                let _ = upstream_request
                    .insert_header("authorization", "Bearer primary-key");
            }
            Ok(())
        }

        fn on_upstream_status(
            &mut self,
            upstream_name: &str,
            status: StatusCode,
        ) -> pingap_core::UpstreamAttemptAction {
            self.events.lock().push((
                format!("status:{}", status.as_u16()),
                upstream_name.to_string(),
            ));
            pingap_core::UpstreamAttemptAction::None
        }
    }

    let server = new_server_from(
        &TEST_TOML.replace(
            "upstream = \"charts\"",
            "upstream = \"charts\"\nfallback_upstream = \"diving\"",
        ),
        None,
    );
    let mock_io = Builder::new()
        .read(b"POST /vicanso/pingap HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    server
        .early_request_filter(&mut session, &mut ctx)
        .await
        .unwrap();

    let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
    ctx.push_upstream_attempt_hook(Box::new(ScopedMockHook {
        events: events.clone(),
    }));

    // First attempt targets primary upstream `charts`.
    let peer = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    assert_eq!("charts", &*ctx.upstream.name);
    let mut primary_req =
        RequestHeader::build("POST", b"/vicanso/pingap", None).unwrap();
    server
        .upstream_request_filter(&mut session, &mut primary_req, &mut ctx)
        .await
        .unwrap();
    assert_eq!(
        Some("Bearer primary-key"),
        primary_req
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
    );

    // Connect failure triggers fallback to `diving`.
    let retry = server
        .fail_to_connect(
            &mut session,
            &peer,
            &mut ctx,
            pingora::Error::new_up(pingora::ErrorType::ConnectRefused),
        )
        .retry();
    assert_eq!(true, retry);
    let _fallback_peer =
        server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    assert_eq!("diving", &*ctx.upstream.name);

    let mut fallback_req =
        RequestHeader::build("POST", b"/vicanso/pingap", None).unwrap();
    server
        .upstream_request_filter(&mut session, &mut fallback_req, &mut ctx)
        .await
        .unwrap();
    assert_eq!(None, fallback_req.headers.get("authorization"));

    let mut fallback_resp = ResponseHeader::build(429, None).unwrap();
    server
        .upstream_response_filter(&mut session, &mut fallback_resp, &mut ctx)
        .await
        .unwrap();

    assert_eq!(
        vec![
            ("prepare".to_string(), "charts".to_string()),
            ("prepare".to_string(), "diving".to_string()),
            ("status:429".to_string(), "diving".to_string()),
        ],
        *events.lock()
    );
    server.logging(&mut session, None, &mut ctx).await;
}

#[tokio::test]
async fn test_should_retry_credential_respects_truncated_retry_buffer() {
    struct CooldownHook {
        cooldowns: Arc<AtomicU64>,
    }
    impl pingap_core::UpstreamAttemptHook for CooldownHook {
        fn prepare_upstream_request(
            &mut self,
            _upstream_name: &str,
            _upstream_request: &mut RequestHeader,
        ) -> pingora::Result<()> {
            Ok(())
        }
        fn on_upstream_status(
            &mut self,
            _upstream_name: &str,
            status: StatusCode,
        ) -> pingap_core::UpstreamAttemptAction {
            if status == StatusCode::TOO_MANY_REQUESTS {
                self.cooldowns.fetch_add(1, Ordering::Relaxed);
                pingap_core::UpstreamAttemptAction::RetryWithFreshCredential
            } else {
                pingap_core::UpstreamAttemptAction::None
            }
        }
    }

    let build_post_session = |body_len: usize| async move {
        let mut req = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: api.example\r\nContent-Length: {body_len}\r\n\r\n"
        )
        .into_bytes();
        req.resize(req.len() + body_len, b'a');
        let (mut client, server_side) = tokio::io::duplex(body_len + 1024);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let _ = client.write_all(&req).await;
            let _ = client.shutdown().await;
        });
        let mut session = Session::new_h1(Box::new(server_side));
        session.read_request().await.unwrap();
        session.as_mut().enable_retry_buffering();
        while session.read_request_body().await.unwrap().is_some() {}
        session
    };

    let server = new_server();
    let cooldowns = Arc::new(AtomicU64::new(0));

    // 1. Body exceeding Pingora's 64 KiB retry buffer truncates -> cooldown recorded,
    //    no retry attempted.
    let mut truncated_session = build_post_session(64 * 1024 + 1).await;
    assert_eq!(true, truncated_session.as_ref().retry_buffer_truncated());
    let mut ctx = Ctx::default();
    ctx.upstream.address = "127.0.0.1:9000".into();
    ctx.push_upstream_attempt_hook(Box::new(CooldownHook {
        cooldowns: cooldowns.clone(),
    }));
    let mut resp_429 = ResponseHeader::build(429, None).unwrap();
    let res = server
        .upstream_response_filter(
            &mut truncated_session,
            &mut resp_429,
            &mut ctx,
        )
        .await;
    assert!(res.is_ok(), "truncated POST body must not be replayed");
    assert_eq!(1, cooldowns.load(Ordering::Relaxed));
    assert_eq!(0, ctx.upstream.retries);

    // 2. Body fitting inside the 64 KiB retry buffer records cooldown AND retries.
    let mut complete_session = build_post_session(64 * 1024).await;
    assert_eq!(false, complete_session.as_ref().retry_buffer_truncated());
    let mut ctx2 = Ctx::default();
    ctx2.upstream.address = "127.0.0.1:9000".into();
    ctx2.push_upstream_attempt_hook(Box::new(CooldownHook {
        cooldowns: cooldowns.clone(),
    }));
    let mut resp_429_2 = ResponseHeader::build(429, None).unwrap();
    let err = server
        .upstream_response_filter(
            &mut complete_session,
            &mut resp_429_2,
            &mut ctx2,
        )
        .await
        .unwrap_err();
    assert_eq!(true, err.retry());
    assert_eq!(2, cooldowns.load(Ordering::Relaxed));
}

#[tokio::test]
async fn test_slow_outlier_edge_cases_and_recovery_via_server() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // (a) Fast 103 Early Hints followed by slow 200 OK triggers slow ejection.
    let id = next_test_id();
    let early_slow_addr = spawn_http_test_backend(|mut stream| async move {
        read_http_head_and_body(&mut stream).await;
        let _ = stream
            .write_all(
                b"HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\n",
            )
            .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _ = stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nlate-ok",
            )
            .await;
    })
    .await;
    let toml_early = format!(
        r#"
[upstreams.early_up]
addrs = ["{early_slow_addr}"]
backend_slow_threshold = "60ms"
circuit_break_max_consecutive_failures = 1
circuit_break_open_duration = "30s"

[locations.lo]
upstream = "early_up"
path = "/"

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#
    );
    let srv_early = new_server_from(&toml_early, None);
    let up_early = srv_early.upstream_provider.get("early_up").unwrap();
    let (addr_early, task_early) = spawn_http_proxy_app(srv_early).await;
    let mut c1 = tokio::net::TcpStream::connect(addr_early).await.unwrap();
    let path_early = format!("/early-slow-{id}");
    c1.write_all(
        format!(
            "GET {path_early} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut resp1 = Vec::new();
    c1.read_to_end(&mut resp1).await.unwrap();
    let resp1 = String::from_utf8_lossy(&resp1);
    assert!(resp1.contains("200 OK"), "{resp1}");
    assert!(resp1.contains("late-ok"), "{resp1}");
    assert_eq!(
        Some(&1),
        up_early.stats().circuit_states.get(&early_slow_addr)
    );
    assert!(
        pingap_core::recent_events(
            Some(pingap_core::RecentEventKind::Slow),
            50,
        )
        .iter()
        .any(|ev| ev.uri.as_deref() == Some(path_early.as_str()))
    );
    task_early.abort();

    // (b) Upgraded WebSocket tunnel duration after 101 Switching Protocols does NOT trigger slow outlier ejection.
    let ws_addr = spawn_http_test_backend(|mut stream| async move {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        while let Ok(n) = stream.read(&mut tmp).await {
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let _ = stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            )
            .await;
        let mut frame = [0u8; 2];
        if stream.read_exact(&mut frame).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = stream.write_all(&frame).await;
        }
    })
    .await;
    let toml_ws = format!(
        r#"
[upstreams.ws_up]
addrs = ["{ws_addr}"]
backend_slow_threshold = "60ms"
circuit_break_max_consecutive_failures = 1
circuit_break_open_duration = "30s"

[locations.lo]
upstream = "ws_up"
path = "/"

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#
    );
    let srv_ws = new_server_from(&toml_ws, None);
    let up_ws = srv_ws.upstream_provider.get("ws_up").unwrap();
    let (addr_ws, task_ws) = spawn_http_proxy_app(srv_ws).await;
    let mut c2 = tokio::net::TcpStream::connect(addr_ws).await.unwrap();
    let path_ws = format!("/ws-{id}");
    c2.write_all(
        format!(
            "GET {path_ws} HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut head_ws = Vec::new();
    let mut tmp = [0u8; 256];
    loop {
        let n = c2.read(&mut tmp).await.unwrap();
        assert_ne!(0, n);
        head_ws.extend_from_slice(&tmp[..n]);
        if head_ws.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    assert!(
        String::from_utf8_lossy(&head_ws).starts_with("HTTP/1.1 101"),
        "{:?}",
        String::from_utf8_lossy(&head_ws)
    );
    c2.write_all(b"hi").await.unwrap();
    let mut echo = Vec::new();
    c2.read_to_end(&mut echo).await.unwrap();
    assert_eq!(b"hi", &echo[..]);
    assert_ne!(Some(&1), up_ws.stats().circuit_states.get(&ws_addr));
    assert_eq!(
        false,
        pingap_core::recent_events(
            Some(pingap_core::RecentEventKind::Slow),
            50,
        )
        .iter()
        .any(|ev| ev.uri.as_deref() == Some(path_ws.as_str()))
    );
    task_ws.abort();

    // (c) Upstream retry resets `header_wait_started_at` per attempt so Attempt 1 latency
    //     never penalizes a fast Attempt 2 backend.
    let slow_drop_addr = spawn_http_test_backend(|mut stream| async move {
        read_http_head_and_body(&mut stream).await;
        tokio::time::sleep(Duration::from_millis(90)).await;
        drop(stream);
    })
    .await;
    let fast_retry_addr = spawn_http_test_backend(|mut stream| async move {
        read_http_head_and_body(&mut stream).await;
        let _ = stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfast-ok",
            )
            .await;
    })
    .await;
    let toml_retry = format!(
        r#"
[upstreams.retry_up]
algo = "round_robin"
addrs = ["{slow_drop_addr}", "{fast_retry_addr}"]
backend_slow_threshold = "50ms"
circuit_break_max_consecutive_failures = 1
circuit_break_open_duration = "30s"

[locations.lo]
upstream = "retry_up"
path = "/"
max_retries = 2

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#
    );
    let srv_retry = new_server_from(&toml_retry, None);
    let up_retry = srv_retry.upstream_provider.get("retry_up").unwrap();

    // Direct unit check on `error_while_proxy` clearing Slow Outlier header wait timer.
    let peer_drop = HttpPeer::new(&slow_drop_addr, false, String::new());
    let mock_io = Builder::new()
        .read(b"GET /reset-timer HTTP/1.1\r\nHost: a\r\n\r\n")
        .build();
    let mut s_unit = Session::new_h1(Box::new(mock_io));
    s_unit.read_request().await.unwrap();
    let mut ctx_unit = Ctx::default();
    ctx_unit.upstream.address = slow_drop_addr.clone().into();
    ctx_unit.upstream.upstream_instance = Some(up_retry.clone());
    let mut unit_req =
        RequestHeader::build("GET", b"/reset-timer", None).unwrap();
    ctx_unit
        .attempt_mut()
        .prepare_request_with_at(
            &mut unit_req,
            Instant::now() - Duration::from_millis(120),
            |_, _| Ok(()),
        )
        .unwrap();
    let mut err_retry = pingora::Error::new_up(pingora::ErrorType::ReadError);
    err_retry.retry = pingora::RetryType::Decided(true);
    let returned_err = srv_retry.error_while_proxy(
        &peer_drop,
        &mut s_unit,
        err_retry,
        &mut ctx_unit,
        false,
    );
    assert_eq!(true, returned_err.retry());
    match ctx_unit
        .attempt_mut()
        .evaluate_status(&s_unit, StatusCode::OK)
    {
        UpstreamStatusOutcome::Accept { header_latency } => {
            assert_eq!(None, header_latency);
        },
        _ => panic!("expected Accept with cleared slow timer"),
    }

    let (addr_retry, task_retry) = spawn_http_proxy_app(srv_retry).await;
    let mut c3 = tokio::net::TcpStream::connect(addr_retry).await.unwrap();
    let path_retry = format!("/retry-reset-{id}");
    c3.write_all(
        format!(
            "GET {path_retry} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut resp3 = Vec::new();
    c3.read_to_end(&mut resp3).await.unwrap();
    let resp3 = String::from_utf8_lossy(&resp3);
    assert!(resp3.ends_with("fast-ok"), "{resp3}");
    assert_ne!(
        Some(&1),
        up_retry.stats().circuit_states.get(&fast_retry_addr)
    );
    assert_eq!(
        false,
        pingap_core::recent_events(
            Some(pingap_core::RecentEventKind::Slow),
            50,
        )
        .iter()
        .any(|ev| ev.uri.as_deref() == Some(path_retry.as_str()))
    );
    task_retry.abort();

    // (d) Open -> HalfOpen -> Closed recovery driven through live `Server`.
    let hits = Arc::new(AtomicU64::new(0));
    let delay_ms = Arc::new(AtomicU64::new(90));
    let hits_c = hits.clone();
    let delay_c = delay_ms.clone();
    let rec_addr = spawn_http_test_backend(move |mut stream| {
        let hits = hits_c.clone();
        let delay = delay_c.clone();
        async move {
            read_http_head_and_body(&mut stream).await;
            hits.fetch_add(1, Ordering::Relaxed);
            let ms = delay.load(Ordering::Relaxed);
            if ms > 0 {
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await;
        }
    })
    .await;
    let toml_rec = format!(
        r#"
[upstreams.rec_up]
addrs = ["{rec_addr}"]
backend_slow_threshold = "50ms"
circuit_break_max_consecutive_failures = 1
circuit_break_open_duration = "90ms"
circuit_break_half_open_consecutive_success_threshold = 2

[locations.lo]
upstream = "rec_up"
path = "/"
max_retries = 0

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#
    );
    let srv_rec = new_server_from(&toml_rec, None);
    let up_rec = srv_rec.upstream_provider.get("rec_up").unwrap();
    let (addr_rec, task_rec) = spawn_http_proxy_app(srv_rec).await;

    let req_once = async || -> String {
        let mut client =
            tokio::net::TcpStream::connect(addr_rec).await.unwrap();
        client
            .write_all(
                b"GET /rec HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    };

    // Closed -> Open on slow 200.
    assert!(req_once().await.ends_with("ok"));
    assert_eq!(Some(&1), up_rec.stats().circuit_states.get(&rec_addr));

    // While Open, request is rejected with 503 without dialing backend.
    let rejected = req_once().await;
    assert!(rejected.starts_with("HTTP/1.1 503"), "{rejected}");
    assert_eq!(1, hits.load(Ordering::Relaxed));

    // After open duration, first fast probe moves Open(1) -> HalfOpen(2).
    delay_ms.store(0, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(110)).await;
    assert!(req_once().await.ends_with("ok"));
    assert_eq!(Some(&2), up_rec.stats().circuit_states.get(&rec_addr));

    // Second consecutive fast probe moves HalfOpen(2) -> Closed(0).
    assert!(req_once().await.ends_with("ok"));
    assert_eq!(Some(&0), up_rec.stats().circuit_states.get(&rec_addr));
    task_rec.abort();
}

#[tokio::test]
async fn test_slow_outlier_502_records_both_slow_and_5xx_rings() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let id = next_test_id();
    let addr_502 = spawn_http_test_backend(|mut stream| async move {
        read_http_head_and_body(&mut stream).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _ = stream
            .write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad",
            )
            .await;
    })
    .await;

    let toml_502 = format!(
        r#"
[upstreams.slow_502_up]
addrs = ["{addr_502}"]
backend_slow_threshold = "60ms"
circuit_break_max_consecutive_failures = 1
circuit_break_open_duration = "30s"

[locations.lo]
upstream = "slow_502_up"
path = "/"
max_retries = 0

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#
    );
    let srv = new_server_from(&toml_502, None);
    let (proxy_addr, proxy_task) = spawn_http_proxy_app(srv).await;

    let path = format!("/slow-502-dual-{id}");
    let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    client
        .write_all(
            format!(
                "GET {path} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    let resp = String::from_utf8_lossy(&out);
    assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");

    assert!(
        pingap_core::recent_events(
            Some(pingap_core::RecentEventKind::Slow),
            50,
        )
        .iter()
        .any(|ev| ev.uri.as_deref() == Some(path.as_str())
            && ev.status == Some(502)
            && ev.category.as_deref() == Some("slow_502_up")),
        "expected Slow recent event for {path}"
    );
    assert!(
        pingap_core::recent_events(
            Some(pingap_core::RecentEventKind::Status5xx),
            50,
        )
        .iter()
        .any(|ev| ev.uri.as_deref() == Some(path.as_str())
            && ev.status == Some(502)),
        "expected Status5xx recent event for {path}"
    );
    proxy_task.abort();
}

#[tokio::test]
async fn test_upstream_host_override_h1_h2_priority_and_failover() {
    let toml = r#"
[upstreams.primary]
addrs = ["127.0.0.1:5000"]
host = "primary.internal"

[upstreams.backup]
addrs = ["127.0.0.1:5001"]
host = "backup.internal:8443"

[upstreams.plain]
addrs = ["127.0.0.1:5002"]

[locations.lo_override]
upstream = "primary"
fallback_upstream = "backup"
path = "/with-host"

[locations.lo_set_wins]
upstream = "primary"
proxy_set_headers = ["Host: location.override.example"]
path = "/loc-wins"

[locations.lo_plain]
upstream = "plain"
path = "/plain"

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo_override", "lo_set_wins", "lo_plain"]
"#;
    let server = new_multi_server_from(toml);

    // 1. Primary upstream `host` overrides H1 `Host` header.
    let (mut s1, _c1) = new_duplex_session(
        "GET /with-host HTTP/1.1\r\nHost: client.example.com\r\n\r\n",
    )
    .await;
    let mut ctx1 = Ctx::default();
    server
        .early_request_filter(&mut s1, &mut ctx1)
        .await
        .unwrap();
    let peer1 = server.upstream_peer(&mut s1, &mut ctx1).await.unwrap();
    let mut req1 = s1.req_header().clone();
    server
        .upstream_request_filter(&mut s1, &mut req1, &mut ctx1)
        .await
        .unwrap();
    assert_eq!(
        Some("primary.internal"),
        req1.headers
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
    );

    // 2. HTTP/2 / absolute URI authority is updated together with `Host`.
    let mut req_h2 = RequestHeader::build("GET", b"/with-host", None).unwrap();
    req_h2.set_version(http::Version::HTTP_2);
    req_h2.set_uri(http::Uri::from_static(
        "https://client.example.com/with-host?x=1",
    ));
    server
        .upstream_request_filter(&mut s1, &mut req_h2, &mut ctx1)
        .await
        .unwrap();
    assert_eq!(
        Some("primary.internal"),
        req_h2
            .headers
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
    );
    assert_eq!(
        Some("primary.internal"),
        req_h2.uri.authority().map(|a| a.as_str())
    );

    // 3. Switching upstream via fallback or traffic splitting applies the
    //    new target's configured `Host`.
    let fb_err = server.fail_to_connect(
        &mut s1,
        &peer1,
        &mut ctx1,
        pingora::Error::new_up(pingora::ErrorType::ConnectRefused),
    );
    assert_eq!(true, fb_err.retry());
    let _ = server.upstream_peer(&mut s1, &mut ctx1).await.unwrap();
    assert_eq!("backup", ctx1.upstream.name.as_ref());
    let mut req_backup = s1.req_header().clone();
    server
        .upstream_request_filter(&mut s1, &mut req_backup, &mut ctx1)
        .await
        .unwrap();
    assert_eq!(
        Some("backup.internal:8443"),
        req_backup
            .headers
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
    );

    let mut ctx_split = Ctx::default();
    server
        .early_request_filter(&mut s1, &mut ctx_split)
        .await
        .unwrap();
    ctx_split.upstream.name = "plain".into();
    let _ = server.upstream_peer(&mut s1, &mut ctx_split).await.unwrap();
    let mut req_plain = s1.req_header().clone();
    server
        .upstream_request_filter(&mut s1, &mut req_plain, &mut ctx_split)
        .await
        .unwrap();
    assert_eq!(
        Some("client.example.com"),
        req_plain
            .headers
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
    );

    // 4. Location `proxy_set_headers` `Host` runs after upstream `host` and wins.
    let (mut s2, _c2) = new_duplex_session(
        "GET /loc-wins HTTP/1.1\r\nHost: client.example.com\r\n\r\n",
    )
    .await;
    let mut ctx2 = Ctx::default();
    server
        .early_request_filter(&mut s2, &mut ctx2)
        .await
        .unwrap();
    let _ = server.upstream_peer(&mut s2, &mut ctx2).await.unwrap();
    let mut req2 = s2.req_header().clone();
    server
        .upstream_request_filter(&mut s2, &mut req2, &mut ctx2)
        .await
        .unwrap();
    assert_eq!(
        Some("location.override.example"),
        req2.headers
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
    );
}

#[tokio::test]
async fn test_retry_non_idempotent_buffered_vs_truncated_and_default() {
    use pingora::upstreams::peer::HttpPeer;
    use pingora::{Error, ErrorType, RetryType};

    let base_toml = r#"
[upstreams.charts]
addrs = ["127.0.0.1:5000", "127.0.0.1:5001"]

[locations.lo]
upstream = "charts"
path = "/"
max_retries = 1
retry_status_codes = "503"

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#;
    // Default (`retry_non_idempotent` unset): POST is NOT retried on 503
    // or on reused stale connections.
    let default_srv = new_server_from(base_toml, None);
    let req_post =
        b"POST /submit HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nping";
    let mock_default = Builder::new().read(req_post).build();
    let mut s_default = Session::new_h1(Box::new(mock_default));
    s_default.read_request().await.unwrap();
    let mut ctx_default = Ctx::default();
    default_srv
        .early_request_filter(&mut s_default, &mut ctx_default)
        .await
        .unwrap();
    let mut resp503 = ResponseHeader::build(503, None).unwrap();
    default_srv
        .upstream_response_filter(
            &mut s_default,
            &mut resp503,
            &mut ctx_default,
        )
        .await
        .unwrap();

    let peer = HttpPeer::new("127.0.0.1:5000", false, String::new());
    let mut stale_err = Error::new_up(ErrorType::ConnectionClosed);
    stale_err.retry = RetryType::ReusedOnly;
    let out_default = default_srv.error_while_proxy(
        &peer,
        &mut s_default,
        stale_err,
        &mut ctx_default,
        true,
    );
    assert_eq!(false, out_default.retry());

    // Opt-in `retry_non_idempotent = true` retries buffered POST on 503.
    let opt_in_toml = base_toml.replace(
        "retry_status_codes = \"503\"",
        "retry_status_codes = \"503\"\nretry_non_idempotent = true",
    );
    let opt_srv = new_server_from(&opt_in_toml, None);
    let mock_post = Builder::new().read(req_post).build();
    let mut s_post = Session::new_h1(Box::new(mock_post));
    s_post.read_request().await.unwrap();
    s_post.as_mut().enable_retry_buffering();
    assert_eq!(
        Some(bytes::Bytes::from_static(b"ping")),
        s_post.read_request_body().await.unwrap()
    );
    assert_eq!(false, s_post.as_ref().retry_buffer_truncated());

    let mut ctx_post = Ctx::default();
    opt_srv
        .early_request_filter(&mut s_post, &mut ctx_post)
        .await
        .unwrap();
    let _ = opt_srv
        .upstream_peer(&mut s_post, &mut ctx_post)
        .await
        .unwrap();
    let err_status = opt_srv
        .upstream_response_filter(&mut s_post, &mut resp503, &mut ctx_post)
        .await
        .unwrap_err();
    assert_eq!(true, err_status.retry());
    let out_post = opt_srv.error_while_proxy(
        &peer,
        &mut s_post,
        err_status,
        &mut ctx_post,
        false,
    );
    assert_eq!(true, out_post.retry());
    assert_eq!(1, ctx_post.upstream.retries);

    // Truncated POST body (> 64 KiB) is NOT retried even with `retry_non_idempotent = true`.
    let big_body = vec![b'x'; 70 * 1024];
    let mut req_big = format!(
        "POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n",
        big_body.len()
    )
    .into_bytes();
    req_big.extend_from_slice(&big_body);
    let mock_big = Builder::new().read(&req_big).build();
    let mut s_big = Session::new_h1(Box::new(mock_big));
    s_big.read_request().await.unwrap();
    s_big.as_mut().enable_retry_buffering();
    while s_big.read_request_body().await.unwrap().is_some() {}
    assert_eq!(true, s_big.as_ref().retry_buffer_truncated());

    let mut ctx_big = Ctx::default();
    opt_srv
        .early_request_filter(&mut s_big, &mut ctx_big)
        .await
        .unwrap();
    let mut resp503_big = ResponseHeader::build(503, None).unwrap();
    opt_srv
        .upstream_response_filter(&mut s_big, &mut resp503_big, &mut ctx_big)
        .await
        .unwrap();
}

#[tokio::test]
async fn test_fallback_on_status_live_http_and_pre_header_error_failover() {
    use pingora::apps::ServerApp;
    use pingora::protocols::GetSocketDigest;
    use pingora::protocols::l4::stream::Stream as L4Stream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn spawn_one_shot_http<F, Fut>(handler: F) -> String
    where
        F: Fn(tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let h = handler.clone();
                tokio::spawn(async move { h(stream).await });
            }
        });
        addr.to_string()
    }

    async fn read_http_req_with_body(
        stream: &mut tokio::net::TcpStream,
    ) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut header_end = None;
        let mut content_len = 0usize;
        loop {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos + 4);
                let head = String::from_utf8_lossy(&buf[..pos]);
                content_len = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
            }
            if let Some(end) = header_end
                && buf.len() >= end + content_len
            {
                break;
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    async fn send_http(addr: std::net::SocketAddr, raw: &str) -> String {
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client.write_all(raw.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    let primary_reqs = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
    let backup_reqs = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
    let p_seen = primary_reqs.clone();
    let b_seen = backup_reqs.clone();

    // Primary returns 429 on `/post-429`, returns 503 on `/get-503` and `/no-fallback`,
    // sleeps past `read_timeout` on `/timeout`, and drops immediately on `/drop`.
    let primary_addr = spawn_one_shot_http(move |mut stream| {
        let seen = p_seen.clone();
        async move {
            let req = read_http_req_with_body(&mut stream).await;
            let first_line = req.lines().next().unwrap_or("").to_string();
            seen.lock().push(req.clone());
            if first_line.contains("/drop") {
                drop(stream);
                return;
            }
            if first_line.contains("/timeout") {
                tokio::time::sleep(Duration::from_millis(250)).await;
                return;
            }
            let status = if first_line.contains("/post-429") {
                "429 Too Many Requests"
            } else {
                "503 Service Unavailable"
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Length: 7\r\nConnection: close\r\n\r\nprimary"
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    })
    .await;

    let backup_fail_mode = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let b_fail = backup_fail_mode.clone();
    let backup_addr = spawn_one_shot_http(move |mut stream| {
        let seen = b_seen.clone();
        let fail_mode = b_fail.clone();
        async move {
            let req = read_http_req_with_body(&mut stream).await;
            seen.lock().push(req);
            if fail_mode.load(Ordering::Relaxed) {
                let _ = stream
                    .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 6\r\nConnection: close\r\n\r\nb-down")
                    .await;
            } else {
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nbackup")
                    .await;
            }
        }
    })
    .await;

    let toml = format!(
        r#"
[upstreams.primary]
addrs = ["{primary_addr}"]
host = "primary.llm.internal"
read_timeout = "80ms"

[upstreams.backup]
addrs = ["{backup_addr}"]
host = "backup.llm.internal"

[locations.lo_opt_in]
upstream = "primary"
fallback_upstream = "backup"
path = "/api/"
max_retries = 0
retry_status_codes = "429,503"
retry_non_idempotent = true
fallback_on_status = true

[locations.lo_default]
upstream = "primary"
fallback_upstream = "backup"
path = "/default"
retry_status_codes = "503"

[servers.proxy]
addr = "127.0.0.1:0"
locations = ["lo_opt_in", "lo_default"]
"#,
    );
    let server = new_multi_server_from(&toml);
    let conf = Arc::new(configuration::ServerConf::default());
    let mut http_logic = http_proxy(&conf, server);
    http_logic.server_options = Some(HttpServerOptions::default());
    let app = Arc::new(http_logic);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let proxy_task = tokio::spawn(async move {
        while let Ok((accepted, _)) = listener.accept().await {
            let app = app.clone();
            let rx = rx.clone();
            tokio::spawn(async move {
                let mut stream = L4Stream::from(accepted);
                #[cfg(unix)]
                {
                    use std::os::unix::io::AsRawFd;
                    let fd = stream.as_raw_fd();
                    stream.set_socket_digest(
                        pingora::protocols::SocketDigest::from_raw_fd(fd),
                    );
                }
                let _ = app.process_new(Box::new(stream), &rx).await;
            });
        }
    });

    // 1. Live POST -> primary gets Host `primary.llm.internal` and returns 429;
    //    proxy fails over once to `backup` with Host `backup.llm.internal` and intact body.
    let r1 = send_http(
        proxy_addr,
        "POST /api/post-429 HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello-world",
    )
    .await;
    assert!(r1.starts_with("HTTP/1.1 200 OK"), "{r1}");
    assert!(r1.ends_with("backup"), "{r1}");
    assert_eq!(1, primary_reqs.lock().len());
    assert_eq!(1, backup_reqs.lock().len());
    assert!(primary_reqs.lock()[0].contains("primary.llm.internal"));
    assert!(backup_reqs.lock()[0].contains("backup.llm.internal"));
    assert!(backup_reqs.lock()[0].ends_with("hello-world"));

    // 2. Live GET -> 503 on primary fails over to `backup`.
    let r2 = send_http(
        proxy_addr,
        "GET /api/get-503 HTTP/1.1\r\nHost: edge.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r2.starts_with("HTTP/1.1 200 OK"), "{r2}");
    assert!(r2.ends_with("backup"), "{r2}");

    // 3. Pre-header disconnect & read timeout fail over once to `backup`.
    let r3 = send_http(
        proxy_addr,
        "POST /api/drop HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndrop",
    )
    .await;
    assert!(r3.starts_with("HTTP/1.1 200 OK"), "{r3}");
    let r4 = send_http(
        proxy_addr,
        "GET /api/timeout HTTP/1.1\r\nHost: edge.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r4.starts_with("HTTP/1.1 200 OK"), "{r4}");

    // 4. Fallback returns 503: tried ONCE, never loops back or falls back twice.
    let p_before = primary_reqs.lock().len();
    let b_before = backup_reqs.lock().len();
    backup_fail_mode.store(true, Ordering::Relaxed);
    let r5 = send_http(
        proxy_addr,
        "GET /api/get-503 HTTP/1.1\r\nHost: edge.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r5.starts_with("HTTP/1.1 503 Service Unavailable"), "{r5}");
    assert_eq!(p_before + 1, primary_reqs.lock().len());
    assert_eq!(b_before + 1, backup_reqs.lock().len());
    backup_fail_mode.store(false, Ordering::Relaxed);

    // 5. Default location (`fallback_on_status` unset): 503 does NOT fall back.
    let b_before_def = backup_reqs.lock().len();
    let r6 = send_http(
        proxy_addr,
        "GET /default/no-fallback HTTP/1.1\r\nHost: edge.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r6.starts_with("HTTP/1.1 503 Service Unavailable"), "{r6}");
    assert_eq!(b_before_def, backup_reqs.lock().len());

    proxy_task.abort();
}

#[tokio::test]
async fn test_request_body_override_headers_limit_chunks_and_live_retry() {
    use pingora::apps::ServerApp;
    use pingora::protocols::GetSocketDigest;
    use pingora::protocols::l4::stream::Stream as L4Stream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Unit test: `upstream_request_filter` sets Content-Length & strips Transfer-Encoding;
    //    `request_body_filter` checks client_body_size_limit on original chunk len,
    //    emits empty intermediate chunks, and emits the override at end_of_stream.
    let toml = TEST_TOML.replace(
        "weight = 1024",
        "weight = 1024\nclient_max_body_size = \"30\"",
    );
    let server = new_server_from(&toml, None);
    let location = server.location_provider.get("lo").unwrap();

    let mock_io = Builder::new()
        .read(b"POST /v1/chat HTTP/1.1\r\nHost: api.example\r\nContent-Length: 20\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let mut ctx = Ctx::default();
    ctx.upstream.location_instance = Some(location);
    let rewritten = Bytes::from_static(
        br#"{"stream":true,"stream_options":{"include_usage":true}}"#,
    );
    ctx.set_request_body_override(rewritten.clone());

    let mut up_req = RequestHeader::build("POST", b"/v1/chat", None).unwrap();
    up_req.insert_header("content-length", "20").unwrap();
    up_req
        .insert_header("transfer-encoding", "chunked")
        .unwrap();
    server
        .upstream_request_filter(&mut session, &mut up_req, &mut ctx)
        .await
        .unwrap();
    assert_eq!(
        Some(rewritten.len().to_string()),
        up_req
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    );
    assert_eq!(
        false,
        up_req.headers.contains_key(http::header::TRANSFER_ENCODING)
    );

    let mut chunk1 = Some(Bytes::from_static(b"0123456789"));
    server
        .request_body_filter(&mut session, &mut chunk1, false, &mut ctx)
        .await
        .unwrap();
    assert_eq!(Some(Bytes::new()), chunk1);
    assert_eq!(10, ctx.state.payload_size);

    let mut chunk2 = Some(Bytes::from_static(b"0123456789"));
    server
        .request_body_filter(&mut session, &mut chunk2, true, &mut ctx)
        .await
        .unwrap();
    assert_eq!(Some(rewritten.clone()), chunk2);
    assert_eq!(20, ctx.state.payload_size);

    // Exceeding `client_max_body_size` (30) against original chunk sizes returns 413.
    let mut chunk_overflow = Some(Bytes::from_static(b"01234567890"));
    let err = server
        .request_body_filter(&mut session, &mut chunk_overflow, true, &mut ctx)
        .await
        .unwrap_err();
    assert_eq!(
        true,
        matches!(err.etype(), pingora::ErrorType::HTTPStatus(413)),
        "{err}"
    );

    // 2. Live HTTP end-to-end with a Request plugin calling `read_buffered_request_body`
    //    + `set_request_body_override`, retrying across two upstream backends!
    struct RewriteBodyPlugin;
    #[async_trait]
    impl Plugin for RewriteBodyPlugin {
        fn step(&self) -> PluginStep {
            PluginStep::Request
        }
        async fn handle_request(
            &self,
            step: PluginStep,
            session: &mut Session,
            ctx: &mut Ctx,
        ) -> pingora::Result<pingap_core::RequestPluginResult> {
            if step != PluginStep::Request {
                return Ok(pingap_core::RequestPluginResult::Skipped);
            }
            if let Some(orig) = pingap_core::read_buffered_request_body(
                session,
                pingap_core::MAX_BUFFERED_REQUEST_BODY,
            )
            .await?
            {
                let mut out = orig.to_vec();
                out.extend_from_slice(b"{\"extra\":true}");
                ctx.set_request_body_override(Bytes::from(out));
            }
            Ok(pingap_core::RequestPluginResult::Continue)
        }
    }

    let captured = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
    let spawn_upstream = |fail: bool| {
        let cap = captured.clone();
        async move {
            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = listener.accept().await {
                    let cap = cap.clone();
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let mut end = None;
                        let mut cl = 0usize;
                        loop {
                            let n = s.read(&mut tmp).await.unwrap();
                            if n == 0 {
                                break;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                            if end.is_none()
                                && let Some(pos) = buf
                                    .windows(4)
                                    .position(|w| w == b"\r\n\r\n")
                            {
                                end = Some(pos + 4);
                                cl = String::from_utf8_lossy(&buf[..pos])
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        k.eq_ignore_ascii_case("content-length")
                                            .then(|| v.trim().parse().ok())
                                            .flatten()
                                    })
                                    .unwrap_or(0);
                            }
                            if let Some(e) = end
                                && buf.len() >= e + cl
                            {
                                break;
                            }
                        }
                        cap.lock()
                            .push(String::from_utf8_lossy(&buf).into_owned());
                        let resp = if fail {
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail"
                        } else {
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        };
                        let _ = s.write_all(resp.as_bytes()).await;
                    });
                }
            });
            addr.to_string()
        }
    };

    let primary_addr = spawn_upstream(true).await;
    let backup_addr = spawn_upstream(false).await;
    let toml_live = format!(
        r#"
[upstreams.primary]
addrs = ["{primary_addr}"]

[upstreams.backup]
addrs = ["{backup_addr}"]

[locations.lo]
upstream = "primary"
fallback_upstream = "backup"
path = "/"
max_retries = 0
retry_status_codes = "503"
retry_non_idempotent = true
fallback_on_status = true
plugins = ["rewrite"]

[servers.proxy]
addr = "127.0.0.1:0"
locations = ["lo"]
"#
    );

    struct SinglePlugin(Arc<dyn Plugin>);
    impl PluginProvider for SinglePlugin {
        fn get(&self, name: &str) -> Option<Arc<dyn Plugin>> {
            (name == "rewrite").then(|| self.0.clone())
        }
    }
    let server_live = new_multi_server_with_plugin(
        &toml_live,
        Some(Arc::new(SinglePlugin(Arc::new(RewriteBodyPlugin)))),
    );
    let conf = Arc::new(configuration::ServerConf::default());
    let mut http_logic = http_proxy(&conf, server_live);
    http_logic.server_options = Some(HttpServerOptions::default());
    let app = Arc::new(http_logic);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let proxy_task = tokio::spawn(async move {
        while let Ok((accepted, _)) = listener.accept().await {
            let app = app.clone();
            let rx = rx.clone();
            tokio::spawn(async move {
                let mut stream = L4Stream::from(accepted);
                #[cfg(unix)]
                {
                    use std::os::unix::io::AsRawFd;
                    let fd = stream.as_raw_fd();
                    stream.set_socket_digest(
                        pingora::protocols::SocketDigest::from_raw_fd(fd),
                    );
                }
                let _ = app.process_new(Box::new(stream), &rx).await;
            });
        }
    });

    let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let raw_req = "POST /v1/chat HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody";
    client.write_all(raw_req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    let resp_str = String::from_utf8_lossy(&out);
    assert!(resp_str.starts_with("HTTP/1.1 200 OK"), "{resp_str}");
    assert!(resp_str.ends_with("ok"), "{resp_str}");

    let seen = captured.lock();
    assert_eq!(2, seen.len());
    for req in seen.iter() {
        assert!(
            req.to_ascii_lowercase().contains("content-length: 18"),
            "{req}"
        );
        assert!(req.ends_with("body{\"extra\":true}"), "{req}");
    }

    proxy_task.abort();
}

#[tokio::test]
async fn test_prepare_upstream_body_attempt_hook_resets_across_attempts() {
    struct ModelRewriteHook;
    impl pingap_core::UpstreamAttemptHook for ModelRewriteHook {
        fn prepare_upstream_request(
            &mut self,
            _upstream_name: &str,
            _upstream_request: &mut RequestHeader,
        ) -> pingora::Result<()> {
            Ok(())
        }

        fn prepare_upstream_body(
            &mut self,
            upstream_name: &str,
            current_body: Option<&[u8]>,
        ) -> Option<Bytes> {
            if upstream_name != "backup" {
                return None;
            }
            let src = current_body.unwrap_or_default();
            let replaced = std::str::from_utf8(src)
                .ok()?
                .replace("primary-model", "backup-model");
            Some(Bytes::from(replaced))
        }
    }

    let server = new_server_from(TEST_TOML, None);
    let mock_io = Builder::new()
        .read(b"POST /v1/chat HTTP/1.1\r\nHost: api.example\r\nContent-Length: 25\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let mut ctx = Ctx::default();
    let base_override =
        Bytes::from_static(br#"{"model":"primary-model","stream":true}"#);
    ctx.set_request_body_override(base_override.clone());
    ctx.push_upstream_attempt_hook(Box::new(ModelRewriteHook));

    // Attempt 1: primary uses the base override unchanged.
    ctx.upstream.name = "primary".into();
    let mut req1 = RequestHeader::build("POST", b"/v1/chat", None).unwrap();
    server
        .upstream_request_filter(&mut session, &mut req1, &mut ctx)
        .await
        .unwrap();
    assert_eq!(
        Some(base_override.len().to_string()),
        req1.headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    );
    let mut body1 = Some(Bytes::from_static(b"{}"));
    server
        .request_body_filter(&mut session, &mut body1, true, &mut ctx)
        .await
        .unwrap();
    assert_eq!(Some(base_override.clone()), body1);

    // Attempt 2: backup gets per-attempt rewritten body and Content-Length.
    ctx.upstream.name = "backup".into();
    let mut req2 = RequestHeader::build("POST", b"/v1/chat", None).unwrap();
    server
        .upstream_request_filter(&mut session, &mut req2, &mut ctx)
        .await
        .unwrap();
    let expected_backup =
        Bytes::from_static(br#"{"model":"backup-model","stream":true}"#);
    assert_eq!(
        Some(expected_backup.len().to_string()),
        req2.headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    );
    let mut body2 = Some(Bytes::from_static(b"{}"));
    server
        .request_body_filter(&mut session, &mut body2, true, &mut ctx)
        .await
        .unwrap();
    assert_eq!(Some(expected_backup), body2);

    // Attempt 3: switching back to primary resets per-attempt override to base.
    ctx.upstream.name = "primary".into();
    let mut req3 = RequestHeader::build("POST", b"/v1/chat", None).unwrap();
    server
        .upstream_request_filter(&mut session, &mut req3, &mut ctx)
        .await
        .unwrap();
    assert_eq!(
        Some(base_override.len().to_string()),
        req3.headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    );
    let mut body3 = Some(Bytes::from_static(b"{}"));
    server
        .request_body_filter(&mut session, &mut body3, true, &mut ctx)
        .await
        .unwrap();
    assert_eq!(Some(base_override), body3);
}

#[tokio::test]
async fn test_fallback_retries_window_non_matching_drop_and_h2_host_sync() {
    use pingora::apps::ServerApp;
    use pingora::protocols::GetSocketDigest;
    use pingora::protocols::l4::stream::Stream as L4Stream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn read_req(stream: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut header_end = None;
        let mut cl = 0usize;
        loop {
            let n = stream.read(&mut tmp).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos + 4);
                cl = String::from_utf8_lossy(&buf[..pos])
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
            }
            if let Some(end) = header_end
                && buf.len() >= end + cl
            {
                break;
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    async fn send_raw(addr: std::net::SocketAddr, raw: &str) -> String {
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        c.write_all(raw.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    let primary_reqs = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
    let backup_reqs = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
    let p_seen = primary_reqs.clone();
    let b_seen = backup_reqs.clone();

    let p_listener =
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p_addr = p_listener.local_addr().unwrap();
    let p_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = p_listener.accept().await {
            let seen = p_seen.clone();
            tokio::spawn(async move {
                let req = read_req(&mut s).await;
                let line1 = req.lines().next().unwrap_or("").to_string();
                seen.lock().push(req);
                if line1.contains("/mid-drop") {
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\npartial",
                        )
                        .await;
                    let _ = s.flush().await;
                    drop(s);
                    return;
                }
                let resp = if line1.contains("/bad400") {
                    "HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\n400"
                } else if line1.contains("/err500") {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\nConnection: close\r\n\r\n500"
                } else {
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 3\r\nConnection: close\r\n\r\n503"
                };
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let spawn_503 = |seen: Arc<parking_lot::Mutex<Vec<String>>>| async move {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let h = tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let req = read_req(&mut s).await;
                    seen.lock().push(req);
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 3\r\nConnection: close\r\n\r\n503",
                        )
                        .await;
                });
            }
        });
        (addr, h)
    };
    let (p2_addr, p2_task) = spawn_503(primary_reqs.clone()).await;
    let (p3_addr, p3_task) = spawn_503(primary_reqs.clone()).await;

    let b_listener =
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.local_addr().unwrap();
    let b_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = b_listener.accept().await {
            let seen = b_seen.clone();
            tokio::spawn(async move {
                let req = read_req(&mut s).await;
                seen.lock().push(req);
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nbackup",
                    )
                    .await;
            });
        }
    });

    let dead_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_l.local_addr().unwrap();
    drop(dead_l);

    let toml = format!(
        r#"
[upstreams.primary]
addrs = ["{p_addr}"]

[upstreams.primary_multi]
addrs = ["{p_addr}", "{p2_addr}", "{p3_addr}"]

[upstreams.dead_primary]
addrs = ["{dead_addr}"]

[upstreams.backup]
addrs = ["{b_addr}"]

[locations.lo_retry]
upstream = "primary_multi"
fallback_upstream = "backup"
path = "/retry/"
max_retries = 2
retry_status_codes = "502,503"
retry_non_idempotent = true
fallback_on_status = true

[locations.lo_dead_post]
upstream = "dead_primary"
fallback_upstream = "backup"
path = "/dead-post/"
retry_status_codes = "503"
fallback_on_status = true

[locations.lo_live_post_no_retry]
upstream = "primary"
fallback_upstream = "backup"
path = "/live-post/"
retry_status_codes = "503"
fallback_on_status = true

[servers.proxy]
addr = "127.0.0.1:0"
locations = ["lo_retry", "lo_dead_post", "lo_live_post_no_retry"]
"#,
    );
    let server = new_multi_server_from(&toml);
    let conf = Arc::new(configuration::ServerConf::default());
    let mut http_logic = http_proxy(&conf, server);
    http_logic.server_options = Some(HttpServerOptions::default());
    let app = Arc::new(http_logic);
    let p_listen = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = p_listen.local_addr().unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let proxy_task = tokio::spawn(async move {
        while let Ok((accepted, _)) = p_listen.accept().await {
            let app = app.clone();
            let rx = rx.clone();
            tokio::spawn(async move {
                let mut stream = L4Stream::from(accepted);
                #[cfg(unix)]
                {
                    use std::os::unix::io::AsRawFd;
                    let fd = stream.as_raw_fd();
                    stream.set_socket_digest(
                        pingora::protocols::SocketDigest::from_raw_fd(fd),
                    );
                }
                let _ = app.process_new(Box::new(stream), &rx).await;
            });
        }
    });

    // 1. max_retries=2 exhausts all 3 primary attempts before failing over once to backup.
    let r_retry = send_raw(
        proxy_addr,
        "POST /retry/go HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 11\r\nConnection: close\r\n\r\npayload-123",
    )
    .await;
    assert!(r_retry.starts_with("HTTP/1.1 200 OK"), "{r_retry}");
    assert!(r_retry.ends_with("backup"), "{r_retry}");
    assert_eq!(3, primary_reqs.lock().len());
    assert_eq!(1, backup_reqs.lock().len());
    assert!(backup_reqs.lock()[0].ends_with("payload-123"));

    // 2. Non-matching 400/500 and mid-body drop after response headers never fall back.
    let b_before = backup_reqs.lock().len();
    let r400 = send_raw(
        proxy_addr,
        "GET /retry/bad400 HTTP/1.1\r\nHost: edge.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r400.starts_with("HTTP/1.1 400"), "{r400}");
    let r500 = send_raw(
        proxy_addr,
        "GET /retry/err500 HTTP/1.1\r\nHost: edge.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r500.starts_with("HTTP/1.1 500"), "{r500}");
    let rdrop = send_raw(
        proxy_addr,
        "GET /retry/mid-drop HTTP/1.1\r\nHost: edge.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(rdrop.contains("partial"), "{rdrop}");
    assert_eq!(b_before, backup_reqs.lock().len());

    // 3. POST with retry_non_idempotent=false: pre-connect fail_to_connect falls back,
    //    whereas post-send 503 does NOT replay POST to fallback.
    let r_dead_post = send_raw(
        proxy_addr,
        "POST /dead-post/ok HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndead",
    )
    .await;
    assert!(r_dead_post.starts_with("HTTP/1.1 200 OK"), "{r_dead_post}");
    assert_eq!(b_before + 1, backup_reqs.lock().len());

    let r_live_post = send_raw(
        proxy_addr,
        "POST /live-post/no HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\nlive",
    )
    .await;
    assert!(
        r_live_post.starts_with("HTTP/1.1 503 Service Unavailable"),
        "{r_live_post}"
    );
    assert_eq!(b_before + 1, backup_reqs.lock().len());

    proxy_task.abort();
    p_task.abort();
    p2_task.abort();
    p3_task.abort();
    b_task.abort();

    // 4. max_retry_window expiry & pre-header InvalidH2 / H2Error fallback unit checks.
    let unit_toml = r#"
[upstreams.primary]
addrs = ["127.0.0.1:5000"]
host = "up.internal"

[upstreams.backup]
addrs = ["127.0.0.1:5001"]

[locations.lo]
upstream = "primary"
fallback_upstream = "backup"
path = "/"
max_retries = 1
max_retry_window = "10ms"
retry_status_codes = "503"
fallback_on_status = true
proxy_set_headers = ["Host: forced.internal"]

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#;
    let srv = new_server_from(unit_toml, None);
    let mock_io = Builder::new()
        .read(b"GET /v1 HTTP/1.1\r\nHost: edge.test\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    srv.early_request_filter(&mut session, &mut ctx)
        .await
        .unwrap();
    let _ = srv.upstream_peer(&mut session, &mut ctx).await.unwrap();

    // Expired retry window blocks retry, status fallback, and error fallback.
    ctx.timing.created_at = std::time::Instant::now() - Duration::from_secs(2);
    let expired_eval = ctx
        .attempt_mut()
        .evaluate_status(&session, http::StatusCode::SERVICE_UNAVAILABLE);
    assert!(matches!(expired_eval, UpstreamStatusOutcome::Accept { .. }));
    ctx.upstream.status = None;
    let peer_h2 = HttpPeer::new("127.0.0.1:5000", false, String::new());
    let read_err = srv.error_while_proxy(
        &peer_h2,
        &mut session,
        pingora::Error::new_up(pingora::ErrorType::ReadError),
        &mut ctx,
        false,
    );
    assert_eq!(false, read_err.retry());
    assert_eq!(false, ctx.attempt().is_on_fallback());

    let no_fb_toml = unit_toml
        .replace("fallback_on_status = true", "fallback_on_status = false");
    let srv_no_fb = new_server_from(&no_fb_toml, None);

    // Within retry window: non-retryable pre-header InvalidH2 / H2Error trigger fallback
    // only when `client_reused == false` and location sets `fallback_on_status = true`.
    async fn run_h2_case(
        target_srv: &Server,
        err_type: pingora::ErrorType,
        retry_type: pingora::RetryType,
        reused: bool,
    ) -> (bool, bool) {
        let io = Builder::new()
            .read(b"GET /v1 HTTP/1.1\r\nHost: edge.test\r\n\r\n")
            .build();
        let mut s = Session::new_h1(Box::new(io));
        s.read_request().await.unwrap();
        let mut c = Ctx::default();
        target_srv
            .early_request_filter(&mut s, &mut c)
            .await
            .unwrap();
        let p = target_srv.upstream_peer(&mut s, &mut c).await.unwrap();
        let mut h2_err = pingora::Error::new_up(err_type);
        h2_err.retry = retry_type;
        let out =
            target_srv.error_while_proxy(&p, &mut s, h2_err, &mut c, reused);
        (out.retry(), c.attempt().is_on_fallback())
    }
    for err_type in [pingora::ErrorType::InvalidH2, pingora::ErrorType::H2Error]
    {
        assert_eq!(
            (true, true),
            run_h2_case(
                &srv,
                err_type.clone(),
                pingora::RetryType::Decided(false),
                false
            )
            .await
        );
        assert_eq!(
            (true, false),
            run_h2_case(
                &srv,
                err_type.clone(),
                pingora::RetryType::ReusedOnly,
                true
            )
            .await
        );
        assert_eq!(
            (false, false),
            run_h2_case(
                &srv_no_fb,
                err_type,
                pingora::RetryType::Decided(false),
                false
            )
            .await
        );
    }

    // 5. H2 upstream.host + location proxy_set_headers Host keeps URI authority in sync.
    let mut h2_req = RequestHeader::build("GET", b"/v1", None).unwrap();
    h2_req.set_version(http::Version::HTTP_2);
    h2_req.set_uri(http::Uri::from_static("https://edge.test/v1"));
    srv.upstream_request_filter(&mut session, &mut h2_req, &mut ctx)
        .await
        .unwrap();
    assert_eq!(
        Some("forced.internal"),
        h2_req.uri.authority().map(|a| a.as_str())
    );
    assert_eq!(
        Some("forced.internal"),
        h2_req
            .headers
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
    );
}

#[tokio::test]
async fn test_proxy_multi_plugin_ai_pipeline_accept_encoding_strip_and_failover()
 {
    use async_trait::async_trait;
    use bytes::Bytes;
    use pingora::apps::ServerApp;
    use pingora::protocols::GetSocketDigest;
    use pingora::protocols::l4::stream::Stream as L4Stream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct AcceptEncodingStripHook;
    impl pingap_core::UpstreamAttemptHook for AcceptEncodingStripHook {
        fn prepare_upstream_request(
            &mut self,
            _upstream_name: &str,
            upstream_request: &mut RequestHeader,
        ) -> pingora::Result<()> {
            upstream_request.remove_header(&http::header::ACCEPT_ENCODING);
            Ok(())
        }
    }
    struct ScopedCredHook;
    impl pingap_core::UpstreamAttemptHook for ScopedCredHook {
        fn prepare_upstream_request(
            &mut self,
            upstream_name: &str,
            upstream_request: &mut RequestHeader,
        ) -> pingora::Result<()> {
            let key = if upstream_name == "primary" {
                "Bearer k-primary"
            } else {
                "Bearer k-backup"
            };
            upstream_request.insert_header(http::header::AUTHORIZATION, key)
        }
    }
    struct RouterAttemptHook;
    impl pingap_core::UpstreamAttemptHook for RouterAttemptHook {
        fn prepare_upstream_request(
            &mut self,
            _upstream_name: &str,
            _upstream_request: &mut RequestHeader,
        ) -> pingora::Result<()> {
            Ok(())
        }
        fn prepare_upstream_body(
            &mut self,
            upstream_name: &str,
            current_body: Option<&[u8]>,
        ) -> Option<Bytes> {
            (upstream_name == "backup" && current_body.is_some())
                .then(|| Bytes::from_static(br#"{"model":"backup-m"}"#))
        }
    }

    struct GatewayMockPlugin {
        down_ae_seen: Arc<parking_lot::Mutex<Option<String>>>,
    }
    #[async_trait]
    impl Plugin for GatewayMockPlugin {
        fn config_key(&self) -> std::borrow::Cow<'_, str> {
            std::borrow::Cow::Borrowed("gateway_mock")
        }
        async fn handle_request(
            &self,
            _step: PluginStep,
            session: &mut Session,
            ctx: &mut Ctx,
        ) -> pingora::Result<RequestPluginResult> {
            *self.down_ae_seen.lock() = session
                .req_header()
                .headers
                .get(http::header::ACCEPT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            ctx.set_request_body_override(Bytes::from_static(
                br#"{"model":"primary-m"}"#,
            ));
            ctx.push_upstream_attempt_hook(Box::new(RouterAttemptHook));
            ctx.push_upstream_attempt_hook(Box::new(AcceptEncodingStripHook));
            ctx.push_upstream_attempt_hook(Box::new(ScopedCredHook));
            Ok(RequestPluginResult::Continue)
        }
    }
    struct OnePlugin(Arc<dyn Plugin>);
    impl PluginProvider for OnePlugin {
        fn get(&self, name: &str) -> Option<Arc<dyn Plugin>> {
            (name == "gw").then(|| self.0.clone())
        }
    }

    let spawn_cap = |fail_429: bool| {
        let cap = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let cap_c = cap.clone();
        async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let h = tokio::spawn(async move {
                while let Ok((mut s, _)) = l.accept().await {
                    let cap_c = cap_c.clone();
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let mut end = None;
                        let mut cl = 0usize;
                        loop {
                            let n = s.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                            if end.is_none()
                                && let Some(pos) = buf
                                    .windows(4)
                                    .position(|w| w == b"\r\n\r\n")
                            {
                                end = Some(pos + 4);
                                cl = String::from_utf8_lossy(&buf[..pos])
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        k.eq_ignore_ascii_case("content-length")
                                            .then(|| v.trim().parse().ok())
                                            .flatten()
                                    })
                                    .unwrap_or(0);
                            }
                            if let Some(e) = end
                                && buf.len() >= e + cl
                            {
                                break;
                            }
                        }
                        cap_c
                            .lock()
                            .push(String::from_utf8_lossy(&buf).into_owned());
                        let resp = if fail_429 {
                            "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow"
                        } else {
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        };
                        let _ = s.write_all(resp.as_bytes()).await;
                    });
                }
            });
            (addr.to_string(), cap, h)
        }
    };

    let (p_addr, p_cap, p_h) = spawn_cap(true).await;
    let (b_addr, b_cap, b_h) = spawn_cap(false).await;
    let toml = format!(
        r#"
[upstreams.primary]
addrs = ["{p_addr}"]

[upstreams.backup]
addrs = ["{b_addr}"]

[locations.lo]
upstream = "primary"
fallback_upstream = "backup"
path = "/"
max_retries = 0
retry_status_codes = "429"
retry_non_idempotent = true
fallback_on_status = true
plugins = ["gw"]

[servers.proxy]
addr = "127.0.0.1:0"
locations = ["lo"]
"#,
    );
    let down_ae = Arc::new(parking_lot::Mutex::new(None));
    let server = new_multi_server_with_plugin(
        &toml,
        Some(Arc::new(OnePlugin(Arc::new(GatewayMockPlugin {
            down_ae_seen: down_ae.clone(),
        })))),
    );
    let conf = Arc::new(configuration::ServerConf::default());
    let mut http_logic = http_proxy(&conf, server);
    http_logic.server_options = Some(HttpServerOptions::default());
    let app = Arc::new(http_logic);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let proxy_task = tokio::spawn(async move {
        while let Ok((accepted, _)) = listener.accept().await {
            let app = app.clone();
            let rx = rx.clone();
            tokio::spawn(async move {
                let mut stream = L4Stream::from(accepted);
                #[cfg(unix)]
                {
                    use std::os::unix::io::AsRawFd;
                    let fd = stream.as_raw_fd();
                    stream.set_socket_digest(
                        pingora::protocols::SocketDigest::from_raw_fd(fd),
                    );
                }
                let _ = app.process_new(Box::new(stream), &rx).await;
            });
        }
    });

    let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    client
        .write_all(
            b"POST /v1/chat HTTP/1.1\r\nHost: edge.test\r\nAccept-Encoding: gzip\r\nContent-Length: 4\r\nConnection: close\r\n\r\norig",
        )
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ = client.read_to_end(&mut out).await;
    let out_str = String::from_utf8_lossy(&out);
    assert!(out_str.starts_with("HTTP/1.1 200 OK"), "{out_str}");
    assert!(out_str.ends_with("ok"), "{out_str}");
    assert_eq!(Some("gzip".to_string()), *down_ae.lock());

    let p_req = &p_cap.lock()[0];
    assert_eq!(
        false,
        p_req.to_ascii_lowercase().contains("accept-encoding:")
    );
    assert!(p_req.contains("Bearer k-primary"), "{p_req}");
    assert!(p_req.ends_with(r#"{"model":"primary-m"}"#), "{p_req}");

    let b_req = &b_cap.lock()[0];
    assert_eq!(
        false,
        b_req.to_ascii_lowercase().contains("accept-encoding:")
    );
    assert!(b_req.contains("Bearer k-backup"), "{b_req}");
    assert!(b_req.ends_with(r#"{"model":"backup-m"}"#), "{b_req}");

    proxy_task.abort();
    p_h.abort();
    b_h.abort();
}
