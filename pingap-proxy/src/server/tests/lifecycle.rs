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

use super::super::error::{
    classify_proxy_error, client_error_message, error_response_header,
};
use super::super::plugins::send_plugin_response;
use super::super::routing::{
    KEEPALIVE_ZST_TYPE_IDS, KeepaliveReuse, KeepaliveReuseZst,
    has_routable_target,
};
use super::super::runtime::ServerRuntime;
use super::super::{Server, get_start_time};
use super::*;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use http::StatusCode;
use pingap_core::{
    Ctx, Plugin, PluginChainFlags, PluginProvider, PluginStep,
    RequestPluginResult, ResponseBodyPluginResult, ResponseCompression,
    ResponsePluginResult, UpstreamInfo, new_internal_error,
};
use pingora::http::ResponseHeader;
use pingora::modules::http::HttpModules;
use pingora::modules::http::grpc_web::GrpcWebBridge;
use pingora::protocols::http::error_resp;
use pingora::protocols::tls::{SslDigest, SslDigestExtension};
use pingora::protocols::{Digest, TimingDigest};
use pingora::proxy::{ProxyHttp, Session, http_proxy};
use pingora::server::configuration;
use pingora::upstreams::peer::HttpPeer;
use pretty_assertions::assert_eq;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};
use tokio_test::io::Builder;

#[test]
fn test_get_digest_detail() {
    use pingap_core::get_digest_detail;
    let digest = Digest {
        timing_digest: vec![Some(TimingDigest {
            established_ts: SystemTime::UNIX_EPOCH
                .checked_add(Duration::from_secs(10))
                .unwrap(),
            ..Default::default()
        })],
        ssl_digest: Some(Arc::new(SslDigest {
            cipher: "123".into(),
            version: "1.3".into(),
            organization: None,
            serial_number: None,
            cert_digest: vec![],
            extension: SslDigestExtension::default(),
        })),
        ..Default::default()
    };
    let result = get_digest_detail(&digest);
    assert_eq!(10000, result.tcp_established);
    assert_eq!("1.3", result.tls_version.unwrap_or_default());
}

#[tokio::test]
async fn test_keepalive_reuse_signal() {
    let server = new_server();
    let input_header =
        "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::new();

    // A fresh request knows nothing about reuse until pingora says so.
    assert_eq!(false, ctx.conn.reused);
    assert_eq!(1, ctx.conn.requests_on_connection);
    // Always hand a marker back, or the next request's hook never runs.
    let carried = server
        .persist_connection_context(&session, &ctx)
        .expect("a marker must be carried to the next request");
    server.on_connection_reuse(&mut session, &mut ctx, carried);
    assert_eq!(true, ctx.conn.reused);
    assert_eq!(2, ctx.conn.requests_on_connection);
}

#[test]
fn test_new_h2_options() {
    // Nothing configured: hand pingora `None` so its bounded defaults
    // apply exactly as shipped, rather than a copy we might drift from.
    let mut server = new_server();
    assert_eq!(true, server.new_h2_options().is_none());

    // Any single knob is enough to build an explicit options set.
    server.h2_max_concurrent_streams = Some(256);
    assert_eq!(true, server.new_h2_options().is_some());
    server.h2_max_concurrent_streams = None;
    server.h2_initial_connection_window_size = Some(4 * 1024 * 1024);
    assert_eq!(true, server.new_h2_options().is_some());

    // The idle timeout lives on HttpServerOptions, not on H2Options.
    server.h2_initial_connection_window_size = None;
    server.h2_idle_timeout = Some(Duration::from_secs(120));
    assert_eq!(true, server.new_h2_options().is_none());
}

#[test]
fn test_new_server() {
    let server = new_server();
    let services = server
        .run(Arc::new(configuration::ServerConf::default()))
        .unwrap();

    assert_eq!("Pingora HTTP Proxy Service", services.lb.name());
}

#[test]
fn test_downstream_modules_always_register_grpc_web() {
    let server = new_server();
    assert_eq!(false, server.runtime.load().enabled_grpc_web);
    let mut modules = HttpModules::new();
    server.init_downstream_modules(&mut modules);
    let ctx = modules.build_ctx();
    assert_eq!(true, ctx.get::<GrpcWebBridge>().is_some());
    assert_eq!(true, ctx.get::<ResponseCompression>().is_some());
}

#[tokio::test]
async fn test_early_request_filter() {
    let server = new_server();

    let headers = [""].join("\r\n");
    let input_header =
        format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let mut ctx = Ctx::default();
    server
        .early_request_filter(&mut session, &mut ctx)
        .await
        .unwrap();
    assert_eq!("lo", ctx.upstream.location.as_ref());
}

/// Regression for the pre-auth bypass reported in #215.
///
/// `get_context_plugins` used to return `None` when `session.is_upgrade_req()`,
/// leaving `ctx.plugins` empty for the whole request and turning every plugin
/// step into a no-op — authentication included. pingora treats any HTTP/1.1
/// request carrying an `Upgrade` header as an upgrade request without looking
/// at the value, so `Upgrade: x` on any path was enough to walk past
/// `basic_auth`, `key_auth`, `jwt`, `ip_restriction` and the rest and still be
/// proxied upstream.
#[tokio::test]
async fn test_upgrade_request_cannot_skip_plugins() {
    for headers in [
        // No upgrade at all, as the control.
        "",
        // What pingora accepts as an upgrade: an `Upgrade` header whose
        // value it never inspects.
        "Upgrade: x\r\n",
        // A well-formed websocket handshake.
        "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n",
    ] {
        let (server, request_calls, _) = new_server_counting();

        let input_header =
            format!("GET /vicanso/pingap HTTP/1.1\r\n{headers}\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();

        assert!(
            ctx.plugins.is_some(),
            "plugin chain was dropped for headers {headers:?}"
        );
        // CountingPlugin runs at request. EarlyRequest does not call it.
        assert_eq!(
            0,
            request_calls.load(Ordering::SeqCst),
            "a request-step plugin ran at early_request for headers {headers:?}"
        );

        // And they keep running at the Request step, not just EarlyRequest.
        let before = request_calls.load(Ordering::SeqCst);
        server
            .handle_request_plugin(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        assert!(
            request_calls.load(Ordering::SeqCst) > before,
            "Request step was skipped for headers {headers:?}"
        );
    }
}

/// The websocket breakage that motivated the original skip (#114) is a
/// response-body concern, so the guard belongs on the body hooks — and it
/// has to key off the completed handshake, not the request header, or a
/// client could switch the hooks off on demand.
#[tokio::test]
async fn test_response_body_plugins_wait_for_the_handshake() {
    let (server, _, body_calls) = new_server_counting();

    let input_header =
        "GET /vicanso/pingap HTTP/1.1\r\nUpgrade: websocket\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    // The client asked to upgrade, but no 101 came back, so this is still a
    // plain HTTP response and the body hooks must stay live. Only pingora
    // flips `was_upgraded`, and only on the 101, which is exactly why the
    // guard reads it instead of the request header.
    assert!(session.is_upgrade_req());
    assert!(!session.was_upgraded());

    let location = server.location_provider.get("lo").unwrap();
    let mut ctx = Ctx {
        plugins: location.plugins_for(server.plugin_provider.as_ref()),
        ..Default::default()
    };
    let mut body = Some(bytes::Bytes::from_static(b"hello"));
    server
        .handle_response_body_plugin(&mut session, &mut ctx, &mut body, true)
        .unwrap();
    server
        .handle_upstream_response_body_plugin(
            &mut session,
            &mut ctx,
            &mut body,
            true,
        )
        .unwrap();
    // The location names two plugins, and both body hooks run on each.
    assert_eq!(
        4,
        body_calls.load(Ordering::SeqCst),
        "body hooks must not bail out before the handshake completes"
    );
}

/// A body method with the flag left false is not called. The flag is
/// what the proxy trusts; overriding the method is not enough.
#[tokio::test]
async fn test_body_hook_without_the_flag_is_not_called() {
    struct Counts(AtomicUsize);
    impl Plugin for Counts {
        fn handle_response_body(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            _body: &mut Option<bytes::Bytes>,
            _end_of_stream: bool,
        ) -> pingora::Result<ResponseBodyPluginResult> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(ResponseBodyPluginResult::Unchanged)
        }

        fn handle_upstream_response_body(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            _body: &mut Option<bytes::Bytes>,
            _end_of_stream: bool,
        ) -> pingora::Result<ResponseBodyPluginResult> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(ResponseBodyPluginResult::Unchanged)
        }
    }
    let server = new_server();
    let mock_io = Builder::new()
        .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let counts = Arc::new(Counts(AtomicUsize::new(0)));
    let mut ctx = Ctx::default();
    let plugins: Vec<pingap_core::NamedPlugin> =
        vec![("counts".into(), counts.clone())];
    ctx.plugins = Some(Arc::from(plugins));
    let mut body = Some(bytes::Bytes::from_static(b"hello"));
    server
        .handle_response_body_plugin(&mut session, &mut ctx, &mut body, true)
        .unwrap();
    server
        .handle_upstream_response_body_plugin(
            &mut session,
            &mut ctx,
            &mut body,
            true,
        )
        .unwrap();
    assert_eq!(0, counts.0.load(Ordering::SeqCst));
}

/// A plugin is called at its own step and at none of the others.
#[tokio::test]
async fn test_request_plugin_runs_only_at_its_step() {
    struct At {
        step: PluginStep,
        calls: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl Plugin for At {
        fn step(&self) -> PluginStep {
            self.step
        }
        async fn handle_request(
            &self,
            _step: PluginStep,
            _session: &mut Session,
            _ctx: &mut Ctx,
        ) -> pingora::Result<RequestPluginResult> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(RequestPluginResult::Continue)
        }
    }
    let calls = Arc::new(AtomicUsize::new(0));
    let server = new_server_with(Some(Arc::new(CountingPluginProvider {
        plugin: Arc::new(At {
            step: PluginStep::ProxyUpstream,
            calls: calls.clone(),
        }),
    })));
    let input_header = "GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    server
        .early_request_filter(&mut session, &mut ctx)
        .await
        .unwrap();
    server
        .handle_request_plugin(PluginStep::Request, &mut session, &mut ctx)
        .await
        .unwrap();
    assert_eq!(0, calls.load(Ordering::SeqCst));
    server
        .handle_request_plugin(
            PluginStep::ProxyUpstream,
            &mut session,
            &mut ctx,
        )
        .await
        .unwrap();
    // The location names two plugins. Both are this one.
    assert_eq!(2, calls.load(Ordering::SeqCst));
}

/// Regression: a plugin that is not loaded - a misspelled name, a config
/// that failed to build - was left out, and the location served without
/// it. When that plugin is the authentication, that is an open door.
#[tokio::test]
async fn test_missing_plugin_fails_the_request() {
    struct EmptyProvider;
    impl PluginProvider for EmptyProvider {
        fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
            None
        }
    }
    let server = new_server_with(Some(Arc::new(EmptyProvider)));
    let mock_io = Builder::new()
        .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let err = server
        .early_request_filter(&mut session, &mut Ctx::default())
        .await
        .unwrap_err();
    assert_eq!(&pingora::ErrorType::HTTPStatus(500), err.etype());
    assert_eq!(
        true,
        err.to_string()
            .contains("plugin pingap:requestId is not available"),
        "{err}"
    );
}

/// Regression: the location was picked by the path as sent, so an
/// encoded or roundabout spelling of `/admin` missed the location for
/// `/admin` - and its plugins - on its way to an upstream that reads it
/// as `/admin`.
#[tokio::test]
async fn test_location_is_matched_by_the_normalized_path() {
    let toml = TEST_TOML.replace("path = \"/\"", "path = \"/admin\"");
    let server = new_server_from(&toml, None);
    let matched = async |path: &str| {
        let mock_io = Builder::new()
            .read(format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes())
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();
        // The request is forwarded as it came.
        assert_eq!(path, session.req_header().uri.path());
        ctx.upstream.location.as_ref() == "lo"
    };
    for path in [
        "/admin",
        "/admin/users",
        "/%61dmin/users",
        "/%61%64%6d%69%6e",
        "//admin/users",
        "/./admin",
        "/public/../admin/users",
        "/public/%2e%2e/admin",
        "/public/..%2fadmin",
    ] {
        assert_eq!(true, matched(path).await, "{path}");
    }
    for path in [
        "/",
        "/public",
        "/public/admin",
        "/admin/../public",
        "/%2561dmin",
    ] {
        assert_eq!(false, matched(path).await, "{path}");
    }
}

#[tokio::test]
async fn test_no_matching_location_is_404() {
    let server = new_server();
    let input_header = "GET /nowhere HTTP/1.1\r\nHost: nomatch.example\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    // No location matched during the early filter: the request must
    // fail as a routing miss, not as a server error.
    let mut ctx = Ctx::default();
    let err = server
        .request_filter(&mut session, &mut ctx)
        .await
        .expect_err("a request without a location cannot be served");
    assert_eq!(
        true,
        matches!(err.etype(), pingora::ErrorType::HTTPStatus(404)),
        "{err}"
    );
    assert_eq!(
        true,
        err.to_string()
            .contains("No matching location, host:nomatch.example"),
        "{err}"
    );
}

#[tokio::test]
async fn test_request_filter() {
    let server = new_server();

    let headers = [""].join("\r\n");
    let input_header =
        format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let location = server.location_provider.get("lo").unwrap();
    let mut ctx = Ctx {
        upstream: UpstreamInfo {
            location: "lo".to_string().into(),
            location_instance: Some(location.clone()),
            ..Default::default()
        },
        ..Default::default()
    };
    let done = server.request_filter(&mut session, &mut ctx).await.unwrap();
    assert_eq!(false, done);
}

/// What `request_filter` leaves in the context for the plugins that
/// write a response themselves: the plugin list, when one of them asks
/// to see the responses of the others (`decorate_plugin_response` works
/// from it), and the uri the client used, when the location rewrote it.
#[tokio::test]
async fn test_request_filter_leaves_what_plugins_need() {
    struct Asks(bool);
    impl Plugin for Asks {
        fn handles_plugin_response(&self) -> bool {
            self.0
        }
    }
    struct Provider(bool);
    impl PluginProvider for Provider {
        fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
            Some(Arc::new(Asks(self.0)))
        }
    }
    let run = async |toml: &str, asks: bool, path: &str| {
        let server = new_server_from(toml, Some(Arc::new(Provider(asks))));
        let input = format!("GET {path} HTTP/1.1\r\n\r\n");
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();
        server.request_filter(&mut session, &mut ctx).await.unwrap();
        let original = ctx
            .features
            .as_ref()
            .and_then(|features| features.original_uri.as_ref())
            .map(|uri| uri.to_string());
        (
            ctx.response_plugins.is_some(),
            original,
            session.req_header().uri.to_string(),
        )
    };

    // No rewrite: nothing kept. The list is there when asked for.
    assert_eq!(
        (true, None, "/vicanso/pingap?a=1".to_string()),
        run(TEST_TOML, true, "/vicanso/pingap?a=1").await
    );
    assert_eq!(
        (false, None, "/vicanso/pingap?a=1".to_string()),
        run(TEST_TOML, false, "/vicanso/pingap?a=1").await
    );

    let rewriting = TEST_TOML.replace(
        "weight = 1024",
        "weight = 1024\nrewrite = \"^/vicanso/(.*)$ /$1\"",
    );
    assert_eq!(
        (
            false,
            Some("/vicanso/pingap?a=1".to_string()),
            "/pingap?a=1".to_string()
        ),
        run(&rewriting, false, "/vicanso/pingap?a=1").await
    );
    // A rule that does not apply to this request leaves it alone.
    assert_eq!(
        (false, None, "/other?a=1".to_string()),
        run(&rewriting, false, "/other?a=1").await
    );
}

/// 103 Early Hints goes through the response hooks before the final
/// response does. The status, the timings and the plugins are about
/// the final one.
#[tokio::test]
async fn test_interim_response_is_not_the_response() {
    let server = new_server_from(
        &TEST_TOML
            .replace("threads = 1", "threads = 1\nenable_server_timing = true"),
        None,
    );
    let mock_io = Builder::new()
        .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    server.initialize_context(&mut session, &mut ctx);
    ctx.state.request_id = Some("id".to_string());
    ctx.timing.upstream_processing =
        Some(get_start_time(&ctx.timing.created_at));

    let mut hints = ResponseHeader::build_no_case(103, None).unwrap();
    hints
        .append_header("Link", "</style.css>; rel=preload")
        .unwrap();
    server
        .upstream_response_filter(&mut session, &mut hints, &mut ctx)
        .await
        .unwrap();
    server
        .response_filter(&mut session, &mut hints, &mut ctx)
        .await
        .unwrap();
    assert_eq!(None, ctx.state.status);
    assert_eq!(None, ctx.upstream.status);
    // still running, and nothing of pingap's on the interim header
    assert_eq!(true, ctx.timing.upstream_processing.unwrap() < 0);
    assert_eq!(1, hints.headers.len());

    let mut resp = ResponseHeader::build_no_case(200, None).unwrap();
    server
        .upstream_response_filter(&mut session, &mut resp, &mut ctx)
        .await
        .unwrap();
    server
        .response_filter(&mut session, &mut resp, &mut ctx)
        .await
        .unwrap();
    assert_eq!(Some(StatusCode::OK), ctx.state.status);
    assert_eq!(Some(StatusCode::OK), ctx.upstream.status);
    assert_eq!(true, ctx.timing.upstream_processing.unwrap() >= 0);
    assert_eq!(true, resp.headers.contains_key("server-timing"));
    assert_eq!(true, resp.headers.contains_key("x-request-id"));

    // 101 is the final response of an upgrade
    let mut ctx = Ctx::default();
    let mut switching = ResponseHeader::build_no_case(101, None).unwrap();
    server
        .upstream_response_filter(&mut session, &mut switching, &mut ctx)
        .await
        .unwrap();
    assert_eq!(Some(StatusCode::SWITCHING_PROTOCOLS), ctx.state.status);
}

/// Regression: after a 101 the bytes a client sends are its half of the
/// tunnel. They were counted as a request body, and a websocket was
/// cut off once it had sent `client_max_body_size` in total.
#[tokio::test]
async fn test_upgraded_connection_is_not_a_request_body() {
    let toml = TEST_TOML.replace(
        "weight = 1024",
        "weight = 1024\nclient_max_body_size = \"1kb\"",
    );
    let server = new_server_from(&toml, None);
    let location = server.location_provider.get("lo").unwrap();
    let chunk = || Some(Bytes::from(vec![b'a'; 800]));

    // A request body is limited, as before.
    let (mut session, _client) = new_duplex_session(
        "POST /upload HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
    )
    .await;
    let mut ctx = Ctx::default();
    ctx.upstream.location_instance = Some(location.clone());
    server
        .request_body_filter(&mut session, &mut chunk(), false, &mut ctx)
        .await
        .unwrap();
    let err = server
        .request_body_filter(&mut session, &mut chunk(), false, &mut ctx)
        .await
        .unwrap_err();
    assert_eq!(
        true,
        matches!(err.etype(), pingora::ErrorType::HTTPStatus(413)),
        "{err}"
    );

    // What follows a 101 is not.
    let (mut session, _client) = new_duplex_session(
        "GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    )
    .await;
    let mut switching = ResponseHeader::build(101, None).unwrap();
    switching.insert_header("Upgrade", "websocket").unwrap();
    switching.insert_header("Connection", "Upgrade").unwrap();
    session
        .write_response_header(Box::new(switching), false)
        .await
        .unwrap();
    assert_eq!(true, session.was_upgraded());
    let mut ctx = Ctx::default();
    ctx.upstream.location_instance = Some(location);
    for _ in 0..5 {
        server
            .request_body_filter(&mut session, &mut chunk(), false, &mut ctx)
            .await
            .unwrap();
    }
    // Still counted, for the access log and the metrics.
    assert_eq!(5 * 800, ctx.state.payload_size);
}

/// The plugins of a location are there for every error of it, those
/// that refuse a request before a plugin has run included: a `413`
/// or a `429` of the location is answered with the page of the
/// location (`error_page`) and the headers it sets on every
/// response. They used to be set after these checks, so both went out
/// as the page of the server, without the CORS headers.
#[tokio::test]
async fn test_location_limits_are_answered_with_its_plugins() {
    struct Pages;
    #[async_trait]
    impl Plugin for Pages {
        fn handles_plugin_response(&self) -> bool {
            true
        }
        async fn handle_response(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            upstream_response: &mut ResponseHeader,
        ) -> pingora::Result<pingap_core::ResponsePluginResult> {
            upstream_response.insert_header("x-location", "lo")?;
            Ok(pingap_core::ResponsePluginResult::Modified)
        }
        fn error_page(
            &self,
            _session: &Session,
            status: StatusCode,
            _message: &str,
        ) -> Option<(http::HeaderValue, Bytes)> {
            Some((
                http::HeaderValue::from_static("text/plain"),
                Bytes::from(format!("own page {}", status.as_u16())),
            ))
        }
    }
    struct Provider;
    impl PluginProvider for Provider {
        fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
            Some(Arc::new(Pages))
        }
    }
    let toml = TEST_TOML.replace(
        "weight = 1024",
        "weight = 1024\nclient_max_body_size = \"1kb\"\nmax_processing = 1",
    );
    let server = new_server_from(&toml, Some(Arc::new(Provider)));
    let refused = async |request: &str| {
        let (mut session, client) = new_duplex_session(request).await;
        let mut ctx = Ctx::default();
        let error = server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap_err();
        assert_eq!(true, ctx.plugins.is_some(), "{request}");
        assert_eq!(true, ctx.response_plugins.is_some(), "{request}");
        let result = server.fail_to_proxy(&mut session, &error, &mut ctx).await;
        server.logging(&mut session, None, &mut ctx).await;
        drop(session);
        (
            result.error_code,
            read_response(client).await.to_lowercase(),
        )
    };
    // Too large a body.
    let (code, response) = refused(
        "POST /vicanso/pingap HTTP/1.1\r\nContent-Length: 2048\r\n\r\n",
    )
    .await;
    assert_eq!(413, code);
    assert_eq!(true, response.contains("own page 413"), "{response}");
    assert_eq!(true, response.contains("x-location: lo"), "{response}");

    // One request in the location, which is all it takes: the next
    // is refused.
    let mock_io = Builder::new()
        .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
        .build();
    let mut first = Session::new_h1(Box::new(mock_io));
    first.read_request().await.unwrap();
    let mut first_ctx = Ctx::default();
    server
        .early_request_filter(&mut first, &mut first_ctx)
        .await
        .unwrap();
    let (code, response) =
        refused("GET /vicanso/pingap HTTP/1.1\r\n\r\n").await;
    assert_eq!(429, code);
    assert_eq!(true, response.contains("own page 429"), "{response}");
    assert_eq!(true, response.contains("x-location: lo"), "{response}");
}

#[tokio::test]
async fn test_fail_to_proxy_short_circuits_internal_subrequest() {
    let server = new_server();
    let (mut session, client) =
        new_duplex_session("GET /vicanso/pingap HTTP/1.1\r\n\r\n").await;
    let mut ctx = Ctx::default();
    ctx.state.internal_subrequest = true;
    let err = pingora::Error::new_up(pingora::ErrorType::ConnectRefused);

    let res = server.fail_to_proxy(&mut session, &err, &mut ctx).await;
    assert_eq!(502, res.error_code);
    assert_eq!(false, res.can_reuse_downstream);
    assert_eq!(None, ctx.state.status);
    assert_eq!(true, session.response_written().is_none());
    drop(session);
    assert_eq!("", read_response(client).await);
}

/// The message of a `4xx` is the one the error was raised with. An
/// error of a request that is being proxied is wrapped in one that
/// names the peer, and that context - the address of the upstream,
/// its SNI - was what the page showed.
#[tokio::test]
async fn test_client_error_message_is_not_the_peer() {
    let server = new_server();
    let peer = HttpPeer::new("10.1.2.3:8443", true, "in.test".to_string());
    let mock_io = Builder::new()
        .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let raised = new_internal_error(400, "the query can not be sent");
    assert_eq!(
        "the query can not be sent",
        client_error_message(&raised, 400)
    );
    let wrapped = server.error_while_proxy(
        &peer,
        &mut session,
        raised,
        &mut Ctx::default(),
        false,
    );
    assert_eq!(true, wrapped.to_string().contains("10.1.2.3:8443"));
    assert_eq!(
        "the query can not be sent",
        client_error_message(&wrapped, 400)
    );
    // An error of the upstream that is no status has no message for
    // the client, as before.
    let failed = server.error_while_proxy(
        &peer,
        &mut session,
        pingora::Error::new_up(pingora::ErrorType::ConnectRefused),
        &mut Ctx::default(),
        false,
    );
    assert_eq!("Bad Gateway", client_error_message(&failed, 502));
}

/// A plugin that fails on a body leaves the plugins of the location
/// where they are, for the error page that follows.
#[tokio::test]
async fn test_plugins_survive_a_failing_body_plugin() {
    struct Fails;
    impl Plugin for Fails {
        fn handles_upstream_response_body(&self) -> bool {
            true
        }
        fn handles_response_body(&self) -> bool {
            true
        }
        fn handle_upstream_response_body(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            _body: &mut Option<Bytes>,
            _end_of_stream: bool,
        ) -> pingora::Result<pingap_core::ResponseBodyPluginResult> {
            Err(new_internal_error(500, "upstream body"))
        }
        fn handle_response_body(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            _body: &mut Option<Bytes>,
            _end_of_stream: bool,
        ) -> pingora::Result<pingap_core::ResponseBodyPluginResult> {
            Err(new_internal_error(500, "body"))
        }
    }
    let server = new_server();
    let mock_io = Builder::new()
        .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    let plugins: Vec<pingap_core::NamedPlugin> =
        vec![("fails".into(), Arc::new(Fails))];
    ctx.plugins = Some(Arc::from(plugins));
    let mut body = Some(Bytes::from_static(b"abc"));
    assert_eq!(
        true,
        server
            .upstream_response_body_filter(
                &mut session,
                &mut body,
                false,
                &mut ctx
            )
            .is_err()
    );
    assert_eq!(true, ctx.plugins.is_some());
    assert_eq!(
        true,
        server
            .response_body_filter(&mut session, &mut body, false, &mut ctx)
            .is_err()
    );
    assert_eq!(true, ctx.plugins.is_some());
}

/// What a `bandwidth_limit` plugin left in the context is kept by the
/// proxy for the bodies it passes on.
#[tokio::test]
async fn test_body_pace_of_the_proxy() {
    let server = new_server();
    let (mut session, _client) =
        new_duplex_session("GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
            .await;
    let chunk = |session: &mut Session, ctx: &mut Ctx, len: usize| {
        let mut body = Some(Bytes::from(vec![0u8; len]));
        server
            .response_body_filter(session, &mut body, false, ctx)
            .unwrap()
            .map(|delay| delay.as_millis())
    };
    let paced = || {
        let mut ctx = Ctx::default();
        ctx.features.get_or_insert_default().body_pace =
            Some(pingap_core::BodyPace::new(1000, 0));
        ctx
    };

    // No limit: nothing is held back.
    assert_eq!(None, chunk(&mut session, &mut Ctx::default(), 4000));

    // A thousand bytes a second. Nothing waits while no part of the
    // body is out: what pingora has read by then is filtered before
    // any of it is written, the header stays in the write buffer
    // until a part of the body follows, and a wait here held the
    // status back too.
    let mut ctx = paced();
    assert_eq!(None, chunk(&mut session, &mut ctx, 1000));
    let header = ResponseHeader::build(200, None).unwrap();
    session
        .as_mut()
        .write_response_header(Box::new(header))
        .await
        .unwrap();
    assert_eq!(None, chunk(&mut session, &mut ctx, 1000));
    session
        .as_mut()
        .write_response_body(Bytes::from_static(b"body"), false)
        .await
        .unwrap();
    // It is counted all the same, and what follows waits for it.
    // (The exact time is `test_body_pace`'s to check, on a clock of
    // its own: here a stall of the test runner is not to matter.)
    let delay = chunk(&mut session, &mut ctx, 500).unwrap();
    assert_eq!(true, (1000..=2000).contains(&delay), "{delay}");

    // Afterwards the first chunk still goes at once: the wait is
    // for what went before.
    let mut ctx = paced();
    assert_eq!(None, chunk(&mut session, &mut ctx, 3000));
    let delay = chunk(&mut session, &mut ctx, 3000).unwrap();
    assert_eq!(true, (2000..=3000).contains(&delay), "{delay}");
    // The end of a body that carries nothing asks for nothing.
    let mut body = None;
    assert_eq!(
        None,
        server
            .response_body_filter(&mut session, &mut body, true, &mut ctx)
            .unwrap()
    );
    // Nor is the proxy's own fetch of a cached response held back:
    // nobody is waiting for those bytes, and the entry is locked for
    // as long as it takes. The same chunk is late for a client.
    assert_eq!(true, chunk(&mut session, &mut ctx, 2000).is_some());
    session.subrequest_ctx =
        Some(Box::new(pingora::proxy::subrequest::Ctx::builder().build()));
    assert_eq!(None, chunk(&mut session, &mut ctx, 2000));
}

/// The plugins are told once that the body ends.
#[tokio::test]
async fn test_body_end_is_said_once() {
    #[derive(Default)]
    struct Ends(AtomicUsize);
    impl Plugin for Ends {
        fn handles_response_body(&self) -> bool {
            true
        }
        fn handle_response_body(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            _body: &mut Option<Bytes>,
            end_of_stream: bool,
        ) -> pingora::Result<pingap_core::ResponseBodyPluginResult> {
            if end_of_stream {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
            Ok(pingap_core::ResponseBodyPluginResult::Unchanged)
        }
    }
    let server = new_server();
    let mock_io = Builder::new()
        .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let ends = Arc::new(Ends::default());
    let mut ctx = Ctx::default();
    let plugins: Vec<pingap_core::NamedPlugin> =
        vec![("ends".into(), ends.clone())];
    ctx.plugins = Some(Arc::from(plugins));
    for (end, expected) in [(false, 0), (true, 1), (true, 1), (false, 1)] {
        let mut body = Some(Bytes::from_static(b"abc"));
        server
            .response_body_filter(&mut session, &mut body, end, &mut ctx)
            .unwrap();
        assert_eq!(expected, ends.0.load(Ordering::Relaxed), "{end}");
    }
}

/// Regression: a target without a slash in front was routed and
/// cached as `/` and sent to the upstream as it came.
#[tokio::test]
async fn test_target_that_is_no_path_is_refused() {
    let server = new_server();
    let filter = async |target: &str| {
        let input = format!("GET {target} HTTP/1.1\r\nHost: a\r\n\r\n");
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let routable = has_routable_target(session.req_header());
        let mut ctx = Ctx::default();
        let result = server.early_request_filter(&mut session, &mut ctx).await;
        (routable, result.map_err(|e| format!("{:?}", e.etype())))
    };
    for target in ["secret/report", "nf", "robots.txt?a=1", "a:b"] {
        let (routable, result) = filter(target).await;
        assert_eq!(false, routable, "{target}");
        assert_eq!(Err("HTTPStatus(400)".to_string()), result, "{target}");
    }
    for target in [
        "/",
        "/vicanso/pingap?size=1",
        "?size=1",
        "*",
        "http://a/vicanso/pingap?size=1",
    ] {
        let (routable, result) = filter(target).await;
        assert_eq!(true, routable, "{target}");
        assert_eq!(Ok(()), result, "{target}");
    }
}

/// The cookies of a request are one field by the time anything reads
/// them, see `merge_cookie_headers`.
#[tokio::test]
async fn test_early_request_filter_merges_cookies() {
    let server = new_server();
    let mock_io = Builder::new()
        .read(b"GET / HTTP/1.1\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    server
        .early_request_filter(&mut session, &mut Ctx::default())
        .await
        .unwrap();
    assert_eq!(
        Some("2"),
        pingap_core::get_cookie_value(session.req_header(), "b")
    );
    assert_eq!(
        1,
        session
            .req_header()
            .headers
            .get_all("cookie")
            .iter()
            .count()
    );
}

/// A location's processing count is decremented in `logging` for every
/// request that recorded the instance, so the instance must only be
/// recorded once the request has been counted: a 413 used to leave the
/// count one too low each time, and a 429 has to be undone the same
/// way as any completed request.
#[tokio::test]
async fn test_rejected_requests_keep_location_counters_straight() {
    let toml = TEST_TOML.replace(
        "weight = 1024",
        "weight = 1024\nclient_max_body_size = \"1kb\"\nmax_processing = 1",
    );
    let server = new_server_from(&toml, None);
    let location = server.location_provider.get("lo").unwrap();
    async fn run(
        server: &Server,
        request: &str,
    ) -> (Session, Ctx, pingora::Result<()>) {
        let mock_io = Builder::new().read(request.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        let result = server.early_request_filter(&mut session, &mut ctx).await;
        (session, ctx, result)
    }

    // Too large a body: rejected before the location counts it, so
    // there is nothing for `logging` to undo.
    let (mut session, mut ctx, result) = run(
        &server,
        "POST /vicanso/pingap HTTP/1.1\r\nContent-Length: 2048\r\n\r\n",
    )
    .await;
    let err = result.unwrap_err();
    assert_eq!(
        true,
        matches!(err.etype(), pingora::ErrorType::HTTPStatus(413)),
        "{err}"
    );
    assert_eq!("lo", ctx.upstream.location.as_ref());
    assert_eq!(true, ctx.upstream.location_instance.is_none());
    assert_eq!(0, location.stats().processing);
    server.logging(&mut session, None, &mut ctx).await;
    assert_eq!(0, location.stats().processing);

    // Over `max_processing`: counted, rejected, undone once logged.
    let (mut first_session, mut first_ctx, result) =
        run(&server, "GET /vicanso/pingap HTTP/1.1\r\n\r\n").await;
    result.unwrap();
    assert_eq!(1, location.stats().processing);
    let (mut session, mut ctx, result) =
        run(&server, "GET /vicanso/pingap HTTP/1.1\r\n\r\n").await;
    let err = result.unwrap_err();
    assert_eq!(
        true,
        matches!(err.etype(), pingora::ErrorType::HTTPStatus(429)),
        "{err}"
    );
    assert_eq!(true, ctx.upstream.location_instance.is_some());
    assert_eq!(2, location.stats().processing);
    server.logging(&mut session, None, &mut ctx).await;
    assert_eq!(1, location.stats().processing);
    server
        .logging(&mut first_session, None, &mut first_ctx)
        .await;
    assert_eq!(0, location.stats().processing);
}

/// pingora only lets a request stop at `request_filter`, so a response
/// sent by an EarlyRequest plugin has to be recognised there: the
/// request is reported as handled, and no later step runs on top of
/// the answer.
#[tokio::test]
async fn test_early_plugin_response_is_final() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server = new_server_with(Some(Arc::new(CountingPluginProvider {
        plugin: Arc::new(EarlyResponder {
            calls: calls.clone(),
        }),
    })));
    let (mut session, client) =
        new_duplex_session("GET /vicanso/pingap HTTP/1.1\r\n\r\n").await;
    let mut ctx = Ctx::default();
    server
        .early_request_filter(&mut session, &mut ctx)
        .await
        .unwrap();
    assert_eq!(true, session.response_written().is_some());
    assert_eq!(
        true,
        server.request_filter(&mut session, &mut ctx).await.unwrap()
    );
    assert_eq!(1, calls.load(Ordering::SeqCst));
    assert_eq!(Some(StatusCode::OK), ctx.state.status);
    drop(session);
    let response = read_response(client).await;
    assert_eq!(
        true,
        response.starts_with("HTTP/1.1 200 OK\r\n"),
        "{response}"
    );
    assert_eq!(true, response.ends_with("early"), "{response}");
}

/// Regression: a response that a plugin answers with goes out from the
/// request step, and had none of the headers the response step adds: a
/// cross-origin 401 without the CORS headers never reaches the page.
/// The plugins that ask for it set their headers on it, the one that
/// answered and the ones that did not ask do not.
#[tokio::test]
async fn test_plugin_response_gets_the_headers_asked_for() {
    struct Adder {
        header: &'static str,
        asks: bool,
    }
    #[async_trait::async_trait]
    impl Plugin for Adder {
        async fn handle_response(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            resp: &mut ResponseHeader,
        ) -> pingora::Result<ResponsePluginResult> {
            resp.insert_header(self.header, "1")?;
            Ok(ResponsePluginResult::Modified)
        }
        fn handles_plugin_response(&self) -> bool {
            self.asks
        }
    }
    let adder =
        |header, asks| -> Arc<dyn Plugin> { Arc::new(Adder { header, asks }) };
    let plugins: Vec<pingap_core::NamedPlugin> = vec![
        ("cors".into(), adder("X-Cors", true)),
        ("auth".into(), adder("X-Auth", true)),
        ("other".into(), adder("X-Other", false)),
    ];
    let send = async |plugins: &[pingap_core::NamedPlugin],
                      responder: usize| {
        let (mut session, client) =
            new_duplex_session("GET / HTTP/1.1\r\n\r\n").await;
        let mut resp = pingap_core::HttpResponse::text("denied");
        resp.status = StatusCode::UNAUTHORIZED;
        send_plugin_response(
            &mut session,
            &mut Ctx::default(),
            plugins,
            responder,
            resp,
        )
        .await
        .unwrap();
        drop(session);
        read_response(client).await.to_lowercase()
    };

    // `auth`, the second plugin, is the one that answers.
    let response = send(&plugins, 1).await;
    assert_eq!(true, response.starts_with("http/1.1 401 "), "{response}");
    assert_eq!(true, response.contains("x-cors: 1"), "{response}");
    assert_eq!(false, response.contains("x-auth"), "{response}");
    assert_eq!(false, response.contains("x-other"), "{response}");
    assert_eq!(true, response.contains("content-length: 6"), "{response}");
    assert_eq!(true, response.ends_with("denied"), "{response}");

    // Nobody asks: sent as it is.
    let response = send(&plugins[1..], 0).await;
    assert_eq!(true, response.starts_with("http/1.1 401 "), "{response}");
    assert_eq!(false, response.contains("x-"), "{response}");
}

#[test]
fn test_classify_proxy_error() {
    use pingora::ErrorType::*;
    let down = pingora::Error::new_down;
    let up = pingora::Error::new_up;
    assert_eq!(
        (404, false),
        classify_proxy_error(&new_internal_error(404, "no route"))
    );
    assert_eq!((502, false), classify_proxy_error(&up(ConnectRefused)));
    // An upstream that went away mid-transfer is still ours to report.
    assert_eq!((502, false), classify_proxy_error(&up(ReadError)));
    // Regression: one that did not answer in time was a 502 as well,
    // the same as one that is down.
    for timeout in [
        ConnectTimedout,
        ReadTimedout,
        WriteTimedout,
        TLSHandshakeTimedout,
        pingora::protocols::http::v2::client::PING_TIMEDOUT,
    ] {
        assert_eq!((504, false), classify_proxy_error(&up(timeout)));
    }
    assert_eq!((499, true), classify_proxy_error(&down(ConnectionClosed)));
    assert_eq!((499, true), classify_proxy_error(&down(ReadError)));
    assert_eq!((499, true), classify_proxy_error(&down(WriteError)));
    assert_eq!((499, true), classify_proxy_error(&down(WriteTimedout)));
    assert_eq!((499, true), classify_proxy_error(&down(H2Error)));
    assert_eq!((408, false), classify_proxy_error(&down(ReadTimedout)));
    assert_eq!((400, false), classify_proxy_error(&down(InvalidHTTPHeader)));
    assert_eq!((500, false), classify_proxy_error(&down(UnknownError)));
    assert_eq!(
        (500, false),
        classify_proxy_error(&pingora::Error::new_in(InternalError))
    );
}

#[test]
fn test_error_response_header() {
    // Prebuilt or generated, the header is the same one.
    for code in [404, 418] {
        let prebuilt = error_response_header(code);
        let generated = error_resp::gen_error_response(code);
        assert_eq!(generated.status, prebuilt.status);
        assert_eq!(generated.headers, prebuilt.headers);
    }
}

/// The connection is dead or stuck: nothing is written (the mock has no
/// write expectation and panics on one), and the access log gets a 499.
#[tokio::test]
async fn test_dead_client_gets_no_error_page() {
    use pingora::ErrorType::*;
    let server = new_server();
    for error_type in [ConnectionClosed, ReadError, WriteError, WriteTimedout] {
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        let result = server
            .fail_to_proxy(
                &mut session,
                &pingora::Error::new_down(error_type),
                &mut ctx,
            )
            .await;
        assert_eq!(499, result.error_code);
        assert_eq!(false, result.can_reuse_downstream);
        assert_eq!(Some(StatusCode::from_u16(499).unwrap()), ctx.state.status);
        assert_eq!(true, session.response_written().is_none());
    }
}

/// A downstream read timeout is the client's slowness: 408, with the
/// page from the template.
/// The page says what a 4xx was about and nothing about the inside:
/// an upstream failure or a 5xx only names the status.
#[test]
fn test_client_error_message() {
    let not_found = new_internal_error(404, "No matching location, host:a");
    assert_eq!(
        "No matching location, host:a",
        client_error_message(&not_found, 404)
    );
    let too_many = new_internal_error(429, "Too many requests");
    assert_eq!("Too many requests", client_error_message(&too_many, 429));

    // A 5xx of pingap's own: its message may quote a path or a name.
    let unavailable = new_internal_error(503, "No available upstream for api");
    assert_eq!(
        "Service Unavailable",
        client_error_message(&unavailable, 503)
    );
    // An upstream failure carries the peer's address.
    let connect = pingora::Error::explain(
        pingora::ErrorType::ConnectTimedout,
        "timeout 300ms connecting to server addr: 10.9.8.7:65001",
    )
    .into_up();
    assert_eq!(
        true,
        connect.to_string().contains("10.9.8.7"),
        "the error itself keeps the detail for the log"
    );
    assert_eq!("Bad Gateway", client_error_message(&connect, 502));
    // A client error pingora found has no message for the client.
    let timeout = pingora::Error::new_down(pingora::ErrorType::ReadTimedout);
    assert_eq!("Request Timeout", client_error_message(&timeout, 408));
}

/// What the client put in its request comes back escaped, and an
/// upstream failure does not show where the upstream is.
#[tokio::test]
async fn test_error_page_content() {
    let server = new_server();
    let page = async |e: Box<pingora::Error>| {
        let (mut session, client) = new_duplex_session(
            "GET /vicanso/pingap HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
        .await;
        let mut ctx = Ctx::default();
        server.fail_to_proxy(&mut session, &e, &mut ctx).await;
        drop(session);
        read_response(client).await
    };

    let response = page(new_internal_error(
        404,
        "No matching location, host:<img src=x onerror=alert(1)> path:/a\"b",
    ))
    .await;
    assert_eq!(
        true,
        response.contains(
            "No matching location, host:&lt;img src=x onerror=alert(1)&gt; path:/a&quot;b"
        ),
        "{response}"
    );
    assert_eq!(false, response.contains("<img"), "{response}");

    let response = page(
        pingora::Error::explain(
            pingora::ErrorType::ConnectTimedout,
            "timeout 300ms connecting to server addr: 10.9.8.7:65001",
        )
        .into_up(),
    )
    .await;
    assert_eq!(
        true,
        response.starts_with("HTTP/1.1 504 Gateway Timeout\r\n"),
        "{response}"
    );
    assert_eq!(
        true,
        response.contains("X-Pingap-EType: ConnectTimedout\r\n"),
        "{response}"
    );
    assert_eq!(true, response.contains(">Gateway Timeout<"), "{response}");
    assert_eq!(false, response.contains("10.9.8.7"), "{response}");
}

#[tokio::test]
async fn test_read_timeout_gets_408_page() {
    let server = new_server();
    let (mut session, client) = new_duplex_session(
        "GET /vicanso/pingap HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .await;
    let mut ctx = Ctx::default();
    let result = server
        .fail_to_proxy(
            &mut session,
            &pingora::Error::new_down(pingora::ErrorType::ReadTimedout),
            &mut ctx,
        )
        .await;
    assert_eq!(408, result.error_code);
    assert_eq!(Some(StatusCode::REQUEST_TIMEOUT), ctx.state.status);
    drop(session);
    let response = read_response(client).await;
    assert_eq!(
        true,
        response.starts_with("HTTP/1.1 408 Request Timeout\r\n"),
        "{response}"
    );
    assert_eq!(
        true,
        response.contains("X-Pingap-EType: ReadTimedout\r\n"),
        "{response}"
    );
    assert_eq!(
        true,
        response.contains("Content-Type: text/html; charset=utf-8\r\n"),
        "{response}"
    );
}

/// Regression: every error page closed the connection it was sent
/// over, so a client that was refused made a new one, handshake and
/// all, for each request. It is kept when the request is all read and
/// the failure is not one of reading it.
#[tokio::test]
async fn test_error_page_keeps_the_connection() {
    let server = new_server();
    let fail = async |request: &str,
                      error: Box<pingora::Error>,
                      proxying: bool| {
        let (mut session, client) = new_duplex_session(request).await;
        // As the proxy does for a request that asks to be kept alive.
        session.set_keepalive(Some(60));
        let mut ctx = Ctx::default();
        ctx.state.proxying = proxying;
        let result = server.fail_to_proxy(&mut session, &error, &mut ctx).await;
        drop(session);
        (result, read_response(client).await.to_lowercase())
    };
    let no_location =
        || pingap_core::new_internal_error(404, "No matching location");
    let get = "GET /x HTTP/1.1\r\nHost: a.test\r\n\r\n";

    let (result, response) = fail(get, no_location(), false).await;
    assert_eq!(404, result.error_code);
    assert_eq!(true, result.can_reuse_downstream);
    assert_eq!(false, response.contains("connection: close"), "{response}");

    // On its way to an upstream: pingora closes the connection after
    // such a failure whatever is answered, so the page says so.
    for error in [
        pingora::Error::new_up(pingora::ErrorType::ConnectRefused),
        pingap_core::new_internal_error(503, "No available upstream"),
    ] {
        let (result, response) = fail(get, error, true).await;
        assert_eq!(false, result.can_reuse_downstream);
        assert_eq!(true, response.contains("connection: close"), "{response}");
    }

    // A body that was not read is not read for the sake of an error.
    let (result, response) = fail(
        "POST /x HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\n\r\nhello",
        no_location(),
        false,
    )
    .await;
    assert_eq!(false, result.can_reuse_downstream);
    assert_eq!(true, response.contains("connection: close"), "{response}");

    // What went wrong was the reading itself.
    let (result, response) = fail(
        get,
        pingora::Error::new_down(pingora::ErrorType::InvalidHTTPHeader),
        false,
    )
    .await;
    assert_eq!(400, result.error_code);
    assert_eq!(false, result.can_reuse_downstream);
    assert_eq!(true, response.contains("connection: close"), "{response}");
}

/// The error page of a request that had a location carries what the
/// plugins of that location set on the responses of other plugins.
/// Without them a `502` had no CORS headers, so the page never saw
/// the status, and none of the security headers of the site.
#[tokio::test]
async fn test_error_page_carries_the_headers_of_the_location() {
    struct Marks {
        asks: bool,
    }
    #[async_trait]
    impl pingap_core::Plugin for Marks {
        fn handles_plugin_response(&self) -> bool {
            self.asks
        }
        async fn handle_response(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            upstream_response: &mut ResponseHeader,
        ) -> pingora::Result<pingap_core::ResponsePluginResult> {
            let name = if self.asks { "x-asked" } else { "x-not-asked" };
            upstream_response.insert_header(name, "1")?;
            Ok(pingap_core::ResponsePluginResult::Modified)
        }
    }
    let server = new_server();
    let page = async |plugins: Option<Vec<pingap_core::NamedPlugin>>| {
        let (mut session, client) =
            new_duplex_session("GET /x HTTP/1.1\r\nHost: a.test\r\n\r\n").await;
        let mut ctx = Ctx::default();
        ctx.state.proxying = true;
        ctx.response_plugins = plugins.map(Arc::from);
        let error = pingora::Error::new_up(pingora::ErrorType::ConnectRefused);
        let result = server.fail_to_proxy(&mut session, &error, &mut ctx).await;
        drop(session);
        (
            result.error_code,
            read_response(client).await.to_lowercase(),
        )
    };
    let plugins: Vec<pingap_core::NamedPlugin> = vec![
        ("asks".into(), Arc::new(Marks { asks: true })),
        ("other".into(), Arc::new(Marks { asks: false })),
    ];
    let (code, response) = page(Some(plugins)).await;
    assert_eq!(502, code);
    assert_eq!(true, response.contains("x-asked: 1"), "{response}");
    assert_eq!(false, response.contains("x-not-asked"), "{response}");
    // The page is still the page.
    assert_eq!(true, response.contains("x-pingap-etype:"), "{response}");
    // No location, no plugins: as before.
    let (code, response) = page(None).await;
    assert_eq!(502, code);
    assert_eq!(false, response.contains("x-asked"), "{response}");
}

/// Once a final header is out the rest of the response is not ours to
/// replace: the status stays what the client saw, and no page is
/// appended to the body.
#[tokio::test]
async fn test_no_error_page_after_response_started() {
    let server = new_server();
    let (mut session, client) =
        new_duplex_session("GET /vicanso/pingap HTTP/1.1\r\n\r\n").await;
    let mut ctx = Ctx::default();
    let mut header = ResponseHeader::build(200, None).unwrap();
    header.insert_header("Content-Length", "100").unwrap();
    session
        .as_mut()
        .write_response_header(Box::new(header))
        .await
        .unwrap();
    ctx.state.status = Some(StatusCode::OK);
    let result = server
        .fail_to_proxy(
            &mut session,
            &pingora::Error::new_up(pingora::ErrorType::ReadError),
            &mut ctx,
        )
        .await;
    assert_eq!(502, result.error_code);
    assert_eq!(Some(StatusCode::OK), ctx.state.status);
    drop(session);
    let response = read_response(client).await;
    assert_eq!(
        true,
        response.starts_with("HTTP/1.1 200 OK\r\n"),
        "{response}"
    );
    assert_eq!(false, response.contains("ReadError"), "{response}");
}

#[tokio::test]
async fn test_keepalive_request_limit_closes_after_n_requests() {
    use pingora::apps::ServerApp;
    use pingora::protocols::GetSocketDigest;
    use pingora::protocols::l4::stream::Stream as L4Stream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct PongPlugin;
    #[async_trait]
    impl Plugin for PongPlugin {
        async fn handle_request(
            &self,
            step: PluginStep,
            _session: &mut Session,
            _ctx: &mut Ctx,
        ) -> pingora::Result<RequestPluginResult> {
            if step != PluginStep::Request {
                return Ok(RequestPluginResult::Skipped);
            }
            Ok(RequestPluginResult::Respond(
                pingap_core::HttpResponse::text("pong"),
            ))
        }
    }
    struct PongProvider;
    impl PluginProvider for PongProvider {
        fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
            Some(Arc::new(PongPlugin))
        }
    }

    async fn read_one_response(stream: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        loop {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) =
                buf.windows(4).position(|window| window == b"\r\n\r\n")
            {
                let head_end = pos + 4;
                if buf.len() >= head_end + 4 {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    async fn spawn_with_limit(
        limit: Option<u32>,
    ) -> (
        tokio::net::TcpStream,
        Arc<ArcSwap<ServerRuntime>>,
        tokio::task::JoinHandle<()>,
    ) {
        let server = new_server_with(Some(Arc::new(PongProvider)));
        server.update_runtime_for_test(|rt| {
            rt.keepalive_request_limit = limit;
        });
        let runtime = server.runtime.clone();
        let options = server.http_server_options(false);
        let conf = Arc::new(configuration::ServerConf::default());
        let mut http_logic = http_proxy(&conf, server);
        http_logic.server_options = Some(options);
        let app = Arc::new(http_logic);

        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(async move {
            let mut stream = L4Stream::from(accepted);
            #[cfg(unix)]
            {
                use std::os::unix::io::AsRawFd;
                let fd = stream.as_raw_fd();
                stream.set_socket_digest(
                    pingora::protocols::SocketDigest::from_raw_fd(fd),
                );
            }
            let (_tx, rx) = tokio::sync::watch::channel(false);
            let _ = app.process_new(Box::new(stream), &rx).await;
        });
        (client, runtime, task)
    }

    let req = b"GET /vicanso/pingap HTTP/1.1\r\nHost: test\r\n\r\n";

    // Limit of 0 clamps safely (saturating_sub(1) -> 0 reuses) and closes after the 1st request.
    let zero_server = new_server_with(Some(Arc::new(PongProvider)));
    zero_server.update_runtime_for_test(|rt| {
        rt.keepalive_request_limit = Some(0);
    });
    assert_eq!(
        Some(0),
        zero_server
            .http_server_options(false)
            .keepalive_request_limit
    );
    let (mut client, _rt, task) = spawn_with_limit(Some(0)).await;
    client.write_all(req).await.unwrap();
    let resp0 = read_one_response(&mut client).await.to_lowercase();
    assert_eq!(true, resp0.starts_with("http/1.1 200 ok"));
    assert_eq!(true, resp0.contains("connection: close"), "{resp0}");
    let mut eof = [0u8; 8];
    assert_eq!(0, client.read(&mut eof).await.unwrap());
    task.await.unwrap();

    // Limit of 1 closes after the very first response.
    let (mut client, _rt, task) = spawn_with_limit(Some(1)).await;
    client.write_all(req).await.unwrap();
    let resp1 = read_one_response(&mut client).await.to_lowercase();
    assert_eq!(true, resp1.starts_with("http/1.1 200 ok"));
    assert_eq!(true, resp1.contains("connection: close"), "{resp1}");
    assert_eq!(0, client.read(&mut eof).await.unwrap());
    task.await.unwrap();

    // Limit of 2 keeps alive after the 1st request and closes after the 2nd.
    let (mut client, _rt, task) = spawn_with_limit(Some(2)).await;
    client.write_all(req).await.unwrap();
    let resp1 = read_one_response(&mut client).await.to_lowercase();
    assert_eq!(true, resp1.starts_with("http/1.1 200 ok"));
    assert_eq!(false, resp1.contains("connection: close"), "{resp1}");

    client.write_all(req).await.unwrap();
    let resp2 = read_one_response(&mut client).await.to_lowercase();
    assert_eq!(true, resp2.starts_with("http/1.1 200 ok"));
    assert_eq!(true, resp2.contains("connection: close"), "{resp2}");
    assert_eq!(0, client.read(&mut eof).await.unwrap());
    task.await.unwrap();

    // Unset limit keeps alive across multiple requests.
    let (mut client, _rt, task) = spawn_with_limit(None).await;
    for _ in 0..2 {
        client.write_all(req).await.unwrap();
        let resp = read_one_response(&mut client).await.to_lowercase();
        assert_eq!(true, resp.starts_with("http/1.1 200 ok"));
        assert_eq!(false, resp.contains("connection: close"), "{resp}");
    }
    drop(client);
    task.await.unwrap();

    let update_limit = |runtime: &ArcSwap<ServerRuntime>,
                        limit: Option<u32>| {
        let current = runtime.load();
        runtime.store(Arc::new(ServerRuntime {
            log_parser: current.log_parser.clone(),
            log_filter: None,
            access_log_to_application: current.access_log_to_application,
            error_template: current.error_template.clone(),
            strict_sni: current.strict_sni,
            enable_server_timing: current.enable_server_timing,
            downstream_read_timeout: current.downstream_read_timeout,
            downstream_write_timeout: current.downstream_write_timeout,
            h1_pipelining: current.h1_pipelining,
            allow_ips: current.allow_ips.clone(),
            deny_ips: current.deny_ips.clone(),
            min_send_rate: current.min_send_rate,
            total_drain_timeout: current.total_drain_timeout,
            keepalive_request_limit: limit,
            enabled_ja4: current.enabled_ja4,
            enabled_grpc_web: current.enabled_grpc_web,
            #[cfg(feature = "tracing")]
            prometheus_pull_path: current.prometheus_pull_path.clone(),
            #[cfg(feature = "tracing")]
            prometheus_push_target: current.prometheus_push_target.clone(),
            #[cfg(feature = "tracing")]
            enabled_otel: current.enabled_otel,
        }));
    };

    // Hot-reload on open connection: None -> 2 requests -> reload Some(3) -> 3rd closes.
    let (mut client, runtime, task) = spawn_with_limit(None).await;
    for _ in 0..2 {
        client.write_all(req).await.unwrap();
        let resp = read_one_response(&mut client).await.to_lowercase();
        assert_eq!(true, resp.starts_with("http/1.1 200 ok"));
        assert_eq!(false, resp.contains("connection: close"), "{resp}");
    }
    update_limit(&runtime, Some(3));
    client.write_all(req).await.unwrap();
    let resp3 = read_one_response(&mut client).await.to_lowercase();
    assert_eq!(true, resp3.starts_with("http/1.1 200 ok"));
    assert_eq!(true, resp3.contains("connection: close"), "{resp3}");
    assert_eq!(0, client.read(&mut eof).await.unwrap());
    task.await.unwrap();

    // Hot-reload limit below current connection request count (Some(1) after 2 requests).
    let (mut client, runtime, task) = spawn_with_limit(None).await;
    for _ in 0..2 {
        client.write_all(req).await.unwrap();
        let resp = read_one_response(&mut client).await.to_lowercase();
        assert_eq!(true, resp.starts_with("http/1.1 200 ok"));
        assert_eq!(false, resp.contains("connection: close"), "{resp}");
    }
    update_limit(&runtime, Some(1));
    client.write_all(req).await.unwrap();
    let resp3 = read_one_response(&mut client).await.to_lowercase();
    assert_eq!(true, resp3.starts_with("http/1.1 200 ok"));
    assert_eq!(true, resp3.contains("connection: close"), "{resp3}");
    assert_eq!(0, client.read(&mut eof).await.unwrap());
    task.await.unwrap();

    // Hot-reload clearing limit (Some(2) -> None) restores keep-alive on 2nd+ requests.
    let (mut client, runtime, task) = spawn_with_limit(Some(2)).await;
    client.write_all(req).await.unwrap();
    let resp1 = read_one_response(&mut client).await.to_lowercase();
    assert_eq!(true, resp1.starts_with("http/1.1 200 ok"));
    assert_eq!(false, resp1.contains("connection: close"), "{resp1}");
    update_limit(&runtime, None);
    for _ in 0..2 {
        client.write_all(req).await.unwrap();
        let resp = read_one_response(&mut client).await.to_lowercase();
        assert_eq!(true, resp.starts_with("http/1.1 200 ok"));
        assert_eq!(false, resp.contains("connection: close"), "{resp}");
    }
    drop(client);
    task.await.unwrap();
}

#[tokio::test]
async fn test_keepalive_zst_markers_and_overflow_fallback() {
    assert_eq!(0, std::mem::size_of::<KeepaliveReuseZst<1>>());
    assert_eq!(0, std::mem::size_of::<KeepaliveReuseZst<32>>());

    let server = new_server();
    let input_header = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    for n in 1..=32u32 {
        let mut ctx = Ctx::new();
        ctx.conn.requests_on_connection = n;
        let carried = server
            .persist_connection_context(&session, &ctx)
            .expect("zst marker");
        assert_eq!(
            KEEPALIVE_ZST_TYPE_IDS[(n - 1) as usize],
            (*carried).type_id()
        );

        let mut reused_ctx = Ctx::new();
        server.on_connection_reuse(&mut session, &mut reused_ctx, carried);
        assert_eq!(true, reused_ctx.conn.reused);
        assert_eq!(n + 1, reused_ctx.conn.requests_on_connection);
    }

    // n > 32 falls back to KeepaliveReuse(u32).
    let mut ctx_33 = Ctx::new();
    ctx_33.conn.requests_on_connection = 33;
    let carried_33 = server
        .persist_connection_context(&session, &ctx_33)
        .expect("heap fallback");
    assert_eq!(
        std::any::TypeId::of::<KeepaliveReuse>(),
        (*carried_33).type_id()
    );
    let mut reused_33 = Ctx::new();
    server.on_connection_reuse(&mut session, &mut reused_33, carried_33);
    assert_eq!(34, reused_33.conn.requests_on_connection);
}

#[tokio::test]
async fn test_plugin_chain_flags_short_circuit_unused_hooks() {
    struct ForbiddenCallPlugin;
    #[async_trait::async_trait]
    impl Plugin for ForbiddenCallPlugin {
        fn step(&self) -> PluginStep {
            panic!("step() must not be inspected when skipped by flags");
        }
        fn handles_upstream_response_body(&self) -> bool {
            panic!("handles_upstream_response_body() must not run");
        }
        fn handles_response_body(&self) -> bool {
            panic!("handles_response_body() must not run");
        }
        fn handles_plugin_response(&self) -> bool {
            panic!("handles_plugin_response() must not run");
        }
        fn handle_upstream_response(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            _upstream_response: &mut pingora::http::ResponseHeader,
        ) -> pingora::Result<ResponsePluginResult> {
            panic!("handle_upstream_response() must not run when EMPTY");
        }
        async fn handle_response(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            _upstream_response: &mut pingora::http::ResponseHeader,
        ) -> pingora::Result<ResponsePluginResult> {
            panic!("handle_response() must not run when EMPTY");
        }
    }

    let server = new_server();
    let mock_io = Builder::new()
        .read(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let forbidden: Arc<[pingap_core::NamedPlugin]> = Arc::from([(
        Arc::from("forbidden"),
        Arc::new(ForbiddenCallPlugin) as Arc<dyn Plugin>,
    )]);

    let mut ctx = Ctx::new();
    ctx.plugins = Some(forbidden.clone());
    ctx.plugin_flags = PluginChainFlags {
        request_step_mask: PluginChainFlags::step_bit(PluginStep::Request),
        has_upstream_response_body: false,
        has_response_body: false,
        has_plugin_response: false,
    };

    assert_eq!(
        false,
        server
            .handle_request_plugin(
                PluginStep::EarlyRequest,
                &mut session,
                &mut ctx,
            )
            .await
            .unwrap()
    );
    assert_eq!(
        false,
        server
            .handle_request_plugin(
                PluginStep::ProxyUpstream,
                &mut session,
                &mut ctx,
            )
            .await
            .unwrap()
    );
    let mut body = Some(Bytes::from_static(b"hello"));
    server
        .handle_upstream_response_body_plugin(
            &mut session,
            &mut ctx,
            &mut body,
            true,
        )
        .unwrap();
    server
        .handle_response_body_plugin(&mut session, &mut ctx, &mut body, true)
        .unwrap();
    assert_eq!(true, ctx.plugins.is_some());
    assert_eq!(true, ctx.response_plugins.is_none());

    // EMPTY skips response and upstream_response header hooks too.
    let mut empty_ctx = Ctx::new();
    empty_ctx.plugins = Some(forbidden);
    empty_ctx.plugin_flags = PluginChainFlags::EMPTY;
    let mut header = pingora::http::ResponseHeader::build(200, None).unwrap();
    server
        .handle_upstream_response_plugin(
            &mut session,
            &mut empty_ctx,
            &mut header,
        )
        .unwrap();
    server
        .handle_response_plugin(&mut session, &mut empty_ctx, &mut header)
        .await
        .unwrap();
}

#[tokio::test]
async fn test_proxy_http_match_methods_end_to_end() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let methods_addr = spawn_http_test_backend(|mut stream| async move {
        let mut head = Vec::new();
        let mut tmp = [0u8; 512];
        while let Ok(n) = stream.read(&mut tmp).await {
            if n == 0 {
                break;
            }
            head.extend_from_slice(&tmp[..n]);
            if head.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let is_head = head.starts_with(b"HEAD ");
        let body = if is_head { b"".as_slice() } else { b"matched-methods".as_slice() };
        let resp = "HTTP/1.1 200 OK\r\nX-Route: methods\r\nContent-Length: 15\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(resp.as_bytes()).await;
        if !body.is_empty() {
            let _ = stream.write_all(body).await;
        }
    })
    .await;

    let fallback_addr = spawn_http_test_backend(|mut stream| async move {
        let _ = read_http_head_and_body(&mut stream).await;
        let _ = stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nX-Route: fallback\r\nContent-Length: 22\r\nConnection: close\r\n\r\nfallback-unconditional",
            )
            .await;
    })
    .await;

    let toml_cfg = format!(
        r#"
[upstreams.u_methods]
addrs = ["{methods_addr}"]

[upstreams.u_fallback]
addrs = ["{fallback_addr}"]

[locations.loc_methods]
upstream = "u_methods"
path = "/api"
match_methods = ["options", "Head"]

[locations.loc_only_get]
upstream = "u_methods"
path = "/only-get"
match_methods = ["get"]

[locations.loc_fallback]
upstream = "u_fallback"
path = "/api"

[servers.web]
addr = "127.0.0.1:0"
locations = ["loc_methods", "loc_only_get", "loc_fallback"]
"#
    );

    let (server, _, _) = build_multi_route_server(
        &toml_cfg,
        vec![
            "loc_methods".to_string(),
            "loc_only_get".to_string(),
            "loc_fallback".to_string(),
        ],
        None,
    );
    let (proxy_addr, proxy_task) = spawn_http_proxy_app(server).await;

    let send_http = async |raw: &[u8]| -> String {
        let mut client =
            tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(raw).await.unwrap();
        let mut out = Vec::new();
        let mut tmp = [0u8; 1024];
        while let Ok(n) = client.read(&mut tmp).await {
            if n == 0 {
                break;
            }
            out.extend_from_slice(&tmp[..n]);
        }
        String::from_utf8_lossy(&out).into_owned()
    };

    let opts = send_http(
        b"OPTIONS /api HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(opts.starts_with("HTTP/1.1 200 OK"), "{opts}");
    assert!(
        opts.contains("X-Route: methods") || opts.contains("x-route: methods"),
        "{opts}"
    );
    assert!(opts.ends_with("matched-methods"), "{opts}");

    let head = send_http(
        b"HEAD /api HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
    assert!(
        head.contains("X-Route: methods") || head.contains("x-route: methods"),
        "{head}"
    );

    // Non-matching method falls through to unconditional route on `/api`.
    let post_api = send_http(
        b"POST /api HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(post_api.starts_with("HTTP/1.1 200 OK"), "{post_api}");
    assert!(post_api.ends_with("fallback-unconditional"), "{post_api}");

    let get_only = send_http(
        b"GET /only-get HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(get_only.starts_with("HTTP/1.1 200 OK"), "{get_only}");

    // Method mismatch with no unconditional fallback produces 404, never 405.
    let post_only = send_http(
        b"POST /only-get HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(post_only.starts_with("HTTP/1.1 404"), "{post_only}");

    proxy_task.abort();
}

#[tokio::test]
async fn test_serve_admin_skips_send_for_status_900_plus() {
    use async_trait::async_trait;
    use bytes::Bytes;

    struct StreamingAdminPlugin {
        streamed: bool,
    }

    #[async_trait]
    impl Plugin for StreamingAdminPlugin {
        fn config_key(&self) -> std::borrow::Cow<'_, str> {
            std::borrow::Cow::Borrowed("admin-test")
        }

        async fn handle_request(
            &self,
            _step: PluginStep,
            session: &mut Session,
            ctx: &mut Ctx,
        ) -> pingora::Result<RequestPluginResult> {
            if self.streamed {
                let header = ResponseHeader::build(200, None).unwrap();
                session
                    .write_response_header(Box::new(header), false)
                    .await?;
                session
                    .write_response_body(
                        Some(Bytes::from_static(b"data: ok\n\n")),
                        true,
                    )
                    .await?;
                session.finish_body().await?;
                ctx.state.status = Some(StatusCode::OK);
                return Ok(RequestPluginResult::Respond(
                    pingap_core::HttpResponse {
                        status: StatusCode::from_u16(999).unwrap(),
                        ..Default::default()
                    },
                ));
            }
            Ok(RequestPluginResult::Respond(
                pingap_core::HttpResponse::builder(StatusCode::OK)
                    .body("normal")
                    .finish(),
            ))
        }
    }

    struct AdminProvider(Arc<dyn Plugin>);
    impl PluginProvider for AdminProvider {
        fn get(&self, name: &str) -> Option<Arc<dyn Plugin>> {
            (name == "pingap:admin").then(|| self.0.clone())
        }
    }

    // 1. Streaming plugin returning status 999 skips resp.send and keeps ctx.state.status.
    let srv_stream = new_multi_server_with_plugin(
        TEST_TOML,
        Some(Arc::new(AdminProvider(Arc::new(StreamingAdminPlugin {
            streamed: true,
        })))),
    );
    let (mut session, client) = new_duplex_session(
        "GET /api/debug/requests/stream HTTP/1.1\r\nHost: admin.test\r\n\r\n",
    )
    .await;
    let mut ctx = Ctx::default();
    assert_eq!(
        true,
        srv_stream
            .serve_admin(&mut session, &mut ctx)
            .await
            .unwrap()
    );
    drop(session);
    assert_eq!(Some(StatusCode::OK), ctx.state.status);
    let raw = read_response(client).await;
    assert!(raw.starts_with("HTTP/1.1 200 OK"), "{raw}");
    assert!(raw.contains("data: ok\n\n"), "{raw}");
    assert_eq!(false, raw.contains("999"), "{raw}");

    // 2. Normal response (< 900) sends and updates ctx.state.status as before.
    let srv_normal = new_multi_server_with_plugin(
        TEST_TOML,
        Some(Arc::new(AdminProvider(Arc::new(StreamingAdminPlugin {
            streamed: false,
        })))),
    );
    let (mut session, client) = new_duplex_session(
        "GET /api/basic HTTP/1.1\r\nHost: admin.test\r\n\r\n",
    )
    .await;
    let mut ctx = Ctx::default();
    assert_eq!(
        true,
        srv_normal
            .serve_admin(&mut session, &mut ctx)
            .await
            .unwrap()
    );
    drop(session);
    assert_eq!(Some(StatusCode::OK), ctx.state.status);
    let raw = read_response(client).await;
    assert!(raw.starts_with("HTTP/1.1 200 OK"), "{raw}");
    assert!(raw.ends_with("normal"), "{raw}");
}
