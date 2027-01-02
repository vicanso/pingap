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

use super::super::runtime::{
    can_hot_reload_server_prometheus_metrics, is_prometheus_push_metrics,
};
use super::super::telemetry::ACCESS_LOG_DROPPED;
#[cfg(feature = "tracing")]
use super::super::{AppContext, Server};
use super::super::{get_latency, get_start_time};
use super::*;
use crate::ActiveAccessLogger;
#[cfg(feature = "tracing")]
use crate::ListenerRegistry;
use crate::access_log_sink_key;
use bytes::{Bytes, BytesMut};
use http::StatusCode;
#[cfg(feature = "tracing")]
use pingap_config::PingapConfig;
#[cfg(feature = "tracing")]
use pingap_core::LocationInstance;
use pingap_core::{
    Ctx, Plugin, PluginProvider, PluginStep, RequestPluginResult,
    ResponseBodyPluginResult,
};
#[cfg(feature = "tracing")]
use pingap_performance::new_prometheus;
use pingora::http::ResponseHeader;
use pingora::proxy::{ProxyHttp, Session};
#[cfg(feature = "tracing")]
use pingora::server::configuration;
#[cfg(feature = "tracing")]
use pingora::upstreams::peer::Peer;
use pretty_assertions::assert_eq;
use std::sync::Arc;
#[cfg(feature = "tracing")]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
#[cfg(feature = "tracing")]
use std::time::SystemTime;
use std::time::{Duration, Instant};
use tokio_test::io::Builder;

/// Regression: the metrics endpoint was answered ahead of the plugins,
/// so a location that asks for a password stood next to metrics that
/// anyone could read. The request plugins of the location its path
/// belongs to run first, and one that answers has answered.
#[cfg(feature = "tracing")]
#[tokio::test]
async fn test_metrics_endpoint_is_behind_the_location_plugins() {
    struct Guard(bool);
    #[async_trait::async_trait]
    impl Plugin for Guard {
        async fn handle_request(
            &self,
            step: PluginStep,
            _session: &mut Session,
            _ctx: &mut Ctx,
        ) -> pingora::Result<RequestPluginResult> {
            if step == PluginStep::Request && self.0 {
                return Ok(RequestPluginResult::Respond(
                    pingap_core::HttpResponse {
                        status: StatusCode::UNAUTHORIZED,
                        ..Default::default()
                    },
                ));
            }
            Ok(RequestPluginResult::Skipped)
        }
    }
    struct Provider(bool);
    impl PluginProvider for Provider {
        fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
            Some(Arc::new(Guard(self.0)))
        }
    }
    let toml = TEST_TOML.replace(
        "threads = 1",
        "threads = 1\nprometheus_metrics = \"/metrics\"",
    );
    let get = async |refuses: bool| {
        let server = new_server_from(&toml, Some(Arc::new(Provider(refuses))));
        let (mut session, client) =
            new_duplex_session("GET /metrics HTTP/1.1\r\n\r\n").await;
        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();
        let done = server.request_filter(&mut session, &mut ctx).await.unwrap();
        assert_eq!(true, done);
        drop(session);
        read_response(client).await
    };

    let response = get(true).await;
    assert_eq!(true, response.starts_with("HTTP/1.1 401 "), "{response}");
    assert_eq!(false, response.contains("pingap_"), "{response}");

    let response = get(false).await;
    assert_eq!(true, response.starts_with("HTTP/1.1 200 "), "{response}");
    assert_eq!(true, response.contains("pingap_"), "{response}");
}

/// The timings of a phase that starts in the request's first
/// millisecond: it used to be marked `-1`, which read back as a
/// latency of -1 and was then dropped.
#[test]
fn test_start_time_and_latency() {
    let now = Instant::now();
    let start = get_start_time(&now);
    assert_eq!(-1, start);
    assert_eq!(Some(0), get_latency(&now, &Some(start)));

    let earlier = now.checked_sub(Duration::from_millis(20)).unwrap();
    let start = get_start_time(&earlier);
    assert_eq!(true, start <= -21, "{start}");
    let latency = get_latency(&earlier, &Some(start)).unwrap();
    assert_eq!(true, (0..5).contains(&latency), "{latency}");
    // 20ms after a start at 0ms
    let latency = get_latency(&earlier, &Some(-1)).unwrap();
    assert_eq!(true, (20..25).contains(&latency), "{latency}");

    // nothing started, or already taken
    assert_eq!(None, get_latency(&now, &None));
    assert_eq!(None, get_latency(&now, &Some(3)));
}

/// The time to the first chunk of the upstream's body is taken from
/// the connection, once, at the first chunk that has something in it,
/// and whatever a plugin does with that chunk after.
#[tokio::test]
async fn test_upstream_first_body_time() {
    /// Holds every chunk back, as a plugin that converts the whole of
    /// a body does.
    struct HoldsBack;
    impl Plugin for HoldsBack {
        fn handles_upstream_response_body(&self) -> bool {
            true
        }
        fn handle_upstream_response_body(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            body: &mut Option<Bytes>,
            _end_of_stream: bool,
        ) -> pingora::Result<pingap_core::ResponseBodyPluginResult> {
            *body = Some(Bytes::new());
            Ok(pingap_core::ResponseBodyPluginResult::FullyReplaced)
        }
    }
    let server = new_server();
    let mock_io = Builder::new()
        .read(b"GET /stream HTTP/1.1\r\nHost: a\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    let plugins: Vec<pingap_core::NamedPlugin> =
        vec![("holds_back".into(), Arc::new(HoldsBack))];
    ctx.plugins = Some(Arc::from(plugins));
    let mut chunk = |ctx: &mut Ctx, data: &'static [u8]| {
        let mut body = Some(Bytes::from_static(data));
        server
            .upstream_response_body_filter(&mut session, &mut body, false, ctx)
            .unwrap();
    };

    // No upstream connection, nothing to measure from.
    chunk(&mut ctx, b"data: 1\n\n");
    assert_eq!(None, ctx.get_upstream_first_body_time());

    // Connected: an empty chunk is not the first of the body.
    ctx.timing.upstream_first_body =
        Some(get_start_time(&ctx.timing.created_at));
    chunk(&mut ctx, b"");
    assert_eq!(None, ctx.get_upstream_first_body_time());
    tokio::time::sleep(Duration::from_millis(35)).await;
    chunk(&mut ctx, b"data: 1\n\n");
    let first = ctx.get_upstream_first_body_time().unwrap();
    assert_eq!(true, first >= 20, "{first}");
    // taken once
    tokio::time::sleep(Duration::from_millis(30)).await;
    chunk(&mut ctx, b"data: 2\n\n");
    assert_eq!(Some(first), ctx.get_upstream_first_body_time());

    // After a 101 what comes is the upgraded protocol, and no body.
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
    ctx.timing.upstream_first_body =
        Some(get_start_time(&ctx.timing.created_at));
    let mut frame = Some(Bytes::from_static(b"\x81\x02hi"));
    server
        .upstream_response_body_filter(
            &mut session,
            &mut frame,
            false,
            &mut ctx,
        )
        .unwrap();
    assert_eq!(None, ctx.get_upstream_first_body_time());
}

/// Every request that `logging` takes off the gauge of those in
/// flight was put on it. Regression: one whose target is no path was
/// refused before it was counted, so each of them took the gauge down
/// by one for good, and any client could send as many as it liked.
#[cfg(feature = "tracing")]
#[tokio::test]
async fn test_refused_target_leaves_the_gauge_where_it_was() {
    let toml_data = TEST_TOML.replace(
        "[servers.test]",
        "[servers.test]\nprometheus_metrics = \"/metrics\"",
    );
    let server = new_server_from(&toml_data, None);
    let in_flight = || {
        let metrics = server.prometheus.get().unwrap().metrics().unwrap();
        String::from_utf8_lossy(&metrics)
            .lines()
            .find(|line| {
                line.starts_with("pingap_http_requests_current")
                    && line.contains("location=\"\"")
            })
            .and_then(|line| line.rsplit(' ').next().map(str::to_string))
    };
    for target in ["robots.txt", "/"] {
        let input = format!("GET {target} HTTP/1.1\r\nHost: a\r\n\r\n");
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        let result = server.early_request_filter(&mut session, &mut ctx).await;
        assert_eq!(target == "/", result.is_ok(), "{target}");
        assert_eq!(Some("1".to_string()), in_flight(), "{target}");
        server.logging(&mut session, None, &mut ctx).await;
        assert_eq!(Some("0".to_string()), in_flight(), "{target}");
    }
}

#[tokio::test]
async fn test_response_filter_server_timing_gate() {
    let server = new_server();
    let mock_io = Builder::new()
        .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    // Enabled via `ctx.state.enable_server_timing` even without an
    // upstream connection (e.g. cache hit or local response).
    server.update_runtime_for_test(|rt| rt.enable_server_timing = true);
    let mut ctx_on = Ctx::default();
    server.initialize_context(&mut session, &mut ctx_on);
    assert_eq!(true, ctx_on.state.enable_server_timing);
    assert_eq!(None, ctx_on.timing.upstream_connect);
    ctx_on.timing.cache_lookup = Some(3);
    let mut resp_on = ResponseHeader::build_no_case(200, None).unwrap();
    server
        .response_filter(&mut session, &mut resp_on, &mut ctx_on)
        .await
        .unwrap();
    let timing = resp_on
        .headers
        .get("server-timing")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(timing.contains("cache.lookup;dur=3"), "{timing}");
    assert!(timing.contains("total;dur="), "{timing}");

    // Disabled omits `Server-Timing` even if upstream/cache timings exist.
    server.update_runtime_for_test(|rt| rt.enable_server_timing = false);
    let mut ctx_off = Ctx::default();
    server.initialize_context(&mut session, &mut ctx_off);
    assert_eq!(false, ctx_off.state.enable_server_timing);
    ctx_off.timing.cache_lookup = Some(3);
    ctx_off.timing.upstream_connect = Some(5);
    let mut resp_off = ResponseHeader::build_no_case(200, None).unwrap();
    server
        .response_filter(&mut session, &mut resp_off, &mut ctx_off)
        .await
        .unwrap();
    assert_eq!(false, resp_off.headers.contains_key("server-timing"));
}

/// Regression: the log and the metrics took the upstream's status for
/// the response's. On a revalidation the upstream says 304 and the
/// client gets the stored 200.
#[tokio::test]
async fn test_logging_records_the_status_the_client_got() {
    let server = new_server();
    let (mut session, _client) =
        new_duplex_session("GET /vicanso/pingap HTTP/1.1\r\n\r\n").await;
    let mut ctx = Ctx::default();
    // As `upstream_response_filter` leaves it on a revalidation.
    ctx.state.status = Some(StatusCode::NOT_MODIFIED);
    let mut header = ResponseHeader::build(200, None).unwrap();
    header.insert_header("Content-Length", "0").unwrap();
    session
        .as_mut()
        .write_response_header(Box::new(header))
        .await
        .unwrap();
    server.logging(&mut session, None, &mut ctx).await;
    assert_eq!(Some(StatusCode::OK), ctx.state.status);

    // Nothing was sent: what was noted stays, a 499 for instance.
    let (mut session, _client) =
        new_duplex_session("GET /vicanso/pingap HTTP/1.1\r\n\r\n").await;
    let mut ctx = Ctx::default();
    ctx.state.status = StatusCode::from_u16(499).ok();
    server.logging(&mut session, None, &mut ctx).await;
    assert_eq!(StatusCode::from_u16(499).ok(), ctx.state.status);
}

#[tokio::test]
async fn test_write_access_log_overload_vs_shutdown() {
    let server = new_server();
    server.update_runtime_for_test(|rt| {
        rt.access_log_to_application = true;
    });

    let (tx, rx) = tokio::sync::mpsc::channel::<BytesMut>(1);
    server.access_logger.store(Arc::new(ActiveAccessLogger {
        sink_key: None,
        to_application: true,
        sender: Some(tx),
    }));

    let before = ACCESS_LOG_DROPPED.load(Ordering::Relaxed);
    // First message fills the channel without dropping.
    server.write_access_log(BytesMut::from("first"), true);
    assert_eq!(before, ACCESS_LOG_DROPPED.load(Ordering::Relaxed));

    // Second message hits `TrySendError::Full`: dropped without blocking
    // even when `access_log_to_application` is true.
    server.write_access_log(BytesMut::from("second"), true);
    let after_full = ACCESS_LOG_DROPPED.load(Ordering::Relaxed);
    assert_eq!(before + 1, after_full);

    // Once the receiver shuts down (`TrySendError::Closed`), draining
    // requests write inline instead of being counted as dropped.
    drop(rx);
    server.write_access_log(BytesMut::from("draining"), true);
    assert_eq!(after_full, ACCESS_LOG_DROPPED.load(Ordering::Relaxed));
}

#[tokio::test]
async fn test_logging_records_recent_5xx_event() {
    let server = new_server();
    let mock_io = Builder::new()
        .read(b"GET /boom-recent-5xx-unit HTTP/1.1\r\nHost: api.test\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    ctx.state.status = Some(StatusCode::BAD_GATEWAY);
    ctx.upstream.location = "api".into();
    let err = pingora::Error::new_up(pingora::ErrorType::ConnectRefused);
    server.logging(&mut session, Some(&err), &mut ctx).await;

    let events = pingap_core::recent_events(
        Some(pingap_core::RecentEventKind::Status5xx),
        pingap_core::MAX_RECENT_EVENTS,
    );
    assert_eq!(
        true,
        events.iter().any(|ev| {
            ev.status == Some(502)
                && ev.uri.as_deref() == Some("/boom-recent-5xx-unit")
                && ev.location.as_deref() == Some("api")
                && ev.message.contains("ConnectRefused")
        })
    );
}

#[tokio::test]
async fn test_logging_live_tail_sampling_and_top_n_meta() {
    static LIVE_TAIL_TEST_LOCK: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());

    struct ResetLiveTail;
    impl Drop for ResetLiveTail {
        fn drop(&mut self) {
            pingap_core::clear_live_requests();
            pingap_core::touch_live_tail_lease(0);
            pingap_core::set_live_tail_sample_rate(100);
        }
    }

    let _guard = LIVE_TAIL_TEST_LOCK.lock().await;
    pingap_core::clear_live_requests();
    pingap_core::touch_live_tail_lease(0);
    pingap_core::set_live_tail_sample_rate(100);
    let _reset = ResetLiveTail;
    pingap_performance::set_traffic_enabled(true);

    let server = new_server();

    // 1. Inactive live tail: should_sample_live_request() is false and no entry is buffered.
    assert_eq!(false, pingap_core::should_sample_live_request());
    let before_snap = pingap_performance::traffic_snapshot();
    let burst = before_snap
        .top_paths
        .get(9)
        .map_or(0, |item| item.requests)
        .max(
            before_snap
                .top_client_ips
                .get(9)
                .map_or(0, |item| item.requests),
        )
        + 32;
    for _ in 0..burst {
        let (mut inactive_session, _client) = new_duplex_session(
            "GET /inactive/live-tail-top-n-probe?token=1 HTTP/1.1\r\nHost: inactive-live-tail-unit.test\r\nUser-Agent: curl/8.0\r\nReferer: https://ref.example/page\r\nX-Forwarded-For: 198.51.100.10\r\n\r\n",
        )
        .await;
        let mut inactive_ctx = Ctx::default();
        inactive_ctx.state.status = Some(StatusCode::OK);
        server
            .logging(&mut inactive_session, None, &mut inactive_ctx)
            .await;
    }
    assert_eq!(
        true,
        pingap_core::query_live_requests(&pingap_core::LiveRequestFilter {
            host: Some("inactive-live-tail-unit.test".to_string()),
            limit: 50,
            ..Default::default()
        })
        .is_empty()
    );

    // Top-N traffic metadata was still recorded when traffic collection is enabled.
    let snap = pingap_performance::traffic_snapshot();
    assert_eq!(
        true,
        snap.top_paths.iter().any(|item| {
            item.key == "/inactive/live-tail-top-n-probe"
                && item.requests >= burst
        })
    );
    assert_eq!(
        true,
        snap.top_client_ips.iter().any(|item| {
            item.key == "198.51.100.10" && item.requests >= burst
        })
    );

    // 2. Active live tail via subscriber: normal request is sampled and broadcast;
    //    admin requests and subrequests are skipped.
    let (_sub_guard, mut rx) = pingap_core::subscribe_live_requests().unwrap();
    assert_eq!(true, pingap_core::is_live_tail_active());

    let (mut active_session, _client) = new_duplex_session(
        "POST /rewritten HTTP/1.1\r\nHost: live-tail-sampling-unit.test\r\nUser-Agent: Mozilla/5.0\r\nX-Forwarded-For: 203.0.113.88\r\n\r\n",
    )
    .await;
    let mut active_ctx = Ctx::default();
    active_ctx.conn.tls_version = Some("TLSv1.3".into());
    active_ctx.upstream.location = "api-loc".into();
    active_ctx.upstream.name = "api-up".into();
    active_ctx.upstream.address = "10.0.0.5:8080".into();
    active_ctx.state.status = Some(StatusCode::CREATED);
    active_ctx.state.payload_size = 256;
    active_ctx.state.request_id = Some("req-live-1".to_string());
    active_ctx.timing.upstream_processing = Some(12);
    active_ctx.timing.upstream_response = Some(5);
    active_ctx.features.get_or_insert_default().original_uri =
        Some("/v1/items?page=2".parse().unwrap());
    server
        .logging(&mut active_session, None, &mut active_ctx)
        .await;

    // Admin request must NOT be recorded.
    let (mut admin_session, _client) = new_duplex_session(
        "GET /api/basic HTTP/1.1\r\nHost: live-tail-sampling-unit.test\r\n\r\n",
    )
    .await;
    let mut admin_ctx = Ctx::default();
    admin_ctx.state.admin = true;
    admin_ctx.state.status = Some(StatusCode::OK);
    server
        .logging(&mut admin_session, None, &mut admin_ctx)
        .await;

    // Subrequest must NOT be recorded.
    let (mut sub_session, _client) = new_duplex_session(
        "GET /slice/0 HTTP/1.1\r\nHost: live-tail-sampling-unit.test\r\n\r\n",
    )
    .await;
    sub_session.subrequest_ctx =
        Some(Box::new(pingora::proxy::subrequest::Ctx::builder().build()));
    let mut sub_ctx = Ctx::default();
    sub_ctx.state.status = Some(StatusCode::OK);
    server.logging(&mut sub_session, None, &mut sub_ctx).await;

    let entries =
        pingap_core::query_live_requests(&pingap_core::LiveRequestFilter {
            host: Some("live-tail-sampling-unit.test".to_string()),
            limit: 10,
            ..Default::default()
        });
    assert_eq!(1, entries.len());
    let entry = &entries[0];
    assert_eq!("test", entry.server);
    assert_eq!("https", entry.scheme);
    assert_eq!("live-tail-sampling-unit.test", entry.host);
    assert_eq!("POST", entry.method);
    assert_eq!("/v1/items?page=2", entry.uri);
    assert_eq!("/v1/items", entry.path);
    assert_eq!("api-loc", entry.location);
    assert_eq!("api-up", entry.upstream);
    assert_eq!("10.0.0.5:8080", entry.upstream_addr);
    assert_eq!(201, entry.status);
    assert_eq!(Some(17), entry.upstream_latency_ms);
    assert_eq!(256, entry.req_bytes);
    assert_eq!("203.0.113.88", entry.client_ip);
    assert_eq!(Some("req-live-1".to_string()), entry.request_id);
    assert_eq!("HTTP/1.1", entry.proto);
    assert_eq!(Some("TLSv1.3".to_string()), entry.tls_version);

    let mut streamed_for_host = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if ev.host == "live-tail-sampling-unit.test" {
            streamed_for_host.push(ev);
        }
    }
    assert_eq!(vec![entry.clone()], streamed_for_host);

    drop(_sub_guard);
    pingap_core::touch_live_tail_lease(0);
    assert_eq!(false, pingap_core::should_sample_live_request());
}

#[cfg(feature = "tracing")]
#[tokio::test]
async fn test_otel_upstream_span_retry_and_early_abort() {
    use pingap_core::{Features, OtelTracer};
    use pingap_otel::Context as OtelContext;
    use pingap_otel::KeyValue;
    use pingap_otel::global::BoxedTracer;
    use pingap_otel::trace::{
        Span, SpanBuilder, SpanContext, SpanId, Status, TraceFlags, TraceId,
        TraceState, Tracer,
    };
    use std::borrow::Cow;
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct SpanState {
        ended: bool,
        attrs: Vec<KeyValue>,
        status: Status,
    }

    struct MockSpan {
        context: SpanContext,
        state: Arc<Mutex<SpanState>>,
    }

    type MockSpans = Arc<Mutex<Vec<Arc<Mutex<SpanState>>>>>;

    struct MockTracer {
        spans: MockSpans,
    }

    impl MockTracer {
        fn create() -> (BoxedTracer, MockSpans) {
            let spans = Arc::new(Mutex::new(Vec::new()));
            let tracer = BoxedTracer::new(Box::new(Self {
                spans: spans.clone(),
            }));
            (tracer, spans)
        }
    }

    impl Tracer for MockTracer {
        type Span = MockSpan;

        fn build_with_context(
            &self,
            _builder: SpanBuilder,
            _parent_cx: &OtelContext,
        ) -> Self::Span {
            let state = Arc::new(Mutex::new(SpanState::default()));
            self.spans.lock().unwrap().push(state.clone());
            MockSpan {
                context: SpanContext::new(
                    TraceId::from(11),
                    SpanId::from(22),
                    TraceFlags::SAMPLED,
                    false,
                    TraceState::default(),
                ),
                state,
            }
        }
    }

    impl Span for MockSpan {
        fn add_event_with_timestamp<T>(
            &mut self,
            _name: T,
            _timestamp: SystemTime,
            _attributes: Vec<KeyValue>,
        ) where
            T: Into<Cow<'static, str>>,
        {
        }
        fn span_context(&self) -> &SpanContext {
            &self.context
        }
        fn is_recording(&self) -> bool {
            true
        }
        fn set_attribute(&mut self, attribute: KeyValue) {
            self.state.lock().unwrap().attrs.push(attribute);
        }
        fn set_status(&mut self, status: Status) {
            self.state.lock().unwrap().status = status;
        }
        fn update_name<T>(&mut self, _new_name: T)
        where
            T: Into<Cow<'static, str>>,
        {
        }
        fn add_link(
            &mut self,
            _span_context: SpanContext,
            _attributes: Vec<KeyValue>,
        ) {
        }
        fn end_with_timestamp(&mut self, _timestamp: SystemTime) {
            self.state.lock().unwrap().ended = true;
        }
    }

    let server = new_server();
    let mock_io = Builder::new()
        .read(b"GET /trace HTTP/1.1\r\nHost: a\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let (tracer, spans) = MockTracer::create();
    let req_span = tracer.start("http");
    let prior_span = tracer.start("upstream-1");
    let mut ctx = Ctx {
        features: Some(Box::new(Features {
            otel_tracer: Some(OtelTracer::new(Arc::new(tracer), req_span)),
            upstream_span: Some(prior_span),
            ..Features::default()
        })),
        ..Ctx::default()
    };
    ctx.upstream.location_instance = server
        .location_provider
        .get("lo")
        .map(|l| l as Arc<dyn LocationInstance>);
    ctx.upstream.address = "10.0.0.9:80".into();
    ctx.upstream.reused = false;
    ctx.timing.upstream_connect = Some(7);
    ctx.timing.upstream_processing = Some(-10);

    // `upstream_peer` on retry must finish the prior failed attempt's span
    // with error status and prior attributes before creating the new span.
    let peer = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
    assert_eq!("127.0.0.1:5000", peer.address().to_string());
    assert_eq!("127.0.0.1:5000", &*ctx.upstream.address);
    assert_eq!(true, ctx.features.as_ref().unwrap().upstream_span.is_some());
    {
        let recorded = spans.lock().unwrap();
        // [0] req_span, [1] prior_span, [2] retry span created by `upstream_peer`
        assert_eq!(3, recorded.len());
        let state = recorded[1].lock().unwrap();
        assert_eq!(true, state.ended);
        assert!(matches!(state.status, Status::Error { .. }));
        assert_eq!(
            vec![
                KeyValue::new("upstream.addr", "10.0.0.9:80"),
                KeyValue::new("upstream.reused", false),
                KeyValue::new("upstream.connect_time", 7_i64),
                KeyValue::new("upstream.processing_time", 0_i64),
                KeyValue::new("upstream.response_time", 0_i64),
            ],
            state.attrs
        );
        assert_eq!(false, recorded[2].lock().unwrap().ended);
    }

    // `logging` on early abort must annotate `upstream.*` attributes, set
    // error status, and clear/end the retry span created by `upstream_peer`.
    ctx.upstream.reused = true;
    ctx.timing.upstream_connect = Some(3);
    ctx.timing.upstream_processing = Some(9);
    ctx.timing.upstream_response = Some(-15);
    let err = pingora::Error::new_up(pingora::ErrorType::ReadError);
    server.logging(&mut session, Some(&err), &mut ctx).await;
    assert_eq!(true, ctx.features.as_ref().unwrap().upstream_span.is_none());
    {
        let recorded = spans.lock().unwrap();
        let state = recorded[2].lock().unwrap();
        assert_eq!(true, state.ended);
        assert!(matches!(state.status, Status::Error { .. }));
        assert_eq!(
            vec![
                KeyValue::new("upstream.connected", 0_i64),
                KeyValue::new("upstream.addr", "127.0.0.1:5000"),
                KeyValue::new("upstream.reused", true),
                KeyValue::new("upstream.connect_time", 3_i64),
                KeyValue::new("upstream.processing_time", 9_i64),
                KeyValue::new("upstream.response_time", 0_i64),
            ],
            state.attrs
        );
    }

    // `logging` without error (e.g. bodyless path where `upstream_span`
    // remained) ends with attributes and `Status::Unset`.
    let clean_span = ctx
        .features
        .as_ref()
        .unwrap()
        .otel_tracer
        .as_ref()
        .unwrap()
        .tracer
        .start("upstream-3");
    ctx.features.as_mut().unwrap().upstream_span = Some(clean_span);
    server.logging(&mut session, None, &mut ctx).await;
    {
        let recorded = spans.lock().unwrap();
        let state = recorded[3].lock().unwrap();
        assert_eq!(true, state.ended);
        assert_eq!(Status::Unset, state.status);
        assert_eq!(5, state.attrs.len());
    }
}

#[tokio::test]
async fn test_plugin_timing_skipped_when_server_timing_disabled() {
    struct ModifyingPlugin;
    #[async_trait::async_trait]
    impl Plugin for ModifyingPlugin {
        fn handles_response_body(&self) -> bool {
            true
        }
        async fn handle_request(
            &self,
            _step: PluginStep,
            _session: &mut Session,
            _ctx: &mut Ctx,
        ) -> pingora::Result<RequestPluginResult> {
            Ok(RequestPluginResult::Continue)
        }
        fn handle_response_body(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            _body: &mut Option<bytes::Bytes>,
            _end_of_stream: bool,
        ) -> pingora::Result<ResponseBodyPluginResult> {
            Ok(ResponseBodyPluginResult::PartialReplaced)
        }
    }
    struct ModifyingProvider;
    impl PluginProvider for ModifyingProvider {
        fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
            Some(Arc::new(ModifyingPlugin))
        }
    }

    let input_header = "GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let server = new_server_with(Some(Arc::new(ModifyingProvider)));
    server.update_runtime_for_test(|rt| rt.enable_server_timing = false);
    let mut ctx = Ctx {
        plugins: Some(Arc::from(vec![(
            Arc::from("mod"),
            Arc::new(ModifyingPlugin) as Arc<dyn Plugin>,
        )])),
        ..Default::default()
    };
    server.initialize_context(&mut session, &mut ctx);
    assert_eq!(false, ctx.state.enable_server_timing);

    server
        .handle_request_plugin(PluginStep::Request, &mut session, &mut ctx)
        .await
        .unwrap();
    let mut body = Some(bytes::Bytes::from_static(b"hi"));
    server
        .handle_response_body_plugin(&mut session, &mut ctx, &mut body, true)
        .unwrap();
    assert_eq!(
        true,
        ctx.features
            .as_ref()
            .and_then(|f| f.plugin_processing_times.as_ref())
            .is_none()
    );

    server.update_runtime_for_test(|rt| rt.enable_server_timing = true);
    server.initialize_context(&mut session, &mut ctx);
    assert_eq!(true, ctx.state.enable_server_timing);
    server
        .handle_request_plugin(PluginStep::Request, &mut session, &mut ctx)
        .await
        .unwrap();
    assert_eq!(
        true,
        ctx.features
            .as_ref()
            .and_then(|f| f.plugin_processing_times.as_ref())
            .is_some_and(|times| times.len() == 1)
    );
}

#[test]
fn test_access_log_sink_key_distinguishes_filter_and_writer_params() {
    let s = |v: &str| v.to_string();
    assert_eq!(None, access_log_sink_key(None));
    assert_eq!(None, access_log_sink_key(Some(&s("tiny"))));
    assert_eq!(None, access_log_sink_key(Some(&s("{method} {uri}"))));

    assert_eq!(
        Some("stdout".to_string()),
        access_log_sink_key(Some(&s("stdout tiny")))
    );
    assert_eq!(
        Some("stdout".to_string()),
        access_log_sink_key(Some(&s(
            "/dev/stdout?skip=^/health&min_status=500&sample=0.5 json"
        )))
    );
    assert_eq!(
        Some("stdout?flush_timeout=1s".to_string()),
        access_log_sink_key(Some(&s(
            "stdout?flush_timeout=1s&min_latency=100ms tiny"
        )))
    );

    assert_eq!(
        Some("/var/log/a.log?keep=7d&rolling=hourly".to_string()),
        access_log_sink_key(Some(&s(
            "/var/log/a.log?rolling=hourly&skip=/ping&keep=7d tiny"
        )))
    );
    assert_eq!(
        Some("/var/log/a.log?keep=7d&rolling=hourly".to_string()),
        access_log_sink_key(Some(&s(
            "/var/log/a.log?keep=7d&min_status=400&rolling=hourly&sample=0.1 combined"
        )))
    );
    assert_ne!(
        access_log_sink_key(Some(&s("/var/log/a.log?rolling=hourly tiny"))),
        access_log_sink_key(Some(&s("/var/log/a.log?rolling=daily tiny")))
    );
    assert_ne!(
        access_log_sink_key(Some(&s("/var/log/a.log tiny"))),
        access_log_sink_key(Some(&s("/var/log/b.log tiny")))
    );
    assert_eq!(
        Some("syslog://127.0.0.1:514?process=pingap&protocol=tcp".to_string()),
        access_log_sink_key(Some(&s(
            "syslog://127.0.0.1:514?protocol=tcp&skip=/ping&process=pingap tiny"
        )))
    );
}

#[cfg(feature = "tracing")]
#[tokio::test]
async fn test_server_otlp_exporter_hot_reload() {
    struct Cleanup(&'static str);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = pingap_otel::remove_server_tracer(self.0);
        }
    }
    const SERVER_NAME: &str = "otlp-live-reload-test";
    let _cleanup = Cleanup(SERVER_NAME);
    let listeners = ListenerRegistry::new();

    let base_toml = format!(
        r#"
[upstreams.charts]
addrs = ["127.0.0.1:5000"]

[locations.lo]
upstream = "charts"
path = "/"

[servers.{SERVER_NAME}]
addr = "127.0.0.1:0"
locations = ["lo"]
"#
    );
    let base_pingap_conf =
        PingapConfig::new(base_toml.as_bytes(), false).unwrap();
    let server_probe = new_server_from(&base_toml, None);
    let mut live_conf =
        parse_from_conf(base_pingap_conf.clone()).pop().unwrap();
    let server_for_run = Server::new(
        &live_conf,
        AppContext {
            logger: None,
            config_manager: server_probe.config_manager.clone(),
            server_locations_provider: server_probe
                .server_locations_provider
                .clone(),
            location_provider: server_probe.location_provider.clone(),
            upstream_provider: server_probe.upstream_provider.clone(),
            plugin_provider: server_probe.plugin_provider.clone(),
            certificate_provider: server_probe.certificate_provider.clone(),
            listeners: listeners.clone(),
        },
    )
    .unwrap();
    let _services = server_for_run
        .run(Arc::new(configuration::ServerConf::default()))
        .unwrap();

    let mut server = server_probe;
    server.name = SERVER_NAME.to_string();
    server.runtime = listeners.server_entry(SERVER_NAME).unwrap().runtime;
    assert_eq!(false, server.runtime.load().enabled_otel);
    assert!(pingap_otel::new_http_proxy_tracer(SERVER_NAME).is_none());

    // 1. Enable otlp_exporter live: runtime flips enabled_otel and initializes span tracer.
    live_conf.otlp_exporter = Some(
        "http://127.0.0.1:4318?protocol=http&sampler=always_on".to_string(),
    );
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(SERVER_NAME, &live_conf)
            .unwrap()
    );
    assert_eq!(true, server.runtime.load().enabled_otel);
    assert!(pingap_otel::new_http_proxy_tracer(SERVER_NAME).is_some());

    let req = "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n";
    let mut session =
        Session::new_h1(Box::new(Builder::new().read(req.as_bytes()).build()));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    server
        .early_request_filter(&mut session, &mut ctx)
        .await
        .unwrap();
    assert_eq!(
        true,
        ctx.features
            .as_ref()
            .and_then(|f| f.otel_tracer.as_ref())
            .is_some()
    );

    // 2. Invalid otlp_exporter query fails without disturbing live tracing.
    live_conf.otlp_exporter =
        Some("http://127.0.0.1:4317?sampler=bogus".to_string());
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(SERVER_NAME, &live_conf)
            .is_err()
    );
    assert_eq!(true, server.runtime.load().enabled_otel);
    assert!(pingap_otel::new_http_proxy_tracer(SERVER_NAME).is_some());

    // 3. Update to a different protocol & sampler live.
    live_conf.otlp_exporter = Some(
        "http://127.0.0.1:4317?protocol=grpc&sampler=always_off".to_string(),
    );
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(SERVER_NAME, &live_conf)
            .unwrap()
    );
    assert_eq!(true, server.runtime.load().enabled_otel);
    assert!(pingap_otel::new_http_proxy_tracer(SERVER_NAME).is_some());

    // 4. Removing otlp_exporter disables tracing and retires provider.
    live_conf.otlp_exporter = None;
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(SERVER_NAME, &live_conf)
            .unwrap()
    );
    assert_eq!(false, server.runtime.load().enabled_otel);
    assert!(pingap_otel::new_http_proxy_tracer(SERVER_NAME).is_none());
}

#[cfg(feature = "tracing")]
#[tokio::test]
async fn test_live_server_otlp_exporter_request_trace_lifecycle() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct Cleanup(String, tokio::sync::watch::Sender<bool>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.1.send(true);
            let _ = pingap_otel::remove_server_tracer(&self.0);
        }
    }

    let be_addr = spawn_http_test_backend(|mut stream| async move {
        let _ = read_http_head_and_body(&mut stream).await;
        let _ = stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            )
            .await;
    })
    .await;

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = probe.local_addr().unwrap();
    drop(probe);

    let srv_name = format!("otel-e2e-{}", next_test_id());
    let toml_cfg = format!(
        r#"
[upstreams.up]
addrs = ["{be_addr}"]

[locations.lo]
upstream = "up"
path = "/"

[servers.{srv_name}]
addr = "{proxy_addr}"
locations = ["lo"]
"#
    );
    let (server, server_name, pingap_conf) =
        build_multi_route_server(&toml_cfg, vec!["lo".to_string()], None);
    let runtime_handle = server.runtime.clone();
    let listeners = server.listeners.clone();
    let mut live_conf = parse_from_conf(pingap_conf).pop().unwrap();
    let mut services = server
        .run(Arc::new(configuration::ServerConf::default()))
        .unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let _cleanup = Cleanup(server_name.clone(), stop_tx);
    let srv_task = tokio::spawn(async move {
        let (tx, _rx) = tokio::sync::watch::channel(false);
        let notifier = pingora::services::ServiceReadyNotifier::new(tx);
        #[cfg(unix)]
        services.lb.start_service(None, stop_rx, 1, notifier).await;
        #[cfg(not(unix))]
        services.lb.start_service(stop_rx, 1, notifier).await;
    });

    // Wait until the live server starts accepting requests.
    let send_ok = async || -> String {
        let mut client = loop {
            match tokio::net::TcpStream::connect(proxy_addr).await {
                Ok(s) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                },
                Err(e) => panic!("connect failed: {e}"),
            }
        };
        client
            .write_all(b"GET /otel-live HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    };

    assert!(send_ok().await.ends_with("ok"));
    assert_eq!(false, runtime_handle.load().enabled_otel);

    // Enable otlp_exporter live -> requests run full traced lifecycle cleanly.
    live_conf.otlp_exporter = Some(
        "http://127.0.0.1:4318?protocol=http&sampler=always_on".to_string(),
    );
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(&server_name, &live_conf)
            .unwrap()
    );
    assert_eq!(true, runtime_handle.load().enabled_otel);
    assert!(pingap_otel::new_http_proxy_tracer(&server_name).is_some());
    assert!(send_ok().await.ends_with("ok"));

    // Disable otlp_exporter live -> reverts cleanly without disrupting traffic.
    live_conf.otlp_exporter = None;
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(&server_name, &live_conf)
            .unwrap()
    );
    assert_eq!(false, runtime_handle.load().enabled_otel);
    assert!(pingap_otel::new_http_proxy_tracer(&server_name).is_none());
    assert!(send_ok().await.ends_with("ok"));

    drop(_cleanup);
    let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
}

#[test]
fn test_prometheus_metrics_hot_reload_helpers() {
    assert_eq!(false, is_prometheus_push_metrics(None));
    assert_eq!(false, is_prometheus_push_metrics(Some("")));
    assert_eq!(false, is_prometheus_push_metrics(Some("/metrics")));
    assert_eq!(
        true,
        is_prometheus_push_metrics(Some(
            "http://127.0.0.1:9091/metrics/job/pingap"
        ))
    );
    assert_eq!(
        true,
        is_prometheus_push_metrics(Some("  https://prom.test/push  "))
    );

    let metrics = Some("/metrics".to_string());
    let alt = Some("/_prom".to_string());
    let push_a = Some("http://127.0.0.1:9091/metrics/job/pingap".to_string());
    let push_b = Some("http://127.0.0.1:9092/metrics/job/pingap".to_string());

    assert_eq!(
        true,
        can_hot_reload_server_prometheus_metrics(None, metrics.as_ref())
    );
    assert_eq!(
        true,
        can_hot_reload_server_prometheus_metrics(
            metrics.as_ref(),
            alt.as_ref()
        )
    );
    assert_eq!(
        true,
        can_hot_reload_server_prometheus_metrics(alt.as_ref(), None)
    );
    assert_eq!(
        true,
        can_hot_reload_server_prometheus_metrics(None, push_a.as_ref())
    );
    assert_eq!(
        true,
        can_hot_reload_server_prometheus_metrics(
            metrics.as_ref(),
            push_a.as_ref()
        )
    );
    assert_eq!(
        true,
        can_hot_reload_server_prometheus_metrics(
            push_a.as_ref(),
            push_b.as_ref()
        )
    );
    assert_eq!(
        true,
        can_hot_reload_server_prometheus_metrics(push_b.as_ref(), alt.as_ref())
    );
    assert_eq!(
        true,
        can_hot_reload_server_prometheus_metrics(push_a.as_ref(), None)
    );
    assert_eq!(
        true,
        can_hot_reload_server_prometheus_metrics(
            push_a.as_ref(),
            push_a.as_ref()
        )
    );
}

#[cfg(feature = "tracing")]
#[tokio::test]
async fn test_live_server_prometheus_pull_hot_reload() {
    use pingora::services::background::BackgroundService;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct Cleanup(tokio::sync::watch::Sender<bool>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.0.send(true);
        }
    }

    let spawn_push_capture = || async {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let _ = read_http_head_and_body(&mut stream).await;
                hits_bg.fetch_add(1, Ordering::Relaxed);
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });
        (addr, hits, task)
    };

    let be_addr = spawn_http_test_backend(|mut stream| async move {
        let _ = read_http_head_and_body(&mut stream).await;
        let _ = stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nbackend",
            )
            .await;
    })
    .await;
    let (push_a_addr, push_a_hits, push_a_task) = spawn_push_capture().await;
    let (push_b_addr, push_b_hits, push_b_task) = spawn_push_capture().await;

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = probe.local_addr().unwrap();
    drop(probe);

    let srv_name = format!("prom-pull-reload-{}", next_test_id());
    let toml_cfg = format!(
        r#"
[upstreams.up]
addrs = ["{be_addr}"]

[locations.lo]
upstream = "up"
path = "/"

[servers.{srv_name}]
addr = "{proxy_addr}"
locations = ["lo"]
"#
    );
    let (server, server_name, pingap_conf) =
        build_multi_route_server(&toml_cfg, vec!["lo".to_string()], None);
    let prom_handle = server.prometheus.clone();
    let listeners = server.listeners.clone();
    let push_svc = server.prometheus_push_service();
    let mut live_conf = parse_from_conf(pingap_conf).pop().unwrap();
    let mut services = server
        .run(Arc::new(configuration::ServerConf::default()))
        .unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let push_stop_rx = stop_rx.clone();
    let _cleanup = Cleanup(stop_tx);
    let srv_task = tokio::spawn(async move {
        let (tx, _rx) = tokio::sync::watch::channel(false);
        let notifier = pingora::services::ServiceReadyNotifier::new(tx);
        #[cfg(unix)]
        services.lb.start_service(None, stop_rx, 1, notifier).await;
        #[cfg(not(unix))]
        services.lb.start_service(stop_rx, 1, notifier).await;
    });
    let push_task = tokio::spawn(async move {
        push_svc.start(push_stop_rx).await;
    });

    let send_get = async |path: &str| -> String {
        let mut client = loop {
            match tokio::net::TcpStream::connect(proxy_addr).await {
                Ok(s) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                },
                Err(e) => panic!("connect failed: {e}"),
            }
        };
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
        String::from_utf8_lossy(&out).into_owned()
    };

    // Initially disabled: `/metrics` proxies to backend and OnceLock is empty.
    assert_eq!(true, prom_handle.get().is_none());
    let resp = send_get("/metrics").await;
    assert_eq!(true, resp.ends_with("backend"), "{resp}");
    assert_eq!(0, push_a_hits.load(Ordering::Relaxed));

    // Enable pull metrics on `/metrics`.
    live_conf.prometheus_metrics = Some("/metrics".to_string());
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(&server_name, &live_conf)
            .unwrap()
    );
    assert_eq!(true, prom_handle.get().is_some());
    assert_eq!(true, send_get("/").await.ends_with("backend"));
    let scrape = send_get("/metrics").await;
    assert_eq!(
        true,
        scrape.contains("pingap_http_requests_total"),
        "{scrape}"
    );
    assert_eq!(0, push_a_hits.load(Ordering::Relaxed));

    // Transition pull -> push target A (30s interval wakes immediately via Notify).
    live_conf.prometheus_metrics = Some(format!(
        "http://{push_a_addr}/metrics/job/pingap?interval=30s"
    ));
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(&server_name, &live_conf)
            .unwrap()
    );
    assert_eq!(true, send_get("/metrics").await.ends_with("backend"));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while push_a_hits.load(Ordering::Relaxed) == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for first push to target A"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Retarget push A -> push B cleanly.
    live_conf.prometheus_metrics = Some(format!(
        "http://{push_b_addr}/metrics/job/pingap?interval=30s"
    ));
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(&server_name, &live_conf)
            .unwrap()
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while push_b_hits.load(Ordering::Relaxed) == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for push to retargeted endpoint B"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let b_hits_before_pull = push_b_hits.load(Ordering::Relaxed);

    // Transition push B -> pull `/_prom`.
    live_conf.prometheus_metrics = Some("/_prom".to_string());
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(&server_name, &live_conf)
            .unwrap()
    );
    let scrape = send_get("/_prom").await;
    assert_eq!(
        true,
        scrape.contains("pingap_http_requests_total"),
        "{scrape}"
    );
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(b_hits_before_pull, push_b_hits.load(Ordering::Relaxed));

    // Disable metrics `/_prom` -> None.
    live_conf.prometheus_metrics = None;
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(&server_name, &live_conf)
            .unwrap()
    );
    assert_eq!(true, send_get("/_prom").await.ends_with("backend"));

    // Invalid push URL must still be rejected cleanly without breaking runtime.
    live_conf.prometheus_metrics = Some("ftp://bad.push/metrics".to_string());
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(&server_name, &live_conf)
            .is_err()
    );
    assert_eq!(true, send_get("/_prom").await.ends_with("backend"));

    drop(_cleanup);
    let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), push_task).await;
    push_a_task.abort();
    push_b_task.abort();
}

#[cfg(feature = "tracing")]
#[tokio::test]
async fn test_prometheus_mid_request_toggle_keeps_gauge_balanced() {
    let server = new_server();
    let _ = server
        .prometheus
        .set(Arc::new(new_prometheus("mid-toggle").unwrap()));

    let in_flight = || {
        let metrics = server.prometheus.get().unwrap().metrics().unwrap();
        String::from_utf8_lossy(&metrics)
            .lines()
            .find(|line| {
                line.starts_with("pingap_http_requests_current")
                    && line.contains("location=\"\"")
            })
            .and_then(|line| line.rsplit(' ').next().map(str::to_string))
            .unwrap_or_else(|| "0".to_string())
    };

    // Case 1: Start request while disabled, enable before logging -> gauge stays 0.
    server.update_runtime_for_test(|rt| rt.prometheus_pull_path = None);
    let req = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let mock_io = Builder::new().read(req).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    server
        .early_request_filter(&mut session, &mut ctx)
        .await
        .unwrap();
    assert_eq!(false, ctx.state.counted_in_prometheus);
    assert_eq!("0", in_flight());
    server.update_runtime_for_test(|rt| {
        rt.prometheus_pull_path = Some("/metrics".to_string());
    });
    server.logging(&mut session, None, &mut ctx).await;
    assert_eq!("0", in_flight());

    // Case 2: Start request while enabled, disable before logging -> gauge returns to 0.
    let mock_io = Builder::new().read(req).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    server
        .early_request_filter(&mut session, &mut ctx)
        .await
        .unwrap();
    assert_eq!(true, ctx.state.counted_in_prometheus);
    assert_eq!("1", in_flight());
    server.update_runtime_for_test(|rt| rt.prometheus_pull_path = None);
    server.logging(&mut session, None, &mut ctx).await;
    assert_eq!("0", in_flight());
}
