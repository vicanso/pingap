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

use pingap_core::OtelTracer;
use pingap_core::{Ctx, ensure_client_ip};
use pingap_otel::propagation::Injector;
use pingap_otel::{
    KeyValue,
    trace::{Span, SpanKind, Status, Tracer},
};
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::proxy::Session;
use std::borrow::Cow;
use std::time::Duration;

#[inline]
fn method_str(method: &http::Method) -> Cow<'static, str> {
    match *method {
        http::Method::GET => Cow::Borrowed("GET"),
        http::Method::POST => Cow::Borrowed("POST"),
        http::Method::PUT => Cow::Borrowed("PUT"),
        http::Method::DELETE => Cow::Borrowed("DELETE"),
        http::Method::HEAD => Cow::Borrowed("HEAD"),
        http::Method::OPTIONS => Cow::Borrowed("OPTIONS"),
        http::Method::PATCH => Cow::Borrowed("PATCH"),
        http::Method::CONNECT => Cow::Borrowed("CONNECT"),
        http::Method::TRACE => Cow::Borrowed("TRACE"),
        _ => Cow::Owned(method.to_string()),
    }
}

#[inline]
fn start_request_span(
    tracer: &pingap_otel::global::BoxedTracer,
    cx: &pingap_otel::Context,
    header: &RequestHeader,
) -> pingap_otel::global::BoxedSpan {
    // Pingap's samplers ignore span names; start with a borrowed empty string
    // and only allocate/populate name and attributes when recording.
    let mut span = tracer
        .span_builder("")
        .with_kind(SpanKind::Server)
        .start_with_context(tracer, cx);
    if span.is_recording() {
        span.update_name(header.uri.path().to_string());
        let host = pingap_core::get_host(header).unwrap_or_default();
        span.set_attributes([
            KeyValue::new("http.method", method_str(&header.method)),
            KeyValue::new("http.url", header.uri.to_string()),
            KeyValue::new("http.host", host.to_string()),
        ]);
    }
    span
}

#[inline]
pub(crate) fn initialize_telemetry(
    name: &str,
    session: &Session,
    ctx: &mut Ctx,
) {
    // Look up the active provider once per request and reuse its pre-built
    // `http_proxy` tracer and propagator across the request lifecycle.
    if let Some(provider) = pingap_otel::get_tracer_provider(name) {
        let header = session.req_header();
        let cx = provider.extract_header_context(&header.headers);
        let tracer = provider.http_proxy_tracer().clone();
        let span = start_request_span(&tracer, &cx, header);

        let features = ctx.features.get_or_insert_default();
        features.otel_tracer = Some(
            OtelTracer::new(tracer, span)
                .with_propagator(provider.propagator_arc().clone()),
        );
    }
}

#[inline]
pub(crate) fn update_otel_cache_attrs(
    ctx: &mut Ctx,
    cache_status: &str,
    lookup_duration: Option<Duration>,
    lock_duration: Option<Duration>,
) {
    if let Some(tracer) =
        ctx.features.as_mut().and_then(|f| f.otel_tracer.as_mut())
    {
        if !tracer.http_request_span.is_recording() {
            return;
        }
        // Put into words here, for a request that is traced. It used to be
        // done by the caller for every cached response of a `tracing`
        // build, traced or not.
        let text = |duration: Option<Duration>| {
            duration
                .map(|d| pingap_util::format_duration(d).to_string())
                .unwrap_or_default()
        };
        let attrs = vec![
            KeyValue::new("cache.status", cache_status.to_string()),
            KeyValue::new("cache.lookup", text(lookup_duration)),
            KeyValue::new("cache.lock", text(lock_duration)),
        ];
        tracer.http_request_span.set_attributes(attrs);
    }
}

#[inline]
pub(crate) fn inject_telemetry_headers(
    ctx: &Ctx,
    upstream_response: &mut ResponseHeader,
) {
    if let Some(tracer) =
        ctx.features.as_ref().and_then(|f| f.otel_tracer.as_ref())
    {
        let span_context = tracer.http_request_span.span_context();
        if span_context.is_valid() {
            // Add trace ID
            let trace_hex = pingap_otel::trace_id_hex(span_context.trace_id());
            if let Ok(value) = http::HeaderValue::from_bytes(&trace_hex) {
                let _ = upstream_response.insert_header("X-Trace-Id", value);
            }
            // Add span ID
            let span_hex = pingap_otel::span_id_hex(span_context.span_id());
            if let Ok(value) = http::HeaderValue::from_bytes(&span_hex) {
                let _ = upstream_response.insert_header("X-Span-Id", value);
            }
        }
    }
}

/// Writes what a propagator hands it onto the request to the upstream.
struct UpstreamRequestInjector<'a>(&'a mut RequestHeader);

impl Injector for UpstreamRequestInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        // A propagator writes every header it knows, the ones it has
        // nothing to say in as well: an empty `tracestate` is no header
        // to send, and none to put over the one the client sent.
        if value.is_empty() {
            return;
        }
        if let Ok(name) = http::HeaderName::from_bytes(key.as_bytes()) {
            let _ = self.0.insert_header(name, value);
        }
    }
}

/// Tells the upstream which trace its work belongs to: `traceparent`, and
/// what else the configured propagators carry, for the span of this
/// attempt at the upstream - or of the request, where there is none.
///
/// The trace of a request used to end at the proxy. It read the context
/// the client sent and started its span under it, and then passed the
/// client's `traceparent` on as it was: the spans of the upstream hung
/// from the client's span, beside the proxy's and not under it.
#[inline]
pub(crate) fn inject_trace_context(
    name: &str,
    ctx: &Ctx,
    upstream_request: &mut RequestHeader,
) {
    let Some(features) = ctx.features.as_ref() else {
        return;
    };
    let (span_context, propagator) =
        match (&features.upstream_span, &features.otel_tracer) {
            (Some(span), Some(tracer)) => {
                (span.span_context(), tracer.propagator.as_deref())
            },
            (Some(span), None) => (span.span_context(), None),
            (None, Some(tracer)) => (
                tracer.http_request_span.span_context(),
                tracer.propagator.as_deref(),
            ),
            (None, None) => return,
        };
    // A span the sampler dropped is not exported, and no parent to hang
    // anything from. A client that sent a trace of its own, in whichever
    // of the formats, keeps its headers as they came: what the upstream
    // records hangs from the client's span.
    if !span_context.is_sampled()
        && ["traceparent", "uber-trace-id"]
            .iter()
            .any(|name| upstream_request.headers.contains_key(*name))
    {
        return;
    }
    // Extract `(trace_id, flags)` onto the stack before mutating headers so
    // no `String` is allocated per upstream request.
    let client_traceparent = upstream_request
        .headers
        .get("traceparent")
        .and_then(|value| value.to_str().ok())
        .and_then(pingap_otel::ClientTraceparent::parse);
    let mut injector = UpstreamRequestInjector(upstream_request);
    if let Some(propagator) = propagator {
        pingap_otel::inject_span_context_with_propagator(
            propagator,
            span_context,
            client_traceparent,
            &mut injector,
        );
    } else {
        pingap_otel::inject_span_context_with_client_for(
            name,
            span_context,
            client_traceparent,
            &mut injector,
        );
    }
}

#[inline]
pub(crate) fn finish_otel_upstream_span(ctx: &mut Ctx, is_error: bool) {
    if let Some(mut span) =
        ctx.features.as_mut().and_then(|f| f.upstream_span.take())
    {
        if span.is_recording() {
            // Through the getters: a phase that never finished still holds
            // its start marker, a negative number.
            span.set_attributes([
                KeyValue::new("upstream.addr", ctx.upstream.address.clone()),
                KeyValue::new("upstream.reused", ctx.upstream.reused),
                KeyValue::new(
                    "upstream.connect_time",
                    ctx.get_upstream_connect_time().unwrap_or_default() as i64,
                ),
                KeyValue::new(
                    "upstream.processing_time",
                    ctx.get_upstream_processing_time().unwrap_or_default()
                        as i64,
                ),
                KeyValue::new(
                    "upstream.response_time",
                    ctx.get_upstream_response_time().unwrap_or_default() as i64,
                ),
            ]);
            if is_error {
                span.set_status(Status::error(""));
            }
        }
        span.end();
    }
}

#[inline]
pub(crate) fn set_otel_request_attrs(session: &Session, ctx: &mut Ctx) {
    // Bail out before touching client_ip when there is no tracer to annotate,
    // or when the span is not recording (unsampled).
    let Some(is_recording) = ctx
        .features
        .as_ref()
        .and_then(|f| f.otel_tracer.as_ref())
        .map(|tracer| tracer.http_request_span.is_recording())
    else {
        return;
    };
    if !is_recording {
        if let Some(tracer) =
            ctx.features.as_mut().and_then(|f| f.otel_tracer.as_mut())
        {
            tracer.http_request_span.end();
        }
        return;
    }

    // Resolve IP (and any other ctx fields we need) before taking a mutable
    // borrow of `features` / the tracer — otherwise `ensure_client_ip` conflicts.
    let ip = ensure_client_ip(session, ctx).to_string();
    let status = ctx.state.status.unwrap_or_default().as_u16() as i64;
    let location = if ctx.upstream.location.is_empty() {
        None
    } else {
        Some(ctx.upstream.location.clone())
    };
    let body_size = session.body_bytes_sent() as i64;
    let llm_usage = ctx.features.as_ref().and_then(|f| f.llm_usage);

    if let Some(features) = ctx.features.as_mut()
        && let Some(ref mut tracer) = features.otel_tracer.as_mut()
    {
        let mut attrs = vec![
            KeyValue::new("http.client_ip", ip),
            KeyValue::new("http.status_code", status),
            KeyValue::new("http.response.body.size", body_size),
        ];
        if let Some(location) = location {
            attrs.push(KeyValue::new("http.location", location));
        }
        if let Some(usage) = llm_usage {
            if let Some(prompt) = usage.prompt_tokens {
                attrs.push(KeyValue::new(
                    "gen_ai.usage.input_tokens",
                    i64::try_from(prompt).unwrap_or(i64::MAX),
                ));
            }
            if let Some(completion) = usage.completion_tokens {
                attrs.push(KeyValue::new(
                    "gen_ai.usage.output_tokens",
                    i64::try_from(completion).unwrap_or(i64::MAX),
                ));
            }
            if let Some(total) = usage.total_tokens {
                attrs.push(KeyValue::new(
                    "gen_ai.usage.total_tokens",
                    i64::try_from(total).unwrap_or(i64::MAX),
                ));
            }
        }

        tracer.http_request_span.set_attributes(attrs);
        tracer.http_request_span.end()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        finish_otel_upstream_span, initialize_telemetry,
        inject_telemetry_headers, inject_trace_context, set_otel_request_attrs,
        update_otel_cache_attrs,
    };
    use pingap_core::{Ctx, Features, OtelTracer};
    use pingap_otel::global::BoxedTracer;
    use pingap_otel::trace::{
        Span, SpanBuilder, SpanContext, SpanId, Status, TraceFlags, TraceId,
        TraceState, Tracer,
    };
    use pingap_otel::{Context as OtelContext, KeyValue};
    use pingora::http::{RequestHeader, ResponseHeader};
    use pingora::proxy::Session;
    use pretty_assertions::assert_eq;
    use std::borrow::Cow;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime};
    use tokio_test::io::Builder;

    #[derive(Clone, Default)]
    struct RecordedSpanState {
        name: String,
        ended: bool,
        attrs: Vec<KeyValue>,
        status: Status,
    }

    struct RecordingSpan {
        context: SpanContext,
        recording: bool,
        state: Arc<Mutex<RecordedSpanState>>,
    }

    type RecordedSpans = Arc<Mutex<Vec<Arc<Mutex<RecordedSpanState>>>>>;

    struct RecordingTracer {
        recording: bool,
        spans: RecordedSpans,
    }

    impl RecordingTracer {
        fn create() -> (BoxedTracer, RecordedSpans) {
            Self::create_with_recording(true)
        }

        fn create_with_recording(
            recording: bool,
        ) -> (BoxedTracer, RecordedSpans) {
            let spans = Arc::new(Mutex::new(Vec::new()));
            let tracer = BoxedTracer::new(Box::new(Self {
                recording,
                spans: spans.clone(),
            }));
            (tracer, spans)
        }
    }

    impl Tracer for RecordingTracer {
        type Span = RecordingSpan;

        fn build_with_context(
            &self,
            builder: SpanBuilder,
            _parent_cx: &OtelContext,
        ) -> Self::Span {
            let state = Arc::new(Mutex::new(RecordedSpanState {
                name: builder.name.into_owned(),
                ..RecordedSpanState::default()
            }));
            self.spans.lock().unwrap().push(state.clone());
            let flags = if self.recording {
                TraceFlags::SAMPLED
            } else {
                TraceFlags::default()
            };
            RecordingSpan {
                context: SpanContext::new(
                    TraceId::from(1),
                    SpanId::from(2),
                    flags,
                    false,
                    TraceState::default(),
                ),
                recording: self.recording,
                state,
            }
        }
    }

    impl Span for RecordingSpan {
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
            self.recording
        }

        fn set_attribute(&mut self, attribute: KeyValue) {
            self.state.lock().unwrap().attrs.push(attribute);
        }

        fn set_status(&mut self, status: Status) {
            self.state.lock().unwrap().status = status;
        }

        fn update_name<T>(&mut self, new_name: T)
        where
            T: Into<Cow<'static, str>>,
        {
            if self.recording {
                self.state.lock().unwrap().name = new_name.into().into_owned();
            }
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

    fn request_with_traceparent() -> RequestHeader {
        let mut request = match RequestHeader::build("GET", b"/", None) {
            Ok(request) => request,
            Err(err) => panic!("{err}"),
        };
        match request.insert_header("traceparent", "00-abc") {
            Ok(()) => {},
            Err(err) => panic!("{err}"),
        }
        request
    }

    fn traceparent(request: &RequestHeader) -> Option<&str> {
        request
            .headers
            .get("traceparent")
            .and_then(|value| value.to_str().ok())
    }

    /// No provider, and a context that has features but no span: the
    /// headers the client sent stay, and nothing is added on the way out.
    #[test]
    fn test_no_tracer_leaves_headers_where_they_were() {
        let ctx = Ctx::default();
        let mut request = request_with_traceparent();
        inject_trace_context("test", &ctx, &mut request);
        assert_eq!(Some("00-abc"), traceparent(&request));

        let mut traced = Ctx {
            features: Some(Box::new(Features::default())),
            ..Ctx::default()
        };
        inject_trace_context("test", &traced, &mut request);
        assert_eq!(Some("00-abc"), traceparent(&request));

        let mut response = match ResponseHeader::build(200, None) {
            Ok(response) => response,
            Err(err) => panic!("{err}"),
        };
        inject_telemetry_headers(&ctx, &mut response);
        inject_telemetry_headers(&traced, &mut response);
        assert_eq!(true, response.headers.get("x-trace-id").is_none());
        assert_eq!(true, response.headers.get("x-span-id").is_none());

        update_otel_cache_attrs(
            &mut traced,
            "hit",
            Some(Duration::from_millis(3)),
            None,
        );
        finish_otel_upstream_span(&mut traced, false);
    }

    #[test]
    fn test_finish_otel_upstream_span_sets_attrs_and_status() {
        let (tracer, spans) = RecordingTracer::create();
        let ok_span = tracer.start("upstream-ok");
        let mut ctx = Ctx {
            features: Some(Box::new(Features {
                upstream_span: Some(ok_span),
                ..Features::default()
            })),
            ..Ctx::default()
        };
        ctx.upstream.address = "127.0.0.1:8080".into();
        ctx.upstream.reused = true;
        ctx.timing.upstream_connect = Some(3);
        ctx.timing.upstream_processing = Some(12);
        ctx.timing.upstream_response = Some(20);

        finish_otel_upstream_span(&mut ctx, false);
        assert_eq!(
            true,
            ctx.features.as_ref().unwrap().upstream_span.is_none()
        );
        {
            let recorded = spans.lock().unwrap();
            let state = recorded[0].lock().unwrap();
            assert_eq!(true, state.ended);
            assert_eq!(Status::Unset, state.status);
            assert_eq!(
                vec![
                    KeyValue::new("upstream.addr", "127.0.0.1:8080"),
                    KeyValue::new("upstream.reused", true),
                    KeyValue::new("upstream.connect_time", 3_i64),
                    KeyValue::new("upstream.processing_time", 12_i64),
                    KeyValue::new("upstream.response_time", 20_i64),
                ],
                state.attrs
            );
        }

        // Unfinished phase markers (negative start markers) clamp safely to 0
        // and error status is recorded when `is_error` is true.
        let err_span = tracer.start("upstream-err");
        let mut err_ctx = Ctx {
            features: Some(Box::new(Features {
                upstream_span: Some(err_span),
                ..Features::default()
            })),
            ..Ctx::default()
        };
        err_ctx.upstream.address = "127.0.0.1:8081".into();
        err_ctx.timing.upstream_connect = Some(4);
        err_ctx.timing.upstream_processing = Some(-5);
        finish_otel_upstream_span(&mut err_ctx, true);
        assert_eq!(
            true,
            err_ctx.features.as_ref().unwrap().upstream_span.is_none()
        );
        {
            let recorded = spans.lock().unwrap();
            let state = recorded[1].lock().unwrap();
            assert_eq!(true, state.ended);
            assert!(matches!(state.status, Status::Error { .. }));
            assert_eq!(
                vec![
                    KeyValue::new("upstream.addr", "127.0.0.1:8081"),
                    KeyValue::new("upstream.reused", false),
                    KeyValue::new("upstream.connect_time", 4_i64),
                    KeyValue::new("upstream.processing_time", 0_i64),
                    KeyValue::new("upstream.response_time", 0_i64),
                ],
                state.attrs
            );
        }
    }

    /// A name with no provider does not start a span, and the request
    /// attributes are not touched either.
    #[tokio::test]
    async fn test_no_tracer_does_not_start_one() {
        let input = "GET / HTTP/1.1\r\nHost: github.com\r\n\r\n";
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        match session.read_request().await {
            Ok(_) => {},
            Err(err) => panic!("{err}"),
        }
        let mut ctx = Ctx::default();
        initialize_telemetry(
            "pingap-proxy-no-such-provider",
            &session,
            &mut ctx,
        );
        assert_eq!(true, ctx.features.is_none());
        set_otel_request_attrs(&session, &mut ctx);
        assert_eq!(true, ctx.features.is_none());
    }

    #[tokio::test]
    async fn test_unsampled_and_sampled_span_lifecycle() {
        use super::start_request_span;

        for recording in [false, true] {
            let input = "GET /items?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
            let mock_io = Builder::new().read(input.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();

            let (tracer, spans) =
                RecordingTracer::create_with_recording(recording);
            let req_span = start_request_span(
                &tracer,
                &OtelContext::new(),
                session.req_header(),
            );
            let upstream_span = tracer.start("upstream");
            let mut ctx = Ctx {
                features: Some(Box::new(Features {
                    otel_tracer: Some(OtelTracer::new(
                        Arc::new(tracer),
                        req_span,
                    )),
                    upstream_span: Some(upstream_span),
                    ..Features::default()
                })),
                ..Ctx::default()
            };
            ctx.upstream.address = "127.0.0.1:8080".into();
            ctx.upstream.location = "api".into();
            ctx.state.status = Some(http::StatusCode::OK);

            // `OtelTracer` stays stored and span context stays valid for
            // propagation headers regardless of sampling.
            let mut response = ResponseHeader::build(200, None).unwrap();
            inject_telemetry_headers(&ctx, &mut response);
            assert_eq!(true, response.headers.get("x-trace-id").is_some());
            assert_eq!(true, response.headers.get("x-span-id").is_some());

            update_otel_cache_attrs(
                &mut ctx,
                "hit",
                Some(Duration::from_millis(2)),
                None,
            );
            finish_otel_upstream_span(&mut ctx, true);
            set_otel_request_attrs(&session, &mut ctx);

            let recorded = spans.lock().unwrap();
            assert_eq!(2, recorded.len());
            let req_state = recorded[0].lock().unwrap();
            let up_state = recorded[1].lock().unwrap();
            assert_eq!(true, req_state.ended);
            assert_eq!(true, up_state.ended);
            if recording {
                assert_eq!("/items", req_state.name);
                assert_eq!(false, req_state.attrs.is_empty());
                assert_eq!(false, up_state.attrs.is_empty());
                assert!(matches!(up_state.status, Status::Error { .. }));
            } else {
                assert_eq!("", req_state.name);
                assert_eq!(true, req_state.attrs.is_empty());
                assert_eq!(true, up_state.attrs.is_empty());
                assert_eq!(Status::Unset, up_state.status);
            }
        }
    }

    #[tokio::test]
    async fn test_otel_records_llm_usage_attrs() {
        use super::start_request_span;

        let input = "POST /v1/chat/completions HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let (tracer, spans) = RecordingTracer::create_with_recording(true);
        let req_span = start_request_span(
            &tracer,
            &OtelContext::new(),
            session.req_header(),
        );
        let mut ctx = Ctx {
            features: Some(Box::new(Features {
                otel_tracer: Some(OtelTracer::new(Arc::new(tracer), req_span)),
                llm_usage: Some(pingap_core::LlmTokenUsage {
                    prompt_tokens: Some(12),
                    completion_tokens: Some(34),
                    total_tokens: Some(46),
                }),
                ..Features::default()
            })),
            ..Ctx::default()
        };
        ctx.state.status = Some(http::StatusCode::OK);
        set_otel_request_attrs(&session, &mut ctx);

        let recorded = spans.lock().unwrap();
        let req_state = recorded[0].lock().unwrap();
        assert_eq!(
            true,
            req_state
                .attrs
                .contains(&KeyValue::new("gen_ai.usage.input_tokens", 12_i64))
        );
        assert_eq!(
            true,
            req_state
                .attrs
                .contains(&KeyValue::new("gen_ai.usage.output_tokens", 34_i64))
        );
        assert_eq!(
            true,
            req_state
                .attrs
                .contains(&KeyValue::new("gen_ai.usage.total_tokens", 46_i64))
        );
    }

    #[tokio::test]
    async fn test_otel_llm_usage_none_partial_and_u64_max_clamping() {
        use super::start_request_span;

        let run_case = async |llm_usage: Option<pingap_core::LlmTokenUsage>| {
            let input = "POST /v1/chat/completions HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
            let mock_io = Builder::new().read(input.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();

            let (tracer, spans) = RecordingTracer::create_with_recording(true);
            let req_span = start_request_span(
                &tracer,
                &OtelContext::new(),
                session.req_header(),
            );
            let mut ctx = Ctx {
                features: Some(Box::new(Features {
                    otel_tracer: Some(OtelTracer::new(
                        Arc::new(tracer),
                        req_span,
                    )),
                    llm_usage,
                    ..Features::default()
                })),
                ..Ctx::default()
            };
            ctx.state.status = Some(http::StatusCode::OK);
            set_otel_request_attrs(&session, &mut ctx);

            let recorded = spans.lock().unwrap();
            let req_state = recorded[0].lock().unwrap();
            req_state.attrs.clone()
        };

        // 1. `llm_usage: None` emits zero `gen_ai.usage.*` attributes.
        let none_attrs = run_case(None).await;
        assert_eq!(
            0,
            none_attrs
                .iter()
                .filter(|kv| kv.key.as_str().starts_with("gen_ai.usage."))
                .count()
        );

        // 2. Partial `Some`/`None` records only the `Some` attributes.
        let partial_attrs = run_case(Some(pingap_core::LlmTokenUsage {
            prompt_tokens: Some(15),
            completion_tokens: None,
            total_tokens: Some(15),
        }))
        .await;
        assert!(
            partial_attrs
                .contains(&KeyValue::new("gen_ai.usage.input_tokens", 15_i64))
        );
        assert!(
            !partial_attrs
                .iter()
                .any(|kv| kv.key.as_str() == "gen_ai.usage.output_tokens")
        );
        assert!(
            partial_attrs
                .contains(&KeyValue::new("gen_ai.usage.total_tokens", 15_i64))
        );

        let completion_only_attrs =
            run_case(Some(pingap_core::LlmTokenUsage {
                prompt_tokens: None,
                completion_tokens: Some(7),
                total_tokens: None,
            }))
            .await;
        assert!(
            !completion_only_attrs
                .iter()
                .any(|kv| kv.key.as_str() == "gen_ai.usage.input_tokens")
        );
        assert!(
            completion_only_attrs
                .contains(&KeyValue::new("gen_ai.usage.output_tokens", 7_i64))
        );
        assert!(
            !completion_only_attrs
                .iter()
                .any(|kv| kv.key.as_str() == "gen_ai.usage.total_tokens")
        );

        // 3. `u64::MAX` clamps cleanly to `i64::MAX`.
        let clamped_attrs = run_case(Some(pingap_core::LlmTokenUsage {
            prompt_tokens: Some(u64::MAX),
            completion_tokens: Some(u64::MAX),
            total_tokens: Some(u64::MAX),
        }))
        .await;
        assert!(
            clamped_attrs.contains(&KeyValue::new(
                "gen_ai.usage.input_tokens",
                i64::MAX
            ))
        );
        assert!(
            clamped_attrs.contains(&KeyValue::new(
                "gen_ai.usage.output_tokens",
                i64::MAX
            ))
        );
        assert!(
            clamped_attrs.contains(&KeyValue::new(
                "gen_ai.usage.total_tokens",
                i64::MAX
            ))
        );
    }

    #[tokio::test]
    async fn test_initialize_telemetry_cached_provider_and_stack_hex_injection()
    {
        const SRV: &str = "proxy-tracing-hotpath-test";
        struct Cleanup(&'static str);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = pingap_otel::remove_server_tracer(self.0);
            }
        }
        let _cleanup = Cleanup(SRV);

        // 1. Sampled provider: single lookup populates cached tracer + propagator
        //    and injects hex headers and propagated trace context cleanly.
        assert_eq!(
            Ok(true),
            pingap_otel::reload_server_tracer(
                SRV,
                Some("http://127.0.0.1:4317?jaeger=1&sampler=always_on")
            )
        );
        let provider =
            pingap_otel::get_tracer_provider(SRV).expect("active provider");

        let input = "POST /v1/models HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let mut ctx = Ctx::default();
        initialize_telemetry(SRV, &session, &mut ctx);
        let otel = ctx
            .features
            .as_ref()
            .and_then(|f| f.otel_tracer.as_ref())
            .expect("otel_tracer initialized");
        assert_eq!(
            true,
            Arc::ptr_eq(&otel.tracer, provider.http_proxy_tracer())
        );
        assert_eq!(
            true,
            otel.propagator
                .as_ref()
                .is_some_and(|p| Arc::ptr_eq(p, provider.propagator_arc()))
        );
        assert_eq!(true, otel.http_request_span.is_recording());

        let expected_trace_id =
            otel.http_request_span.span_context().trace_id().to_string();
        let expected_span_id =
            otel.http_request_span.span_context().span_id().to_string();

        let mut resp = ResponseHeader::build(200, None).unwrap();
        inject_telemetry_headers(&ctx, &mut resp);
        assert_eq!(
            Some(expected_trace_id.as_str()),
            resp.headers.get("x-trace-id").and_then(|v| v.to_str().ok())
        );
        assert_eq!(
            Some(expected_span_id.as_str()),
            resp.headers.get("x-span-id").and_then(|v| v.to_str().ok())
        );

        let mut upstream_req =
            RequestHeader::build("POST", b"/v1/models", None).unwrap();
        inject_trace_context("unrelated-name", &ctx, &mut upstream_req);
        assert_eq!(
            Some(
                format!("00-{expected_trace_id}-{expected_span_id}-01")
                    .as_str()
            ),
            traceparent(&upstream_req)
        );
        // Cached Jaeger propagator on `OtelTracer` was used without looking up `SRV`.
        assert_eq!(true, upstream_req.headers.contains_key("uber-trace-id"));

        // 2. Unsampled provider (`always_off`): non-recording request + upstream spans
        //    still produce valid propagated context (preserving client `traceparent`
        //    when present, or injecting `-00` when starting a trace).
        assert_eq!(
            Ok(true),
            pingap_otel::reload_server_tracer(
                SRV,
                Some("http://127.0.0.1:4317?sampler=always_off")
            )
        );
        let input_unsampled =
            "GET /health HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let mock_io2 = Builder::new().read(input_unsampled.as_bytes()).build();
        let mut session2 = Session::new_h1(Box::new(mock_io2));
        session2.read_request().await.unwrap();

        let mut ctx2 = Ctx::default();
        initialize_telemetry(SRV, &session2, &mut ctx2);
        let otel2 = ctx2
            .features
            .as_ref()
            .and_then(|f| f.otel_tracer.as_ref())
            .expect("unsampled otel_tracer initialized");
        assert_eq!(false, otel2.http_request_span.is_recording());
        let up_span = otel2.new_upstream_span("");
        assert_eq!(false, up_span.is_recording());
        let up_sc = up_span.span_context().clone();
        assert_eq!(true, up_sc.is_valid());
        assert_eq!(false, up_sc.is_sampled());
        ctx2.features.as_mut().unwrap().upstream_span = Some(up_span);

        let mut upstream_no_client =
            RequestHeader::build("GET", b"/health", None).unwrap();
        inject_trace_context(SRV, &ctx2, &mut upstream_no_client);
        assert_eq!(
            Some(
                format!("00-{}-{}-00", up_sc.trace_id(), up_sc.span_id())
                    .as_str()
            ),
            traceparent(&upstream_no_client)
        );

        let client_tp = format!("00-{}-b7ad6b7169203331-01", up_sc.trace_id());
        let mut upstream_with_client =
            RequestHeader::build("GET", b"/health", None).unwrap();
        upstream_with_client
            .insert_header("traceparent", client_tp.as_str())
            .unwrap();
        inject_trace_context(SRV, &ctx2, &mut upstream_with_client);
        assert_eq!(
            Some(client_tp.as_str()),
            traceparent(&upstream_with_client)
        );
    }
}
