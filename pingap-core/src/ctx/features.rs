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

use ahash::AHashMap;
use bytes::Bytes;
use http::StatusCode;
#[cfg(feature = "tracing")]
use opentelemetry::{
    Context,
    global::{BoxedSpan, BoxedTracer},
    propagation::TextMapCompositePropagator,
    trace::{Span, SpanKind, TraceContextExt, Tracer},
};
use pingora::http::RequestHeader;
use pingora::proxy::Session;
use std::any::Any;
#[cfg(feature = "tracing")]
use std::borrow::Cow;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Where a plugin that changes the response does it: on the response as
/// the upstream sent it, or on the response as it goes to the client.
#[derive(PartialEq)]
pub enum ModifiedMode {
    /// In the upstream response filter, before the response is cached: a
    /// response served from the cache has the change stored with it.
    Upstream,
    /// In the response filter, on the response of the upstream or of the
    /// cache as it goes to the client; nothing of it is stored in the
    /// cache. Whether a response a plugin wrote, or the proxy's error
    /// page, gets it too is the plugin's to say (`always` of
    /// `response_headers`).
    Response,
}

impl From<&str> for ModifiedMode {
    fn from(value: &str) -> Self {
        match value {
            "upstream" => ModifiedMode::Upstream,
            _ => ModifiedMode::Response,
        }
    }
}

/// Trait for modifying the response body.
pub trait ModifyResponseBody: Sync + Send {
    /// Handles the modification of response body data.
    fn handle(
        &mut self,
        session: &Session,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<()>;
    /// Returns `true` when body processing failed open and any active HTTP
    /// cache write for this response should be aborted.
    fn should_disable_cache(&self) -> bool {
        false
    }
    /// Returns the name of the modifier.
    fn name(&self) -> &str {
        "unknown"
    }
}

/// What a plugin does with the body of the request as it is passed on to
/// the upstream: looks at it (a digest to check) or keeps a copy of it (a
/// mirror). It does not change it.
///
/// Set by the plugin at its request step
/// ([`Ctx::add_request_body_handler`](crate::Ctx::add_request_body_handler))
/// and called by the proxy for each chunk. A request the upstream is never
/// asked for - answered by a later plugin, or from the cache - has its body
/// passed to nobody, and the handler is not called.
pub trait HandleRequestBody: Sync + Send {
    /// A chunk of the body, `None` where there is none, and whether it is
    /// the last. An error ends the request, and the upstream is not sent
    /// this chunk.
    ///
    /// The end is not always said. A request that turns out to have no
    /// body may get one call with `end_of_stream` or none at all (pingora
    /// sends the header of such a request to an HTTP/2 upstream as its
    /// end, and passes nothing through the filter). And a body with a
    /// `Content-Length` is complete for the upstream once that many bytes
    /// are out, which may be well before a client over HTTP/2 ends its
    /// stream. Whoever has to act when the body is complete goes by the
    /// length the request declares, not by this flag alone.
    fn handle(
        &mut self,
        body: Option<&bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<()>;
    /// The upstream is tried again: the body comes from its first byte
    /// once more, what pingora has kept of it and then the rest.
    fn restart(&mut self);
}

/// A limit on how fast a response body is sent: so many bytes a second,
/// once the first `after` of them are out.
///
/// It is kept by what has been sent and how long that has taken, not by
/// a pause per chunk: the time the sending itself takes is part of the
/// time a body is given, so a client that reads slowly is not slowed
/// down a second time. Time that was not used is not saved up.
#[derive(Debug, Clone)]
pub struct BodyPace {
    rate: u64,
    after: u64,
    sent: u64,
    /// When the first byte past `after` was about to be sent.
    limited_since: Option<Instant>,
}

impl BodyPace {
    /// `rate` bytes a second, at least one; the first `after` bytes as
    /// fast as they go.
    pub fn new(rate: u64, after: u64) -> Self {
        Self {
            rate: rate.max(1),
            after,
            sent: 0,
            limited_since: None,
        }
    }

    /// How long to wait after a chunk of `len` bytes, for it and what
    /// went before it to have taken their time at the rate: `None` when
    /// the body is on time, or not limited yet. For whoever writes the
    /// chunks itself, and asks between one and the next.
    pub fn delay(&mut self, len: usize) -> Option<Duration> {
        self.delay_at(len, Instant::now())
    }

    /// How long to wait before a chunk of `len` bytes, for what went
    /// before it to have taken its time: nothing for the first chunk,
    /// which is how a body that is written in one piece is not held back
    /// at all. For whoever is asked before a chunk is written, and has
    /// the wait done for it (the proxy, by pingora).
    pub fn delay_before(&mut self, len: usize) -> Option<Duration> {
        self.delay_before_at(len, Instant::now())
    }

    fn delay_at(&mut self, len: usize, now: Instant) -> Option<Duration> {
        self.count(len, now);
        self.owed(now)
    }

    fn delay_before_at(
        &mut self,
        len: usize,
        now: Instant,
    ) -> Option<Duration> {
        let owed = self.owed(now);
        self.count(len, now);
        owed
    }

    fn count(&mut self, len: usize, now: Instant) {
        self.sent = self.sent.saturating_add(len as u64);
        if self.sent > self.after {
            self.limited_since.get_or_insert(now);
        }
    }

    /// The time that what has been counted is still to take.
    fn owed(&mut self, now: Instant) -> Option<Duration> {
        let limited = self.sent.checked_sub(self.after).filter(|n| *n > 0)?;
        let since = self.limited_since?;
        // What the limited part of the body is given, at the rate.
        let due = Duration::from_secs_f64(limited as f64 / self.rate as f64);
        let taken = now.saturating_duration_since(since);
        if taken > due {
            // Behind, which is the client's doing. The time it did not
            // use is not kept for it: counted from the start, a body that
            // stood still for a minute could then go out a minute's worth
            // at once.
            self.limited_since = now.checked_sub(due);
            return None;
        }
        Some(due - taken).filter(|delay| !delay.is_zero())
    }
}

/// Optional features like tracing, plugins, and response modifications.
#[derive(Default)]
pub struct Features {
    /// A map of custom variables for request processing.
    pub variables: Option<AHashMap<String, String>>,
    /// The uri the client asked for, when the location has rewritten it.
    /// A plugin that sends the client somewhere relative to where it is
    /// (the `directory` plugin, adding the closing slash) goes by this:
    /// the rewritten path is the upstream's, not the browser's.
    pub original_uri: Option<http::Uri>,
    /// A list of plugin names and their processing times in milliseconds.
    pub plugin_processing_times: Option<Vec<(Arc<str>, u32)>>,
    /// Statistics about response compression.
    pub compression_stat: Option<CompressionStat>,
    /// A map of plugin names and their response body handlers.
    pub modify_body_handlers:
        Option<AHashMap<String, Box<dyn ModifyResponseBody>>>,
    /// What a plugin settled at one step of a request and goes by again
    /// at a later one, under a name of its own: see
    /// [`Ctx::set_plugin_note`](crate::Ctx::set_plugin_note).
    pub plugin_notes: Option<Vec<(String, &'static str)>>,
    /// What a plugin keeps for a later step of a request that a note
    /// cannot say, under a name of its own: see
    /// [`Ctx::set_plugin_value`](crate::Ctx::set_plugin_value).
    pub plugin_values: Option<Vec<(String, Box<dyn Any + Send + Sync>)>>,
    /// What plugins do with the body of the request as it passes, see
    /// [`HandleRequestBody`].
    pub request_body_handlers: Option<Vec<Box<dyn HandleRequestBody>>>,
    /// How fast the body of the response is sent, where a plugin limits
    /// that (`bandwidth_limit`): gone by wherever a body is written, for
    /// a response from the upstream or the cache as for a file a plugin
    /// sends itself.
    pub body_pace: Option<BodyPace>,
    /// A plugin reads the body of the answer to this request on its way
    /// to the client and has to have it as the upstream sends it: see
    /// [`Ctx::keep_response_body_plain`](crate::Ctx::keep_response_body_plain).
    pub plain_response_body: Option<PlainBody>,
    /// Token consumption extracted from an upstream LLM response or SSE stream.
    pub llm_usage: Option<LlmTokenUsage>,
    /// Requested LLM model extracted from request header, path, or JSON body.
    pub llm_model: Option<Arc<str>>,
    /// OpenTelemetry tracer for distributed tracing (available with the "tracing" feature).
    #[cfg(feature = "tracing")]
    pub otel_tracer: Option<OtelTracer>,
    /// OpenTelemetry span for the upstream request (available with the "tracing" feature).
    #[cfg(feature = "tracing")]
    pub upstream_span: Option<BoxedSpan>,
}

/// Token consumption extracted from an upstream LLM response or SSE stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LlmTokenUsage {
    /// Prompt or input token count, when reported by the upstream model.
    pub prompt_tokens: Option<u64>,
    /// Completion or output token count, when reported by the upstream model.
    pub completion_tokens: Option<u64>,
    /// Total token count (`prompt + completion` or explicit upstream total).
    pub total_tokens: Option<u64>,
}

/// Action requested by an [`UpstreamAttemptHook`] when inspecting an upstream HTTP status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamAttemptAction {
    /// Take no retry action for this hook.
    None,
    /// Retry the request (including buffered non-idempotent `POST` requests)
    /// with a fresh upstream credential without penalizing the backend address.
    RetryWithFreshCredential,
}

/// Per-request hook invoked on every upstream attempt before headers are sent
/// and when the upstream response status arrives.
pub trait UpstreamAttemptHook: Send + Sync {
    /// Mutates `upstream_request` right before it is sent on the current
    /// attempt targeting `upstream_name`.
    fn prepare_upstream_request(
        &mut self,
        upstream_name: &str,
        upstream_request: &mut RequestHeader,
    ) -> pingora::Result<()>;

    /// Optionally produces a per-attempt replacement request body for
    /// `upstream_name`.
    ///
    /// Returning `Some(body)` overrides any earlier hook output or
    /// `request_body_override` for the current upstream attempt only; subsequent
    /// hooks on the same attempt receive the updated bytes in `current_body`.
    fn prepare_upstream_body(
        &mut self,
        upstream_name: &str,
        current_body: Option<&[u8]>,
    ) -> Option<Bytes> {
        let _ = (upstream_name, current_body);
        None
    }

    /// Inspects the upstream HTTP `status` returned by `upstream_name` before
    /// body processing and returns whether the proxy should retry with a fresh
    /// credential.
    fn on_upstream_status(
        &mut self,
        upstream_name: &str,
        status: StatusCode,
    ) -> UpstreamAttemptAction {
        let _ = (upstream_name, status);
        UpstreamAttemptAction::None
    }
}

/// The responses whose body a plugin reads, see
/// [`Ctx::keep_response_body_plain`](crate::Ctx::keep_response_body_plain).
#[derive(Debug, Clone, PartialEq)]
pub enum PlainBody {
    /// Whatever the response is.
    Any,
    /// Those of these content types: prefixes, in lower case.
    Types(Vec<String>),
}

#[derive(Default)]
/// Statistics about response compression operations.
pub struct CompressionStat {
    /// The algorithm used for compression (e.g., "gzip", "br").
    pub algorithm: String,
    /// The size of the data before compression in bytes.
    pub in_bytes: usize,
    /// The size of the data after compression in bytes.
    pub out_bytes: usize,
    /// The time taken to perform the compression operation.
    pub duration: Duration,
}

impl CompressionStat {
    /// Calculates the compression ratio.
    pub fn ratio(&self) -> f64 {
        if self.out_bytes == 0 {
            return 0.0;
        }
        (self.in_bytes as f64) / (self.out_bytes as f64)
    }
}

/// A wrapper for OpenTelemetry tracing components.
#[cfg(feature = "tracing")]
pub struct OtelTracer {
    /// The cached shared tracer instance.
    pub tracer: Arc<BoxedTracer>,
    /// The main span for the incoming HTTP request.
    pub http_request_span: BoxedSpan,
    /// Optional composite propagator cached from the tracer provider.
    pub propagator: Option<Arc<TextMapCompositePropagator>>,
}

#[cfg(feature = "tracing")]
impl OtelTracer {
    /// Creates an [`OtelTracer`] for a request span without a cached propagator.
    #[inline]
    pub fn new(tracer: Arc<BoxedTracer>, http_request_span: BoxedSpan) -> Self {
        Self {
            tracer,
            http_request_span,
            propagator: None,
        }
    }

    /// Attaches the cached composite propagator from the active tracer provider.
    #[inline]
    #[must_use]
    pub fn with_propagator(
        mut self,
        propagator: Arc<TextMapCompositePropagator>,
    ) -> Self {
        self.propagator = Some(propagator);
        self
    }

    /// Creates a new child span for an upstream request.
    #[inline]
    pub fn new_upstream_span(
        &self,
        name: impl Into<Cow<'static, str>>,
    ) -> BoxedSpan {
        self.tracer
            .span_builder(name)
            .with_kind(SpanKind::Client)
            .start_with_context(
                &*self.tracer,
                // Set the parent span context to link this upstream span with the main request span.
                &Context::current().with_remote_span_context(
                    self.http_request_span.span_context().clone(),
                ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    /// A body is held to its rate by what has gone out and how long that
    /// took, once the part that is free of it is past.
    #[test]
    fn test_body_pace() {
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let ms = |delay: Option<Duration>| delay.map(|d| d.as_millis());

        // 1000 bytes a second, from the first byte.
        let mut pace = BodyPace::new(1000, 0);
        assert_eq!(Some(500), ms(pace.delay_at(500, at(0))));
        // On time after the wait: only the new chunk is owed.
        assert_eq!(Some(500), ms(pace.delay_at(500, at(500))));
        // A client that took its time has used it up already.
        assert_eq!(None, ms(pace.delay_at(1000, at(5000))));
        // And is not let run ahead by that afterwards: three thousand
        // more bytes are three more seconds.
        assert_eq!(Some(3000), ms(pace.delay_at(3000, at(5000))));

        // The first 2000 bytes as fast as they go.
        let mut pace = BodyPace::new(1000, 2000);
        assert_eq!(None, ms(pace.delay_at(1500, at(0))));
        // 500 of these are free, 500 are not.
        assert_eq!(Some(500), ms(pace.delay_at(1000, at(10))));
        assert_eq!(Some(1000), ms(pace.delay_at(1000, at(510))));

        // No rate at all is the slowest there is, not a division by zero.
        let mut pace = BodyPace::new(0, 0);
        assert_eq!(Some(2000), ms(pace.delay_at(2, at(0))));
        // An empty chunk asks for nothing.
        let mut pace = BodyPace::new(1000, 0);
        assert_eq!(None, ms(pace.delay_at(0, at(0))));

        // Asked before a chunk: the wait is for what went before it.
        let mut pace = BodyPace::new(1000, 0);
        // nothing went before the first, however large it is
        assert_eq!(None, ms(pace.delay_before_at(2000, at(0))));
        assert_eq!(Some(2000), ms(pace.delay_before_at(500, at(0))));
        // half a second later the 500 are paid for
        assert_eq!(Some(500), ms(pace.delay_before_at(500, at(2000))));
        assert_eq!(None, ms(pace.delay_before_at(500, at(3000))));
        // a client that took its time owes nothing, and is not let run
        // ahead afterwards
        assert_eq!(None, ms(pace.delay_before_at(1000, at(9000))));
        assert_eq!(Some(1000), ms(pace.delay_before_at(1, at(9000))));
        // with the first bytes free
        let mut pace = BodyPace::new(1000, 2000);
        assert_eq!(None, ms(pace.delay_before_at(1500, at(0))));
        assert_eq!(None, ms(pace.delay_before_at(1000, at(0))));
        assert_eq!(Some(500), ms(pace.delay_before_at(1000, at(0))));
    }
}
