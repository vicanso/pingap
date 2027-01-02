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

//! Upstream attempt state machine governing per-attempt peer selection,
//! outbound request preparation (`Host` override and `UpstreamAttemptHook`s),
//! request body size/override filtering, `Slow Outlier` response-header timing,
//! and single-pass retry/failover/stale verdicts.
//!
//! Because Pingora drives HTTP status retries across two callbacks
//! (`upstream_response_filter` returning `Err(HTTPStatus)` immediately before
//! `error_while_proxy`), this module evaluates response status policies once
//! and transitions into `PendingStatusRetry`, which `on_proxy_error` commits
//! without re-evaluating predicates or polluting backend transport stats.

use crate::{
    AddrStr, Ctx, InflightGuard, LocationInstance, UpstreamAttemptAction,
    UpstreamAttemptHook, UpstreamInstance, new_internal_error,
};
use bytes::Bytes;
use http::StatusCode;
use pingora::http::RequestHeader;
use pingora::protocols::http::v2::client::PING_TIMEDOUT;
use pingora::proxy::Session;
use pingora::upstreams::peer::HttpPeer;
use std::borrow::Cow;
use std::fmt::Display;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(feature = "tracing")]
use opentelemetry::{KeyValue, trace::Span};

/// Returns `true` for informational `1xx` statuses other than
/// `101 Switching Protocols`.
#[inline]
pub fn is_interim_response(status: StatusCode) -> bool {
    status.is_informational() && status != StatusCode::SWITCHING_PROTOCOLS
}

/// Monotonic route progression across attempts of a single request.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
enum RouteTarget {
    #[default]
    Primary,
    /// Entered after a status or credential retry when the location does not
    /// enable `fallback_on_status`, suppressing fallback spillover in both
    /// `select_peer` (`passed_over`) and `on_connect_failure`.
    PrimaryLocked,
    /// Committed to `location.fallback_upstream()`.
    Fallback,
}

/// Pre-decided status retry plan computed once in `evaluate_status` and
/// committed atomically in `on_proxy_error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatusRetryPlan {
    /// `Credential Pool` requested a fresh key: retry (even `POST`) without
    /// excluding the current backend address.
    FreshCredential,
    /// Retry another backend on the primary upstream under `retry_status_codes`.
    NextBackend,
    /// Switch once to `location.fallback_upstream()` under `fallback_on_status`.
    SwitchToFallback,
}

/// Explicit phase automaton for a single upstream attempt; illegal
/// cross-callback combinations cannot be represented.
#[derive(Default)]
enum AttemptPhase {
    #[default]
    NotStarted,
    ReadyToRetry,
    Connecting,
    Dispatched {
        slow_timer: Option<Instant>,
        body_override: Option<Bytes>,
    },
    PendingStatusRetry(StatusRetryPlan),
    ServeStale,
    ResponseAccepted,
    Failed,
}

/// Lazily allocated hook list and request body override so hot-path requests
/// without attempt hooks or body overrides incur zero heap allocation.
#[derive(Default)]
struct AttemptOverrides {
    base_body: Option<Bytes>,
    hooks: Vec<Box<dyn UpstreamAttemptHook>>,
}

/// Per-request upstream attempt state machine embedded privately inside [`Ctx`].
#[derive(Default)]
pub struct UpstreamAttempt {
    route: RouteTarget,
    phase: AttemptPhase,
    failed_addresses: Vec<String>,
    overrides: Option<Box<AttemptOverrides>>,
}

impl UpstreamAttempt {
    /// Returns whether routing has failed over to the location's fallback
    /// upstream.
    #[inline]
    pub fn is_on_fallback(&self) -> bool {
        self.route == RouteTarget::Fallback
    }

    /// Returns the backend addresses excluded from subsequent attempts of this
    /// request.
    #[inline]
    pub fn failed_addresses(&self) -> &[String] {
        &self.failed_addresses
    }

    /// Returns whether any [`UpstreamAttemptHook`] is registered on this
    /// request.
    #[inline]
    pub fn has_hooks(&self) -> bool {
        self.overrides
            .as_deref()
            .is_some_and(|o| !o.hooks.is_empty())
    }

    #[inline]
    pub(crate) fn push_hook(&mut self, hook: Box<dyn UpstreamAttemptHook>) {
        self.overrides.get_or_insert_default().hooks.push(hook);
    }

    #[inline]
    pub(crate) fn set_base_body_override(&mut self, body: Bytes) {
        self.overrides.get_or_insert_default().base_body = Some(body);
    }

    #[inline]
    pub(crate) fn base_body_override(&self) -> Option<&Bytes> {
        self.overrides.as_deref().and_then(|o| o.base_body.as_ref())
    }

    #[inline]
    pub(crate) fn effective_body_override(&self) -> Option<&Bytes> {
        if let AttemptPhase::Dispatched {
            body_override: Some(body),
            ..
        } = &self.phase
        {
            return Some(body);
        }
        self.base_body_override()
    }

    fn remember_address(&mut self, address: &str) {
        if !address.is_empty()
            && !self.failed_addresses.iter().any(|item| item == address)
        {
            self.failed_addresses.push(address.to_string());
        }
    }
}

/// Disjoint borrows from [`Ctx`] passed to [`UpstreamPeerResolver::resolve_peer`]
/// for a single upstream peer lookup.
pub struct AttemptPeerRequest<'a> {
    /// Upstream instance used by the preceding attempt, if any.
    pub current_upstream: Option<&'a Arc<dyn UpstreamInstance>>,
    /// Client IP slot filled lazily when load balancing reads it.
    pub client_ip: &'a mut Option<AddrStr>,
    /// Backend addresses already excluded by previous failed attempts.
    pub failed_addresses: &'a [String],
    /// In-flight guard updated with the newly chosen backend.
    pub backend_inflight: &'a mut Option<InflightGuard>,
    /// Sticky session cookie (`name=value`) returned for client responses.
    pub sticky_cookie: &'a mut Option<String>,
    /// Matched location for per-location upstream timeout overrides.
    pub location: Option<&'a dyn LocationInstance>,
}

impl AttemptPeerRequest<'_> {
    /// Returns `true` when `target` differs by pointer identity from
    /// [`Self::current_upstream`], meaning the caller should count this request
    /// as processing on `target`.
    #[inline]
    pub fn is_switching<U: UpstreamInstance + ?Sized>(
        &self,
        target: &Arc<U>,
    ) -> bool {
        self.current_upstream.is_none_or(|cur| {
            !std::ptr::addr_eq(Arc::as_ptr(cur), Arc::as_ptr(target))
        })
    }
}

/// Result of resolving an upstream group and picking a backend peer.
pub enum PeerLookup<P = HttpPeer> {
    /// No upstream is registered under the requested name.
    NotFound,
    /// The named upstream exists, but currently has no selectable backend.
    NoBackend {
        /// Canonical name of the queried upstream.
        upstream_name: Arc<str>,
    },
    /// A backend peer was selected and prepared for connection.
    Selected {
        /// Transport peer handle returned to the caller.
        peer: P,
        /// Upstream instance owning the selected backend.
        instance: Arc<dyn UpstreamInstance>,
        /// Canonical name of the selected upstream.
        upstream_name: Arc<str>,
        /// Normalized address label of the selected backend.
        address: Arc<str>,
        /// Active connection count reported by the upstream, if tracked.
        connected_count: Option<i32>,
        /// Whether this peer switched to a different upstream instance.
        switched_upstream: bool,
    },
}

/// Seam separating `UpstreamAttempt` routing decisions from `pingap-upstream`
/// and Pingora `Session` so peer selection runs in production or memory fakes.
pub trait UpstreamPeerResolver<P = HttpPeer>: Send {
    /// Resolves `upstream_name` and picks an eligible backend peer using the
    /// supplied request state.
    fn resolve_peer<'a>(
        &'a mut self,
        upstream_name: &'a str,
        req: AttemptPeerRequest<'a>,
    ) -> impl Future<Output = PeerLookup<P>> + Send + 'a;
}

/// Plain-value projection of downstream session state needed to decide retries,
/// fallbacks, and stale cache error responses without coupling core tests to
/// Pingora `Session`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptRequestFacts {
    /// Whether the HTTP request method is idempotent.
    pub method_idempotent: bool,
    /// Whether this request is a background/internal subrequest.
    pub is_subrequest: bool,
    /// Whether response headers have already been written downstream.
    pub response_written: bool,
    /// Whether Pingora's retry body buffer was truncated (`> 64 KiB`).
    pub retry_buffer_truncated: bool,
    /// Whether the active cache permits serving stale entries on upstream errors.
    pub can_serve_stale_error: bool,
}

impl AttemptRequestFacts {
    /// Foreground idempotent request facts with intact retry buffering and no
    /// response written yet.
    #[must_use]
    pub const fn idempotent() -> Self {
        Self {
            method_idempotent: true,
            is_subrequest: false,
            response_written: false,
            retry_buffer_truncated: false,
            can_serve_stale_error: false,
        }
    }

    /// Foreground non-idempotent request facts (such as `POST`) with intact
    /// retry buffering and no response written yet.
    #[must_use]
    pub const fn non_idempotent() -> Self {
        Self {
            method_idempotent: false,
            is_subrequest: false,
            response_written: false,
            retry_buffer_truncated: false,
            can_serve_stale_error: false,
        }
    }

    #[inline]
    fn can_dispatch_status_retry(self) -> bool {
        !self.is_subrequest
            && !self.response_written
            && !self.retry_buffer_truncated
    }
}

impl Default for AttemptRequestFacts {
    #[inline]
    fn default() -> Self {
        Self::idempotent()
    }
}

impl From<&Session> for AttemptRequestFacts {
    #[inline]
    fn from(session: &Session) -> Self {
        Self {
            method_idempotent: session.req_header().method.is_idempotent(),
            is_subrequest: session.subrequest_ctx.is_some(),
            response_written: session.response_written().is_some(),
            retry_buffer_truncated: session.as_ref().retry_buffer_truncated(),
            can_serve_stale_error: session.cache.enabled()
                && session.cache.can_serve_stale_error(),
        }
    }
}

impl From<&mut Session> for AttemptRequestFacts {
    #[inline]
    fn from(session: &mut Session) -> Self {
        Self::from(&*session)
    }
}

/// Outcome of evaluating an upstream HTTP response status header.
pub enum UpstreamStatusOutcome {
    /// Informational `1xx` (`!= 101`); keep waiting with `Slow Outlier` armed.
    Interim,
    /// Final (or `101`) response accepted for response plugins and downstream.
    Accept {
        /// Response-header wait latency when `Slow Outlier` tracking was armed.
        header_latency: Option<Duration>,
    },
    /// Attempt aborted into either a pre-decided retry or a `CacheUseStale`
    /// fallback response.
    Abort {
        /// Response-header wait latency when `Slow Outlier` tracking was armed.
        header_latency: Option<Duration>,
        /// Pingora error carrying whether to retry in `error_while_proxy`.
        error: pingora::BError,
    },
}

/// Mutable lifecycle handle driving [`UpstreamAttempt`] transitions across
/// [`Ctx`]'s fields without split-borrow friction.
pub struct UpstreamAttemptMut<'a>(&'a mut Ctx);

impl Ctx {
    /// Returns read-only inspection helpers for the current request's
    /// [`UpstreamAttempt`] state.
    #[inline]
    pub fn attempt(&self) -> &UpstreamAttempt {
        &self.attempt
    }

    /// Returns a mutable driver governing upstream attempt lifecycle
    /// transitions for this request.
    #[inline]
    pub fn attempt_mut(&mut self) -> UpstreamAttemptMut<'_> {
        UpstreamAttemptMut(self)
    }
}

impl UpstreamAttemptMut<'_> {
    /// Selects a peer for the next upstream attempt using the current wall clock
    /// (`upstream_peer`).
    #[inline]
    pub async fn select_peer<P, R>(self, resolver: &mut R) -> pingora::Result<P>
    where
        R: UpstreamPeerResolver<P>,
    {
        self.select_peer_at(resolver, Instant::now()).await
    }

    /// Selects a peer for the next upstream attempt anchored at `now`.
    pub async fn select_peer_at<P, R>(
        self,
        resolver: &mut R,
        now: Instant,
    ) -> pingora::Result<P>
    where
        R: UpstreamPeerResolver<P>,
    {
        prepare_attempt_start(self.0);
        let location = self.0.upstream.location_instance.clone();
        let fallback_raw =
            planned_fallback_upstream(self.0, location.as_deref());
        let mut asked: Option<Arc<str>> = None;
        let mut passed_over: Option<P> = None;

        if self.0.attempt.route != RouteTarget::Fallback
            && let Some(loc) = location.as_deref()
            && let Some(peer) = try_primary_peer(
                self.0,
                resolver,
                loc,
                fallback_raw.is_some(),
                &mut asked,
                &mut passed_over,
            )
            .await
        {
            return Ok(begin_connect(self.0, peer, now));
        }

        if let Some(fb_raw) = fallback_raw
            && let Some(peer) = try_fallback_peer(
                self.0,
                resolver,
                fb_raw,
                location.as_deref(),
                &mut asked,
            )
            .await
        {
            return Ok(begin_connect(self.0, peer, now));
        }

        if let Some(peer) = passed_over {
            return Ok(begin_connect(self.0, peer, now));
        }
        if let Some(name) = asked {
            self.0.upstream.name = name;
        }
        self.0.attempt.phase = AttemptPhase::Failed;
        Err(new_internal_error(
            503,
            format!("No available upstream for {}", self.0.upstream.location),
        ))
    }

    /// Prepares outbound request headers, body overrides, and `Slow Outlier`
    /// timing without custom location header/cache callbacks.
    #[inline]
    pub fn prepare_request(
        self,
        upstream_request: &mut RequestHeader,
    ) -> pingora::Result<()> {
        self.prepare_request_with_at(
            upstream_request,
            Instant::now(),
            |_, _| Ok(()),
        )
    }

    /// Prepares outbound request headers and body overrides at `now` with a
    /// middle `customize` hook running after `UpstreamInstance` `Host`
    /// override and before [`UpstreamAttemptHook`]s.
    #[inline]
    pub fn prepare_request_with(
        self,
        upstream_request: &mut RequestHeader,
        customize: impl FnOnce(&Ctx, &mut RequestHeader) -> pingora::Result<()>,
    ) -> pingora::Result<()> {
        self.prepare_request_with_at(
            upstream_request,
            Instant::now(),
            customize,
        )
    }

    /// Deterministic-clock version of [`Self::prepare_request_with`].
    pub fn prepare_request_with_at(
        self,
        upstream_request: &mut RequestHeader,
        now: Instant,
        customize: impl FnOnce(&Ctx, &mut RequestHeader) -> pingora::Result<()>,
    ) -> pingora::Result<()> {
        apply_upstream_host_override(
            self.0.upstream.upstream_instance.as_deref(),
            upstream_request,
        )?;
        customize(&*self.0, upstream_request)?;

        let attempt_body = run_request_hooks(self.0, upstream_request)?;
        let slow_timer = self
            .0
            .upstream
            .upstream_instance
            .as_ref()
            .is_some_and(|u| u.has_slow_threshold())
            .then_some(now);
        self.0.attempt.phase = AttemptPhase::Dispatched {
            slow_timer,
            body_override: attempt_body,
        };
        sync_override_content_length(self.0, upstream_request);
        Ok(())
    }

    /// Filters a request body chunk, enforcing limits, refreshing the pre-header
    /// `Slow Outlier` clock, driving request-body handlers, and applying body
    /// overrides (`request_body_filter`).
    #[inline]
    pub fn filter_request_body(
        self,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        was_upgraded: bool,
    ) -> pingora::Result<()> {
        self.filter_request_body_at(
            body,
            end_of_stream,
            was_upgraded,
            Instant::now(),
        )
    }

    /// Deterministic-clock version of [`Self::filter_request_body`].
    pub fn filter_request_body_at(
        self,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        was_upgraded: bool,
        now: Instant,
    ) -> pingora::Result<()> {
        enforce_body_size(self.0, body.as_ref(), was_upgraded)?;
        if was_upgraded {
            return Ok(());
        }
        refresh_slow_timer(self.0, now);
        drive_body_handlers(self.0, body.as_ref(), end_of_stream)?;
        apply_body_override_chunk(self.0, body, end_of_stream);
        Ok(())
    }

    /// Evaluates the upstream HTTP response `status`, reporting stats and
    /// deciding whether to accept, ignore (`1xx != 101`), retry, or serve stale.
    #[inline]
    pub fn evaluate_status(
        self,
        facts: impl Into<AttemptRequestFacts>,
        status: StatusCode,
    ) -> UpstreamStatusOutcome {
        self.evaluate_status_at(facts, status, Instant::now())
    }

    /// Deterministic-clock version of [`Self::evaluate_status`].
    pub fn evaluate_status_at(
        self,
        facts: impl Into<AttemptRequestFacts>,
        status: StatusCode,
        now: Instant,
    ) -> UpstreamStatusOutcome {
        if is_interim_response(status) {
            return UpstreamStatusOutcome::Interim;
        }
        let header_latency = take_header_latency(self.0, now);
        if let Some(upstream_instance) = &self.0.upstream.upstream_instance {
            upstream_instance.on_response_with_latency(
                &self.0.upstream.address,
                status,
                header_latency,
            );
        }
        self.0.upstream.status = Some(status);

        let facts = facts.into();
        if let Some(plan) = select_status_retry_plan(self.0, status, facts, now)
        {
            let error = enter_pending_status_retry(self.0, status, plan);
            return UpstreamStatusOutcome::Abort {
                header_latency,
                error,
            };
        }

        if let Some(error) = non_5xx_stale_error(self.0, facts, status) {
            self.0.attempt.phase = AttemptPhase::ServeStale;
            #[cfg(feature = "tracing")]
            self.0.finish_upstream_span(true);
            return UpstreamStatusOutcome::Abort {
                header_latency,
                error,
            };
        }

        self.0.attempt.phase = AttemptPhase::ResponseAccepted;
        UpstreamStatusOutcome::Accept { header_latency }
    }

    /// Handles a TCP/TLS connection establishment failure (`fail_to_connect`).
    #[inline]
    pub fn on_connect_failure(
        self,
        e: Box<pingora::Error>,
    ) -> Box<pingora::Error> {
        self.on_connect_failure_at(e, Instant::now())
    }

    /// Deterministic-clock version of [`Self::on_connect_failure`].
    pub fn on_connect_failure_at(
        self,
        mut e: Box<pingora::Error>,
        now: Instant,
    ) -> Box<pingora::Error> {
        if let Some(upstream_instance) = &self.0.upstream.upstream_instance {
            upstream_instance.on_transport_failure(&self.0.upstream.address);
        }
        self.0.upstream.sticky_cookie = None;

        let window_ok = within_retry_window(self.0, now);
        let may_retry = window_ok
            && self
                .0
                .upstream
                .max_retries
                .is_some_and(|max| self.0.upstream.retries < max);
        let may_fall_back = window_ok
            && self.0.attempt.route == RouteTarget::Primary
            && self
                .0
                .upstream
                .location_instance
                .as_ref()
                .is_some_and(|loc| !loc.fallback_upstream().is_empty());

        if !may_retry && !may_fall_back {
            self.0.attempt.phase = AttemptPhase::Failed;
            return e;
        }
        if !may_retry {
            self.0.attempt.route = RouteTarget::Fallback;
        }
        self.0.upstream.retries = self.0.upstream.retries.saturating_add(1);
        self.0.attempt.remember_address(&self.0.upstream.address);
        self.0.attempt.phase = AttemptPhase::ReadyToRetry;
        e.set_retry(true);
        e
    }

    /// Handles an error after upstream connection establishment
    /// (`error_while_proxy`).
    #[inline]
    pub fn on_proxy_error(
        self,
        peer: impl Display,
        facts: impl Into<AttemptRequestFacts>,
        e: Box<pingora::Error>,
        client_reused: bool,
    ) -> Box<pingora::Error> {
        self.on_proxy_error_at(peer, facts, e, client_reused, Instant::now())
    }

    /// Deterministic-clock version of [`Self::on_proxy_error`].
    pub fn on_proxy_error_at(
        self,
        peer: impl Display,
        facts: impl Into<AttemptRequestFacts>,
        e: Box<pingora::Error>,
        client_reused: bool,
        now: Instant,
    ) -> Box<pingora::Error> {
        let mut e = e.more_context(format!("Peer: {peer}"));
        self.0.upstream.sticky_cookie = None;
        let prev_phase =
            std::mem::replace(&mut self.0.attempt.phase, AttemptPhase::Failed);

        match prev_phase {
            AttemptPhase::PendingStatusRetry(plan) => {
                commit_status_retry_plan(self.0, plan, &mut e);
            },
            AttemptPhase::ServeStale => {
                e.set_retry(false);
            },
            other => {
                let already_responded =
                    matches!(other, AttemptPhase::ResponseAccepted);
                handle_transport_proxy_error(
                    self.0,
                    already_responded,
                    facts.into(),
                    &mut e,
                    client_reused,
                    now,
                );
            },
        }
        e
    }
}

fn prepare_attempt_start(ctx: &mut Ctx) {
    // `upstream_instance` distinguishes retries (including stale reused pools)
    // from the initial attempt.
    if ctx.upstream.upstream_instance.is_none() {
        return;
    }
    ctx.state.payload_size = 0;
    if let Some(handlers) = ctx
        .features
        .as_mut()
        .and_then(|features| features.request_body_handlers.as_mut())
    {
        for handler in handlers.iter_mut() {
            handler.restart();
        }
    }
}

fn planned_fallback_upstream<'a>(
    ctx: &Ctx,
    location: Option<&'a dyn LocationInstance>,
) -> Option<&'a str> {
    if ctx.attempt.route == RouteTarget::PrimaryLocked {
        return None;
    }
    location
        .map(LocationInstance::fallback_upstream)
        .filter(|name| !name.is_empty())
}

fn expand_upstream_key<'a>(raw: &'a str, ctx: &Ctx) -> Cow<'a, str> {
    if let Some(var_name) = raw.strip_prefix('$')
        && let Some(resolved) = ctx.get_variable(var_name)
    {
        return Cow::Owned(resolved.to_string());
    }
    Cow::Borrowed(raw)
}

async fn resolve_for_ctx<P, R>(
    ctx: &mut Ctx,
    resolver: &mut R,
    raw_upstream: &str,
    location: Option<&dyn LocationInstance>,
) -> PeerLookup<P>
where
    R: UpstreamPeerResolver<P>,
{
    let key = expand_upstream_key(raw_upstream, ctx);
    let req = AttemptPeerRequest {
        current_upstream: ctx.upstream.upstream_instance.as_ref(),
        client_ip: &mut ctx.conn.client_ip,
        failed_addresses: &ctx.attempt.failed_addresses,
        backend_inflight: &mut ctx.upstream.backend_inflight,
        sticky_cookie: &mut ctx.upstream.sticky_cookie,
        location,
    };
    resolver.resolve_peer(&key, req).await
}

fn apply_selected_peer(
    ctx: &mut Ctx,
    instance: Arc<dyn UpstreamInstance>,
    upstream_name: Arc<str>,
    address: Arc<str>,
    connected_count: Option<i32>,
    switched_upstream: bool,
) {
    if switched_upstream
        && let Some(previous) = ctx.upstream.upstream_instance.take()
    {
        previous.completed();
    }
    ctx.upstream.connected_count = connected_count;
    ctx.upstream.name = upstream_name;
    #[cfg(feature = "tracing")]
    rotate_upstream_span(ctx, instance.span_name(), connected_count);
    ctx.upstream.address = address;
    ctx.upstream.upstream_instance = Some(instance);
}

#[cfg(feature = "tracing")]
fn rotate_upstream_span(
    ctx: &mut Ctx,
    span_name: &str,
    connected_count: Option<i32>,
) {
    ctx.finish_upstream_span(true);
    let Some(tracer) = ctx
        .features
        .as_ref()
        .and_then(|features| features.otel_tracer.as_ref())
    else {
        return;
    };
    let mut span = tracer.new_upstream_span("");
    if span.is_recording() {
        span.update_name(span_name.to_string());
        span.set_attribute(KeyValue::new(
            "upstream.connected",
            i64::from(connected_count.unwrap_or_default()),
        ));
    }
    ctx.features.get_or_insert_default().upstream_span = Some(span);
}

async fn try_primary_peer<P, R>(
    ctx: &mut Ctx,
    resolver: &mut R,
    location: &dyn LocationInstance,
    has_fallback: bool,
    asked: &mut Option<Arc<str>>,
    passed_over: &mut Option<P>,
) -> Option<P>
where
    R: UpstreamPeerResolver<P>,
{
    let cached_name =
        (!ctx.upstream.name.is_empty()).then(|| Arc::clone(&ctx.upstream.name));
    let raw_name = cached_name
        .as_deref()
        .unwrap_or_else(|| location.upstream());
    match resolve_for_ctx(ctx, resolver, raw_name, Some(location)).await {
        PeerLookup::NotFound => None,
        PeerLookup::NoBackend { upstream_name } => {
            *asked = Some(upstream_name);
            None
        },
        PeerLookup::Selected {
            peer,
            instance,
            upstream_name,
            address,
            connected_count,
            switched_upstream,
        } => {
            *asked = Some(upstream_name.clone());
            apply_selected_peer(
                ctx,
                instance,
                upstream_name,
                address,
                connected_count,
                switched_upstream,
            );
            let already_failed = has_fallback
                && ctx
                    .attempt
                    .failed_addresses
                    .iter()
                    .any(|failed| failed == ctx.upstream.address.as_ref());
            if already_failed {
                *passed_over = Some(peer);
                None
            } else {
                Some(peer)
            }
        },
    }
}

async fn try_fallback_peer<P, R>(
    ctx: &mut Ctx,
    resolver: &mut R,
    raw_fallback: &str,
    location: Option<&dyn LocationInstance>,
    asked: &mut Option<Arc<str>>,
) -> Option<P>
where
    R: UpstreamPeerResolver<P>,
{
    match resolve_for_ctx(ctx, resolver, raw_fallback, location).await {
        PeerLookup::NotFound => None,
        PeerLookup::NoBackend { upstream_name } => {
            *asked = Some(upstream_name);
            None
        },
        PeerLookup::Selected {
            peer,
            instance,
            upstream_name,
            address,
            connected_count,
            switched_upstream,
        } => {
            let from =
                asked.take().unwrap_or_else(|| ctx.upstream.name.clone());
            let to = upstream_name.clone();
            *asked = Some(to.clone());
            apply_selected_peer(
                ctx,
                instance,
                upstream_name,
                address,
                connected_count,
                switched_upstream,
            );
            ctx.attempt.route = RouteTarget::Fallback;
            if ctx.upstream.fallback_from.is_none()
                && !from.is_empty()
                && from != to
            {
                ctx.upstream.fallback_from = Some(from);
            }
            Some(peer)
        },
    }
}

fn begin_connect<P>(ctx: &mut Ctx, peer: P, now: Instant) -> P {
    let elapsed_ms = now
        .saturating_duration_since(ctx.timing.created_at)
        .as_millis() as i32;
    ctx.timing.upstream_connect = Some(-elapsed_ms - 1);
    ctx.attempt.phase = AttemptPhase::Connecting;
    peer
}

fn apply_upstream_host_override(
    upstream: Option<&dyn UpstreamInstance>,
    upstream_request: &mut RequestHeader,
) -> pingora::Result<()> {
    let Some(host_header) = upstream.and_then(UpstreamInstance::host_header)
    else {
        return Ok(());
    };
    upstream_request
        .insert_header(http::header::HOST, host_header.clone())
        .map_err(|e| new_internal_error(500, e))?;
    if upstream_request.uri.authority().is_some()
        && upstream_request.raw_path_is_utf8()
    {
        let authority =
            match upstream.and_then(UpstreamInstance::host_authority) {
                Some(authority) => authority.clone(),
                None => http::uri::Authority::try_from(host_header.as_bytes())
                    .map_err(|e| new_internal_error(500, e))?,
            };
        let mut parts = upstream_request.uri.clone().into_parts();
        parts.authority = Some(authority);
        let uri = http::Uri::from_parts(parts)
            .map_err(|e| new_internal_error(500, e))?;
        upstream_request.set_uri(uri);
    }
    Ok(())
}

fn run_request_hooks(
    ctx: &mut Ctx,
    upstream_request: &mut RequestHeader,
) -> pingora::Result<Option<Bytes>> {
    let upstream_name = ctx.upstream.name.clone();
    let Some(overrides) = ctx.attempt.overrides.as_deref_mut() else {
        return Ok(None);
    };
    let base_override = overrides.base_body.as_deref();
    let mut attempt_body: Option<Bytes> = None;
    for hook in &mut overrides.hooks {
        hook.prepare_upstream_request(&upstream_name, upstream_request)?;
        let current_body = attempt_body.as_deref().or(base_override);
        if let Some(next_body) =
            hook.prepare_upstream_body(&upstream_name, current_body)
        {
            attempt_body = Some(next_body);
        }
    }
    Ok(attempt_body)
}

fn sync_override_content_length(
    ctx: &Ctx,
    upstream_request: &mut RequestHeader,
) {
    let Some(len) = ctx.effective_request_body_override().map(Bytes::len)
    else {
        return;
    };
    let _ = upstream_request.insert_header(
        http::header::CONTENT_LENGTH,
        itoa::Buffer::new().format(len),
    );
    upstream_request.remove_header(&http::header::TRANSFER_ENCODING);
}

fn enforce_body_size(
    ctx: &mut Ctx,
    chunk: Option<&Bytes>,
    was_upgraded: bool,
) -> pingora::Result<()> {
    let Some(buf) = chunk else {
        return Ok(());
    };
    ctx.state.payload_size += buf.len();
    if was_upgraded {
        return Ok(());
    }
    let Some(location) = &ctx.upstream.location_instance else {
        return Ok(());
    };
    let limit = location.client_body_size_limit();
    if limit > 0 && ctx.state.payload_size > limit {
        return Err(new_internal_error(
            413,
            format!("Request Entity Too Large, max:{limit}"),
        ));
    }
    Ok(())
}

fn refresh_slow_timer(ctx: &mut Ctx, now: Instant) {
    if ctx.upstream.status.is_some() {
        return;
    }
    if let AttemptPhase::Dispatched {
        slow_timer: Some(timer),
        ..
    } = &mut ctx.attempt.phase
    {
        *timer = now;
    }
}

fn drive_body_handlers(
    ctx: &mut Ctx,
    chunk: Option<&Bytes>,
    end_of_stream: bool,
) -> pingora::Result<()> {
    let Some(handlers) = ctx
        .features
        .as_mut()
        .and_then(|features| features.request_body_handlers.as_mut())
    else {
        return Ok(());
    };
    let eos = end_of_stream || chunk.is_none();
    for handler in handlers.iter_mut() {
        handler.handle(chunk, eos)?;
    }
    Ok(())
}

fn apply_body_override_chunk(
    ctx: &Ctx,
    body: &mut Option<Bytes>,
    end_of_stream: bool,
) {
    let Some(override_body) = ctx.effective_request_body_override().cloned()
    else {
        return;
    };
    if end_of_stream || body.is_none() {
        *body = Some(override_body);
    } else {
        *body = Some(Bytes::new());
    }
}

fn take_header_latency(ctx: &mut Ctx, now: Instant) -> Option<Duration> {
    let AttemptPhase::Dispatched { slow_timer, .. } = &mut ctx.attempt.phase
    else {
        return None;
    };
    slow_timer
        .take()
        .map(|started_at| now.saturating_duration_since(started_at))
}

#[inline]
fn within_retry_window(ctx: &Ctx, now: Instant) -> bool {
    ctx.upstream.max_retry_window.is_none_or(|w| {
        now.saturating_duration_since(ctx.timing.created_at) <= w
    })
}

#[inline]
fn method_retryable(
    facts: &AttemptRequestFacts,
    location: Option<&dyn LocationInstance>,
) -> bool {
    facts.method_idempotent
        || (location.is_some_and(LocationInstance::retry_non_idempotent)
            && !facts.retry_buffer_truncated
            && !facts.response_written)
}

fn notify_attempt_hooks(ctx: &mut Ctx, status: StatusCode) -> bool {
    let upstream_name = ctx.upstream.name.clone();
    let Some(overrides) = ctx.attempt.overrides.as_deref_mut() else {
        return false;
    };
    let mut wants_retry = false;
    for hook in &mut overrides.hooks {
        if hook.on_upstream_status(&upstream_name, status)
            == UpstreamAttemptAction::RetryWithFreshCredential
        {
            wants_retry = true;
        }
    }
    wants_retry
}

fn select_status_retry_plan(
    ctx: &mut Ctx,
    status: StatusCode,
    facts: AttemptRequestFacts,
    now: Instant,
) -> Option<StatusRetryPlan> {
    let hook_wants_retry = notify_attempt_hooks(ctx, status);
    if !facts.can_dispatch_status_retry() || !within_retry_window(ctx, now) {
        return None;
    }
    if hook_wants_retry
        && ctx.upstream.retries < ctx.upstream.max_retries.unwrap_or(1)
    {
        return Some(StatusRetryPlan::FreshCredential);
    }
    if ctx.attempt.route == RouteTarget::Fallback {
        return None;
    }
    let loc = ctx.upstream.location_instance.as_deref()?;
    if !method_retryable(&facts, Some(loc))
        || !loc.should_retry_status(status.as_u16())
    {
        return None;
    }
    if ctx.upstream.retries < ctx.upstream.max_retries.unwrap_or(1) {
        return Some(StatusRetryPlan::NextBackend);
    }
    (loc.fallback_on_status() && !loc.fallback_upstream().is_empty())
        .then_some(StatusRetryPlan::SwitchToFallback)
}

fn enter_pending_status_retry(
    ctx: &mut Ctx,
    status: StatusCode,
    plan: StatusRetryPlan,
) -> pingora::BError {
    if ctx.attempt.route == RouteTarget::Primary
        && plan != StatusRetryPlan::SwitchToFallback
        && !ctx
            .upstream
            .location_instance
            .as_deref()
            .is_some_and(LocationInstance::fallback_on_status)
    {
        ctx.attempt.route = RouteTarget::PrimaryLocked;
    }
    ctx.attempt.phase = AttemptPhase::PendingStatusRetry(plan);
    #[cfg(feature = "tracing")]
    ctx.finish_upstream_span(true);
    ctx.timing.upstream_processing = None;
    ctx.timing.upstream_first_body = None;

    let mut err = pingora::Error::explain(
        pingora::ErrorType::HTTPStatus(status.as_u16()),
        "retryable upstream status",
    );
    err.as_up();
    err.set_retry(true);
    err
}

fn non_5xx_stale_error(
    ctx: &Ctx,
    facts: AttemptRequestFacts,
    status: StatusCode,
) -> Option<pingora::BError> {
    if status.is_server_error()
        || !facts.can_serve_stale_error
        || facts.response_written
    {
        return None;
    }
    let allows = ctx
        .cache
        .as_ref()
        .and_then(|c| c.use_stale)
        .is_some_and(|u| u.allows_status(status.as_u16()));
    allows.then(|| {
        pingora::Error::create(
            pingora::ErrorType::HTTPStatus(status.as_u16()),
            pingora::ErrorSource::Upstream,
            None,
            None,
        )
    })
}

fn commit_status_retry_plan(
    ctx: &mut Ctx,
    plan: StatusRetryPlan,
    e: &mut pingora::Error,
) {
    ctx.upstream.retries = ctx.upstream.retries.saturating_add(1);
    match plan {
        StatusRetryPlan::FreshCredential => {},
        StatusRetryPlan::NextBackend => {
            ctx.attempt.remember_address(&ctx.upstream.address);
        },
        StatusRetryPlan::SwitchToFallback => {
            ctx.attempt.route = RouteTarget::Fallback;
            ctx.attempt.remember_address(&ctx.upstream.address);
        },
    }
    ctx.upstream.status = None;
    ctx.attempt.phase = AttemptPhase::ReadyToRetry;
    e.set_retry(true);
}

#[inline]
fn is_h2_connection_error(e: &pingora::Error) -> bool {
    matches!(
        e.etype(),
        pingora::ErrorType::H2Error
            | pingora::ErrorType::H2Downgrade
            | pingora::ErrorType::InvalidH2
    )
}

fn is_pre_header_fallback_error(
    e: &pingora::Error,
    ctx: &Ctx,
    facts: &AttemptRequestFacts,
) -> bool {
    if !facts.can_dispatch_status_retry() {
        return false;
    }
    e.esource() == &pingora::ErrorSource::Upstream
        && ctx.upstream.status.is_none()
        && (matches!(
            e.etype(),
            pingora::ErrorType::ReadTimedout
                | pingora::ErrorType::WriteTimedout
                | pingora::ErrorType::ConnectionClosed
                | pingora::ErrorType::ReadError
                | pingora::ErrorType::WriteError
                | pingora::ErrorType::H2Error
                | pingora::ErrorType::InvalidH2
        ) || *e.etype() == PING_TIMEDOUT)
}

fn should_fallback_on_proxy_error(
    ctx: &Ctx,
    e: &pingora::Error,
    facts: &AttemptRequestFacts,
    stale_connection: bool,
    now: Instant,
) -> bool {
    if stale_connection
        || ctx.attempt.route != RouteTarget::Primary
        || !within_retry_window(ctx, now)
    {
        return false;
    }
    let Some(location) = ctx.upstream.location_instance.as_deref() else {
        return false;
    };
    location.fallback_on_status()
        && !location.fallback_upstream().is_empty()
        && method_retryable(facts, Some(location))
        && is_pre_header_fallback_error(e, ctx, facts)
}

fn enforce_transport_retry_budget(
    ctx: &mut Ctx,
    e: &mut pingora::Error,
    connection_only: bool,
    now: Instant,
) {
    if !e.retry() {
        return;
    }
    if !within_retry_window(ctx, now) {
        e.set_retry(false);
        return;
    }
    if connection_only {
        return;
    }
    if let Some(max_retries) = ctx.upstream.max_retries {
        if ctx.upstream.retries < max_retries {
            ctx.upstream.retries = ctx.upstream.retries.saturating_add(1);
        } else {
            e.set_retry(false);
        }
    }
}

fn handle_transport_proxy_error(
    ctx: &mut Ctx,
    already_responded: bool,
    facts: AttemptRequestFacts,
    e: &mut pingora::Error,
    client_reused: bool,
    now: Instant,
) {
    let stale_connection =
        client_reused && matches!(e.retry, pingora::RetryType::ReusedOnly);
    if !method_retryable(&facts, ctx.upstream.location_instance.as_deref())
        || facts.retry_buffer_truncated
    {
        e.set_retry(false);
    } else {
        e.retry.decide_reuse(client_reused);
    }

    if !already_responded
        && !stale_connection
        && e.esource() == &pingora::ErrorSource::Upstream
        && ctx.upstream.status.is_none()
        && let Some(upstream_instance) = &ctx.upstream.upstream_instance
    {
        upstream_instance.on_transport_failure(&ctx.upstream.address);
    }

    let connection_only = stale_connection || is_h2_connection_error(e);
    enforce_transport_retry_budget(ctx, e, connection_only, now);

    if !e.retry()
        && !already_responded
        && should_fallback_on_proxy_error(ctx, e, &facts, stale_connection, now)
    {
        ctx.attempt.route = RouteTarget::Fallback;
        ctx.upstream.retries = ctx.upstream.retries.saturating_add(1);
        e.set_retry(true);
    }

    if e.retry() {
        ctx.upstream.status = None;
        if !connection_only {
            ctx.attempt.remember_address(&ctx.upstream.address);
        }
        ctx.attempt.phase = AttemptPhase::ReadyToRetry;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CacheUseStale, HandleRequestBody};
    use ahash::AHashMap;
    use http::{HeaderName, HeaderValue};
    use pingora::{ErrorType, RetryType};
    use pretty_assertions::assert_eq;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

    struct FakeUpstream {
        name: Arc<str>,
        processing: AtomicI32,
        slow_threshold: Option<Duration>,
        host: Option<HeaderValue>,
        host_authority: Option<http::uri::Authority>,
        transport_failures: parking_lot::Mutex<Vec<String>>,
        responses: parking_lot::Mutex<Vec<(String, u16, Option<Duration>)>>,
    }

    impl FakeUpstream {
        fn new(name: &str) -> Arc<Self> {
            Arc::new(Self {
                name: Arc::from(name),
                processing: AtomicI32::new(0),
                slow_threshold: None,
                host: None,
                host_authority: None,
                transport_failures: parking_lot::Mutex::new(Vec::new()),
                responses: parking_lot::Mutex::new(Vec::new()),
            })
        }

        fn with_slow_threshold(mut self: Arc<Self>, d: Duration) -> Arc<Self> {
            Arc::get_mut(&mut self).unwrap().slow_threshold = Some(d);
            self
        }

        fn with_host(mut self: Arc<Self>, host: &str) -> Arc<Self> {
            Arc::get_mut(&mut self).unwrap().host =
                Some(HeaderValue::from_str(host).unwrap());
            self
        }

        fn with_host_authority(
            mut self: Arc<Self>,
            authority: &str,
        ) -> Arc<Self> {
            Arc::get_mut(&mut self).unwrap().host_authority =
                Some(authority.parse().unwrap());
            self
        }
    }

    impl UpstreamInstance for FakeUpstream {
        fn on_transport_failure(&self, address: &str) {
            self.transport_failures.lock().push(address.to_string());
        }
        fn on_response(&self, address: &str, status: StatusCode) {
            self.on_response_with_latency(address, status, None);
        }
        fn on_response_with_latency(
            &self,
            address: &str,
            status: StatusCode,
            header_latency: Option<Duration>,
        ) {
            self.responses.lock().push((
                address.to_string(),
                status.as_u16(),
                header_latency,
            ));
        }
        fn slow_threshold(&self) -> Option<Duration> {
            self.slow_threshold
        }
        fn completed(&self) -> i32 {
            self.processing.fetch_sub(1, Ordering::Relaxed) - 1
        }
        fn host_header(&self) -> Option<&HeaderValue> {
            self.host.as_ref()
        }
        fn host_authority(&self) -> Option<&http::uri::Authority> {
            self.host_authority.as_ref()
        }
    }

    struct FakeLocation {
        upstream: String,
        fallback: String,
        retry_codes: Vec<u16>,
        retry_non_idempotent: bool,
        fallback_on_status: bool,
        max_body_size: usize,
    }

    impl FakeLocation {
        fn new(upstream: &str) -> Self {
            Self {
                upstream: upstream.to_string(),
                fallback: String::new(),
                retry_codes: Vec::new(),
                retry_non_idempotent: false,
                fallback_on_status: false,
                max_body_size: 0,
            }
        }
    }

    impl LocationInstance for FakeLocation {
        fn name(&self) -> &str {
            "lo"
        }
        fn upstream(&self) -> &str {
            &self.upstream
        }
        fn fallback_upstream(&self) -> &str {
            &self.fallback
        }
        fn rewrite(
            &self,
            _header: &mut RequestHeader,
            _variables: &mut Option<AHashMap<String, String>>,
        ) -> pingora::Result<bool> {
            Ok(false)
        }
        fn headers(&self) -> Option<&Vec<(HeaderName, HeaderValue, bool)>> {
            None
        }
        fn client_body_size_limit(&self) -> usize {
            self.max_body_size
        }
        fn on_request(&self) -> pingora::Result<(u64, i32)> {
            Ok((1, 1))
        }
        fn on_response(&self) {}
        fn should_retry_status(&self, status: u16) -> bool {
            self.retry_codes.contains(&status)
        }
        fn retry_non_idempotent(&self) -> bool {
            self.retry_non_idempotent
        }
        fn fallback_on_status(&self) -> bool {
            self.fallback_on_status
        }
    }

    struct FakeResolver {
        pools: HashMap<String, (Arc<FakeUpstream>, Vec<&'static str>)>,
    }

    impl FakeResolver {
        fn new() -> Self {
            Self {
                pools: HashMap::new(),
            }
        }

        fn insert(
            mut self,
            name: &str,
            up: Arc<FakeUpstream>,
            addrs: Vec<&'static str>,
        ) -> Self {
            self.pools.insert(name.to_string(), (up, addrs));
            self
        }
    }

    impl UpstreamPeerResolver<String> for FakeResolver {
        async fn resolve_peer<'a>(
            &'a mut self,
            upstream_name: &'a str,
            req: AttemptPeerRequest<'a>,
        ) -> PeerLookup<String> {
            let Some((up, addrs)) = self.pools.get(upstream_name) else {
                return PeerLookup::NotFound;
            };
            let picked = addrs
                .iter()
                .find(|a| !req.failed_addresses.iter().any(|f| f == **a))
                .or_else(|| addrs.first())
                .copied();
            let Some(addr) = picked else {
                return PeerLookup::NoBackend {
                    upstream_name: up.name.clone(),
                };
            };
            let switched_upstream = req.is_switching(up);
            if switched_upstream {
                up.processing.fetch_add(1, Ordering::Relaxed);
            }
            PeerLookup::Selected {
                peer: addr.to_string(),
                instance: up.clone(),
                upstream_name: up.name.clone(),
                address: Arc::from(addr),
                connected_count: None,
                switched_upstream,
            }
        }
    }

    #[tokio::test]
    async fn test_primary_locked_vs_fallback_on_status_and_var_lookup() {
        // 1. Primary retries under retry_status_codes without fallback_on_status -> PrimaryLocked
        //    blocks both `passed_over` and `on_connect_failure` spillover to `fallback`.
        let primary = FakeUpstream::new("primary");
        let backup = FakeUpstream::new("backup");
        let mut resolver = FakeResolver::new()
            .insert("primary", primary.clone(), vec!["10.0.0.1:80"])
            .insert("backup", backup.clone(), vec!["10.0.0.2:80"]);

        let mut loc = FakeLocation::new("$target_up");
        loc.fallback = "backup".to_string();
        loc.retry_codes = vec![503];

        let mut ctx = Ctx::default();
        ctx.add_variable("target_up", "primary");
        ctx.upstream.location_instance = Some(Arc::new(loc));
        ctx.upstream.max_retries = Some(2);

        let p1 = ctx.attempt_mut().select_peer(&mut resolver).await.unwrap();
        assert_eq!("10.0.0.1:80", p1);
        let mut req1 = RequestHeader::build("GET", b"/", None).unwrap();
        ctx.attempt_mut().prepare_request(&mut req1).unwrap();

        let UpstreamStatusOutcome::Abort { error, .. } =
            ctx.attempt_mut().evaluate_status(
                AttemptRequestFacts::idempotent(),
                StatusCode::SERVICE_UNAVAILABLE,
            )
        else {
            panic!("expected retry abort on 503");
        };
        let err = ctx.attempt_mut().on_proxy_error(
            &p1,
            AttemptRequestFacts::idempotent(),
            error,
            false,
        );
        assert_eq!(true, err.retry());
        assert_eq!(
            vec!["10.0.0.1:80".to_string()],
            ctx.attempt().failed_addresses()
        );
        assert!(primary.transport_failures.lock().is_empty());

        // Attempt 2 keeps primary (PrimaryLocked) even though 10.0.0.1 failed once.
        let p2 = ctx.attempt_mut().select_peer(&mut resolver).await.unwrap();
        assert_eq!("10.0.0.1:80", p2);
        assert_eq!(false, ctx.attempt().is_on_fallback());
        assert_eq!(
            (1, 0),
            (
                primary.processing.load(Ordering::Relaxed),
                backup.processing.load(Ordering::Relaxed)
            )
        );

        // Connect failure on Attempt 2 exhausts nothing until budget hits 2, or with budget 1 does NOT fall back.
        ctx.upstream.retries = 2;
        let conn_err = ctx.attempt_mut().on_connect_failure(
            pingora::Error::new_up(ErrorType::ConnectRefused),
        );
        assert_eq!(false, conn_err.retry());
        assert_eq!(false, ctx.attempt().is_on_fallback());
        ctx.upstream.upstream_instance.take().unwrap().completed();
        assert_eq!(0, primary.processing.load(Ordering::Relaxed));

        // 2. With fallback_on_status = true and max_retries = 0 -> immediate SwitchToFallback.
        let mut loc_fb = FakeLocation::new("primary");
        loc_fb.fallback = "backup".to_string();
        loc_fb.retry_codes = vec![503];
        loc_fb.fallback_on_status = true;

        let mut ctx_fb = Ctx::default();
        ctx_fb.upstream.location_instance = Some(Arc::new(loc_fb));
        ctx_fb.upstream.max_retries = Some(0);

        let f1 = ctx_fb
            .attempt_mut()
            .select_peer(&mut resolver)
            .await
            .unwrap();
        assert_eq!("10.0.0.1:80", f1);
        let mut req_fb = RequestHeader::build("GET", b"/", None).unwrap();
        ctx_fb.attempt_mut().prepare_request(&mut req_fb).unwrap();

        let UpstreamStatusOutcome::Abort { error: err_fb, .. } =
            ctx_fb.attempt_mut().evaluate_status(
                AttemptRequestFacts::idempotent(),
                StatusCode::SERVICE_UNAVAILABLE,
            )
        else {
            panic!("expected SwitchToFallback");
        };
        let committed = ctx_fb.attempt_mut().on_proxy_error(
            &f1,
            AttemptRequestFacts::idempotent(),
            err_fb,
            false,
        );
        assert_eq!(true, committed.retry());
        assert_eq!(true, ctx_fb.attempt().is_on_fallback());

        let f2 = ctx_fb
            .attempt_mut()
            .select_peer(&mut resolver)
            .await
            .unwrap();
        assert_eq!("10.0.0.2:80", f2);
        assert_eq!(Some("primary"), ctx_fb.upstream.fallback_from.as_deref());
        // Primary processing count released back to 0, backup now 1.
        assert_eq!(0, primary.processing.load(Ordering::Relaxed));
        assert_eq!(1, backup.processing.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn test_credential_hook_chained_body_restart_and_slow_outlier_clock()
    {
        struct CredAndBodyHook {
            statuses: Arc<parking_lot::Mutex<Vec<(String, u16)>>>,
        }
        impl UpstreamAttemptHook for CredAndBodyHook {
            fn prepare_upstream_request(
                &mut self,
                upstream_name: &str,
                upstream_request: &mut RequestHeader,
            ) -> pingora::Result<()> {
                let val = if self.statuses.lock().is_empty() {
                    "Bearer k1"
                } else {
                    "Bearer k2"
                };
                upstream_request
                    .insert_header("x-target", upstream_name)
                    .unwrap();
                upstream_request.insert_header("authorization", val)
            }
            fn prepare_upstream_body(
                &mut self,
                upstream_name: &str,
                current_body: Option<&[u8]>,
            ) -> Option<Bytes> {
                (upstream_name == "primary"
                    && current_body.is_some()
                    && self.statuses.lock().is_empty())
                .then(|| Bytes::from_static(br#"{"attempt":1}"#))
            }
            fn on_upstream_status(
                &mut self,
                upstream_name: &str,
                status: StatusCode,
            ) -> UpstreamAttemptAction {
                self.statuses
                    .lock()
                    .push((upstream_name.to_string(), status.as_u16()));
                if status == StatusCode::TOO_MANY_REQUESTS {
                    UpstreamAttemptAction::RetryWithFreshCredential
                } else {
                    UpstreamAttemptAction::None
                }
            }
        }
        struct CountingBodyHandler(Arc<AtomicUsize>, Arc<AtomicUsize>);
        impl HandleRequestBody for CountingBodyHandler {
            fn handle(
                &mut self,
                _: Option<&Bytes>,
                _: bool,
            ) -> pingora::Result<()> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            fn restart(&mut self) {
                self.1.fetch_add(1, Ordering::Relaxed);
            }
        }

        let primary = FakeUpstream::new("primary")
            .with_slow_threshold(Duration::from_millis(50))
            .with_host("api.internal");
        let mut resolver = FakeResolver::new().insert(
            "primary",
            primary.clone(),
            vec!["10.0.0.1:80"],
        );

        let mut loc = FakeLocation::new("primary");
        loc.max_body_size = 20;

        let mut ctx = Ctx::default();
        let t0 = ctx.timing.created_at;
        ctx.upstream.location_instance = Some(Arc::new(loc));
        ctx.upstream.max_retries = Some(1);
        ctx.set_request_body_override(Bytes::from_static(br#"{"base":true}"#));
        let statuses = Arc::new(parking_lot::Mutex::new(Vec::new()));
        ctx.push_upstream_attempt_hook(Box::new(CredAndBodyHook {
            statuses: statuses.clone(),
        }));
        let body_calls = Arc::new(AtomicUsize::new(0));
        let restarts = Arc::new(AtomicUsize::new(0));
        ctx.add_request_body_handler(Box::new(CountingBodyHandler(
            body_calls.clone(),
            restarts.clone(),
        )));

        // Attempt 1:Host override preserved, chained body applied & Content-Length synced.
        ctx.attempt_mut()
            .select_peer_at(&mut resolver, t0)
            .await
            .unwrap();
        let mut req1 = RequestHeader::build("POST", b"/chat", None).unwrap();
        req1.insert_header("transfer-encoding", "chunked").unwrap();
        ctx.attempt_mut()
            .prepare_request_with_at(&mut req1, t0, |_, r| {
                assert_eq!("api.internal", r.headers["host"]);
                Ok(())
            })
            .unwrap();
        assert_eq!("Bearer k1", req1.headers["authorization"]);
        assert_eq!("13", req1.headers["content-length"]);
        assert!(!req1.headers.contains_key("transfer-encoding"));

        // Slow client upload chunk at t0+80ms refreshes Slow Outlier clock; 103 Early Hints
        // at t0+100ms preserves timer; final 429 at t0+120ms measures 40ms (< 50ms threshold).
        let mut c1 = Some(Bytes::from_static(b"part1"));
        ctx.attempt_mut()
            .filter_request_body_at(
                &mut c1,
                false,
                false,
                t0 + Duration::from_millis(80),
            )
            .unwrap();
        assert_eq!(Some(Bytes::new()), c1);
        let mut c2 = Some(Bytes::from_static(b"part2"));
        ctx.attempt_mut()
            .filter_request_body_at(
                &mut c2,
                true,
                false,
                t0 + Duration::from_millis(80),
            )
            .unwrap();
        assert_eq!(Some(Bytes::from_static(br#"{"attempt":1}"#)), c2);
        assert_eq!(10, ctx.state.payload_size);

        assert!(matches!(
            ctx.attempt_mut().evaluate_status_at(
                AttemptRequestFacts::non_idempotent(),
                StatusCode::EARLY_HINTS,
                t0 + Duration::from_millis(100),
            ),
            UpstreamStatusOutcome::Interim
        ));

        let UpstreamStatusOutcome::Abort {
            header_latency,
            error,
        } = ctx.attempt_mut().evaluate_status_at(
            AttemptRequestFacts::non_idempotent(),
            StatusCode::TOO_MANY_REQUESTS,
            t0 + Duration::from_millis(120),
        )
        else {
            panic!("expected credential retry");
        };
        assert_eq!(Some(Duration::from_millis(40)), header_latency);

        let err = ctx.attempt_mut().on_proxy_error_at(
            "10.0.0.1:80",
            AttemptRequestFacts::non_idempotent(),
            error,
            false,
            t0 + Duration::from_millis(120),
        );
        assert_eq!(true, err.retry());
        // Credential rotation must NOT exclude backend IP, and per-attempt override cleared.
        assert!(ctx.attempt().failed_addresses().is_empty());
        assert_eq!(1, ctx.upstream.retries);

        // Attempt 2 restarts handlers & resets payload_size, uses base_body ("{\"base\":true}").
        ctx.attempt_mut()
            .select_peer_at(&mut resolver, t0 + Duration::from_millis(130))
            .await
            .unwrap();
        assert_eq!(0, ctx.state.payload_size);
        assert_eq!(1, restarts.load(Ordering::Relaxed));

        let mut req2 = RequestHeader::build("POST", b"/chat", None).unwrap();
        ctx.attempt_mut()
            .prepare_request_with_at(
                &mut req2,
                t0 + Duration::from_millis(130),
                |_, _| Ok(()),
            )
            .unwrap();
        assert_eq!("Bearer k2", req2.headers["authorization"]);
        let mut c3 = Some(Bytes::from_static(b"part1"));
        ctx.attempt_mut()
            .filter_request_body_at(
                &mut c3,
                true,
                false,
                t0 + Duration::from_millis(130),
            )
            .unwrap();
        assert_eq!(Some(Bytes::from_static(br#"{"base":true}"#)), c3);

        // Truncated POST body still notifies hook for cooldown, but denies retry.
        let mut req3 = RequestHeader::build("POST", b"/chat", None).unwrap();
        ctx.upstream.retries = 0;
        ctx.attempt_mut().prepare_request(&mut req3).unwrap();
        let truncated = AttemptRequestFacts {
            retry_buffer_truncated: true,
            ..AttemptRequestFacts::non_idempotent()
        };
        assert!(matches!(
            ctx.attempt_mut()
                .evaluate_status(truncated, StatusCode::TOO_MANY_REQUESTS),
            UpstreamStatusOutcome::Accept { .. }
        ));
        assert_eq!(2, statuses.lock().len());
    }

    #[test]
    fn test_serve_stale_isolation_and_transport_error_budget() {
        let up = FakeUpstream::new("api");
        let mut ctx = Ctx::default();
        ctx.upstream.upstream_instance = Some(up.clone());
        ctx.upstream.address = "10.0.0.1:80".into();
        ctx.cache.get_or_insert_default().use_stale =
            CacheUseStale::parse_tokens(["404"]).unwrap();

        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        ctx.attempt_mut().prepare_request(&mut req).unwrap();

        let facts = AttemptRequestFacts {
            can_serve_stale_error: true,
            ..AttemptRequestFacts::idempotent()
        };
        let UpstreamStatusOutcome::Abort { error, .. } = ctx
            .attempt_mut()
            .evaluate_status(facts, StatusCode::NOT_FOUND)
        else {
            panic!("expected ServeStale abort on 404");
        };
        assert_eq!(false, error.retry());
        let out = ctx.attempt_mut().on_proxy_error(
            "10.0.0.1:80",
            facts,
            error,
            false,
        );
        assert_eq!(false, out.retry());
        assert!(up.transport_failures.lock().is_empty());
        assert!(ctx.attempt().failed_addresses().is_empty());

        // Stale reused connection retries without excluding address or counting budget.
        let mut ctx2 = Ctx::default();
        ctx2.upstream.upstream_instance = Some(up.clone());
        ctx2.upstream.address = "10.0.0.1:80".into();
        ctx2.upstream.max_retries = Some(0);
        let mut stale_err = pingora::Error::new_up(ErrorType::ConnectionClosed);
        stale_err.retry = RetryType::ReusedOnly;
        let out_stale = ctx2.attempt_mut().on_proxy_error(
            "10.0.0.1:80",
            AttemptRequestFacts::idempotent(),
            stale_err,
            true,
        );
        assert_eq!(true, out_stale.retry());
        assert_eq!(0, ctx2.upstream.retries);
        assert!(ctx2.attempt().failed_addresses().is_empty());
        assert!(up.transport_failures.lock().is_empty());
    }

    #[test]
    fn test_window_expiry_upgrade_bypass_h2_fallback_and_response_accepted() {
        let up = FakeUpstream::new("primary");
        let mut loc = FakeLocation::new("primary");
        loc.fallback = "backup".to_string();
        loc.fallback_on_status = true;
        loc.max_body_size = 5;
        let loc_arc = Arc::new(loc);

        // 1. Upgraded 101 stream bypasses body limit & body override rewriting.
        let mut ctx_up = Ctx::default();
        let t0 = ctx_up.timing.created_at;
        ctx_up.upstream.upstream_instance = Some(up.clone());
        ctx_up.upstream.location_instance = Some(loc_arc.clone());
        ctx_up.set_request_body_override(Bytes::from_static(b"rewritten"));
        let mut req = RequestHeader::build("GET", b"/ws", None).unwrap();
        ctx_up
            .attempt_mut()
            .prepare_request_with_at(&mut req, t0, |_, _| Ok(()))
            .unwrap();
        let mut huge_frame = Some(Bytes::from_static(b"0123456789"));
        ctx_up
            .attempt_mut()
            .filter_request_body_at(&mut huge_frame, false, true, t0)
            .unwrap();
        assert_eq!(Some(Bytes::from_static(b"0123456789")), huge_frame);

        // 2. After ResponseAccepted, downstream/plugin errors do NOT charge transport_failures
        //    or trigger pre-header fallback.
        let UpstreamStatusOutcome::Accept { .. } =
            ctx_up.attempt_mut().evaluate_status_at(
                AttemptRequestFacts::idempotent(),
                StatusCode::OK,
                t0,
            )
        else {
            panic!("expected Accept");
        };
        let plugin_err =
            crate::new_upstream_status_error(StatusCode::BAD_GATEWAY);
        let err_after = ctx_up.attempt_mut().on_proxy_error_at(
            "10.0.0.1:80",
            AttemptRequestFacts::idempotent(),
            plugin_err,
            false,
            t0,
        );
        assert_eq!(false, err_after.retry());
        assert!(up.transport_failures.lock().is_empty());

        // 3. Pre-header H2/PING_TIMEDOUT error fails over when within window, but refuses once
        //    max_retry_window has elapsed.
        let mut ctx_h2 = Ctx::default();
        let th = ctx_h2.timing.created_at;
        ctx_h2.upstream.upstream_instance = Some(up.clone());
        ctx_h2.upstream.location_instance = Some(loc_arc.clone());
        ctx_h2.upstream.address = "10.0.0.1:443".into();
        ctx_h2.upstream.max_retries = Some(0);
        ctx_h2.upstream.max_retry_window = Some(Duration::from_millis(50));
        let mut req_h2 = RequestHeader::build("GET", b"/", None).unwrap();
        ctx_h2
            .attempt_mut()
            .prepare_request_with_at(&mut req_h2, th, |_, _| Ok(()))
            .unwrap();

        let h2_timeout = pingora::Error::new_up(PING_TIMEDOUT);
        let out_h2 = ctx_h2.attempt_mut().on_proxy_error_at(
            "10.0.0.1:443",
            AttemptRequestFacts::idempotent(),
            h2_timeout,
            false,
            th + Duration::from_millis(20),
        );
        assert_eq!(true, out_h2.retry());
        assert_eq!(true, ctx_h2.attempt().is_on_fallback());

        let mut ctx_exp = Ctx::default();
        let te = ctx_exp.timing.created_at;
        ctx_exp.upstream.upstream_instance = Some(up);
        ctx_exp.upstream.location_instance = Some(loc_arc);
        ctx_exp.upstream.address = "10.0.0.1:443".into();
        ctx_exp.upstream.max_retries = Some(2);
        ctx_exp.upstream.max_retry_window = Some(Duration::from_millis(50));
        let conn_expired = ctx_exp.attempt_mut().on_connect_failure_at(
            pingora::Error::new_up(ErrorType::ConnectRefused),
            te + Duration::from_millis(60),
        );
        assert_eq!(false, conn_expired.retry());
        assert_eq!(false, ctx_exp.attempt().is_on_fallback());
    }

    #[tokio::test]
    async fn test_select_peer_503_and_passed_over_recovery() {
        let empty_primary = FakeUpstream::new("empty_primary");
        let empty_backup = FakeUpstream::new("empty_backup");
        let live_primary = FakeUpstream::new("live_primary");
        let mut resolver = FakeResolver::new()
            .insert("empty_primary", empty_primary, vec![])
            .insert("empty_backup", empty_backup, vec![])
            .insert("live_primary", live_primary, vec!["10.0.0.9:80"]);

        // 1. NotFound -> 503.
        let mut ctx_nf = Ctx::default();
        ctx_nf.upstream.location = Arc::from("lo_nf");
        ctx_nf.upstream.location_instance =
            Some(Arc::new(FakeLocation::new("missing")));
        let err_nf = ctx_nf
            .attempt_mut()
            .select_peer_at(&mut resolver, Instant::now())
            .await
            .err()
            .unwrap();
        assert_eq!(ErrorType::HTTPStatus(503), err_nf.etype);

        // 2. NoBackend -> 503 and records queried upstream name.
        let mut ctx_nb = Ctx::default();
        ctx_nb.upstream.location = Arc::from("lo_nb");
        ctx_nb.upstream.location_instance =
            Some(Arc::new(FakeLocation::new("empty_primary")));
        let err_nb = ctx_nb
            .attempt_mut()
            .select_peer_at(&mut resolver, Instant::now())
            .await
            .err()
            .unwrap();
        assert_eq!(ErrorType::HTTPStatus(503), err_nb.etype);
        assert_eq!("empty_primary", ctx_nb.upstream.name.as_ref());

        // 3. Primary has only an already-failed backend (`passed_over`), while
        //    fallback has NoBackend -> recovers `passed_over` instead of 503.
        let mut loc_recover = FakeLocation::new("live_primary");
        loc_recover.fallback = "empty_backup".to_string();
        let mut ctx_rec = Ctx::default();
        ctx_rec.upstream.location = Arc::from("lo_rec");
        ctx_rec.upstream.location_instance = Some(Arc::new(loc_recover));
        ctx_rec
            .attempt
            .failed_addresses
            .push("10.0.0.9:80".to_string());
        let recovered = ctx_rec
            .attempt_mut()
            .select_peer_at(&mut resolver, Instant::now())
            .await
            .unwrap();
        assert_eq!("10.0.0.9:80", recovered);
        assert_eq!(false, ctx_rec.attempt().is_on_fallback());
    }

    #[test]
    fn test_h2_host_override_and_enforce_body_size_413() {
        // 1. Pre-parsed host_authority updates H2 absolute URI authority and Host header.
        let up_auth = FakeUpstream::new("h2_up")
            .with_host("backend.internal:8443")
            .with_host_authority("backend.internal:8443");
        let mut h2_req = RequestHeader::build("GET", b"/", None).unwrap();
        h2_req.set_uri("https://client.example/v1/items?a=1".parse().unwrap());
        apply_upstream_host_override(Some(&*up_auth), &mut h2_req).unwrap();
        assert_eq!(
            "backend.internal:8443",
            h2_req.headers[http::header::HOST].to_str().unwrap()
        );
        assert_eq!(
            Some("backend.internal:8443"),
            h2_req.uri.authority().map(|a| a.as_str())
        );
        assert_eq!(
            "https://backend.internal:8443/v1/items?a=1",
            h2_req.uri.to_string()
        );

        // Fallback parsing from host_header when host_authority() is None.
        let up_hdr_only =
            FakeUpstream::new("h2_up_fallback").with_host("edge.internal");
        let mut h2_req2 = RequestHeader::build("GET", b"/", None).unwrap();
        h2_req2.set_uri("https://client.example/v2".parse().unwrap());
        apply_upstream_host_override(Some(&*up_hdr_only), &mut h2_req2)
            .unwrap();
        assert_eq!(
            Some("edge.internal"),
            h2_req2.uri.authority().map(|a| a.as_str())
        );
        assert_eq!("https://edge.internal/v2", h2_req2.uri.to_string());

        // 2. enforce_body_size returns HTTP 413 once cumulative payload exceeds limit.
        let mut loc = FakeLocation::new("h2_up");
        loc.max_body_size = 10;
        let mut ctx = Ctx::default();
        ctx.upstream.location_instance = Some(Arc::new(loc));
        let c1 = Bytes::from_static(b"123456");
        enforce_body_size(&mut ctx, Some(&c1), false).unwrap();
        assert_eq!(6, ctx.state.payload_size);
        let c2 = Bytes::from_static(b"78901");
        let err_413 =
            enforce_body_size(&mut ctx, Some(&c2), false).err().unwrap();
        assert_eq!(ErrorType::HTTPStatus(413), err_413.etype);
    }

    #[tokio::test]
    async fn test_fallback_blocks_retry_status_codes_but_allows_fresh_credential()
     {
        struct RotateAfterFallbackHook {
            allow_rotate: bool,
        }
        impl UpstreamAttemptHook for RotateAfterFallbackHook {
            fn prepare_upstream_request(
                &mut self,
                _: &str,
                _: &mut RequestHeader,
            ) -> pingora::Result<()> {
                Ok(())
            }
            fn on_upstream_status(
                &mut self,
                _: &str,
                status: StatusCode,
            ) -> UpstreamAttemptAction {
                if self.allow_rotate && status == StatusCode::UNAUTHORIZED {
                    self.allow_rotate = false;
                    UpstreamAttemptAction::RetryWithFreshCredential
                } else {
                    UpstreamAttemptAction::None
                }
            }
        }

        let backup = FakeUpstream::new("backup");
        let mut resolver = FakeResolver::new().insert(
            "backup",
            backup.clone(),
            vec!["10.0.0.2:80"],
        );
        let mut loc = FakeLocation::new("primary");
        loc.fallback = "backup".to_string();
        loc.retry_codes = vec![503, 401];
        let loc_arc = Arc::new(loc);

        // On RouteTarget::Fallback, retry_status_codes (503) is blocked (Accept).
        let mut ctx = Ctx::default();
        ctx.upstream.location_instance = Some(loc_arc.clone());
        ctx.upstream.max_retries = Some(2);
        ctx.attempt.route = RouteTarget::Fallback;
        ctx.push_upstream_attempt_hook(Box::new(RotateAfterFallbackHook {
            allow_rotate: true,
        }));

        ctx.attempt_mut().select_peer(&mut resolver).await.unwrap();
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        ctx.attempt_mut().prepare_request(&mut req).unwrap();
        assert!(matches!(
            ctx.attempt_mut().evaluate_status(
                AttemptRequestFacts::idempotent(),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            UpstreamStatusOutcome::Accept { .. }
        ));

        // On RouteTarget::Fallback, FreshCredential is STILL allowed.
        ctx.attempt_mut().prepare_request(&mut req).unwrap();
        let UpstreamStatusOutcome::Abort { error, .. } =
            ctx.attempt_mut().evaluate_status(
                AttemptRequestFacts::non_idempotent(),
                StatusCode::UNAUTHORIZED,
            )
        else {
            panic!("expected FreshCredential abort on fallback");
        };
        let committed = ctx.attempt_mut().on_proxy_error(
            "10.0.0.2:80",
            AttemptRequestFacts::non_idempotent(),
            error,
            false,
        );
        assert_eq!(true, committed.retry());
        assert_eq!(true, ctx.attempt().is_on_fallback());
        assert_eq!(1, ctx.upstream.retries);
        assert!(ctx.attempt().failed_addresses().is_empty());
    }
}
