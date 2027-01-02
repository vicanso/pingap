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

use crate::{Plugin, PluginChainFlags};
use ahash::AHashMap;
use bytes::Bytes;
use http::{HeaderName, HeaderValue, StatusCode};
#[cfg(feature = "tracing")]
use opentelemetry::{
    KeyValue,
    trace::{Span, Status},
};
use pingora::http::RequestHeader;
use pingora::proxy::Session;
use pingora_limits::inflight::Guard;
use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

mod addr_str;
mod cache_info;
mod features;
mod log_field;
mod tls_digest;

pub use addr_str::*;
pub use cache_info::*;
pub use features::*;
pub use log_field::*;
pub use tls_digest::*;

/// Trait for upstream instance, used to handle the upstream instance lifecycle.
pub trait UpstreamInstance: Send + Sync {
    /// The backend at `address` failed the request before it answered:
    /// the connection could not be made, or broke before a response
    /// header came. A pooled connection the backend had already closed
    /// does not count. Counted against the backend in its stats and by
    /// its circuit breaker; nothing happens for an upstream that keeps no
    /// stats of its backends.
    fn on_transport_failure(&self, address: &str);
    /// The backend at `address` answered with `status`. Counted in its
    /// stats and fed to its circuit breaker, as a failure when the status
    /// is a 5xx or one of the upstream's `failure_status_codes`, as a
    /// success otherwise (which is what closes a half-open breaker).
    /// Nothing happens for an upstream that keeps no stats of its
    /// backends.
    fn on_response(&self, address: &str, status: StatusCode);
    /// The backend at `address` answered with `status` after waiting
    /// `header_latency` for its response headers. Defaults to
    /// [`Self::on_response`]; implementations with `backend_slow_threshold`
    /// also count responses whose `header_latency` exceeds that threshold as a
    /// failure.
    fn on_response_with_latency(
        &self,
        address: &str,
        status: StatusCode,
        header_latency: Option<Duration>,
    ) {
        let _ = header_latency;
        self.on_response(address, status);
    }
    /// Configured `Slow Outlier` response-header latency threshold
    /// (`backend_slow_threshold`), when active on this upstream.
    fn slow_threshold(&self) -> Option<Duration> {
        None
    }
    /// Whether this upstream evaluates upstream response-header latency against
    /// a configured `Slow Outlier` threshold (`backend_slow_threshold`).
    fn has_slow_threshold(&self) -> bool {
        self.slow_threshold().is_some()
    }
    /// Marks the request as finished on this upstream.
    ///
    /// Returns the number of in-flight requests still being processed *after*
    /// releasing this one (so a zero means the upstream is idle).
    fn completed(&self) -> i32;
    /// Whether connections to this upstream start with a per-client PROXY
    /// protocol header (`send_proxy_protocol`).
    fn sends_proxy_protocol(&self) -> bool {
        false
    }
    /// Pre-validated `Host` header override configured on this upstream
    /// (`UpstreamConf::host`), when set.
    fn host_header(&self) -> Option<&HeaderValue> {
        None
    }
    /// Pre-parsed URI authority matching [`Self::host_header`], used when
    /// rewriting outgoing request URIs that carry an authority (such as HTTP/2).
    fn host_authority(&self) -> Option<&http::uri::Authority> {
        None
    }
    /// OpenTelemetry span name for an attempt routed to this upstream.
    fn span_name(&self) -> &str {
        ""
    }
}

/// Trait for location instance
pub trait LocationInstance: Send + Sync {
    /// Get location's name
    fn name(&self) -> &str;
    /// Get the upstream of location
    fn upstream(&self) -> &str;
    /// The upstream a request goes to when the upstream has no backend for
    /// it, or one it could not connect to and no retry is left. Empty for
    /// a location without one.
    fn fallback_upstream(&self) -> &str {
        ""
    }
    /// Whether the location has a rewrite rule at all, so that the uri of
    /// a request is only kept (`Features::original_uri`) where it may be
    /// replaced.
    fn has_rewrite(&self) -> bool {
        false
    }
    /// Rewrites the request url. Returns whether the path changed; named
    /// captures of the rewrite pattern are added to `variables`. An error
    /// when the rule gives something that is no path: the request is then
    /// refused and not sent on with the path it came with.
    fn rewrite(
        &self,
        header: &mut RequestHeader,
        variables: &mut Option<AHashMap<String, String>>,
    ) -> pingora::Result<bool>;
    /// Returns the proxy header to upstream
    fn headers(&self) -> Option<&Vec<(HeaderName, HeaderValue, bool)>>;
    /// Returns the client body size limit
    fn client_body_size_limit(&self) -> usize;
    /// Called when the request is received from the client
    /// Returns
    /// `Result<(u64, i32)>` - A tuple containing:
    ///   - The new total number of accepted requests (u64)
    ///   - The new number of currently processing requests (i32)
    fn on_request(&self) -> pingora::Result<(u64, i32)>;
    /// Called when the response is received from the upstream
    fn on_response(&self);
    /// Puts the timeouts of the location in place of the upstream's, on the
    /// peer of one of its requests. A location that sets none leaves the
    /// peer as it is.
    fn apply_timeouts(
        &self,
        _options: &mut pingora::upstreams::peer::PeerOptions,
    ) {
    }
    /// Returns whether an upstream response HTTP status code is eligible for
    /// retrying on this location (`retry_status_codes`).
    fn should_retry_status(&self, _status: u16) -> bool {
        false
    }
    /// Whether buffered non-idempotent requests (such as `POST`) may be
    /// retried on `retry_status_codes` or pre-header upstream errors while the
    /// retry buffer has not been truncated (`LocationConf::retry_non_idempotent`).
    fn retry_non_idempotent(&self) -> bool {
        false
    }
    /// Whether a request may fail over once to [`Self::fallback_upstream`]
    /// after primary upstream retries are exhausted on `retry_status_codes` or a
    /// pre-header upstream error (`LocationConf::fallback_on_status`).
    fn fallback_on_status(&self) -> bool {
        false
    }
}

/// Returns a shared empty `Arc<str>` cached per thread so [`UpstreamInfo::default`]
/// avoids heap allocations and cross-core refcount contention on every request.
#[inline]
pub fn empty_arc_str() -> Arc<str> {
    thread_local! {
        static EMPTY: Arc<str> = Arc::from("");
    }
    EMPTY.with(Arc::clone)
}

/// Information about the upstream (backend) server.
pub struct UpstreamInfo {
    /// Upstream instance
    pub upstream_instance: Option<Arc<dyn UpstreamInstance>>,
    /// Location instance
    pub location_instance: Option<Arc<dyn LocationInstance>>,
    /// The location (route) that directed the request to this upstream.
    pub location: Arc<str>,
    /// The name of the upstream server or group.
    pub name: Arc<str>,
    /// The address of the upstream server.
    pub address: Arc<str>,
    /// Indicates if the connection to the upstream was reused.
    pub reused: bool,
    /// The number of requests currently being processed by the upstream.
    pub processing_count: Option<i32>,
    /// The current number of active connections to the upstream.
    pub connected_count: Option<i32>,
    /// The HTTP status code of upstream response.
    pub status: Option<StatusCode>,
    /// The number of retries for failed connections.
    pub retries: u8,
    /// The upstream the request left for the fallback: it could not take
    /// it, which the dashboard counts as its error.
    pub fallback_from: Option<Arc<str>>,
    /// Maximum number of retries for failed connections.
    pub max_retries: Option<u8>,
    /// The maximum total time window allowed for an operation and all of its subsequent retries.
    ///
    /// The timer starts from the beginning of the **initial attempt**. Once this time window
    /// is exceeded, no more retries will be initiated, even if the maximum number of
    /// retries (`max_retries`) has not been reached.
    ///
    /// If set to `None`, there is no time limit for the retry process.
    pub max_retry_window: Option<Duration>,
    /// The request as one in flight on its backend, for an upstream that
    /// chooses by that (`least_conn`): counted from the attempt to the
    /// next one, or to the end of the request.
    pub backend_inflight: Option<InflightGuard>,
    /// The cookie that keeps the client on the backend it was given,
    /// for an upstream that does so (`sticky:<cookie>`): `name=value`,
    /// to be set on the response when the client does not have it yet,
    /// or has it for another backend.
    pub sticky_cookie: Option<String>,
}

impl Default for UpstreamInfo {
    #[inline]
    fn default() -> Self {
        let empty = empty_arc_str();
        Self {
            upstream_instance: None,
            location_instance: None,
            location: empty.clone(),
            name: empty.clone(),
            address: empty,
            reused: false,
            processing_count: None,
            connected_count: None,
            status: None,
            retries: 0,
            fallback_from: None,
            max_retries: None,
            max_retry_window: None,
            backend_inflight: None,
            sticky_cookie: None,
        }
    }
}

/// One request in flight on a backend, for as long as this is kept: the
/// count goes up when it is made and down when it is dropped, whichever
/// way the request ends.
pub struct InflightGuard(Arc<AtomicU32>);

impl InflightGuard {
    /// Counts a request in on `count`; it is counted out when the guard
    /// is dropped.
    pub fn new(count: Arc<AtomicU32>) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        Self(count)
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What a limit has left for the client of this request, as the
/// `X-RateLimit-*` response headers tell it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitQuota {
    /// What the limit allows: requests in any one interval, or at once.
    pub limit: u64,
    /// How many of them are left, this request counted.
    pub remaining: u64,
    /// In how many seconds all of them are back if nothing more is sent.
    /// `None` for a limit on concurrent requests, where that is whenever
    /// they end.
    pub reset: Option<u64>,
}

/// State related to the current request being processed.
#[derive(Default)]
pub struct RequestState {
    /// A unique identifier for the request.
    pub request_id: Option<String>,
    /// The HTTP status code of the response.
    pub status: Option<StatusCode>,
    /// The size of the request payload in bytes.
    pub payload_size: usize,
    /// The inflight limiters this request is counted in, one guard each.
    /// A limiter's count goes down again when its guard is dropped, at the
    /// end of the request.
    pub guards: Vec<Guard>,
    /// Guards for exact-mode concurrent request limiters (`mode = "exact"`).
    pub exact_guards: Vec<crate::ExactInflightGuard>,
    /// The total number of requests currently being processed by the service.
    pub processing_count: i32,
    /// The total number of requests accepted by the service.
    pub accepted_count: u64,
    /// The number of requests currently being processed for this location.
    pub location_processing_count: i32,
    /// The total number of requests accepted for this location.
    pub location_accepted_count: u64,
    /// The admin answered the request: it is no part of the traffic the
    /// dashboard shows, which would otherwise be its own polling.
    pub admin: bool,
    /// The request passed every filter and is on its way to an upstream.
    /// A failure from here on closes the client's connection, whatever
    /// the proxy says of it: pingora asks whether it may be kept only for
    /// a request that failed in one of the filters.
    pub proxying: bool,
    /// A stale response of the cache is being answered for a `5xx` of
    /// the upstream (`stale-if-error`). The proxy goes by it to tell
    /// where the body of that answer ends, which pingora does not say on
    /// this path: see `Server::response_body_filter`.
    pub stale_for_status: bool,
    /// The plugins have been told that the body of the response ends:
    /// they are told once, whoever says it.
    pub body_end_said: bool,
    /// The budget to report to the client, from the limit that has the
    /// least left of those that were asked to report theirs.
    pub rate_limit: Option<RateLimitQuota>,
    /// Whether this context belongs to an internal subrequest (such as a cache
    /// slice segment fetch) that must not emit duplicate request metrics or
    /// access logs.
    pub internal_subrequest: bool,
    /// Whether this request incremented the server's Prometheus in-flight gauge.
    pub counted_in_prometheus: bool,
    /// Whether per-plugin timing measurements are enabled for this request,
    /// snapshotted from the server runtime during context initialization.
    pub enable_server_timing: bool,
}

/// A plugin paired with the name it was registered under in the location config.
pub type NamedPlugin = (Arc<str>, Arc<dyn Plugin>);

/// Represents the state of a request/response cycle, tracking various metrics and properties
/// including connection details, caching information, and upstream server interactions.
#[derive(Default)]
pub struct Ctx {
    /// Information about the client connection.
    pub conn: ConnectionInfo,
    /// Information about the upstream server.
    pub upstream: UpstreamInfo,
    /// Timing metrics for the request lifecycle.
    pub timing: Timing,
    /// State related to the current request.
    pub state: RequestState,
    /// Cache-related information. Boxed behind an `Option`: most requests
    /// never touch the cache, and a `None` costs a pointer instead of the
    /// whole struct on every `Ctx`.
    pub cache: Option<Box<CacheInfo>>,
    /// Optional features, boxed for the same reason.
    pub features: Option<Box<Features>>,
    /// Plugins for the current location, shared with the location's cache
    /// of resolved plugins so a request only bumps a reference count.
    pub plugins: Option<Arc<[NamedPlugin]>>,
    /// Precomputed step/capability flags for [`Ctx::plugins`]. Defaults to
    /// [`PluginChainFlags::ALL`] so tests setting `plugins` directly without
    /// going through a location still run all hooks.
    pub plugin_flags: PluginChainFlags,
    /// The same list, left here while the request plugins run when one of
    /// them asks to see the responses of the others
    /// (`handles_plugin_response`), for a plugin that writes its response
    /// itself: see [`crate::decorate_plugin_response`].
    pub response_plugins: Option<Arc<[NamedPlugin]>>,
    /// Per-request upstream attempt state machine governing retries,
    /// failovers, `Slow Outlier` response-header timing, and attempt hooks.
    #[doc(hidden)]
    pub attempt: crate::UpstreamAttempt,
}

impl Ctx {
    /// Creates a new Ctx instance with the current timestamp and default values.
    ///
    /// Returns a new Ctx struct initialized with the current timestamp and all other fields
    /// set to their default values.
    pub fn new() -> Self {
        Self {
            ..Default::default()
        }
    }

    /// Adds a variable to the state's variables map with the given key and value.
    ///
    /// # Arguments
    /// * `key` - The variable name.
    /// * `value` - The value to store for this variable.
    #[inline]
    pub fn add_variable(&mut self, key: &str, value: &str) {
        // Lazily initialize features and variables map.
        let features = self.features.get_or_insert_default();
        let variables = features.variables.get_or_insert_with(AHashMap::new);
        variables.insert(key.to_string(), value.to_string());
    }

    /// Extends the variables map with the given key-value pairs.
    ///
    /// # Arguments
    /// * `values` - A HashMap containing the key-value pairs to add.
    #[inline]
    pub fn extend_variables(&mut self, values: AHashMap<String, String>) {
        let features = self.features.get_or_insert_default();
        if let Some(variables) = features.variables.as_mut() {
            variables.extend(values);
        } else {
            features.variables = Some(values);
        }
    }

    /// Returns the value of a variable by key.
    ///
    /// # Arguments
    /// * `key` - The key of the variable to retrieve.
    ///
    /// Returns: Option<&str> representing the value of the variable, or None if the variable does not exist.
    #[inline]
    pub fn get_variable(&self, key: &str) -> Option<&str> {
        self.features
            .as_ref()?
            .variables
            .as_ref()?
            .get(key)
            .map(|v| v.as_str())
    }

    /// Keeps `note` for the plugin that calls itself `name`, until the
    /// request ends.
    ///
    /// For a decision that is made once and has to hold: the request a
    /// later step sees is not the one the first step saw - a location
    /// rewrites the path, another plugin takes a parameter out of the
    /// query or changes a header - and a plugin that decided again from
    /// what is there then could come to the other answer.
    #[inline]
    pub fn set_plugin_note(&mut self, name: &str, note: &'static str) {
        let notes = self
            .features
            .get_or_insert_default()
            .plugin_notes
            .get_or_insert_default();
        match notes.iter_mut().find(|(key, _)| key == name) {
            Some(found) => found.1 = note,
            None => notes.push((name.to_string(), note)),
        }
    }

    /// What [`Ctx::set_plugin_note`] kept under `name`.
    #[inline]
    pub fn get_plugin_note(&self, name: &str) -> Option<&'static str> {
        self.features
            .as_ref()?
            .plugin_notes
            .as_ref()?
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, note)| *note)
    }

    /// Keeps `value` for the plugin that calls itself `name`, until the
    /// request ends: a [`Ctx::set_plugin_note`] that is not a text, such
    /// as what the request step hands to the response step.
    pub fn set_plugin_value<T: Any + Send + Sync>(
        &mut self,
        name: &str,
        value: T,
    ) {
        let values = self
            .features
            .get_or_insert_default()
            .plugin_values
            .get_or_insert_default();
        match values.iter_mut().find(|(key, _)| key == name) {
            Some(found) => found.1 = Box::new(value),
            None => values.push((name.to_string(), Box::new(value))),
        }
    }

    /// What [`Ctx::set_plugin_value`] kept under `name`, if it is a `T`.
    pub fn get_plugin_value<T: Any + Send + Sync>(
        &self,
        name: &str,
    ) -> Option<&T> {
        self.features
            .as_ref()?
            .plugin_values
            .as_ref()?
            .iter()
            .find(|(key, _)| key == name)
            .and_then(|(_, value)| value.downcast_ref::<T>())
    }

    /// Mutable access to what [`Ctx::set_plugin_value`] kept under `name`,
    /// if it is a `T`.
    pub fn get_plugin_value_mut<T: Any + Send + Sync>(
        &mut self,
        name: &str,
    ) -> Option<&mut T> {
        self.features
            .as_mut()?
            .plugin_values
            .as_mut()?
            .iter_mut()
            .find(|(key, _)| key == name)
            .and_then(|(_, value)| value.downcast_mut::<T>())
    }

    /// Registers a per-attempt [`UpstreamAttemptHook`] for this request.
    #[inline]
    pub fn push_upstream_attempt_hook(
        &mut self,
        hook: Box<dyn UpstreamAttemptHook>,
    ) {
        self.attempt.push_hook(hook);
    }

    /// Stores a replacement request body sent to upstream peers instead of the
    /// original buffered payload.
    ///
    /// Intended for non-empty request bodies whose retry buffer was already
    /// populated via [`read_buffered_request_body`].
    #[inline]
    pub fn set_request_body_override(&mut self, body: Bytes) {
        self.attempt.set_base_body_override(body);
    }

    /// Returns the replacement request body configured via
    /// [`Self::set_request_body_override`], if any.
    #[inline]
    pub fn request_body_override(&self) -> Option<&Bytes> {
        self.attempt.base_body_override()
    }

    /// Returns the effective replacement request body for the current upstream
    /// attempt, preferring the per-attempt override over
    /// [`Self::request_body_override`].
    #[inline]
    pub fn effective_request_body_override(&self) -> Option<&Bytes> {
        self.attempt.effective_body_override()
    }

    /// Ends any active OpenTelemetry upstream attempt span, recording
    /// upstream address, connection reuse, phase timings, and error status.
    #[cfg(feature = "tracing")]
    #[inline]
    pub fn finish_upstream_span(&mut self, is_error: bool) {
        let Some(mut span) =
            self.features.as_mut().and_then(|f| f.upstream_span.take())
        else {
            return;
        };
        if span.is_recording() {
            // Through the getters: a phase that never finished still holds
            // its start marker, a negative number.
            span.set_attributes([
                KeyValue::new("upstream.addr", self.upstream.address.clone()),
                KeyValue::new("upstream.reused", self.upstream.reused),
                KeyValue::new(
                    "upstream.connect_time",
                    self.get_upstream_connect_time().unwrap_or_default() as i64,
                ),
                KeyValue::new(
                    "upstream.processing_time",
                    self.get_upstream_processing_time().unwrap_or_default()
                        as i64,
                ),
                KeyValue::new(
                    "upstream.response_time",
                    self.get_upstream_response_time().unwrap_or_default()
                        as i64,
                ),
            ]);
            if is_error {
                span.set_status(Status::error(""));
            }
        }
        span.end();
    }

    /// Says that a plugin reads the body of the answer to this request on
    /// its way to the client - signs it as a token, rewrites it by rules -
    /// and so has to have it as the upstream sends it.
    ///
    /// What looks at the response before the plugins of the response step
    /// do goes by it: compression in its upstream mode, which codes the
    /// body as it arrives from the upstream, leaves such a response as it
    /// comes. Coded there, the body was opaque bytes to every plugin
    /// after it, whatever their order in the list.
    ///
    /// `types` are the content types the plugin reads (prefixes, in lower
    /// case), where it reads only some: the others are none of its
    /// business and are coded as before. `None` is every response.
    #[inline]
    pub fn keep_response_body_plain(&mut self, types: Option<&[String]>) {
        let wanted =
            &mut self.features.get_or_insert_default().plain_response_body;
        *wanted = match (wanted.take(), types) {
            (Some(PlainBody::Any), _) | (_, None) => Some(PlainBody::Any),
            (Some(PlainBody::Types(mut all)), Some(types)) => {
                all.extend_from_slice(types);
                Some(PlainBody::Types(all))
            },
            (None, Some(types)) => Some(PlainBody::Types(types.to_vec())),
        };
    }

    /// Whether a plugin asked for the body of this response as the
    /// upstream sends it ([`Ctx::keep_response_body_plain`]). `is_of` says
    /// whether the response is of one of the content types it is given.
    #[inline]
    pub fn response_body_stays_plain(
        &self,
        is_of: impl FnOnce(&[String]) -> bool,
    ) -> bool {
        let wanted = self
            .features
            .as_ref()
            .and_then(|features| features.plain_response_body.as_ref());
        match wanted {
            None => false,
            Some(PlainBody::Any) => true,
            Some(PlainBody::Types(types)) => is_of(types),
        }
    }

    /// Adds a modify body handler to the context.
    ///
    /// # Arguments
    /// * `name` - The name of the handler.
    /// * `handler` - The handler to add.
    #[inline]
    pub fn add_modify_body_handler(
        &mut self,
        name: &str,
        handler: Box<dyn ModifyResponseBody>,
    ) {
        let features = self.features.get_or_insert_default();
        let handlers = features
            .modify_body_handlers
            .get_or_insert_with(AHashMap::new);
        handlers.insert(name.to_string(), handler);
    }

    /// Has `handler` see the body of the request as the proxy passes it
    /// to the upstream.
    #[inline]
    pub fn add_request_body_handler(
        &mut self,
        handler: Box<dyn HandleRequestBody>,
    ) {
        self.features
            .get_or_insert_default()
            .request_body_handlers
            .get_or_insert_default()
            .push(handler);
    }

    /// Returns the modify body handler by name.
    #[inline]
    pub fn get_modify_body_handler(
        &mut self,
        name: &str,
    ) -> Option<&mut Box<dyn ModifyResponseBody>> {
        self.features
            .as_mut()
            .and_then(|f| f.modify_body_handlers.as_mut())
            .and_then(|h| h.get_mut(name))
    }

    // A private helper function to filter out time values that are too large (over an hour),
    // which might indicate an error or uninitialized state.
    #[inline]
    fn get_time_field(&self, field: Option<i32>) -> Option<u32> {
        if let Some(value) = field
            && value >= 0
        {
            return Some(value as u32);
        }
        None
    }

    /// Returns the upstream response time if it's less than one hour, otherwise None.
    /// This helps filter out potentially invalid or stale timing data.
    ///
    /// Returns: Option<u64> representing milliseconds, or None if time exceeds 1 hour.
    #[inline]
    pub fn get_upstream_response_time(&self) -> Option<u32> {
        self.get_time_field(self.timing.upstream_response)
    }

    /// Returns the upstream connect time if it's less than one hour, otherwise None.
    /// This helps filter out potentially invalid or stale timing data.
    ///
    /// Returns: Option<u64> representing milliseconds, or None if time exceeds 1 hour.
    #[inline]
    pub fn get_upstream_connect_time(&self) -> Option<u32> {
        self.get_time_field(self.timing.upstream_connect)
    }

    /// Returns the upstream processing time if it's less than one hour, otherwise None.
    /// This helps filter out potentially invalid or stale timing data.
    ///
    /// Returns: Option<u64> representing milliseconds, or None if time exceeds 1 hour.
    #[inline]
    pub fn get_upstream_processing_time(&self) -> Option<u32> {
        self.get_time_field(self.timing.upstream_processing)
    }

    /// From the upstream connection to the first chunk of the response
    /// body, in milliseconds. None for a response without a body, and
    /// for one that did not come from an upstream.
    #[inline]
    pub fn get_upstream_first_body_time(&self) -> Option<u32> {
        self.get_time_field(self.timing.upstream_first_body)
    }

    /// Adds a plugin processing time to the context.
    ///
    /// # Arguments
    /// * `name` - The name of the plugin.
    /// * `time` - The time taken by the plugin in milliseconds.
    #[inline]
    pub fn add_plugin_processing_time(&mut self, name: &Arc<str>, time: u32) {
        // Lazily initialize features and the processing times vector.
        let features = self.features.get_or_insert_default();
        let times = features
            .plugin_processing_times
            .get_or_insert_with(|| Vec::with_capacity(5));
        if let Some(item) = times.iter_mut().find(|item| &item.0 == name) {
            item.1 += time;
        } else {
            times.push((Arc::clone(name), time));
        }
    }
}

/// Maximum request body size Pingora `0.9.1` buffers for retries (`64 KiB`).
pub const MAX_BUFFERED_REQUEST_BODY: usize = 64 * 1024;

/// Safely reads and buffers a non-chunked HTTP request body up to
/// `min(max_bytes, 65_536)` bytes without truncating Pingora's retry buffer.
///
/// Returns `Ok(None)` immediately when `Transfer-Encoding` is present or when
/// `Content-Length` is absent, zero, or exceeds the clamped limit so streaming
/// requests stay unbuffered. When a prior plugin has already completed reading
/// the body, the existing retry buffer is returned without re-reading.
pub async fn read_buffered_request_body(
    session: &mut Session,
    max_bytes: usize,
) -> pingora::Result<Option<Bytes>> {
    let cap = max_bytes.min(MAX_BUFFERED_REQUEST_BODY);
    let headers = &session.req_header().headers;
    if headers.contains_key(http::header::TRANSFER_ENCODING) {
        return Ok(None);
    }
    let Some(content_length) = headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    else {
        return Ok(None);
    };
    if content_length == 0 || content_length > cap {
        return Ok(None);
    }
    if session.as_mut().is_body_done() {
        return Ok(session.as_ref().get_retry_buffer());
    }
    session.as_mut().enable_retry_buffering();
    while session.as_mut().read_request_body().await?.is_some() {}
    Ok(session.as_ref().get_retry_buffer())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::get_cache_key;
    use bytes::BytesMut;
    use http::Uri;
    use pingora::cache::key::CacheHashKey;
    use pretty_assertions::assert_eq;
    use std::sync::Arc;

    #[test]
    fn test_ctx_new() {
        let ctx = Ctx::new();
        // Check that created_at is a recent timestamp.
        // It should be within the last 100ms.
        let elapsed_ms = ctx.timing.elapsed().as_millis();
        assert!(elapsed_ms < 100, "created_at should be a recent timestamp");
        assert!(ctx.timing.completed_elapsed.is_none());
        // Check that other fields are correctly defaulted.
        assert!(ctx.cache.is_none());
        assert!(ctx.features.is_none());
        assert_eq!(ctx.conn.id, 0);
    }

    #[test]
    fn test_plugin_values() {
        let mut ctx = Ctx::new();
        assert_eq!(None, ctx.get_plugin_value::<u16>("a"));
        ctx.set_plugin_value("a", Arc::new(200u16));
        ctx.set_plugin_value("b", "text".to_string());
        assert_eq!(
            Some(&200),
            ctx.get_plugin_value::<Arc<u16>>("a").map(|v| &**v)
        );
        assert_eq!(
            Some("text"),
            ctx.get_plugin_value::<String>("b").map(|v| v.as_str())
        );
        // Of another type: none.
        assert_eq!(None, ctx.get_plugin_value::<u16>("a"));
        // The last one kept is the one there.
        ctx.set_plugin_value("a", 404u16);
        assert_eq!(Some(&404), ctx.get_plugin_value::<u16>("a"));
    }

    #[test]
    fn test_plugin_notes() {
        let mut ctx = Ctx::new();
        assert_eq!(None, ctx.get_plugin_note("a"));
        ctx.set_plugin_note("a", "gzip");
        ctx.set_plugin_note("b", "");
        assert_eq!(Some("gzip"), ctx.get_plugin_note("a"));
        assert_eq!(Some(""), ctx.get_plugin_note("b"));
        assert_eq!(None, ctx.get_plugin_note("c"));
        // The last one said is the one kept.
        ctx.set_plugin_note("a", "br");
        assert_eq!(Some("br"), ctx.get_plugin_note("a"));
        assert_eq!(
            2,
            ctx.features
                .as_ref()
                .unwrap()
                .plugin_notes
                .as_ref()
                .unwrap()
                .len()
        );
    }

    #[test]
    fn test_add_and_get_variable() {
        let mut ctx = Ctx::new();
        assert!(
            ctx.get_variable("key1").is_none(),
            "Should be None before adding"
        );

        ctx.add_variable("key1", "value1");
        ctx.add_variable("key2", "value2");

        assert_eq!(ctx.get_variable("key1"), Some("value1"));
        assert_eq!(ctx.get_variable("key2"), Some("value2"));
        assert_eq!(ctx.get_variable("nonexistent"), None);
    }

    /// Tests the helper functions for getting filtered time values.
    #[test]
    fn test_get_time_field() {
        let mut ctx = Ctx::new();

        // Test with a valid time
        ctx.timing.upstream_response = Some(100);
        assert_eq!(ctx.get_upstream_response_time(), Some(100));

        // Test with a time is negative
        ctx.timing.upstream_response = Some(-1);
        assert_eq!(
            ctx.get_upstream_response_time(),
            None,
            "Time exceeding one hour should be None"
        );

        // Test with None
        ctx.timing.upstream_response = None;
        assert_eq!(ctx.get_upstream_response_time(), None);
    }

    /// Tests the `get_cache_key` function's logic more thoroughly.
    #[test]
    fn test_get_cache_key() {
        let method = "GET";
        // HTTP/2: the host is in the uri.
        let mut h2 = RequestHeader::build("GET", b"/", None).unwrap();
        h2.set_uri(Uri::from_static("https://example.com/path?a=1"));
        // HTTP/1.1: the uri is the path, the host is a header.
        let h1 = |host: &str, path: &str| {
            let mut header =
                RequestHeader::build("GET", path.as_bytes(), None).unwrap();
            header.insert_header("Host", host).unwrap();
            header
        };

        // Case 1: No cache info in context.
        let ctx_no_cache = Ctx::new();
        let key1 = get_cache_key(&ctx_no_cache, method, &h2);
        assert_eq!(key1.user_tag, "");
        assert_eq!(key1.primary_key_str(), Some(""));

        // Case 2: Cache info with namespace but no keys.
        let mut ctx_with_ns = Ctx::new();
        ctx_with_ns.cache = Some(Box::new(CacheInfo {
            namespace: Some("my-ns".to_string()),
            ..Default::default()
        }));
        let key2 = get_cache_key(&ctx_with_ns, method, &h2);
        assert_eq!(key2.user_tag, "my-ns");
        assert_eq!(
            key2.primary_key_str(),
            Some("my-nsGET:example.com/path?a=1")
        );
        // Changing what goes into the key makes every entry an older
        // pingap wrote to disk unreachable after the upgrade, so the hash
        // of a known key is pinned here.
        assert_eq!(key2.primary(), "8fe845e5498004cd81203be9074a8e68");

        // The same request over HTTP/1.1 is the same entry, whatever the
        // spelling of the host and whichever port it came in on.
        for host in ["example.com", "Example.COM", "example.com:8443"] {
            let key =
                get_cache_key(&ctx_with_ns, method, &h1(host, "/path?a=1"));
            assert_eq!(key2.primary(), key.primary(), "{host}");
        }
        // Regression: another host is another entry. Over HTTP/1.1 the host
        // used to be missing from the key.
        let other =
            get_cache_key(&ctx_with_ns, method, &h1("other.com", "/path?a=1"));
        assert_eq!(
            other.primary_key_str(),
            Some("my-nsGET:other.com/path?a=1")
        );
        assert_ne!(key2.primary(), other.primary());
        // Regression: the host is the client's to write, and must not be
        // able to stand in for a piece of the path. These two used to have
        // one key.
        let odd = get_cache_key(
            &ctx_with_ns,
            method,
            &h1("example.com/static", "/app.js"),
        );
        let plain = get_cache_key(
            &ctx_with_ns,
            method,
            &h1("example.com", "/static/app.js"),
        );
        assert_eq!(
            odd.primary_key_str(),
            Some("my-nsGET:example.com%2Fstatic/app.js")
        );
        assert_ne!(odd.primary(), plain.primary());
        // An escape of its own does not get it there either.
        let escaped = get_cache_key(
            &ctx_with_ns,
            method,
            &h1("example.com%2Fstatic", "/app.js"),
        );
        assert_ne!(odd.primary(), escaped.primary());

        // No host at all (HTTP/1.0).
        let bare = RequestHeader::build("GET", b"/path", None).unwrap();
        assert_eq!(
            get_cache_key(&ctx_with_ns, method, &bare).primary_key_str(),
            Some("my-nsGET:/path")
        );

        // Case 3: Cache info with namespace and multiple keys.
        let mut ctx_with_keys = Ctx::new();
        ctx_with_keys.cache = Some(Box::new(CacheInfo {
            namespace: Some("my-ns".to_string()),
            keys: Some(vec!["user-123".to_string(), "desktop".to_string()]),
            ..Default::default()
        }));
        let key3 = get_cache_key(&ctx_with_keys, method, &h2);
        assert_eq!(key3.user_tag, "my-ns");
        assert_eq!(
            key3.primary_key_str(),
            Some("my-nsuser-123:desktop:GET:example.com/path?a=1")
        );
    }

    #[test]
    fn test_add_variable() {
        let mut ctx = Ctx::new();
        ctx.add_variable("key1", "value1");
        ctx.add_variable("key2", "value2");
        ctx.extend_variables(AHashMap::from([
            ("key3".to_string(), "value3".to_string()),
            ("key4".to_string(), "value4".to_string()),
        ]));
        let variables =
            ctx.features.as_ref().unwrap().variables.as_ref().unwrap();
        // NOTE: The current implementation in the main code doesn't add the '$' prefix automatically.
        // The test should reflect the actual implementation.
        assert_eq!(variables.get("key1"), Some(&"value1".to_string()));
        assert_eq!(variables.get("key2"), Some(&"value2".to_string()));
        assert_eq!(variables.get("key3"), Some(&"value3".to_string()));
        assert_eq!(variables.get("key4"), Some(&"value4".to_string()));
    }

    #[test]
    fn test_add_plugin_processing_time() {
        let mut ctx = Ctx::new();
        ctx.add_plugin_processing_time(&Arc::from("plugin1"), 100);
        ctx.add_plugin_processing_time(&Arc::from("plugin2"), 200);
        assert_eq!(
            ctx.features.unwrap().plugin_processing_times,
            Some(vec![
                (Arc::from("plugin1"), 100),
                (Arc::from("plugin2"), 200)
            ])
        );
    }

    #[test]
    fn test_modify_body_handler() {
        let mut ctx = Ctx::default();

        struct TestHandler {}
        impl ModifyResponseBody for TestHandler {
            fn handle(
                &mut self,
                _session: &Session,
                body: &mut Option<bytes::Bytes>,
                _end_of_stream: bool,
            ) -> pingora::Result<()> {
                *body = Some(Bytes::from("test"));
                Ok(())
            }
        }

        ctx.add_modify_body_handler("test", Box::new(TestHandler {}));
        assert_eq!(true, ctx.get_modify_body_handler("test").is_some());
    }

    #[tokio::test]
    async fn test_read_buffered_request_body_limits_and_reuse() {
        let make_session = async |raw: Vec<u8>| {
            let mock_io = tokio_test::io::Builder::new().read(&raw).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            session
        };

        // 1. Missing Content-Length, zero Content-Length, chunked Transfer-Encoding,
        //    and > limit (including clamping > 64 KiB) all return Ok(None) untouched.
        for raw in [
            b"POST /v1/chat HTTP/1.1\r\nHost: a\r\n\r\n".to_vec(),
            b"POST /v1/chat HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n"
                .to_vec(),
            b"POST /v1/chat HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n"
                .to_vec(),
            format!(
                "POST /v1/chat HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n{}",
                1025,
                "x".repeat(1025)
            )
            .into_bytes(),
            format!(
                "POST /v1/chat HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n",
                MAX_BUFFERED_REQUEST_BODY + 1
            )
            .into_bytes(),
        ] {
            let mut s = make_session(raw).await;
            let got = read_buffered_request_body(&mut s, 1024).await.unwrap();
            assert_eq!(None, got);
        }

        // Clamped above 64 KiB still refuses > 64 KiB without truncating.
        let over_64k = format!(
            "POST /v1/chat HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n",
            MAX_BUFFERED_REQUEST_BODY + 1
        )
        .into_bytes();
        let mut s_over = make_session(over_64k).await;
        assert_eq!(
            None,
            read_buffered_request_body(&mut s_over, 128 * 1024)
                .await
                .unwrap()
        );

        // Exact 64 KiB succeeds and shares the cached retry buffer across calls.
        let payload_64k = "a".repeat(MAX_BUFFERED_REQUEST_BODY);
        let mut req_64k = format!(
            "POST /v1/chat HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n",
            payload_64k.len()
        )
        .into_bytes();
        req_64k.extend_from_slice(payload_64k.as_bytes());
        let mut s_exact = make_session(req_64k).await;
        let first = read_buffered_request_body(&mut s_exact, 128 * 1024)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(MAX_BUFFERED_REQUEST_BODY, first.len());
        let second =
            read_buffered_request_body(&mut s_exact, MAX_BUFFERED_REQUEST_BODY)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(first, second);
        assert_eq!(false, s_exact.as_ref().retry_buffer_truncated());

        // Ctx::set_request_body_override & request_body_override roundtrip.
        let mut ctx = Ctx::default();
        assert_eq!(None, ctx.request_body_override());
        assert_eq!(None, ctx.effective_request_body_override());
        ctx.set_request_body_override(Bytes::from_static(b"{\"stream\":true}"));
        assert_eq!(
            Some(&Bytes::from_static(b"{\"stream\":true}")),
            ctx.request_body_override()
        );
        assert_eq!(
            Some(&Bytes::from_static(b"{\"stream\":true}")),
            ctx.effective_request_body_override()
        );

        let mut buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "llm_model");
        assert_eq!(b"", buf.as_ref());
        ctx.features.get_or_insert_default().llm_model =
            Some(Arc::from("gpt-4o-mini"));
        ctx.append_log_value(&mut buf, "llm_model");
        assert_eq!(b"gpt-4o-mini", buf.as_ref());
    }

    #[test]
    fn test_keep_response_body_plain_transitions() {
        let mut ctx = Ctx::default();
        assert_eq!(false, ctx.response_body_stays_plain(|_| true));

        let json = vec!["application/json".to_string()];
        ctx.keep_response_body_plain(Some(&json));
        assert_eq!(
            Some(&PlainBody::Types(vec!["application/json".to_string()])),
            ctx.features
                .as_ref()
                .and_then(|f| f.plain_response_body.as_ref())
        );
        assert_eq!(
            true,
            ctx.response_body_stays_plain(|ts| ts
                .iter()
                .any(|t| t == "application/json"))
        );
        assert_eq!(
            false,
            ctx.response_body_stays_plain(|ts| ts
                .iter()
                .any(|t| t == "text/html"))
        );

        // Appending another type slice extends Types without widening to Any.
        let text = vec!["text/plain".to_string()];
        ctx.keep_response_body_plain(Some(&text));
        assert_eq!(
            Some(&PlainBody::Types(vec![
                "application/json".to_string(),
                "text/plain".to_string(),
            ])),
            ctx.features
                .as_ref()
                .and_then(|f| f.plain_response_body.as_ref())
        );

        // Asking for None widens Types -> Any, and subsequent Types keep Any.
        ctx.keep_response_body_plain(None);
        assert_eq!(
            Some(&PlainBody::Any),
            ctx.features
                .as_ref()
                .and_then(|f| f.plain_response_body.as_ref())
        );
        assert_eq!(true, ctx.response_body_stays_plain(|_| false));

        ctx.keep_response_body_plain(Some(&["text/html".to_string()]));
        assert_eq!(
            Some(&PlainBody::Any),
            ctx.features
                .as_ref()
                .and_then(|f| f.plain_response_body.as_ref())
        );

        // Direct None from unset enters Any immediately.
        let mut ctx_direct = Ctx::default();
        ctx_direct.keep_response_body_plain(None);
        assert_eq!(
            Some(&PlainBody::Any),
            ctx_direct
                .features
                .as_ref()
                .and_then(|f| f.plain_response_body.as_ref())
        );
        assert_eq!(true, ctx_direct.response_body_stays_plain(|_| false));
    }

    #[cfg(feature = "tracing")]
    #[test]
    fn test_finish_upstream_span() {
        use opentelemetry::Context as OtelContext;
        use opentelemetry::global::BoxedTracer;
        use opentelemetry::trace::{
            SpanBuilder, SpanContext, SpanId, TraceFlags, TraceId, TraceState,
            Tracer,
        };
        use std::borrow::Cow;
        use std::sync::Mutex;
        use std::time::SystemTime;

        #[derive(Default)]
        struct Recorded {
            ended: bool,
            attrs: Vec<KeyValue>,
            status: Status,
        }
        struct MockSpan {
            cx: SpanContext,
            recording: bool,
            state: Arc<Mutex<Recorded>>,
        }
        struct MockTracer {
            recording: bool,
            state: Arc<Mutex<Recorded>>,
        }
        impl Tracer for MockTracer {
            type Span = MockSpan;
            fn build_with_context(
                &self,
                _builder: SpanBuilder,
                _parent_cx: &OtelContext,
            ) -> Self::Span {
                let flags = if self.recording {
                    TraceFlags::SAMPLED
                } else {
                    TraceFlags::default()
                };
                MockSpan {
                    cx: SpanContext::new(
                        TraceId::from(1),
                        SpanId::from(2),
                        flags,
                        false,
                        TraceState::default(),
                    ),
                    recording: self.recording,
                    state: Arc::clone(&self.state),
                }
            }
        }
        impl Span for MockSpan {
            fn add_event_with_timestamp<T: Into<Cow<'static, str>>>(
                &mut self,
                _: T,
                _: SystemTime,
                _: Vec<KeyValue>,
            ) {
            }
            fn span_context(&self) -> &SpanContext {
                &self.cx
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
            fn update_name<T: Into<Cow<'static, str>>>(&mut self, _: T) {}
            fn add_link(&mut self, _: SpanContext, _: Vec<KeyValue>) {}
            fn end_with_timestamp(&mut self, _: SystemTime) {
                self.state.lock().unwrap().ended = true;
            }
        }

        // 1. No-op when upstream_span is None.
        let mut empty = Ctx::default();
        empty.finish_upstream_span(true);

        // 2. Recording span with is_error = false records attributes & ends cleanly.
        let rec_ok = Arc::new(Mutex::new(Recorded::default()));
        let tracer_ok = BoxedTracer::new(Box::new(MockTracer {
            recording: true,
            state: Arc::clone(&rec_ok),
        }));
        let mut ctx = Ctx::default();
        ctx.upstream.address = "10.0.0.1:8080".into();
        ctx.upstream.reused = true;
        ctx.timing.upstream_connect = Some(5);
        ctx.timing.upstream_processing = Some(-10);
        ctx.timing.upstream_response = Some(22);
        ctx.features.get_or_insert_default().upstream_span =
            Some(tracer_ok.start("upstream.ok"));
        ctx.finish_upstream_span(false);

        assert_eq!(
            true,
            ctx.features
                .as_ref()
                .and_then(|f| f.upstream_span.as_ref())
                .is_none()
        );
        let guard = rec_ok.lock().unwrap();
        assert_eq!(true, guard.ended);
        assert_eq!(Status::Unset, guard.status);
        assert_eq!(
            vec![
                KeyValue::new("upstream.addr", "10.0.0.1:8080"),
                KeyValue::new("upstream.reused", true),
                KeyValue::new("upstream.connect_time", 5_i64),
                KeyValue::new("upstream.processing_time", 0_i64),
                KeyValue::new("upstream.response_time", 22_i64),
            ],
            guard.attrs
        );
        drop(guard);

        // 3. Recording span with is_error = true marks Status::error("").
        let rec_err = Arc::new(Mutex::new(Recorded::default()));
        let tracer_err = BoxedTracer::new(Box::new(MockTracer {
            recording: true,
            state: Arc::clone(&rec_err),
        }));
        ctx.upstream.reused = false;
        ctx.timing.upstream_processing = Some(11);
        ctx.features.get_or_insert_default().upstream_span =
            Some(tracer_err.start("upstream.err"));
        ctx.finish_upstream_span(true);
        let guard = rec_err.lock().unwrap();
        assert_eq!(true, guard.ended);
        assert_eq!(Status::error(""), guard.status);
        assert_eq!(
            vec![
                KeyValue::new("upstream.addr", "10.0.0.1:8080"),
                KeyValue::new("upstream.reused", false),
                KeyValue::new("upstream.connect_time", 5_i64),
                KeyValue::new("upstream.processing_time", 11_i64),
                KeyValue::new("upstream.response_time", 22_i64),
            ],
            guard.attrs
        );
        drop(guard);

        // 4. Non-recording span still ends without adding attributes or error status.
        let rec_noop = Arc::new(Mutex::new(Recorded::default()));
        let tracer_noop = BoxedTracer::new(Box::new(MockTracer {
            recording: false,
            state: Arc::clone(&rec_noop),
        }));
        ctx.features.get_or_insert_default().upstream_span =
            Some(tracer_noop.start("upstream.noop"));
        ctx.finish_upstream_span(true);
        let guard = rec_noop.lock().unwrap();
        assert_eq!(true, guard.ended);
        assert!(guard.attrs.is_empty());
        assert_eq!(Status::Unset, guard.status);
    }
}
