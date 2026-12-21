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

use super::{Ctx, HttpResponse, NamedPlugin};
use ahash::AHashMap;
use async_trait::async_trait;
use pingora::http::ResponseHeader;
use pingora::proxy::Session;
use std::borrow::Cow;
use std::sync::Arc;
use strum::EnumString;

/// The point of a request at which a plugin runs, as the configuration
/// names it (`step = "early_request"`). Each is one of pingora's callbacks,
/// and a plugin runs at one step of a request at most.
#[derive(
    PartialEq, Debug, Default, Clone, Copy, EnumString, strum::Display,
)]
#[strum(serialize_all = "snake_case")]
pub enum PluginStep {
    /// `early_request_filter`, the first callback of a request.
    EarlyRequest,
    /// `request_filter`, the step of a plugin that names none.
    #[default]
    Request,
    /// `proxy_upstream_filter`, before the request goes to the upstream.
    ProxyUpstream,
    /// `upstream_response_filter`, on the response of the upstream before
    /// it is cached.
    UpstreamResponse,
    /// `response_filter`, on the response that goes to the client.
    Response,
}

/// Precomputed capability flags of a resolved plugin chain.
///
/// Computed once when a location resolves its plugins so request and
/// response-body hot paths can short-circuit in O(1) without touching
/// `ctx.plugins` or reading server runtime configuration.
///
/// [`Default`] returns [`PluginChainFlags::ALL`] so tests and callers that
/// populate `ctx.plugins` manually without going through a location continue
/// executing every hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginChainFlags {
    /// Bitmask of [`PluginStep`] values present in the chain.
    pub request_step_mask: u8,
    /// True if at least one plugin overrides
    /// [`Plugin::handles_upstream_response_body`].
    pub has_upstream_response_body: bool,
    /// True if at least one plugin overrides
    /// [`Plugin::handles_response_body`].
    pub has_response_body: bool,
    /// True if at least one plugin overrides
    /// [`Plugin::handles_plugin_response`].
    pub has_plugin_response: bool,
}

impl PluginChainFlags {
    /// Flags for an empty chain that executes no hooks.
    pub const EMPTY: Self = Self {
        request_step_mask: 0,
        has_upstream_response_body: false,
        has_response_body: false,
        has_plugin_response: false,
    };

    /// Flags enabling every step and response hook.
    pub const ALL: Self = Self {
        request_step_mask: 0xff,
        has_upstream_response_body: true,
        has_response_body: true,
        has_plugin_response: true,
    };

    /// Bit assigned to `step` inside `request_step_mask`.
    #[inline]
    pub const fn step_bit(step: PluginStep) -> u8 {
        match step {
            PluginStep::EarlyRequest => 1 << 0,
            PluginStep::Request => 1 << 1,
            PluginStep::ProxyUpstream => 1 << 2,
            PluginStep::UpstreamResponse => 1 << 3,
            PluginStep::Response => 1 << 4,
        }
    }

    /// Computes summary flags for `plugins`.
    pub fn from_plugins(plugins: &[NamedPlugin]) -> Self {
        let mut flags = Self::EMPTY;
        for (_, plugin) in plugins {
            flags.request_step_mask |= Self::step_bit(plugin.step());
            if plugin.handles_upstream_response_body() {
                flags.has_upstream_response_body = true;
            }
            if plugin.handles_response_body() {
                flags.has_response_body = true;
            }
            if plugin.handles_plugin_response() {
                flags.has_plugin_response = true;
            }
        }
        flags
    }

    /// Returns whether any plugin in the chain executes at `step`.
    #[inline]
    pub const fn supports_step(self, step: PluginStep) -> bool {
        (self.request_step_mask & Self::step_bit(step)) != 0
    }
}

impl Default for PluginChainFlags {
    #[inline]
    fn default() -> Self {
        Self::ALL
    }
}

/// A more expressive return type for `handle_request`.
/// It clearly states the plugin's decision.
#[derive(Debug)]
pub enum RequestPluginResult {
    /// The plugin did not run or took no action.
    Skipped,
    /// The plugin ran and modified the request; processing should continue.
    Continue,
    /// The plugin has decided to terminate the request and send an immediate response.
    Respond(HttpResponse),
}

/// Represents the action a plugin takes on a response.
#[derive(Debug, PartialEq, Eq)]
pub enum ResponsePluginResult {
    /// The plugin did not change the response.
    Unchanged,
    /// The plugin modified the response (e.g., headers or body).
    Modified,
}

/// What a plugin did to a chunk of the response body.
#[derive(Debug, PartialEq, Eq)]
pub enum ResponseBodyPluginResult {
    /// The plugin did not modify the response body.
    Unchanged,
    /// The plugin partially replaced the response body.
    PartialReplaced,
    /// The plugin fully replaced the response body.
    FullyReplaced,
}

// Manually implement the PartialEq trait for RequestPluginResult
impl PartialEq for RequestPluginResult {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            // Two Skipped variants are always equal.
            (RequestPluginResult::Skipped, RequestPluginResult::Skipped) => {
                true
            },

            // Two Continue variants are always equal.
            (RequestPluginResult::Continue, RequestPluginResult::Continue) => {
                true
            },

            // Any other combination is not equal.
            _ => false,
        }
    }
}

/// Core trait that defines the interface all plugins must implement.
///
/// Plugins can handle both requests and responses at different processing steps.
/// The default implementations do nothing and return Ok.
#[async_trait]
pub trait Plugin: Sync + Send {
    /// Returns a unique key that identifies this specific plugin instance.
    ///
    /// # Purpose
    /// - Can be used for caching plugin results
    /// - Helps differentiate between multiple instances of the same plugin type
    /// - Useful for tracking and debugging
    ///
    /// # Default
    /// Returns an empty string by default, which means no specific instance identification.
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed("")
    }

    /// The request step at which `handle_request` runs.
    ///
    /// The proxy calls `handle_request` only when this is the step of the
    /// callback. The default is [`PluginStep::Request`]. A plugin that
    /// runs at another step returns that step.
    #[inline]
    fn step(&self) -> PluginStep {
        PluginStep::Request
    }

    /// Whether `handle_response_body` rewrites the body sent to the client.
    ///
    /// The proxy does not call the method when this is false, which is
    /// the default.
    #[inline]
    fn handles_response_body(&self) -> bool {
        false
    }

    /// Whether `handle_upstream_response_body` rewrites the upstream
    /// body, before it is cached.
    ///
    /// The proxy does not call the method when this is false, which is
    /// the default.
    #[inline]
    fn handles_upstream_response_body(&self) -> bool {
        false
    }

    /// Processes an HTTP request at a specified lifecycle step.
    ///
    /// # Parameters
    /// * `_step` - Current processing step in the request lifecycle (e.g., pre-routing, post-routing)
    /// * `_session` - Mutable reference to the HTTP session containing request data
    /// * `_ctx` - Mutable reference to the request context for storing state
    ///
    /// # Returns
    /// * `Ok(result)` where:
    ///   * `result` - The result of the plugin's action on the request
    ///     - `Skipped`: Plugin did not run or took no action
    ///     - `Continue`: Plugin ran and modified the request; processing should continue
    ///     - `Respond(response)`: Plugin has decided to terminate the request and send an immediate response
    ///   * `response` - Optional HTTP response:
    ///     - `Some(response)`: Terminates request processing and returns this response to client
    ///     - `None`: Allows request to continue to next plugin or upstream
    /// * `Err` - Returns error if plugin processing failed
    #[inline]
    async fn handle_request(
        &self,
        _step: PluginStep,
        _session: &mut Session,
        _ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        Ok(RequestPluginResult::Skipped)
    }

    /// Processes an HTTP response at a specified lifecycle step.
    ///
    /// # Parameters
    /// * `_session` - Mutable reference to the HTTP session
    /// * `_ctx` - Mutable reference to the request context
    /// * `_upstream_response` - Mutable reference to the upstream response header
    ///
    /// # Returns
    /// * `Ok(result)` - The result of the plugin's action on the response
    ///   - `Unchanged`: Plugin did not modify the response
    ///   - `Modified`: Plugin modified the response in some way
    /// * `Err` - Returns error if plugin processing failed
    #[inline]
    async fn handle_response(
        &self,
        _session: &mut Session,
        _ctx: &mut Ctx,
        _upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<ResponsePluginResult> {
        Ok(ResponsePluginResult::Unchanged)
    }

    /// Whether `handle_response` is also to see the response that another
    /// plugin answered the request with.
    ///
    /// Such a response is sent from the request step and never reaches the
    /// response step. Only for a plugin whose `handle_response` does
    /// nothing but set headers: no body handler runs for that response, and
    /// its length is fixed.
    #[inline]
    fn handles_plugin_response(&self) -> bool {
        false
    }

    /// The page this plugin has for an error the proxy answers itself -
    /// no upstream to be had, a request refused by a limit - in place of
    /// the one of the server: its content type and its body. `None`
    /// from a plugin that has none, which is every plugin but
    /// `error_page`, or none for this status.
    ///
    /// Asked of the plugins of the location whichever of them have run:
    /// the error may be one that stopped the request before this plugin
    /// had its turn.
    #[inline]
    fn error_page(
        &self,
        _session: &Session,
        _status: http::StatusCode,
        _message: &str,
    ) -> Option<(http::HeaderValue, bytes::Bytes)> {
        None
    }

    /// Processes an HTTP response body at a specified lifecycle step.
    ///
    /// # Parameters
    /// * `_session` - Mutable reference to the HTTP session
    /// * `_ctx` - Mutable reference to the request context
    /// * `_body` - Mutable reference to the response body
    /// * `_end_of_stream` - Boolean flag:
    ///   - `true`: The end of the response body has been reached
    ///   - `false`: The response body is still being received
    ///
    /// # Returns
    /// * `Ok(result)` - The result of the plugin's action on the response body
    ///   - `Unchanged`: Plugin did not modify the response body
    ///   - `PartialReplaced(new_body)`: Plugin replaced a part of the response body
    ///   - `FullyReplaced(new_body)`: Plugin replaced the response body with a new one
    /// * `Err` - Returns error if plugin processing failed
    #[inline]
    fn handle_response_body(
        &self,
        _session: &mut Session,
        _ctx: &mut Ctx,
        _body: &mut Option<bytes::Bytes>,
        _end_of_stream: bool,
    ) -> pingora::Result<ResponseBodyPluginResult> {
        Ok(ResponseBodyPluginResult::Unchanged)
    }

    /// Processes an upstream response at a specified lifecycle step.
    ///
    /// # Parameters
    /// * `_session` - Mutable reference to the HTTP session
    /// * `_ctx` - Mutable reference to the request context
    /// * `_upstream_response` - Mutable reference to the upstream response header
    ///
    /// # Returns
    /// * `Ok(result)` - The result of the plugin's action on the response
    ///   - `Unchanged`: Plugin did not modify the response
    ///   - `Modified`: Plugin modified the response in some way
    /// * `Err` - Returns error if plugin processing failed
    #[inline]
    fn handle_upstream_response(
        &self,
        _session: &mut Session,
        _ctx: &mut Ctx,
        _upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<ResponsePluginResult> {
        Ok(ResponsePluginResult::Unchanged)
    }

    /// Processes an upstream response body at a specified lifecycle step.
    ///
    /// # Parameters
    /// * `_session` - Mutable reference to the HTTP session
    /// * `_ctx` - Mutable reference to the request context
    /// * `_body` - Mutable reference to the upstream response body
    /// * `_end_of_stream` - Boolean flag:
    ///   - `true`: The end of the upstream response body has been reached
    ///   - `false`: The upstream response body is still being received
    ///
    /// # Returns
    /// * `Ok(result)` - The result of the plugin's action on the response body
    ///   - `Unchanged`: Plugin did not modify the response body
    ///   - `PartialReplaced(new_body)`: Plugin replaced a part of the response body
    ///   - `FullyReplaced(new_body)`: Plugin replaced the response body with a new one
    /// * `Err` - Returns error if plugin processing failed
    #[inline]
    fn handle_upstream_response_body(
        &self,
        _session: &mut Session,
        _ctx: &mut Ctx,
        _body: &mut Option<bytes::Bytes>,
        _end_of_stream: bool,
    ) -> pingora::Result<ResponseBodyPluginResult> {
        Ok(ResponseBodyPluginResult::Unchanged)
    }
}

/// Takes the place of a plugin that a location names but that is not loaded:
/// the name is misspelled, or the plugin failed to build. It fails every
/// request of that location.
///
/// Leaving the name out instead served the location without the plugin, and
/// when that plugin is the authentication or the access list, a broken
/// config turned into an open door.
pub struct MissingPlugin {
    name: Arc<str>,
}

impl MissingPlugin {
    /// Stands in for the plugin `name`.
    pub fn new(name: Arc<str>) -> Self {
        Self { name }
    }
}

#[async_trait]
impl Plugin for MissingPlugin {
    fn step(&self) -> PluginStep {
        // The first callback. Failing here, in list order, is what a
        // plugin that did not load did when every plugin was called at
        // every step: nothing listed after it runs, and a later plugin
        // cannot answer the request in its place.
        PluginStep::EarlyRequest
    }

    async fn handle_request(
        &self,
        _step: PluginStep,
        _session: &mut Session,
        _ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        Err(crate::new_internal_error(
            500,
            format!("plugin {} is not available", self.name),
        ))
    }
}

/// Plugin provider trait
pub trait PluginProvider: Send + Sync {
    /// Get a plugin by name
    ///
    /// # Arguments
    /// * `name` - The name of the plugin to get
    ///
    /// # Returns
    /// * `Option<Arc<dyn Plugin>>` - The plugin if found, None otherwise
    fn get(&self, name: &str) -> Option<Arc<dyn Plugin>>;

    /// A number that changes whenever `get` could start returning different
    /// plugins - after a plugin reload. Locations cache the plugins they
    /// resolved through `get` and rebuild the list when this moves, so a
    /// provider whose plugins can change must implement it.
    fn version(&self) -> u64 {
        0
    }
}

/// The plugins by the name they are configured under.
pub type Plugins = AHashMap<String, Arc<dyn Plugin>>;

/// Lets the plugins that ask for it set their headers on a response a
/// plugin is about to write itself.
///
/// A response returned as [`RequestPluginResult::Respond`] gets this from
/// the proxy. One that a plugin streams to the client on its own - a file
/// larger than a chunk - never passes there, so it calls this before it
/// writes the header: without it a small file came with the CORS headers
/// and a large one did not.
pub async fn decorate_plugin_response(
    session: &mut Session,
    ctx: &mut Ctx,
    header: &mut ResponseHeader,
) -> pingora::Result<()> {
    let Some(plugins) = ctx.response_plugins.take() else {
        return Ok(());
    };
    let mut result = Ok(());
    for (_, plugin) in plugins.iter() {
        if !plugin.handles_plugin_response() {
            continue;
        }
        if let Err(e) = plugin.handle_response(session, ctx, header).await {
            result = Err(e);
            break;
        }
    }
    ctx.response_plugins = Some(plugins);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NamedPlugin;
    use pretty_assertions::assert_eq;

    struct Marker {
        asks: bool,
    }

    #[async_trait]
    impl Plugin for Marker {
        fn handles_plugin_response(&self) -> bool {
            self.asks
        }
        async fn handle_response(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            upstream_response: &mut ResponseHeader,
        ) -> pingora::Result<ResponsePluginResult> {
            upstream_response.append_header("x-marked", "1")?;
            Ok(ResponsePluginResult::Modified)
        }
    }

    /// Only the plugins that ask for the responses of other plugins see
    /// one, and the list stays in the context for the next.
    #[tokio::test]
    async fn test_decorate_plugin_response() {
        let mut session = crate::new_test_session(&[], "/").await;
        let marked = |header: &ResponseHeader| {
            header.headers.get_all("x-marked").iter().count()
        };

        // Nothing to ask.
        let mut ctx = Ctx::default();
        let mut header = ResponseHeader::build(200, None).unwrap();
        decorate_plugin_response(&mut session, &mut ctx, &mut header)
            .await
            .unwrap();
        assert_eq!(0, marked(&header));

        let plugins: Vec<NamedPlugin> = vec![
            (Arc::from("asks"), Arc::new(Marker { asks: true })),
            (Arc::from("does-not"), Arc::new(Marker { asks: false })),
        ];
        ctx.response_plugins = Some(Arc::from(plugins));
        decorate_plugin_response(&mut session, &mut ctx, &mut header)
            .await
            .unwrap();
        assert_eq!(1, marked(&header));
        assert_eq!(true, ctx.response_plugins.is_some());
    }

    #[test]
    fn test_missing_plugin_fails_at_the_first_step() {
        let plugin = MissingPlugin::new(Arc::from("pingap:requestId"));
        assert_eq!(PluginStep::EarlyRequest, plugin.step());
        assert_eq!(false, plugin.handles_response_body());
        assert_eq!(false, plugin.handles_upstream_response_body());
    }

    #[test]
    fn test_plugin_chain_flags() {
        assert_eq!(PluginChainFlags::ALL, PluginChainFlags::default());
        assert_eq!(
            PluginChainFlags::EMPTY,
            PluginChainFlags::from_plugins(&[])
        );

        struct StepAndBodyPlugin {
            step: PluginStep,
            upstream_body: bool,
            resp_body: bool,
            plugin_resp: bool,
        }
        #[async_trait]
        impl Plugin for StepAndBodyPlugin {
            fn step(&self) -> PluginStep {
                self.step
            }
            fn handles_upstream_response_body(&self) -> bool {
                self.upstream_body
            }
            fn handles_response_body(&self) -> bool {
                self.resp_body
            }
            fn handles_plugin_response(&self) -> bool {
                self.plugin_resp
            }
        }

        let plugins: Vec<NamedPlugin> = vec![
            (
                Arc::from("req"),
                Arc::new(StepAndBodyPlugin {
                    step: PluginStep::Request,
                    upstream_body: false,
                    resp_body: true,
                    plugin_resp: false,
                }),
            ),
            (
                Arc::from("proxy"),
                Arc::new(StepAndBodyPlugin {
                    step: PluginStep::ProxyUpstream,
                    upstream_body: true,
                    resp_body: false,
                    plugin_resp: true,
                }),
            ),
        ];
        let flags = PluginChainFlags::from_plugins(&plugins);
        assert_eq!(false, flags.supports_step(PluginStep::EarlyRequest));
        assert_eq!(true, flags.supports_step(PluginStep::Request));
        assert_eq!(true, flags.supports_step(PluginStep::ProxyUpstream));
        assert_eq!(true, flags.has_upstream_response_body);
        assert_eq!(true, flags.has_response_body);
        assert_eq!(true, flags.has_plugin_response);
    }

    #[test]
    fn test_plugin_step() {
        let step = "early_request".parse::<PluginStep>().unwrap();
        assert_eq!(step, PluginStep::EarlyRequest);
        assert_eq!(step.to_string(), "early_request");

        let step = "request".parse::<PluginStep>().unwrap();
        assert_eq!(step, PluginStep::Request);
        assert_eq!(step.to_string(), "request");

        let step = "proxy_upstream".parse::<PluginStep>().unwrap();
        assert_eq!(step, PluginStep::ProxyUpstream);
        assert_eq!(step.to_string(), "proxy_upstream");

        let step = "response".parse::<PluginStep>().unwrap();
        assert_eq!(step, PluginStep::Response);
        assert_eq!(step.to_string(), "response");

        assert_eq!(PluginStep::Request, PluginStep::default());
        match "upstream_response".parse::<PluginStep>() {
            Ok(step) => {
                assert_eq!(PluginStep::UpstreamResponse, step);
                assert_eq!("upstream_response", step.to_string());
            },
            Err(message) => panic!("upstream_response: {message}"),
        }
        assert_eq!(true, "no_such_step".parse::<PluginStep>().is_err());
    }

    #[test]
    fn test_request_plugin_result() {
        let skip1 = RequestPluginResult::Skipped;
        let skip2 = RequestPluginResult::Skipped;
        assert_eq!(true, skip1 == skip2);

        let continue1 = RequestPluginResult::Continue;
        let continue2 = RequestPluginResult::Continue;
        assert_eq!(true, continue1 == continue2);

        let respond1 = RequestPluginResult::Respond(HttpResponse::no_content());
        let respond2 = RequestPluginResult::Respond(HttpResponse::no_content());
        assert_eq!(false, respond1 == respond2);
        assert_eq!(false, skip1 == continue1);
        assert_eq!(false, continue1 == respond1);
    }

    /// A location that names a plugin which did not load fails the request
    /// at the first step, instead of serving it without that plugin.
    #[tokio::test]
    async fn test_missing_plugin_rejects_the_request() {
        let plugin = MissingPlugin::new(Arc::from("pingap:requestId"));
        let mut session = crate::new_test_session(&[], "/").await;
        let mut ctx = Ctx::default();
        assert_eq!(
            None,
            plugin.error_page(&session, http::StatusCode::NOT_FOUND, "missing")
        );
        match plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
        {
            Err(err) => {
                assert_eq!(&pingora::ErrorType::HTTPStatus(500), err.etype());
                assert_eq!(
                    true,
                    err.to_string()
                        .contains("plugin pingap:requestId is not available"),
                    "{err}"
                );
            },
            Ok(result) => panic!("missing plugin continued: {result:?}"),
        }
    }
}
