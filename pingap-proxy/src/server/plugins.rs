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

use super::{LOG_TARGET, Server};
use pingap_core::{
    Ctx, PluginChainFlags, PluginStep, RequestPluginResult,
    ResponseBodyPluginResult, ResponsePluginResult,
};
use pingora::http::ResponseHeader;
use pingora::proxy::Session;
use std::sync::Arc;
use std::time::Instant;
use tracing::debug;

/// Sends the response that the plugin at `responder` answered a request
/// with.
///
/// It goes out from the request step and never reaches the response step,
/// so what the plugins of that step add was missing from it. For CORS that
/// is more than a missing header: a 401 or a 429 without it is withheld
/// from the page by the browser, which reports a failed request. The
/// plugins that ask for it (`handles_plugin_response`) get to set their
/// headers; the responder itself has said what it had to say.
pub(super) async fn send_plugin_response(
    session: &mut Session,
    ctx: &mut Ctx,
    plugins: &[pingap_core::NamedPlugin],
    responder: usize,
    resp: pingap_core::HttpResponse,
) -> pingora::Result<()> {
    // Built only when a plugin wants it: most responses go out as they are.
    let mut header = None;
    for (index, (_, plugin)) in plugins.iter().enumerate() {
        if index == responder || !plugin.handles_plugin_response() {
            continue;
        }
        let header = match &mut header {
            Some(header) => header,
            None => header.insert(resp.new_response_header()?),
        };
        plugin.handle_response(session, ctx, header).await?;
    }
    match header {
        Some(header) => resp.send_with_header(session, header).await?,
        None => resp.send(session).await?,
    };
    Ok(())
}

/// Whether the response is one from the cache whose body pingora ends
/// without saying so to `response_body_filter`.
///
/// A response found in the cache is read to the client by
/// `proxy_cache_hit`, which passes the end of the body on like any other
/// (a last, empty chunk with `end_of_stream`). Not so the stored response
/// that is sent after the upstream was asked: one it confirmed with a
/// `304`, and a stale one answered for its `5xx`. Those are fed through
/// the path of an upstream response (pingora's `ServeFromCache`), chunk
/// after chunk with `end_of_stream` unset, and ended by a task of their
/// own (`HttpTask::Done`) that no body filter is called for. A plugin
/// that holds the body until its end and writes it then - `sub_filter`
/// has to see all of it - kept waiting, and the client got a `200` with
/// nothing in it: for every stored page, once each time it expired and
/// was confirmed. Where the end is not said the proxy asks the storage,
/// which knows when it has handed out the last piece.
///
/// (pingora 0.9: `proxy_cache.rs`, `ServeFromCache::next_http_task`, and
/// `h1_response_filter` / `h2_response_filter`, which pass `Done` on.)
pub(super) fn cached_body_ends_unsaid(
    phase: pingora::cache::CachePhase,
    stale_for_status: bool,
) -> bool {
    use pingora::cache::CachePhase;
    match phase {
        CachePhase::Revalidated | CachePhase::RevalidatedNoCache(_) => true,
        CachePhase::Stale => stale_for_status,
        _ => false,
    }
}

/// Notes the plugins of the location for the responses that do not pass
/// the response step - one a plugin writes itself, an error page -, when
/// one of them sets headers on those too: see `decorate_plugin_response`.
pub(super) fn keep_response_plugins(
    ctx: &mut Ctx,
    plugins: &Arc<[pingap_core::NamedPlugin]>,
) {
    if ctx.plugin_flags.has_plugin_response
        && ctx.response_plugins.is_none()
        && plugins
            .iter()
            .any(|(_, plugin)| plugin.handles_plugin_response())
    {
        ctx.response_plugins = Some(plugins.clone());
    }
}

impl Server {
    /// Executes request plugins in the configured chain
    /// Returns true if a plugin handled the request completely
    #[inline]
    pub async fn handle_request_plugin(
        &self,
        step: PluginStep,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<bool> {
        if !ctx.plugin_flags.supports_step(step) {
            return Ok(false);
        }
        let plugins = match ctx.plugins.take() {
            Some(p) => p,
            None => return Ok(false), // No plugins, exit early.
        };
        if plugins.is_empty() {
            return Ok(false);
        }
        keep_response_plugins(ctx, &plugins);

        let record_timing = ctx.state.enable_server_timing
            || tracing::enabled!(target: LOG_TARGET, tracing::Level::DEBUG);
        let result = async {
            let mut request_done = false;
            for (index, (name, plugin)) in plugins.iter().enumerate() {
                // The plugin's own step check stays. This skips the call.
                if plugin.step() != step {
                    continue;
                }
                let had_hooks =
                    !ctx.state.internal_subrequest && ctx.attempt().has_hooks();
                let now = record_timing.then(Instant::now);
                let result = plugin.handle_request(step, session, ctx).await?;
                if !ctx.state.internal_subrequest
                    && !had_hooks
                    && ctx.attempt().has_hooks()
                {
                    crate::slice::record_attempt_hook_plugin_index(ctx, index);
                }

                // extract repeated logging and timing logic
                let mut record_time = |msg: &str| {
                    let Some(now) = now else {
                        return;
                    };
                    let elapsed = now.elapsed().as_millis() as u32;
                    debug!(
                        target: LOG_TARGET,
                        name = &**name,
                        elapsed,
                        step = step.to_string(),
                        "{msg}"
                    );
                    ctx.add_plugin_processing_time(name, elapsed);
                };

                match result {
                    RequestPluginResult::Skipped => {
                        continue;
                    },
                    RequestPluginResult::Respond(resp) => {
                        record_time("request plugin create new response");
                        // ignore status >= 900
                        if resp.status.as_u16() < 900 {
                            ctx.state.status = Some(resp.status);
                            send_plugin_response(
                                session, ctx, &plugins, index, resp,
                            )
                            .await?;
                        }
                        request_done = true;
                        break;
                    },
                    RequestPluginResult::Continue => {
                        record_time("request plugin run and continue request");
                    },
                }
            }
            Ok(request_done)
        }
        .await;
        ctx.plugins = Some(plugins);
        result
    }

    /// Run response plugins
    #[inline]
    pub async fn handle_response_plugin(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<()> {
        if ctx.plugin_flags == PluginChainFlags::EMPTY {
            return Ok(());
        }
        let plugins = match ctx.plugins.take() {
            Some(p) => p,
            None => return Ok(()), // No plugins, exit early.
        };
        if plugins.is_empty() {
            return Ok(());
        }

        let record_timing = ctx.state.enable_server_timing
            || tracing::enabled!(target: LOG_TARGET, tracing::Level::DEBUG);
        let result = async {
            for (name, plugin) in plugins.iter() {
                let now = record_timing.then(Instant::now);
                if let ResponsePluginResult::Modified = plugin
                    .handle_response(session, ctx, upstream_response)
                    .await?
                    && let Some(now) = now
                {
                    let elapsed = now.elapsed().as_millis() as u32;
                    debug!(
                        target: LOG_TARGET,
                        name = &**name, elapsed, "response plugin modify headers"
                    );
                    ctx.add_plugin_processing_time(name, elapsed);
                };
            }
            Ok(())
        }
        .await;
        ctx.plugins = Some(plugins);
        result
    }

    #[inline]
    pub fn handle_upstream_response_plugin(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<()> {
        if ctx.plugin_flags == PluginChainFlags::EMPTY {
            return Ok(());
        }
        let plugins = match ctx.plugins.take() {
            Some(p) => p,
            None => return Ok(()), // No plugins, exit early.
        };
        if plugins.is_empty() {
            return Ok(());
        }

        let record_timing = ctx.state.enable_server_timing
            || tracing::enabled!(target: LOG_TARGET, tracing::Level::DEBUG);
        // The plugins are put back whatever one of them says: the error
        // page that follows an error is asked of them. Left with `?`,
        // they were gone with it.
        let mut result = Ok(());
        for (name, plugin) in plugins.iter() {
            let now = record_timing.then(Instant::now);
            match plugin.handle_upstream_response(
                session,
                ctx,
                upstream_response,
            ) {
                Ok(ResponsePluginResult::Modified) => {
                    if let Some(now) = now {
                        let elapsed = now.elapsed().as_millis() as u32;
                        debug!(
                            target: LOG_TARGET,
                            name = &**name,
                            elapsed,
                            "upstream response plugin modify headers"
                        );
                        ctx.add_plugin_processing_time(name, elapsed);
                    }
                },
                Ok(_) => {},
                Err(e) => {
                    result = Err(e);
                    break;
                },
            }
        }
        ctx.plugins = Some(plugins);
        result
    }

    #[inline]
    pub fn handle_upstream_response_body_plugin(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<()> {
        if !ctx.plugin_flags.has_upstream_response_body {
            return Ok(());
        }
        // Same reasoning as handle_response_body_plugin: after the 101 these
        // bytes are the upgraded protocol, not a body to rewrite.
        if session.was_upgraded() {
            return Ok(());
        }
        let plugins = match ctx.plugins.take() {
            Some(p) => p,
            None => return Ok(()), // No plugins, exit early.
        };
        if plugins.is_empty() {
            return Ok(());
        }

        let record_timing = ctx.state.enable_server_timing
            || tracing::enabled!(target: LOG_TARGET, tracing::Level::DEBUG);
        // Put back also after an error, as in
        // `handle_upstream_response_plugin`.
        let mut result = Ok(());
        for (name, plugin) in plugins.iter() {
            if !plugin.handles_upstream_response_body() {
                continue;
            }
            let now = record_timing.then(Instant::now);
            match plugin.handle_upstream_response_body(
                session,
                ctx,
                body,
                end_of_stream,
            ) {
                Ok(
                    ResponseBodyPluginResult::PartialReplaced
                    | ResponseBodyPluginResult::FullyReplaced,
                ) => {
                    if let Some(now) = now {
                        let elapsed = now.elapsed().as_millis() as u32;
                        ctx.add_plugin_processing_time(name, elapsed);
                        debug!(
                            target: LOG_TARGET,
                            name = &**name, elapsed, "response body plugin modify body"
                        );
                    }
                },
                Ok(_) => {},
                Err(e) => {
                    result = Err(e);
                    break;
                },
            }
        }
        ctx.plugins = Some(plugins);
        result
    }

    #[inline]
    pub fn handle_response_body_plugin(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<()> {
        if !ctx.plugin_flags.has_response_body {
            return Ok(());
        }
        // Once the upstream answered 101 the connection carries the upgraded
        // protocol, not an HTTP body, so a body-rewriting plugin would corrupt
        // it (#114, sub_filter breaking websockets).
        //
        // The test is `was_upgraded`, which is only true after the backend's
        // 101, never `is_upgrade_req`: pingora treats any HTTP/1.1 request
        // carrying an `Upgrade` header as an upgrade request without checking
        // its value, so keying off the request would let a client turn plugins
        // off with one header.
        if session.was_upgraded() {
            return Ok(());
        }
        let plugins = match ctx.plugins.take() {
            Some(p) => p,
            None => return Ok(()), // No plugins, exit early.
        };
        if plugins.is_empty() {
            return Ok(());
        }
        let record_timing = ctx.state.enable_server_timing
            || tracing::enabled!(target: LOG_TARGET, tracing::Level::DEBUG);
        // Put back also after an error, as in
        // `handle_upstream_response_plugin`.
        let mut result = Ok(());
        for (name, plugin) in plugins.iter() {
            if !plugin.handles_response_body() {
                continue;
            }
            let now = record_timing.then(Instant::now);
            match plugin.handle_response_body(session, ctx, body, end_of_stream)
            {
                Ok(
                    ResponseBodyPluginResult::PartialReplaced
                    | ResponseBodyPluginResult::FullyReplaced,
                ) => {
                    if let Some(now) = now {
                        let elapsed = now.elapsed().as_millis() as u32;
                        ctx.add_plugin_processing_time(name, elapsed);
                        debug!(
                            target: LOG_TARGET,
                            name = &**name, elapsed, "response body plugin modify body"
                        );
                    }
                },
                Ok(_) => {},
                Err(e) => {
                    result = Err(e);
                    break;
                },
            }
        }
        ctx.plugins = Some(plugins);
        result
    }
}
