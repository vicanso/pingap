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

use super::runtime::ServerRuntime;
use super::{LOG_TARGET, Server};
use ahash::AHashMap;
use pingap_acme::{handle_lets_encrypt, is_http_challenge_path};
use pingap_certificate::TlsAccessError;
#[cfg(feature = "tracing")]
use pingap_core::HttpResponse;
use pingap_core::{
    AttemptPeerRequest, Ctx, LocationInstance, PeerLookup, PluginChainFlags,
    PluginStep, ProxyProtocolTlvs, RequestPluginResult, UpstreamPeerResolver,
    downstream_will_reuse, get_digest_detail_for, new_internal_error,
};
use pingap_location::{Location, ServerLocationRoute};
use pingap_performance::accept_request;
use pingap_upstream::{PeerAttempt, UpstreamProvider};
use pingora::http::RequestHeader;
use pingora::modules::http::grpc_web::GrpcWebBridge;
use pingora::proxy::Session;
use pingora::upstreams::peer::{HttpPeer, Peer};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tracing::debug;

/// Carried from one HTTP/1 request to the next on the same downstream
/// connection when `requests_on_connection` exceeds the ZST range.
pub(super) struct KeepaliveReuse(pub(super) u32);

/// Zero-sized marker carried across HTTP/1 keep-alive reuses for request
/// counts `1..=32` when no per-connection metadata needs restoring. `Box::new`
/// on a ZST never allocates or frees heap memory.
pub(super) struct KeepaliveReuseZst<const N: u32>;

macro_rules! keepalive_zst_table {
    ($($n:literal),+ $(,)?) => {
        pub(super) const KEEPALIVE_ZST_TYPE_IDS: &[std::any::TypeId] = &[
            $(std::any::TypeId::of::<KeepaliveReuseZst<$n>>()),+
        ];

        #[inline]
        pub(super) fn box_keepalive_reuse(
            requests_on_connection: u32,
        ) -> Box<dyn std::any::Any + Send + Sync> {
            match requests_on_connection {
                $($n => Box::new(KeepaliveReuseZst::<$n>),)+
                n => Box::new(KeepaliveReuse(n)),
            }
        }
    };
}

keepalive_zst_table!(
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21,
    22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
);

/// Per-server cached route table paired with the provider generation it came
/// from.
#[derive(Default)]
pub(super) struct CachedServerRoute {
    version: u64,
    route: Option<Arc<ServerLocationRoute>>,
}

type MatchedLocation = (Arc<Location>, Option<AHashMap<String, String>>);

/// Carried across reused HTTP/1 connections so the next request restores
/// pre-TLS fingerprints / PROXY v2 TLVs without locking the stores.
pub(super) struct KeepaliveReuseState {
    pub(super) ja4: Option<Arc<pingap_core::Ja4Fingerprint>>,
    pub(super) proxy_protocol_tlvs: Option<Arc<ProxyProtocolTlvs>>,
    pub(super) tls_handshake_state: pingap_core::TlsHandshakeState,
    pub(super) requests_on_connection: u32,
}

pub(super) const MODULE_GRPC_WEB: &str = "grpc-web";

pub(super) fn init_grpc_web_module(
    enabled: bool,
    session: &mut Session,
) -> pingora::Result<()> {
    if !enabled {
        return Err(new_internal_error(
            500,
            "grpc web bridge module should be added",
        ));
    }
    let grpc_web = session
        .downstream_modules_ctx
        .get_mut::<GrpcWebBridge>()
        .ok_or_else(|| {
            new_internal_error(500, "grpc web bridge module should be added")
        })?;
    grpc_web.init();
    Ok(())
}

pub(super) struct ProxyPeerResolver<'a> {
    pub(super) upstreams: &'a dyn UpstreamProvider,
    pub(super) session: &'a Session,
}

impl UpstreamPeerResolver<HttpPeer> for ProxyPeerResolver<'_> {
    async fn resolve_peer<'a>(
        &'a mut self,
        upstream_name: &'a str,
        req: AttemptPeerRequest<'a>,
    ) -> PeerLookup<HttpPeer> {
        let Some(upstream) = self.upstreams.get(upstream_name) else {
            return PeerLookup::NotFound;
        };
        let switched_upstream = req.is_switching(&upstream);
        let Some(peer) = upstream
            .new_http_peer_for(
                self.session,
                PeerAttempt {
                    client_ip: req.client_ip,
                    count_processing: switched_upstream,
                    failed: req.failed_addresses,
                    inflight: Some(req.backend_inflight),
                    sticky_cookie: Some(req.sticky_cookie),
                    location: req.location,
                },
            )
            .await
        else {
            return PeerLookup::NoBackend {
                upstream_name: upstream.name.clone(),
            };
        };
        let address = upstream.address_of(peer.address());
        PeerLookup::Selected {
            peer,
            upstream_name: upstream.name.clone(),
            connected_count: upstream.connected(),
            address,
            switched_upstream,
            instance: upstream,
        }
    }
}

/// Whether the target of the request is one of the forms a request has
/// (RFC 9112 §3.2): a path (`/a?b=1`), a url (`http://host/a`) or `*`.
///
/// pingora keeps a target of any other kind (`GET robots.txt HTTP/1.1`,
/// no slash in front) as it came for the request to the upstream, and
/// gives the uri of the request the path `/`. Everything here goes by
/// that uri: such a request matched the locations of `/`, ran their
/// plugins and was kept by a cache under the key of `/` - while the
/// upstream was asked for `robots.txt`. `secret/report` got past the
/// plugins of a location for `/secret` that way, and a `404` for `nf`
/// became the cached front page. It is no request, and is answered
/// with `400` before any of that.
pub(super) fn has_routable_target(header: &RequestHeader) -> bool {
    use pingora::protocols::http::authority::{
        RawTargetAuthority, raw_target_authority,
    };
    let target = header.raw_path();
    if target.is_empty()
        || matches!(target.first(), Some(b'/' | b'?'))
        || target == b"*"
    {
        return true;
    }
    matches!(
        raw_target_authority(target),
        RawTargetAuthority::Absolute { .. }
    )
}

/// Closes an HTTP/1.1 upstream connection right after this response when the
/// upstream sends a per-client PROXY protocol header and the downstream TCP
/// connection is closing after this request: such an upstream connection is
/// pinned to a client `(ip, port)` that will never send another request, so
/// pooling it only evicts reusable keepalive connections and holds dead sockets
/// open on the backend.
pub(super) fn close_unreusable_proxy_protocol_upstream(
    session: &Session,
    upstream_request: &mut RequestHeader,
    ctx: &Ctx,
) {
    let sends_pp = ctx
        .upstream
        .upstream_instance
        .as_ref()
        .is_some_and(|u| u.sends_proxy_protocol());
    if !sends_pp || downstream_will_reuse(session) {
        return;
    }
    if upstream_request.version != http::Version::HTTP_11
        || session.is_upgrade_req()
        || session.client_addr().and_then(|a| a.as_inet()).is_none()
        || upstream_request
            .headers
            .contains_key(http::header::CONNECTION)
        || upstream_request.headers.contains_key(http::header::UPGRADE)
    {
        return;
    }
    let _ = upstream_request.insert_header(http::header::CONNECTION, "close");
}

impl Server {
    /// Handles requests to the admin interface.
    /// Processes admin-specific plugins and returns response if handled.
    pub(super) async fn serve_admin(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<bool> {
        if let Some(plugin) = self.plugin_provider.get("pingap:admin") {
            // An error is the admin's answer as well.
            ctx.state.admin = true;
            let result = plugin
                .handle_request(PluginStep::Request, session, ctx)
                .await?;
            if let RequestPluginResult::Respond(resp) = result {
                // ignore status >= 900 (e.g. streaming SSE handlers writing
                // directly to `session`)
                if resp.status.as_u16() < 900 {
                    ctx.state.status = Some(resp.status);
                    resp.send(session).await?;
                }
                return Ok(true);
            }
            ctx.state.admin = false;
        }
        Ok(false)
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn initialize_context(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) {
        let runtime = self.runtime.load();
        self.initialize_context_with(&runtime, session, ctx);
    }

    #[inline]
    pub(super) fn initialize_context_with(
        &self,
        runtime: &ServerRuntime,
        session: &mut Session,
        ctx: &mut Ctx,
    ) {
        ctx.state.enable_server_timing = runtime.enable_server_timing;
        session.set_read_timeout(runtime.downstream_read_timeout);
        session.set_write_timeout(runtime.downstream_write_timeout);
        session.as_mut().set_min_send_rate(runtime.min_send_rate);
        session
            .as_mut()
            .set_total_drain_timeout(runtime.total_drain_timeout);
        if !runtime.enabled_ja4 {
            ctx.conn.ja4 = None;
        }
        if ctx.conn.requests_on_connection == 0 {
            ctx.conn.requests_on_connection = 1;
        }
        if !session.is_http2() {
            let reuses_remaining =
                runtime.keepalive_request_limit.map(|limit| {
                    limit.saturating_sub(ctx.conn.requests_on_connection)
                });
            session
                .as_downstream_mut()
                .set_keepalive_reuses_remaining(reuses_remaining);
        }

        if let Some(stream) = session.stream() {
            ctx.conn.id = stream.id() as usize;
        }
        // get digest of timing and tls
        if let Some(digest) = session.digest() {
            let is_http2 = session.is_http2();
            let digest_detail = get_digest_detail_for(digest, is_http2);
            if is_http2 {
                ctx.timing.connection_duration = digest_detail.connection_time;
                // HTTP/1: pingora already told us about keepalive reuse through
                // on_connection_reuse(), which runs before this. HTTP/2 streams
                // share one connection with no such signal, so only there is the
                // "older than 100 ms" guess still applied.
                ctx.conn.reused = digest_detail.connection_reused;
            } else {
                ctx.timing.tcp_established_ms = digest_detail.tcp_established;
            }

            // The handshake only costs the first request on a connection.
            // Prefer the TLS layer's own measurement; the wall-clock gap
            // between the layers' timestamps is the fallback.
            if !ctx.conn.reused
                && let Some(handshake) =
                    digest_detail.tls_handshake.or_else(|| {
                        (digest_detail.tls_established
                            >= digest_detail.tcp_established
                            && digest_detail.tls_established > 0)
                            .then(|| {
                                digest_detail.tls_established
                                    - digest_detail.tcp_established
                            })
                    })
            {
                ctx.timing.tls_handshake = Some(handshake as i32);
            }
            if ctx.conn.proxy_protocol_tlvs.is_none()
                && let Some(store) = &self.proxy_protocol_tlvs
                && let Some(socket_digest) = &digest.socket_digest
            {
                ctx.conn.proxy_protocol_tlvs = store.get(socket_digest);
            }
            if digest.ssl_digest.is_some() {
                ctx.conn.tls_cipher = digest_detail.tls_cipher;
                ctx.conn.tls_version = digest_detail.tls_version;
                ctx.conn.tls_server_name = digest_detail.tls_server_name;
                ctx.conn.tls_client_cert = digest_detail.tls_client_cert;
                if !digest_detail.tls_handshake_state.is_empty()
                    || !ctx.conn.reused
                {
                    ctx.conn.tls_handshake_state =
                        digest_detail.tls_handshake_state;
                }
                // The fingerprint was filed under this connection's socket
                // digest before its handshake. On reused HTTP/1 TLS connections
                // `on_connection_reuse` has already restored `ctx.conn.ja4`.
                if runtime.enabled_ja4
                    && ctx.conn.ja4.is_none()
                    && let Some(store) = &self.ja4
                    && let Some(socket_digest) = &digest.socket_digest
                {
                    ctx.conn.ja4 = store.get(socket_digest);
                }
            }
        };
        accept_request();

        ctx.state.processing_count =
            self.counters.processing.fetch_add(1, Ordering::Relaxed) + 1;
        ctx.state.accepted_count =
            self.counters.accepted.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some((remote_addr, remote_port)) =
            pingap_core::get_remote_addr_str(session)
        {
            ctx.conn.remote_addr = Some(remote_addr);
            ctx.conn.remote_port = Some(remote_port);
        }
        if let Some(addr) =
            session.server_addr().and_then(|addr| addr.as_inet())
        {
            ctx.conn.server_addr = Some(pingap_core::AddrStr::from(addr.ip()));
            ctx.conn.server_port = Some(addr.port());
        }
    }

    fn match_route_location(
        &self,
        route: &ServerLocationRoute,
        host: &str,
        path: &str,
        header: &pingora::http::RequestHeader,
    ) -> Option<MatchedLocation> {
        // Host-bucket index shrinks candidates; weight order is preserved so
        // the first full match equals a linear scan of `route.ordered`.
        route
            .host_index
            .candidate_indices(host)
            .into_iter()
            .find_map(|idx| {
                // The route holds the location of each name, so a candidate
                // costs no lookup and only the one that matches is cloned.
                // A route made from names alone holds none, and those are
                // looked up as they used to be.
                let looked_up;
                let location = match route.location(idx) {
                    Some(location) => location,
                    None => {
                        let name = route.ordered.get(idx)?;
                        looked_up = self.location_provider.get(name)?;
                        &looked_up
                    },
                };
                let (matched, captures) = location.match_host_path(host, path);
                if matched && location.match_conditions(header) {
                    Some((location.clone(), captures))
                } else {
                    None
                }
            })
    }

    fn refresh_cached_route(
        &self,
        version: u64,
    ) -> Option<Arc<ServerLocationRoute>> {
        let route = self.server_locations_provider.get(&self.name);
        if self.server_locations_provider.version() == version {
            self.cached_route.store(Arc::new(CachedServerRoute {
                version,
                route: route.clone(),
            }));
        }
        route
    }

    #[inline]
    pub(super) async fn find_and_apply_location(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<()> {
        let header = session.req_header();
        let host = pingap_core::get_host(header).unwrap_or_default();
        // Matched in normalized form, so an encoded or roundabout spelling
        // of a path lands in the location of the path it stands for. The
        // request itself is not changed.
        let path = &pingap_core::normalize_path(header.uri.path());

        let matched_info = {
            let provider_version = self.server_locations_provider.version();
            if provider_version == 0 {
                // Unversioned provider (e.g., custom test mocks): bypass cache.
                self.server_locations_provider
                    .get(&self.name)
                    .as_deref()
                    .and_then(|route| {
                        self.match_route_location(route, host, path, header)
                    })
            } else {
                let cached = self.cached_route.load();
                if cached.version == provider_version {
                    cached.route.as_deref().and_then(|route| {
                        self.match_route_location(route, host, path, header)
                    })
                } else {
                    self.refresh_cached_route(provider_version)
                        .as_deref()
                        .and_then(|route| {
                            self.match_route_location(route, host, path, header)
                        })
                }
            }
        };

        let Some((location, captures)) = matched_info else {
            if ctx.plugins.is_none() {
                ctx.plugin_flags = PluginChainFlags::EMPTY;
            }
            return Ok(());
        };

        // The name is all the access log and the per-location metrics
        // need; they pair their own counters by it.
        ctx.upstream.location = location.name.clone();
        if let Some(captures) = captures {
            ctx.extend_variables(captures);
        }

        debug!(
            target: LOG_TARGET,
            "variables: {:?}",
            ctx.features.as_ref().map(|item| &item.variables)
        );

        // set prometheus stats
        #[cfg(feature = "tracing")]
        if ctx.state.counted_in_prometheus
            && let Some(prom) = self.prometheus.get()
        {
            prom.on_location_matched(&ctx.upstream.location);
        }

        // The plugins of the location, ahead of everything that may
        // refuse the request: the page of an error is asked of them
        // (`error_page`), and so are the headers the location sets on
        // every response. Set where they are first run, the `413` and the
        // `429` below went out with the page of the server and without
        // the CORS headers of the location.
        if let Some(chain) =
            location.plugin_chain_for(self.plugin_provider.as_ref())
        {
            ctx.plugin_flags = chain.flags;
            if chain.flags.has_plugin_response && ctx.response_plugins.is_none()
            {
                ctx.response_plugins = Some(chain.plugins.clone());
            }
            ctx.plugins = Some(chain.plugins);
        } else {
            ctx.plugin_flags = PluginChainFlags::EMPTY;
        }

        // Rejected before the location counts the request. `logging` calls
        // `on_response` for whatever `location_instance` holds, so the
        // instance is only recorded once `on_request` is about to run: a
        // 413 used to leave it in place without the matching increment,
        // and every such request pushed the location's processing count
        // one below the truth, loosening `max_processing` a little more.
        location
            .validate_content_length(header)
            .map_err(|e| new_internal_error(413, e))?;

        ctx.upstream.location_instance = Some(location.clone());
        ctx.upstream.max_retries = location.max_retries;
        ctx.upstream.max_retry_window = location.max_retry_window;

        // `on_request` counts the request before it can reject it with a
        // 429, and the instance is recorded already, so that rejection is
        // undone in `logging` like any completed request.
        let (accepted, processing) = location.on_request()?;
        ctx.state.location_accepted_count = accepted;
        ctx.state.location_processing_count = processing;

        // initialize gRPC Web
        if location.support_grpc_web() {
            init_grpc_web_module(
                self.runtime.load().enabled_grpc_web,
                session,
            )?;
        }

        // The first step of the plugins. A plugin answering here is
        // honoured by `request_filter`, which is where pingora first lets
        // the request stop; the flag is the response itself.
        let _ = self
            .handle_request_plugin(PluginStep::EarlyRequest, session, ctx)
            .await?;

        Ok(())
    }

    #[inline]
    pub(super) async fn handle_admin_request(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> Option<pingora::Result<bool>> {
        if self.admin {
            match self.serve_admin(session, ctx).await {
                Ok(true) => return Some(Ok(true)), // handled
                Ok(false) => {}, // not admin request, continue
                Err(e) => return Some(Err(e)), // error
            }
        }
        None // not admin service, continue
    }

    #[inline]
    pub(super) async fn handle_acme_challenge(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> Option<pingora::Result<bool>> {
        if self.lets_encrypt_enabled
            && is_http_challenge_path(session.req_header().uri.path())
        {
            return match handle_lets_encrypt(
                self.config_manager.clone(),
                session,
                ctx,
            )
            .await
            {
                Ok(true) => Some(Ok(true)), // handle ACME request
                Ok(false) => None,          // not ACME request, continue
                Err(e) => Some(Err(e)),
            };
        }
        None // not enable ACME, continue
    }

    #[inline]
    #[cfg(feature = "tracing")]
    pub(super) async fn handle_metrics_request(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> Option<pingora::Result<bool>> {
        let header = session.req_header();
        let runtime = self.runtime.load();
        let should_handle = runtime.prometheus_push_target.is_none()
            && runtime.prometheus_pull_path.as_deref()
                == Some(header.uri.path());

        if should_handle {
            let prom = self.prometheus.get()?;
            let result = async {
                // The path belongs to a location like any other, and what
                // guards that location guards the metrics: its request
                // plugins run first, and one that answers - a 401, a 403 -
                // has answered. The endpoint used to be served ahead of
                // them, to anyone who could reach the port, next to a
                // location that asked everyone else for a password.
                if ctx.upstream.location_instance.is_some()
                    && self
                        .handle_request_plugin(
                            PluginStep::Request,
                            session,
                            ctx,
                        )
                        .await?
                {
                    return Ok(true);
                }
                let body =
                    prom.metrics().map_err(|e| new_internal_error(500, e))?;
                HttpResponse::text(body).send(session).await?;
                Ok(true)
            }
            .await;
            return Some(result);
        }
        None
    }

    #[inline]
    pub(super) async fn handle_standard_request(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<bool> {
        let Some(location) = &ctx.upstream.location_instance else {
            let header = session.req_header();
            let host = pingap_core::get_host(header).unwrap_or_default();
            let message = format!(
                "No matching location, host:{host} path:{}",
                header.uri.path()
            );
            // Nothing is configured for this host/path, which is the
            // client's problem (wrong Host, unknown route), not a server
            // fault: answer 404 rather than 500.
            return Err(pingap_core::new_internal_error(404, message));
        };

        debug!(
            target: LOG_TARGET,
            server = self.name,
            location = location.name(),
            "location is matched"
        );

        // Taken out so the rewrite can read and extend them without
        // borrowing `ctx`, then put back with any captures added.
        let mut variables = ctx
            .features
            .as_mut()
            .and_then(|features| features.variables.take());
        let original_uri = location
            .has_rewrite()
            .then(|| session.req_header().uri.clone());
        let rewritten =
            location.rewrite(session.req_header_mut(), &mut variables);
        if let Some(variables) = variables {
            ctx.extend_variables(variables);
        }
        let rewritten = rewritten?;
        if rewritten {
            ctx.features.get_or_insert_default().original_uri = original_uri;
        }

        self.handle_request_plugin(PluginStep::Request, session, ctx)
            .await
    }

    pub(super) fn check_client_auth_coalescing(
        &self,
        session: &Session,
        ctx: &Ctx,
    ) -> pingora::Result<()> {
        if ctx.conn.tls_version.is_none() {
            return Ok(());
        }
        self.listener_client_auth
            .verify_handshake(
                self.certificate_provider.as_ref(),
                ctx.conn.tls_handshake_state,
                || pingap_core::get_request_host(session.req_header()),
            )
            .map_err(|err| match err {
                TlsAccessError::AcmeAlpn => new_internal_error(
                    421,
                    "acme-tls/1 handshake cannot serve application traffic",
                ),
                TlsAccessError::ClientAuthRejected => new_internal_error(
                    421,
                    "request host requires a different TLS client certificate policy",
                ),
            })
    }
}
