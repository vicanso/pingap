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

//! Native Layer 4 TCP & TLS SNI passthrough proxy engine (`[streams.*]`).
//!
//! Runs completely independently of Pingora's HTTP `ProxyHttp` pipeline: each
//! stream listener is its own `pingora::services::listening::Service<StreamApp>`
//! registered alongside HTTP servers on startup. When `sni_routes` is configured,
//! [`StreamApp`] peeks the TLS ClientHello before dialing an upstream, extracts
//! the SNI hostname without terminating TLS, selects the target upstream, and
//! replays all peeked ClientHello bytes verbatim after connecting.

use super::l4_dial::{L4SessionLease, TcpDialRequest, dial_tcp_stream};
use super::proxy_protocol::{
    self, IpAllowCheck, PreTls, ProxyProtocolTlvStore,
};
use super::{ActiveAccessLogger, Error, LOG_TARGET, ListenerRegistry};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::BytesMut;
use pingap_certificate::{
    CertificateProvider, GlobalCertificate, ListenerClientAuth,
    ListenerClientAuthConf, PreparedClientAuth, TlsAccessError,
    TlsSettingParams,
};
use pingap_config::StreamConf;
use pingap_core::{
    ProxyProtocolTlvs, TlsClientCert, TlsHandshakeInfo, TlsHandshakeState,
    is_trusted_proxy, new_tcp_keepalive, unix_socket_path,
};
use pingap_performance::stream_connection_open;
use pingap_upstream::UpstreamProvider;
use pingora::apps::ServerApp;
use pingora::listeners::{ListenerConfig, TcpSocketOptions};
use pingora::protocols::l4::ext::TcpKeepalive;
use pingora::protocols::l4::stream::{L4BufferSettings, Stream as L4Stream};
use pingora::protocols::{IO, Stream};
use pingora::server::ShutdownWatch;
use pingora::server::configuration::ServerConf as PingoraServerConf;
use pingora::services::ServiceWithDependents;
use pingora::services::listening::Service;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::Sender;
use tracing::{debug, info, warn};

mod relay;
mod runtime;
#[cfg(test)]
mod tests;

pub(crate) use relay::{
    ActiveConnectionGuard, StreamSessionLog, finish_stream_session,
    try_acquire_connection,
};
use relay::{
    RelayOptions, StreamPeek, peek_client_hello, relay_to_connected,
    stream_addrs,
};
pub use runtime::{StreamProvider, StreamRuntime};

type Result<T, E = Error> = std::result::Result<T, E>;

/// Dependencies needed to construct and run a [`StreamServer`].
#[derive(Clone)]
pub struct StreamContext {
    pub stream_provider: Arc<dyn StreamProvider>,
    pub upstream_provider: Arc<dyn UpstreamProvider>,
    pub certificate_provider: Arc<dyn CertificateProvider>,
    pub server_conf: Arc<PingoraServerConf>,
    pub logger: Option<Sender<BytesMut>>,
    pub listeners: ListenerRegistry,
}

/// Pingora [`ServerApp`] serving a Layer 4 TCP / TLS (passthrough or terminated)
/// listener.
pub struct StreamApp {
    name: String,
    stream_provider: Arc<dyn StreamProvider>,
    upstream_provider: Arc<dyn UpstreamProvider>,
    active_connections: Arc<AtomicUsize>,
    is_trusted_proxy: fn(IpAddr) -> bool,
    terminated_tls: bool,
    tls_client_auth: Option<(Arc<dyn CertificateProvider>, ListenerClientAuth)>,
    proxy_protocol_tlvs: Option<Arc<ProxyProtocolTlvStore>>,
    access_logger: Arc<ArcSwap<ActiveAccessLogger>>,
}

struct RelayParams<'a> {
    client_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
    peeked_bytes: &'a [u8],
    client_eof: bool,
    terminated_tls: bool,
}

impl StreamApp {
    /// Builds a new Layer 4 stream application named `name`.
    pub fn new(
        name: String,
        stream_provider: Arc<dyn StreamProvider>,
        upstream_provider: Arc<dyn UpstreamProvider>,
    ) -> Self {
        Self {
            name,
            stream_provider,
            upstream_provider,
            active_connections: Arc::new(AtomicUsize::new(0)),
            is_trusted_proxy,
            terminated_tls: false,
            tls_client_auth: None,
            proxy_protocol_tlvs: None,
            access_logger: Arc::new(ArcSwap::from_pointee(
                ActiveAccessLogger::default(),
            )),
        }
    }

    #[must_use]
    pub(crate) fn with_terminated_tls(mut self, enabled: bool) -> Self {
        self.terminated_tls = enabled;
        self
    }

    #[must_use]
    pub(crate) fn with_tls_client_auth(
        mut self,
        tls_client_auth: Option<(
            Arc<dyn CertificateProvider>,
            ListenerClientAuth,
        )>,
    ) -> Self {
        self.tls_client_auth = tls_client_auth;
        self
    }

    #[must_use]
    pub(crate) fn with_proxy_protocol_tlvs(
        mut self,
        tlvs: Option<Arc<ProxyProtocolTlvStore>>,
    ) -> Self {
        self.proxy_protocol_tlvs = tlvs;
        self
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_access_logger(
        mut self,
        logger: Option<Sender<BytesMut>>,
    ) -> Self {
        let state = ActiveAccessLogger {
            sink_key: None,
            to_application: false,
            sender: logger,
        };
        self.access_logger = Arc::new(ArcSwap::from_pointee(state));
        self
    }

    #[must_use]
    fn with_access_logger_handle(
        mut self,
        logger: Arc<ArcSwap<ActiveAccessLogger>>,
    ) -> Self {
        self.access_logger = logger;
        self
    }

    fn populate_terminated_tls_state(
        &self,
        stream: &dyn IO,
        runtime: &StreamRuntime,
        state: &mut StreamRunState,
    ) {
        if runtime.proxy_protocol
            && let Some(store) = &self.proxy_protocol_tlvs
            && let Some(digest) = stream.get_socket_digest()
        {
            state.pp_tlvs = store.get(&digest);
        }
        if let Some(ssl) = stream.get_ssl_digest() {
            state.tls_version = Some(ssl.version.to_string());
            state.tls_cipher = Some(ssl.cipher.to_string());
            if let Some(info) = ssl.extension.get::<TlsHandshakeInfo>() {
                state.sni = info.server_name.as_deref().map(str::to_string);
                state.tls_client_cert = info.client_cert.clone();
                state.tls_handshake_state = info.state;
            }
        }
        if state.sni.is_none() {
            state.sni = state
                .pp_tlvs
                .as_deref()
                .and_then(|tlvs| tlvs.authority.clone());
        }
    }

    async fn read_inbound_preamble(
        &self,
        down: &mut L4Stream,
        runtime: &StreamRuntime,
        client_addr: &mut Option<SocketAddr>,
        state: &mut StreamRunState,
    ) -> std::result::Result<StreamPeek, &'static str> {
        let _ = down.set_nodelay();
        if runtime.proxy_protocol {
            match proxy_protocol::accept_with_tlvs(
                down,
                proxy_protocol::TIMEOUTS,
                self.is_trusted_proxy,
            )
            .await
            {
                Ok(tlvs) => state.pp_tlvs = tlvs,
                Err(err) => {
                    debug!(
                        target: LOG_TARGET,
                        stream = self.name,
                        error = %err,
                        "inbound proxy protocol header rejected"
                    );
                    return Err("proxy_protocol_error");
                },
            }
            (*client_addr, _) = stream_addrs(down);
        }
        if let Some(peer) = *client_addr
            && !runtime.is_ip_allowed(peer.ip())
        {
            return Err("ip_denied");
        }
        if !runtime.has_sni_routes() {
            return Ok(StreamPeek::default());
        }
        let peek = peek_client_hello(down, runtime.sni_read_timeout).await;
        if peek.client_eof && peek.buf.is_empty() {
            return Err("client_eof");
        }
        if peek.timed_out_empty && runtime.default_upstream.is_none() {
            return Err("sni_timeout");
        }
        Ok(peek)
    }

    async fn connect_and_relay<D: AsyncRead + AsyncWrite + Unpin>(
        &self,
        down: D,
        runtime: &StreamRuntime,
        shutdown: &ShutdownWatch,
        params: RelayParams<'_>,
        state: &mut StreamRunState,
    ) -> &'static str {
        let Some(target) = runtime.resolve_upstream(state.sni.as_deref())
        else {
            return "no_route";
        };
        let outcome = match dial_tcp_stream(
            self.upstream_provider.as_ref(),
            TcpDialRequest {
                runtime,
                primary_upstream: target,
                client_addr: params.client_addr,
                local_addr: params.local_addr,
                initial_payload: params.peeked_bytes,
                shutdown,
            },
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(fail) => {
                fail.upstream_name.clone_into(&mut state.upstream);
                return fail.as_tag();
            },
        };

        let (conn, _, resolved_upstream, lease) = outcome.into_parts();
        resolved_upstream.clone_into(&mut state.upstream);
        state
            .tx_bytes
            .fetch_add(params.peeked_bytes.len() as u64, Ordering::Relaxed);
        state.backend.push_str(&lease.peer.addr_str);
        state.connect_time_ms = Some(lease.connect_time_ms);

        let result = relay_to_connected(
            down,
            conn,
            RelayOptions {
                client_eof: params.client_eof,
                terminated_tls: params.terminated_tls,
                idle_timeout: runtime.idle_timeout,
            },
            &state.tx_bytes,
            &state.rx_bytes,
        )
        .await;
        let _: L4SessionLease = lease;
        result
    }

    async fn relay_stream(
        &self,
        stream: Stream,
        runtime: &StreamRuntime,
        shutdown: &ShutdownWatch,
        client_addr: &mut Option<SocketAddr>,
        local_addr: Option<SocketAddr>,
        state: &mut StreamRunState,
    ) -> &'static str {
        if self.terminated_tls {
            self.populate_terminated_tls_state(&*stream, runtime, state);
            if let Err(reason) = self.check_terminated_tls_access(state) {
                return reason;
            }
            if let Some(peer) = *client_addr
                && !runtime.is_ip_allowed(peer.ip())
            {
                return "ip_denied";
            }
            return self
                .connect_and_relay(
                    stream,
                    runtime,
                    shutdown,
                    RelayParams {
                        client_addr: *client_addr,
                        local_addr,
                        peeked_bytes: &[],
                        client_eof: false,
                        terminated_tls: true,
                    },
                    state,
                )
                .await;
        }
        let Ok(mut down) = stream.into_any().downcast::<L4Stream>() else {
            return "relay_error";
        };
        let peek = match self
            .read_inbound_preamble(&mut down, runtime, client_addr, state)
            .await
        {
            Ok(peek) => peek,
            Err(reason) => return reason,
        };
        state.sni = peek.sni.or_else(|| {
            state
                .pp_tlvs
                .as_deref()
                .and_then(|tlvs| tlvs.authority.clone())
        });
        self.connect_and_relay(
            *down,
            runtime,
            shutdown,
            RelayParams {
                client_addr: *client_addr,
                local_addr,
                peeked_bytes: &peek.buf,
                client_eof: peek.client_eof,
                terminated_tls: false,
            },
            state,
        )
        .await
    }

    async fn handle_connection(
        &self,
        stream: Stream,
        shutdown: &ShutdownWatch,
    ) {
        let started = Instant::now();
        let Some(runtime) = self.stream_provider.get(&self.name) else {
            warn!(
                target: LOG_TARGET,
                stream = self.name,
                "stream runtime config missing"
            );
            return;
        };
        let (mut client_addr, local_addr) = stream_addrs(&*stream);
        let mut state = StreamRunState::default();
        let Some(_active_guard) = try_acquire_connection(
            &self.active_connections,
            runtime.max_connections,
        ) else {
            if self.terminated_tls {
                self.populate_terminated_tls_state(
                    &*stream, &runtime, &mut state,
                );
            }
            let logger = self.access_logger.load();
            finish_stream_session(
                Some(&runtime),
                &logger,
                StreamSessionLog {
                    stream: &self.name,
                    started,
                    client_addr,
                    sni: state.sni.as_deref(),
                    upstream: "",
                    backend: "",
                    connect_time_ms: None,
                    tx_bytes: 0,
                    rx_bytes: 0,
                    result: "max_connections",
                    tls_version: state.tls_version.as_deref(),
                    tls_cipher: state.tls_cipher.as_deref(),
                    tls_client_cert: state.tls_client_cert.as_deref(),
                    proxy_protocol_tlvs: state.pp_tlvs.as_deref(),
                },
            );
            return;
        };
        stream_connection_open(&self.name);

        let result = self
            .relay_stream(
                stream,
                &runtime,
                shutdown,
                &mut client_addr,
                local_addr,
                &mut state,
            )
            .await;

        let logger = self.access_logger.load();
        finish_stream_session(
            Some(&runtime),
            &logger,
            StreamSessionLog {
                stream: &self.name,
                started,
                client_addr,
                sni: state.sni.as_deref(),
                upstream: &state.upstream,
                backend: &state.backend,
                connect_time_ms: state.connect_time_ms,
                tx_bytes: state.tx_bytes.load(Ordering::Relaxed),
                rx_bytes: state.rx_bytes.load(Ordering::Relaxed),
                result,
                tls_version: state.tls_version.as_deref(),
                tls_cipher: state.tls_cipher.as_deref(),
                tls_client_cert: state.tls_client_cert.as_deref(),
                proxy_protocol_tlvs: state.pp_tlvs.as_deref(),
            },
        );
    }
}

#[derive(Default)]
struct StreamRunState {
    sni: Option<String>,
    upstream: String,
    backend: String,
    connect_time_ms: Option<u64>,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    tls_version: Option<String>,
    tls_cipher: Option<String>,
    tls_client_cert: Option<Arc<TlsClientCert>>,
    tls_handshake_state: TlsHandshakeState,
    pp_tlvs: Option<Arc<ProxyProtocolTlvs>>,
}

impl StreamApp {
    fn check_terminated_tls_access(
        &self,
        state: &StreamRunState,
    ) -> std::result::Result<(), &'static str> {
        let Some((provider, listener_auth)) = &self.tls_client_auth else {
            return if state.tls_handshake_state.is_acme_alpn() {
                Err("acme_challenge")
            } else {
                Ok(())
            };
        };
        listener_auth
            .verify_handshake(
                provider.as_ref(),
                state.tls_handshake_state,
                || state.sni.as_deref(),
            )
            .map_err(|err| match err {
                TlsAccessError::AcmeAlpn => "acme_challenge",
                TlsAccessError::ClientAuthRejected => "client_auth_rejected",
            })
    }
}

#[async_trait]
impl ServerApp for StreamApp {
    async fn process_new(
        self: &Arc<Self>,
        stream: Stream,
        shutdown: &ShutdownWatch,
    ) -> Option<Stream> {
        self.handle_connection(stream, shutdown).await;
        None
    }
}

fn stream_tcp_keepalive(conf: &StreamConf) -> Option<TcpKeepalive> {
    new_tcp_keepalive(
        conf.tcp_idle,
        conf.tcp_interval,
        conf.tcp_probe_count,
        conf.tcp_user_timeout,
    )
}

fn stream_socket_options(conf: &StreamConf) -> Option<TcpSocketOptions> {
    let tcp_keepalive = stream_tcp_keepalive(conf);
    if conf.tcp_fastopen.is_none()
        && tcp_keepalive.is_none()
        && conf.reuse_port.is_none()
    {
        return None;
    }
    let mut opts = TcpSocketOptions::default();
    opts.tcp_fastopen = conf.tcp_fastopen;
    opts.tcp_keepalive = tcp_keepalive;
    opts.so_reuseport = conf.reuse_port;
    Some(opts)
}

fn make_stream_tls_settings(
    tls: &(GlobalCertificate, TlsSettingParams),
    server_conf: &Arc<PingoraServerConf>,
) -> Result<pingora::listeners::tls::TlsSettings> {
    let mut tls_settings =
        tls.0.new_tls_settings(&tls.1).map_err(|e| Error::Common {
            category: "tls".to_string(),
            message: e.to_string(),
        })?;
    tls_settings.set_offload_threadpool_from_server_conf(server_conf);
    Ok(tls_settings)
}

#[cfg(unix)]
fn add_stream_unix_endpoint(
    service: &mut Service<StreamApp>,
    path: &str,
    tls: Option<&(GlobalCertificate, TlsSettingParams)>,
    server_conf: &Arc<PingoraServerConf>,
) -> Result<()> {
    let mut listener =
        ListenerConfig::uds(path).l4_buffer(L4BufferSettings::unbuffered());
    if let Some(tls) = tls {
        listener = listener.tls(make_stream_tls_settings(tls, server_conf)?);
    }
    service.add_listener(listener);
    Ok(())
}

#[cfg(not(unix))]
fn add_stream_unix_endpoint(
    _service: &mut Service<StreamApp>,
    _path: &str,
    _tls: Option<&(GlobalCertificate, TlsSettingParams)>,
    _server_conf: &Arc<PingoraServerConf>,
) -> Result<()> {
    Err(Error::Common {
        category: "listen".to_string(),
        message: "unix sockets are not available on this build".to_string(),
    })
}

fn add_stream_endpoint(
    service: &mut Service<StreamApp>,
    addr: &str,
    opts: Option<&TcpSocketOptions>,
    tls: Option<&(GlobalCertificate, TlsSettingParams)>,
    server_conf: &Arc<PingoraServerConf>,
) -> Result<()> {
    match unix_socket_path(addr) {
        Ok(Some(path)) => {
            add_stream_unix_endpoint(service, path, tls, server_conf)
        },
        Ok(None) => {
            let mut listener = ListenerConfig::tcp(addr)
                .l4_buffer(L4BufferSettings::unbuffered());
            if let Some(opt) = opts {
                listener = listener.tcp_socket_options(opt.clone());
            }
            if let Some(tls) = tls {
                listener =
                    listener.tls(make_stream_tls_settings(tls, server_conf)?);
            }
            service.add_listener(listener);
            Ok(())
        },
        Err(message) => Err(Error::Common {
            category: "listen".to_string(),
            message,
        }),
    }
}

/// Precompiled `Stream` listener `Client Auth Policy` ready to commit atomically.
pub struct PreparedStreamTls(pub(crate) PreparedClientAuth);

impl PreparedStreamTls {
    /// Validates and prepares a `Stream` listener's `Client Auth Policy` without
    /// mutating live state. Returns `Ok(None)` for passthrough or UDP `Stream`s
    /// (`global_certificates != Some(true)`).
    pub fn try_from_conf(
        name: &str,
        conf: &StreamConf,
    ) -> Result<Option<Self>> {
        ListenerClientAuthConf::from_stream_conf(name, conf)
            .prepare()
            .map(|opt| opt.map(Self))
            .map_err(|e| Error::Common {
                category: "tls".to_string(),
                message: e.to_string(),
            })
    }
}

/// Builder that turns a `[streams.<name>]` entry into a Pingora listening
/// service isolated from HTTP `ProxyHttp` servers.
pub struct StreamServer {
    name: String,
    conf: StreamConf,
    certificate_provider: Arc<dyn CertificateProvider>,
    server_conf: Arc<PingoraServerConf>,
    listeners: ListenerRegistry,
    app: StreamApp,
}

impl StreamServer {
    /// Creates a new stream server from `conf` and validates its runtime
    /// parameters and listen addresses.
    pub fn new(
        name: String,
        conf: StreamConf,
        ctx: StreamContext,
    ) -> Result<Self> {
        let runtime = StreamRuntime::try_from_conf(&name, &conf)?;
        let logger_handle = Arc::new(ArcSwap::from_pointee(
            ActiveAccessLogger::from_conf(conf.access_log.as_ref(), ctx.logger),
        ));
        let proxy_protocol_tlvs = runtime
            .global_certificates
            .then(|| Arc::new(ProxyProtocolTlvStore::default()));
        let app = StreamApp::new(
            name.clone(),
            ctx.stream_provider,
            ctx.upstream_provider,
        )
        .with_terminated_tls(runtime.global_certificates)
        .with_proxy_protocol_tlvs(proxy_protocol_tlvs)
        .with_access_logger_handle(logger_handle);
        Ok(Self {
            name,
            conf,
            certificate_provider: ctx.certificate_provider,
            server_conf: ctx.server_conf,
            listeners: ctx.listeners,
            app,
        })
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_trusted_proxy(
        mut self,
        is_trusted: fn(IpAddr) -> bool,
    ) -> Self {
        self.app.is_trusted_proxy = is_trusted;
        self
    }

    /// Validates listener configuration without binding or starting sockets.
    pub fn check(self) -> Result<()> {
        if self.conf.is_udp() {
            return crate::udp_stream::check_udp_stream(&self.name, &self.conf);
        }
        self.build_internal(false).map(|_| ())
    }

    /// Builds the Pingora listening [`Service`] ready to register on the server.
    pub fn build_service(self) -> Result<Box<dyn ServiceWithDependents>> {
        if self.conf.is_udp() {
            return crate::udp_stream::build_udp_stream_service(
                self.name,
                self.conf,
                self.app.stream_provider,
                self.app.upstream_provider,
                self.app.access_logger,
                &self.listeners,
            );
        }
        self.build_internal(true)
            .map(|service| Box::new(service) as Box<dyn ServiceWithDependents>)
    }

    fn build_internal(self, announce: bool) -> Result<Service<StreamApp>> {
        let addrs: Vec<&str> = self
            .conf
            .addr
            .split(',')
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .collect();
        if addrs.is_empty() {
            return Err(Error::Common {
                category: "stream".to_string(),
                message: format!("stream({}) addr is empty", self.name),
            });
        }
        let threads = self
            .conf
            .threads
            .map(|value| if value == 0 { num_cpus::get() } else { value });
        let socket_opts = stream_socket_options(&self.conf);
        let terminated_tls = self.app.terminated_tls;
        let proxy_protocol = self.conf.proxy_protocol.unwrap_or(false);
        let listener_auth = if terminated_tls {
            Some(
                ListenerClientAuthConf::from_stream_conf(
                    &self.name, &self.conf,
                )
                .build_listener()
                .map_err(|e| Error::Common {
                    category: "tls".to_string(),
                    message: e.to_string(),
                })?,
            )
        } else {
            None
        };
        let tls = listener_auth.as_ref().map(|auth| {
            let dynamic_cert =
                GlobalCertificate::new(self.certificate_provider.clone())
                    .with_listener_auth(auth.clone());
            let params = TlsSettingParams {
                server_name: self.name.clone(),
                enabled_h2: false,
                cipher_list: self.conf.tls_cipher_list.clone(),
                cipher_suites: self.conf.tls_ciphersuites.clone(),
                tls_min_version: self.conf.tls_min_version.clone(),
                tls_max_version: self.conf.tls_max_version.clone(),
            };
            (dynamic_cert, params)
        });
        if announce {
            info!(
                target: LOG_TARGET,
                name = self.name,
                addr = self.conf.addr,
                threads,
                tls = terminated_tls,
                has_sni_routes = self
                    .conf
                    .sni_routes
                    .as_ref()
                    .is_some_and(|routes| !routes.is_empty()),
                "stream server is listening"
            );
        }
        let stream_provider_for_acl = self.app.stream_provider.clone();
        let tlvs_for_pre_tls = self.app.proxy_protocol_tlvs.clone();
        let name_for_acl = self.name.clone();
        let logger_handle = self.app.access_logger.clone();
        let is_trusted_for_pre_tls = self.app.is_trusted_proxy;
        let app = if let Some(auth) = &listener_auth {
            self.app.with_tls_client_auth(Some((
                self.certificate_provider.clone(),
                auth.clone(),
            )))
        } else {
            self.app
        };
        let mut service =
            Service::new(format!("Pingap Stream {}", self.name), app);
        service.threads = threads;
        if terminated_tls {
            let stream_provider_for_pp = stream_provider_for_acl.clone();
            let name_for_pp = name_for_acl.clone();
            let proxy_protocol_enabled: Arc<dyn Fn() -> bool + Send + Sync> =
                Arc::new(move || {
                    stream_provider_for_pp
                        .get(&name_for_pp)
                        .is_some_and(|rt| rt.proxy_protocol)
                });
            let ip_checker: IpAllowCheck = Arc::new(move |ip| {
                stream_provider_for_acl
                    .get(&name_for_acl)
                    .is_none_or(|rt| rt.is_ip_allowed(ip))
            });
            service.endpoints().set_pre_tls_callback(Arc::new(PreTls {
                proxy_protocol,
                proxy_protocol_enabled: Some(proxy_protocol_enabled),
                is_trusted: is_trusted_for_pre_tls,
                tlvs: tlvs_for_pre_tls,
                ip_checker: Some(ip_checker),
                ja4: None,
                ja4_enabled: None,
            }));
        }
        for addr in addrs {
            add_stream_endpoint(
                &mut service,
                addr,
                socket_opts.as_ref(),
                tls.as_ref(),
                &self.server_conf,
            )?;
        }
        if announce {
            self.listeners
                .insert_stream_logger(self.name.clone(), logger_handle);
        }
        if announce && let Some(auth) = listener_auth {
            self.listeners.insert_stream_tls(self.name, auth);
        }
        Ok(service)
    }
}
