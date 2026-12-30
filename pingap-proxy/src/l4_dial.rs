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

//! Unified Layer 4 upstream dialing, retry, circuit-breaker accounting, and
//! primary-to-fallback failover for both TCP `Stream` and `UDP Session`.

use super::LOG_TARGET;
use super::stream::StreamRuntime;
use super::udp_stream::{
    bind_ephemeral_udp_socket, is_emsgsize, max_udp_payload, send_udp_payload,
};
use pingap_core::{
    AddrStr, ConnectedL4Stream, L4ConnectOptions, ProxyProtocolHeader,
    ProxyProtocolVersion, UpstreamInstance, connect_l4_stream,
    new_proxy_protocol_header, new_udp_proxy_protocol_v2_header,
};
use pingap_upstream::{TcpPeer, Upstream, UpstreamProvider};
use pingora::protocols::l4::socket::SocketAddr as BackendAddr;
use pingora::server::ShutdownWatch;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tracing::debug;

pub(crate) const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const MAX_CONNECT_ATTEMPTS: usize = 3;

/// RAII guard ensuring `Upstream::completed()` runs once when a dial attempt
/// incremented `Upstream::processing`.
pub(crate) struct UpstreamProcessingGuard {
    upstream: Option<Arc<Upstream>>,
}

impl UpstreamProcessingGuard {
    fn new() -> Self {
        Self { upstream: None }
    }

    fn is_unarmed(&self) -> bool {
        self.upstream.is_none()
    }

    fn arm(&mut self, upstream: Arc<Upstream>) {
        if self.upstream.is_none() {
            self.upstream = Some(upstream);
        }
    }
}

impl Drop for UpstreamProcessingGuard {
    fn drop(&mut self) {
        if let Some(upstream) = self.upstream.take() {
            upstream.completed();
        }
    }
}

/// Closed set of Layer 4 upstream dial failure reasons mapping directly to
/// access-log `result` labels and diagnostic event categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum L4DialError {
    Shutdown,
    UpstreamNotFound,
    NoHealthyBackend,
    ConnectFailed,
    ProxyProtocolUnsupported,
    DatagramTooLarge,
}

impl L4DialError {
    #[inline]
    pub(crate) const fn as_tag(self) -> &'static str {
        match self {
            Self::Shutdown => "shutdown",
            Self::UpstreamNotFound => "upstream_not_found",
            Self::NoHealthyBackend => "no_healthy_backend",
            Self::ConnectFailed => "connect_failed",
            Self::ProxyProtocolUnsupported => "proxy_protocol_unsupported",
            Self::DatagramTooLarge => "datagram_too_large",
        }
    }

    #[inline]
    pub(crate) const fn allows_failover(self) -> bool {
        !matches!(
            self,
            Self::Shutdown
                | Self::DatagramTooLarge
                | Self::ProxyProtocolUnsupported
        )
    }
}

/// Terminal Layer 4 dial error paired with the last attempted upstream name
/// (primary when failing early/non-failover, or `fallback_upstream` if
/// failover was attempted and failed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct L4DialFailure<'a> {
    pub upstream_name: &'a str,
    pub error: L4DialError,
}

impl L4DialFailure<'_> {
    #[inline]
    pub(crate) const fn as_tag(&self) -> &'static str {
        self.error.as_tag()
    }
}

/// Indivisible `'static` RAII lease keeping [`TcpPeer`] (`InflightGuard`) and
/// the private `UpstreamProcessingGuard` aligned for the entire TCP relay or
/// UDP session lifetime.
#[must_use = "hold L4SessionLease for the full lifetime of the TCP relay or UDP session"]
pub(crate) struct L4SessionLease {
    pub peer: TcpPeer,
    pub connect_time_ms: u64,
    _processing: UpstreamProcessingGuard,
}

#[cfg(test)]
impl L4SessionLease {
    pub(crate) fn for_test(peer: TcpPeer, connect_time_ms: u64) -> Self {
        Self {
            peer,
            connect_time_ms,
            _processing: UpstreamProcessingGuard::new(),
        }
    }
}

/// Successful Layer 4 dial outcome pairing the connected handle with zero-copy
/// `upstream_name`, optional pre-encoded PROXY header, and [`L4SessionLease`].
#[must_use = "contains a live upstream connection and RAII processing/inflight guards"]
pub(crate) struct L4DialOutcome<'a, C> {
    conn: C,
    upstream_name: &'a str,
    proxy_header: Option<ProxyProtocolHeader>,
    lease: L4SessionLease,
}

impl<'a, C> L4DialOutcome<'a, C> {
    #[cfg(test)]
    #[inline]
    pub(crate) fn upstream_name(&self) -> &'a str {
        self.upstream_name
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn peer(&self) -> &TcpPeer {
        &self.lease.peer
    }

    #[inline]
    pub(crate) fn into_parts(
        self,
    ) -> (C, Option<ProxyProtocolHeader>, &'a str, L4SessionLease) {
        (self.conn, self.proxy_header, self.upstream_name, self.lease)
    }
}

/// Failure classification returned across the [`L4Transport`] seam.
#[derive(Debug)]
pub(crate) enum DialIoError {
    /// Kernel returned `EMSGSIZE`; abort without penalizing backend health.
    DatagramTooLarge,
    /// Socket connect, option application, timeout, or initial write failed.
    Io(#[allow(dead_code)] std::io::Error),
}

/// Per-attempt parameters computed above the [`L4Transport`] seam.
#[derive(Debug, Clone, Copy)]
pub(crate) struct L4ConnectAttempt<'a> {
    pub addr: &'a BackendAddr,
    pub options: L4ConnectOptions<'a>,
    pub proxy_header: Option<&'a ProxyProtocolHeader>,
    pub initial_payload: &'a [u8],
}

/// Monomorphized Layer 4 transport **seam** satisfied by [`TcpTransport`],
/// [`UdpTransport`], and in-memory test adapters.
pub(crate) trait L4Transport: Sync {
    const IS_UDP: bool;
    type Connection: Send;

    fn connect_and_send(
        &self,
        attempt: L4ConnectAttempt<'_>,
    ) -> impl Future<Output = Result<Self::Connection, DialIoError>> + Send;
}

/// Zero-sized production TCP / Unix adapter delegating to [`connect_l4_stream`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TcpTransport;

impl L4Transport for TcpTransport {
    const IS_UDP: bool = false;
    type Connection = ConnectedL4Stream;

    async fn connect_and_send(
        &self,
        attempt: L4ConnectAttempt<'_>,
    ) -> Result<Self::Connection, DialIoError> {
        let mut writes: [&[u8]; 2] = [&[], &[]];
        let mut count = 0usize;
        if let Some(header) = attempt.proxy_header {
            writes[count] = header.as_slice();
            count += 1;
        }
        if !attempt.initial_payload.is_empty() {
            writes[count] = attempt.initial_payload;
            count += 1;
        }
        connect_l4_stream(attempt.addr, attempt.options, &writes[..count])
            .await
            .map_err(|err| {
                DialIoError::Io(std::io::Error::other(err.to_string()))
            })
    }
}

/// Connected UDP upstream socket paired with its validated `Inet` address.
pub(crate) struct ConnectedUdp {
    pub socket: Arc<UdpSocket>,
    pub backend_addr: SocketAddr,
}

/// Zero-sized production UDP datagram adapter.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct UdpTransport;

impl L4Transport for UdpTransport {
    const IS_UDP: bool = true;
    type Connection = ConnectedUdp;

    async fn connect_and_send(
        &self,
        attempt: L4ConnectAttempt<'_>,
    ) -> Result<Self::Connection, DialIoError> {
        let BackendAddr::Inet(backend_addr) = *attempt.addr else {
            return Err(DialIoError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "udp upstream backend must be inet socket address",
            )));
        };
        let sock = bind_ephemeral_udp_socket(backend_addr)
            .await
            .map_err(DialIoError::Io)?;
        sock.connect(backend_addr).await.map_err(DialIoError::Io)?;
        send_udp_payload(
            &sock,
            backend_addr,
            attempt.proxy_header,
            attempt.initial_payload,
        )
        .await
        .map_err(|err| {
            if is_emsgsize(&err) {
                DialIoError::DatagramTooLarge
            } else {
                DialIoError::Io(err)
            }
        })?;
        Ok(ConnectedUdp {
            socket: Arc::new(sock),
            backend_addr,
        })
    }
}

/// Protocol-typed inputs for dialing a Layer 4 TCP/Unix stream backend.
pub(crate) struct TcpDialRequest<'a> {
    pub runtime: &'a StreamRuntime,
    pub primary_upstream: &'a str,
    pub client_addr: Option<SocketAddr>,
    pub local_addr: Option<SocketAddr>,
    pub initial_payload: &'a [u8],
    pub shutdown: &'a ShutdownWatch,
}

/// Protocol-typed inputs for dialing a Layer 4 UDP session backend.
pub(crate) struct UdpDialRequest<'a> {
    pub runtime: &'a StreamRuntime,
    pub primary_upstream: &'a str,
    pub client_addr: SocketAddr,
    pub local_addr: Option<SocketAddr>,
    pub initial_datagram: &'a [u8],
    pub exclude_backend: Option<&'a str>,
    pub shutdown: &'a ShutdownWatch,
}

pub(crate) struct L4DialParams<'a> {
    pub runtime: &'a StreamRuntime,
    pub primary_upstream: &'a str,
    pub client_addr: Option<SocketAddr>,
    pub local_addr: Option<SocketAddr>,
    pub initial_payload: &'a [u8],
    pub exclude_backend: Option<&'a str>,
    pub shutdown: &'a ShutdownWatch,
}

struct TargetDialCtx<'a> {
    stream_name: &'a str,
    upstream_name: &'a str,
    connect_timeout: Option<Duration>,
    send_proxy_protocol: Option<ProxyProtocolVersion>,
    udp_fire_and_forget: bool,
    client_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
    initial_payload: &'a [u8],
    exclude_backend: Option<&'a str>,
    shutdown: &'a ShutdownWatch,
}

fn select_attempt_peer<T: L4Transport>(
    upstream: &Upstream,
    client_ip: Option<&AddrStr>,
    failed: &[String],
    count_processing: bool,
) -> Option<TcpPeer> {
    if T::IS_UDP {
        upstream.select_udp_peer(
            client_ip.map(|v| &**v),
            failed,
            count_processing,
        )
    } else {
        upstream.select_tcp_peer(
            client_ip.map(|v| &**v),
            failed,
            count_processing,
        )
    }
}

fn build_attempt_proxy_header(
    is_udp: bool,
    version: Option<ProxyProtocolVersion>,
    client_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
) -> Result<Option<ProxyProtocolHeader>, L4DialError> {
    let Some(version) = version else {
        return Ok(None);
    };
    if !is_udp {
        return Ok(Some(new_proxy_protocol_header(
            version,
            client_addr.zip(local_addr),
        )));
    }
    match version {
        ProxyProtocolVersion::V1 => Err(L4DialError::ProxyProtocolUnsupported),
        ProxyProtocolVersion::V2 => Ok(Some(new_udp_proxy_protocol_v2_header(
            client_addr.zip(local_addr),
        ))),
    }
}

fn build_udp_header_and_check_mtu(
    peer: &TcpPeer,
    ctx: &TargetDialCtx<'_>,
    version: Option<ProxyProtocolVersion>,
) -> Result<Option<Option<ProxyProtocolHeader>>, L4DialError> {
    let BackendAddr::Inet(inet) = peer.addr else {
        return Ok(None);
    };
    let proxy_header = build_attempt_proxy_header(
        true,
        version,
        ctx.client_addr,
        ctx.local_addr,
    )?;
    let header_len = proxy_header.as_ref().map_or(0, |h| h.len());
    if header_len + ctx.initial_payload.len() > max_udp_payload(inet) {
        return Err(L4DialError::DatagramTooLarge);
    }
    Ok(Some(proxy_header))
}

fn prepare_attempt_header<T: L4Transport>(
    peer: &TcpPeer,
    ctx: &TargetDialCtx<'_>,
) -> Result<Option<Option<ProxyProtocolHeader>>, L4DialError> {
    let version = ctx.send_proxy_protocol.or(peer.send_proxy_protocol);
    if T::IS_UDP {
        return build_udp_header_and_check_mtu(peer, ctx, version);
    }
    build_attempt_proxy_header(false, version, ctx.client_addr, ctx.local_addr)
        .map(Some)
}

fn build_connect_options<'a>(
    peer: &'a TcpPeer,
    runtime_timeout: Option<Duration>,
) -> L4ConnectOptions<'a> {
    L4ConnectOptions {
        connection_timeout: Some(
            runtime_timeout
                .or(peer.connection_timeout)
                .unwrap_or(DEFAULT_CONNECT_TIMEOUT),
        ),
        tcp_recv_buf: peer.tcp_recv_buf,
        tcp_fast_open: peer.tcp_fast_open.unwrap_or(false),
        tcp_nodelay: true,
        tcp_keepalive: peer.tcp_keepalive.as_ref(),
    }
}

async fn try_connect_peer<'a, T: L4Transport>(
    transport: &T,
    upstream: &Arc<Upstream>,
    ctx: &TargetDialCtx<'a>,
    peer: TcpPeer,
    proxy_header: Option<ProxyProtocolHeader>,
    failed: &mut Vec<String>,
) -> Result<
    Option<(T::Connection, Option<ProxyProtocolHeader>, TcpPeer, u64)>,
    L4DialError,
> {
    let options = build_connect_options(&peer, ctx.connect_timeout);
    let started = Instant::now();
    let attempt = L4ConnectAttempt {
        addr: &peer.addr,
        options,
        proxy_header: proxy_header.as_ref(),
        initial_payload: ctx.initial_payload,
    };
    match transport.connect_and_send(attempt).await {
        Ok(conn) => {
            if !T::IS_UDP || ctx.udp_fire_and_forget {
                upstream.record_tcp_connect_result(&peer.addr_str, true);
            }
            let elapsed_ms = u64::try_from(started.elapsed().as_millis())
                .unwrap_or(u64::MAX);
            Ok(Some((conn, proxy_header, peer, elapsed_ms)))
        },
        Err(DialIoError::DatagramTooLarge) => {
            Err(L4DialError::DatagramTooLarge)
        },
        Err(DialIoError::Io(err)) => {
            debug!(
                target: LOG_TARGET,
                stream = ctx.stream_name,
                backend = %peer.addr_str,
                error = %err,
                "l4 upstream connect failed"
            );
            upstream.record_tcp_connect_result(&peer.addr_str, false);
            failed.push(peer.addr_str.to_string());
            Ok(None)
        },
    }
}

async fn dial_single_upstream<'a, T: L4Transport>(
    transport: &T,
    upstream: &Arc<Upstream>,
    ctx: &TargetDialCtx<'a>,
) -> Result<L4DialOutcome<'a, T::Connection>, L4DialError> {
    let client_ip = ctx.client_addr.map(|addr| AddrStr::from(addr.ip()));
    let backend_count = upstream.backend_count();
    let base_attempts = backend_count.clamp(1, MAX_CONNECT_ATTEMPTS);
    let attempts = if ctx.exclude_backend.is_some() && backend_count > 1 {
        base_attempts.max(2)
    } else {
        base_attempts
    };
    let mut failed = Vec::with_capacity(
        attempts + usize::from(ctx.exclude_backend.is_some()),
    );
    if let Some(excluded) = ctx.exclude_backend {
        failed.push(excluded.to_string());
    }
    let mut processing = UpstreamProcessingGuard::new();

    for attempt in 0..attempts {
        if *ctx.shutdown.borrow() {
            return Err(L4DialError::Shutdown);
        }
        let bump = processing.is_unarmed() && attempt == 0;
        let Some(peer) = select_attempt_peer::<T>(
            upstream,
            client_ip.as_ref(),
            &failed,
            bump,
        ) else {
            return Err(if failed.is_empty() {
                L4DialError::NoHealthyBackend
            } else {
                L4DialError::ConnectFailed
            });
        };
        if bump {
            processing.arm(upstream.clone());
        }
        if failed.iter().any(|addr| addr == &*peer.addr_str) {
            return Err(L4DialError::ConnectFailed);
        }
        let Some(proxy_header) = prepare_attempt_header::<T>(&peer, ctx)?
        else {
            failed.push(peer.addr_str.to_string());
            continue;
        };
        if let Some((conn, proxy_header, peer, connect_time_ms)) =
            try_connect_peer(
                transport,
                upstream,
                ctx,
                peer,
                proxy_header,
                &mut failed,
            )
            .await?
        {
            return Ok(L4DialOutcome {
                conn,
                upstream_name: ctx.upstream_name,
                proxy_header,
                lease: L4SessionLease {
                    peer,
                    connect_time_ms,
                    _processing: processing,
                },
            });
        }
    }
    Err(L4DialError::ConnectFailed)
}

async fn dial_named_upstream<'a, T: L4Transport>(
    provider: &dyn UpstreamProvider,
    transport: &T,
    ctx: TargetDialCtx<'a>,
) -> Result<L4DialOutcome<'a, T::Connection>, L4DialFailure<'a>> {
    let Some(upstream) = provider.get(ctx.upstream_name) else {
        return Err(L4DialFailure {
            upstream_name: ctx.upstream_name,
            error: L4DialError::UpstreamNotFound,
        });
    };
    dial_single_upstream(transport, &upstream, &ctx)
        .await
        .map_err(|error| L4DialFailure {
            upstream_name: ctx.upstream_name,
            error,
        })
}

/// Dials a Layer 4 primary upstream with automatic retry and optional failover
/// to `runtime.fallback_upstream` across any [`L4Transport`] adapter.
pub(crate) async fn dial_l4<'a, T: L4Transport>(
    provider: &dyn UpstreamProvider,
    transport: &T,
    params: L4DialParams<'a>,
) -> Result<L4DialOutcome<'a, T::Connection>, L4DialFailure<'a>> {
    let make_ctx = |upstream_name: &'a str| TargetDialCtx {
        stream_name: params.runtime.name.as_str(),
        upstream_name,
        connect_timeout: params.runtime.connect_timeout,
        send_proxy_protocol: params.runtime.send_proxy_protocol,
        udp_fire_and_forget: params.runtime.udp_responses == Some(0),
        client_addr: params.client_addr,
        local_addr: params.local_addr,
        initial_payload: params.initial_payload,
        exclude_backend: params.exclude_backend,
        shutdown: params.shutdown,
    };
    let primary_err = match dial_named_upstream(
        provider,
        transport,
        make_ctx(params.primary_upstream),
    )
    .await
    {
        Ok(outcome) => return Ok(outcome),
        Err(err) => err,
    };
    let fallback = params.runtime.fallback_upstream.as_str();
    if !primary_err.error.allows_failover()
        || fallback.is_empty()
        || fallback == params.primary_upstream
    {
        return Err(primary_err);
    }
    dial_named_upstream(provider, transport, make_ctx(fallback)).await
}

/// Connects and initializes a Layer 4 TCP/Unix upstream connection.
pub(crate) async fn dial_tcp_stream<'a>(
    provider: &dyn UpstreamProvider,
    req: TcpDialRequest<'a>,
) -> Result<L4DialOutcome<'a, ConnectedL4Stream>, L4DialFailure<'a>> {
    dial_l4(
        provider,
        &TcpTransport,
        L4DialParams {
            runtime: req.runtime,
            primary_upstream: req.primary_upstream,
            client_addr: req.client_addr,
            local_addr: req.local_addr,
            initial_payload: req.initial_payload,
            exclude_backend: None,
            shutdown: req.shutdown,
        },
    )
    .await
}

/// Connects an ephemeral UDP socket and dispatches the opening datagram.
pub(crate) async fn dial_udp_session<'a>(
    provider: &dyn UpstreamProvider,
    req: UdpDialRequest<'a>,
) -> Result<L4DialOutcome<'a, ConnectedUdp>, L4DialFailure<'a>> {
    dial_l4(
        provider,
        &UdpTransport,
        L4DialParams {
            runtime: req.runtime,
            primary_upstream: req.primary_upstream,
            client_addr: Some(req.client_addr),
            local_addr: req.local_addr,
            initial_payload: req.initial_datagram,
            exclude_backend: req.exclude_backend,
            shutdown: req.shutdown,
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use ahash::AHashMap;
    use bytesize::ByteSize;
    use parking_lot::Mutex;
    use pingap_config::{StreamConf, UpstreamConf};
    use pingap_core::{
        ParsedProxyHeader, ProxyHeaderAddress, parse_proxy_header,
    };
    use pretty_assertions::assert_eq;
    use std::collections::VecDeque;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct StaticUpstreams(AHashMap<String, Arc<Upstream>>);

    impl UpstreamProvider for StaticUpstreams {
        fn get(&self, name: &str) -> Option<Arc<Upstream>> {
            self.0.get(name).cloned()
        }

        fn list(&self) -> Vec<(String, Arc<Upstream>)> {
            self.0.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        }
    }

    #[derive(Clone)]
    struct RecordedAttempt {
        addr: String,
        timeout: Option<Duration>,
        recv_buf: Option<usize>,
        fast_open: bool,
        nodelay: bool,
        has_keepalive: bool,
        proxy_header: Vec<u8>,
        payload: Vec<u8>,
    }

    #[derive(Default)]
    struct FakeTransport<const UDP: bool> {
        attempts: Mutex<Vec<RecordedAttempt>>,
        outcomes: Mutex<VecDeque<Result<(), DialIoError>>>,
    }

    impl<const UDP: bool> FakeTransport<UDP> {
        fn with_outcomes(
            items: impl IntoIterator<Item = Result<(), DialIoError>>,
        ) -> Self {
            Self {
                attempts: Mutex::new(Vec::new()),
                outcomes: Mutex::new(items.into_iter().collect()),
            }
        }
    }

    impl<const UDP: bool> L4Transport for FakeTransport<UDP> {
        const IS_UDP: bool = UDP;
        type Connection = usize;

        async fn connect_and_send(
            &self,
            attempt: L4ConnectAttempt<'_>,
        ) -> Result<Self::Connection, DialIoError> {
            let mut log = self.attempts.lock();
            let idx = log.len();
            log.push(RecordedAttempt {
                addr: attempt.addr.to_string(),
                timeout: attempt.options.connection_timeout,
                recv_buf: attempt.options.tcp_recv_buf,
                fast_open: attempt.options.tcp_fast_open,
                nodelay: attempt.options.tcp_nodelay,
                has_keepalive: attempt.options.tcp_keepalive.is_some(),
                proxy_header: attempt
                    .proxy_header
                    .map_or_else(Vec::new, |h| h.as_slice().to_vec()),
                payload: attempt.initial_payload.to_vec(),
            });
            self.outcomes
                .lock()
                .pop_front()
                .unwrap_or(Ok(()))
                .map(|()| idx)
        }
    }

    fn make_upstream(name: &str, conf: UpstreamConf) -> Arc<Upstream> {
        Arc::new(Upstream::new(name, &conf, None).unwrap())
    }

    fn make_runtime(
        primary: &str,
        fallback: Option<&str>,
        send_proxy_protocol: Option<&str>,
    ) -> StreamRuntime {
        StreamRuntime::try_from_conf(
            "test-l4",
            &StreamConf {
                addr: "127.0.0.1:0".to_string(),
                upstream: Some(primary.to_string()),
                fallback_upstream: fallback.map(str::to_string),
                send_proxy_protocol: send_proxy_protocol.map(str::to_string),
                connect_timeout: Some(Duration::from_secs(4)),
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[tokio::test]
    async fn test_deferred_circuit_breaker_and_retry_accounting() {
        let mut up_conf = UpstreamConf {
            addrs: vec![
                "192.0.2.10:8080".to_string(),
                "192.0.2.11:8080".to_string(),
            ],
            algo: Some("round_robin".to_string()),
            circuit_break_max_failure_percent: Some(50),
            circuit_break_min_requests_threshold: Some(2),
            ..Default::default()
        };
        up_conf.addrs.shrink_to_fit();
        let primary = make_upstream("primary", up_conf);
        let provider = StaticUpstreams(AHashMap::from([(
            "primary".to_string(),
            primary.clone(),
        )]));
        let runtime = make_runtime("primary", None, Some("v2"));
        let (_tx, shutdown) = tokio::sync::watch::channel(false);

        // Backend 1 fails after connect (header/peeked write fail); backend 2 succeeds.
        // Circuit-breaker must NEVER receive a false `true` before write succeeds.
        let fake = FakeTransport::<false>::with_outcomes([
            Err(DialIoError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "write aborted",
            ))),
            Ok(()),
        ]);

        let outcome = dial_l4(
            &provider,
            &fake,
            L4DialParams {
                runtime: &runtime,
                primary_upstream: "primary",
                client_addr: None,
                local_addr: None,
                initial_payload: b"hello",
                exclude_backend: None,
                shutdown: &shutdown,
            },
        )
        .await
        .unwrap();

        let recorded = fake.attempts.lock();
        assert_eq!(2, recorded.len());
        assert_ne!(recorded[0].addr, recorded[1].addr);

        let stats = primary.stats().backend_stats;
        let failed_stat = &stats[&recorded[0].addr];
        let ok_stat = &stats[&recorded[1].addr];
        assert_eq!(1, failed_stat.total_requests);
        assert_eq!(100.0, failed_stat.failure_rate_percent);
        assert_eq!(1, ok_stat.total_requests);
        assert_eq!(0.0, ok_stat.failure_rate_percent);
        assert_eq!(1, primary.stats().processing);
        drop(outcome);
        assert_eq!(0, primary.stats().processing);
    }

    #[tokio::test]
    async fn test_failover_releases_primary_processing_and_holds_lease() {
        let primary = make_upstream(
            "primary",
            UpstreamConf {
                addrs: vec![
                    "192.0.2.1:9000".to_string(),
                    "192.0.2.2:9000".to_string(),
                ],
                ..Default::default()
            },
        );
        let backup = make_upstream(
            "backup",
            UpstreamConf {
                addrs: vec![
                    "192.0.2.98:9000".to_string(),
                    "192.0.2.99:9000".to_string(),
                ],
                algo: Some("least_conn".to_string()),
                tcp_fast_open: Some(true),
                tcp_recv_buf: Some(ByteSize::kib(32)),
                tcp_idle: Some(Duration::from_secs(30)),
                tcp_interval: Some(Duration::from_secs(10)),
                tcp_probe_count: Some(3),
                ..Default::default()
            },
        );
        let provider = StaticUpstreams(AHashMap::from([
            ("primary".to_string(), primary.clone()),
            ("backup".to_string(), backup.clone()),
        ]));
        let runtime = make_runtime("primary", Some("backup"), Some("v2"));
        let (_tx, shutdown) = tokio::sync::watch::channel(false);

        let fake = FakeTransport::<false>::with_outcomes([
            Err(DialIoError::Io(std::io::Error::other("p1 down"))),
            Err(DialIoError::Io(std::io::Error::other("p2 down"))),
            Ok(()),
        ]);
        let outcome = dial_l4(
            &provider,
            &fake,
            L4DialParams {
                runtime: &runtime,
                primary_upstream: "primary",
                client_addr: Some("198.51.100.5:43210".parse().unwrap()),
                local_addr: Some("203.0.113.1:443".parse().unwrap()),
                initial_payload: b"\x16\x03\x01",
                exclude_backend: None,
                shutdown: &shutdown,
            },
        )
        .await
        .unwrap();

        assert_eq!("backup", outcome.upstream_name());
        let leased_addr = outcome.peer().addr_str.to_string();
        assert_eq!(
            true,
            leased_addr == "192.0.2.98:9000"
                || leased_addr == "192.0.2.99:9000"
        );
        assert_eq!(0, primary.stats().processing);
        assert_eq!(1, backup.stats().processing);

        // Verify option and PROXY v2 header propagation onto L4ConnectAttempt.
        let attempts = fake.attempts.lock();
        assert_eq!(3, attempts.len());
        let fb = &attempts[2];
        assert_eq!(Some(Duration::from_secs(4)), fb.timeout);
        assert_eq!(Some(32 * 1024), fb.recv_buf);
        assert_eq!(true, fb.fast_open);
        assert_eq!(true, fb.nodelay);
        assert_eq!(true, fb.has_keepalive);
        assert_eq!(b"\x16\x03\x01", fb.payload.as_slice());
        assert_eq!(
            ParsedProxyHeader::Header {
                address: ProxyHeaderAddress::Proxied(
                    "198.51.100.5:43210".parse().unwrap()
                ),
                len: fb.proxy_header.len(),
                tlvs: None,
            },
            parse_proxy_header(&fb.proxy_header)
        );
        drop(attempts);

        let (_conn, _hdr, _up, lease) = outcome.into_parts();
        assert_eq!(1, backup.stats().processing);
        // Holding `lease` keeps `leased_addr`'s `InflightGuard` alive so
        // `least_conn` routes to its sibling; dropping `lease` releases it.
        let held_other = backup.select_tcp_peer(None, &[], false).unwrap();
        assert_ne!(leased_addr, &*held_other.addr_str);
        drop(lease);
        assert_eq!(0, backup.stats().processing);
        let reselected = backup.select_tcp_peer(None, &[], false).unwrap();
        assert_eq!(leased_addr, &*reselected.addr_str);
    }

    #[tokio::test]
    async fn test_non_failover_aborts_and_udp_shutdown_and_unix_skip() {
        let primary = make_upstream(
            "primary",
            UpstreamConf {
                addrs: vec!["192.0.2.1:53".to_string()],
                enable_backend_stats: Some(true),
                ..Default::default()
            },
        );
        let backup = make_upstream(
            "backup",
            UpstreamConf {
                addrs: vec!["192.0.2.2:53".to_string()],
                ..Default::default()
            },
        );
        let provider = StaticUpstreams(AHashMap::from([
            ("primary".to_string(), primary.clone()),
            ("backup".to_string(), backup.clone()),
        ]));

        // 1. Shutdown flips mid-retry on UDP -> stops cleanly without failover.
        let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
        let mut two_peers_conf = UpstreamConf {
            addrs: vec![
                "192.0.2.10:53".to_string(),
                "192.0.2.11:53".to_string(),
            ],
            ..Default::default()
        };
        two_peers_conf.addrs.shrink_to_fit();
        let udp_pri = make_upstream("udp_pri", two_peers_conf);
        let udp_provider = StaticUpstreams(AHashMap::from([
            ("udp_pri".to_string(), udp_pri),
            ("backup".to_string(), backup.clone()),
        ]));
        let rt_udp = make_runtime("udp_pri", Some("backup"), Some("v2"));
        let _ = sd_tx.send(true);
        let err = dial_l4(
            &udp_provider,
            &FakeTransport::<true>::default(),
            L4DialParams {
                runtime: &rt_udp,
                primary_upstream: "udp_pri",
                client_addr: Some("198.51.100.8:1234".parse().unwrap()),
                local_addr: Some("203.0.113.8:53".parse().unwrap()),
                initial_payload: b"dns",
                exclude_backend: None,
                shutdown: &sd_rx,
            },
        )
        .await
        .err()
        .unwrap();
        assert_eq!(L4DialError::Shutdown, err.error);
        assert_eq!("udp_pri", err.upstream_name);

        // 2. UDP DialIoError::DatagramTooLarge aborts immediately without failover or health penalty.
        let (_tx2, live_rx) = tokio::sync::watch::channel(false);
        let fake_emsg = FakeTransport::<true>::with_outcomes([Err(
            DialIoError::DatagramTooLarge,
        )]);
        let rt_emsg = make_runtime("primary", Some("backup"), Some("v2"));
        let err = dial_l4(
            &provider,
            &fake_emsg,
            L4DialParams {
                runtime: &rt_emsg,
                primary_upstream: "primary",
                client_addr: Some(
                    "[::ffff:198.51.100.8]:1234".parse().unwrap(),
                ),
                local_addr: Some("203.0.113.8:53".parse().unwrap()),
                initial_payload: b"ping",
                exclude_backend: None,
                shutdown: &live_rx,
            },
        )
        .await
        .err()
        .unwrap();
        assert_eq!(L4DialError::DatagramTooLarge, err.error);
        assert_eq!("primary", err.upstream_name);
        assert_eq!(
            0,
            primary
                .stats()
                .backend_stats
                .get("192.0.2.1:53")
                .map_or(0, |s| s.total_requests)
        );
        assert_eq!(0, backup.stats().processing);

        // 3. PROXY v1 on UDP rejects immediately without calling transport or failing over.
        let rt_v1 = make_runtime("primary", Some("backup"), Some("v1"));
        let err = dial_l4(
            &provider,
            &FakeTransport::<true>::default(),
            L4DialParams {
                runtime: &rt_v1,
                primary_upstream: "primary",
                client_addr: Some("198.51.100.8:1234".parse().unwrap()),
                local_addr: Some("203.0.113.8:53".parse().unwrap()),
                initial_payload: b"ping",
                exclude_backend: None,
                shutdown: &live_rx,
            },
        )
        .await
        .err()
        .unwrap();
        assert_eq!(L4DialError::ProxyProtocolUnsupported, err.error);
        assert_eq!("primary", err.upstream_name);

        // 4. Failover where `fallback_upstream` is missing reports `UpstreamNotFound` with fallback name.
        let rt_missing_fb =
            make_runtime("primary", Some("nonexistent_fb"), None);
        let fake_fail = FakeTransport::<false>::with_outcomes([Err(
            DialIoError::Io(std::io::Error::other("dead")),
        )]);
        let err = dial_l4(
            &provider,
            &fake_fail,
            L4DialParams {
                runtime: &rt_missing_fb,
                primary_upstream: "primary",
                client_addr: None,
                local_addr: None,
                initial_payload: b"",
                exclude_backend: None,
                shutdown: &live_rx,
            },
        )
        .await
        .err()
        .unwrap();
        assert_eq!(L4DialError::UpstreamNotFound, err.error);
        assert_eq!("nonexistent_fb", err.upstream_name);

        // 5. Unix backend in UDP upstream is skipped cleanly without health penalty.
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("udp_skip.sock");
        let mixed = make_upstream(
            "mixed",
            UpstreamConf {
                addrs: vec![
                    format!("unix:{}", sock_path.display()),
                    "192.0.2.77:53".to_string(),
                ],
                enable_backend_stats: Some(true),
                ..Default::default()
            },
        );
        let mixed_provider = StaticUpstreams(AHashMap::from([(
            "mixed".to_string(),
            mixed.clone(),
        )]));
        let fake_udp = FakeTransport::<true>::default();
        let rt_mixed = make_runtime("mixed", None, Some("v2"));
        let ok = dial_l4(
            &mixed_provider,
            &fake_udp,
            L4DialParams {
                runtime: &rt_mixed,
                primary_upstream: "mixed",
                client_addr: Some(
                    "[::ffff:198.51.100.8]:1234".parse().unwrap(),
                ),
                local_addr: Some("203.0.113.8:53".parse().unwrap()),
                initial_payload: b"dns",
                exclude_backend: None,
                shutdown: &live_rx,
            },
        )
        .await
        .unwrap();
        assert_eq!("192.0.2.77:53", &*ok.peer().addr_str);
        assert_eq!(1, fake_udp.attempts.lock().len());
        assert_eq!(
            0,
            mixed
                .stats()
                .backend_stats
                .iter()
                .find(|(addr, _)| addr.contains("udp_skip.sock"))
                .map_or(0, |(_, s)| s.total_requests)
        );
    }

    #[tokio::test]
    async fn test_loopback_tcp_dial_with_socket_options_and_keepalive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
        });

        let up = make_upstream(
            "opt_up",
            UpstreamConf {
                addrs: vec![backend_addr.to_string()],
                tcp_recv_buf: Some(ByteSize::kib(64)),
                tcp_idle: Some(Duration::from_secs(45)),
                tcp_interval: Some(Duration::from_secs(10)),
                tcp_probe_count: Some(3),
                tcp_fast_open: Some(false),
                ..Default::default()
            },
        );
        let provider = StaticUpstreams(AHashMap::from([(
            "opt_up".to_string(),
            up.clone(),
        )]));
        let runtime = make_runtime("opt_up", None, Some("v1"));
        let (_tx, shutdown) = tokio::sync::watch::channel(false);

        let outcome = dial_tcp_stream(
            &provider,
            TcpDialRequest {
                runtime: &runtime,
                primary_upstream: "opt_up",
                client_addr: Some("198.51.100.2:4444".parse().unwrap()),
                local_addr: Some("203.0.113.2:80".parse().unwrap()),
                initial_payload: b"HELLO",
                shutdown: &shutdown,
            },
        )
        .await
        .unwrap();

        let (conn, _, _, _lease) = outcome.into_parts();
        let ConnectedL4Stream::Tcp(mut tcp) = conn else {
            panic!("expected TCP connection");
        };
        assert_eq!(true, tcp.nodelay().unwrap());
        let mut echo = Vec::new();
        tcp.read_to_end(&mut echo).await.unwrap();
        assert_eq!(
            b"PROXY TCP4 198.51.100.2 203.0.113.2 4444 80\r\nHELLO",
            echo.as_slice()
        );
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_udp_dial_defers_connect_success_except_fire_and_forget() {
        let make_udp_up = || {
            make_upstream(
                "udp_cb",
                UpstreamConf {
                    addrs: vec!["192.0.2.50:53".to_string()],
                    circuit_break_max_consecutive_failures: Some(2),
                    circuit_break_max_failure_percent: Some(50),
                    circuit_break_min_requests_threshold: Some(2),
                    ..Default::default()
                },
            )
        };
        let make_udp_rt = |udp_responses: Option<u32>| {
            StreamRuntime::try_from_conf(
                "test-udp-dial",
                &StreamConf {
                    addr: "127.0.0.1:0".to_string(),
                    protocol: Some("udp".to_string()),
                    upstream: Some("udp_cb".to_string()),
                    udp_responses,
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let (_tx, shutdown) = tokio::sync::watch::channel(false);

        // 1. Reply-expecting UDP (`Some(1)` and `None`) must NOT record `true` on local send.
        for responses in [Some(1), None] {
            let up = make_udp_up();
            let provider = StaticUpstreams(AHashMap::from([(
                "udp_cb".to_string(),
                up.clone(),
            )]));
            let rt = make_udp_rt(responses);
            let outcome = dial_l4(
                &provider,
                &FakeTransport::<true>::default(),
                L4DialParams {
                    runtime: &rt,
                    primary_upstream: "udp_cb",
                    client_addr: Some("198.51.100.10:1234".parse().unwrap()),
                    local_addr: Some("203.0.113.10:53".parse().unwrap()),
                    initial_payload: b"dns",
                    exclude_backend: None,
                    shutdown: &shutdown,
                },
            )
            .await
            .unwrap();
            let stat = &up.stats().backend_stats["192.0.2.50:53"];
            assert_eq!(0, stat.total_requests);
            drop(outcome);
        }

        // 2. Fire-and-forget UDP (`Some(0)`) still records 1 clean success on dial.
        let up_ff = make_udp_up();
        let provider_ff = StaticUpstreams(AHashMap::from([(
            "udp_cb".to_string(),
            up_ff.clone(),
        )]));
        let rt_ff = make_udp_rt(Some(0));
        let outcome_ff = dial_l4(
            &provider_ff,
            &FakeTransport::<true>::default(),
            L4DialParams {
                runtime: &rt_ff,
                primary_upstream: "udp_cb",
                client_addr: Some("198.51.100.10:1234".parse().unwrap()),
                local_addr: Some("203.0.113.10:53".parse().unwrap()),
                initial_payload: b"syslog",
                exclude_backend: None,
                shutdown: &shutdown,
            },
        )
        .await
        .unwrap();
        let stat_ff = &up_ff.stats().backend_stats["192.0.2.50:53"];
        assert_eq!(1, stat_ff.total_requests);
        assert_eq!(0.0, stat_ff.failure_rate_percent);
        drop(outcome_ff);

        // 3. Immediate UDP send I/O failure still records 1 failure (`100.0%`).
        let up_err = make_udp_up();
        let provider_err = StaticUpstreams(AHashMap::from([(
            "udp_cb".to_string(),
            up_err.clone(),
        )]));
        let rt_err = make_udp_rt(Some(1));
        let fake_err = FakeTransport::<true>::with_outcomes([Err(
            DialIoError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "econnrefused",
            )),
        )]);
        let res = dial_l4(
            &provider_err,
            &fake_err,
            L4DialParams {
                runtime: &rt_err,
                primary_upstream: "udp_cb",
                client_addr: Some("198.51.100.10:1234".parse().unwrap()),
                local_addr: Some("203.0.113.10:53".parse().unwrap()),
                initial_payload: b"dns",
                exclude_backend: None,
                shutdown: &shutdown,
            },
        )
        .await;
        assert_eq!(true, res.is_err());
        let stat_err = &up_err.stats().backend_stats["192.0.2.50:53"];
        assert_eq!(1, stat_err.total_requests);
        assert_eq!(100.0, stat_err.failure_rate_percent);

        // 4. TCP transport continues to record 1 clean success on connect+send.
        let up_tcp = make_udp_up();
        let provider_tcp = StaticUpstreams(AHashMap::from([(
            "udp_cb".to_string(),
            up_tcp.clone(),
        )]));
        let rt_tcp = make_runtime("udp_cb", None, None);
        let outcome_tcp = dial_l4(
            &provider_tcp,
            &FakeTransport::<false>::default(),
            L4DialParams {
                runtime: &rt_tcp,
                primary_upstream: "udp_cb",
                client_addr: None,
                local_addr: None,
                initial_payload: b"hi",
                exclude_backend: None,
                shutdown: &shutdown,
            },
        )
        .await
        .unwrap();
        let stat_tcp = &up_tcp.stats().backend_stats["192.0.2.50:53"];
        assert_eq!(1, stat_tcp.total_requests);
        assert_eq!(0.0, stat_tcp.failure_rate_percent);
        drop(outcome_tcp);
    }

    #[tokio::test]
    async fn test_udp_exclude_backend_skips_hash_peer_and_fails_over_single_backend()
     {
        let (_tx, shutdown) = tokio::sync::watch::channel(false);
        let client_addr: SocketAddr = "198.51.100.42:40000".parse().unwrap();
        let client_ip = client_addr.ip().to_string();

        // 1. Two-backend `hash:ip` primary: excluding the hashed primary peer
        //    routes directly to its sibling in a single attempt.
        let hash_pri = make_upstream(
            "hash_pri",
            UpstreamConf {
                addrs: vec![
                    "192.0.2.10:53".to_string(),
                    "192.0.2.11:53".to_string(),
                ],
                algo: Some("hash:ip".to_string()),
                ..Default::default()
            },
        );
        let first = hash_pri
            .select_udp_peer(Some(&client_ip), &[], false)
            .unwrap()
            .addr_str
            .to_string();
        let other = if first == "192.0.2.10:53" {
            "192.0.2.11:53"
        } else {
            "192.0.2.10:53"
        };
        let provider_hash = StaticUpstreams(AHashMap::from([(
            "hash_pri".to_string(),
            hash_pri.clone(),
        )]));
        let rt_hash = make_runtime("hash_pri", None, None);
        let fake_hash = FakeTransport::<true>::default();
        let ok_hash = dial_l4(
            &provider_hash,
            &fake_hash,
            L4DialParams {
                runtime: &rt_hash,
                primary_upstream: "hash_pri",
                client_addr: Some(client_addr),
                local_addr: None,
                initial_payload: b"q2",
                exclude_backend: Some(&first),
                shutdown: &shutdown,
            },
        )
        .await
        .unwrap();
        assert_eq!(other, &*ok_hash.peer().addr_str);
        assert_eq!(1, fake_hash.attempts.lock().len());
        drop(ok_hash);
        assert_eq!(0, hash_pri.stats().processing);

        // 2. Single-backend primary + fallback: excluding the sole backend
        //    never bypasses `failed` to re-dial it, and fails over to `backup`.
        let single_pri = make_upstream(
            "single_pri",
            UpstreamConf {
                addrs: vec!["192.0.2.20:53".to_string()],
                ..Default::default()
            },
        );
        let backup = make_upstream(
            "backup",
            UpstreamConf {
                addrs: vec!["192.0.2.30:53".to_string()],
                ..Default::default()
            },
        );
        let provider_fb = StaticUpstreams(AHashMap::from([
            ("single_pri".to_string(), single_pri.clone()),
            ("backup".to_string(), backup.clone()),
        ]));
        let rt_fb = make_runtime("single_pri", Some("backup"), None);
        let fake_fb = FakeTransport::<true>::default();
        let ok_fb = dial_l4(
            &provider_fb,
            &fake_fb,
            L4DialParams {
                runtime: &rt_fb,
                primary_upstream: "single_pri",
                client_addr: Some(client_addr),
                local_addr: None,
                initial_payload: b"q2",
                exclude_backend: Some("192.0.2.20:53"),
                shutdown: &shutdown,
            },
        )
        .await
        .unwrap();
        assert_eq!("backup", ok_fb.upstream_name());
        assert_eq!("192.0.2.30:53", &*ok_fb.peer().addr_str);
        assert_eq!(1, fake_fb.attempts.lock().len());
        assert_eq!(0, single_pri.stats().processing);
        drop(ok_fb);
        assert_eq!(0, backup.stats().processing);

        // 3. Multi-backend primary `[p1, p2]` where `p1` is excluded and `p2`
        //    fails connect: does NOT fall back to `p1`, fails over to `backup`.
        let two_fail = make_upstream(
            "two_fail",
            UpstreamConf {
                addrs: vec![
                    "192.0.2.40:53".to_string(),
                    "192.0.2.41:53".to_string(),
                ],
                algo: Some("hash:ip".to_string()),
                ..Default::default()
            },
        );
        let p1 = two_fail
            .select_udp_peer(Some(&client_ip), &[], false)
            .unwrap()
            .addr_str
            .to_string();
        let p2 = if p1 == "192.0.2.40:53" {
            "192.0.2.41:53"
        } else {
            "192.0.2.40:53"
        };
        let provider_two = StaticUpstreams(AHashMap::from([
            ("two_fail".to_string(), two_fail.clone()),
            ("backup".to_string(), backup.clone()),
        ]));
        let rt_two = make_runtime("two_fail", Some("backup"), None);
        let fake_two = FakeTransport::<true>::with_outcomes([
            Err(DialIoError::Io(std::io::Error::other("p2 down"))),
            Ok(()),
        ]);
        let ok_two = dial_l4(
            &provider_two,
            &fake_two,
            L4DialParams {
                runtime: &rt_two,
                primary_upstream: "two_fail",
                client_addr: Some(client_addr),
                local_addr: None,
                initial_payload: b"q2",
                exclude_backend: Some(&p1),
                shutdown: &shutdown,
            },
        )
        .await
        .unwrap();
        let attempts_two = fake_two.attempts.lock();
        assert_eq!(2, attempts_two.len());
        assert_eq!(p2, attempts_two[0].addr);
        assert_eq!("192.0.2.30:53", attempts_two[1].addr);
        drop(attempts_two);
        assert_eq!("backup", ok_two.upstream_name());
        assert_eq!(0, two_fail.stats().processing);
        drop(ok_two);
        assert_eq!(0, backup.stats().processing);
    }
}
