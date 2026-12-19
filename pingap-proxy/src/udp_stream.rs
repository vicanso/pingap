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

//! Native Layer 4 UDP stream proxy (`[streams.*]` `protocol = "udp"`).
//!
//! Uses a bounded, ephemeral `UDP Session` table keyed by client socket address
//! rather than persistent per-flow state: each session reclaims immediately upon
//! reaching `udp_responses` (e.g. `1` for DNS request/reply, `0` for
//! fire-and-forget) or after `idle_timeout` expires. Listening sockets enable
//! `SO_REUSEPORT` on Unix by default (`ADR-0004`) so replacement processes can
//! bind concurrently during restarts while in-flight reply tasks drain.

use super::stream::{
    ActiveConnectionGuard, MAX_CONNECT_ATTEMPTS, StreamProvider, StreamRuntime,
    StreamSessionLog, UpstreamProcessingGuard, finish_stream_session,
    register_stream_access_logger, try_acquire_connection,
};
use super::{ActiveAccessLogger, Error, LOG_TARGET};
use ahash::AHashMap;
use arc_swap::ArcSwap;
use async_trait::async_trait;
#[cfg(test)]
use bytes::BytesMut;
use parking_lot::Mutex;
use pingap_config::StreamConf;
use pingap_core::{
    AddrStr, ProxyProtocolHeader, ProxyProtocolVersion,
    new_udp_proxy_protocol_v2_header, unix_socket_path,
};
use pingap_performance::stream_connection_open;
use pingap_upstream::{TcpPeer, Upstream, UpstreamProvider};
use pingora::protocols::l4::socket::SocketAddr as BackendAddr;
use pingora::server::ShutdownWatch;
use pingora::services::ServiceWithDependents;
use pingora::services::background::{BackgroundService, background_service};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::time::Instant as TokioInstant;
use tracing::{debug, error, info, warn};

type Result<T, E = Error> = std::result::Result<T, E>;

const MAX_UDP_DATAGRAM_SIZE: usize = 65_535;
const MAX_UDP_IPV4_PAYLOAD: usize = 65_507;
const MAX_UDP_IPV6_PAYLOAD: usize = 65_527;
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_UDP_MAX_SESSIONS: usize = 65_536;
const UDP_SHUTDOWN_DRAIN_CAP: Duration = Duration::from_secs(10);
const MAX_SHUTDOWN_RECV_DRAIN: usize = 1024;

fn monotonic_ms() -> u64 {
    const BASE_MS: u64 = 1_000_000;
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let start = START.get_or_init(Instant::now);
    let elapsed =
        u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    BASE_MS.saturating_add(elapsed)
}

fn max_udp_payload(addr: SocketAddr) -> usize {
    if canonicalize_mapped_addr(addr).is_ipv4() {
        MAX_UDP_IPV4_PAYLOAD
    } else {
        MAX_UDP_IPV6_PAYLOAD
    }
}

fn is_emsgsize(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::EMSGSIZE)
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

fn stream_error(message: impl Into<String>) -> Error {
    Error::Common {
        category: "stream".to_string(),
        message: message.into(),
    }
}

/// Parses and resolves comma-separated UDP listen addresses for `stream`.
pub(crate) fn parse_udp_addrs(
    name: &str,
    raw: &str,
) -> Result<Vec<SocketAddr>> {
    let entries: Vec<&str> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if entries.is_empty() {
        return Err(stream_error(format!("stream({name}) addr is empty")));
    }
    let mut addrs = Vec::with_capacity(entries.len());
    for entry in entries {
        match unix_socket_path(entry) {
            Ok(Some(_)) => {
                return Err(stream_error(format!(
                    "stream({name}) UDP stream does not support unix socket {entry:?}"
                )));
            },
            Ok(None) => {},
            Err(err) => {
                return Err(stream_error(format!(
                    "stream({name}) addr {entry:?}: {err}"
                )));
            },
        }
        let resolved = entry
            .to_socket_addrs()
            .map_err(|e| {
                stream_error(format!(
                    "stream({name}) resolve addr {entry:?} fail: {e}"
                ))
            })?
            .next()
            .ok_or_else(|| {
                stream_error(format!(
                    "stream({name}) addr {entry:?} resolved to no socket address"
                ))
            })?;
        addrs.push(resolved);
    }
    Ok(addrs)
}

/// Validates a UDP stream entry without binding any listening socket.
pub(crate) fn check_udp_stream(name: &str, conf: &StreamConf) -> Result<()> {
    let _ = parse_udp_addrs(name, &conf.addr)?;
    let runtime = StreamRuntime::try_from_conf(name, conf)?;
    if runtime.send_proxy_protocol == Some(ProxyProtocolVersion::V1) {
        return Err(stream_error(format!(
            "stream({name}) UDP stream only supports send_proxy_protocol = \"v2\""
        )));
    }
    Ok(())
}

/// Binds a non-blocking UDP socket with `SO_REUSEADDR` and `SO_REUSEPORT` (Unix)
/// enabled only when `reuse_port` is true, and optional `IPV6_V6ONLY` and
/// `IP_PKTINFO` / `IPV6_RECVPKTINFO` ancillary delivery.
pub(crate) fn bind_udp_socket_with_options(
    addr: SocketAddr,
    reuse_port: bool,
    ipv6_only: bool,
) -> std::io::Result<UdpSocket> {
    let domain = Domain::for_address(addr);
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    if reuse_port {
        socket.set_reuse_address(true)?;
        #[cfg(unix)]
        socket.set_reuse_port(true)?;
    }
    if addr.is_ipv6() && ipv6_only {
        socket.set_only_v6(true)?;
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    enable_pktinfo_sockopts(&socket, addr, ipv6_only);
    socket.bind(&addr.into())?;
    let std_sock: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_sock)
}

#[cfg(test)]
pub(crate) fn bind_udp_socket(
    addr: SocketAddr,
    reuse_port: bool,
) -> std::io::Result<UdpSocket> {
    bind_udp_socket_with_options(addr, reuse_port, false)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn enable_pktinfo_sockopts(socket: &Socket, addr: SocketAddr, ipv6_only: bool) {
    use nix::sys::socket::{setsockopt, sockopt};
    if addr.is_ipv4() {
        let _ = setsockopt(socket, sockopt::Ipv4PacketInfo, &true);
    } else {
        let _ = setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true);
        if !ipv6_only {
            let _ = setsockopt(socket, sockopt::Ipv4PacketInfo, &true);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn extract_pktinfo_ip(
    cmsg: nix::sys::socket::ControlMessageOwned,
) -> Option<IpAddr> {
    use nix::sys::socket::ControlMessageOwned;
    match cmsg {
        ControlMessageOwned::Ipv4PacketInfo(pkt) => {
            let ip = Ipv4Addr::from(pkt.ipi_addr.s_addr.to_ne_bytes());
            (!ip.is_unspecified()).then_some(IpAddr::V4(ip))
        },
        ControlMessageOwned::Ipv6PacketInfo(pkt) => {
            let ip = Ipv6Addr::from(pkt.ipi6_addr.s6_addr);
            (!ip.is_unspecified()).then_some(IpAddr::V6(ip))
        },
        _ => None,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn try_recv_udp_pktinfo(
    socket: &UdpSocket,
    buf: &mut [u8],
    fallback_local: Option<SocketAddr>,
) -> std::io::Result<(usize, SocketAddr, Option<SocketAddr>)> {
    use nix::sys::socket::{MsgFlags, SockaddrStorage, recvmsg};
    use std::io::IoSliceMut;
    use std::os::fd::AsRawFd;

    let mut cmsg_buf = nix::cmsg_space!(libc::in_pktinfo, libc::in6_pktinfo);
    let mut iov = [IoSliceMut::new(buf)];
    let msg = recvmsg::<SockaddrStorage>(
        socket.as_raw_fd(),
        &mut iov,
        Some(&mut cmsg_buf),
        MsgFlags::empty(),
    )
    .map_err(std::io::Error::from)?;
    let n = msg.bytes;
    let client_addr = msg
        .address
        .and_then(|addr| {
            addr.as_sockaddr_in()
                .map(|v4| SocketAddr::from(*v4))
                .or_else(|| {
                    addr.as_sockaddr_in6().map(|v6| SocketAddr::from(*v6))
                })
        })
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "missing peer address on UDP datagram",
            )
        })?;
    let mut pkt_ip = None;
    if let Ok(cmsgs) = msg.cmsgs() {
        for cmsg in cmsgs {
            if let Some(ip) = extract_pktinfo_ip(cmsg) {
                pkt_ip = Some(ip);
                break;
            }
        }
    }
    let local_dst = fallback_local.map(|local| {
        pkt_ip.map_or(local, |ip| SocketAddr::new(ip, local.port()))
    });
    Ok((n, client_addr, local_dst))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn try_recv_udp_pktinfo(
    socket: &UdpSocket,
    buf: &mut [u8],
    fallback_local: Option<SocketAddr>,
) -> std::io::Result<(usize, SocketAddr, Option<SocketAddr>)> {
    let (n, client_addr) = socket.try_recv_from(buf)?;
    Ok((n, client_addr, fallback_local))
}

async fn recv_udp_datagram(
    socket: &UdpSocket,
    buf: &mut [u8],
    fallback_local: Option<SocketAddr>,
) -> std::io::Result<(usize, SocketAddr, Option<SocketAddr>)> {
    socket
        .async_io(Interest::READABLE, || {
            try_recv_udp_pktinfo(socket, buf, fallback_local)
        })
        .await
}

fn try_send_udp_with_source(
    socket: &UdpSocket,
    payload: &[u8],
    client_addr: SocketAddr,
    source_ip: Option<IpAddr>,
) -> std::io::Result<usize> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(ip) = source_ip.filter(|ip| !ip.is_unspecified()) {
        use nix::sys::socket::{
            ControlMessage, MsgFlags, SockaddrStorage, sendmsg,
        };
        use std::io::IoSlice;
        use std::os::fd::AsRawFd;

        let dest = SockaddrStorage::from(client_addr);
        let iov = [IoSlice::new(payload)];
        match (ip, client_addr) {
            (IpAddr::V4(v4), SocketAddr::V4(_)) => {
                let pkt = libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.octets()),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                return sendmsg(
                    socket.as_raw_fd(),
                    &iov,
                    &[ControlMessage::Ipv4PacketInfo(&pkt)],
                    MsgFlags::empty(),
                    Some(&dest),
                )
                .map_err(std::io::Error::from);
            },
            (IpAddr::V6(v6), SocketAddr::V6(_)) => {
                let pkt = libc::in6_pktinfo {
                    ipi6_addr: libc::in6_addr {
                        s6_addr: v6.octets(),
                    },
                    ipi6_ifindex: 0,
                };
                return sendmsg(
                    socket.as_raw_fd(),
                    &iov,
                    &[ControlMessage::Ipv6PacketInfo(&pkt)],
                    MsgFlags::empty(),
                    Some(&dest),
                )
                .map_err(std::io::Error::from);
            },
            _ => {},
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = source_ip;
    socket.try_send_to(payload, client_addr)
}

async fn send_udp_reply(
    socket: &UdpSocket,
    payload: &[u8],
    client_addr: SocketAddr,
    source_ip: Option<IpAddr>,
) -> std::io::Result<usize> {
    socket
        .async_io(Interest::WRITABLE, || {
            try_send_udp_with_source(socket, payload, client_addr, source_ip)
        })
        .await
}

async fn send_draining_udp_reply(
    payload: &[u8],
    client_addr: SocketAddr,
    bind_addr: Option<SocketAddr>,
    reuse_port: bool,
) -> std::io::Result<usize> {
    let local = bind_addr.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "udp listener local address unknown during drain",
        )
    })?;
    let effective_bind = match (local.ip(), client_addr) {
        (IpAddr::V6(v6), SocketAddr::V4(_)) if v6.is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), local.port())
        },
        (IpAddr::V4(v4), SocketAddr::V6(_)) if v4.is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), local.port())
        },
        _ => local,
    };
    let sock = bind_udp_socket_with_options(
        effective_bind,
        reuse_port,
        effective_bind.is_ipv6() && client_addr.is_ipv6(),
    )?;
    sock.send_to(payload, client_addr).await
}

async fn bind_ephemeral_udp_socket(
    backend: SocketAddr,
) -> std::io::Result<UdpSocket> {
    let bind_addr = if backend.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    UdpSocket::bind(bind_addr).await
}

struct UdpSessionGate {
    closed: bool,
    requests_sent: u64,
}

struct UdpSessionHandle {
    id: u64,
    upstream_sock: Arc<UdpSocket>,
    backend_addr: SocketAddr,
    backend_str: Arc<str>,
    upstream_name: String,
    proxy_header: Option<ProxyProtocolHeader>,
    tx_bytes: Arc<AtomicU64>,
    last_activity_ms: Arc<AtomicU64>,
    activity_notify: Arc<Notify>,
    gate: Arc<Mutex<UdpSessionGate>>,
}

struct InFlightTaskGuard {
    counter: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
}

impl Drop for InFlightTaskGuard {
    fn drop(&mut self) {
        if self.counter.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.drain_notify.notify_waiters();
        }
    }
}

#[derive(Clone)]
struct UdpListenerState {
    name: String,
    reuse_port: bool,
    stream_provider: Arc<dyn StreamProvider>,
    upstream_provider: Arc<dyn UpstreamProvider>,
    access_logger: Arc<ArcSwap<ActiveAccessLogger>>,
    active_sessions: Arc<AtomicUsize>,
    sessions: Arc<Mutex<AHashMap<SocketAddr, Arc<UdpSessionHandle>>>>,
    next_session_id: Arc<AtomicU64>,
    in_flight_tasks: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
}

struct SelectedUdpBackend {
    upstream_sock: Arc<UdpSocket>,
    peer: TcpPeer,
    backend_addr: SocketAddr,
    proxy_header: Option<ProxyProtocolHeader>,
    connect_time_ms: u64,
    _processing: UpstreamProcessingGuard,
}

async fn send_udp_payload(
    sock: &UdpSocket,
    backend_addr: SocketAddr,
    proxy_header: Option<&ProxyProtocolHeader>,
    payload: &[u8],
) -> std::io::Result<()> {
    let header_len = proxy_header.map_or(0, |h| h.len());
    if header_len + payload.len() > max_udp_payload(backend_addr) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "datagram exceeds maximum UDP payload",
        ));
    }
    if let Some(header) = proxy_header {
        let mut packet = Vec::with_capacity(header_len + payload.len());
        packet.extend_from_slice(header.as_slice());
        packet.extend_from_slice(payload);
        let _ = sock.send(&packet).await?;
    } else {
        let _ = sock.send(payload).await?;
    }
    Ok(())
}

fn canonicalize_mapped_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn build_outbound_udp_proxy_header(
    runtime: &StreamRuntime,
    peer: &TcpPeer,
    client_addr: SocketAddr,
    listener_local: Option<SocketAddr>,
) -> std::result::Result<Option<ProxyProtocolHeader>, &'static str> {
    let Some(version) =
        runtime.send_proxy_protocol.or(peer.send_proxy_protocol)
    else {
        return Ok(None);
    };
    match version {
        ProxyProtocolVersion::V1 => Err("proxy_protocol_unsupported"),
        ProxyProtocolVersion::V2 => {
            let addrs = listener_local.map(|local| {
                let c = canonicalize_mapped_addr(client_addr);
                let l = canonicalize_mapped_addr(local);
                if c.is_ipv4() == l.is_ipv4() {
                    (c, l)
                } else {
                    (client_addr, local)
                }
            });
            Ok(Some(new_udp_proxy_protocol_v2_header(addrs)))
        },
    }
}

async fn connect_and_send_initial_udp(
    backend_addr: SocketAddr,
    proxy_header: Option<&ProxyProtocolHeader>,
    payload: &[u8],
) -> std::io::Result<UdpSocket> {
    let sock = bind_ephemeral_udp_socket(backend_addr).await?;
    sock.connect(backend_addr).await?;
    send_udp_payload(&sock, backend_addr, proxy_header, payload).await?;
    Ok(sock)
}

async fn select_and_send_initial_udp(
    upstream: &Arc<Upstream>,
    runtime: &StreamRuntime,
    client_addr: SocketAddr,
    listener_local: Option<SocketAddr>,
    payload: &[u8],
) -> std::result::Result<SelectedUdpBackend, &'static str> {
    let client_ip = AddrStr::from(client_addr.ip());
    let attempts = upstream.backend_count().clamp(1, MAX_CONNECT_ATTEMPTS);
    let mut failed = Vec::with_capacity(attempts);
    let mut processing = UpstreamProcessingGuard::new();

    for attempt in 0..attempts {
        let bump = processing.upstream.is_none() && attempt == 0;
        let Some(peer) =
            upstream.select_udp_peer(Some(&client_ip), &failed, bump)
        else {
            return Err(if failed.is_empty() {
                "no_healthy_backend"
            } else {
                "connect_failed"
            });
        };
        if bump {
            processing.arm(upstream.clone());
        }
        let BackendAddr::Inet(backend_addr) = peer.addr else {
            failed.push(peer.addr_str.to_string());
            continue;
        };
        let proxy_header = build_outbound_udp_proxy_header(
            runtime,
            &peer,
            client_addr,
            listener_local,
        )?;
        let header_len = proxy_header.as_ref().map_or(0, |h| h.len());
        if header_len + payload.len() > max_udp_payload(backend_addr) {
            return Err("datagram_too_large");
        }
        let started = Instant::now();
        let sock = match connect_and_send_initial_udp(
            backend_addr,
            proxy_header.as_ref(),
            payload,
        )
        .await
        {
            Ok(sock) => sock,
            Err(err) if is_emsgsize(&err) => {
                return Err("datagram_too_large");
            },
            Err(_) => {
                upstream.record_tcp_connect_result(&peer.addr_str, false);
                failed.push(peer.addr_str.to_string());
                continue;
            },
        };
        upstream.record_tcp_connect_result(&peer.addr_str, true);
        return Ok(SelectedUdpBackend {
            upstream_sock: Arc::new(sock),
            peer,
            backend_addr,
            proxy_header,
            connect_time_ms: started.elapsed().as_millis() as u64,
            _processing: processing,
        });
    }
    Err("connect_failed")
}

struct SessionReplyArgs {
    state: UdpListenerState,
    listener: Weak<UdpSocket>,
    reply_source_ip: Option<IpAddr>,
    draining_bind_addr: Option<SocketAddr>,
    client_addr: SocketAddr,
    session_id: u64,
    upstream_sock: Arc<UdpSocket>,
    upstream_name: String,
    peer: TcpPeer,
    connect_time_ms: u64,
    tx_bytes: Arc<AtomicU64>,
    last_activity_ms: Arc<AtomicU64>,
    activity_notify: Arc<Notify>,
    gate: Arc<Mutex<UdpSessionGate>>,
    initial_runtime: Arc<StreamRuntime>,
    _active_guard: ActiveConnectionGuard,
    _processing: UpstreamProcessingGuard,
    shutdown: ShutdownWatch,
}

fn shutdown_deadline_for_idle(idle_timeout: Duration) -> TokioInstant {
    TokioInstant::now() + idle_timeout.min(UDP_SHUTDOWN_DRAIN_CAP)
}

fn compute_idle_remaining_ms(
    last_activity_ms: u64,
    idle_timeout: Duration,
    shutting_down: bool,
) -> Option<u64> {
    let limit = if shutting_down {
        idle_timeout.min(UDP_SHUTDOWN_DRAIN_CAP)
    } else {
        idle_timeout
    };
    let limit_ms = u64::try_from(limit.as_millis()).unwrap_or(u64::MAX).max(1);
    let elapsed_ms = monotonic_ms().saturating_sub(last_activity_ms);
    limit_ms.checked_sub(elapsed_ms).filter(|rem| *rem > 0)
}

enum ReplyWaitOutcome {
    Continue,
    Done(&'static str),
}

struct ReplyCounters<'a> {
    responses_received: &'a mut u32,
    rx_bytes: &'a mut u64,
    expected_responses: Option<u32>,
}

fn record_delivered_reply(
    args: &SessionReplyArgs,
    sent: usize,
    counters: ReplyCounters<'_>,
) -> ReplyWaitOutcome {
    args.last_activity_ms
        .store(monotonic_ms(), Ordering::Release);
    *counters.rx_bytes += sent as u64;
    *counters.responses_received =
        counters.responses_received.saturating_add(1);
    let reached_limit = if let Some(max) = counters.expected_responses {
        let mut gate = args.gate.lock();
        let limit = u64::from(max).saturating_mul(gate.requests_sent);
        if u64::from(*counters.responses_received) >= limit {
            gate.closed = true;
            true
        } else {
            false
        }
    } else {
        false
    };
    if reached_limit {
        args.state.remove_session(args.client_addr, args.session_id);
        ReplyWaitOutcome::Done("ok")
    } else {
        ReplyWaitOutcome::Continue
    }
}

async fn handle_upstream_datagram(
    args: &SessionReplyArgs,
    recv_res: std::io::Result<usize>,
    reply_buf: &[u8],
    counters: ReplyCounters<'_>,
) -> ReplyWaitOutcome {
    let n = match recv_res {
        Ok(n) => n,
        Err(err) => {
            debug!(
                target: LOG_TARGET,
                stream = args.state.name,
                backend = %args.peer.addr_str,
                error = %err,
                "udp upstream recv error"
            );
            if let Some(up) =
                args.state.upstream_provider.get(&args.upstream_name)
            {
                up.record_tcp_connect_result(&args.peer.addr_str, false);
            }
            return ReplyWaitOutcome::Done("upstream_error");
        },
    };
    if n > max_udp_payload(args.client_addr) {
        debug!(
            target: LOG_TARGET,
            stream = args.state.name,
            client_addr = %args.client_addr,
            len = n,
            "udp upstream reply exceeds client max payload, dropping datagram"
        );
        return ReplyWaitOutcome::Continue;
    }
    let send_res = if let Some(sock) = args.listener.upgrade() {
        send_udp_reply(
            &sock,
            &reply_buf[..n],
            args.client_addr,
            args.reply_source_ip,
        )
        .await
    } else {
        send_draining_udp_reply(
            &reply_buf[..n],
            args.client_addr,
            args.draining_bind_addr,
            args.state.reuse_port,
        )
        .await
    };
    match send_res {
        Ok(sent) => record_delivered_reply(args, sent, counters),
        Err(err) if is_emsgsize(&err) => {
            debug!(
                target: LOG_TARGET,
                stream = args.state.name,
                client_addr = %args.client_addr,
                error = %err,
                "udp downstream send_to rejected oversized datagram, dropping"
            );
            ReplyWaitOutcome::Continue
        },
        Err(err) => {
            debug!(
                target: LOG_TARGET,
                stream = args.state.name,
                client_addr = %args.client_addr,
                error = %err,
                "udp downstream send_to error"
            );
            ReplyWaitOutcome::Done("relay_error")
        },
    }
}

fn next_sleep_deadline(
    last_activity_ms: u64,
    idle_timeout: Duration,
    shutting_down: bool,
) -> Option<TokioInstant> {
    compute_idle_remaining_ms(last_activity_ms, idle_timeout, shutting_down)
        .map(|ms| TokioInstant::now() + Duration::from_millis(ms))
}

fn idle_finish_result(
    shutting_down: bool,
    responses_received: u32,
    expected_responses: Option<u32>,
) -> &'static str {
    if shutting_down && responses_received == 0 {
        "shutdown"
    } else if expected_responses.is_none() && responses_received > 0 {
        "ok"
    } else {
        "idle_timeout"
    }
}

async fn run_udp_session_replies(mut args: SessionReplyArgs) {
    let _task_guard = InFlightTaskGuard {
        counter: args.state.in_flight_tasks.clone(),
        drain_notify: args.state.drain_notify.clone(),
    };
    let started = Instant::now();
    let expected_responses = args.initial_runtime.udp_responses;
    let idle_timeout = args
        .initial_runtime
        .idle_timeout
        .unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT);
    let mut shutting_down = *args.shutdown.borrow();
    let initial_sleep = if shutting_down {
        idle_timeout.min(UDP_SHUTDOWN_DRAIN_CAP)
    } else {
        idle_timeout
    };
    let mut sleep = std::pin::pin!(tokio::time::sleep(initial_sleep));
    let mut reply_buf = vec![0u8; MAX_UDP_DATAGRAM_SIZE].into_boxed_slice();
    let mut responses_received = 0u32;
    let mut rx_bytes = 0u64;

    let result = loop {
        tokio::select! {
            _ = sleep.as_mut() => {
                let mut gate = args.gate.lock();
                let last = args.last_activity_ms.load(Ordering::Acquire);
                if let Some(deadline) = next_sleep_deadline(last, idle_timeout, shutting_down) {
                    sleep.as_mut().reset(deadline);
                    continue;
                }
                gate.closed = true;
                break idle_finish_result(shutting_down, responses_received, expected_responses);
            },
            _ = args.activity_notify.notified() => {
                let last = args.last_activity_ms.load(Ordering::Acquire);
                let deadline = next_sleep_deadline(last, idle_timeout, shutting_down)
                    .unwrap_or_else(|| TokioInstant::now() + Duration::from_millis(1));
                sleep.as_mut().reset(deadline);
            },
            _ = args.shutdown.changed(), if !shutting_down => {
                shutting_down = true;
                let drain_deadline = shutdown_deadline_for_idle(idle_timeout);
                if sleep.as_ref().deadline() > drain_deadline {
                    sleep.as_mut().reset(drain_deadline);
                }
            },
            recv_res = args.upstream_sock.recv(&mut reply_buf) => {
                let outcome = handle_upstream_datagram(
                    &args,
                    recv_res,
                    &reply_buf,
                    ReplyCounters {
                        responses_received: &mut responses_received,
                        rx_bytes: &mut rx_bytes,
                        expected_responses,
                    },
                )
                .await;
                match outcome {
                    ReplyWaitOutcome::Continue => {
                        let last = args.last_activity_ms.load(Ordering::Acquire);
                        let deadline = next_sleep_deadline(last, idle_timeout, shutting_down)
                            .unwrap_or_else(|| TokioInstant::now() + Duration::from_millis(1));
                        sleep.as_mut().reset(deadline);
                    },
                    ReplyWaitOutcome::Done(reason) => break reason,
                }
            },
        }
    };

    args.gate.lock().closed = true;
    args.state.remove_session(args.client_addr, args.session_id);
    let runtime = args
        .state
        .stream_provider
        .get(&args.state.name)
        .unwrap_or(args.initial_runtime);
    let logger = args.state.access_logger.load();
    finish_stream_session(
        Some(&runtime),
        &logger,
        StreamSessionLog {
            stream: &args.state.name,
            started,
            client_addr: Some(args.client_addr),
            sni: None,
            upstream: &args.upstream_name,
            backend: &args.peer.addr_str,
            connect_time_ms: Some(args.connect_time_ms),
            tx_bytes: args.tx_bytes.load(Ordering::Relaxed),
            rx_bytes,
            result,
            tls_version: None,
            tls_cipher: None,
            tls_client_cert: None,
            proxy_protocol_tlvs: None,
        },
    );
}

struct ImmediateSession<'a> {
    runtime: Option<&'a StreamRuntime>,
    started: Instant,
    client_addr: SocketAddr,
    upstream: &'a str,
    backend: &'a str,
    connect_time_ms: Option<u64>,
    tx_bytes: u64,
    result: &'a str,
}

struct UdpInboundPacket<'a> {
    listener: &'a Arc<UdpSocket>,
    listener_local: Option<SocketAddr>,
    local_dst: Option<SocketAddr>,
    shutdown: &'a ShutdownWatch,
    client_addr: SocketAddr,
    payload: &'a [u8],
}

impl UdpListenerState {
    fn remove_session(&self, client_addr: SocketAddr, session_id: u64) {
        let mut map = self.sessions.lock();
        if map.get(&client_addr).is_some_and(|s| s.id == session_id) {
            map.remove(&client_addr);
        }
    }

    fn record_immediate_session(&self, info: ImmediateSession<'_>) {
        stream_connection_open(&self.name);
        let logger = self.access_logger.load();
        finish_stream_session(
            info.runtime,
            &logger,
            StreamSessionLog {
                stream: &self.name,
                started: info.started,
                client_addr: Some(info.client_addr),
                sni: None,
                upstream: info.upstream,
                backend: info.backend,
                connect_time_ms: info.connect_time_ms,
                tx_bytes: info.tx_bytes,
                rx_bytes: 0,
                result: info.result,
                tls_version: None,
                tls_cipher: None,
                tls_client_cert: None,
                proxy_protocol_tlvs: None,
            },
        );
    }

    async fn forward_existing_session(
        &self,
        session: Arc<UdpSessionHandle>,
        client_addr: SocketAddr,
        payload: &[u8],
    ) -> bool {
        let header_len = session.proxy_header.as_ref().map_or(0, |h| h.len());
        if header_len + payload.len() > max_udp_payload(session.backend_addr) {
            debug!(
                target: LOG_TARGET,
                stream = self.name,
                client_addr = %client_addr,
                len = header_len + payload.len(),
                "udp session payload exceeds backend max payload, dropping datagram"
            );
            return true;
        }
        {
            let mut gate = session.gate.lock();
            if gate.closed {
                return false;
            }
            gate.requests_sent = gate.requests_sent.saturating_add(1);
        }
        if let Err(err) = send_udp_payload(
            &session.upstream_sock,
            session.backend_addr,
            session.proxy_header.as_ref(),
            payload,
        )
        .await
        {
            if is_emsgsize(&err) {
                let mut gate = session.gate.lock();
                gate.requests_sent = gate.requests_sent.saturating_sub(1);
                debug!(
                    target: LOG_TARGET,
                    stream = self.name,
                    client_addr = %client_addr,
                    error = %err,
                    "udp session send rejected oversized datagram, dropping"
                );
                return true;
            }
            debug!(
                target: LOG_TARGET,
                stream = self.name,
                backend = %session.backend_str,
                error = %err,
                "udp session send fail"
            );
            if let Some(up) = self.upstream_provider.get(&session.upstream_name)
            {
                up.record_tcp_connect_result(&session.backend_str, false);
            }
            session.gate.lock().closed = true;
            self.remove_session(client_addr, session.id);
            return true;
        }
        session
            .tx_bytes
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        session
            .last_activity_ms
            .store(monotonic_ms(), Ordering::Release);
        session.activity_notify.notify_one();
        true
    }

    async fn handle_new_session(
        &self,
        pkt: UdpInboundPacket<'_>,
        runtime: Arc<StreamRuntime>,
    ) {
        let client_addr = pkt.client_addr;
        let payload = pkt.payload;
        let listener_local = pkt.listener_local;
        let local_dst = pkt.local_dst;
        let listener = pkt.listener;
        let shutdown = pkt.shutdown;
        let started = Instant::now();
        let max_sessions =
            runtime.max_connections.or(Some(DEFAULT_UDP_MAX_SESSIONS));
        let Some(active_guard) =
            try_acquire_connection(&self.active_sessions, max_sessions)
        else {
            self.record_immediate_session(ImmediateSession {
                runtime: Some(&runtime),
                started,
                client_addr,
                upstream: "",
                backend: "",
                connect_time_ms: None,
                tx_bytes: 0,
                result: "max_connections",
            });
            return;
        };
        let Some(target) = runtime.resolve_upstream(None) else {
            self.record_immediate_session(ImmediateSession {
                runtime: Some(&runtime),
                started,
                client_addr,
                upstream: "",
                backend: "",
                connect_time_ms: None,
                tx_bytes: 0,
                result: "no_route",
            });
            return;
        };
        let target_name = target.to_string();
        let Some(upstream) = self.upstream_provider.get(&target_name) else {
            self.record_immediate_session(ImmediateSession {
                runtime: Some(&runtime),
                started,
                client_addr,
                upstream: &target_name,
                backend: "",
                connect_time_ms: None,
                tx_bytes: 0,
                result: "upstream_not_found",
            });
            return;
        };
        let selected = match select_and_send_initial_udp(
            &upstream,
            &runtime,
            client_addr,
            local_dst.or(listener_local),
            payload,
        )
        .await
        {
            Ok(selected) => selected,
            Err(reason) => {
                self.record_immediate_session(ImmediateSession {
                    runtime: Some(&runtime),
                    started,
                    client_addr,
                    upstream: &target_name,
                    backend: "",
                    connect_time_ms: None,
                    tx_bytes: 0,
                    result: reason,
                });
                return;
            },
        };
        let initial_bytes = payload.len() as u64;
        if runtime.udp_responses == Some(0) {
            self.record_immediate_session(ImmediateSession {
                runtime: Some(&runtime),
                started,
                client_addr,
                upstream: &target_name,
                backend: &selected.peer.addr_str,
                connect_time_ms: Some(selected.connect_time_ms),
                tx_bytes: initial_bytes,
                result: "ok",
            });
            return;
        }
        stream_connection_open(&self.name);
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let tx_bytes = Arc::new(AtomicU64::new(initial_bytes));
        let last_activity_ms = Arc::new(AtomicU64::new(monotonic_ms()));
        let activity_notify = Arc::new(Notify::new());
        let gate = Arc::new(Mutex::new(UdpSessionGate {
            closed: false,
            requests_sent: 1,
        }));
        let reply_source_ip = listener_local
            .is_some_and(|l| l.ip().is_unspecified())
            .then(|| local_dst.map(|d| d.ip()))
            .flatten()
            .filter(|ip| !ip.is_unspecified());
        let draining_bind_addr = local_dst
            .filter(|d| !d.ip().is_unspecified())
            .or(listener_local);
        let handle = Arc::new(UdpSessionHandle {
            id: session_id,
            upstream_sock: selected.upstream_sock.clone(),
            backend_addr: selected.backend_addr,
            backend_str: selected.peer.addr_str.clone(),
            upstream_name: target_name.clone(),
            proxy_header: selected.proxy_header,
            tx_bytes: tx_bytes.clone(),
            last_activity_ms: last_activity_ms.clone(),
            activity_notify: activity_notify.clone(),
            gate: gate.clone(),
        });
        self.sessions.lock().insert(client_addr, handle);
        self.in_flight_tasks.fetch_add(1, Ordering::AcqRel);
        tokio::spawn(run_udp_session_replies(SessionReplyArgs {
            state: self.clone(),
            listener: Arc::downgrade(listener),
            reply_source_ip,
            draining_bind_addr,
            client_addr,
            session_id,
            upstream_sock: selected.upstream_sock,
            upstream_name: target_name,
            peer: selected.peer,
            connect_time_ms: selected.connect_time_ms,
            tx_bytes,
            last_activity_ms,
            activity_notify,
            gate,
            initial_runtime: runtime,
            _active_guard: active_guard,
            _processing: selected._processing,
            shutdown: shutdown.clone(),
        }));
    }

    async fn handle_datagram(
        &self,
        listener: &Arc<UdpSocket>,
        listener_local: Option<SocketAddr>,
        local_dst: Option<SocketAddr>,
        shutdown: &ShutdownWatch,
        client_addr: SocketAddr,
        payload: &[u8],
    ) {
        let Some(runtime) = self.stream_provider.get(&self.name) else {
            warn!(
                target: LOG_TARGET,
                stream = self.name,
                "udp stream runtime config missing"
            );
            return;
        };
        if !runtime.is_ip_allowed(client_addr.ip()) {
            self.record_immediate_session(ImmediateSession {
                runtime: Some(&runtime),
                started: Instant::now(),
                client_addr,
                upstream: "",
                backend: "",
                connect_time_ms: None,
                tx_bytes: 0,
                result: "ip_denied",
            });
            return;
        }
        let existing = self.sessions.lock().get(&client_addr).cloned();
        if let Some(session) = existing
            && self
                .forward_existing_session(session, client_addr, payload)
                .await
        {
            return;
        }
        self.handle_new_session(
            UdpInboundPacket {
                listener,
                listener_local,
                local_dst,
                shutdown,
                client_addr,
                payload,
            },
            runtime,
        )
        .await;
    }
}

async fn drain_in_flight_sessions(
    in_flight_tasks: &AtomicUsize,
    drain_notify: &Notify,
    cap: Duration,
) {
    let deadline = TokioInstant::now() + cap;
    while in_flight_tasks.load(Ordering::Acquire) > 0 {
        let notified = drain_notify.notified();
        if in_flight_tasks.load(Ordering::Acquire) == 0 {
            break;
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            break;
        }
    }
}

async fn drain_queued_listener_datagrams(
    state: &UdpListenerState,
    listener: &Arc<UdpSocket>,
    listener_local: Option<SocketAddr>,
    shutdown: &ShutdownWatch,
    buf: &mut [u8],
) {
    for _ in 0..MAX_SHUTDOWN_RECV_DRAIN {
        let recv_res = listener.try_io(Interest::READABLE, || {
            try_recv_udp_pktinfo(listener, buf, listener_local)
        });
        match recv_res {
            Ok((n, client_addr, local_dst)) => {
                state
                    .handle_datagram(
                        listener,
                        listener_local,
                        local_dst,
                        shutdown,
                        client_addr,
                        &buf[..n],
                    )
                    .await;
            },
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(_) => break,
        }
    }
}

async fn serve_udp_listener_socket(
    state: UdpListenerState,
    listener: Arc<UdpSocket>,
    mut shutdown: ShutdownWatch,
) {
    let listener_local = listener.local_addr().ok();
    let mut buf = vec![0u8; MAX_UDP_DATAGRAM_SIZE].into_boxed_slice();
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            _ = shutdown.changed() => break,
            res = recv_udp_datagram(&listener, &mut buf, listener_local) => {
                match res {
                    Ok((n, client_addr, local_dst)) => {
                        state
                            .handle_datagram(
                                &listener,
                                listener_local,
                                local_dst,
                                &shutdown,
                                client_addr,
                                &buf[..n],
                            )
                            .await;
                    },
                    Err(err) => {
                        debug!(
                            target: LOG_TARGET,
                            stream = state.name,
                            error = %err,
                            "udp listener recv_from error"
                        );
                        tokio::task::yield_now().await;
                    },
                }
            },
        }
    }
    // Drain packets already sitting in the kernel receive queue, then close
    // the listener socket immediately so the old process leaves SO_REUSEPORT
    // before waiting for in-flight upstream replies to drain.
    drain_queued_listener_datagrams(
        &state,
        &listener,
        listener_local,
        &shutdown,
        &mut buf,
    )
    .await;
    drop(listener);
    drain_in_flight_sessions(
        &state.in_flight_tasks,
        &state.drain_notify,
        UDP_SHUTDOWN_DRAIN_CAP + Duration::from_millis(50),
    )
    .await;
}

/// Pingora [`BackgroundService`] running a Layer 4 UDP stream listener.
pub(crate) struct UdpStreamService {
    name: String,
    addrs: Vec<SocketAddr>,
    reuse_port: bool,
    stream_provider: Arc<dyn StreamProvider>,
    upstream_provider: Arc<dyn UpstreamProvider>,
    access_logger: Arc<ArcSwap<ActiveAccessLogger>>,
    active_sessions: Arc<AtomicUsize>,
}

#[async_trait]
impl BackgroundService for UdpStreamService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let ipv6_only = self.addrs.iter().any(|a| a.is_ipv4())
            && self.addrs.iter().any(|a| a.is_ipv6());
        let mut bound = Vec::with_capacity(self.addrs.len());
        for &addr in &self.addrs {
            match bind_udp_socket_with_options(
                addr,
                self.reuse_port,
                addr.is_ipv6() && ipv6_only,
            ) {
                Ok(sock) => bound.push(Arc::new(sock)),
                Err(err) => {
                    error!(
                        target: LOG_TARGET,
                        stream = self.name,
                        addr = %addr,
                        reuse_port = self.reuse_port,
                        error = %err,
                        "udp stream bind failed"
                    );
                },
            }
        }
        if bound.is_empty() {
            let _ = shutdown.changed().await;
            return;
        }
        info!(
            target: LOG_TARGET,
            name = self.name,
            addrs = ?self.addrs,
            reuse_port = self.reuse_port,
            "udp stream server is listening"
        );
        let mut handles = Vec::with_capacity(bound.len());
        for sock in bound {
            let state = UdpListenerState {
                name: self.name.clone(),
                reuse_port: self.reuse_port,
                stream_provider: self.stream_provider.clone(),
                upstream_provider: self.upstream_provider.clone(),
                access_logger: self.access_logger.clone(),
                active_sessions: self.active_sessions.clone(),
                sessions: Arc::new(Mutex::new(AHashMap::new())),
                next_session_id: Arc::new(AtomicU64::new(1)),
                in_flight_tasks: Arc::new(AtomicUsize::new(0)),
                drain_notify: Arc::new(Notify::new()),
            };
            handles.push(tokio::spawn(serve_udp_listener_socket(
                state,
                sock,
                shutdown.clone(),
            )));
        }
        for handle in handles {
            let _ = handle.await;
        }
    }
}

/// Builds a boxed Pingora service for a UDP `[streams.<name>]` entry.
pub(crate) fn build_udp_stream_service(
    name: String,
    conf: StreamConf,
    stream_provider: Arc<dyn StreamProvider>,
    upstream_provider: Arc<dyn UpstreamProvider>,
    access_logger: Arc<ArcSwap<ActiveAccessLogger>>,
) -> Result<Box<dyn ServiceWithDependents>> {
    check_udp_stream(&name, &conf)?;
    let addrs = parse_udp_addrs(&name, &conf.addr)?;
    let reuse_port = conf.effective_reuse_port().unwrap_or(true);
    let threads = conf
        .threads
        .map(|value| if value == 0 { num_cpus::get() } else { value });
    register_stream_access_logger(name.clone(), access_logger.clone());
    let service = UdpStreamService {
        name: name.clone(),
        addrs,
        reuse_port,
        stream_provider,
        upstream_provider,
        access_logger,
        active_sessions: Arc::new(AtomicUsize::new(0)),
    };
    let mut bg =
        background_service(&format!("Pingap UDP Stream {name}"), service);
    if threads.is_some() {
        bg.threads = threads;
    }
    Ok(Box::new(bg) as Box<dyn ServiceWithDependents>)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_config::UpstreamConf;
    use pingap_performance::stream_metrics_snapshot;
    use pretty_assertions::assert_eq;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct StaticStreams(
        parking_lot::RwLock<AHashMap<String, Arc<StreamRuntime>>>,
    );
    impl StaticStreams {
        fn new(name: &str, conf: &StreamConf) -> Arc<Self> {
            let mut map = AHashMap::new();
            map.insert(
                name.to_string(),
                Arc::new(StreamRuntime::try_from_conf(name, conf).unwrap()),
            );
            Arc::new(Self(parking_lot::RwLock::new(map)))
        }
        fn swap(&self, name: &str, conf: &StreamConf) {
            let mut map = AHashMap::new();
            map.insert(
                name.to_string(),
                Arc::new(StreamRuntime::try_from_conf(name, conf).unwrap()),
            );
            *self.0.write() = map;
        }
    }
    impl StreamProvider for StaticStreams {
        fn get(&self, name: &str) -> Option<Arc<StreamRuntime>> {
            self.0.read().get(name).cloned()
        }
    }

    struct StaticUpstreams(AHashMap<String, Arc<Upstream>>);
    impl UpstreamProvider for StaticUpstreams {
        fn get(&self, name: &str) -> Option<Arc<Upstream>> {
            self.0.get(name).cloned()
        }
        fn list(&self) -> Vec<(String, Arc<Upstream>)> {
            self.0.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        }
    }

    fn make_upstream(
        name: &str,
        addrs: &[String],
        send_pp: Option<&str>,
    ) -> Arc<Upstream> {
        Arc::new(
            Upstream::new(
                name,
                &UpstreamConf {
                    addrs: addrs.to_vec(),
                    send_proxy_protocol: send_pp.map(str::to_string),
                    ..Default::default()
                },
                None,
            )
            .unwrap(),
        )
    }

    fn spawn_udp_proxy(
        name: &str,
        stream_provider: Arc<dyn StreamProvider>,
        upstream_provider: Arc<dyn UpstreamProvider>,
        sock: UdpSocket,
    ) -> (
        SocketAddr,
        tokio::sync::watch::Sender<bool>,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let local_addr = sock.local_addr().unwrap();
        let active_sessions = Arc::new(AtomicUsize::new(0));
        let state = UdpListenerState {
            name: name.to_string(),
            reuse_port: true,
            stream_provider,
            upstream_provider,
            access_logger: Arc::new(ArcSwap::from_pointee(
                ActiveAccessLogger::default(),
            )),
            active_sessions: active_sessions.clone(),
            sessions: Arc::new(Mutex::new(AHashMap::new())),
            next_session_id: Arc::new(AtomicU64::new(1)),
            in_flight_tasks: Arc::new(AtomicUsize::new(0)),
            drain_notify: Arc::new(Notify::new()),
        };
        let (tx, shutdown) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn(serve_udp_listener_socket(
            state,
            Arc::new(sock),
            shutdown,
        ));
        (local_addr, tx, active_sessions, handle)
    }

    async fn spawn_tagged_udp_echo(
        tag: &'static [u8],
    ) -> (
        SocketAddr,
        tokio::sync::mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>,
        tokio::task::JoinHandle<()>,
    ) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let handle = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let data = buf[..n].to_vec();
                let _ = tx.send((data.clone(), peer));
                let mut reply = tag.to_vec();
                reply.extend_from_slice(&data);
                let _ = sock.send_to(&reply, peer).await;
            }
        });
        (addr, rx, handle)
    }

    #[tokio::test]
    async fn test_udp_session_reuse_and_multi_datagram_echo() {
        let (backend_addr, mut backend_rx, backend_task) =
            spawn_tagged_udp_echo(b"B1:").await;
        let mut up_map = AHashMap::new();
        up_map.insert(
            "udp_up".to_string(),
            make_upstream("udp_up", &[backend_addr.to_string()], None),
        );
        let conf = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("udp_up".to_string()),
            idle_timeout: Some(Duration::from_millis(300)),
            ..Default::default()
        };
        let stream_name = format!("udp-reuse-{}", std::process::id());
        let streams = StaticStreams::new(&stream_name, &conf);
        let sock =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let (proxy_addr, stop_tx, active, proxy_task) = spawn_udp_proxy(
            &stream_name,
            streams,
            Arc::new(StaticUpstreams(up_map)),
            sock,
        );

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"one", proxy_addr).await.unwrap();
        let mut buf = [0u8; 128];
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(b"B1:one", &buf[..n]);

        client.send_to(b"two", proxy_addr).await.unwrap();
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(b"B1:two", &buf[..n]);

        let (p1, up_peer1) = backend_rx.recv().await.unwrap();
        let (p2, up_peer2) = backend_rx.recv().await.unwrap();
        assert_eq!(b"one", p1.as_slice());
        assert_eq!(b"two", p2.as_slice());
        // Both datagrams shared the same ephemeral UDP session socket.
        assert_eq!(up_peer1, up_peer2);
        assert_eq!(1, active.load(Ordering::Acquire));

        let _ = stop_tx.send(true);
        let _ = proxy_task.await;
        backend_task.abort();
    }

    #[tokio::test]
    async fn test_udp_responses_one_reclaims_immediately() {
        let (backend_addr, mut backend_rx, backend_task) =
            spawn_tagged_udp_echo(b"DNS:").await;
        let mut up_map = AHashMap::new();
        up_map.insert(
            "dns_up".to_string(),
            make_upstream("dns_up", &[backend_addr.to_string()], None),
        );
        let conf = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("dns_up".to_string()),
            udp_responses: Some(1),
            idle_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        };
        let stream_name = format!("udp-dns-{}", std::process::id());
        let sock =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let (proxy_addr, stop_tx, active, proxy_task) = spawn_udp_proxy(
            &stream_name,
            StaticStreams::new(&stream_name, &conf),
            Arc::new(StaticUpstreams(up_map)),
            sock,
        );

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"q1", proxy_addr).await.unwrap();
        let mut buf = [0u8; 128];
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(b"DNS:q1", &buf[..n]);

        // Allow reply task drop guard to finish on the current executor.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(0, active.load(Ordering::Acquire));

        // Second datagram allocates a brand new ephemeral upstream socket.
        client.send_to(b"q2", proxy_addr).await.unwrap();
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(b"DNS:q2", &buf[..n]);

        let (_, up_peer1) = backend_rx.recv().await.unwrap();
        let (_, up_peer2) = backend_rx.recv().await.unwrap();
        assert_ne!(up_peer1.port(), up_peer2.port());

        let snap = stream_metrics_snapshot();
        assert!(
            snap.connections.iter().any(|((s, _, res), count)| {
                s == &stream_name && res == "ok" && *count >= 2
            }),
            "expected >= 2 completed UDP sessions in {:?}",
            snap.connections
        );

        let _ = stop_tx.send(true);
        let _ = proxy_task.await;
        backend_task.abort();
    }

    #[tokio::test]
    async fn test_udp_responses_zero_fire_and_forget() {
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let mut up_map = AHashMap::new();
        up_map.insert(
            "log_up".to_string(),
            make_upstream("log_up", &[backend_addr.to_string()], None),
        );
        let conf = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("log_up".to_string()),
            udp_responses: Some(0),
            ..Default::default()
        };
        let stream_name = format!("udp-ff-{}", std::process::id());
        let sock =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let (proxy_addr, stop_tx, active, proxy_task) = spawn_udp_proxy(
            &stream_name,
            StaticStreams::new(&stream_name, &conf),
            Arc::new(StaticUpstreams(up_map)),
            sock,
        );

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"syslog-msg", proxy_addr).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(
            Duration::from_secs(2),
            backend.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(b"syslog-msg", &buf[..n]);
        assert_eq!(0, active.load(Ordering::Acquire));

        let _ = stop_tx.send(true);
        let _ = proxy_task.await;
    }

    #[tokio::test]
    async fn test_udp_idle_timeout_and_max_connections_and_acl() {
        // Silent backend never replies -> idle_timeout reclaims sessions.
        let silent_backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = silent_backend.local_addr().unwrap();
        let mut up_map = AHashMap::new();
        up_map.insert(
            "silent".to_string(),
            make_upstream("silent", &[backend_addr.to_string()], None),
        );
        let conf = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("silent".to_string()),
            idle_timeout: Some(Duration::from_millis(80)),
            max_connections: Some(1),
            allow_ips: Some(vec!["127.0.0.1".to_string()]),
            deny_ips: Some(vec!["192.0.2.1".to_string()]),
            ..Default::default()
        };
        let stream_name = format!("udp-limit-{}", std::process::id());
        let sock =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let (proxy_addr, stop_tx, active, proxy_task) = spawn_udp_proxy(
            &stream_name,
            StaticStreams::new(&stream_name, &conf),
            Arc::new(StaticUpstreams(up_map)),
            sock,
        );

        let c1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let c2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c1.send_to(b"first", proxy_addr).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = silent_backend.recv_from(&mut buf).await.unwrap();
        assert_eq!(b"first", &buf[..n]);
        assert_eq!(1, active.load(Ordering::Acquire));

        // Second concurrent client hits max_connections = 1 and is dropped.
        c2.send_to(b"blocked", proxy_addr).await.unwrap();
        assert_eq!(
            true,
            tokio::time::timeout(
                Duration::from_millis(40),
                silent_backend.recv_from(&mut buf),
            )
            .await
            .is_err()
        );

        // Wait for idle_timeout to reclaim c1's session.
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(0, active.load(Ordering::Acquire));

        // c2 can now open a session.
        c2.send_to(b"second", proxy_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(
            Duration::from_secs(1),
            silent_backend.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(b"second", &buf[..n]);

        // Also test ACL denial via `StreamConf` with empty allowlist / deny 127.0.0.1.
        let deny_conf = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("silent".to_string()),
            deny_ips: Some(vec!["127.0.0.1".to_string()]),
            ..Default::default()
        };
        let deny_name = format!("udp-deny-{}", std::process::id());
        let deny_sock =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let mut up_map2 = AHashMap::new();
        up_map2.insert(
            "silent".to_string(),
            make_upstream("silent", &[backend_addr.to_string()], None),
        );
        let (deny_proxy_addr, deny_stop, _, deny_task) = spawn_udp_proxy(
            &deny_name,
            StaticStreams::new(&deny_name, &deny_conf),
            Arc::new(StaticUpstreams(up_map2)),
            deny_sock,
        );
        c1.send_to(b"denied", deny_proxy_addr).await.unwrap();
        assert_eq!(
            true,
            tokio::time::timeout(
                Duration::from_millis(40),
                silent_backend.recv_from(&mut buf),
            )
            .await
            .is_err()
        );

        let _ = stop_tx.send(true);
        let _ = deny_stop.send(true);
        let _ = proxy_task.await;
        let _ = deny_task.await;
    }

    #[tokio::test]
    async fn test_udp_outbound_proxy_protocol_v2_and_hot_reload() {
        let (b1_addr, mut b1_rx, b1_task) = spawn_tagged_udp_echo(b"B1:").await;
        let (b2_addr, mut b2_rx, b2_task) = spawn_tagged_udp_echo(b"B2:").await;
        let mut up_map = AHashMap::new();
        up_map.insert(
            "up1".to_string(),
            make_upstream("up1", &[b1_addr.to_string()], None),
        );
        up_map.insert(
            "up2".to_string(),
            make_upstream("up2", &[b2_addr.to_string()], None),
        );
        let conf1 = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("up1".to_string()),
            udp_responses: Some(1),
            send_proxy_protocol: Some("v2".to_string()),
            ..Default::default()
        };
        let stream_name = format!("udp-pp-{}", std::process::id());
        let streams = StaticStreams::new(&stream_name, &conf1);
        let sock =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let (proxy_addr, stop_tx, _, proxy_task) = spawn_udp_proxy(
            &stream_name,
            streams.clone(),
            Arc::new(StaticUpstreams(up_map)),
            sock,
        );

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        client.send_to(b"hello-pp", proxy_addr).await.unwrap();
        let (raw_backend_pkt, _) = b1_rx.recv().await.unwrap();
        // 16-byte v2 fixed header + 12-byte IPv4 addresses/ports = 28 bytes.
        assert_eq!(true, raw_backend_pkt.len() > 28);
        assert_eq!(b"\r\n\r\n\0\r\nQUIT\n", &raw_backend_pkt[..12]);
        // Command = PROXY (0x21), Protocol = UDP4 (0x12), address len = 12.
        assert_eq!(0x21, raw_backend_pkt[12]);
        assert_eq!(0x12, raw_backend_pkt[13]);
        let addr_len =
            u16::from_be_bytes([raw_backend_pkt[14], raw_backend_pkt[15]]);
        assert_eq!(12, addr_len);
        let hdr_len = 16 + usize::from(addr_len);
        let src_ip = IpAddr::V4(Ipv4Addr::new(
            raw_backend_pkt[16],
            raw_backend_pkt[17],
            raw_backend_pkt[18],
            raw_backend_pkt[19],
        ));
        let dst_ip = IpAddr::V4(Ipv4Addr::new(
            raw_backend_pkt[20],
            raw_backend_pkt[21],
            raw_backend_pkt[22],
            raw_backend_pkt[23],
        ));
        let src_port =
            u16::from_be_bytes([raw_backend_pkt[24], raw_backend_pkt[25]]);
        let dst_port =
            u16::from_be_bytes([raw_backend_pkt[26], raw_backend_pkt[27]]);
        assert_eq!(client_addr, SocketAddr::new(src_ip, src_port));
        assert_eq!(proxy_addr, SocketAddr::new(dst_ip, dst_port));
        assert_eq!(b"hello-pp", &raw_backend_pkt[hdr_len..]);

        let mut reply = [0u8; 256];
        let (n, _) = client.recv_from(&mut reply).await.unwrap();
        assert!(reply[..n].ends_with(b"hello-pp"));

        // Hot-reload upstream to up2 and drop send_proxy_protocol.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let conf2 = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("up2".to_string()),
            udp_responses: Some(1),
            send_proxy_protocol: None,
            ..Default::default()
        };
        streams.swap(&stream_name, &conf2);

        client.send_to(b"after-reload", proxy_addr).await.unwrap();
        let (b2_pkt, _) = b2_rx.recv().await.unwrap();
        assert_eq!(b"after-reload", b2_pkt.as_slice());
        let (n, _) = client.recv_from(&mut reply).await.unwrap();
        assert_eq!(b"B2:after-reload", &reply[..n]);

        let _ = stop_tx.send(true);
        let _ = proxy_task.await;
        b1_task.abort();
        b2_task.abort();
    }

    #[tokio::test]
    async fn test_udp_graceful_shutdown_drains_inflight_reply_and_shares_tcp_port()
     {
        // Bind TCP listener on an ephemeral port and verify a UDP listener with
        // SO_REUSEPORT can bind the exact same 127.0.0.1:port simultaneously.
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let shared_addr = tcp_listener.local_addr().unwrap();
        let udp_sock = bind_udp_socket(shared_addr, true).unwrap();

        let tcp_echo = tokio::spawn(async move {
            let (mut s, _) = tcp_listener.accept().await.unwrap();
            let mut b = [0u8; 16];
            let n = s.read(&mut b).await.unwrap();
            s.write_all(&b[..n]).await.unwrap();
        });

        let delayed_backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let delayed_addr = delayed_backend.local_addr().unwrap();
        let (got_req_tx, mut got_req_rx) = tokio::sync::mpsc::channel(1);
        let backend_task = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (n, peer) = delayed_backend.recv_from(&mut buf).await.unwrap();
            let _ = got_req_tx.send(()).await;
            tokio::time::sleep(Duration::from_millis(80)).await;
            delayed_backend.send_to(&buf[..n], peer).await.unwrap();
        });

        let mut up_map = AHashMap::new();
        up_map.insert(
            "slow_udp".to_string(),
            make_upstream("slow_udp", &[delayed_addr.to_string()], None),
        );
        let conf = StreamConf {
            addr: shared_addr.to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("slow_udp".to_string()),
            udp_responses: Some(1),
            idle_timeout: Some(Duration::from_secs(5)),
            ..Default::default()
        };
        let stream_name = format!("udp-drain-{}", std::process::id());
        let (proxy_addr, stop_tx, _, proxy_task) = spawn_udp_proxy(
            &stream_name,
            StaticStreams::new(&stream_name, &conf),
            Arc::new(StaticUpstreams(up_map)),
            udp_sock,
        );

        // Verify TCP on the same port still works independently.
        let mut tcp_client =
            tokio::net::TcpStream::connect(shared_addr).await.unwrap();
        tcp_client.write_all(b"tcp-ok").await.unwrap();
        let mut tcp_buf = [0u8; 16];
        let tn = tcp_client.read(&mut tcp_buf).await.unwrap();
        assert_eq!(b"tcp-ok", &tcp_buf[..tn]);
        tcp_echo.await.unwrap();

        // Send UDP datagram and wait until backend received it, then trigger shutdown.
        let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp_client.send_to(b"drain-me", proxy_addr).await.unwrap();
        got_req_rx.recv().await.unwrap();
        let _ = stop_tx.send(true);

        // In-flight delayed reply still reaches client cleanly during drain.
        let mut ubuf = [0u8; 64];
        let (un, _) = tokio::time::timeout(
            Duration::from_secs(2),
            udp_client.recv_from(&mut ubuf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(b"drain-me", &ubuf[..un]);

        tokio::time::timeout(Duration::from_secs(2), proxy_task)
            .await
            .unwrap()
            .unwrap();
        backend_task.await.unwrap();
    }

    #[test]
    fn test_stream_server_check_and_build_service_udp() {
        use super::super::{StreamContext, StreamServer};
        use pingap_certificate::{
            CertificateProvider, DynamicCertificates, TlsCertificate,
        };
        use pingora::server::configuration::ServerConf as PingoraServerConf;

        struct NoopCerts;
        impl CertificateProvider for NoopCerts {
            fn get(&self, _sni: &str) -> Option<Arc<TlsCertificate>> {
                None
            }
            fn list(&self) -> Arc<DynamicCertificates> {
                Arc::new(AHashMap::new())
            }
            fn store(&self, _data: DynamicCertificates) {}
        }

        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let conf = StreamConf {
            addr: addr.to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("u".to_string()),
            udp_responses: Some(1),
            threads: Some(2),
            ..Default::default()
        };
        let ctx = StreamContext {
            stream_provider: StaticStreams::new("udp_srv", &conf),
            upstream_provider: Arc::new(StaticUpstreams(AHashMap::new())),
            certificate_provider: Arc::new(NoopCerts),
            server_conf: Arc::new(PingoraServerConf::default()),
            logger: None,
        };
        StreamServer::new("udp_srv".to_string(), conf.clone(), ctx.clone())
            .unwrap()
            .check()
            .unwrap();
        let svc = StreamServer::new("udp_srv".to_string(), conf, ctx)
            .unwrap()
            .build_service()
            .unwrap();
        assert_eq!(Some(2), svc.threads());

        let invalid_v1 = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("u".to_string()),
            send_proxy_protocol: Some("v1".to_string()),
            ..Default::default()
        };
        let ctx2 = StreamContext {
            stream_provider: StaticStreams::new("udp_bad", &invalid_v1),
            upstream_provider: Arc::new(StaticUpstreams(AHashMap::new())),
            certificate_provider: Arc::new(NoopCerts),
            server_conf: Arc::new(PingoraServerConf::default()),
            logger: None,
        };
        assert_eq!(
            true,
            StreamServer::new("udp_bad".to_string(), invalid_v1, ctx2)
                .unwrap()
                .check()
                .is_err()
        );
    }

    #[tokio::test]
    async fn test_udp_responses_counts_per_request() {
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let mut buf1 = [0u8; 64];
            let mut buf2 = [0u8; 64];
            let (n1, peer1) = backend.recv_from(&mut buf1).await.unwrap();
            let (n2, peer2) = backend.recv_from(&mut buf2).await.unwrap();
            let mut r1 = b"R:".to_vec();
            r1.extend_from_slice(&buf1[..n1]);
            let mut r2 = b"R:".to_vec();
            r2.extend_from_slice(&buf2[..n2]);
            backend.send_to(&r1, peer1).await.unwrap();
            backend.send_to(&r2, peer2).await.unwrap();
        });

        let mut up_map = AHashMap::new();
        up_map.insert(
            "dns_up".to_string(),
            make_upstream("dns_up", &[backend_addr.to_string()], None),
        );
        let conf = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("dns_up".to_string()),
            udp_responses: Some(1),
            idle_timeout: Some(Duration::from_secs(5)),
            ..Default::default()
        };
        let stream_name = format!("udp-multi-req-{}", std::process::id());
        let sock =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let (proxy_addr, stop_tx, _, proxy_task) = spawn_udp_proxy(
            &stream_name,
            StaticStreams::new(&stream_name, &conf),
            Arc::new(StaticUpstreams(up_map)),
            sock,
        );

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"q1", proxy_addr).await.unwrap();
        client.send_to(b"q2", proxy_addr).await.unwrap();

        let mut replies = Vec::new();
        let mut buf = [0u8; 64];
        for _ in 0..2 {
            let (n, _) = tokio::time::timeout(
                Duration::from_secs(1),
                client.recv_from(&mut buf),
            )
            .await
            .expect("timed out waiting for second UDP reply")
            .unwrap();
            replies.push(buf[..n].to_vec());
        }
        replies.sort();
        assert_eq!(vec![b"R:q1".to_vec(), b"R:q2".to_vec()], replies);

        let _ = stop_tx.send(true);
        let _ = proxy_task.await;
        backend_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_udp_only_backend_survives_default_health_check() {
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let up = make_upstream("udp_only", &[backend_addr.to_string()], None);
        up.run_health_check().await.unwrap();

        let mut up_map = AHashMap::new();
        up_map.insert("udp_only".to_string(), up);
        let conf = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("udp_only".to_string()),
            udp_responses: Some(0),
            ..Default::default()
        };
        let stream_name = format!("udp-hc-{}", std::process::id());
        let sock =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let (proxy_addr, stop_tx, _, proxy_task) = spawn_udp_proxy(
            &stream_name,
            StaticStreams::new(&stream_name, &conf),
            Arc::new(StaticUpstreams(up_map)),
            sock,
        );

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"ping-udp", proxy_addr).await.unwrap();
        let mut buf = [0u8; 64];
        let recv = tokio::time::timeout(
            Duration::from_millis(500),
            backend.recv_from(&mut buf),
        )
        .await;
        let _ = stop_tx.send(true);
        let _ = proxy_task.await;

        let (n, _) = recv
            .expect(
                "UDP-only backend did not receive datagram after health check",
            )
            .unwrap();
        assert_eq!(b"ping-udp", &buf[..n]);
    }

    #[tokio::test]
    async fn test_udp_proxy_v2_dst_is_real_destination() {
        let (backend_addr, mut rx, backend_task) =
            spawn_tagged_udp_echo(b"OK:").await;
        let mut up_map = AHashMap::new();
        up_map.insert(
            "up".to_string(),
            make_upstream("up", &[backend_addr.to_string()], None),
        );
        let conf = StreamConf {
            addr: "0.0.0.0:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("up".to_string()),
            udp_responses: Some(1),
            send_proxy_protocol: Some("v2".to_string()),
            ..Default::default()
        };
        let stream_name = format!("udp-v2-dst-{}", std::process::id());
        let sock = bind_udp_socket("0.0.0.0:0".parse().unwrap(), true).unwrap();
        let (bound_addr, stop_tx, _, proxy_task) = spawn_udp_proxy(
            &stream_name,
            StaticStreams::new(&stream_name, &conf),
            Arc::new(StaticUpstreams(up_map)),
            sock,
        );

        let target =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bound_addr.port());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"hello-wildcard", target).await.unwrap();

        let (raw_backend_pkt, _) = rx.recv().await.unwrap();
        assert_eq!(true, raw_backend_pkt.len() > 28);
        let dst_ip = IpAddr::V4(Ipv4Addr::new(
            raw_backend_pkt[20],
            raw_backend_pkt[21],
            raw_backend_pkt[22],
            raw_backend_pkt[23],
        ));
        let _ = stop_tx.send(true);
        let _ = proxy_task.await;
        backend_task.abort();
        assert_eq!(IpAddr::V4(Ipv4Addr::LOCALHOST), dst_ip);
    }

    #[test]
    fn test_compute_idle_remaining_ms_expired_does_not_underflow() {
        let past = monotonic_ms().saturating_sub(500);
        let remaining =
            compute_idle_remaining_ms(past, Duration::from_millis(80), false);
        assert_eq!(None, remaining);
    }

    #[tokio::test]
    async fn test_udp_shutdown_drops_listener_immediately_while_draining_reply()
    {
        let delayed_backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let delayed_addr = delayed_backend.local_addr().unwrap();
        let (got_req_tx, mut got_req_rx) = tokio::sync::mpsc::channel(1);
        let backend_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, peer) = delayed_backend.recv_from(&mut buf).await.unwrap();
            let _ = got_req_tx.send(()).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            delayed_backend.send_to(&buf[..n], peer).await.unwrap();
        });

        let mut up_map = AHashMap::new();
        up_map.insert(
            "slow_udp".to_string(),
            make_upstream("slow_udp", &[delayed_addr.to_string()], None),
        );
        let conf = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("slow_udp".to_string()),
            udp_responses: Some(1),
            idle_timeout: Some(Duration::from_secs(5)),
            ..Default::default()
        };
        let stream_name = format!("udp-drop-drain-{}", std::process::id());
        let sock =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let listener_arc = Arc::new(sock);
        let listener_weak = Arc::downgrade(&listener_arc);
        let proxy_addr = listener_arc.local_addr().unwrap();
        let active_sessions = Arc::new(AtomicUsize::new(0));
        let state = UdpListenerState {
            name: stream_name.clone(),
            reuse_port: true,
            stream_provider: StaticStreams::new(&stream_name, &conf),
            upstream_provider: Arc::new(StaticUpstreams(up_map)),
            access_logger: Arc::new(ArcSwap::from_pointee(
                ActiveAccessLogger::default(),
            )),
            active_sessions: active_sessions.clone(),
            sessions: Arc::new(Mutex::new(AHashMap::new())),
            next_session_id: Arc::new(AtomicU64::new(1)),
            in_flight_tasks: Arc::new(AtomicUsize::new(0)),
            drain_notify: Arc::new(Notify::new()),
        };
        let (stop_tx, shutdown) = tokio::sync::watch::channel(false);
        let proxy_task = tokio::spawn(serve_udp_listener_socket(
            state,
            listener_arc,
            shutdown,
        ));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"delayed-ok", proxy_addr).await.unwrap();
        got_req_rx.recv().await.unwrap();
        let _ = stop_tx.send(true);

        // Listener Arc must be dropped immediately on shutdown so the old socket
        // leaves SO_REUSEPORT without waiting for the in-flight backend reply.
        let mut dropped_quickly = false;
        for _ in 0..20 {
            if listener_weak.strong_count() == 0 {
                dropped_quickly = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(true, dropped_quickly, "listener socket remained open");

        let mut reply_buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(
            Duration::from_secs(2),
            client.recv_from(&mut reply_buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(b"delayed-ok", &reply_buf[..n]);

        tokio::time::timeout(Duration::from_secs(2), proxy_task)
            .await
            .unwrap()
            .unwrap();
        backend_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_bind_udp_socket_without_reuse_port_rejects_duplicate() {
        let first =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
        let addr = first.local_addr().unwrap();
        let second = bind_udp_socket(addr, false);
        assert_eq!(true, second.is_err());
    }

    #[test]
    fn test_max_udp_payload_handles_ipv4_mapped_ipv6() {
        assert_eq!(
            MAX_UDP_IPV4_PAYLOAD,
            max_udp_payload("127.0.0.1:53".parse().unwrap())
        );
        assert_eq!(
            MAX_UDP_IPV4_PAYLOAD,
            max_udp_payload("[::ffff:127.0.0.1]:53".parse().unwrap())
        );
        assert_eq!(
            MAX_UDP_IPV6_PAYLOAD,
            max_udp_payload("[::1]:53".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn test_oversized_ipv6_reply_to_ipv4_client_is_dropped_without_closing_session()
     {
        let listener = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let upstream_sock =
            Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        upstream_sock.connect(backend_addr).await.unwrap();

        let conf = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("up".to_string()),
            udp_responses: Some(1),
            ..Default::default()
        };
        let stream_name = format!("udp-oversized-{}", std::process::id());
        let runtime = Arc::new(
            StreamRuntime::try_from_conf(&stream_name, &conf).unwrap(),
        );
        let upstream = make_upstream("up", &[backend_addr.to_string()], None);
        let peer = upstream.select_udp_peer(None, &[], false).unwrap();
        let mut up_map = AHashMap::new();
        up_map.insert("up".to_string(), upstream);
        let state = UdpListenerState {
            name: stream_name.clone(),
            reuse_port: true,
            stream_provider: StaticStreams::new(&stream_name, &conf),
            upstream_provider: Arc::new(StaticUpstreams(up_map)),
            access_logger: Arc::new(ArcSwap::from_pointee(
                ActiveAccessLogger::default(),
            )),
            active_sessions: Arc::new(AtomicUsize::new(1)),
            sessions: Arc::new(Mutex::new(AHashMap::new())),
            next_session_id: Arc::new(AtomicU64::new(1)),
            in_flight_tasks: Arc::new(AtomicUsize::new(0)),
            drain_notify: Arc::new(Notify::new()),
        };
        let session_id = 1;
        let last_activity_ms = Arc::new(AtomicU64::new(monotonic_ms()));
        let activity_notify = Arc::new(Notify::new());
        let tx_bytes = Arc::new(AtomicU64::new(4));
        let gate = Arc::new(Mutex::new(UdpSessionGate {
            closed: false,
            requests_sent: 1,
        }));
        let handle = Arc::new(UdpSessionHandle {
            id: session_id,
            upstream_sock: upstream_sock.clone(),
            backend_addr,
            backend_str: Arc::<str>::from(backend_addr.to_string()),
            upstream_name: "up".to_string(),
            proxy_header: None,
            tx_bytes: tx_bytes.clone(),
            last_activity_ms: last_activity_ms.clone(),
            activity_notify: activity_notify.clone(),
            gate: gate.clone(),
        });
        state.sessions.lock().insert(client_addr, handle.clone());

        let (_, shutdown) = tokio::sync::watch::channel(false);
        let args = SessionReplyArgs {
            state: state.clone(),
            listener: Arc::downgrade(&listener),
            reply_source_ip: None,
            draining_bind_addr: None,
            client_addr,
            session_id,
            upstream_sock,
            upstream_name: "up".to_string(),
            peer,
            connect_time_ms: 1,
            tx_bytes,
            last_activity_ms,
            activity_notify,
            gate: gate.clone(),
            initial_runtime: runtime,
            _active_guard: try_acquire_connection(&state.active_sessions, None)
                .unwrap(),
            _processing: UpstreamProcessingGuard::new(),
            shutdown,
        };

        let mut reply_buf = vec![b'x'; MAX_UDP_IPV6_PAYLOAD];
        let mut responses_received = 0u32;
        let mut rx_bytes = 0u64;

        // 65_520 bytes fits IPv6 (<= 65_527) but exceeds IPv4 client max (65_507):
        // must drop the single reply datagram without closing the session.
        let outcome = handle_upstream_datagram(
            &args,
            Ok(65_520),
            &reply_buf,
            ReplyCounters {
                responses_received: &mut responses_received,
                rx_bytes: &mut rx_bytes,
                expected_responses: Some(1),
            },
        )
        .await;
        assert_eq!(true, matches!(outcome, ReplyWaitOutcome::Continue));
        assert_eq!(0, responses_received);
        assert_eq!(0, rx_bytes);
        assert_eq!(false, gate.lock().closed);
        assert_eq!(true, state.sessions.lock().contains_key(&client_addr));

        // Oversized client payload to IPv4 backend on existing session must also
        // drop without incrementing requests_sent or closing the session.
        assert_eq!(
            true,
            state
                .forward_existing_session(
                    handle.clone(),
                    client_addr,
                    &reply_buf[..65_520],
                )
                .await
        );
        assert_eq!(false, gate.lock().closed);
        assert_eq!(1, gate.lock().requests_sent);

        // Subsequent valid client datagram still forwards on the existing session.
        assert_eq!(
            true,
            state
                .forward_existing_session(
                    handle.clone(),
                    client_addr,
                    b"follow-up",
                )
                .await
        );
        assert_eq!(2, gate.lock().requests_sent);
        let mut backend_buf = [0u8; 32];
        let bn = tokio::time::timeout(
            Duration::from_secs(1),
            backend.recv(&mut backend_buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(b"follow-up", &backend_buf[..bn]);

        // Reset requests_sent = 1 for reply limit verification via normal reply.
        gate.lock().requests_sent = 1;
        reply_buf[..12].copy_from_slice(b"normal-reply");
        let outcome = handle_upstream_datagram(
            &args,
            Ok(12),
            &reply_buf,
            ReplyCounters {
                responses_received: &mut responses_received,
                rx_bytes: &mut rx_bytes,
                expected_responses: Some(1),
            },
        )
        .await;
        assert_eq!(true, matches!(outcome, ReplyWaitOutcome::Done("ok")));
        assert_eq!(1, responses_received);
        assert_eq!(12, rx_bytes);
        assert_eq!(true, gate.lock().closed);
        let mut client_buf = [0u8; 32];
        let (cn, _) = tokio::time::timeout(
            Duration::from_secs(1),
            client.recv_from(&mut client_buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(b"normal-reply", &client_buf[..cn]);
    }

    #[tokio::test]
    async fn test_udp_least_conn_and_active_health_check_failover() {
        async fn spawn_controllable_udp_backend(
            tag: &'static [u8],
            healthy: Arc<std::sync::atomic::AtomicBool>,
            hits: Arc<AtomicUsize>,
            hold_open: Arc<std::sync::atomic::AtomicBool>,
        ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = sock.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                loop {
                    let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                        break;
                    };
                    let pkt = &buf[..n];
                    if pkt == b"PING" {
                        if healthy.load(Ordering::Relaxed) {
                            let _ = sock.send_to(b"PONG", peer).await;
                        }
                        continue;
                    }
                    hits.fetch_add(1, Ordering::Relaxed);
                    if !hold_open.load(Ordering::Relaxed) {
                        let mut reply = tag.to_vec();
                        reply.extend_from_slice(pkt);
                        let _ = sock.send_to(&reply, peer).await;
                    }
                }
            });
            (addr, handle)
        }

        let healthy1 = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let healthy2 = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let hits1 = Arc::new(AtomicUsize::new(0));
        let hits2 = Arc::new(AtomicUsize::new(0));
        let hold_silent = Arc::new(std::sync::atomic::AtomicBool::new(true));

        let (b1_addr, t1) = spawn_controllable_udp_backend(
            b"B1:",
            healthy1.clone(),
            hits1.clone(),
            hold_silent.clone(),
        )
        .await;
        let (b2_addr, t2) = spawn_controllable_udp_backend(
            b"B2:",
            healthy2.clone(),
            hits2.clone(),
            hold_silent.clone(),
        )
        .await;

        let up = Arc::new(
            Upstream::new(
                "lc_udp",
                &UpstreamConf {
                    addrs: vec![b1_addr.to_string(), b2_addr.to_string()],
                    algo: Some("least_conn".to_string()),
                    health_check: Some(
                        "udp://lc_udp?send=PING&expect=PONG&read_timeout=50ms&failure=1"
                            .to_string(),
                    ),
                    ..Default::default()
                },
                None,
            )
            .unwrap(),
        );
        up.run_health_check().await.unwrap();

        let dir = tempfile::tempdir().unwrap();
        let stream_name = format!("udp-lc-hc-{}", std::process::id());
        let conf_hold = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("lc_udp".to_string()),
            idle_timeout: Some(Duration::from_millis(250)),
            access_log: Some(format!(
                "{} {{\"stream\":\"{{stream}}\",\"result\":\"{{result}}\"}}",
                dir.path().join("lc.log").display()
            )),
            ..Default::default()
        };
        let streams = StaticStreams::new(&stream_name, &conf_hold);
        let mut up_map = AHashMap::new();
        up_map.insert("lc_udp".to_string(), up.clone());

        let (log_tx, mut log_rx) = tokio::sync::mpsc::channel::<BytesMut>(16);
        let sock =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let local_addr = sock.local_addr().unwrap();
        let active_sessions = Arc::new(AtomicUsize::new(0));
        let state = UdpListenerState {
            name: stream_name.clone(),
            reuse_port: true,
            stream_provider: streams.clone(),
            upstream_provider: Arc::new(StaticUpstreams(up_map)),
            access_logger: Arc::new(ArcSwap::from_pointee(
                ActiveAccessLogger {
                    sink_key: None,
                    to_application: false,
                    sender: Some(log_tx),
                },
            )),
            active_sessions: active_sessions.clone(),
            sessions: Arc::new(Mutex::new(AHashMap::new())),
            next_session_id: Arc::new(AtomicU64::new(1)),
            in_flight_tasks: Arc::new(AtomicUsize::new(0)),
            drain_notify: Arc::new(Notify::new()),
        };
        let (stop_tx, shutdown) = tokio::sync::watch::channel(false);
        let proxy_task = tokio::spawn(serve_udp_listener_socket(
            state,
            Arc::new(sock),
            shutdown,
        ));

        // 1. Hold 1 active session per client on `least_conn` -> spreads across B1 and B2.
        let c1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let c2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c1.send_to(b"m1", local_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        c2.send_to(b"m2", local_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(1, hits1.load(Ordering::Relaxed));
        assert_eq!(1, hits2.load(Ordering::Relaxed));

        // Wait for the 2 silent sessions to expire before failover phase.
        tokio::time::sleep(Duration::from_millis(280)).await;
        for _ in 0..2 {
            let _ = tokio::time::timeout(Duration::from_secs(1), log_rx.recv())
                .await
                .unwrap();
        }

        // 2. Mark backend 1 dead (`udp://` active probe fails) -> traffic fails over to B2.
        hold_silent.store(false, Ordering::Relaxed);
        healthy1.store(false, Ordering::Relaxed);
        up.run_health_check().await.unwrap();

        let conf_reply = StreamConf {
            udp_responses: Some(1),
            ..conf_hold.clone()
        };
        streams.swap(&stream_name, &conf_reply);

        let c3 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 64];
        for i in 0..3 {
            let msg = format!("ok-{i}");
            c3.send_to(msg.as_bytes(), local_addr).await.unwrap();
            let (n, _) = tokio::time::timeout(
                Duration::from_secs(1),
                c3.recv_from(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(format!("B2:{msg}").as_bytes(), &buf[..n]);
            let line = String::from_utf8(
                tokio::time::timeout(Duration::from_secs(1), log_rx.recv())
                    .await
                    .unwrap()
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(line.contains(r#""result":"ok""#), "{line}");
        }
        assert_eq!(1, hits1.load(Ordering::Relaxed));
        assert_eq!(4, hits2.load(Ordering::Relaxed));

        // 3. Mark backend 2 dead too -> `"no_healthy_backend"` logged (and StreamError recorded).
        healthy2.store(false, Ordering::Relaxed);
        up.run_health_check().await.unwrap();
        c3.send_to(b"down", local_addr).await.unwrap();
        let down_log = String::from_utf8(
            tokio::time::timeout(Duration::from_secs(1), log_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            down_log.contains(r#""result":"no_healthy_backend""#),
            "{down_log}"
        );
        assert!(
            pingap_core::recent_events(
                Some(pingap_core::RecentEventKind::StreamError),
                pingap_core::MAX_RECENT_EVENTS,
            )
            .into_iter()
            .any(|ev| ev.server.as_deref() == Some(stream_name.as_str())
                && ev.message.contains("no_healthy_backend"))
        );

        let _ = stop_tx.send(true);
        let _ = proxy_task.await;
        t1.abort();
        t2.abort();
    }

    #[tokio::test]
    async fn test_udp_service_ipv6_start_and_proxy_v2_udp6_0x22() {
        let stream_name = format!("udp6-svc-{}", std::process::id());
        let backend = UdpSocket::bind("[::1]:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let (rx_tx, mut rx_rx) = tokio::sync::mpsc::unbounded_channel();
        let backend_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok((n, peer)) = backend.recv_from(&mut buf).await else {
                    break;
                };
                let _ = rx_tx.send(buf[..n].to_vec());
                let _ = backend.send_to(b"v6-ok", peer).await;
            }
        });

        let mut up_map = AHashMap::new();
        up_map.insert(
            "v6_up".to_string(),
            make_upstream("v6_up", &[backend_addr.to_string()], None),
        );

        // 1. Verify `UdpStreamService::start` binds `[::1]:0` and shuts down cleanly.
        let zero_conf = StreamConf {
            addr: "[::1]:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("v6_up".to_string()),
            ..Default::default()
        };
        let zero_svc = UdpStreamService {
            name: format!("{stream_name}-zero"),
            addrs: vec!["[::1]:0".parse().unwrap()],
            reuse_port: true,
            stream_provider: StaticStreams::new(&stream_name, &zero_conf),
            upstream_provider: Arc::new(StaticUpstreams(up_map.clone())),
            access_logger: Arc::new(ArcSwap::from_pointee(
                ActiveAccessLogger::default(),
            )),
            active_sessions: Arc::new(AtomicUsize::new(0)),
        };
        let (stop_zero, rx_zero) = tokio::sync::watch::channel(false);
        let zero_task = tokio::spawn(async move {
            zero_svc.start(rx_zero).await;
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = stop_zero.send(true);
        tokio::time::timeout(Duration::from_secs(2), zero_task)
            .await
            .unwrap()
            .unwrap();

        // 2. Drive `UdpStreamService::start` on `[::1]:port` with `send_proxy_protocol = "v2"`
        //    and verify PROXY v2 `UDP6` (`0x22`) header bytes.
        let probe = UdpSocket::bind("[::1]:0").await.unwrap();
        let proxy_addr = probe.local_addr().unwrap();
        drop(probe);

        let v6_conf = StreamConf {
            addr: proxy_addr.to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("v6_up".to_string()),
            send_proxy_protocol: Some("v2".to_string()),
            udp_responses: Some(1),
            ..Default::default()
        };
        let svc = UdpStreamService {
            name: stream_name.clone(),
            addrs: vec![proxy_addr],
            reuse_port: true,
            stream_provider: StaticStreams::new(&stream_name, &v6_conf),
            upstream_provider: Arc::new(StaticUpstreams(up_map)),
            access_logger: Arc::new(ArcSwap::from_pointee(
                ActiveAccessLogger::default(),
            )),
            active_sessions: Arc::new(AtomicUsize::new(0)),
        };
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let svc_task = tokio::spawn(async move {
            svc.start(stop_rx).await;
        });

        let client = UdpSocket::bind("[::1]:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let mut reply_buf = [0u8; 64];
        let mut received_pkt = None;
        for _ in 0..40 {
            let _ = client.send_to(b"hello-v6", proxy_addr).await;
            if let Ok(Ok((n, _))) = tokio::time::timeout(
                Duration::from_millis(50),
                client.recv_from(&mut reply_buf),
            )
            .await
            {
                assert_eq!(b"v6-ok", &reply_buf[..n]);
                received_pkt = rx_rx.recv().await;
                break;
            }
        }
        let pkt = received_pkt
            .expect("backend did not receive IPv6 PROXY v2 datagram");
        assert_eq!(52 + b"hello-v6".len(), pkt.len());
        assert_eq!(b"\r\n\r\n\0\r\nQUIT\n", &pkt[..12]);
        assert_eq!(0x21, pkt[12]); // PROXY v2 command
        assert_eq!(0x22, pkt[13]); // V2_UDP6 (AF_INET6 | DGRAM)
        assert_eq!([0x00, 0x24], pkt[14..16]); // 36 bytes of IPv6 addrs+ports
        assert_eq!(std::net::Ipv6Addr::LOCALHOST.octets(), pkt[16..32]);
        assert_eq!(std::net::Ipv6Addr::LOCALHOST.octets(), pkt[32..48]);
        assert_eq!(client_addr.port().to_be_bytes(), pkt[48..50]);
        assert_eq!(proxy_addr.port().to_be_bytes(), pkt[50..52]);
        assert_eq!(b"hello-v6", &pkt[52..]);

        let _ = stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), svc_task).await;
        backend_task.abort();
    }

    #[tokio::test]
    async fn test_udp_wildcard_0000_post_shutdown_send_draining_udp_reply() {
        // 1. Direct `send_draining_udp_reply` on `0.0.0.0:0` and `[::]:0` + `None` error.
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();

        let err = send_draining_udp_reply(b"none", client_addr, None, true)
            .await
            .unwrap_err();
        assert_eq!(std::io::ErrorKind::NotConnected, err.kind());

        let sent = send_draining_udp_reply(
            b"drain-v4-zero",
            client_addr,
            Some("0.0.0.0:0".parse().unwrap()),
            true,
        )
        .await
        .unwrap();
        assert_eq!(b"drain-v4-zero".len(), sent);
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(
            Duration::from_secs(1),
            client.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(b"drain-v4-zero", &buf[..n]);

        // 2. End-to-end wildcard `0.0.0.0:0` listener shutdown drain delivers in-flight reply
        //    after the listener socket is dropped.
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let backend_task = tokio::spawn(async move {
            let mut b = [0u8; 128];
            let (_, peer) = backend.recv_from(&mut b).await.unwrap();
            let _ = seen_tx.send(());
            let _ = release_rx.await;
            let _ = backend.send_to(b"late-reply", peer).await;
        });

        let mut up_map = AHashMap::new();
        up_map.insert(
            "drain_up".to_string(),
            make_upstream("drain_up", &[backend_addr.to_string()], None),
        );
        let stream_name = format!("udp-drain-0000-{}", std::process::id());
        let conf = StreamConf {
            addr: "0.0.0.0:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("drain_up".to_string()),
            udp_responses: Some(1),
            idle_timeout: Some(Duration::from_secs(5)),
            ..Default::default()
        };
        let sock = bind_udp_socket("0.0.0.0:0".parse().unwrap(), true).unwrap();
        let bound_port = sock.local_addr().unwrap().port();
        let (_, stop_tx, active, proxy_task) = spawn_udp_proxy(
            &stream_name,
            StaticStreams::new(&stream_name, &conf),
            Arc::new(StaticUpstreams(up_map)),
            sock,
        );

        let send_dst: SocketAddr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bound_port);
        client.send_to(b"req", send_dst).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), seen_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(1, active.load(Ordering::Acquire));

        // Shut down listener (closes `sock` before replying) then release backend reply.
        let _ = stop_tx.send(true);
        tokio::time::sleep(Duration::from_millis(40)).await;
        let _ = release_tx.send(());

        let (n, _) = tokio::time::timeout(
            Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(b"late-reply", &buf[..n]);
        tokio::time::timeout(Duration::from_secs(2), proxy_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(0, active.load(Ordering::Acquire));
        backend_task.abort();
    }

    #[tokio::test]
    async fn test_udp_json_access_logger_formats_all_outcomes() {
        let dir = tempfile::tempdir().unwrap();
        let stream_name = format!("udp-json-log-{}", std::process::id());

        let echo_be = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_be.local_addr().unwrap();
        let silent = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let silent_srv = silent.clone();
        let be_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            while let Ok((n, peer)) = echo_be.recv_from(&mut buf).await {
                if !silent_srv.load(Ordering::Relaxed) {
                    let _ = echo_be.send_to(&buf[..n], peer).await;
                }
            }
        });

        let mut up_map = AHashMap::new();
        up_map.insert(
            "json_up".to_string(),
            make_upstream("json_up", &[echo_addr.to_string()], None),
        );
        let log_path = dir.path().join("udp_json.log");
        let base_conf = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("json_up".to_string()),
            udp_responses: Some(1),
            idle_timeout: Some(Duration::from_millis(80)),
            access_log: Some(format!("{} json", log_path.display())),
            ..Default::default()
        };
        let streams = StaticStreams::new(&stream_name, &base_conf);
        let (log_tx, mut log_rx) = tokio::sync::mpsc::channel::<BytesMut>(16);
        let sock =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let proxy_addr = sock.local_addr().unwrap();
        let state = UdpListenerState {
            name: stream_name.clone(),
            reuse_port: true,
            stream_provider: streams.clone(),
            upstream_provider: Arc::new(StaticUpstreams(up_map)),
            access_logger: Arc::new(ArcSwap::from_pointee(
                ActiveAccessLogger {
                    sink_key: None,
                    to_application: false,
                    sender: Some(log_tx),
                },
            )),
            active_sessions: Arc::new(AtomicUsize::new(0)),
            sessions: Arc::new(Mutex::new(AHashMap::new())),
            next_session_id: Arc::new(AtomicU64::new(1)),
            in_flight_tasks: Arc::new(AtomicUsize::new(0)),
            drain_notify: Arc::new(Notify::new()),
        };
        let (stop_tx, shutdown) = tokio::sync::watch::channel(false);
        let proxy_task = tokio::spawn(serve_udp_listener_socket(
            state,
            Arc::new(sock),
            shutdown,
        ));

        async fn next_json_log(
            log_rx: &mut tokio::sync::mpsc::Receiver<BytesMut>,
            stream_name: &str,
        ) -> String {
            let raw =
                tokio::time::timeout(Duration::from_secs(2), log_rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
            let s = String::from_utf8(raw.to_vec()).unwrap();
            assert!(s.starts_with('{') && s.ends_with('}'), "{s}");
            assert!(s.contains(&format!(r#""stream":"{stream_name}""#)), "{s}");
            s
        }

        // 1. `"ok"`
        let c1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c1.send_to(b"ping", proxy_addr).await.unwrap();
        let mut rbuf = [0u8; 64];
        let _ = c1.recv_from(&mut rbuf).await.unwrap();
        let log_ok = next_json_log(&mut log_rx, &stream_name).await;
        assert!(log_ok.contains(r#""result":"ok""#), "{log_ok}");

        // 2. `"idle_timeout"` + `"max_connections"`
        silent.store(true, Ordering::Relaxed);
        streams.swap(
            &stream_name,
            &StreamConf {
                udp_responses: None,
                max_connections: Some(1),
                idle_timeout: Some(Duration::from_millis(160)),
                ..base_conf.clone()
            },
        );
        c1.send_to(b"hold", proxy_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let c2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c2.send_to(b"over", proxy_addr).await.unwrap();

        let log_max = next_json_log(&mut log_rx, &stream_name).await;
        assert!(
            log_max.contains(r#""result":"max_connections""#),
            "{log_max}"
        );
        let log_idle = next_json_log(&mut log_rx, &stream_name).await;
        assert!(
            log_idle.contains(r#""result":"idle_timeout""#),
            "{log_idle}"
        );

        // 3. `"ip_denied"`
        streams.swap(
            &stream_name,
            &StreamConf {
                deny_ips: Some(vec!["127.0.0.1".to_string()]),
                ..base_conf
            },
        );
        c1.send_to(b"blocked", proxy_addr).await.unwrap();
        let log_denied = next_json_log(&mut log_rx, &stream_name).await;
        assert!(
            log_denied.contains(r#""result":"ip_denied""#),
            "{log_denied}"
        );

        let _ = stop_tx.send(true);
        let _ = proxy_task.await;
        be_task.abort();
    }

    #[tokio::test]
    async fn test_udp_stream_access_log_sink_hot_reload() {
        let _access_log_lock =
            crate::access_log::ACCESS_LOG_TEST_LOCK.lock().await;

        use crate::stream::{
            StreamContext, StreamServer, prepare_stream_access_logger_reload,
            remove_stream_access_logger_for_test,
        };
        use pingap_certificate::{
            CertificateProvider, DynamicCertificates, TlsCertificate,
        };
        use pingora::server::configuration::ServerConf as PingoraServerConf;

        struct EmptyCerts;
        impl CertificateProvider for EmptyCerts {
            fn get(&self, _sni: &str) -> Option<Arc<TlsCertificate>> {
                None
            }
            fn list(&self) -> Arc<DynamicCertificates> {
                Arc::new(AHashMap::new())
            }
            fn store(&self, _data: DynamicCertificates) {}
        }
        struct Cleanup(String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                remove_stream_access_logger_for_test(&self.0);
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let file_a = dir.path().join("udp_a.log");
        let file_b = dir.path().join("udp_b.log");

        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let be_addr = backend.local_addr().unwrap();
        let be_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            loop {
                let Ok((n, peer)) = backend.recv_from(&mut buf).await else {
                    break;
                };
                let _ = backend.send_to(&buf[..n], peer).await;
            }
        });

        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = probe.local_addr().unwrap();
        drop(probe);

        let stream_name = format!("udp-log-reload-{}", std::process::id());
        let _cleanup = Cleanup(stream_name.clone());
        let mut up_map = AHashMap::new();
        up_map.insert(
            "udp_up".to_string(),
            make_upstream("udp_up", &[be_addr.to_string()], None),
        );
        let base_conf = StreamConf {
            addr: proxy_addr.to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("udp_up".to_string()),
            udp_responses: Some(1),
            ..Default::default()
        };
        let streams = StaticStreams::new(&stream_name, &base_conf);
        let server = StreamServer::new(
            stream_name.clone(),
            base_conf.clone(),
            StreamContext {
                stream_provider: streams.clone(),
                upstream_provider: Arc::new(StaticUpstreams(up_map)),
                certificate_provider: Arc::new(EmptyCerts),
                server_conf: Arc::new(PingoraServerConf::default()),
                logger: None,
            },
        )
        .unwrap();
        let mut service = server.build_service().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let svc_task = tokio::spawn(async move {
            let (tx, _rx) = tokio::sync::watch::channel(false);
            let notifier = pingora::services::ServiceReadyNotifier::new(tx);
            #[cfg(unix)]
            service.start_service(None, stop_rx, 1, notifier).await;
            #[cfg(not(unix))]
            service.start_service(stop_rx, 1, notifier).await;
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let exchange_once = || async {
            let mut rbuf = [0u8; 64];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                let _ = client.send_to(b"q", proxy_addr).await;
                if let Ok(Ok(_)) = tokio::time::timeout(
                    Duration::from_millis(80),
                    client.recv_from(&mut rbuf),
                )
                .await
                {
                    break;
                }
                assert!(tokio::time::Instant::now() < deadline);
            }
        };

        let reload_conf = |access_log: Option<String>| {
            let next = StreamConf {
                access_log,
                ..base_conf.clone()
            };
            let prepared = prepare_stream_access_logger_reload(
                &stream_name,
                next.access_log.as_ref(),
            )
            .unwrap()
            .unwrap();
            streams.swap(&stream_name, &next);
            prepared.apply();
        };

        // Wait for UDP listener startup, then switch file_a -> "tiny" -> file_b -> None.
        exchange_once().await;

        reload_conf(Some(format!(
            "{}?rolling=never {{stream}} {{result}}",
            file_a.display()
        )));
        exchange_once().await;

        reload_conf(Some("tiny".to_string()));
        exchange_once().await;

        reload_conf(Some(format!(
            "{}?rolling=never {{stream}} {{result}}",
            file_b.display()
        )));
        exchange_once().await;

        reload_conf(None);
        exchange_once().await;

        let read_dir_file = |prefix: &str| -> String {
            let mut out = String::new();
            for entry in std::fs::read_dir(dir.path()).unwrap() {
                let entry = entry.unwrap();
                if entry.file_name().to_string_lossy().starts_with(prefix) {
                    out.push_str(
                        &std::fs::read_to_string(entry.path()).unwrap(),
                    );
                }
            }
            out
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let a = read_dir_file("udp_a.log");
            let b = read_dir_file("udp_b.log");
            if a.contains(&stream_name) && b.contains(&stream_name) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for UDP stream logs: a={a:?}, b={b:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let _ = stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), svc_task).await;
        be_task.abort();
    }
}
