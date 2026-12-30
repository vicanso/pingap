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

use super::l4_dial::{L4SessionLease, UdpDialRequest, dial_udp_session};
use super::stream::{
    ActiveConnectionGuard, StreamProvider, StreamRuntime, StreamSessionLog,
    finish_stream_session, try_acquire_connection,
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
    ProxyProtocolHeader, ProxyProtocolVersion, unix_socket_path,
};
use pingap_performance::stream_connection_open;
#[cfg(test)]
use pingap_upstream::Upstream;
use pingap_upstream::UpstreamProvider;
use pingora::server::ShutdownWatch;
use pingora::services::ServiceWithDependents;
use pingora::services::background::{BackgroundService, background_service};
use socket2::{Domain, Protocol, Socket, Type};
use std::cell::RefCell;
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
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
const MAX_SYNC_REPLY_BATCH: usize = 64;
/// Connected upstream UDP sockets must wait on and clear both `READABLE` and
/// `ERROR`: on Linux `epoll`, ICMP Port/Host Unreachable (`ECONNREFUSED`,
/// `EHOSTUNREACH`) raises `EPOLLERR` (`Ready::ERROR`) without `EPOLLIN`, so
/// `UdpSocket::readable()` and `UdpSocket::try_recv()` (`Interest::READABLE`
/// only) never wake or drain `SO_ERROR`.
const UPSTREAM_RECV_INTEREST: Interest =
    Interest::READABLE.add(Interest::ERROR);

fn try_recv_connected_udp(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<usize> {
    match sock.try_recv(buf) {
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
            #[cfg(unix)]
            {
                use nix::sys::socket::{MsgFlags, recv};
                use std::os::fd::AsRawFd;
                // Tokio's `ScheduledIo::ready_event` (`try_io`) maps combined
                // `Interest` flags to `Ready::EMPTY`, so probe single-bit
                // `Interest::ERROR` separately for Linux `EPOLLERR` when
                // `Interest::READABLE` is unset.
                sock.try_io(Interest::ERROR, || {
                    recv(sock.as_raw_fd(), buf, MsgFlags::empty())
                        .map_err(std::io::Error::from)
                })
            }
            #[cfg(not(unix))]
            {
                Err(err)
            }
        },
        res => res,
    }
}
const UDP_SESSION_SHARDS: usize = 16;
const RECENT_FAILED_TTL_MS: u64 = 5_000;
const MAX_RECENT_FAILED_PER_SHARD: usize = 256;
const GATE_CLOSED_BIT: u64 = 1u64 << 63;
const GATE_CLEAN_CLOSE_BIT: u64 = 1u64 << 62;
const GATE_COUNT_MASK: u64 = !(GATE_CLOSED_BIT | GATE_CLEAN_CLOSE_BIT);

thread_local! {
    static UDP_SCRATCH_BUF: RefCell<Option<Box<[u8; MAX_UDP_DATAGRAM_SIZE]>>> =
        const { RefCell::new(None) };
}

struct UdpScratchGuard {
    buf: Option<Box<[u8; MAX_UDP_DATAGRAM_SIZE]>>,
    // Prevent holding the worker thread-local buffer across an `.await`.
    _not_send: PhantomData<*const ()>,
}

impl UdpScratchGuard {
    fn acquire() -> Self {
        let buf = UDP_SCRATCH_BUF
            .with(|slot| slot.borrow_mut().take())
            .unwrap_or_else(|| {
                vec![0u8; MAX_UDP_DATAGRAM_SIZE]
                    .into_boxed_slice()
                    .try_into()
                    .expect(
                        "scratch buffer has exact MAX_UDP_DATAGRAM_SIZE length",
                    )
            });
        Self {
            buf: Some(buf),
            _not_send: PhantomData,
        }
    }

    fn buf_mut(&mut self) -> &mut [u8] {
        self.buf
            .as_mut()
            .expect("scratch buffer present until drop")
            .as_mut_slice()
    }
}

impl Drop for UdpScratchGuard {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take() {
            UDP_SCRATCH_BUF.with(|slot| {
                let mut cell = slot.borrow_mut();
                if cell.is_none() {
                    *cell = Some(buf);
                }
            });
        }
    }
}

fn monotonic_ms() -> u64 {
    const BASE_MS: u64 = 1_000_000;
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let start = START.get_or_init(Instant::now);
    let elapsed =
        u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    BASE_MS.saturating_add(elapsed)
}

pub(super) fn max_udp_payload(addr: SocketAddr) -> usize {
    if addr.ip().to_canonical().is_ipv4() {
        MAX_UDP_IPV4_PAYLOAD
    } else {
        MAX_UDP_IPV6_PAYLOAD
    }
}

pub(super) fn is_emsgsize(err: &std::io::Error) -> bool {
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn pktinfo_source_ip(
    client_addr: SocketAddr,
    source_ip: Option<IpAddr>,
) -> Option<IpAddr> {
    let ip = source_ip.filter(|ip| !ip.is_unspecified())?;
    match (ip, client_addr) {
        (IpAddr::V4(_), SocketAddr::V4(_))
        | (IpAddr::V6(_), SocketAddr::V6(_)) => Some(ip),
        _ => None,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn raw_send_udp_with_pktinfo(
    socket: &UdpSocket,
    payload: &[u8],
    client_addr: SocketAddr,
    ip: IpAddr,
) -> std::io::Result<usize> {
    use nix::sys::socket::{
        ControlMessage, MsgFlags, SockaddrStorage, sendmsg,
    };
    use std::io::IoSlice;
    use std::os::fd::AsRawFd;

    let dest = SockaddrStorage::from(client_addr);
    let iov = [IoSlice::new(payload)];
    match ip {
        IpAddr::V4(v4) => {
            let pkt = libc::in_pktinfo {
                ipi_ifindex: 0,
                ipi_spec_dst: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.octets()),
                },
                ipi_addr: libc::in_addr { s_addr: 0 },
            };
            sendmsg(
                socket.as_raw_fd(),
                &iov,
                &[ControlMessage::Ipv4PacketInfo(&pkt)],
                MsgFlags::empty(),
                Some(&dest),
            )
            .map_err(std::io::Error::from)
        },
        IpAddr::V6(v6) => {
            let pkt = libc::in6_pktinfo {
                ipi6_addr: libc::in6_addr {
                    s6_addr: v6.octets(),
                },
                ipi6_ifindex: 0,
            };
            sendmsg(
                socket.as_raw_fd(),
                &iov,
                &[ControlMessage::Ipv6PacketInfo(&pkt)],
                MsgFlags::empty(),
                Some(&dest),
            )
            .map_err(std::io::Error::from)
        },
    }
}

fn try_send_udp_with_source(
    socket: &UdpSocket,
    payload: &[u8],
    client_addr: SocketAddr,
    source_ip: Option<IpAddr>,
) -> std::io::Result<usize> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(ip) = pktinfo_source_ip(client_addr, source_ip) {
        return socket.try_io(Interest::WRITABLE, || {
            raw_send_udp_with_pktinfo(socket, payload, client_addr, ip)
        });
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
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(ip) = pktinfo_source_ip(client_addr, source_ip) {
        return socket
            .async_io(Interest::WRITABLE, || {
                raw_send_udp_with_pktinfo(socket, payload, client_addr, ip)
            })
            .await;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = source_ip;
    socket.send_to(payload, client_addr).await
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

pub(super) async fn bind_ephemeral_udp_socket(
    backend: SocketAddr,
) -> std::io::Result<UdpSocket> {
    let bind_addr = if backend.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    UdpSocket::bind(bind_addr).await
}

struct UdpSessionGate(AtomicU64);

impl UdpSessionGate {
    fn new(initial_requests: u64) -> Self {
        Self(AtomicU64::new(initial_requests & GATE_COUNT_MASK))
    }

    fn try_increment(&self) -> bool {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if (cur & GATE_CLOSED_BIT) != 0 {
                    return None;
                }
                let count = cur & GATE_COUNT_MASK;
                if count == GATE_COUNT_MASK {
                    return None;
                }
                Some(count + 1)
            })
            .is_ok()
    }

    fn decrement(&self) {
        let _ = self
            .0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                let count = cur & GATE_COUNT_MASK;
                if count == 0 {
                    return None;
                }
                let flags = cur & (GATE_CLOSED_BIT | GATE_CLEAN_CLOSE_BIT);
                Some(flags | (count - 1))
            });
    }

    fn close(&self) {
        self.0.fetch_or(GATE_CLOSED_BIT, Ordering::AcqRel);
    }

    fn close_clean(&self) {
        let _ = self
            .0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                ((cur & GATE_CLOSED_BIT) == 0)
                    .then_some(cur | GATE_CLOSED_BIT | GATE_CLEAN_CLOSE_BIT)
            });
    }

    fn try_close_on_responses(
        &self,
        responses_received: u32,
        expected_responses: u32,
    ) -> bool {
        let expected = u64::from(expected_responses);
        let received = u64::from(responses_received);
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if (cur & GATE_CLOSED_BIT) != 0 {
                    return None;
                }
                let reqs = cur & GATE_COUNT_MASK;
                let limit = expected.saturating_mul(reqs);
                if received >= limit {
                    Some(cur | GATE_CLOSED_BIT | GATE_CLEAN_CLOSE_BIT)
                } else {
                    None
                }
            })
            .is_ok()
    }

    fn is_clean_closed(&self) -> bool {
        (self.0.load(Ordering::Acquire) & GATE_CLEAN_CLOSE_BIT) != 0
    }

    #[cfg(test)]
    fn is_closed(&self) -> bool {
        (self.0.load(Ordering::Acquire) & GATE_CLOSED_BIT) != 0
    }

    #[cfg(test)]
    fn requests_sent(&self) -> u64 {
        self.0.load(Ordering::Acquire) & GATE_COUNT_MASK
    }
}

struct UdpSessionHandle {
    id: u64,
    upstream_sock: Arc<UdpSocket>,
    backend_addr: SocketAddr,
    backend_str: Arc<str>,
    upstream_name: String,
    proxy_header: Option<ProxyProtocolHeader>,
    tx_bytes: AtomicU64,
    last_activity_ms: AtomicU64,
    gate: UdpSessionGate,
    aborted_upstream_error: AtomicBool,
    abort_notify: Notify,
    active_guard: Mutex<Option<ActiveConnectionGuard>>,
}

struct RecentFailedBackend {
    upstream_name: String,
    backend_str: Arc<str>,
    failed_at_ms: u64,
}

struct UdpShardState {
    sessions: AHashMap<SocketAddr, Arc<UdpSessionHandle>>,
    recent_failed: AHashMap<SocketAddr, RecentFailedBackend>,
}

#[repr(align(128))]
struct UdpSessionShard(Mutex<UdpShardState>);

struct UdpSessionMap {
    shards: [UdpSessionShard; UDP_SESSION_SHARDS],
    count: AtomicUsize,
    hash_builder: ahash::RandomState,
}

impl UdpSessionMap {
    fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| {
                UdpSessionShard(Mutex::new(UdpShardState {
                    sessions: AHashMap::new(),
                    recent_failed: AHashMap::new(),
                }))
            }),
            count: AtomicUsize::new(0),
            hash_builder: ahash::RandomState::new(),
        }
    }

    fn shard_index(&self, client_addr: SocketAddr) -> usize {
        (self.hash_builder.hash_one(client_addr) as usize)
            & (UDP_SESSION_SHARDS - 1)
    }

    fn get(&self, client_addr: SocketAddr) -> Option<Arc<UdpSessionHandle>> {
        let idx = self.shard_index(client_addr);
        self.shards[idx]
            .0
            .lock()
            .sessions
            .get(&client_addr)
            .cloned()
    }

    fn try_reserve(&self, max_sessions: Option<usize>) -> bool {
        match max_sessions {
            None => {
                self.count.fetch_add(1, Ordering::AcqRel);
                true
            },
            Some(limit) => self
                .count
                .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    (cur < limit).then_some(cur + 1)
                })
                .is_ok(),
        }
    }

    fn try_insert(
        &self,
        client_addr: SocketAddr,
        handle: Arc<UdpSessionHandle>,
        max_sessions: Option<usize>,
    ) -> bool {
        let idx = self.shard_index(client_addr);
        let mut shard = self.shards[idx].0.lock();
        shard.recent_failed.remove(&client_addr);
        if shard.sessions.contains_key(&client_addr) {
            shard.sessions.insert(client_addr, handle);
            return true;
        }
        if !self.try_reserve(max_sessions) {
            return false;
        }
        shard.sessions.insert(client_addr, handle);
        true
    }

    fn remove(&self, client_addr: SocketAddr, session_id: u64) -> bool {
        self.remove_and_record_failed(client_addr, session_id, None)
    }

    fn remove_and_record_failed(
        &self,
        client_addr: SocketAddr,
        session_id: u64,
        failed: Option<(String, Arc<str>)>,
    ) -> bool {
        let idx = self.shard_index(client_addr);
        let mut shard = self.shards[idx].0.lock();
        if !shard
            .sessions
            .get(&client_addr)
            .is_some_and(|s| s.id == session_id)
        {
            return false;
        }
        shard.sessions.remove(&client_addr);
        self.count.fetch_sub(1, Ordering::AcqRel);
        if let Some((upstream_name, backend_str)) = failed {
            let now = monotonic_ms();
            if shard.recent_failed.len() >= MAX_RECENT_FAILED_PER_SHARD {
                shard.recent_failed.retain(|_, entry| {
                    now.saturating_sub(entry.failed_at_ms)
                        <= RECENT_FAILED_TTL_MS
                });
                if shard.recent_failed.len() >= MAX_RECENT_FAILED_PER_SHARD
                    && let Some(&evict_key) = shard.recent_failed.keys().next()
                {
                    shard.recent_failed.remove(&evict_key);
                }
            }
            shard.recent_failed.insert(
                client_addr,
                RecentFailedBackend {
                    upstream_name,
                    backend_str,
                    failed_at_ms: now,
                },
            );
        }
        true
    }

    fn take_recent_failed(
        &self,
        client_addr: SocketAddr,
    ) -> Option<(String, Arc<str>)> {
        let idx = self.shard_index(client_addr);
        let entry = self.shards[idx]
            .0
            .lock()
            .recent_failed
            .remove(&client_addr)?;
        if monotonic_ms().saturating_sub(entry.failed_at_ms)
            > RECENT_FAILED_TTL_MS
        {
            return None;
        }
        Some((entry.upstream_name, entry.backend_str))
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    #[cfg(test)]
    fn contains_key(&self, client_addr: SocketAddr) -> bool {
        let idx = self.shard_index(client_addr);
        self.shards[idx]
            .0
            .lock()
            .sessions
            .contains_key(&client_addr)
    }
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
    sessions: Arc<UdpSessionMap>,
    next_session_id: Arc<AtomicU64>,
    in_flight_tasks: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
}

#[cfg(unix)]
fn try_send_udp_vectored(
    sock: &UdpSocket,
    header: &[u8],
    payload: &[u8],
) -> std::io::Result<usize> {
    use nix::sys::socket::{MsgFlags, SockaddrStorage, sendmsg};
    use std::io::IoSlice;
    use std::os::fd::AsRawFd;

    let iov = [IoSlice::new(header), IoSlice::new(payload)];
    sendmsg::<SockaddrStorage>(
        sock.as_raw_fd(),
        &iov,
        &[],
        MsgFlags::empty(),
        None,
    )
    .map_err(std::io::Error::from)
}

pub(super) async fn send_udp_payload(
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
    let Some(header) = proxy_header else {
        let _ = sock.send(payload).await?;
        return Ok(());
    };
    #[cfg(unix)]
    {
        match sock.try_io(Interest::WRITABLE, || {
            try_send_udp_vectored(sock, header.as_slice(), payload)
        }) {
            Ok(_) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                let _ = sock
                    .async_io(Interest::WRITABLE, || {
                        try_send_udp_vectored(sock, header.as_slice(), payload)
                    })
                    .await?;
                Ok(())
            },
            Err(err) => Err(err),
        }
    }
    #[cfg(not(unix))]
    {
        let mut packet = Vec::with_capacity(header_len + payload.len());
        packet.extend_from_slice(header.as_slice());
        packet.extend_from_slice(payload);
        let _ = sock.send(&packet).await?;
        Ok(())
    }
}

struct SessionReplyArgs {
    state: UdpListenerState,
    listener: Weak<UdpSocket>,
    reply_source_ip: Option<IpAddr>,
    draining_bind_addr: Option<SocketAddr>,
    client_addr: SocketAddr,
    session: Arc<UdpSessionHandle>,
    lease: L4SessionLease,
    initial_runtime: Arc<StreamRuntime>,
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
    counters: &mut ReplyCounters<'_>,
) -> ReplyWaitOutcome {
    args.session
        .last_activity_ms
        .store(monotonic_ms(), Ordering::Release);
    *counters.rx_bytes += sent as u64;
    let first_reply = *counters.responses_received == 0;
    *counters.responses_received =
        counters.responses_received.saturating_add(1);
    if first_reply
        && let Some(up) = args
            .state
            .upstream_provider
            .get(&args.session.upstream_name)
    {
        up.record_tcp_connect_result(&args.lease.peer.addr_str, true);
    }
    let reached_limit = counters.expected_responses.is_some_and(|max| {
        args.session
            .gate
            .try_close_on_responses(*counters.responses_received, max)
    });
    if reached_limit {
        drop(args.session.active_guard.lock().take());
        args.state.remove_session(args.client_addr, args.session.id);
        ReplyWaitOutcome::Done("ok")
    } else {
        ReplyWaitOutcome::Continue
    }
}

enum SyncRecvAction {
    WaitMore,
    YieldMore,
    Done(&'static str),
    SendAsync(Vec<u8>),
}

enum SyncForwardOutcome {
    Delivered(usize),
    DroppedOversized,
    NeedAsync,
    Error(&'static str),
}

fn record_upstream_recv_error(
    args: &SessionReplyArgs,
    err: &std::io::Error,
) -> &'static str {
    debug!(
        target: LOG_TARGET,
        stream = args.state.name,
        backend = %args.lease.peer.addr_str,
        error = %err,
        "udp upstream recv error"
    );
    if let Some(up) = args
        .state
        .upstream_provider
        .get(&args.session.upstream_name)
    {
        up.record_tcp_connect_result(&args.lease.peer.addr_str, false);
    }
    "upstream_error"
}

fn try_forward_reply_sync(
    args: &SessionReplyArgs,
    payload: &[u8],
) -> SyncForwardOutcome {
    let Some(sock) = args.listener.upgrade() else {
        return SyncForwardOutcome::NeedAsync;
    };
    match try_send_udp_with_source(
        &sock,
        payload,
        args.client_addr,
        args.reply_source_ip,
    ) {
        Ok(sent) => SyncForwardOutcome::Delivered(sent),
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
            SyncForwardOutcome::NeedAsync
        },
        Err(err) if is_emsgsize(&err) => {
            debug!(
                target: LOG_TARGET,
                stream = args.state.name,
                client_addr = %args.client_addr,
                error = %err,
                "udp downstream send_to rejected oversized datagram, dropping"
            );
            SyncForwardOutcome::DroppedOversized
        },
        Err(err) => {
            debug!(
                target: LOG_TARGET,
                stream = args.state.name,
                client_addr = %args.client_addr,
                error = %err,
                "udp downstream send_to error"
            );
            SyncForwardOutcome::Error("relay_error")
        },
    }
}

fn drain_upstream_replies_sync(
    args: &SessionReplyArgs,
    counters: &mut ReplyCounters<'_>,
) -> SyncRecvAction {
    let mut scratch = UdpScratchGuard::acquire();
    let max_payload = max_udp_payload(args.client_addr);
    for _ in 0..MAX_SYNC_REPLY_BATCH {
        let buf = scratch.buf_mut();
        let n = match try_recv_connected_udp(&args.session.upstream_sock, buf) {
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                return SyncRecvAction::WaitMore;
            },
            Err(err) => {
                return SyncRecvAction::Done(record_upstream_recv_error(
                    args, &err,
                ));
            },
        };
        if n > max_payload {
            debug!(
                target: LOG_TARGET,
                stream = args.state.name,
                client_addr = %args.client_addr,
                len = n,
                "udp upstream reply exceeds client max payload, dropping datagram"
            );
            continue;
        }
        match try_forward_reply_sync(args, &buf[..n]) {
            SyncForwardOutcome::Delivered(sent) => {
                if let ReplyWaitOutcome::Done(reason) =
                    record_delivered_reply(args, sent, counters)
                {
                    return SyncRecvAction::Done(reason);
                }
            },
            SyncForwardOutcome::DroppedOversized => {},
            SyncForwardOutcome::NeedAsync => {
                return SyncRecvAction::SendAsync(buf[..n].to_vec());
            },
            SyncForwardOutcome::Error(reason) => {
                return SyncRecvAction::Done(reason);
            },
        }
    }
    SyncRecvAction::YieldMore
}

async fn send_reply_async(
    args: &SessionReplyArgs,
    payload: &[u8],
    counters: &mut ReplyCounters<'_>,
) -> ReplyWaitOutcome {
    let send_res = if let Some(sock) = args.listener.upgrade() {
        send_udp_reply(&sock, payload, args.client_addr, args.reply_source_ip)
            .await
    } else {
        send_draining_udp_reply(
            payload,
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

async fn handle_readable_replies(
    args: &SessionReplyArgs,
    ready_res: std::io::Result<()>,
    counters: &mut ReplyCounters<'_>,
) -> ReplyWaitOutcome {
    if let Err(err) = ready_res {
        return ReplyWaitOutcome::Done(record_upstream_recv_error(args, &err));
    }
    match drain_upstream_replies_sync(args, counters) {
        SyncRecvAction::WaitMore => ReplyWaitOutcome::Continue,
        SyncRecvAction::YieldMore => {
            tokio::task::yield_now().await;
            ReplyWaitOutcome::Continue
        },
        SyncRecvAction::Done(reason) => ReplyWaitOutcome::Done(reason),
        SyncRecvAction::SendAsync(payload) => {
            send_reply_async(args, &payload, counters).await
        },
    }
}

#[cfg(test)]
async fn handle_upstream_datagram(
    args: &SessionReplyArgs,
    recv_res: std::io::Result<usize>,
    reply_buf: &[u8],
    mut counters: ReplyCounters<'_>,
) -> ReplyWaitOutcome {
    let n = match recv_res {
        Ok(n) => n,
        Err(err) => {
            return ReplyWaitOutcome::Done(record_upstream_recv_error(
                args, &err,
            ));
        },
    };
    if n > max_udp_payload(args.client_addr) {
        return ReplyWaitOutcome::Continue;
    }
    send_reply_async(args, &reply_buf[..n], &mut counters).await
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
    let mut responses_received = 0u32;
    let mut rx_bytes = 0u64;

    let result = loop {
        if args.session.aborted_upstream_error.load(Ordering::Acquire) {
            break "upstream_error";
        }
        tokio::select! {
            _ = args.session.abort_notify.notified() => {
                if args.session.aborted_upstream_error.load(Ordering::Acquire) {
                    break "upstream_error";
                }
            },
            _ = sleep.as_mut() => {
                let last = args.session.last_activity_ms.load(Ordering::Acquire);
                if let Some(deadline) = next_sleep_deadline(last, idle_timeout, shutting_down) {
                    sleep.as_mut().reset(deadline);
                    continue;
                }
                args.session.gate.close_clean();
                break idle_finish_result(shutting_down, responses_received, expected_responses);
            },
            _ = args.shutdown.changed(), if !shutting_down => {
                shutting_down = true;
                let drain_deadline = shutdown_deadline_for_idle(idle_timeout);
                if sleep.as_ref().deadline() > drain_deadline {
                    sleep.as_mut().reset(drain_deadline);
                }
            },
            ready_res = args.session.upstream_sock.ready(UPSTREAM_RECV_INTEREST) => {
                let mut counters = ReplyCounters {
                    responses_received: &mut responses_received,
                    rx_bytes: &mut rx_bytes,
                    expected_responses,
                };
                match handle_readable_replies(&args, ready_res.map(|_| ()), &mut counters).await {
                    ReplyWaitOutcome::Continue => {
                        let last = args.session.last_activity_ms.load(Ordering::Acquire);
                        let deadline = next_sleep_deadline(last, idle_timeout, shutting_down)
                            .unwrap_or_else(|| TokioInstant::now() + Duration::from_millis(1));
                        sleep.as_mut().reset(deadline);
                    },
                    ReplyWaitOutcome::Done(reason) => break reason,
                }
            },
        }
    };

    if result == "upstream_error" {
        args.session.gate.close();
    } else {
        args.session.gate.close_clean();
    }
    drop(args.session.active_guard.lock().take());
    let was_aborted = args
        .session
        .aborted_upstream_error
        .swap(true, Ordering::AcqRel);
    let failed = (result == "upstream_error" && !was_aborted).then(|| {
        (
            args.session.upstream_name.clone(),
            args.session.backend_str.clone(),
        )
    });
    args.state.sessions.remove_and_record_failed(
        args.client_addr,
        args.session.id,
        failed,
    );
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
            upstream: &args.session.upstream_name,
            backend: &args.lease.peer.addr_str,
            connect_time_ms: Some(args.lease.connect_time_ms),
            tx_bytes: args.session.tx_bytes.load(Ordering::Relaxed),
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

#[derive(Debug, PartialEq, Eq)]
enum ForwardSessionOutcome {
    Forwarded,
    Redial { exclude_backend: Option<Arc<str>> },
}

impl UdpListenerState {
    fn remove_session(&self, client_addr: SocketAddr, session_id: u64) {
        self.sessions.remove(client_addr, session_id);
    }

    fn should_exclude_failed_backend(
        &self,
        runtime: &StreamRuntime,
        upstream_name: &str,
    ) -> bool {
        let has_fallback = !runtime.fallback_upstream.is_empty()
            && runtime.fallback_upstream != upstream_name;
        let multi_backend = self
            .upstream_provider
            .get(upstream_name)
            .is_some_and(|up| up.backend_count() > 1);
        multi_backend || has_fallback
    }

    fn redial_exclude_backend(
        &self,
        runtime: &StreamRuntime,
        upstream_name: &str,
        backend_str: &Arc<str>,
    ) -> Option<Arc<str>> {
        self.should_exclude_failed_backend(runtime, upstream_name)
            .then(|| backend_str.clone())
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
        runtime: &StreamRuntime,
    ) -> ForwardSessionOutcome {
        let header_len = session.proxy_header.as_ref().map_or(0, |h| h.len());
        if header_len + payload.len() > max_udp_payload(session.backend_addr) {
            debug!(
                target: LOG_TARGET,
                stream = self.name,
                client_addr = %client_addr,
                len = header_len + payload.len(),
                "udp session payload exceeds backend max payload, dropping datagram"
            );
            return ForwardSessionOutcome::Forwarded;
        }
        session
            .last_activity_ms
            .store(monotonic_ms(), Ordering::Release);
        if !session.gate.try_increment() {
            drop(session.active_guard.lock().take());
            self.remove_session(client_addr, session.id);
            if session.gate.is_clean_closed() {
                return ForwardSessionOutcome::Redial {
                    exclude_backend: None,
                };
            }
            session
                .aborted_upstream_error
                .store(true, Ordering::Release);
            session.abort_notify.notify_one();
            return ForwardSessionOutcome::Redial {
                exclude_backend: self.redial_exclude_backend(
                    runtime,
                    &session.upstream_name,
                    &session.backend_str,
                ),
            };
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
                session.gate.decrement();
                debug!(
                    target: LOG_TARGET,
                    stream = self.name,
                    client_addr = %client_addr,
                    error = %err,
                    "udp session send rejected oversized datagram, dropping"
                );
                return ForwardSessionOutcome::Forwarded;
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
            session
                .aborted_upstream_error
                .store(true, Ordering::Release);
            session.gate.close();
            drop(session.active_guard.lock().take());
            self.remove_session(client_addr, session.id);
            session.abort_notify.notify_one();
            return ForwardSessionOutcome::Redial {
                exclude_backend: self.redial_exclude_backend(
                    runtime,
                    &session.upstream_name,
                    &session.backend_str,
                ),
            };
        }
        session
            .tx_bytes
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        session
            .last_activity_ms
            .store(monotonic_ms(), Ordering::Release);
        ForwardSessionOutcome::Forwarded
    }

    async fn handle_new_session(
        &self,
        pkt: UdpInboundPacket<'_>,
        runtime: Arc<StreamRuntime>,
        exclude_backend: Option<&str>,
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
        let outcome = match dial_udp_session(
            &*self.upstream_provider,
            UdpDialRequest {
                runtime: &runtime,
                primary_upstream: target,
                client_addr,
                local_addr: local_dst.or(listener_local),
                initial_datagram: payload,
                exclude_backend,
                shutdown,
            },
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(failure) => {
                self.record_immediate_session(ImmediateSession {
                    runtime: Some(&runtime),
                    started,
                    client_addr,
                    upstream: failure.upstream_name,
                    backend: "",
                    connect_time_ms: None,
                    tx_bytes: 0,
                    result: failure.as_tag(),
                });
                return;
            },
        };
        let (connected, proxy_header, target_name, lease) =
            outcome.into_parts();
        let initial_bytes = payload.len() as u64;
        if runtime.udp_responses == Some(0) {
            self.record_immediate_session(ImmediateSession {
                runtime: Some(&runtime),
                started,
                client_addr,
                upstream: target_name,
                backend: &lease.peer.addr_str,
                connect_time_ms: Some(lease.connect_time_ms),
                tx_bytes: initial_bytes,
                result: "ok",
            });
            return;
        }
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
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
            upstream_sock: connected.socket,
            backend_addr: connected.backend_addr,
            backend_str: lease.peer.addr_str.clone(),
            upstream_name: target_name.to_string(),
            proxy_header,
            tx_bytes: AtomicU64::new(initial_bytes),
            last_activity_ms: AtomicU64::new(monotonic_ms()),
            gate: UdpSessionGate::new(1),
            aborted_upstream_error: AtomicBool::new(false),
            abort_notify: Notify::new(),
            active_guard: Mutex::new(Some(active_guard)),
        });
        if !self
            .sessions
            .try_insert(client_addr, handle.clone(), max_sessions)
        {
            return;
        }
        stream_connection_open(&self.name);
        self.in_flight_tasks.fetch_add(1, Ordering::AcqRel);
        tokio::spawn(run_udp_session_replies(SessionReplyArgs {
            state: self.clone(),
            listener: Arc::downgrade(listener),
            reply_source_ip,
            draining_bind_addr,
            client_addr,
            session: handle,
            lease,
            initial_runtime: runtime,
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
        let exclude_backend = if let Some(session) =
            self.sessions.get(client_addr)
        {
            match self
                .forward_existing_session(
                    session,
                    client_addr,
                    payload,
                    &runtime,
                )
                .await
            {
                ForwardSessionOutcome::Forwarded => return,
                ForwardSessionOutcome::Redial { exclude_backend } => {
                    self.sessions.take_recent_failed(client_addr);
                    exclude_backend
                },
            }
        } else {
            self.sessions.take_recent_failed(client_addr).and_then(
                |(upstream_name, backend)| {
                    self.should_exclude_failed_backend(&runtime, &upstream_name)
                        .then_some(backend)
                },
            )
        };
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
            exclude_backend.as_deref(),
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
                sessions: Arc::new(UdpSessionMap::new()),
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
    listeners: &crate::ListenerRegistry,
) -> Result<Box<dyn ServiceWithDependents>> {
    check_udp_stream(&name, &conf)?;
    let addrs = parse_udp_addrs(&name, &conf.addr)?;
    let reuse_port = conf.effective_reuse_port().unwrap_or(true);
    let threads = conf
        .threads
        .map(|value| if value == 0 { num_cpus::get() } else { value });
    listeners.insert_stream_logger(name.clone(), access_logger.clone());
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
            sessions: Arc::new(UdpSessionMap::new()),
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
            listeners: crate::ListenerRegistry::new(),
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
            listeners: crate::ListenerRegistry::new(),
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
            sessions: Arc::new(UdpSessionMap::new()),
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
            sessions: Arc::new(UdpSessionMap::new()),
            next_session_id: Arc::new(AtomicU64::new(1)),
            in_flight_tasks: Arc::new(AtomicUsize::new(0)),
            drain_notify: Arc::new(Notify::new()),
        };
        let session_id = 1;
        let handle = Arc::new(UdpSessionHandle {
            id: session_id,
            upstream_sock,
            backend_addr,
            backend_str: Arc::<str>::from(backend_addr.to_string()),
            upstream_name: "up".to_string(),
            proxy_header: None,
            tx_bytes: AtomicU64::new(4),
            last_activity_ms: AtomicU64::new(monotonic_ms()),
            gate: UdpSessionGate::new(1),
            aborted_upstream_error: AtomicBool::new(false),
            abort_notify: Notify::new(),
            active_guard: Mutex::new(try_acquire_connection(
                &state.active_sessions,
                None,
            )),
        });
        assert_eq!(
            true,
            state.sessions.try_insert(client_addr, handle.clone(), None)
        );

        let (_, shutdown) = tokio::sync::watch::channel(false);
        let args = SessionReplyArgs {
            state: state.clone(),
            listener: Arc::downgrade(&listener),
            reply_source_ip: None,
            draining_bind_addr: None,
            client_addr,
            session: handle.clone(),
            lease: L4SessionLease::for_test(peer, 1),
            initial_runtime: runtime.clone(),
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
        assert_eq!(false, handle.gate.is_closed());
        assert_eq!(true, state.sessions.contains_key(client_addr));

        // Oversized client payload to IPv4 backend on existing session must also
        // drop without incrementing requests_sent or closing the session.
        assert_eq!(
            ForwardSessionOutcome::Forwarded,
            state
                .forward_existing_session(
                    handle.clone(),
                    client_addr,
                    &reply_buf[..65_520],
                    &runtime,
                )
                .await
        );
        assert_eq!(false, handle.gate.is_closed());
        assert_eq!(1, handle.gate.requests_sent());

        // Subsequent valid client datagram still forwards on the existing session.
        assert_eq!(
            ForwardSessionOutcome::Forwarded,
            state
                .forward_existing_session(
                    handle.clone(),
                    client_addr,
                    b"follow-up",
                    &runtime,
                )
                .await
        );
        assert_eq!(2, handle.gate.requests_sent());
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
        handle.gate.decrement();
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
        assert_eq!(true, handle.gate.is_closed());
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
            sessions: Arc::new(UdpSessionMap::new()),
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
            sessions: Arc::new(UdpSessionMap::new()),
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

        use crate::ListenerRegistry;
        use crate::stream::{StreamContext, StreamServer};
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
        let listeners = ListenerRegistry::new();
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
                listeners: listeners.clone(),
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
            streams.swap(&stream_name, &next);
            assert_eq!(
                true,
                listeners
                    .reload_stream_access_logger(
                        &stream_name,
                        next.access_log.as_deref(),
                    )
                    .unwrap()
            );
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

    #[tokio::test]
    async fn test_udp_session_map_sharded_bounded_and_concurrent() {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let backend_addr: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let make_handle = |id: u64| {
            Arc::new(UdpSessionHandle {
                id,
                upstream_sock: sock.clone(),
                backend_addr,
                backend_str: Arc::<str>::from("127.0.0.1:5353"),
                upstream_name: "u".to_string(),
                proxy_header: None,
                tx_bytes: AtomicU64::new(0),
                last_activity_ms: AtomicU64::new(monotonic_ms()),
                gate: UdpSessionGate::new(1),
                aborted_upstream_error: AtomicBool::new(false),
                abort_notify: Notify::new(),
                active_guard: Mutex::new(None),
            })
        };

        let map = Arc::new(UdpSessionMap::new());
        let max_sessions = Some(16);
        let mut tasks = Vec::new();
        for task_id in 0..32u16 {
            let map = map.clone();
            let handle_base = make_handle(u64::from(task_id) + 1);
            tasks.push(tokio::spawn(async move {
                let mut inserted = Vec::new();
                for offset in 0..4u16 {
                    let port = 10_000 + task_id * 4 + offset;
                    let addr =
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
                    if map.try_insert(addr, handle_base.clone(), max_sessions) {
                        inserted.push((addr, handle_base.id));
                    }
                }
                inserted
            }));
        }

        let mut active = Vec::new();
        for task in tasks {
            active.extend(task.await.unwrap());
        }
        assert_eq!(16, active.len());
        assert_eq!(16, map.len());
        let shard_sum: usize =
            map.shards.iter().map(|s| s.0.lock().sessions.len()).sum();
        assert_eq!(16, shard_sum);

        // Overwriting an existing key succeeds at saturation without inflating count,
        // and removing with the stale id leaves the newer handle and count intact.
        let (first_addr, old_id) = active[0];
        let newer_id = 9_999;
        assert_eq!(
            true,
            map.try_insert(first_addr, make_handle(newer_id), max_sessions)
        );
        assert_eq!(16, map.len());
        assert_eq!(false, map.remove(first_addr, old_id));
        assert_eq!(true, map.contains_key(first_addr));
        assert_eq!(16, map.len());

        assert_eq!(true, map.remove(first_addr, newer_id));
        for &(addr, id) in &active[1..] {
            assert_eq!(true, map.remove(addr, id));
        }
        assert_eq!(0, map.len());
    }

    #[test]
    fn test_udp_session_gate_atomic_close_and_increment() {
        let gate = UdpSessionGate::new(1);
        assert_eq!(false, gate.is_closed());
        assert_eq!(1, gate.requests_sent());

        // Not enough responses yet for 1 request when expecting 2.
        assert_eq!(false, gate.try_close_on_responses(1, 2));
        assert_eq!(true, gate.try_increment());
        assert_eq!(2, gate.requests_sent());

        // 3 responses < 2 * 2 = 4 -> stays open; 4 >= 4 -> closes atomically.
        assert_eq!(false, gate.try_close_on_responses(3, 2));
        assert_eq!(true, gate.try_close_on_responses(4, 2));
        assert_eq!(true, gate.is_closed());
        assert_eq!(true, gate.is_clean_closed());
        assert_eq!(false, gate.try_increment());

        let clean_gate = UdpSessionGate::new(1);
        clean_gate.close_clean();
        assert_eq!(true, clean_gate.is_closed());
        assert_eq!(true, clean_gate.is_clean_closed());

        // Non-clean close must not become clean on subsequent `close_clean()`.
        let err_gate = UdpSessionGate::new(1);
        err_gate.close();
        err_gate.close_clean();
        assert_eq!(true, err_gate.is_closed());
        assert_eq!(false, err_gate.is_clean_closed());

        // Concurrent increments vs close remain consistent with final requests_sent.
        let race_gate = Arc::new(UdpSessionGate::new(1));
        let g_inc = race_gate.clone();
        let t_inc = std::thread::spawn(move || {
            let mut extra = 0u64;
            for _ in 0..10_000 {
                if g_inc.try_increment() {
                    extra += 1;
                }
            }
            extra
        });
        std::thread::yield_now();
        race_gate.close();
        let extra = t_inc.join().unwrap();
        assert_eq!(true, race_gate.is_closed());
        assert_eq!(false, race_gate.is_clean_closed());
        assert_eq!(1 + extra, race_gate.requests_sent());
        assert_eq!(false, race_gate.try_increment());
    }

    #[tokio::test]
    async fn test_udp_lazy_idle_deadline_keeps_active_flow_alive_then_expires()
    {
        let (backend_addr, mut backend_rx, backend_task) =
            spawn_tagged_udp_echo(b"LAZY:").await;
        let mut up_map = AHashMap::new();
        up_map.insert(
            "lazy_up".to_string(),
            make_upstream("lazy_up", &[backend_addr.to_string()], None),
        );
        let conf = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("lazy_up".to_string()),
            idle_timeout: Some(Duration::from_millis(120)),
            ..Default::default()
        };
        let stream_name = format!("udp-lazy-idle-{}", std::process::id());
        let sock =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let (proxy_addr, stop_tx, active, proxy_task) = spawn_udp_proxy(
            &stream_name,
            StaticStreams::new(&stream_name, &conf),
            Arc::new(StaticUpstreams(up_map)),
            sock,
        );

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 64];
        let mut upstream_ports = Vec::new();
        for i in 0..6 {
            let msg = format!("tick-{i}");
            client.send_to(msg.as_bytes(), proxy_addr).await.unwrap();
            let (n, _) = tokio::time::timeout(
                Duration::from_secs(1),
                client.recv_from(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(format!("LAZY:{msg}").as_bytes(), &buf[..n]);
            let (_, peer) = backend_rx.recv().await.unwrap();
            upstream_ports.push(peer.port());
            tokio::time::sleep(Duration::from_millis(45)).await;
        }
        // Active for 270ms (> 2x idle_timeout = 120ms) on the same session socket.
        assert_eq!(1, active.load(Ordering::Acquire));
        assert!(upstream_ports.iter().all(|&p| p == upstream_ports[0]));

        // Once idle, the lazy deadline closes the session promptly.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while active.load(Ordering::Acquire) != 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "active UDP session did not expire after idle_timeout"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        let _ = stop_tx.send(true);
        let _ = proxy_task.await;
        backend_task.abort();
    }

    #[tokio::test]
    async fn test_udp_proxy_v2_multi_packet_scatter_gather_and_scratch_reuse() {
        // Verify worker thread-local scratch buffer is reused across acquire/drop.
        let ptr1 = {
            let mut g = UdpScratchGuard::acquire();
            g.buf_mut().as_mut_ptr()
        };
        let ptr2 = {
            let mut g = UdpScratchGuard::acquire();
            g.buf_mut().as_mut_ptr()
        };
        assert_eq!(ptr1, ptr2);

        let (backend_addr, mut backend_rx, backend_task) =
            spawn_tagged_udp_echo(b"SG:").await;
        let mut up_map = AHashMap::new();
        up_map.insert(
            "sg_up".to_string(),
            make_upstream("sg_up", &[backend_addr.to_string()], None),
        );
        let conf = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("sg_up".to_string()),
            send_proxy_protocol: Some("v2".to_string()),
            idle_timeout: Some(Duration::from_millis(300)),
            ..Default::default()
        };
        let stream_name = format!("udp-pp-sg-{}", std::process::id());
        let sock =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let (proxy_addr, stop_tx, _, proxy_task) = spawn_udp_proxy(
            &stream_name,
            StaticStreams::new(&stream_name, &conf),
            Arc::new(StaticUpstreams(up_map)),
            sock,
        );

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut reply = [0u8; 256];
        for payload in [&b"first"[..], &b"second"[..], &b""[..]] {
            client.send_to(payload, proxy_addr).await.unwrap();
            let (raw_pkt, _) = backend_rx.recv().await.unwrap();
            assert_eq!(28 + payload.len(), raw_pkt.len());
            assert_eq!(b"\r\n\r\n\0\r\nQUIT\n", &raw_pkt[..12]);
            assert_eq!(0x21, raw_pkt[12]);
            assert_eq!(0x12, raw_pkt[13]);
            assert_eq!(payload, &raw_pkt[28..]);

            let (n, _) = tokio::time::timeout(
                Duration::from_secs(1),
                client.recv_from(&mut reply),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(reply[..n].starts_with(b"SG:"));
            assert!(reply[..n].ends_with(payload));
        }

        let _ = stop_tx.send(true);
        let _ = proxy_task.await;
        backend_task.abort();
    }

    #[tokio::test]
    async fn test_udp_stream_fallback_upstream_when_primary_unhealthy() {
        let primary_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let primary_addr = primary_sock.local_addr().unwrap();
        let primary_hits = Arc::new(AtomicUsize::new(0));
        let primary_hits_clone = primary_hits.clone();
        let primary_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            loop {
                let Ok((n, peer)) = primary_sock.recv_from(&mut buf).await
                else {
                    break;
                };
                if &buf[..n] == b"PING" {
                    // Fail health check silently so primary stays unhealthy.
                    continue;
                }
                primary_hits_clone.fetch_add(1, Ordering::Relaxed);
                let _ = primary_sock.send_to(b"PRIMARY", peer).await;
            }
        });

        let (fb_addr, _fb_rx, fb_task) = spawn_tagged_udp_echo(b"FB:").await;

        let primary_up = Arc::new(
            Upstream::new(
                "primary_udp",
                &UpstreamConf {
                    addrs: vec![primary_addr.to_string()],
                    health_check: Some(
                        "udp://primary_udp?send=PING&expect=PONG&read_timeout=30ms&failure=1"
                            .to_string(),
                    ),
                    ..Default::default()
                },
                None,
            )
            .unwrap(),
        );
        primary_up.run_health_check().await.unwrap();

        let fb_up = make_upstream("backup_udp", &[fb_addr.to_string()], None);
        let mut up_map = AHashMap::new();
        up_map.insert("primary_udp".to_string(), primary_up);
        up_map.insert("backup_udp".to_string(), fb_up);

        let (log_tx, mut log_rx) = tokio::sync::mpsc::channel(16);
        let conf = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("primary_udp".to_string()),
            fallback_upstream: Some("backup_udp".to_string()),
            udp_responses: Some(1),
            access_log: Some("{stream} {upstream} {result}".to_string()),
            ..Default::default()
        };
        let stream_name = format!("udp-fb-{}", std::process::id());
        let sock =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let proxy_addr = sock.local_addr().unwrap();
        let state = UdpListenerState {
            name: stream_name.clone(),
            reuse_port: true,
            stream_provider: StaticStreams::new(&stream_name, &conf),
            upstream_provider: Arc::new(StaticUpstreams(up_map)),
            access_logger: Arc::new(ArcSwap::from_pointee(
                ActiveAccessLogger {
                    sink_key: None,
                    to_application: false,
                    sender: Some(log_tx),
                },
            )),
            active_sessions: Arc::new(AtomicUsize::new(0)),
            sessions: Arc::new(UdpSessionMap::new()),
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

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"query", proxy_addr).await.unwrap();
        let mut reply = [0u8; 64];
        let (n, _) = tokio::time::timeout(
            Duration::from_secs(1),
            client.recv_from(&mut reply),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(b"FB:query", &reply[..n]);
        assert_eq!(0, primary_hits.load(Ordering::Relaxed));

        let log_line = String::from_utf8(
            tokio::time::timeout(Duration::from_secs(1), log_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            log_line.contains(&format!("{stream_name} backup_udp ok")),
            "{log_line}"
        );

        let _ = stop_tx.send(true);
        let _ = proxy_task.await;
        primary_task.abort();
        fb_task.abort();
    }

    #[tokio::test]
    async fn test_udp_stream_non_failover_errors_zero_responses_and_session_limit_leak_guard()
     {
        // 1. `"proxy_protocol_unsupported"` and `"datagram_too_large"` must NOT
        //    fail over to `fallback_upstream`.
        let (fb_addr, mut fb_rx, fb_task) = spawn_tagged_udp_echo(b"FB:").await;
        let (p_addr, _p_rx, p_task) = spawn_tagged_udp_echo(b"PRI:").await;

        let p_v1 = make_upstream("p_v1", &[p_addr.to_string()], Some("v1"));
        let p_v2 = make_upstream("p_v2", &[p_addr.to_string()], Some("v2"));
        let fb_up = make_upstream("fb", &[fb_addr.to_string()], None);
        let mut up_map = AHashMap::new();
        up_map.insert("p_v1".to_string(), p_v1);
        up_map.insert("p_v2".to_string(), p_v2);
        up_map.insert("fb".to_string(), fb_up);

        let client_addr: SocketAddr = "127.0.0.1:41111".parse().unwrap();
        let listener_local: SocketAddr = "127.0.0.1:51111".parse().unwrap();

        let conf_v1 = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("p_v1".to_string()),
            fallback_upstream: Some("fb".to_string()),
            ..Default::default()
        };
        let rt_v1 = StreamRuntime::try_from_conf("udp-v1", &conf_v1).unwrap();
        let state = UdpListenerState {
            name: "udp-v1".to_string(),
            reuse_port: true,
            stream_provider: StaticStreams::new("udp-v1", &conf_v1),
            upstream_provider: Arc::new(StaticUpstreams(up_map)),
            access_logger: Arc::new(ArcSwap::from_pointee(
                ActiveAccessLogger::default(),
            )),
            active_sessions: Arc::new(AtomicUsize::new(0)),
            sessions: Arc::new(UdpSessionMap::new()),
            next_session_id: Arc::new(AtomicU64::new(1)),
            in_flight_tasks: Arc::new(AtomicUsize::new(0)),
            drain_notify: Arc::new(Notify::new()),
        };

        let (_, shutdown_rx) = tokio::sync::watch::channel(false);
        assert_eq!(
            Err("proxy_protocol_unsupported"),
            dial_udp_session(
                &*state.upstream_provider,
                UdpDialRequest {
                    runtime: &rt_v1,
                    primary_upstream: "p_v1",
                    client_addr,
                    local_addr: Some(listener_local),
                    initial_datagram: b"hello",
                    exclude_backend: None,
                    shutdown: &shutdown_rx,
                },
            )
            .await
            .map(|_| ())
            .map_err(|err| err.as_tag())
        );

        let conf_v2 = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("p_v2".to_string()),
            fallback_upstream: Some("fb".to_string()),
            ..Default::default()
        };
        let rt_v2 = StreamRuntime::try_from_conf("udp-v2", &conf_v2).unwrap();
        let huge = vec![b'x'; 65_500];
        assert_eq!(
            Err("datagram_too_large"),
            dial_udp_session(
                &*state.upstream_provider,
                UdpDialRequest {
                    runtime: &rt_v2,
                    primary_upstream: "p_v2",
                    client_addr,
                    local_addr: Some(listener_local),
                    initial_datagram: &huge,
                    exclude_backend: None,
                    shutdown: &shutdown_rx,
                },
            )
            .await
            .map(|_| ())
            .map_err(|err| err.as_tag())
        );
        assert_eq!(true, fb_rx.try_recv().is_err());

        // 2. `udp_responses = Some(0)` fails over from dead primary to backup and
        //    logs immediate session without retaining a session in `sessions`.
        let dead_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_sock.local_addr().unwrap();
        drop(dead_sock);

        let primary_unhealthy = Arc::new(
            Upstream::new(
                "zero_pri",
                &UpstreamConf {
                    addrs: vec![dead_addr.to_string()],
                    health_check: Some(
                        "udp://zero_pri?send=PING&expect=PONG&read_timeout=20ms&failure=1"
                            .to_string(),
                    ),
                    ..Default::default()
                },
                None,
            )
            .unwrap(),
        );
        primary_unhealthy.run_health_check().await.unwrap();

        let (log_tx, mut log_rx) = tokio::sync::mpsc::channel(16);
        let conf_zero = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("zero_pri".to_string()),
            fallback_upstream: Some("fb".to_string()),
            udp_responses: Some(0),
            max_connections: Some(1),
            access_log: Some("{stream} {upstream} {result}".to_string()),
            ..Default::default()
        };
        let mut up_zero = AHashMap::new();
        up_zero.insert("zero_pri".to_string(), primary_unhealthy);
        up_zero.insert(
            "fb".to_string(),
            make_upstream("fb", &[fb_addr.to_string()], None),
        );

        let state_zero = UdpListenerState {
            name: "udp-zero".to_string(),
            reuse_port: true,
            stream_provider: StaticStreams::new("udp-zero", &conf_zero),
            upstream_provider: Arc::new(StaticUpstreams(up_zero)),
            access_logger: Arc::new(ArcSwap::from_pointee(
                ActiveAccessLogger {
                    sink_key: None,
                    to_application: false,
                    sender: Some(log_tx),
                },
            )),
            active_sessions: Arc::new(AtomicUsize::new(0)),
            sessions: Arc::new(UdpSessionMap::new()),
            next_session_id: Arc::new(AtomicU64::new(1)),
            in_flight_tasks: Arc::new(AtomicUsize::new(0)),
            drain_notify: Arc::new(Notify::new()),
        };

        let sock =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let proxy_addr = sock.local_addr().unwrap();
        let state_ref = state_zero.clone();
        let (stop_tx, shutdown) = tokio::sync::watch::channel(false);
        let proxy_task = tokio::spawn(serve_udp_listener_socket(
            state_zero,
            Arc::new(sock),
            shutdown,
        ));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"one-way", proxy_addr).await.unwrap();
        let received =
            tokio::time::timeout(Duration::from_secs(1), fb_rx.recv())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(b"one-way", received.0.as_slice());

        let log_line = String::from_utf8(
            tokio::time::timeout(Duration::from_secs(1), log_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(log_line.contains("udp-zero fb ok"), "{log_line}");
        assert_eq!(0, state_ref.active_sessions.load(Ordering::Relaxed));
        assert_eq!(0, state_ref.sessions.len());

        // 3. `max_sessions` limit rejection inside `UdpSessionMap::try_insert` does
        //    not leak `active_sessions` when paired with `try_acquire_connection`.
        let sock_existing =
            Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let handle1 = Arc::new(UdpSessionHandle {
            id: 1,
            upstream_name: "fb".into(),
            backend_str: fb_addr.to_string().into(),
            backend_addr: fb_addr,
            upstream_sock: sock_existing.clone(),
            proxy_header: None,
            tx_bytes: AtomicU64::new(0),
            last_activity_ms: AtomicU64::new(0),
            gate: UdpSessionGate::new(1),
            aborted_upstream_error: AtomicBool::new(false),
            abort_notify: Notify::new(),
            active_guard: Mutex::new(None),
        });
        let handle2 = Arc::new(UdpSessionHandle {
            id: 2,
            upstream_name: "fb".into(),
            backend_str: fb_addr.to_string().into(),
            backend_addr: fb_addr,
            upstream_sock: sock_existing,
            proxy_header: None,
            tx_bytes: AtomicU64::new(0),
            last_activity_ms: AtomicU64::new(0),
            gate: UdpSessionGate::new(1),
            aborted_upstream_error: AtomicBool::new(false),
            abort_notify: Notify::new(),
            active_guard: Mutex::new(None),
        });
        let c1: SocketAddr = "127.0.0.1:42001".parse().unwrap();
        let c2: SocketAddr = "127.0.0.1:42002".parse().unwrap();
        let g1 = try_acquire_connection(&state_ref.active_sessions, Some(2))
            .unwrap();
        assert_eq!(true, state_ref.sessions.try_insert(c1, handle1, Some(1)));
        assert_eq!(1, state_ref.active_sessions.load(Ordering::Relaxed));
        {
            let _g2 =
                try_acquire_connection(&state_ref.active_sessions, Some(2))
                    .unwrap();
            assert_eq!(
                false,
                state_ref.sessions.try_insert(c2, handle2, Some(1))
            );
        }
        // `_g2` dropped on insertion rejection -> `active_sessions` remains 1, no leak.
        assert_eq!(1, state_ref.active_sessions.load(Ordering::Relaxed));
        state_ref.sessions.remove(c1, 1);
        drop(g1);
        assert_eq!(0, state_ref.active_sessions.load(Ordering::Relaxed));

        let _ = stop_tx.send(true);
        let _ = proxy_task.await;
        p_task.abort();
        fb_task.abort();
    }

    #[tokio::test]
    async fn test_udp_circuit_breaker_dead_backend_econnrefused_and_half_open()
    {
        use pingap_config::UpstreamConf;

        // Bind then drop an ephemeral port so loopback UDP traffic gets ICMP ECONNREFUSED.
        let dead_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_sock.local_addr().unwrap();
        drop(dead_sock);
        let dead_str = dead_addr.to_string();

        let make_cb_upstream = |open_duration: Duration| {
            Arc::new(
                Upstream::new(
                    "dead_udp",
                    &UpstreamConf {
                        addrs: vec![dead_str.clone()],
                        circuit_break_max_consecutive_failures: Some(2),
                        circuit_break_max_failure_percent: Some(50),
                        circuit_break_min_requests_threshold: Some(2),
                        circuit_break_open_duration: Some(open_duration),
                        circuit_break_half_open_consecutive_success_threshold:
                            Some(1),
                        ..Default::default()
                    },
                    None,
                )
                .unwrap(),
            )
        };

        // 1. End-to-end against a dead loopback UDP backend: 2 failed sessions must
        //    record 2 failures (`100.0%`, zero fake successes) and trip `OPEN` (`1`).
        let up_e2e = make_cb_upstream(Duration::from_millis(60));
        let mut up_map_e2e = AHashMap::new();
        up_map_e2e.insert("dead_udp".to_string(), up_e2e.clone());
        let (log_tx, mut log_rx) = tokio::sync::mpsc::channel(16);
        let stream_name = format!("udp-cb-econn-{}", std::process::id());
        let conf = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("dead_udp".to_string()),
            udp_responses: Some(1),
            idle_timeout: Some(Duration::from_millis(300)),
            access_log: Some("{stream} {result}".to_string()),
            ..Default::default()
        };
        let sock =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let proxy_addr = sock.local_addr().unwrap();
        let state_e2e = UdpListenerState {
            name: stream_name.clone(),
            reuse_port: true,
            stream_provider: StaticStreams::new(&stream_name, &conf),
            upstream_provider: Arc::new(StaticUpstreams(up_map_e2e)),
            access_logger: Arc::new(ArcSwap::from_pointee(
                ActiveAccessLogger {
                    sink_key: None,
                    to_application: false,
                    sender: Some(log_tx),
                },
            )),
            active_sessions: Arc::new(AtomicUsize::new(0)),
            sessions: Arc::new(UdpSessionMap::new()),
            next_session_id: Arc::new(AtomicU64::new(1)),
            in_flight_tasks: Arc::new(AtomicUsize::new(0)),
            drain_notify: Arc::new(Notify::new()),
        };
        let (stop_tx, shutdown) = tokio::sync::watch::channel(false);
        let proxy_task = tokio::spawn(serve_udp_listener_socket(
            state_e2e,
            Arc::new(sock),
            shutdown,
        ));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"probe-1", proxy_addr).await.unwrap();
        let log1 = String::from_utf8(
            tokio::time::timeout(Duration::from_secs(1), log_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(log1.contains("upstream_error"), "{log1}");
        let snap1 = up_e2e.stats();
        assert_eq!(1, snap1.backend_stats[&dead_str].total_requests);
        assert_eq!(100.0, snap1.backend_stats[&dead_str].failure_rate_percent);
        assert_eq!(0, snap1.circuit_states[&dead_str]);

        client.send_to(b"probe-2", proxy_addr).await.unwrap();
        let log2 = String::from_utf8(
            tokio::time::timeout(Duration::from_secs(1), log_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(log2.contains("upstream_error"), "{log2}");
        let snap2 = up_e2e.stats();
        assert_eq!(2, snap2.backend_stats[&dead_str].total_requests);
        assert_eq!(100.0, snap2.backend_stats[&dead_str].failure_rate_percent);
        // `>= 2` consecutive failures tripped circuit breaker to `OPEN` (`1`).
        assert_eq!(1, snap2.circuit_states[&dead_str]);

        // After `open_duration`, a probe against the still-dead backend must
        // re-open (`1`) rather than closing (`0`).
        tokio::time::sleep(Duration::from_millis(80)).await;
        client.send_to(b"probe-3", proxy_addr).await.unwrap();
        let log3 = String::from_utf8(
            tokio::time::timeout(Duration::from_secs(1), log_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(log3.contains("upstream_error"), "{log3}");
        let snap3 = up_e2e.stats();
        assert_eq!(3, snap3.backend_stats[&dead_str].total_requests);
        assert_eq!(100.0, snap3.backend_stats[&dead_str].failure_rate_percent);
        assert_eq!(1, snap3.circuit_states[&dead_str]);

        let _ = stop_tx.send(true);
        let _ = proxy_task.await;

        // 2. Deterministic state-machine check for `HALF_OPEN`: dialing a UDP
        //    session leaves the breaker `HALF_OPEN` (`2`) until a real reply
        //    arrives (`0` `CLOSED`), while `ECONNREFUSED` returns it to `OPEN` (`1`).
        let up_ho = make_cb_upstream(Duration::from_millis(25));
        let mut up_map_ho = AHashMap::new();
        up_map_ho.insert("dead_udp".to_string(), up_ho.clone());
        up_ho.record_tcp_connect_result(&dead_str, false);
        up_ho.record_tcp_connect_result(&dead_str, false);
        assert_eq!(1, up_ho.stats().circuit_states[&dead_str]);

        tokio::time::sleep(Duration::from_millis(40)).await;
        let listener_sock =
            Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_sock.local_addr().unwrap();
        let runtime_ho =
            Arc::new(StreamRuntime::try_from_conf("udp-ho", &conf).unwrap());
        let (_sd_tx, sd_rx) = tokio::sync::watch::channel(false);
        let outcome = dial_udp_session(
            &StaticUpstreams(up_map_ho.clone()),
            UdpDialRequest {
                runtime: &runtime_ho,
                primary_upstream: "dead_udp",
                client_addr,
                local_addr: listener_sock.local_addr().ok(),
                initial_datagram: b"probe",
                exclude_backend: None,
                shutdown: &sd_rx,
            },
        )
        .await
        .unwrap();
        // Dialing alone must NOT close `HALF_OPEN` (`2`).
        assert_eq!(2, up_ho.stats().circuit_states[&dead_str]);
        assert_eq!(2, up_ho.stats().backend_stats[&dead_str].total_requests);

        let (connected, _, up_name, lease) = outcome.into_parts();
        let state_ho = UdpListenerState {
            name: "udp-ho".to_string(),
            reuse_port: true,
            stream_provider: StaticStreams::new("udp-ho", &conf),
            upstream_provider: Arc::new(StaticUpstreams(up_map_ho)),
            access_logger: Arc::new(ArcSwap::from_pointee(
                ActiveAccessLogger::default(),
            )),
            active_sessions: Arc::new(AtomicUsize::new(1)),
            sessions: Arc::new(UdpSessionMap::new()),
            next_session_id: Arc::new(AtomicU64::new(1)),
            in_flight_tasks: Arc::new(AtomicUsize::new(0)),
            drain_notify: Arc::new(Notify::new()),
        };
        let handle = Arc::new(UdpSessionHandle {
            id: 1,
            upstream_sock: connected.socket,
            backend_addr: connected.backend_addr,
            backend_str: lease.peer.addr_str.clone(),
            upstream_name: up_name.to_string(),
            proxy_header: None,
            tx_bytes: AtomicU64::new(5),
            last_activity_ms: AtomicU64::new(monotonic_ms()),
            gate: UdpSessionGate::new(1),
            aborted_upstream_error: AtomicBool::new(false),
            abort_notify: Notify::new(),
            active_guard: Mutex::new(try_acquire_connection(
                &state_ho.active_sessions,
                None,
            )),
        });
        let args = SessionReplyArgs {
            state: state_ho.clone(),
            listener: Arc::downgrade(&listener_sock),
            reply_source_ip: None,
            draining_bind_addr: None,
            client_addr,
            session: handle,
            lease,
            initial_runtime: runtime_ho,
            shutdown: sd_rx.clone(),
        };
        let mut responses_received = 0u32;
        let mut rx_bytes = 0u64;
        let err_outcome = handle_upstream_datagram(
            &args,
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "Connection refused",
            )),
            &[],
            ReplyCounters {
                responses_received: &mut responses_received,
                rx_bytes: &mut rx_bytes,
                expected_responses: Some(1),
            },
        )
        .await;
        assert_eq!(
            true,
            matches!(err_outcome, ReplyWaitOutcome::Done("upstream_error"))
        );
        // Failed `HALF_OPEN` probe returns to `OPEN` (`1`) with `100.0%` failure rate.
        let snap_ho = up_ho.stats();
        assert_eq!(1, snap_ho.circuit_states[&dead_str]);
        assert_eq!(3, snap_ho.backend_stats[&dead_str].total_requests);
        assert_eq!(
            100.0,
            snap_ho.backend_stats[&dead_str].failure_rate_percent
        );

        // Once cooldown passes again and a real reply arrives, `HALF_OPEN` closes (`0`).
        tokio::time::sleep(Duration::from_millis(40)).await;
        let _probe_peer = up_ho.select_udp_peer(None, &[], false).unwrap();
        assert_eq!(2, up_ho.stats().circuit_states[&dead_str]);
        let ok_outcome = handle_upstream_datagram(
            &args,
            Ok(4),
            b"pong",
            ReplyCounters {
                responses_received: &mut responses_received,
                rx_bytes: &mut rx_bytes,
                expected_responses: Some(1),
            },
        )
        .await;
        assert_eq!(true, matches!(ok_outcome, ReplyWaitOutcome::Done("ok")));
        assert_eq!(1, responses_received);
        assert_eq!(0, up_ho.stats().circuit_states[&dead_str]);
        assert_eq!(4, up_ho.stats().backend_stats[&dead_str].total_requests);
    }

    #[tokio::test]
    async fn test_udp_circuit_breaker_healthy_echo_and_fire_and_forget() {
        use pingap_config::UpstreamConf;

        let make_stats_upstream = |name: &str, addr: SocketAddr| {
            Arc::new(
                Upstream::new(
                    name,
                    &UpstreamConf {
                        addrs: vec![addr.to_string()],
                        circuit_break_max_consecutive_failures: Some(2),
                        circuit_break_max_failure_percent: Some(50),
                        circuit_break_min_requests_threshold: Some(2),
                        ..Default::default()
                    },
                    None,
                )
                .unwrap(),
            )
        };

        // 1. Healthy `udp_responses = Some(1)` echo session records exactly 1 success.
        let (echo_addr, _echo_rx, echo_task) =
            spawn_tagged_udp_echo(b"OK:").await;
        let echo_str = echo_addr.to_string();
        let up_echo = make_stats_upstream("echo_up", echo_addr);
        let mut map_echo = AHashMap::new();
        map_echo.insert("echo_up".to_string(), up_echo.clone());
        let conf_echo = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("echo_up".to_string()),
            udp_responses: Some(1),
            ..Default::default()
        };
        let sock_echo =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let (proxy_echo, stop_echo, _, task_echo) = spawn_udp_proxy(
            "udp-cb-echo",
            StaticStreams::new("udp-cb-echo", &conf_echo),
            Arc::new(StaticUpstreams(map_echo)),
            sock_echo,
        );
        let client_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_echo.send_to(b"ping", proxy_echo).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(
            Duration::from_secs(1),
            client_echo.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(b"OK:ping", &buf[..n]);
        tokio::time::sleep(Duration::from_millis(20)).await;
        let stat_echo = &up_echo.stats().backend_stats[&echo_str];
        assert_eq!(1, stat_echo.total_requests);
        assert_eq!(0.0, stat_echo.failure_rate_percent);
        let _ = stop_echo.send(true);
        let _ = task_echo.await;

        // 2. Healthy `udp_responses = Some(0)` fire-and-forget session records 1 success.
        let ff_backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ff_addr = ff_backend.local_addr().unwrap();
        let ff_str = ff_addr.to_string();
        let up_ff = make_stats_upstream("ff_up", ff_addr);
        let mut map_ff = AHashMap::new();
        map_ff.insert("ff_up".to_string(), up_ff.clone());
        let conf_ff = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("ff_up".to_string()),
            udp_responses: Some(0),
            ..Default::default()
        };
        let sock_ff =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let (proxy_ff, stop_ff, _, task_ff) = spawn_udp_proxy(
            "udp-cb-ff",
            StaticStreams::new("udp-cb-ff", &conf_ff),
            Arc::new(StaticUpstreams(map_ff)),
            sock_ff,
        );
        let client_ff = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_ff.send_to(b"one-way", proxy_ff).await.unwrap();
        let (fn_len, _) = tokio::time::timeout(
            Duration::from_secs(1),
            ff_backend.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(b"one-way", &buf[..fn_len]);
        tokio::time::sleep(Duration::from_millis(20)).await;
        let stat_ff = &up_ff.stats().backend_stats[&ff_str];
        assert_eq!(1, stat_ff.total_requests);
        assert_eq!(0.0, stat_ff.failure_rate_percent);
        let _ = stop_ff.send(true);
        let _ = task_ff.await;

        // 3. Multi-reply session (`udp_responses = None`) records `true` only once on
        //    0 -> 1 reply transition, and still records `false` on a later recv error.
        let up_multi = make_stats_upstream("echo_up", echo_addr);
        let mut map_multi = AHashMap::new();
        map_multi.insert("echo_up".to_string(), up_multi.clone());
        let conf_multi = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("echo_up".to_string()),
            udp_responses: None,
            ..Default::default()
        };
        let rt_multi = Arc::new(
            StreamRuntime::try_from_conf("udp-multi", &conf_multi).unwrap(),
        );
        let listener_sock =
            Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_multi = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_multi.local_addr().unwrap();
        let (_sd_tx, sd_rx) = tokio::sync::watch::channel(false);
        let outcome = dial_udp_session(
            &StaticUpstreams(map_multi.clone()),
            UdpDialRequest {
                runtime: &rt_multi,
                primary_upstream: "echo_up",
                client_addr,
                local_addr: listener_sock.local_addr().ok(),
                initial_datagram: b"first",
                exclude_backend: None,
                shutdown: &sd_rx,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            0,
            up_multi
                .stats()
                .backend_stats
                .get(&echo_str)
                .map_or(0, |s| s.total_requests)
        );
        let (connected, _, up_name, lease) = outcome.into_parts();
        let state_multi = UdpListenerState {
            name: "udp-multi".to_string(),
            reuse_port: true,
            stream_provider: StaticStreams::new("udp-multi", &conf_multi),
            upstream_provider: Arc::new(StaticUpstreams(map_multi)),
            access_logger: Arc::new(ArcSwap::from_pointee(
                ActiveAccessLogger::default(),
            )),
            active_sessions: Arc::new(AtomicUsize::new(1)),
            sessions: Arc::new(UdpSessionMap::new()),
            next_session_id: Arc::new(AtomicU64::new(1)),
            in_flight_tasks: Arc::new(AtomicUsize::new(0)),
            drain_notify: Arc::new(Notify::new()),
        };
        let handle = Arc::new(UdpSessionHandle {
            id: 1,
            upstream_sock: connected.socket,
            backend_addr: connected.backend_addr,
            backend_str: lease.peer.addr_str.clone(),
            upstream_name: up_name.to_string(),
            proxy_header: None,
            tx_bytes: AtomicU64::new(5),
            last_activity_ms: AtomicU64::new(monotonic_ms()),
            gate: UdpSessionGate::new(1),
            aborted_upstream_error: AtomicBool::new(false),
            abort_notify: Notify::new(),
            active_guard: Mutex::new(try_acquire_connection(
                &state_multi.active_sessions,
                None,
            )),
        });
        let args = SessionReplyArgs {
            state: state_multi.clone(),
            listener: Arc::downgrade(&listener_sock),
            reply_source_ip: None,
            draining_bind_addr: None,
            client_addr,
            session: handle,
            lease,
            initial_runtime: rt_multi,
            shutdown: sd_rx,
        };
        let mut responses_received = 0u32;
        let mut rx_bytes = 0u64;
        for reply in [b"r1", b"r2"] {
            let res = handle_upstream_datagram(
                &args,
                Ok(reply.len()),
                reply,
                ReplyCounters {
                    responses_received: &mut responses_received,
                    rx_bytes: &mut rx_bytes,
                    expected_responses: None,
                },
            )
            .await;
            assert_eq!(true, matches!(res, ReplyWaitOutcome::Continue));
        }
        assert_eq!(2, responses_received);
        // Only the 0 -> 1 reply transition recorded a success.
        let stat_multi = &up_multi.stats().backend_stats[&echo_str];
        assert_eq!(1, stat_multi.total_requests);
        assert_eq!(0.0, stat_multi.failure_rate_percent);

        // Subsequent recv error on the same session still records `false`.
        let err_res = handle_upstream_datagram(
            &args,
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "Connection refused",
            )),
            &[],
            ReplyCounters {
                responses_received: &mut responses_received,
                rx_bytes: &mut rx_bytes,
                expected_responses: None,
            },
        )
        .await;
        assert_eq!(
            true,
            matches!(err_res, ReplyWaitOutcome::Done("upstream_error"))
        );
        let stat_after = &up_multi.stats().backend_stats[&echo_str];
        assert_eq!(2, stat_after.total_requests);
        assert_eq!(50.0, stat_after.failure_rate_percent);

        echo_task.abort();
    }

    #[tokio::test]
    async fn test_try_recv_connected_udp_wakes_and_drains_icmp_error_and_payload()
     {
        // 1. Live reply datagram drains cleanly and subsequent drain clears readiness.
        let (echo_addr, _rx, echo_task) = spawn_tagged_udp_echo(b"OK:").await;
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(echo_addr).await.unwrap();
        sock.send(b"ping").await.unwrap();

        let ready = tokio::time::timeout(
            Duration::from_secs(1),
            sock.ready(UPSTREAM_RECV_INTEREST),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(true, ready.is_readable());

        let mut buf = [0u8; 64];
        let n = try_recv_connected_udp(&sock, &mut buf).unwrap();
        assert_eq!(b"OK:ping", &buf[..n]);
        assert_eq!(
            std::io::ErrorKind::WouldBlock,
            try_recv_connected_udp(&sock, &mut buf).unwrap_err().kind()
        );
        echo_task.abort();

        // 2. Dead loopback peer raises ICMP Port Unreachable (EPOLLERR / EV_EOF):
        //    `ready(UPSTREAM_RECV_INTEREST)` must wake promptly and
        //    `try_recv_connected_udp` must surface `ConnectionRefused` without blocking.
        let dead_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_sock.local_addr().unwrap();
        drop(dead_sock);

        let err_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        err_sock.connect(dead_addr).await.unwrap();
        err_sock.send(b"probe").await.unwrap();

        tokio::time::timeout(
            Duration::from_secs(1),
            err_sock.ready(UPSTREAM_RECV_INTEREST),
        )
        .await
        .expect("connected UDP socket should wake promptly on ICMP error")
        .unwrap();

        let err = try_recv_connected_udp(&err_sock, &mut buf).unwrap_err();
        assert_eq!(std::io::ErrorKind::ConnectionRefused, err.kind());
    }

    #[tokio::test]
    async fn test_udp_session_reuse_send_error_wakes_reply_task_and_fails_over()
    {
        use pingap_config::UpstreamConf;

        // 1. Direct deterministic test of `forward_existing_session` send failure
        //    waking `run_udp_session_replies` immediately (even with 30s idle
        //    timeout and `max_connections = 1`), logging `"upstream_error"`,
        //    releasing `_active_guard`, and allowing `handle_datagram` to fail
        //    over to a healthy backend.
        let dead_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_sock.local_addr().unwrap();
        drop(dead_sock);

        let (b2_addr, _b2_rx, b2_task) = spawn_tagged_udp_echo(b"B2:").await;
        let up = Arc::new(
            Upstream::new(
                "udp_failover",
                &UpstreamConf {
                    addrs: vec![b2_addr.to_string()],
                    ..Default::default()
                },
                None,
            )
            .unwrap(),
        );
        let mut up_map = AHashMap::new();
        up_map.insert("udp_failover".to_string(), up.clone());

        let (log_tx, mut log_rx) = tokio::sync::mpsc::channel(8);
        let stream_name = format!("udp-send-abort-{}", std::process::id());
        let conf = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("udp_failover".to_string()),
            max_connections: Some(1),
            idle_timeout: Some(Duration::from_secs(30)),
            access_log: Some("{stream} {result}".to_string()),
            ..Default::default()
        };
        let state = UdpListenerState {
            name: stream_name.clone(),
            reuse_port: true,
            stream_provider: StaticStreams::new(&stream_name, &conf),
            upstream_provider: Arc::new(StaticUpstreams(up_map)),
            access_logger: Arc::new(ArcSwap::from_pointee(
                ActiveAccessLogger {
                    sink_key: None,
                    to_application: false,
                    sender: Some(log_tx),
                },
            )),
            active_sessions: Arc::new(AtomicUsize::new(0)),
            sessions: Arc::new(UdpSessionMap::new()),
            next_session_id: Arc::new(AtomicU64::new(1)),
            in_flight_tasks: Arc::new(AtomicUsize::new(0)),
            drain_notify: Arc::new(Notify::new()),
        };

        let listener = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();

        // Prepare a connected UDP socket with a pending `SO_ERROR` (ECONNREFUSED)
        // so the very next `send()` in `forward_existing_session` drains it and fails.
        let bad_up_sock =
            Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        bad_up_sock.connect(dead_addr).await.unwrap();
        bad_up_sock.send(b"prime-icmp").await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(1),
            bad_up_sock.ready(UPSTREAM_RECV_INTEREST),
        )
        .await
        .unwrap()
        .unwrap();

        let dead_up = make_upstream("dead_up", &[dead_addr.to_string()], None);
        let peer = dead_up.select_udp_peer(None, &[], false).unwrap();
        let active_guard =
            try_acquire_connection(&state.active_sessions, Some(1)).unwrap();
        let handle = Arc::new(UdpSessionHandle {
            id: 1,
            upstream_sock: bad_up_sock,
            backend_addr: dead_addr,
            backend_str: Arc::<str>::from(dead_addr.to_string()),
            upstream_name: "udp_failover".to_string(),
            proxy_header: None,
            tx_bytes: AtomicU64::new(4),
            last_activity_ms: AtomicU64::new(monotonic_ms()),
            gate: UdpSessionGate::new(1),
            aborted_upstream_error: AtomicBool::new(false),
            abort_notify: Notify::new(),
            active_guard: Mutex::new(Some(active_guard)),
        });
        assert_eq!(
            true,
            state
                .sessions
                .try_insert(client_addr, handle.clone(), Some(1))
        );
        let (stop_tx, shutdown) = tokio::sync::watch::channel(false);
        state.in_flight_tasks.fetch_add(1, Ordering::AcqRel);
        let reply_task =
            tokio::spawn(run_udp_session_replies(SessionReplyArgs {
                state: state.clone(),
                listener: Arc::downgrade(&listener),
                reply_source_ip: None,
                draining_bind_addr: None,
                client_addr,
                session: handle.clone(),
                lease: L4SessionLease::for_test(peer, 1),
                initial_runtime: Arc::new(
                    StreamRuntime::try_from_conf(&stream_name, &conf).unwrap(),
                ),
                shutdown: shutdown.clone(),
            }));

        // Let `run_udp_session_replies` park on `tokio::select!` first.
        tokio::task::yield_now().await;

        // `handle_datagram` reuses the existing session, hits ECONNREFUSED on
        // `send()`, wakes `reply_task` immediately, releases `max_connections = 1`,
        // and fails over to `b2` via `handle_new_session`.
        state
            .handle_datagram(
                &listener,
                listener.local_addr().ok(),
                None,
                &shutdown,
                client_addr,
                b"failover-msg",
            )
            .await;

        // Old reply task finished immediately with `"upstream_error"` (not 30s timeout).
        tokio::time::timeout(Duration::from_millis(500), reply_task)
            .await
            .expect("aborted reply task must wake immediately")
            .unwrap();
        let log1 = String::from_utf8(
            tokio::time::timeout(Duration::from_millis(500), log_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(log1.contains("upstream_error"), "{log1}");

        // Client receives echoed reply from healthy backend 2!
        let mut buf = [0u8; 128];
        let (n, _) = tokio::time::timeout(
            Duration::from_secs(1),
            client.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(b"B2:failover-msg", &buf[..n]);
        assert_eq!(1, state.active_sessions.load(Ordering::Acquire));

        let _ = stop_tx.send(true);
        drain_in_flight_sessions(
            &state.in_flight_tasks,
            &state.drain_notify,
            Duration::from_secs(1),
        )
        .await;
        b2_task.abort();
    }

    #[tokio::test]
    async fn test_udp_hash_ip_and_single_backend_fallback_exclude_dead_backend_on_redial()
     {
        use pingap_config::UpstreamConf;

        // (a) 2-backend primary `[dead_addr, live_addr]` under `algo = "hash:ip"`
        // where client IP deterministically hashes to `dead_addr` first.
        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let hash_up = Arc::new(
            Upstream::new(
                "hash_pri",
                &UpstreamConf {
                    addrs: vec![addr_a.to_string(), addr_b.to_string()],
                    algo: Some("hash:ip".to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap(),
        );
        let client_hash = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_hash_ip = client_hash.local_addr().unwrap().ip().to_string();
        let first = hash_up
            .select_udp_peer(Some(&client_hash_ip), &[], false)
            .unwrap()
            .addr_str
            .to_string();
        let (dead_addr_a, live_sock) = if first == addr_a.to_string() {
            drop(sock_a);
            (addr_a, sock_b)
        } else {
            drop(sock_b);
            (addr_b, sock_a)
        };
        let live_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            while let Ok((n, peer)) = live_sock.recv_from(&mut buf).await {
                let mut reply = b"LIVE:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = live_sock.send_to(&reply, peer).await;
            }
        });

        let mut map_hash = AHashMap::new();
        map_hash.insert("hash_pri".to_string(), hash_up);
        let conf_hash = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("hash_pri".to_string()),
            idle_timeout: Some(Duration::from_secs(10)),
            ..Default::default()
        };
        let sock_proxy_a =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let (proxy_hash_addr, stop_hash, _, task_hash) = spawn_udp_proxy(
            "udp-hash-redial",
            StaticStreams::new("udp-hash-redial", &conf_hash),
            Arc::new(StaticUpstreams(map_hash)),
            sock_proxy_a,
        );

        // Datagram 1 dials `dead_addr_a` (deterministically chosen by `hash:ip`);
        // wait briefly so ICMP ECONNREFUSED arrives and tears down the dead
        // session (or leaves SO_ERROR pending), then Datagram 2 must exclude
        // `dead_addr_a` and succeed via `live_addr`.
        client_hash
            .send_to(b"msg-1", proxy_hash_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        client_hash
            .send_to(b"msg-2", proxy_hash_addr)
            .await
            .unwrap();
        let mut buf = [0u8; 128];
        let (n, _) = tokio::time::timeout(
            Duration::from_secs(1),
            client_hash.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(b"LIVE:msg-2", &buf[..n]);
        let _ = dead_addr_a;
        let _ = stop_hash.send(true);
        let _ = task_hash.await;
        live_task.abort();

        // (b) 1-backend primary `[dead_addr]` + `fallback_upstream = [live_fallback]`:
        // second datagram excludes `dead_addr` and fails over to `fallback_upstream`.
        let dead_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr_b = dead_sock.local_addr().unwrap();
        drop(dead_sock);
        let (fb_addr, _fb_rx, fb_task) = spawn_tagged_udp_echo(b"FB:").await;
        let mut map_fb = AHashMap::new();
        map_fb.insert(
            "pri_single".to_string(),
            make_upstream("pri_single", &[dead_addr_b.to_string()], None),
        );
        map_fb.insert(
            "fb_single".to_string(),
            make_upstream("fb_single", &[fb_addr.to_string()], None),
        );
        let conf_fb = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("pri_single".to_string()),
            fallback_upstream: Some("fb_single".to_string()),
            idle_timeout: Some(Duration::from_secs(10)),
            ..Default::default()
        };
        let sock_proxy_b =
            bind_udp_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let (proxy_fb_addr, stop_fb, _, task_fb) = spawn_udp_proxy(
            "udp-single-fb",
            StaticStreams::new("udp-single-fb", &conf_fb),
            Arc::new(StaticUpstreams(map_fb)),
            sock_proxy_b,
        );

        let client_fb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_fb.send_to(b"probe-1", proxy_fb_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        client_fb.send_to(b"probe-2", proxy_fb_addr).await.unwrap();
        let (n_fb, _) = tokio::time::timeout(
            Duration::from_secs(1),
            client_fb.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(b"FB:probe-2", &buf[..n_fb]);

        let _ = stop_fb.send(true);
        let _ = task_fb.await;
        fb_task.abort();
    }

    #[tokio::test]
    async fn test_udp_dead_session_releases_max_connections_synchronously() {
        use pingap_config::UpstreamConf;

        let (live_addr, _live_rx, live_task) =
            spawn_tagged_udp_echo(b"REPLACED:").await;
        let dead_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_sock.local_addr().unwrap();
        drop(dead_sock);

        let up = Arc::new(
            Upstream::new(
                "udp_sync_slot",
                &UpstreamConf {
                    addrs: vec![dead_addr.to_string(), live_addr.to_string()],
                    algo: Some("hash:ip".to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap(),
        );
        let mut up_map = AHashMap::new();
        up_map.insert("udp_sync_slot".to_string(), up);

        let (log_tx, mut log_rx) = tokio::sync::mpsc::channel(8);
        let stream_name = format!("udp-sync-guard-{}", std::process::id());
        let conf = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("udp_sync_slot".to_string()),
            max_connections: Some(1),
            idle_timeout: Some(Duration::from_secs(30)),
            access_log: Some("{stream} {result}".to_string()),
            ..Default::default()
        };
        let state = UdpListenerState {
            name: stream_name.clone(),
            reuse_port: true,
            stream_provider: StaticStreams::new(&stream_name, &conf),
            upstream_provider: Arc::new(StaticUpstreams(up_map)),
            access_logger: Arc::new(ArcSwap::from_pointee(
                ActiveAccessLogger {
                    sink_key: None,
                    to_application: false,
                    sender: Some(log_tx),
                },
            )),
            active_sessions: Arc::new(AtomicUsize::new(0)),
            sessions: Arc::new(UdpSessionMap::new()),
            next_session_id: Arc::new(AtomicU64::new(1)),
            in_flight_tasks: Arc::new(AtomicUsize::new(0)),
            drain_notify: Arc::new(Notify::new()),
        };

        let listener = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();

        // Install a session holding the sole `max_connections = Some(1)` slot
        // whose gate is already closed (`!alive`), BEFORE the background reader
        // task gets a chance to run or drop its guard.
        let dead_up = make_upstream("dead_up", &[dead_addr.to_string()], None);
        let peer = dead_up.select_udp_peer(None, &[], false).unwrap();
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let active_guard =
            try_acquire_connection(&state.active_sessions, Some(1)).unwrap();
        let handle = Arc::new(UdpSessionHandle {
            id: 1,
            upstream_sock: sock,
            backend_addr: dead_addr,
            backend_str: Arc::<str>::from(dead_addr.to_string()),
            upstream_name: "udp_sync_slot".to_string(),
            proxy_header: None,
            tx_bytes: AtomicU64::new(4),
            last_activity_ms: AtomicU64::new(monotonic_ms()),
            gate: UdpSessionGate::new(1),
            aborted_upstream_error: AtomicBool::new(false),
            abort_notify: Notify::new(),
            active_guard: Mutex::new(Some(active_guard)),
        });
        handle.gate.close();
        assert_eq!(
            true,
            state
                .sessions
                .try_insert(client_addr, handle.clone(), Some(1))
        );
        let (stop_tx, shutdown) = tokio::sync::watch::channel(false);
        // Note: do NOT yield before `handle_datagram`; `reply_task` has not
        // even been polled once yet, proving `forward_existing_session` drops
        // `active_guard` synchronously without relying on `yield_now()`.
        state.in_flight_tasks.fetch_add(1, Ordering::AcqRel);
        let reply_task =
            tokio::spawn(run_udp_session_replies(SessionReplyArgs {
                state: state.clone(),
                listener: Arc::downgrade(&listener),
                reply_source_ip: None,
                draining_bind_addr: None,
                client_addr,
                session: handle,
                lease: L4SessionLease::for_test(peer, 1),
                initial_runtime: Arc::new(
                    StreamRuntime::try_from_conf(&stream_name, &conf).unwrap(),
                ),
                shutdown: shutdown.clone(),
            }));

        state
            .handle_datagram(
                &listener,
                listener.local_addr().ok(),
                None,
                &shutdown,
                client_addr,
                b"replace-now",
            )
            .await;

        let mut buf = [0u8; 128];
        let (n, _) = tokio::time::timeout(
            Duration::from_secs(1),
            client.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(b"REPLACED:replace-now", &buf[..n]);
        assert_eq!(1, state.active_sessions.load(Ordering::Acquire));

        tokio::time::timeout(Duration::from_millis(500), reply_task)
            .await
            .unwrap()
            .unwrap();
        while let Ok(line) = log_rx.try_recv() {
            let s = String::from_utf8(line.to_vec()).unwrap();
            assert!(!s.contains("max_connections"), "{s}");
        }

        let _ = stop_tx.send(true);
        drain_in_flight_sessions(
            &state.in_flight_tasks,
            &state.drain_notify,
            Duration::from_secs(1),
        )
        .await;
        live_task.abort();
    }

    #[tokio::test]
    async fn test_udp_clean_close_does_not_exclude_backend_and_remove_and_record_is_atomic()
     {
        use pingap_config::UpstreamConf;

        // 1. Clean gate close (`try_close_on_responses`) must synchronously free
        //    `active_guard` under `max_connections = Some(1)` WITHOUT excluding
        //    the healthy hashed backend `b1`.
        let (addr_1, _rx_1, task_1) = spawn_tagged_udp_echo(b"B1:").await;
        let (addr_2, _rx_2, task_2) = spawn_tagged_udp_echo(b"B2:").await;
        let up = Arc::new(
            Upstream::new(
                "udp_clean_close",
                &UpstreamConf {
                    addrs: vec![addr_1.to_string(), addr_2.to_string()],
                    algo: Some("hash:ip".to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap(),
        );
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let client_ip = client_addr.ip().to_string();
        let hashed_first = up
            .select_udp_peer(Some(&client_ip), &[], false)
            .unwrap()
            .addr_str
            .to_string();
        let (expected_tag, hashed_addr) = if hashed_first == addr_1.to_string()
        {
            (b"B1:", addr_1)
        } else {
            (b"B2:", addr_2)
        };

        let mut up_map = AHashMap::new();
        up_map.insert("udp_clean_close".to_string(), up.clone());

        let (log_tx, mut log_rx) = tokio::sync::mpsc::channel(8);
        let stream_name = format!("udp-clean-close-{}", std::process::id());
        let conf = StreamConf {
            addr: "127.0.0.1:0".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("udp_clean_close".to_string()),
            max_connections: Some(1),
            udp_responses: Some(1),
            idle_timeout: Some(Duration::from_secs(30)),
            access_log: Some("{stream} {result}".to_string()),
            ..Default::default()
        };
        let state = UdpListenerState {
            name: stream_name.clone(),
            reuse_port: true,
            stream_provider: StaticStreams::new(&stream_name, &conf),
            upstream_provider: Arc::new(StaticUpstreams(up_map)),
            access_logger: Arc::new(ArcSwap::from_pointee(
                ActiveAccessLogger {
                    sink_key: None,
                    to_application: false,
                    sender: Some(log_tx),
                },
            )),
            active_sessions: Arc::new(AtomicUsize::new(0)),
            sessions: Arc::new(UdpSessionMap::new()),
            next_session_id: Arc::new(AtomicU64::new(1)),
            in_flight_tasks: Arc::new(AtomicUsize::new(0)),
            drain_notify: Arc::new(Notify::new()),
        };

        let listener = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer = up.select_udp_peer(Some(&client_ip), &[], false).unwrap();
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let active_guard =
            try_acquire_connection(&state.active_sessions, Some(1)).unwrap();
        let handle = Arc::new(UdpSessionHandle {
            id: 1,
            upstream_sock: sock,
            backend_addr: hashed_addr,
            backend_str: Arc::<str>::from(hashed_first.clone()),
            upstream_name: "udp_clean_close".to_string(),
            proxy_header: None,
            tx_bytes: AtomicU64::new(4),
            last_activity_ms: AtomicU64::new(monotonic_ms()),
            gate: UdpSessionGate::new(1),
            aborted_upstream_error: AtomicBool::new(false),
            abort_notify: Notify::new(),
            active_guard: Mutex::new(Some(active_guard)),
        });
        assert_eq!(true, handle.gate.try_close_on_responses(1, 1));
        assert_eq!(
            true,
            state
                .sessions
                .try_insert(client_addr, handle.clone(), Some(1))
        );
        let (stop_tx, shutdown) = tokio::sync::watch::channel(false);
        state.in_flight_tasks.fetch_add(1, Ordering::AcqRel);
        let reply_task =
            tokio::spawn(run_udp_session_replies(SessionReplyArgs {
                state: state.clone(),
                listener: Arc::downgrade(&listener),
                reply_source_ip: None,
                draining_bind_addr: None,
                client_addr,
                session: handle,
                lease: L4SessionLease::for_test(peer, 1),
                initial_runtime: Arc::new(
                    StreamRuntime::try_from_conf(&stream_name, &conf).unwrap(),
                ),
                shutdown: shutdown.clone(),
            }));

        state
            .handle_datagram(
                &listener,
                listener.local_addr().ok(),
                None,
                &shutdown,
                client_addr,
                b"clean-next",
            )
            .await;

        let mut buf = [0u8; 128];
        let (n, _) = tokio::time::timeout(
            Duration::from_secs(1),
            client.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        let mut expected_reply = expected_tag.to_vec();
        expected_reply.extend_from_slice(b"clean-next");
        assert_eq!(expected_reply.as_slice(), &buf[..n]);
        while let Ok(line) = log_rx.try_recv() {
            let s = String::from_utf8(line.to_vec()).unwrap();
            assert!(!s.contains("max_connections"), "{s}");
            assert!(!s.contains("upstream_error"), "{s}");
        }

        // 2. `remove_and_record_failed` atomically inserts `recent_failed` only
        //    when it removes the matching `session_id`; stale `session_id` is a no-op.
        let sock_atom = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let make_map_handle = |id: u64, backend: &str| {
            Arc::new(UdpSessionHandle {
                id,
                upstream_sock: sock_atom.clone(),
                backend_addr: addr_1,
                backend_str: Arc::<str>::from(backend),
                upstream_name: "udp_clean_close".to_string(),
                proxy_header: None,
                tx_bytes: AtomicU64::new(0),
                last_activity_ms: AtomicU64::new(monotonic_ms()),
                gate: UdpSessionGate::new(1),
                aborted_upstream_error: AtomicBool::new(false),
                abort_notify: Notify::new(),
                active_guard: Mutex::new(None),
            })
        };
        let map = UdpSessionMap::new();
        let c_atom: SocketAddr = "127.0.0.1:49999".parse().unwrap();
        assert_eq!(
            true,
            map.try_insert(c_atom, make_map_handle(10, "127.0.0.1:1001"), None)
        );
        // Stale id=9 does not remove id=10 or record `recent_failed`.
        assert_eq!(
            false,
            map.remove_and_record_failed(
                c_atom,
                9,
                Some((
                    "udp_clean_close".to_string(),
                    Arc::<str>::from("127.0.0.1:9999"),
                )),
            )
        );
        assert_eq!(true, map.contains_key(c_atom));
        assert_eq!(None, map.take_recent_failed(c_atom));

        // Matching id=10 removes and records `recent_failed` under the same lock.
        assert_eq!(
            true,
            map.remove_and_record_failed(
                c_atom,
                10,
                Some((
                    "udp_clean_close".to_string(),
                    Arc::<str>::from("127.0.0.1:1001"),
                )),
            )
        );
        assert_eq!(false, map.contains_key(c_atom));
        let recorded = map.take_recent_failed(c_atom).unwrap();
        assert_eq!("udp_clean_close", recorded.0);
        assert_eq!("127.0.0.1:1001", &*recorded.1);
        assert_eq!(None, map.take_recent_failed(c_atom));

        // Stale task exit after replacement session id=11 inserted must not record.
        assert_eq!(
            true,
            map.try_insert(c_atom, make_map_handle(11, "127.0.0.1:1002"), None)
        );
        assert_eq!(
            false,
            map.remove_and_record_failed(
                c_atom,
                10,
                Some((
                    "udp_clean_close".to_string(),
                    Arc::<str>::from("127.0.0.1:1001"),
                )),
            )
        );
        assert_eq!(true, map.contains_key(c_atom));
        assert_eq!(None, map.take_recent_failed(c_atom));

        let _ = stop_tx.send(true);
        let _ =
            tokio::time::timeout(Duration::from_millis(500), reply_task).await;
        drain_in_flight_sessions(
            &state.in_flight_tasks,
            &state.drain_notify,
            Duration::from_secs(1),
        )
        .await;
        task_1.abort();
        task_2.abort();
    }
}
