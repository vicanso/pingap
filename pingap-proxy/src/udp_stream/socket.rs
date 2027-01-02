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

use crate::Error;
use crate::stream::StreamRuntime;
use pingap_config::StreamConf;
use pingap_core::{
    ProxyProtocolHeader, ProxyProtocolVersion, unix_socket_path,
};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use tokio::io::Interest;
use tokio::net::UdpSocket;

type Result<T, E = Error> = std::result::Result<T, E>;

pub(super) const MAX_UDP_DATAGRAM_SIZE: usize = 65_535;
pub(super) const MAX_UDP_IPV4_PAYLOAD: usize = 65_507;
pub(super) const MAX_UDP_IPV6_PAYLOAD: usize = 65_527;

/// Connected upstream UDP sockets must wait on and clear both `READABLE` and
/// `ERROR`: on Linux `epoll`, ICMP Port/Host Unreachable (`ECONNREFUSED`,
/// `EHOSTUNREACH`) raises `EPOLLERR` (`Ready::ERROR`) without `EPOLLIN`, so
/// `UdpSocket::readable()` and `UdpSocket::try_recv()` (`Interest::READABLE`
/// only) never wake or drain `SO_ERROR`.
pub(super) const UPSTREAM_RECV_INTEREST: Interest =
    Interest::READABLE.add(Interest::ERROR);

pub(super) fn try_recv_connected_udp(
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

pub(crate) fn max_udp_payload(addr: SocketAddr) -> usize {
    if addr.ip().to_canonical().is_ipv4() {
        MAX_UDP_IPV4_PAYLOAD
    } else {
        MAX_UDP_IPV6_PAYLOAD
    }
}

pub(crate) fn is_emsgsize(err: &std::io::Error) -> bool {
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
pub(super) fn try_recv_udp_pktinfo(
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
pub(super) fn try_recv_udp_pktinfo(
    socket: &UdpSocket,
    buf: &mut [u8],
    fallback_local: Option<SocketAddr>,
) -> std::io::Result<(usize, SocketAddr, Option<SocketAddr>)> {
    let (n, client_addr) = socket.try_recv_from(buf)?;
    Ok((n, client_addr, fallback_local))
}

pub(super) async fn recv_udp_datagram(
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
pub(super) fn pktinfo_source_ip(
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

pub(super) fn try_send_udp_with_source(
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

pub(super) async fn send_udp_reply(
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

pub(super) async fn send_draining_udp_reply(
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

pub(crate) async fn bind_ephemeral_udp_socket(
    backend: SocketAddr,
) -> std::io::Result<UdpSocket> {
    let bind_addr = if backend.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    UdpSocket::bind(bind_addr).await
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

pub(crate) async fn send_udp_payload(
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
