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

use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};

/// The names a configuration has for the versions, in lower case.
pub const PROXY_PROTOCOL_VERSIONS: [&str; 2] = ["v1", "v2"];

/// Maximum byte length of a version 1 or version 2 PROXY protocol header
/// written by [`new_proxy_protocol_header`].
pub const MAX_PROXY_PROTOCOL_HEADER_LEN: usize = 107;

pub(super) const V1_PREFIX: &[u8] = b"PROXY ";
pub(super) const V2_SIGNATURE: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
pub(super) const V2_FIXED_LEN: usize = 16;
/// Version 2 and the command: `LOCAL` for a connection of the proxy's
/// own, `PROXY` for one that is passed on.
pub(super) const V2_LOCAL: u8 = 0x20;
pub(super) const V2_PROXY: u8 = 0x21;
/// The address family and the transport: TCP/UDP over IPv4, TCP/UDP over IPv6.
pub(super) const V2_TCP4: u8 = 0x11;
const V2_UDP4: u8 = 0x12;
pub(super) const V2_TCP6: u8 = 0x21;
const V2_UDP6: u8 = 0x22;

/// A PROXY protocol header stored inline on the stack without heap allocation.
#[derive(Clone, Copy, Eq)]
pub struct ProxyProtocolHeader {
    buf: [u8; MAX_PROXY_PROTOCOL_HEADER_LEN],
    len: u8,
}

impl ProxyProtocolHeader {
    const fn empty() -> Self {
        Self {
            buf: [0u8; MAX_PROXY_PROTOCOL_HEADER_LEN],
            len: 0,
        }
    }

    fn from_slice(bytes: &[u8]) -> Self {
        let mut header = Self::empty();
        header.push_slice(bytes);
        header
    }

    fn push_slice(&mut self, bytes: &[u8]) {
        let start = self.len as usize;
        let count = bytes.len().min(MAX_PROXY_PROTOCOL_HEADER_LEN - start);
        self.buf[start..start + count].copy_from_slice(&bytes[..count]);
        self.len = (start + count) as u8;
    }

    fn push_byte(&mut self, byte: u8) {
        self.push_slice(&[byte]);
    }

    /// Returns the encoded header bytes.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }
}

impl std::fmt::Debug for ProxyProtocolHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.as_slice().fmt(f)
    }
}

impl std::ops::Deref for ProxyProtocolHeader {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[u8]> for ProxyProtocolHeader {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl PartialEq for ProxyProtocolHeader {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl PartialEq<[u8]> for ProxyProtocolHeader {
    fn eq(&self, other: &[u8]) -> bool {
        self.as_slice() == other
    }
}

impl PartialEq<&[u8]> for ProxyProtocolHeader {
    fn eq(&self, other: &&[u8]) -> bool {
        self.as_slice() == *other
    }
}

impl PartialEq<Vec<u8>> for ProxyProtocolHeader {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl PartialEq<ProxyProtocolHeader> for Vec<u8> {
    fn eq(&self, other: &ProxyProtocolHeader) -> bool {
        self.as_slice() == other.as_slice()
    }
}

struct HeaderWriter<'a>(&'a mut ProxyProtocolHeader);

impl std::fmt::Write for HeaderWriter<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.0.push_slice(s.as_bytes());
        Ok(())
    }
}

/// The form of the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProtocolVersion {
    /// A line of text: `PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n`.
    V1,
    /// The binary form.
    V2,
}

impl ProxyProtocolVersion {
    /// `v1` or `v2`, in any case. `None` for anything else.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "v1" => Some(Self::V1),
            "v2" => Some(Self::V2),
            _ => None,
        }
    }
}

/// Both ends in one family, which is all a header has room for: IPv4 where
/// both are, the IPv4-mapped addresses of a dual-stack socket included,
/// and IPv6 otherwise, with the IPv4 end mapped into it.
fn same_family(
    source: SocketAddr,
    destination: SocketAddr,
) -> (SocketAddr, SocketAddr) {
    let canonical = |addr: SocketAddr| {
        SocketAddr::new(addr.ip().to_canonical(), addr.port())
    };
    let (source, destination) = (canonical(source), canonical(destination));
    if source.is_ipv4() == destination.is_ipv4() {
        return (source, destination);
    }
    let mapped = |addr: SocketAddr| match addr.ip() {
        IpAddr::V4(ip) => {
            SocketAddr::new(IpAddr::V6(ip.to_ipv6_mapped()), addr.port())
        },
        IpAddr::V6(_) => addr,
    };
    (mapped(source), mapped(destination))
}

/// Writes an address as version 1 formats it directly into `out`. An IPv6
/// address is groups of hexadecimal digits there and nothing else: `Display`
/// ends an IPv4-mapped one in dotted decimals.
fn write_v1_ip(out: &mut ProxyProtocolHeader, ip: IpAddr) {
    let mut writer = HeaderWriter(out);
    match ip {
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => {
            let segments = v6.segments();
            let _ =
                write!(writer, "::ffff:{:x}:{:x}", segments[6], segments[7]);
        },
        _ => {
            let _ = write!(writer, "{ip}");
        },
    }
}

fn new_v1_header(
    source: SocketAddr,
    destination: SocketAddr,
) -> ProxyProtocolHeader {
    let mut header = ProxyProtocolHeader::empty();
    let family = if source.is_ipv4() {
        b"PROXY TCP4 ".as_slice()
    } else {
        b"PROXY TCP6 ".as_slice()
    };
    header.push_slice(family);
    write_v1_ip(&mut header, source.ip());
    header.push_byte(b' ');
    write_v1_ip(&mut header, destination.ip());
    let _ = write!(
        HeaderWriter(&mut header),
        " {} {}\r\n",
        source.port(),
        destination.port()
    );
    header
}

fn new_v2_header_with_proto(
    source: SocketAddr,
    destination: SocketAddr,
    v4_proto: u8,
    v6_proto: u8,
) -> ProxyProtocolHeader {
    let mut header = ProxyProtocolHeader::from_slice(V2_SIGNATURE);
    header.push_byte(V2_PROXY);
    match (source.ip(), destination.ip()) {
        (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) => {
            header.push_byte(v4_proto);
            header.push_slice(&12u16.to_be_bytes());
            header.push_slice(&src_ip.octets());
            header.push_slice(&dst_ip.octets());
        },
        (src_ip, dst_ip) => {
            // of one family by now: neither is IPv4
            header.push_byte(v6_proto);
            header.push_slice(&36u16.to_be_bytes());
            for ip in [src_ip, dst_ip] {
                if let IpAddr::V6(v6) = ip {
                    header.push_slice(&v6.octets());
                }
            }
        },
    }
    header.push_slice(&source.port().to_be_bytes());
    header.push_slice(&destination.port().to_be_bytes());
    header
}

fn new_v2_header(
    source: SocketAddr,
    destination: SocketAddr,
) -> ProxyProtocolHeader {
    new_v2_header_with_proto(source, destination, V2_TCP4, V2_TCP6)
}

fn new_v2_local_header() -> ProxyProtocolHeader {
    let mut header = ProxyProtocolHeader::from_slice(V2_SIGNATURE);
    // LOCAL, no family, nothing that follows
    header.push_slice(&[V2_LOCAL, 0, 0, 0]);
    header
}

/// The header a connection starts with, formatted inline without heap allocation.
///
/// `addresses` are where the client comes from and what of this proxy it
/// came to. `None` is for a connection that is made for nobody, a health
/// check: the backend is told to go by the connection itself (`LOCAL` in
/// version 2; version 1 has `UNKNOWN` for it).
///
/// A client that is passed on without an address to give would be
/// `PROXY` with no family in version 2, which is not written here: every
/// listener of this proxy is a TCP one, and its clients have addresses.
pub fn new_proxy_protocol_header(
    version: ProxyProtocolVersion,
    addresses: Option<(SocketAddr, SocketAddr)>,
) -> ProxyProtocolHeader {
    let addresses =
        addresses.map(|(source, destination)| same_family(source, destination));
    match (version, addresses) {
        (ProxyProtocolVersion::V1, None) => {
            ProxyProtocolHeader::from_slice(b"PROXY UNKNOWN\r\n")
        },
        (ProxyProtocolVersion::V1, Some((source, destination))) => {
            new_v1_header(source, destination)
        },
        (ProxyProtocolVersion::V2, None) => new_v2_local_header(),
        (ProxyProtocolVersion::V2, Some((source, destination))) => {
            new_v2_header(source, destination)
        },
    }
}

/// Formats a PROXY protocol v2 `DGRAM` header (`UDP4` / `UDP6`) inline without
/// heap allocation for outbound UDP stream datagrams.
///
/// When `addresses` is `Some((source, destination))`, emits a `PROXY` header
/// with `V2_UDP4` (`0x12`) or `V2_UDP6` (`0x22`), normalising mixed
/// IPv4/IPv6 pairs to IPv4-mapped IPv6 via [`same_family`]. When `None`,
/// emits a version 2 `LOCAL` header.
pub fn new_udp_proxy_protocol_v2_header(
    addresses: Option<(SocketAddr, SocketAddr)>,
) -> ProxyProtocolHeader {
    match addresses
        .map(|(source, destination)| same_family(source, destination))
    {
        None => new_v2_local_header(),
        Some((source, destination)) => {
            new_v2_header_with_proto(source, destination, V2_UDP4, V2_UDP6)
        },
    }
}

/// Whether `session`'s client TCP connection can carry another request after
/// this one finishes.
///
/// An upstream connection that starts with a per-client PROXY protocol header
/// is pinned to that client `(ip, port)` and cannot be handed to any other
/// client connection. When the downstream connection is closing after this
/// request (for example HTTP/1.0 without `Connection: keep-alive`, HTTP/1.1
/// with `Connection: close`, or a connection that has reached its keepalive
/// reuse limit), keeping the upstream connection in Pingora's shared idle pool
/// can never produce a hit and only evicts reusable pooled connections.
pub fn downstream_will_reuse(session: &pingora::proxy::Session) -> bool {
    match session.as_downstream() {
        pingora::protocols::http::ServerSession::H1(h1) => h1.will_keepalive(),
        pingora::protocols::http::ServerSession::H2(_) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    fn addr(value: &str) -> SocketAddr {
        value.parse().unwrap()
    }

    #[test]
    fn test_version() {
        assert_eq!(
            Some(ProxyProtocolVersion::V1),
            ProxyProtocolVersion::parse("v1")
        );
        assert_eq!(
            Some(ProxyProtocolVersion::V2),
            ProxyProtocolVersion::parse(" V2 ")
        );
        for other in ["", "1", "2", "v3", "true", "on"] {
            assert_eq!(None, ProxyProtocolVersion::parse(other), "{other}");
        }
        for name in PROXY_PROTOCOL_VERSIONS {
            assert_eq!(true, ProxyProtocolVersion::parse(name).is_some());
        }
    }

    #[test]
    fn test_header_v1() {
        assert_eq!(108, std::mem::size_of::<ProxyProtocolHeader>());
        let v1 = |source: &str, destination: &str| {
            String::from_utf8(
                new_proxy_protocol_header(
                    ProxyProtocolVersion::V1,
                    Some((addr(source), addr(destination))),
                )
                .to_vec(),
            )
            .unwrap()
        };
        assert_eq!(
            "PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n",
            v1("192.0.2.1:56324", "198.51.100.1:443")
        );
        assert_eq!(
            "PROXY TCP6 2001:db8::1 2001:db8::2 4000 443\r\n",
            v1("[2001:db8::1]:4000", "[2001:db8::2]:443")
        );
        // A dual-stack listener has IPv4 clients under mapped addresses:
        // they are IPv4 clients.
        assert_eq!(
            "PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n",
            v1("[::ffff:192.0.2.1]:56324", "[::ffff:198.51.100.1]:443")
        );
        // One end of each family: IPv6, and the mapped address in the
        // digits the specification has for one, not in dotted decimals.
        assert_eq!(
            "PROXY TCP6 ::ffff:c000:201 2001:db8::2 56324 443\r\n",
            v1("192.0.2.1:56324", "[2001:db8::2]:443")
        );
        assert_eq!(
            "PROXY TCP6 2001:db8::1 ::ffff:c633:6401 4000 443\r\n",
            v1("[2001:db8::1]:4000", "198.51.100.1:443")
        );
        // the longest there is fits the 107 bytes a reader allows for
        let longest = v1(
            "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe]:65535",
            "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffd]:65535",
        );
        assert_eq!(true, longest.len() <= 107, "{}", longest.len());

        assert_eq!(
            b"PROXY UNKNOWN\r\n".to_vec(),
            new_proxy_protocol_header(ProxyProtocolVersion::V1, None)
        );
    }

    #[test]
    fn test_header_v2() {
        let v2 = |source: &str, destination: &str| {
            new_proxy_protocol_header(
                ProxyProtocolVersion::V2,
                Some((addr(source), addr(destination))),
            )
        };
        let mut tcp4 = V2_SIGNATURE.to_vec();
        tcp4.extend_from_slice(&[0x21, 0x11, 0, 12]);
        tcp4.extend_from_slice(&[192, 0, 2, 1, 198, 51, 100, 1]);
        tcp4.extend_from_slice(&56324u16.to_be_bytes());
        tcp4.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(28, tcp4.len());
        assert_eq!(tcp4, v2("192.0.2.1:56324", "198.51.100.1:443"));
        assert_eq!(
            tcp4,
            v2("[::ffff:192.0.2.1]:56324", "[::ffff:198.51.100.1]:443")
        );

        let mut tcp6 = V2_SIGNATURE.to_vec();
        tcp6.extend_from_slice(&[0x21, 0x21, 0, 36]);
        tcp6.extend_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        tcp6.extend_from_slice(
            &"::ffff:198.51.100.1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        tcp6.extend_from_slice(&4000u16.to_be_bytes());
        tcp6.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(52, tcp6.len());
        // one end of each family
        assert_eq!(tcp6, v2("[2001:db8::1]:4000", "198.51.100.1:443"));

        let mut local = V2_SIGNATURE.to_vec();
        local.extend_from_slice(&[0x20, 0, 0, 0]);
        assert_eq!(
            local,
            new_proxy_protocol_header(ProxyProtocolVersion::V2, None)
        );
    }

    #[test]
    fn test_udp_header_v2() {
        let mut udp4 = V2_SIGNATURE.to_vec();
        udp4.extend_from_slice(&[0x21, V2_UDP4, 0, 12]);
        udp4.extend_from_slice(&[192, 0, 2, 1, 198, 51, 100, 1]);
        udp4.extend_from_slice(&53000u16.to_be_bytes());
        udp4.extend_from_slice(&53u16.to_be_bytes());
        assert_eq!(28, udp4.len());
        assert_eq!(
            udp4,
            new_udp_proxy_protocol_v2_header(Some((
                addr("192.0.2.1:53000"),
                addr("198.51.100.1:53")
            )))
        );

        let mut udp6 = V2_SIGNATURE.to_vec();
        udp6.extend_from_slice(&[0x21, V2_UDP6, 0, 36]);
        udp6.extend_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        udp6.extend_from_slice(
            &"::ffff:198.51.100.1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        udp6.extend_from_slice(&53000u16.to_be_bytes());
        udp6.extend_from_slice(&53u16.to_be_bytes());
        assert_eq!(52, udp6.len());
        assert_eq!(
            udp6,
            new_udp_proxy_protocol_v2_header(Some((
                addr("[2001:db8::1]:53000"),
                addr("198.51.100.1:53")
            )))
        );

        let mut local = V2_SIGNATURE.to_vec();
        local.extend_from_slice(&[V2_LOCAL, 0, 0, 0]);
        assert_eq!(local, new_udp_proxy_protocol_v2_header(None));
    }

    #[tokio::test]
    async fn test_downstream_will_reuse() {
        use pingora::proxy::Session;
        use tokio_test::io::Builder;

        let parse_session = async |raw: &'static [u8]| {
            let mock_io = Builder::new().read(raw).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            session
        };

        let h11_keepalive =
            parse_session(b"GET / HTTP/1.1\r\nHost: pp.test\r\n\r\n").await;
        assert_eq!(true, downstream_will_reuse(&h11_keepalive));

        let h11_close = parse_session(
            b"GET / HTTP/1.1\r\nHost: pp.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(false, downstream_will_reuse(&h11_close));

        let h10_default =
            parse_session(b"GET / HTTP/1.0\r\nHost: pp.test\r\n\r\n").await;
        assert_eq!(false, downstream_will_reuse(&h10_default));

        let h10_keepalive = parse_session(
            b"GET / HTTP/1.0\r\nHost: pp.test\r\nConnection: keep-alive\r\n\r\n",
        )
        .await;
        assert_eq!(true, downstream_will_reuse(&h10_keepalive));

        let mut h11_exhausted =
            parse_session(b"GET / HTTP/1.1\r\nHost: pp.test\r\n\r\n").await;
        h11_exhausted.set_keepalive_reuses_remaining(Some(0));
        assert_eq!(false, downstream_will_reuse(&h11_exhausted));
    }
}
