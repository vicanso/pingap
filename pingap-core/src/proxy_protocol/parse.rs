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

use super::encode::{
    MAX_PROXY_PROTOCOL_HEADER_LEN, V1_PREFIX, V2_FIXED_LEN, V2_SIGNATURE,
};
use super::tlv::{ProxyProtocolTlvs, parse_v2_tlvs};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::{Instant, timeout_at};

/// Deadlines for reading an inbound PROXY protocol header prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyProtocolTimeouts {
    /// Maximum wait for the first byte from a trusted proxy (default: 60s).
    pub first_byte: Duration,
    /// Maximum wait for the rest of the header once bytes have arrived (default: 5s).
    pub rest: Duration,
}

impl ProxyProtocolTimeouts {
    /// Default listener timeouts (`first_byte = 60s`, `rest = 5s`).
    pub const DEFAULT: Self = Self {
        first_byte: Duration::from_secs(60),
        rest: Duration::from_secs(5),
    };
}

impl Default for ProxyProtocolTimeouts {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Client address attribution decoded from an inbound PROXY protocol v1 or v2 header.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ProxyHeaderAddress {
    /// Forwarded client source address (`TCP4`/`TCP6` or v2 `PROXY` `AF_INET`/`AF_INET6`).
    Proxied(SocketAddr),
    /// Proxy-local connection (`UNKNOWN`, v2 `LOCAL`, `AF_UNSPEC`, or `AF_UNIX`);
    /// listeners retain the underlying socket's peer address.
    Local,
}

/// Outcome of parsing an inbound PROXY protocol v1 or v2 connection prefix.
#[derive(Debug, PartialEq, Eq)]
pub enum ParsedProxyHeader {
    /// Prefix matches v1 or v2 so far; more bytes are required.
    Incomplete,
    /// Connection does not begin with a PROXY v1 or v2 signature.
    Absent,
    /// Complete header of `len` bytes with decoded addressing and optional TLVs.
    Header {
        /// Resolved client address semantics.
        address: ProxyHeaderAddress,
        /// Exact header byte length consumed from the input buffer.
        len: usize,
        /// Decoded PROXY v2 TLVs when non-empty (`None` for v1 or empty TLVs).
        tlvs: Option<Arc<ProxyProtocolTlvs>>,
    },
    /// Matches a PROXY prefix/signature but violates wire syntax or length rules.
    Invalid,
    /// Timed out before any byte arrived on the connection.
    Silent,
}

fn parse_v1_port(text: &str) -> Option<u16> {
    let plain = text.bytes().all(|byte| byte.is_ascii_digit())
        && (text.len() == 1 || !text.starts_with('0'));
    plain.then(|| text.parse::<u16>().ok()).flatten()
}

fn v1_family_matches(
    family: &str,
    source: IpAddr,
    destination: IpAddr,
) -> bool {
    match family {
        "TCP4" => source.is_ipv4() && destination.is_ipv4(),
        "TCP6" => source.is_ipv6() && destination.is_ipv6(),
        _ => false,
    }
}

/// `PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n`
fn parse_v1(buf: &[u8]) -> ParsedProxyHeader {
    let window = &buf[..buf.len().min(MAX_PROXY_PROTOCOL_HEADER_LEN)];
    let Some(end) = window.windows(2).position(|pair| pair == b"\r\n") else {
        return if buf.len() >= MAX_PROXY_PROTOCOL_HEADER_LEN {
            ParsedProxyHeader::Invalid
        } else {
            ParsedProxyHeader::Incomplete
        };
    };
    let len = end + 2;
    let Ok(line) = std::str::from_utf8(&buf[V1_PREFIX.len()..end]) else {
        return ParsedProxyHeader::Invalid;
    };
    let mut parts = line.split(' ');
    let family = parts.next().unwrap_or_default();
    if family == "UNKNOWN" {
        return ParsedProxyHeader::Header {
            address: ProxyHeaderAddress::Local,
            len,
            tlvs: None,
        };
    }
    let source = parts.next().and_then(|ip| ip.parse::<IpAddr>().ok());
    let destination = parts.next().and_then(|ip| ip.parse::<IpAddr>().ok());
    let source_port = parts.next().and_then(parse_v1_port);
    let destination_port = parts.next().and_then(parse_v1_port);
    let (Some(source), Some(destination), Some(port), Some(_), None) = (
        source,
        destination,
        source_port,
        destination_port,
        parts.next(),
    ) else {
        return ParsedProxyHeader::Invalid;
    };
    if !v1_family_matches(family, source, destination) {
        return ParsedProxyHeader::Invalid;
    }
    ParsedProxyHeader::Header {
        address: ProxyHeaderAddress::Proxied(SocketAddr::new(source, port)),
        len,
        tlvs: None,
    }
}

fn opt_tlvs(tlv_bytes: &[u8]) -> Option<Option<Arc<ProxyProtocolTlvs>>> {
    let parsed = parse_v2_tlvs(tlv_bytes)?;
    Some((!parsed.is_empty()).then(|| Arc::new(parsed)))
}

fn parse_v2_tcp4(
    addresses: &[u8],
) -> Option<(ProxyHeaderAddress, Option<Arc<ProxyProtocolTlvs>>)> {
    let block = addresses.get(..12)?;
    let ip = Ipv4Addr::new(block[0], block[1], block[2], block[3]);
    let port = u16::from_be_bytes([block[8], block[9]]);
    let tlvs = opt_tlvs(&addresses[12..])?;
    Some((
        ProxyHeaderAddress::Proxied(SocketAddr::new(IpAddr::V4(ip), port)),
        tlvs,
    ))
}

fn parse_v2_tcp6(
    addresses: &[u8],
) -> Option<(ProxyHeaderAddress, Option<Arc<ProxyProtocolTlvs>>)> {
    let block = addresses.get(..36)?;
    let mut ip = [0u8; 16];
    ip.copy_from_slice(&block[..16]);
    let port = u16::from_be_bytes([block[32], block[33]]);
    let tlvs = opt_tlvs(&addresses[36..])?;
    Some((
        ProxyHeaderAddress::Proxied(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::from(ip)),
            port,
        )),
        tlvs,
    ))
}

fn parse_v2_unix(
    addresses: &[u8],
) -> Option<(ProxyHeaderAddress, Option<Arc<ProxyProtocolTlvs>>)> {
    let tlvs = if let Some(tlv_bytes) = addresses.get(216..) {
        opt_tlvs(tlv_bytes)?
    } else if addresses.is_empty() {
        None
    } else {
        return None;
    };
    Some((ProxyHeaderAddress::Local, tlvs))
}

fn parse_v2_local(
    family: u8,
    addresses: &[u8],
) -> Option<(ProxyHeaderAddress, Option<Arc<ProxyProtocolTlvs>>)> {
    if addresses.is_empty() {
        return Some((ProxyHeaderAddress::Local, None));
    }
    let addr_len = match family {
        1 => 12,
        2 => 36,
        3 => 216,
        _ => 0,
    };
    let tlv_bytes = addresses.get(addr_len..)?;
    Some((ProxyHeaderAddress::Local, opt_tlvs(tlv_bytes)?))
}

fn parse_v2_payload(
    command: u8,
    family: u8,
    addresses: &[u8],
) -> Option<(ProxyHeaderAddress, Option<Arc<ProxyProtocolTlvs>>)> {
    match (command, family) {
        (0, family) => parse_v2_local(family, addresses),
        (1, 1) => parse_v2_tcp4(addresses),
        (1, 2) => parse_v2_tcp6(addresses),
        (1, 0) => Some((ProxyHeaderAddress::Local, opt_tlvs(addresses)?)),
        (1, 3) => parse_v2_unix(addresses),
        _ => None,
    }
}

fn parse_v2(buf: &[u8]) -> ParsedProxyHeader {
    if buf.len() < V2_FIXED_LEN {
        return ParsedProxyHeader::Incomplete;
    }
    let version = buf[12] >> 4;
    let command = buf[12] & 0x0f;
    let family = buf[13] >> 4;
    let len = V2_FIXED_LEN + u16::from_be_bytes([buf[14], buf[15]]) as usize;
    if version != 2 || command > 1 {
        return ParsedProxyHeader::Invalid;
    }
    if buf.len() < len {
        return ParsedProxyHeader::Incomplete;
    }
    let addresses = &buf[V2_FIXED_LEN..len];
    let Some((address, tlvs)) = parse_v2_payload(command, family, addresses)
    else {
        return ParsedProxyHeader::Invalid;
    };
    ParsedProxyHeader::Header { address, len, tlvs }
}

fn starts_with_prefix(buf: &[u8], signature: &[u8]) -> bool {
    let len = buf.len().min(signature.len());
    buf[..len] == signature[..len]
}

/// Parses `buf` synchronously as the leading bytes of an inbound connection.
#[must_use]
pub fn parse_proxy_header(buf: &[u8]) -> ParsedProxyHeader {
    if starts_with_prefix(buf, V2_SIGNATURE) {
        if buf.len() < V2_SIGNATURE.len() {
            return ParsedProxyHeader::Incomplete;
        }
        return parse_v2(buf);
    }
    if starts_with_prefix(buf, V1_PREFIX) {
        if buf.len() < V1_PREFIX.len() {
            return ParsedProxyHeader::Incomplete;
        }
        return parse_v1(buf);
    }
    ParsedProxyHeader::Absent
}

/// Reads from `reader` under `timeouts` until [`parse_proxy_header`] reaches a
/// decision, returning all raw bytes read together with the parsed outcome so
/// trailing payload bytes (`&read[len..]`) can be rewound onto the stream.
pub async fn read_proxy_header<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeouts: ProxyProtocolTimeouts,
) -> (Vec<u8>, ParsedProxyHeader) {
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 2048];
    let mut deadline = Instant::now() + timeouts.first_byte;
    loop {
        match parse_proxy_header(&buf) {
            ParsedProxyHeader::Incomplete => {},
            parsed => return (buf, parsed),
        }
        match timeout_at(deadline, reader.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => {
                if buf.is_empty() {
                    deadline = Instant::now() + timeouts.rest;
                }
                buf.extend_from_slice(&chunk[..n]);
            },
            Err(_) if buf.is_empty() => {
                return (buf, ParsedProxyHeader::Silent);
            },
            _ => return (buf, ParsedProxyHeader::Incomplete),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::encode::{
        ProxyProtocolVersion, new_proxy_protocol_header,
        new_udp_proxy_protocol_v2_header,
    };
    use super::super::tlv::{
        PP2_SUBTYPE_AWS_VPCE_ID, PP2_TYPE_ALPN, PP2_TYPE_AUTHORITY,
        PP2_TYPE_AWS, PP2_TYPE_NETNS, PP2_TYPE_UNIQUE_ID,
    };
    use super::*;
    use pretty_assertions::assert_eq;
    use tokio::io::AsyncWriteExt;

    fn addr(value: &str) -> SocketAddr {
        value.parse().unwrap()
    }

    fn tlv(tlv_type: u8, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 + value.len());
        out.push(tlv_type);
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
        out
    }

    fn v2_raw(command: u8, family: u8, addresses: &[u8]) -> Vec<u8> {
        let mut header = V2_SIGNATURE.to_vec();
        header.push(0x20 | command);
        header.push(family);
        header.extend_from_slice(&(addresses.len() as u16).to_be_bytes());
        header.extend_from_slice(addresses);
        header
    }

    fn v2_tcp4_with_tlv() -> Vec<u8> {
        let mut addresses = vec![192, 0, 2, 1, 198, 51, 100, 1];
        addresses.extend_from_slice(&56324u16.to_be_bytes());
        addresses.extend_from_slice(&443u16.to_be_bytes());
        addresses.extend_from_slice(&[0x04, 0x00, 0x02, 0xaa, 0xbb]);
        v2_raw(1, 0x11, &addresses)
    }

    fn proxied_addr(value: &str) -> ProxyHeaderAddress {
        ProxyHeaderAddress::Proxied(addr(value))
    }

    #[test]
    fn test_parse_v1() {
        let header = b"PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n";
        let mut buf = header.to_vec();
        buf.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(
            ParsedProxyHeader::Header {
                address: proxied_addr("192.0.2.1:56324"),
                len: header.len(),
                tlvs: None,
            },
            parse_proxy_header(&buf)
        );
        let header6 = b"PROXY TCP6 2001:db8::1 2001:db8::2 4000 443\r\n";
        let mut buf6 = header6.to_vec();
        buf6.extend_from_slice(b"rest");
        assert_eq!(
            ParsedProxyHeader::Header {
                address: proxied_addr("[2001:db8::1]:4000"),
                len: header6.len(),
                tlvs: None,
            },
            parse_proxy_header(&buf6)
        );
        for line in
            ["PROXY UNKNOWN\r\n", "PROXY UNKNOWN ffff::1 ffff::2 1 2\r\n"]
        {
            assert_eq!(
                ParsedProxyHeader::Header {
                    address: ProxyHeaderAddress::Local,
                    len: line.len(),
                    tlvs: None,
                },
                parse_proxy_header(line.as_bytes())
            );
        }

        for len in 0..header.len() {
            assert_eq!(
                ParsedProxyHeader::Incomplete,
                parse_proxy_header(&header[..len]),
                "{len}"
            );
        }
        for other in [
            &b"GET / HTTP/1.1\r\n"[..],
            b"PROXIED / HTTP/1.1\r\n",
            b"P0",
            b"\x16\x03\x01\x02\x00",
            b"\r\n\r\nGET",
        ] {
            assert_eq!(
                ParsedProxyHeader::Absent,
                parse_proxy_header(other),
                "{other:?}"
            );
        }

        for broken in [
            "PROXY TCP4 192.0.2.1 198.51.100.1 56324\r\n",
            "PROXY TCP4 192.0.2.1 198.51.100.1 56324 443 1\r\n",
            "PROXY TCP4 192.0.2.1 198.51.100.1 99999 443\r\n",
            "PROXY TCP4 2001:db8::1 2001:db8::2 4000 443\r\n",
            "PROXY TCP6 192.0.2.1 198.51.100.1 56324 443\r\n",
            "PROXY UDP4 192.0.2.1 198.51.100.1 56324 443\r\n",
            "PROXY TCP4 host 198.51.100.1 56324 443\r\n",
            "PROXY  TCP4 192.0.2.1 198.51.100.1 56324 443\r\n",
            "PROXY TCP4 192.0.2.1 198.51.100.1 +56324 443\r\n",
            "PROXY TCP4 192.0.2.1 198.51.100.1 056324 443\r\n",
            "PROXY TCP4 192.0.2.1 198.51.100.1 56324 \r\n",
        ] {
            assert_eq!(
                ParsedProxyHeader::Invalid,
                parse_proxy_header(broken.as_bytes()),
                "{broken}"
            );
        }
        let endless = format!("PROXY TCP4 {}", "1".repeat(200));
        assert_eq!(
            ParsedProxyHeader::Invalid,
            parse_proxy_header(endless.as_bytes())
        );
    }

    #[test]
    fn test_parse_v2() {
        let header = v2_tcp4_with_tlv();
        let mut buf = header.clone();
        buf.extend_from_slice(b"\x16\x03\x01");
        assert_eq!(
            ParsedProxyHeader::Header {
                address: proxied_addr("192.0.2.1:56324"),
                len: header.len(),
                tlvs: None,
            },
            parse_proxy_header(&buf)
        );
        for len in 0..header.len() {
            assert_eq!(
                ParsedProxyHeader::Incomplete,
                parse_proxy_header(&header[..len]),
                "{len}"
            );
        }

        let mut addresses = vec![0u8; 36];
        addresses[..16].copy_from_slice(
            &"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets(),
        );
        addresses[32..34].copy_from_slice(&4000u16.to_be_bytes());
        assert_eq!(
            ParsedProxyHeader::Header {
                address: proxied_addr("[2001:db8::1]:4000"),
                len: 52,
                tlvs: None,
            },
            parse_proxy_header(&v2_raw(1, 0x21, &addresses))
        );

        for (command, family, addr_len) in
            [(0, 0x00, 0), (0, 0x11, 12), (1, 0x00, 0), (1, 0x31, 216)]
        {
            let h = v2_raw(command, family, &vec![0u8; addr_len]);
            assert_eq!(
                ParsedProxyHeader::Header {
                    address: ProxyHeaderAddress::Local,
                    len: h.len(),
                    tlvs: None,
                },
                parse_proxy_header(&h),
                "{command} {family}"
            );
        }

        let mut wrong_version = v2_tcp4_with_tlv();
        wrong_version[12] = 0x11;
        assert_eq!(
            ParsedProxyHeader::Invalid,
            parse_proxy_header(&wrong_version)
        );
        assert_eq!(
            ParsedProxyHeader::Invalid,
            parse_proxy_header(&v2_raw(2, 0x11, &[0u8; 12]))
        );
        assert_eq!(
            ParsedProxyHeader::Invalid,
            parse_proxy_header(&v2_raw(1, 0x41, &[0u8; 12]))
        );
        assert_eq!(
            ParsedProxyHeader::Invalid,
            parse_proxy_header(&v2_raw(1, 0x11, &[0u8; 11]))
        );
        assert_eq!(
            ParsedProxyHeader::Invalid,
            parse_proxy_header(&v2_raw(1, 0x21, &[0u8; 35]))
        );
        assert_eq!(
            ParsedProxyHeader::Invalid,
            parse_proxy_header(&v2_raw(1, 0x31, &[0u8; 10]))
        );
    }

    #[test]
    fn test_parse_what_an_upstream_sends() {
        for version in [ProxyProtocolVersion::V1, ProxyProtocolVersion::V2] {
            for (source, destination, expected) in [
                ("192.0.2.1:56324", "198.51.100.1:443", "192.0.2.1:56324"),
                (
                    "[2001:db8::1]:4000",
                    "[2001:db8::2]:443",
                    "[2001:db8::1]:4000",
                ),
                (
                    "[::ffff:192.0.2.1]:56324",
                    "[::ffff:198.51.100.1]:443",
                    "192.0.2.1:56324",
                ),
                (
                    "192.0.2.1:56324",
                    "[2001:db8::2]:443",
                    "[::ffff:192.0.2.1]:56324",
                ),
            ] {
                let header = new_proxy_protocol_header(
                    version,
                    Some((addr(source), addr(destination))),
                );
                let mut buf = header.to_vec();
                buf.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
                assert_eq!(
                    ParsedProxyHeader::Header {
                        address: proxied_addr(expected),
                        len: header.len(),
                        tlvs: None,
                    },
                    parse_proxy_header(&buf),
                    "{version:?} {source} {destination}"
                );
            }
            let header = new_proxy_protocol_header(version, None);
            assert_eq!(
                ParsedProxyHeader::Header {
                    address: ProxyHeaderAddress::Local,
                    len: header.len(),
                    tlvs: None,
                },
                parse_proxy_header(&header),
                "{version:?}"
            );
        }

        // UDP v2 DGRAM header also decodes cleanly.
        let udp_hdr = new_udp_proxy_protocol_v2_header(Some((
            addr("192.0.2.10:5000"),
            addr("198.51.100.2:53"),
        )));
        assert_eq!(
            ParsedProxyHeader::Header {
                address: proxied_addr("192.0.2.10:5000"),
                len: udp_hdr.len(),
                tlvs: None,
            },
            parse_proxy_header(&udp_hdr)
        );
    }

    #[test]
    fn test_parse_v2_tlvs_across_families() {
        let mut raw_tlvs = Vec::new();
        raw_tlvs.extend_from_slice(&tlv(PP2_TYPE_ALPN, b"h2"));
        raw_tlvs
            .extend_from_slice(&tlv(PP2_TYPE_AUTHORITY, b"api.example.com"));
        raw_tlvs.extend_from_slice(&tlv(PP2_TYPE_UNIQUE_ID, b"req-xyz"));
        raw_tlvs.extend_from_slice(&tlv(
            PP2_TYPE_AWS,
            &[
                PP2_SUBTYPE_AWS_VPCE_ID,
                b'v',
                b'p',
                b'c',
                b'e',
                b'-',
                b'9',
                b'9',
                b'9',
            ],
        ));
        let expected = Arc::new(ProxyProtocolTlvs {
            alpn: Some("h2".to_string()),
            authority: Some("api.example.com".to_string()),
            unique_id: Some("req-xyz".to_string()),
            aws_vpce_id: Some("vpce-999".to_string()),
            ..Default::default()
        });

        let mut tcp4_payload = vec![192, 0, 2, 10, 198, 51, 100, 1];
        tcp4_payload.extend_from_slice(&44444u16.to_be_bytes());
        tcp4_payload.extend_from_slice(&443u16.to_be_bytes());
        tcp4_payload.extend_from_slice(&raw_tlvs);
        let tcp4 = v2_raw(1, 0x11, &tcp4_payload);
        assert_eq!(
            ParsedProxyHeader::Header {
                address: proxied_addr("192.0.2.10:44444"),
                len: tcp4.len(),
                tlvs: Some(expected.clone()),
            },
            parse_proxy_header(&tcp4)
        );

        let mut tcp6_payload = vec![0u8; 36];
        tcp6_payload[..16].copy_from_slice(
            &"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets(),
        );
        tcp6_payload[32..34].copy_from_slice(&5000u16.to_be_bytes());
        tcp6_payload.extend_from_slice(&tlv(PP2_TYPE_NETNS, b"netns-a"));
        let tcp6 = v2_raw(1, 0x21, &tcp6_payload);
        assert_eq!(
            ParsedProxyHeader::Header {
                address: proxied_addr("[2001:db8::2]:5000"),
                len: tcp6.len(),
                tlvs: Some(Arc::new(ProxyProtocolTlvs {
                    netns: Some("netns-a".to_string()),
                    ..Default::default()
                })),
            },
            parse_proxy_header(&tcp6)
        );

        for (command, family, prefix_len) in
            [(0, 0x00, 0), (1, 0x00, 0), (1, 0x31, 216)]
        {
            let mut body = vec![0u8; prefix_len];
            body.extend_from_slice(&raw_tlvs);
            let hdr = v2_raw(command, family, &body);
            assert_eq!(
                ParsedProxyHeader::Header {
                    address: ProxyHeaderAddress::Local,
                    len: hdr.len(),
                    tlvs: Some(expected.clone()),
                },
                parse_proxy_header(&hdr)
            );
        }

        let mut bad_payload = vec![192, 0, 2, 10, 198, 51, 100, 1];
        bad_payload.extend_from_slice(&44444u16.to_be_bytes());
        bad_payload.extend_from_slice(&443u16.to_be_bytes());
        bad_payload.extend_from_slice(&[PP2_TYPE_AUTHORITY, 0x00, 0x05, b'a']);
        assert_eq!(
            ParsedProxyHeader::Invalid,
            parse_proxy_header(&v2_raw(1, 0x11, &bad_payload))
        );
    }

    #[tokio::test]
    async fn test_read_proxy_header_duplex_silent_incomplete_and_absent() {
        // 1. First-byte timeout -> Silent with empty buffer.
        let (mut reader, _writer) = tokio::io::duplex(64);
        let (buf, parsed) = read_proxy_header(
            &mut reader,
            ProxyProtocolTimeouts {
                first_byte: Duration::from_millis(20),
                rest: Duration::from_secs(1),
            },
        )
        .await;
        assert!(buf.is_empty());
        assert_eq!(ParsedProxyHeader::Silent, parsed);

        // 2. Mid-header stall (partial prefix then rest timeout) -> Incomplete.
        let (mut reader, mut writer) = tokio::io::duplex(64);
        writer.write_all(b"PROXY TCP4 192.0.2.1").await.unwrap();
        let (buf, parsed) = read_proxy_header(
            &mut reader,
            ProxyProtocolTimeouts {
                first_byte: Duration::from_secs(1),
                rest: Duration::from_millis(20),
            },
        )
        .await;
        assert_eq!(b"PROXY TCP4 192.0.2.1", buf.as_slice());
        assert_eq!(ParsedProxyHeader::Incomplete, parsed);

        // 3. Mid-header EOF (truncated v2 header then closed) -> Incomplete.
        let (mut reader, mut writer) = tokio::io::duplex(64);
        writer.write_all(&V2_SIGNATURE[..8]).await.unwrap();
        drop(writer);
        let (buf, parsed) = read_proxy_header(
            &mut reader,
            ProxyProtocolTimeouts {
                first_byte: Duration::from_secs(1),
                rest: Duration::from_secs(1),
            },
        )
        .await;
        assert_eq!(&V2_SIGNATURE[..8], buf.as_slice());
        assert_eq!(ParsedProxyHeader::Incomplete, parsed);

        // 4. Non-PROXY HTTP bytes -> immediate Absent without waiting for timeout.
        let (mut reader, mut writer) = tokio::io::duplex(128);
        let http_bytes = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        writer.write_all(http_bytes).await.unwrap();
        let (buf, parsed) = tokio::time::timeout(
            Duration::from_millis(250),
            read_proxy_header(
                &mut reader,
                ProxyProtocolTimeouts {
                    first_byte: Duration::from_secs(10),
                    rest: Duration::from_secs(10),
                },
            ),
        )
        .await
        .expect("non-PROXY bytes must return immediately");
        assert_eq!(http_bytes.as_slice(), buf.as_slice());
        assert_eq!(ParsedProxyHeader::Absent, parsed);

        // 5. Leading 'P' matches v1 prefix until second byte arrives, then Absent.
        let (mut reader, mut writer) = tokio::io::duplex(64);
        tokio::spawn(async move {
            writer.write_all(b"P").await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            writer.write_all(b"OST / HTTP/1.1\r\n").await.unwrap();
        });
        let (buf, parsed) = read_proxy_header(
            &mut reader,
            ProxyProtocolTimeouts {
                first_byte: Duration::from_secs(1),
                rest: Duration::from_secs(1),
            },
        )
        .await;
        assert_eq!(b"POST / HTTP/1.1\r\n", buf.as_slice());
        assert_eq!(ParsedProxyHeader::Absent, parsed);
    }

    #[tokio::test]
    async fn test_read_proxy_header_duplex_fragmented_v1_and_v2_trailing_bytes()
    {
        // 1. Fragmented v1 header followed by trailing HTTP payload bytes.
        let v1_hdr = b"PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n";
        let trailing_http = b"GET /health HTTP/1.1\r\nHost: a\r\n\r\n";
        let (mut reader, mut writer) = tokio::io::duplex(256);
        tokio::spawn(async move {
            writer.write_all(&v1_hdr[..4]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            writer.write_all(&v1_hdr[4..25]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            writer.write_all(&v1_hdr[25..]).await.unwrap();
            writer.write_all(trailing_http).await.unwrap();
        });
        let (buf, parsed) = read_proxy_header(
            &mut reader,
            ProxyProtocolTimeouts {
                first_byte: Duration::from_secs(1),
                rest: Duration::from_secs(1),
            },
        )
        .await;
        assert_eq!(
            ParsedProxyHeader::Header {
                address: proxied_addr("192.0.2.1:56324"),
                len: v1_hdr.len(),
                tlvs: None,
            },
            parsed
        );
        assert_eq!(trailing_http.as_slice(), &buf[v1_hdr.len()..]);

        // 2. Fragmented v2 header with TLVs followed by trailing TLS bytes.
        let mut payload = vec![192, 0, 2, 10, 198, 51, 100, 1];
        payload.extend_from_slice(&44444u16.to_be_bytes());
        payload.extend_from_slice(&443u16.to_be_bytes());
        payload.extend_from_slice(&tlv(PP2_TYPE_ALPN, b"h2"));
        let v2_hdr = v2_raw(1, 0x11, &payload);
        let trailing_tls = b"\x16\x03\x01\x00\x05hello";

        let (mut reader, mut writer) = tokio::io::duplex(256);
        let v2_hdr_send = v2_hdr.clone();
        tokio::spawn(async move {
            writer.write_all(&v2_hdr_send[..6]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            writer.write_all(&v2_hdr_send[6..18]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            writer.write_all(&v2_hdr_send[18..]).await.unwrap();
            writer.write_all(trailing_tls).await.unwrap();
        });
        let (buf, parsed) = read_proxy_header(
            &mut reader,
            ProxyProtocolTimeouts {
                first_byte: Duration::from_secs(1),
                rest: Duration::from_secs(1),
            },
        )
        .await;
        assert_eq!(
            ParsedProxyHeader::Header {
                address: proxied_addr("192.0.2.10:44444"),
                len: v2_hdr.len(),
                tlvs: Some(Arc::new(ProxyProtocolTlvs {
                    alpn: Some("h2".to_string()),
                    ..Default::default()
                })),
            },
            parsed
        );
        assert_eq!(trailing_tls.as_slice(), &buf[v2_hdr.len()..]);
    }
}
