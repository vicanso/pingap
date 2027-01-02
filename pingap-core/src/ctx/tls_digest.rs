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

use super::AddrStr;
use crate::{Ja4Fingerprint, ProxyProtocolTlvs, now_ms};
use bytes::BytesMut;
use pingora::protocols::{Digest, TimingDigest};
use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

// Constants for time conversions in milliseconds.
const SECOND: u64 = 1_000;
const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;

#[inline]
/// Format the duration in human readable format, checking smaller units first.
/// e.g., ms, s, m, h.
pub fn format_duration(buf: &mut BytesMut, ms: u64) {
    if ms < SECOND {
        // Format as milliseconds if less than a second.
        buf.extend_from_slice(itoa::Buffer::new().format(ms).as_bytes());
        buf.extend_from_slice(b"ms");
    } else if ms < MINUTE {
        // Format as seconds with one decimal place if less than a minute.
        buf.extend_from_slice(
            itoa::Buffer::new().format(ms / SECOND).as_bytes(),
        );
        let value = (ms % SECOND) / 100;
        if value != 0 {
            buf.extend_from_slice(b".");
            buf.extend_from_slice(itoa::Buffer::new().format(value).as_bytes());
        }
        buf.extend_from_slice(b"s");
    } else if ms < HOUR {
        // Format as minutes with one decimal place if less than an hour.
        buf.extend_from_slice(
            itoa::Buffer::new().format(ms / MINUTE).as_bytes(),
        );
        let value = ms % MINUTE * 10 / MINUTE;
        if value != 0 {
            buf.extend_from_slice(b".");
            buf.extend_from_slice(itoa::Buffer::new().format(value).as_bytes());
        }
        buf.extend_from_slice(b"m");
    } else {
        // Format as hours with one decimal place.
        buf.extend_from_slice(itoa::Buffer::new().format(ms / HOUR).as_bytes());
        let value = ms % HOUR * 10 / HOUR;
        if value != 0 {
            buf.extend_from_slice(b".");
            buf.extend_from_slice(itoa::Buffer::new().format(value).as_bytes());
        }
        buf.extend_from_slice(b"h");
    }
}

/// Information about a single client connection.
pub struct ConnectionInfo {
    /// A unique identifier for the connection.
    pub id: usize,
    /// The IP address of the client.
    pub client_ip: Option<AddrStr>,
    /// The remote address of the client connection.
    pub remote_addr: Option<AddrStr>,
    /// The remote port of the client connection.
    pub remote_port: Option<u16>,
    /// The server address the client connected to.
    pub server_addr: Option<AddrStr>,
    /// The server port the client connected to.
    pub server_port: Option<u16>,
    /// The TLS version used for the connection, if any.
    ///
    /// Stored as `Cow<'static, str>` so values borrowed from pingora's
    /// `SslDigest` (usually `&'static str`) do not allocate per request.
    pub tls_version: Option<Cow<'static, str>>,
    /// The TLS cipher used for the connection, if any.
    pub tls_cipher: Option<Cow<'static, str>>,
    /// The server name (SNI) the client sent in the TLS handshake, if any.
    /// Shared by every request on the connection.
    pub tls_server_name: Option<Arc<str>>,
    /// The JA4 fingerprint of the client's ClientHello, when the server
    /// collects it. Shared by every request on the connection.
    pub ja4: Option<Arc<Ja4Fingerprint>>,
    /// The certificate the client presented in the TLS handshake, on a
    /// server that asks for one (`tls_client_ca`). It was verified
    /// against that CA: a certificate that does not verify ends the
    /// handshake. Shared by every request on the connection.
    pub tls_client_cert: Option<Arc<TlsClientCert>>,
    /// Post-handshake TLS `Client Auth Policy` and `acme-tls/1` state captured
    /// once per connection and shared by every request on the connection.
    pub tls_handshake_state: TlsHandshakeState,
    /// TLVs extracted from an inbound PROXY protocol v2 header, if any.
    /// Shared by every request on the connection.
    pub proxy_protocol_tlvs: Option<Arc<ProxyProtocolTlvs>>,
    /// Indicates whether the connection was reused (e.g., HTTP keep-alive).
    pub reused: bool,
    /// 1-based HTTP/1.x request index on the current downstream keep-alive connection.
    pub requests_on_connection: u32,
    /// The ISO country code resolved for the client IP by a GeoIP plugin, if any.
    pub country: Option<AddrStr>,
}

impl Default for ConnectionInfo {
    fn default() -> Self {
        Self {
            id: 0,
            client_ip: None,
            remote_addr: None,
            remote_port: None,
            server_addr: None,
            server_port: None,
            tls_version: None,
            tls_cipher: None,
            tls_server_name: None,
            ja4: None,
            tls_client_cert: None,
            tls_handshake_state: TlsHandshakeState::NONE,
            proxy_protocol_tlvs: None,
            reused: false,
            requests_on_connection: 1,
            country: None,
        }
    }
}

/// What is told about the certificate of a client: enough to say who it
/// is to an upstream, a plugin or the access log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsClientCert {
    /// The subject, its parts in the order the certificate has them:
    /// `O=Example, CN=device-42`.
    pub subject: String,
    /// The SHA-256 of the certificate, in lower case hex.
    pub fingerprint: String,
    /// The serial number, in lower case hex.
    pub serial: String,
}

/// Opaque, bit-packed post-handshake `acme-tls/1` ALPN and `Client Auth Policy`
/// witness carried across HTTPS requests and terminated-TLS `Stream` sessions.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct TlsHandshakeState([u64; 2]);

impl TlsHandshakeState {
    const ACME_BIT: u64 = 1 << 63;
    const CERT_BIT: u64 = 1 << 62;
    const POLICY_HI_MASK: u64 = !(Self::ACME_BIT | Self::CERT_BIT);

    /// Plain connection or TLS handshake with neither `acme-tls/1` ALPN nor an
    /// active `Client Auth Policy`.
    pub const NONE: Self = Self([0, 0]);

    /// Handshake selected the `acme-tls/1` challenge ALPN protocol.
    pub const ACME_ALPN: Self = Self([Self::ACME_BIT, 0]);

    /// Encodes a `Client Auth Policy` SHA-256 digest together with whether a
    /// verified client certificate was presented during the handshake.
    #[inline]
    #[must_use]
    pub const fn from_policy_sha256(
        digest: [u8; 32],
        client_cert_verified: bool,
    ) -> Self {
        let mut hi = u64::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5],
            digest[6], digest[7],
        ]) & Self::POLICY_HI_MASK;
        let mut lo = u64::from_be_bytes([
            digest[8], digest[9], digest[10], digest[11], digest[12],
            digest[13], digest[14], digest[15],
        ]);
        if (hi | lo) == 0 {
            lo = 1;
        }
        if client_cert_verified {
            hi |= Self::CERT_BIT;
        }
        Self([hi, lo])
    }

    /// Returns a copy of this witness with the client-certificate-verified
    /// bit updated when a `Client Auth Policy` is bound (no-op otherwise).
    #[inline]
    #[must_use]
    pub const fn with_client_cert_verified(self, verified: bool) -> Self {
        if !self.has_client_auth_policy() {
            return self;
        }
        let hi = if verified {
            self.0[0] | Self::CERT_BIT
        } else {
            self.0[0] & !Self::CERT_BIT
        };
        Self([hi, self.0[1]])
    }

    /// Strips the client-certificate-verified bit while preserving any
    /// `acme-tls/1` marker or `Client Auth Policy` commitment.
    #[inline]
    #[must_use]
    pub const fn policy_commitment(self) -> Self {
        Self([self.0[0] & !Self::CERT_BIT, self.0[1]])
    }

    /// True when neither `acme-tls/1` nor a `Client Auth Policy` is recorded.
    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        (self.0[0] | self.0[1]) == 0
    }

    /// True when this handshake negotiated `acme-tls/1` ALPN.
    #[inline]
    #[must_use]
    pub const fn is_acme_alpn(self) -> bool {
        (self.0[0] & Self::ACME_BIT) != 0
    }

    /// True when a `Client Auth Policy` is bound to this handshake.
    #[inline]
    #[must_use]
    pub const fn has_client_auth_policy(self) -> bool {
        ((self.0[0] & Self::POLICY_HI_MASK) | self.0[1]) != 0
    }

    /// True when a verified client certificate was witnessed for the policy.
    #[inline]
    #[must_use]
    pub const fn client_cert_verified(self) -> bool {
        (self.0[0] & Self::CERT_BIT) != 0
    }

    /// Returns the raw two-word bit-packed representation.
    #[inline]
    #[must_use]
    pub const fn words(self) -> [u64; 2] {
        self.0
    }
}

impl fmt::Debug for TlsHandshakeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            f.write_str("TlsHandshakeState::NONE")
        } else if self.is_acme_alpn() {
            f.write_str("TlsHandshakeState::ACME_ALPN")
        } else {
            write!(
                f,
                "TlsHandshakeState::Policy({:016x}{:016x}, cert={})",
                self.0[0] & Self::POLICY_HI_MASK,
                self.0[1],
                self.client_cert_verified()
            )
        }
    }
}

/// What [`get_digest_detail`] reads from [`SslDigest::extension`]: the
/// server name (SNI) and the client certificate from the TLS handshake,
/// built once when the handshake finishes and shared across every
/// request on the connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsHandshakeInfo {
    /// The server name (SNI) the client sent in the ClientHello, if any.
    pub server_name: Option<Arc<str>>,
    /// The verified client certificate, on a server with `tls_client_ca`.
    pub client_cert: Option<Arc<TlsClientCert>>,
    /// Bit-packed `acme-tls/1` ALPN and `Client Auth Policy` witness.
    pub state: TlsHandshakeState,
}

/// All timing-related metrics for the request lifecycle.
// #[derive(Default)]
pub struct Timing {
    /// Timestamp in milliseconds when the request was created.
    pub created_at: Instant,
    /// Finalized request elapsed duration captured once at the start of `logging()`.
    pub completed_elapsed: Option<Duration>,
    /// The total duration of the client connection in milliseconds.
    /// May be large for reused connections.
    pub connection_duration: u64,
    /// Downstream TCP connection establishment timestamp in Unix milliseconds,
    /// captured when `connection_duration` is deferred lazily on HTTP/1.1.
    pub tcp_established_ms: u64,
    /// The duration of the TLS handshake with the client in milliseconds.
    pub tls_handshake: Option<i32>,
    /// The total duration to connect to the upstream server in milliseconds.
    pub upstream_connect: Option<i32>,
    /// The duration of the TCP connection to the upstream server in milliseconds.
    pub upstream_tcp_connect: Option<i32>,
    /// The duration of the TLS handshake with the upstream server in milliseconds.
    pub upstream_tls_handshake: Option<i32>,
    /// How long the upstream connect waited for an offload thread before it
    /// began, in milliseconds. Only present when
    /// `basic.upstream_connect_offload_*` is on; it separates scheduling
    /// delay in the offload pool from network latency.
    pub upstream_connect_offload_wait: Option<i32>,
    /// The duration the upstream server took to process the request in milliseconds.
    pub upstream_processing: Option<i32>,
    /// The duration from sending the request to receiving the upstream response in milliseconds.
    pub upstream_response: Option<i32>,
    /// From the upstream connection to the first chunk of the upstream's
    /// response body, in milliseconds: for a stream (server-sent events,
    /// the tokens of a model) the time to the first of it, which the
    /// response header, sent at once, does not tell.
    pub upstream_first_body: Option<i32>,
    /// The total duration of the upstream connection in milliseconds.
    pub upstream_connection_duration: Option<u64>,
    /// The duration of the cache lookup in milliseconds.
    pub cache_lookup: Option<i32>,
    /// The duration spent waiting for a cache lock in milliseconds.
    pub cache_lock: Option<i32>,
}

impl Timing {
    /// Creates a new [`Timing`] anchored at the current instant.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the finalized request elapsed duration recorded at the start
    /// of `logging()`, falling back to `self.created_at.elapsed()` earlier in
    /// the request lifecycle.
    #[inline]
    pub fn elapsed(&self) -> Duration {
        self.completed_elapsed
            .unwrap_or_else(|| self.created_at.elapsed())
    }

    #[inline]
    pub(crate) fn resolved_connection_duration(&self) -> u64 {
        if self.connection_duration > 0 {
            self.connection_duration
        } else if self.tcp_established_ms > 0 {
            now_ms().saturating_sub(self.tcp_established_ms)
        } else {
            0
        }
    }
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            created_at: Instant::now(),
            completed_elapsed: None,
            connection_duration: 0,
            tcp_established_ms: 0,
            tls_handshake: None,
            upstream_connect: None,
            upstream_tcp_connect: None,
            upstream_tls_handshake: None,
            upstream_connect_offload_wait: None,
            upstream_processing: None,
            upstream_response: None,
            upstream_first_body: None,
            upstream_connection_duration: None,
            cache_lookup: None,
            cache_lock: None,
        }
    }
}

/// Helper struct to store connection timing and TLS details
#[derive(Debug, Default)]
pub struct DigestDetail {
    /// A guess at reuse: the connection was established more than 100 ms
    /// before this request. It is only a guess - a slow client or a long TLS
    /// handshake trips it on a brand-new connection - so the proxy takes the
    /// exact keepalive signal pingora gives it for HTTP/1 and applies this
    /// only to HTTP/2, where streams share one connection with no signal.
    pub connection_reused: bool,
    /// Age of the connection in milliseconds, wall clock.
    pub connection_time: u64,
    /// Timestamp when TCP connection was established
    pub tcp_established: u64,
    /// Timestamp when TLS handshake completed
    pub tls_established: u64,
    /// TCP connect time in milliseconds, measured by pingora on a monotonic
    /// clock. Only a connection this side opened has one; an accepted
    /// connection reports `None`.
    pub tcp_connect: Option<u64>,
    /// TLS handshake time in milliseconds, measured by pingora on a monotonic
    /// clock around the handshake itself; `None` without TLS or when it was
    /// not measured.
    pub tls_handshake: Option<u64>,
    /// Time the connect spent queued for an offload thread, in milliseconds.
    /// `None` unless the connect was offloaded.
    pub connect_offload_wait: Option<u64>,
    /// TLS protocol version if using HTTPS
    pub tls_version: Option<Cow<'static, str>>,
    /// TLS cipher suite in use if using HTTPS
    pub tls_cipher: Option<Cow<'static, str>>,
    /// The server name (SNI) the peer sent in the TLS handshake, if any.
    pub tls_server_name: Option<Arc<str>>,
    /// The certificate of the peer, where the listener's handshake kept
    /// one for the connection.
    pub tls_client_cert: Option<Arc<TlsClientCert>>,
    /// Post-handshake `Client Auth Policy` and `acme-tls/1` witness extracted
    /// from [`TlsHandshakeInfo`].
    pub tls_handshake_state: TlsHandshakeState,
}

#[inline]
pub(crate) fn timing_to_ms(timing: Option<&Option<TimingDigest>>) -> u64 {
    match timing {
        Some(Some(item)) => item
            .established_ts
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64,
        _ => 0,
    }
}

/// Extracts timing and TLS information from connection digest.
/// Used for metrics and logging connection details.
#[inline]
pub fn get_digest_detail(digest: &Digest) -> DigestDetail {
    get_digest_detail_for(digest, true)
}

/// Extracts timing and TLS information from a connection digest, optionally
/// skipping the wall-clock `now_ms()` check when `measure_connection_time` is
/// `false` (for example on HTTP/1.1 where keepalive reuse is signaled directly).
#[inline]
pub fn get_digest_detail_for(
    digest: &Digest,
    measure_connection_time: bool,
) -> DigestDetail {
    let tcp_established = timing_to_ms(digest.timing_digest.first());
    let mut connection_time = 0;
    if measure_connection_time && tcp_established > 0 {
        let now = now_ms();
        if tcp_established < now {
            connection_time = now - tcp_established;
        }
    }
    let connection_reused = connection_time > 100;
    // The first entry is the transport layer, the last one the outermost
    // layer - the TLS session when there is one, otherwise the transport
    // layer again, which is why the handshake is only read under TLS.
    let tcp_connect = establishment_ms(digest.timing_digest.first());
    let connect_offload_wait = offload_wait_ms(digest.timing_digest.first());

    let Some(ssl_digest) = &digest.ssl_digest else {
        return DigestDetail {
            connection_reused,
            tcp_established,
            connection_time,
            tcp_connect,
            connect_offload_wait,
            ..Default::default()
        };
    };

    let handshake = ssl_digest.extension.get::<TlsHandshakeInfo>();
    DigestDetail {
        connection_reused,
        tcp_established,
        connection_time,
        tcp_connect,
        connect_offload_wait,
        tls_established: timing_to_ms(digest.timing_digest.last()),
        tls_handshake: establishment_ms(digest.timing_digest.last()),
        // Clone the Cow: Borrowed(&'static str) is allocation-free.
        tls_version: Some(ssl_digest.version.clone()),
        tls_cipher: Some(ssl_digest.cipher.clone()),
        // Made once, when the handshake was done: a request takes a
        // reference to it.
        tls_server_name: handshake.and_then(|h| h.server_name.clone()),
        tls_client_cert: handshake.and_then(|h| h.client_cert.clone()).or_else(
            || ssl_digest.extension.get::<Arc<TlsClientCert>>().cloned(),
        ),
        tls_handshake_state: handshake
            .map_or(TlsHandshakeState::NONE, |h| h.state),
    }
}

/// The layer's own establishment time, when pingora measured it.
fn establishment_ms(timing: Option<&Option<TimingDigest>>) -> Option<u64> {
    timing
        .and_then(|item| item.as_ref())
        .and_then(|item| item.establishment_duration)
        .map(|duration| duration.as_millis() as u64)
}

/// How long the transport connect waited for an offload thread, when it was
/// offloaded at all.
fn offload_wait_ms(timing: Option<&Option<TimingDigest>>) -> Option<u64> {
    timing
        .and_then(|item| item.as_ref())
        .and_then(|item| item.offload_wait_duration)
        .map(|duration| duration.as_millis() as u64)
}

impl super::Ctx {
    /// Updates the upstream timing from the digest.
    #[inline]
    pub fn update_upstream_timing_from_digest(
        &mut self,
        digest: &Digest,
        reused: bool,
    ) {
        let detail = get_digest_detail(digest);
        self.timing.upstream_connection_duration = Some(detail.connection_time);
        if reused {
            return;
        }

        // pingora times each layer on a monotonic clock: the TCP connect on
        // the transport entry, the handshake on the TLS entry. Prefer those.
        if let Some(tcp_connect) = detail.tcp_connect {
            self.timing.upstream_tcp_connect = Some(tcp_connect as i32);
            self.timing.upstream_tls_handshake =
                detail.tls_handshake.map(|value| value as i32);
            self.timing.upstream_connect_offload_wait =
                detail.connect_offload_wait.map(|value| value as i32);
            return;
        }

        // Fallback for a stream that carries no measurement: split pingap's
        // own end-to-end connect timer by the wall-clock gap between the
        // layers' timestamps. Coarser, and the TCP share also absorbs
        // whatever the connector did around the connect.
        let upstream_connect_time =
            self.timing.upstream_connect.unwrap_or_default();
        let mut upstream_tcp_connect = upstream_connect_time;
        if detail.tls_established > detail.tcp_established {
            let latency =
                (detail.tls_established - detail.tcp_established) as i32;
            upstream_tcp_connect -= latency;
            self.timing.upstream_tls_handshake = Some(latency);
        }
        if upstream_tcp_connect > 0 {
            self.timing.upstream_tcp_connect = Some(upstream_tcp_connect);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::Ctx;
    use pingora::protocols::tls::{SslDigest, SslDigestExtension};
    use pretty_assertions::assert_eq;

    #[test]
    fn test_format_duration() {
        let mut buf = BytesMut::new();
        format_duration(&mut buf, (3600 + 3500) * 1000);
        assert_eq!(b"1.9h", buf.as_ref());

        buf = BytesMut::new();
        format_duration(&mut buf, (3600 + 1800) * 1000);
        assert_eq!(b"1.5h", buf.as_ref());

        buf = BytesMut::new();
        format_duration(&mut buf, (3600 + 100) * 1000);
        assert_eq!(b"1h", buf.as_ref());

        buf = BytesMut::new();
        format_duration(&mut buf, (60 + 50) * 1000);
        assert_eq!(b"1.8m", buf.as_ref());

        buf = BytesMut::new();
        format_duration(&mut buf, (60 + 2) * 1000);
        assert_eq!(b"1m", buf.as_ref());

        buf = BytesMut::new();
        format_duration(&mut buf, 1000);
        assert_eq!(b"1s", buf.as_ref());

        buf = BytesMut::new();
        format_duration(&mut buf, 512);
        assert_eq!(b"512ms", buf.as_ref());

        buf = BytesMut::new();
        format_duration(&mut buf, 1112);
        assert_eq!(b"1.1s", buf.as_ref());
    }

    #[test]
    fn test_get_digest_detail() {
        let mut digest = Digest::default();
        let detail = get_digest_detail(&digest);
        assert_eq!(detail.connection_reused, false);
        assert_eq!(detail.connection_time, 0);
        assert_eq!(detail.tcp_established, 0);
        assert_eq!(detail.tls_established, 0);
        assert_eq!(detail.tls_version, None);
        assert_eq!(detail.tls_cipher, None);

        digest.timing_digest.push(Some(TimingDigest {
            established_ts: SystemTime::UNIX_EPOCH
                .checked_add(Duration::from_secs(5))
                .unwrap(),
            ..Default::default()
        }));
        digest.timing_digest.push(Some(TimingDigest {
            established_ts: SystemTime::UNIX_EPOCH
                .checked_add(Duration::from_secs(3))
                .unwrap(),
            ..Default::default()
        }));
        digest.ssl_digest = Some(Arc::new(SslDigest {
            version: "1.3".into(),
            cipher: "123".into(),
            organization: Some("cloudflare".to_string()),
            serial_number: Some(
                "0x00000000000000000000000000000abc".to_string(),
            ),
            cert_digest: vec![],
            extension: SslDigestExtension::default(),
        }));
        let detail = get_digest_detail(&digest);
        assert_eq!(detail.connection_reused, true);
        assert_eq!(detail.tcp_established, 5000);
        assert_eq!(detail.tls_established, 3000);
        assert_eq!(detail.tls_version.as_deref(), Some("1.3"));
        assert_eq!(detail.tls_cipher.as_deref(), Some("123"));
        // Nothing measured on these entries.
        assert_eq!(detail.tcp_connect, None);
        assert_eq!(detail.tls_handshake, None);

        // pingora's per-layer measurements come through as such.
        digest.timing_digest = vec![
            Some(TimingDigest {
                establishment_duration: Some(Duration::from_millis(12)),
                ..Default::default()
            }),
            Some(TimingDigest {
                establishment_duration: Some(Duration::from_millis(34)),
                ..Default::default()
            }),
        ];
        let detail = get_digest_detail(&digest);
        assert_eq!(detail.tcp_connect, Some(12));
        assert_eq!(detail.tls_handshake, Some(34));
        // Not offloaded: no queueing time to report.
        assert_eq!(detail.connect_offload_wait, None);

        // An offloaded connect also carries the time it waited for a thread.
        digest.timing_digest[0] = Some(TimingDigest {
            establishment_duration: Some(Duration::from_millis(12)),
            offload_wait_duration: Some(Duration::from_millis(2)),
            ..Default::default()
        });
        let detail = get_digest_detail(&digest);
        assert_eq!(detail.connect_offload_wait, Some(2));

        // Without TLS the last entry is the transport again: no handshake.
        digest.ssl_digest = None;
        digest.timing_digest.truncate(1);
        let detail = get_digest_detail(&digest);
        assert_eq!(detail.tcp_connect, Some(12));
        assert_eq!(detail.tls_handshake, None);
    }

    #[test]
    fn test_get_digest_detail_without_clock_and_lazy_connection_time() {
        let digest = Digest {
            timing_digest: vec![Some(TimingDigest {
                established_ts: SystemTime::UNIX_EPOCH
                    .checked_add(Duration::from_secs(5))
                    .unwrap(),
                ..Default::default()
            })],
            ..Default::default()
        };
        let detail = get_digest_detail_for(&digest, false);
        assert_eq!(5000, detail.tcp_established);
        assert_eq!(0, detail.connection_time);
        assert_eq!(false, detail.connection_reused);

        let mut ctx = Ctx::default();
        ctx.timing.tcp_established_ms = now_ms().saturating_sub(250).max(1);
        let mut buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "connection_time");
        let ms: u64 = std::str::from_utf8(&buf).unwrap().parse().unwrap();
        assert_eq!(true, (200..=5000).contains(&ms));
    }

    #[test]
    fn test_update_upstream_timing_from_digest() {
        let measured = |tcp: u64, tls: u64| Digest {
            timing_digest: vec![
                Some(TimingDigest {
                    establishment_duration: Some(Duration::from_millis(tcp)),
                    ..Default::default()
                }),
                Some(TimingDigest {
                    establishment_duration: Some(Duration::from_millis(tls)),
                    ..Default::default()
                }),
            ],
            ssl_digest: Some(Arc::new(SslDigest {
                version: "1.3".into(),
                cipher: "123".into(),
                organization: None,
                serial_number: None,
                cert_digest: vec![],
                extension: SslDigestExtension::default(),
            })),
            ..Default::default()
        };

        // Measured layers are taken as they are, independent of pingap's
        // own end-to-end timer.
        let mut ctx = Ctx::new();
        ctx.timing.upstream_connect = Some(100);
        ctx.update_upstream_timing_from_digest(&measured(12, 34), false);
        assert_eq!(Some(12), ctx.timing.upstream_tcp_connect);
        assert_eq!(Some(34), ctx.timing.upstream_tls_handshake);
        assert_eq!(None, ctx.timing.upstream_connect_offload_wait);

        // The offload queueing time rides along when the connect was
        // offloaded.
        let mut ctx = Ctx::new();
        let mut offloaded = measured(12, 34);
        offloaded.timing_digest[0] = Some(TimingDigest {
            establishment_duration: Some(Duration::from_millis(12)),
            offload_wait_duration: Some(Duration::from_millis(2)),
            ..Default::default()
        });
        ctx.update_upstream_timing_from_digest(&offloaded, false);
        assert_eq!(Some(2), ctx.timing.upstream_connect_offload_wait);

        // A reused connection carries no connect cost for this request.
        let mut ctx = Ctx::new();
        ctx.timing.upstream_connect = Some(100);
        ctx.update_upstream_timing_from_digest(&measured(12, 34), true);
        assert_eq!(None, ctx.timing.upstream_tcp_connect);
        assert_eq!(None, ctx.timing.upstream_tls_handshake);

        // No measurement: fall back to splitting the end-to-end timer by
        // the layers' wall-clock timestamps.
        let mut ctx = Ctx::new();
        ctx.timing.upstream_connect = Some(100);
        let mut unmeasured = measured(0, 0);
        unmeasured.timing_digest = vec![
            Some(TimingDigest {
                established_ts: SystemTime::UNIX_EPOCH
                    .checked_add(Duration::from_millis(1_000))
                    .unwrap(),
                ..Default::default()
            }),
            Some(TimingDigest {
                established_ts: SystemTime::UNIX_EPOCH
                    .checked_add(Duration::from_millis(1_030))
                    .unwrap(),
                ..Default::default()
            }),
        ];
        ctx.update_upstream_timing_from_digest(&unmeasured, false);
        assert_eq!(Some(70), ctx.timing.upstream_tcp_connect);
        assert_eq!(Some(30), ctx.timing.upstream_tls_handshake);
    }

    #[test]
    fn test_timing_completed_elapsed() {
        let mut timing = Timing::new();
        assert!(timing.completed_elapsed.is_none());
        assert!(timing.elapsed() < Duration::from_secs(1));

        let fixed = Duration::from_millis(42);
        timing.completed_elapsed = Some(fixed);
        assert_eq!(fixed, timing.elapsed());

        let mut ctx = Ctx::new();
        ctx.timing.completed_elapsed = Some(fixed);
        let mut buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "service_time");
        assert_eq!(b"42", buf.as_ref());
        assert!(ctx.generate_server_timing().contains("total;dur=42"));
    }

    #[test]
    fn test_tls_handshake_state_layout_and_digest_propagation() {
        assert_eq!(16, std::mem::size_of::<TlsHandshakeState>());
        assert_eq!(8, std::mem::align_of::<TlsHandshakeState>());

        assert_eq!(true, TlsHandshakeState::NONE.is_empty());
        assert_eq!(false, TlsHandshakeState::NONE.is_acme_alpn());
        assert_eq!(false, TlsHandshakeState::NONE.has_client_auth_policy());
        assert_eq!(false, TlsHandshakeState::NONE.client_cert_verified());

        assert_eq!(false, TlsHandshakeState::ACME_ALPN.is_empty());
        assert_eq!(true, TlsHandshakeState::ACME_ALPN.is_acme_alpn());
        assert_eq!(
            false,
            TlsHandshakeState::ACME_ALPN.has_client_auth_policy()
        );
        assert_eq!(
            TlsHandshakeState::ACME_ALPN,
            TlsHandshakeState::ACME_ALPN.with_client_cert_verified(true)
        );

        let zero_without_cert =
            TlsHandshakeState::from_policy_sha256([0_u8; 32], false);
        let zero_with_cert =
            TlsHandshakeState::from_policy_sha256([0_u8; 32], true);
        assert_ne!(TlsHandshakeState::NONE, zero_without_cert);
        assert_ne!(TlsHandshakeState::ACME_ALPN, zero_without_cert);
        assert_eq!(true, zero_without_cert.has_client_auth_policy());
        assert_eq!(false, zero_without_cert.client_cert_verified());
        assert_eq!(true, zero_with_cert.client_cert_verified());
        assert_eq!(zero_without_cert, zero_with_cert.policy_commitment());
        assert_eq!(
            zero_with_cert,
            zero_without_cert.with_client_cert_verified(true)
        );

        let digest = Digest {
            ssl_digest: Some(Arc::new(SslDigest {
                version: "TLSv1.3".into(),
                cipher: "TLS_AES_128_GCM_SHA256".into(),
                organization: None,
                serial_number: None,
                cert_digest: vec![],
                extension: SslDigestExtension::default(),
            })),
            ..Default::default()
        };
        let detail = get_digest_detail_for(&digest, false);
        assert_eq!(TlsHandshakeState::NONE, detail.tls_handshake_state);
        assert_eq!(None, detail.tls_server_name);
    }
}
