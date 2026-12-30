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

//! The PROXY protocol on the listening side, versions 1 and 2.
//!
//! A load balancer that works on connections (a cloud NLB, HAProxy in
//! TCP mode) has no `X-Forwarded-For` to write: it says who the client is
//! in a header of its own, ahead of everything the client sends. Read
//! here, the address in it becomes the peer address of the connection,
//! which is what the access log, the address checks and the rate limits
//! of the proxy go by.
//!
//! The header is taken from a trusted proxy only (`basic.trusted_proxies`):
//! anyone else who could send one could be whoever they like. A
//! connection of somebody else, and one of a trusted proxy that starts
//! with something else, is left as it comes.
//!
//! On a TLS listener the header stands in front of the handshake, and
//! pingora hands the connection over there ([`PreTlsProcess`]). A listener
//! without TLS has no such place: [`ProxyProtocolApp`] stands in front of
//! the HTTP application and reads the header before the first request.

use super::LOG_TARGET;
use super::ja4::Ja4Collector;
use ahash::AHashMap;
use async_trait::async_trait;
use parking_lot::RwLock;
use pingap_core::{
    ParsedProxyHeader, ProxyHeaderAddress, ProxyProtocolTimeouts,
    ProxyProtocolTlvs, read_proxy_header,
};
use pingora::apps::ServerApp;
use pingora::listeners::PreTlsProcess;
use pingora::protocols::l4::socket::SocketAddr as PingoraSocketAddr;
use pingora::protocols::l4::stream::Stream as L4Stream;
use pingora::protocols::{GetSocketDigest, SocketDigest, Stream};
use pingora::server::ShutdownWatch;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};
use tracing::debug;

const TLV_SHARDS: usize = 16;
const TLV_MIN_SWEEP_SIZE: usize = 256;

/// Pre-TLS client IP allow check callback.
pub(crate) type IpAllowCheck = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

struct TlvEntry {
    digest: Weak<SocketDigest>,
    tlvs: Arc<ProxyProtocolTlvs>,
}

struct Shard {
    entries: AHashMap<usize, TlvEntry>,
    sweep_at: usize,
}

#[repr(align(128))]
struct TlvShard(RwLock<Shard>);

/// Sharded store mapping live connections' [`SocketDigest`] pointers to their
/// decoded inbound PROXY protocol v2 TLVs, cleaned up lazily via [`Weak`].
pub(crate) struct ProxyProtocolTlvStore {
    shards: [TlvShard; TLV_SHARDS],
}

impl Default for ProxyProtocolTlvStore {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| {
                TlvShard(RwLock::new(Shard {
                    entries: AHashMap::new(),
                    sweep_at: TLV_MIN_SWEEP_SIZE,
                }))
            }),
        }
    }
}

impl ProxyProtocolTlvStore {
    fn key(digest: &Arc<SocketDigest>) -> usize {
        Arc::as_ptr(digest) as usize
    }

    fn shard_index(key: usize) -> usize {
        (key >> 4 ^ key >> 12) % TLV_SHARDS
    }

    fn shard(&self, key: usize) -> &TlvShard {
        &self.shards[Self::shard_index(key)]
    }

    pub(crate) fn insert(
        &self,
        digest: &Arc<SocketDigest>,
        tlvs: Arc<ProxyProtocolTlvs>,
    ) {
        let key = Self::key(digest);
        let mut shard = self.shard(key).0.write();
        if shard.entries.len() >= shard.sweep_at {
            shard
                .entries
                .retain(|_, entry| entry.digest.strong_count() > 0);
            shard.sweep_at = (shard.entries.len() * 2).max(TLV_MIN_SWEEP_SIZE);
        }
        shard.entries.insert(
            key,
            TlvEntry {
                digest: Arc::downgrade(digest),
                tlvs,
            },
        );
    }

    pub(crate) fn get(
        &self,
        digest: &Arc<SocketDigest>,
    ) -> Option<Arc<ProxyProtocolTlvs>> {
        let key = Self::key(digest);
        let shard = self.shard(key).0.read();
        let entry = shard.entries.get(&key)?;
        let expected = entry.digest.as_ptr();
        (expected == Arc::as_ptr(digest)).then(|| entry.tlvs.clone())
    }
}

/// Default listener PROXY protocol read deadlines (`first_byte = 60s`,
/// `rest = 5s`).
pub(crate) const TIMEOUTS: ProxyProtocolTimeouts =
    ProxyProtocolTimeouts::DEFAULT;

fn digest_peer_ip(digest: Option<&Arc<SocketDigest>>) -> Option<IpAddr> {
    digest.and_then(|digest| {
        digest
            .peer_addr()
            .and_then(|addr| addr.as_inet())
            .map(|addr| addr.ip().to_canonical())
    })
}

/// The address the connection was made from, as the socket has it.
pub(crate) fn peer_ip(stream: &L4Stream) -> Option<IpAddr> {
    digest_peer_ip(stream.get_socket_digest().as_ref())
}

/// A digest of the socket of `stream` that has `source` for the address
/// of the peer. Everything else is asked of the socket as before.
fn digest_with_peer(stream: &L4Stream, source: SocketAddr) -> SocketDigest {
    #[cfg(unix)]
    let digest = {
        use std::os::unix::io::AsRawFd;
        SocketDigest::from_raw_fd(stream.as_raw_fd())
    };
    #[cfg(windows)]
    let digest = {
        use std::os::windows::io::AsRawSocket;
        SocketDigest::from_raw_socket(stream.as_raw_socket())
    };
    let _ = digest.peer_addr.set(Some(PingoraSocketAddr::Inet(source)));
    digest
}

/// Takes the PROXY protocol header off the start of `stream`, where a
/// proxy that `is_trusted` has put one, updates the socket digest with
/// the proxied peer address when present, and returns any decoded PROXY v2
/// TLVs.
pub(crate) async fn accept_with_tlvs(
    stream: &mut L4Stream,
    timeouts: ProxyProtocolTimeouts,
    is_trusted: impl Fn(IpAddr) -> bool,
) -> pingora::Result<Option<Arc<ProxyProtocolTlvs>>> {
    let Some(peer) = peer_ip(stream) else {
        return Ok(None);
    };
    if !is_trusted(peer) {
        return Ok(None);
    }
    let (read, parsed) = read_proxy_header(stream, timeouts).await;
    match parsed {
        ParsedProxyHeader::Header { address, len, tlvs } => {
            // What came with the header belongs to the client. Once, and
            // all of it: pingora replays put-back chunks last in, first
            // out.
            stream.rewind(&read[len..]);
            if let ProxyHeaderAddress::Proxied(source) = address {
                debug!(
                    target: LOG_TARGET,
                    proxy = peer.to_string(),
                    client = source.to_string(),
                    "proxy protocol header"
                );
                let digest = digest_with_peer(stream, source);
                stream.set_socket_digest(digest);
            }
            Ok(tlvs)
        },
        ParsedProxyHeader::Invalid => Err(pingora::Error::explain(
            pingora::ErrorType::InvalidHTTPHeader,
            format!("invalid proxy protocol header from {peer}"),
        )),
        ParsedProxyHeader::Silent => Err(pingora::Error::explain(
            pingora::ErrorType::ReadTimedout,
            format!("nothing on the connection of proxy {peer}"),
        )),
        ParsedProxyHeader::Absent | ParsedProxyHeader::Incomplete => {
            stream.rewind(&read);
            Ok(None)
        },
    }
}

/// Takes the PROXY protocol header off the start of `stream` without
/// returning decoded TLVs.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn accept(
    stream: &mut L4Stream,
    timeouts: ProxyProtocolTimeouts,
    is_trusted: impl Fn(IpAddr) -> bool,
) -> pingora::Result<()> {
    accept_with_tlvs(stream, timeouts, is_trusted)
        .await
        .map(|_| ())
}

/// What a TLS listener does with a connection before the handshake: the
/// PROXY protocol header first, where the server reads one, then any
/// configured IP allow/deny check against the resolved client address, and
/// finally the ClientHello for the JA4 fingerprint, where it takes one.
/// pingora has one such hook per listener, and the order matters: IP
/// enforcement and the fingerprint see the connection as the header leaves it.
pub(crate) struct PreTls {
    pub proxy_protocol: bool,
    pub proxy_protocol_enabled: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    pub is_trusted: fn(IpAddr) -> bool,
    pub tlvs: Option<Arc<ProxyProtocolTlvStore>>,
    pub ip_checker: Option<IpAllowCheck>,
    pub ja4: Option<Ja4Collector>,
    pub ja4_enabled: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

impl PreTls {
    async fn process_with(
        &self,
        stream: &mut L4Stream,
        is_trusted: impl Fn(IpAddr) -> bool,
    ) -> pingora::Result<()> {
        let proxy_protocol = self
            .proxy_protocol_enabled
            .as_ref()
            .map_or(self.proxy_protocol, |enabled| enabled());
        if proxy_protocol {
            let tlvs = accept_with_tlvs(stream, TIMEOUTS, is_trusted).await?;
            if let (Some(tlvs), Some(store), Some(digest)) =
                (tlvs, &self.tlvs, stream.get_socket_digest())
            {
                store.insert(&digest, tlvs);
            }
        }
        if let Some(check_ip) = &self.ip_checker
            && let Some(ip) = peer_ip(stream)
            && !check_ip(ip)
        {
            return Err(pingora::Error::explain(
                pingora::ErrorType::ConnectRefused,
                format!("client ip {ip} denied before tls handshake"),
            ));
        }
        if self.ja4_enabled.as_ref().is_none_or(|enabled| enabled())
            && let Some(ja4) = &self.ja4
        {
            ja4.process(stream).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl PreTlsProcess for PreTls {
    async fn process(&self, stream: &mut L4Stream) -> pingora::Result<()> {
        self.process_with(stream, self.is_trusted).await
    }
}

/// The application of a listener without TLS that reads the PROXY
/// protocol: the header, then the HTTP application as it is.
///
/// pingora calls an application once per connection and again each time
/// the application hands the connection back for another request. The
/// header stands at the start of the connection and nowhere else - read
/// on a later round, a client could put one in front of its second
/// request and be whoever it names. So the rounds are made here, and the
/// connection is never handed back to pingora.
pub struct ProxyProtocolApp<A> {
    inner: Arc<A>,
    timeouts: ProxyProtocolTimeouts,
    is_trusted: fn(IpAddr) -> bool,
    proxy_protocol: bool,
    tlvs: Option<Arc<ProxyProtocolTlvStore>>,
    ip_checker: Option<IpAllowCheck>,
}

impl<A> ProxyProtocolApp<A> {
    pub fn new(inner: A) -> Self {
        Self {
            inner: Arc::new(inner),
            timeouts: TIMEOUTS,
            is_trusted: pingap_core::is_trusted_proxy,
            proxy_protocol: true,
            tlvs: None,
            ip_checker: None,
        }
    }

    #[must_use]
    pub(crate) fn with_tlvs(
        mut self,
        tlvs: Option<Arc<ProxyProtocolTlvStore>>,
    ) -> Self {
        self.tlvs = tlvs;
        self
    }

    #[must_use]
    pub(crate) fn with_ip_checker(
        mut self,
        ip_checker: Option<IpAllowCheck>,
    ) -> Self {
        self.ip_checker = ip_checker;
        self
    }

    async fn accept_and_filter(&self, stream: Stream) -> Option<Stream> {
        // Anything but the plain connection of a listener is not for
        // this to read from.
        // Of the stream itself: asked of the box, `as_any` is the box.
        let stream: Stream = if self.proxy_protocol
            && (*stream).as_any().is::<L4Stream>()
        {
            let mut l4 = stream.into_any().downcast::<L4Stream>().ok()?;
            match accept_with_tlvs(&mut l4, self.timeouts, self.is_trusted)
                .await
            {
                Ok(tlvs) => {
                    if let (Some(tlvs), Some(store), Some(digest)) =
                        (tlvs, &self.tlvs, l4.get_socket_digest())
                    {
                        store.insert(&digest, tlvs);
                    }
                },
                Err(e) => {
                    debug!(target: LOG_TARGET, error = %e, "connection is dropped");
                    return None;
                },
            }
            l4
        } else {
            stream
        };
        if let Some(check_ip) = &self.ip_checker
            && let Some(ip) =
                digest_peer_ip(stream.get_socket_digest().as_ref())
            && !check_ip(ip)
        {
            debug!(target: LOG_TARGET, ip = %ip, "client ip denied");
            return None;
        }
        Some(stream)
    }
}

#[async_trait]
impl<A> ServerApp for ProxyProtocolApp<A>
where
    A: ServerApp + Send + Sync + 'static,
{
    async fn process_new(
        self: &Arc<Self>,
        stream: Stream,
        shutdown: &ShutdownWatch,
    ) -> Option<Stream> {
        let stream = self.accept_and_filter(stream).await?;
        let mut reusable = self.inner.process_new(stream, shutdown).await;
        while let Some(stream) = reusable {
            reusable = self.inner.process_new(stream, shutdown).await;
        }
        None
    }

    async fn cleanup(&self) {
        self.inner.cleanup().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const V2_SIGNATURE: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";

    fn v2(command: u8, family: u8, addresses: &[u8]) -> Vec<u8> {
        let mut header = V2_SIGNATURE.to_vec();
        header.push(0x20 | command);
        header.push(family);
        header.extend_from_slice(&(addresses.len() as u16).to_be_bytes());
        header.extend_from_slice(addresses);
        header
    }

    fn v2_tcp4() -> Vec<u8> {
        let mut addresses = vec![192, 0, 2, 1, 198, 51, 100, 1];
        addresses.extend_from_slice(&56324u16.to_be_bytes());
        addresses.extend_from_slice(&443u16.to_be_bytes());
        // a TLV behind the addresses
        addresses.extend_from_slice(&[0x04, 0x00, 0x02, 0xaa, 0xbb]);
        v2(1, 0x11, &addresses)
    }

    /// A connected pingora stream, and the client end of it.
    async fn connected_stream() -> (L4Stream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let mut stream = L4Stream::from(server);
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let fd = stream.as_raw_fd();
            stream.set_socket_digest(SocketDigest::from_raw_fd(fd));
        }
        (stream, client)
    }

    fn peer_of(stream: &L4Stream) -> String {
        stream
            .get_socket_digest()
            .and_then(|digest| digest.peer_addr().map(|addr| addr.to_string()))
            .unwrap_or_default()
    }

    /// The header gives the connection its address and is gone from what
    /// is read next; without the trust of the peer nothing is read.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_accept() {
        let trusted = |ip: IpAddr| ip.is_loopback();
        let nobody = |_: IpAddr| false;
        let v1 = b"PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n".to_vec();
        let request = b"GET / HTTP/1.1\r\n\r\n".to_vec();
        let read_back = async |stream: &mut L4Stream, len: usize| {
            let mut read = vec![0u8; len];
            stream.read_exact(&mut read).await.unwrap();
            read
        };

        // Nobody is trusted: the header is the client's to explain.
        let (mut stream, mut client) = connected_stream().await;
        let mut sent = v1.clone();
        sent.extend_from_slice(&request);
        client.write_all(&sent).await.unwrap();
        accept(&mut stream, TIMEOUTS, nobody).await.unwrap();
        assert_eq!(true, peer_of(&stream).starts_with("127.0.0.1:"));
        assert_eq!(sent, read_back(&mut stream, sent.len()).await);

        for header in [v1, v2_tcp4()] {
            let (mut stream, mut client) = connected_stream().await;
            // in pieces, as a slow proxy would send it
            let writer = {
                let mut sent = header.clone();
                sent.extend_from_slice(&request);
                tokio::spawn(async move {
                    for piece in sent.chunks(7) {
                        client.write_all(piece).await.unwrap();
                        client.flush().await.unwrap();
                        tokio::task::yield_now().await;
                    }
                    client
                })
            };
            accept(&mut stream, TIMEOUTS, trusted).await.unwrap();
            let _client = writer.await.unwrap();
            assert_eq!("192.0.2.1:56324", peer_of(&stream));
            assert_eq!(request, read_back(&mut stream, request.len()).await);
        }

        // A trusted proxy that sends none: its own address, and all of
        // what it sent.
        let (mut stream, mut client) = connected_stream().await;
        client.write_all(&request).await.unwrap();
        accept(&mut stream, TIMEOUTS, trusted).await.unwrap();
        assert_eq!(true, peer_of(&stream).starts_with("127.0.0.1:"));
        assert_eq!(request, read_back(&mut stream, request.len()).await);

        // Regression: a balancer that sends the header with the first
        // bytes of the client, on a connection the client opened ahead
        // of its request. Judged after five seconds of silence, it was a
        // connection without a header, and the header a broken request.
        let patient = ProxyProtocolTimeouts {
            first_byte: Duration::from_secs(30),
            rest: Duration::from_millis(200),
        };
        let (mut stream, mut client) = connected_stream().await;
        let writer = {
            let mut sent = v2_tcp4();
            sent.extend_from_slice(&request);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(400)).await;
                client.write_all(&sent).await.unwrap();
                client
            })
        };
        accept(&mut stream, patient, trusted).await.unwrap();
        let _client = writer.await.unwrap();
        assert_eq!("192.0.2.1:56324", peer_of(&stream));
        assert_eq!(request, read_back(&mut stream, request.len()).await);

        // One that says nothing at all in the time it is given is closed,
        // not handed on as a connection without a header.
        let impatient = ProxyProtocolTimeouts {
            first_byte: Duration::from_millis(50),
            rest: Duration::from_millis(50),
        };
        let (mut stream, _client) = connected_stream().await;
        assert_eq!(
            true,
            accept(&mut stream, impatient, trusted).await.is_err()
        );
        // The start of a header and then nothing: as it came, for the
        // request it is not to be refused as.
        let (mut stream, mut client) = connected_stream().await;
        client.write_all(b"PROXY TCP4 192").await.unwrap();
        accept(&mut stream, impatient, trusted).await.unwrap();
        assert_eq!(true, peer_of(&stream).starts_with("127.0.0.1:"));
        assert_eq!(
            b"PROXY TCP4 192".to_vec(),
            read_back(&mut stream, 14).await
        );

        // The proxy's own connection keeps its address.
        let (mut stream, mut client) = connected_stream().await;
        client.write_all(b"PROXY UNKNOWN\r\nGET").await.unwrap();
        accept(&mut stream, TIMEOUTS, trusted).await.unwrap();
        assert_eq!(true, peer_of(&stream).starts_with("127.0.0.1:"));
        assert_eq!(b"GET".to_vec(), read_back(&mut stream, 3).await);

        // A header that is none ends the connection.
        let (mut stream, mut client) = connected_stream().await;
        client
            .write_all(b"PROXY TCP4 not an address\r\n")
            .await
            .unwrap();
        assert_eq!(true, accept(&mut stream, TIMEOUTS, trusted).await.is_err());
    }

    /// An application that takes four bytes of each round it is given
    /// and hands the connection back once.
    #[derive(Default)]
    struct FourBytes {
        rounds: std::sync::Mutex<Vec<(String, Vec<u8>)>>,
    }

    #[async_trait]
    impl ServerApp for FourBytes {
        async fn process_new(
            self: &Arc<Self>,
            mut stream: Stream,
            _shutdown: &ShutdownWatch,
        ) -> Option<Stream> {
            let mut read = vec![0u8; 4];
            stream.read_exact(&mut read).await.ok()?;
            let peer = stream
                .get_socket_digest()
                .and_then(|digest| {
                    digest.peer_addr().map(|addr| addr.to_string())
                })
                .unwrap_or_default();
            let mut rounds = self.rounds.lock().unwrap();
            rounds.push((peer, read));
            (rounds.len() < 2).then_some(stream)
        }
    }

    /// Regression of a design that was not built: the header is read at
    /// the start of a connection and never again. pingora calls the
    /// application once more for each request of a connection that is
    /// kept; read there, a client put a header in front of its second
    /// request and was whoever it named.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_app_reads_the_header_once() {
        let (stream, mut client) = connected_stream().await;
        client
            .write_all(
                b"PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\nAAAAPROXY TCP4 10.0.0.1 10.0.0.2 1 2\r\n",
            )
            .await
            .unwrap();
        let mut app = ProxyProtocolApp::new(FourBytes::default());
        app.is_trusted = |ip| ip.is_loopback();
        let inner = app.inner.clone();
        let (_tx, shutdown) = tokio::sync::watch::channel(false);
        // Both rounds are made in here: nothing is handed back.
        let handed_back =
            Arc::new(app).process_new(Box::new(stream), &shutdown).await;
        assert_eq!(true, handed_back.is_none());
        assert_eq!(
            vec![
                ("192.0.2.1:56324".to_string(), b"AAAA".to_vec()),
                ("192.0.2.1:56324".to_string(), b"PROX".to_vec()),
            ],
            *inner.rounds.lock().unwrap()
        );
    }

    fn tlv_entry(tlv_type: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tlv_type];
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
        out
    }

    fn sample_v2_tlvs() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&tlv_entry(pingap_core::PP2_TYPE_ALPN, b"h2"));
        out.extend_from_slice(&tlv_entry(
            pingap_core::PP2_TYPE_AUTHORITY,
            b"api.example.com",
        ));
        out.extend_from_slice(&tlv_entry(
            pingap_core::PP2_TYPE_UNIQUE_ID,
            b"req-xyz",
        ));
        let mut aws_val = vec![pingap_core::PP2_SUBTYPE_AWS_VPCE_ID];
        aws_val.extend_from_slice(b"vpce-999");
        out.extend_from_slice(&tlv_entry(pingap_core::PP2_TYPE_AWS, &aws_val));
        out
    }

    fn v2_tcp4_with_tlvs(tlv_bytes: &[u8]) -> Vec<u8> {
        let mut addresses = vec![192, 0, 2, 10, 198, 51, 100, 1];
        addresses.extend_from_slice(&44444u16.to_be_bytes());
        addresses.extend_from_slice(&443u16.to_be_bytes());
        addresses.extend_from_slice(tlv_bytes);
        v2(1, 0x11, &addresses)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_tlv_store_insert_get_and_sweep() {
        let store = ProxyProtocolTlvStore::default();
        let tlvs = Arc::new(ProxyProtocolTlvs {
            authority: Some("stored.example.com".to_string()),
            ..Default::default()
        });
        let (stream, _client) = connected_stream().await;
        let digest = stream.get_socket_digest().unwrap();
        store.insert(&digest, tlvs.clone());
        assert_eq!(Some(tlvs.clone()), store.get(&digest));

        // Stale entries past TLV_MIN_SWEEP_SIZE are swept once dropped.
        let mut stale_streams = Vec::new();
        for _ in 0..TLV_MIN_SWEEP_SIZE {
            let (s, c) = connected_stream().await;
            let d = s.get_socket_digest().unwrap();
            store.insert(&d, tlvs.clone());
            stale_streams.push((s, c));
        }
        drop(stale_streams);
        let (fresh, _c) = connected_stream().await;
        let fresh_digest = fresh.get_socket_digest().unwrap();
        store.insert(&fresh_digest, tlvs.clone());
        assert_eq!(Some(tlvs), store.get(&fresh_digest));
    }

    #[cfg(unix)]
    #[test]
    fn test_tlv_store_sweep_threshold_scales_dynamically() {
        assert_eq!(true, std::mem::align_of::<TlvShard>() >= 128);
        let store = ProxyProtocolTlvStore::default();
        let tlvs = Arc::new(ProxyProtocolTlvs::default());

        let mut discarded = Vec::new();
        let mut alloc_shard0 = |count: usize| -> Vec<Arc<SocketDigest>> {
            let mut out = Vec::with_capacity(count);
            for _ in 0..(count * 64).max(256) {
                if out.len() == count {
                    break;
                }
                let d = Arc::new(SocketDigest::from_raw_fd(0));
                if ProxyProtocolTlvStore::shard_index(
                    ProxyProtocolTlvStore::key(&d),
                ) == 0
                {
                    out.push(d);
                } else {
                    discarded.push(d);
                }
            }
            assert_eq!(count, out.len());
            out
        };

        // Insert 256 live digests into shard 0; sweep has not run yet.
        let mut live = alloc_shard0(TLV_MIN_SWEEP_SIZE);
        for d in &live {
            store.insert(d, tlvs.clone());
        }
        {
            let shard = store.shards[0].0.read();
            assert_eq!(TLV_MIN_SWEEP_SIZE, shard.entries.len());
            assert_eq!(TLV_MIN_SWEEP_SIZE, shard.sweep_at);
        }

        // Inserting the 257th live digest triggers a sweep, finds all 256 alive,
        // and doubles `sweep_at` to 512.
        let extra = alloc_shard0(1).pop().unwrap();
        store.insert(&extra, tlvs.clone());
        live.push(extra);
        {
            let shard = store.shards[0].0.read();
            assert_eq!(TLV_MIN_SWEEP_SIZE + 1, shard.entries.len());
            assert_eq!(TLV_MIN_SWEEP_SIZE * 2, shard.sweep_at);
        }

        // Subsequent inserts before reaching `sweep_at` keep `sweep_at == 512`.
        for d in alloc_shard0(10) {
            store.insert(&d, tlvs.clone());
            live.push(d);
        }
        let filled = TLV_MIN_SWEEP_SIZE + 11;
        {
            let shard = store.shards[0].0.read();
            assert_eq!(filled, shard.entries.len());
            assert_eq!(TLV_MIN_SWEEP_SIZE * 2, shard.sweep_at);
        }

        // Drop all live digests, fill shard 0 up to `sweep_at` (512), then
        // insert one live anchor: sweep clears the dead entries and shrinks
        // `sweep_at` back down to `TLV_MIN_SWEEP_SIZE`.
        drop(live);
        for d in alloc_shard0(TLV_MIN_SWEEP_SIZE * 2 - filled) {
            store.insert(&d, tlvs.clone());
        }
        let anchor = alloc_shard0(1).pop().unwrap();
        store.insert(&anchor, tlvs.clone());
        drop(discarded);
        {
            let shard = store.shards[0].0.read();
            assert_eq!(1, shard.entries.len());
            assert_eq!(TLV_MIN_SWEEP_SIZE, shard.sweep_at);
        }
        assert_eq!(Some(tlvs), store.get(&anchor));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_pre_tls_tlvs_and_ip_checker() {
        let tlvs = sample_v2_tlvs();
        let header = v2_tcp4_with_tlvs(&tlvs);

        // PreTls resolves PROXY v2 peer + TLVs, then denies matching client IP.
        let store = Arc::new(ProxyProtocolTlvStore::default());
        let pre_tls_deny = PreTls {
            proxy_protocol: true,
            proxy_protocol_enabled: None,
            is_trusted: pingap_core::is_trusted_proxy,
            tlvs: Some(store.clone()),
            ip_checker: Some(Arc::new(|ip| {
                ip != "192.0.2.10".parse::<IpAddr>().unwrap()
            })),
            ja4: None,
            ja4_enabled: None,
        };
        let (mut stream, mut client) = connected_stream().await;
        client.write_all(&header).await.unwrap();
        client.write_all(b"\x16\x03\x01").await.unwrap();
        let err = pre_tls_deny
            .process_with(&mut stream, |ip| ip.is_loopback())
            .await
            .unwrap_err();
        assert_eq!(pingora::ErrorType::ConnectRefused, *err.etype());
        let digest = stream.get_socket_digest().unwrap();
        assert_eq!(
            Some("api.example.com"),
            store
                .get(&digest)
                .as_deref()
                .and_then(|t| t.authority.as_deref())
        );

        // Allowed client IP passes with TLVs stored and ClientHello untouched.
        let pre_tls_allow = PreTls {
            proxy_protocol: true,
            proxy_protocol_enabled: None,
            is_trusted: pingap_core::is_trusted_proxy,
            tlvs: Some(store.clone()),
            ip_checker: Some(Arc::new(|ip| {
                ip == "192.0.2.10".parse::<IpAddr>().unwrap()
            })),
            ja4: None,
            ja4_enabled: None,
        };
        let (mut stream, mut client) = connected_stream().await;
        client.write_all(&header).await.unwrap();
        client.write_all(b"\x16\x03\x01").await.unwrap();
        pre_tls_allow
            .process_with(&mut stream, |ip| ip.is_loopback())
            .await
            .unwrap();
        let digest = stream.get_socket_digest().unwrap();
        assert_eq!(
            Some("vpce-999"),
            store
                .get(&digest)
                .as_deref()
                .and_then(|t| t.aws_vpce_id.as_deref())
        );
        let mut buf = [0u8; 3];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(b"\x16\x03\x01", &buf);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_proxy_protocol_app_tlvs_and_ip_checker() {
        let tlvs = sample_v2_tlvs();
        let header = v2_tcp4_with_tlvs(&tlvs);
        let (_tx, shutdown) = tokio::sync::watch::channel(false);

        // Denied after PROXY v2 peer override -> dropped before inner.
        let store = Arc::new(ProxyProtocolTlvStore::default());
        let (stream, mut client) = connected_stream().await;
        client.write_all(&header).await.unwrap();
        client.write_all(b"AAAA").await.unwrap();
        let mut app = ProxyProtocolApp::new(FourBytes::default())
            .with_tlvs(Some(store.clone()))
            .with_ip_checker(Some(Arc::new(|ip| {
                ip != "192.0.2.10".parse::<IpAddr>().unwrap()
            })));
        app.is_trusted = |ip| ip.is_loopback();
        let app = Arc::new(app);
        let inner = app.inner.clone();
        assert_eq!(
            true,
            app.process_new(Box::new(stream), &shutdown).await.is_none()
        );
        assert_eq!(0, inner.rounds.lock().unwrap().len());

        // Allowed client -> TLVs stored and inner runs cleanly.
        let (stream, mut client) = connected_stream().await;
        let digest = stream.get_socket_digest().unwrap();
        client.write_all(&header).await.unwrap();
        client.write_all(b"AAAABBBB").await.unwrap();
        let mut app = ProxyProtocolApp::new(FourBytes::default())
            .with_tlvs(Some(store.clone()))
            .with_ip_checker(Some(Arc::new(|ip| {
                ip == "192.0.2.10".parse::<IpAddr>().unwrap()
            })));
        app.is_trusted = |ip| ip.is_loopback();
        let app = Arc::new(app);
        let inner = app.inner.clone();
        let _ = app.process_new(Box::new(stream), &shutdown).await;
        // Original digest was replaced by digest_with_peer, so check via store count or inner rounds.
        assert_eq!(2, inner.rounds.lock().unwrap().len());
        assert_eq!("192.0.2.10:44444", inner.rounds.lock().unwrap()[0].0);
        drop(digest);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_pre_tls_ja4_enabled_toggles_collection() {
        use crate::ja4::Ja4Store;
        use pingap_core::ja4::testing::{
            client_hello_records, spec_example_body,
        };
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::AsyncReadExt;

        let store = Arc::new(Ja4Store::default());
        let enabled = Arc::new(AtomicBool::new(false));
        let enabled_flag = enabled.clone();
        let pre_tls = PreTls {
            proxy_protocol: false,
            proxy_protocol_enabled: None,
            is_trusted: pingap_core::is_trusted_proxy,
            tlvs: None,
            ip_checker: None,
            ja4: Some(Ja4Collector::new(store.clone())),
            ja4_enabled: Some(Arc::new(move || {
                enabled_flag.load(Ordering::Relaxed)
            })),
        };

        // When disabled, PreTls returns immediately without reading or storing.
        let (mut stream, client) = connected_stream().await;
        tokio::time::timeout(
            Duration::from_millis(200),
            pre_tls.process_with(&mut stream, |_| false),
        )
        .await
        .expect("ja4 disabled should not wait for ClientHello")
        .unwrap();
        let digest = stream.get_socket_digest().unwrap();
        assert_eq!(true, store.get(&digest).is_none());
        drop(client);

        // Toggling enabled -> true records the JA4 fingerprint and replays bytes.
        enabled.store(true, Ordering::Relaxed);
        let record = client_hello_records(&spec_example_body(), 16 * 1024);
        let (mut stream, mut client) = connected_stream().await;
        client.write_all(&record).await.unwrap();
        pre_tls.process_with(&mut stream, |_| false).await.unwrap();
        let digest = stream.get_socket_digest().unwrap();
        assert_eq!(
            Some("t13d1516h2_8daaf6152771_e5627efa2ab1"),
            store.get(&digest).as_deref().map(|f| f.ja4())
        );
        let mut replayed = vec![0u8; record.len()];
        stream.read_exact(&mut replayed).await.unwrap();
        assert_eq!(record, replayed);
        drop(client);

        // Toggling back -> false skips ClientHello pre-read again.
        enabled.store(false, Ordering::Relaxed);
        let (mut stream, client) = connected_stream().await;
        tokio::time::timeout(
            Duration::from_millis(200),
            pre_tls.process_with(&mut stream, |_| false),
        )
        .await
        .expect("ja4 disabled again should not wait for ClientHello")
        .unwrap();
        let digest = stream.get_socket_digest().unwrap();
        assert_eq!(true, store.get(&digest).is_none());
        drop(client);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_pre_tls_proxy_protocol_enabled_toggle() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let tlvs = sample_v2_tlvs();
        let header = v2_tcp4_with_tlvs(&tlvs);
        let store = Arc::new(ProxyProtocolTlvStore::default());
        let enabled = Arc::new(AtomicBool::new(false));
        let enabled_flag = enabled.clone();
        let pre_tls = PreTls {
            proxy_protocol: false,
            proxy_protocol_enabled: Some(Arc::new(move || {
                enabled_flag.load(Ordering::Relaxed)
            })),
            is_trusted: pingap_core::is_trusted_proxy,
            tlvs: Some(store.clone()),
            ip_checker: None,
            ja4: None,
            ja4_enabled: None,
        };

        // Disabled: leaves bytes untouched and records no TLVs.
        let (mut stream, mut client) = connected_stream().await;
        client.write_all(b"\x16\x03\x01").await.unwrap();
        pre_tls
            .process_with(&mut stream, |ip| ip.is_loopback())
            .await
            .unwrap();
        let digest = stream.get_socket_digest().unwrap();
        assert_eq!(true, store.get(&digest).is_none());
        let mut buf = [0u8; 3];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(b"\x16\x03\x01", &buf);

        // Toggled on: consumes PROXY v2 preamble, stores TLVs, leaves ClientHello.
        enabled.store(true, Ordering::Relaxed);
        let (mut stream, mut client) = connected_stream().await;
        client.write_all(&header).await.unwrap();
        client.write_all(b"\x16\x03\x01").await.unwrap();
        pre_tls
            .process_with(&mut stream, |ip| ip.is_loopback())
            .await
            .unwrap();
        let digest = stream.get_socket_digest().unwrap();
        assert_eq!(
            Some("api.example.com"),
            store
                .get(&digest)
                .as_deref()
                .and_then(|t| t.authority.as_deref())
        );
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(b"\x16\x03\x01", &buf);
    }
}
