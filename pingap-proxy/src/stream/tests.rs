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

use super::relay::{
    MAX_PEEK_BYTES, RelayOptions, copy_one_way, format_socket_addr,
    peek_client_hello, relay_split_streams,
};
use super::*;
use crate::l4_dial::{TcpDialRequest, dial_tcp_stream};
use crate::{ActiveAccessLogger, ListenerRegistry};
use ahash::AHashMap;
use arc_swap::ArcSwap;
use bytes::BytesMut;
use parking_lot::RwLock;
use pingap_certificate::{
    CertificateProvider, ListenerClientAuth, TlsAccessError,
};
use pingap_config::{StreamConf, UpstreamConf};
use pingap_core::ja4::testing::{
    client_hello_body, client_hello_records, sni as sni_ext,
};
use pingap_core::{
    ConnectedL4Stream, ProxyProtocolVersion, RecentEventKind, TlsClientCert,
    TlsHandshakeState, now_ms,
};
use pingap_upstream::{Upstream, UpstreamProvider};
use pingora::apps::ServerApp;
use pingora::protocols::l4::stream::Stream as L4Stream;
use pingora::protocols::{GetSocketDigest, SocketDigest};
use pingora::server::configuration::ServerConf as PingoraServerConf;
use pretty_assertions::assert_eq;
use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

struct StaticStreams(RwLock<AHashMap<String, Arc<StreamRuntime>>>);
impl StaticStreams {
    fn new(name: &str, conf: &StreamConf) -> Arc<Self> {
        let mut map = AHashMap::new();
        map.insert(
            name.to_string(),
            Arc::new(StreamRuntime::try_from_conf(name, conf).unwrap()),
        );
        Arc::new(Self(RwLock::new(map)))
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

async fn spawn_tagged_tcp_echo(
    tag: &'static [u8],
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match sock.read(&mut chunk).await {
                        Ok(0) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        Err(_) => return,
                    }
                }
                let mut reply = tag.to_vec();
                reply.extend_from_slice(&buf);
                let _ = sock.write_all(&reply).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (addr, handle)
}

#[cfg(unix)]
async fn accept_as_l4_stream(listener: &TcpListener) -> L4Stream {
    use std::os::unix::io::AsRawFd;
    let (server, _) = listener.accept().await.unwrap();
    let mut l4 = L4Stream::from(server);
    let fd = l4.as_raw_fd();
    l4.set_socket_digest(SocketDigest::from_raw_fd(fd));
    l4
}

#[cfg(unix)]
fn spawn_stream_proxy(
    app: Arc<StreamApp>,
) -> (SocketAddr, tokio::sync::watch::Sender<bool>) {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let addr = std_listener.local_addr().unwrap();
    let listener = TcpListener::from_std(std_listener).unwrap();
    let (tx, shutdown) = tokio::sync::watch::channel(false);
    let mut rx_stop = shutdown.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx_stop.changed() => break,
                res = listener.accept() => {
                    let Ok((sock, _)) = res else { break; };
                    let mut l4 = L4Stream::from(sock);
                    {
                        use std::os::unix::io::AsRawFd;
                        let fd = l4.as_raw_fd();
                        l4.set_socket_digest(SocketDigest::from_raw_fd(fd));
                    }
                    let app = app.clone();
                    let shutdown = shutdown.clone();
                    tokio::spawn(async move {
                        let _ = app.process_new(Box::new(l4), &shutdown).await;
                    });
                }
            }
        }
    });
    (addr, tx)
}

#[test]
fn test_sni_routing_precedence_and_ip_acl() {
    let mut sni_routes = BTreeMap::new();
    sni_routes.insert("api.example.com".to_string(), "exact_up".to_string());
    sni_routes.insert("*.example.com".to_string(), "broad_up".to_string());
    sni_routes.insert("*.dev.example.com".to_string(), "dev_up".to_string());

    let conf = StreamConf {
        addr: "127.0.0.1:9443".to_string(),
        upstream: Some("fallback_up".to_string()),
        sni_routes: Some(sni_routes),
        allow_ips: Some(vec!["10.0.0.0/8".to_string()]),
        deny_ips: Some(vec!["10.0.0.5".to_string()]),
        ..Default::default()
    };
    let rt = StreamRuntime::try_from_conf("tls", &conf).unwrap();
    assert_eq!(
        Some("exact_up"),
        rt.resolve_upstream(Some("API.EXAMPLE.COM."))
    );
    assert_eq!(
        Some("dev_up"),
        rt.resolve_upstream(Some("svc.dev.example.com"))
    );
    assert_eq!(
        Some("broad_up"),
        rt.resolve_upstream(Some("other.example.com"))
    );
    // Apex domain must NOT match `*.example.com`.
    assert_eq!(
        Some("fallback_up"),
        rt.resolve_upstream(Some("example.com"))
    );
    assert_eq!(Some("fallback_up"), rt.resolve_upstream(None));

    assert_eq!(true, rt.is_ip_allowed("10.1.2.3".parse().unwrap()));
    assert_eq!(false, rt.is_ip_allowed("10.0.0.5".parse().unwrap()));
    assert_eq!(false, rt.is_ip_allowed("192.168.1.1".parse().unwrap()));

    // Service construction smoke test.
    let srv = StreamServer::new(
        "tls".to_string(),
        conf,
        StreamContext {
            stream_provider: StaticStreams::new("tls", &StreamConf::default()),
            upstream_provider: Arc::new(StaticUpstreams(AHashMap::new())),
            certificate_provider: Arc::new(EmptyCerts),
            server_conf: Arc::new(PingoraServerConf::default()),
            logger: None,
            listeners: ListenerRegistry::new(),
        },
    )
    .unwrap();
    assert_eq!(true, srv.build_service().is_ok());
}

struct EmptyCerts;
impl CertificateProvider for EmptyCerts {
    fn get(
        &self,
        _sni: &str,
    ) -> Option<Arc<pingap_certificate::TlsCertificate>> {
        None
    }
    fn list(&self) -> Arc<pingap_certificate::DynamicCertificates> {
        Arc::new(AHashMap::new())
    }
    fn store(&self, _data: pingap_certificate::DynamicCertificates) {}
}

#[cfg(unix)]
#[tokio::test]
async fn test_tcp_passthrough_half_close_and_failover() {
    let (up_addr, up_task) = spawn_tagged_tcp_echo(b"OK:").await;
    // Include a dead closed port before the live backend to verify connect failover.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let mut ups = AHashMap::new();
    ups.insert(
        "tcp_up".to_string(),
        make_upstream(
            "tcp_up",
            &[dead_addr.to_string(), up_addr.to_string()],
            None,
        ),
    );
    let conf = StreamConf {
        addr: "127.0.0.1:0".to_string(),
        upstream: Some("tcp_up".to_string()),
        connect_timeout: Some(Duration::from_secs(2)),
        ..Default::default()
    };
    let app = Arc::new(StreamApp::new(
        "tcp".to_string(),
        StaticStreams::new("tcp", &conf),
        Arc::new(StaticUpstreams(ups)),
    ));
    let (proxy_addr, _stop) = spawn_stream_proxy(app);

    // Two attempts cover round-robin landing on dead_addr first or second.
    let payload = vec![b'x'; 32 * 1024];
    for _ in 0..2 {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(&payload).await.unwrap();
        // Half-close write side: backend keeps reading until FIN, then sends response.
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        assert_eq!(3 + payload.len(), received.len());
        assert_eq!(&b"OK:"[..], &received[..3]);
        assert_eq!(&payload[..], &received[3..]);
    }
    up_task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn test_sni_passthrough_fragmented_wildcard_and_fallback() {
    let (addr_exact, t1) = spawn_tagged_tcp_echo(b"EXACT:").await;
    let (addr_wild, t2) = spawn_tagged_tcp_echo(b"WILD:").await;
    let (addr_fb, t3) = spawn_tagged_tcp_echo(b"FB:").await;

    let mut ups = AHashMap::new();
    ups.insert(
        "u_exact".to_string(),
        make_upstream("u_exact", &[addr_exact.to_string()], None),
    );
    ups.insert(
        "u_wild".to_string(),
        make_upstream("u_wild", &[addr_wild.to_string()], None),
    );
    ups.insert(
        "u_fb".to_string(),
        make_upstream("u_fb", &[addr_fb.to_string()], None),
    );
    let providers = Arc::new(StaticUpstreams(ups));

    let mut sni_routes = BTreeMap::new();
    sni_routes.insert("api.example.com".to_string(), "u_exact".to_string());
    sni_routes.insert("*.app.example.com".to_string(), "u_wild".to_string());

    let conf = StreamConf {
        addr: "127.0.0.1:0".to_string(),
        upstream: Some("u_fb".to_string()),
        sni_routes: Some(sni_routes.clone()),
        sni_read_timeout: Some(Duration::from_secs(2)),
        ..Default::default()
    };
    let app = Arc::new(StreamApp::new(
        "sni".to_string(),
        StaticStreams::new("sni", &conf),
        providers.clone(),
    ));
    let (proxy_addr, _stop1) = spawn_stream_proxy(app);

    // 1. Fragmented ClientHello for exact SNI replays every byte verbatim to u_exact.
    let hello_exact = client_hello_records(
        &client_hello_body(
            0x0303,
            &[0x1301],
            Some(&[(0x0000, sni_ext("API.example.com"))]),
        ),
        24,
    );
    let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
    for piece in hello_exact.chunks(17) {
        c1.write_all(piece).await.unwrap();
        tokio::task::yield_now().await;
    }
    c1.write_all(b"TAIL").await.unwrap();
    c1.shutdown().await.unwrap();
    let mut r1 = Vec::new();
    c1.read_to_end(&mut r1).await.unwrap();
    assert_eq!(true, r1.starts_with(b"EXACT:"));
    assert_eq!(&hello_exact[..], &r1[6..6 + hello_exact.len()]);
    assert_eq!(&b"TAIL"[..], &r1[6 + hello_exact.len()..]);

    // 2. Wildcard SNI goes to u_wild.
    let hello_wild = client_hello_records(
        &client_hello_body(
            0x0303,
            &[0x1301],
            Some(&[(0x0000, sni_ext("v1.app.example.com"))]),
        ),
        16 * 1024,
    );
    let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
    c2.write_all(&hello_wild).await.unwrap();
    c2.shutdown().await.unwrap();
    let mut r2 = Vec::new();
    c2.read_to_end(&mut r2).await.unwrap();
    assert_eq!(true, r2.starts_with(b"WILD:"));
    assert_eq!(&hello_wild[..], &r2[5..]);

    // 3. Plain non-TLS traffic falls back to default upstream with exact replay.
    let mut c3 = TcpStream::connect(proxy_addr).await.unwrap();
    c3.write_all(b"PLAIN_HELLO\n").await.unwrap();
    c3.shutdown().await.unwrap();
    let mut r3 = Vec::new();
    c3.read_to_end(&mut r3).await.unwrap();
    assert_eq!(b"FB:PLAIN_HELLO\n", &r3[..]);

    // 4. Without fallback `upstream`, plain traffic & unmatched SNI disconnect cleanly.
    let strict_conf = StreamConf {
        addr: "127.0.0.1:0".to_string(),
        upstream: None,
        sni_routes: Some(sni_routes),
        sni_read_timeout: Some(Duration::from_millis(80)),
        ..Default::default()
    };
    let strict_app = Arc::new(StreamApp::new(
        "strict".to_string(),
        StaticStreams::new("strict", &strict_conf),
        providers,
    ));
    let (strict_addr, _stop2) = spawn_stream_proxy(strict_app);

    let mut c_plain = TcpStream::connect(strict_addr).await.unwrap();
    c_plain.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
    let mut eof_buf = Vec::new();
    match c_plain.read_to_end(&mut eof_buf).await {
        Ok(_) => {},
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) => {},
        Err(e) => panic!("unexpected read error: {e}"),
    }
    assert_eq!(true, eof_buf.is_empty());

    let mut c_silent = TcpStream::connect(strict_addr).await.unwrap();
    let mut silent_buf = Vec::new();
    let _ = c_silent.read_to_end(&mut silent_buf).await.unwrap();
    assert_eq!(true, silent_buf.is_empty());

    t1.abort();
    t2.abort();
    t3.abort();
}

#[cfg(all(unix, feature = "openssl"))]
#[tokio::test]
async fn test_tls_sni_end_to_end_without_proxy_holding_certs() {
    use pingora::tls::pkey::PKey;
    use pingora::tls::ssl::{
        Ssl, SslAcceptor, SslConnector, SslMethod, SslVerifyMode,
    };
    use pingora::tls::x509::X509;

    fn self_signed(cn: &str) -> (X509, PKey<pingora::tls::pkey::Private>) {
        let mut params =
            pingap_certificate::rcgen::CertificateParams::new(vec![
                cn.to_string(),
            ])
            .unwrap();
        params
            .distinguished_name
            .push(pingap_certificate::rcgen::DnType::CommonName, cn);
        let kp = pingap_certificate::rcgen::KeyPair::generate().unwrap();
        let cert_key = params.self_signed(&kp).unwrap();
        let cert = X509::from_pem(cert_key.pem().as_bytes()).unwrap();
        let key =
            PKey::private_key_from_pem(kp.serialize_pem().as_bytes()).unwrap();
        (cert, key)
    }

    fn spawn_tls_backend(cn: &'static str, reply: &'static [u8]) -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (cert, key) = self_signed(cn);
        let mut acc =
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acc.set_private_key(&key).unwrap();
        acc.set_certificate(&cert).unwrap();
        let acc = acc.build();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (sock, _) = listener.accept().unwrap();
            let mut tls =
                Ssl::new(acc.context()).unwrap().accept(sock).unwrap();
            let mut req = [0u8; 64];
            let _ = tls.read(&mut req);
            tls.write_all(reply).unwrap();
            tls.shutdown().unwrap();
        });
        addr
    }

    let addr_a = spawn_tls_backend("alpha.tls.test", b"FROM_ALPHA");
    let addr_b = spawn_tls_backend("beta.tls.test", b"FROM_BETA");

    let mut ups = AHashMap::new();
    ups.insert(
        "up_a".to_string(),
        make_upstream("up_a", &[addr_a.to_string()], None),
    );
    ups.insert(
        "up_b".to_string(),
        make_upstream("up_b", &[addr_b.to_string()], None),
    );

    let mut sni_routes = BTreeMap::new();
    sni_routes.insert("alpha.tls.test".to_string(), "up_a".to_string());
    sni_routes.insert("*.beta.tls.test".to_string(), "up_b".to_string());

    let conf = StreamConf {
        addr: "127.0.0.1:0".to_string(),
        sni_routes: Some(sni_routes),
        ..Default::default()
    };
    let app = Arc::new(StreamApp::new(
        "tls_e2e".to_string(),
        StaticStreams::new("tls_e2e", &conf),
        Arc::new(StaticUpstreams(ups)),
    ));
    let (proxy_addr, _stop) = spawn_stream_proxy(app);

    let call_tls = move |sni_host: &str| {
        use std::io::{Read, Write};
        let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
        connector.set_verify(SslVerifyMode::NONE);
        let ssl = connector
            .build()
            .configure()
            .unwrap()
            .into_ssl(sni_host)
            .unwrap();
        let tcp = std::net::TcpStream::connect(proxy_addr).unwrap();
        let mut stream = ssl.connect(tcp).unwrap();
        let cn = stream
            .ssl()
            .peer_certificate()
            .unwrap()
            .subject_name()
            .entries()
            .next()
            .unwrap()
            .data()
            .to_string()
            .unwrap();
        stream.write_all(b"hi").unwrap();
        let mut body = Vec::new();
        let _ = stream.read_to_end(&mut body);
        (cn, body)
    };

    let (cn_a, body_a) =
        tokio::task::spawn_blocking(move || call_tls("alpha.tls.test"))
            .await
            .unwrap();
    assert_eq!("alpha.tls.test", cn_a);
    assert_eq!(b"FROM_ALPHA", &body_a[..]);

    let (cn_b, body_b) =
        tokio::task::spawn_blocking(move || call_tls("svc.beta.tls.test"))
            .await
            .unwrap();
    assert_eq!("beta.tls.test", cn_b);
    assert_eq!(b"FROM_BETA", &body_b[..]);
}

#[cfg(unix)]
#[tokio::test]
async fn test_proxy_protocol_inbound_outbound_acl_and_sni_pipeline() {
    let (backend_addr, backend_task) = spawn_tagged_tcp_echo(b"RECV:").await;
    let mut ups = AHashMap::new();
    ups.insert(
        "tls_pp".to_string(),
        make_upstream("tls_pp", &[backend_addr.to_string()], Some("v1")),
    );
    let mut sni_routes = BTreeMap::new();
    sni_routes.insert("edge.example.com".to_string(), "tls_pp".to_string());

    let conf = StreamConf {
        addr: "127.0.0.1:0".to_string(),
        sni_routes: Some(sni_routes),
        proxy_protocol: Some(true),
        allow_ips: Some(vec!["198.51.100.0/24".to_string()]),
        ..Default::default()
    };
    let streams = StaticStreams::new("pp_sni", &conf);
    let upstream_provider = Arc::new(StaticUpstreams(ups));

    // 1. Trusted peer: inbound PP sets real client IP 198.51.100.42 (passes allow_ips),
    //    SNI routes to tls_pp, outbound PP v1 forwards 198.51.100.42, then ClientHello arrives.
    let trusted_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trusted_addr = trusted_listener.local_addr().unwrap();
    let mut trusted_app = StreamApp::new(
        "pp_sni".to_string(),
        streams.clone(),
        upstream_provider.clone(),
    );
    trusted_app.is_trusted_proxy = |ip| ip.is_loopback();
    let trusted_app = Arc::new(trusted_app);
    let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);

    let server_fut = tokio::spawn({
        let trusted_app = trusted_app.clone();
        let stop_rx = stop_rx.clone();
        async move {
            let l4 = accept_as_l4_stream(&trusted_listener).await;
            let _ = trusted_app.process_new(Box::new(l4), &stop_rx).await;
            // Second connection: denied spoofed/unlisted IP 203.0.113.9 in inbound PP.
            let l4_denied = accept_as_l4_stream(&trusted_listener).await;
            let _ =
                trusted_app.process_new(Box::new(l4_denied), &stop_rx).await;
        }
    });

    let hello = client_hello_records(
        &client_hello_body(
            0x0303,
            &[0x1301],
            Some(&[(0x0000, sni_ext("edge.example.com"))]),
        ),
        16 * 1024,
    );
    let mut wire = b"PROXY TCP4 198.51.100.42 10.0.0.1 55555 443\r\n".to_vec();
    wire.extend_from_slice(&hello);

    let mut client = TcpStream::connect(trusted_addr).await.unwrap();
    client.write_all(&wire).await.unwrap();
    client.shutdown().await.unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    let out_str = String::from_utf8_lossy(&out);
    assert_eq!(true, out_str.starts_with("RECV:PROXY TCP4 198.51.100.42 "));
    assert_eq!(
        true,
        out.windows(hello.len()).any(|w| w == hello.as_slice())
    );

    let mut denied_client = TcpStream::connect(trusted_addr).await.unwrap();
    let mut blocked = b"PROXY TCP4 203.0.113.9 10.0.0.1 44444 443\r\n".to_vec();
    blocked.extend_from_slice(&hello);
    denied_client.write_all(&blocked).await.unwrap();
    let mut denied_out = Vec::new();
    match denied_client.read_to_end(&mut denied_out).await {
        Ok(_) => {},
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) => {},
        Err(e) => panic!("unexpected denied read error: {e}"),
    }
    assert_eq!(true, denied_out.is_empty());
    server_fut.await.unwrap();

    // 2. Untrusted peer attempting to spoof allowlisted IP in PP header must NOT bypass ACL.
    let untrusted_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let untrusted_addr = untrusted_listener.local_addr().unwrap();
    let mut untrusted_app =
        StreamApp::new("pp_sni".to_string(), streams, upstream_provider);
    untrusted_app.is_trusted_proxy = |_| false;
    let untrusted_app = Arc::new(untrusted_app);
    let srv = tokio::spawn(async move {
        let l4 = accept_as_l4_stream(&untrusted_listener).await;
        let _ = untrusted_app.process_new(Box::new(l4), &stop_rx).await;
    });
    let mut spoof = TcpStream::connect(untrusted_addr).await.unwrap();
    let _ = spoof.write_all(&wire).await;
    let mut spoof_out = Vec::new();
    match spoof.read_to_end(&mut spoof_out).await {
        Ok(_) => {},
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) => {},
        Err(e) => panic!("unexpected spoof read error: {e}"),
    }
    assert_eq!(true, spoof_out.is_empty());
    srv.await.unwrap();

    backend_task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn test_limits_timeouts_active_upload_and_hot_reload() {
    // Streaming echo backend that echoes each chunk immediately and sends a
    // leading `+` banner once connected so tests can synchronize without sleep.
    let spawn_live_echo = |tag: &'static [u8]| async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    if sock.write_all(tag).await.is_err() {
                        return;
                    }
                    let mut buf = [0u8; 1024];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) => {
                                let _ = sock.shutdown().await;
                                break;
                            },
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            },
                            Err(_) => break,
                        }
                    }
                });
            }
        });
        (addr, task)
    };

    let (addr_1, t1) = spawn_live_echo(b"U1:").await;
    let (addr_2, t2) = spawn_live_echo(b"U2:").await;
    let mut ups = AHashMap::new();
    ups.insert(
        "u1".to_string(),
        make_upstream("u1", &[addr_1.to_string()], None),
    );
    ups.insert(
        "u2".to_string(),
        make_upstream("u2", &[addr_2.to_string()], None),
    );
    let providers = Arc::new(StaticUpstreams(ups));

    let conf = StreamConf {
        addr: "127.0.0.1:0".to_string(),
        upstream: Some("u1".to_string()),
        max_connections: Some(1),
        idle_timeout: Some(Duration::from_millis(120)),
        ..Default::default()
    };
    let streams = StaticStreams::new("limits", &conf);
    let app = Arc::new(StreamApp::new(
        "limits".to_string(),
        streams.clone(),
        providers,
    ));
    let (proxy_addr, _stop) = spawn_stream_proxy(app);

    // Wait for `U1:` banner so c1 is deterministically inside active relay.
    let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
    let mut banner = [0u8; 3];
    c1.read_exact(&mut banner).await.unwrap();
    assert_eq!(b"U1:", &banner);

    // 2nd connection is deterministically rejected while c1 holds slot 1/1.
    let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
    let mut c2_buf = Vec::new();
    c2.read_to_end(&mut c2_buf).await.unwrap();
    assert_eq!(true, c2_buf.is_empty());

    // Hot-reload upstream target from u1 -> u2 while c1 stays open on u1.
    let next_conf = StreamConf {
        addr: "127.0.0.1:0".to_string(),
        upstream: Some("u2".to_string()),
        max_connections: Some(4),
        idle_timeout: Some(Duration::from_millis(120)),
        ..Default::default()
    };
    streams.swap("limits", &next_conf);

    // Existing c1 finishes cleanly against u1.
    c1.write_all(b"keep-open").await.unwrap();
    c1.shutdown().await.unwrap();
    let mut r1 = Vec::new();
    c1.read_to_end(&mut r1).await.unwrap();
    assert_eq!(b"keep-open", &r1[..]);

    // New connection immediately sees hot-reloaded u2.
    let mut c3 = TcpStream::connect(proxy_addr).await.unwrap();
    c3.write_all(b"fresh").await.unwrap();
    c3.shutdown().await.unwrap();
    let mut r3 = Vec::new();
    c3.read_to_end(&mut r3).await.unwrap();
    assert_eq!(b"U2:fresh", &r3[..]);

    // Shared idle timeout: active periodic writes past 120ms stay open and
    // receive echoes, then silence triggers timeout close.
    let mut c_idle = TcpStream::connect(proxy_addr).await.unwrap();
    let mut b2 = [0u8; 3];
    c_idle.read_exact(&mut b2).await.unwrap();
    assert_eq!(b"U2:", &b2);
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(45)).await;
        c_idle.write_all(b"a").await.unwrap();
        let mut one = [0u8; 1];
        c_idle.read_exact(&mut one).await.unwrap();
        assert_eq!(b"a", &one);
    }
    let mut idle_buf = Vec::new();
    c_idle.read_to_end(&mut idle_buf).await.unwrap();
    assert_eq!(true, idle_buf.is_empty());

    t1.abort();
    t2.abort();
}

#[tokio::test]
async fn test_copy_one_way_flushes_buffered_writer_for_small_interactive_frames()
 {
    let (mut c_in, mut s_in) = tokio::io::duplex(1024);
    let (s_out, mut c_out) = tokio::io::duplex(1024);
    let mut buffered_out = tokio::io::BufWriter::with_capacity(4096, s_out);
    let last_active = Arc::new(AtomicU64::new(now_ms()));
    let counter = Arc::new(AtomicU64::new(0));
    let last_active_task = last_active.clone();
    let counter_task = counter.clone();

    let task = tokio::spawn(async move {
        copy_one_way(
            &mut s_in,
            &mut buffered_out,
            Some(2_000),
            &last_active_task,
            &counter_task,
            false,
        )
        .await
    });

    // Small frame (< 1460 / 4096 buffer capacity) without closing writer must flush immediately.
    c_in.write_all(b"SMALL_HANDSHAKE!").await.unwrap();
    let mut got1 = [0u8; 16];
    timeout(Duration::from_secs(1), c_out.read_exact(&mut got1))
        .await
        .expect("first small interactive frame timed out in buffer")
        .unwrap();
    assert_eq!(b"SMALL_HANDSHAKE!", &got1);

    c_in.write_all(b"FOLLOWUP").await.unwrap();
    let mut got2 = [0u8; 8];
    timeout(Duration::from_secs(1), c_out.read_exact(&mut got2))
        .await
        .expect("second small interactive frame timed out in buffer")
        .unwrap();
    assert_eq!(b"FOLLOWUP", &got2);

    drop(c_in);
    task.await.unwrap().unwrap();
    assert_eq!(24, counter.load(Ordering::Relaxed));
}

#[cfg(unix)]
#[tokio::test]
async fn test_peeked_bytes_replay_failure_retries_healthy_backend() {
    let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_addr = bad_listener.local_addr().unwrap();
    let bad_accepts = Arc::new(AtomicUsize::new(0));
    let bad_task = tokio::spawn({
        let bad_accepts = bad_accepts.clone();
        async move {
            loop {
                let Ok((sock, _)) = bad_listener.accept().await else {
                    break;
                };
                bad_accepts.fetch_add(1, Ordering::Relaxed);
                // Drop immediately without reading so `write_all_timed`
                // of `peeked_bytes` hits broken pipe / reset.
                drop(sock);
            }
        }
    });

    // Larger than loopback SO_SNDBUF + SO_RCVBUF so `write_all_timed`
    // cannot buffer the whole payload before the bad peer closes.
    let payload = vec![b'P'; 4 * 1024 * 1024];
    let payload_len = payload.len();

    let good_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let good_addr = good_listener.local_addr().unwrap();
    let good_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = good_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; payload_len];
                if sock.read_exact(&mut buf).await.is_ok() {
                    let _ = sock.write_all(b"OK").await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    let upstream = make_upstream(
        "peek_replay",
        &[bad_addr.to_string(), good_addr.to_string()],
        None,
    );
    let runtime = StreamRuntime::try_from_conf(
        "peek_replay",
        &StreamConf {
            addr: "127.0.0.1:0".to_string(),
            upstream: Some("peek_replay".to_string()),
            connect_timeout: Some(Duration::from_secs(2)),
            ..Default::default()
        },
    )
    .unwrap();

    // Direct check: replay failure on the bad backend aborts with ConnectFailed
    // after dialing it.
    let (_tx, shutdown) = tokio::sync::watch::channel(false);
    let bad_upstream =
        make_upstream("peek_replay_bad", &[bad_addr.to_string()], None);
    let bad_provider =
        StaticUpstreams(AHashMap::from([("bad".to_string(), bad_upstream)]));
    let bad_runtime = StreamRuntime::try_from_conf(
        "peek_replay_bad",
        &StreamConf {
            addr: "127.0.0.1:0".to_string(),
            upstream: Some("bad".to_string()),
            connect_timeout: Some(Duration::from_secs(2)),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        true,
        dial_tcp_stream(
            &bad_provider,
            TcpDialRequest {
                runtime: &bad_runtime,
                primary_upstream: "bad",
                client_addr: None,
                local_addr: None,
                initial_payload: &payload,
                shutdown: &shutdown,
            },
        )
        .await
        .is_err()
    );
    assert_eq!(true, bad_accepts.load(Ordering::Relaxed) >= 1);

    // Failover check: `dial_tcp_stream` fails over past the bad peer and
    // delivers `peeked_bytes` to the healthy backend.
    let prev_bad_accepts = bad_accepts.load(Ordering::Relaxed);
    let up_provider =
        StaticUpstreams(AHashMap::from([("up".to_string(), upstream.clone())]));
    for _ in 0..8 {
        let dial = dial_tcp_stream(
            &up_provider,
            TcpDialRequest {
                runtime: &runtime,
                primary_upstream: "up",
                client_addr: None,
                local_addr: None,
                initial_payload: &payload,
                shutdown: &shutdown,
            },
        )
        .await
        .expect("dial_tcp_stream should fail over to healthy backend");
        assert_eq!(good_addr.to_string(), &*dial.peer().addr_str);
        let mut reply = Vec::new();
        let (conn, _, _, _lease) = dial.into_parts();
        let ConnectedL4Stream::Tcp(mut conn) = conn else {
            panic!("expected tcp upstream");
        };
        conn.read_to_end(&mut reply).await.unwrap();
        assert_eq!(b"OK", &reply[..]);
        if bad_accepts.load(Ordering::Relaxed) > prev_bad_accepts {
            break;
        }
    }
    assert_eq!(true, bad_accepts.load(Ordering::Relaxed) > prev_bad_accepts);

    bad_task.abort();
    good_task.abort();
}

#[tokio::test]
async fn test_try_acquire_connection_fast_path_and_byte_counter_guard() {
    // When max_connections is None, try_acquire_connection does not touch the atomic counter.
    let active = Arc::new(AtomicUsize::new(0));
    let guard = try_acquire_connection(&active, None).expect("unlimited");
    assert_eq!(true, guard.counter.is_none());
    assert_eq!(0, active.load(Ordering::Relaxed));
    drop(guard);
    assert_eq!(0, active.load(Ordering::Relaxed));

    // When max_connections is Some(1), acquires atomically and blocks the second.
    let g1 = try_acquire_connection(&active, Some(1)).expect("slot 1");
    assert_eq!(1, active.load(Ordering::Relaxed));
    assert_eq!(true, try_acquire_connection(&active, Some(1)).is_none());
    drop(g1);
    assert_eq!(0, active.load(Ordering::Relaxed));

    // ByteCounterGuard flushes accumulated bytes once even on cancellation/timeout.
    let (mut c_in, mut s_in) = tokio::io::duplex(1024);
    let (s_out, mut c_out) = tokio::io::duplex(1024);
    let mut s_out = s_out;
    let last_active = Arc::new(AtomicU64::new(now_ms()));
    let counter = Arc::new(AtomicU64::new(0));
    let last_active_task = last_active.clone();
    let counter_task = counter.clone();

    let task = tokio::spawn(async move {
        copy_one_way(
            &mut s_in,
            &mut s_out,
            Some(60),
            &last_active_task,
            &counter_task,
            false,
        )
        .await
    });

    c_in.write_all(b"HELLO").await.unwrap();
    let mut got = [0u8; 5];
    c_out.read_exact(&mut got).await.unwrap();
    assert_eq!(b"HELLO", &got);
    // Before EOF/timeout, the shared atomic hasn't been touched per-chunk.
    assert_eq!(0, counter.load(Ordering::Relaxed));

    // Stay silent past 60ms so idle timeout fires and Drop guard flushes bytes.
    let err = task.await.unwrap().unwrap_err();
    assert_eq!(std::io::ErrorKind::TimedOut, err.kind());
    assert_eq!(5, counter.load(Ordering::Relaxed));
}

#[tokio::test]
async fn test_stream_runtime_wave2_fields_and_tls_server_build() {
    let mut conf = StreamConf {
        addr: "127.0.0.1:0".to_string(),
        upstream: Some("u1".to_string()),
        global_certificates: Some(true),
        send_proxy_protocol: Some("v2".to_string()),
        access_log: Some("json".to_string()),
        proxy_protocol: Some(true),
        ..Default::default()
    };
    let rt = StreamRuntime::try_from_conf("tls-stream", &conf).unwrap();
    assert_eq!(true, rt.global_certificates);
    assert_eq!(Some(ProxyProtocolVersion::V2), rt.send_proxy_protocol);
    assert_eq!(true, rt.access_logger.is_some());
    assert_eq!(true, rt.access_log_to_application);

    conf.send_proxy_protocol = Some("v3".to_string());
    assert_eq!(
        true,
        StreamRuntime::try_from_conf("tls-stream", &conf).is_err()
    );

    conf.send_proxy_protocol = Some("v2".to_string());
    let srv = StreamServer::new(
        "tls-stream".to_string(),
        conf.clone(),
        StreamContext {
            stream_provider: StaticStreams::new("tls-stream", &conf),
            upstream_provider: Arc::new(StaticUpstreams(AHashMap::new())),
            certificate_provider: Arc::new(EmptyCerts),
            server_conf: Arc::new(PingoraServerConf::default()),
            logger: None,
            listeners: ListenerRegistry::new(),
        },
    )
    .unwrap();
    assert_eq!(true, srv.app.terminated_tls);
    assert_eq!(true, srv.app.proxy_protocol_tlvs.is_some());
    assert_eq!(true, srv.build_service().is_ok());

    #[cfg(feature = "openssl")]
    {
        conf.tls_client_ca = Some("invalid-ca".to_string());
        conf.tls_client_crl = Some("/nonexistent/crl.pem".to_string());
        let bad = StreamServer::new(
            "tls-stream".to_string(),
            conf.clone(),
            StreamContext {
                stream_provider: StaticStreams::new("tls-stream", &conf),
                upstream_provider: Arc::new(StaticUpstreams(AHashMap::new())),
                certificate_provider: Arc::new(EmptyCerts),
                server_conf: Arc::new(PingoraServerConf::default()),
                logger: None,
                listeners: ListenerRegistry::new(),
            },
        )
        .unwrap();
        assert_eq!(true, bad.check().is_err());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn test_stream_send_proxy_protocol_pp2_tlvs_and_json_access_log() {
    let (up_a, _up_a_task) = spawn_tagged_tcp_echo(b"").await;
    let (up_b, _up_b_task) = spawn_tagged_tcp_echo(b"WRONG").await;

    let mut ups = AHashMap::new();
    // Peer has no `send_proxy_protocol`; stream overrides it with "v2".
    ups.insert(
        "up_a".to_string(),
        make_upstream("up_a", &[up_a.to_string()], None),
    );
    ups.insert(
        "up_b".to_string(),
        make_upstream("up_b", &[up_b.to_string()], None),
    );

    let mut sni_routes = BTreeMap::new();
    sni_routes.insert("app.tlv.test".to_string(), "up_a".to_string());

    let (tx, mut rx) = tokio::sync::mpsc::channel::<BytesMut>(8);
    let conf = StreamConf {
        addr: "127.0.0.1:0".to_string(),
        upstream: Some("up_b".to_string()),
        sni_routes: Some(sni_routes),
        proxy_protocol: Some(true),
        send_proxy_protocol: Some("v2".to_string()),
        access_log: Some("/tmp/stream-test.log {\"stream\":\"{stream}\",\"sni\":\"{sni}\",\"upstream\":\"{upstream}\",\"pp_authority\":\"{pp_authority}\",\"pp_unique_id\":\"{pp_unique_id}\",\"result\":\"{result}\"}".to_string()),
        ..Default::default()
    };
    let mut app = StreamApp::new(
        "pp-tlv-stream".to_string(),
        StaticStreams::new("pp-tlv-stream", &conf),
        Arc::new(StaticUpstreams(ups)),
    )
    .with_access_logger(Some(tx));
    app.is_trusted_proxy = |ip| ip.is_loopback();
    let app = Arc::new(app);
    let (proxy_addr, _stop) = spawn_stream_proxy(app);

    // Craft inbound PROXY v2 header with AUTHORITY="app.tlv.test" + UNIQUE_ID="id-42"
    // followed by plaintext payload (no TLS ClientHello -> SNI falls back to PP2 AUTHORITY).
    let mut payload_addr = vec![192, 0, 2, 77, 198, 51, 100, 1];
    payload_addr.extend_from_slice(&51234u16.to_be_bytes());
    payload_addr.extend_from_slice(&443u16.to_be_bytes());
    // PP2_TYPE_AUTHORITY (0x02) = "app.tlv.test"
    payload_addr.push(pingap_core::PP2_TYPE_AUTHORITY);
    payload_addr.extend_from_slice(&(12u16).to_be_bytes());
    payload_addr.extend_from_slice(b"app.tlv.test");
    // PP2_TYPE_UNIQUE_ID (0x05) = "id-42"
    payload_addr.push(pingap_core::PP2_TYPE_UNIQUE_ID);
    payload_addr.extend_from_slice(&(5u16).to_be_bytes());
    payload_addr.extend_from_slice(b"id-42");

    let mut pp2 = b"\r\n\r\n\0\r\nQUIT\n\x21\x11".to_vec();
    pp2.extend_from_slice(&(payload_addr.len() as u16).to_be_bytes());
    pp2.extend_from_slice(&payload_addr);
    pp2.extend_from_slice(b"PING");

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&pp2).await.unwrap();
    client.shutdown().await.unwrap();

    let mut echoed = Vec::new();
    client.read_to_end(&mut echoed).await.unwrap();
    // Echoed payload starts with outbound PROXY v2 header carrying client 192.0.2.77:51234, then PING.
    assert_eq!(true, echoed.starts_with(b"\r\n\r\n\0\r\nQUIT\n\x21\x11"));
    assert_eq!(true, echoed.ends_with(b"PING"));
    let sig_pos = echoed.windows(4).position(|w| w == [192, 0, 2, 77]);
    assert_eq!(true, sig_pos.is_some());

    let log_line = timeout(Duration::from_secs(1), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let log_str = String::from_utf8(log_line.to_vec()).unwrap();
    for expected in [
        r#""stream":"pp-tlv-stream""#,
        r#""sni":"app.tlv.test""#,
        r#""upstream":"up_a""#,
        r#""pp_authority":"app.tlv.test""#,
        r#""pp_unique_id":"id-42""#,
        r#""result":"ok""#,
    ] {
        assert_eq!(true, log_str.contains(expected), "{log_str}");
    }
}

#[tokio::test]
async fn test_relay_split_streams_unexpected_eof_only_masked_on_terminated_tls_downstream()
 {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct MockDownstream {
        read_payload: &'static [u8],
        read_pos: usize,
        trigger_rx: Option<tokio::sync::oneshot::Receiver<()>>,
        trigger_tx: Option<tokio::sync::oneshot::Sender<()>>,
        out: tokio::io::DuplexStream,
    }

    impl AsyncRead for MockDownstream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.read_pos < self.read_payload.len() {
                let remain = &self.read_payload[self.read_pos..];
                let n = remain.len().min(buf.remaining());
                buf.put_slice(&remain[..n]);
                self.read_pos += n;
                return Poll::Ready(Ok(()));
            }
            if let Some(rx) = self.trigger_rx.as_mut() {
                match Pin::new(rx).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(_) => {
                        self.trigger_rx = None;
                    },
                }
            }
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "peer closed without close_notify",
            )))
        }
    }

    impl AsyncWrite for MockDownstream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.out).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.out).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            let res = Pin::new(&mut self.out).poll_shutdown(cx);
            if res.is_ready()
                && let Some(tx) = self.trigger_tx.take()
            {
                let _ = tx.send(());
            }
            res
        }
    }

    struct UnexpectedEofReader;
    impl AsyncRead for UnexpectedEofReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "upstream unexpected eof",
            )))
        }
    }

    async fn run_case(terminated_tls: bool) -> (&'static str, Vec<u8>) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let (down_out, mut client_rx) = tokio::io::duplex(1024);
        let down = MockDownstream {
            read_payload: b"PING",
            read_pos: 0,
            trigger_rx: Some(rx),
            trigger_tx: Some(tx),
            out: down_out,
        };
        let (mut up_w_in, up_r) = tokio::io::duplex(1024);
        let (up_w, mut up_r_out) = tokio::io::duplex(1024);
        up_w_in.write_all(b"PONG").await.unwrap();
        drop(up_w_in);

        let tx_bytes = AtomicU64::new(0);
        let rx_bytes = AtomicU64::new(0);
        let result = relay_split_streams(
            down,
            up_r,
            up_w,
            RelayOptions {
                client_eof: false,
                terminated_tls,
                idle_timeout: Some(Duration::from_secs(2)),
            },
            &tx_bytes,
            &rx_bytes,
        )
        .await;

        let mut down_received = Vec::new();
        client_rx.read_to_end(&mut down_received).await.unwrap();
        let mut up_received = Vec::new();
        up_r_out.read_to_end(&mut up_received).await.unwrap();
        assert_eq!(b"PING", &up_received[..]);
        assert_eq!(4, tx_bytes.load(Ordering::Relaxed));
        assert_eq!(4, rx_bytes.load(Ordering::Relaxed));
        (result, down_received)
    }

    // Terminated TLS treats downstream UnexpectedEof (missing close_notify)
    // as clean EOF and preserves the full u2c response.
    let (ok_res, ok_body) = run_case(true).await;
    assert_eq!("ok", ok_res);
    assert_eq!(b"PONG", &ok_body[..]);

    // Plain/passthrough relay must still surface downstream UnexpectedEof as relay_error.
    let (err_res, _) = run_case(false).await;
    assert_eq!("relay_error", err_res);

    // Upstream UnexpectedEof must NEVER be masked even when terminated_tls is true.
    let (down, _client_rx) = tokio::io::duplex(1024);
    let (up_w, _up_r_out) = tokio::io::duplex(1024);
    let tx_bytes = AtomicU64::new(0);
    let rx_bytes = AtomicU64::new(0);
    let up_err = relay_split_streams(
        down,
        UnexpectedEofReader,
        up_w,
        RelayOptions {
            client_eof: false,
            terminated_tls: true,
            idle_timeout: Some(Duration::from_secs(2)),
        },
        &tx_bytes,
        &rx_bytes,
    )
    .await;
    assert_eq!("relay_error", up_err);
}

#[cfg(all(unix, feature = "tls-rustls"))]
#[tokio::test]
async fn test_stream_server_rustls_close_without_close_notify_logs_ok() {
    use pingap_config::CertificateConf;

    struct StaticCerts(Arc<pingap_certificate::DynamicCertificates>);
    impl CertificateProvider for StaticCerts {
        fn get(
            &self,
            sni: &str,
        ) -> Option<Arc<pingap_certificate::TlsCertificate>> {
            self.0
                .get(sni)
                .or_else(|| self.0.get(pingap_certificate::DEFAULT_SERVER_NAME))
                .cloned()
        }
        fn get_pair(&self, sni: &str) -> pingap_certificate::CertificatePair {
            pingap_certificate::lookup_certificates(&self.0, sni)
        }
        fn list(&self) -> Arc<pingap_certificate::DynamicCertificates> {
            self.0.clone()
        }
        fn store(&self, _data: pingap_certificate::DynamicCertificates) {}
    }

    pingap_certificate::install_default_crypto_provider();
    let params = pingap_certificate::rcgen::CertificateParams::new(vec![
        "stream.rustls.test".to_string(),
    ])
    .unwrap();
    let kp = pingap_certificate::rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&kp).unwrap();
    let mut cert_confs = HashMap::new();
    cert_confs.insert(
        "stream_cert".to_string(),
        CertificateConf {
            domains: Some("stream.rustls.test".to_string()),
            tls_cert: Some(cert.pem()),
            tls_key: Some(kp.serialize_pem()),
            is_default: Some(true),
            ..Default::default()
        },
    );
    let (certs, errs) = pingap_certificate::parse_certificates(&cert_confs);
    assert_eq!(true, errs.is_empty(), "{errs:?}");

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = up_listener.accept().await {
            let mut req = Vec::new();
            let mut byte = [0u8; 1];
            while let Ok(1) = sock.read(&mut byte).await {
                req.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            let _ = sock.write_all(b"PONG\n").await;
            let _ = sock.shutdown().await;
        }
    });

    let mut ups = AHashMap::new();
    ups.insert(
        "up".to_string(),
        make_upstream("up", &[up_addr.to_string()], None),
    );
    let mut sni_routes = BTreeMap::new();
    sni_routes.insert("stream.rustls.test".to_string(), "up".to_string());

    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("tls-stream.sock");
    let log_path = dir.path().join("stream-access.log");
    let conf = StreamConf {
        addr: format!("unix:{}", sock_path.display()),
        upstream: Some("up".to_string()),
        sni_routes: Some(sni_routes),
        global_certificates: Some(true),
        access_log: Some(format!(
            "{} {{\"stream\":\"{{stream}}\",\"sni\":\"{{sni}}\",\"upstream\":\"{{upstream}}\",\"result\":\"{{result}}\"}}",
            log_path.display()
        )),
        idle_timeout: Some(Duration::from_secs(5)),
        ..Default::default()
    };

    let (log_tx, mut log_rx) = tokio::sync::mpsc::channel::<BytesMut>(8);
    let srv = StreamServer::new(
        "rustls-tls".to_string(),
        conf.clone(),
        StreamContext {
            stream_provider: StaticStreams::new("rustls-tls", &conf),
            upstream_provider: Arc::new(StaticUpstreams(ups)),
            certificate_provider: Arc::new(StaticCerts(Arc::new(certs))),
            server_conf: Arc::new(PingoraServerConf::default()),
            logger: Some(log_tx),
            listeners: ListenerRegistry::new(),
        },
    )
    .unwrap();
    let mut service = srv.build_internal(false).unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let srv_task = tokio::spawn(async move {
        pingora::services::Service::start_service(
            &mut service,
            None,
            stop_rx,
            1,
        )
        .await;
    });

    let unix = loop {
        match tokio::net::UnixStream::connect(&sock_path).await {
            Ok(stream) => break stream,
            Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    };

    let mut roots = pingora::tls::RootCertStore::empty();
    roots
        .add(pingora::tls::CertificateDer::from(cert.der().to_vec()))
        .unwrap();
    let client_cfg = pingora::tls::ClientConfig::builder_with_provider(
        pingap_certificate::default_crypto_provider(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = pingora::tls::TlsConnector::from(Arc::new(client_cfg));
    let server_name =
        pingora::tls::ServerName::try_from("stream.rustls.test").unwrap();
    let mut tls = connector.connect(server_name, unix).await.unwrap();
    tls.write_all(b"hello\n").await.unwrap();
    tls.flush().await.unwrap();
    let mut reply = Vec::new();
    tls.read_to_end(&mut reply).await.unwrap();
    assert_eq!(b"PONG\n", &reply[..]);
    // Drop without calling `tls.shutdown().await`, omitting TLS close_notify
    // just like Python `ssl` / Go clients after reading server close_notify.
    drop(tls);

    let log_line = timeout(Duration::from_secs(2), log_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let log_str = String::from_utf8(log_line.to_vec()).unwrap();
    for expected in [
        r#""stream":"rustls-tls""#,
        r#""sni":"stream.rustls.test""#,
        r#""upstream":"up""#,
        r#""result":"ok""#,
    ] {
        assert_eq!(true, log_str.contains(expected), "{log_str}");
    }

    let _ = stop_tx.send(true);
    let _ = timeout(Duration::from_secs(2), srv_task).await;
    up_task.abort();
}

#[tokio::test]
async fn test_stream_client_auth_hot_reload_and_file_watch() {
    use pingap_certificate::rcgen;

    const STREAM_NAME: &str = "stream-mtls-live-test";
    let listeners = ListenerRegistry::new();

    let dir = tempfile::tempdir().unwrap();
    let mut ca_params =
        rcgen::CertificateParams::new(vec!["ca.test".to_string()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer =
        rcgen::Issuer::from_ca_cert_pem(&ca_cert.pem(), &ca_key).unwrap();
    let t1 = rcgen::date_time_ymd(2026, 1, 1);
    let t2 = rcgen::date_time_ymd(2036, 1, 1);
    let mk_crl = |num: u64| {
        rcgen::CertificateRevocationListParams {
            this_update: t1,
            next_update: t2,
            crl_number: rcgen::SerialNumber::from(num),
            issuing_distribution_point: None,
            revoked_certs: vec![],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&issuer)
        .unwrap()
        .pem()
        .unwrap()
    };
    let ca_path = dir.path().join("ca.pem");
    let crl_path = dir.path().join("crl.pem");
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();
    std::fs::write(&crl_path, mk_crl(1)).unwrap();

    let mut conf = StreamConf {
        addr: "127.0.0.1:0".to_string(),
        upstream: Some("up".to_string()),
        global_certificates: Some(true),
        tls_client_ca: Some(ca_path.to_string_lossy().into_owned()),
        tls_client_crl: Some(crl_path.to_string_lossy().into_owned()),
        tls_client_auth: Some("require".to_string()),
        ..Default::default()
    };

    let ctx = StreamContext {
        stream_provider: StaticStreams::new(STREAM_NAME, &conf),
        upstream_provider: Arc::new(StaticUpstreams(AHashMap::new())),
        certificate_provider: Arc::new(EmptyCerts),
        server_conf: Arc::new(PingoraServerConf::default()),
        logger: None,
        listeners: listeners.clone(),
    };
    let _service =
        StreamServer::new(STREAM_NAME.to_string(), conf.clone(), ctx)
            .unwrap()
            .build_service()
            .unwrap();

    let certs = EmptyCerts;
    let entry = listeners.stream_tls_entry(STREAM_NAME).unwrap();
    let p_initial = entry.policy_token();
    assert_ne!(TlsHandshakeState::NONE, p_initial);
    assert_eq!(
        Err(TlsAccessError::ClientAuthRejected),
        entry.verify_handshake(
            &certs,
            p_initial.with_client_cert_verified(false),
            || None
        )
    );
    assert_eq!(
        Ok(()),
        entry.verify_handshake(
            &certs,
            p_initial.with_client_cert_verified(true),
            || None
        )
    );

    // Hot-reload `require` -> `optional`.
    conf.tls_client_auth = Some("optional".to_string());
    assert_eq!(
        true,
        listeners.try_reload_stream_tls(STREAM_NAME, &conf).unwrap()
    );
    let p_opt = entry.policy_token();
    assert_ne!(p_initial, p_opt);
    assert_eq!(Ok(()), entry.verify_handshake(&certs, p_opt, || None));

    // On-disk CRL update reloads via file watcher; invalid write returns error and keeps prior policy.
    let streams = HashMap::from([(STREAM_NAME.to_string(), conf.clone())]);
    std::fs::write(&crl_path, "not a crl").unwrap();
    let (updated, errors) = listeners.reload_stream_tls_files(&streams);
    assert_eq!(true, updated.is_empty());
    assert_eq!(1, errors.len());
    assert_eq!(p_opt, entry.policy_token());

    std::fs::write(&crl_path, mk_crl(2)).unwrap();
    let (updated, errors) = listeners.reload_stream_tls_files(&streams);
    assert_eq!(vec![STREAM_NAME.to_string()], updated);
    assert_eq!(true, errors.is_empty());
    assert_ne!(p_opt, entry.policy_token());
}

#[test]
fn test_finish_stream_session_records_stream_errors() {
    let client_addr: SocketAddr = "192.0.2.55:44123".parse().unwrap();
    let err_stream = "stream-recent-err-test";
    let non_err_stream = "stream-recent-ok-test";

    for result in ["ok", "client_eof", "ip_denied", "idle_timeout", "shutdown"]
    {
        let logger = ActiveAccessLogger::default();
        finish_stream_session(
            None,
            &logger,
            StreamSessionLog {
                stream: non_err_stream,
                started: Instant::now(),
                client_addr: Some(client_addr),
                sni: Some("ok.example.com"),
                upstream: "up_tcp",
                backend: "10.0.0.1:9000",
                connect_time_ms: Some(1),
                tx_bytes: 10,
                rx_bytes: 20,
                result,
                tls_version: None,
                tls_cipher: None,
                tls_client_cert: None,
                proxy_protocol_tlvs: None,
            },
        );
    }
    assert!(
        !pingap_core::recent_events(
            Some(RecentEventKind::StreamError),
            pingap_core::MAX_RECENT_EVENTS
        )
        .into_iter()
        .any(|ev| ev.server.as_deref() == Some(non_err_stream))
    );

    let logger = ActiveAccessLogger::default();
    finish_stream_session(
        None,
        &logger,
        StreamSessionLog {
            stream: err_stream,
            started: Instant::now(),
            client_addr: Some(client_addr),
            sni: Some("db.example.com"),
            upstream: "pg_primary",
            backend: "10.0.0.9:5432",
            connect_time_ms: None,
            tx_bytes: 64,
            rx_bytes: 0,
            result: "connect_failed",
            tls_version: None,
            tls_cipher: None,
            tls_client_cert: None,
            proxy_protocol_tlvs: None,
        },
    );
    let recorded = pingap_core::recent_events(
        Some(RecentEventKind::StreamError),
        pingap_core::MAX_RECENT_EVENTS,
    )
    .into_iter()
    .find(|ev| ev.server.as_deref() == Some(err_stream))
    .expect("StreamError event recorded");
    assert_eq!(RecentEventKind::StreamError, recorded.kind);
    assert_eq!(Some("pg_primary"), recorded.category.as_deref());
    assert_eq!(Some("db.example.com"), recorded.host.as_deref());
    assert_eq!(Some("192.0.2.55"), recorded.client_ip.as_deref());
    assert!(recorded.message.contains("connect_failed"));
    assert!(recorded.message.contains("10.0.0.9:5432"));
}

#[tokio::test]
async fn test_copy_one_way_grows_buffer_and_finish_formats_addrs() {
    let mut buf = [0u8; 64];
    assert_eq!("-", format_socket_addr(None, &mut buf));
    assert_eq!(
        "192.0.2.1:8080",
        format_socket_addr(Some("192.0.2.1:8080".parse().unwrap()), &mut buf)
    );
    assert_eq!(
        "[2001:db8::1]:443",
        format_socket_addr(
            Some("[2001:db8::1]:443".parse().unwrap()),
            &mut buf
        )
    );

    let rt = StreamRuntime::try_from_conf(
        "stream-log-addr",
        &StreamConf {
            addr: "127.0.0.1:0".to_string(),
            upstream: Some("u1".to_string()),
            access_log: Some("json".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let logger = ActiveAccessLogger {
        sender: Some(tx),
        ..Default::default()
    };
    finish_stream_session(
        Some(&rt),
        &logger,
        StreamSessionLog {
            stream: "stream-log-addr",
            started: Instant::now(),
            client_addr: Some("[::ffff:203.0.113.7]:54321".parse().unwrap()),
            sni: None,
            upstream: "u1",
            backend: "127.0.0.1:9000",
            connect_time_ms: Some(1),
            tx_bytes: 12,
            rx_bytes: 34,
            result: "ok",
            tls_version: None,
            tls_cipher: None,
            tls_client_cert: None,
            proxy_protocol_tlvs: None,
        },
    );
    let line = rx.try_recv().unwrap();
    let text = String::from_utf8_lossy(&line);
    assert_eq!(
        true,
        text.contains("\"client_ip\":\"203.0.113.7\""),
        "{text}"
    );
    assert_eq!(
        true,
        text.contains("\"client_addr\":\"[::ffff:203.0.113.7]:54321\""),
        "{text}"
    );

    // Payload larger than RELAY_BUF_SIZE triggers lazy resize from 2 KiB -> 16 KiB.
    let payload_len = 40 * 1024;
    let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
    let (mut c_in, mut s_in) = tokio::io::duplex(64 * 1024);
    let (mut s_out, mut c_out) = tokio::io::duplex(64 * 1024);
    let last_active = AtomicU64::new(now_ms());
    let counter = AtomicU64::new(0);
    let expected = payload.clone();
    let writer_task = tokio::spawn(async move {
        c_in.write_all(&expected).await.unwrap();
        c_in.shutdown().await.unwrap();
    });
    let reader_task = tokio::spawn(async move {
        let mut got = Vec::with_capacity(payload_len);
        c_out.read_to_end(&mut got).await.unwrap();
        got
    });
    copy_one_way(&mut s_in, &mut s_out, None, &last_active, &counter, false)
        .await
        .unwrap();
    writer_task.await.unwrap();
    let got = reader_task.await.unwrap();
    assert_eq!(payload, got);
    assert_eq!(payload_len as u64, counter.load(Ordering::Relaxed));
}

#[test]
fn test_check_terminated_tls_access_enforces_acme_and_client_auth() {
    use pingap_certificate::{ClientAuthPolicy, rcgen};

    let mut ca_params =
        rcgen::CertificateParams::new(vec!["ca.test".to_string()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_pem = ca_params.self_signed(&ca_key).unwrap().pem();

    let provider: Arc<dyn CertificateProvider> = Arc::new(EmptyCerts);
    let policy = ClientAuthPolicy::from_listener(
        "tls-stream",
        Some(&ca_pem),
        None,
        None,
    )
    .unwrap();
    let auth = ListenerClientAuth::new(policy);
    let verified_token =
        auth.handshake_state_for(provider.as_ref(), None, true);
    let app = StreamApp::new(
        "tls-stream".to_string(),
        Arc::new(StaticStreams(RwLock::new(AHashMap::new()))),
        Arc::new(StaticUpstreams(AHashMap::new())),
    )
    .with_terminated_tls(true)
    .with_tls_client_auth(Some((provider, auth)));

    let acme_state = StreamRunState {
        tls_handshake_state: TlsHandshakeState::ACME_ALPN,
        ..Default::default()
    };
    assert_eq!(
        Err("acme_challenge"),
        app.check_terminated_tls_access(&acme_state)
    );

    let missing_cert = StreamRunState {
        tls_handshake_state: verified_token.with_client_cert_verified(false),
        tls_client_cert: None,
        ..Default::default()
    };
    assert_eq!(
        Err("client_auth_rejected"),
        app.check_terminated_tls_access(&missing_cert)
    );

    let wrong_policy = StreamRunState {
        tls_handshake_state: TlsHandshakeState::NONE,
        tls_client_cert: None,
        ..Default::default()
    };
    assert_eq!(
        Err("client_auth_rejected"),
        app.check_terminated_tls_access(&wrong_policy)
    );

    let valid = StreamRunState {
        tls_handshake_state: verified_token,
        tls_client_cert: Some(Arc::new(TlsClientCert {
            subject: "CN=ok".to_string(),
            serial: "01".to_string(),
            fingerprint: "ab".to_string(),
        })),
        ..Default::default()
    };
    assert_eq!(Ok(()), app.check_terminated_tls_access(&valid));
}

#[cfg(unix)]
#[tokio::test]
async fn test_stream_server_terminated_tls_mtls_subject_and_acme() {
    use pingap_certificate::rcgen;
    use pingap_config::CertificateConf;

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let id = format!(
        "{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    );

    struct Cleanup {
        #[cfg(feature = "openssl")]
        acme_domain: String,
        stop: tokio::sync::watch::Sender<bool>,
        up_task: tokio::task::JoinHandle<()>,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.stop.send(true);
            #[cfg(feature = "openssl")]
            pingap_certificate::remove_acme_alpn_cert(&self.acme_domain);
            self.up_task.abort();
        }
    }

    pingap_certificate::install_default_crypto_provider();
    let dir = tempfile::tempdir().unwrap();

    let make_ca = |cn: &str| {
        let mut p =
            rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = p.self_signed(&key).unwrap();
        (cert.pem(), cert.der().to_vec(), key)
    };
    let (ca_pem, ca_der, ca_key) = make_ca("stream-ca.test");
    let issuer = rcgen::Issuer::from_ca_cert_pem(&ca_pem, &ca_key).unwrap();
    let (other_ca_pem, _, other_ca_key) = make_ca("other-ca.test");
    let other_issuer =
        rcgen::Issuer::from_ca_cert_pem(&other_ca_pem, &other_ca_key).unwrap();

    let mut leaf_p =
        rcgen::CertificateParams::new(vec!["stream-mtls.test".to_string()])
            .unwrap();
    leaf_p.extended_key_usages =
        vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_cert = leaf_p.signed_by(&leaf_key, &issuer).unwrap();

    let sign_client =
        |iss: &rcgen::Issuer<'_, &rcgen::KeyPair>, cn: &str, serial: u64| {
            let mut p =
                rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
            p.serial_number = Some(rcgen::SerialNumber::from(serial));
            p.extended_key_usages =
                vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
            let mut dn = rcgen::DistinguishedName::new();
            dn.push(rcgen::DnType::CommonName, cn);
            p.distinguished_name = dn;
            let k = rcgen::KeyPair::generate().unwrap();
            let c = p.signed_by(&k, iss).unwrap();
            (
                c.pem(),
                k.serialize_pem(),
                c.der().to_vec(),
                k.serialize_der(),
            )
        };
    let (good_pem, good_key_pem, good_der, good_key_der) =
        sign_client(&issuer, "svc-client", 1001);
    let (bad_pem, bad_key_pem, bad_der, bad_key_der) =
        sign_client(&other_issuer, "bad-client", 2001);
    #[cfg(not(feature = "openssl"))]
    let _ = (&good_pem, &good_key_pem, &bad_pem, &bad_key_pem);
    #[cfg(not(feature = "tls-rustls"))]
    let _ = (&ca_der, &good_der, &good_key_der, &bad_der, &bad_key_der);

    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca_pem).unwrap();
    let log_path = dir.path().join("stream.log");

    struct StaticCerts(Arc<pingap_certificate::DynamicCertificates>);
    impl CertificateProvider for StaticCerts {
        fn get(
            &self,
            sni: &str,
        ) -> Option<Arc<pingap_certificate::TlsCertificate>> {
            self.get_pair(sni).first().cloned()
        }
        fn get_pair(&self, sni: &str) -> pingap_certificate::CertificatePair {
            pingap_certificate::lookup_certificates(&self.0, sni)
        }
        fn list(&self) -> Arc<pingap_certificate::DynamicCertificates> {
            self.0.clone()
        }
        fn store(&self, _data: pingap_certificate::DynamicCertificates) {}
    }

    let (certs, errs) =
        pingap_certificate::parse_certificates(&HashMap::from([(
            "stream_leaf".to_string(),
            CertificateConf {
                domains: Some("stream-mtls.test".to_string()),
                tls_cert: Some(leaf_cert.pem()),
                tls_key: Some(leaf_key.serialize_pem()),
                is_default: Some(true),
                ..Default::default()
            },
        )]));
    assert!(errs.is_empty(), "{errs:?}");

    let up_hits = Arc::new(AtomicUsize::new(0));
    let up_hits_srv = up_hits.clone();
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = up_listener.accept().await {
            up_hits_srv.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(b"PONG\n").await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let mut ups = AHashMap::new();
    ups.insert(
        "up".to_string(),
        make_upstream("up", &[up_addr.to_string()], None),
    );

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = probe.local_addr().unwrap();
    drop(probe);

    let stream_name = format!("tcp-mtls-{id}");
    #[cfg(feature = "openssl")]
    let acme_domain = format!("acme-stream-{id}.test");
    let conf = StreamConf {
        addr: proxy_addr.to_string(),
        upstream: Some("up".to_string()),
        global_certificates: Some(true),
        tls_client_ca: Some(ca_path.to_string_lossy().into_owned()),
        tls_client_auth: Some("require".to_string()),
        access_log: Some(format!(
            "{} {{\"stream\":\"{{stream}}\",\"subject\":\"{{tls_client_subject}}\",\"result\":\"{{result}}\"}}",
            log_path.display()
        )),
        idle_timeout: Some(Duration::from_secs(5)),
        ..Default::default()
    };

    let streams = StaticStreams::new(&stream_name, &conf);
    let listeners = ListenerRegistry::new();
    let (log_tx, mut log_rx) = tokio::sync::mpsc::channel::<BytesMut>(16);
    let srv = StreamServer::new(
        stream_name.clone(),
        conf.clone(),
        StreamContext {
            stream_provider: streams,
            upstream_provider: Arc::new(StaticUpstreams(ups)),
            certificate_provider: Arc::new(StaticCerts(Arc::new(certs))),
            server_conf: Arc::new(PingoraServerConf::default()),
            logger: Some(log_tx),
            listeners: listeners.clone(),
        },
    )
    .unwrap();
    let mut service = srv.build_service().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let _cleanup = Cleanup {
        #[cfg(feature = "openssl")]
        acme_domain: acme_domain.clone(),
        stop: stop_tx,
        up_task,
    };
    let srv_task = tokio::spawn(async move {
        let (tx, _rx) = tokio::sync::watch::channel(false);
        let notifier = pingora::services::ServiceReadyNotifier::new(tx);
        service.start_service(None, stop_rx, 1, notifier).await;
    });

    #[derive(Debug, PartialEq, Eq)]
    enum TlsPing {
        NotReady,
        Pong,
        Failed,
    }

    async fn try_tls_ping(
        addr: SocketAddr,
        sni: &str,
        ca_der: &[u8],
        openssl_auth: Option<(&str, &str)>,
        rustls_auth: Option<(&[u8], &[u8])>,
    ) -> TlsPing {
        #[cfg(feature = "openssl")]
        {
            use pingora::tls::pkey::PKey;
            use pingora::tls::ssl::{SslConnector, SslMethod, SslVerifyMode};
            use pingora::tls::x509::X509;
            use std::io::{ErrorKind, Read, Write};

            let _ = (ca_der, rustls_auth);
            let sni = sni.to_string();
            let auth =
                openssl_auth.map(|(c, k)| (c.to_string(), k.to_string()));
            tokio::task::spawn_blocking(move || {
                let tcp = match std::net::TcpStream::connect_timeout(
                    &addr,
                    Duration::from_secs(1),
                ) {
                    Ok(s) => s,
                    Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                        return TlsPing::NotReady;
                    },
                    Err(_) => return TlsPing::Failed,
                };
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                let mut b = SslConnector::builder(SslMethod::tls()).unwrap();
                b.set_verify(SslVerifyMode::NONE);
                if let Some((cert_pem, key_pem)) = auth {
                    let x509 = X509::from_pem(cert_pem.as_bytes()).unwrap();
                    let pkey =
                        PKey::private_key_from_pem(key_pem.as_bytes()).unwrap();
                    b.set_certificate(&x509).unwrap();
                    b.set_private_key(&pkey).unwrap();
                }
                let ssl =
                    b.build().configure().unwrap().into_ssl(&sni).unwrap();
                let Ok(mut tls) = ssl.connect(tcp) else {
                    return TlsPing::Failed;
                };
                if tls.write_all(b"ping\n").is_err() || tls.flush().is_err() {
                    return TlsPing::Failed;
                }
                let mut buf = Vec::new();
                let _ = tls.read_to_end(&mut buf);
                if buf.starts_with(b"PONG") {
                    TlsPing::Pong
                } else {
                    TlsPing::Failed
                }
            })
            .await
            .unwrap()
        }
        #[cfg(feature = "tls-rustls")]
        {
            use pingora::tls::{
                CertificateDer, ClientConfig, PrivateKeyDer, RootCertStore,
                ServerName, TlsConnector,
            };
            use std::io::ErrorKind;

            let _ = openssl_auth;
            let tcp = match TcpStream::connect(addr).await {
                Ok(s) => s,
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                    return TlsPing::NotReady;
                },
                Err(_) => return TlsPing::Failed,
            };
            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(ca_der.to_vec())).unwrap();
            let builder = ClientConfig::builder_with_provider(
                pingap_certificate::default_crypto_provider(),
            )
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
            let cfg = match rustls_auth {
                Some((cert_der, key_der)) => builder
                    .with_client_auth_cert(
                        vec![CertificateDer::from(cert_der.to_vec())],
                        PrivateKeyDer::try_from(key_der.to_vec()).unwrap(),
                    )
                    .unwrap(),
                None => builder.with_no_client_auth(),
            };
            let connector = TlsConnector::from(Arc::new(cfg));
            let server_name = ServerName::try_from(sni.to_string()).unwrap();
            let Ok(mut tls) = connector.connect(server_name, tcp).await else {
                return TlsPing::Failed;
            };
            if tls.write_all(b"ping\n").await.is_err()
                || tls.flush().await.is_err()
            {
                return TlsPing::Failed;
            }
            let mut buf = Vec::new();
            if matches!(
                timeout(Duration::from_secs(2), tls.read_to_end(&mut buf))
                    .await,
                Ok(Ok(_))
            ) && buf.starts_with(b"PONG")
            {
                TlsPing::Pong
            } else {
                TlsPing::Failed
            }
        }
    }

    async fn wait_tls_ping(
        addr: SocketAddr,
        sni: &str,
        ca_der: &[u8],
        openssl_auth: Option<(&str, &str)>,
        rustls_auth: Option<(&[u8], &[u8])>,
    ) -> bool {
        for _ in 0..100 {
            match try_tls_ping(addr, sni, ca_der, openssl_auth, rustls_auth)
                .await
            {
                TlsPing::NotReady => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                },
                TlsPing::Pong => return true,
                TlsPing::Failed => return false,
            }
        }
        false
    }

    // 1. `require`: trusted client passes and logs `{tls_client_subject}`;
    //    missing or untrusted client cert fails with 0 extra upstream hits.
    assert_eq!(
        true,
        wait_tls_ping(
            proxy_addr,
            "stream-mtls.test",
            &ca_der,
            Some((&good_pem, &good_key_pem)),
            Some((&good_der, &good_key_der)),
        )
        .await
    );
    assert_eq!(1, up_hits.load(Ordering::Relaxed));
    let log1 = String::from_utf8(
        timeout(Duration::from_secs(2), log_rx.recv())
            .await
            .unwrap()
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(log1.contains(r#""result":"ok""#), "{log1}");
    assert!(log1.contains("CN=svc-client"), "{log1}");

    assert_eq!(
        false,
        wait_tls_ping(proxy_addr, "stream-mtls.test", &ca_der, None, None)
            .await
    );
    assert_eq!(
        false,
        wait_tls_ping(
            proxy_addr,
            "stream-mtls.test",
            &ca_der,
            Some((&bad_pem, &bad_key_pem)),
            Some((&bad_der, &bad_key_der)),
        )
        .await
    );
    assert_eq!(1, up_hits.load(Ordering::Relaxed));

    // 2. Live reload to `optional`: missing client cert allowed, trusted client
    //    still logs subject, untrusted client cert still rejected.
    let opt_conf = StreamConf {
        tls_client_auth: Some("optional".to_string()),
        ..conf.clone()
    };
    assert_eq!(
        true,
        listeners
            .try_reload_stream_tls(&stream_name, &opt_conf)
            .unwrap()
    );

    assert_eq!(
        true,
        wait_tls_ping(proxy_addr, "stream-mtls.test", &ca_der, None, None)
            .await
    );
    assert_eq!(2, up_hits.load(Ordering::Relaxed));
    let log2 = String::from_utf8(
        timeout(Duration::from_secs(2), log_rx.recv())
            .await
            .unwrap()
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(log2.contains(r#""result":"ok""#), "{log2}");
    assert!(!log2.contains("CN=svc-client"), "{log2}");

    assert_eq!(
        true,
        wait_tls_ping(
            proxy_addr,
            "stream-mtls.test",
            &ca_der,
            Some((&good_pem, &good_key_pem)),
            Some((&good_der, &good_key_der)),
        )
        .await
    );
    assert_eq!(3, up_hits.load(Ordering::Relaxed));
    let log3 = String::from_utf8(
        timeout(Duration::from_secs(2), log_rx.recv())
            .await
            .unwrap()
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(log3.contains("CN=svc-client"), "{log3}");

    assert_eq!(
        false,
        wait_tls_ping(
            proxy_addr,
            "stream-mtls.test",
            &ca_der,
            Some((&bad_pem, &bad_key_pem)),
            Some((&bad_der, &bad_key_der)),
        )
        .await
    );
    assert_eq!(3, up_hits.load(Ordering::Relaxed));

    // 3. ACME `acme-tls/1` challenge completes TLS handshake, logs `"acme_challenge"`,
    //    and closes immediately with 0 upstream hits.
    #[cfg(feature = "openssl")]
    {
        use pingora::tls::ssl::{SslConnector, SslMethod, SslVerifyMode};

        pingap_certificate::set_acme_alpn_cert(
            &acme_domain,
            leaf_cert.pem().as_bytes(),
            leaf_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        let acme_sni = acme_domain.clone();
        let selected_acme = tokio::task::spawn_blocking(move || {
            let tcp = std::net::TcpStream::connect(proxy_addr).unwrap();
            let mut b = SslConnector::builder(SslMethod::tls()).unwrap();
            b.set_verify(SslVerifyMode::NONE);
            let mut ssl =
                b.build().configure().unwrap().into_ssl(&acme_sni).unwrap();
            ssl.set_alpn_protos(b"\x0aacme-tls/1").unwrap();
            let tls = ssl.connect(tcp).unwrap();
            tls.ssl().selected_alpn_protocol().map(|p| p.to_vec())
        })
        .await
        .unwrap();
        assert_eq!(Some(b"acme-tls/1".to_vec()), selected_acme);
        assert_eq!(3, up_hits.load(Ordering::Relaxed));
        let log4 = String::from_utf8(
            timeout(Duration::from_secs(2), log_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(log4.contains(r#""result":"acme_challenge""#), "{log4}");
    }

    drop(_cleanup);
    let _ = timeout(Duration::from_secs(2), srv_task).await;
}

#[cfg(unix)]
#[tokio::test]
async fn test_terminated_tls_stream_proxy_protocol_hot_reload() {
    use pingap_certificate::rcgen;
    use pingap_config::CertificateConf;

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let id = format!(
        "{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    );
    pingap_certificate::install_default_crypto_provider();

    let mut ca_p =
        rcgen::CertificateParams::new(vec!["pp-reload-ca.test".to_string()])
            .unwrap();
    ca_p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_p.self_signed(&ca_key).unwrap();
    let issuer =
        rcgen::Issuer::from_ca_cert_pem(&ca_cert.pem(), &ca_key).unwrap();

    let mut leaf_p =
        rcgen::CertificateParams::new(vec!["pp-reload.test".to_string()])
            .unwrap();
    leaf_p.extended_key_usages =
        vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_cert = leaf_p.signed_by(&leaf_key, &issuer).unwrap();

    struct StaticCerts(Arc<pingap_certificate::DynamicCertificates>);
    impl CertificateProvider for StaticCerts {
        fn get(
            &self,
            sni: &str,
        ) -> Option<Arc<pingap_certificate::TlsCertificate>> {
            self.get_pair(sni).first().cloned()
        }
        fn get_pair(&self, sni: &str) -> pingap_certificate::CertificatePair {
            pingap_certificate::lookup_certificates(&self.0, sni)
        }
        fn list(&self) -> Arc<pingap_certificate::DynamicCertificates> {
            self.0.clone()
        }
        fn store(&self, _data: pingap_certificate::DynamicCertificates) {}
    }

    let (certs, errs) =
        pingap_certificate::parse_certificates(&HashMap::from([(
            "pp_reload_leaf".to_string(),
            CertificateConf {
                domains: Some("pp-reload.test".to_string()),
                tls_cert: Some(leaf_cert.pem()),
                tls_key: Some(leaf_key.serialize_pem()),
                is_default: Some(true),
                ..Default::default()
            },
        )]));
    assert!(errs.is_empty(), "{errs:?}");

    let (up_addr, up_task) = spawn_tagged_tcp_echo(b"OK:").await;
    let mut ups = AHashMap::new();
    ups.insert(
        "up".to_string(),
        make_upstream("up", &[up_addr.to_string()], None),
    );

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = probe.local_addr().unwrap();
    drop(probe);

    let stream_name = format!("tls-pp-reload-{id}");
    let conf = StreamConf {
        addr: proxy_addr.to_string(),
        upstream: Some("up".to_string()),
        global_certificates: Some(true),
        proxy_protocol: Some(false),
        access_log: Some(
            "/tmp/pp-reload.log {\"client_ip\":\"{client_ip}\",\"pp_authority\":\"{pp_authority}\",\"result\":\"{result}\"}"
                .to_string(),
        ),
        idle_timeout: Some(Duration::from_secs(5)),
        ..Default::default()
    };
    let streams = StaticStreams::new(&stream_name, &conf);
    let listeners = ListenerRegistry::new();
    let (log_tx, mut log_rx) = tokio::sync::mpsc::channel::<BytesMut>(16);
    let srv = StreamServer::new(
        stream_name.clone(),
        conf.clone(),
        StreamContext {
            stream_provider: streams.clone(),
            upstream_provider: Arc::new(StaticUpstreams(ups)),
            certificate_provider: Arc::new(StaticCerts(Arc::new(certs))),
            server_conf: Arc::new(PingoraServerConf::default()),
            logger: Some(log_tx),
            listeners,
        },
    )
    .unwrap()
    .with_trusted_proxy(|ip| ip.is_loopback());
    // Store must be pre-allocated even when `proxy_protocol` starts false.
    assert_eq!(true, srv.app.proxy_protocol_tlvs.is_some());
    let mut service = srv.build_service().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let srv_task = tokio::spawn(async move {
        let (tx, _rx) = tokio::sync::watch::channel(false);
        let notifier = pingora::services::ServiceReadyNotifier::new(tx);
        service.start_service(None, stop_rx, 1, notifier).await;
    });

    let send_tls_ping = |phase: &'static str, preamble: Option<Vec<u8>>| {
        let ca_der = ca_cert.der().to_vec();
        async move {
            #[cfg(feature = "openssl")]
            {
                use pingora::tls::ssl::{
                    SslConnector, SslMethod, SslVerifyMode,
                };
                use std::io::{ErrorKind, Read, Write};
                let _ = ca_der;
                tokio::task::spawn_blocking(move || {
                    let tcp = loop {
                        match std::net::TcpStream::connect_timeout(
                            &proxy_addr,
                            Duration::from_secs(1),
                        ) {
                            Ok(s) => break s,
                            Err(e)
                                if e.kind() == ErrorKind::ConnectionRefused =>
                            {
                                std::thread::sleep(Duration::from_millis(15));
                            },
                            Err(e) => panic!("{phase} connect fail: {e}"),
                        }
                    };
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut tcp = tcp;
                    if let Some(pp) = preamble {
                        tcp.write_all(&pp).unwrap();
                    }
                    let mut b =
                        SslConnector::builder(SslMethod::tls()).unwrap();
                    b.set_verify(SslVerifyMode::NONE);
                    let ssl = b
                        .build()
                        .configure()
                        .unwrap()
                        .into_ssl("pp-reload.test")
                        .unwrap();
                    let mut tls = ssl
                        .connect(tcp)
                        .unwrap_or_else(|e| panic!("{phase} tls fail: {e}"));
                    tls.write_all(b"ping").unwrap();
                    tls.flush().unwrap();
                    let _ = tls.shutdown();
                    let mut out = Vec::new();
                    let _ = tls.read_to_end(&mut out);
                    out
                })
                .await
                .unwrap()
            }
            #[cfg(feature = "tls-rustls")]
            {
                use pingora::tls::{
                    CertificateDer, ClientConfig, RootCertStore, ServerName,
                    TlsConnector,
                };
                let mut tcp = loop {
                    match TcpStream::connect(proxy_addr).await {
                        Ok(s) => break s,
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(15)).await
                        },
                    }
                };
                if let Some(pp) = preamble {
                    tcp.write_all(&pp).await.unwrap();
                }
                let mut roots = RootCertStore::empty();
                roots.add(CertificateDer::from(ca_der)).unwrap();
                let cfg = ClientConfig::builder_with_provider(
                    pingap_certificate::default_crypto_provider(),
                )
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
                let connector = TlsConnector::from(Arc::new(cfg));
                let sni =
                    ServerName::try_from("pp-reload.test".to_string()).unwrap();
                let mut tls = connector
                    .connect(sni, tcp)
                    .await
                    .unwrap_or_else(|e| panic!("{phase} tls fail: {e}"));
                tls.write_all(b"ping").await.unwrap();
                tls.shutdown().await.unwrap();
                let mut out = Vec::new();
                let _ =
                    timeout(Duration::from_secs(2), tls.read_to_end(&mut out))
                        .await;
                out
            }
        }
    };

    // 1. Starts with `proxy_protocol = false`: plain TLS succeeds.
    let out1 = send_tls_ping("phase1", None).await;
    assert_eq!(b"OK:ping", out1.as_slice());
    let log1 = String::from_utf8(
        timeout(Duration::from_secs(2), log_rx.recv())
            .await
            .unwrap()
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(log1.contains(r#""result":"ok""#), "{log1}");
    assert!(log1.contains(r#""pp_authority":"""#), "{log1}");

    // 2. Hot-reload `proxy_protocol = true`: PROXY v2 + TLVs + TLS succeeds.
    let on_conf = StreamConf {
        proxy_protocol: Some(true),
        ..conf.clone()
    };
    streams.swap(&stream_name, &on_conf);

    let mut payload_addr = vec![192, 0, 2, 55, 198, 51, 100, 1];
    payload_addr.extend_from_slice(&51234u16.to_be_bytes());
    payload_addr.extend_from_slice(&443u16.to_be_bytes());
    payload_addr.push(pingap_core::PP2_TYPE_AUTHORITY);
    payload_addr.extend_from_slice(&(15u16).to_be_bytes());
    payload_addr.extend_from_slice(b"hot.example.com");
    let mut pp2 = b"\r\n\r\n\0\r\nQUIT\n\x21\x11".to_vec();
    pp2.extend_from_slice(&(payload_addr.len() as u16).to_be_bytes());
    pp2.extend_from_slice(&payload_addr);

    let out2 = send_tls_ping("phase2", Some(pp2)).await;
    assert_eq!(b"OK:ping", out2.as_slice());
    let log2 = String::from_utf8(
        timeout(Duration::from_secs(2), log_rx.recv())
            .await
            .unwrap()
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(log2.contains(r#""client_ip":"192.0.2.55""#), "{log2}");
    assert!(
        log2.contains(r#""pp_authority":"hot.example.com""#),
        "{log2}"
    );
    assert!(log2.contains(r#""result":"ok""#), "{log2}");

    // 3. Hot-reload back to `proxy_protocol = false`: plain TLS succeeds again.
    streams.swap(&stream_name, &conf);
    let out3 = send_tls_ping("phase3", None).await;
    assert_eq!(b"OK:ping", out3.as_slice());
    let log3 = String::from_utf8(
        timeout(Duration::from_secs(2), log_rx.recv())
            .await
            .unwrap()
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(log3.contains(r#""pp_authority":"""#), "{log3}");
    assert!(log3.contains(r#""result":"ok""#), "{log3}");

    let _ = stop_tx.send(true);
    let _ = timeout(Duration::from_secs(2), srv_task).await;
    up_task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn test_tcp_stream_max_connections_and_no_healthy_backend_recent_events()
{
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let id = format!(
        "{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    );

    // 1. `max_connections = 1`: concurrent 2nd connection is rejected and logged
    //    into `RecentEventKind::StreamError`.
    let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
    let hold_rx = Arc::new(tokio::sync::Mutex::new(Some(hold_rx)));
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<()>();
    let accepted_tx = Arc::new(parking_lot::Mutex::new(Some(accepted_tx)));

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let hold_accepts = Arc::new(AtomicUsize::new(0));
    let hold_accepts_srv = hold_accepts.clone();
    let up_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = up_listener.accept().await {
            hold_accepts_srv.fetch_add(1, Ordering::Relaxed);
            if let Some(tx) = accepted_tx.lock().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = hold_rx.lock().await.take() {
                let _ = rx.await;
            }
            let _ = sock.write_all(b"OK\n").await;
            let _ = sock.shutdown().await;
        }
    });

    let mut ups = AHashMap::new();
    ups.insert(
        "hold_up".to_string(),
        make_upstream("hold_up", &[up_addr.to_string()], None),
    );
    let dir = tempfile::tempdir().unwrap();
    let max_stream_name = format!("tcp-maxconn-{id}");
    let max_conf = StreamConf {
        addr: "127.0.0.1:0".to_string(),
        upstream: Some("hold_up".to_string()),
        max_connections: Some(1),
        access_log: Some(format!(
            "{} {{stream}} {{result}}",
            dir.path().join("max.log").display()
        )),
        ..Default::default()
    };
    let (log_tx1, mut log_rx1) = tokio::sync::mpsc::channel::<BytesMut>(8);
    let max_app = Arc::new(
        StreamApp::new(
            max_stream_name.clone(),
            StaticStreams::new(&max_stream_name, &max_conf),
            Arc::new(StaticUpstreams(ups)),
        )
        .with_access_logger(Some(log_tx1)),
    );
    let (max_proxy_addr, stop_max) = spawn_stream_proxy(max_app);

    let mut c1 = TcpStream::connect(max_proxy_addr).await.unwrap();
    c1.write_all(b"hold").await.unwrap();
    accepted_rx.await.unwrap();

    let mut c2 = TcpStream::connect(max_proxy_addr).await.unwrap();
    let mut c2_buf = Vec::new();
    let _ = timeout(Duration::from_secs(1), c2.read_to_end(&mut c2_buf))
        .await
        .unwrap();
    assert!(c2_buf.is_empty());
    assert_eq!(1, hold_accepts.load(Ordering::Relaxed));

    let max_log = String::from_utf8(
        timeout(Duration::from_secs(1), log_rx1.recv())
            .await
            .unwrap()
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(max_log.contains("max_connections"), "{max_log}");
    assert!(
        pingap_core::recent_events(
            Some(RecentEventKind::StreamError),
            pingap_core::MAX_RECENT_EVENTS,
        )
        .into_iter()
        .any(|ev| ev.server.as_deref() == Some(max_stream_name.as_str())
            && ev.message.contains("max_connections"))
    );

    let _ = hold_tx.send(());
    let mut c1_buf = Vec::new();
    let _ = c1.read_to_end(&mut c1_buf).await;
    assert_eq!(b"OK\n", &c1_buf[..]);
    let _ = stop_max.send(true);
    up_task.abort();

    // 2. `no_healthy_backend`: real TCP connection against unhealthy upstream
    //    records `StreamError` recent event with `"no_healthy_backend"`.
    let dead_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_probe.local_addr().unwrap().to_string();
    drop(dead_probe);
    let dead_up = Arc::new(
        Upstream::new(
            "dead_tcp",
            &UpstreamConf {
                addrs: vec![dead_addr],
                ..Default::default()
            },
            None,
        )
        .unwrap(),
    );
    dead_up.run_health_check().await.unwrap();

    let mut dead_ups = AHashMap::new();
    dead_ups.insert("dead_tcp".to_string(), dead_up);
    let dead_stream_name = format!("tcp-nohealthy-{id}");
    let dead_conf = StreamConf {
        addr: "127.0.0.1:0".to_string(),
        upstream: Some("dead_tcp".to_string()),
        access_log: Some(format!(
            "{} {{stream}} {{result}}",
            dir.path().join("dead.log").display()
        )),
        ..Default::default()
    };
    let (log_tx2, mut log_rx2) = tokio::sync::mpsc::channel::<BytesMut>(8);
    let dead_app = Arc::new(
        StreamApp::new(
            dead_stream_name.clone(),
            StaticStreams::new(&dead_stream_name, &dead_conf),
            Arc::new(StaticUpstreams(dead_ups)),
        )
        .with_access_logger(Some(log_tx2)),
    );
    let (dead_proxy_addr, stop_dead) = spawn_stream_proxy(dead_app);

    let mut c3 = TcpStream::connect(dead_proxy_addr).await.unwrap();
    let mut c3_buf = Vec::new();
    let _ = timeout(Duration::from_secs(1), c3.read_to_end(&mut c3_buf))
        .await
        .unwrap();
    let dead_log = String::from_utf8(
        timeout(Duration::from_secs(1), log_rx2.recv())
            .await
            .unwrap()
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(dead_log.contains("no_healthy_backend"), "{dead_log}");
    assert!(
        pingap_core::recent_events(
            Some(RecentEventKind::StreamError),
            pingap_core::MAX_RECENT_EVENTS,
        )
        .into_iter()
        .any(|ev| ev.server.as_deref() == Some(dead_stream_name.as_str())
            && ev.category.as_deref() == Some("dead_tcp")
            && ev.message.contains("no_healthy_backend"))
    );

    let _ = stop_dead.send(true);
}

#[tokio::test]
async fn test_tcp_stream_access_log_sink_hot_reload() {
    let _access_log_lock = crate::access_log::ACCESS_LOG_TEST_LOCK.lock().await;

    let dir = tempfile::tempdir().unwrap();
    let file_a = dir.path().join("tcp_a.log");
    let file_b = dir.path().join("tcp_b.log");
    let (up_addr, _up_task) = spawn_tagged_tcp_echo(b"TCP:").await;
    let mut ups = AHashMap::new();
    ups.insert(
        "tcp_up".to_string(),
        make_upstream("tcp_up", &[up_addr.to_string()], None),
    );

    let stream_name = format!("tcp-log-reload-{}", std::process::id());
    let listeners = ListenerRegistry::new();
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = probe.local_addr().unwrap();
    drop(probe);

    let base_conf = StreamConf {
        addr: proxy_addr.to_string(),
        upstream: Some("tcp_up".to_string()),
        ..Default::default()
    };
    let streams = StaticStreams::new(&stream_name, &base_conf);
    let server = StreamServer::new(
        stream_name.clone(),
        base_conf.clone(),
        StreamContext {
            stream_provider: streams.clone(),
            upstream_provider: Arc::new(StaticUpstreams(ups)),
            certificate_provider: Arc::new(EmptyCerts),
            server_conf: Arc::new(PingoraServerConf::default()),
            logger: None,
            listeners: listeners.clone(),
        },
    )
    .unwrap();
    let mut service = server.build_service().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let srv_task = tokio::spawn(async move {
        let (tx, _rx) = tokio::sync::watch::channel(false);
        let notifier = pingora::services::ServiceReadyNotifier::new(tx);
        #[cfg(unix)]
        service.start_service(None, stop_rx, 1, notifier).await;
        #[cfg(not(unix))]
        service.start_service(stop_rx, 1, notifier).await;
    });

    let send_ping = |tag: &'static str| async move {
        let mut client = loop {
            match TcpStream::connect(proxy_addr).await {
                Ok(s) => break s,
                Err(_) => tokio::time::sleep(Duration::from_millis(15)).await,
            }
        };
        client.write_all(tag.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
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

    // 1. None -> file_a
    reload_conf(Some(format!(
        "{}?rolling=never {{stream}} {{result}}",
        file_a.display()
    )));
    send_ping("first").await;

    // 2. file_a -> application ("tiny") -> file_b
    reload_conf(Some("tiny".to_string()));
    send_ping("app").await;

    reload_conf(Some(format!(
        "{}?rolling=never {{stream}} {{result}}",
        file_b.display()
    )));
    send_ping("second").await;

    // 3. file_b -> None (closes file_b sender, flushing buffered lines)
    reload_conf(None);
    send_ping("third").await;

    let read_dir_file = |prefix: &str| -> String {
        let mut out = String::new();
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let entry = entry.unwrap();
            if entry.file_name().to_string_lossy().starts_with(prefix) {
                out.push_str(&std::fs::read_to_string(entry.path()).unwrap());
            }
        }
        out
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let a = read_dir_file("tcp_a.log");
        let b = read_dir_file("tcp_b.log");
        if a.contains(&stream_name) && b.contains(&stream_name) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for TCP stream logs: a={a:?}, b={b:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let _ = stop_tx.send(true);
    let _ = timeout(Duration::from_secs(2), srv_task).await;
}

#[cfg(unix)]
#[tokio::test]
async fn test_tcp_stream_fallback_upstream_on_primary_dial_failure() {
    // Bind then immediately drop the primary listener so connecting to it fails.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fb_addr = fb_listener.local_addr().unwrap();
    let fb_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = fb_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(b"FB:").await;
                    let _ = s.write_all(&buf[..n]).await;
                }
                let _ = s.shutdown().await;
            });
        }
    });

    let mut up_map = AHashMap::new();
    up_map.insert(
        "primary".to_string(),
        make_upstream("primary", &[dead_addr.to_string()], None),
    );
    up_map.insert(
        "backup".to_string(),
        make_upstream("backup", &[fb_addr.to_string()], None),
    );

    let stream_name = format!("tcp-fb-{}", std::process::id());
    let conf = StreamConf {
        addr: "127.0.0.1:0".to_string(),
        upstream: Some("primary".to_string()),
        fallback_upstream: Some("backup".to_string()),
        access_log: Some("{stream} {upstream} {result}".to_string()),
        ..Default::default()
    };
    let (log_tx, mut log_rx) = tokio::sync::mpsc::channel::<BytesMut>(8);
    let app = Arc::new(
        StreamApp::new(
            stream_name.clone(),
            StaticStreams::new(&stream_name, &conf),
            Arc::new(StaticUpstreams(up_map)),
        )
        .with_access_logger(Some(log_tx)),
    );
    let (proxy_addr, stop_tx) = spawn_stream_proxy(app);

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(b"hello-fallback").await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    assert_eq!(b"FB:hello-fallback", reply.as_slice());

    let log_line = String::from_utf8(
        timeout(Duration::from_secs(1), log_rx.recv())
            .await
            .unwrap()
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        log_line.contains(&format!("{stream_name} backup ok")),
        "{log_line}"
    );

    let _ = stop_tx.send(true);
    fb_task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn test_tcp_stream_sni_fallback_replays_client_hello_and_failure_edges() {
    let dead_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_l.local_addr().unwrap();
    drop(dead_l);

    let (fb_addr, fb_task) = spawn_tagged_tcp_echo(b"SNIFB:").await;

    let mut up_map = AHashMap::new();
    up_map.insert(
        "sni_primary".to_string(),
        make_upstream("sni_primary", &[dead_addr.to_string()], None),
    );
    up_map.insert(
        "sni_backup".to_string(),
        make_upstream("sni_backup", &[fb_addr.to_string()], None),
    );

    let (log_tx, mut log_rx) = tokio::sync::mpsc::channel(16);
    let conf = StreamConf {
        addr: "127.0.0.1:0".to_string(),
        upstream: Some("sni_default".to_string()),
        sni_routes: Some(std::collections::BTreeMap::from([(
            "api.example.com".to_string(),
            "sni_primary".to_string(),
        )])),
        fallback_upstream: Some("sni_backup".to_string()),
        access_log: Some("{stream} {sni} {upstream} {result}".to_string()),
        ..Default::default()
    };
    let stream_name = format!("tcp-sni-fb-{}", std::process::id());
    let app = Arc::new(
        StreamApp::new(
            stream_name.clone(),
            StaticStreams::new(&stream_name, &conf),
            Arc::new(StaticUpstreams(up_map)),
        )
        .with_access_logger_handle(Arc::new(ArcSwap::from_pointee(
            ActiveAccessLogger {
                sink_key: None,
                to_application: false,
                sender: Some(log_tx),
            },
        ))),
    );
    let (proxy_addr, stop_tx) = spawn_stream_proxy(app.clone());

    let hello = client_hello_records(
        &client_hello_body(
            0x0303,
            &[0x1301],
            Some(&[(0x0000, sni_ext("api.example.com"))]),
        ),
        24,
    );
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    for piece in hello.chunks(19) {
        client.write_all(piece).await.unwrap();
        tokio::task::yield_now().await;
    }
    client.write_all(b"TAIL").await.unwrap();
    client.shutdown().await.unwrap();

    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    assert_eq!(true, reply.starts_with(b"SNIFB:"));
    assert_eq!(&hello[..], &reply[6..6 + hello.len()]);
    assert_eq!(&b"TAIL"[..], &reply[6 + hello.len()..]);

    let log1 = String::from_utf8(
        timeout(Duration::from_secs(1), log_rx.recv())
            .await
            .unwrap()
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        log1.contains(&format!("{stream_name} api.example.com sni_backup ok")),
        "{log1}"
    );

    let _ = stop_tx.send(true);
    fb_task.abort();

    // Both primary and fallback failing returns connect_failed without panic.
    let dead_fb_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_fb_addr = dead_fb_l.local_addr().unwrap();
    drop(dead_fb_l);
    let mut up_both_dead = AHashMap::new();
    up_both_dead.insert(
        "sni_primary".to_string(),
        make_upstream("sni_primary", &[dead_addr.to_string()], None),
    );
    up_both_dead.insert(
        "sni_backup".to_string(),
        make_upstream("sni_backup", &[dead_fb_addr.to_string()], None),
    );
    let app_dead = StreamApp::new(
        "dead-both".to_string(),
        StaticStreams::new("dead-both", &conf),
        Arc::new(StaticUpstreams(up_both_dead)),
    );
    let runtime = StreamRuntime::try_from_conf(&stream_name, &conf).unwrap();
    let params = RelayParams {
        client_addr: None,
        local_addr: None,
        peeked_bytes: b"abc",
        client_eof: false,
        terminated_tls: false,
    };
    let (_, shutdown_live) = tokio::sync::watch::channel(false);
    let err_both_fail = dial_tcp_stream(
        &*app_dead.upstream_provider,
        TcpDialRequest {
            runtime: &runtime,
            primary_upstream: "sni_primary",
            client_addr: params.client_addr,
            local_addr: params.local_addr,
            initial_payload: params.peeked_bytes,
            shutdown: &shutdown_live,
        },
    )
    .await
    .err()
    .unwrap();
    assert_eq!("connect_failed", err_both_fail.as_tag());
    assert_eq!("sni_backup", err_both_fail.upstream_name);

    // Shutdown abort must NOT fail over to `sni_backup`.
    let (fb2_addr, fb2_task) = spawn_tagged_tcp_echo(b"FB2:").await;
    let mut up_map2 = AHashMap::new();
    up_map2.insert(
        "sni_primary".to_string(),
        make_upstream("sni_primary", &[dead_addr.to_string()], None),
    );
    up_map2.insert(
        "sni_backup".to_string(),
        make_upstream("sni_backup", &[fb2_addr.to_string()], None),
    );
    let app2 = StreamApp::new(
        "sd-test".to_string(),
        StaticStreams::new("sd-test", &conf),
        Arc::new(StaticUpstreams(up_map2)),
    );
    let (sd_tx, sd_rx) = tokio::sync::watch::channel(true);
    let err_sd = dial_tcp_stream(
        &*app2.upstream_provider,
        TcpDialRequest {
            runtime: &runtime,
            primary_upstream: "sni_primary",
            client_addr: params.client_addr,
            local_addr: params.local_addr,
            initial_payload: params.peeked_bytes,
            shutdown: &sd_rx,
        },
    )
    .await
    .err()
    .unwrap();
    assert_eq!("shutdown", err_sd.as_tag());
    assert_eq!("sni_primary", err_sd.upstream_name);
    drop(sd_tx);
    fb2_task.abort();
}

#[test]
fn test_stream_server_empty_and_whitespace_addr_errors() {
    for raw_addr in ["", "   ", " , ", " , \t , "] {
        let conf = StreamConf {
            addr: raw_addr.to_string(),
            upstream: Some("u1".to_string()),
            ..Default::default()
        };
        let make_ctx = || StreamContext {
            stream_provider: StaticStreams::new("empty-addr", &conf),
            upstream_provider: Arc::new(StaticUpstreams(AHashMap::new())),
            certificate_provider: Arc::new(EmptyCerts),
            server_conf: Arc::new(PingoraServerConf::default()),
            logger: None,
            listeners: ListenerRegistry::new(),
        };
        let err_check = StreamServer::new(
            "empty-addr".to_string(),
            conf.clone(),
            make_ctx(),
        )
        .unwrap()
        .check()
        .unwrap_err();
        assert_eq!(true, err_check.to_string().contains("addr is empty"));

        let build_ctx = make_ctx();
        let err_build =
            match StreamServer::new("empty-addr".to_string(), conf, build_ctx)
                .unwrap()
                .build_service()
            {
                Ok(_) => panic!("expected empty addr build_service to fail"),
                Err(err) => err,
            };
        assert_eq!(true, err_build.to_string().contains("addr is empty"));
    }
}

#[test]
fn test_format_socket_addr_edge_cases() {
    let mut buf = [0u8; 64];
    assert_eq!("-", format_socket_addr(None, &mut buf));
    assert_eq!(
        "0.0.0.0:0",
        format_socket_addr(Some("0.0.0.0:0".parse().unwrap()), &mut buf)
    );
    assert_eq!(
        "[::]:0",
        format_socket_addr(Some("[::]:0".parse().unwrap()), &mut buf)
    );

    let max_v6 = SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(
            0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ),
        65535,
        0,
        u32::MAX,
    ));
    let expected = format!("{max_v6}");
    assert_eq!(true, expected.len() < 64);
    assert_eq!(
        expected.as_str(),
        format_socket_addr(Some(max_v6), &mut buf)
    );
}

#[tokio::test]
async fn test_peek_client_hello_exceeding_max_peek_bytes_falls_through() {
    // Two valid TLS handshake records: the first carries a 4-byte ClientHello
    // header declaring a 16 KiB body (`<= MAX_CLIENT_HELLO_SIZE`) plus 8188
    // bytes of payload; the second declares a 16384-byte record but leaves
    // it incomplete past `MAX_PEEK_BYTES` so `read_client_hello_ref` stays
    // `Incomplete` instead of `Invalid`.
    let mut wire = Vec::new();
    wire.extend_from_slice(&[0x16, 0x03, 0x01, 0x20, 0x00]);
    wire.extend_from_slice(&[0x01, 0x00, 0x40, 0x00]);
    wire.resize(5 + 8192, 0xaa);

    wire.extend_from_slice(&[0x16, 0x03, 0x01, 0x40, 0x00]);
    wire.resize(MAX_PEEK_BYTES + 4096, 0xbb);

    let (mut writer, mut reader) = tokio::io::duplex(64 * 1024);
    writer.write_all(&wire).await.unwrap();
    // Keep `writer` open so `peek_client_hello` must stop purely on
    // `MAX_PEEK_BYTES` rather than EOF or timeout.
    let peek = timeout(
        Duration::from_secs(1),
        peek_client_hello(&mut reader, Duration::from_secs(5)),
    )
    .await
    .expect("peek_client_hello should stop immediately at MAX_PEEK_BYTES");

    assert_eq!(None, peek.sni);
    assert_eq!(false, peek.client_eof);
    assert_eq!(false, peek.timed_out_empty);
    assert_eq!(true, peek.buf.len() >= MAX_PEEK_BYTES);
    assert_eq!(&wire[..peek.buf.len()], peek.buf.as_slice());
}
