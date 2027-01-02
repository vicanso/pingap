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

use super::selection::has_failed;
use super::{
    PeerAttempt, Upstream, UpstreamConf, UpstreamProvider,
    health_check_connector, http_peer_for_backend, new_backends,
};
use crate::new_ahash_upstreams;
use crate::tls::{CLIENT_CERT, CLIENT_KEY};
use crate::transparent_dns::TRANSPARENT_DNS_TEST_LOCK;
use bytesize::ByteSize;
use pingap_core::UpstreamInstance;
use pingap_discovery::Discovery;
use pingora::protocols::ALPN;
use pingora::protocols::l4::socket::SocketAddr as BackendAddr;
use pingora::proxy::Session;
use pingora::upstreams::peer::{
    H1UpgradePolicy, HttpUpstreamRequestPolicy, Peer,
};
use pretty_assertions::assert_eq;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::Duration;
use tokio_test::io::Builder;

struct TmpProvider {
    upstream: Arc<Upstream>,
}

impl UpstreamProvider for TmpProvider {
    fn get(&self, name: &str) -> Option<Arc<Upstream>> {
        if name == self.upstream.name.as_ref() {
            return Some(self.upstream.clone());
        }
        None
    }
    fn list(&self) -> Vec<(String, Arc<Upstream>)> {
        vec![(
            self.upstream.name.as_ref().to_string(),
            self.upstream.clone(),
        )]
    }
}

pub(super) struct MapProvider(pub(super) HashMap<String, Arc<Upstream>>);

impl UpstreamProvider for MapProvider {
    fn get(&self, name: &str) -> Option<Arc<Upstream>> {
        self.0.get(name).cloned()
    }

    fn list(&self) -> Vec<(String, Arc<Upstream>)> {
        self.0.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }
}

pub(super) struct RecordingNotification {
    pub(super) events: Arc<
        std::sync::Mutex<Vec<(pingap_core::NotificationLevel, String, String)>>,
    >,
}

#[async_trait::async_trait]
impl pingap_core::Notification for RecordingNotification {
    async fn notify(&self, data: pingap_core::NotificationData) {
        self.events.lock().unwrap().push((
            data.level,
            data.title,
            data.message,
        ));
    }
}

pub(super) async fn spawn_http_server(
    respond_ok: Arc<AtomicBool>,
    hits: Arc<std::sync::atomic::AtomicUsize>,
) -> String {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            hits.fetch_add(1, Ordering::Relaxed);
            let ok = respond_ok.load(Ordering::Relaxed);
            tokio::spawn(async move {
                let body = if ok {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".as_slice()
                } else {
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"
                        .as_slice()
                };
                let _ = stream.write_all(body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

pub(super) async fn spawn_stalling_server(
    hits: Arc<std::sync::atomic::AtomicUsize>,
) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            hits.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let _stream = stream;
                tokio::time::sleep(Duration::from_millis(350)).await;
            });
        }
    });
    addr
}

/// Listeners for the health check of a test to find, and their
/// addresses.
pub(super) fn listening(
    count: usize,
) -> (Vec<std::net::TcpListener>, Vec<String>) {
    let listeners: Vec<_> = (0..count)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs = listeners
        .iter()
        .map(|listener| listener.local_addr().unwrap().to_string())
        .collect();
    (listeners, addrs)
}

/// A session to ask an upstream for a peer with.
pub(super) async fn request_session() -> Session {
    let mock_io = Builder::new()
        .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    session
}

/// The peer of an attempt of a request that `failed` backends have
/// failed already.
pub(super) async fn peer_after(
    up: &Upstream,
    session: &Session,
    failed: &[String],
) -> Option<String> {
    up.new_http_peer_for(
        session,
        PeerAttempt {
            client_ip: &mut None,
            count_processing: false,
            failed,
            inflight: None,
            sticky_cookie: None,
            location: None,
        },
    )
    .await
    .map(|peer| peer.address().to_string())
}

/// A unix backend is an `HttpPeer` of that path. `HttpPeer::new` is not
/// used: it only builds an IP peer.
#[cfg(unix)]
#[test]
fn test_unix_backend_peer_is_the_path() {
    let path = "/tmp/pingap-upstream.sock";
    let unix = match std::os::unix::net::SocketAddr::from_pathname(path) {
        Ok(addr) => addr,
        Err(err) => panic!("path: {err}"),
    };
    let backend = pingora::lb::Backend {
        addr: pingora::protocols::l4::socket::SocketAddr::Unix(unix),
        weight: 2,
        ext: http::Extensions::new(),
    };
    let peer = match http_peer_for_backend(&backend, true, "app".to_string()) {
        Some(peer) => peer,
        None => panic!("expected a peer"),
    };
    let got = peer.address().as_unix().and_then(|addr| addr.as_pathname());
    let Some(got) = got else {
        panic!("expected a unix address");
    };
    assert_eq!(std::path::Path::new(path), got);
    // The retry list and this peer spell the address the same way.
    assert_eq!(backend.addr.to_string(), peer.address().to_string());
    assert!(has_failed(&backend, &[peer.address().to_string()]));
    assert!(!has_failed(
        &backend,
        &["unix:/tmp/pingap-upstream.sock".to_string()]
    ));
}

#[test]
fn test_new_backends() {
    let _ = new_backends(
        "",
        &Discovery::new(vec![
            "192.168.1.1:8001 10".to_string(),
            "192.168.1.2:8001".to_string(),
        ]),
    )
    .unwrap();

    let _ = new_backends(
        "",
        &Discovery::new(vec![
            "192.168.1.1".to_string(),
            "192.168.1.2:8001".to_string(),
        ]),
    )
    .unwrap();

    let _ =
        new_backends("dns", &Discovery::new(vec!["example.test".to_string()]))
            .unwrap();
}

#[test]
fn test_new_upstream() {
    let result = Upstream::new(
        "charts",
        &UpstreamConf {
            ..Default::default()
        },
        None,
    );
    assert_eq!(
        "Common error, category: new_upstream, upstream addrs is empty",
        result.err().unwrap().to_string()
    );

    let up = Upstream::new(
        "charts",
        &UpstreamConf {
            addrs: vec!["192.168.1.1".to_string()],
            algo: Some("hash:cookie:user-id".to_string()),
            alpn: Some("h2".to_string()),
            max_h2_streams: Some(100),
            connection_timeout: Some(Duration::from_secs(5)),
            total_connection_timeout: Some(Duration::from_secs(10)),
            read_timeout: Some(Duration::from_secs(3)),
            idle_timeout: Some(Duration::from_secs(30)),
            write_timeout: Some(Duration::from_secs(5)),
            tcp_idle: Some(Duration::from_secs(60)),
            tcp_probe_count: Some(100),
            tcp_interval: Some(Duration::from_secs(60)),
            tcp_recv_buf: Some(bytesize::ByteSize(1024)),
            tcp_fast_open: Some(true),
            ..Default::default()
        },
        None,
    )
    .unwrap();

    assert_eq!(ALPN::H2.to_string(), up.alpn.to_string());
    assert_eq!(Some(100), up.max_h2_streams);
    assert_eq!("Some(5s)", format!("{:?}", up.connection_timeout));
    assert_eq!("Some(10s)", format!("{:?}", up.total_connection_timeout));
    assert_eq!("Some(3s)", format!("{:?}", up.read_timeout));
    assert_eq!("Some(30s)", format!("{:?}", up.idle_timeout));
    assert_eq!("Some(5s)", format!("{:?}", up.write_timeout));
    #[cfg(target_os = "linux")]
    assert_eq!(
        "Some(TcpKeepalive { idle: 60s, interval: 60s, count: 100, user_timeout: 0ns })",
        format!("{:?}", up.tcp_keepalive)
    );
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        "Some(TcpKeepalive { idle: 60s, interval: 60s, count: 100 })",
        format!("{:?}", up.tcp_keepalive)
    );
    assert_eq!("Some(1024)", format!("{:?}", up.tcp_recv_buf));
    let peer = up.select_tcp_peer(None, &[], false).unwrap();
    assert_eq!(Some(true), peer.tcp_fast_open);
    assert_eq!(Some(1024), peer.tcp_recv_buf);
    assert!(peer.tcp_keepalive.is_some());
}

#[tokio::test]
async fn test_upstream() {
    let headers = [
        "Host: github.com",
        "Referer: https://github.com/",
        "User-Agent: pingap/0.1.1",
        "Cookie: deviceId=abc",
        "Accept: application/json",
    ]
    .join("\r\n");
    let input_header =
        format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();

    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let up = Upstream::new(
        "upstreamname",
        &UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            ..Default::default()
        },
        None,
    )
    .unwrap();
    up.processing.fetch_add(10, Ordering::Relaxed);
    let value = up.processing.load(Ordering::Relaxed);
    // completed() returns the remaining count after releasing one slot
    assert_eq!(value - 1, up.completed());
    assert_eq!(value - 1, up.processing.load(Ordering::Relaxed));
    let mut client_ip = None;
    assert_eq!(
        true,
        up.new_http_peer(&session, &mut client_ip, true)
            .await
            .is_some()
    );
    assert_eq!(value, up.processing.load(Ordering::Relaxed));
    // A retry must not bump processing again
    assert_eq!(
        true,
        up.new_http_peer(&session, &mut client_ip, false)
            .await
            .is_some()
    );
    assert_eq!(value, up.processing.load(Ordering::Relaxed));
}

#[tokio::test]
async fn test_upstream_peer_max_h2_streams() {
    let input_header =
        "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    // Configured value reaches the generated peer.
    let up = Upstream::new(
        "h2upstream",
        &UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            alpn: Some("H2".to_string()),
            max_h2_streams: Some(256),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let mut client_ip = None;
    let peer = up
        .new_http_peer(&session, &mut client_ip, true)
        .await
        .unwrap();
    assert_eq!(256, peer.options.max_h2_streams);

    // Explicit 1 disables multiplexing per connection.
    let up = Upstream::new(
        "h2single",
        &UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            alpn: Some("H2".to_string()),
            max_h2_streams: Some(1),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let mut client_ip = None;
    let peer = up
        .new_http_peer(&session, &mut client_ip, true)
        .await
        .unwrap();
    assert_eq!(1, peer.options.max_h2_streams);

    // Unset defaults to DEFAULT_MAX_H2_STREAMS (100) for out-of-box H2 multiplexing.
    let up = Upstream::new(
        "h2default",
        &UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            alpn: Some("H2".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let mut client_ip = None;
    let peer = up
        .new_http_peer(&session, &mut client_ip, true)
        .await
        .unwrap();
    assert_eq!(super::DEFAULT_MAX_H2_STREAMS, peer.options.max_h2_streams);
    assert_eq!(None, peer.options.h2_ping_interval);

    // Configured `h2_ping_interval` reaches PeerOptions.
    let up = Upstream::new(
        "h2ping",
        &UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            alpn: Some("H2".to_string()),
            h2_ping_interval: Some(Duration::from_secs(15)),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let mut client_ip = None;
    let peer = up
        .new_http_peer(&session, &mut client_ip, true)
        .await
        .unwrap();
    assert_eq!(Some(Duration::from_secs(15)), peer.options.h2_ping_interval);

    // Zero `h2_ping_interval` normalizes to None (disabled).
    let up = Upstream::new(
        "h2ping_zero",
        &UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            alpn: Some("H2".to_string()),
            h2_ping_interval: Some(Duration::ZERO),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let mut client_ip = None;
    let peer = up
        .new_http_peer(&session, &mut client_ip, true)
        .await
        .unwrap();
    assert_eq!(None, peer.options.h2_ping_interval);
}

#[tokio::test]
async fn test_upstream_peer_request_header_policy() {
    let input_header =
        "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let new_peer = async |conf: UpstreamConf| {
        let up = Upstream::new("policy", &conf, None).unwrap();
        let mut client_ip = None;
        up.new_http_peer(&session, &mut client_ip, true)
            .await
            .unwrap()
    };

    // Nothing set: pingora's standards-oriented default, untouched.
    let peer = new_peer(UpstreamConf {
        addrs: vec!["192.168.1.1:8001".to_string()],
        ..Default::default()
    })
    .await;
    assert_eq!(
        HttpUpstreamRequestPolicy::default(),
        peer.options.http_upstream_request_policy
    );

    // The full legacy recipe is pingora's `preserve()` preset.
    let peer = new_peer(UpstreamConf {
        addrs: vec!["192.168.1.1:8001".to_string()],
        strip_hop_by_hop: Some(false),
        strip_connection_nominated: Some(false),
        reject_malformed_connection_nominations: Some(false),
        h1_upgrade: Some("preserve".to_string()),
        ..Default::default()
    })
    .await;
    assert_eq!(
        HttpUpstreamRequestPolicy::preserve(),
        peer.options.http_upstream_request_policy
    );

    // One field at a time: only the named field moves, case ignored.
    let peer = new_peer(UpstreamConf {
        addrs: vec!["192.168.1.1:8001".to_string()],
        h1_upgrade: Some("Deny".to_string()),
        ..Default::default()
    })
    .await;
    assert_eq!(
        HttpUpstreamRequestPolicy::deny_upgrades(),
        peer.options.http_upstream_request_policy
    );
    let peer = new_peer(UpstreamConf {
        addrs: vec!["192.168.1.1:8001".to_string()],
        strip_connection_nominated: Some(false),
        ..Default::default()
    })
    .await;
    let policy = peer.options.http_upstream_request_policy;
    assert_eq!(false, policy.strip_connection_nominated);
    assert_eq!(true, policy.strip_hop_by_hop);
    assert_eq!(H1UpgradePolicy::WebSocketOnly, policy.h1_upgrade);
}

/// `send_proxy_protocol`: a connection to a backend starts with the
/// header of the client it is made for, and is kept for that client.
#[tokio::test]
async fn test_upstream_send_proxy_protocol() {
    use pingap_core::{ProxyProtocolVersion, new_proxy_protocol_header};
    use tokio::io::AsyncReadExt;

    let input_header = "GET / HTTP/1.1\r\nHost: github.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = listener.local_addr().unwrap().to_string();
    // What a connection made with `connector` starts with.
    let sent_by = async |connector: &pingap_health::HealthCheckConnector| {
        let addr = backend.parse().unwrap();
        let stream = connector.connect(&addr).await.unwrap();
        drop(stream);
        let (mut accepted, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        accepted.read_to_end(&mut received).await.unwrap();
        received
    };
    let conf = |version: Option<&str>| UpstreamConf {
        addrs: vec![backend.clone()],
        send_proxy_protocol: version.map(str::to_string),
        connection_timeout: Some(Duration::from_secs(5)),
        tcp_recv_buf: Some(ByteSize::kib(64)),
        ..Default::default()
    };

    // Not set: pingora connects, and its connections are shared.
    let up = Upstream::new("pp", &conf(None), None).unwrap();
    let peer = up.new_http_peer(&session, &mut None, true).await.unwrap();
    assert_eq!(true, peer.options.custom_l4.is_none());
    assert_eq!(0, peer.group_key);
    assert_eq!(true, health_check_connector(&conf(None)).is_none());

    // A client without an address (this session is not on a socket)
    // is one the backend is told nothing of.
    let up = Upstream::new("pp", &conf(Some("v1")), None).unwrap();
    let peer = up.new_http_peer(&session, &mut None, true).await.unwrap();
    assert_ne!(0, peer.group_key);
    // The connector is given the address of the backend and nothing
    // else: what the peer says of the socket and of the time to
    // connect is with it, or it applied to no connection.
    let connector = format!("{:?}", peer.options.custom_l4);
    for option in [
        "connection_timeout: Some(5s)",
        "tcp_recv_buf: Some(65536)",
        "tcp_fast_open: false",
    ] {
        assert_eq!(true, connector.contains(option), "{connector}");
    }
    let fast_open = Upstream::new(
        "pp",
        &UpstreamConf {
            tcp_fast_open: Some(true),
            ..conf(Some("v1"))
        },
        None,
    )
    .unwrap()
    .new_http_peer(&session, &mut None, true)
    .await
    .unwrap();
    let connector = format!("{:?}", fast_open.options.custom_l4);
    assert_eq!(true, connector.contains("tcp_fast_open: true"));
    assert_eq!(
        b"PROXY UNKNOWN\r\n".to_vec(),
        sent_by(peer.options.custom_l4.as_ref().unwrap()).await
    );
    // The check of the upstream says the same of itself.
    assert_eq!(
        b"PROXY UNKNOWN\r\n".to_vec(),
        sent_by(&health_check_connector(&conf(Some("v1"))).unwrap()).await
    );
    assert_eq!(
        new_proxy_protocol_header(ProxyProtocolVersion::V2, None),
        sent_by(&health_check_connector(&conf(Some("V2"))).unwrap()).await
    );

    // The connections of two clients are two kinds of connection to
    // pingora, which hands a kept one to a request of its own kind
    // only: the header was said once, for one of them.
    let server = "198.51.100.1:443".parse().unwrap();
    let peer_for = |client: &str, version| {
        let mut peer = peer.clone();
        up.send_proxy_protocol_to(
            &mut peer,
            version,
            Some((client.parse().unwrap(), server)),
            true,
        );
        peer
    };
    let v2 = ProxyProtocolVersion::V2;
    let first = peer_for("192.0.2.1:56324", v2);
    assert_eq!(Some(Duration::from_secs(60)), first.options.idle_timeout);
    let mut short_lived = peer.clone();
    up.send_proxy_protocol_to(
        &mut short_lived,
        v2,
        Some(("192.0.2.1:56324".parse().unwrap(), server)),
        false,
    );
    assert_eq!(Some(Duration::ZERO), short_lived.options.idle_timeout);
    assert_eq!(first.group_key, short_lived.group_key);
    let again = peer_for("192.0.2.1:56324", v2);
    let other_port = peer_for("192.0.2.1:56325", v2);
    let other_client = peer_for("192.0.2.2:56324", v2);
    assert_eq!(first.reuse_hash(), again.reuse_hash());
    for other in [&other_port, &other_client, &peer] {
        assert_ne!(first.reuse_hash(), other.reuse_hash());
    }
    assert_eq!(
        new_proxy_protocol_header(
            v2,
            Some(("192.0.2.1:56324".parse().unwrap(), server))
        ),
        sent_by(first.options.custom_l4.as_ref().unwrap()).await
    );
    assert_eq!(
        b"PROXY TCP4 192.0.2.2 198.51.100.1 56324 443\r\n".to_vec(),
        sent_by(
            peer_for("192.0.2.2:56324", ProxyProtocolVersion::V1)
                .options
                .custom_l4
                .as_ref()
                .unwrap()
        )
        .await
    );

    // And a connection of another CA is another kind as before.
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .unwrap();
    let with_ca = Upstream::new(
        "pp",
        &UpstreamConf {
            sni: Some("localhost".to_string()),
            ca: Some(cert.cert.pem()),
            ..conf(Some("v2"))
        },
        None,
    )
    .unwrap();
    let mut other_ca = first.clone();
    with_ca.send_proxy_protocol_to(
        &mut other_ca,
        v2,
        Some(("192.0.2.1:56324".parse().unwrap(), server)),
        true,
    );
    assert_ne!(first.group_key, other_ca.group_key);
}

/// The header names the two ends of the connection the request came
/// on, each in its place: where the client is, and which address of
/// this proxy it came to.
#[cfg(unix)]
#[tokio::test]
async fn test_send_proxy_protocol_names_the_client() {
    use pingora::protocols::l4::stream::Stream;
    use pingora::protocols::{GetSocketDigest, SocketDigest};
    use std::os::unix::io::AsRawFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // The connection of a client to this proxy, as a listener has it.
    let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = front.local_addr().unwrap();
    let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let client_addr = client.local_addr().unwrap();
    let (accepted, _) = front.accept().await.unwrap();
    let mut stream = Stream::from(accepted);
    let fd = stream.as_raw_fd();
    stream.set_socket_digest(SocketDigest::from_raw_fd(fd));
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: pp.test\r\n\r\n")
        .await
        .unwrap();
    let mut session = Session::new_h1(Box::new(stream));
    session.read_request().await.unwrap();
    assert_ne!(client_addr.port(), proxy_addr.port());

    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = Upstream::new(
        "pp",
        &UpstreamConf {
            addrs: vec![backend.local_addr().unwrap().to_string()],
            send_proxy_protocol: Some("v1".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let peer = up.new_http_peer(&session, &mut None, true).await.unwrap();
    let connector = peer.options.custom_l4.as_ref().unwrap();
    drop(connector.connect(peer.address()).await.unwrap());
    let (mut accepted, _) = backend.accept().await.unwrap();
    let mut received = String::new();
    accepted.read_to_string(&mut received).await.unwrap();
    assert_eq!(
        format!(
            "PROXY TCP4 127.0.0.1 127.0.0.1 {} {}\r\n",
            client_addr.port(),
            proxy_addr.port()
        ),
        received
    );
}

/// Through pingora's own pool: a connection that is kept goes to the
/// next request of the client it was opened for, and to nobody
/// else's. Handed to whoever came next, as the connections of any
/// other upstream are, the backend took one client for another.
#[tokio::test]
async fn test_send_proxy_protocol_keeps_connections_apart() {
    use pingap_core::{ProxyProtocolVersion, new_proxy_protocol_header};
    use pingora::connectors::http::Connector;
    use pingora::http::RequestHeader;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let input_header = "GET / HTTP/1.1\r\nHost: github.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    // A backend that reads the header of each connection and then
    // answers every request on it.
    let v2 = ProxyProtocolVersion::V2;
    let server = "198.51.100.1:443".parse().unwrap();
    let header_of = |client: &str| {
        new_proxy_protocol_header(v2, Some((client.parse().unwrap(), server)))
            .to_vec()
    };
    let header_len = header_of("192.0.2.1:56324").len();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = listener.local_addr().unwrap().to_string();
    let (tx, mut opened) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut header = vec![0u8; header_len];
                if stream.read_exact(&mut header).await.is_err() {
                    return;
                }
                let _ = tx.send(header);
                // One answer for each request, however it arrives.
                let mut read = Vec::new();
                let mut buf = [0u8; 1024];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    read.extend_from_slice(&buf[..n]);
                    while let Some(end) =
                        read.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        read.drain(..end + 4);
                        let answered = stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                            )
                            .await;
                        if answered.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });

    let up = Upstream::new(
        "pp",
        &UpstreamConf {
            addrs: vec![backend],
            send_proxy_protocol: Some("v2".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let peer = up.new_http_peer(&session, &mut None, true).await.unwrap();
    let peer_for = |client: &str| {
        let mut peer = peer.clone();
        up.send_proxy_protocol_to(
            &mut peer,
            v2,
            Some((client.parse().unwrap(), server)),
            true,
        );
        peer
    };
    // A request and its answer on a connection of pingora's, which
    // is given back to the pool. Whether it came from there.
    let connector = Connector::new(None);
    let request = async |client: &str| {
        let peer = peer_for(client);
        let (mut session, reused) =
            connector.get_http_session(&peer).await.unwrap();
        let mut header = RequestHeader::build("GET", b"/", None).unwrap();
        header.insert_header("Host", "pp.test").unwrap();
        session
            .write_request_header(Box::new(header))
            .await
            .unwrap();
        session.finish_request_body().await.unwrap();
        session.read_response_header().await.unwrap();
        while session.read_response_body().await.unwrap().is_some() {}
        connector.release_http_session(session, &peer, None).await;
        reused
    };

    assert_eq!(false, request("192.0.2.1:56324").await);
    // the same client connection again: the connection it has
    assert_eq!(true, request("192.0.2.1:56324").await);
    // another connection of that client, and another client: each a
    // connection of its own, though one is idle in the pool
    assert_eq!(false, request("192.0.2.1:56325").await);
    assert_eq!(false, request("192.0.2.2:56324").await);
    // and each finds its own again
    assert_eq!(true, request("192.0.2.2:56324").await);
    assert_eq!(true, request("192.0.2.1:56324").await);

    // Three connections for six requests, each under its own header.
    let mut headers = Vec::new();
    for _ in 0..3 {
        headers.push(opened.recv().await.unwrap());
    }
    assert_eq!(
        vec![
            header_of("192.0.2.1:56324"),
            header_of("192.0.2.1:56325"),
            header_of("192.0.2.2:56324"),
        ],
        headers
    );
    assert_eq!(true, opened.try_recv().is_err());
}

#[tokio::test]
async fn test_upstream_peer_ca_and_h2_window() {
    let input_header =
        "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let new_peer = async |conf: UpstreamConf| {
        let up = Upstream::new("ca", &conf, None).unwrap();
        let mut client_ip = None;
        up.new_http_peer(&session, &mut client_ip, true)
            .await
            .unwrap()
    };

    // Nothing set: system trust store and pingora's window defaults.
    let peer = new_peer(UpstreamConf {
        addrs: vec!["192.168.1.1:8001".to_string()],
        ..Default::default()
    })
    .await;
    assert_eq!(true, peer.options.ca.is_none());
    assert_eq!(0, peer.group_key);
    assert_eq!(None, peer.options.h2_stream_window_size);
    assert_eq!(None, peer.options.h2_connection_window_size);

    // A self-signed bundle with two certificates and explicit windows.
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .unwrap();
    let pem = cert.cert.pem();
    let bundle = format!("{pem}{pem}");
    let peer = new_peer(UpstreamConf {
        addrs: vec!["192.168.1.1:8001".to_string()],
        sni: Some("localhost".to_string()),
        ca: Some(bundle),
        h2_stream_window_size: Some(ByteSize::mib(1)),
        h2_connection_window_size: Some(ByteSize::mib(16)),
        ..Default::default()
    })
    .await;
    assert_eq!(2, peer.options.ca.as_ref().unwrap().len());
    // Pooled connections are keyed by the CA bundle as well.
    assert_ne!(0, peer.group_key);
    assert_eq!(Some(1024 * 1024), peer.options.h2_stream_window_size);
    assert_eq!(
        Some(16 * 1024 * 1024),
        peer.options.h2_connection_window_size
    );

    // Garbage is rejected when the upstream is built, not per request.
    let err = Upstream::new(
        "ca",
        &UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            ca: Some(
                "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----"
                    .to_string(),
            ),
            ..Default::default()
        },
        None,
    )
    .unwrap_err()
    .to_string();
    assert_eq!(true, err.contains("category: ca"), "{err}");
}

/// `algo`, `alpn` and the failure status codes are checked when the
/// upstream is built.
#[test]
fn test_new_upstream_rejects_invalid_values() {
    let build = |conf: UpstreamConf| {
        Upstream::new("invalid", &conf, None)
            .expect_err("error")
            .to_string()
    };
    let addrs = vec!["192.168.1.1:8001".to_string()];
    assert_eq!(
        "Common error, category: new_upstream, algo \"random\" is invalid, expected round_robin, least_conn, sticky:<cookie> or hash:<type>[:<key>]",
        build(UpstreamConf {
            addrs: addrs.clone(),
            algo: Some("random".to_string()),
            ..Default::default()
        })
    );
    assert_eq!(
        "Common error, category: new_upstream, algo \"least_conn:x\" is invalid, least_conn takes no parameter",
        build(UpstreamConf {
            addrs: addrs.clone(),
            algo: Some("least_conn:x".to_string()),
            ..Default::default()
        })
    );
    assert_eq!(
        "Common error, category: new_upstream, hash type \"ipv4\" of algo \"hash:ipv4\" is invalid, expected ip, url, path, header, cookie or query",
        build(UpstreamConf {
            addrs: addrs.clone(),
            algo: Some("hash:ipv4".to_string()),
            ..Default::default()
        })
    );
    assert_eq!(
        "Common error, category: new_upstream, alpn \"H3\" is invalid, expected h1, h2 or h2h1",
        build(UpstreamConf {
            addrs: addrs.clone(),
            alpn: Some("h3".to_string()),
            ..Default::default()
        })
    );
    assert_eq!(
        "Common error, category: new_upstream, backend failure status code \"5xx\" is invalid",
        build(UpstreamConf {
            addrs: addrs.clone(),
            backend_failure_status_code: Some("500, 5xx".to_string()),
            ..Default::default()
        })
    );
    // `hash` alone hashes the path; `round_robin` and blank are round robin.
    for algo in ["hash", "hash:path", "round_robin", ""] {
        assert!(
            Upstream::new(
                "ok",
                &UpstreamConf {
                    addrs: addrs.clone(),
                    algo: Some(algo.to_string()),
                    ..Default::default()
                },
                None
            )
            .is_ok(),
            "{algo}"
        );
    }
}

#[test]
fn test_address_cache_and_span_name() {
    let up = Upstream::new(
        "api",
        &UpstreamConf {
            addrs: vec!["127.0.0.1:8001".to_string()],
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!("upstream.api", &*up.span_name);
    let addr: BackendAddr = "127.0.0.1:8001".parse().unwrap();
    let first = up.address_of(&addr);
    let second = up.address_of(&addr);
    assert_eq!("127.0.0.1:8001", first.as_ref());
    assert_eq!(true, Arc::ptr_eq(&first, &second));
}

/// A transparent upstream resolves the request's host itself: an IP
/// literal (with or without a port) directly, a name through the
/// resolver, and a host that does not resolve is `None` rather than a
/// panic inside pingora's peer constructor.
/// Regression: a transparent upstream sends each request where the
/// request points and has no addresses to list, yet one without any
/// was refused - while the documentation writes it as `addrs = []`.
#[test]
fn test_transparent_upstream_needs_no_addrs() {
    let conf = |discovery: Option<&str>| UpstreamConf {
        addrs: vec![],
        discovery: discovery.map(|value| value.to_string()),
        ..Default::default()
    };
    let up =
        Upstream::new("passthrough", &conf(Some("transparent")), None).unwrap();
    assert_eq!(true, up.is_transparent());
    // Any other upstream still needs them.
    let err = Upstream::new("empty", &conf(None), None)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert_eq!(true, err.contains("upstream addrs is empty"), "{err}");
}

#[tokio::test]
async fn test_transparent_peer() {
    let _guard = TRANSPARENT_DNS_TEST_LOCK.lock().await;
    let peer_for = async |host: &str| {
        let input_header =
            format!("GET /vicanso/pingap HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let up = Upstream::new(
            "transparent",
            &UpstreamConf {
                addrs: vec!["transparent".to_string()],
                discovery: Some("transparent".to_string()),
                sni: Some("$host".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(true, up.is_transparent());
        let mut client_ip = None;
        up.new_http_peer(&session, &mut client_ip, true).await
    };
    let peer = peer_for("127.0.0.1:19999").await.unwrap();
    assert_eq!("127.0.0.1:19999", peer.address().to_string());
    assert_eq!("127.0.0.1", peer.sni);
    let peer = peer_for("[::1]:8443").await.unwrap();
    assert_eq!("[::1]:8443", peer.address().to_string());
    // tls on (sni set), so the default port is 443
    let peer = peer_for("127.0.0.1").await.unwrap();
    assert_eq!("127.0.0.1:443", peer.address().to_string());
    let peer = peer_for("localhost").await.unwrap();
    assert_eq!(443, peer.address().as_inet().unwrap().port());
    assert_eq!(true, peer_for("nonexistent.invalid").await.is_none());
    assert_eq!(true, peer_for("example.com:notaport:1").await.is_none());
}

#[test]
fn test_upstream_stats_update_timing() {
    // Static discovery refreshes the backends while the upstream is
    // built, so pingora's timings are available right away.
    let up = Upstream::new(
        "timing",
        &UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let stats = up.stats();
    assert_eq!(true, stats.discovery_duration.is_some());
    assert_eq!(true, stats.selector_build_duration.is_some());
}

#[test]
fn test_get_upstreams_processing_connected() {
    let mut tmp_upstream = Upstream::new(
        "test",
        &UpstreamConf {
            addrs: vec!["127.0.0.1:5001".to_string()],
            ..Default::default()
        },
        None,
    )
    .unwrap();
    tmp_upstream.processing = AtomicI32::new(10);
    let upstream = Arc::new(tmp_upstream);

    let upstream_provider = Arc::new(TmpProvider { upstream });

    let stat = upstream_provider.get_all_stats();

    assert_eq!(1, stat.len());
    assert_eq!(10, stat.get("test").unwrap().processing);
}

#[test]
fn test_get_upstream_healthy_status() {
    let tmp_upstream = Upstream::new(
        "test",
        &UpstreamConf {
            addrs: vec!["127.0.0.1:5001".to_string()],
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let upstream_provider = Arc::new(TmpProvider {
        upstream: Arc::new(tmp_upstream),
    });
    let status = upstream_provider.healthy_status();
    assert_eq!(1, status.len());
    // no health check, so is healthy
    assert_eq!(1, status.get("test").unwrap().healthy);

    let tmp_upstream = Upstream::new(
        "ip",
        &UpstreamConf {
            addrs: vec!["127.0.0.1:5001".to_string()],
            algo: Some("hash:ip".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let upstream_provider = Arc::new(TmpProvider {
        upstream: Arc::new(tmp_upstream),
    });
    let status = upstream_provider.healthy_status();
    assert_eq!(1, status.len());
    // no health check, so is healthy
    assert_eq!(1, status.get("ip").unwrap().healthy);
}

#[test]
fn test_new_ahash_upstreams() {
    let mut tmp_upstream = Upstream::new(
        "test",
        &UpstreamConf {
            addrs: vec!["127.0.0.1:5001".to_string()],
            ..Default::default()
        },
        None,
    )
    .unwrap();
    tmp_upstream.processing = AtomicI32::new(10);
    let upstream = Arc::new(tmp_upstream);
    let upstream_provider = Arc::new(TmpProvider { upstream });

    let mut upstream_configs = HashMap::new();
    upstream_configs.insert(
        "test".to_string(),
        UpstreamConf {
            addrs: vec!["127.0.0.1:5001".to_string()],
            ..Default::default()
        },
    );
    let (upstreams, updated_upstreams) =
        new_ahash_upstreams(&upstream_configs, upstream_provider.clone(), None)
            .unwrap();
    assert_eq!(0, updated_upstreams.len());
    assert_eq!(1, upstreams.len());
    assert_eq!(true, upstreams.contains_key("test"));

    // new upstream address
    let mut upstream_configs = HashMap::new();
    upstream_configs.insert(
        "test".to_string(),
        UpstreamConf {
            addrs: vec!["127.0.0.1:5002".to_string()],
            ..Default::default()
        },
    );
    let (upstreams, updated_upstreams) =
        new_ahash_upstreams(&upstream_configs, upstream_provider.clone(), None)
            .unwrap();
    assert_eq!(1, updated_upstreams.len());
    assert_eq!(1, upstreams.len());
    assert_eq!(true, upstreams.contains_key("test"));

    // new upstream, remove old upstream
    let mut upstream_configs = HashMap::new();
    upstream_configs.insert(
        "test1".to_string(),
        UpstreamConf {
            addrs: vec!["127.0.0.1:5001".to_string()],
            ..Default::default()
        },
    );
    let (upstreams, updated_upstreams) =
        new_ahash_upstreams(&upstream_configs, upstream_provider, None)
            .unwrap();

    assert_eq!(1, updated_upstreams.len());
    assert_eq!(1, upstreams.len());
    assert_eq!(false, upstreams.contains_key("test"));
    assert_eq!(true, upstreams.contains_key("test1"));
}

/// The peer of a request carries the certificate, and with
/// `sni = "$host"` asks the backend for the host the client asked
/// for - on any upstream, not only a transparent one.
#[tokio::test]
async fn test_peer_has_client_cert_and_host_sni() {
    let upstream = |sni: &str, algo: Option<&str>| {
        Upstream::new(
            "mtls",
            &UpstreamConf {
                addrs: vec!["127.0.0.1:5001".to_string()],
                sni: Some(sni.to_string()),
                algo: algo.map(str::to_string),
                client_cert: Some(CLIENT_CERT.to_string()),
                client_key: Some(CLIENT_KEY.to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap()
    };
    let peer = async |upstream: &Upstream, headers: &str| {
        let input = format!("GET / HTTP/1.1\r\n{headers}\r\n");
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        upstream
            .new_http_peer(&session, &mut None, false)
            .await
            .unwrap()
    };
    let fixed = upstream("backend.internal", None);
    let p = peer(&fixed, "Host: api.example.com\r\n").await;
    assert_eq!("backend.internal", p.sni);
    assert_eq!(true, p.client_cert_key.is_some());

    for algo in [None, Some("hash:ip")] {
        let by_host = upstream("$host", algo);
        let p = peer(&by_host, "Host: api.example.com:8443\r\n").await;
        assert_eq!("api.example.com", p.sni, "{algo:?}");
        assert_eq!(true, p.is_tls());
        // One spelling of a name, so one pool of connections.
        let p = peer(&by_host, "Host: Other.Example.com.\r\n").await;
        assert_eq!("other.example.com", p.sni, "{algo:?}");

        // Regression: without a name to ask for there was a peer all
        // the same, with an empty one - which the OpenSSL backend
        // connects to without looking at the certificate at all.
        for headers in
            ["", "Host:\r\n", "Host: 10.1.1.1\r\n", "Host: [::1]:443\r\n"]
        {
            let input = format!("GET / HTTP/1.1\r\n{headers}\r\n");
            let mock_io = Builder::new().read(input.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            assert_eq!(
                true,
                by_host
                    .new_http_peer(&session, &mut None, false)
                    .await
                    .is_none(),
                "{algo:?} {headers:?}"
            );
        }
    }
    // A name that is configured is the name, whatever the request.
    let p = peer(&fixed, "").await;
    assert_eq!("backend.internal", p.sni);
    // Without one nothing is presented.
    let plain = Upstream::new(
        "plain",
        &UpstreamConf {
            addrs: vec!["127.0.0.1:5001".to_string()],
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let p = peer(&plain, "Host: api.example.com\r\n").await;
    assert_eq!(true, p.client_cert_key.is_none());
    assert_eq!(false, p.is_tls());
}

#[test]
fn test_upstream_host_header_and_authority_validation() {
    let up = Upstream::new(
        "host-override",
        &UpstreamConf {
            addrs: vec!["127.0.0.1:8080".to_string()],
            host: Some("api.internal:8443".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(
        Some("api.internal:8443"),
        up.host_header().and_then(|v| v.to_str().ok())
    );
    assert_eq!(
        Some("api.internal:8443"),
        up.host_authority().map(|a| a.as_str())
    );

    let none = Upstream::new(
        "no-host",
        &UpstreamConf {
            addrs: vec!["127.0.0.1:8080".to_string()],
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(None, none.host_header());
    assert_eq!(None, none.host_authority());

    assert_eq!(
        true,
        Upstream::new(
            "bad-host",
            &UpstreamConf {
                addrs: vec!["127.0.0.1:8080".to_string()],
                host: Some("user@bad.internal".to_string()),
                ..Default::default()
            },
            None,
        )
        .is_err()
    );
}

#[test]
fn test_upstream_http_consul_k8s_discovery_builders() {
    for (discovery, addr) in [
        ("http", "http://127.0.0.1:8080/endpoints"),
        (
            "consul",
            "http://127.0.0.1:8500/v1/health/service/api?passing=true",
        ),
        ("kubernetes", "default/api:8080"),
    ] {
        let up = Upstream::new(
            discovery,
            &UpstreamConf {
                addrs: vec![addr.to_string()],
                discovery: Some(discovery.to_string()),
                update_frequency: Some(Duration::from_secs(15)),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert!(!up.is_static_discovery, "{discovery}");
    }
}
