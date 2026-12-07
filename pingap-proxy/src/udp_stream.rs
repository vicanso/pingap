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
    try_acquire_connection,
};
use super::{Error, LOG_TARGET};
use ahash::AHashMap;
use async_trait::async_trait;
use bytes::BytesMut;
use parking_lot::Mutex;
use pingap_config::StreamConf;
use pingap_core::{
    AddrStr, ProxyProtocolHeader, ProxyProtocolVersion,
    new_udp_proxy_protocol_v2_header, now_ms, unix_socket_path,
};
use pingap_performance::stream_connection_open;
use pingap_upstream::{TcpPeer, Upstream, UpstreamProvider};
use pingora::protocols::l4::socket::SocketAddr as BackendAddr;
use pingora::server::ShutdownWatch;
use pingora::services::ServiceWithDependents;
use pingora::services::background::{BackgroundService, background_service};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::sync::mpsc::Sender;
use tokio::time::Instant as TokioInstant;
use tracing::{debug, error, info, warn};

type Result<T, E = Error> = std::result::Result<T, E>;

const MAX_UDP_DATAGRAM_SIZE: usize = 65_535;
const MAX_UDP_IPV4_PAYLOAD: usize = 65_507;
const MAX_UDP_IPV6_PAYLOAD: usize = 65_527;
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_UDP_MAX_SESSIONS: usize = 65_536;
const UDP_SHUTDOWN_DRAIN_CAP: Duration = Duration::from_secs(10);

fn max_udp_payload(addr: SocketAddr) -> usize {
    if addr.is_ipv4() {
        MAX_UDP_IPV4_PAYLOAD
    } else {
        MAX_UDP_IPV6_PAYLOAD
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

/// Binds a non-blocking UDP socket with `SO_REUSEADDR` and optional
/// `SO_REUSEPORT` (Unix only).
pub(crate) fn bind_udp_socket(
    addr: SocketAddr,
    reuse_port: bool,
) -> std::io::Result<UdpSocket> {
    let domain = Domain::for_address(addr);
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        socket.set_reuse_port(true)?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
    socket.bind(&addr.into())?;
    let std_sock: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_sock)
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
    stream_provider: Arc<dyn StreamProvider>,
    upstream_provider: Arc<dyn UpstreamProvider>,
    access_logger: Option<Sender<BytesMut>>,
    startup_sink_key: Option<String>,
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
            let addrs = listener_local.map(|local| (client_addr, local));
            Ok(Some(new_udp_proxy_protocol_v2_header(addrs)))
        },
    }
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
            upstream.select_tcp_peer(Some(&client_ip), &failed, bump)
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
        let sock = match bind_ephemeral_udp_socket(backend_addr).await {
            Ok(sock) => sock,
            Err(_) => {
                upstream.record_tcp_connect_result(&peer.addr_str, false);
                failed.push(peer.addr_str.to_string());
                continue;
            },
        };
        if sock.connect(backend_addr).await.is_err()
            || send_udp_payload(
                &sock,
                backend_addr,
                proxy_header.as_ref(),
                payload,
            )
            .await
            .is_err()
        {
            upstream.record_tcp_connect_result(&peer.addr_str, false);
            failed.push(peer.addr_str.to_string());
            continue;
        }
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
    listener: Arc<UdpSocket>,
    client_addr: SocketAddr,
    session_id: u64,
    upstream_sock: Arc<UdpSocket>,
    upstream_name: String,
    peer: TcpPeer,
    connect_time_ms: u64,
    tx_bytes: Arc<AtomicU64>,
    last_activity_ms: Arc<AtomicU64>,
    activity_notify: Arc<Notify>,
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
    let elapsed_ms = now_ms().saturating_sub(last_activity_ms);
    (elapsed_ms < limit_ms).then_some(limit_ms - elapsed_ms)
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
    *counters.responses_received =
        counters.responses_received.saturating_add(1);
    let reached_limit = counters
        .expected_responses
        .is_some_and(|max| *counters.responses_received >= max);
    if reached_limit {
        args.state.remove_session(args.client_addr, args.session_id);
    }
    match args
        .listener
        .send_to(&reply_buf[..n], args.client_addr)
        .await
    {
        Ok(sent) => *counters.rx_bytes += sent as u64,
        Err(err) => {
            debug!(
                target: LOG_TARGET,
                stream = args.state.name,
                client_addr = %args.client_addr,
                error = %err,
                "udp downstream send_to error"
            );
            return ReplyWaitOutcome::Done("relay_error");
        },
    }
    if reached_limit {
        ReplyWaitOutcome::Done("ok")
    } else {
        ReplyWaitOutcome::Continue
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
                let last = args.last_activity_ms.load(Ordering::Relaxed);
                if let Some(deadline) = next_sleep_deadline(last, idle_timeout, shutting_down) {
                    sleep.as_mut().reset(deadline);
                    continue;
                }
                break idle_finish_result(shutting_down, responses_received, expected_responses);
            },
            _ = args.activity_notify.notified() => {
                let last = args.last_activity_ms.load(Ordering::Relaxed);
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
                args.last_activity_ms.store(now_ms(), Ordering::Relaxed);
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
                        let last = args.last_activity_ms.load(Ordering::Relaxed);
                        let deadline = next_sleep_deadline(last, idle_timeout, shutting_down)
                            .unwrap_or_else(|| TokioInstant::now() + Duration::from_millis(1));
                        sleep.as_mut().reset(deadline);
                    },
                    ReplyWaitOutcome::Done(reason) => break reason,
                }
            },
        }
    };

    args.state.remove_session(args.client_addr, args.session_id);
    let runtime = args
        .state
        .stream_provider
        .get(&args.state.name)
        .unwrap_or(args.initial_runtime);
    finish_stream_session(
        Some(&runtime),
        args.state.access_logger.as_ref(),
        args.state.startup_sink_key.as_deref(),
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

impl UdpListenerState {
    fn remove_session(&self, client_addr: SocketAddr, session_id: u64) {
        let mut map = self.sessions.lock();
        if map.get(&client_addr).is_some_and(|s| s.id == session_id) {
            map.remove(&client_addr);
        }
    }

    fn record_immediate_session(&self, info: ImmediateSession<'_>) {
        stream_connection_open(&self.name);
        finish_stream_session(
            info.runtime,
            self.access_logger.as_ref(),
            self.startup_sink_key.as_deref(),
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
    ) {
        if let Err(err) = send_udp_payload(
            &session.upstream_sock,
            session.backend_addr,
            session.proxy_header.as_ref(),
            payload,
        )
        .await
        {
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
            self.remove_session(client_addr, session.id);
            return;
        }
        session
            .tx_bytes
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        session.last_activity_ms.store(now_ms(), Ordering::Relaxed);
        session.activity_notify.notify_one();
    }

    async fn handle_new_session(
        &self,
        listener: &Arc<UdpSocket>,
        listener_local: Option<SocketAddr>,
        runtime: Arc<StreamRuntime>,
        shutdown: &ShutdownWatch,
        client_addr: SocketAddr,
        payload: &[u8],
    ) {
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
            listener_local,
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
        let last_activity_ms = Arc::new(AtomicU64::new(now_ms()));
        let activity_notify = Arc::new(Notify::new());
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
        });
        self.sessions.lock().insert(client_addr, handle);
        self.in_flight_tasks.fetch_add(1, Ordering::AcqRel);
        tokio::spawn(run_udp_session_replies(SessionReplyArgs {
            state: self.clone(),
            listener: listener.clone(),
            client_addr,
            session_id,
            upstream_sock: selected.upstream_sock,
            upstream_name: target_name,
            peer: selected.peer,
            connect_time_ms: selected.connect_time_ms,
            tx_bytes,
            last_activity_ms,
            activity_notify,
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
        if let Some(session) = existing {
            self.forward_existing_session(session, client_addr, payload)
                .await;
            return;
        }
        self.handle_new_session(
            listener,
            listener_local,
            runtime,
            shutdown,
            client_addr,
            payload,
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
            res = listener.recv_from(&mut buf) => {
                match res {
                    Ok((n, client_addr)) => {
                        state
                            .handle_datagram(
                                &listener,
                                listener_local,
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
    access_logger: Option<Sender<BytesMut>>,
    startup_sink_key: Option<String>,
    active_sessions: Arc<AtomicUsize>,
}

#[async_trait]
impl BackgroundService for UdpStreamService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut bound = Vec::with_capacity(self.addrs.len());
        for &addr in &self.addrs {
            match bind_udp_socket(addr, self.reuse_port) {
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
                stream_provider: self.stream_provider.clone(),
                upstream_provider: self.upstream_provider.clone(),
                access_logger: self.access_logger.clone(),
                startup_sink_key: self.startup_sink_key.clone(),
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
    access_logger: Option<Sender<BytesMut>>,
    startup_sink_key: Option<String>,
) -> Result<Box<dyn ServiceWithDependents>> {
    check_udp_stream(&name, &conf)?;
    let addrs = parse_udp_addrs(&name, &conf.addr)?;
    let reuse_port = conf.effective_reuse_port().unwrap_or(true);
    let threads = conf
        .threads
        .map(|value| if value == 0 { num_cpus::get() } else { value });
    let service = UdpStreamService {
        name: name.clone(),
        addrs,
        reuse_port,
        stream_provider,
        upstream_provider,
        access_logger,
        startup_sink_key,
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
            stream_provider,
            upstream_provider,
            access_logger: None,
            startup_sink_key: None,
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
}
