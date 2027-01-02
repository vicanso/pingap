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

use super::l4_dial::{UdpDialRequest, dial_udp_session};
use super::stream::{
    StreamProvider, StreamRuntime, StreamSessionLog, finish_stream_session,
    try_acquire_connection,
};
use super::{ActiveAccessLogger, Error, LOG_TARGET};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use parking_lot::Mutex;
use pingap_config::StreamConf;
use pingap_performance::stream_connection_open;
use pingap_upstream::UpstreamProvider;
use pingora::server::ShutdownWatch;
use pingora::services::ServiceWithDependents;
use pingora::services::background::{BackgroundService, background_service};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::time::Instant as TokioInstant;
use tracing::{debug, error, info, warn};

mod reply;
mod session_map;
mod socket;
#[cfg(test)]
mod tests;

use reply::{
    SessionReplyArgs, UDP_SHUTDOWN_DRAIN_CAP, run_udp_session_replies,
};
use session_map::{
    UdpSessionGate, UdpSessionHandle, UdpSessionMap, monotonic_ms,
};
#[cfg(test)]
pub(crate) use socket::bind_udp_socket;
use socket::{MAX_UDP_DATAGRAM_SIZE, recv_udp_datagram, try_recv_udp_pktinfo};
pub(crate) use socket::{
    bind_ephemeral_udp_socket, bind_udp_socket_with_options, check_udp_stream,
    is_emsgsize, max_udp_payload, parse_udp_addrs, send_udp_payload,
};

type Result<T, E = Error> = std::result::Result<T, E>;

const DEFAULT_UDP_MAX_SESSIONS: usize = 65_536;
const MAX_SHUTDOWN_RECV_DRAIN: usize = 1024;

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
