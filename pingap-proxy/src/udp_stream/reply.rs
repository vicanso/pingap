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

use super::UdpListenerState;
use super::session_map::{
    InFlightTaskGuard, UdpScratchGuard, UdpSessionHandle, monotonic_ms,
};
use super::socket::{
    UPSTREAM_RECV_INTEREST, is_emsgsize, max_udp_payload,
    send_draining_udp_reply, send_udp_reply, try_recv_connected_udp,
    try_send_udp_with_source,
};
use crate::LOG_TARGET;
use crate::l4_dial::L4SessionLease;
use crate::stream::{StreamRuntime, StreamSessionLog, finish_stream_session};
use pingora::server::ShutdownWatch;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::time::Instant as TokioInstant;
use tracing::debug;

const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const UDP_SHUTDOWN_DRAIN_CAP: Duration = Duration::from_secs(10);
const MAX_SYNC_REPLY_BATCH: usize = 64;

pub(super) struct SessionReplyArgs {
    pub(super) state: UdpListenerState,
    pub(super) listener: Weak<UdpSocket>,
    pub(super) reply_source_ip: Option<IpAddr>,
    pub(super) draining_bind_addr: Option<SocketAddr>,
    pub(super) client_addr: SocketAddr,
    pub(super) session: Arc<UdpSessionHandle>,
    pub(super) lease: L4SessionLease,
    pub(super) initial_runtime: Arc<StreamRuntime>,
    pub(super) shutdown: ShutdownWatch,
}

fn shutdown_deadline_for_idle(idle_timeout: Duration) -> TokioInstant {
    TokioInstant::now() + idle_timeout.min(UDP_SHUTDOWN_DRAIN_CAP)
}

pub(super) fn compute_idle_remaining_ms(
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

pub(super) enum ReplyWaitOutcome {
    Continue,
    Done(&'static str),
}

pub(super) struct ReplyCounters<'a> {
    pub(super) responses_received: &'a mut u32,
    pub(super) rx_bytes: &'a mut u64,
    pub(super) expected_responses: Option<u32>,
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
pub(super) async fn handle_upstream_datagram(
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

pub(super) async fn run_udp_session_replies(mut args: SessionReplyArgs) {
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
