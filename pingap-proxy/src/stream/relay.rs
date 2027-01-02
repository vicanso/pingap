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

use super::ActiveAccessLogger;
use super::runtime::StreamRuntime;
use bstr::ByteSlice;
use bytes::BytesMut;
use pingap_core::ja4::{
    ClientHelloRef, MAX_CLIENT_HELLO_SIZE, extract_sni, read_client_hello_ref,
};
use pingap_core::{
    AddrStr, ConnectedL4Stream, ProxyProtocolTlvs, RecentEvent,
    RecentEventKind, TlsClientCert, now_ms, record_recent_event,
};
use pingap_logger::StreamLogContext;
use pingap_performance::stream_connection_close;
use pingora::protocols::GetSocketDigest;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant as TokioInstant, timeout_at};
use tracing::info;

static STREAM_ACCESS_TARGET: &str = "pingap::stream_access";
pub(super) const MAX_PEEK_BYTES: usize = MAX_CLIENT_HELLO_SIZE + 2048;
const INITIAL_RELAY_BUF_SIZE: usize = 2 * 1024;
const RELAY_BUF_SIZE: usize = 16 * 1024;

/// Decrements `counter` automatically on drop so every early exit releases its
/// slot cleanly. `counter` is `None` when `max_connections` is unlimited.
pub(crate) struct ActiveConnectionGuard {
    pub(super) counter: Option<Arc<AtomicUsize>>,
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        if let Some(counter) = &self.counter {
            counter.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

pub(crate) fn try_acquire_connection(
    counter: &Arc<AtomicUsize>,
    max: Option<usize>,
) -> Option<ActiveConnectionGuard> {
    let Some(limit) = max else {
        return Some(ActiveConnectionGuard { counter: None });
    };
    loop {
        let current = counter.load(Ordering::Acquire);
        if current >= limit {
            return None;
        }
        if counter
            .compare_exchange(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            return Some(ActiveConnectionGuard {
                counter: Some(counter.clone()),
            });
        }
    }
}

#[derive(Default)]
pub(super) struct StreamPeek {
    pub(super) sni: Option<String>,
    pub(super) buf: Vec<u8>,
    pub(super) client_eof: bool,
    pub(super) timed_out_empty: bool,
}

/// Peeks a ClientHello without consuming irreversible state from `reader`,
/// returning all raw bytes read so callers can forward them verbatim to the
/// chosen upstream.
pub(super) async fn peek_client_hello<R: AsyncRead + Unpin>(
    reader: &mut R,
    read_timeout: Duration,
) -> StreamPeek {
    let deadline = TokioInstant::now() + read_timeout;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        match read_client_hello_ref(&buf) {
            ClientHelloRef::Complete(body) => {
                return StreamPeek {
                    sni: extract_sni(&body),
                    buf,
                    ..Default::default()
                };
            },
            ClientHelloRef::Invalid => {
                return StreamPeek {
                    buf,
                    ..Default::default()
                };
            },
            ClientHelloRef::Incomplete if buf.len() >= MAX_PEEK_BYTES => {
                return StreamPeek {
                    buf,
                    ..Default::default()
                };
            },
            ClientHelloRef::Incomplete => {},
        }
        match timeout_at(deadline, reader.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            Ok(_) => {
                return StreamPeek {
                    client_eof: true,
                    buf,
                    ..Default::default()
                };
            },
            Err(_) => {
                return StreamPeek {
                    timed_out_empty: buf.is_empty(),
                    buf,
                    ..Default::default()
                };
            },
        }
    }
}

pub(super) fn stream_addrs<S: GetSocketDigest + ?Sized>(
    stream: &S,
) -> (Option<SocketAddr>, Option<SocketAddr>) {
    let Some(digest) = stream.get_socket_digest() else {
        return (None, None);
    };
    let peer = digest.peer_addr().and_then(|addr| addr.as_inet()).copied();
    let local = digest.local_addr().and_then(|addr| addr.as_inet()).copied();
    (peer, local)
}

struct ByteCounterGuard<'a> {
    counter: &'a AtomicU64,
    bytes: u64,
}

impl Drop for ByteCounterGuard<'_> {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.counter.fetch_add(self.bytes, Ordering::Relaxed);
        }
    }
}

async fn read_with_shared_idle<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    idle_limit_ms: Option<u64>,
    last_active_ms: &AtomicU64,
    mut sleep: Option<std::pin::Pin<&mut tokio::time::Sleep>>,
) -> std::io::Result<usize> {
    let (Some(limit_ms), Some(sleep)) = (idle_limit_ms, sleep.as_mut()) else {
        return reader.read(buf).await;
    };
    loop {
        tokio::select! {
            res = reader.read(buf) => return res,
            _ = sleep.as_mut() => {
                let elapsed = now_ms()
                    .saturating_sub(last_active_ms.load(Ordering::Relaxed));
                if elapsed >= limit_ms {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "stream idle timeout",
                    ));
                }
                let remaining = Duration::from_millis(limit_ms - elapsed);
                sleep.as_mut().reset(TokioInstant::now() + remaining);
            },
        }
    }
}

async fn read_relay_chunk<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    idle_limit_ms: Option<u64>,
    last_active_ms: &AtomicU64,
    sleep: Option<std::pin::Pin<&mut tokio::time::Sleep>>,
    treat_unexpected_eof_as_eof: bool,
) -> std::io::Result<usize> {
    match read_with_shared_idle(
        reader,
        buf,
        idle_limit_ms,
        last_active_ms,
        sleep,
    )
    .await
    {
        Ok(n) => Ok(n),
        Err(e)
            if treat_unexpected_eof_as_eof
                && e.kind() == std::io::ErrorKind::UnexpectedEof =>
        {
            Ok(0)
        },
        Err(e) => Err(e),
    }
}

pub(super) async fn copy_one_way<R, W>(
    reader: &mut R,
    writer: &mut W,
    idle_limit_ms: Option<u64>,
    last_active_ms: &AtomicU64,
    byte_counter: &AtomicU64,
    treat_unexpected_eof_as_eof: bool,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; INITIAL_RELAY_BUF_SIZE];
    let mut transferred = ByteCounterGuard {
        counter: byte_counter,
        bytes: 0,
    };
    let sleep_fut = idle_limit_ms
        .map(|limit_ms| tokio::time::sleep(Duration::from_millis(limit_ms)));
    let mut sleep = std::pin::pin!(sleep_fut);
    loop {
        let n = read_relay_chunk(
            reader,
            &mut buf,
            idle_limit_ms,
            last_active_ms,
            sleep.as_mut().as_pin_mut(),
            treat_unexpected_eof_as_eof,
        )
        .await?;
        if n == 0 {
            let _ = writer.shutdown().await;
            return Ok(());
        }
        if idle_limit_ms.is_some() {
            last_active_ms.store(now_ms(), Ordering::Relaxed);
        }
        writer.write_all(&buf[..n]).await?;
        writer.flush().await?;
        transferred.bytes += n as u64;
        if n == buf.len() && buf.len() < RELAY_BUF_SIZE {
            buf.resize(RELAY_BUF_SIZE, 0);
        }
    }
}

fn classify_relay_result(res: std::io::Result<()>) -> &'static str {
    match res {
        Ok(()) => "ok",
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => "idle_timeout",
        Err(_) => "relay_error",
    }
}

#[derive(Clone, Copy)]
pub(super) struct RelayOptions {
    pub(super) client_eof: bool,
    pub(super) terminated_tls: bool,
    pub(super) idle_timeout: Option<Duration>,
}

pub(super) async fn relay_split_streams<D, UR, UW>(
    down: D,
    mut up_r: UR,
    mut up_w: UW,
    options: RelayOptions,
    tx_counter: &AtomicU64,
    rx_counter: &AtomicU64,
) -> &'static str
where
    D: AsyncRead + AsyncWrite + Unpin,
    UR: AsyncRead + Unpin,
    UW: AsyncWrite + Unpin,
{
    let (mut down_r, mut down_w) = tokio::io::split(down);
    let idle_limit_ms = options
        .idle_timeout
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1));
    let last_active_ms =
        AtomicU64::new(if idle_limit_ms.is_some() { now_ms() } else { 0 });

    if options.client_eof {
        let _ = up_w.shutdown().await;
        return classify_relay_result(
            copy_one_way(
                &mut up_r,
                &mut down_w,
                idle_limit_ms,
                &last_active_ms,
                rx_counter,
                false,
            )
            .await,
        );
    }

    let c2u = copy_one_way(
        &mut down_r,
        &mut up_w,
        idle_limit_ms,
        &last_active_ms,
        tx_counter,
        options.terminated_tls,
    );
    let u2c = copy_one_way(
        &mut up_r,
        &mut down_w,
        idle_limit_ms,
        &last_active_ms,
        rx_counter,
        false,
    );
    classify_relay_result(tokio::try_join!(c2u, u2c).map(|_| ()))
}

pub(super) async fn relay_to_connected<D: AsyncRead + AsyncWrite + Unpin>(
    down: D,
    conn: ConnectedL4Stream,
    options: RelayOptions,
    tx_bytes: &AtomicU64,
    rx_bytes: &AtomicU64,
) -> &'static str {
    match conn {
        ConnectedL4Stream::Tcp(up) => {
            let (up_r, up_w) = up.into_split();
            relay_split_streams(down, up_r, up_w, options, tx_bytes, rx_bytes)
                .await
        },
        #[cfg(unix)]
        ConnectedL4Stream::Unix(up) => {
            let (up_r, up_w) = up.into_split();
            relay_split_streams(down, up_r, up_w, options, tx_bytes, rx_bytes)
                .await
        },
    }
}

pub(crate) struct StreamSessionLog<'a> {
    pub stream: &'a str,
    pub started: Instant,
    pub client_addr: Option<SocketAddr>,
    pub sni: Option<&'a str>,
    pub upstream: &'a str,
    pub backend: &'a str,
    pub connect_time_ms: Option<u64>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub result: &'a str,
    pub tls_version: Option<&'a str>,
    pub tls_cipher: Option<&'a str>,
    pub tls_client_cert: Option<&'a TlsClientCert>,
    pub proxy_protocol_tlvs: Option<&'a ProxyProtocolTlvs>,
}

fn write_stream_access_log(logger: &ActiveAccessLogger, buf: BytesMut) {
    let Some(sender) = &logger.sender else {
        let msg = buf.as_bstr();
        info!(target: STREAM_ACCESS_TARGET, "{msg}");
        return;
    };
    if let Err(tokio::sync::mpsc::error::TrySendError::Closed(buf)) =
        sender.try_send(buf)
    {
        let msg = buf.as_bstr();
        info!(target: STREAM_ACCESS_TARGET, "{msg}");
    }
}

fn is_stream_error_result(result: &str) -> bool {
    matches!(
        result,
        "no_healthy_backend"
            | "connect_failed"
            | "upstream_not_found"
            | "no_route"
            | "relay_error"
            | "proxy_protocol_error"
            | "proxy_protocol_unsupported"
            | "datagram_too_large"
            | "upstream_error"
            | "sni_timeout"
            | "max_connections"
    )
}

fn record_stream_error_recent_event(entry: &StreamSessionLog<'_>) {
    if !is_stream_error_result(entry.result) {
        return;
    }
    let elapsed_ms = entry.started.elapsed().as_millis();
    let message = if entry.backend.is_empty() {
        format!(
            "stream {}: {} (tx={}B rx={}B {}ms)",
            entry.stream,
            entry.result,
            entry.tx_bytes,
            entry.rx_bytes,
            elapsed_ms
        )
    } else {
        format!(
            "stream {}: {} backend={} (tx={}B rx={}B {}ms)",
            entry.stream,
            entry.result,
            entry.backend,
            entry.tx_bytes,
            entry.rx_bytes,
            elapsed_ms
        )
    };
    record_recent_event(RecentEvent {
        kind: RecentEventKind::StreamError,
        server: Some(entry.stream.to_string()),
        category: (!entry.upstream.is_empty())
            .then(|| entry.upstream.to_string()),
        host: entry.sni.filter(|s| !s.is_empty()).map(str::to_string),
        client_ip: entry
            .client_addr
            .map(|addr| addr.ip().to_canonical().to_string()),
        message,
        ..Default::default()
    });
}

pub(super) fn format_socket_addr(
    addr: Option<SocketAddr>,
    buf: &mut [u8; 64],
) -> &str {
    let Some(addr) = addr else {
        return "-";
    };
    let mut cursor = std::io::Cursor::new(&mut buf[..]);
    if std::io::Write::write_fmt(&mut cursor, format_args!("{addr}")).is_ok() {
        let len = cursor.position() as usize;
        if let Ok(s) = std::str::from_utf8(&buf[..len]) {
            return s;
        }
    }
    "-"
}

pub(crate) fn finish_stream_session(
    runtime: Option<&StreamRuntime>,
    logger: &ActiveAccessLogger,
    entry: StreamSessionLog<'_>,
) {
    record_stream_error_recent_event(&entry);
    stream_connection_close(
        entry.stream,
        entry.upstream,
        entry.result,
        entry.tx_bytes,
        entry.rx_bytes,
    );
    if let Some(rt) = runtime
        && let Some(stream_logger) = &rt.access_logger
    {
        let mut client_addr_buf = [0u8; 64];
        let client_addr_str =
            format_socket_addr(entry.client_addr, &mut client_addr_buf);
        let client_ip = entry
            .client_addr
            .map(|a| AddrStr::from(a.ip().to_canonical()));
        let client_ip_str = client_ip.as_deref().unwrap_or("-");
        let upstream = if entry.upstream.is_empty() {
            "-"
        } else {
            entry.upstream
        };
        let backend = (!entry.backend.is_empty()).then_some(entry.backend);
        let log_ctx = StreamLogContext {
            stream: entry.stream,
            client_addr: client_addr_str,
            client_ip: client_ip_str,
            sni: entry.sni,
            upstream,
            backend,
            bytes_rx: entry.rx_bytes,
            bytes_tx: entry.tx_bytes,
            duration: entry.started.elapsed(),
            connect_time_ms: entry.connect_time_ms,
            result: entry.result,
            tls_version: entry.tls_version,
            tls_cipher: entry.tls_cipher,
            tls_client_cert: entry.tls_client_cert,
            proxy_protocol_tlvs: entry.proxy_protocol_tlvs,
        };
        if let Some(line) = stream_logger.format_line(&log_ctx) {
            write_stream_access_log(logger, line);
        }
        return;
    }
    if tracing::enabled!(target: STREAM_ACCESS_TARGET, tracing::Level::INFO) {
        let mut client_addr_buf = [0u8; 64];
        let client_addr_str =
            format_socket_addr(entry.client_addr, &mut client_addr_buf);
        info!(
            target: STREAM_ACCESS_TARGET,
            stream = entry.stream,
            client_addr = client_addr_str,
            sni = entry.sni.unwrap_or("-"),
            upstream = if entry.upstream.is_empty() {
                "-"
            } else {
                entry.upstream
            },
            backend = if entry.backend.is_empty() {
                "-"
            } else {
                entry.backend
            },
            bytes_tx = entry.tx_bytes,
            bytes_rx = entry.rx_bytes,
            duration_ms = entry.started.elapsed().as_millis() as u64,
            result = entry.result,
            "stream connection closed"
        );
    }
}
