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

//! Native Layer 4 TCP & TLS SNI passthrough proxy engine (`[streams.*]`).
//!
//! Runs completely independently of Pingora's HTTP `ProxyHttp` pipeline: each
//! stream listener is its own `pingora::services::listening::Service<StreamApp>`
//! registered alongside HTTP servers on startup. When `sni_routes` is configured,
//! [`StreamApp`] peeks the TLS ClientHello before dialing an upstream, extracts
//! the SNI hostname without terminating TLS, selects the target upstream, and
//! replays all peeked ClientHello bytes verbatim after connecting.

use super::l4_dial::{L4SessionLease, TcpDialRequest, dial_tcp_stream};
use super::proxy_protocol::{
    self, IpAllowCheck, PreTls, ProxyProtocolTlvStore,
};
use super::{ActiveAccessLogger, Error, LOG_TARGET, ListenerRegistry};

type Result<T, E = Error> = std::result::Result<T, E>;
use ahash::AHashMap;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bstr::ByteSlice;
use bytes::BytesMut;
use pingap_certificate::{
    CertificateProvider, GlobalCertificate, ListenerClientAuth,
    ListenerClientAuthConf, PreparedClientAuth, TlsAccessError,
    TlsSettingParams,
};
use pingap_config::StreamConf;
use pingap_core::ja4::{
    ClientHelloRef, MAX_CLIENT_HELLO_SIZE, extract_sni, read_client_hello_ref,
};
use pingap_core::{
    AddrStr, ConnectedL4Stream, ProxyProtocolTlvs, ProxyProtocolVersion,
    RecentEvent, RecentEventKind, TlsClientCert, TlsHandshakeInfo,
    TlsHandshakeState, is_trusted_proxy, new_tcp_keepalive, now_ms,
    record_recent_event, unix_socket_path,
};
use pingap_logger::{
    StreamLogContext, StreamLogger, parse_access_log_directive,
};
use pingap_performance::{stream_connection_close, stream_connection_open};
#[cfg(test)]
use pingap_upstream::Upstream;
use pingap_upstream::UpstreamProvider;
use pingap_util::IpRules;
use pingora::apps::ServerApp;
use pingora::listeners::{ListenerConfig, TcpSocketOptions};
use pingora::protocols::l4::ext::TcpKeepalive;
use pingora::protocols::l4::stream::{L4BufferSettings, Stream as L4Stream};
use pingora::protocols::{GetSocketDigest, IO, Stream};
use pingora::server::ShutdownWatch;
use pingora::server::configuration::ServerConf as PingoraServerConf;
use pingora::services::ServiceWithDependents;
use pingora::services::listening::Service;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(test)]
use tokio::net::TcpStream;
use tokio::sync::mpsc::Sender;
#[cfg(test)]
use tokio::time::timeout;
use tokio::time::{Instant as TokioInstant, timeout_at};
use tracing::{debug, info, warn};

static STREAM_ACCESS_TARGET: &str = "pingap::stream_access";
const DEFAULT_SNI_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PEEK_BYTES: usize = MAX_CLIENT_HELLO_SIZE + 2048;
const INITIAL_RELAY_BUF_SIZE: usize = 2 * 1024;
const RELAY_BUF_SIZE: usize = 16 * 1024;

type WildcardSniRoutes = Vec<(String, String)>;

/// Hot-reloadable runtime configuration for a Layer 4 stream listener.
#[derive(Debug, Clone)]
pub struct StreamRuntime {
    pub name: String,
    pub is_udp: bool,
    pub udp_responses: Option<u32>,
    pub default_upstream: Option<String>,
    pub fallback_upstream: String,
    sni_exact: AHashMap<String, String>,
    /// `(suffix_without_wildcard_dot, upstream)`, sorted descending by suffix
    /// length so the most specific wildcard (`*.api.example.com`) wins over
    /// a broader one (`*.example.com`).
    sni_wildcards: WildcardSniRoutes,
    pub proxy_protocol: bool,
    pub global_certificates: bool,
    pub send_proxy_protocol: Option<ProxyProtocolVersion>,
    pub access_logger: Option<Arc<StreamLogger>>,
    pub access_log_to_application: bool,
    pub connect_timeout: Option<Duration>,
    pub idle_timeout: Option<Duration>,
    pub sni_read_timeout: Duration,
    pub max_connections: Option<usize>,
    allow_ips: Option<IpRules>,
    deny_ips: Option<IpRules>,
}

fn normalize_host_key(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn build_sni_tables(
    routes: Option<&BTreeMap<String, String>>,
) -> (AHashMap<String, String>, WildcardSniRoutes) {
    let mut sni_exact = AHashMap::new();
    let mut sni_wildcards = Vec::new();
    for (pattern, upstream) in routes.into_iter().flatten() {
        let normalized = normalize_host_key(pattern);
        if let Some(suffix) = normalized.strip_prefix("*.") {
            if !suffix.is_empty() {
                sni_wildcards.push((suffix.to_string(), upstream.clone()));
            }
        } else if !normalized.is_empty() {
            sni_exact.insert(normalized, upstream.clone());
        }
    }
    // Longest suffix first, then lexicographical tie-breaker.
    sni_wildcards
        .sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    (sni_exact, sni_wildcards)
}

fn parse_ip_rules(
    stream_name: &str,
    label: &str,
    list: Option<&Vec<String>>,
) -> Result<Option<IpRules>> {
    let Some(list) = list.filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    IpRules::try_new(list).map(Some).map_err(|e| Error::Common {
        category: "stream".to_string(),
        message: format!("stream({stream_name}) {label}: {e}"),
    })
}

fn parse_stream_send_proxy_protocol(
    stream_name: &str,
    raw: Option<&str>,
) -> Result<Option<ProxyProtocolVersion>> {
    let Some(raw) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    ProxyProtocolVersion::parse(raw)
        .map(Some)
        .ok_or_else(|| Error::Common {
            category: "stream".to_string(),
            message: format!(
                "stream({stream_name}) send_proxy_protocol {raw:?} should be one of v1, v2"
            ),
        })
}

fn parse_stream_access_logger(
    stream_name: &str,
    access_log: Option<&String>,
) -> Result<(Option<Arc<StreamLogger>>, bool)> {
    let (format, target) = parse_access_log_directive(access_log);
    let to_application = target.is_none();
    let Some(format) = format else {
        return Ok((None, to_application));
    };
    let logger =
        StreamLogger::try_new(&format, target.as_deref()).map_err(|e| {
            Error::Common {
                category: "access_log".to_string(),
                message: format!("stream({stream_name}) access_log: {e}"),
            }
        })?;
    Ok((Some(Arc::new(logger)), to_application))
}

impl StreamRuntime {
    /// Builds a runtime stream policy from a [`StreamConf`].
    pub fn try_from_conf(name: &str, conf: &StreamConf) -> Result<Self> {
        let (sni_exact, sni_wildcards) =
            build_sni_tables(conf.sni_routes.as_ref());
        let (access_logger, access_log_to_application) =
            parse_stream_access_logger(name, conf.access_log.as_ref())?;
        Ok(Self {
            name: name.to_string(),
            is_udp: conf.is_udp(),
            udp_responses: conf.udp_responses,
            default_upstream: conf
                .upstream
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string),
            fallback_upstream: conf
                .fallback_upstream
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
                .unwrap_or_default(),
            sni_exact,
            sni_wildcards,
            proxy_protocol: conf.proxy_protocol.unwrap_or(false),
            global_certificates: conf.global_certificates.unwrap_or(false),
            send_proxy_protocol: parse_stream_send_proxy_protocol(
                name,
                conf.send_proxy_protocol.as_deref(),
            )?,
            access_logger,
            access_log_to_application,
            connect_timeout: conf.connect_timeout,
            idle_timeout: conf.idle_timeout,
            sni_read_timeout: conf
                .sni_read_timeout
                .unwrap_or(DEFAULT_SNI_READ_TIMEOUT),
            max_connections: conf.max_connections,
            allow_ips: parse_ip_rules(
                name,
                "allow_ips",
                conf.allow_ips.as_ref(),
            )?,
            deny_ips: parse_ip_rules(name, "deny_ips", conf.deny_ips.as_ref())?,
        })
    }

    /// Whether TLS SNI inspection is required for incoming connections.
    #[inline]
    pub fn has_sni_routes(&self) -> bool {
        !self.sni_exact.is_empty() || !self.sni_wildcards.is_empty()
    }

    /// Selects the upstream name for `sni`: exact match > longest wildcard
    /// subdomain (`*.domain`) > `default_upstream`.
    pub fn resolve_upstream(&self, sni: Option<&str>) -> Option<&str> {
        if let Some(raw) = sni {
            let host = normalize_host_key(raw);
            if let Some(upstream) = self.sni_exact.get(&host) {
                return Some(upstream.as_str());
            }
            for (suffix, upstream) in &self.sni_wildcards {
                if matches_wildcard_suffix(&host, suffix) {
                    return Some(upstream.as_str());
                }
            }
        }
        self.default_upstream.as_deref()
    }

    /// Checks client access against `deny_ips` (first) and `allow_ips`.
    pub fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        if self
            .deny_ips
            .as_ref()
            .is_some_and(|rules| rules.is_match_addr(&ip))
        {
            return false;
        }
        self.allow_ips
            .as_ref()
            .is_none_or(|rules| rules.is_match_addr(&ip))
    }
}

#[inline]
fn matches_wildcard_suffix(host: &str, suffix: &str) -> bool {
    let Some(dot) = host.len().checked_sub(suffix.len() + 1) else {
        return false;
    };
    let bytes = host.as_bytes();
    dot > 0
        && bytes[dot] == b'.'
        && bytes[dot + 1..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// Lookup provider for hot-reloaded [`StreamRuntime`] definitions.
pub trait StreamProvider: Send + Sync {
    /// Returns the runtime configuration for `name`, if configured.
    fn get(&self, name: &str) -> Option<Arc<StreamRuntime>>;
}

/// Decrements `counter` automatically on drop so every early exit releases its
/// slot cleanly. `counter` is `None` when `max_connections` is unlimited.
pub(crate) struct ActiveConnectionGuard {
    counter: Option<Arc<AtomicUsize>>,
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
struct StreamPeek {
    sni: Option<String>,
    buf: Vec<u8>,
    client_eof: bool,
    timed_out_empty: bool,
}

/// Peeks a ClientHello without consuming irreversible state from `reader`,
/// returning all raw bytes read so callers can forward them verbatim to the
/// chosen upstream.
async fn peek_client_hello<R: AsyncRead + Unpin>(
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

fn stream_addrs<S: GetSocketDigest + ?Sized>(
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

async fn copy_one_way<R, W>(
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
struct RelayOptions {
    client_eof: bool,
    terminated_tls: bool,
    idle_timeout: Option<Duration>,
}

async fn relay_split_streams<D, UR, UW>(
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

fn format_socket_addr(addr: Option<SocketAddr>, buf: &mut [u8; 64]) -> &str {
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

/// Dependencies needed to construct and run a [`StreamServer`].
#[derive(Clone)]
pub struct StreamContext {
    pub stream_provider: Arc<dyn StreamProvider>,
    pub upstream_provider: Arc<dyn UpstreamProvider>,
    pub certificate_provider: Arc<dyn CertificateProvider>,
    pub server_conf: Arc<PingoraServerConf>,
    pub logger: Option<Sender<BytesMut>>,
    pub listeners: ListenerRegistry,
}

/// Pingora [`ServerApp`] serving a Layer 4 TCP / TLS (passthrough or terminated)
/// listener.
pub struct StreamApp {
    name: String,
    stream_provider: Arc<dyn StreamProvider>,
    upstream_provider: Arc<dyn UpstreamProvider>,
    active_connections: Arc<AtomicUsize>,
    is_trusted_proxy: fn(IpAddr) -> bool,
    terminated_tls: bool,
    tls_client_auth: Option<(Arc<dyn CertificateProvider>, ListenerClientAuth)>,
    proxy_protocol_tlvs: Option<Arc<ProxyProtocolTlvStore>>,
    access_logger: Arc<ArcSwap<ActiveAccessLogger>>,
}

async fn relay_to_connected<D: AsyncRead + AsyncWrite + Unpin>(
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

struct RelayParams<'a> {
    client_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
    peeked_bytes: &'a [u8],
    client_eof: bool,
    terminated_tls: bool,
}

impl StreamApp {
    /// Builds a new Layer 4 stream application named `name`.
    pub fn new(
        name: String,
        stream_provider: Arc<dyn StreamProvider>,
        upstream_provider: Arc<dyn UpstreamProvider>,
    ) -> Self {
        Self {
            name,
            stream_provider,
            upstream_provider,
            active_connections: Arc::new(AtomicUsize::new(0)),
            is_trusted_proxy,
            terminated_tls: false,
            tls_client_auth: None,
            proxy_protocol_tlvs: None,
            access_logger: Arc::new(ArcSwap::from_pointee(
                ActiveAccessLogger::default(),
            )),
        }
    }

    #[must_use]
    pub(crate) fn with_terminated_tls(mut self, enabled: bool) -> Self {
        self.terminated_tls = enabled;
        self
    }

    #[must_use]
    pub(crate) fn with_tls_client_auth(
        mut self,
        tls_client_auth: Option<(
            Arc<dyn CertificateProvider>,
            ListenerClientAuth,
        )>,
    ) -> Self {
        self.tls_client_auth = tls_client_auth;
        self
    }

    #[must_use]
    pub(crate) fn with_proxy_protocol_tlvs(
        mut self,
        tlvs: Option<Arc<ProxyProtocolTlvStore>>,
    ) -> Self {
        self.proxy_protocol_tlvs = tlvs;
        self
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_access_logger(
        mut self,
        logger: Option<Sender<BytesMut>>,
    ) -> Self {
        let state = ActiveAccessLogger {
            sink_key: None,
            to_application: false,
            sender: logger,
        };
        self.access_logger = Arc::new(ArcSwap::from_pointee(state));
        self
    }

    #[must_use]
    fn with_access_logger_handle(
        mut self,
        logger: Arc<ArcSwap<ActiveAccessLogger>>,
    ) -> Self {
        self.access_logger = logger;
        self
    }

    fn populate_terminated_tls_state(
        &self,
        stream: &dyn IO,
        runtime: &StreamRuntime,
        state: &mut StreamRunState,
    ) {
        if runtime.proxy_protocol
            && let Some(store) = &self.proxy_protocol_tlvs
            && let Some(digest) = stream.get_socket_digest()
        {
            state.pp_tlvs = store.get(&digest);
        }
        if let Some(ssl) = stream.get_ssl_digest() {
            state.tls_version = Some(ssl.version.to_string());
            state.tls_cipher = Some(ssl.cipher.to_string());
            if let Some(info) = ssl.extension.get::<TlsHandshakeInfo>() {
                state.sni = info.server_name.as_deref().map(str::to_string);
                state.tls_client_cert = info.client_cert.clone();
                state.tls_handshake_state = info.state;
            }
        }
        if state.sni.is_none() {
            state.sni = state
                .pp_tlvs
                .as_deref()
                .and_then(|tlvs| tlvs.authority.clone());
        }
    }

    async fn read_inbound_preamble(
        &self,
        down: &mut L4Stream,
        runtime: &StreamRuntime,
        client_addr: &mut Option<SocketAddr>,
        state: &mut StreamRunState,
    ) -> std::result::Result<StreamPeek, &'static str> {
        let _ = down.set_nodelay();
        if runtime.proxy_protocol {
            match proxy_protocol::accept_with_tlvs(
                down,
                proxy_protocol::TIMEOUTS,
                self.is_trusted_proxy,
            )
            .await
            {
                Ok(tlvs) => state.pp_tlvs = tlvs,
                Err(err) => {
                    debug!(
                        target: LOG_TARGET,
                        stream = self.name,
                        error = %err,
                        "inbound proxy protocol header rejected"
                    );
                    return Err("proxy_protocol_error");
                },
            }
            (*client_addr, _) = stream_addrs(down);
        }
        if let Some(peer) = *client_addr
            && !runtime.is_ip_allowed(peer.ip())
        {
            return Err("ip_denied");
        }
        if !runtime.has_sni_routes() {
            return Ok(StreamPeek::default());
        }
        let peek = peek_client_hello(down, runtime.sni_read_timeout).await;
        if peek.client_eof && peek.buf.is_empty() {
            return Err("client_eof");
        }
        if peek.timed_out_empty && runtime.default_upstream.is_none() {
            return Err("sni_timeout");
        }
        Ok(peek)
    }

    async fn connect_and_relay<D: AsyncRead + AsyncWrite + Unpin>(
        &self,
        down: D,
        runtime: &StreamRuntime,
        shutdown: &ShutdownWatch,
        params: RelayParams<'_>,
        state: &mut StreamRunState,
    ) -> &'static str {
        let Some(target) = runtime.resolve_upstream(state.sni.as_deref())
        else {
            return "no_route";
        };
        let outcome = match dial_tcp_stream(
            self.upstream_provider.as_ref(),
            TcpDialRequest {
                runtime,
                primary_upstream: target,
                client_addr: params.client_addr,
                local_addr: params.local_addr,
                initial_payload: params.peeked_bytes,
                shutdown,
            },
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(fail) => {
                fail.upstream_name.clone_into(&mut state.upstream);
                return fail.as_tag();
            },
        };

        let (conn, _, resolved_upstream, lease) = outcome.into_parts();
        resolved_upstream.clone_into(&mut state.upstream);
        state
            .tx_bytes
            .fetch_add(params.peeked_bytes.len() as u64, Ordering::Relaxed);
        state.backend.push_str(&lease.peer.addr_str);
        state.connect_time_ms = Some(lease.connect_time_ms);

        let result = relay_to_connected(
            down,
            conn,
            RelayOptions {
                client_eof: params.client_eof,
                terminated_tls: params.terminated_tls,
                idle_timeout: runtime.idle_timeout,
            },
            &state.tx_bytes,
            &state.rx_bytes,
        )
        .await;
        let _: L4SessionLease = lease;
        result
    }

    async fn relay_stream(
        &self,
        stream: Stream,
        runtime: &StreamRuntime,
        shutdown: &ShutdownWatch,
        client_addr: &mut Option<SocketAddr>,
        local_addr: Option<SocketAddr>,
        state: &mut StreamRunState,
    ) -> &'static str {
        if self.terminated_tls {
            self.populate_terminated_tls_state(&*stream, runtime, state);
            if let Err(reason) = self.check_terminated_tls_access(state) {
                return reason;
            }
            if let Some(peer) = *client_addr
                && !runtime.is_ip_allowed(peer.ip())
            {
                return "ip_denied";
            }
            return self
                .connect_and_relay(
                    stream,
                    runtime,
                    shutdown,
                    RelayParams {
                        client_addr: *client_addr,
                        local_addr,
                        peeked_bytes: &[],
                        client_eof: false,
                        terminated_tls: true,
                    },
                    state,
                )
                .await;
        }
        let Ok(mut down) = stream.into_any().downcast::<L4Stream>() else {
            return "relay_error";
        };
        let peek = match self
            .read_inbound_preamble(&mut down, runtime, client_addr, state)
            .await
        {
            Ok(peek) => peek,
            Err(reason) => return reason,
        };
        state.sni = peek.sni.or_else(|| {
            state
                .pp_tlvs
                .as_deref()
                .and_then(|tlvs| tlvs.authority.clone())
        });
        self.connect_and_relay(
            *down,
            runtime,
            shutdown,
            RelayParams {
                client_addr: *client_addr,
                local_addr,
                peeked_bytes: &peek.buf,
                client_eof: peek.client_eof,
                terminated_tls: false,
            },
            state,
        )
        .await
    }

    async fn handle_connection(
        &self,
        stream: Stream,
        shutdown: &ShutdownWatch,
    ) {
        let started = Instant::now();
        let Some(runtime) = self.stream_provider.get(&self.name) else {
            warn!(
                target: LOG_TARGET,
                stream = self.name,
                "stream runtime config missing"
            );
            return;
        };
        let (mut client_addr, local_addr) = stream_addrs(&*stream);
        let mut state = StreamRunState::default();
        let Some(_active_guard) = try_acquire_connection(
            &self.active_connections,
            runtime.max_connections,
        ) else {
            if self.terminated_tls {
                self.populate_terminated_tls_state(
                    &*stream, &runtime, &mut state,
                );
            }
            let logger = self.access_logger.load();
            finish_stream_session(
                Some(&runtime),
                &logger,
                StreamSessionLog {
                    stream: &self.name,
                    started,
                    client_addr,
                    sni: state.sni.as_deref(),
                    upstream: "",
                    backend: "",
                    connect_time_ms: None,
                    tx_bytes: 0,
                    rx_bytes: 0,
                    result: "max_connections",
                    tls_version: state.tls_version.as_deref(),
                    tls_cipher: state.tls_cipher.as_deref(),
                    tls_client_cert: state.tls_client_cert.as_deref(),
                    proxy_protocol_tlvs: state.pp_tlvs.as_deref(),
                },
            );
            return;
        };
        stream_connection_open(&self.name);

        let result = self
            .relay_stream(
                stream,
                &runtime,
                shutdown,
                &mut client_addr,
                local_addr,
                &mut state,
            )
            .await;

        let logger = self.access_logger.load();
        finish_stream_session(
            Some(&runtime),
            &logger,
            StreamSessionLog {
                stream: &self.name,
                started,
                client_addr,
                sni: state.sni.as_deref(),
                upstream: &state.upstream,
                backend: &state.backend,
                connect_time_ms: state.connect_time_ms,
                tx_bytes: state.tx_bytes.load(Ordering::Relaxed),
                rx_bytes: state.rx_bytes.load(Ordering::Relaxed),
                result,
                tls_version: state.tls_version.as_deref(),
                tls_cipher: state.tls_cipher.as_deref(),
                tls_client_cert: state.tls_client_cert.as_deref(),
                proxy_protocol_tlvs: state.pp_tlvs.as_deref(),
            },
        );
    }
}

#[derive(Default)]
struct StreamRunState {
    sni: Option<String>,
    upstream: String,
    backend: String,
    connect_time_ms: Option<u64>,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    tls_version: Option<String>,
    tls_cipher: Option<String>,
    tls_client_cert: Option<Arc<TlsClientCert>>,
    tls_handshake_state: TlsHandshakeState,
    pp_tlvs: Option<Arc<ProxyProtocolTlvs>>,
}

impl StreamApp {
    fn check_terminated_tls_access(
        &self,
        state: &StreamRunState,
    ) -> std::result::Result<(), &'static str> {
        let Some((provider, listener_auth)) = &self.tls_client_auth else {
            return if state.tls_handshake_state.is_acme_alpn() {
                Err("acme_challenge")
            } else {
                Ok(())
            };
        };
        listener_auth
            .verify_handshake(
                provider.as_ref(),
                state.tls_handshake_state,
                || state.sni.as_deref(),
            )
            .map_err(|err| match err {
                TlsAccessError::AcmeAlpn => "acme_challenge",
                TlsAccessError::ClientAuthRejected => "client_auth_rejected",
            })
    }
}

#[async_trait]
impl ServerApp for StreamApp {
    async fn process_new(
        self: &Arc<Self>,
        stream: Stream,
        shutdown: &ShutdownWatch,
    ) -> Option<Stream> {
        self.handle_connection(stream, shutdown).await;
        None
    }
}

fn stream_tcp_keepalive(conf: &StreamConf) -> Option<TcpKeepalive> {
    new_tcp_keepalive(
        conf.tcp_idle,
        conf.tcp_interval,
        conf.tcp_probe_count,
        conf.tcp_user_timeout,
    )
}

fn stream_socket_options(conf: &StreamConf) -> Option<TcpSocketOptions> {
    let tcp_keepalive = stream_tcp_keepalive(conf);
    if conf.tcp_fastopen.is_none()
        && tcp_keepalive.is_none()
        && conf.reuse_port.is_none()
    {
        return None;
    }
    let mut opts = TcpSocketOptions::default();
    opts.tcp_fastopen = conf.tcp_fastopen;
    opts.tcp_keepalive = tcp_keepalive;
    opts.so_reuseport = conf.reuse_port;
    Some(opts)
}

fn make_stream_tls_settings(
    tls: &(GlobalCertificate, TlsSettingParams),
    server_conf: &Arc<PingoraServerConf>,
) -> Result<pingora::listeners::tls::TlsSettings> {
    let mut tls_settings =
        tls.0.new_tls_settings(&tls.1).map_err(|e| Error::Common {
            category: "tls".to_string(),
            message: e.to_string(),
        })?;
    tls_settings.set_offload_threadpool_from_server_conf(server_conf);
    Ok(tls_settings)
}

#[cfg(unix)]
fn add_stream_unix_endpoint(
    service: &mut Service<StreamApp>,
    path: &str,
    tls: Option<&(GlobalCertificate, TlsSettingParams)>,
    server_conf: &Arc<PingoraServerConf>,
) -> Result<()> {
    let mut listener =
        ListenerConfig::uds(path).l4_buffer(L4BufferSettings::unbuffered());
    if let Some(tls) = tls {
        listener = listener.tls(make_stream_tls_settings(tls, server_conf)?);
    }
    service.add_listener(listener);
    Ok(())
}

#[cfg(not(unix))]
fn add_stream_unix_endpoint(
    _service: &mut Service<StreamApp>,
    _path: &str,
    _tls: Option<&(GlobalCertificate, TlsSettingParams)>,
    _server_conf: &Arc<PingoraServerConf>,
) -> Result<()> {
    Err(Error::Common {
        category: "listen".to_string(),
        message: "unix sockets are not available on this build".to_string(),
    })
}

fn add_stream_endpoint(
    service: &mut Service<StreamApp>,
    addr: &str,
    opts: Option<&TcpSocketOptions>,
    tls: Option<&(GlobalCertificate, TlsSettingParams)>,
    server_conf: &Arc<PingoraServerConf>,
) -> Result<()> {
    match unix_socket_path(addr) {
        Ok(Some(path)) => {
            add_stream_unix_endpoint(service, path, tls, server_conf)
        },
        Ok(None) => {
            let mut listener = ListenerConfig::tcp(addr)
                .l4_buffer(L4BufferSettings::unbuffered());
            if let Some(opt) = opts {
                listener = listener.tcp_socket_options(opt.clone());
            }
            if let Some(tls) = tls {
                listener =
                    listener.tls(make_stream_tls_settings(tls, server_conf)?);
            }
            service.add_listener(listener);
            Ok(())
        },
        Err(message) => Err(Error::Common {
            category: "listen".to_string(),
            message,
        }),
    }
}

/// Precompiled `Stream` listener `Client Auth Policy` ready to commit atomically.
pub struct PreparedStreamTls(pub(crate) PreparedClientAuth);

impl PreparedStreamTls {
    /// Validates and prepares a `Stream` listener's `Client Auth Policy` without
    /// mutating live state. Returns `Ok(None)` for passthrough or UDP `Stream`s
    /// (`global_certificates != Some(true)`).
    pub fn try_from_conf(
        name: &str,
        conf: &StreamConf,
    ) -> Result<Option<Self>> {
        ListenerClientAuthConf::from_stream_conf(name, conf)
            .prepare()
            .map(|opt| opt.map(Self))
            .map_err(|e| Error::Common {
                category: "tls".to_string(),
                message: e.to_string(),
            })
    }
}

/// Builder that turns a `[streams.<name>]` entry into a Pingora listening
/// service isolated from HTTP `ProxyHttp` servers.
pub struct StreamServer {
    name: String,
    conf: StreamConf,
    certificate_provider: Arc<dyn CertificateProvider>,
    server_conf: Arc<PingoraServerConf>,
    listeners: ListenerRegistry,
    app: StreamApp,
}

impl StreamServer {
    /// Creates a new stream server from `conf` and validates its runtime
    /// parameters and listen addresses.
    pub fn new(
        name: String,
        conf: StreamConf,
        ctx: StreamContext,
    ) -> Result<Self> {
        let runtime = StreamRuntime::try_from_conf(&name, &conf)?;
        let logger_handle = Arc::new(ArcSwap::from_pointee(
            ActiveAccessLogger::from_conf(conf.access_log.as_ref(), ctx.logger),
        ));
        let proxy_protocol_tlvs = runtime
            .global_certificates
            .then(|| Arc::new(ProxyProtocolTlvStore::default()));
        let app = StreamApp::new(
            name.clone(),
            ctx.stream_provider,
            ctx.upstream_provider,
        )
        .with_terminated_tls(runtime.global_certificates)
        .with_proxy_protocol_tlvs(proxy_protocol_tlvs)
        .with_access_logger_handle(logger_handle);
        Ok(Self {
            name,
            conf,
            certificate_provider: ctx.certificate_provider,
            server_conf: ctx.server_conf,
            listeners: ctx.listeners,
            app,
        })
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_trusted_proxy(
        mut self,
        is_trusted: fn(IpAddr) -> bool,
    ) -> Self {
        self.app.is_trusted_proxy = is_trusted;
        self
    }

    /// Validates listener configuration without binding or starting sockets.
    pub fn check(self) -> Result<()> {
        if self.conf.is_udp() {
            return crate::udp_stream::check_udp_stream(&self.name, &self.conf);
        }
        self.build_internal(false).map(|_| ())
    }

    /// Builds the Pingora listening [`Service`] ready to register on the server.
    pub fn build_service(self) -> Result<Box<dyn ServiceWithDependents>> {
        if self.conf.is_udp() {
            return crate::udp_stream::build_udp_stream_service(
                self.name,
                self.conf,
                self.app.stream_provider,
                self.app.upstream_provider,
                self.app.access_logger,
                &self.listeners,
            );
        }
        self.build_internal(true)
            .map(|service| Box::new(service) as Box<dyn ServiceWithDependents>)
    }

    fn build_internal(self, announce: bool) -> Result<Service<StreamApp>> {
        let addrs: Vec<&str> = self
            .conf
            .addr
            .split(',')
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .collect();
        if addrs.is_empty() {
            return Err(Error::Common {
                category: "stream".to_string(),
                message: format!("stream({}) addr is empty", self.name),
            });
        }
        let threads = self
            .conf
            .threads
            .map(|value| if value == 0 { num_cpus::get() } else { value });
        let socket_opts = stream_socket_options(&self.conf);
        let terminated_tls = self.app.terminated_tls;
        let proxy_protocol = self.conf.proxy_protocol.unwrap_or(false);
        let listener_auth = if terminated_tls {
            Some(
                ListenerClientAuthConf::from_stream_conf(
                    &self.name, &self.conf,
                )
                .build_listener()
                .map_err(|e| Error::Common {
                    category: "tls".to_string(),
                    message: e.to_string(),
                })?,
            )
        } else {
            None
        };
        let tls = listener_auth.as_ref().map(|auth| {
            let dynamic_cert =
                GlobalCertificate::new(self.certificate_provider.clone())
                    .with_listener_auth(auth.clone());
            let params = TlsSettingParams {
                server_name: self.name.clone(),
                enabled_h2: false,
                cipher_list: self.conf.tls_cipher_list.clone(),
                cipher_suites: self.conf.tls_ciphersuites.clone(),
                tls_min_version: self.conf.tls_min_version.clone(),
                tls_max_version: self.conf.tls_max_version.clone(),
            };
            (dynamic_cert, params)
        });
        if announce {
            info!(
                target: LOG_TARGET,
                name = self.name,
                addr = self.conf.addr,
                threads,
                tls = terminated_tls,
                has_sni_routes = self
                    .conf
                    .sni_routes
                    .as_ref()
                    .is_some_and(|routes| !routes.is_empty()),
                "stream server is listening"
            );
        }
        let stream_provider_for_acl = self.app.stream_provider.clone();
        let tlvs_for_pre_tls = self.app.proxy_protocol_tlvs.clone();
        let name_for_acl = self.name.clone();
        let logger_handle = self.app.access_logger.clone();
        let is_trusted_for_pre_tls = self.app.is_trusted_proxy;
        let app = if let Some(auth) = &listener_auth {
            self.app.with_tls_client_auth(Some((
                self.certificate_provider.clone(),
                auth.clone(),
            )))
        } else {
            self.app
        };
        let mut service =
            Service::new(format!("Pingap Stream {}", self.name), app);
        service.threads = threads;
        if terminated_tls {
            let stream_provider_for_pp = stream_provider_for_acl.clone();
            let name_for_pp = name_for_acl.clone();
            let proxy_protocol_enabled: Arc<dyn Fn() -> bool + Send + Sync> =
                Arc::new(move || {
                    stream_provider_for_pp
                        .get(&name_for_pp)
                        .is_some_and(|rt| rt.proxy_protocol)
                });
            let ip_checker: IpAllowCheck = Arc::new(move |ip| {
                stream_provider_for_acl
                    .get(&name_for_acl)
                    .is_none_or(|rt| rt.is_ip_allowed(ip))
            });
            service.endpoints().set_pre_tls_callback(Arc::new(PreTls {
                proxy_protocol,
                proxy_protocol_enabled: Some(proxy_protocol_enabled),
                is_trusted: is_trusted_for_pre_tls,
                tlvs: tlvs_for_pre_tls,
                ip_checker: Some(ip_checker),
                ja4: None,
                ja4_enabled: None,
            }));
        }
        for addr in addrs {
            add_stream_endpoint(
                &mut service,
                addr,
                socket_opts.as_ref(),
                tls.as_ref(),
                &self.server_conf,
            )?;
        }
        if announce {
            self.listeners
                .insert_stream_logger(self.name.clone(), logger_handle);
        }
        if announce && let Some(auth) = listener_auth {
            self.listeners.insert_stream_tls(self.name, auth);
        }
        Ok(service)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::RwLock;
    use pingap_config::UpstreamConf;
    use pingap_core::ja4::testing::{
        client_hello_body, client_hello_records, sni as sni_ext,
    };
    use pingora::protocols::SocketDigest;
    use pretty_assertions::assert_eq;
    use std::collections::HashMap;
    use tokio::net::TcpListener;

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
        sni_routes
            .insert("api.example.com".to_string(), "exact_up".to_string());
        sni_routes.insert("*.example.com".to_string(), "broad_up".to_string());
        sni_routes
            .insert("*.dev.example.com".to_string(), "dev_up".to_string());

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
                stream_provider: StaticStreams::new(
                    "tls",
                    &StreamConf::default(),
                ),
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
        sni_routes
            .insert("*.app.example.com".to_string(), "u_wild".to_string());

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
            let key = PKey::private_key_from_pem(kp.serialize_pem().as_bytes())
                .unwrap();
            (cert, key)
        }

        fn spawn_tls_backend(
            cn: &'static str,
            reply: &'static [u8],
        ) -> SocketAddr {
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
            let mut connector =
                SslConnector::builder(SslMethod::tls()).unwrap();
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
        let (backend_addr, backend_task) =
            spawn_tagged_tcp_echo(b"RECV:").await;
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
                let _ = trusted_app
                    .process_new(Box::new(l4_denied), &stop_rx)
                    .await;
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
        let mut wire =
            b"PROXY TCP4 198.51.100.42 10.0.0.1 55555 443\r\n".to_vec();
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
        let mut blocked =
            b"PROXY TCP4 203.0.113.9 10.0.0.1 44444 443\r\n".to_vec();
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
        let untrusted_listener =
            TcpListener::bind("127.0.0.1:0").await.unwrap();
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
                                    if sock.write_all(&buf[..n]).await.is_err()
                                    {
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
        let bad_provider = StaticUpstreams(AHashMap::from([(
            "bad".to_string(),
            bad_upstream,
        )]));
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
        let up_provider = StaticUpstreams(AHashMap::from([(
            "up".to_string(),
            upstream.clone(),
        )]));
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
        assert_eq!(
            true,
            bad_accepts.load(Ordering::Relaxed) > prev_bad_accepts
        );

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
                    upstream_provider: Arc::new(StaticUpstreams(
                        AHashMap::new(),
                    )),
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
        use std::collections::HashMap;

        struct StaticCerts(Arc<pingap_certificate::DynamicCertificates>);
        impl CertificateProvider for StaticCerts {
            fn get(
                &self,
                sni: &str,
            ) -> Option<Arc<pingap_certificate::TlsCertificate>> {
                self.0
                    .get(sni)
                    .or_else(|| {
                        self.0.get(pingap_certificate::DEFAULT_SERVER_NAME)
                    })
                    .cloned()
            }
            fn get_pair(
                &self,
                sni: &str,
            ) -> pingap_certificate::CertificatePair {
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
        ca_params.is_ca =
            rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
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

        for result in
            ["ok", "client_eof", "ip_denied", "idle_timeout", "shutdown"]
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
            format_socket_addr(
                Some("192.0.2.1:8080".parse().unwrap()),
                &mut buf
            )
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
                client_addr: Some(
                    "[::ffff:203.0.113.7]:54321".parse().unwrap(),
                ),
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
        let payload: Vec<u8> =
            (0..payload_len).map(|i| (i % 251) as u8).collect();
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
        copy_one_way(
            &mut s_in,
            &mut s_out,
            None,
            &last_active,
            &counter,
            false,
        )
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

        let mut ca_params =
            rcgen::CertificateParams::new(vec!["ca.test".to_string()]).unwrap();
        ca_params.is_ca =
            rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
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
            tls_handshake_state: verified_token
                .with_client_cert_verified(false),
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
        use std::sync::atomic::AtomicU64;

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
            rcgen::Issuer::from_ca_cert_pem(&other_ca_pem, &other_ca_key)
                .unwrap();

        let mut leaf_p =
            rcgen::CertificateParams::new(vec!["stream-mtls.test".to_string()])
                .unwrap();
        leaf_p.extended_key_usages =
            vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_cert = leaf_p.signed_by(&leaf_key, &issuer).unwrap();

        let sign_client = |iss: &rcgen::Issuer<'_, &rcgen::KeyPair>,
                           cn: &str,
                           serial: u64| {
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
            fn get_pair(
                &self,
                sni: &str,
            ) -> pingap_certificate::CertificatePair {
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
                use pingora::tls::ssl::{
                    SslConnector, SslMethod, SslVerifyMode,
                };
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
                    let mut b =
                        SslConnector::builder(SslMethod::tls()).unwrap();
                    b.set_verify(SslVerifyMode::NONE);
                    if let Some((cert_pem, key_pem)) = auth {
                        let x509 = X509::from_pem(cert_pem.as_bytes()).unwrap();
                        let pkey =
                            PKey::private_key_from_pem(key_pem.as_bytes())
                                .unwrap();
                        b.set_certificate(&x509).unwrap();
                        b.set_private_key(&pkey).unwrap();
                    }
                    let ssl =
                        b.build().configure().unwrap().into_ssl(&sni).unwrap();
                    let Ok(mut tls) = ssl.connect(tcp) else {
                        return TlsPing::Failed;
                    };
                    if tls.write_all(b"ping\n").is_err() || tls.flush().is_err()
                    {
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
                let server_name =
                    ServerName::try_from(sni.to_string()).unwrap();
                let Ok(mut tls) = connector.connect(server_name, tcp).await
                else {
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
        use std::sync::atomic::AtomicU64;

        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = format!(
            "{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        pingap_certificate::install_default_crypto_provider();

        let mut ca_p = rcgen::CertificateParams::new(vec![
            "pp-reload-ca.test".to_string(),
        ])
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
            fn get_pair(
                &self,
                sni: &str,
            ) -> pingap_certificate::CertificatePair {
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
                                    if e.kind()
                                        == ErrorKind::ConnectionRefused =>
                                {
                                    std::thread::sleep(Duration::from_millis(
                                        15,
                                    ));
                                },
                                Err(e) => panic!("{phase} connect fail: {e}"),
                            }
                        };
                        let _ =
                            tcp.set_read_timeout(Some(Duration::from_secs(2)));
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
                        let mut tls = ssl.connect(tcp).unwrap_or_else(|e| {
                            panic!("{phase} tls fail: {e}")
                        });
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
                        CertificateDer, ClientConfig, RootCertStore,
                        ServerName, TlsConnector,
                    };
                    let mut tcp = loop {
                        match TcpStream::connect(proxy_addr).await {
                            Ok(s) => break s,
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(15))
                                    .await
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
                        ServerName::try_from("pp-reload.test".to_string())
                            .unwrap();
                    let mut tls = connector
                        .connect(sni, tcp)
                        .await
                        .unwrap_or_else(|e| panic!("{phase} tls fail: {e}"));
                    tls.write_all(b"ping").await.unwrap();
                    tls.shutdown().await.unwrap();
                    let mut out = Vec::new();
                    let _ = timeout(
                        Duration::from_secs(2),
                        tls.read_to_end(&mut out),
                    )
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
        use std::sync::atomic::AtomicU64;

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
        let _access_log_lock =
            crate::access_log::ACCESS_LOG_TEST_LOCK.lock().await;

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
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(15)).await
                    },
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
                    out.push_str(
                        &std::fs::read_to_string(entry.path()).unwrap(),
                    );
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
    async fn test_tcp_stream_sni_fallback_replays_client_hello_and_failure_edges()
     {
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
            .with_access_logger_handle(Arc::new(
                ArcSwap::from_pointee(ActiveAccessLogger {
                    sink_key: None,
                    to_application: false,
                    sender: Some(log_tx),
                }),
            )),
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
            log1.contains(&format!(
                "{stream_name} api.example.com sni_backup ok"
            )),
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
        let runtime =
            StreamRuntime::try_from_conf(&stream_name, &conf).unwrap();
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
}
