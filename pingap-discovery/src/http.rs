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

use super::{Discovery, Error, LOG_TARGET, Result, split_addr};
use async_trait::async_trait;
use http::Extensions;
use pingap_core::{NotificationData, NotificationLevel, NotificationSender};
use pingora::lb::discovery::ServiceDiscovery;
use pingora::lb::{Backend, Backends};
use pingora::protocols::l4::socket::SocketAddr;
use reqwest::header::{HeaderMap, IF_NONE_MATCH};
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr as StdSocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::Mutex;
use tracing::{debug, warn};
use url::Url;

pub const HTTP_DISCOVERY: &str = "http";
pub const CONSUL_DISCOVERY: &str = "consul";

const DEFAULT_POLL_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_CONSUL_WAIT: &str = "50ms";
const X_CONSUL_INDEX: &str = "x-consul-index";
const X_CONSUL_TOKEN: &str = "X-Consul-Token";

/// Checks if the discovery type is generic HTTP(S) polling.
pub fn is_http_discovery(value: &str) -> bool {
    value == HTTP_DISCOVERY
}

/// Checks if the discovery type is Consul HTTP service discovery.
pub fn is_consul_discovery(value: &str) -> bool {
    value == CONSUL_DISCOVERY
}

pub(crate) fn split_addr_and_weight(raw: &str) -> Result<(&str, usize)> {
    let mut parts = raw.split_whitespace();
    let target = parts.next().ok_or_else(|| Error::Invalid {
        message: "address is empty".to_string(),
    })?;
    let weight = match parts.next() {
        None => 1,
        Some(w) => {
            w.parse::<usize>().ok().filter(|v| *v > 0).ok_or_else(|| {
                Error::Invalid {
                    message: format!(
                        "weight of {raw} must be a positive integer"
                    ),
                }
            })?
        },
    };
    if parts.next().is_some() {
        return Err(Error::Invalid {
            message: format!("{raw} has more than a weight after the address"),
        });
    }
    Ok((target, weight))
}

/// Validates an HTTP or Consul discovery `addrs` entry (`http(s)://... [weight]`).
pub fn validate_http_discovery_addr(addr: &str) -> Result<()> {
    let (raw_url, _) = split_addr_and_weight(addr)?;
    parse_http_url(raw_url)?;
    Ok(())
}

pub(crate) fn parse_http_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw.trim()).map_err(|e| Error::Invalid {
        message: format!("invalid discovery url {raw:?}: {e}"),
    })?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(Error::Invalid {
            message: format!(
                "discovery url {raw:?} must use http or https scheme"
            ),
        });
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(Error::Invalid {
            message: format!("discovery url {raw:?} is missing host"),
        });
    }
    Ok(url)
}

pub(crate) async fn resolve_endpoint_backends(
    raw_target: &str,
    default_port: u16,
    weight: usize,
    ipv4_only: bool,
) -> std::result::Result<Vec<Backend>, String> {
    let trimmed = raw_target.trim();
    let endpoint = split_addr(trimmed).map_err(|e| e.to_string())?;
    let super::Endpoint::Tcp {
        host,
        port,
        weight: item_weight,
    } = endpoint
    else {
        return Err(format!(
            "unix socket is not supported in remote discovery: {trimmed}"
        ));
    };
    let effective_port = port.unwrap_or(default_port);
    let effective_weight = item_weight.saturating_mul(weight).max(1);

    if let Ok(ip) = host.parse::<IpAddr>() {
        if ipv4_only && !ip.is_ipv4() {
            return Ok(Vec::new());
        }
        return Ok(vec![Backend {
            addr: SocketAddr::Inet(StdSocketAddr::new(ip, effective_port)),
            weight: effective_weight,
            ext: Extensions::new(),
        }]);
    }

    let addrs = tokio::net::lookup_host((host.as_str(), effective_port))
        .await
        .map_err(|e| {
            format!("failed to resolve {host}:{effective_port}: {e}")
        })?;
    Ok(addrs
        .filter(|sa| !ipv4_only || sa.is_ipv4())
        .map(|sa| Backend {
            addr: SocketAddr::Inet(sa),
            weight: effective_weight,
            ext: Extensions::new(),
        })
        .collect())
}

pub(crate) async fn notify_failure(
    sender: Option<&Arc<NotificationSender>>,
    notified: &AtomicBool,
    kind: &str,
    message: String,
) {
    if !notified.swap(true, Ordering::AcqRel)
        && let Some(sender) = sender
    {
        sender
            .notify(NotificationData {
                category: "service_discover_fail".to_string(),
                level: NotificationLevel::Warn,
                message: format!("{kind} discovery failed: {message}"),
                ..Default::default()
            })
            .await;
    }
}

pub(crate) fn redacted_url_label(url: &Url) -> String {
    format!(
        "{}://{}{}",
        url.scheme(),
        url.host_str().unwrap_or_default(),
        url.path()
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HttpMode {
    Generic,
    Consul,
}

#[derive(Clone)]
struct HttpSource {
    url: Url,
    token: Option<String>,
    default_port: u16,
    weight: usize,
}

#[derive(Default)]
struct SourceCache {
    etag: Option<String>,
    consul_index: Option<u64>,
    last_backends: Option<BTreeSet<Backend>>,
}

struct HttpDiscoveryService {
    mode: HttpMode,
    sources: Vec<HttpSource>,
    ipv4_only: bool,
    client: Client,
    caches: Vec<Mutex<SourceCache>>,
    sender: Option<Arc<NotificationSender>>,
    failure_notified: AtomicBool,
}

#[derive(Deserialize)]
struct GenericBackendItem {
    #[serde(alias = "address", alias = "host")]
    addr: String,
    port: Option<u16>,
    weight: Option<usize>,
    healthy: Option<bool>,
}

#[derive(Deserialize)]
struct GenericBackendEnvelope {
    endpoints: Option<Vec<Value>>,
    backends: Option<Vec<Value>>,
}

#[derive(Deserialize)]
struct ConsulServiceEntry {
    #[serde(rename = "Node", default)]
    node: ConsulNode,
    #[serde(rename = "Service", default)]
    service: ConsulService,
    #[serde(rename = "Checks", default)]
    checks: Vec<ConsulCheck>,
}

#[derive(Default, Deserialize)]
struct ConsulNode {
    #[serde(rename = "Address", default)]
    address: String,
}

#[derive(Default, Deserialize)]
struct ConsulService {
    #[serde(rename = "Address", default)]
    address: String,
    #[serde(rename = "Port", default)]
    port: u16,
    #[serde(rename = "Weights", default)]
    weights: Option<ConsulWeights>,
}

#[derive(Default, Deserialize)]
struct ConsulWeights {
    #[serde(rename = "Passing", default)]
    passing: Option<usize>,
}

#[derive(Deserialize)]
struct ConsulCheck {
    #[serde(rename = "Status", default)]
    status: String,
}

fn normalize_consul_source(
    mut url: Url,
    default_port: u16,
    weight: usize,
) -> HttpSource {
    let mut service_query = None;
    let mut token = None;
    let mut kept_pairs = Vec::new();
    for (k, v) in url.query_pairs() {
        if k == "service" {
            service_query = Some(v.into_owned());
        } else if k == "token" {
            token = Some(v.into_owned());
        } else {
            kept_pairs.push((k.into_owned(), v.into_owned()));
        }
    }
    if url.query().is_some() {
        let mut pairs = url.query_pairs_mut();
        pairs.clear();
        for (k, v) in kept_pairs {
            pairs.append_pair(&k, &v);
        }
    }
    if url.query().is_some_and(str::is_empty) {
        url.set_query(None);
    }

    let path = url.path().to_string();
    if !path.starts_with("/v1/") {
        let svc = service_query
            .or_else(|| {
                let trimmed = path.trim_matches('/');
                (!trimmed.is_empty()).then(|| trimmed.to_string())
            })
            .filter(|s| !s.is_empty());
        if let Some(svc) = svc {
            url.set_path(&format!("/v1/health/service/{svc}"));
        }
    }
    HttpSource {
        url,
        token,
        default_port,
        weight,
    }
}

fn build_source(raw: &str, mode: HttpMode, tls: bool) -> Result<HttpSource> {
    let (target, weight) = split_addr_and_weight(raw)?;
    let url = parse_http_url(target)?;
    let fallback_port = if tls { 443 } else { 80 };
    let port = url
        .query_pairs()
        .find_map(|(k, v)| {
            if k == "port" {
                v.parse::<u16>().ok().filter(|p| *p > 0)
            } else {
                None
            }
        })
        .unwrap_or(fallback_port);
    match mode {
        HttpMode::Generic => Ok(HttpSource {
            url,
            token: None,
            default_port: port,
            weight,
        }),
        HttpMode::Consul => Ok(normalize_consul_source(url, port, weight)),
    }
}

fn extract_header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

fn extract_consul_index(headers: &HeaderMap) -> Option<u64> {
    extract_header_str(headers, X_CONSUL_INDEX)
        .and_then(|v| v.parse::<u64>().ok())
}

fn prepare_request_url(
    base: &Url,
    mode: HttpMode,
    consul_index: Option<u64>,
) -> Url {
    if mode != HttpMode::Consul {
        return base.clone();
    }
    let Some(idx) = consul_index else {
        return base.clone();
    };
    let has_wait = base.query_pairs().any(|(k, _)| k == "wait");
    let mut next = base.clone();
    let kept: Vec<(String, String)> = base
        .query_pairs()
        .filter(|(k, _)| k != "index")
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    {
        let mut pairs = next.query_pairs_mut();
        pairs.clear();
        for (k, v) in kept {
            pairs.append_pair(&k, &v);
        }
        pairs.append_pair("index", &idx.to_string());
        if !has_wait {
            pairs.append_pair("wait", DEFAULT_CONSUL_WAIT);
        }
    }
    next
}

async fn parse_generic_value(
    val: Value,
    source: &HttpSource,
    ipv4_only: bool,
    out: &mut BTreeSet<Backend>,
) -> std::result::Result<(), String> {
    match val {
        Value::String(s) => {
            for b in resolve_endpoint_backends(
                &s,
                source.default_port,
                source.weight,
                ipv4_only,
            )
            .await?
            {
                out.insert(b);
            }
            Ok(())
        },
        Value::Object(_) => {
            let item: GenericBackendItem = serde_json::from_value(val)
                .map_err(|e| format!("invalid endpoint object: {e}"))?;
            if item.healthy == Some(false) {
                return Ok(());
            }
            let host = item.addr.trim();
            let raw = if let Some(port) = item.port {
                if host.parse::<IpAddr>().is_ok() && host.contains(':') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                }
            } else {
                host.to_string()
            };
            let weight = item
                .weight
                .unwrap_or(1)
                .max(1)
                .saturating_mul(source.weight);
            for b in resolve_endpoint_backends(
                &raw,
                source.default_port,
                weight,
                ipv4_only,
            )
            .await?
            {
                out.insert(b);
            }
            Ok(())
        },
        other => Err(format!("unexpected endpoint json entry: {other}")),
    }
}

async fn parse_generic_body(
    body: &str,
    source: &HttpSource,
    ipv4_only: bool,
) -> std::result::Result<BTreeSet<Backend>, String> {
    let trimmed = body.trim();
    let mut out = BTreeSet::new();
    if trimmed.is_empty() {
        return Ok(out);
    }
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        let json: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid http discovery json: {e}"))?;
        let items = match json {
            Value::Array(arr) => arr,
            Value::Object(_) => {
                let env: GenericBackendEnvelope = serde_json::from_value(json)
                    .map_err(|e| {
                        format!("invalid http discovery envelope: {e}")
                    })?;
                env.endpoints.or(env.backends).ok_or_else(|| {
                    "http discovery object must contain 'endpoints' or 'backends'"
                        .to_string()
                })?
            },
            _ => {
                return Err("http discovery json must be an array or object"
                    .to_string());
            },
        };
        for item in items {
            parse_generic_value(item, source, ipv4_only, &mut out).await?;
        }
        return Ok(out);
    }

    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        for b in resolve_endpoint_backends(
            line,
            source.default_port,
            source.weight,
            ipv4_only,
        )
        .await?
        {
            out.insert(b);
        }
    }
    Ok(out)
}

async fn parse_consul_body(
    body: &str,
    source: &HttpSource,
    ipv4_only: bool,
) -> std::result::Result<BTreeSet<Backend>, String> {
    let entries: Vec<ConsulServiceEntry> = serde_json::from_str(body.trim())
        .map_err(|e| format!("invalid consul response json: {e}"))?;
    let mut out = BTreeSet::new();
    for entry in entries {
        if !entry
            .checks
            .iter()
            .all(|c| c.status.eq_ignore_ascii_case("passing"))
        {
            continue;
        }
        let host = if !entry.service.address.trim().is_empty() {
            entry.service.address.trim()
        } else {
            entry.node.address.trim()
        };
        if host.is_empty() {
            continue;
        }
        let port = if entry.service.port > 0 {
            entry.service.port
        } else {
            source.default_port
        };
        let service_weight = entry
            .service
            .weights
            .as_ref()
            .and_then(|w| w.passing)
            .filter(|w| *w > 0)
            .unwrap_or(1);
        let weight = service_weight.saturating_mul(source.weight);
        let formatted = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        for b in resolve_endpoint_backends(&formatted, port, weight, ipv4_only)
            .await?
        {
            out.insert(b);
        }
    }
    Ok(out)
}

enum SourceOutcome {
    Updated(BTreeSet<Backend>),
    CachedFallback(BTreeSet<Backend>),
    Failed(String),
}

impl HttpDiscoveryService {
    fn kind_name(&self) -> &'static str {
        match self.mode {
            HttpMode::Generic => HTTP_DISCOVERY,
            HttpMode::Consul => CONSUL_DISCOVERY,
        }
    }

    async fn poll_one(&self, idx: usize) -> SourceOutcome {
        let source = &self.sources[idx];
        let (cached_etag, cached_index) = {
            let guard = self.caches[idx].lock().await;
            (guard.etag.clone(), guard.consul_index)
        };
        let req_url = prepare_request_url(&source.url, self.mode, cached_index);
        let mut req = self.client.get(req_url);
        if let Some(etag) = cached_etag.as_deref() {
            req = req.header(IF_NONE_MATCH, etag);
        }
        if let Some(token) = source.token.as_deref() {
            req = req.header(X_CONSUL_TOKEN, token);
        }

        let resp = match req.send().await {
            Ok(resp) => resp,
            Err(err) => {
                return self
                    .fallback_or_fail(
                        idx,
                        format!(
                            "{}: {}",
                            redacted_url_label(&source.url),
                            err.without_url()
                        ),
                    )
                    .await;
            },
        };

        let status = resp.status();
        let next_etag = extract_header_str(resp.headers(), "etag");
        let next_index = extract_consul_index(resp.headers());

        if status == StatusCode::NOT_MODIFIED
            || (self.mode == HttpMode::Consul
                && status.is_success()
                && next_index.is_some()
                && next_index == cached_index)
        {
            let mut guard = self.caches[idx].lock().await;
            if let Some(ref etag) = next_etag {
                guard.etag = Some(etag.clone());
            }
            if let Some(index) = next_index {
                guard.consul_index = Some(index);
            }
            if let Some(prev) = guard.last_backends.clone() {
                debug!(
                    target: LOG_TARGET,
                    kind = self.kind_name(),
                    url = %redacted_url_label(&source.url),
                    "remote discovery snapshot unchanged"
                );
                return SourceOutcome::Updated(prev);
            }
        }

        if !status.is_success() {
            return self
                .fallback_or_fail(
                    idx,
                    format!(
                        "{}: HTTP {status}",
                        redacted_url_label(&source.url)
                    ),
                )
                .await;
        }

        let body = match resp.text().await {
            Ok(text) => text,
            Err(err) => {
                return self
                    .fallback_or_fail(
                        idx,
                        format!(
                            "{}: read body failed: {}",
                            redacted_url_label(&source.url),
                            err.without_url()
                        ),
                    )
                    .await;
            },
        };

        let parsed = match self.mode {
            HttpMode::Generic => {
                parse_generic_body(&body, source, self.ipv4_only).await
            },
            HttpMode::Consul => {
                parse_consul_body(&body, source, self.ipv4_only).await
            },
        };

        match parsed {
            Ok(backends) => {
                let mut guard = self.caches[idx].lock().await;
                guard.etag = next_etag;
                guard.consul_index = next_index;
                guard.last_backends = Some(backends.clone());
                SourceOutcome::Updated(backends)
            },
            Err(msg) => {
                self.fallback_or_fail(
                    idx,
                    format!("{}: {msg}", redacted_url_label(&source.url)),
                )
                .await
            },
        }
    }

    async fn fallback_or_fail(
        &self,
        idx: usize,
        err_msg: String,
    ) -> SourceOutcome {
        let cached = self.caches[idx].lock().await.last_backends.clone();
        warn!(
            target: LOG_TARGET,
            kind = self.kind_name(),
            has_cached = cached.is_some(),
            error = %err_msg,
            "remote service discovery poll failed"
        );
        if let Some(prev) = cached {
            SourceOutcome::CachedFallback(prev)
        } else {
            SourceOutcome::Failed(err_msg)
        }
    }
}

#[async_trait]
impl ServiceDiscovery for HttpDiscoveryService {
    async fn discover(
        &self,
    ) -> pingora::Result<(BTreeSet<Backend>, HashMap<u64, bool>)> {
        let mut merged = BTreeSet::new();
        let mut errors = Vec::new();
        let mut any_cached_fallback = false;
        let mut any_fresh_success = false;

        for idx in 0..self.sources.len() {
            match self.poll_one(idx).await {
                SourceOutcome::Updated(set) => {
                    any_fresh_success = true;
                    merged.extend(set);
                },
                SourceOutcome::CachedFallback(set) => {
                    any_cached_fallback = true;
                    merged.extend(set);
                },
                SourceOutcome::Failed(msg) => errors.push(msg),
            }
        }

        if !errors.is_empty() || any_cached_fallback {
            let reason = if errors.is_empty() {
                "retained last-known-good backends after poll failure"
                    .to_string()
            } else {
                errors.join("; ")
            };
            notify_failure(
                self.sender.as_ref(),
                &self.failure_notified,
                self.kind_name(),
                reason.clone(),
            )
            .await;
            if !any_fresh_success && !any_cached_fallback {
                return Err(Error::Invalid { message: reason }.into());
            }
        } else {
            self.failure_notified.store(false, Ordering::Release);
        }

        Ok((merged, HashMap::new()))
    }
}

fn new_remote_backends(
    discovery: &Discovery,
    mode: HttpMode,
) -> Result<Backends> {
    if discovery.addr.is_empty() {
        return Err(Error::Invalid {
            message: format!(
                "{} discovery requires at least one endpoint url",
                match mode {
                    HttpMode::Generic => HTTP_DISCOVERY,
                    HttpMode::Consul => CONSUL_DISCOVERY,
                }
            ),
        });
    }
    let sources = discovery
        .addr
        .iter()
        .map(|raw| build_source(raw, mode, discovery.tls))
        .collect::<Result<Vec<_>>>()?;
    let caches = sources
        .iter()
        .map(|_| Mutex::new(SourceCache::default()))
        .collect();
    let client = Client::builder()
        .timeout(DEFAULT_POLL_TIMEOUT)
        .no_proxy()
        .build()
        .map_err(|e| Error::Invalid {
            message: format!("build discovery http client failed: {e}"),
        })?;
    let svc = HttpDiscoveryService {
        mode,
        sources,
        ipv4_only: discovery.ipv4_only,
        client,
        caches,
        sender: discovery.sender.clone(),
        failure_notified: AtomicBool::new(false),
    };
    Ok(Backends::new(Box::new(svc)))
}

/// Creates a generic HTTP(S) polling service discovery backend.
pub fn new_http_discover_backends(discovery: &Discovery) -> Result<Backends> {
    new_remote_backends(discovery, HttpMode::Generic)
}

/// Creates a Consul HTTP service discovery backend polling `/v1/health/service`.
pub fn new_consul_discover_backends(discovery: &Discovery) -> Result<Backends> {
    new_remote_backends(discovery, HttpMode::Consul)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 1024];
        loop {
            let n = stream.read(&mut tmp).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    async fn spawn_sequence_http_server<F>(
        handler: F,
    ) -> (String, tokio::task::JoinHandle<()>)
    where
        F: Fn(usize, String) -> (u16, Vec<(String, String)>, String)
            + Send
            + Sync
            + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seq = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let idx = seq.fetch_add(1, Ordering::Relaxed);
                let handler = handler.clone();
                tokio::spawn(async move {
                    let req = read_http_request(&mut sock).await;
                    let (status, headers, body) = handler(idx, req);
                    let reason = match status {
                        200 => "OK",
                        304 => "Not Modified",
                        _ => "Internal Server Error",
                    };
                    let mut resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                        body.len()
                    );
                    for (k, v) in headers {
                        resp.push_str(&format!("{k}: {v}\r\n"));
                    }
                    resp.push_str("\r\n");
                    resp.push_str(&body);
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        (format!("http://{addr}"), task)
    }

    #[tokio::test]
    async fn test_http_discovery_formats_etag_and_error_retention() {
        let requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let reqs_bg = requests.clone();
        let (base, task) = spawn_sequence_http_server(move |idx, req| {
            let line = req.lines().next().unwrap_or_default().to_string();
            let req_lc = req.to_ascii_lowercase();
            let mut line_and_hdr = line;
            if let Some(hdr) = req_lc
                .lines()
                .find(|l| l.starts_with("if-none-match:"))
            {
                line_and_hdr.push_str(" | ");
                line_and_hdr.push_str(hdr);
            }
            if let Ok(mut guard) = reqs_bg.try_lock() {
                guard.push(line_and_hdr);
            }
            match idx {
                0 => (
                    200,
                    vec![("ETag".to_string(), "\"v1\"".to_string())],
                    r#"{"endpoints":[{"addr":"127.0.0.1:9001","weight":3,"healthy":true},{"addr":"127.0.0.1:9002","healthy":false},{"addr":"[::1]:9003","weight":2}]}"#
                        .to_string(),
                ),
                1 => (304, vec![("ETag".to_string(), "\"v1\"".to_string())], String::new()),
                2 => (500, vec![], "upstream registry error".to_string()),
                _ => (
                    200,
                    vec![("ETag".to_string(), "\"v2\"".to_string())],
                    "127.0.0.1:9004 2\n# comment\n127.0.0.1:9005\n".to_string(),
                ),
            }
        })
        .await;

        let backends = new_http_discover_backends(
            &Discovery::new(vec![format!("{base}/backends")])
                .with_ipv4_only(true),
        )
        .unwrap();

        // Poll 1: JSON object array (skips healthy=false and IPv6 due to ipv4_only).
        backends.update(|_| {}).await.unwrap();
        let set1: Vec<(String, usize)> = backends
            .get_backend()
            .iter()
            .map(|b| (b.addr.to_string(), b.weight))
            .collect();
        assert_eq!(vec![("127.0.0.1:9001".to_string(), 3)], set1);

        // Poll 2: Conditional GET sends If-None-Match -> 304 retains previous snapshot.
        backends.update(|_| {}).await.unwrap();
        let set2: Vec<(String, usize)> = backends
            .get_backend()
            .iter()
            .map(|b| (b.addr.to_string(), b.weight))
            .collect();
        assert_eq!(set1, set2);

        // Poll 3: HTTP 500 -> transient failure retains last-known-good backends.
        backends.update(|_| {}).await.unwrap();
        let set3: Vec<(String, usize)> = backends
            .get_backend()
            .iter()
            .map(|b| (b.addr.to_string(), b.weight))
            .collect();
        assert_eq!(set1, set3);

        // Poll 4: Plain-text lines update snapshot cleanly.
        backends.update(|_| {}).await.unwrap();
        let set4: Vec<(String, usize)> = backends
            .get_backend()
            .iter()
            .map(|b| (b.addr.to_string(), b.weight))
            .collect();
        assert_eq!(
            vec![
                ("127.0.0.1:9004".to_string(), 2),
                ("127.0.0.1:9005".to_string(), 1),
            ],
            set4
        );
        let seen = requests.lock().await;
        assert_eq!(true, seen[1].contains("if-none-match: \"v1\""));

        task.abort();
    }

    #[tokio::test]
    async fn test_consul_discovery_passing_node_fallback_and_index() {
        let requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let reqs_bg = requests.clone();
        let (base, task) = spawn_sequence_http_server(move |idx, req| {
            let line = req.lines().next().unwrap_or_default().to_string();
            if let Ok(mut guard) = reqs_bg.try_lock() {
                guard.push(line);
            }
            match idx {
                0 => (
                    200,
                    vec![("X-Consul-Index".to_string(), "10".to_string())],
                    r#"[
                        {"Node":{"Address":"127.0.0.1"},"Service":{"Address":"","Port":8081,"Weights":{"Passing":2}},"Checks":[{"Status":"passing"}]},
                        {"Node":{"Address":"10.0.0.9"},"Service":{"Address":"127.0.0.2","Port":8082},"Checks":[{"Status":"critical"}]}
                    ]"#
                    .to_string(),
                ),
                // Same index -> unchanged snapshot without churning backends.
                1 => (
                    200,
                    vec![("X-Consul-Index".to_string(), "10".to_string())],
                    "[]".to_string(),
                ),
                _ => (
                    200,
                    vec![("X-Consul-Index".to_string(), "11".to_string())],
                    r#"[
                        {"Node":{"Address":"10.0.0.9"},"Service":{"Address":"127.0.0.2","Port":8082,"Weights":{"Passing":4}},"Checks":[{"Status":"passing"}]}
                    ]"#
                    .to_string(),
                ),
            }
        })
        .await;

        let backends =
            new_consul_discover_backends(&Discovery::new(vec![format!(
                "{base}/v1/health/service/api?passing=true&token=secret"
            )]))
            .unwrap();

        backends.update(|_| {}).await.unwrap();
        let first: Vec<(String, usize)> = backends
            .get_backend()
            .iter()
            .map(|b| (b.addr.to_string(), b.weight))
            .collect();
        assert_eq!(vec![("127.0.0.1:8081".to_string(), 2)], first);

        // Index 10 unchanged -> retains first set even if body placeholder differed.
        backends.update(|_| {}).await.unwrap();
        let second: Vec<(String, usize)> = backends
            .get_backend()
            .iter()
            .map(|b| (b.addr.to_string(), b.weight))
            .collect();
        assert_eq!(first, second);

        // Index advances to 11 -> updated backends picked up.
        backends.update(|_| {}).await.unwrap();
        let third: Vec<(String, usize)> = backends
            .get_backend()
            .iter()
            .map(|b| (b.addr.to_string(), b.weight))
            .collect();
        assert_eq!(vec![("127.0.0.2:8082".to_string(), 4)], third);

        let seen = requests.lock().await;
        assert_eq!(false, seen[0].contains("token=secret"));
        assert_eq!(true, seen[1].contains("index=10"));
        assert_eq!(true, seen[1].contains("wait=50ms"));

        task.abort();
    }

    #[tokio::test]
    async fn test_http_discovery_ipv6_aliases_weights_and_partial_failure() {
        use pingap_core::{Notification, NotificationData};

        struct RecordingNotifier(Arc<Mutex<Vec<NotificationData>>>);
        #[async_trait]
        impl Notification for RecordingNotifier {
            async fn notify(&self, data: NotificationData) {
                self.0.lock().await.push(data);
            }
        }

        // 1. Generic JSON formats: {"backends":[...]}, top-level array, "address"/"host"
        //    aliases, bare IPv6 + port, source weight * item weight, ?port= override.
        let (base_ok, task_ok) = spawn_sequence_http_server(|idx, _| match idx {
            0 => (
                200,
                vec![],
                r#"{"backends":[{"address":"::1","port":9003,"weight":2},{"host":"2001:db8::1","port":8080}]}"#
                    .to_string(),
            ),
            _ => (
                200,
                vec![],
                r#"["127.0.0.1 2",{"host":"127.0.0.2","port":9002,"weight":3}]"#
                    .to_string(),
            ),
        })
        .await;

        let backends =
            new_http_discover_backends(&Discovery::new(vec![format!(
                "{base_ok}/list?port=9090 3"
            )]))
            .unwrap();
        backends.update(|_| {}).await.unwrap();
        let set1: Vec<(String, usize)> = backends
            .get_backend()
            .iter()
            .map(|b| (b.addr.to_string(), b.weight))
            .collect();
        assert_eq!(
            vec![
                ("[::1]:9003".to_string(), 6),
                ("[2001:db8::1]:8080".to_string(), 3),
            ],
            set1
        );

        backends.update(|_| {}).await.unwrap();
        let set2: Vec<(String, usize)> = backends
            .get_backend()
            .iter()
            .map(|b| (b.addr.to_string(), b.weight))
            .collect();
        assert_eq!(
            vec![
                ("127.0.0.1:9090".to_string(), 6),
                ("127.0.0.2:9002".to_string(), 9),
            ],
            set2
        );
        task_ok.abort();

        // 2. with_tls(true) defaults port to 443; initial-poll failure returns Err.
        let (base_err, task_err) = spawn_sequence_http_server(|idx, _| {
            if idx == 0 {
                (500, vec![], "unavailable".to_string())
            } else {
                (200, vec![], "127.0.0.1\n".to_string())
            }
        })
        .await;

        let tls_backends = new_http_discover_backends(
            &Discovery::new(vec![format!("{base_err}/err-first")])
                .with_tls(true),
        )
        .unwrap();
        assert_eq!(true, tls_backends.update(|_| {}).await.is_err());
        tls_backends.update(|_| {}).await.unwrap();
        let tls_set: Vec<String> = tls_backends
            .get_backend()
            .iter()
            .map(|b| b.addr.to_string())
            .collect();
        assert_eq!(vec!["127.0.0.1:443".to_string()], tls_set);
        task_err.abort();

        // 3. Multi-source partial failure merges healthy source, notifies once,
        //    and resets notification gate after recovery.
        let (base_a, task_a) = spawn_sequence_http_server(|_, _| {
            (200, vec![], "127.0.0.1:7001".to_string())
        })
        .await;
        let (base_b, task_b) = spawn_sequence_http_server(|idx, _| match idx {
            0 | 1 => (500, vec![], "fail".to_string()),
            2 => (200, vec![], "127.0.0.1:7002".to_string()),
            _ => (500, vec![], "fail again".to_string()),
        })
        .await;
        let notes = Arc::new(Mutex::new(Vec::<NotificationData>::new()));
        let sender: NotificationSender =
            Box::new(RecordingNotifier(notes.clone()));
        let multi = new_http_discover_backends(
            &Discovery::new(vec![base_a, base_b])
                .with_sender(Some(Arc::new(sender))),
        )
        .unwrap();

        multi.update(|_| {}).await.unwrap();
        assert_eq!(1, multi.get_backend().len());
        assert_eq!(1, notes.lock().await.len());
        // Second consecutive failure is throttled (still 1 notification).
        multi.update(|_| {}).await.unwrap();
        assert_eq!(1, notes.lock().await.len());
        // Recovery clears failure_notified; a later failure notifies again.
        multi.update(|_| {}).await.unwrap();
        assert_eq!(2, multi.get_backend().len());
        multi.update(|_| {}).await.unwrap();
        assert_eq!(2, notes.lock().await.len());

        task_a.abort();
        task_b.abort();
    }

    #[tokio::test]
    async fn test_consul_discovery_shorthand_headers_ipv6_and_checks() {
        let seen_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_bg = seen_reqs.clone();
        let (base, task) = spawn_sequence_http_server(move |idx, req| {
            if let Ok(mut g) = seen_bg.try_lock() {
                g.push(req);
            }
            match idx {
                0 => (
                    200,
                    vec![],
                    r#"[
                        {"Node":{"Address":"::1"},"Service":{"Address":"","Port":0},"Checks":[]},
                        {"Node":{"Address":"127.0.0.2"},"Service":{"Address":"127.0.0.2","Port":8082},"Checks":[{"Status":"passing"},{"Status":"warning"}]},
                        {"Node":{"Address":""},"Service":{"Address":"","Port":8083},"Checks":[{"Status":"passing"}]}
                    ]"#
                    .to_string(),
                ),
                _ => (200, vec![], "[]".to_string()),
            }
        })
        .await;

        let backends = new_consul_discover_backends(&Discovery::new(vec![
            format!("{base}/my-svc?token=consul-tok-123&wait=5s"),
            format!("{base}?service=other-svc"),
        ]))
        .unwrap();

        backends.update(|_| {}).await.unwrap();
        let addrs: Vec<String> = backends
            .get_backend()
            .iter()
            .map(|b| b.addr.to_string())
            .collect();
        // Only the bare IPv6 Node fallback with empty Checks and Service.Port=0 -> [::1]:80 survives.
        assert_eq!(vec!["[::1]:80".to_string()], addrs);

        // Next poll uses preserved custom wait=5s alongside index if present, and wire X-Consul-Token header.
        let reqs = seen_reqs.lock().await;
        assert_eq!(
            true,
            reqs.iter()
                .any(|r| r.contains("GET /v1/health/service/my-svc?wait=5s")
                    && r.to_ascii_lowercase()
                        .contains("x-consul-token: consul-tok-123")),
            "{reqs:?}"
        );
        assert_eq!(
            true,
            reqs.iter()
                .any(|r| r.contains("GET /v1/health/service/other-svc")),
            "{reqs:?}"
        );

        task.abort();
    }

    #[tokio::test]
    async fn test_redacted_url_label_strips_userinfo_and_query_tokens() {
        use pingap_core::{Notification, NotificationData};

        struct RecordingNotifier(Arc<Mutex<Vec<NotificationData>>>);
        #[async_trait]
        impl Notification for RecordingNotifier {
            async fn notify(&self, data: NotificationData) {
                self.0.lock().await.push(data);
            }
        }

        // spellchecker:off
        let u1 = Url::parse(
            "https://admin:s3cr3t_pw@consul.internal:8500/v1/health/service/api?token=tok_secret&passing=true#section",
        )
        .unwrap();
        assert_eq!(
            "https://consul.internal/v1/health/service/api",
            redacted_url_label(&u1)
        );

        let u2 = Url::parse(
            "http://onlyuser@127.0.0.1:8080/endpoints?api_key=leak_key",
        )
        .unwrap();
        assert_eq!("http://127.0.0.1/endpoints", redacted_url_label(&u2));

        let u3 = Url::parse("https://registry.example.com").unwrap();
        assert_eq!("https://registry.example.com/", redacted_url_label(&u3));

        // Failure notification uses `redacted_url_label` and never leaks
        // userinfo or query tokens from the configured URL.
        let (base, task) = spawn_sequence_http_server(|_, _| {
            (500, vec![], "unavailable".to_string())
        })
        .await;
        let auth_base =
            base.replacen("http://", "http://svc_user:svc_s3cr3t@", 1);
        let secret_url = format!("{auth_base}/registry?token=leak_token_999");

        let notes = Arc::new(Mutex::new(Vec::<NotificationData>::new()));
        let sender: NotificationSender =
            Box::new(RecordingNotifier(notes.clone()));
        let backends = new_http_discover_backends(
            &Discovery::new(vec![secret_url])
                .with_sender(Some(Arc::new(sender))),
        )
        .unwrap();

        let err = backends.update(|_| {}).await.expect_err("cold start 500");
        let err_msg = err.to_string();
        assert_eq!(false, err_msg.contains("svc_user"), "{err_msg}");
        assert_eq!(false, err_msg.contains("svc_s3cr3t"), "{err_msg}");
        assert_eq!(false, err_msg.contains("leak_token_999"), "{err_msg}");

        let recorded = notes.lock().await;
        assert_eq!(1, recorded.len());
        let note_msg = &recorded[0].message;
        assert_eq!(
            true,
            note_msg.contains("http://127.0.0.1/registry"),
            "{note_msg}"
        );
        assert_eq!(false, note_msg.contains("svc_user"), "{note_msg}");
        assert_eq!(false, note_msg.contains("svc_s3cr3t"), "{note_msg}");
        assert_eq!(false, note_msg.contains("leak_token_999"), "{note_msg}");
        // spellchecker:on

        task.abort();
    }
}
