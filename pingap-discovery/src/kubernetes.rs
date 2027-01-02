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

use super::http::{
    notify_failure, parse_http_url, redacted_url_label,
    resolve_endpoint_backends, split_addr_and_weight,
};
use super::{Discovery, Error, LOG_TARGET, Result};
use async_trait::async_trait;
use pingap_core::NotificationSender;
use pingora::lb::discovery::ServiceDiscovery;
use pingora::lb::{Backend, Backends};
use reqwest::header::IF_NONE_MATCH;
use reqwest::{Certificate, Client, StatusCode};
use serde::Deserialize;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::Mutex;
use tracing::{debug, warn};
use url::Url;

pub const KUBERNETES_DISCOVERY: &str = "kubernetes";

const DEFAULT_SA_TOKEN_PATH: &str =
    "/var/run/secrets/kubernetes.io/serviceaccount/token";
const DEFAULT_SA_CA_PATH: &str =
    "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
const DEFAULT_SA_NAMESPACE_PATH: &str =
    "/var/run/secrets/kubernetes.io/serviceaccount/namespace";
const DEFAULT_POLL_TIMEOUT: Duration = Duration::from_secs(10);

/// Checks if the discovery type is Kubernetes `EndpointSlice`.
pub fn is_kubernetes_discovery(value: &str) -> bool {
    value == KUBERNETES_DISCOVERY
}

/// Validates a Kubernetes discovery `addrs` entry (`http(s)://...` or
/// `[namespace/]service[:port_or_name]` with optional trailing weight).
pub fn validate_kubernetes_discovery_addr(addr: &str) -> Result<()> {
    parse_k8s_source(addr, false, DEFAULT_SA_NAMESPACE_PATH)?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PortFilter {
    Any,
    Number(u16),
    Name(String),
}

#[derive(Clone, Debug)]
enum K8sTarget {
    ExplicitUrl(Url),
    Service { namespace: String, service: String },
}

#[derive(Clone)]
struct K8sSource {
    target: K8sTarget,
    port_filter: PortFilter,
    default_port: u16,
    weight: usize,
}

#[derive(Default)]
struct K8sSourceCache {
    etag: Option<String>,
    last_backends: Option<BTreeSet<Backend>>,
}

struct KubernetesDiscoveryService {
    sources: Vec<K8sSource>,
    ipv4_only: bool,
    client: Client,
    token_path: PathBuf,
    attach_bearer_over_http: bool,
    caches: Vec<Mutex<K8sSourceCache>>,
    sender: Option<Arc<NotificationSender>>,
    failure_notified: AtomicBool,
}

#[derive(Deserialize)]
struct K8sEndpointSlice {
    #[serde(default)]
    endpoints: Vec<K8sEndpoint>,
    #[serde(default)]
    ports: Vec<K8sEndpointPort>,
}

#[derive(Deserialize)]
struct K8sEndpoint {
    #[serde(default)]
    addresses: Vec<String>,
    #[serde(default)]
    conditions: Option<K8sEndpointConditions>,
}

#[derive(Default, Deserialize)]
struct K8sEndpointConditions {
    ready: Option<bool>,
    terminating: Option<bool>,
}

#[derive(Deserialize)]
struct K8sEndpointPort {
    name: Option<String>,
    port: Option<u16>,
}

fn parse_port_spec(spec: &str, raw: &str) -> Result<PortFilter> {
    if spec.is_empty() {
        return Err(Error::Invalid {
            message: format!("kubernetes spec {raw:?} has empty port"),
        });
    }
    if spec.chars().all(|c| c.is_ascii_digit()) {
        let port =
            spec.parse::<u16>().ok().filter(|v| *v > 0).ok_or_else(|| {
                Error::Invalid {
                    message: format!("kubernetes spec {raw:?} port is invalid"),
                }
            })?;
        return Ok(PortFilter::Number(port));
    }
    Ok(PortFilter::Name(spec.to_string()))
}

fn apply_port_query_params(
    query: Option<&str>,
    port_filter: &mut PortFilter,
    namespace_override: &mut Option<String>,
    raw: &str,
) -> Result<Vec<(String, String)>> {
    let Some(q) = query else {
        return Ok(Vec::new());
    };
    let mut kept = Vec::new();
    for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
        match k.as_ref() {
            "port" if !v.is_empty() => {
                let num = v.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(
                    || Error::Invalid {
                        message: format!(
                            "kubernetes spec {raw:?} has invalid port={v:?}"
                        ),
                    },
                )?;
                *port_filter = PortFilter::Number(num);
            },
            "port_name" if !v.is_empty() => {
                *port_filter = PortFilter::Name(v.into_owned());
            },
            "namespace" if !v.is_empty() => {
                *namespace_override = Some(v.into_owned());
            },
            _ => kept.push((k.into_owned(), v.into_owned())),
        }
    }
    Ok(kept)
}

fn read_default_namespace(ns_path: &str) -> String {
    std::fs::read_to_string(ns_path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".to_string())
}

fn parse_k8s_source(raw: &str, tls: bool, ns_path: &str) -> Result<K8sSource> {
    let (spec, weight) = split_addr_and_weight(raw)?;
    let default_port = if tls { 443 } else { 80 };
    if spec.starts_with("http://") || spec.starts_with("https://") {
        let mut url = parse_http_url(spec)?;
        let mut port_filter = PortFilter::Any;
        let mut ns_override = None;
        let kept = apply_port_query_params(
            url.query(),
            &mut port_filter,
            &mut ns_override,
            raw,
        )?;
        if url.query().is_some() {
            if kept.is_empty() {
                url.set_query(None);
            } else {
                let mut pairs = url.query_pairs_mut();
                pairs.clear();
                for (k, v) in kept {
                    pairs.append_pair(&k, &v);
                }
            }
        }
        return Ok(K8sSource {
            target: K8sTarget::ExplicitUrl(url),
            port_filter,
            default_port,
            weight,
        });
    }

    let (base, query) = spec
        .split_once('?')
        .map_or((spec, None), |(b, q)| (b, Some(q)));
    let mut port_filter = PortFilter::Any;
    let mut ns_override = None;
    let _ = apply_port_query_params(
        query,
        &mut port_filter,
        &mut ns_override,
        raw,
    )?;

    let (ns_part, svc_port) = match base.split_once('/') {
        Some((ns, rest)) => {
            if ns.is_empty() || rest.contains('/') || rest.is_empty() {
                return Err(Error::Invalid {
                    message: format!("invalid kubernetes target {raw:?}"),
                });
            }
            (Some(ns.to_string()), rest)
        },
        None => (None, base),
    };
    let service = match svc_port.split_once(':') {
        Some((svc, port_str)) => {
            if svc.is_empty() || port_str.contains(':') {
                return Err(Error::Invalid {
                    message: format!("invalid kubernetes target {raw:?}"),
                });
            }
            if port_filter == PortFilter::Any {
                port_filter = parse_port_spec(port_str, raw)?;
            }
            svc.to_string()
        },
        None => {
            if svc_port.is_empty() {
                return Err(Error::Invalid {
                    message: format!("invalid kubernetes target {raw:?}"),
                });
            }
            svc_port.to_string()
        },
    };
    let namespace = ns_part
        .or(ns_override)
        .unwrap_or_else(|| read_default_namespace(ns_path));
    Ok(K8sSource {
        target: K8sTarget::Service { namespace, service },
        port_filter,
        default_port,
        weight,
    })
}

fn format_in_cluster_service_url(
    namespace: &str,
    service: &str,
    host: Option<&str>,
    port: Option<&str>,
) -> std::result::Result<Url, String> {
    let host = host
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "KUBERNETES_SERVICE_HOST is not set".to_string())?;
    let port = port
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("443");
    let host_fmt = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let mut url = Url::parse(&format!(
        "https://{host_fmt}:{port}/apis/discovery.k8s.io/v1/namespaces/{namespace}/endpointslices"
    ))
    .map_err(|e| format!("build kubernetes url failed: {e}"))?;
    url.query_pairs_mut().append_pair(
        "labelSelector",
        &format!("kubernetes.io/service-name={service}"),
    );
    Ok(url)
}

fn resolve_target_url(target: &K8sTarget) -> std::result::Result<Url, String> {
    match target {
        K8sTarget::ExplicitUrl(url) => Ok(url.clone()),
        K8sTarget::Service { namespace, service } => {
            let host = std::env::var("KUBERNETES_SERVICE_HOST").ok();
            let port = std::env::var("KUBERNETES_SERVICE_PORT").ok();
            format_in_cluster_service_url(
                namespace,
                service,
                host.as_deref(),
                port.as_deref(),
            )
        },
    }
}

fn matching_slice_ports(
    slice: &K8sEndpointSlice,
    source: &K8sSource,
) -> Vec<u16> {
    let valid_ports: Vec<&K8sEndpointPort> = slice
        .ports
        .iter()
        .filter(|p| p.port.is_some_and(|v| v > 0))
        .collect();
    match &source.port_filter {
        PortFilter::Any => {
            if valid_ports.is_empty() {
                vec![source.default_port]
            } else {
                valid_ports.into_iter().filter_map(|p| p.port).collect()
            }
        },
        PortFilter::Number(target) => {
            if valid_ports.is_empty() {
                vec![*target]
            } else {
                valid_ports
                    .into_iter()
                    .filter(|p| p.port == Some(*target))
                    .filter_map(|p| p.port)
                    .collect()
            }
        },
        PortFilter::Name(name) => valid_ports
            .into_iter()
            .filter(|p| p.name.as_deref() == Some(name.as_str()))
            .filter_map(|p| p.port)
            .collect(),
    }
}

fn is_endpoint_ready(conditions: Option<&K8sEndpointConditions>) -> bool {
    let Some(cond) = conditions else {
        return true;
    };
    if cond.ready == Some(false) {
        return false;
    }
    !(cond.ready.is_none() && cond.terminating == Some(true))
}

async fn parse_endpointslices_body(
    body: &str,
    source: &K8sSource,
    ipv4_only: bool,
) -> std::result::Result<BTreeSet<Backend>, String> {
    let raw: serde_json::Value = serde_json::from_str(body.trim())
        .map_err(|e| format!("invalid kubernetes EndpointSlice json: {e}"))?;
    let serde_json::Value::Object(mut obj) = raw else {
        return Err(
            "invalid kubernetes EndpointSlice json: expected JSON object"
                .to_string(),
        );
    };
    let slices: Vec<K8sEndpointSlice> = if let Some(items_val) =
        obj.remove("items")
    {
        serde_json::from_value(items_val).map_err(|e| {
            format!("invalid kubernetes EndpointSliceList items: {e}")
        })?
    } else if obj.get("kind").and_then(serde_json::Value::as_str)
        == Some("EndpointSlice")
        || obj.contains_key("endpoints")
        || obj.contains_key("ports")
    {
        let slice: K8sEndpointSlice = serde_json::from_value(
            serde_json::Value::Object(obj),
        )
        .map_err(|e| format!("invalid kubernetes EndpointSlice: {e}"))?;
        vec![slice]
    } else {
        return Err(
                "unexpected kubernetes discovery json: missing EndpointSliceList items or EndpointSlice fields"
                    .to_string(),
            );
    };

    let mut out = BTreeSet::new();
    for slice in slices {
        let ports = matching_slice_ports(&slice, source);
        if ports.is_empty() {
            continue;
        }
        for ep in slice.endpoints {
            if !is_endpoint_ready(ep.conditions.as_ref()) {
                continue;
            }
            for addr in ep.addresses {
                let raw_addr = addr.trim();
                if raw_addr.is_empty() {
                    continue;
                }
                for port in &ports {
                    let formatted = if raw_addr.parse::<IpAddr>().is_ok()
                        && raw_addr.contains(':')
                    {
                        format!("[{raw_addr}]:{port}")
                    } else {
                        format!("{raw_addr}:{port}")
                    };
                    for b in resolve_endpoint_backends(
                        &formatted,
                        *port,
                        source.weight,
                        ipv4_only,
                    )
                    .await?
                    {
                        out.insert(b);
                    }
                }
            }
        }
    }
    Ok(out)
}

enum K8sPollOutcome {
    Updated(BTreeSet<Backend>),
    CachedFallback(BTreeSet<Backend>),
    Failed(String),
}

impl KubernetesDiscoveryService {
    async fn poll_one(&self, idx: usize) -> K8sPollOutcome {
        let source = &self.sources[idx];
        let url = match resolve_target_url(&source.target) {
            Ok(url) => url,
            Err(msg) => return self.fallback_or_fail(idx, msg).await,
        };
        let label = redacted_url_label(&url);
        let cached_etag = self.caches[idx].lock().await.etag.clone();

        let mut req = self.client.get(url.clone());
        if let Some(etag) = cached_etag.as_deref() {
            req = req.header(IF_NONE_MATCH, etag);
        }
        if (url.scheme() == "https" || self.attach_bearer_over_http)
            && let Ok(token) = std::fs::read_to_string(&self.token_path)
            && !token.trim().is_empty()
        {
            req = req.bearer_auth(token.trim());
        }

        let resp = match req.send().await {
            Ok(resp) => resp,
            Err(err) => {
                return self
                    .fallback_or_fail(
                        idx,
                        format!("{label}: {}", err.without_url()),
                    )
                    .await;
            },
        };
        let status = resp.status();
        let next_etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string);

        if status == StatusCode::NOT_MODIFIED {
            let mut guard = self.caches[idx].lock().await;
            if let Some(ref etag) = next_etag {
                guard.etag = Some(etag.clone());
            }
            if let Some(prev) = guard.last_backends.clone() {
                debug!(
                    target: LOG_TARGET,
                    url = %label,
                    "kubernetes discovery snapshot unchanged"
                );
                return K8sPollOutcome::Updated(prev);
            }
        }
        if !status.is_success() {
            return self
                .fallback_or_fail(idx, format!("{label}: HTTP {status}"))
                .await;
        }
        let body = match resp.text().await {
            Ok(text) => text,
            Err(err) => {
                return self
                    .fallback_or_fail(
                        idx,
                        format!(
                            "{label}: read body failed: {}",
                            err.without_url()
                        ),
                    )
                    .await;
            },
        };
        match parse_endpointslices_body(&body, source, self.ipv4_only).await {
            Ok(backends) => {
                let mut guard = self.caches[idx].lock().await;
                guard.etag = next_etag;
                guard.last_backends = Some(backends.clone());
                K8sPollOutcome::Updated(backends)
            },
            Err(msg) => {
                self.fallback_or_fail(idx, format!("{label}: {msg}")).await
            },
        }
    }

    async fn fallback_or_fail(
        &self,
        idx: usize,
        err_msg: String,
    ) -> K8sPollOutcome {
        let cached = self.caches[idx].lock().await.last_backends.clone();
        warn!(
            target: LOG_TARGET,
            has_cached = cached.is_some(),
            error = %err_msg,
            "kubernetes discovery poll failed"
        );
        if let Some(prev) = cached {
            K8sPollOutcome::CachedFallback(prev)
        } else {
            K8sPollOutcome::Failed(err_msg)
        }
    }
}

#[async_trait]
impl ServiceDiscovery for KubernetesDiscoveryService {
    async fn discover(
        &self,
    ) -> pingora::Result<(BTreeSet<Backend>, HashMap<u64, bool>)> {
        let mut merged = BTreeSet::new();
        let mut errors = Vec::new();
        let mut any_cached_fallback = false;
        let mut any_fresh_success = false;

        for idx in 0..self.sources.len() {
            match self.poll_one(idx).await {
                K8sPollOutcome::Updated(set) => {
                    any_fresh_success = true;
                    merged.extend(set);
                },
                K8sPollOutcome::CachedFallback(set) => {
                    any_cached_fallback = true;
                    merged.extend(set);
                },
                K8sPollOutcome::Failed(msg) => errors.push(msg),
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
                KUBERNETES_DISCOVERY,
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

fn build_k8s_client(ca_path: &Path) -> Result<Client> {
    let mut builder =
        Client::builder().timeout(DEFAULT_POLL_TIMEOUT).no_proxy();
    if let Ok(ca_pem) = std::fs::read(ca_path)
        && !ca_pem.is_empty()
    {
        match Certificate::from_pem_bundle(&ca_pem) {
            Ok(certs) => {
                for cert in certs {
                    builder = builder.add_root_certificate(cert);
                }
            },
            Err(err) => {
                warn!(
                    target: LOG_TARGET,
                    path = %ca_path.display(),
                    error = %err,
                    "parse kubernetes ca bundle failed"
                );
            },
        }
    }
    builder.build().map_err(|e| Error::Invalid {
        message: format!("build kubernetes discovery client failed: {e}"),
    })
}

fn new_k8s_backends_with_paths(
    discovery: &Discovery,
    token_path: PathBuf,
    ca_path: &Path,
    ns_path: &str,
    attach_bearer_over_http: bool,
) -> Result<Backends> {
    if discovery.addr.is_empty() {
        return Err(Error::Invalid {
            message:
                "kubernetes discovery requires at least one service or url"
                    .to_string(),
        });
    }
    let sources = discovery
        .addr
        .iter()
        .map(|raw| parse_k8s_source(raw, discovery.tls, ns_path))
        .collect::<Result<Vec<_>>>()?;
    let caches = sources
        .iter()
        .map(|_| Mutex::new(K8sSourceCache::default()))
        .collect();
    let svc = KubernetesDiscoveryService {
        sources,
        ipv4_only: discovery.ipv4_only,
        client: build_k8s_client(ca_path)?,
        token_path,
        attach_bearer_over_http,
        caches,
        sender: discovery.sender.clone(),
        failure_notified: AtomicBool::new(false),
    };
    Ok(Backends::new(Box::new(svc)))
}

/// Creates a Kubernetes `EndpointSlice` discovery backend.
pub fn new_kubernetes_discover_backends(
    discovery: &Discovery,
) -> Result<Backends> {
    new_k8s_backends_with_paths(
        discovery,
        PathBuf::from(DEFAULT_SA_TOKEN_PATH),
        Path::new(DEFAULT_SA_CA_PATH),
        DEFAULT_SA_NAMESPACE_PATH,
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_k8s_source_parsing_shorthand_and_url() {
        let s1 = parse_k8s_source(
            "prod/api:8080 3",
            false,
            DEFAULT_SA_NAMESPACE_PATH,
        )
        .unwrap();
        assert_eq!(PortFilter::Number(8080), s1.port_filter);
        assert_eq!(3, s1.weight);
        assert!(matches!(
            s1.target,
            K8sTarget::Service { ref namespace, ref service }
                if namespace == "prod" && service == "api"
        ));

        let s2 = parse_k8s_source("api:http", false, DEFAULT_SA_NAMESPACE_PATH)
            .unwrap();
        assert_eq!(PortFilter::Name("http".to_string()), s2.port_filter);
        assert!(matches!(
            s2.target,
            K8sTarget::Service { ref namespace, ref service }
                if namespace == "default" && service == "api"
        ));

        let s3 = parse_k8s_source(
            "https://k8s.internal:6443/apis/discovery.k8s.io/v1/namespaces/app/endpointslices?labelSelector=a%3Db&port_name=grpc",
            false,
            DEFAULT_SA_NAMESPACE_PATH,
        )
        .unwrap();
        assert_eq!(PortFilter::Name("grpc".to_string()), s3.port_filter);
        assert!(matches!(
            s3.target,
            K8sTarget::ExplicitUrl(ref u)
                if !u.as_str().contains("port_name=")
                    && u.as_str().contains("labelSelector=")
        ));

        assert!(validate_kubernetes_discovery_addr("prod/api:0").is_err());
        assert!(validate_kubernetes_discovery_addr("a/b/c").is_err());
    }

    #[tokio::test]
    async fn test_k8s_endpointslices_ipv4_ipv6_ports_and_bearer_header() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seq = Arc::new(AtomicUsize::new(0));
        let seen_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_bg = seen_reqs.clone();

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let idx = seq.fetch_add(1, Ordering::Relaxed);
                let seen_bg = seen_bg.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(1024);
                    let mut tmp = [0u8; 1024];
                    loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let req = String::from_utf8_lossy(&buf).into_owned();
                    if let Ok(mut g) = seen_bg.try_lock() {
                        g.push(req);
                    }
                    let (status, body) = if idx == 0 {
                        (
                            "200 OK",
                            r#"{
                                "kind": "EndpointSliceList",
                                "items": [
                                    {
                                        "ports": [
                                            {"name": "http", "port": 8080},
                                            {"name": "metrics", "port": 9090}
                                        ],
                                        "endpoints": [
                                            {"addresses": ["127.0.0.1"], "conditions": {"ready": true}},
                                            {"addresses": ["::1"], "conditions": {"ready": true}},
                                            {"addresses": ["127.0.0.2"], "conditions": {"ready": false}},
                                            {"addresses": ["127.0.0.3"], "conditions": {"ready": false, "terminating": true}},
                                            {"addresses": ["127.0.0.4"]}
                                        ]
                                    }
                                ]
                            }"#,
                        )
                    } else {
                        ("503 Service Unavailable", "unavailable")
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nETag: \"rv-1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let tok_file = dir.path().join("token");
        std::fs::write(&tok_file, "k8s-sa-token-xyz\n").unwrap();

        let backends = new_k8s_backends_with_paths(
            &Discovery::new(vec![
                format!("http://{addr}/apis/discovery.k8s.io/v1/namespaces/default/endpointslices?port_name=http"),
            ]),
            tok_file,
            Path::new("/nonexistent"),
            DEFAULT_SA_NAMESPACE_PATH,
            true,
        )
        .unwrap();

        backends.update(|_| {}).await.unwrap();
        let addrs: Vec<String> = backends
            .get_backend()
            .iter()
            .map(|b| b.addr.to_string())
            .collect();
        assert_eq!(
            vec![
                "127.0.0.1:8080".to_string(),
                "127.0.0.4:8080".to_string(),
                "[::1]:8080".to_string(),
            ],
            addrs
        );

        // Transient 503 preserves last-known-good backends and sends If-None-Match + Bearer token.
        backends.update(|_| {}).await.unwrap();
        let retained: Vec<String> = backends
            .get_backend()
            .iter()
            .map(|b| b.addr.to_string())
            .collect();
        assert_eq!(addrs, retained);
        let reqs = seen_reqs.lock().await;
        let hdrs = reqs[1].to_ascii_lowercase();
        assert_eq!(true, hdrs.contains("if-none-match: \"rv-1\""));
        assert_eq!(
            true,
            hdrs.contains("authorization: bearer k8s-sa-token-xyz")
        );

        task.abort();
    }

    #[tokio::test]
    async fn test_k8s_single_slice_unexpected_json_ports_ca_bundle_and_token_rotation()
     {
        // 1. Pure helpers: in-cluster service URL formatting (missing/IPv4/IPv6),
        //    readiness conditions, namespace file reading, and multi-cert PEM bundle.
        assert_eq!(
            true,
            format_in_cluster_service_url("prod", "api", None, None).is_err()
        );
        let url_v4 = format_in_cluster_service_url(
            "prod",
            "api",
            Some("10.96.0.1"),
            Some("6443"),
        )
        .unwrap();
        assert_eq!(
            "https://10.96.0.1:6443/apis/discovery.k8s.io/v1/namespaces/prod/endpointslices?labelSelector=kubernetes.io%2Fservice-name%3Dapi",
            url_v4.as_str()
        );
        let url_v6 = format_in_cluster_service_url(
            "default",
            "svc",
            Some("fd00::1"),
            None,
        )
        .unwrap();
        assert_eq!(
            "https://[fd00::1]/apis/discovery.k8s.io/v1/namespaces/default/endpointslices?labelSelector=kubernetes.io%2Fservice-name%3Dsvc",
            url_v6.as_str()
        );
        assert_eq!(Some(443), url_v6.port_or_known_default());

        assert_eq!(
            false,
            is_endpoint_ready(Some(&K8sEndpointConditions {
                ready: None,
                terminating: Some(true),
            }))
        );
        assert_eq!(
            true,
            is_endpoint_ready(Some(&K8sEndpointConditions {
                ready: Some(true),
                terminating: Some(true),
            }))
        );

        let dir = tempfile::tempdir().unwrap();
        let ns_file = dir.path().join("namespace");
        std::fs::write(&ns_file, "  team-ai \n").unwrap();
        let svc_source =
            parse_k8s_source("chat:8000", false, ns_file.to_str().unwrap())
                .unwrap();
        assert!(matches!(
            svc_source.target,
            K8sTarget::Service { ref namespace, ref service }
                if namespace == "team-ai" && service == "chat"
        ));

        // Multi-cert PEM bundle & malformed PEM both build cleanly.
        // spellchecker:off
        let cert_pem = "-----BEGIN CERTIFICATE-----\nMIIEljCCAv6gAwIBAgIQeYUdeFj3gpzhQes3aGaMZTANBgkqhkiG9w0BAQsFADCB\npTEeMBwGA1UEChMVbWtjZXJ0IGRldmVsb3BtZW50IENBMT0wOwYDVQQLDDR4aWVz\naHV6aG91QHhpZXNodXpob3VzLU1hY0Jvb2stQWlyLmxvY2FsICjosKLmoJHmtLIp\nMUQwQgYDVQQDDDtta2NlcnQgeGllc2h1emhvdUB4aWVzaHV6aG91cy1NYWNCb29r\nLUFpci5sb2NhbCAo6LCi5qCR5rSyKTAeFw0yMzA5MjQxMzA1MjdaFw0yNTEyMjQx\nMzA1MjdaMGgxJzAlBgNVBAoTHm1rY2VydCBkZXZlbG9wbWVudCBjZXJ0aWZpY2F0\nZTE9MDsGA1UECww0eGllc2h1emhvdUB4aWVzaHV6aG91cy1NYWNCb29rLUFpci5s\nb2NhbCAo6LCi5qCR5rSyKTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\nALuJ8lYEj9uf4iE9hguASq7re87Np+zJc2x/eqr1cR/SgXRStBsjxqI7i3xwMRqX\nAuhAnM6ktlGuqidl7D9y6AN/UchqgX8AetslRJTpCcEDfL/q24zy0MqOS0FlYEgh\ns4PIjWsSNoglBDeaIdUpN9cM/64IkAAtHndNt2p2vPfjrPeixLjese096SKEnZM/\nxBdWF491hx06IyzjtWKqLm9OUmYZB9d/gDGnDsKpqClw8m95opKD4TBHAoE//WvI\nm1mZnjNTNR27vVbmnc57d2Lx2Ib2eqJG5zMsP2hPBoqS8CKEwMRFLHAcclNkI67U\nkcSEGaWgr15QGHJPN/FtjDsCAwEAAaN+MHwwDgYDVR0PAQH/BAQDAgWgMBMGA1Ud\nJQQMMAoGCCsGAQUFBwMBMB8GA1UdIwQYMBaAFJo0y9bYUM/OuenDjsJ1RyHJfL3n\nMDQGA1UdEQQtMCuCBm1lLmRldoIJbG9jYWxob3N0hwR/AAABhxAAAAAAAAAAAAAA\nAAAAAAABMA0GCSqGSIb3DQEBCwUAA4IBgQAlQbow3+4UyQx+E+J0RwmHBltU6i+K\nsoFfza6FWRfAbTyv+4KEWl2mx51IfHhJHYZvsZqPqGWxm5UvBecskegDExFMNFVm\nO5QixydQzHHY2krmBwmDZ6Ao88oW/qw4xmMUhzKAZbsqeQyE/uiUdyI4pfDcduLB\nrol31g9OFsgwZrZr0d1ZiezeYEhemnSlh9xRZW3veKx9axgFttzCMmWdpGTCvnav\nZVc3rB+KBMjdCwsS37zmrNm9syCjW1O5a1qphwuMpqSnDHBgKWNpbsgqyZM0oyOc\n9Bkja+BV5wFO+4zH5WtestcrNMeoQ83a5lI0m42u/bUEJ/T/5BQBSFidNuvS7Ylw\nIZpXa00xvlnm1BOHOfRI4Ehlfa5jmfcdnrGkQLGjiyygQtKcc7rOXGK+mSeyxwhs\nsIARwslSQd4q0dbYTPKvvUHxTYiCv78vQBAsE15T2GGS80pAFDBW9vOf3upANvOf\nEHjKf0Dweb4ppL4ddgeAKU5V0qn76K2fFaE=\n-----END CERTIFICATE-----\n";
        // spellchecker:on
        let ca_bundle = dir.path().join("ca-bundle.crt");
        std::fs::write(&ca_bundle, format!("{cert_pem}\n{cert_pem}")).unwrap();
        assert_eq!(true, build_k8s_client(&ca_bundle).is_ok());

        let bad_ca = dir.path().join("bad-ca.crt");
        std::fs::write(&bad_ca, "not-a-pem").unwrap();
        assert_eq!(true, build_k8s_client(&bad_ca).is_ok());

        // 2. PortFilter::{Any, Number} and single EndpointSlice + unexpected JSON rejection
        //    + attach_bearer_over_http=false + on-disk token rotation.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seq = Arc::new(AtomicUsize::new(0));
        let seen_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_bg = seen_reqs.clone();

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let idx = seq.fetch_add(1, Ordering::Relaxed);
                let seen_bg = seen_bg.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(1024);
                    let mut tmp = [0u8; 1024];
                    loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    if let Ok(mut g) = seen_bg.try_lock() {
                        g.push(String::from_utf8_lossy(&buf).into_owned());
                    }
                    let body = match idx {
                        // Single EndpointSlice with two ports (PortFilter::Any collects both).
                        0 => {
                            r#"{"kind":"EndpointSlice","ports":[{"port":8081},{"port":8082}],"endpoints":[{"addresses":["127.0.0.1","::1"],"conditions":{"ready":true}}]}"#
                        },
                        // Unexpected HTTP 200 JSON (Status Failure): must NOT wipe last_backends!
                        1 => {
                            r#"{"kind":"Status","status":"Failure","message":"forbidden"}"#
                        },
                        // Single EndpointSlice with empty ports -> falls back to default_port (80) or filter port.
                        _ => {
                            r#"{"kind":"EndpointSlice","ports":[],"endpoints":[{"addresses":["127.0.0.2"],"conditions":{"ready":true}}]}"#
                        },
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let tok_file = dir.path().join("sa.token");
        std::fs::write(&tok_file, "tok-v1").unwrap();

        // attach_bearer_over_http = false omits Bearer header over cleartext HTTP.
        let backends_no_http_tok = new_k8s_backends_with_paths(
            &Discovery::new(vec![format!(
                "http://{addr}/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/es1"
            )])
            .with_ipv4_only(true),
            tok_file.clone(),
            Path::new("/nonexistent"),
            DEFAULT_SA_NAMESPACE_PATH,
            false,
        )
        .unwrap();

        // Poll 1: Single EndpointSlice (Any ports, ipv4_only filters out ::1).
        backends_no_http_tok.update(|_| {}).await.unwrap();
        let set1: Vec<String> = backends_no_http_tok
            .get_backend()
            .iter()
            .map(|b| b.addr.to_string())
            .collect();
        assert_eq!(
            vec!["127.0.0.1:8081".to_string(), "127.0.0.1:8082".to_string()],
            set1
        );

        // Poll 2: Unexpected HTTP 200 Status JSON retains previous backends via fallback.
        backends_no_http_tok.update(|_| {}).await.unwrap();
        let retained: Vec<String> = backends_no_http_tok
            .get_backend()
            .iter()
            .map(|b| b.addr.to_string())
            .collect();
        assert_eq!(set1, retained);

        // Poll 3: Empty ports in slice falls back to default_port (80).
        backends_no_http_tok.update(|_| {}).await.unwrap();
        let set3: Vec<String> = backends_no_http_tok
            .get_backend()
            .iter()
            .map(|b| b.addr.to_string())
            .collect();
        assert_eq!(vec!["127.0.0.2:80".to_string()], set3);

        // Verify no Bearer token leaked over cleartext HTTP when attach_bearer_over_http=false.
        {
            let reqs = seen_reqs.lock().await;
            assert_eq!(
                false,
                reqs.iter()
                    .any(|r| r.to_ascii_lowercase().contains("authorization:")),
                "{reqs:?}"
            );
        }

        // Token rotation on disk sends updated Bearer token on subsequent poll.
        let tok_backends = new_k8s_backends_with_paths(
            &Discovery::new(vec![format!(
                "http://{addr}/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/es1?port=9443"
            )]),
            tok_file.clone(),
            Path::new("/nonexistent"),
            DEFAULT_SA_NAMESPACE_PATH,
            true,
        )
        .unwrap();
        tok_backends.update(|_| {}).await.unwrap();
        let numbered: Vec<String> = tok_backends
            .get_backend()
            .iter()
            .map(|b| b.addr.to_string())
            .collect();
        assert_eq!(vec!["127.0.0.2:9443".to_string()], numbered);

        std::fs::write(&tok_file, "tok-v2").unwrap();
        tok_backends.update(|_| {}).await.unwrap();
        let reqs = seen_reqs.lock().await;
        assert_eq!(true, reqs.iter().any(|r| r.contains("Bearer tok-v1")));
        assert_eq!(true, reqs.iter().any(|r| r.contains("Bearer tok-v2")));

        task.abort();
    }

    #[tokio::test]
    async fn test_k8s_readiness_namespace_fallback_and_cache_retention() {
        use pingap_core::{Notification, NotificationData, NotificationSender};

        struct RecordingNotifier(Arc<Mutex<Vec<NotificationData>>>);
        #[async_trait]
        impl Notification for RecordingNotifier {
            async fn notify(&self, data: NotificationData) {
                self.0.lock().await.push(data);
            }
        }

        // 1. `is_endpoint_ready` combinations (`ready: Some(false)`,
        //    `terminating: Some(true)` without `ready: Some(true)`, and
        //    `ready: None` defaulting to ready).
        assert_eq!(true, is_endpoint_ready(None));
        assert_eq!(
            true,
            is_endpoint_ready(Some(&K8sEndpointConditions {
                ready: None,
                terminating: None,
            }))
        );
        assert_eq!(
            true,
            is_endpoint_ready(Some(&K8sEndpointConditions {
                ready: None,
                terminating: Some(false),
            }))
        );
        assert_eq!(
            false,
            is_endpoint_ready(Some(&K8sEndpointConditions {
                ready: None,
                terminating: Some(true),
            }))
        );
        for terminating in [None, Some(false), Some(true)] {
            assert_eq!(
                false,
                is_endpoint_ready(Some(&K8sEndpointConditions {
                    ready: Some(false),
                    terminating,
                }))
            );
            assert_eq!(
                true,
                is_endpoint_ready(Some(&K8sEndpointConditions {
                    ready: Some(true),
                    terminating,
                }))
            );
        }

        // JSON payload with Kubernetes `serving: true` + `terminating: true`
        // (and no `ready`) is excluded, while missing conditions defaults ready.
        let source =
            parse_k8s_source("api:8080", false, DEFAULT_SA_NAMESPACE_PATH)
                .unwrap();
        let slice_json = r#"{
            "kind": "EndpointSlice",
            "ports": [{"port": 8080}],
            "endpoints": [
                {"addresses": ["127.0.0.10"]},
                {"addresses": ["127.0.0.11"], "conditions": {"serving": true, "terminating": true}},
                {"addresses": ["127.0.0.12"], "conditions": {"ready": false, "serving": true}},
                {"addresses": ["127.0.0.13"], "conditions": {"serving": true}}
            ]
        }"#;
        let parsed = parse_endpointslices_body(slice_json, &source, false)
            .await
            .unwrap();
        let addrs: Vec<String> =
            parsed.iter().map(|b| b.addr.to_string()).collect();
        assert_eq!(
            vec!["127.0.0.10:8080".to_string(), "127.0.0.13:8080".to_string()],
            addrs
        );

        // 2. `read_default_namespace` missing / empty / populated fallback.
        let dir = tempfile::tempdir().unwrap();
        let missing_ns = dir.path().join("missing-namespace");
        assert_eq!(
            "default",
            read_default_namespace(missing_ns.to_str().unwrap())
        );
        let empty_ns = dir.path().join("empty-namespace");
        std::fs::write(&empty_ns, "   \n\t ").unwrap();
        assert_eq!(
            "default",
            read_default_namespace(empty_ns.to_str().unwrap())
        );
        let valid_ns = dir.path().join("valid-namespace");
        std::fs::write(&valid_ns, "  edge-prod\n").unwrap();
        assert_eq!(
            "edge-prod",
            read_default_namespace(valid_ns.to_str().unwrap())
        );

        // 3. `fallback_or_fail` & `discover`: fails cold start when uncached,
        //    retains cached backends on transient 5xx.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seq = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let idx = seq.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let (status, body) = if idx == 1 {
                        (
                            "200 OK",
                            r#"{"kind":"EndpointSlice","ports":[{"port":8080}],"endpoints":[{"addresses":["127.0.0.21"],"conditions":{"ready":true}}]}"#,
                        )
                    } else {
                        ("503 Service Unavailable", "backend error")
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let notes = Arc::new(Mutex::new(Vec::<NotificationData>::new()));
        let sender: NotificationSender =
            Box::new(RecordingNotifier(notes.clone()));
        let source_url = format!(
            "http://sa_user:sa_pass@{addr}/apis/discovery.k8s.io/v1/namespaces/default/endpointslices?token=secret_tok"
        );
        let svc = KubernetesDiscoveryService {
            sources: vec![
                parse_k8s_source(&source_url, false, DEFAULT_SA_NAMESPACE_PATH)
                    .unwrap(),
            ],
            ipv4_only: false,
            client: build_k8s_client(Path::new("/nonexistent")).unwrap(),
            token_path: dir.path().join("no-token"),
            attach_bearer_over_http: false,
            caches: vec![Mutex::new(K8sSourceCache::default())],
            sender: Some(Arc::new(sender)),
            failure_notified: AtomicBool::new(false),
        };

        // Cold start 503 when uncached -> fails and emits redacted notification.
        assert_eq!(true, svc.discover().await.is_err());
        let first_notes = notes.lock().await;
        assert_eq!(1, first_notes.len());
        assert_eq!(false, first_notes[0].message.contains("sa_pass"));
        assert_eq!(false, first_notes[0].message.contains("secret_tok"));
        drop(first_notes);

        // Successful poll seeds cache (and clears failure_notified).
        let (fresh, _) = svc.discover().await.unwrap();
        let fresh_addrs: Vec<String> =
            fresh.iter().map(|b| b.addr.to_string()).collect();
        assert_eq!(vec!["127.0.0.21:8080".to_string()], fresh_addrs);

        // Subsequent 503 retains cached backends via `fallback_or_fail`.
        let (retained, _) = svc.discover().await.unwrap();
        let retained_addrs: Vec<String> =
            retained.iter().map(|b| b.addr.to_string()).collect();
        assert_eq!(fresh_addrs, retained_addrs);

        assert!(matches!(
            svc.fallback_or_fail(0, "simulated 503".to_string()).await,
            K8sPollOutcome::CachedFallback(set) if set == fresh
        ));

        task.abort();
    }
}
