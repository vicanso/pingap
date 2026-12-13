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

use super::{Error, LOG_TARGET, Result};
use bollard::query_parameters::{EventsOptionsBuilder, ListContainersOptions};
use futures::StreamExt;
use pingap_core::{NotificationData, NotificationLevel, NotificationSender};
use pingora::server::ShutdownWatch;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tracing::{debug, error, info, warn};

const LABEL_ENABLE: &str = "pingap.enable";
const LABEL_NAME: &str = "pingap.name";
const LABEL_HOST: &str = "pingap.host";
const LABEL_PATH: &str = "pingap.path";
const LABEL_PORT: &str = "pingap.port";
const LABEL_TLS: &str = "pingap.tls";
const LABEL_PLUGINS: &str = "pingap.plugins";
const LABEL_SERVER: &str = "pingap.server";
const LABEL_WEIGHT: &str = "pingap.weight";

const CONTAINER_EVENTS: &[&str] = &[
    "start",
    "stop",
    "die",
    "kill",
    "pause",
    "unpause",
    "destroy",
    "update",
    "health_status",
];

const EVENT_DEBOUNCE: Duration = Duration::from_millis(500);
const EVENT_RECONNECT_DELAY: Duration = Duration::from_secs(5);

/// A route specification extracted from container `pingap.*` labels.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DockerLabelRoute {
    /// Logical service/route name shared across replicas of the same service.
    pub name: String,
    /// Resolved upstream backend `ip:port` addresses.
    pub addrs: Vec<String>,
    /// Virtual hostnames declared via `pingap.host`.
    pub hosts: Vec<String>,
    /// Optional location path matcher from `pingap.path`.
    pub path: Option<String>,
    /// Optional TLS mode from `pingap.tls` (`"acme"`, `"true"`, `"false"`).
    pub tls: Option<String>,
    /// Plugin names declared via `pingap.plugins`.
    pub plugins: Vec<String>,
    /// Optional target server name from `pingap.server`.
    pub server: Option<String>,
    /// Optional location priority weight from `pingap.weight`.
    pub weight: Option<u16>,
}

/// Network endpoint attached to a container summary.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContainerEndpoint {
    /// Container IP address inside a Docker network.
    pub ip: Option<IpAddr>,
    /// Network gateway IP address used when a port is published on the host.
    pub gateway: Option<IpAddr>,
    /// Container private port.
    pub private_port: u16,
    /// Published host port (`0` when unpublished).
    pub public_port: u16,
}

/// Normalized container metadata used to derive [`DockerLabelRoute`] entries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContainerLabelInput {
    /// Container ID.
    pub id: String,
    /// Container names (usually prefixed with `/`).
    pub names: Vec<String>,
    /// Container labels map.
    pub labels: HashMap<String, String>,
    /// Attached network endpoints.
    pub endpoints: Vec<ContainerEndpoint>,
}

impl ContainerLabelInput {
    /// Builds a normalized input from a Bollard container summary.
    pub fn from_summary(summary: &bollard::models::ContainerSummary) -> Self {
        let (private_port, public_port) = summary
            .ports
            .as_deref()
            .and_then(|ports| ports.iter().find(|p| p.private_port > 0))
            .map(|p| (p.private_port, p.public_port.unwrap_or(0)))
            .unwrap_or((0, 0));

        let mut endpoints = Vec::new();
        if let Some(networks) = summary
            .network_settings
            .as_ref()
            .and_then(|s| s.networks.as_ref())
        {
            for network in networks.values() {
                let ip = network
                    .ip_address
                    .as_deref()
                    .and_then(|s| s.parse::<IpAddr>().ok());
                let gateway = network
                    .gateway
                    .as_deref()
                    .and_then(|s| s.parse::<IpAddr>().ok());
                endpoints.push(ContainerEndpoint {
                    ip,
                    gateway,
                    private_port,
                    public_port,
                });
            }
        }

        Self {
            id: summary.id.clone().unwrap_or_default(),
            names: summary.names.clone().unwrap_or_default(),
            labels: summary.labels.clone().unwrap_or_default(),
            endpoints,
        }
    }
}

fn is_label_enabled(labels: &HashMap<String, String>) -> bool {
    labels.get(LABEL_ENABLE).is_some_and(|v| {
        let trimmed = v.trim();
        trimmed.eq_ignore_ascii_case("true") || trimmed == "1"
    })
}

fn non_empty_label(
    labels: &HashMap<String, String>,
    key: &str,
) -> Option<String> {
    labels
        .get(key)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn parse_csv_label(labels: &HashMap<String, String>, key: &str) -> Vec<String> {
    labels
        .get(key)
        .map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn sanitize_route_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = false;
    for ch in raw.chars() {
        let mapped = match ch {
            'a'..='z' | '0'..='9' | '_' | '-' => Some(ch),
            'A'..='Z' => Some(ch.to_ascii_lowercase()),
            _ => Some('_'),
        };
        if let Some(c) = mapped {
            if c == '_' {
                if !prev_underscore && !out.is_empty() {
                    out.push('_');
                }
                prev_underscore = true;
            } else {
                out.push(c);
                prev_underscore = false;
            }
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "container".to_string()
    } else {
        trimmed
    }
}

fn resolve_route_name(
    container: &ContainerLabelInput,
    hosts: &[String],
) -> String {
    if let Some(name) = non_empty_label(&container.labels, LABEL_NAME) {
        return sanitize_route_name(&name);
    }
    if let Some(host) = hosts.first() {
        return sanitize_route_name(host);
    }
    if let Some(cname) = container
        .names
        .iter()
        .map(|n| n.trim().trim_start_matches('/'))
        .find(|n| !n.is_empty())
    {
        return sanitize_route_name(cname);
    }
    let short_id = container.id.chars().take(12).collect::<String>();
    sanitize_route_name(&short_id)
}

fn resolve_container_addrs(
    container: &ContainerLabelInput,
    override_port: Option<u16>,
) -> Vec<String> {
    let mut addrs = Vec::new();
    for ep in &container.endpoints {
        let resolved = if let Some(port) = override_port.filter(|p| *p > 0) {
            ep.ip.map(|ip| SocketAddr::new(ip, port))
        } else if ep.public_port > 0 {
            ep.gateway.map(|gw| SocketAddr::new(gw, ep.public_port))
        } else if ep.private_port > 0 {
            ep.ip.map(|ip| SocketAddr::new(ip, ep.private_port))
        } else {
            None
        };
        if let Some(sock) = resolved {
            addrs.push(sock.to_string());
        }
    }
    addrs.sort();
    addrs.dedup();
    addrs
}

fn parse_u16_label(labels: &HashMap<String, String>, key: &str) -> Option<u16> {
    let raw = non_empty_label(labels, key)?;
    match raw.parse::<u16>() {
        Ok(val) if val > 0 => Some(val),
        _ => {
            warn!(
                target: LOG_TARGET,
                label = key,
                value = raw,
                "invalid numeric docker label value, ignoring"
            );
            None
        },
    }
}

fn normalize_tls_label(labels: &HashMap<String, String>) -> Option<String> {
    let raw = non_empty_label(labels, LABEL_TLS)?;
    let lower = raw.to_ascii_lowercase();
    if matches!(lower.as_str(), "acme" | "true" | "false") {
        Some(lower)
    } else if lower == "1" {
        Some("true".to_string())
    } else if lower == "0" {
        Some("false".to_string())
    } else {
        warn!(
            target: LOG_TARGET,
            value = raw,
            "invalid pingap.tls label value, ignoring"
        );
        None
    }
}

fn build_container_route(
    container: &ContainerLabelInput,
) -> Option<DockerLabelRoute> {
    if !is_label_enabled(&container.labels) {
        return None;
    }
    let port = parse_u16_label(&container.labels, LABEL_PORT);
    let addrs = resolve_container_addrs(container, port);
    if addrs.is_empty() {
        return None;
    }
    let hosts = parse_csv_label(&container.labels, LABEL_HOST);
    let name = resolve_route_name(container, &hosts);
    let path = non_empty_label(&container.labels, LABEL_PATH);
    let tls = normalize_tls_label(&container.labels);
    let plugins = parse_csv_label(&container.labels, LABEL_PLUGINS);
    let server = non_empty_label(&container.labels, LABEL_SERVER);
    let weight = parse_u16_label(&container.labels, LABEL_WEIGHT);

    Some(DockerLabelRoute {
        name,
        addrs,
        hosts,
        path,
        tls,
        plugins,
        server,
        weight,
    })
}

fn merge_route_into(
    existing: &mut DockerLabelRoute,
    incoming: DockerLabelRoute,
) {
    existing.addrs.extend(incoming.addrs);
    existing.addrs.sort();
    existing.addrs.dedup();
    if existing.hosts.is_empty() {
        existing.hosts = incoming.hosts;
    }
    if existing.path.is_none() {
        existing.path = incoming.path;
    }
    if existing.tls.is_none() {
        existing.tls = incoming.tls;
    }
    if existing.plugins.is_empty() {
        existing.plugins = incoming.plugins;
    }
    if existing.server.is_none() {
        existing.server = incoming.server;
    }
    if existing.weight.is_none() {
        existing.weight = incoming.weight;
    }
}

/// Extracts and groups enabled [`DockerLabelRoute`] definitions from container metadata.
///
/// Multiple replicas resolving to the same route `name` have their backend addresses
/// merged and sorted deterministically.
pub fn extract_routes_from_containers(
    containers: &[ContainerLabelInput],
) -> Vec<DockerLabelRoute> {
    let mut grouped: BTreeMap<String, DockerLabelRoute> = BTreeMap::new();
    for container in containers {
        let Some(route) = build_container_route(container) else {
            continue;
        };
        if let Some(existing) = grouped.get_mut(&route.name) {
            merge_route_into(existing, route);
        } else {
            grouped.insert(route.name.clone(), route);
        }
    }
    grouped.into_values().collect()
}

/// Watches Docker containers bearing `pingap.enable` labels and emits updated route sets.
pub struct DockerLabelWatcher {
    docker: bollard::Docker,
    sender: Option<Arc<NotificationSender>>,
    failing: AtomicBool,
}

impl DockerLabelWatcher {
    /// Connects to the local Docker socket / `DOCKER_HOST`.
    pub fn connect(sender: Option<Arc<NotificationSender>>) -> Result<Self> {
        let docker = bollard::Docker::connect_with_local_defaults()
            .map_err(|e| Error::Docker { source: e })?;
        Ok(Self {
            docker,
            sender,
            failing: AtomicBool::new(false),
        })
    }

    async fn report_failure(&self, error: &str) {
        if self.failing.swap(true, Ordering::Relaxed) {
            debug!(
                target: LOG_TARGET,
                error,
                "docker label watcher still failing"
            );
            return;
        }
        error!(target: LOG_TARGET, error, "docker label watcher failed");
        if let Some(sender) = &self.sender {
            sender
                .notify(NotificationData {
                    category: "service_discover_fail".to_string(),
                    level: NotificationLevel::Warn,
                    message: format!("docker label discovery failed: {error}"),
                    ..Default::default()
                })
                .await;
        }
    }

    fn report_working(&self) {
        if self.failing.swap(false, Ordering::Relaxed) {
            info!(
                target: LOG_TARGET,
                "docker label watcher recovered"
            );
        }
    }

    /// Queries currently running containers with `pingap.enable` and extracts routes.
    pub async fn list_routes(&self) -> Result<Vec<DockerLabelRoute>> {
        let mut filters = HashMap::new();
        filters.insert("label".to_string(), vec![LABEL_ENABLE.to_string()]);
        let summaries = self
            .docker
            .list_containers(Some(ListContainersOptions {
                filters: Some(filters),
                ..Default::default()
            }))
            .await
            .map_err(|e| Error::Docker { source: e })?;
        let inputs: Vec<ContainerLabelInput> = summaries
            .iter()
            .map(ContainerLabelInput::from_summary)
            .collect();
        Ok(extract_routes_from_containers(&inputs))
    }

    async fn refresh_if_changed<F, Fut>(
        &self,
        last_routes: &mut Option<Vec<DockerLabelRoute>>,
        on_routes: &mut F,
    ) where
        F: FnMut(Vec<DockerLabelRoute>) -> Fut,
        Fut: Future<Output = ()>,
    {
        match self.list_routes().await {
            Ok(routes) => {
                self.report_working();
                if last_routes.as_ref() != Some(&routes) {
                    *last_routes = Some(routes.clone());
                    on_routes(routes).await;
                }
            },
            Err(e) => {
                let msg = e.to_string();
                self.report_failure(&msg).await;
            },
        }
    }

    /// Watches Docker container events until `shutdown` changes, invoking `on_routes`
    /// initially and whenever the extracted route list changes.
    pub async fn watch<F, Fut>(
        &self,
        mut shutdown: ShutdownWatch,
        mut on_routes: F,
    ) where
        F: FnMut(Vec<DockerLabelRoute>) -> Fut,
        Fut: Future<Output = ()>,
    {
        let mut last_routes: Option<Vec<DockerLabelRoute>> = None;
        loop {
            self.refresh_if_changed(&mut last_routes, &mut on_routes)
                .await;

            if self
                .wait_event_stream(
                    &mut shutdown,
                    &mut last_routes,
                    &mut on_routes,
                )
                .await
            {
                return;
            }

            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tokio::time::sleep(EVENT_RECONNECT_DELAY) => {}
            }
        }
    }

    async fn wait_event_stream<F, Fut>(
        &self,
        shutdown: &mut ShutdownWatch,
        last_routes: &mut Option<Vec<DockerLabelRoute>>,
        on_routes: &mut F,
    ) -> bool
    where
        F: FnMut(Vec<DockerLabelRoute>) -> Fut,
        Fut: Future<Output = ()>,
    {
        let mut filters = HashMap::new();
        filters.insert("type".to_string(), vec!["container".to_string()]);
        filters.insert(
            "event".to_string(),
            CONTAINER_EVENTS.iter().map(|s| s.to_string()).collect(),
        );
        let options = EventsOptionsBuilder::default().filters(&filters).build();
        let mut stream = self.docker.events(Some(options));

        loop {
            let next = tokio::select! {
                _ = shutdown.changed() => return true,
                ev = stream.next() => ev,
            };
            let Some(result) = next else {
                return false;
            };
            let Ok(event) = result else {
                if let Err(err) = result {
                    self.report_failure(&err.to_string()).await;
                }
                return false;
            };
            debug!(
                target: LOG_TARGET,
                action = ?event.action,
                "docker label event received"
            );
            let ended = drain_debounce(shutdown, &mut stream).await;
            if matches!(ended, DebounceOutcome::Shutdown) {
                return true;
            }
            self.refresh_if_changed(last_routes, on_routes).await;
            if matches!(ended, DebounceOutcome::StreamEnded) {
                return false;
            }
        }
    }
}

enum DebounceOutcome {
    Elapsed,
    StreamEnded,
    Shutdown,
}

async fn drain_debounce<S, E>(
    shutdown: &mut ShutdownWatch,
    stream: &mut (impl StreamExt<Item = std::result::Result<S, E>> + Unpin),
) -> DebounceOutcome {
    let deadline = tokio::time::Instant::now() + EVENT_DEBOUNCE;
    loop {
        tokio::select! {
            _ = shutdown.changed() => return DebounceOutcome::Shutdown,
            res = tokio::time::timeout_at(deadline, stream.next()) => match res {
                Err(_) => return DebounceOutcome::Elapsed,
                Ok(Some(Ok(_))) => continue,
                Ok(_) => return DebounceOutcome::StreamEnded,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use std::net::Ipv4Addr;

    fn make_container(
        id: &str,
        names: &[&str],
        labels: &[(&str, &str)],
        ip: [u8; 4],
        private_port: u16,
        public_port: u16,
        gateway: Option<[u8; 4]>,
    ) -> ContainerLabelInput {
        ContainerLabelInput {
            id: id.to_string(),
            names: names.iter().map(|s| s.to_string()).collect(),
            labels: labels
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            endpoints: vec![ContainerEndpoint {
                ip: Some(IpAddr::V4(Ipv4Addr::from(ip))),
                gateway: gateway.map(|g| IpAddr::V4(Ipv4Addr::from(g))),
                private_port,
                public_port,
            }],
        }
    }

    #[test]
    fn test_extract_routes_filters_disabled_and_parses_labels() {
        let containers = vec![
            make_container(
                "111",
                &["/ignored"],
                &[("pingap.enable", "false"), ("pingap.host", "ignored.local")],
                [172, 17, 0, 2],
                8080,
                0,
                None,
            ),
            make_container(
                "222",
                &["/no-label"],
                &[("pingap.host", "nolabel.local")],
                [172, 17, 0, 3],
                8080,
                0,
                None,
            ),
            make_container(
                "333",
                &["/api-1"],
                &[
                    ("pingap.enable", "true"),
                    ("pingap.name", "User.API"),
                    ("pingap.host", "api.example.com, v2.example.com "),
                    ("pingap.path", "/v1"),
                    ("pingap.port", "9090"),
                    ("pingap.tls", "acme"),
                    ("pingap.plugins", "auth, rate_limit"),
                    ("pingap.server", "https_edge"),
                    ("pingap.weight", "1024"),
                ],
                [172, 17, 0, 4],
                80,
                30080,
                Some([172, 17, 0, 1]),
            ),
        ];

        let routes = extract_routes_from_containers(&containers);
        assert_eq!(1, routes.len());
        assert_eq!(
            DockerLabelRoute {
                name: "user_api".to_string(),
                addrs: vec!["172.17.0.4:9090".to_string()],
                hosts: vec![
                    "api.example.com".to_string(),
                    "v2.example.com".to_string(),
                ],
                path: Some("/v1".to_string()),
                tls: Some("acme".to_string()),
                plugins: vec!["auth".to_string(), "rate_limit".to_string()],
                server: Some("https_edge".to_string()),
                weight: Some(1024),
            },
            routes[0]
        );
    }

    #[test]
    fn test_extract_routes_merges_replicas_and_sorts_by_name() {
        let containers = vec![
            make_container(
                "b2",
                &["/web-2"],
                &[
                    ("pingap.enable", "1"),
                    ("pingap.name", "web"),
                    ("pingap.host", "web.example.com"),
                ],
                [172, 18, 0, 3],
                8000,
                0,
                None,
            ),
            make_container(
                "a1",
                &["/alpha-svc"],
                &[("pingap.enable", "TRUE"), ("pingap.host", "alpha.local")],
                [172, 18, 0, 5],
                80,
                18080,
                Some([172, 18, 0, 1]),
            ),
            make_container(
                "b1",
                &["/web-1"],
                &[
                    ("pingap.enable", "true"),
                    ("pingap.name", "web"),
                    ("pingap.host", "web.example.com"),
                ],
                [172, 18, 0, 2],
                8000,
                0,
                None,
            ),
        ];

        let routes = extract_routes_from_containers(&containers);
        assert_eq!(2, routes.len());
        assert_eq!("alpha_local", routes[0].name);
        assert_eq!(vec!["172.18.0.1:18080".to_string()], routes[0].addrs);
        assert_eq!("web", routes[1].name);
        assert_eq!(
            vec!["172.18.0.2:8000".to_string(), "172.18.0.3:8000".to_string(),],
            routes[1].addrs
        );
    }

    #[test]
    fn test_container_summary_conversion_and_invalid_labels() {
        use bollard::models::{
            ContainerSummary, ContainerSummaryNetworkSettings,
            EndpointSettings, PortSummary,
        };
        let mut networks = HashMap::new();
        networks.insert(
            "bridge".to_string(),
            EndpointSettings {
                ip_address: Some("10.0.0.12".to_string()),
                gateway: Some("10.0.0.1".to_string()),
                ..Default::default()
            },
        );
        let mut labels = HashMap::new();
        labels.insert("pingap.enable".to_string(), "true".to_string());
        labels.insert("pingap.port".to_string(), "invalid".to_string());
        labels.insert("pingap.tls".to_string(), "bogus".to_string());

        let summary = ContainerSummary {
            id: Some("abcdef1234567890".to_string()),
            names: Some(vec!["/my-app".to_string()]),
            labels: Some(labels),
            ports: Some(vec![PortSummary {
                private_port: 3000,
                public_port: None,
                ..Default::default()
            }]),
            network_settings: Some(ContainerSummaryNetworkSettings {
                networks: Some(networks),
            }),
            ..Default::default()
        };

        let input = ContainerLabelInput::from_summary(&summary);
        let routes = extract_routes_from_containers(&[input]);
        assert_eq!(1, routes.len());
        assert_eq!("my-app", routes[0].name);
        assert_eq!(vec!["10.0.0.12:3000".to_string()], routes[0].addrs);
        assert_eq!(None, routes[0].tls);
        assert_eq!(None, routes[0].weight);
    }

    #[cfg(unix)]
    async fn serve_once_over_unix(
        listener: &tokio::net::UnixListener,
        status_line: &str,
        body: &str,
    ) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let response = format!(
            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        let _ = stream.shutdown().await;
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_docker_label_watcher_list_routes_over_unix_socket() {
        let tempdir = tempfile::tempdir().unwrap();
        let sock_path = tempdir.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

        let payload = r#"[
  {
    "Id": "c1",
    "Names": ["/api-1"],
    "Labels": {
      "pingap.enable": "true",
      "pingap.name": "API.Edge",
      "pingap.host": "api.example.test, v2.example.test",
      "pingap.path": "/v1",
      "pingap.tls": "acme",
      "pingap.plugins": "auth, rate_limit",
      "pingap.server": "https_edge",
      "pingap.weight": "500"
    },
    "Ports": [{ "PrivatePort": 8080, "PublicPort": 18080, "Type": "tcp" }],
    "NetworkSettings": {
      "Networks": {
        "bridge": { "IPAddress": "172.20.0.10", "Gateway": "172.20.0.1" }
      }
    }
  },
  {
    "Id": "c2",
    "Names": ["/api-2"],
    "Labels": {
      "pingap.enable": "1",
      "pingap.name": "API.Edge",
      "pingap.host": "api.example.test"
    },
    "Ports": [{ "PrivatePort": 8080, "Type": "tcp" }],
    "NetworkSettings": {
      "Networks": {
        "bridge": { "IPAddress": "172.20.0.11" }
      }
    }
  },
  {
    "Id": "c3",
    "Names": ["/disabled"],
    "Labels": {
      "pingap.enable": "false",
      "pingap.host": "disabled.example.test"
    },
    "Ports": [{ "PrivatePort": 80, "Type": "tcp" }],
    "NetworkSettings": {
      "Networks": {
        "bridge": { "IPAddress": "172.20.0.12" }
      }
    }
  }
]"#;

        let docker = bollard::Docker::connect_with_unix(
            sock_path.to_str().unwrap(),
            5,
            bollard::API_DEFAULT_VERSION,
        )
        .unwrap();
        let watcher = DockerLabelWatcher {
            docker,
            sender: None,
            failing: AtomicBool::new(false),
        };

        let server = tokio::spawn({
            async move {
                let req =
                    serve_once_over_unix(&listener, "HTTP/1.1 200 OK", payload)
                        .await;
                let err_req = serve_once_over_unix(
                    &listener,
                    "HTTP/1.1 500 Internal Server Error",
                    r#"{"message":"daemon error"}"#,
                )
                .await;
                (req, err_req)
            }
        });

        let routes = watcher.list_routes().await.unwrap();
        assert_eq!(1, routes.len());
        assert_eq!(
            DockerLabelRoute {
                name: "api_edge".to_string(),
                addrs: vec![
                    "172.20.0.11:8080".to_string(),
                    "172.20.0.1:18080".to_string(),
                ],
                hosts: vec![
                    "api.example.test".to_string(),
                    "v2.example.test".to_string(),
                ],
                path: Some("/v1".to_string()),
                tls: Some("acme".to_string()),
                plugins: vec!["auth".to_string(), "rate_limit".to_string()],
                server: Some("https_edge".to_string()),
                weight: Some(500),
            },
            routes[0]
        );

        assert_eq!(true, watcher.list_routes().await.is_err());

        let (req, err_req) = server.await.unwrap();
        assert_eq!(true, req.starts_with("GET "), "{req}");
        assert_eq!(true, req.contains("/containers/json"), "{req}");
        assert_eq!(true, req.contains("pingap.enable"), "{req}");
        assert_eq!(true, err_req.contains("/containers/json"), "{err_req}");
    }

    #[test]
    fn test_docker_label_helpers_and_merge_edge_cases() {
        assert_eq!("container", sanitize_route_name("___!!!___"));
        assert_eq!("my_app_v1", sanitize_route_name("/My App::V1/"));
        assert_eq!("my-app_v1", sanitize_route_name("/My-App::V1/"));

        // resolve_route_name priority & container-id fallback
        let with_id_only = ContainerLabelInput {
            id: "0123456789abcdef".to_string(),
            names: vec![" / ".to_string()],
            labels: HashMap::new(),
            endpoints: Vec::new(),
        };
        assert_eq!("0123456789ab", resolve_route_name(&with_id_only, &[]));
        assert_eq!(
            "edge_host",
            resolve_route_name(&with_id_only, &["edge.host".to_string()])
        );

        let with_cname = ContainerLabelInput {
            id: "id".to_string(),
            names: vec!["/svc-one".to_string()],
            labels: HashMap::new(),
            endpoints: Vec::new(),
        };
        assert_eq!("svc-one", resolve_route_name(&with_cname, &[]));

        // normalize_tls_label variants & invalid
        for (input, expected) in [
            ("ACME", Some("acme")),
            ("true", Some("true")),
            ("1", Some("true")),
            ("FALSE", Some("false")),
            ("0", Some("false")),
            ("bogus", None),
        ] {
            let mut labels = HashMap::new();
            labels.insert(LABEL_TLS.to_string(), input.to_string());
            assert_eq!(
                expected.map(str::to_string),
                normalize_tls_label(&labels)
            );
        }

        // parse_u16_label invalid / zero / valid
        let mut labels = HashMap::new();
        labels.insert(LABEL_PORT.to_string(), "0".to_string());
        assert_eq!(None, parse_u16_label(&labels, LABEL_PORT));
        labels.insert(LABEL_PORT.to_string(), "abc".to_string());
        assert_eq!(None, parse_u16_label(&labels, LABEL_PORT));
        labels.insert(LABEL_PORT.to_string(), "8443".to_string());
        assert_eq!(Some(8443), parse_u16_label(&labels, LABEL_PORT));

        // resolve_container_addrs override & zero port
        let c = ContainerLabelInput {
            id: "1".to_string(),
            names: vec![],
            labels: HashMap::new(),
            endpoints: vec![
                ContainerEndpoint {
                    ip: Some("10.0.0.2".parse().unwrap()),
                    gateway: Some("10.0.0.1".parse().unwrap()),
                    private_port: 80,
                    public_port: 0,
                },
                ContainerEndpoint {
                    ip: None,
                    gateway: None,
                    private_port: 0,
                    public_port: 0,
                },
            ],
        };
        assert_eq!(
            vec!["10.0.0.2:9000".to_string()],
            resolve_container_addrs(&c, Some(9000))
        );
        let zero_ports = ContainerLabelInput {
            endpoints: vec![ContainerEndpoint::default()],
            ..c
        };
        assert_eq!(true, resolve_container_addrs(&zero_ports, None).is_empty());

        // merge_route_into backfills empty fields without overwriting set ones
        let mut base = DockerLabelRoute {
            name: "svc".to_string(),
            addrs: vec!["10.0.0.2:80".to_string()],
            hosts: vec![],
            path: None,
            tls: None,
            plugins: vec![],
            server: None,
            weight: None,
        };
        let second = DockerLabelRoute {
            name: "svc".to_string(),
            addrs: vec!["10.0.0.1:80".to_string(), "10.0.0.2:80".to_string()],
            hosts: vec!["a.test".to_string()],
            path: Some("/api".to_string()),
            tls: Some("true".to_string()),
            plugins: vec!["gzip".to_string()],
            server: Some("s1".to_string()),
            weight: Some(10),
        };
        merge_route_into(&mut base, second);
        assert_eq!(
            vec!["10.0.0.1:80".to_string(), "10.0.0.2:80".to_string()],
            base.addrs
        );
        assert_eq!(vec!["a.test".to_string()], base.hosts);
        assert_eq!(Some("/api".to_string()), base.path);
        assert_eq!(Some("true".to_string()), base.tls);
        assert_eq!(vec!["gzip".to_string()], base.plugins);
        assert_eq!(Some("s1".to_string()), base.server);
        assert_eq!(Some(10), base.weight);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_docker_label_watcher_refresh_debounce_and_watch() {
        use pingap_core::{Notification, NotificationData};
        use std::sync::Mutex;
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct Collector(Arc<Mutex<Vec<NotificationData>>>);
        #[async_trait::async_trait]
        impl Notification for Collector {
            async fn notify(&self, data: NotificationData) {
                self.0.lock().unwrap().push(data);
            }
        }

        // drain_debounce outcomes: StreamEnded, Elapsed, Shutdown
        let (_tx1, mut rx1) = tokio::sync::watch::channel(false);
        let mut s_ended = futures::stream::iter(vec![Ok::<_, ()>(1)]);
        assert_eq!(
            true,
            matches!(
                drain_debounce(&mut rx1, &mut s_ended).await,
                DebounceOutcome::StreamEnded
            )
        );

        let (_tx2, mut rx2) = tokio::sync::watch::channel(false);
        let mut s_pending =
            futures::stream::pending::<std::result::Result<(), ()>>();
        assert_eq!(
            true,
            matches!(
                drain_debounce(&mut rx2, &mut s_pending).await,
                DebounceOutcome::Elapsed
            )
        );

        let (tx3, mut rx3) = tokio::sync::watch::channel(false);
        let mut s_pending2 =
            futures::stream::pending::<std::result::Result<(), ()>>();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let _ = tx3.send(true);
        });
        assert_eq!(
            true,
            matches!(
                drain_debounce(&mut rx3, &mut s_pending2).await,
                DebounceOutcome::Shutdown
            )
        );

        // Full refresh_if_changed & watch() over Unix socket
        let tempdir = tempfile::tempdir().unwrap();
        let sock_path = tempdir.path().join("labels.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let fail_list = Arc::new(AtomicBool::new(false));
        let fail_list_srv = fail_list.clone();
        let version = Arc::new(AtomicUsize::new(0));
        let version_srv = version.clone();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let fail_list = fail_list_srv.clone();
                let version = version_srv.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    loop {
                        let n = stream.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let req = String::from_utf8_lossy(&buf);
                    let target = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");
                    if target.contains("/events") {
                        let ev = "{\"status\":\"start\",\"Type\":\"container\",\"Action\":\"start\"}\n";
                        let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        let _ = stream.write_all(ev.as_bytes()).await;
                        tokio::time::sleep(Duration::from_millis(900)).await;
                        let _ = stream.shutdown().await;
                        return;
                    }
                    if fail_list.load(Ordering::Relaxed) {
                        let body = r#"{"message":"boom"}"#;
                        let reply = format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(reply.as_bytes()).await;
                        return;
                    }
                    let ver = version.load(Ordering::SeqCst);
                    let port = if ver == 0 { 8080 } else { 8081 };
                    let body = format!(
                        r#"[{{"Id":"c1","Names":["/api"],"Labels":{{"pingap.enable":"true","pingap.host":"a.test"}},"Ports":[{{"PrivatePort":{port},"Type":"tcp"}}],"NetworkSettings":{{"Networks":{{"bridge":{{"IPAddress":"10.0.0.5"}}}}}}}}]"#
                    );
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                });
            }
        });

        let notifications = Arc::new(Mutex::new(Vec::new()));
        let sender: Arc<NotificationSender> =
            Arc::new(Box::new(Collector(notifications.clone())));
        let docker = bollard::Docker::connect_with_unix(
            sock_path.to_str().unwrap(),
            5,
            bollard::API_DEFAULT_VERSION,
        )
        .unwrap();
        let watcher = DockerLabelWatcher {
            docker,
            sender: Some(sender),
            failing: AtomicBool::new(false),
        };

        let emissions = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let mut last = None;
        watcher
            .refresh_if_changed(&mut last, &mut |routes| {
                let emissions = emissions.clone();
                async move {
                    emissions.lock().await.push(routes);
                }
            })
            .await;
        // Same response skips callback.
        watcher
            .refresh_if_changed(&mut last, &mut |routes| {
                let emissions = emissions.clone();
                async move {
                    emissions.lock().await.push(routes);
                }
            })
            .await;
        assert_eq!(1, emissions.lock().await.len());

        // Failure emits notification once; second failure suppressed.
        fail_list.store(true, Ordering::Relaxed);
        watcher
            .refresh_if_changed(&mut last, &mut |_| async {})
            .await;
        watcher
            .refresh_if_changed(&mut last, &mut |_| async {})
            .await;
        assert_eq!(1, notifications.lock().unwrap().len());
        fail_list.store(false, Ordering::Relaxed);

        // Run watch(): initial load (port 8080), event triggers debounced reload (8081), shutdown exits.
        let watched = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let watched_cb = watched.clone();
        let version_bg = version.clone();
        let tx_bg = shutdown_tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            version_bg.store(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(650)).await;
            let _ = tx_bg.send(true);
        });
        watcher
            .watch(shutdown_rx, move |routes| {
                let watched = watched_cb.clone();
                async move {
                    watched.lock().await.push(routes);
                }
            })
            .await;
        let seen = watched.lock().await;
        assert_eq!(2, seen.len());
        assert_eq!(vec!["10.0.0.5:8080".to_string()], seen[0][0].addrs);
        assert_eq!(vec!["10.0.0.5:8081".to_string()], seen[1][0].addrs);
        srv.abort();
    }
}
