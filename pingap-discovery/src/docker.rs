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

use super::{DOCKER_DISCOVERY, Discovery, Endpoint, LOG_TARGET, split_addr};
use super::{Error, Result};
use async_trait::async_trait;
use bollard::query_parameters::{EventsOptionsBuilder, ListContainersOptions};
use futures::StreamExt;
use http::Extensions;
use parking_lot::Mutex;
use pingap_core::{NotificationData, NotificationLevel, NotificationSender};
use pingora::lb::discovery::ServiceDiscovery;
use pingora::lb::{Backend, Backends};
use pingora::protocols::l4::socket::SocketAddr;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tracing::{debug, error, info};

const CONTAINER_EVENTS: &[&str] = &[
    "start",
    "stop",
    "die",
    "kill",
    "pause",
    "unpause",
    "destroy",
    "health_status",
];

const EVENT_DEBOUNCE: Duration = Duration::from_millis(500);
const EVENT_RECONNECT_DELAY: Duration = Duration::from_secs(5);

type CachedAddrs = Vec<(std::net::SocketAddr, usize)>;

/// One `addrs` entry: the label containers are matched by, the port to
/// reach them on (0 for the container's own published port) and the weight
/// every matching container gets.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Container {
    label: String,
    weight: usize,
    port: u16,
}

impl Container {
    /// Parses `label[:port] [weight]`. A bad port or weight is a
    /// configuration error, the same as for the other discoveries. A unix
    /// socket is not a label.
    fn new(addr: &str) -> Result<Self> {
        match split_addr(addr)? {
            Endpoint::Tcp {
                host: label,
                port,
                weight,
            } => Ok(Self {
                label,
                weight,
                port: port.unwrap_or(0),
            }),
            Endpoint::Unix { .. } => Err(Error::Invalid {
                message: format!(
                    "{addr} is a unix socket; docker discovery matches containers by label"
                ),
            }),
        }
    }
}

/// Shared Docker discovery state accessible from both the event watcher
/// background task and the ServiceDiscovery impl.
struct DockerState {
    ipv4_only: bool,
    docker: bollard::Docker,
    containers: Vec<Container>,
    sender: Option<Arc<NotificationSender>>,
    /// Set while the containers cannot be listed, so that the failure is
    /// reported when it starts and not on every attempt after it.
    failing: AtomicBool,
}

/// Checks if the discovery type is Docker
pub fn is_docker_discovery(value: &str) -> bool {
    value == DOCKER_DISCOVERY
}

impl DockerState {
    /// Says that the containers cannot be listed, when that is news.
    ///
    /// The watcher tries again every few seconds for as long as the
    /// daemon is away, and an upstream that has no containers yet asks on
    /// every update. Each of those attempts used to be an error in the
    /// log and a notification, from each upstream discovered this way.
    async fn report_failure(&self, error: String) {
        let names = self.labels().join(",");
        if self.failing.swap(true, Ordering::Relaxed) {
            debug!(
                target: LOG_TARGET,
                error,
                names,
                "docker discover still failing"
            );
            return;
        }
        error!(
            target: LOG_TARGET,
            error,
            names,
            "docker discover failed"
        );
        if let Some(sender) = &self.sender {
            sender
                .notify(NotificationData {
                    category: "service_discover_fail".to_string(),
                    level: NotificationLevel::Warn,
                    message: format!(
                        "docker discovery {:?}, error: {error}",
                        self.labels(),
                    ),
                    ..Default::default()
                })
                .await;
        }
    }

    /// The other half of [`Self::report_failure`].
    fn report_working(&self) {
        if self.failing.swap(false, Ordering::Relaxed) {
            info!(
                target: LOG_TARGET,
                names = self.labels().join(","),
                "docker discover is working again"
            );
        }
    }

    fn get_container_ports(
        container: &bollard::models::ContainerSummary,
        default_port: u16,
    ) -> Option<(u16, u16)> {
        let ports = container.ports.as_ref()?;

        if default_port > 0 {
            return Some((default_port, 0));
        }

        let port_info = ports.iter().find(|p| p.private_port > 0)?;
        Some((port_info.private_port, port_info.public_port.unwrap_or(0)))
    }

    async fn list_containers_by_label(
        &self,
        label: &str,
    ) -> Result<Vec<bollard::models::ContainerSummary>> {
        let mut filters = HashMap::new();
        filters.insert("label".to_string(), vec![label.to_string()]);
        self.docker
            .list_containers(Some(ListContainersOptions {
                filters: Some(filters),
                ..Default::default()
            }))
            .await
            .map_err(|e| Error::Docker { source: e })
    }

    fn labels(&self) -> Vec<String> {
        self.containers
            .iter()
            .map(|item| item.label.clone())
            .collect()
    }

    /// Resolves all matching containers to a list of (SocketAddr, weight)
    /// pairs. Docker reports addresses as IP literals, so they are parsed
    /// directly; a network without a usable address (host networking
    /// leaves `ip_address` empty) is skipped rather than failing the whole
    /// round.
    async fn resolve_addrs(&self) -> Result<CachedAddrs> {
        let mut addrs = Vec::new();

        debug!(
            names = format!("{:?}", self.labels()),
            "docker discover is running"
        );
        for container in self.containers.iter() {
            let summaries =
                self.list_containers_by_label(&container.label).await?;
            for summary in summaries.iter() {
                let Some((private_port, public_port)) =
                    Self::get_container_ports(summary, container.port)
                else {
                    continue;
                };
                let Some(networks) = summary
                    .network_settings
                    .as_ref()
                    .and_then(|settings| settings.networks.as_ref())
                else {
                    continue;
                };
                for network in networks.values() {
                    // A published port is reached through the gateway, an
                    // unpublished one through the container's own address.
                    let (ip, port) = if public_port > 0 {
                        (network.gateway.as_deref(), public_port)
                    } else {
                        (network.ip_address.as_deref(), private_port)
                    };
                    let Some(ip) = ip.and_then(|ip| ip.parse::<IpAddr>().ok())
                    else {
                        debug!(
                            target: LOG_TARGET,
                            label = container.label,
                            "container network has no usable address"
                        );
                        continue;
                    };
                    if self.ipv4_only && !ip.is_ipv4() {
                        continue;
                    }
                    addrs.push((
                        std::net::SocketAddr::new(ip, port),
                        container.weight,
                    ));
                }
            }
        }

        Ok(addrs)
    }
}

fn addrs_to_backends(
    addrs: &CachedAddrs,
) -> (BTreeSet<Backend>, HashMap<u64, bool>) {
    let upstreams: BTreeSet<Backend> = addrs
        .iter()
        .map(|(addr, weight)| Backend {
            addr: SocketAddr::Inet(*addr),
            weight: *weight,
            ext: Extensions::new(),
        })
        .collect();
    (upstreams, HashMap::new())
}

/// Docker service discovery with event-based real-time updates.
///
/// A background task watches Docker container events (start, stop, die, etc.)
/// and refreshes the cached address list immediately, with debouncing to batch
/// rapid successive events. The `discover()` method reads from this cache,
/// falling back to direct discovery if the cache is not yet populated.
struct Docker {
    state: Arc<DockerState>,
    cached: Arc<Mutex<Option<CachedAddrs>>>,
    /// The event watcher, started by the first `discover` and stopped when
    /// this discovery is dropped: a reload replaces the upstream, and the
    /// old watcher must not keep its Docker connection, its refreshes and
    /// its failure notifications going for an upstream nobody uses.
    watcher: Mutex<Option<JoinHandle<()>>>,
}

impl Docker {
    fn new(
        addrs: &[String],
        ipv4_only: bool,
        sender: Option<Arc<NotificationSender>>,
    ) -> Result<Self> {
        let docker = bollard::Docker::connect_with_local_defaults()
            .map_err(|e| Error::Docker { source: e })?;

        let containers = addrs
            .iter()
            .map(|addr| Container::new(addr))
            .collect::<Result<Vec<_>>>()?;

        let state = Arc::new(DockerState {
            docker,
            containers,
            ipv4_only,
            sender,
            failing: AtomicBool::new(false),
        });

        Ok(Self {
            state,
            cached: Arc::new(Mutex::new(None)),
            watcher: Mutex::new(None),
        })
    }

    fn read_cache(&self) -> Option<CachedAddrs> {
        self.cached.lock().clone()
    }

    /// Spawns the background event watcher on the first call. Must run
    /// inside a Tokio runtime.
    fn ensure_watcher_started(&self) {
        let mut watcher = self.watcher.lock();
        if watcher.is_none() {
            *watcher = Some(tokio::spawn(watch_docker_events(
                self.state.clone(),
                self.cached.clone(),
            )));
        }
    }
}

impl Drop for Docker {
    fn drop(&mut self) {
        if let Some(watcher) = self.watcher.get_mut().take() {
            watcher.abort();
        }
    }
}

/// Refreshes the cached address list by querying Docker for matching
/// containers. A refresh that finds the same addresses is routine and logged
/// at debug; a changed set is logged at info.
async fn refresh_cache(
    state: &DockerState,
    cached: &Mutex<Option<CachedAddrs>>,
) {
    let start = Instant::now();
    let names = state.labels();
    match state.resolve_addrs().await {
        Ok(addrs) => {
            state.report_working();
            let changed = {
                let mut guard = cached.lock();
                let changed = guard.as_ref() != Some(&addrs);
                *guard = Some(addrs.clone());
                changed
            };
            let addr_strs: Vec<String> =
                addrs.iter().map(|(a, _)| a.to_string()).collect();
            if changed {
                info!(
                    target: LOG_TARGET,
                    names = names.join(","),
                    addrs = addr_strs.join(","),
                    elapsed = format!("{}ms", start.elapsed().as_millis()),
                    "docker discover refreshed"
                );
            } else {
                debug!(
                    target: LOG_TARGET,
                    names = names.join(","),
                    addrs = addr_strs.join(","),
                    "docker discover unchanged"
                );
            }
        },
        Err(e) => state.report_failure(e.to_string()).await,
    }
}

/// Background task: watches Docker container events and refreshes the
/// cached address list in real time. Reconnects automatically on stream
/// errors with a delay, re-listing the containers first so nothing that
/// happened while the stream was down is missed.
async fn watch_docker_events(
    state: Arc<DockerState>,
    cached: Arc<Mutex<Option<CachedAddrs>>>,
) {
    loop {
        // Catch up: at start, and after every reconnect.
        refresh_cache(&state, &cached).await;

        let mut filters = HashMap::new();
        filters.insert("type".to_string(), vec!["container".to_string()]);
        filters.insert(
            "event".to_string(),
            CONTAINER_EVENTS.iter().map(|s| s.to_string()).collect(),
        );

        let options = EventsOptionsBuilder::default().filters(&filters).build();

        let mut stream = state.docker.events(Some(options));

        info!(
            target: LOG_TARGET,
            names = ?state.labels(),
            "docker event watcher started"
        );

        while let Some(result) = stream.next().await {
            match result {
                Ok(event) => {
                    info!(
                        target: LOG_TARGET,
                        action = ?event.action,
                        names = ?state.labels(),
                        "docker container event received"
                    );
                    // Debounce: drain events arriving within a short window
                    // before refreshing, to batch rapid successive events
                    // (e.g. scaling up multiple containers at once).
                    let deadline = tokio::time::Instant::now() + EVENT_DEBOUNCE;
                    let mut stream_ended = false;
                    loop {
                        match tokio::time::timeout_at(deadline, stream.next())
                            .await
                        {
                            Err(_) => break,
                            Ok(Some(Ok(_))) => continue,
                            _ => {
                                stream_ended = true;
                                break;
                            },
                        }
                    }
                    refresh_cache(&state, &cached).await;
                    if stream_ended {
                        // The reconnect below refreshes again.
                        break;
                    }
                },
                Err(e) => {
                    // An error the first time; with the daemon away the
                    // stream fails again at every reconnect.
                    if state.failing.load(Ordering::Relaxed) {
                        debug!(
                            target: LOG_TARGET,
                            error = %e,
                            "docker event stream error, will reconnect"
                        );
                    } else {
                        error!(
                            target: LOG_TARGET,
                            error = %e,
                            "docker event stream error, will reconnect"
                        );
                    }
                    break;
                },
            }
        }

        tokio::time::sleep(EVENT_RECONNECT_DELAY).await;
    }
}

#[async_trait]
impl ServiceDiscovery for Docker {
    async fn discover(
        &self,
    ) -> pingora::Result<(BTreeSet<Backend>, HashMap<u64, bool>)> {
        self.ensure_watcher_started();

        let names: Vec<String> = self.state.labels();

        // Fast path: the event-driven cache. Serving it is routine; the
        // watcher logs when the set changes.
        if let Some(addrs) = self.read_cache() {
            debug!(
                target: LOG_TARGET,
                names = names.join(","),
                count = addrs.len(),
                "docker discover from cache"
            );
            return Ok(addrs_to_backends(&addrs));
        }

        // Slow path: cache not yet populated (first call before the
        // background watcher has completed its initial discovery).
        let start = Instant::now();
        match self.state.resolve_addrs().await {
            Ok(addrs) => {
                self.state.report_working();
                *self.cached.lock() = Some(addrs.clone());
                let result = addrs_to_backends(&addrs);
                let addr_strs: Vec<String> =
                    result.0.iter().map(|b| b.addr.to_string()).collect();
                info!(
                    target: LOG_TARGET,
                    names = names.join(","),
                    addrs = addr_strs.join(","),
                    elapsed = format!("{}ms", start.elapsed().as_millis()),
                    "docker discover success"
                );
                Ok(result)
            },
            Err(e) => {
                self.state.report_failure(e.to_string()).await;
                Err(e.into())
            },
        }
    }
}

/// Creates a new Docker service discovery backend with event-based updates.
pub fn new_docker_discover_backends(discovery: &Discovery) -> Result<Backends> {
    let docker = Docker::new(
        &discovery.addr,
        discovery.ipv4_only,
        discovery.sender.clone(),
    )?;
    let backends = Backends::new(Box::new(docker));
    Ok(backends)
}

/// Port mapping reported for a running local Docker container.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalDockerPort {
    pub ip: Option<String>,
    pub private_port: u16,
    pub public_port: Option<u16>,
    pub r#type: String,
}

/// Summary of a running local Docker container for Admin UI discovery.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalDockerContainer {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub ports: Vec<LocalDockerPort>,
    pub network_ips: Vec<String>,
    pub labels: BTreeMap<String, String>,
    pub suggested_upstream: Option<String>,
}

fn clean_container_id(raw: Option<&str>) -> String {
    raw.unwrap_or_default().trim().chars().take(12).collect()
}

fn clean_container_name(names: Option<&[String]>, short_id: &str) -> String {
    names
        .and_then(|list| {
            list.iter()
                .map(|n| n.trim().trim_start_matches('/'))
                .find(|n| !n.is_empty())
        })
        .map_or_else(|| short_id.to_string(), str::to_string)
}

fn extract_network_ips(
    settings: Option<&bollard::models::ContainerSummaryNetworkSettings>,
) -> Vec<String> {
    let mut ips = BTreeSet::new();
    if let Some(networks) = settings.and_then(|s| s.networks.as_ref()) {
        for network in networks.values() {
            if let Some(ip) = network
                .ip_address
                .as_deref()
                .map(str::trim)
                .filter(|ip| !ip.is_empty())
            {
                ips.insert(ip.to_string());
            }
        }
    }
    ips.into_iter().collect()
}

fn is_sensitive_label_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    ["secret", "password", "passwd", "token", "key"]
        .iter()
        .any(|part| lower.contains(part))
}

fn extract_container_labels(
    labels: Option<HashMap<String, String>>,
) -> BTreeMap<String, String> {
    let Some(raw) = labels else {
        return BTreeMap::new();
    };
    raw.into_iter()
        .filter(|(k, _)| !is_sensitive_label_key(k))
        .collect()
}

fn extract_container_ports(
    ports: Option<Vec<bollard::models::PortSummary>>,
) -> Vec<LocalDockerPort> {
    let mut mapped: Vec<LocalDockerPort> = ports
        .unwrap_or_default()
        .into_iter()
        .map(|port| LocalDockerPort {
            ip: port
                .ip
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            private_port: port.private_port,
            public_port: port.public_port.filter(|p| *p > 0),
            r#type: port
                .typ
                .map(|t| t.to_string())
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| "tcp".to_string()),
        })
        .collect();
    mapped.sort_by(|a, b| {
        a.public_port
            .is_none()
            .cmp(&b.public_port.is_none())
            .then_with(|| {
                a.public_port
                    .unwrap_or(u16::MAX)
                    .cmp(&b.public_port.unwrap_or(u16::MAX))
            })
            .then_with(|| a.private_port.cmp(&b.private_port))
            .then_with(|| a.r#type.cmp(&b.r#type))
            .then_with(|| a.ip.cmp(&b.ip))
    });
    mapped.dedup();
    mapped
}

fn format_host_port(host: &str, port: u16) -> String {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return std::net::SocketAddr::new(ip, port).to_string();
    }
    format!("{host}:{port}")
}

fn compute_suggested_upstream(
    ports: &[LocalDockerPort],
    network_ips: &[String],
) -> Option<String> {
    let published = ports
        .iter()
        .find(|p| {
            p.public_port.is_some() && p.r#type.eq_ignore_ascii_case("tcp")
        })
        .or_else(|| ports.iter().find(|p| p.public_port.is_some()));
    if let Some(port) = published
        && let Some(public_port) = port.public_port
    {
        let host = match port.ip.as_deref().map(str::trim) {
            None | Some("" | "0.0.0.0" | "::" | "[::]") => "127.0.0.1",
            Some(ip) => ip,
        };
        return Some(format_host_port(host, public_port));
    }
    let first_ip = network_ips.first()?;
    let private = ports
        .iter()
        .find(|p| p.private_port > 0 && p.r#type.eq_ignore_ascii_case("tcp"))
        .or_else(|| ports.iter().find(|p| p.private_port > 0))?;
    Some(format_host_port(first_ip, private.private_port))
}

fn summary_to_local_container(
    summary: bollard::models::ContainerSummary,
) -> LocalDockerContainer {
    let id = clean_container_id(summary.id.as_deref());
    let name = clean_container_name(summary.names.as_deref(), &id);
    let ports = extract_container_ports(summary.ports);
    let network_ips = extract_network_ips(summary.network_settings.as_ref());
    let labels = extract_container_labels(summary.labels);
    let suggested_upstream = compute_suggested_upstream(&ports, &network_ips);
    LocalDockerContainer {
        id,
        name,
        image: summary.image.unwrap_or_default(),
        state: summary.state.map(|s| s.to_string()).unwrap_or_default(),
        status: summary.status.unwrap_or_default(),
        ports,
        network_ips,
        labels,
        suggested_upstream,
    }
}

fn connect_docker_client(
    socket_override: Option<&str>,
) -> Result<bollard::Docker> {
    match socket_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(path) => bollard::Docker::connect_with_local(
            path,
            3,
            bollard::API_DEFAULT_VERSION,
        ),
        None => bollard::Docker::connect_with_defaults(),
    }
    .map_err(|source| Error::Docker { source })
}

/// Lists running local Docker containers using a 3s timeout, deterministic
/// port/IP sorting, sensitive label filtering, and `suggested_upstream`
/// inference.
pub async fn list_local_docker_containers(
    socket_override: Option<&str>,
) -> Result<Vec<LocalDockerContainer>> {
    let docker = connect_docker_client(socket_override)?;
    let summaries = tokio::time::timeout(
        Duration::from_secs(3),
        docker.list_containers(Some(ListContainersOptions::default())),
    )
    .await
    .map_err(|_| Error::Invalid {
        message: "docker container listing timed out after 3s".to_string(),
    })?
    .map_err(|source| Error::Docker { source })?;

    let mut containers: Vec<LocalDockerContainer> = summaries
        .into_iter()
        .map(summary_to_local_container)
        .collect();
    containers
        .sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
    Ok(containers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_container_new() {
        assert_eq!(
            Container {
                label: "app=api".to_string(),
                weight: 1,
                port: 0,
            },
            Container::new("app=api").unwrap()
        );
        assert_eq!(
            Container {
                label: "app=api".to_string(),
                weight: 5,
                port: 8080,
            },
            Container::new("app=api:8080 5").unwrap()
        );
        match Container::new("app=api 5") {
            Ok(container) => assert_eq!(
                Container {
                    label: "app=api".to_string(),
                    weight: 5,
                    port: 0,
                },
                container
            ),
            Err(err) => panic!("weight without a port: {err}"),
        }
        for bad in ["app=api:x", "app=api:8080 0", "app=api 1 2"] {
            assert_eq!(true, Container::new(bad).is_err(), "{bad:?}");
        }
        #[cfg(unix)]
        match Container::new("unix:/var/run/app.sock") {
            Err(err) => assert_eq!(
                "unix:/var/run/app.sock is a unix socket; docker discovery matches containers by label",
                err.to_string()
            ),
            Ok(container) => panic!("accepted {container:?}"),
        }
    }

    #[test]
    fn test_get_container_ports() {
        let mut summary = bollard::models::ContainerSummary::default();
        // No port list at all: nothing to connect to.
        assert_eq!(None, DockerState::get_container_ports(&summary, 8080));

        summary.ports = Some(vec![bollard::models::PortSummary {
            private_port: 3000,
            public_port: Some(33000),
            ..Default::default()
        }]);
        // A configured port wins and is reached directly.
        assert_eq!(
            Some((8080, 0)),
            DockerState::get_container_ports(&summary, 8080)
        );
        // Otherwise the container's own mapping is used.
        assert_eq!(
            Some((3000, 33000)),
            DockerState::get_container_ports(&summary, 0)
        );

        // An empty list is not a missing one: a configured port still
        // applies, and with none there is nothing to publish.
        summary.ports = Some(vec![]);
        assert_eq!(
            Some((8080, 0)),
            DockerState::get_container_ports(&summary, 8080)
        );
        assert_eq!(None, DockerState::get_container_ports(&summary, 0));

        // A mapping with no private port is skipped. No public port means
        // the container's own address.
        summary.ports = Some(vec![
            bollard::models::PortSummary {
                private_port: 0,
                public_port: Some(1),
                ..Default::default()
            },
            bollard::models::PortSummary {
                private_port: 3000,
                public_port: None,
                ..Default::default()
            },
        ]);
        assert_eq!(
            Some((3000, 0)),
            DockerState::get_container_ports(&summary, 0)
        );
    }

    /// Regression: with the Docker daemon away, every attempt to list the
    /// containers - one every five seconds, for each upstream - was an
    /// error in the log and a notification.
    #[tokio::test]
    async fn test_a_daemon_that_is_away_is_reported_once() {
        struct Recorder(Arc<Mutex<Vec<String>>>);
        #[async_trait]
        impl pingap_core::Notification for Recorder {
            async fn notify(&self, data: NotificationData) {
                self.0.lock().push(data.category);
            }
        }
        let notified = Arc::new(Mutex::new(vec![]));
        let sender: NotificationSender = Box::new(Recorder(notified.clone()));
        let state = DockerState {
            ipv4_only: false,
            // Nothing listens there.
            docker: bollard::Docker::connect_with_http(
                "http://127.0.0.1:1",
                2,
                bollard::API_DEFAULT_VERSION,
            )
            .unwrap(),
            containers: vec![Container::new("app:8080").unwrap()],
            sender: Some(Arc::new(sender)),
            failing: AtomicBool::new(false),
        };
        let cached = Mutex::new(None);
        for _ in 0..3 {
            refresh_cache(&state, &cached).await;
        }
        assert_eq!(vec!["service_discover_fail".to_string()], *notified.lock());
        assert_eq!(true, state.failing.load(Ordering::Relaxed));
    }

    /// Once the list can be read again, the failure is over. A second
    /// success is not news.
    #[tokio::test]
    async fn test_report_working_clears_the_failure() {
        let docker = match bollard::Docker::connect_with_http(
            "http://127.0.0.1:1",
            2,
            bollard::API_DEFAULT_VERSION,
        ) {
            Ok(docker) => docker,
            Err(err) => panic!("connect: {err}"),
        };
        let container = match Container::new("app:8080") {
            Ok(container) => container,
            Err(err) => panic!("container: {err}"),
        };
        let state = DockerState {
            ipv4_only: false,
            docker,
            containers: vec![container],
            sender: None,
            failing: AtomicBool::new(true),
        };
        state.report_working();
        assert_eq!(false, state.failing.load(Ordering::Relaxed));
        state.report_working();
        assert_eq!(false, state.failing.load(Ordering::Relaxed));
    }

    #[test]
    fn test_addrs_to_backends() {
        let addrs: CachedAddrs = vec![
            ("10.0.0.2:8080".parse().unwrap(), 2),
            ("10.0.0.1:8080".parse().unwrap(), 1),
            ("10.0.0.1:8080".parse().unwrap(), 1),
        ];
        let (backends, _) = addrs_to_backends(&addrs);
        let listed: Vec<(String, usize)> = backends
            .iter()
            .map(|backend| (backend.addr.to_string(), backend.weight))
            .collect();
        assert_eq!(
            vec![
                ("10.0.0.1:8080".to_string(), 1),
                ("10.0.0.2:8080".to_string(), 2)
            ],
            listed
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_docker_mock_resolve_refresh_discover_and_events() {
        use pingap_core::{Notification, NotificationData};
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct Collector(Arc<Mutex<Vec<NotificationData>>>);
        #[async_trait::async_trait]
        impl Notification for Collector {
            async fn notify(&self, data: NotificationData) {
                self.0.lock().push(data);
            }
        }

        let tempdir = tempfile::tempdir().unwrap();
        let sock_path = tempdir.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

        let payload_v1 = r#"[
  {
    "Id": "skip-no-ports",
    "Ports": [],
    "NetworkSettings": { "Networks": { "bridge": { "IPAddress": "10.0.0.99" } } }
  },
  {
    "Id": "skip-no-networks",
    "Ports": [{ "PrivatePort": 8080, "Type": "tcp" }]
  },
  {
    "Id": "c1",
    "Ports": [{ "PrivatePort": 8080, "PublicPort": 18080, "Type": "tcp" }],
    "NetworkSettings": {
      "Networks": {
        "v4": { "IPAddress": "172.18.0.2", "Gateway": "172.18.0.1" },
        "v6": { "IPAddress": "fd00::2", "Gateway": "fd00::1" },
        "bad": { "IPAddress": "", "Gateway": "" }
      }
    }
  }
]"#;
        let payload_v2 = r#"[
  {
    "Id": "c2",
    "Ports": [{ "PrivatePort": 9090, "Type": "tcp" }],
    "NetworkSettings": {
      "Networks": {
        "bridge": { "IPAddress": "172.18.0.10" }
      }
    }
  }
]"#;

        let list_calls = Arc::new(AtomicUsize::new(0));
        let list_calls_srv = list_calls.clone();
        let mode = Arc::new(AtomicUsize::new(0));
        let mode_srv = mode.clone();

        let srv_handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let list_calls = list_calls_srv.clone();
                let mode = mode_srv.clone();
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
                        let event_json = "{\"status\":\"start\",\"Type\":\"container\",\"Action\":\"start\"}\n";
                        let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        let _ = stream.write_all(event_json.as_bytes()).await;
                        let _ = stream.write_all(event_json.as_bytes()).await;
                        let _ = stream.shutdown().await;
                        return;
                    }
                    let n = list_calls.fetch_add(1, Ordering::SeqCst);
                    let cur_mode = mode.load(Ordering::SeqCst);
                    let (status, body) = match cur_mode {
                        1 => (
                            "500 Internal Server Error",
                            r#"{"message":"daemon error"}"#,
                        ),
                        2 => ("200 OK", payload_v2),
                        _ if n >= 3 => ("200 OK", payload_v2),
                        _ => ("200 OK", payload_v1),
                    };
                    let reply = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let notifications = Arc::new(Mutex::new(Vec::new()));
        let sender: Arc<NotificationSender> =
            Arc::new(Box::new(Collector(notifications.clone())));
        let docker_client = || {
            bollard::Docker::connect_with_unix(
                sock_path.to_str().unwrap(),
                5,
                bollard::API_DEFAULT_VERSION,
            )
            .unwrap()
        };

        // Test resolve_addrs + ipv4_only + refresh_cache (changed, unchanged, failing dedup)
        let state = Arc::new(DockerState {
            ipv4_only: true,
            docker: docker_client(),
            containers: vec![Container::new("app 3").unwrap()],
            sender: Some(sender.clone()),
            failing: AtomicBool::new(false),
        });
        let cached = Arc::new(Mutex::new(None));
        refresh_cache(&state, &cached).await;
        assert_eq!(
            Some(vec![("172.18.0.1:18080".parse().unwrap(), 3)]),
            *cached.lock()
        );
        // Unchanged round
        refresh_cache(&state, &cached).await;
        assert_eq!(true, notifications.lock().is_empty());

        // Error round emits once, second error is deduplicated
        mode.store(1, Ordering::SeqCst);
        refresh_cache(&state, &cached).await;
        refresh_cache(&state, &cached).await;
        assert_eq!(1, notifications.lock().len());
        assert_eq!(true, state.failing.load(Ordering::Relaxed));

        // ServiceDiscovery::discover slow-path error, then slow-path success, then cache hit
        let disc = Docker {
            state: Arc::new(DockerState {
                ipv4_only: true,
                docker: docker_client(),
                containers: vec![Container::new("app 2").unwrap()],
                sender: Some(sender),
                failing: AtomicBool::new(false),
            }),
            cached: Arc::new(Mutex::new(None)),
            watcher: Mutex::new(None),
        };
        assert_eq!(true, disc.discover().await.is_err());

        mode.store(2, Ordering::SeqCst);
        let calls_before = list_calls.load(Ordering::SeqCst);
        let (backends, _) = disc.discover().await.unwrap();
        assert_eq!(1, backends.len());
        assert_eq!(
            "172.18.0.10:9090",
            backends.iter().next().unwrap().addr.to_string()
        );
        // Second call uses cache directly without incrementing list_containers
        let calls_after_slow = list_calls.load(Ordering::SeqCst);
        let (cached_backends, _) = disc.discover().await.unwrap();
        assert_eq!(backends, cached_backends);
        assert_eq!(calls_after_slow, list_calls.load(Ordering::SeqCst));
        assert!(calls_after_slow > calls_before);

        // Watcher handle is aborted on drop
        assert_eq!(true, disc.watcher.lock().is_some());
        drop(disc);

        // Test watch_docker_events debounced refresh over /events stream
        let event_cached = Arc::new(Mutex::new(None));
        let event_state = Arc::new(DockerState {
            ipv4_only: true,
            docker: docker_client(),
            containers: vec![Container::new("app 1").unwrap()],
            sender: None,
            failing: AtomicBool::new(false),
        });
        let bg = tokio::spawn(watch_docker_events(
            event_state,
            event_cached.clone(),
        ));
        tokio::time::sleep(Duration::from_millis(800)).await;
        bg.abort();
        assert_eq!(
            Some(vec![("172.18.0.10:9090".parse().unwrap(), 1)]),
            *event_cached.lock()
        );
        srv_handle.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_list_local_docker_containers_mock_and_missing_socket() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tempdir = tempfile::tempdir().unwrap();
        let missing = tempdir.path().join("does-not-exist.sock");
        let missing_err =
            list_local_docker_containers(Some(missing.to_str().unwrap()))
                .await
                .unwrap_err();
        assert!(
            matches!(missing_err, Error::Docker { .. }),
            "{missing_err:?}"
        );

        let sock_path = tempdir.path().join("local-docker.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let payload = r#"[
  {
    "Id": "abcdef0123456789abcdef0123456789",
    "Names": ["/web-published"],
    "Image": "nginx:1.27",
    "State": "running",
    "Status": "Up 2 hours",
    "Ports": [
      { "PrivatePort": 80, "PublicPort": 8080, "IP": "0.0.0.0", "Type": "tcp" },
      { "PrivatePort": 443, "PublicPort": 8443, "IP": "192.168.1.5", "Type": "tcp" }
    ],
    "NetworkSettings": {
      "Networks": {
        "bridge": { "IPAddress": "172.17.0.2" }
      }
    },
    "Labels": {
      "pingap.host": "app.example.com",
      "API_SECRET": "must-hide",
      "DB_PASSWORD": "must-hide",
      "LEGACY_PASSWD": "must-hide",
      "AUTH_TOKEN": "must-hide",
      "SIGNING_KEY": "must-hide",
      "com.example.env": "prod"
    }
  },
  {
    "Id": "11223344556677889900",
    "Names": ["/internal-api"],
    "Image": "ghcr.io/example/api:v2",
    "State": "running",
    "Status": "Up 10 minutes",
    "Ports": [
      { "PrivatePort": 3000, "Type": "tcp" }
    ],
    "NetworkSettings": {
      "Networks": {
        "znet": { "IPAddress": "172.20.0.8" },
        "anet": { "IPAddress": "172.18.0.5" }
      }
    }
  },
  {
    "Id": "99887766554433221100",
    "Names": ["/explicit-bind"],
    "Image": "redis:7",
    "State": "running",
    "Status": "Up 5 minutes",
    "Ports": [
      { "PrivatePort": 6379, "PublicPort": 16379, "IP": "10.0.0.12", "Type": "tcp" }
    ],
    "NetworkSettings": { "Networks": {} }
  },
  {
    "Id": "55667788990011223344",
    "Names": ["/ipv6-wildcard"],
    "Image": "caddy:2",
    "State": "running",
    "Status": "Up 3 minutes",
    "Ports": [
      { "PrivatePort": 80, "PublicPort": 9090, "IP": "::", "Type": "tcp" }
    ],
    "NetworkSettings": { "Networks": {} }
  },
  {
    "Id": "0000111122223333",
    "Names": ["/no-endpoint"],
    "Image": "busybox:latest",
    "State": "running",
    "Status": "Up 1 minute",
    "Ports": [],
    "NetworkSettings": { "Networks": {} }
  }
]"#;

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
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
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let listed =
            list_local_docker_containers(Some(sock_path.to_str().unwrap()))
                .await
                .unwrap();
        srv.abort();

        assert_eq!(5, listed.len());
        // Sorted by name: explicit-bind, internal-api, ipv6-wildcard, no-endpoint, web-published.
        assert_eq!("explicit-bind", listed[0].name);
        assert_eq!(
            Some("10.0.0.12:16379".to_string()),
            listed[0].suggested_upstream
        );

        assert_eq!("internal-api", listed[1].name);
        assert_eq!("112233445566", listed[1].id);
        assert_eq!(
            vec!["172.18.0.5".to_string(), "172.20.0.8".to_string()],
            listed[1].network_ips
        );
        assert_eq!(
            Some("172.18.0.5:3000".to_string()),
            listed[1].suggested_upstream
        );

        assert_eq!("ipv6-wildcard", listed[2].name);
        assert_eq!(
            Some("127.0.0.1:9090".to_string()),
            listed[2].suggested_upstream
        );

        assert_eq!("no-endpoint", listed[3].name);
        assert_eq!(None, listed[3].suggested_upstream);

        let web = &listed[4];
        assert_eq!("web-published", web.name);
        assert_eq!("abcdef012345", web.id);
        assert_eq!("nginx:1.27", web.image);
        assert_eq!("running", web.state);
        assert_eq!("Up 2 hours", web.status);
        assert_eq!(Some("127.0.0.1:8080".to_string()), web.suggested_upstream);
        assert_eq!(
            BTreeMap::from([
                ("com.example.env".to_string(), "prod".to_string()),
                ("pingap.host".to_string(), "app.example.com".to_string()),
            ]),
            web.labels
        );
    }
}
