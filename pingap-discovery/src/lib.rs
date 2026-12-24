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

use hickory_resolver::net::NetError;
use pingap_core::NotificationSender;
use snafu::Snafu;
use std::sync::Arc;

pub static LOG_TARGET: &str = "pingap::discovery";

#[derive(Debug, Snafu)]
pub enum Error {
    #[snafu(display("Io error {source}, {content}"))]
    Io {
        source: std::io::Error,
        content: String,
    },
    #[snafu(display("Resolve error {source}"))]
    Resolve { source: NetError },
    #[snafu(display("{message}"))]
    Invalid { message: String },
    #[snafu(display("Docker error {source}"))]
    Docker { source: bollard::errors::Error },
}
impl From<Error> for pingora::BError {
    fn from(value: Error) -> Self {
        pingora::Error::because(
            pingora::ErrorType::HTTPStatus(500),
            value.to_string(),
            pingora::Error::new(pingora::ErrorType::InternalError),
        )
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// A configured backend address: host (a name or a bare IP literal, an
/// IPv6 one without its brackets), port and weight. TCP only: a unix
/// socket does not go through here.
pub(crate) type Addr = (String, u16, usize);

/// One `addrs` entry after its weight is split off.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Endpoint {
    /// `host`, `host:port`, `[ipv6]` or `[ipv6]:port`.
    Tcp {
        /// Name or IP literal, an IPv6 one without brackets.
        host: String,
        /// `None` when the entry names no port.
        port: Option<u16>,
        /// The weight, at least 1.
        weight: usize,
    },
    /// Absolute path of a `unix:/...` address.
    Unix {
        /// The path, without the `unix:` prefix.
        path: String,
        /// The weight, at least 1.
        weight: usize,
    },
}

fn invalid(message: String) -> Error {
    Error::Invalid { message }
}

/// Splits one `addrs` entry - `host[:port] [weight]`, where an IPv6 literal
/// with a port is written `[::1]:8080`, or `unix:/absolute/path [weight]` -
/// into its host or path, optional port and weight. Every part is checked
/// here, once, so a bad port or weight is a configuration error rather
/// than something each discovery tick trips over: a weight of zero would
/// never be selected, and a port that does not parse used to fail silently
/// on every refresh.
///
/// `unix:80` is the host `unix` on port 80. A socket path is absolute.
pub(crate) fn split_addr(addr: &str) -> Result<Endpoint> {
    let mut parts = addr.split_whitespace();
    let host_port = parts
        .next()
        .ok_or_else(|| invalid("address is empty".to_string()))?;
    let weight = match parts.next() {
        None => 1,
        Some(weight) => weight
            .parse::<usize>()
            .ok()
            .filter(|weight| *weight > 0)
            .ok_or_else(|| {
                invalid(format!("weight of {addr} must be a positive integer"))
            })?,
    };
    if parts.next().is_some() {
        return Err(invalid(format!(
            "{addr} has more than a weight after the address"
        )));
    }
    if let Some(path) =
        pingap_core::unix_socket_path(host_port).map_err(invalid)?
    {
        return Ok(Endpoint::Unix {
            path: path.to_string(),
            weight,
        });
    }
    let parse_port = |port: &str| {
        port.parse::<u16>()
            .ok()
            .filter(|port| *port > 0)
            .ok_or_else(|| invalid(format!("port of {addr} is invalid")))
    };
    let tcp = |host: String, port: Option<u16>| {
        Ok(Endpoint::Tcp { host, port, weight })
    };
    // `[v6]` or `[v6]:port`
    if let Some(rest) = host_port.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(|| {
            invalid(format!("{addr} is missing the closing bracket"))
        })?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(invalid(format!(
                "{addr} has brackets around something that is not an IPv6 address"
            )));
        }
        let port = match after.strip_prefix(':') {
            Some(port) => Some(parse_port(port)?),
            None if after.is_empty() => None,
            None => return Err(invalid(format!("{addr} is invalid"))),
        };
        return tcp(host.to_string(), port);
    }
    // A bare IPv6 literal has more than one colon and no port.
    if host_port.matches(':').count() > 1 {
        if host_port.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(invalid(format!(
                "{addr} is not an IPv6 address; write [addr]:port for a port"
            )));
        }
        return tcp(host_port.to_string(), None);
    }
    match host_port.split_once(':') {
        Some((host, port)) if !host.is_empty() => {
            tcp(host.to_string(), Some(parse_port(port)?))
        },
        Some(_) => Err(invalid(format!("{addr} has no host"))),
        None => tcp(host_port.to_string(), None),
    }
}

/// Parses every `addrs` entry as a TCP address, filling in the default
/// port (443 under TLS, 80 otherwise) where none is given. A unix socket
/// is rejected: DNS and SRV discovery resolve host names.
pub(crate) fn format_addrs(addrs: &[String], tls: bool) -> Result<Vec<Addr>> {
    let default_port = if tls { 443 } else { 80 };
    addrs
        .iter()
        .map(|addr| match split_addr(addr)? {
            Endpoint::Tcp { host, port, weight } => {
                Ok((host, port.unwrap_or(default_port), weight))
            },
            Endpoint::Unix { .. } => Err(invalid(format!(
                "{addr} is a unix socket; only static discovery accepts one"
            ))),
        })
        .collect()
}

pub const DNS_DISCOVERY: &str = "dns";
/// DNS too, by the `SRV` records of a name: they say which hosts serve
/// it, on which port and with which weight.
pub const SRV_DISCOVERY: &str = "srv";
pub const DOCKER_DISCOVERY: &str = "docker";
pub const HTTP_DISCOVERY: &str = "http";
pub const CONSUL_DISCOVERY: &str = "consul";
pub const KUBERNETES_DISCOVERY: &str = "kubernetes";
pub const STATIC_DISCOVERY: &str = "static";
pub const TRANSPARENT_DISCOVERY: &str = "transparent";

#[derive(Default)]
pub struct Discovery {
    addr: Vec<String>,
    tls: bool,
    ipv4_only: bool,
    dns_server: Option<String>,
    dns_domain: Option<String>,
    dns_search: Option<String>,
    sender: Option<Arc<NotificationSender>>,
}

impl Discovery {
    pub fn new(addr: Vec<String>) -> Self {
        Self {
            addr,
            tls: false,
            ipv4_only: false,
            dns_server: None,
            dns_domain: None,
            dns_search: None,
            sender: None,
        }
    }
    #[must_use]
    pub fn with_sender(
        mut self,
        sender: Option<Arc<NotificationSender>>,
    ) -> Self {
        self.sender = sender;
        self
    }
    #[must_use]
    pub fn with_tls(mut self, tls: bool) -> Self {
        self.tls = tls;
        self
    }
    #[must_use]
    pub fn with_ipv4_only(mut self, ipv4_only: bool) -> Self {
        self.ipv4_only = ipv4_only;
        self
    }
    #[must_use]
    pub fn with_dns_server(mut self, dns_server: String) -> Self {
        if dns_server.is_empty() {
            self.dns_server = None;
        } else {
            self.dns_server = Some(dns_server);
        }
        self
    }
    #[must_use]
    pub fn with_domain(mut self, domain: String) -> Self {
        self.dns_domain = Some(domain).filter(|domain| !domain.is_empty());
        self
    }
    #[must_use]
    pub fn with_search(mut self, search: String) -> Self {
        self.dns_search = Some(search).filter(|search| !search.is_empty());
        self
    }
}

mod common;
mod dns;
mod docker;
mod docker_labels;
mod http;
mod kubernetes;
mod static_discovery;
pub use common::{
    is_static_discovery, new_static_discovery, resolve_static_backends,
};
pub use dns::{
    is_dns_discovery, is_srv_discovery, new_dns_discover_backends,
    new_srv_discover_backends,
};
pub use docker::{
    LocalDockerContainer, LocalDockerPort, is_docker_discovery,
    list_local_docker_containers, new_docker_discover_backends,
};
pub use docker_labels::{
    ContainerEndpoint, ContainerLabelInput, DockerLabelRoute,
    DockerLabelWatcher, extract_routes_from_containers,
};
pub use http::{
    is_consul_discovery, is_http_discovery, new_consul_discover_backends,
    new_http_discover_backends, validate_http_discovery_addr,
};
pub use kubernetes::{
    is_kubernetes_discovery, new_kubernetes_discover_backends,
    validate_kubernetes_discovery_addr,
};
pub use static_discovery::{StaticDiscovery, backend_hash_key};

#[cfg(test)]
mod tests {
    use super::{Discovery, Endpoint, format_addrs, split_addr};
    use pretty_assertions::assert_eq;

    #[test]
    fn test_format_addrs() {
        let one = |addr: &str, tls: bool| {
            format_addrs(&[addr.to_string()], tls).unwrap().remove(0)
        };
        assert_eq!(
            ("127.0.0.1".to_string(), 8080, 1),
            one("127.0.0.1:8080", false)
        );
        assert_eq!(("127.0.0.1".to_string(), 80, 1), one("127.0.0.1", false));
        assert_eq!(("127.0.0.1".to_string(), 443, 1), one("127.0.0.1", true));
        assert_eq!(
            ("127.0.0.1".to_string(), 80, 10),
            one("127.0.0.1 10", false)
        );
        // Any amount of whitespace separates the weight.
        assert_eq!(("api".to_string(), 8080, 3), one("  api:8080   3 ", false));
        // IPv6 literals keep their address, lose the brackets.
        assert_eq!(("::1".to_string(), 8080, 1), one("[::1]:8080", false));
        assert_eq!(("::1".to_string(), 443, 2), one("[::1] 2", true));
        assert_eq!(
            ("2001:db8::1".to_string(), 80, 1),
            one("2001:db8::1", false)
        );
        assert_eq!(
            ("127.0.0.1".to_string(), 65535, 1),
            one("127.0.0.1:65535", false)
        );
        // `unix:80` is the host, which is how it was written before a
        // socket path was a spelling of its own.
        assert_eq!(("unix".to_string(), 80, 1), one("unix:80", false));

        for bad in [
            "",
            "127.0.0.1:abc",
            "127.0.0.1:0",
            "127.0.0.1:70000",
            "127.0.0.1:80 0",
            "127.0.0.1:80 x",
            "127.0.0.1:80 1 2",
            ":80",
            "[::1",
            "[::1]8080",
            "[nope]:80",
            "a:b:c",
            "[]:80",
            "[::1]:",
            "127.0.0.1:65536",
        ] {
            assert_eq!(
                true,
                split_addr(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
        assert_eq!(
            true,
            format_addrs(&["ok:80".to_string(), "bad:x".to_string()], false)
                .is_err()
        );

        match split_addr("unix:@app") {
            Err(err) => assert_eq!(
                "abstract unix sockets are not supported",
                err.to_string()
            ),
            Ok(endpoint) => panic!("abstract socket accepted: {endpoint:?}"),
        }
        match split_addr("unix:/var/run/app.sock 2") {
            #[cfg(unix)]
            Ok(endpoint) => assert_eq!(
                Endpoint::Unix {
                    path: "/var/run/app.sock".to_string(),
                    weight: 2,
                },
                endpoint
            ),
            #[cfg(not(unix))]
            Err(err) => assert_eq!(
                "unix sockets are not available on this build",
                err.to_string()
            ),
            other => panic!("unexpected {other:?}"),
        }
        #[cfg(unix)]
        match format_addrs(&["unix:/var/run/app.sock".to_string()], false) {
            Err(err) => assert_eq!(
                "unix:/var/run/app.sock is a unix socket; only static discovery accepts one",
                err.to_string()
            ),
            Ok(addrs) => panic!("unix address formatted as tcp: {addrs:?}"),
        }
    }

    #[test]
    fn test_discovery_builder_drops_empty_values() {
        let discovery = Discovery::new(vec![])
            .with_dns_server(String::new())
            .with_domain(String::new())
            .with_search(String::new());
        assert_eq!(None, discovery.dns_server);
        assert_eq!(None, discovery.dns_domain);
        assert_eq!(None, discovery.dns_search);
        let discovery = Discovery::new(vec![])
            .with_domain("svc".to_string())
            .with_search("a,b".to_string());
        assert_eq!(Some("svc".to_string()), discovery.dns_domain);
        assert_eq!(Some("a,b".to_string()), discovery.dns_search);

        let discovery = Discovery::new(vec!["api".to_string()])
            .with_tls(true)
            .with_ipv4_only(true)
            .with_sender(None);
        assert_eq!(true, discovery.tls);
        assert_eq!(true, discovery.ipv4_only);
        assert_eq!(true, discovery.sender.is_none());
    }

    /// The comparison is exact. The configuration lower-cases a value
    /// before it gets here.
    #[test]
    fn test_discovery_kind() {
        use super::{
            is_consul_discovery, is_dns_discovery, is_docker_discovery,
            is_http_discovery, is_kubernetes_discovery, is_srv_discovery,
            is_static_discovery,
        };

        assert_eq!(true, is_static_discovery(""));
        assert_eq!(true, is_static_discovery(super::STATIC_DISCOVERY));
        assert_eq!(false, is_static_discovery("dns"));
        assert_eq!(false, is_static_discovery("STATIC"));
        assert_eq!(true, is_dns_discovery(super::DNS_DISCOVERY));
        assert_eq!(false, is_dns_discovery("DNS"));
        assert_eq!(true, is_srv_discovery(super::SRV_DISCOVERY));
        assert_eq!(false, is_srv_discovery("dns"));
        assert_eq!(true, is_docker_discovery(super::DOCKER_DISCOVERY));
        assert_eq!(false, is_docker_discovery(""));
        assert_eq!(true, is_http_discovery(super::HTTP_DISCOVERY));
        assert_eq!(false, is_http_discovery("consul"));
        assert_eq!(true, is_consul_discovery(super::CONSUL_DISCOVERY));
        assert_eq!(false, is_consul_discovery("http"));
        assert_eq!(true, is_kubernetes_discovery(super::KUBERNETES_DISCOVERY));
        assert_eq!(false, is_kubernetes_discovery("k8s"));
    }

    #[tokio::test]
    async fn test_format_addrs_tls_weights_and_discover_backends_dispatch() {
        assert_eq!(
            vec![("api.internal".to_string(), 443, 1)],
            format_addrs(&["api.internal".to_string()], true).unwrap()
        );
        assert_eq!(
            vec![("::1".to_string(), 8443, 7)],
            format_addrs(&["[::1]:8443 7".to_string()], false).unwrap()
        );

        let static_bk = super::new_static_discovery(&Discovery::new(vec![
            "127.0.0.1:8080".to_string(),
        ]))
        .unwrap();
        static_bk.update(|_| {}).await.unwrap();
        assert_eq!(1, static_bk.get_backend().len());

        let dns_bk = super::new_dns_discover_backends(
            &Discovery::new(vec!["api.internal".to_string()])
                .with_dns_server("127.0.0.1:5353".to_string()),
        );
        assert_eq!(true, dns_bk.is_ok());

        let srv_bk = super::new_srv_discover_backends(
            &Discovery::new(vec!["_http._tcp.api.internal".to_string()])
                .with_dns_server("127.0.0.1:5353".to_string()),
        );
        assert_eq!(true, srv_bk.is_ok());
    }
}
