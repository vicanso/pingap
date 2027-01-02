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

use super::certificate::{
    collect_tls_file_paths, hash_file_contents, hash_labeled_tls_files,
    validate_cert,
};
use super::{
    Error, H2_MAX_WINDOW_SIZE, Hashable, Result, Validate, serialize_byte_size,
    validate_tcp_keepalive,
};
use crate::reference::is_reference;
use bytesize::ByteSize;
use pingap_discovery::{
    CONSUL_DISCOVERY, DNS_DISCOVERY, DOCKER_DISCOVERY, HTTP_DISCOVERY,
    KUBERNETES_DISCOVERY, SRV_DISCOVERY, STATIC_DISCOVERY,
    TRANSPARENT_DISCOVERY, is_static_discovery, validate_http_discovery_addr,
    validate_kubernetes_discovery_addr,
};
use serde::{Deserialize, Serialize};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{IpAddr, ToSocketAddrs};
use std::time::Duration;
use url::Url;

/// Accepted values of `UpstreamConf::discovery`, as `guess_discovery`
/// gives them: empty for static addresses that name none.
const KNOWN_DISCOVERIES: [&str; 9] = [
    "",
    STATIC_DISCOVERY,
    DNS_DISCOVERY,
    SRV_DISCOVERY,
    DOCKER_DISCOVERY,
    HTTP_DISCOVERY,
    CONSUL_DISCOVERY,
    KUBERNETES_DISCOVERY,
    TRANSPARENT_DISCOVERY,
];

/// Accepted values of `UpstreamConf::h1_upgrade`, matched case-insensitively.
/// They mirror pingora's `H1UpgradePolicy` variants; the upstream crate maps
/// them, this crate only validates them.
pub const H1_UPGRADE_POLICIES: [&str; 3] =
    ["websocket_only", "preserve", "deny"];

/// Configuration for an upstream service that handles proxied requests
#[derive(Debug, Default, Deserialize, Clone, Serialize, Hash)]
pub struct UpstreamConf {
    /// List of upstream server addresses: `host`, `host:port`,
    /// `[ipv6]:port`, or `unix:/absolute/path`, each with an optional
    /// trailing weight.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<String>,

    /// Service discovery mechanism to use (e.g. "dns", "static")
    pub discovery: Option<String>,

    /// DNS server for DNS discovery
    pub dns_server: Option<String>,

    /// DNS domain for DNS discovery
    pub dns_domain: Option<String>,

    /// DNS search for DNS discovery
    pub dns_search: Option<String>,

    /// How frequently to update the upstream server list
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub update_frequency: Option<Duration>,

    /// Load balancing algorithm: "round_robin", "least_conn" (the
    /// backend with the fewest requests in flight for its weight),
    /// "sticky:<cookie>" (a client stays on its backend, by a cookie the
    /// proxy sets), or "hash:<type>[:<key>]" such as
    /// "hash:cookie:session_id"
    pub algo: Option<String>,

    /// Send a request to a backend all the same when none of them is
    /// healthy (by the health check, or held back by the circuit
    /// breaker), instead of answering 503.
    pub fail_open: Option<bool>,

    /// Linearly ramp a backend's weight from 10% to 100% over this duration
    /// after it recovers from a health-check failure or open circuit breaker,
    /// or is newly discovered after startup. Default `none` (full weight).
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub slow_start: Option<Duration>,

    /// Optional HTTP `Host` header (and URI authority) sent to backends of this
    /// upstream, overriding the client's `Host` unless a location header rule
    /// replaces it.
    pub host: Option<String>,

    /// Server Name Indication for TLS connections
    pub sni: Option<String>,

    /// Whether to verify upstream TLS certificates
    pub verify_cert: Option<bool>,

    /// Health check URL to verify upstream server status
    pub health_check: Option<String>,

    /// Whether to only use IPv4 addresses
    pub ipv4_only: Option<bool>,

    /// Enable request tracing
    pub enable_tracer: Option<bool>,

    /// Enable backend stats
    pub enable_backend_stats: Option<bool>,

    /// Failure status codes for backend stats
    /// Format: "400,500,502,503,504"
    pub backend_failure_status_code: Option<String>,

    /// Maximum number of consecutive failures required to trip the circuit breaker
    pub circuit_break_max_consecutive_failures: Option<u32>,

    /// Maximum failure rate (percentage, 0 to 100) required to trip the circuit breaker
    pub circuit_break_max_failure_percent: Option<u16>,

    /// Minimum total number of requests (within the statistics window) required
    /// before the failure rate is considered significant for circuit breaking.
    /// Prevents tripping the breaker when traffic is very low.
    pub circuit_break_min_requests_threshold: Option<u64>,

    /// The number of consecutive successes required to reset the circuit breaker to closed.
    pub circuit_break_half_open_consecutive_success_threshold: Option<u32>,

    /// The duration of the open state of the circuit breaker.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub circuit_break_open_duration: Option<Duration>,

    /// Interval for backend stats, default is 60 seconds
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub backend_stats_interval: Option<Duration>,

    /// Upstream response-header latency threshold above which a response is
    /// counted as a Slow Outlier failure in `backend_stats` / circuit breaking,
    /// without aborting the response or penalizing body streaming.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub backend_slow_threshold: Option<Duration>,

    /// Application Layer Protocol Negotiation for TLS
    pub alpn: Option<String>,

    /// Maximum number of concurrent HTTP/2 streams per upstream connection.
    /// Only takes effect when the upstream negotiates HTTP/2 (`alpn = "H2"` or
    /// `"H2H1"`, including cleartext h2c). Must be greater than zero. When unset,
    /// Pingora's default of 1 stream per connection is used.
    pub max_h2_streams: Option<usize>,

    /// Strip the standard hop-by-hop request headers (`Connection`,
    /// `Keep-Alive`, `Proxy-Connection`, `Proxy-Authenticate`,
    /// `Proxy-Authorization`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`,
    /// `HTTP2-Settings`) before the request reaches the upstream. Default
    /// `true`, which is what RFC 9110 asks of a proxy.
    pub strip_hop_by_hop: Option<bool>,

    /// Strip the extension headers named in the downstream `Connection`
    /// header. While on, a request whose `Connection` nominates `Host`, an
    /// `X-Forwarded-*` header or a pseudo-header is rejected rather than
    /// forwarded with that metadata removed. Default `true`.
    pub strip_connection_nominated: Option<bool>,

    /// Reject `Connection` nominations that are not a valid HTTP token, such
    /// as a quoted name. Only has an effect while `strip_connection_nominated`
    /// is on. Default `true`.
    pub reject_malformed_connection_nominations: Option<bool>,

    /// What to do with an HTTP/1 `Upgrade` handshake: `websocket_only`
    /// (default) forwards a valid WebSocket upgrade in normalized form and
    /// drops every other one, `preserve` forwards any upgrade request with
    /// its headers untouched (Docker attach/exec, h2c and other non-WebSocket
    /// protocols need this), `deny` forwards none.
    pub h1_upgrade: Option<String>,

    /// CA certificate(s) used to verify this upstream's server certificate
    /// instead of the system trust store: a PEM file path, base64-encoded
    /// PEM, or raw PEM, holding one or more certificates. Lets a private
    /// or self-signed backend keep `verify_cert` enabled.
    pub ca: Option<String>,

    /// The certificate this proxy presents to the upstream, for a backend
    /// that asks its clients for one (mutual TLS): a PEM file path,
    /// base64-encoded PEM, or raw PEM, the certificate first and then
    /// what leads from it to the CA. Set together with `client_key`.
    pub client_cert: Option<String>,

    /// The private key of `client_cert`, in the same forms.
    pub client_key: Option<String>,

    /// HTTP/2 flow-control window advertised per stream to this upstream
    /// (RFC 9113 §6.9.2), between 1 and 2 GiB - 1; pingora defaults to
    /// 8 MiB. Larger windows help big responses on high-latency links.
    #[serde(default, serialize_with = "serialize_byte_size")]
    pub h2_stream_window_size: Option<ByteSize>,

    /// HTTP/2 connection-level flow-control window advertised to this
    /// upstream, shared by every stream on the connection, between 1 and
    /// 2 GiB - 1; pingora defaults to 8 MiB.
    #[serde(default, serialize_with = "serialize_byte_size")]
    pub h2_connection_window_size: Option<ByteSize>,

    /// Interval for sending HTTP/2 PING frames on upstream HTTP/2 connections
    /// (`alpn = "H2"` or `"H2H1"`) to detect and evict unresponsive connections.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub h2_ping_interval: Option<Duration>,

    /// Timeout for establishing new connections
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub connection_timeout: Option<Duration>,

    /// Total timeout for the entire request/response cycle
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub total_connection_timeout: Option<Duration>,

    /// Timeout for reading response data
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub read_timeout: Option<Duration>,

    /// Timeout for idle connections in the pool
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub idle_timeout: Option<Duration>,

    /// Timeout for writing request data
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub write_timeout: Option<Duration>,

    /// TCP keepalive idle time
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub tcp_idle: Option<Duration>,

    /// TCP keepalive probe interval
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub tcp_interval: Option<Duration>,

    /// TCP keepalive user timeout
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub tcp_user_timeout: Option<Duration>,

    /// Number of TCP keepalive probes before connection is dropped
    pub tcp_probe_count: Option<usize>,

    /// TCP receive buffer size
    #[serde(default, serialize_with = "serialize_byte_size")]
    pub tcp_recv_buf: Option<ByteSize>,

    /// Enable TCP Fast Open
    pub tcp_fast_open: Option<bool>,

    /// Starts every connection to a backend with a PROXY protocol header
    /// that says which client it is made for: `v1` (a line of text) or
    /// `v2` (the binary form). For a backend that reads one
    /// (`listen ... proxy_protocol` of nginx, `accept-proxy` of HAProxy);
    /// one that does not takes the header for a broken request. Unset
    /// sends none.
    pub send_proxy_protocol: Option<String>,

    /// List of included configuration files
    pub includes: Option<Vec<String>>,

    /// Optional description/notes about this upstream
    pub remark: Option<String>,
}

fn is_valid_upstream_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ipv4) => {
            !ipv4.is_unspecified()
                && !ipv4.is_broadcast()
                && !ipv4.is_multicast()
                && !ipv4.is_link_local()
        },
        IpAddr::V6(ipv6) => {
            !ipv6.is_unspecified()
                && !ipv6.is_multicast()
                && (ipv6.segments()[0] & 0xffc0) != 0xfe80
        },
    }
}

impl Validate for UpstreamConf {
    /// Validates the upstream configuration:
    /// 1. The address list can't be empty
    /// 2. For static discovery, addresses must be valid socket addresses
    /// 3. Health check URL must be valid if specified
    /// 4. TCP probe count must not exceed maximum (16)
    /// 5. `h1_upgrade` must be one of the known policies
    fn validate(&self) -> Result<()> {
        self.validate_common(false)
    }
}

impl UpstreamConf {
    /// Validates all concrete non-empty fields on an unexpanded upstream entry
    /// whose `includes` fragments may supply `addrs` or paired TLS fields.
    pub fn validate_with_includes(&self) -> Result<()> {
        self.validate_common(true)
    }

    fn validate_common(&self, allow_includes: bool) -> Result<()> {
        // Validate address list
        self.validate_addresses_impl(allow_includes)?;

        // Validate health check URL if specified
        self.validate_health_check()?;

        // Validate TCP probe count
        self.validate_tcp_probe_count()?;

        // Validate max h2 streams
        self.validate_max_h2_streams()?;

        // Validate optional Host header override
        self.validate_host()?;

        // Validate the HTTP/1 upgrade policy name
        self.validate_h1_upgrade()?;

        // A version there is none of sent no header at all, to a backend
        // that waits for one.
        if let Some(version) = &self.send_proxy_protocol
            && !is_reference(version)
            && pingap_core::ProxyProtocolVersion::parse(version).is_none()
        {
            return Err(Error::Invalid {
                message: format!(
                    "send proxy protocol should be one of {}, got {version:?}",
                    pingap_core::PROXY_PROTOCOL_VERSIONS.join(", ")
                ),
            });
        }

        // A certificate without its key signs nothing, and a key without
        // its certificate says nothing: the upstream would be asked
        // without either, and refuse.
        if !allow_includes {
            let given = |value: &Option<String>| {
                value
                    .as_deref()
                    .is_some_and(|value| !value.trim().is_empty())
            };
            if given(&self.client_cert) != given(&self.client_key) {
                return Err(Error::Invalid {
                    message: "client_cert and client_key are set together"
                        .to_string(),
                });
            }
        }

        // Validate the custom CA bundle and the HTTP/2 flow-control windows
        self.validate_ca()?;
        self.validate_h2_window()?;

        self.validate_backend_stats_interval()?;

        // A share of the requests: one above a hundred is never reached,
        // and the rule it was to set never applied.
        if self
            .circuit_break_max_failure_percent
            .is_some_and(|percent| percent > 100)
        {
            return Err(Error::Invalid {
                message: "circuit break max failure percent should be 0 to 100"
                    .to_string(),
            });
        }

        if self.slow_start.is_some_and(|d| d.is_zero()) {
            return Err(Error::Invalid {
                message: "slow_start must be greater than zero".to_string(),
            });
        }

        if self.backend_slow_threshold.is_some_and(|d| d.is_zero()) {
            return Err(Error::Invalid {
                message: "backend_slow_threshold must be greater than zero"
                    .to_string(),
            });
        }

        if self.h2_ping_interval.is_some_and(|d| d.is_zero()) {
            return Err(Error::Invalid {
                message: "h2_ping_interval must be greater than zero"
                    .to_string(),
            });
        }

        Ok(())
    }
    fn validate_host(&self) -> Result<()> {
        let Some(host) = self.host.as_deref() else {
            return Ok(());
        };
        if is_reference(host) {
            return Ok(());
        }
        let valid = !host.trim().is_empty()
            && !host.starts_with('$')
            && !host.contains('@')
            && http::HeaderValue::from_str(host).is_ok()
            && host
                .parse::<http::uri::Authority>()
                .is_ok_and(|auth| auth.as_str() == host);
        if !valid {
            return Err(Error::Invalid {
                message: format!("upstream host {host:?} is invalid"),
            });
        }
        Ok(())
    }

    /// Determines the appropriate service discovery mechanism:
    /// - Returns configured discovery if set
    /// - Returns DNS discovery if any address contains a hostname
    /// - Returns empty string (static discovery) otherwise
    ///
    /// A `unix:/` path is not a hostname.
    pub fn guess_discovery(&self) -> String {
        // Return explicitly configured discovery if set. In lower case,
        // which is how every reader of it compares: `DNS` was no discovery
        // any of them knew, and the upstream was built as a static one.
        if let Some(discovery) = &self.discovery {
            return discovery.trim().to_ascii_lowercase();
        }

        // Check if any address contains a hostname (non-IP)
        let has_hostname = self.addrs.iter().any(|addr| {
            // `host[:port] [weight]`; an IPv6 literal with a port is
            // bracketed, a bare one has more than one colon and no port.
            let host_port = addr.split_whitespace().next().unwrap_or(addr);
            // A socket path is static, the same as an IP literal.
            if host_port.starts_with("unix:/") {
                return false;
            }
            let host = if let Some(rest) = host_port.strip_prefix('[') {
                rest.split_once(']').map_or(rest, |(host, _)| host)
            } else if host_port.matches(':').count() > 1 {
                host_port
            } else {
                host_port
                    .split_once(':')
                    .map_or(host_port, |(host, _)| host)
            };

            // If host can't be parsed as IP, it's a hostname
            host.parse::<std::net::IpAddr>().is_err()
        });

        if has_hostname {
            DNS_DISCOVERY.to_string()
        } else {
            String::new()
        }
    }

    /// The discovery has to be one this build knows. Anything else was
    /// taken for static addresses when the upstream was built, so a typo
    /// (`dsn`) resolved its hosts once at startup and never again.
    fn validate_discovery(&self) -> Result<()> {
        if self.discovery.as_deref().is_some_and(is_reference) {
            return Ok(());
        }
        let discovery = self.guess_discovery();
        if !KNOWN_DISCOVERIES.contains(&discovery.as_str()) {
            return Err(Error::Invalid {
                message: format!(
                    "upstream discovery should be one of {}, got {:?}",
                    KNOWN_DISCOVERIES[1..].join(", "),
                    self.discovery.as_deref().unwrap_or_default()
                ),
            });
        }
        // The refresh of a discovery runs every `update_frequency`; with
        // zero it never ran after the first lookup.
        if self.update_frequency.is_some_and(|value| value.is_zero())
            && matches!(
                discovery.as_str(),
                DNS_DISCOVERY
                    | SRV_DISCOVERY
                    | DOCKER_DISCOVERY
                    | HTTP_DISCOVERY
                    | CONSUL_DISCOVERY
                    | KUBERNETES_DISCOVERY
            )
        {
            return Err(Error::Invalid {
                message: format!(
                    "upstream update_frequency should be greater than 0 for {discovery} discovery"
                ),
            });
        }
        Ok(())
    }

    fn validate_remote_discovery_addresses(
        &self,
        discovery: &str,
    ) -> Result<()> {
        for addr in &self.addrs {
            if is_reference(addr) {
                continue;
            }
            let res = match discovery {
                HTTP_DISCOVERY | CONSUL_DISCOVERY => {
                    validate_http_discovery_addr(addr)
                },
                KUBERNETES_DISCOVERY => {
                    validate_kubernetes_discovery_addr(addr)
                },
                _ => Ok(()),
            };
            if let Err(err) = res {
                return Err(Error::Invalid {
                    message: format!("upstream addr({addr}): {err}"),
                });
            }
        }
        Ok(())
    }

    fn validate_addresses_impl(&self, allow_empty: bool) -> Result<()> {
        self.validate_discovery()?;
        // A transparent upstream sends each request where the request
        // itself points, and has no addresses to list.
        if !allow_empty
            && self.addrs.is_empty()
            && self.guess_discovery() != TRANSPARENT_DISCOVERY
        {
            return Err(Error::Invalid {
                message: "upstream addrs is empty".to_string(),
            });
        }

        // The weight applies to every discovery: a zero weight is a backend
        // that is never selected, and anything else after it is a typo.
        for addr in &self.addrs {
            if is_reference(addr) {
                continue;
            }
            let mut parts = addr.split_whitespace();
            if parts.next().is_none() {
                return Err(Error::Invalid {
                    message: "upstream addr is empty".to_string(),
                });
            }
            if let Some(weight) = parts.next()
                && weight
                    .parse::<usize>()
                    .ok()
                    .filter(|weight| *weight > 0)
                    .is_none()
            {
                return Err(Error::Invalid {
                    message: format!(
                        "upstream addr({addr}) weight must be a positive integer"
                    ),
                });
            }
            if parts.next().is_some() {
                return Err(Error::Invalid {
                    message: format!(
                        "upstream addr({addr}) has more than a weight after the address"
                    ),
                });
            }
        }
        self.reject_unix_addresses()?;

        let discovery = self.guess_discovery();
        if matches!(
            discovery.as_str(),
            HTTP_DISCOVERY | CONSUL_DISCOVERY | KUBERNETES_DISCOVERY
        ) {
            return self.validate_remote_discovery_addresses(&discovery);
        }

        // Only validate addresses for static discovery
        if !is_static_discovery(&discovery) {
            return Ok(());
        }

        for addr in &self.addrs {
            if is_reference(addr) {
                continue;
            }
            let parts: Vec<_> = addr.split_whitespace().collect();
            let host_port = parts[0].to_string();
            // Checked in `reject_unix_addresses`, and it is not a TCP name.
            if pingap_core::unix_socket_path(&host_port)
                .ok()
                .flatten()
                .is_some()
            {
                continue;
            }

            // `[v6]`, `[v6]:port`, a bare `v6` (more than one colon, no
            // port), `host` or `host:port`.
            let (host, has_port) =
                if let Some(rest) = host_port.strip_prefix('[') {
                    rest.split_once(']').map_or((rest, false), |(h, after)| {
                        (h, after.starts_with(':'))
                    })
                } else if host_port.matches(':').count() > 1 {
                    (host_port.as_str(), false)
                } else {
                    host_port
                        .split_once(':')
                        .map_or((host_port.as_str(), false), |(h, _)| (h, true))
                };

            if let Ok(ip) = host.parse::<IpAddr>()
                && !is_valid_upstream_ip(ip)
            {
                return Err(Error::Invalid {
                    message: format!(
                        "upstream addr({host}) is an invalid IP \
                             (unspecified, broadcast, multicast, or link-local)"
                    ),
                });
            }

            // Add default port 80 if not specified. An IPv6 literal
            // without one used to be taken as having it, for its colons,
            // and failed with `invalid port value`.
            let addr_to_check = if has_port {
                host_port.clone()
            } else if host.contains(':') {
                format!("[{host}]:80")
            } else {
                format!("{host}:80")
            };

            // Validate socket address
            addr_to_check.to_socket_addrs().map_err(|e| Error::Invalid {
                message: format!(
                    "upstream addr({addr}) is invalid: {e}, expect host, host:port or [ipv6]:port"
                ),
            })?;
        }

        Ok(())
    }

    /// A unix socket is a static backend. It has no port, so `check_port`
    /// does not apply, and it is not an IPv4 address.
    fn reject_unix_addresses(&self) -> Result<()> {
        let mut has_unix = false;
        for addr in &self.addrs {
            if is_reference(addr) {
                continue;
            }
            let Some(token) = addr.split_whitespace().next() else {
                continue;
            };
            match pingap_core::unix_socket_path(token) {
                Ok(Some(_)) => has_unix = true,
                Ok(None) => {},
                Err(message) => {
                    return Err(Error::Invalid {
                        message: format!("upstream addr({addr}) {message}"),
                    });
                },
            }
        }
        if !has_unix {
            return Ok(());
        }
        if !is_static_discovery(&self.guess_discovery()) {
            return Err(Error::Invalid {
                message: "unix socket addresses are only for static discovery"
                    .to_string(),
            });
        }
        if self.ipv4_only.unwrap_or(false) {
            return Err(Error::Invalid {
                message: "ipv4_only does not apply to a unix socket address"
                    .to_string(),
            });
        }
        if self
            .health_check
            .as_deref()
            .is_some_and(Self::health_check_overrides_port)
        {
            return Err(Error::Invalid {
                message: "check_port does not apply to a unix socket address"
                    .to_string(),
            });
        }
        Ok(())
    }

    fn validate_health_check(&self) -> Result<()> {
        let health_check = match &self.health_check {
            Some(url) if !url.is_empty() => url,
            _ => return Ok(()),
        };
        let trimmed = health_check.trim();
        if trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("off")
            || is_reference(trimmed)
        {
            return Ok(());
        }

        Url::parse(health_check).map_err(|e| Error::UrlParse {
            source: e,
            url: health_check.to_string(),
        })?;

        Ok(())
    }

    /// `check_port` sends an HTTP check to another port. A unix socket has
    /// none.
    fn health_check_overrides_port(url: &str) -> bool {
        Url::parse(url).is_ok_and(|parsed| {
            parsed.query_pairs().any(|(key, _)| key == "check_port")
        })
    }

    fn validate_tcp_probe_count(&self) -> Result<()> {
        const MAX_TCP_PROBE_COUNT: usize = 16;

        if let Some(count) = self.tcp_probe_count
            && count > MAX_TCP_PROBE_COUNT
        {
            return Err(Error::Invalid {
                message: format!(
                    "tcp probe count should be <= {MAX_TCP_PROBE_COUNT}"
                ),
            });
        }

        validate_tcp_keepalive(
            self.tcp_idle,
            self.tcp_interval,
            self.tcp_probe_count,
        )
    }

    /// The window is counted in milliseconds: one of none has no length to
    /// take a share of.
    fn validate_backend_stats_interval(&self) -> Result<()> {
        if self
            .backend_stats_interval
            .is_some_and(|interval| interval < Duration::from_millis(1))
        {
            return Err(Error::Invalid {
                message: "backend stats interval should be at least 1ms"
                    .to_string(),
            });
        }
        Ok(())
    }

    fn validate_max_h2_streams(&self) -> Result<()> {
        if let Some(max_h2_streams) = self.max_h2_streams
            && max_h2_streams == 0
        {
            return Err(Error::Invalid {
                message: "max h2 streams should be greater than 0".to_string(),
            });
        }

        Ok(())
    }

    fn validate_h1_upgrade(&self) -> Result<()> {
        if let Some(policy) = &self.h1_upgrade
            && !is_reference(policy)
            && !H1_UPGRADE_POLICIES.contains(&policy.to_lowercase().as_str())
        {
            return Err(Error::Invalid {
                message: format!(
                    "h1 upgrade should be one of {}, got {policy:?}",
                    H1_UPGRADE_POLICIES.join(", ")
                ),
            });
        }

        Ok(())
    }

    fn validate_ca(&self) -> Result<()> {
        if let Some(ca) = &self.ca
            && !is_reference(ca)
        {
            validate_cert(ca).map_err(|e| Error::Invalid {
                message: format!("upstream ca is invalid: {e}"),
            })?;
        }
        Ok(())
    }

    fn validate_h2_window(&self) -> Result<()> {
        // RFC 9113 §6.9.2: a flow-control window cannot exceed 2^31 - 1.
        for (name, value) in [
            ("h2 stream window size", self.h2_stream_window_size),
            ("h2 connection window size", self.h2_connection_window_size),
        ] {
            if let Some(size) = value
                && !(1..=H2_MAX_WINDOW_SIZE).contains(&size.as_u64())
            {
                return Err(Error::Invalid {
                    message: format!("{name} should be between 1 and 2GiB - 1"),
                });
            }
        }

        Ok(())
    }

    fn tls_files(&self) -> Vec<(&'static str, std::path::PathBuf)> {
        collect_tls_file_paths(&[
            ("ca", self.ca.as_deref()),
            ("client_cert", self.client_cert.as_deref()),
            ("client_key", self.client_key.as_deref()),
        ])
    }

    /// Whether any of `ca`, `client_cert`, or `client_key` names an existing
    /// file on disk. When true, [`Hashable::hash_key`] changes with the file's
    /// contents even when the configuration document itself is unchanged.
    pub fn reads_tls_files(&self) -> bool {
        !self.tls_files().is_empty()
    }

    /// Hashes the contents of any on-disk `ca`, `client_cert`, or `client_key`
    /// files, returning `None` when none of those fields names an existing file.
    pub fn tls_files_hash(&self) -> Option<u64> {
        hash_labeled_tls_files(&self.tls_files())
    }

    /// Hashes the contents of any on-disk `client_cert` or `client_key` files,
    /// returning `None` when neither names an existing file.
    pub fn client_tls_files_hash(&self) -> Option<u64> {
        let files = collect_tls_file_paths(&[
            ("client_cert", self.client_cert.as_deref()),
            ("client_key", self.client_key.as_deref()),
        ]);
        hash_labeled_tls_files(&files)
    }

    /// Returns the hash key of this upstream's policy (`discovery` normalized
    /// via `guess_discovery`, excluding `addrs` and `remark`).
    pub fn policy_hash_key(&self) -> String {
        let mut policy = self.clone();
        policy.discovery = Some(self.guess_discovery());
        policy.addrs.clear();
        policy.remark = None;
        policy.hash_key()
    }
}

impl Hashable for UpstreamConf {
    fn hash_key(&self) -> String {
        let mut hasher = DefaultHasher::new();
        self.hash(&mut hasher);
        for (label, path) in self.tls_files() {
            label.hash(&mut hasher);
            path.hash(&mut hasher);
            hash_file_contents(&path, &mut hasher);
        }
        format!("{:x}", hasher.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::{Hashable, UpstreamConf, Validate};
    use bytesize::ByteSize;
    use pingap_util::base64_encode;
    use pretty_assertions::assert_eq;
    use std::time::Duration;

    #[test]
    fn test_upstream_conf_guess_discovery() {
        let guess = |addrs: &[&str]| {
            UpstreamConf {
                addrs: addrs.iter().map(|addr| addr.to_string()).collect(),
                ..Default::default()
            }
            .guess_discovery()
        };
        // IP literals, with or without port and weight, are static.
        assert_eq!("", guess(&["127.0.0.1:8080", "127.0.0.1 10"]));
        assert_eq!("", guess(&["[::1]:8080 2", "[::1]", "2001:db8::1"]));
        assert_eq!("", guess(&["unix:/var/run/app.sock 2"]));
        assert_eq!("dns", guess(&["unix:/var/run/app.sock", "api"]));
        // A name anywhere means DNS.
        assert_eq!("dns", guess(&["127.0.0.1:8080", "api:8080"]));
        assert_eq!("dns", guess(&["api"]));
        // An explicit choice always wins.
        let conf = UpstreamConf {
            addrs: vec!["api:8080".to_string()],
            discovery: Some("static".to_string()),
            ..Default::default()
        };
        assert_eq!("static", conf.guess_discovery());
    }

    #[test]
    fn test_upstream_conf_addr_weight() {
        for (addr, message) in [
            ("127.0.0.1:8080 0", "weight must be a positive integer"),
            ("127.0.0.1:8080 x", "weight must be a positive integer"),
            (
                "127.0.0.1:8080 1 2",
                "has more than a weight after the address",
            ),
        ] {
            let conf = UpstreamConf {
                addrs: vec![addr.to_string()],
                ..Default::default()
            };
            let err = conf.validate().expect_err(addr).to_string();
            assert_eq!(true, err.contains(message), "{addr}: {err}");
        }
        // The weight is checked for every discovery, not only static.
        let conf = UpstreamConf {
            addrs: vec!["api:8080 0".to_string()],
            discovery: Some("dns".to_string()),
            ..Default::default()
        };
        assert_eq!(true, conf.validate().is_err());
        let conf = UpstreamConf {
            addrs: vec![
                "[::1]:8080 3".to_string(),
                "127.0.0.1:8080".to_string(),
            ],
            ..Default::default()
        };
        assert_eq!(true, conf.validate().is_ok());
    }

    #[test]
    fn test_upstream_unix_socket() {
        let conf = |discovery: Option<&str>, addrs: &[&str]| UpstreamConf {
            addrs: addrs.iter().map(|addr| addr.to_string()).collect(),
            discovery: discovery.map(|value| value.to_string()),
            ..Default::default()
        };
        let error = |upstream: &UpstreamConf| {
            upstream
                .validate()
                .err()
                .map(|err| err.to_string())
                .unwrap_or_default()
        };

        #[cfg(unix)]
        {
            assert_eq!("", error(&conf(None, &["unix:/var/run/app.sock 2"])));
            assert_eq!(
                "",
                error(&conf(
                    Some("static"),
                    &["127.0.0.1:8080", "unix:/var/run/app.sock"]
                ))
            );
            assert_eq!(
                "Invalid error unix socket addresses are only for static discovery",
                error(&conf(Some("dns"), &["unix:/var/run/app.sock"]))
            );
            assert_eq!(
                "Invalid error unix socket addresses are only for static discovery",
                error(&conf(Some("docker"), &["unix:/var/run/docker.sock"]))
            );
            assert_eq!(
                "Invalid error unix socket addresses are only for static discovery",
                error(&conf(Some("srv"), &["unix:/var/run/app.sock"]))
            );
        }
        #[cfg(not(unix))]
        assert!(
            error(&conf(None, &["unix:/var/run/app.sock"]))
                .contains("unix sockets are not available on this build")
        );

        assert_eq!(
            "Invalid error upstream addr(unix:@app) abstract unix sockets are not supported",
            error(&conf(None, &["unix:@app"]))
        );
        // A space already separates the weight, so the path check never
        // sees one. The address is still refused.
        assert_eq!(
            "Invalid error upstream addr(unix:/tmp/my app.sock) weight must be a positive integer",
            error(&conf(None, &["unix:/tmp/my app.sock"]))
        );
        #[cfg(unix)]
        {
            let mut ipv4 = conf(Some("static"), &["unix:/var/run/app.sock"]);
            ipv4.ipv4_only = Some(true);
            assert_eq!(
                "Invalid error ipv4_only does not apply to a unix socket address",
                error(&ipv4)
            );
            let mut checked = conf(Some("static"), &["unix:/var/run/app.sock"]);
            checked.health_check =
                Some("http://backend/ping?check_port=8081".to_string());
            assert_eq!(
                "Invalid error check_port does not apply to a unix socket address",
                error(&checked)
            );
            // A check on the socket itself is fine.
            checked.health_check = Some("http://backend/ping".to_string());
            assert_eq!("", error(&checked));
        }
    }

    #[test]
    fn test_upstream_conf() {
        let mut conf = UpstreamConf::default();

        let result = conf.validate();
        assert_eq!(true, result.is_err());
        assert_eq!(
            "Invalid error upstream addrs is empty",
            result.expect_err("").to_string()
        );

        conf.addrs = vec!["127.0.0.1".to_string(), "github".to_string()];
        conf.discovery = Some("static".to_string());
        let result = conf.validate();
        assert_eq!(true, result.is_err());
        let message = result.expect_err("").to_string();
        assert_eq!(
            true,
            message.starts_with("Invalid error upstream addr(github) is invalid: failed to lookup address information"),
            "{message}"
        );

        conf.addrs = vec!["127.0.0.1".to_string(), "github.com".to_string()];
        conf.health_check = Some("http:///".to_string());
        let result = conf.validate();
        assert_eq!(true, result.is_err());
        assert_eq!(
            "Url parse error empty host, http:///",
            result.expect_err("").to_string()
        );

        conf.health_check = Some("http://github.com/".to_string());
        let result = conf.validate();
        assert_eq!(true, result.is_ok());

        conf.addrs = vec!["127.0.0.1:8080".to_string()];
        for hc in [
            "none",
            "off",
            " NONE ",
            "udp://127.0.0.1:5353?send=PING&expect=PONG",
        ] {
            conf.health_check = Some(hc.to_string());
            assert_eq!(true, conf.validate().is_ok(), "health_check={hc:?}");
        }
        conf.health_check = Some("not-a-url".to_string());
        assert_eq!(true, conf.validate().is_err());
    }

    /// Regression: the validation let through what the upstream is not
    /// built as - an unknown discovery, a refresh interval of zero - and
    /// refused what it is built from. (The building itself is tested in
    /// `pingap-upstream`.)
    #[test]
    fn test_upstream_discovery_is_validated() {
        let conf = |discovery: Option<&str>, addrs: &[&str]| UpstreamConf {
            addrs: addrs.iter().map(|addr| addr.to_string()).collect(),
            discovery: discovery.map(|value| value.to_string()),
            ..Default::default()
        };
        let error = |conf: &UpstreamConf| {
            conf.validate()
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default()
        };

        // A discovery nothing knows was built as static addresses.
        assert_eq!(
            "Invalid error upstream discovery should be one of static, dns, srv, docker, http, consul, kubernetes, transparent, got \"dsn\"",
            error(&conf(Some("dsn"), &["example.com:80"]))
        );
        // Case is not what tells them apart.
        let upper = conf(Some("DNS"), &["example.com:80"]);
        assert_eq!("", error(&upper));
        assert_eq!("dns", upper.guess_discovery());
        for discovery in ["static", "dns", "docker", "transparent", ""] {
            assert_eq!(
                "",
                error(&conf(Some(discovery), &["127.0.0.1:80"])),
                "{discovery}"
            );
        }
        for (discovery, addr) in [
            ("http", "http://127.0.0.1:8080/endpoints 2"),
            (
                "consul",
                "http://127.0.0.1:8500/v1/health/service/api?passing=true",
            ),
            ("kubernetes", "prod/api:8080"),
            (
                "kubernetes",
                "https://k8s.internal:6443/apis/discovery.k8s.io/v1/namespaces/prod/endpointslices?port_name=http",
            ),
        ] {
            assert_eq!(
                "",
                error(&conf(Some(discovery), &[addr])),
                "{discovery}"
            );
            let mut zero_freq = conf(Some(discovery), &[addr]);
            zero_freq.update_frequency = Some(Duration::ZERO);
            assert_eq!(
                format!(
                    "Invalid error upstream update_frequency should be greater than 0 for {discovery} discovery"
                ),
                error(&zero_freq)
            );
        }
        assert_eq!(
            true,
            error(&conf(Some("http"), &["not-a-url"]))
                .contains("upstream addr(not-a-url)")
        );
        assert_eq!(
            true,
            error(&conf(Some("consul"), &["ftp://bad.consul/svc"]))
                .contains("http or https")
        );
        assert_eq!(
            true,
            error(&conf(Some("kubernetes"), &["prod/api:0"]))
                .contains("port is invalid")
        );
        // By the `SRV` records of a name, which has no port of its own.
        assert_eq!("", error(&conf(Some("srv"), &["_http._tcp.api.internal"])));
        let mut srv = conf(Some("srv"), &["_http._tcp.api.internal"]);
        srv.update_frequency = Some(Duration::ZERO);
        assert_eq!(
            "Invalid error upstream update_frequency should be greater than 0 for srv discovery",
            error(&srv)
        );

        // A refresh interval of zero never refreshed.
        let mut never = conf(Some("dns"), &["example.com:80"]);
        never.update_frequency = Some(Duration::ZERO);
        assert_eq!(
            "Invalid error upstream update_frequency should be greater than 0 for dns discovery",
            error(&never)
        );
        never.update_frequency = Some(Duration::from_secs(30));
        assert_eq!("", error(&never));
        // Static addresses are not refreshed, whatever it says.
        let mut fixed = conf(None, &["127.0.0.1:80"]);
        fixed.update_frequency = Some(Duration::ZERO);
        assert_eq!("", error(&fixed));

        // A transparent upstream has no addresses to give.
        assert_eq!("", error(&conf(Some("transparent"), &[])));
        assert_eq!(
            "Invalid error upstream addrs is empty",
            error(&conf(None, &[]))
        );

        // An IPv6 address without a port gets the default one like any
        // other host, and a bad address is named.
        for addr in ["[::1]", "::1", "[::1]:8080", "127.0.0.1", "127.0.0.1:80"]
        {
            assert_eq!("", error(&conf(Some("static"), &[addr])), "{addr}");
        }
        let message = error(&conf(Some("static"), &["127.0.0.1:port"]));
        assert_eq!(
            true,
            message.starts_with(
                "Invalid error upstream addr(127.0.0.1:port) is invalid: "
            ),
            "{message}"
        );
    }

    /// Regression: a stats window of less than a millisecond was taken,
    /// and the estimate that divides by it took the process down.
    #[test]
    fn test_upstream_backend_stats_interval() {
        let conf = |interval: &str| {
            toml::from_str::<UpstreamConf>(&format!(
                "addrs = [\"127.0.0.1:8080\"]\nenable_backend_stats = true\nbackend_stats_interval = \"{interval}\"\n"
            ))
            .unwrap()
        };
        for interval in ["0s", "500us"] {
            let err = conf(interval).validate().expect_err(interval);
            assert_eq!(
                true,
                err.to_string().contains("backend stats interval"),
                "{err}"
            );
        }
        for interval in ["1ms", "10s"] {
            assert_eq!(true, conf(interval).validate().is_ok(), "{interval}");
        }

        // A percentage is one.
        let percent = |value: u16| {
            toml::from_str::<UpstreamConf>(&format!(
                "addrs = [\"127.0.0.1:8080\"]\ncircuit_break_max_failure_percent = {value}\n"
            ))
            .unwrap()
            .validate()
        };
        assert_eq!(true, percent(100).is_ok());
        assert_eq!(true, percent(0).is_ok());
        assert_eq!(
            true,
            percent(101)
                .expect_err("101")
                .to_string()
                .contains("0 to 100")
        );
    }

    #[test]
    fn test_upstream_max_h2_streams() {
        // Parse from TOML
        let conf: UpstreamConf = toml::from_str(
            r#"
addrs = ["127.0.0.1:8080"]
alpn = "H2"
max_h2_streams = 100
"#,
        )
        .unwrap();
        assert_eq!(Some(100), conf.max_h2_streams);
        assert_eq!(true, conf.validate().is_ok());

        // Round-trip through serialization
        let toml = toml::to_string(&conf).unwrap();
        assert_eq!(true, toml.contains("max_h2_streams = 100"));
        let restored: UpstreamConf = toml::from_str(&toml).unwrap();
        assert_eq!(Some(100), restored.max_h2_streams);

        // Absent by default
        let conf = UpstreamConf {
            addrs: vec!["127.0.0.1:8080".to_string()],
            ..Default::default()
        };
        assert_eq!(None, conf.max_h2_streams);
        assert_eq!(true, conf.validate().is_ok());

        // Zero is rejected
        let conf = UpstreamConf {
            addrs: vec!["127.0.0.1:8080".to_string()],
            max_h2_streams: Some(0),
            ..Default::default()
        };
        let result = conf.validate();
        assert_eq!(true, result.is_err());
        assert_eq!(
            "Invalid error max h2 streams should be greater than 0",
            result.expect_err("").to_string()
        );
    }

    #[test]
    fn test_upstream_ca_and_h2_window() {
        // spellchecker:off
        let pem = r#"-----BEGIN CERTIFICATE-----
MIIEljCCAv6gAwIBAgIQeYUdeFj3gpzhQes3aGaMZTANBgkqhkiG9w0BAQsFADCB
pTEeMBwGA1UEChMVbWtjZXJ0IGRldmVsb3BtZW50IENBMT0wOwYDVQQLDDR4aWVz
aHV6aG91QHhpZXNodXpob3VzLU1hY0Jvb2stQWlyLmxvY2FsICjosKLmoJHmtLIp
MUQwQgYDVQQDDDtta2NlcnQgeGllc2h1emhvdUB4aWVzaHV6aG91cy1NYWNCb29r
LUFpci5sb2NhbCAo6LCi5qCR5rSyKTAeFw0yMzA5MjQxMzA1MjdaFw0yNTEyMjQx
MzA1MjdaMGgxJzAlBgNVBAoTHm1rY2VydCBkZXZlbG9wbWVudCBjZXJ0aWZpY2F0
ZTE9MDsGA1UECww0eGllc2h1emhvdUB4aWVzaHV6aG91cy1NYWNCb29rLUFpci5s
b2NhbCAo6LCi5qCR5rSyKTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB
ALuJ8lYEj9uf4iE9hguASq7re87Np+zJc2x/eqr1cR/SgXRStBsjxqI7i3xwMRqX
AuhAnM6ktlGuqidl7D9y6AN/UchqgX8AetslRJTpCcEDfL/q24zy0MqOS0FlYEgh
s4PIjWsSNoglBDeaIdUpN9cM/64IkAAtHndNt2p2vPfjrPeixLjese096SKEnZM/
xBdWF491hx06IyzjtWKqLm9OUmYZB9d/gDGnDsKpqClw8m95opKD4TBHAoE//WvI
m1mZnjNTNR27vVbmnc57d2Lx2Ib2eqJG5zMsP2hPBoqS8CKEwMRFLHAcclNkI67U
kcSEGaWgr15QGHJPN/FtjDsCAwEAAaN+MHwwDgYDVR0PAQH/BAQDAgWgMBMGA1Ud
JQQMMAoGCCsGAQUFBwMBMB8GA1UdIwQYMBaAFJo0y9bYUM/OuenDjsJ1RyHJfL3n
MDQGA1UdEQQtMCuCBm1lLmRldoIJbG9jYWxob3N0hwR/AAABhxAAAAAAAAAAAAAA
AAAAAAABMA0GCSqGSIb3DQEBCwUAA4IBgQAlQbow3+4UyQx+E+J0RwmHBltU6i+K
soFfza6FWRfAbTyv+4KEWl2mx51IfHhJHYZvsZqPqGWxm5UvBecskegDExFMNFVm
O5QixydQzHHY2krmBwmDZ6Ao88oW/qw4xmMUhzKAZbsqeQyE/uiUdyI4pfDcduLB
rol31g9OFsgwZrZr0d1ZiezeYEhemnSlh9xRZW3veKx9axgFttzCMmWdpGTCvnav
ZVc3rB+KBMjdCwsS37zmrNm9syCjW1O5a1qphwuMpqSnDHBgKWNpbsgqyZM0oyOc
9Bkja+BV5wFO+4zH5WtestcrNMeoQ83a5lI0m42u/bUEJ/T/5BQBSFidNuvS7Ylw
IZpXa00xvlnm1BOHOfRI4Ehlfa5jmfcdnrGkQLGjiyygQtKcc7rOXGK+mSeyxwhs
sIARwslSQd4q0dbYTPKvvUHxTYiCv78vQBAsE15T2GGS80pAFDBW9vOf3upANvOf
EHjKf0Dweb4ppL4ddgeAKU5V0qn76K2fFaE=
-----END CERTIFICATE-----"#;
        // spellchecker:on

        // A PEM bundle (raw or base64) and the two windows parse, validate
        // and round-trip through TOML.
        let conf: UpstreamConf = toml::from_str(&format!(
            r#"
addrs = ["127.0.0.1:8080"]
ca = "{}"
h2_stream_window_size = "1mib"
h2_connection_window_size = "16mib"
"#,
            base64_encode(pem)
        ))
        .unwrap();
        assert_eq!(true, conf.ca.is_some());
        assert_eq!(Some(ByteSize::mib(1)), conf.h2_stream_window_size);
        assert_eq!(Some(ByteSize::mib(16)), conf.h2_connection_window_size);
        assert_eq!(true, conf.validate().is_ok());
        let toml = toml::to_string(&conf).unwrap();
        assert_eq!(true, toml.contains("h2_stream_window_size = \"1 MiB\""));
        let restored: UpstreamConf = toml::from_str(&toml).unwrap();
        assert_eq!(conf.ca, restored.ca);
        assert_eq!(
            conf.h2_connection_window_size,
            restored.h2_connection_window_size
        );

        // Absent by default: system trust store and pingora's window sizes.
        let conf = UpstreamConf {
            addrs: vec!["127.0.0.1:8080".to_string()],
            ..Default::default()
        };
        assert_eq!(None, conf.ca);
        assert_eq!(None, conf.h2_stream_window_size);
        assert_eq!(None, conf.h2_connection_window_size);
        assert_eq!(true, conf.validate().is_ok());

        // Something that is not a certificate is rejected up front.
        let conf = UpstreamConf {
            addrs: vec!["127.0.0.1:8080".to_string()],
            ca: Some("not a certificate".to_string()),
            ..Default::default()
        };
        let err = conf.validate().unwrap_err().to_string();
        assert_eq!(true, err.contains("upstream ca is invalid"), "{err}");

        // Windows must stay within RFC 9113's 2^31 - 1 limit and be non-zero.
        let conf = UpstreamConf {
            addrs: vec!["127.0.0.1:8080".to_string()],
            h2_stream_window_size: Some(ByteSize::b(0)),
            ..Default::default()
        };
        let err = conf.validate().unwrap_err().to_string();
        assert_eq!(
            true,
            err.contains("h2 stream window size should be between"),
            "{err}"
        );
        let conf = UpstreamConf {
            addrs: vec!["127.0.0.1:8080".to_string()],
            h2_connection_window_size: Some(ByteSize::gib(2)),
            ..Default::default()
        };
        let err = conf.validate().unwrap_err().to_string();
        assert_eq!(
            true,
            err.contains("h2 connection window size should be between"),
            "{err}"
        );
    }

    #[test]
    fn test_upstream_slow_threshold_and_h2_ping_interval() {
        let conf: UpstreamConf = toml::from_str(
            r#"
addrs = ["127.0.0.1:8080"]
alpn = "H2"
backend_slow_threshold = "500ms"
h2_ping_interval = "15s"
"#,
        )
        .unwrap();
        assert_eq!(
            Some(Duration::from_millis(500)),
            conf.backend_slow_threshold
        );
        assert_eq!(Some(Duration::from_secs(15)), conf.h2_ping_interval);
        assert_eq!(true, conf.validate().is_ok());

        let toml = toml::to_string(&conf).unwrap();
        assert_eq!(true, toml.contains("backend_slow_threshold = \"500ms\""));
        assert_eq!(true, toml.contains("h2_ping_interval = \"15s\""));
        let restored: UpstreamConf = toml::from_str(&toml).unwrap();
        assert_eq!(
            conf.backend_slow_threshold,
            restored.backend_slow_threshold
        );
        assert_eq!(conf.h2_ping_interval, restored.h2_ping_interval);

        // Absent by default.
        let base = UpstreamConf {
            addrs: vec!["127.0.0.1:8080".to_string()],
            ..Default::default()
        };
        assert_eq!(None, base.backend_slow_threshold);
        assert_eq!(None, base.h2_ping_interval);
        assert_eq!(true, base.validate().is_ok());

        // Policy hash key reflects both fields so hot reload triggers rebuild.
        let mut with_slow = base.clone();
        with_slow.backend_slow_threshold = Some(Duration::from_millis(500));
        assert_ne!(base.policy_hash_key(), with_slow.policy_hash_key());

        let mut with_ping = base.clone();
        with_ping.h2_ping_interval = Some(Duration::from_secs(15));
        assert_ne!(base.policy_hash_key(), with_ping.policy_hash_key());

        // Zero duration is rejected for both fields.
        let zero_slow = UpstreamConf {
            addrs: vec!["127.0.0.1:8080".to_string()],
            backend_slow_threshold: Some(Duration::ZERO),
            ..Default::default()
        };
        assert_eq!(
            "Invalid error backend_slow_threshold must be greater than zero",
            zero_slow.validate().unwrap_err().to_string()
        );

        let zero_ping = UpstreamConf {
            addrs: vec!["127.0.0.1:8080".to_string()],
            h2_ping_interval: Some(Duration::ZERO),
            ..Default::default()
        };
        assert_eq!(
            "Invalid error h2_ping_interval must be greater than zero",
            zero_ping.validate().unwrap_err().to_string()
        );
    }

    #[test]
    fn test_upstream_send_proxy_protocol() {
        let conf: UpstreamConf = toml::from_str(
            r#"
addrs = ["127.0.0.1:8080"]
send_proxy_protocol = "v2"
"#,
        )
        .unwrap();
        assert_eq!(Some("v2".to_string()), conf.send_proxy_protocol);
        assert_eq!(true, conf.validate().is_ok());
        let toml = toml::to_string(&conf).unwrap();
        assert_eq!(true, toml.contains("send_proxy_protocol = \"v2\""));

        let with = |version: Option<&str>| UpstreamConf {
            addrs: vec!["127.0.0.1:8080".to_string()],
            send_proxy_protocol: version.map(str::to_string),
            ..Default::default()
        };
        // none by default, and the name in any case
        assert_eq!(true, with(None).validate().is_ok());
        assert_eq!(true, with(Some("v1")).validate().is_ok());
        assert_eq!(true, with(Some("V2")).validate().is_ok());
        // A version there is none of is refused: it sent no header, to a
        // backend that was set to wait for one.
        for other in ["", "true", "2", "v3"] {
            assert_eq!(
                format!(
                    "Invalid error send proxy protocol should be one of v1, v2, got {other:?}"
                ),
                with(Some(other)).validate().unwrap_err().to_string()
            );
        }
    }

    #[test]
    fn test_upstream_request_header_policy() {
        // The legacy passthrough recipe parses, validates and round-trips.
        let conf: UpstreamConf = toml::from_str(
            r#"
addrs = ["127.0.0.1:8080"]
strip_hop_by_hop = false
strip_connection_nominated = false
reject_malformed_connection_nominations = false
h1_upgrade = "preserve"
"#,
        )
        .unwrap();
        assert_eq!(Some(false), conf.strip_hop_by_hop);
        assert_eq!(Some(false), conf.strip_connection_nominated);
        assert_eq!(Some(false), conf.reject_malformed_connection_nominations);
        assert_eq!(Some("preserve".to_string()), conf.h1_upgrade);
        assert_eq!(true, conf.validate().is_ok());
        let toml = toml::to_string(&conf).unwrap();
        assert_eq!(true, toml.contains("h1_upgrade = \"preserve\""));
        let restored: UpstreamConf = toml::from_str(&toml).unwrap();
        assert_eq!(Some(false), restored.strip_hop_by_hop);

        // Absent by default, so pingora's standards-oriented policy applies.
        let conf = UpstreamConf {
            addrs: vec!["127.0.0.1:8080".to_string()],
            ..Default::default()
        };
        assert_eq!(None, conf.strip_hop_by_hop);
        assert_eq!(None, conf.h1_upgrade);
        assert_eq!(true, conf.validate().is_ok());

        // Case does not matter for the policy name.
        let conf = UpstreamConf {
            addrs: vec!["127.0.0.1:8080".to_string()],
            h1_upgrade: Some("WebSocket_Only".to_string()),
            ..Default::default()
        };
        assert_eq!(true, conf.validate().is_ok());

        // An unknown policy is refused with the accepted names spelled out.
        let conf = UpstreamConf {
            addrs: vec!["127.0.0.1:8080".to_string()],
            h1_upgrade: Some("tcp".to_string()),
            ..Default::default()
        };
        let result = conf.validate();
        assert_eq!(true, result.is_err());
        assert_eq!(
            "Invalid error h1 upgrade should be one of websocket_only, preserve, deny, got \"tcp\"",
            result.expect_err("").to_string()
        );
    }

    #[test]
    fn test_upstream_invalid_ip() {
        let invalid_addrs = vec![
            "0.0.0.0:80",
            "255.255.255.255:80",
            "224.0.0.1:80",
            "169.254.1.1:80",
            "[::]:80",
            "[ff02::1]:80",
            "[fe80::1]:80",
        ];
        for addr in invalid_addrs {
            let conf = UpstreamConf {
                addrs: vec![addr.to_string()],
                discovery: Some("static".to_string()),
                ..Default::default()
            };
            let result = conf.validate();
            assert!(
                result.is_err(),
                "{addr} should be rejected as invalid upstream IP"
            );
            assert!(
                result.unwrap_err().to_string().contains("invalid IP"),
                "{addr} error should mention invalid IP"
            );
        }

        let valid_addrs =
            vec!["127.0.0.1:80", "192.168.1.1:80", "10.0.0.1:8080"];
        for addr in valid_addrs {
            let conf = UpstreamConf {
                addrs: vec![addr.to_string()],
                discovery: Some("static".to_string()),
                ..Default::default()
            };
            let result = conf.validate();
            assert!(
                result.is_ok(),
                "{addr} should be accepted as valid upstream IP"
            );
        }
    }

    #[test]
    fn test_upstream_slow_start_conf() {
        assert_eq!(None, UpstreamConf::default().slow_start);

        let conf: UpstreamConf = toml::from_str(
            "addrs = [\"127.0.0.1:8080\"]\nslow_start = \"30s\"\n",
        )
        .unwrap();
        assert_eq!(Some(Duration::from_secs(30)), conf.slow_start);
        assert_eq!(true, conf.validate().is_ok());

        let saved = toml::to_string(&conf).unwrap();
        let restored: UpstreamConf = toml::from_str(&saved).unwrap();
        assert_eq!(Some(Duration::from_secs(30)), restored.slow_start);

        let zero = UpstreamConf {
            addrs: vec!["127.0.0.1:8080".to_string()],
            slow_start: Some(Duration::ZERO),
            ..Default::default()
        };
        assert_eq!(
            "Invalid error slow_start must be greater than zero",
            zero.validate().expect_err("").to_string()
        );
    }

    #[test]
    fn test_upstream_tls_files_hash_key() {
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        let cert_path = dir.path().join("client.pem");
        let key_path = dir.path().join("client.key");
        std::fs::write(&ca_path, "ca-v1").unwrap();
        std::fs::write(&cert_path, "cert-v1").unwrap();
        std::fs::write(&key_path, "key-v1").unwrap();

        let file_conf = UpstreamConf {
            addrs: vec!["127.0.0.1:8443".to_string()],
            sni: Some("backend.example.com".to_string()),
            ca: Some(ca_path.to_string_lossy().into_owned()),
            client_cert: Some(cert_path.to_string_lossy().into_owned()),
            client_key: Some(key_path.to_string_lossy().into_owned()),
            ..Default::default()
        };
        assert_eq!(true, file_conf.reads_tls_files());
        let h0 = file_conf.hash_key();
        let p0 = file_conf.policy_hash_key();
        let f0 = file_conf.tls_files_hash();
        let c0 = file_conf.client_tls_files_hash();
        assert_eq!(true, f0.is_some());
        assert_eq!(true, c0.is_some());

        // Rotating ca updates hash_key, policy_hash_key, and tls_files_hash,
        // while keeping client_tls_files_hash untouched.
        std::fs::write(&ca_path, "ca-v2").unwrap();
        let h1 = file_conf.hash_key();
        let p1 = file_conf.policy_hash_key();
        let f1 = file_conf.tls_files_hash();
        assert_ne!(h0, h1);
        assert_ne!(p0, p1);
        assert_ne!(f0, f1);
        assert_eq!(c0, file_conf.client_tls_files_hash());

        // Rotating client_cert updates all four hashes.
        std::fs::write(&cert_path, "cert-v2").unwrap();
        let h2 = file_conf.hash_key();
        let p2 = file_conf.policy_hash_key();
        let c2 = file_conf.client_tls_files_hash();
        assert_ne!(h1, h2);
        assert_ne!(p1, p2);
        assert_ne!(f1, file_conf.tls_files_hash());
        assert_ne!(c0, c2);

        // Rotating client_key updates all four hashes.
        std::fs::write(&key_path, "key-v2").unwrap();
        let h3 = file_conf.hash_key();
        let p3 = file_conf.policy_hash_key();
        assert_ne!(h2, h3);
        assert_ne!(p2, p3);
        assert_ne!(c2, file_conf.client_tls_files_hash());

        // Inline PEM, base64 PEM, whitespace, and non-existent paths do not read files
        // and hash deterministically without panicking.
        let inline_pem =
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
        for conf in [
            UpstreamConf {
                addrs: vec!["127.0.0.1:8443".to_string()],
                ca: Some(inline_pem.to_string()),
                client_cert: Some(base64_encode(inline_pem)),
                client_key: Some(base64_encode("inline-key")),
                ..Default::default()
            },
            UpstreamConf {
                addrs: vec!["127.0.0.1:8443".to_string()],
                ca: Some("   ".to_string()),
                client_cert: Some(
                    dir.path()
                        .join("missing-cert.pem")
                        .to_string_lossy()
                        .into(),
                ),
                client_key: Some(
                    dir.path().join("missing-key.pem").to_string_lossy().into(),
                ),
                ..Default::default()
            },
        ] {
            assert_eq!(false, conf.reads_tls_files());
            assert_eq!(None, conf.tls_files_hash());
            assert_eq!(None, conf.client_tls_files_hash());
            assert_eq!(conf.hash_key(), conf.hash_key());
            assert_eq!(conf.policy_hash_key(), conf.policy_hash_key());
        }
    }
}
