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

use super::certificate::listener_tls_files_hash;
use super::server::{
    validate_access_log, validate_ip_rule_list, validate_tls_client_auth,
    validate_tls_client_auth_syntax,
};
use super::{Error, Hashable, Result, Validate, validate_tcp_keepalive};
use crate::reference::is_reference;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::ToSocketAddrs;
use std::time::Duration;

fn validate_stream_listen_addrs(addr: &str) -> Result<()> {
    let entries: Vec<&str> = addr
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .collect();
    if entries.is_empty() {
        return Err(Error::Invalid {
            message: "stream addr is required".to_string(),
        });
    }
    for trimmed in entries {
        if is_reference(trimmed) {
            continue;
        }
        match pingap_core::unix_socket_path(trimmed) {
            Ok(Some(_)) => {},
            Ok(None) => {
                let _ = trimmed.to_socket_addrs().map_err(|e| Error::Io {
                    source: e,
                    file: addr.to_string(),
                })?;
            },
            Err(message) => {
                return Err(Error::Invalid {
                    message: format!("stream addr({trimmed}) {message}"),
                });
            },
        }
    }
    Ok(())
}

fn validate_sni_route_pattern(raw: &str) -> Result<()> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(Error::Invalid {
            message: format!("sni route pattern {raw:?} is empty or too long"),
        });
    }
    let host = trimmed.strip_prefix("*.").unwrap_or(trimmed);
    if host.is_empty() || host.contains('*') {
        return Err(Error::Invalid {
            message: format!("sni route pattern {raw:?} has invalid wildcard"),
        });
    }
    for label in host.split('.') {
        let valid = !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid {
            return Err(Error::Invalid {
                message: format!("sni route pattern {raw:?} is invalid"),
            });
        }
    }
    Ok(())
}

/// Configuration for a Layer 4 TCP / TLS SNI passthrough or UDP stream listener.
#[derive(Debug, Default, Deserialize, Clone, Serialize, PartialEq, Hash)]
pub struct StreamConf {
    /// Address to listen on: `host:port`, several separated by commas, or
    /// `unix:/absolute/path` (TCP only).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub addr: String,

    /// Transport protocol for this listener: `"tcp"` (default when omitted) or
    /// `"udp"`.
    pub protocol: Option<String>,

    /// Default upstream used for plain TCP/UDP forwarding or when a TLS SNI does
    /// not match `sni_routes` (or non-TLS traffic arrives on an SNI listener).
    pub upstream: Option<String>,

    /// Fallback upstream tried once when the selected primary upstream has no
    /// healthy backend, fails every initial dial attempt, or is unavailable.
    pub fallback_upstream: Option<String>,

    /// Optional TLS SNI passthrough routing table mapping exact domains
    /// (`api.example.com`) or single-level/suffix wildcards (`*.app.example.com`)
    /// to upstream names without terminating TLS.
    pub sni_routes: Option<BTreeMap<String, String>>,

    /// Read inbound PROXY protocol (v1 or v2) header before routing. Requires
    /// `basic.trusted_proxies` to be configured.
    pub proxy_protocol: Option<bool>,

    /// Send outbound PROXY protocol header (`v1` or `v2`) when connecting to
    /// the upstream backend.
    pub send_proxy_protocol: Option<String>,

    /// Access log format string or preset for L4 stream connection logging.
    pub access_log: Option<String>,

    /// Terminate TLS locally on this stream listener using globally configured
    /// certificates.
    pub global_certificates: Option<bool>,

    /// OpenSSL cipher list for protocols before TLS 1.3.
    /// Rejected at config validation under the rustls backend.
    pub tls_cipher_list: Option<String>,

    /// TLS 1.3 ciphersuites string (OpenSSL).
    /// Rejected at config validation under the rustls backend.
    pub tls_ciphersuites: Option<String>,

    /// Minimum TLS version to accept (e.g. "tlsv1.2").
    /// Rejected at config validation under the rustls backend.
    pub tls_min_version: Option<String>,

    /// Maximum TLS version to accept (e.g. "tlsv1.3").
    /// Rejected at config validation under the rustls backend.
    pub tls_max_version: Option<String>,

    /// Client CA certificates (PEM path, base64, or inline PEM) for mTLS on
    /// this stream listener. Needs `global_certificates = true`.
    pub tls_client_ca: Option<String>,

    /// Optional X.509 CRL(s) (PEM path, base64, or inline PEM) checked during
    /// mTLS client verification. Needs `tls_client_ca`.
    pub tls_client_crl: Option<String>,

    /// mTLS client authentication mode (`require` or `optional`). Needs
    /// `tls_client_ca`.
    pub tls_client_auth: Option<String>,

    /// Upstream TCP connect timeout for this stream (overrides upstream setting
    /// when set).
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub connect_timeout: Option<Duration>,

    /// Inactivity timeout before closing an idle bidirectional stream.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub idle_timeout: Option<Duration>,

    /// Timeout waiting for a TLS ClientHello when `sni_routes` is configured.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub sni_read_timeout: Option<Duration>,

    /// Maximum concurrent active connections (or ephemeral UDP sessions)
    /// accepted by this stream listener.
    pub max_connections: Option<usize>,

    /// Expected backend reply datagrams per ephemeral `UDP Session`
    /// (`protocol = "udp"` only). Unset keeps sessions alive until
    /// `idle_timeout`; `0` reclaims immediately after forwarding; `N` reclaims
    /// immediately once `N` reply datagrams are relayed.
    pub udp_responses: Option<u32>,

    /// Client IP/CIDR allowlist checked after optional inbound PROXY protocol.
    pub allow_ips: Option<Vec<String>>,

    /// Client IP/CIDR denylist checked after optional inbound PROXY protocol.
    pub deny_ips: Option<Vec<String>>,

    /// Number of worker threads for this stream listener.
    pub threads: Option<usize>,

    /// Enable `SO_REUSEPORT` on the listening socket(s).
    pub reuse_port: Option<bool>,

    /// TCP Fast Open queue length.
    pub tcp_fastopen: Option<usize>,

    /// TCP keepalive idle timeout.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub tcp_idle: Option<Duration>,

    /// TCP keepalive probe interval.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub tcp_interval: Option<Duration>,

    /// TCP keepalive user timeout.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub tcp_user_timeout: Option<Duration>,

    /// Number of TCP keepalive probes before dropping the connection.
    pub tcp_probe_count: Option<usize>,

    /// Storage fragment names included into this stream entry.
    pub includes: Option<Vec<String>>,

    /// Optional operator remark.
    pub remark: Option<String>,
}

impl StreamConf {
    /// Returns `true` when `protocol` selects connectionless UDP datagram
    /// forwarding (`"udp"`, case-insensitive).
    pub fn is_udp(&self) -> bool {
        self.protocol
            .as_deref()
            .is_some_and(|p| p.trim().eq_ignore_ascii_case("udp"))
    }

    /// Returns the effective `SO_REUSEPORT` setting for this stream listener.
    ///
    /// UDP listeners default to `Some(true)` so graceful restarts can bind the
    /// replacement listener concurrently; explicit `reuse_port` always wins.
    pub fn effective_reuse_port(&self) -> Option<bool> {
        if self.is_udp() {
            Some(self.reuse_port.unwrap_or(true))
        } else {
            self.reuse_port
        }
    }

    fn has_any_tls_field(&self) -> bool {
        self.global_certificates == Some(true)
            || [
                self.tls_cipher_list.as_deref(),
                self.tls_ciphersuites.as_deref(),
                self.tls_min_version.as_deref(),
                self.tls_max_version.as_deref(),
                self.tls_client_ca.as_deref(),
                self.tls_client_crl.as_deref(),
                self.tls_client_auth.as_deref(),
            ]
            .into_iter()
            .any(|v| v.is_some_and(|s| !s.trim().is_empty()))
    }

    fn validate_udp_options(&self) -> Result<()> {
        for raw in self
            .addr
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if matches!(pingap_core::unix_socket_path(raw), Ok(Some(_))) {
                return Err(Error::Invalid {
                    message:
                        "UDP stream does not support unix socket addresses"
                            .to_string(),
                });
            }
        }
        if self.sni_routes.as_ref().is_some_and(|r| !r.is_empty()) {
            return Err(Error::Invalid {
                message: "UDP stream does not support sni_routes".to_string(),
            });
        }
        if self.proxy_protocol == Some(true) {
            return Err(Error::Invalid {
                message: "UDP stream does not support inbound proxy_protocol"
                    .to_string(),
            });
        }
        if let Some(ver) = &self.send_proxy_protocol
            && !ver.trim().is_empty()
            && !is_reference(ver)
            && pingap_core::ProxyProtocolVersion::parse(ver)
                == Some(pingap_core::ProxyProtocolVersion::V1)
        {
            return Err(Error::Invalid {
                message:
                    "UDP stream only supports send_proxy_protocol = \"v2\""
                        .to_string(),
            });
        }
        if self.has_any_tls_field() {
            return Err(Error::Invalid {
                message: "UDP stream does not support TLS options".to_string(),
            });
        }
        for (name, present) in [
            ("connect_timeout", self.connect_timeout.is_some()),
            ("sni_read_timeout", self.sni_read_timeout.is_some()),
            ("tcp_fastopen", self.tcp_fastopen.is_some()),
            ("tcp_idle", self.tcp_idle.is_some()),
            ("tcp_interval", self.tcp_interval.is_some()),
            ("tcp_user_timeout", self.tcp_user_timeout.is_some()),
            ("tcp_probe_count", self.tcp_probe_count.is_some()),
        ] {
            if present {
                return Err(Error::Invalid {
                    message: format!(
                        "UDP stream does not support TCP-only option {name}"
                    ),
                });
            }
        }
        Ok(())
    }

    fn validate_protocol_common(&self, allow_includes: bool) -> Result<()> {
        if let Some(proto) = self
            .protocol
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty() && !is_reference(p))
            && !proto.eq_ignore_ascii_case("tcp")
            && !proto.eq_ignore_ascii_case("udp")
        {
            return Err(Error::Invalid {
                message: format!(
                    "protocol {proto:?} should be one of tcp, udp"
                ),
            });
        }
        if !self.is_udp() {
            if self.udp_responses.is_some()
                && (!allow_includes || self.protocol.is_some())
            {
                return Err(Error::Invalid {
                    message: "udp_responses is only supported when protocol = \"udp\""
                        .to_string(),
                });
            }
            return Ok(());
        }
        self.validate_udp_options()
    }

    pub(super) fn uses_upstream(&self, name: &str) -> bool {
        if self.upstream.as_deref().map(str::trim) == Some(name)
            || self.fallback_upstream.as_deref().map(str::trim) == Some(name)
        {
            return true;
        }
        self.sni_routes
            .as_ref()
            .is_some_and(|routes| routes.values().any(|up| up.trim() == name))
    }

    fn validate_fallback_target(
        &self,
        upstream_names: Option<&[String]>,
        allow_includes: bool,
    ) -> Result<()> {
        let Some(fallback) = self
            .fallback_upstream
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        else {
            return Ok(());
        };
        let default_upstream = self
            .upstream
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty());
        if default_upstream == Some(fallback) {
            return Err(Error::Invalid {
                message: format!(
                    "fallback_upstream({fallback}) is the upstream itself"
                ),
            });
        }
        if !allow_includes && default_upstream.is_none() {
            return Err(Error::Invalid {
                message: format!(
                    "fallback_upstream({fallback}) needs an upstream"
                ),
            });
        }
        if let Some(known) = upstream_names
            && !is_reference(fallback)
            && !known.iter().any(|item| item == fallback)
        {
            return Err(Error::Invalid {
                message: format!("upstream({fallback}) is not found"),
            });
        }
        Ok(())
    }

    fn validate_targets_common(
        &self,
        upstream_names: Option<&[String]>,
        allow_includes: bool,
    ) -> Result<()> {
        self.validate_fallback_target(upstream_names, allow_includes)?;
        let has_default = self
            .upstream
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty());
        let has_sni = self
            .sni_routes
            .as_ref()
            .is_some_and(|routes| !routes.is_empty());
        if !allow_includes && !has_default && !has_sni {
            return Err(Error::Invalid {
                message: if self.is_udp() {
                    "UDP stream requires upstream".to_string()
                } else {
                    "one of upstream or sni_routes is required".to_string()
                },
            });
        }
        if let Some(routes) = &self.sni_routes {
            for (pattern, upstream) in routes {
                validate_sni_route_pattern(pattern)?;
                if upstream.trim().is_empty() {
                    return Err(Error::Invalid {
                        message: format!(
                            "sni_routes[{pattern:?}] upstream is empty"
                        ),
                    });
                }
            }
        }
        let Some(known) = upstream_names else {
            return Ok(());
        };
        if let Some(up) =
            self.upstream.as_deref().filter(|v| !v.trim().is_empty())
            && !is_reference(up)
            && !known.iter().any(|item| item == up)
        {
            return Err(Error::Invalid {
                message: format!("upstream({up}) is not found"),
            });
        }
        for up in self.sni_routes.iter().flatten().map(|(_, v)| v.as_str()) {
            if !is_reference(up) && !known.iter().any(|item| item == up) {
                return Err(Error::Invalid {
                    message: format!("upstream({up}) is not found"),
                });
            }
        }
        Ok(())
    }

    fn validate_limits(&self) -> Result<()> {
        if self.max_connections == Some(0) {
            return Err(Error::Invalid {
                message: "max_connections should be greater than 0".to_string(),
            });
        }
        if self.threads == Some(0) {
            return Err(Error::Invalid {
                message: "threads should be greater than 0".to_string(),
            });
        }
        for (field, value) in [
            ("connect_timeout", self.connect_timeout),
            ("idle_timeout", self.idle_timeout),
            ("sni_read_timeout", self.sni_read_timeout),
        ] {
            if value == Some(Duration::ZERO) {
                return Err(Error::Invalid {
                    message: format!("{field} should be greater than 0"),
                });
            }
        }
        validate_ip_rule_list("allow_ips", self.allow_ips.as_deref())?;
        validate_ip_rule_list("deny_ips", self.deny_ips.as_deref())?;
        validate_tcp_keepalive(
            self.tcp_idle,
            self.tcp_interval,
            self.tcp_probe_count,
        )
    }

    fn validate_tls_and_logging_common(
        &self,
        allow_includes: bool,
    ) -> Result<()> {
        if allow_includes {
            validate_tls_client_auth_syntax(
                self.tls_client_auth.as_deref(),
                self.tls_client_crl.as_deref(),
            )?;
        } else {
            validate_tls_client_auth(
                self.global_certificates.unwrap_or_default(),
                self.tls_client_ca.as_deref(),
                self.tls_client_auth.as_deref(),
                self.tls_client_crl.as_deref(),
            )?;
            let has_tls_options = [
                self.tls_cipher_list.as_deref(),
                self.tls_ciphersuites.as_deref(),
                self.tls_min_version.as_deref(),
                self.tls_max_version.as_deref(),
            ]
            .into_iter()
            .any(|value| value.is_some_and(|s| !s.trim().is_empty()));
            if !self.global_certificates.unwrap_or_default() && has_tls_options
            {
                return Err(Error::Invalid {
                    message:
                        "stream TLS options need global_certificates = true"
                            .to_string(),
                });
            }
        }
        validate_access_log(
            self.access_log.as_deref().unwrap_or_default(),
            "{stream} {upstream} {result}",
        )?;
        if let Some(ver) = &self.send_proxy_protocol
            && !ver.trim().is_empty()
            && !is_reference(ver)
            && pingap_core::ProxyProtocolVersion::parse(ver).is_none()
        {
            return Err(Error::Invalid {
                message: format!(
                    "send_proxy_protocol {ver:?} should be one of {}",
                    pingap_core::PROXY_PROTOCOL_VERSIONS.join(", ")
                ),
            });
        }
        Ok(())
    }

    /// Hashes the contents of any on-disk `tls_client_ca` or `tls_client_crl`
    /// files when `global_certificates` is enabled, returning `None` otherwise.
    pub fn tls_files_hash(&self) -> Option<u64> {
        listener_tls_files_hash(
            self.global_certificates,
            self.tls_client_ca.as_deref(),
            self.tls_client_crl.as_deref(),
        )
    }

    /// Validates all concrete non-empty fields on an unexpanded stream entry
    /// whose `includes` fragments may supply `addr`, targets, or TLS listener flags.
    pub fn validate_with_includes(&self) -> Result<()> {
        self.validate_common(None, true)
    }

    /// Validates this stream entry, optionally checking referenced upstreams
    /// against the full configuration's upstream name list.
    pub fn validate_with_upstreams(
        &self,
        upstream_names: Option<&[String]>,
    ) -> Result<()> {
        self.validate_common(upstream_names, false)
    }

    fn validate_common(
        &self,
        upstream_names: Option<&[String]>,
        allow_includes: bool,
    ) -> Result<()> {
        if !allow_includes || !self.addr.trim().is_empty() {
            validate_stream_listen_addrs(&self.addr)?;
        }
        self.validate_protocol_common(allow_includes)?;
        self.validate_targets_common(upstream_names, allow_includes)?;
        self.validate_tls_and_logging_common(allow_includes)?;
        self.validate_limits()
    }
}

impl Validate for StreamConf {
    fn validate(&self) -> Result<()> {
        self.validate_with_upstreams(None)
    }
}

impl Hashable for StreamConf {}

#[cfg(test)]
mod tests {
    use super::{StreamConf, Validate};
    use pretty_assertions::assert_eq;

    #[test]
    fn test_stream_tls_access_log_and_send_proxy_protocol_validation() {
        let ok_stream: StreamConf = toml::from_str(
            r#"
addr = "127.0.0.1:9443"
upstream = "u"
global_certificates = true
tls_cipher_list = "ECDHE-RSA-AES128-GCM-SHA256"
tls_ciphersuites = "TLS_AES_128_GCM_SHA256"
tls_min_version = "tlsv1.2"
tls_max_version = "tlsv1.3"
tls_client_ca = "/etc/ca.pem"
tls_client_crl = "/etc/crl.pem"
tls_client_auth = "optional"
access_log = "json"
send_proxy_protocol = "v2"
"#,
        )
        .unwrap();
        assert_eq!(Some(true), ok_stream.global_certificates);
        assert_eq!(Some("v2".to_string()), ok_stream.send_proxy_protocol);
        assert_eq!(Some("json".to_string()), ok_stream.access_log);
        assert_eq!(true, ok_stream.validate().is_ok());

        for (extra, expected) in [
            (
                "tls_min_version = \"tlsv1.2\"",
                "stream TLS options need global_certificates = true",
            ),
            (
                "tls_max_version = \"tlsv1.3\"",
                "stream TLS options need global_certificates = true",
            ),
            (
                "tls_cipher_list = \"HIGH\"",
                "stream TLS options need global_certificates = true",
            ),
            (
                "tls_ciphersuites = \"TLS_AES_128_GCM_SHA256\"",
                "stream TLS options need global_certificates = true",
            ),
            (
                "global_certificates = true\ntls_client_crl = \"/etc/crl.pem\"",
                "tls_client_crl needs tls_client_ca",
            ),
            (
                "tls_client_ca = \"/etc/ca.pem\"",
                "tls_client_ca needs a TLS listener",
            ),
            (
                "global_certificates = true\ntls_client_ca = \"/etc/ca.pem\"\ntls_client_auth = \"bad\"",
                "tls_client_auth should be require or optional",
            ),
            ("access_log = \"stdout\"", "logs nothing of the request"),
            (
                "send_proxy_protocol = \"v3\"",
                "send_proxy_protocol \"v3\" should be one of v1, v2",
            ),
        ] {
            let stream: StreamConf = toml::from_str(&format!(
                "addr = \"127.0.0.1:9443\"\nupstream = \"u\"\n{extra}"
            ))
            .unwrap();
            let err = stream.validate().unwrap_err().to_string();
            assert!(err.contains(expected), "{extra}: {err}");
        }

        // Empty / reference send_proxy_protocol and custom stream access_log pass.
        for extra in [
            "send_proxy_protocol = \"\"",
            "send_proxy_protocol = \"$ENV:PP\"",
            "access_log = \"/var/log/stream.log {stream} {upstream} {result}\"",
        ] {
            let stream: StreamConf = toml::from_str(&format!(
                "addr = \"127.0.0.1:9443\"\nupstream = \"u\"\n{extra}"
            ))
            .unwrap();
            assert_eq!(true, stream.validate().is_ok(), "{extra}");
        }
    }
}
