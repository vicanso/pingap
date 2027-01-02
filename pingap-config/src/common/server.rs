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

use super::certificate::{listener_tls_files_hash, validate_inline_crl_pem};
use super::{
    Error, H2_MAX_WINDOW_SIZE, Result, Validate, serialize_byte_size,
    validate_tcp_keepalive,
};
use crate::reference::is_reference;
use bytesize::ByteSize;
use pingap_core::ACCESS_LOG_PRESETS;
use pingap_util::IpRules;
use serde::{Deserialize, Serialize};
use std::net::ToSocketAddrs;
use std::time::Duration;

/// Configuration for a server instance that handles incoming HTTP/HTTPS requests
#[derive(Debug, Default, Deserialize, Clone, Serialize)]
pub struct ServerConf {
    /// Address to listen on: `host:port`, several of them separated by
    /// commas, or `unix:/absolute/path`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub addr: String,

    /// Access log format string for request logging
    pub access_log: Option<String>,

    /// List of location names that this server handles
    pub locations: Option<Vec<String>>,

    /// Number of worker threads for this server instance
    pub threads: Option<usize>,

    /// OpenSSL cipher list for protocols before TLS 1.3.
    /// Rejected at config validation under the rustls backend.
    pub tls_cipher_list: Option<String>,

    /// TLS 1.3 ciphersuites string (OpenSSL).
    /// Rejected at config validation under the rustls backend.
    pub tls_ciphersuites: Option<String>,

    /// Minimum TLS version to accept (e.g. "tlsv1.2").
    /// Rejected at config validation under the rustls backend.
    pub tls_min_version: Option<String>,

    /// Maximum TLS version to use (e.g. "tlsv1.3").
    /// Rejected at config validation under the rustls backend.
    pub tls_max_version: Option<String>,

    /// The CA the certificates of clients are verified against, which
    /// makes the server ask each client for one (mutual TLS): a PEM file
    /// path, base64-encoded PEM or raw PEM, holding one or more
    /// certificates. Needs a TLS listener (`global_certificates`).
    pub tls_client_ca: Option<String>,

    /// What becomes of a client that shows no certificate, with
    /// `tls_client_ca`: `require` (the default) ends its handshake,
    /// `optional` lets it in, for a location or a plugin to tell apart.
    /// A certificate that does not verify ends the handshake in both.
    pub tls_client_auth: Option<String>,

    /// Optional X.509 CRL(s) (PEM text, file path, or base64-encoded PEM)
    /// checked during mTLS client certificate verification. Needs
    /// `tls_client_ca`.
    pub tls_client_crl: Option<String>,

    /// Whether to use global certificates instead of per-server certs
    pub global_certificates: Option<bool>,

    /// Compute the JA4 fingerprint of every TLS client from its
    /// ClientHello, for `$ja4` in headers, `{:ja4}` in the access log, and
    /// the `limit` (`tag = "ja4"`) and `ja4_restriction` plugins. Needs a
    /// TLS listener (`global_certificates`).
    pub ja4: Option<bool>,

    /// Answer `421 Misdirected Request` when the request's `Host` would
    /// select a different certificate than the TLS connection's SNI did
    /// (RFC 9110 §15.5.20). Needs a TLS listener (`global_certificates`).
    pub strict_sni: Option<bool>,

    /// Read the PROXY protocol header (version 1 or 2) a load balancer
    /// puts in front of a connection, and take the client's address
    /// from it. Only from the addresses of `basic.trusted_proxies`,
    /// which this needs: a header from anyone else is not read.
    pub proxy_protocol: Option<bool>,

    /// Pre-TLS / connection-level client IP/CIDR allowlist, evaluated after
    /// optional inbound `proxy_protocol`.
    pub allow_ips: Option<Vec<String>>,

    /// Pre-TLS / connection-level client IP/CIDR denylist (`deny` wins over
    /// `allow`), evaluated after optional inbound `proxy_protocol`.
    pub deny_ips: Option<Vec<String>>,

    /// Whether to enable HTTP/2 protocol support
    pub enabled_h2: Option<bool>,

    /// Cap on concurrent HTTP/2 streams per downstream connection. Unset
    /// keeps pingora's bounded default of 100.
    pub h2_max_concurrent_streams: Option<u32>,

    /// Largest decoded HTTP/2 request header list a client may send. Unset
    /// keeps pingora's bounded default of 64 KiB. A client whose cookies or
    /// tokens exceed it is refused at the h2 layer, so raise this
    /// deliberately rather than removing the bound.
    #[serde(default, serialize_with = "serialize_byte_size")]
    pub h2_max_header_list_size: Option<ByteSize>,

    /// Initial HTTP/2 flow-control window per stream (RFC 9113 §6.9.2),
    /// between 1 and 2 GiB - 1. Larger windows help big uploads on
    /// high-latency links.
    #[serde(default, serialize_with = "serialize_byte_size")]
    pub h2_initial_window_size: Option<ByteSize>,

    /// Initial HTTP/2 flow-control window for the whole connection, between
    /// 1 and 2 GiB - 1.
    #[serde(default, serialize_with = "serialize_byte_size")]
    pub h2_initial_connection_window_size: Option<ByteSize>,

    /// Close a downstream HTTP/2 connection that has been idle this long.
    /// Unset leaves it open, which is pingora's default.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub h2_idle_timeout: Option<Duration>,

    /// Serve HTTP/1.1 pipelined requests sequentially on one keep-alive
    /// connection (RFC 9112 §9.3.2). Off by default: pingora then answers
    /// the first request, closes the connection and drops the rest.
    pub h1_pipelining: Option<bool>,

    /// Maximum number of HTTP/1.x requests served on a single downstream
    /// keep-alive connection before closing it. Unset imposes no limit,
    /// which is pingora's default.
    pub keepalive_request_limit: Option<u32>,

    /// TCP keepalive idle timeout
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

    // downstream read timeout
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub downstream_read_timeout: Option<Duration>,

    // downstream write timeout
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub downstream_write_timeout: Option<Duration>,

    /// Minimum downstream response send rate per second (`bytes/sec`), passed
    /// to pingora `set_min_send_rate`.
    #[serde(default, serialize_with = "serialize_byte_size")]
    pub min_send_rate: Option<ByteSize>,

    /// Cap on total time spent draining unread client request bodies, passed
    /// to pingora `set_total_drain_timeout`.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub total_drain_timeout: Option<Duration>,

    /// Number of TCP keepalive probes before connection is dropped
    pub tcp_probe_count: Option<usize>,

    /// TCP Fast Open queue length (0 to disable)
    pub tcp_fastopen: Option<usize>,

    /// Enable SO_REUSEPORT to allow multiple sockets to bind to the same address and port.
    /// This is useful for load balancing across multiple worker processes.
    /// See the [man page](https://man7.org/linux/man-pages/man7/socket.7.html) for more information.
    pub reuse_port: Option<bool>,

    /// Path to expose Prometheus metrics on
    pub prometheus_metrics: Option<String>,

    /// OpenTelemetry exporter configuration
    pub otlp_exporter: Option<String>,

    /// List of configuration files to include
    pub includes: Option<Vec<String>>,

    /// List of modules to enable for this server
    pub modules: Option<Vec<String>>,

    /// Whether to enable server-timing header
    pub enable_server_timing: Option<bool>,

    /// Optional description/notes about this server
    pub remark: Option<String>,
}

/// Checks that an `access_log` is a format, a preset, or a file followed
/// by one of the two - the forms `parse_access_log_directive` of
/// `pingap-logger` reads.
///
/// Anything else is taken for a format as well, one with no placeholder in
/// it: `access_log = "stdout"`, or a file path on its own, printed that
/// very word once per request and logged nothing.
pub(super) fn validate_access_log(
    access_log: &str,
    example: &str,
) -> Result<()> {
    if is_reference(access_log.trim()) {
        return Ok(());
    }
    let is_preset = |value: &str| ACCESS_LOG_PRESETS.contains(&value);
    let format = match access_log.split_once(' ') {
        Some((_, format))
            if !access_log.starts_with('{')
                && (is_preset(format) || format.starts_with('{')) =>
        {
            format
        },
        _ => access_log,
    };
    if format.is_empty() || is_preset(format) || format.contains('{') {
        return Ok(());
    }
    Err(Error::Invalid {
        message: format!(
            "access_log {access_log:?} logs nothing of the request: expected a format such as {example:?}, one of {}, or a file path followed by either",
            ACCESS_LOG_PRESETS.join(", ")
        ),
    })
}

/// Validates mTLS client authentication fields (`tls_client_ca`,
/// `tls_client_auth`, `tls_client_crl`) against `global_certificates`.
pub(super) fn validate_tls_client_auth_syntax(
    auth: Option<&str>,
    crl: Option<&str>,
) -> Result<()> {
    fn given(value: Option<&str>) -> Option<&str> {
        value.map(str::trim).filter(|value| !value.is_empty())
    }
    let invalid = |message: &str| Error::Invalid {
        message: message.to_string(),
    };
    match given(auth) {
        None | Some("require") | Some("optional") => {},
        Some(value) if is_reference(value) => {},
        Some(_) => {
            return Err(invalid(
                "tls_client_auth should be require or optional",
            ));
        },
    }
    if let Some(crl) = given(crl)
        && pingap_util::is_pem(crl)
    {
        validate_inline_crl_pem(crl)?;
    }
    Ok(())
}

/// Validates mTLS client authentication fields (`tls_client_ca`,
/// `tls_client_auth`, `tls_client_crl`) against `global_certificates`.
pub(super) fn validate_tls_client_auth(
    global_certificates: bool,
    ca: Option<&str>,
    auth: Option<&str>,
    crl: Option<&str>,
) -> Result<()> {
    fn given(value: Option<&str>) -> Option<&str> {
        value.map(str::trim).filter(|value| !value.is_empty())
    }
    validate_tls_client_auth_syntax(auth, crl)?;
    let ca = given(ca);
    let auth = given(auth);
    let crl = given(crl);
    let invalid = |message: &str| Error::Invalid {
        message: message.to_string(),
    };
    if auth.is_some_and(|v| !is_reference(v)) && ca.is_none() {
        return Err(invalid("tls_client_auth needs tls_client_ca"));
    }
    if crl.is_some() && ca.is_none() {
        return Err(invalid("tls_client_crl needs tls_client_ca"));
    }
    if ca.is_some() && !global_certificates {
        return Err(invalid(
            "tls_client_ca needs a TLS listener (global_certificates = true)",
        ));
    }
    Ok(())
}

pub(super) fn validate_ip_rule_list(
    field: &str,
    ips: Option<&[String]>,
) -> Result<()> {
    let Some(ips) = ips else {
        return Ok(());
    };
    let concrete: Vec<&str> = ips
        .iter()
        .map(String::as_str)
        .filter(|item| !is_reference(item))
        .collect();
    IpRules::try_new(&concrete).map_err(|e| Error::Invalid {
        message: format!("{field} invalid {e}"),
    })?;
    Ok(())
}

impl Validate for ServerConf {
    fn validate(&self) -> Result<()> {
        self.validate_with_locations(&[])?;

        Ok(())
    }
}

impl ServerConf {
    /// Validates all concrete non-empty fields on an unexpanded server entry
    /// whose `includes` fragments may supply `addr` or `global_certificates`.
    pub fn validate_with_includes(&self) -> Result<()> {
        self.validate_common(&[], true)
    }

    /// Validate the options of server config.
    /// 1. Parse listen addr to socket addr.
    /// 2. Check the locations are exists.
    /// 3. Parse access log layout success.
    pub(super) fn validate_with_locations(
        &self,
        location_names: &[String],
    ) -> Result<()> {
        self.validate_common(location_names, false)
    }

    fn validate_common(
        &self,
        location_names: &[String],
        allow_includes: bool,
    ) -> Result<()> {
        if !allow_includes || !self.addr.trim().is_empty() {
            for addr in self.addr.split(',') {
                let trimmed = addr.trim();
                if is_reference(trimmed) {
                    continue;
                }
                if trimmed.is_empty() {
                    let _ = addr.to_socket_addrs().map_err(|e| Error::Io {
                        source: e,
                        file: self.addr.clone(),
                    })?;
                    continue;
                }
                match pingap_core::unix_socket_path(trimmed) {
                    Ok(Some(_)) => {},
                    Ok(None) => {
                        let _ = trimmed.to_socket_addrs().map_err(|e| {
                            Error::Io {
                                source: e,
                                file: self.addr.clone(),
                            }
                        })?;
                    },
                    Err(message) => {
                        return Err(Error::Invalid {
                            message: format!(
                                "server addr({trimmed}) {message}"
                            ),
                        });
                    },
                }
            }
        }
        if !location_names.is_empty()
            && let Some(locations) = &self.locations
        {
            for item in locations {
                if !is_reference(item) && !location_names.contains(item) {
                    return Err(Error::Invalid {
                        message: format!("location({item}) is not found"),
                    });
                }
            }
        }
        validate_access_log(
            self.access_log.as_deref().unwrap_or_default(),
            "{method} {uri} {status}",
        )?;

        self.validate_h2()?;
        validate_tcp_keepalive(
            self.tcp_idle,
            self.tcp_interval,
            self.tcp_probe_count,
        )?;
        validate_ip_rule_list("allow_ips", self.allow_ips.as_deref())?;
        validate_ip_rule_list("deny_ips", self.deny_ips.as_deref())?;
        if let Some(rate) = self.min_send_rate
            && (rate.as_u64() == 0 || usize::try_from(rate.as_u64()).is_err())
        {
            return Err(Error::Invalid {
                message: "min_send_rate should be between 1B and usize::MAX"
                    .to_string(),
            });
        }
        if self.total_drain_timeout.is_some_and(|d| d.is_zero()) {
            return Err(Error::Invalid {
                message: "total_drain_timeout should be greater than 0"
                    .to_string(),
            });
        }

        if allow_includes {
            validate_tls_client_auth_syntax(
                self.tls_client_auth.as_deref(),
                self.tls_client_crl.as_deref(),
            )?;
            return Ok(());
        }

        self.validate_client_auth()?;
        self.validate_tls_options()?;

        // The fingerprint comes from the ClientHello, which only a TLS
        // listener receives; on a plain one the option would do nothing.
        if self.ja4.unwrap_or_default()
            && !self.global_certificates.unwrap_or_default()
        {
            return Err(Error::Invalid {
                message:
                    "ja4 needs a TLS listener (global_certificates = true)"
                        .to_string(),
            });
        }

        if self.strict_sni.unwrap_or_default()
            && !self.global_certificates.unwrap_or_default()
        {
            return Err(Error::Invalid {
                message:
                    "strict_sni needs a TLS listener (global_certificates = true)"
                        .to_string(),
            });
        }

        Ok(())
    }

    /// `tls_client_ca` and `tls_client_auth`: a mode that is one of the
    /// two there are, a CA for the mode to go with, and a listener that
    /// speaks TLS. Each of the slips used to be possible only in the
    /// other direction - a server that looks protected and lets everyone
    /// in - so they are errors, not defaults.
    fn validate_client_auth(&self) -> Result<()> {
        validate_tls_client_auth(
            self.global_certificates.unwrap_or_default(),
            self.tls_client_ca.as_deref(),
            self.tls_client_auth.as_deref(),
            self.tls_client_crl.as_deref(),
        )
    }

    /// Rejects TLS cipher/version options when the listener does not terminate
    /// TLS (`global_certificates = true`).
    fn validate_tls_options(&self) -> Result<()> {
        if self.global_certificates.unwrap_or_default() {
            return Ok(());
        }
        for (field, value) in [
            ("tls_cipher_list", self.tls_cipher_list.as_deref()),
            ("tls_ciphersuites", self.tls_ciphersuites.as_deref()),
            ("tls_min_version", self.tls_min_version.as_deref()),
            ("tls_max_version", self.tls_max_version.as_deref()),
        ] {
            if value.is_some_and(|s| !s.trim().is_empty()) {
                return Err(Error::Invalid {
                    message: format!(
                        "{field} needs a TLS listener (global_certificates = true)"
                    ),
                });
            }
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

    /// The HTTP/2 knobs are forwarded to the h2 crate as SETTINGS, which
    /// does not check them itself: a zero or an oversized value would only
    /// surface as a protocol error on the first client connection.
    fn validate_h2(&self) -> Result<()> {
        if self.keepalive_request_limit == Some(0) {
            return Err(Error::Invalid {
                message: "keepalive_request_limit should be greater than 0"
                    .to_string(),
            });
        }
        if self.h2_max_concurrent_streams == Some(0) {
            return Err(Error::Invalid {
                message: "h2 max concurrent streams should be greater than 0"
                    .to_string(),
            });
        }
        if let Some(size) = self.h2_max_header_list_size
            && !(1..=u64::from(u32::MAX)).contains(&size.as_u64())
        {
            return Err(Error::Invalid {
                message:
                    "h2 max header list size should be between 1 and 4GiB - 1"
                        .to_string(),
            });
        }
        // RFC 9113 §6.9.2: a flow-control window cannot exceed 2^31 - 1.
        for (name, value) in [
            ("h2 initial window size", self.h2_initial_window_size),
            (
                "h2 initial connection window size",
                self.h2_initial_connection_window_size,
            ),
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
}

#[cfg(test)]
mod tests {
    use super::super::convert_pingap_config;
    use super::{ServerConf, Validate};
    use bytesize::ByteSize;
    use pretty_assertions::assert_eq;
    use std::time::Duration;

    #[test]
    fn test_server_conf() {
        let mut conf = ServerConf::default();
        let location_names = vec!["lo".to_string()];

        let result = conf.validate_with_locations(&location_names);
        assert_eq!(true, result.is_err());
        assert_eq!(
            "Io error invalid socket address, ",
            result.expect_err("").to_string()
        );

        conf.addr = "127.0.0.1:3001".to_string();
        conf.locations = Some(vec!["lo1".to_string()]);
        let result = conf.validate_with_locations(&location_names);
        assert_eq!(true, result.is_err());
        assert_eq!(
            "Invalid error location(lo1) is not found",
            result.expect_err("").to_string()
        );

        conf.locations = Some(vec!["lo".to_string()]);
        let result = conf.validate_with_locations(&location_names);
        assert_eq!(true, result.is_ok());

        conf.addr = "127.0.0.1:3001,unix:/tmp/pingap.sock".to_string();
        #[cfg(unix)]
        match conf.validate_with_locations(&location_names) {
            Ok(()) => {},
            Err(err) => panic!("unix listener refused: {err}"),
        }
        #[cfg(not(unix))]
        {
            let message = conf
                .validate_with_locations(&location_names)
                .expect_err("windows refuses a unix listener")
                .to_string();
            assert!(
                message
                    .contains("unix sockets are not available on this build"),
                "{message}"
            );
        }
        conf.addr = "unix:@pingap".to_string();
        let message = conf
            .validate_with_locations(&location_names)
            .expect_err("abstract socket")
            .to_string();
        assert_eq!(
            "Invalid error server addr(unix:@pingap) abstract unix sockets are not supported",
            message
        );
        conf.addr = "unix:/tmp/my pingap.sock".to_string();
        let message = conf
            .validate_with_locations(&location_names)
            .expect_err("path with a space")
            .to_string();
        assert_eq!(
            "Invalid error server addr(unix:/tmp/my pingap.sock) unix socket path contains whitespace",
            message
        );
    }

    #[test]
    fn test_server_client_auth_is_validated() {
        let server = |extra: &str| -> ServerConf {
            toml::from_str(&format!("addr = \"127.0.0.1:443\"\n{extra}"))
                .unwrap()
        };
        let error =
            |extra: &str| server(extra).validate().err().map(|e| e.to_string());
        let tls = "global_certificates = true\n";
        assert_eq!(None, error(tls));
        assert_eq!(
            None,
            error(&format!("{tls}tls_client_ca = \"/etc/ca.pem\""))
        );
        for mode in ["require", "optional"] {
            assert_eq!(
                None,
                error(&format!(
                    "{tls}tls_client_ca = \"/etc/ca.pem\"\ntls_client_auth = \"{mode}\""
                )),
                "{mode}"
            );
        }
        assert_eq!(
            Some(
                "Invalid error tls_client_auth should be require or optional"
                    .to_string()
            ),
            error(&format!(
                "{tls}tls_client_ca = \"/etc/ca.pem\"\ntls_client_auth = \"on\""
            ))
        );
        // A mode without the CA it is about would let everyone in.
        assert_eq!(
            Some(
                "Invalid error tls_client_auth needs tls_client_ca".to_string()
            ),
            error(&format!("{tls}tls_client_auth = \"require\""))
        );
        // And so would a CA on a listener that does no handshake.
        assert_eq!(
            Some("Invalid error tls_client_ca needs a TLS listener (global_certificates = true)".to_string()),
            error("tls_client_ca = \"/etc/ca.pem\"")
        );

        let crl_pem = "-----BEGIN X509 CRL-----\nMIIBpzCBkAIBATAKBggqhkjOPQQDAjAZMRcwFQYDVQQDDA5waW5nYXAgdGVzdCBj\nYhcNMjYxMDA3MDk0MzQyWhcNMzYxMDA0MDk0MzQyWjAiMCACAQEXDTI2MTAwNzA5\nNDM0MlowDDAKBgNVHRUEAwoBBKAOMAwGA1UdFAQFAgMBAAEwCgYIKoZIzj0EAwID\nSAAwRQIgG2y7nW6kA6b1E2s6a3c5m5j8h3p9y2d4e6f8g0h2i4kCIQD1k3n5p7r9\nt1v3x5z7b9d1f3h5j7l9n1p3r5t7v9x1zQ==\n-----END X509 CRL-----";
        assert_eq!(
            None,
            error(&format!(
                "{tls}tls_client_ca = \"/etc/ca.pem\"\ntls_client_crl = \"/etc/crl.pem\""
            ))
        );
        assert_eq!(
            None,
            error(&format!(
                "{tls}tls_client_ca = \"/etc/ca.pem\"\ntls_client_crl = {crl_pem:?}"
            ))
        );
        assert_eq!(
            Some(
                "Invalid error tls_client_crl needs tls_client_ca".to_string()
            ),
            error(&format!("{tls}tls_client_crl = \"/etc/crl.pem\""))
        );
        let cert_not_crl =
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
        assert!(
            error(&format!(
                "{tls}tls_client_ca = \"/etc/ca.pem\"\ntls_client_crl = {cert_not_crl:?}"
            ))
            .unwrap_or_default()
            .contains("X509 CRL")
        );
    }

    #[test]
    fn test_server_connection_security_fields() {
        let conf: ServerConf = toml::from_str(
            r#"
addr = "127.0.0.1:443"
global_certificates = true
allow_ips = ["10.0.0.0/8", "$ENV:EXTRA_ALLOW_IP"]
deny_ips = ["10.0.0.5"]
min_send_rate = "64 KiB"
total_drain_timeout = "5s"
"#,
        )
        .unwrap();
        assert_eq!(
            Some(vec![
                "10.0.0.0/8".to_string(),
                "$ENV:EXTRA_ALLOW_IP".to_string(),
            ]),
            conf.allow_ips
        );
        assert_eq!(Some(vec!["10.0.0.5".to_string()]), conf.deny_ips);
        assert_eq!(Some(ByteSize::kib(64)), conf.min_send_rate);
        assert_eq!(Some(Duration::from_secs(5)), conf.total_drain_timeout);
        assert_eq!(true, conf.validate().is_ok());

        let toml_out = toml::to_string(&conf).unwrap();
        let restored: ServerConf = toml::from_str(&toml_out).unwrap();
        assert_eq!(Some(ByteSize::kib(64)), restored.min_send_rate);
        assert_eq!(Some(Duration::from_secs(5)), restored.total_drain_timeout);

        for (extra, expected) in [
            ("allow_ips = [\"not-an-ip\"]", "allow_ips invalid"),
            ("deny_ips = [\"10.0.0/8\"]", "deny_ips invalid"),
            ("min_send_rate = \"0 B\"", "min_send_rate should be between"),
            (
                "total_drain_timeout = \"0s\"",
                "total_drain_timeout should be greater than 0",
            ),
        ] {
            let err = toml::from_str::<ServerConf>(&format!(
                "addr = \"127.0.0.1:80\"\n{extra}"
            ))
            .unwrap()
            .validate()
            .unwrap_err()
            .to_string();
            assert!(err.contains(expected), "{extra}: {err}");
        }
    }

    /// Regression: an `access_log` without a placeholder was taken for a
    /// format and printed as it is, once per request.
    #[test]
    fn test_access_log_needs_a_placeholder() {
        let validate = |access_log: &str| {
            ServerConf {
                addr: "127.0.0.1:3001".to_string(),
                access_log: Some(access_log.to_string()),
                ..Default::default()
            }
            .validate()
        };
        for access_log in [
            "",
            "combined",
            "json",
            "{method} {uri} {status}",
            "/var/log/pingap/access.log combined",
            "/var/log/pingap/access.log {method} {uri}",
            "{\"uri\":{uri}}",
        ] {
            assert_eq!(true, validate(access_log).is_ok(), "{access_log}");
        }
        // spellchecker:off
        for access_log in [
            "stdout",
            "/var/log/pingap/access.log",
            "combinedd",
            "stdout combinedd",
        ] {
            let err = validate(access_log).unwrap_err().to_string();
            assert_eq!(
                true,
                err.contains("logs nothing of the request"),
                "{access_log}: {err}"
            );
        }
        // spellchecker:on
    }

    #[test]
    fn test_server_ja4_conf() {
        let conf: ServerConf = toml::from_str(
            "addr = \"127.0.0.1:3001\"\nglobal_certificates = true\nja4 = true\n",
        )
        .unwrap();
        assert_eq!(Some(true), conf.ja4);
        assert_eq!(true, conf.validate().is_ok());

        let conf: ServerConf =
            toml::from_str("addr = \"127.0.0.1:3001\"\nja4 = true\n").unwrap();
        assert_eq!(
            "Invalid error ja4 needs a TLS listener (global_certificates = true)",
            conf.validate().unwrap_err().to_string()
        );

        let conf: ServerConf = toml::from_str(
            "addr = \"127.0.0.1:3001\"\nglobal_certificates = true\nstrict_sni = true\n",
        )
        .unwrap();
        assert_eq!(Some(true), conf.strict_sni);
        assert_eq!(true, conf.validate().is_ok());

        let conf: ServerConf =
            toml::from_str("addr = \"127.0.0.1:3001\"\nstrict_sni = true\n")
                .unwrap();
        assert_eq!(
            "Invalid error strict_sni needs a TLS listener (global_certificates = true)",
            conf.validate().unwrap_err().to_string()
        );
    }

    #[test]
    fn test_server_tls_options_require_global_certificates() {
        for (field, value) in [
            ("tls_cipher_list", "ECDHE-RSA-AES128-GCM-SHA256"),
            ("tls_ciphersuites", "TLS_AES_128_GCM_SHA256"),
            ("tls_min_version", "tlsv1.2"),
            ("tls_max_version", "tlsv1.3"),
        ] {
            for global_certs in [None, Some(false)] {
                let prefix = match global_certs {
                    Some(false) => "global_certificates = false\n",
                    _ => "",
                };
                let server: ServerConf = toml::from_str(&format!(
                    "addr = \"127.0.0.1:3001\"\n{prefix}{field} = \"{value}\"\n"
                ))
                .unwrap();
                assert_eq!(
                    format!(
                        "Invalid error {field} needs a TLS listener (global_certificates = true)"
                    ),
                    server.validate().unwrap_err().to_string(),
                    "{field} with global_certificates={global_certs:?}"
                );

                // Also enforced via full PingapConfig::validate().
                let config = convert_pingap_config(
                    format!(
                        "[servers.web]\naddr = \"127.0.0.1:3001\"\n{prefix}{field} = \"{value}\"\n"
                    )
                    .as_bytes(),
                    false,
                )
                .unwrap();
                assert_eq!(
                    format!(
                        "Invalid error {field} needs a TLS listener (global_certificates = true)"
                    ),
                    config.validate().unwrap_err().to_string(),
                    "PingapConfig::validate {field} with global_certificates={global_certs:?}"
                );
            }
        }

        // Blank and whitespace-only values are ignored regardless of global_certificates.
        for global_certs in [None, Some(false), Some(true)] {
            let mut server = ServerConf {
                addr: "127.0.0.1:3001".to_string(),
                global_certificates: global_certs,
                tls_cipher_list: Some(String::new()),
                tls_ciphersuites: Some("   ".to_string()),
                tls_min_version: Some("\t\n".to_string()),
                tls_max_version: Some(" ".to_string()),
                ..Default::default()
            };
            assert_eq!(true, server.validate().is_ok());

            server.tls_cipher_list = Some(String::new());
            server.tls_ciphersuites = None;
            server.tls_min_version = Some(" ".to_string());
            server.tls_max_version = None;
            assert_eq!(true, server.validate().is_ok());
        }

        // Accepted when global_certificates = true.
        let ok_server: ServerConf = toml::from_str(
            r#"
addr = "127.0.0.1:3443"
global_certificates = true
tls_cipher_list = "ECDHE-RSA-AES128-GCM-SHA256"
tls_ciphersuites = "TLS_AES_128_GCM_SHA256"
tls_min_version = "tlsv1.2"
tls_max_version = "tlsv1.3"
"#,
        )
        .unwrap();
        assert_eq!(true, ok_server.validate().is_ok());

        let ok_config = convert_pingap_config(
            br#"
[servers.web]
addr = "127.0.0.1:3443"
global_certificates = true
tls_cipher_list = "ECDHE-RSA-AES128-GCM-SHA256"
tls_ciphersuites = "TLS_AES_128_GCM_SHA256"
tls_min_version = "tlsv1.2"
tls_max_version = "tlsv1.3"
"#,
            false,
        )
        .unwrap();
        assert_eq!(true, ok_config.validate().is_ok());
    }

    #[test]
    fn test_server_h2_conf() {
        // All five knobs parse and round-trip.
        let conf: ServerConf = toml::from_str(
            r#"
addr = "127.0.0.1:3001"
h2_max_concurrent_streams = 256
h2_max_header_list_size = "128kb"
h2_initial_window_size = "1mb"
h2_initial_connection_window_size = "4mb"
h2_idle_timeout = "2m"
h1_pipelining = true
keepalive_request_limit = 1000
"#,
        )
        .unwrap();
        assert_eq!(Some(256), conf.h2_max_concurrent_streams);
        assert_eq!(Some(ByteSize::kb(128)), conf.h2_max_header_list_size);
        assert_eq!(Some(ByteSize::mb(1)), conf.h2_initial_window_size);
        assert_eq!(
            Some(ByteSize::mb(4)),
            conf.h2_initial_connection_window_size
        );
        assert_eq!(Some(Duration::from_secs(120)), conf.h2_idle_timeout);
        assert_eq!(Some(true), conf.h1_pipelining);
        assert_eq!(Some(1000), conf.keepalive_request_limit);
        assert_eq!(true, conf.validate().is_ok());
        let restored: ServerConf =
            toml::from_str(&toml::to_string(&conf).unwrap()).unwrap();
        assert_eq!(Some(256), restored.h2_max_concurrent_streams);
        assert_eq!(Some(ByteSize::kb(128)), restored.h2_max_header_list_size);
        assert_eq!(Some(1000), restored.keepalive_request_limit);

        // Unset is the default and validates.
        let base = ServerConf {
            addr: "127.0.0.1:3001".to_string(),
            ..Default::default()
        };
        assert_eq!(None, base.h2_max_concurrent_streams);
        assert_eq!(true, base.validate().is_ok());

        // Out-of-range values are refused up front.
        let cases: [(ServerConf, &str); 4] = [
            (
                ServerConf {
                    keepalive_request_limit: Some(0),
                    ..base.clone()
                },
                "Invalid error keepalive_request_limit should be greater than 0",
            ),
            (
                ServerConf {
                    h2_max_concurrent_streams: Some(0),
                    ..base.clone()
                },
                "Invalid error h2 max concurrent streams should be greater than 0",
            ),
            (
                ServerConf {
                    h2_max_header_list_size: Some(ByteSize::b(0)),
                    ..base.clone()
                },
                "Invalid error h2 max header list size should be between 1 and 4GiB - 1",
            ),
            (
                ServerConf {
                    h2_initial_window_size: Some(ByteSize::gib(2)),
                    ..base.clone()
                },
                "Invalid error h2 initial window size should be between 1 and 2GiB - 1",
            ),
        ];
        for (conf, message) in cases {
            let result = conf.validate();
            assert_eq!(true, result.is_err());
            assert_eq!(message, result.expect_err("").to_string());
        }
    }
}
