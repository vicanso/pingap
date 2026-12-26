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

use pingap_config::PingapConfig;
use pingap_core::new_tcp_keepalive;
use pingora::protocols::l4::ext::TcpKeepalive;
use std::fmt;
use std::time::Duration;

static ERROR_TEMPLATE: &str = include_str!("error.html");

// ServerConf struct represents the configuration for a server instance
#[derive(Debug, Default)]
pub struct ServerConf {
    // Whether this server instance handles admin-related functionality
    pub admin: bool,

    // Unique identifier for this server instance
    pub name: String,

    // Comma-separated list of IP:port combinations where the server will listen
    // Example: "127.0.0.1:3000,127.0.0.1:3001"
    pub addr: String,

    // Access log configuration string. Supports formats like "combined", "tiny", etc.
    // None means access logging is disabled
    pub access_log: Option<String>,

    // List of location route identifiers that this server will handle
    pub locations: Vec<String>,

    // OpenSSL cipher list string for TLS versions below 1.3
    // Example: "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"
    pub tls_cipher_list: Option<String>,

    // TLS 1.3 specific cipher suite configuration
    // Example: "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"
    pub tls_ciphersuites: Option<String>,

    // Minimum TLS version the server will accept
    // Common values: "TLSv1.2", "TLSv1.3"
    pub tls_min_version: Option<String>,

    // Maximum TLS version the server will support
    // Common values: "TLSv1.2", "TLSv1.3"
    pub tls_max_version: Option<String>,

    /// The CA the certificates of clients are verified against; a server
    /// with one asks every client for a certificate.
    pub tls_client_ca: Option<String>,

    /// Raw `tls_client_auth` directive (`None`, `"require"`, or `"optional"`)
    /// paired with `tls_client_ca`.
    pub tls_client_auth: Option<String>,

    /// CRL file checked against client certificates.
    pub tls_client_crl: Option<String>,

    /// Client IP addresses or CIDR ranges allowed before TLS/HTTP handling.
    pub allow_ips: Option<Vec<String>>,

    /// Client IP addresses or CIDR ranges denied before TLS/HTTP handling.
    pub deny_ips: Option<Vec<String>>,

    // Number of worker threads for handling connections
    // None means use system default
    pub threads: Option<usize>,

    // HTML template used for displaying error pages to clients
    // Will use default template if not specified
    pub error_template: String,

    // TCP keepalive configuration for maintaining persistent connections
    // Includes idle time, probe count, and interval settings
    pub tcp_keepalive: Option<TcpKeepalive>,

    // TCP Fast Open queue size for improved connection establishment
    // None means TCP Fast Open is disabled
    pub tcp_fastopen: Option<usize>,

    /// Enable SO_REUSEPORT to allow multiple sockets to bind to the same address and port.
    /// This is useful for load balancing across multiple worker processes.
    /// See the [man page](https://man7.org/linux/man-pages/man7/socket.7.html) for more information.
    pub reuse_port: Option<bool>,

    // Whether to use globally configured TLS certificates
    // False means the server is using http protocol
    pub global_certificates: bool,

    // Answer 421 Misdirected Request when the request Host does not match
    // the connection's TLS SNI
    pub strict_sni: bool,

    // Compute the JA4 fingerprint of each TLS client (needs TLS)
    pub ja4: bool,

    // Read the PROXY protocol header a trusted proxy puts in front of a
    // connection, for the address of the client
    pub proxy_protocol: bool,

    // Whether HTTP/2 protocol support is enabled for this server
    // The http protocol is using h2c
    pub enabled_h2: bool,
    // Downstream HTTP/2 SETTINGS overrides. None keeps pingora's bounded
    // defaults (100 concurrent streams, 64 KiB header list, h2's own
    // 64 KiB windows) - see `Server::new_h2_options`.
    pub h2_max_concurrent_streams: Option<u32>,
    pub h2_max_header_list_size: Option<u32>,
    pub h2_initial_window_size: Option<u32>,
    pub h2_initial_connection_window_size: Option<u32>,
    // Idle timeout for downstream HTTP/2 connections; None never closes
    pub h2_idle_timeout: Option<Duration>,
    // Serve HTTP/1.1 pipelined requests instead of closing after the first
    pub h1_pipelining: bool,
    // Maximum HTTP/1.x requests per downstream keepalive connection
    pub keepalive_request_limit: Option<u32>,

    // Endpoint path for exposing Prometheus metrics
    // None means metrics collection is disabled
    pub prometheus_metrics: Option<String>,

    // OpenTelemetry exporter configuration string
    // Used for distributed tracing support
    pub otlp_exporter: Option<String>,

    // List of enabled module names for this server instance
    // Allows for dynamic functionality extension
    pub modules: Option<Vec<String>>,

    // Whether to enable server-timing header
    pub enable_server_timing: bool,

    // downstream read timeout
    pub downstream_read_timeout: Option<Duration>,

    // downstream write timeout
    pub downstream_write_timeout: Option<Duration>,

    /// Minimum downstream send rate in bytes per second.
    pub min_send_rate: Option<usize>,

    /// Maximum total time spent draining a downstream response.
    pub total_drain_timeout: Option<Duration>,
}

impl fmt::Display for ServerConf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Helper closure to format optional values consistently
        let format_opt_usize = |opt: &Option<usize>| {
            opt.map_or("default".to_string(), |v| v.to_string())
        };
        let format_opt_duration = |opt: &Option<Duration>| {
            opt.map_or("default".to_string(), |v| format!("{v:?}"))
        };

        // Main Server Identity
        writeln!(f, "Server Configuration: '{}'", self.name)?;
        writeln!(f, "  Listen Addresses: {}", self.addr)?;

        // --- General ---
        writeln!(f, "  - General Settings:")?;
        writeln!(f, "    Admin Role: {}", self.admin)?;
        writeln!(
            f,
            "    Access Log: {}",
            self.access_log.as_deref().unwrap_or("disabled")
        )?;
        if !self.locations.is_empty() {
            writeln!(f, "    Locations: {}", self.locations.join(", "))?;
        }
        writeln!(f, "    Worker Threads: {}", format_opt_usize(&self.threads))?;

        // --- Protocols & Timeouts ---
        writeln!(f, "  - Protocols & Timeouts:")?;
        writeln!(f, "    HTTP/2 Enabled: {}", self.enabled_h2)?;
        let format_opt_u32 = |opt: &Option<u32>| {
            opt.map_or("default".to_string(), |v| v.to_string())
        };
        writeln!(
            f,
            "    HTTP/2 Limits: streams={}, header_list={}, window={}, conn_window={}, idle={}",
            format_opt_u32(&self.h2_max_concurrent_streams),
            format_opt_u32(&self.h2_max_header_list_size),
            format_opt_u32(&self.h2_initial_window_size),
            format_opt_u32(&self.h2_initial_connection_window_size),
            format_opt_duration(&self.h2_idle_timeout)
        )?;
        writeln!(f, "    HTTP/1.1 Pipelining: {}", self.h1_pipelining)?;
        writeln!(
            f,
            "    HTTP/1.1 Keepalive Request Limit: {}",
            format_opt_u32(&self.keepalive_request_limit)
        )?;
        writeln!(
            f,
            "    Downstream Read Timeout: {}",
            format_opt_duration(&self.downstream_read_timeout)
        )?;
        writeln!(
            f,
            "    Downstream Write Timeout: {}",
            format_opt_duration(&self.downstream_write_timeout)
        )?;

        // --- TLS ---
        writeln!(f, "  - TLS Settings:")?;
        writeln!(f, "    Global Certificates: {}", self.global_certificates)?;
        writeln!(f, "    Strict SNI: {}", self.strict_sni)?;
        writeln!(f, "    JA4 Fingerprint: {}", self.ja4)?;
        writeln!(
            f,
            "    Min Version: {}",
            self.tls_min_version.clone().unwrap_or_default()
        )?;
        writeln!(
            f,
            "    Max Version: {}",
            self.tls_max_version.clone().unwrap_or_default()
        )?;
        writeln!(
            f,
            "    Client Certificates: {}",
            match (
                self.tls_client_ca.as_deref(),
                self.tls_client_auth.as_deref(),
            ) {
                (None, _) => "not asked for",
                (Some(_), Some("optional")) => "optional",
                (Some(_), _) => "required",
            }
        )?;
        writeln!(
            f,
            "    Cipher List (TLS <1.3): {}",
            self.tls_cipher_list.clone().unwrap_or_default()
        )?;
        writeln!(
            f,
            "    Ciphersuites (TLS 1.3): {}",
            self.tls_ciphersuites.clone().unwrap_or_default()
        )?;

        // --- TCP ---
        writeln!(f, "  - TCP Settings:")?;
        if let Some(keepalive) = &self.tcp_keepalive {
            // Assuming TcpKeepalive has a readable Debug format
            writeln!(
                f,
                "    Keepalive: idle={:?}, interval={:?}, count={:?}",
                keepalive.idle, keepalive.interval, keepalive.count
            )?;
        } else {
            writeln!(f, "    Keepalive: disabled")?;
        }
        writeln!(f, "    Fast Open: {}", format_opt_usize(&self.tcp_fastopen))?;
        writeln!(f, "    Reuse Port: {}", self.reuse_port.unwrap_or(false))?;
        writeln!(f, "    PROXY Protocol: {}", self.proxy_protocol)?;

        // --- Observability ---
        writeln!(f, "  - Observability:")?;
        writeln!(
            f,
            "    Prometheus Endpoint: {}",
            self.prometheus_metrics.as_deref().unwrap_or("disabled")
        )?;
        // Without its parameters: a `header` among them is the token
        // of the collector, and this is written to the log.
        writeln!(
            f,
            "    OTLP Exporter: {}",
            self.otlp_exporter
                .as_deref()
                .map(|url| url.split(['?', '#']).next().unwrap_or_default())
                .unwrap_or("disabled")
        )?;
        writeln!(f, "    Server-Timing Header: {}", self.enable_server_timing)?;

        // --- Extensibility ---
        if let Some(modules) = &self.modules
            && !modules.is_empty()
        {
            writeln!(f, "  - Enabled Modules:")?;
            writeln!(f, "    {}", modules.join(", "))?;
        }

        Ok(())
    }
}
// Conversion implementation from PingapConfig to Vec<ServerConf>
pub fn parse_from_conf(conf: PingapConfig) -> Vec<ServerConf> {
    let mut servers = vec![];
    for (name, item) in conf.servers {
        // Set up error template, using default if none specified
        let mut error_template =
            conf.basic.error_template.clone().unwrap_or_default();
        if error_template.is_empty() {
            error_template = ERROR_TEMPLATE.to_string();
        }

        // TCP keepalive, when any of its settings is given
        let tcp_keepalive = new_tcp_keepalive(
            item.tcp_idle,
            item.tcp_interval,
            item.tcp_probe_count,
            item.tcp_user_timeout,
        );

        // Create server configuration with all settings
        servers.push(ServerConf {
            name,
            admin: false,
            tls_cipher_list: item.tls_cipher_list.clone(),
            tls_ciphersuites: item.tls_ciphersuites.clone(),
            tls_min_version: item.tls_min_version.clone(),
            tls_max_version: item.tls_max_version.clone(),
            tls_client_ca: item
                .tls_client_ca
                .clone()
                .filter(|value| !value.trim().is_empty()),
            tls_client_auth: item
                .tls_client_auth
                .as_deref()
                .map(str::trim)
                .filter(|mode| !mode.is_empty())
                .map(str::to_string),
            tls_client_crl: item
                .tls_client_crl
                .clone()
                .filter(|value| !value.trim().is_empty()),
            allow_ips: item.allow_ips.clone(),
            deny_ips: item.deny_ips.clone(),
            addr: item.addr,
            access_log: item.access_log,
            locations: item.locations.unwrap_or_default(),
            threads: item.threads,
            global_certificates: item.global_certificates.unwrap_or_default(),
            strict_sni: item.strict_sni.unwrap_or_default(),
            ja4: item.ja4.unwrap_or_default(),
            proxy_protocol: item.proxy_protocol.unwrap_or_default(),
            enabled_h2: item.enabled_h2.unwrap_or_default(),
            h2_max_concurrent_streams: item.h2_max_concurrent_streams,
            // Validated to fit u32 by pingap-config; the fallback only
            // guards the cast.
            h2_max_header_list_size: item
                .h2_max_header_list_size
                .map(|v| u32::try_from(v.as_u64()).unwrap_or(u32::MAX)),
            h2_initial_window_size: item
                .h2_initial_window_size
                .map(|v| u32::try_from(v.as_u64()).unwrap_or(u32::MAX)),
            h2_initial_connection_window_size: item
                .h2_initial_connection_window_size
                .map(|v| u32::try_from(v.as_u64()).unwrap_or(u32::MAX)),
            h2_idle_timeout: item.h2_idle_timeout,
            h1_pipelining: item.h1_pipelining.unwrap_or_default(),
            keepalive_request_limit: item.keepalive_request_limit,
            tcp_keepalive,
            tcp_fastopen: item.tcp_fastopen,
            reuse_port: item.reuse_port,
            prometheus_metrics: item.prometheus_metrics,
            otlp_exporter: item
                .otlp_exporter
                .clone()
                .filter(|value| !value.trim().is_empty()),
            modules: item.modules.clone(),
            enable_server_timing: item.enable_server_timing.unwrap_or_default(),
            error_template,
            downstream_read_timeout: item.downstream_read_timeout,
            downstream_write_timeout: item.downstream_write_timeout,
            min_send_rate: item
                .min_send_rate
                .map(|v| usize::try_from(v.as_u64()).unwrap_or(usize::MAX)),
            total_drain_timeout: item.total_drain_timeout,
        });
    }

    servers
}

impl ServerConf {
    /// Returns the declarative listener `Client Auth Policy` specification.
    #[inline]
    #[must_use]
    pub fn client_auth_conf(
        &self,
    ) -> pingap_certificate::ListenerClientAuthConf<'_> {
        pingap_certificate::ListenerClientAuthConf {
            owner: &self.name,
            tls_enabled: self.global_certificates,
            client_ca: self.tls_client_ca.as_deref(),
            client_auth: self.tls_client_auth.as_deref(),
            client_crl: self.tls_client_crl.as_deref(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ServerConf;
    use pingora::protocols::l4::ext::TcpKeepalive;
    use pretty_assertions::assert_eq;
    use std::time::Duration;

    #[test]
    fn test_server_conf() {
        let conf = ServerConf {
            name: "pingap".to_string(),
            addr: "127.0.0.1:3000,127.0.0.1:3001".to_string(),
            access_log: Some("combined".to_string()),

            locations: vec!["charts-location".to_string()],
            threads: Some(4),
            error_template: "<html></html>".to_string(),
            tcp_keepalive: Some(TcpKeepalive {
                idle: Duration::from_secs(10),
                interval: Duration::from_secs(5),
                count: 10,
                #[cfg(target_os = "linux")]
                user_timeout: Duration::from_secs(0),
            }),
            tcp_fastopen: Some(10),
            enabled_h2: true,
            ..Default::default()
        };

        #[cfg(target_os = "linux")]
        assert_eq!(
            r#"Server Configuration: 'pingap'
  Listen Addresses: 127.0.0.1:3000,127.0.0.1:3001
  - General Settings:
    Admin Role: false
    Access Log: combined
    Locations: charts-location
    Worker Threads: 4
  - Protocols & Timeouts:
    HTTP/2 Enabled: true
    HTTP/2 Limits: streams=default, header_list=default, window=default, conn_window=default, idle=default
    HTTP/1.1 Pipelining: false
    HTTP/1.1 Keepalive Request Limit: default
    Downstream Read Timeout: default
    Downstream Write Timeout: default
  - TLS Settings:
    Global Certificates: false
    Strict SNI: false
    JA4 Fingerprint: false
    Min Version: 
    Max Version: 
    Client Certificates: not asked for
    Cipher List (TLS <1.3): 
    Ciphersuites (TLS 1.3): 
  - TCP Settings:
    Keepalive: idle=10s, interval=5s, count=10
    Fast Open: 10
    Reuse Port: false
    PROXY Protocol: false
  - Observability:
    Prometheus Endpoint: disabled
    OTLP Exporter: disabled
    Server-Timing Header: false
"#,
            conf.to_string()
        );
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            r#"Server Configuration: 'pingap'
  Listen Addresses: 127.0.0.1:3000,127.0.0.1:3001
  - General Settings:
    Admin Role: false
    Access Log: combined
    Locations: charts-location
    Worker Threads: 4
  - Protocols & Timeouts:
    HTTP/2 Enabled: true
    HTTP/2 Limits: streams=default, header_list=default, window=default, conn_window=default, idle=default
    HTTP/1.1 Pipelining: false
    HTTP/1.1 Keepalive Request Limit: default
    Downstream Read Timeout: default
    Downstream Write Timeout: default
  - TLS Settings:
    Global Certificates: false
    Strict SNI: false
    JA4 Fingerprint: false
    Min Version: 
    Max Version: 
    Client Certificates: not asked for
    Cipher List (TLS <1.3): 
    Ciphersuites (TLS 1.3): 
  - TCP Settings:
    Keepalive: idle=10s, interval=5s, count=10
    Fast Open: 10
    Reuse Port: false
    PROXY Protocol: false
  - Observability:
    Prometheus Endpoint: disabled
    OTLP Exporter: disabled
    Server-Timing Header: false
"#,
            conf.to_string()
        );
    }

    #[test]
    fn test_parse_from_conf_defaults_filtering_and_options() {
        use super::{ERROR_TEMPLATE, parse_from_conf};
        use pingap_config::{PingapConfig, ServerConf as CfgServerConf};

        let mut cfg = PingapConfig::default();
        cfg.basic.error_template = Some(String::new());
        cfg.servers.insert(
            "edge".to_string(),
            CfgServerConf {
                addr: "127.0.0.1:8080".to_string(),
                locations: Some(vec!["api".to_string()]),
                tls_client_ca: Some("   ".to_string()),
                tls_client_auth: Some(" optional ".to_string()),
                tls_client_crl: Some(" \t ".to_string()),
                otlp_exporter: Some("  ".to_string()),
                tcp_idle: Some(Duration::from_secs(30)),
                enabled_h2: Some(true),
                h1_pipelining: Some(true),
                reuse_port: Some(true),
                ..Default::default()
            },
        );
        let parsed = parse_from_conf(cfg);
        assert_eq!(1, parsed.len());
        let srv = &parsed[0];
        assert_eq!("edge", srv.name);
        assert_eq!(false, srv.admin);
        assert_eq!(vec!["api".to_string()], srv.locations);
        assert_eq!(ERROR_TEMPLATE, srv.error_template);
        assert_eq!(None, srv.tls_client_ca);
        assert_eq!(Some("optional"), srv.tls_client_auth.as_deref());
        assert_eq!(None, srv.tls_client_crl);
        assert_eq!(None, srv.otlp_exporter);
        assert_eq!(true, srv.tcp_keepalive.is_some());
        assert_eq!(true, srv.enabled_h2);
        assert_eq!(true, srv.h1_pipelining);
        assert_eq!(Some(true), srv.reuse_port);

        let mut custom_cfg = PingapConfig::default();
        custom_cfg.basic.error_template =
            Some("custom:{{content}}".to_string());
        custom_cfg.servers.insert(
            "tls".to_string(),
            CfgServerConf {
                addr: "127.0.0.1:8443".to_string(),
                tls_client_ca: Some("/etc/ca.pem".to_string()),
                otlp_exporter: Some("http://127.0.0.1:4317".to_string()),
                ..Default::default()
            },
        );
        let parsed_custom = parse_from_conf(custom_cfg);
        assert_eq!("custom:{{content}}", parsed_custom[0].error_template);
        assert_eq!(
            Some("/etc/ca.pem"),
            parsed_custom[0].tls_client_ca.as_deref()
        );
        assert_eq!(None, parsed_custom[0].tls_client_auth);
        assert_eq!(
            Some("http://127.0.0.1:4317"),
            parsed_custom[0].otlp_exporter.as_deref()
        );
    }
}
