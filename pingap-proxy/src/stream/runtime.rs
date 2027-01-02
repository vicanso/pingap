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

use super::Error;
use ahash::AHashMap;
use pingap_config::StreamConf;
use pingap_core::ProxyProtocolVersion;
use pingap_logger::{StreamLogger, parse_access_log_directive};
use pingap_util::IpRules;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

type Result<T, E = Error> = std::result::Result<T, E>;

const DEFAULT_SNI_READ_TIMEOUT: Duration = Duration::from_secs(5);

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
