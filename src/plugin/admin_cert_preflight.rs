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

//! ACME / HTTPS pre-flight diagnostics (`POST /api/certificates/preflight`).

use super::admin::{ErrorResponse, get_request_body};
use http::StatusCode;
use pingap_config::{
    Category, CertificateConf, ConfigManager, DnsProvider, MissingReference,
    PingapConfig, PingapTomlConfig, is_reference, mask_pingap_config,
};
use pingap_core::HttpResponse;
use pingora::proxy::Session;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::time::Duration;
use url::Url;

const MAX_DNS_LOOKUP_DOMAINS: usize = 10;
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_millis(2500);
const LOCAL_DEV_SUFFIXES: [&str; 6] = [
    ".localhost",
    ".test",
    ".local",
    ".internal",
    ".home.arpa",
    ".lan",
];

type LookupResult = Result<Vec<IpAddr>, String>;
type LookupFuture = Pin<Box<dyn Future<Output = LookupResult> + Send>>;

#[derive(Debug, Clone, Deserialize, Default)]
pub(super) struct CertPreflightRequest {
    #[serde(default)]
    pub domains: Vec<String>,
    pub challenge: Option<String>,
    pub dns_provider: Option<String>,
    pub dns_service_url: Option<String>,
    #[serde(default)]
    pub certificate_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct PreflightCheck {
    pub id: String,
    pub status: String,
    pub code: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct CertPreflightResponse {
    pub ok: bool,
    pub recommend_local_ca: bool,
    pub checks: Vec<PreflightCheck>,
}

fn json_error(status: StatusCode, message: impl Into<String>) -> HttpResponse {
    HttpResponse::try_from_json_status(
        &ErrorResponse {
            message: message.into(),
        },
        status,
    )
    .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail"))
}

fn make_check(
    id: &str,
    status: &str,
    code: &str,
    detail: impl Into<String>,
    hint: Option<&str>,
) -> PreflightCheck {
    PreflightCheck {
        id: id.to_string(),
        status: status.to_string(),
        code: code.to_string(),
        detail: detail.into(),
        hint: hint.map(str::to_string),
    }
}

fn normalize_challenge(raw: Option<&str>) -> Result<&'static str, String> {
    let val = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("http-01")
        .to_ascii_lowercase();
    match val.as_str() {
        "http-01" => Ok("http-01"),
        "tls-alpn-01" => Ok("tls-alpn-01"),
        "dns-01" => Ok("dns-01"),
        other => Err(format!(
            "Unsupported ACME challenge '{other}'; expected http-01, tls-alpn-01, or dns-01"
        )),
    }
}

fn normalize_domains(raw: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for entry in raw {
        for part in entry.split(',') {
            let trimmed =
                part.trim().trim_end_matches('.').to_ascii_lowercase();
            if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
                out.push(trimmed);
            }
        }
    }
    out
}

fn is_valid_domain_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    if let Some(inner) = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return inner.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    }
    host.parse::<IpAddr>().ok()
}

fn is_local_or_ip_domain(domain: &str) -> bool {
    if parse_ip_literal(domain).is_some() {
        return true;
    }
    let bare = domain.strip_prefix("*.").unwrap_or(domain);
    bare == "localhost"
        || LOCAL_DEV_SUFFIXES
            .iter()
            .any(|suffix| bare.ends_with(suffix))
}

fn is_valid_acme_fqdn(domain: &str) -> bool {
    let bare = domain.strip_prefix("*.").unwrap_or(domain);
    if bare.is_empty() || bare.len() > 253 || bare.starts_with('.') {
        return false;
    }
    if !bare.contains('.') {
        return false;
    }
    bare.split('.').all(is_valid_domain_label)
}

fn check_acme_enabled(acme_disabled: bool) -> PreflightCheck {
    if acme_disabled {
        return make_check(
            "acme_enabled",
            "fail",
            "acme_disabled",
            "ACME ordering is disabled via PINGAP_DISABLE_ACME.",
            Some(
                "Unset PINGAP_DISABLE_ACME and restart Pingap to allow automatic ACME issuance.",
            ),
        );
    }
    make_check(
        "acme_enabled",
        "ok",
        "acme_enabled",
        "ACME certificate ordering is enabled.",
        None,
    )
}

fn check_domain_eligibility(
    domains: &[String],
    challenge: &str,
) -> (PreflightCheck, bool) {
    if domains.is_empty() {
        let check = make_check(
            "domain_eligibility",
            "fail",
            "empty_domains",
            "At least one domain name is required for ACME issuance.",
            Some(
                "Enter one or more public domain names (for example, app.example.com).",
            ),
        );
        return (check, false);
    }

    if let Some(local) = domains.iter().find(|d| is_local_or_ip_domain(d)) {
        let check = make_check(
            "domain_eligibility",
            "fail",
            "local_or_ip_domain",
            format!(
                "Domain '{local}' is a local/reserved name or IP address that public ACME CAs cannot issue certificates for."
            ),
            Some(
                "Enable Local CA (local_ca = true) for localhost, private IPs, and reserved local suffixes.",
            ),
        );
        return (check, true);
    }

    if challenge != "dns-01"
        && let Some(wildcard) = domains.iter().find(|d| d.starts_with("*."))
    {
        let check = make_check(
            "domain_eligibility",
            "fail",
            "wildcard_requires_dns01",
            format!(
                "Wildcard domain '{wildcard}' cannot use {challenge}; public CAs require DNS-01 for wildcards."
            ),
            Some(
                "Switch the ACME challenge to dns-01 or replace wildcard entries with explicit hostnames.",
            ),
        );
        return (check, false);
    }

    if let Some(invalid) = domains.iter().find(|d| !is_valid_acme_fqdn(d)) {
        let check = make_check(
            "domain_eligibility",
            "fail",
            "invalid_domain",
            format!(
                "Domain '{invalid}' is not a valid multi-label DNS hostname for ACME issuance."
            ),
            Some(
                "Provide valid fully qualified hostnames such as app.example.com or *.example.com.",
            ),
        );
        return (check, false);
    }

    let check = make_check(
        "domain_eligibility",
        "ok",
        "domains_eligible",
        format!(
            "{} domain(s) eligible for {challenge} ACME issuance.",
            domains.len()
        ),
        None,
    );
    (check, false)
}

fn addr_listens_on_port(addr: &str, target_port: u16) -> bool {
    let suffix = format!(":{target_port}");
    addr.split(',').any(|part| {
        let item = part.trim();
        !item.starts_with("unix:/") && item.ends_with(&suffix)
    })
}

fn check_listener_readiness(
    config: &PingapConfig,
    http_listener_active: bool,
    challenge: &str,
) -> PreflightCheck {
    let has_config_80 = config
        .servers
        .values()
        .any(|server| addr_listens_on_port(&server.addr, 80));
    let has_any_80 = has_config_80 || http_listener_active;
    let has_443_global_tls = config.servers.values().any(|server| {
        addr_listens_on_port(&server.addr, 443)
            && server.global_certificates.unwrap_or(false)
    });
    let has_443_plain = config
        .servers
        .values()
        .any(|server| addr_listens_on_port(&server.addr, 443));
    let has_any_global_tls = config
        .servers
        .values()
        .any(|server| server.global_certificates.unwrap_or(false));

    match challenge {
        "tls-alpn-01" => {
            if has_443_global_tls {
                make_check(
                    "listener_readiness",
                    "ok",
                    "listeners_ready",
                    "Port 443 listener with global_certificates = true is ready for TLS-ALPN-01.",
                    None,
                )
            } else if has_443_plain {
                make_check(
                    "listener_readiness",
                    "fail",
                    "missing_tls_443_listener",
                    "A server listens on port 443, but global_certificates is not enabled.",
                    Some(
                        "Enable global_certificates = true on the :443 server so Pingap can serve TLS-ALPN-01 and ACME certificates.",
                    ),
                )
            } else {
                make_check(
                    "listener_readiness",
                    "fail",
                    "missing_tls_443_listener",
                    "TLS-ALPN-01 requires an active server listening on port 443 with global_certificates = true.",
                    Some(
                        "Add a server listening on 0.0.0.0:443 with global_certificates = true (restart required for new listeners).",
                    ),
                )
            }
        },
        "dns-01" => {
            if has_443_global_tls || has_any_global_tls {
                make_check(
                    "listener_readiness",
                    "ok",
                    "listeners_ready",
                    "TLS listener with global_certificates = true is configured; DNS-01 requires no port 80 listener.",
                    None,
                )
            } else {
                make_check(
                    "listener_readiness",
                    "warn",
                    "missing_tls_443_listener",
                    "DNS-01 requires no port 80 listener, but no server currently enables global_certificates = true to serve the issued certificate.",
                    Some(
                        "Configure a :443 server with global_certificates = true to serve HTTPS traffic with this certificate.",
                    ),
                )
            }
        },
        _ => {
            if !has_any_80 {
                let hint = if has_443_global_tls {
                    "Add a :80 server or restart Pingap so it synthesizes its built-in :80 ACME challenge listener."
                } else {
                    "Add a :80 server (or restart after saving so Pingap starts its :80 ACME listener) and configure a :443 server with global_certificates = true."
                };
                make_check(
                    "listener_readiness",
                    "warn",
                    "missing_http_80_listener",
                    "No server is currently listening on port 80 for HTTP-01 challenges.",
                    Some(hint),
                )
            } else if !has_443_global_tls {
                make_check(
                    "listener_readiness",
                    "warn",
                    "missing_tls_443_listener",
                    "Port 80 HTTP-01 challenge listener is available, but no :443 server enables global_certificates = true yet.",
                    Some(
                        "Configure a :443 server with global_certificates = true to serve HTTPS traffic with the issued certificate.",
                    ),
                )
            } else {
                make_check(
                    "listener_readiness",
                    "ok",
                    "listeners_ready",
                    "Port 80 (HTTP-01) and port 443 (global_certificates = true) listeners are ready.",
                    None,
                )
            }
        },
    }
}

fn dns_url_hint(provider: DnsProvider) -> &'static str {
    match provider {
        DnsProvider::Cf => {
            "Example: https://api.cloudflare.com?token=$ENV:CF_TOKEN"
        },
        DnsProvider::Ali => {
            "Example: https://alidns.aliyuncs.com?access_key_id=$ENV:ALI_KEY_ID&access_key_secret=$ENV:ALI_KEY_SECRET"
        },
        DnsProvider::Tencent => {
            "Example: https://dnspod.tencentcloudapi.com?access_key_id=$ENV:TC_KEY_ID&access_key_secret=$ENV:TC_KEY_SECRET"
        },
        DnsProvider::Huawei => {
            "Example: https://dns.myhuaweicloud.com?access_key_id=$ENV:HW_KEY_ID&access_key_secret=$ENV:HW_KEY_SECRET"
        },
        DnsProvider::Webhook => {
            "Example: https://dns-hook.example.com/acme?token=$ENV:DNS_WEBHOOK_TOKEN"
        },
        DnsProvider::Manual => {
            "Manual mode requires no dns_service_url; TXT records will be logged."
        },
    }
}

fn resolve_whole_dns_url(raw: &str) -> Result<String, &'static str> {
    let mut cert_table = toml::map::Map::new();
    cert_table.insert(
        "dns_service_url".to_string(),
        toml::Value::String(raw.to_string()),
    );
    let mut certs = toml::map::Map::new();
    certs.insert("preflight".to_string(), toml::Value::Table(cert_table));
    let doc = PingapTomlConfig {
        certificates: Some(certs),
        ..Default::default()
    };
    let resolved = doc
        .to_running_config(MissingReference::Refuse)
        .map_err(|_| {
            "dns_service_url references an unset environment variable or unreadable file."
        })?;
    Ok(resolved
        .certificates
        .get("preflight")
        .and_then(|c| c.dns_service_url.clone())
        .unwrap_or_default())
}

fn extract_query_params_with_env(
    parsed: &Url,
) -> Result<HashMap<String, String>, Vec<String>> {
    let mut params = HashMap::new();
    let mut missing_envs = Vec::new();
    for (k, v) in parsed.query_pairs() {
        let key = k.into_owned();
        if let Some(env_name) = v.strip_prefix("$ENV:") {
            match std::env::var(env_name) {
                Ok(resolved) if !resolved.is_empty() => {
                    params.insert(key, resolved);
                },
                _ => missing_envs.push(env_name.to_string()),
            }
        } else {
            params.insert(key, v.into_owned());
        }
    }
    if !missing_envs.is_empty() {
        missing_envs.sort();
        missing_envs.dedup();
        return Err(missing_envs);
    }
    Ok(params)
}

fn validate_provider_params(
    provider: DnsProvider,
    params: &HashMap<String, String>,
) -> Option<(&'static str, String)> {
    let has_non_empty =
        |name: &str| params.get(name).is_some_and(|val| !val.trim().is_empty());
    match provider {
        DnsProvider::Cf => (!has_non_empty("token")).then(|| {
            (
                "missing_dns_credentials",
                "Cloudflare DNS provider requires a non-empty 'token' query parameter."
                    .to_string(),
            )
        }),
        DnsProvider::Ali | DnsProvider::Tencent | DnsProvider::Huawei => {
            (!has_non_empty("access_key_id")
                || !has_non_empty("access_key_secret"))
            .then(|| {
                (
                    "missing_dns_credentials",
                    format!(
                        "{} DNS provider requires both 'access_key_id' and 'access_key_secret' query parameters.",
                        provider.as_str()
                    ),
                )
            })
        },
        DnsProvider::Webhook => {
            if let Some(timeout) =
                params.get("timeout").map(String::as_str).filter(|v| !v.trim().is_empty())
                && pingap_util::parse_duration(timeout.trim()).is_err()
            {
                return Some((
                    "invalid_dns_timeout",
                    "Webhook DNS URL has an invalid 'timeout' duration parameter."
                        .to_string(),
                ));
            }
            None
        },
        DnsProvider::Manual => None,
    }
}

async fn resolve_whole_dns_url_async(
    raw: &str,
) -> Result<String, &'static str> {
    if !raw.starts_with("$ENV:") && !raw.starts_with("$FILE:") {
        return Ok(raw.to_string());
    }
    let owned = raw.to_string();
    tokio::task::spawn_blocking(move || resolve_whole_dns_url(&owned))
        .await
        .map_err(|_| {
            "dns_service_url references an unset environment variable or unreadable file."
        })?
}

fn contains_crc32_token(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for (idx, _) in lower.match_indices("crc32:") {
        let starts_cleanly =
            idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        if !starts_cleanly {
            continue;
        }
        let rest = &lower[idx + 6..];
        let hex_len = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
        let ends_cleanly = rest
            .as_bytes()
            .get(hex_len)
            .is_none_or(|b| !b.is_ascii_alphanumeric());
        if (1..=8).contains(&hex_len) && ends_cleanly {
            return true;
        }
    }
    false
}

fn masked_url_matches(masked: &str, submitted: &str) -> bool {
    if masked == submitted {
        return true;
    }
    match (masked.split_once('?'), submitted.split_once('?')) {
        (Some((mp, mq)), Some((sp, sq)))
            if mp == sp && mq.to_ascii_lowercase().starts_with("crc32:") =>
        {
            mq.eq_ignore_ascii_case(sq)
        },
        _ => {
            masked.to_ascii_lowercase().starts_with("crc32:")
                && masked.eq_ignore_ascii_case(submitted)
        },
    }
}

fn cert_domains_set(cert: &CertificateConf) -> BTreeSet<String> {
    cert.domains
        .as_deref()
        .map(|d| normalize_domains(&[d.to_string()]).into_iter().collect())
        .unwrap_or_default()
}

struct MaskedUrlCandidate<'a> {
    name: &'a str,
    cert: &'a CertificateConf,
    url: &'a str,
}

enum MaskedUrlResolution<'a> {
    Resolved { url: &'a str, cert_name: &'a str },
    Unmatched,
    Ambiguous,
}

fn disambiguate_masked_url_matches<'a>(
    matches: &[MaskedUrlCandidate<'a>],
    domains: &[String],
    provider: DnsProvider,
) -> MaskedUrlResolution<'a> {
    let provider_filtered: Vec<&MaskedUrlCandidate<'a>> = matches
        .iter()
        .filter(|c| {
            c.cert
                .dns_provider
                .as_deref()
                .and_then(|p| DnsProvider::parse(p.trim()))
                == Some(provider)
        })
        .collect();
    let pool: Vec<&MaskedUrlCandidate<'a>> = if provider_filtered.is_empty() {
        matches.iter().collect()
    } else {
        if provider_filtered.len() == 1 {
            return MaskedUrlResolution::Resolved {
                url: provider_filtered[0].url,
                cert_name: provider_filtered[0].name,
            };
        }
        provider_filtered
    };

    let req_domains: BTreeSet<String> = domains.iter().cloned().collect();
    if req_domains.is_empty() {
        return MaskedUrlResolution::Ambiguous;
    }
    let exact: Vec<_> = pool
        .iter()
        .copied()
        .filter(|c| cert_domains_set(c.cert) == req_domains)
        .collect();
    if exact.len() == 1 {
        return MaskedUrlResolution::Resolved {
            url: exact[0].url,
            cert_name: exact[0].name,
        };
    }
    let overlap: Vec<_> = pool
        .iter()
        .copied()
        .filter(|c| {
            let cert_doms = cert_domains_set(c.cert);
            req_domains.iter().any(|d| cert_doms.contains(d))
        })
        .collect();
    if overlap.len() == 1 {
        return MaskedUrlResolution::Resolved {
            url: overlap[0].url,
            cert_name: overlap[0].name,
        };
    }
    MaskedUrlResolution::Ambiguous
}

fn resolve_masked_dns_service_url<'a>(
    config: &'a PingapConfig,
    certificate_name: Option<&str>,
    domains: &[String],
    provider: DnsProvider,
    raw_url: &str,
) -> MaskedUrlResolution<'a> {
    let masked_cfg = mask_pingap_config(config);
    if let Some(cert_name) = certificate_name
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        let Some((key, cert)) = config.certificates.get_key_value(cert_name)
        else {
            return MaskedUrlResolution::Unmatched;
        };
        let Some(real_url) = cert
            .dns_service_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !contains_crc32_token(s))
        else {
            return MaskedUrlResolution::Unmatched;
        };
        let Some(masked_url) = masked_cfg
            .certificates
            .get(cert_name)
            .and_then(|c| c.dns_service_url.as_deref())
            .map(str::trim)
        else {
            return MaskedUrlResolution::Unmatched;
        };
        return if masked_url_matches(masked_url, raw_url) {
            MaskedUrlResolution::Resolved {
                url: real_url,
                cert_name: key.as_str(),
            }
        } else {
            MaskedUrlResolution::Unmatched
        };
    }

    let matches: Vec<MaskedUrlCandidate<'a>> = config
        .certificates
        .iter()
        .filter_map(|(name, cert)| {
            let real_url = cert
                .dns_service_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !contains_crc32_token(s))?;
            let masked_url = masked_cfg
                .certificates
                .get(name)
                .and_then(|c| c.dns_service_url.as_deref())
                .map(str::trim)?;
            masked_url_matches(masked_url, raw_url).then_some(
                MaskedUrlCandidate {
                    name: name.as_str(),
                    cert,
                    url: real_url,
                },
            )
        })
        .collect();
    match matches.as_slice() {
        [] => MaskedUrlResolution::Unmatched,
        [single] => MaskedUrlResolution::Resolved {
            url: single.url,
            cert_name: single.name,
        },
        many => disambiguate_masked_url_matches(many, domains, provider),
    }
}

fn dns_url_came_from_whole_reference(
    effective_raw_url: &str,
    resolved_url: &str,
    matched_cert_name: Option<&str>,
    requested_cert_name: Option<&str>,
    config: &PingapConfig,
    stored_certificates: &HashMap<String, CertificateConf>,
) -> bool {
    let trimmed_raw = effective_raw_url.trim();
    if is_reference(trimmed_raw) {
        return true;
    }
    let trimmed_resolved = resolved_url.trim();
    let cert_name = matched_cert_name.or_else(|| {
        requested_cert_name
            .map(str::trim)
            .filter(|name| !name.is_empty())
    });
    if let Some(name) = cert_name {
        let stored_is_ref = stored_certificates
            .get(name)
            .and_then(|c| c.dns_service_url.as_deref())
            .map(str::trim)
            .is_some_and(is_reference);
        if stored_is_ref
            || config
                .referenced_for(&Category::Certificate, name)
                .contains(trimmed_resolved)
        {
            return true;
        }
    }
    config.referenced.contains(trimmed_resolved)
        || stored_certificates.values().any(|c| {
            c.dns_service_url
                .as_deref()
                .map(str::trim)
                .is_some_and(is_reference)
                && config.certificates.values().any(|r| {
                    r.dns_service_url.as_deref().map(str::trim)
                        == Some(trimmed_resolved)
                })
        })
}

fn format_dns_credentials_valid_detail(
    provider: DnsProvider,
    parsed: &Url,
    redact_endpoint: bool,
) -> String {
    if redact_endpoint {
        return format!(
            "DNS-01 provider '{}' endpoint ([redacted]) and required parameters are configured.",
            provider.as_str()
        );
    }
    let host = parsed.host_str().unwrap_or_default();
    format!(
        "DNS-01 provider '{}' endpoint ({}://{host}) and required parameters are configured.",
        provider.as_str(),
        parsed.scheme()
    )
}

async fn check_dns_provider_credentials(
    req: &CertPreflightRequest,
    domains: &[String],
    config: &PingapConfig,
    read_only: bool,
    stored_certificates: &HashMap<String, CertificateConf>,
) -> PreflightCheck {
    let raw_provider = req
        .dns_provider
        .as_deref()
        .map(str::trim)
        .unwrap_or_default();
    let Some(provider) = DnsProvider::parse(raw_provider) else {
        return make_check(
            "dns_provider_credentials",
            "fail",
            "invalid_dns_provider",
            format!("Unsupported DNS provider '{raw_provider}'."),
            Some(
                "Supported DNS providers: cf, ali, tencent, huawei, webhook, manual.",
            ),
        );
    };
    if provider == DnsProvider::Manual {
        return make_check(
            "dns_provider_credentials",
            "warn",
            "dns_manual_mode",
            "Manual DNS-01 mode is selected; Pingap will log the required _acme-challenge TXT record during issuance.",
            Some(
                "Select an automated DNS provider (cf, ali, tencent, huawei, or webhook) for unattended renewals.",
            ),
        );
    }

    let raw_url = req
        .dns_service_url
        .as_deref()
        .map(str::trim)
        .unwrap_or_default();
    if raw_url.is_empty() {
        return make_check(
            "dns_provider_credentials",
            "fail",
            "missing_dns_service_url",
            format!(
                "DNS provider '{}' requires dns_service_url.",
                provider.as_str()
            ),
            Some(dns_url_hint(provider)),
        );
    }

    let (effective_raw_url, matched_cert_name) = if contains_crc32_token(
        raw_url,
    ) {
        match resolve_masked_dns_service_url(
            config,
            req.certificate_name.as_deref(),
            domains,
            provider,
            raw_url,
        ) {
            MaskedUrlResolution::Resolved { url, cert_name } => {
                (url, Some(cert_name))
            },
            MaskedUrlResolution::Ambiguous => {
                return make_check(
                    "dns_provider_credentials",
                    "fail",
                    "ambiguous_dns_service_url",
                    "Multiple saved certificates match the masked dns_service_url; specify certificate_name or re-enter the full dns_service_url.",
                    Some(dns_url_hint(provider)),
                );
            },
            MaskedUrlResolution::Unmatched => {
                return make_check(
                    "dns_provider_credentials",
                    "fail",
                    "unresolved_dns_service_url",
                    "Masked dns_service_url placeholder does not match any saved certificate.",
                    Some(dns_url_hint(provider)),
                );
            },
        }
    } else {
        (raw_url, None)
    };

    let resolved_url =
        match resolve_whole_dns_url_async(effective_raw_url).await {
            Ok(val) => val,
            Err(msg) => {
                return make_check(
                    "dns_provider_credentials",
                    "fail",
                    "unresolved_dns_service_url",
                    msg,
                    Some(dns_url_hint(provider)),
                );
            },
        };

    let Ok(parsed) = Url::parse(resolved_url.trim()) else {
        return make_check(
            "dns_provider_credentials",
            "fail",
            "invalid_dns_service_url",
            "dns_service_url is not a valid URL.",
            Some(dns_url_hint(provider)),
        );
    };
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none_or(str::is_empty)
    {
        return make_check(
            "dns_provider_credentials",
            "fail",
            "invalid_dns_service_url",
            "dns_service_url must be an http or https URL with a valid host.",
            Some(dns_url_hint(provider)),
        );
    }

    let params = match extract_query_params_with_env(&parsed) {
        Ok(params) => params,
        Err(missing_envs) => {
            return make_check(
                "dns_provider_credentials",
                "fail",
                "missing_dns_env_var",
                format!(
                    "DNS service URL references unset or empty environment variable(s): {}.",
                    missing_envs.join(", ")
                ),
                Some(
                    "Export the referenced environment variables on the Pingap host and retry.",
                ),
            );
        },
    };

    if let Some((code, detail)) = validate_provider_params(provider, &params) {
        return make_check(
            "dns_provider_credentials",
            "fail",
            code,
            detail,
            Some(dns_url_hint(provider)),
        );
    }

    let redact_endpoint = read_only
        && dns_url_came_from_whole_reference(
            effective_raw_url,
            &resolved_url,
            matched_cert_name,
            req.certificate_name.as_deref(),
            config,
            stored_certificates,
        );
    make_check(
        "dns_provider_credentials",
        "ok",
        "dns_credentials_valid",
        format_dns_credentials_valid_detail(provider, &parsed, redact_endpoint),
        None,
    )
}

fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, ..] = v4.octets();
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    let is_benchmark = a == 198 && (18..=19).contains(&b);
    !v4.is_private()
        && !v4.is_loopback()
        && !v4.is_link_local()
        && !v4.is_broadcast()
        && !v4.is_documentation()
        && !v4.is_unspecified()
        && !v4.is_multicast()
        && !is_cgnat
        && !is_benchmark
        && a != 0
        && a < 240
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ipv4(v4);
            }
            let seg = v6.segments();
            let is_doc = seg[0] == 0x2001 && seg[1] == 0x0db8;
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !v6.is_unique_local()
                && !v6.is_unicast_link_local()
                && !is_doc
        },
    }
}

fn collect_lookup_hosts(domains: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut hosts = Vec::new();
    for domain in domains {
        let host = domain.strip_prefix("*.").unwrap_or(domain);
        if is_valid_acme_fqdn(host) && seen.insert(host.to_string()) {
            hosts.push(host.to_string());
            if hosts.len() >= MAX_DNS_LOOKUP_DOMAINS {
                break;
            }
        }
    }
    hosts
}

async fn resolve_with_system_dns(host: String) -> LookupResult {
    let addrs = tokio::net::lookup_host((host.as_str(), 443))
        .await
        .map_err(|err| err.to_string())?;
    let mut seen = BTreeSet::new();
    let ips: Vec<IpAddr> = addrs
        .map(|addr| addr.ip())
        .filter(|ip| seen.insert(*ip))
        .collect();
    if ips.is_empty() {
        return Err("no A/AAAA records returned".to_string());
    }
    Ok(ips)
}

async fn check_dns_resolution<F>(
    domains: &[String],
    recommend_local_ca: bool,
    challenge: &str,
    resolver: &F,
) -> PreflightCheck
where
    F: Fn(String) -> LookupFuture + Send + Sync,
{
    if domains.is_empty() || recommend_local_ca {
        return make_check(
            "dns_resolution",
            "warn",
            "skipped",
            "DNS resolution check skipped because domain eligibility did not pass.",
            None,
        );
    }
    let hosts = collect_lookup_hosts(domains);
    if hosts.is_empty() {
        return make_check(
            "dns_resolution",
            "warn",
            "skipped",
            "DNS resolution check skipped because no valid DNS hostname was provided.",
            None,
        );
    }

    let lookup_res = tokio::time::timeout(DNS_LOOKUP_TIMEOUT, async {
        let mut results = Vec::with_capacity(hosts.len());
        for host in hosts {
            let ips = resolver(host.clone())
                .await
                .map_err(|e| (host.clone(), e))?;
            if ips.is_empty() {
                return Err((host, "no A/AAAA records returned".to_string()));
            }
            results.push((host, ips));
        }
        Ok(results)
    })
    .await;

    let resolved = match lookup_res {
        Err(_) => {
            return make_check(
                "dns_resolution",
                "fail",
                "dns_lookup_timeout",
                "DNS resolution timed out after 2.5s.",
                Some(
                    "Verify the Pingap host has working upstream DNS resolution for these domains.",
                ),
            );
        },
        Ok(Err((host, err))) => {
            return make_check(
                "dns_resolution",
                "fail",
                "dns_lookup_failed",
                format!("Failed resolving DNS records for '{host}': {err}"),
                Some(
                    "Publish A/AAAA DNS records for the domain before requesting an ACME certificate.",
                ),
            );
        },
        Ok(Ok(items)) => items,
    };

    let non_public_hosts: Vec<String> = resolved
        .iter()
        .filter(|(_, ips)| ips.iter().all(|ip| !is_public_ip(*ip)))
        .map(|(host, _)| host.clone())
        .collect();
    let summary: Vec<String> = resolved
        .iter()
        .map(|(host, ips)| {
            let ip_list: Vec<String> =
                ips.iter().take(3).map(ToString::to_string).collect();
            format!("{host} -> {}", ip_list.join(", "))
        })
        .collect();

    if !non_public_hosts.is_empty()
        && matches!(challenge, "http-01" | "tls-alpn-01")
    {
        return make_check(
            "dns_resolution",
            "warn",
            "non_public_ip",
            format!(
                "Domain(s) {} resolved only to non-public/private IP addresses ({}).",
                non_public_hosts.join(", "),
                summary.join("; ")
            ),
            Some(
                "Public ACME CAs cannot connect to loopback or private IPs for HTTP-01/TLS-ALPN-01; use a public IP, DNS-01, or Local CA.",
            ),
        );
    }

    make_check(
        "dns_resolution",
        "ok",
        "dns_resolved",
        format!("Resolved DNS records: {}", summary.join("; ")),
        None,
    )
}

#[cfg(test)]
pub(super) async fn run_cert_preflight_with<F>(
    req: &CertPreflightRequest,
    config: &PingapConfig,
    acme_disabled: bool,
    http_listener_active: bool,
    resolver: &F,
) -> Result<CertPreflightResponse, String>
where
    F: Fn(String) -> LookupFuture + Send + Sync,
{
    let empty_stored = HashMap::new();
    run_cert_preflight_with_access(
        req,
        config,
        &empty_stored,
        false,
        acme_disabled,
        http_listener_active,
        resolver,
    )
    .await
}

pub(super) async fn run_cert_preflight_with_access<F>(
    req: &CertPreflightRequest,
    config: &PingapConfig,
    stored_certificates: &HashMap<String, CertificateConf>,
    read_only: bool,
    acme_disabled: bool,
    http_listener_active: bool,
    resolver: &F,
) -> Result<CertPreflightResponse, String>
where
    F: Fn(String) -> LookupFuture + Send + Sync,
{
    let challenge = normalize_challenge(req.challenge.as_deref())?;
    let domains = normalize_domains(&req.domains);
    let mut checks = Vec::with_capacity(5);

    checks.push(check_acme_enabled(acme_disabled));
    let (domain_check, recommend_local_ca) =
        check_domain_eligibility(&domains, challenge);
    checks.push(domain_check);
    checks.push(check_listener_readiness(
        config,
        http_listener_active,
        challenge,
    ));
    if challenge == "dns-01" {
        checks.push(
            check_dns_provider_credentials(
                req,
                &domains,
                config,
                read_only,
                stored_certificates,
            )
            .await,
        );
    }
    checks.push(
        check_dns_resolution(&domains, recommend_local_ca, challenge, resolver)
            .await,
    );

    let ok = !checks.iter().any(|c| c.status == "fail");
    Ok(CertPreflightResponse {
        ok,
        recommend_local_ca,
        checks,
    })
}

struct PreflightConfig {
    running: std::sync::Arc<PingapConfig>,
    stored_certificates: HashMap<String, CertificateConf>,
}

fn contains_dns_url_reference(raw: &str) -> bool {
    let has_token =
        |text: &str| text.contains("$ENV:") || text.contains("$FILE:");
    if has_token(raw) {
        return true;
    }
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    has_token(parsed.username())
        || parsed.password().is_some_and(has_token)
        || parsed.query_pairs().any(|(_, v)| has_token(&v))
}

fn cert_has_dns_url(cert: &CertificateConf, expected: &str) -> bool {
    cert.dns_service_url
        .as_deref()
        .map(str::trim)
        .is_some_and(|val| val == expected)
}

fn readonly_dns_reference_allowed(
    raw_url: &str,
    certificate_name: Option<&str>,
    running_certs: &HashMap<String, CertificateConf>,
    stored_certs: &HashMap<String, CertificateConf>,
) -> bool {
    let trimmed = raw_url.trim();
    if !contains_dns_url_reference(trimmed) {
        return true;
    }
    if let Some(cert_name) =
        certificate_name.map(str::trim).filter(|n| !n.is_empty())
    {
        return stored_certs
            .get(cert_name)
            .is_some_and(|c| cert_has_dns_url(c, trimmed))
            || running_certs
                .get(cert_name)
                .is_some_and(|c| cert_has_dns_url(c, trimmed));
    }
    stored_certs.values().any(|c| cert_has_dns_url(c, trimmed))
        || running_certs.values().any(|c| cert_has_dns_url(c, trimmed))
}

async fn load_config_for_preflight(manager: &ConfigManager) -> PreflightConfig {
    let mut stored_certificates = HashMap::new();
    if let Ok(doc) = manager.load_all().await
        && (!doc.servers.as_ref().is_none_or(|map| map.is_empty())
            || !doc.certificates.as_ref().is_none_or(|map| map.is_empty()))
    {
        stored_certificates = doc
            .certificates
            .as_ref()
            .map(|certs| {
                certs
                    .iter()
                    .filter_map(|(name, val)| {
                        val.clone()
                            .try_into::<CertificateConf>()
                            .ok()
                            .map(|c| (name.clone(), c))
                    })
                    .collect()
            })
            .unwrap_or_default();
        if let Ok(Ok(cfg)) = tokio::task::spawn_blocking(move || {
            doc.to_running_config(MissingReference::Keep)
        })
        .await
        {
            return PreflightConfig {
                running: std::sync::Arc::new(cfg),
                stored_certificates,
            };
        }
    }
    PreflightConfig {
        running: manager.get_current_config(),
        stored_certificates,
    }
}

/// `POST /api/certificates/preflight` handler.
pub(super) async fn handle_cert_preflight_request(
    session: &mut Session,
    manager: &ConfigManager,
    http_listener_active: bool,
    read_only: bool,
) -> pingora::Result<HttpResponse> {
    let body = get_request_body(session).await?;
    let req: CertPreflightRequest = if body.iter().all(u8::is_ascii_whitespace)
    {
        CertPreflightRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return Ok(json_error(
                    StatusCode::BAD_REQUEST,
                    err.to_string(),
                ));
            },
        }
    };

    let preflight = load_config_for_preflight(manager).await;
    if read_only
        && let Some(raw_url) = req.dns_service_url.as_deref()
        && !readonly_dns_reference_allowed(
            raw_url,
            req.certificate_name.as_deref(),
            &preflight.running.certificates,
            &preflight.stored_certificates,
        )
    {
        return Ok(json_error(
            StatusCode::FORBIDDEN,
            "Read-only credentials cannot resolve arbitrary $ENV: or $FILE: references in dns_service_url.",
        ));
    }

    let acme_disabled = !std::env::var("PINGAP_DISABLE_ACME")
        .unwrap_or_default()
        .trim()
        .is_empty();

    let resolver = |host: String| -> LookupFuture {
        Box::pin(resolve_with_system_dns(host))
    };

    match run_cert_preflight_with_access(
        &req,
        preflight.running.as_ref(),
        &preflight.stored_certificates,
        read_only,
        acme_disabled,
        http_listener_active,
        &resolver,
    )
    .await
    {
        Ok(resp) => {
            Ok(HttpResponse::try_from_json(&resp).unwrap_or_else(|e| {
                json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
            }))
        },
        Err(err) => Ok(json_error(StatusCode::BAD_REQUEST, err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use sha2::Digest;
    use std::sync::Arc;

    fn config_from_toml(raw: &str) -> PingapConfig {
        PingapTomlConfig::from_toml(raw)
            .unwrap()
            .to_running_config(MissingReference::Refuse)
            .unwrap()
    }

    fn public_resolver() -> impl Fn(String) -> LookupFuture + Send + Sync {
        |_host: String| -> LookupFuture {
            Box::pin(async { Ok(vec!["93.184.216.34".parse().unwrap()]) })
        }
    }

    fn find_check<'a>(
        resp: &'a CertPreflightResponse,
        id: &str,
    ) -> &'a PreflightCheck {
        resp.checks.iter().find(|c| c.id == id).unwrap()
    }

    #[tokio::test]
    async fn test_preflight_local_and_ip_domains_recommend_local_ca() {
        let cfg = config_from_toml(
            r#"
[servers.http]
addr = "0.0.0.0:80"
[servers.https]
addr = "0.0.0.0:443"
global_certificates = true
"#,
        );
        let resolver = public_resolver();

        for domain in [
            "localhost",
            "app.localhost.",
            "api.local",
            "site.test",
            "nas.home.arpa",
            "192.168.1.10",
            "[::1]",
        ] {
            let req = CertPreflightRequest {
                domains: vec![domain.to_string()],
                challenge: Some("http-01".to_string()),
                ..Default::default()
            };
            let res =
                run_cert_preflight_with(&req, &cfg, false, true, &resolver)
                    .await
                    .unwrap();
            assert_eq!(false, res.ok, "{domain}: {res:?}");
            assert_eq!(true, res.recommend_local_ca, "{domain}");
            let dom = find_check(&res, "domain_eligibility");
            assert_eq!("fail", dom.status);
            assert_eq!("local_or_ip_domain", dom.code);
            let dns = find_check(&res, "dns_resolution");
            assert_eq!("warn", dns.status);
            assert_eq!("skipped", dns.code);
        }
    }

    #[tokio::test]
    async fn test_preflight_wildcard_requires_dns01_and_dns01_allows_wildcard()
    {
        let cfg = config_from_toml(
            r#"
[servers.http]
addr = "0.0.0.0:80"
[servers.https]
addr = "0.0.0.0:443"
global_certificates = true
"#,
        );
        let resolver = public_resolver();

        let http_req = CertPreflightRequest {
            domains: vec!["*.example.com".to_string()],
            challenge: Some("http-01".to_string()),
            ..Default::default()
        };
        let http_res =
            run_cert_preflight_with(&http_req, &cfg, false, true, &resolver)
                .await
                .unwrap();
        assert_eq!(false, http_res.ok);
        assert_eq!(false, http_res.recommend_local_ca);
        assert_eq!(
            "wildcard_requires_dns01",
            find_check(&http_res, "domain_eligibility").code
        );

        let dns_req = CertPreflightRequest {
            domains: vec!["*.example.com".to_string()],
            challenge: Some("dns-01".to_string()),
            dns_provider: Some("cf".to_string()),
            dns_service_url: Some(
                "https://api.cloudflare.com?token=cf-super-secret-value"
                    .to_string(),
            ),
            certificate_name: None,
        };
        let dns_res =
            run_cert_preflight_with(&dns_req, &cfg, false, true, &resolver)
                .await
                .unwrap();
        assert_eq!(true, dns_res.ok, "{dns_res:?}");
        assert_eq!("ok", find_check(&dns_res, "domain_eligibility").status);
        assert_eq!(
            "ok",
            find_check(&dns_res, "dns_provider_credentials").status
        );
        let json_str = serde_json::to_string(&dns_res).unwrap();
        assert!(!json_str.contains("cf-super-secret-value"), "{json_str}");
    }

    #[tokio::test]
    async fn test_preflight_listener_readiness_and_acme_disabled() {
        let no_443 = config_from_toml(
            r#"
[servers.http]
addr = "0.0.0.0:80"
"#,
        );
        let ready = config_from_toml(
            r#"
[servers.http]
addr = "0.0.0.0:80"
[servers.https]
addr = "0.0.0.0:443"
global_certificates = true
"#,
        );
        let resolver = public_resolver();

        // Missing :443 under tls-alpn-01 -> fail.
        let alpn_req = CertPreflightRequest {
            domains: vec!["app.example.com".to_string()],
            challenge: Some("tls-alpn-01".to_string()),
            ..Default::default()
        };
        let alpn_fail =
            run_cert_preflight_with(&alpn_req, &no_443, false, true, &resolver)
                .await
                .unwrap();
        assert_eq!(false, alpn_fail.ok);
        assert_eq!("fail", find_check(&alpn_fail, "listener_readiness").status);

        // :80 / :443 present -> ok.
        let alpn_ok =
            run_cert_preflight_with(&alpn_req, &ready, false, true, &resolver)
                .await
                .unwrap();
        assert_eq!(true, alpn_ok.ok);
        assert_eq!("ok", find_check(&alpn_ok, "listener_readiness").status);

        // Missing :443 under http-01 -> warn (ok stays true).
        let http_req = CertPreflightRequest {
            domains: vec!["app.example.com".to_string()],
            challenge: Some("http-01".to_string()),
            ..Default::default()
        };
        let http_warn =
            run_cert_preflight_with(&http_req, &no_443, false, true, &resolver)
                .await
                .unwrap();
        assert_eq!(true, http_warn.ok);
        assert_eq!("warn", find_check(&http_warn, "listener_readiness").status);

        // acme_disabled -> fail.
        let disabled_res =
            run_cert_preflight_with(&http_req, &ready, true, true, &resolver)
                .await
                .unwrap();
        assert_eq!(false, disabled_res.ok);
        assert_eq!(
            "acme_disabled",
            find_check(&disabled_res, "acme_enabled").code
        );
    }

    #[tokio::test]
    async fn test_preflight_dns_provider_secret_non_leakage() {
        let cfg = config_from_toml(
            r#"
[servers.https]
addr = "0.0.0.0:443"
global_certificates = true
"#,
        );
        let resolver = public_resolver();

        // $FILE: reference resolved in memory without leaking file contents.
        let mut secret_file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(
            &mut secret_file,
            b"https://alidns.aliyuncs.com?access_key_id=ak123&access_key_secret=top-ali-secret\n",
        )
        .unwrap();
        let file_req = CertPreflightRequest {
            domains: vec!["app.example.com".to_string()],
            challenge: Some("dns-01".to_string()),
            dns_provider: Some("ali".to_string()),
            dns_service_url: Some(format!(
                "$FILE:{}",
                secret_file.path().display()
            )),
            certificate_name: None,
        };
        let file_res =
            run_cert_preflight_with(&file_req, &cfg, false, false, &resolver)
                .await
                .unwrap();
        assert_eq!(true, file_res.ok, "{file_res:?}");
        let file_json = serde_json::to_string(&file_res).unwrap();
        assert!(!file_json.contains("ak123"), "{file_json}");
        assert!(!file_json.contains("top-ali-secret"), "{file_json}");
        assert!(
            file_json.contains("https://alidns.aliyuncs.com"),
            "{file_json}"
        );

        // Invalid provider fails cleanly; manual provider warns.
        let bad_provider = CertPreflightRequest {
            domains: vec!["app.example.com".to_string()],
            challenge: Some("dns-01".to_string()),
            dns_provider: Some("route53".to_string()),
            dns_service_url: None,
            certificate_name: None,
        };
        let bad_res = run_cert_preflight_with(
            &bad_provider,
            &cfg,
            false,
            false,
            &resolver,
        )
        .await
        .unwrap();
        assert_eq!(false, bad_res.ok);
        assert_eq!(
            "invalid_dns_provider",
            find_check(&bad_res, "dns_provider_credentials").code
        );

        let manual_req = CertPreflightRequest {
            domains: vec!["app.example.com".to_string()],
            challenge: Some("dns-01".to_string()),
            dns_provider: Some("manual".to_string()),
            dns_service_url: None,
            certificate_name: None,
        };
        let manual_res =
            run_cert_preflight_with(&manual_req, &cfg, false, false, &resolver)
                .await
                .unwrap();
        assert_eq!(true, manual_res.ok);
        assert_eq!(
            "dns_manual_mode",
            find_check(&manual_res, "dns_provider_credentials").code
        );

        // Unset env var inside query parameter fails and leaks zero values.
        let missing_env_req = CertPreflightRequest {
            domains: vec!["app.example.com".to_string()],
            challenge: Some("dns-01".to_string()),
            dns_provider: Some("cf".to_string()),
            dns_service_url: Some(
                "https://api.cloudflare.com?token=$ENV:PINGAP_NO_SUCH_CF_TOK_999&extra=secret-q"
                    .to_string(),
            ),
            certificate_name: None,
        };
        let missing_env_res = run_cert_preflight_with(
            &missing_env_req,
            &cfg,
            false,
            false,
            &resolver,
        )
        .await
        .unwrap();
        assert_eq!(false, missing_env_res.ok);
        assert_eq!(
            "missing_dns_env_var",
            find_check(&missing_env_res, "dns_provider_credentials").code
        );
        let env_json = serde_json::to_string(&missing_env_res).unwrap();
        assert!(!env_json.contains("secret-q"), "{env_json}");
    }

    #[tokio::test]
    async fn test_preflight_mocked_dns_resolution_outcomes() {
        let cfg = config_from_toml(
            r#"
[servers.http]
addr = "0.0.0.0:80"
[servers.https]
addr = "0.0.0.0:443"
global_certificates = true
"#,
        );
        let req = CertPreflightRequest {
            domains: vec!["app.example.com".to_string()],
            challenge: Some("http-01".to_string()),
            ..Default::default()
        };

        // Private / loopback IP under http-01 -> warn.
        let private_resolver = |_host: String| -> LookupFuture {
            Box::pin(async { Ok(vec!["127.0.0.1".parse().unwrap()]) })
        };
        let priv_res =
            run_cert_preflight_with(&req, &cfg, false, true, &private_resolver)
                .await
                .unwrap();
        assert_eq!(true, priv_res.ok);
        let priv_dns = find_check(&priv_res, "dns_resolution");
        assert_eq!("warn", priv_dns.status);
        assert_eq!("non_public_ip", priv_dns.code);

        // Unresolved -> fail.
        let err_resolver = |_host: String| -> LookupFuture {
            Box::pin(async { Err("NXDOMAIN".to_string()) })
        };
        let err_res =
            run_cert_preflight_with(&req, &cfg, false, true, &err_resolver)
                .await
                .unwrap();
        assert_eq!(false, err_res.ok);
        let err_dns = find_check(&err_res, "dns_resolution");
        assert_eq!("fail", err_dns.status);
        assert_eq!("dns_lookup_failed", err_dns.code);

        // Public IP -> ok.
        let ok_resolver = public_resolver();
        let ok_res =
            run_cert_preflight_with(&req, &cfg, false, true, &ok_resolver)
                .await
                .unwrap();
        assert_eq!(true, ok_res.ok);
        let ok_dns = find_check(&ok_res, "dns_resolution");
        assert_eq!("ok", ok_dns.status);
        assert_eq!("dns_resolved", ok_dns.code);
    }

    #[tokio::test]
    async fn test_preflight_http_endpoint_allows_readonly_and_auth() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(
            &file,
            r#"
[basic]
name = "preflight-http"

[servers.http]
addr = "0.0.0.0:80"

[servers.https]
addr = "0.0.0.0:443"
global_certificates = true
"#,
        )
        .unwrap();
        let manager = Arc::new(
            pingap_config::new_file_config_manager(file.to_str().unwrap())
                .unwrap(),
        );
        let runtime =
            crate::runtime::ProxyRuntime::new(manager, None, None, false);
        let rw_tok = "rw-pf-tok";
        let ro_tok = "ro-pf-tok";
        let rw_hash = hex::encode(sha2::Sha256::digest(rw_tok.as_bytes()));
        let ro_hash = hex::encode(sha2::Sha256::digest(ro_tok.as_bytes()));
        let admin_conf = toml::from_str::<pingap_config::PluginConf>(&format!(
            r#"
category = "admin"
path = "/"
tokens = ["rw:{rw_hash}"]
readonly_tokens = ["ro:{ro_hash}"]
"#
        ))
        .unwrap();
        let mut admin = runtime.with_plugin_scope(|| {
            crate::plugin::admin::AdminServe::try_from(&admin_conf).unwrap()
        });
        admin.test_runtime = Some(runtime);

        // Unauthenticated -> 401.
        let unauth = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "POST",
            "/api/certificates/preflight",
            &[],
            r#"{"domains":["localhost"]}"#,
        )
        .await;
        assert_eq!(401, unauth.status.as_u16());

        // Read-only token -> 200 OK.
        let ro_resp = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "POST",
            "/api/certificates/preflight",
            &[("Authorization", &format!("Bearer {ro_tok}"))],
            r#"{"domains":["localhost"],"challenge":"http-01"}"#,
        )
        .await;
        assert_eq!(200, ro_resp.status.as_u16());
        let parsed: CertPreflightResponse =
            serde_json::from_slice(&ro_resp.body).unwrap();
        assert_eq!(false, parsed.ok);
        assert_eq!(true, parsed.recommend_local_ca);

        // Read-write token -> 200 OK, bad JSON -> 400.
        let bad_resp = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "POST",
            "/api/certificates/preflight",
            &[("Authorization", &format!("Bearer {rw_tok}"))],
            "{bad-json",
        )
        .await;
        assert_eq!(400, bad_resp.status.as_u16());
    }

    #[tokio::test]
    async fn test_preflight_masked_dns_service_url_resolution_and_rejection() {
        let cfg = config_from_toml(
            r#"
[servers.https]
addr = "0.0.0.0:443"
global_certificates = true

[certificates.cf_a]
domains = "a.example.com"
acme = "lets_encrypt"
dns_challenge = true
dns_provider = "cf"
dns_service_url = "https://api.cloudflare.com?token=shared-secret-token"

[certificates.cf_b]
domains = "b.example.com"
acme = "lets_encrypt"
dns_challenge = true
dns_provider = "cf"
dns_service_url = "https://api.cloudflare.com?token=shared-secret-token"

[certificates.ali_cert]
domains = "ali.example.com"
acme = "lets_encrypt"
dns_challenge = true
dns_provider = "ali"
dns_service_url = "https://alidns.aliyuncs.com?access_key_id=ak-secret&access_key_secret=sk-secret"
"#,
        );
        let masked_cfg = mask_pingap_config(&cfg);
        let masked_cf = masked_cfg.certificates["cf_a"]
            .dns_service_url
            .clone()
            .unwrap();
        let masked_ali = masked_cfg.certificates["ali_cert"]
            .dns_service_url
            .clone()
            .unwrap();
        assert!(masked_cf.starts_with("https://api.cloudflare.com?crc32:"));
        assert!(masked_ali.starts_with("https://alidns.aliyuncs.com?crc32:"));
        let resolver = public_resolver();

        // Single masked URL match (Ali) -> resolves and validates without leaking secrets.
        let ali_res = run_cert_preflight_with(
            &CertPreflightRequest {
                domains: vec!["ali.example.com".to_string()],
                challenge: Some("dns-01".to_string()),
                dns_provider: Some("ali".to_string()),
                dns_service_url: Some(masked_ali.clone()),
                certificate_name: None,
            },
            &cfg,
            false,
            true,
            &resolver,
        )
        .await
        .unwrap();
        assert_eq!(true, ali_res.ok, "{ali_res:?}");
        let ali_cred = find_check(&ali_res, "dns_provider_credentials");
        assert_eq!("dns_credentials_valid", ali_cred.code);
        let ali_json = serde_json::to_string(&ali_res).unwrap();
        assert!(!ali_json.contains("ak-secret"));
        assert!(!ali_json.contains("sk-secret"));

        // Multiple certificates sharing masked URL disambiguated by domain match.
        let cf_domain_res = run_cert_preflight_with(
            &CertPreflightRequest {
                domains: vec!["b.example.com".to_string()],
                challenge: Some("dns-01".to_string()),
                dns_provider: Some("cf".to_string()),
                dns_service_url: Some(masked_cf.clone()),
                certificate_name: None,
            },
            &cfg,
            false,
            true,
            &resolver,
        )
        .await
        .unwrap();
        assert_eq!(true, cf_domain_res.ok, "{cf_domain_res:?}");
        assert_eq!(
            "dns_credentials_valid",
            find_check(&cf_domain_res, "dns_provider_credentials").code
        );

        // Disambiguated by explicit certificate_name even for an unrelated domain.
        let cf_named_res = run_cert_preflight_with(
            &CertPreflightRequest {
                domains: vec!["new.example.com".to_string()],
                challenge: Some("dns-01".to_string()),
                dns_provider: Some("cf".to_string()),
                dns_service_url: Some(masked_cf.clone()),
                certificate_name: Some("cf_a".to_string()),
            },
            &cfg,
            false,
            true,
            &resolver,
        )
        .await
        .unwrap();
        assert_eq!(true, cf_named_res.ok, "{cf_named_res:?}");
        assert_eq!(
            "dns_credentials_valid",
            find_check(&cf_named_res, "dns_provider_credentials").code
        );

        // Ambiguous masked URL without certificate_name or matching domain -> fail cleanly.
        let ambig_res = run_cert_preflight_with(
            &CertPreflightRequest {
                domains: vec!["other.example.com".to_string()],
                challenge: Some("dns-01".to_string()),
                dns_provider: Some("cf".to_string()),
                dns_service_url: Some(masked_cf),
                certificate_name: None,
            },
            &cfg,
            false,
            true,
            &resolver,
        )
        .await
        .unwrap();
        assert_eq!(false, ambig_res.ok);
        assert_eq!(
            "ambiguous_dns_service_url",
            find_check(&ambig_res, "dns_provider_credentials").code
        );
        let ambig_json = serde_json::to_string(&ambig_res).unwrap();
        assert!(!ambig_json.contains("shared-secret-token"));

        // Bogus crc32:DEADBEEF -> fail cleanly without leaking any secret.
        let bogus_res = run_cert_preflight_with(
            &CertPreflightRequest {
                domains: vec!["a.example.com".to_string()],
                challenge: Some("dns-01".to_string()),
                dns_provider: Some("cf".to_string()),
                dns_service_url: Some(
                    "https://api.cloudflare.com?crc32:DEADBEEF".to_string(),
                ),
                certificate_name: None,
            },
            &cfg,
            false,
            true,
            &resolver,
        )
        .await
        .unwrap();
        assert_eq!(false, bogus_res.ok);
        assert_eq!(
            "unresolved_dns_service_url",
            find_check(&bogus_res, "dns_provider_credentials").code
        );
        let bogus_json = serde_json::to_string(&bogus_res).unwrap();
        assert!(!bogus_json.contains("shared-secret-token"));
        assert!(!bogus_json.contains("ak-secret"));
        assert!(!bogus_json.contains("sk-secret"));
    }

    #[tokio::test]
    async fn test_preflight_http_readonly_submits_masked_dns_service_url() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(
            &file,
            r#"
[basic]
name = "preflight-masked-http"

[servers.https]
addr = "0.0.0.0:443"
global_certificates = true

[certificates.cf_prod]
domains = "app.localhost"
acme = "lets_encrypt"
dns_challenge = true
dns_provider = "cf"
dns_service_url = "https://api.cloudflare.com?token=ro-super-secret-cf-token"
"#,
        )
        .unwrap();
        let manager = Arc::new(
            pingap_config::new_file_config_manager(file.to_str().unwrap())
                .unwrap(),
        );
        let runtime =
            crate::runtime::ProxyRuntime::new(manager, None, None, false);
        let rw_tok = "rw-masked-pf-tok";
        let ro_tok = "ro-masked-pf-tok";
        let rw_hash = hex::encode(sha2::Sha256::digest(rw_tok.as_bytes()));
        let ro_hash = hex::encode(sha2::Sha256::digest(ro_tok.as_bytes()));
        let admin_conf = toml::from_str::<pingap_config::PluginConf>(&format!(
            r#"
category = "admin"
path = "/"
tokens = ["rw:{rw_hash}"]
readonly_tokens = ["ro:{ro_hash}"]
"#
        ))
        .unwrap();
        let mut admin = runtime.with_plugin_scope(|| {
            crate::plugin::admin::AdminServe::try_from(&admin_conf).unwrap()
        });
        admin.test_runtime = Some(runtime);

        // Fetch masked config as read_only user just like the UI does.
        let cfg_resp = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "GET",
            "/api/configs/certificate",
            &[("Authorization", &format!("Bearer {ro_tok}"))],
            "",
        )
        .await;
        assert_eq!(200, cfg_resp.status.as_u16());
        let cfg_json: serde_json::Value =
            serde_json::from_slice(&cfg_resp.body).unwrap();
        let masked_url = cfg_json["cf_prod"]["dns_service_url"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(masked_url.starts_with("https://api.cloudflare.com?crc32:"));
        assert!(!masked_url.contains("ro-super-secret-cf-token"));

        // Submit the masked dns_service_url as read_only -> dns_credentials_valid.
        let ok_resp = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "POST",
            "/api/certificates/preflight",
            &[("Authorization", &format!("Bearer {ro_tok}"))],
            &serde_json::json!({
                "domains": ["app.localhost"],
                "challenge": "dns-01",
                "dns_provider": "cf",
                "dns_service_url": masked_url
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, ok_resp.status.as_u16());
        let parsed: CertPreflightResponse =
            serde_json::from_slice(&ok_resp.body).unwrap();
        let cred = find_check(&parsed, "dns_provider_credentials");
        assert_eq!("ok", cred.status, "{parsed:?}");
        assert_eq!("dns_credentials_valid", cred.code);
        let ok_body_str = String::from_utf8_lossy(&ok_resp.body);
        assert!(!ok_body_str.contains("ro-super-secret-cf-token"));

        // Submit a bogus crc32:DEADBEEF as read_only -> fails cleanly without leaking any secret.
        let bogus_resp = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "POST",
            "/api/certificates/preflight",
            &[("Authorization", &format!("Bearer {ro_tok}"))],
            &serde_json::json!({
                "domains": ["app.localhost"],
                "challenge": "dns-01",
                "dns_provider": "cf",
                "dns_service_url": "https://api.cloudflare.com?crc32:DEADBEEF"
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, bogus_resp.status.as_u16());
        let bogus_parsed: CertPreflightResponse =
            serde_json::from_slice(&bogus_resp.body).unwrap();
        let bogus_cred = find_check(&bogus_parsed, "dns_provider_credentials");
        assert_eq!("fail", bogus_cred.status, "{bogus_parsed:?}");
        assert_eq!("unresolved_dns_service_url", bogus_cred.code);
        let bogus_body_str = String::from_utf8_lossy(&bogus_resp.body);
        assert!(!bogus_body_str.contains("ro-super-secret-cf-token"));
    }

    #[tokio::test]
    async fn test_preflight_readonly_rejects_arbitrary_env_and_file_references()
    {
        let dir = tempfile::tempdir().unwrap();
        let stored_file = dir.path().join("stored-cf.url");
        std::fs::write(
            &stored_file,
            "https://api.cloudflare.com?token=stored-file-secret\n",
        )
        .unwrap();
        let arbitrary_file = dir.path().join("arbitrary-cf.url");
        std::fs::write(
            &arbitrary_file,
            "https://api.cloudflare.com?token=arbitrary-file-secret\n",
        )
        .unwrap();

        let cfg_file = dir.path().join("pingap.toml");
        std::fs::write(
            &cfg_file,
            format!(
                r#"
[basic]
name = "preflight-ro-oracle"

[servers.https]
addr = "0.0.0.0:443"
global_certificates = true

[certificates.cf_file]
domains = "app.localhost"
acme = "lets_encrypt"
dns_challenge = true
dns_provider = "cf"
dns_service_url = "$FILE:{}"

[certificates.cf_env_q]
domains = "env.localhost"
acme = "lets_encrypt"
dns_challenge = true
dns_provider = "cf"
dns_service_url = "https://api.cloudflare.com?token=$ENV:PINGAP_PREFLIGHT_MISSING_123"
"#,
                stored_file.display()
            ),
        )
        .unwrap();

        let manager = Arc::new(
            pingap_config::new_file_config_manager(cfg_file.to_str().unwrap())
                .unwrap(),
        );
        let runtime =
            crate::runtime::ProxyRuntime::new(manager, None, None, false);
        let rw_tok = "rw-oracle-tok";
        let ro_tok = "ro-oracle-tok";
        let rw_hash = hex::encode(sha2::Sha256::digest(rw_tok.as_bytes()));
        let ro_hash = hex::encode(sha2::Sha256::digest(ro_tok.as_bytes()));
        let admin_conf = toml::from_str::<pingap_config::PluginConf>(&format!(
            r#"
category = "admin"
path = "/"
tokens = ["rw:{rw_hash}"]
readonly_tokens = ["ro:{ro_hash}"]
"#
        ))
        .unwrap();
        let mut admin = runtime.with_plugin_scope(|| {
            crate::plugin::admin::AdminServe::try_from(&admin_conf).unwrap()
        });
        admin.test_runtime = Some(runtime);

        // 1. Read-only caller CAN preflight an existing stored cert's `$FILE:` reference.
        let stored_ok = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "POST",
            "/api/certificates/preflight",
            &[("Authorization", &format!("Bearer {ro_tok}"))],
            &serde_json::json!({
                "domains": ["app.localhost"],
                "challenge": "dns-01",
                "dns_provider": "cf",
                "certificate_name": "cf_file",
                "dns_service_url": format!("$FILE:{}", stored_file.display())
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, stored_ok.status.as_u16());
        let parsed_ok: CertPreflightResponse =
            serde_json::from_slice(&stored_ok.body).unwrap();
        assert_eq!(
            "dns_credentials_valid",
            find_check(&parsed_ok, "dns_provider_credentials").code
        );
        assert!(
            !String::from_utf8_lossy(&stored_ok.body)
                .contains("stored-file-secret")
        );

        // 2. Read-only caller is REJECTED (403) on arbitrary `$FILE:` or `$ENV:` inputs
        //    (including existing files, missing files, env vars, query-embedded `$ENV:`, and `%24ENV:`),
        //    and cannot cross-match another certificate's reference when `certificate_name` is set.
        for bad_payload in [
            serde_json::json!({
                "domains": ["app.localhost"],
                "challenge": "dns-01",
                "dns_provider": "cf",
                "dns_service_url": format!("$FILE:{}", arbitrary_file.display())
            }),
            serde_json::json!({
                "domains": ["app.localhost"],
                "challenge": "dns-01",
                "dns_provider": "cf",
                "dns_service_url": "$FILE:/no/such/pingap/secret.file"
            }),
            serde_json::json!({
                "domains": ["app.localhost"],
                "challenge": "dns-01",
                "dns_provider": "cf",
                "dns_service_url": "$ENV:PATH"
            }),
            serde_json::json!({
                "domains": ["app.localhost"],
                "challenge": "dns-01",
                "dns_provider": "cf",
                "dns_service_url": "https://api.cloudflare.com?token=$ENV:PATH"
            }),
            serde_json::json!({
                "domains": ["app.localhost"],
                "challenge": "dns-01",
                "dns_provider": "cf",
                "dns_service_url": "https://api.cloudflare.com?token=%24ENV:PATH"
            }),
            serde_json::json!({
                "domains": ["app.localhost"],
                "challenge": "dns-01",
                "dns_provider": "cf",
                "certificate_name": "cf_env_q",
                "dns_service_url": format!("$FILE:{}", stored_file.display())
            }),
        ] {
            let resp = crate::plugin::admin::tests::call_with_headers(
                &admin,
                "POST",
                "/api/certificates/preflight",
                &[("Authorization", &format!("Bearer {ro_tok}"))],
                &bad_payload.to_string(),
            )
            .await;
            assert_eq!(403, resp.status.as_u16(), "{bad_payload}");
            assert!(
                !String::from_utf8_lossy(&resp.body)
                    .contains("arbitrary-file-secret")
            );
        }

        // 3. Matching stored query-embedded `$ENV:` with matching `certificate_name` is permitted.
        let stored_env_resp = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "POST",
            "/api/certificates/preflight",
            &[("Authorization", &format!("Bearer {ro_tok}"))],
            &serde_json::json!({
                "domains": ["env.localhost"],
                "challenge": "dns-01",
                "dns_provider": "cf",
                "certificate_name": "cf_env_q",
                "dns_service_url": "https://api.cloudflare.com?token=$ENV:PINGAP_PREFLIGHT_MISSING_123"
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, stored_env_resp.status.as_u16());

        // 4. Read-write caller CAN still preflight an arbitrary `$FILE:` reference.
        let rw_resp = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "POST",
            "/api/certificates/preflight",
            &[("Authorization", &format!("Bearer {rw_tok}"))],
            &serde_json::json!({
                "domains": ["app.localhost"],
                "challenge": "dns-01",
                "dns_provider": "cf",
                "dns_service_url": format!("$FILE:{}", arbitrary_file.display())
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, rw_resp.status.as_u16());
        let rw_parsed: CertPreflightResponse =
            serde_json::from_slice(&rw_resp.body).unwrap();
        assert_eq!(
            "dns_credentials_valid",
            find_check(&rw_parsed, "dns_provider_credentials").code
        );
    }

    #[tokio::test]
    async fn test_readonly_preflight_redacts_dns_service_url_from_reference() {
        let dir = tempfile::tempdir().unwrap();
        let stored_file = dir.path().join("stored-cf.url");
        std::fs::write(
            &stored_file,
            "https://internal-dns.example?token=stored-file-secret\n",
        )
        .unwrap();

        let cfg_file = dir.path().join("pingap.toml");
        std::fs::write(
            &cfg_file,
            format!(
                r#"
[basic]
name = "preflight-redact"

[servers.https]
addr = "0.0.0.0:443"
global_certificates = true

[certificates.cf_file]
domains = "app.localhost"
acme = "lets_encrypt"
dns_challenge = true
dns_provider = "cf"
dns_service_url = "$FILE:{}"
"#,
                stored_file.display()
            ),
        )
        .unwrap();

        let manager = Arc::new(
            pingap_config::new_file_config_manager(cfg_file.to_str().unwrap())
                .unwrap(),
        );
        let runtime =
            crate::runtime::ProxyRuntime::new(manager, None, None, false);
        let rw_tok = "rw-redact-tok";
        let ro_tok = "ro-redact-tok";
        let rw_hash = hex::encode(sha2::Sha256::digest(rw_tok.as_bytes()));
        let ro_hash = hex::encode(sha2::Sha256::digest(ro_tok.as_bytes()));
        let admin_conf = toml::from_str::<pingap_config::PluginConf>(&format!(
            r#"
category = "admin"
path = "/"
tokens = ["rw:{rw_hash}"]
readonly_tokens = ["ro:{ro_hash}"]
"#
        ))
        .unwrap();
        let mut admin = runtime.with_plugin_scope(|| {
            crate::plugin::admin::AdminServe::try_from(&admin_conf).unwrap()
        });
        admin.test_runtime = Some(runtime);

        // 1. Read-only caller with stored `$FILE:` gets `[redacted]`, never internal host.
        let ro_file_resp = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "POST",
            "/api/certificates/preflight",
            &[("Authorization", &format!("Bearer {ro_tok}"))],
            &serde_json::json!({
                "domains": ["app.localhost"],
                "challenge": "dns-01",
                "dns_provider": "cf",
                "certificate_name": "cf_file",
                "dns_service_url": format!("$FILE:{}", stored_file.display())
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, ro_file_resp.status.as_u16());
        let ro_file_parsed: CertPreflightResponse =
            serde_json::from_slice(&ro_file_resp.body).unwrap();
        let ro_file_detail =
            &find_check(&ro_file_parsed, "dns_provider_credentials").detail;
        assert_eq!(
            "DNS-01 provider 'cf' endpoint ([redacted]) and required parameters are configured.",
            ro_file_detail
        );
        assert!(!ro_file_detail.contains("internal-dns.example"));

        // 2. Read-write caller with the same stored `$FILE:` still sees scheme://host.
        let rw_file_resp = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "POST",
            "/api/certificates/preflight",
            &[("Authorization", &format!("Bearer {rw_tok}"))],
            &serde_json::json!({
                "domains": ["app.localhost"],
                "challenge": "dns-01",
                "dns_provider": "cf",
                "certificate_name": "cf_file",
                "dns_service_url": format!("$FILE:{}", stored_file.display())
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, rw_file_resp.status.as_u16());
        let rw_file_parsed: CertPreflightResponse =
            serde_json::from_slice(&rw_file_resp.body).unwrap();
        assert_eq!(
            "DNS-01 provider 'cf' endpoint (https://internal-dns.example) and required parameters are configured.",
            find_check(&rw_file_parsed, "dns_provider_credentials").detail
        );

        // 3. Read-only caller with a literal URL still sees scheme://host.
        let ro_lit_resp = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "POST",
            "/api/certificates/preflight",
            &[("Authorization", &format!("Bearer {ro_tok}"))],
            &serde_json::json!({
                "domains": ["app.localhost"],
                "challenge": "dns-01",
                "dns_provider": "cf",
                "dns_service_url": "https://public-dns.example?token=lit-tok"
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, ro_lit_resp.status.as_u16());
        let ro_lit_parsed: CertPreflightResponse =
            serde_json::from_slice(&ro_lit_resp.body).unwrap();
        assert_eq!(
            "DNS-01 provider 'cf' endpoint (https://public-dns.example) and required parameters are configured.",
            find_check(&ro_lit_parsed, "dns_provider_credentials").detail
        );

        // 4. Read-only caller with a `crc32:` masked URL from a whole `$ENV:` reference
        //    also gets `[redacted]` without revealing the internal hostname.
        let mut config = PingapConfig::default();
        config.certificates.insert(
            "cf_env".to_string(),
            pingap_config::CertificateConf {
                domains: Some("env.localhost".to_string()),
                dns_challenge: Some(true),
                dns_provider: Some("cf".to_string()),
                dns_service_url: Some(
                    "https://env-dns.internal?token=secret-env-tok".to_string(),
                ),
                ..Default::default()
            },
        );
        config.referenced_entries.insert(
            (pingap_config::Category::Certificate, "cf_env".to_string()),
            ["https://env-dns.internal?token=secret-env-tok".to_string()]
                .into_iter()
                .collect(),
        );
        let masked_cfg =
            pingap_config::mask_pingap_config_with_entry_referenced(
                &config,
                &config.referenced,
                &config.referenced_entries,
            );
        let masked_url = masked_cfg.certificates["cf_env"]
            .dns_service_url
            .clone()
            .unwrap();
        assert!(masked_url.contains("crc32:"), "{masked_url}");

        let mut stored_certs = HashMap::new();
        stored_certs.insert(
            "cf_env".to_string(),
            pingap_config::CertificateConf {
                domains: Some("env.localhost".to_string()),
                dns_challenge: Some(true),
                dns_provider: Some("cf".to_string()),
                dns_service_url: Some("$ENV:CF_DNS_SVC_URL".to_string()),
                ..Default::default()
            },
        );

        let resolver = |_: String| -> LookupFuture {
            Box::pin(async { Ok(vec!["1.2.3.4".parse().unwrap()]) })
        };
        let req = CertPreflightRequest {
            domains: vec!["env.localhost".to_string()],
            challenge: Some("dns-01".to_string()),
            dns_provider: Some("cf".to_string()),
            dns_service_url: Some(masked_url),
            certificate_name: Some("cf_env".to_string()),
        };
        let ro_masked_res = run_cert_preflight_with_access(
            &req,
            &config,
            &stored_certs,
            true,
            false,
            false,
            &resolver,
        )
        .await
        .unwrap();
        let ro_masked_detail =
            &find_check(&ro_masked_res, "dns_provider_credentials").detail;
        assert_eq!(
            "DNS-01 provider 'cf' endpoint ([redacted]) and required parameters are configured.",
            ro_masked_detail
        );
        assert!(!ro_masked_detail.contains("env-dns.internal"));

        let rw_masked_res = run_cert_preflight_with_access(
            &req,
            &config,
            &stored_certs,
            false,
            false,
            false,
            &resolver,
        )
        .await
        .unwrap();
        assert_eq!(
            "DNS-01 provider 'cf' endpoint (https://env-dns.internal) and required parameters are configured.",
            find_check(&rw_masked_res, "dns_provider_credentials").detail
        );
    }
}
