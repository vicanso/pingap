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

//! DNS-01 credential validation, masked URL disambiguation, and read-only
//! reference authorization for ACME certificate pre-flight checks.

use super::{
    CertPreflightRequest, PreflightCheck, make_check, normalize_domains,
};
use pingap_config::{
    Category, CertificateConf, DnsProvider, MissingReference, PingapConfig,
    PingapTomlConfig, is_reference, mask_pingap_config,
};
use std::collections::{BTreeSet, HashMap};
use url::Url;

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

pub(super) async fn check_dns_provider_credentials(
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

pub(super) fn readonly_dns_reference_allowed(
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
