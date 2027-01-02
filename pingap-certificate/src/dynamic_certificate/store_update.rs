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

use super::super::client_auth::ClientAuthPolicy;
use super::super::local_ca::parse_ip_literal;
use super::super::{
    DynamicCertificates, Error, LOG_TARGET, TlsCertificate, certificate_key,
    split_certificate_key, unused_certificate_key,
};
use super::{DEFAULT_SERVER_NAME, Result};
use ahash::AHashMap;
use pingap_config::{CertificateConf, Hashable};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tracing::warn;

/// Puts `cert` into the store under `key`, unless another certificate has
/// the key already: one certificate serves a name for each kind of key,
/// and the one that came first keeps it. Whether `cert` has the key.
fn claim(
    certs: &mut DynamicCertificates,
    key: String,
    cert: &Arc<TlsCertificate>,
) -> bool {
    use std::collections::hash_map::Entry;
    match certs.entry(key) {
        Entry::Vacant(entry) => {
            entry.insert(Arc::clone(cert));
            true
        },
        Entry::Occupied(entry) => {
            let serving = entry.get();
            let held = serving.name == cert.name;
            if !held {
                let (domain, rsa) = split_certificate_key(entry.key());
                warn!(
                    target: LOG_TARGET,
                    domain,
                    rsa,
                    serving = serving.name,
                    ignored = cert.name,
                    "two certificates with the same kind of key for one domain, only one of them is served"
                );
            }
            held
        },
    }
}

/// Keeps in the store a certificate that has none of its keys: see
/// `unused_certificate_key`.
fn keep_unused(certs: &mut DynamicCertificates, cert: &Arc<TlsCertificate>) {
    if let Some(name) = &cert.name {
        certs
            .entry(unused_certificate_key(name))
            .or_insert_with(|| Arc::clone(cert));
    }
}

/// Builds the certificate store (domain -> certificate) from the
/// configurations, keeping every entry of `previous` whose configuration
/// did not change: its PEM, key and chain are not parsed and loaded again.
///
/// A domain is served by one certificate, or by two whose keys are of
/// different kinds: one RSA, one not (see [`DynamicCertificates`]). Of
/// two entries that name a domain with keys of the same kind only one is
/// used, and it is the same one every time: an entry of ACME gives way to
/// one that is not, and among the rest the first by name has it. It used
/// to be whichever the map gave last, another one in every process.
///
/// Returns the store, `(name, error)` for the entries that failed, and the
/// names that were built anew. An entry that failed keeps the certificate
/// `previous` has under its name, when there is one.
pub fn update_certificates(
    certificate_configs: &HashMap<String, CertificateConf>,
    previous: &DynamicCertificates,
) -> (DynamicCertificates, Vec<(String, String)>, Vec<String>) {
    update_certificates_with_local_ca_dir(certificate_configs, previous, None)
}

fn build_local_ca_certificate(
    conf: &CertificateConf,
    conf_hash_key: &str,
    local_ca_dir: Option<&Path>,
) -> Result<TlsCertificate> {
    if conf.acme.as_deref().is_some_and(|v| !v.trim().is_empty()) {
        return Err(Error::Invalid {
            category: "certificate".to_string(),
            message: "local_ca cannot be combined with acme".to_string(),
        });
    }
    if conf.dns_challenge.unwrap_or_default()
        || conf.tls_alpn_challenge.unwrap_or_default()
    {
        return Err(Error::Invalid {
            category: "certificate".to_string(),
            message: "local_ca cannot be combined with dns_challenge or tls_alpn_challenge"
                .to_string(),
        });
    }
    let domains = conf.domains.as_deref().unwrap_or_default();
    let mut cert = TlsCertificate::new_local_ca(domains, local_ca_dir)?;
    cert.hash_key = format!("{conf_hash_key}:{}", cert.hash_key);
    cert.buffer_days = conf.buffer_days.unwrap_or_default();
    cert.client_auth =
        ClientAuthPolicy::from_certificate_conf("certificate", conf)?;
    Ok(cert)
}

fn is_reusable_certificate(
    cert: &TlsCertificate,
    is_local_ca: bool,
    conf_hash_key: &str,
) -> bool {
    if is_local_ca {
        cert.local_only
            && cert
                .hash_key
                .split_once(':')
                .is_some_and(|(hash, _)| hash == conf_hash_key)
    } else {
        !cert.local_only && cert.hash_key == conf_hash_key
    }
}

pub(super) fn update_certificates_with_local_ca_dir(
    certificate_configs: &HashMap<String, CertificateConf>,
    previous: &DynamicCertificates,
    local_ca_dir: Option<&Path>,
) -> (DynamicCertificates, Vec<(String, String)>, Vec<String>) {
    let mut previous_by_name: AHashMap<&str, &Arc<TlsCertificate>> =
        AHashMap::with_capacity(previous.len());
    for cert in previous.values() {
        if let Some(name) = &cert.name {
            previous_by_name.entry(name.as_str()).or_insert(cert);
        }
    }

    let mut dynamic_certs = AHashMap::new();
    let mut errors = vec![];
    let mut updated = vec![];
    // The order a reload puts two stores together in
    // (`try_update_certificates_except` in the binary), so that a domain
    // is served by the same certificate either way.
    let mut entries: Vec<_> = certificate_configs.iter().collect();
    entries.sort_by_key(|(name, conf)| {
        let acme = !conf.local_ca.unwrap_or_default()
            && conf.acme.as_deref().is_some_and(|acme| !acme.is_empty());
        (acme, name.as_str())
    });
    let mut ip_fallback: [Option<Arc<TlsCertificate>>; 2] = [None, None];
    for (name, conf) in entries {
        let no_cert_or_key =
            conf.tls_cert.as_deref().is_none_or(|s| s.trim().is_empty())
                || conf.tls_key.as_deref().is_none_or(|s| s.trim().is_empty());
        let is_local_ca = conf.local_ca.unwrap_or_default() && no_cert_or_key;
        if !is_local_ca && (conf.tls_cert.is_none() || conf.tls_key.is_none()) {
            continue;
        }
        // The hash covers the configuration and, for file paths, the
        // files' content, so a matching one means nothing to reload.
        let hash_key = conf.hash_key();
        let reused = previous_by_name
            .get(name.as_str())
            .filter(|cert| {
                is_reusable_certificate(cert, is_local_ca, &hash_key)
            })
            .map(|cert| Arc::clone(cert));
        let cert_arc = match reused {
            Some(cert) => cert,
            None => {
                let built = if is_local_ca {
                    build_local_ca_certificate(conf, &hash_key, local_ca_dir)
                } else {
                    TlsCertificate::try_from(conf)
                };
                match built {
                    Ok(mut cert) => {
                        cert.name = Some(name.clone());
                        updated.push(name.clone());
                        Arc::new(cert)
                    },
                    // A certificate that cannot be built is reported, and the
                    // one it was to replace goes on serving: dropping the entry
                    // took its domains off the air over a bad upload. It
                    // serves what it served, not what the entry that failed
                    // says: the new `domains` and `is_default` belong to a
                    // certificate that is not there.
                    Err(e) => {
                        errors.push((name.clone(), e.to_string()));
                        let mut kept = None;
                        let mut held = false;
                        for (key, cert) in previous.iter() {
                            if cert.name.as_deref() == Some(name.as_str()) {
                                held |= claim(
                                    &mut dynamic_certs,
                                    key.clone(),
                                    cert,
                                );
                                kept = Some(cert);
                            }
                        }
                        if let Some(cert) = kept.filter(|_| !held) {
                            keep_unused(&mut dynamic_certs, cert);
                        }
                        continue;
                    },
                }
            },
        };

        // Determine which domains this certificate should be served for.
        let domains_to_serve: Cow<[String]> = if is_local_ca {
            Cow::Borrowed(&cert_arc.domains)
        } else if let Some(value) = &conf.domains {
            Cow::Owned(value.split(',').map(|s| s.trim().to_string()).collect())
        } else {
            Cow::Borrowed(&cert_arc.domains)
        };

        // Under the name in lower case: a server name is matched without
        // regard to case, and `Example.com` written here was a name no
        // handshake ever asked for.
        let is_rsa = cert_arc.is_rsa();
        let mut held = false;
        let mut has_ip_domain = false;
        // `a.example.com,` names one domain, not that and none.
        for domain in domains_to_serve.iter().filter(|d| !d.is_empty()) {
            let Some(domain) = crate::normalize_lookup_sni(domain) else {
                continue;
            };
            if parse_ip_literal(domain).is_some() {
                has_ip_domain = true;
            }
            let key = certificate_key(&domain.to_ascii_lowercase(), is_rsa);
            held |= claim(&mut dynamic_certs, key, &cert_arc);
        }

        if conf.is_default.unwrap_or_default() {
            let key = certificate_key(DEFAULT_SERVER_NAME, is_rsa);
            held |= claim(&mut dynamic_certs, key, &cert_arc);
        } else if is_local_ca && has_ip_domain {
            let slot = usize::from(is_rsa);
            if ip_fallback[slot].is_none() {
                ip_fallback[slot] = Some(Arc::clone(&cert_arc));
            }
        }
        // One that serves nothing - it names no domain, or others have
        // them all - is in the store all the same.
        if !held {
            keep_unused(&mut dynamic_certs, &cert_arc);
        }
    }
    // Let explicit `is_default` certificates take priority; if none was
    // claimed, allow a `local_ca` entry with IP domains to answer SNI-less
    // IP handshakes (RFC 6066 §3).
    for (slot, is_rsa) in [(0, false), (1, true)] {
        let default_key = certificate_key(DEFAULT_SERVER_NAME, is_rsa);
        if !dynamic_certs.contains_key(&default_key)
            && let Some(cert) = ip_fallback[slot].as_ref()
        {
            dynamic_certs.insert(default_key, Arc::clone(cert));
        }
    }
    (dynamic_certs, errors, updated)
}

/// Builds the certificate store from scratch: `update_certificates` with
/// nothing to reuse.
pub fn parse_certificates(
    certificate_configs: &HashMap<String, CertificateConf>,
) -> (DynamicCertificates, Vec<(String, String)>) {
    let (certs, errors, _) =
        update_certificates(certificate_configs, &AHashMap::new());
    (certs, errors)
}
