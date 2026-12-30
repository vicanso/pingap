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

use ahash::AHashMap;
use serde::{Deserialize, Serialize};
use snafu::Snafu;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

mod chain;
mod client_auth;
mod dynamic_certificate;
mod loaded_certificate;
mod local_ca;
mod ocsp;
mod self_signed;
mod tls_backend;
mod tls_certificate;
mod validity_checker;

#[cfg(not(any(feature = "openssl", feature = "tls-rustls")))]
compile_error!(
    "pingap-certificate needs a TLS backend: enable the `openssl` (default) or `tls-rustls` feature"
);
#[cfg(all(feature = "openssl", feature = "tls-rustls"))]
compile_error!(
    "the `openssl` and `tls-rustls` features are mutually exclusive; build the rustls variant with `--no-default-features --features tls-rustls`"
);

/// Name of the TLS backend this binary was built with.
pub const TLS_BACKEND: &str = if cfg!(feature = "tls-rustls") {
    "rustls"
} else {
    "openssl"
};

pub static LOG_TARGET: &str = "pingap::certificate";

#[derive(Debug, Snafu)]
pub enum Error {
    #[snafu(display("X509 error, category: {category}, {message}"))]
    X509 { category: String, message: String },
    #[snafu(display("Invalid error, category: {category}, {message}"))]
    Invalid { message: String, category: String },
}

type Result<T, E = Error> = std::result::Result<T, E>;

/// Parses a byte slice into an IP address (IPv4 or IPv6)
///
/// # Arguments
/// * `data` - A byte slice containing the IP address data
///
/// # Returns
/// * `Result<IpAddr>` - The parsed IP address or an error if invalid
fn parse_ip_addr(data: &[u8]) -> Result<IpAddr> {
    Ok(match data.len() {
        4 => IpAddr::V4(Ipv4Addr::from(
            // Should not fail due to len check
            TryInto::<[u8; 4]>::try_into(data).map_err(|e| Error::Invalid {
                category: "ip_parse".to_string(),
                // 这个错误在逻辑上不应该发生，但我们还是处理它
                message: format!(
                    "internal slice conversion error (4 bytes): {e}"
                ),
            })?,
        )),
        16 => IpAddr::V6(Ipv6Addr::from(
            // Should not fail due to len check
            TryInto::<[u8; 16]>::try_into(data).map_err(|e| {
                Error::Invalid {
                    category: "ip_parse".to_string(),
                    message: format!(
                        "internal slice conversion error (16 bytes): {e}"
                    ),
                }
            })?,
        )),
        len => {
            return Err(Error::Invalid {
                category: "ip_parse".to_string(),
                message: format!("invalid ip address length: {len}"),
            });
        },
    })
}

/// Parses the leaf certificate's details from `pem` and returns them with
/// every PEM block of the bundle (leaf first, then the chain), each checked
/// to be a certificate. Each block is parsed once; the leaf used to be
/// parsed twice and every block copied.
pub fn parse_leaf_chain_certificates(
    pem: &str,
    key: &str,
) -> Result<(Certificate, Vec<Vec<u8>>)> {
    let pem_data_list = pingap_util::convert_certificate_bytes(Some(pem))
        .ok_or_else(|| Error::Invalid {
            category: "certificate".to_string(),
            message: "invalid pem data".to_string(),
        })?;
    let key = pingap_util::convert_certificate_bytes(Some(key))
        .and_then(|mut list| {
            if list.is_empty() {
                None
            } else {
                Some(list.swap_remove(0))
            }
        })
        .unwrap_or_default();

    let mut leaf_certificate = None;
    for (index, pem) in pem_data_list.iter().enumerate() {
        // The leaf's errors keep their own categories; a chain block that
        // does not parse is an invalid bundle.
        let leaf = index == 0;
        let pem_error = |e: &dyn std::fmt::Display| {
            if leaf {
                Error::X509 {
                    category: "parse_x509_pem".to_string(),
                    message: e.to_string(),
                }
            } else {
                Error::Invalid {
                    category: "x509_from_pem".to_string(),
                    message: e.to_string(),
                }
            }
        };
        let x509_error = |e: &dyn std::fmt::Display| {
            if leaf {
                Error::X509 {
                    category: "parse_x509".to_string(),
                    message: e.to_string(),
                }
            } else {
                Error::Invalid {
                    category: "x509_from_pem".to_string(),
                    message: e.to_string(),
                }
            }
        };
        let (_, block) =
            x509_parser::pem::parse_x509_pem(pem).map_err(|e| pem_error(&e))?;
        let x509 = block.parse_x509().map_err(|e| x509_error(&e))?;
        if !leaf {
            continue;
        }
        let mut dns_names = vec![];
        if let Ok(Some(subject_alternative_name)) =
            x509.subject_alternative_name()
        {
            // get dns name and ip address of certificate
            for item in subject_alternative_name.value.general_names.iter() {
                match item {
                    x509_parser::prelude::GeneralName::DNSName(name) => {
                        dns_names.push(name.to_string());
                    },
                    x509_parser::prelude::GeneralName::IPAddress(data) => {
                        if let Ok(addr) = parse_ip_addr(data) {
                            dns_names.push(addr.to_string());
                        }
                    },
                    _ => {},
                };
            }
        };
        dns_names.sort();
        let validity = x509.validity();
        leaf_certificate = Some(Certificate {
            domains: dns_names,
            pem: pem.clone(),
            not_after: validity.not_after.timestamp(),
            not_before: validity.not_before.timestamp(),
            issuer: x509.issuer.to_string(),
            ..Default::default()
        });
    }
    let Some(mut leaf_certificate) = leaf_certificate else {
        return Err(Error::Invalid {
            category: "certificate".to_string(),
            message: "invalid pem data".to_string(),
        });
    };
    leaf_certificate.key = key;

    Ok((leaf_certificate, pem_data_list))
}

/// Represents a X.509 certificate with associated metadata
#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct Certificate {
    /// List of domain names and ip addresses that this certificate is valid for
    pub domains: Vec<String>,
    /// PEM-encoded certificate data as bytes
    pub pem: Vec<u8>,
    /// PEM-encoded private key data as bytes
    pub key: Vec<u8>,
    /// Optional ACME (Automated Certificate Management Environment) identifier
    pub acme: Option<String>,
    /// Unix timestamp when the certificate expires
    pub not_after: i64,
    /// Unix timestamp when the certificate becomes valid
    pub not_before: i64,
    /// Distinguished Name (DN) of the certificate issuer
    pub issuer: String,
}
impl Certificate {
    /// Extracts the Common Name (CN) from the certificate issuer field,
    /// which x509-parser renders as `C=US, O=Let's Encrypt, CN=E5`.
    ///
    /// # Returns
    /// * `String` - The issuer's Common Name or empty string if not found
    pub fn get_issuer_common_name(&self) -> String {
        self.issuer
            .split(", ")
            .find_map(|part| part.strip_prefix("CN="))
            .unwrap_or_default()
            .to_string()
    }
    /// How long before its end the certificate is due for renewal, in
    /// seconds: `buffer_days`, or fourteen days when that is 0.
    ///
    /// The default used to be two days. That is all the time a failing
    /// order had to be noticed and put right before the certificate ran
    /// out; two weeks leave room for that, with a failed order now
    /// reported when it happens.
    ///
    /// Never more than a third of what the certificate lasts, though: a
    /// certificate good for six days is not due from the day it is issued.
    pub fn renewal_margin(&self, buffer_days: u16) -> i64 {
        const DAY: i64 = 24 * 3600;
        const DEFAULT_MARGIN: i64 = 14 * DAY;
        if buffer_days > 0 {
            return buffer_days as i64 * DAY;
        }
        let lifetime = self.not_after - self.not_before;
        if lifetime > 0 {
            DEFAULT_MARGIN.min(lifetime / 3)
        } else {
            DEFAULT_MARGIN
        }
    }
    /// Whether the certificate has more than its renewal margin left.
    pub fn valid(&self, buffer_days: u16) -> bool {
        if self.not_after == 0 {
            return false;
        }
        let ts = pingap_core::now_sec() as i64;
        self.not_after - ts > self.renewal_margin(buffer_days)
    }
    /// Returns the PEM-encoded certificate data
    ///
    /// # Returns
    /// * `Vec<u8>` - The certificate data as bytes
    pub fn get_cert(&self) -> Vec<u8> {
        self.pem.clone()
    }
    /// Returns the PEM-encoded private key data
    ///
    /// # Returns
    /// * `Vec<u8>` - The private key data as bytes
    pub fn get_key(&self) -> Vec<u8> {
        self.key.clone()
    }
}

pub use client_auth::{
    ClientAuthPolicy, ListenerClientAuth, ListenerClientAuthConf,
    PreparedClientAuth, TlsAccessError,
};
pub use dynamic_certificate::*;
pub use loaded_certificate::LoadedCertificate;
pub use local_ca::{
    default_local_ca_dir, ensure_local_ca, export_local_ca_cert,
    is_local_dev_host, local_ca_trust_instructions, validate_local_dev_domains,
};
pub use ocsp::{Stapling, new_ocsp_stapling_service};
pub use rcgen;
pub use self_signed::new_self_signed_certificate_validity_service;
#[cfg(feature = "tls-rustls")]
pub use tls_backend::default_crypto_provider;
pub use tls_backend::{install_default_crypto_provider, validate_tls_config};
pub use tls_certificate::TlsCertificate;
pub use validity_checker::new_certificate_validity_service;

/// The certificates that are served, by the name they are served for:
/// a domain in lower case, `*.example.com`, or [`DEFAULT_SERVER_NAME`].
///
/// A name can have two of them, one with an RSA key and one with a key of
/// another kind. The second is under the name too, the RSA one under
/// [`certificate_key`]`(name, true)`: so the store stays one certificate
/// to a key, and what merges two of them goes on doing it key by key.
/// Look one up with [`lookup_certificates`], not with `get`.
///
/// A certificate that lost every name it is for to another one is kept
/// under [`unused_certificate_key`].
pub type DynamicCertificates = AHashMap<String, Arc<TlsCertificate>>;

/// What the key of an RSA certificate has after the name. No server name
/// a client sends has a zero byte in it: OpenSSL and rustls both turn
/// such a handshake away.
const RSA_KEY_SUFFIX: &str = "\0rsa";

/// The key of the store a certificate for `name` is under.
pub fn certificate_key(name: &str, is_rsa: bool) -> String {
    if is_rsa {
        format!("{name}{RSA_KEY_SUFFIX}")
    } else {
        name.to_string()
    }
}

/// What the key of a certificate that serves no name begins with.
const UNUSED_KEY_PREFIX: &str = "\0unused\0";

/// The key of the store for the certificate of the entry `name` when it
/// serves nothing: it names no domain, or every name it is for is served
/// by another certificate with the same kind of key. No client asks for
/// such a key. The
/// certificate is in the store all the same, for what goes through the
/// certificates that are configured - the check of their validity, the
/// list of the admin - and for a reload to tell it from one that was
/// never loaded.
pub fn unused_certificate_key(name: &str) -> String {
    format!("{UNUSED_KEY_PREFIX}{name}")
}

/// Whether `key` is one of [`unused_certificate_key`].
pub fn is_unused_certificate_key(key: &str) -> bool {
    key.starts_with(UNUSED_KEY_PREFIX)
}

/// The name a key of the store is for, and whether it is the key of an
/// RSA certificate.
pub fn split_certificate_key(key: &str) -> (&str, bool) {
    match key.strip_suffix(RSA_KEY_SUFFIX) {
        Some(name) => (name, true),
        None => (key, false),
    }
}

/// The certificates a name is served with: one, or one of each kind of
/// key, for the handshake to take the one its client can verify.
#[derive(Debug, Default, Clone)]
pub struct CertificatePair {
    /// The one whose key is not RSA: ECDSA, or Ed25519.
    pub other: Option<Arc<TlsCertificate>>,
    /// The one with an RSA key.
    pub rsa: Option<Arc<TlsCertificate>>,
}

impl CertificatePair {
    pub fn is_empty(&self) -> bool {
        self.other.is_none() && self.rsa.is_none()
    }
    /// The one to take where only one is wanted.
    pub fn first(&self) -> Option<&Arc<TlsCertificate>> {
        self.other.as_ref().or(self.rsa.as_ref())
    }
    pub fn iter(&self) -> impl Iterator<Item = &Arc<TlsCertificate>> {
        self.other.iter().chain(self.rsa.iter())
    }
}

/// The certificates of `certificates` that match `sni` by domain or
/// wildcard (`*.example.com`), without falling back to the default
/// certificate.
fn lookup_domain_certificates(
    certificates: &DynamicCertificates,
    sni: &str,
) -> CertificatePair {
    let at = |name: &str| CertificatePair {
        other: certificates.get(name).cloned(),
        rsa: certificates.get(&certificate_key(name, true)).cloned(),
    };
    let Some(sni) = normalize_lookup_sni(sni) else {
        return CertificatePair::default();
    };
    let lower;
    let sni = if sni.bytes().any(|byte| byte.is_ascii_uppercase()) {
        lower = sni.to_ascii_lowercase();
        lower.as_str()
    } else {
        sni
    };
    let pair = at(sni);
    if !pair.is_empty() {
        return pair;
    }
    if let Some((_, domain)) = sni.split_once('.') {
        let pair = at(&format!("*.{domain}"));
        if !pair.is_empty() {
            return pair;
        }
    }
    CertificatePair::default()
}

/// The certificates of `certificates` for the server name `sni`: those of
/// the name itself, or else those of its wildcard (`*.example.com`), or
/// else the default ones. The first of the three that has any is the
/// answer, whole: a name with only an RSA certificate of its own is not
/// given the other kind from its wildcard.
///
/// Names are compared without regard to case, as DNS compares them.
/// OpenSSL hands the name over as the client wrote it.
pub fn lookup_certificates(
    certificates: &DynamicCertificates,
    sni: &str,
) -> CertificatePair {
    let pair = lookup_domain_certificates(certificates, sni);
    if !pair.is_empty() {
        return pair;
    }
    CertificatePair {
        other: certificates.get(DEFAULT_SERVER_NAME).cloned(),
        rsa: certificates
            .get(&certificate_key(DEFAULT_SERVER_NAME, true))
            .cloned(),
    }
}

fn same_certificate(
    a: Option<&Arc<TlsCertificate>>,
    b: Option<&Arc<TlsCertificate>>,
) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        (None, None) => true,
        _ => false,
    }
}

fn normalize_sni_and_host<'a>(
    sni: Option<&'a str>,
    host: &'a str,
) -> Option<(&'a str, &'a str)> {
    let sni = sni
        .map(pingap_core::strip_root_label)
        .filter(|s| !s.is_empty() && !s.ends_with('.'))?;
    let host = pingap_core::strip_root_label(host);
    (!host.is_empty() && !host.ends_with('.')).then_some((sni, host))
}

fn sni_matches_certificate(
    certificates: &DynamicCertificates,
    sni: &str,
    host: &str,
) -> bool {
    let sni_pair = lookup_domain_certificates(certificates, sni);
    if sni_pair.is_empty() || sni_pair.iter().any(|cert| cert.is_ca) {
        return false;
    }
    let host_pair = lookup_domain_certificates(certificates, host);
    same_certificate(sni_pair.other.as_ref(), host_pair.other.as_ref())
        && same_certificate(sni_pair.rsa.as_ref(), host_pair.rsa.as_ref())
}

/// Whether a request for `host` may be served on a TLS connection opened
/// with `sni` (`strict_sni`, RFC 9110 §15.5.20).
///
/// The same name always may. Two different names may when both match a
/// domain or wildcard entry in `certificates` (not the fallback default
/// certificate) and select the same certificate pair, and neither entry
/// is a CA that mints a per-host certificate on the fly.
pub fn sni_matches_host(
    certificates: &DynamicCertificates,
    sni: Option<&str>,
    host: &str,
) -> bool {
    let Some((sni, host)) = normalize_sni_and_host(sni, host) else {
        return false;
    };
    if sni.eq_ignore_ascii_case(host) {
        return true;
    }
    sni_matches_certificate(certificates, sni, host)
}

/// Like [`sni_matches_host`], but defers invoking `certificates` until an
/// exact case-insensitive match fails so the common matching-host path skips
/// cloning the certificate map `Arc`.
pub fn sni_matches_host_with(
    sni: Option<&str>,
    host: &str,
    certificates: impl FnOnce() -> Arc<DynamicCertificates>,
) -> bool {
    let Some((sni, host)) = normalize_sni_and_host(sni, host) else {
        return false;
    };
    if sni.eq_ignore_ascii_case(host) {
        return true;
    }
    let certs = certificates();
    sni_matches_certificate(&certs, sni, host)
}

pub trait CertificateProvider: Send + Sync {
    fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>>;
    /// The certificates to serve `sni` with. A provider that keeps two
    /// for a name answers with both; this is the one of `get`.
    fn get_pair(&self, sni: &str) -> CertificatePair {
        match self.get(sni) {
            Some(cert) if cert.is_rsa() => CertificatePair {
                rsa: Some(cert),
                other: None,
            },
            cert => CertificatePair {
                other: cert,
                rsa: None,
            },
        }
    }
    fn list(&self) -> Arc<DynamicCertificates>;
    fn store(&self, data: DynamicCertificates);
    /// Returns whether any loaded certificate carries a per-certificate client
    /// authentication override (`tls_client_ca` or `tls_client_auth = "none"`).
    fn has_client_auth_overrides(&self) -> bool {
        self.list()
            .values()
            .any(|cert| cert.has_client_auth_override())
    }
}

/// Normalizes an SNI or domain label by trimming ASCII whitespace and stripping
/// at most one trailing DNS root dot (`example.com.` -> `example.com`). Empty
/// values and double trailing dots (`example.com..`, `.`) return `None`.
pub(crate) fn normalize_lookup_sni(sni: &str) -> Option<&str> {
    let sni = pingap_core::strip_root_label(sni.trim());
    (!sni.is_empty() && !sni.ends_with('.')).then_some(sni)
}

/// Resolves the effective [`ClientAuthPolicy`] for `host_or_sni` (normalized
/// lowercase with at most one trailing root dot stripped; empty, missing, or
/// still-dot-terminated values map to `"*"`) by checking per-certificate
/// overrides in `provider` first and falling back to `listener_policy`.
pub(crate) fn resolve_host_client_auth(
    provider: &dyn CertificateProvider,
    listener_policy: &ClientAuthPolicy,
    host_or_sni: Option<&str>,
) -> ClientAuthPolicy {
    let raw = host_or_sni
        .and_then(normalize_lookup_sni)
        .unwrap_or(DEFAULT_SERVER_NAME);
    let lower;
    let key = if raw.bytes().any(|b| b.is_ascii_uppercase()) {
        lower = raw.to_ascii_lowercase();
        lower.as_str()
    } else {
        raw
    };
    let pair = provider.get_pair(key);
    if let Some(cert) = pair.first()
        && let Some(policy) = &cert.client_auth
    {
        return policy.clone();
    }
    listener_policy.clone()
}

fn certificate_domain_keys(
    conf: &pingap_config::CertificateConf,
) -> Vec<String> {
    let mut keys = Vec::new();
    if let Some(value) = &conf.domains {
        keys.extend(
            value
                .split(',')
                .filter_map(normalize_lookup_sni)
                .map(str::to_ascii_lowercase),
        );
    } else if let Some(tls_cert) = conf
        .tls_cert
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Some(tls_key) = conf
            .tls_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        && let Ok((info, _)) = parse_leaf_chain_certificates(tls_cert, tls_key)
    {
        keys.extend(
            info.domains
                .iter()
                .filter_map(|s| normalize_lookup_sni(s))
                .map(str::to_ascii_lowercase),
        );
    }
    if conf.is_default.unwrap_or_default() {
        keys.push(DEFAULT_SERVER_NAME.to_string());
    }
    keys.sort_unstable();
    keys.dedup();
    keys
}

/// Ensures certificates sharing any domain (or the default `*` slot, such as an
/// ECDSA + RSA dual-certificate pair) declare identical client authentication
/// overrides (`tls_client_ca`, `tls_client_auth`, `tls_client_crl`).
pub(crate) fn validate_dual_certificate_client_auth(
    certificates: &std::collections::HashMap<
        String,
        pingap_config::CertificateConf,
    >,
) -> Result<()> {
    let mut entries: Vec<(&String, &pingap_config::CertificateConf)> =
        certificates.iter().collect();
    entries.sort_by_key(|(a, _)| *a);

    let mut seen: std::collections::HashMap<
        String,
        (&str, Option<pingap_core::TlsHandshakeState>),
    > = std::collections::HashMap::new();
    for (name, conf) in entries {
        let override_token =
            client_auth::certificate_client_auth_override_token(name, conf)?;
        for domain in certificate_domain_keys(conf) {
            match seen.entry(domain) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert((name.as_str(), override_token));
                },
                std::collections::hash_map::Entry::Occupied(slot) => {
                    let (other_name, other_token) = *slot.get();
                    if other_token != override_token {
                        let domain = slot.key();
                        return Err(Error::Invalid {
                            category: "client_auth".to_string(),
                            message: format!(
                                "certificates `{other_name}` and `{name}` both match `{domain}` with different client authentication policies; dual certificates on one domain must share the same tls_client_ca/tls_client_auth/tls_client_crl"
                            ),
                        });
                    }
                },
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{parse_ip_addr, parse_leaf_chain_certificates};
    use pretty_assertions::assert_eq;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_parse_ip_addr() {
        assert_eq!(
            parse_ip_addr(&[192, 168, 1, 1]).unwrap(),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))
        );

        assert_eq!(
            parse_ip_addr(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
                .unwrap(),
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1))
        );
        assert!(parse_ip_addr(&[192, 168, 1, 1, 1]).is_err());
    }

    #[test]
    fn test_cert() {
        // spellchecker:off
        let pem = r###"-----BEGIN CERTIFICATE-----
MIID/TCCAmWgAwIBAgIQJUGCkB1VAYha6fGExkx0KTANBgkqhkiG9w0BAQsFADBV
MR4wHAYDVQQKExVta2NlcnQgZGV2ZWxvcG1lbnQgQ0ExFTATBgNVBAsMDHZpY2Fu
c29AdHJlZTEcMBoGA1UEAwwTbWtjZXJ0IHZpY2Fuc29AdHJlZTAeFw0yNDA3MDYw
MjIzMzZaFw0yNjEwMDYwMjIzMzZaMEAxJzAlBgNVBAoTHm1rY2VydCBkZXZlbG9w
bWVudCBjZXJ0aWZpY2F0ZTEVMBMGA1UECwwMdmljYW5zb0B0cmVlMIIBIjANBgkq
hkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAv5dbylSPQNARrpT/Rn7qZf6JmH3cueMp
YdOpctuPYeefT0Jdgp67bg17fU5pfyR2BWYdwyvHCNmKqLdYPx/J69hwTiVFMOcw
lVQJjbzSy8r5r2cSBMMsRaAZopRDnPy7Ls7Ji+AIT4vshUgL55eR7ACuIJpdtUYm
TzMx9PTA0BUDkit6z7bTMaEbjDmciIBDfepV4goHmvyBJoYMIjnAwnTFRGRs/QJN
d2ikFq999fRINzTDbRDP1K0Kk6+zYoFAiCMs9lEDymu3RmiWXBXpINR/Sv8CXtz2
9RTVwTkjyiMOPY99qBfaZTiy+VCjcwTGKPyus1axRMff4xjgOBewOwIDAQABo14w
XDAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHwYDVR0jBBgw
FoAUhU5Igu3uLUabIqUhUpVXjk1JVtkwFAYDVR0RBA0wC4IJcGluZ2FwLmlvMA0G
CSqGSIb3DQEBCwUAA4IBgQDBimRKrqnEG65imKriM2QRCEfdB6F/eP9HYvPswuAP
tvQ6m19/74qbtkd6vjnf6RhMbj9XbCcAJIhRdnXmS0vsBrLDsm2q98zpg6D04F2E
L++xTiKU6F5KtejXcTHHe23ZpmD2XilwcVDeGFu5BEiFoRH9dmqefGZn3NIwnIeD
Yi31/cL7BoBjdWku5Qm2nCSWqy12ywbZtQCbgbzb8Me5XZajeGWKb8r6D0Nb+9I9
OG7dha1L3kxerI5VzVKSiAdGU0C+WcuxfsKAP8ajb1TLOlBaVyilfqmiF457yo/2
PmTYzMc80+cQWf7loJPskyWvQyfmAnSUX0DI56avXH8LlQ57QebllOtKgMiCo7cr
CCB2C+8hgRNG9ZmW1KU8rxkzoddHmSB8d6+vFqOajxGdyOV+aX00k3w6FgtHOoKD
Ztdj1N0eTfn02pibVcXXfwESPUzcjERaMAGg1hoH1F4Gxg0mqmbySAuVRqNLnXp5
CRVQZGgOQL6WDg3tUUDXYOs=
-----END CERTIFICATE-----"###;
        // spellchecker:on
        let (mut cert, _) = parse_leaf_chain_certificates(pem, "").unwrap();

        assert_eq!(
            "O=mkcert development CA, OU=vicanso@tree, CN=mkcert vicanso@tree",
            cert.issuer
        );
        assert_eq!(1720232616, cert.not_before);
        assert_eq!(1791253416, cert.not_after);
        assert_eq!("mkcert vicanso@tree", cert.get_issuer_common_name());

        // `valid` compares with the clock, so it is checked against dates
        // relative to now: the fixture itself expires on 2026-10-06, and
        // asserting on that made this test fail two days before.
        let now = pingap_core::now_sec() as i64;
        let day = 24 * 3600;
        cert.not_after = now + 3 * day;
        assert_eq!(true, cert.valid(2));
        cert.not_after = now + day;
        assert_eq!(false, cert.valid(2));
        cert.not_after = 0;
        assert_eq!(false, cert.valid(2));

        // Regression: with no margin given it was two days. A ninety day
        // certificate is due fourteen days before its end.
        cert.not_before = now - 77 * day;
        cert.not_after = now + 13 * day;
        assert_eq!(false, cert.valid(0));
        assert_eq!(true, cert.valid(2));
        cert.not_before = now - 75 * day;
        cert.not_after = now + 15 * day;
        assert_eq!(true, cert.valid(0));
        // Not more than a third of what it lasts. Six days: due two days
        // before, not from the day it is issued.
        cert.not_before = now - 3 * day;
        cert.not_after = now + 3 * day;
        assert_eq!(true, cert.valid(0));
        cert.not_before = now - 5 * day;
        cert.not_after = now + day;
        assert_eq!(false, cert.valid(0));
        // No start to count from: the fourteen days.
        cert.not_before = 0;
        cert.not_after = now + 15 * day;
        assert_eq!(true, cert.valid(0));
        cert.not_after = now + 13 * day;
        assert_eq!(false, cert.valid(0));
    }

    #[test]
    fn test_get_issuer_common_name() {
        let issuer = |issuer: &str| super::Certificate {
            issuer: issuer.to_string(),
            ..Default::default()
        };
        assert_eq!(
            "E5",
            issuer("C=US, O=Let's Encrypt, CN=E5").get_issuer_common_name()
        );
        assert_eq!(
            "mkcert vicanso@tree",
            issuer("CN=mkcert vicanso@tree, O=mkcert").get_issuer_common_name()
        );
        assert_eq!("", issuer("O=no common name").get_issuer_common_name());
    }

    #[test]
    fn test_sni_matches_host_with_skips_certificates_on_exact_match() {
        use super::sni_matches_host_with;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let called = AtomicBool::new(false);
        assert_eq!(
            true,
            sni_matches_host_with(
                Some("A.Example.COM."),
                "a.example.com",
                || {
                    called.store(true, Ordering::Relaxed);
                    Arc::new(super::DynamicCertificates::new())
                },
            )
        );
        assert_eq!(false, called.load(Ordering::Relaxed));

        assert_eq!(
            false,
            sni_matches_host_with(None, "a.example.com", || {
                called.store(true, Ordering::Relaxed);
                Arc::new(super::DynamicCertificates::new())
            })
        );
        assert_eq!(false, called.load(Ordering::Relaxed));

        assert_eq!(
            false,
            sni_matches_host_with(
                Some("a.example.com"),
                "b.example.com",
                || {
                    called.store(true, Ordering::Relaxed);
                    Arc::new(super::DynamicCertificates::new())
                },
            )
        );
        assert_eq!(true, called.load(Ordering::Relaxed));
    }

    #[test]
    fn test_certificate_keys_pair_and_lookup_certificates() {
        use super::{
            CertificatePair, DEFAULT_SERVER_NAME, DynamicCertificates,
            TlsCertificate, certificate_key, is_unused_certificate_key,
            lookup_certificates, split_certificate_key, unused_certificate_key,
        };
        use pingap_config::CertificateConf;
        use std::sync::Arc;

        assert_eq!("a.test", certificate_key("a.test", false));
        assert_eq!(("a.test", false), split_certificate_key("a.test"));
        let rsa_k = certificate_key("a.test", true);
        assert_eq!(("a.test", true), split_certificate_key(&rsa_k));

        let unused = unused_certificate_key("site");
        assert_eq!(true, is_unused_certificate_key(&unused));
        assert_eq!(false, is_unused_certificate_key("site"));

        let mk_cert = |rsa: bool| {
            let alg = if rsa {
                &rcgen::PKCS_RSA_SHA256
            } else {
                &rcgen::PKCS_ECDSA_P256_SHA256
            };
            let key = rcgen::KeyPair::generate_for(alg).unwrap();
            let params = rcgen::CertificateParams::new(vec![
                "*.example.com".to_string(),
            ])
            .unwrap();
            let cert = params.self_signed(&key).unwrap();
            Arc::new(
                TlsCertificate::try_from(&CertificateConf {
                    tls_cert: Some(cert.pem()),
                    tls_key: Some(key.serialize_pem()),
                    ..Default::default()
                })
                .unwrap(),
            )
        };

        let ec_default = mk_cert(false);
        let rsa_wild = mk_cert(true);
        let empty = CertificatePair::default();
        assert_eq!(true, empty.is_empty());
        assert_eq!(true, empty.first().is_none());
        assert_eq!(0, empty.iter().count());

        let mut map = DynamicCertificates::new();
        map.insert(DEFAULT_SERVER_NAME.to_string(), ec_default.clone());
        map.insert(certificate_key("*.example.com", true), rsa_wild.clone());

        // Wildcard RSA matches case-insensitively without falling back to ECDSA default.
        let found = lookup_certificates(&map, "APP.Example.com");
        assert_eq!(false, found.is_empty());
        assert_eq!(true, found.other.is_none());
        assert_eq!(true, Arc::ptr_eq(found.first().unwrap(), &rsa_wild));
        assert_eq!(1, found.iter().count());

        // Unknown host falls back to default certificate.
        let fallback = lookup_certificates(&map, "unknown.org");
        assert_eq!(true, Arc::ptr_eq(fallback.first().unwrap(), &ec_default));
    }

    #[test]
    fn test_multi_dot_host_rejected_by_sni_match_and_client_auth_fallback() {
        use super::{
            CertificatePair, CertificateProvider, ClientAuthPolicy,
            DynamicCertificates, ListenerClientAuth, TlsAccessError,
            TlsCertificate, lookup_certificates, normalize_sni_and_host,
            resolve_host_client_auth, sni_matches_host, sni_matches_host_with,
        };
        use pingap_config::CertificateConf;
        use pingap_core::TlsHandshakeState;
        use std::sync::Arc;

        assert_eq!(
            Some(("public.example.com", "public.example.com")),
            normalize_sni_and_host(
                Some("public.example.com."),
                "public.example.com.",
            )
        );
        assert_eq!(
            None,
            normalize_sni_and_host(
                Some("public.example.com"),
                "public.example.com..",
            )
        );
        assert_eq!(
            None,
            normalize_sni_and_host(
                Some("public.example.com.."),
                "public.example.com",
            )
        );
        assert_eq!(
            None,
            normalize_sni_and_host(
                Some("public.example.com.."),
                "public.example.com..",
            )
        );
        assert_eq!(None, normalize_sni_and_host(Some("."), "."));
        assert_eq!(None, normalize_sni_and_host(Some(".."), ".."));

        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .unwrap();
        let params =
            rcgen::CertificateParams::new(vec!["*.example.com".to_string()])
                .unwrap();
        let cert = params.self_signed(&key).unwrap();
        let wild_cert = Arc::new(
            TlsCertificate::try_from(&CertificateConf {
                tls_cert: Some(cert.pem()),
                tls_key: Some(key.serialize_pem()),
                ..Default::default()
            })
            .unwrap(),
        );
        let mut certs = DynamicCertificates::new();
        certs.insert("*.example.com".to_string(), wild_cert);

        // Single trailing dot matches exact and shared-wildcard hosts.
        assert_eq!(
            true,
            sni_matches_host(
                &certs,
                Some("public.example.com"),
                "public.example.com.",
            )
        );
        assert_eq!(
            true,
            sni_matches_host(&certs, Some("a.example.com."), "b.example.com.")
        );
        // Multi-dot trailing hosts are rejected even across shared wildcards or identical `..`.
        assert_eq!(
            false,
            sni_matches_host(
                &certs,
                Some("public.example.com"),
                "public.example.com..",
            )
        );
        assert_eq!(
            false,
            sni_matches_host(&certs, Some("a.example.com"), "b.example.com..")
        );
        assert_eq!(
            false,
            sni_matches_host_with(
                Some("public.example.com.."),
                "public.example.com..",
                || Arc::new(certs.clone()),
            )
        );

        let mut ca_params =
            rcgen::CertificateParams::new(vec!["ca.test".to_string()]).unwrap();
        ca_params.is_ca =
            rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let listener_policy = ClientAuthPolicy::from_listener(
            "web",
            Some(&ca_cert.pem()),
            Some("require"),
            None,
        )
        .unwrap();

        struct MapProvider(Arc<DynamicCertificates>);
        impl CertificateProvider for MapProvider {
            fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>> {
                self.0.get(sni).cloned()
            }
            fn get_pair(&self, sni: &str) -> CertificatePair {
                lookup_certificates(&self.0, sni)
            }
            fn list(&self) -> Arc<DynamicCertificates> {
                Arc::clone(&self.0)
            }
            fn store(&self, _data: DynamicCertificates) {}
        }

        #[cfg(feature = "openssl")]
        {
            let pub_params = rcgen::CertificateParams::new(vec![
                "public.example.com".to_string(),
            ])
            .unwrap();
            let pub_key = rcgen::KeyPair::generate().unwrap();
            let pub_cert = pub_params.self_signed(&pub_key).unwrap();
            let (dynamic, errors) =
                super::parse_certificates(&std::collections::HashMap::from([
                    (
                        "public".to_string(),
                        CertificateConf {
                            domains: Some("public.example.com".to_string()),
                            tls_cert: Some(pub_cert.pem()),
                            tls_key: Some(pub_key.serialize_pem()),
                            tls_client_auth: Some("none".to_string()),
                            ..Default::default()
                        },
                    ),
                ]));
            assert_eq!(true, errors.is_empty(), "{errors:?}");
            let provider = MapProvider(Arc::new(dynamic));
            let listener_auth =
                ListenerClientAuth::new(listener_policy.clone());

            // Single trailing dot keeps matching the per-domain `none` exemption.
            assert_eq!(
                TlsHandshakeState::NONE,
                resolve_host_client_auth(
                    &provider,
                    &listener_policy,
                    Some("public.example.com."),
                )
                .policy_token()
            );
            assert_eq!(
                Ok(()),
                listener_auth.verify_handshake(
                    &provider,
                    TlsHandshakeState::NONE,
                    || Some("public.example.com."),
                )
            );

            // Multi-dot or dot-only hosts fall back to `DEFAULT_SERVER_NAME` (`listener_policy`).
            for bad in [
                "public.example.com..",
                "public.example.com.. ",
                ".",
                "..",
                "",
            ] {
                assert_eq!(
                    listener_policy.policy_token(),
                    resolve_host_client_auth(
                        &provider,
                        &listener_policy,
                        Some(bad),
                    )
                    .policy_token(),
                    "unexpected policy for {bad:?}"
                );
                assert_eq!(
                    Err(TlsAccessError::ClientAuthRejected),
                    listener_auth.verify_handshake(
                        &provider,
                        TlsHandshakeState::NONE,
                        || Some(bad),
                    ),
                    "expected 421 coalescing rejection for {bad:?}"
                );
            }
        }

        #[cfg(feature = "tls-rustls")]
        {
            let provider = MapProvider(Arc::new(certs));
            let listener_auth =
                ListenerClientAuth::new(listener_policy.clone());
            assert_eq!(
                listener_policy.policy_token(),
                resolve_host_client_auth(
                    &provider,
                    &listener_policy,
                    Some("public.example.com.."),
                )
                .policy_token()
            );
            assert_eq!(
                Err(TlsAccessError::ClientAuthRejected),
                listener_auth.verify_handshake(
                    &provider,
                    TlsHandshakeState::NONE,
                    || Some("public.example.com.."),
                )
            );
        }
    }
}
