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

use super::{Error, Hashable, Result, Validate};
use crate::reference::is_reference;
use pingap_util::{is_pem, resolve_path};
use rustls_pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The dns provider used when no api credentials are configured: the TXT record
/// is logged and the operator adds it by hand.
pub const DNS_PROVIDER_MANUAL: &str = "manual";

/// A DNS provider an ACME DNS-01 challenge can be answered with.
///
/// The configured spelling is [`Self::parse`]. `aliyun` is [`Self::Ali`] and
/// `cloudflare` is [`Self::Cf`]: those are the names earlier documentation
/// used. An empty value is [`Self::Manual`]. Adding a provider is a variant
/// here and a task in `new_dns_task`; the match there is exhaustive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsProvider {
    /// AliDNS.
    Ali,
    /// Cloudflare.
    Cf,
    /// Tencent Cloud DNS.
    Tencent,
    /// Huawei Cloud DNS.
    Huawei,
    /// Generic HTTP webhook sidecar for any DNS provider.
    Webhook,
    /// The TXT record is logged and added by hand.
    Manual,
}

impl DnsProvider {
    /// Every provider, in the order a validation error lists them.
    pub const ALL: [Self; 6] = [
        Self::Ali,
        Self::Cf,
        Self::Tencent,
        Self::Huawei,
        Self::Webhook,
        Self::Manual,
    ];

    /// The spelling that is stored and matched on.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ali => "ali",
            Self::Cf => "cf",
            Self::Tencent => "tencent",
            Self::Huawei => "huawei",
            Self::Webhook => "webhook",
            Self::Manual => DNS_PROVIDER_MANUAL,
        }
    }

    /// The provider `value` names, or `None` when this build has none by
    /// that name. Surrounding whitespace is ignored and case does not matter.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_lowercase().as_str() {
            "" | "manual" => Some(Self::Manual),
            "ali" | "aliyun" => Some(Self::Ali),
            "cf" | "cloudflare" => Some(Self::Cf),
            "tencent" => Some(Self::Tencent),
            "huawei" => Some(Self::Huawei),
            "webhook" => Some(Self::Webhook),
            _ => None,
        }
    }
}

/// Maps a configured `dns_provider` to the canonical name the acme code matches
/// on, or `None` when it is not a provider Pingap knows about.
///
/// `aliyun` and `cloudflare` are accepted as aliases because earlier
/// documentation used those spellings.
pub fn normalize_dns_provider(value: &str) -> Option<&'static str> {
    DnsProvider::parse(value).map(DnsProvider::as_str)
}

/// Configuration struct for TLS/SSL certificates
#[derive(
    Debug, Default, Deserialize, Clone, Serialize, Hash, PartialEq, Eq,
)]
pub struct CertificateConf {
    /// Domain names this certificate is valid for (comma separated)
    pub domains: Option<String>,
    /// TLS certificate in PEM format or base64 encoded
    pub tls_cert: Option<String>,
    /// Private key in PEM format or base64 encoded
    pub tls_key: Option<String>,
    /// Whether this is the default certificate for the server
    pub is_default: Option<bool>,
    /// Whether this certificate is a Certificate Authority (CA)
    pub is_ca: Option<bool>,
    /// Whether to automatically issue and manage a local development Root CA
    /// certificate for localhost, reserved local suffixes, or private/loopback
    /// IPs (cannot be combined with ACME)
    pub local_ca: Option<bool>,
    /// ACME configuration for automated certificate management
    pub acme: Option<String>,
    /// Whether to use DNS challenge for ACME certificate management
    pub dns_challenge: Option<bool>,
    /// Whether to use TLS-ALPN-01 challenge (RFC 8737, over port 443) for ACME
    pub tls_alpn_challenge: Option<bool>,
    /// DNS provider for ACME certificate management
    pub dns_provider: Option<String>,
    /// DNS service url for ACME certificate management
    pub dns_service_url: Option<String>,
    /// Buffer days for certificate renewal
    pub buffer_days: Option<u16>,
    /// The directory url of the ACME server the certificate is ordered
    /// from: another CA (ZeroSSL, Google Trust Services), Let's Encrypt's
    /// staging environment, a CA of one's own (step-ca). Let's Encrypt's
    /// production directory when unset.
    pub acme_directory: Option<String>,
    /// A PEM file with the root certificate the ACME server's own
    /// certificate is verified with, for a CA of one's own. The roots of
    /// the system when unset.
    pub acme_ca: Option<String>,
    /// External account binding, for a CA that asks for one: the key id
    /// it has given out.
    pub acme_eab_kid: Option<String>,
    /// External account binding: the HMAC key that goes with the key id,
    /// in base64 as the CA gives it.
    pub acme_eab_hmac: Option<String>,
    /// The e-mail addresses of the ACME account, comma separated.
    pub acme_contact: Option<String>,
    /// The key of the certificate: `ecdsa` (P-384, the default) or `rsa`
    /// (2048 bits).
    pub acme_key_type: Option<String>,
    /// Staple the OCSP answer of the CA to the handshakes with this
    /// certificate: the responder the certificate names is asked, and
    /// asked again before its answer runs out. Default `false`.
    pub ocsp_stapling: Option<bool>,
    /// Client CA certificates (PEM path, base64-encoded PEM, or raw PEM)
    /// verified during the TLS handshake when the SNI matches this
    /// certificate, overriding the listener's `tls_client_ca`.
    pub tls_client_ca: Option<String>,
    /// Client certificate verification mode for connections matching this
    /// certificate: `"require"` (default when `tls_client_ca` is set),
    /// `"optional"`, or `"none"` (opt out of listener-level client auth).
    pub tls_client_auth: Option<String>,
    /// Optional X.509 CRL(s) (PEM path, base64-encoded PEM, or raw PEM)
    /// checked during mTLS verification for this certificate. Requires
    /// `tls_client_ca`.
    pub tls_client_crl: Option<String>,
    /// Optional description/notes about this certificate
    pub remark: Option<String>,
}

/// Validates a certificate in PEM format or base64 encoded
pub(super) fn validate_cert(value: &str) -> Result<()> {
    // Convert from PEM/base64 to binary
    let buf_list =
        pingap_util::convert_pem(value).map_err(|e| Error::Invalid {
            message: e.to_string(),
        })?;
    for buf in buf_list {
        // Parse all certificates in the buffer
        let certs = rustls_pki_types::CertificateDer::pem_slice_iter(&buf)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| Error::Invalid {
                message: "Failed to parse certificate".to_string(),
            })?;

        // Ensure at least one valid certificate was found
        if certs.is_empty() {
            return Err(Error::Invalid {
                message: "No valid certificates found in input".to_string(),
            });
        }
    }

    Ok(())
}

pub(super) fn validate_inline_crl_pem(crl: &str) -> Result<()> {
    let blocks = pingap_util::convert_pem(crl).map_err(|e| Error::Invalid {
        message: format!("tls_client_crl is invalid: {e}"),
    })?;
    for block in blocks {
        let crls =
            rustls_pki_types::CertificateRevocationListDer::pem_slice_iter(
                &block,
            )
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| Error::Invalid {
                message: format!("tls_client_crl is invalid: {e}"),
            })?;
        if crls.is_empty() {
            return Err(Error::Invalid {
                message: "tls_client_crl should contain X509 CRL PEM blocks"
                    .to_string(),
            });
        }
    }
    Ok(())
}

impl CertificateConf {
    /// The files the certificate, its key, and any per-certificate mTLS CA/CRL
    /// are read from, when given as paths rather than inline content.
    fn files(&self) -> impl Iterator<Item = std::path::PathBuf> + '_ {
        [
            &self.tls_cert,
            &self.tls_key,
            &self.tls_client_ca,
            &self.tls_client_crl,
        ]
        .into_iter()
        .flatten()
        .filter(|value| !is_pem(value))
        .map(|value| std::path::PathBuf::from(resolve_path(value)))
        .filter(|path| path.is_file())
    }
    /// Whether the certificate or its key comes from a file. Its
    /// [`Hashable::hash_key`] then changes with the content of the file,
    /// which the configuration document does not show: whoever watches
    /// the document for changes has to look at these separately.
    pub fn reads_files(&self) -> bool {
        self.files().next().is_some()
    }

    /// Whether the certificate of this entry is ordered and renewed
    /// through ACME. What is stored for it is then written by that
    /// service, not only by whoever edits the configuration.
    pub fn is_acme(&self) -> bool {
        !self.local_ca.unwrap_or_default()
            && self.acme.as_deref().is_some_and(|acme| !acme.is_empty())
    }

    /// Whether this entry is ordered through ACME with the challenge that
    /// is answered over HTTP: the CA comes to port 80 for it.
    pub fn is_acme_http_challenge(&self) -> bool {
        self.is_acme()
            && self.domains.as_deref().is_some_and(|d| !d.is_empty())
            && !self.dns_challenge.unwrap_or_default()
            && !self.tls_alpn_challenge.unwrap_or_default()
    }
}

// Generate hash key for certificate configuration
// Add the content of the certificate and key files to the hash key
impl Hashable for CertificateConf {
    fn hash_key(&self) -> String {
        let mut hasher = DefaultHasher::new();

        // 1. Hash the struct's own fields first.
        // This includes the paths themselves, so changes to paths affect the hash.
        self.hash(&mut hasher);

        // 2. Iterate through the optional certificate and key file paths.
        for path in self.files() {
            hash_file_contents(&path, &mut hasher);
        }

        format!("{:x}", hasher.finish())
    }
}

pub(super) fn hash_file_contents(
    path: &std::path::Path,
    hasher: &mut DefaultHasher,
) {
    match File::open(path) {
        Ok(file) => {
            let mut reader = BufReader::new(file);
            let mut buffer = [0; 8192];

            loop {
                match reader.read(&mut buffer) {
                    Ok(0) => break, // End of file reached successfully.
                    Ok(bytes_read) => {
                        hasher.write(&buffer[..bytes_read]);
                    },
                    Err(e) => {
                        hasher.write(b"Error reading file content:");
                        hasher.write(e.to_string().as_bytes());
                        break;
                    },
                }
            }
        },
        Err(e) => {
            hasher.write(b"Error opening file:");
            hasher.write(e.to_string().as_bytes());
        },
    }
}

pub(super) fn collect_tls_file_paths(
    fields: &[(&'static str, Option<&str>)],
) -> Vec<(&'static str, std::path::PathBuf)> {
    fields
        .iter()
        .filter_map(|(label, value)| {
            let raw = value.map(str::trim).filter(|v| !v.is_empty())?;
            if is_pem(raw) {
                return None;
            }
            let path = std::path::PathBuf::from(resolve_path(raw));
            path.is_file().then_some((*label, path))
        })
        .collect()
}

pub(super) fn hash_labeled_tls_files(
    files: &[(&'static str, std::path::PathBuf)],
) -> Option<u64> {
    if files.is_empty() {
        return None;
    }
    let mut hasher = DefaultHasher::new();
    for (label, path) in files {
        label.hash(&mut hasher);
        path.hash(&mut hasher);
        hash_file_contents(path, &mut hasher);
    }
    Some(hasher.finish())
}

pub fn listener_tls_files_hash(
    global_certificates: Option<bool>,
    tls_client_ca: Option<&str>,
    tls_client_crl: Option<&str>,
) -> Option<u64> {
    if !global_certificates.unwrap_or_default() {
        return None;
    }
    let files = collect_tls_file_paths(&[
        ("ca", tls_client_ca),
        ("crl", tls_client_crl),
    ]);
    hash_labeled_tls_files(&files)
}

impl Validate for CertificateConf {
    /// Validates the certificate configuration:
    /// - Validates private key can be parsed if present
    /// - Validates certificate can be parsed if present  
    /// - Validates certificate chain can be parsed if present
    fn validate(&self) -> Result<()> {
        // Validate private key
        if let Some(tls_key) = self
            .tls_key
            .as_deref()
            .filter(|key| !key.is_empty() && !is_reference(key))
        {
            let buf_list = pingap_util::convert_pem(tls_key).map_err(|e| {
                Error::Invalid {
                    message: e.to_string(),
                }
            })?;
            let buf = buf_list.first().ok_or_else(|| Error::Invalid {
                message: "private key is empty".to_string(),
            })?;
            let _ = rustls_pki_types::PrivateKeyDer::from_pem_slice(buf)
                .map_err(|_| Error::Invalid {
                    message: "Failed to parse private key".to_string(),
                })?;
        }

        // Validate main certificate
        if let Some(tls_cert) = self
            .tls_cert
            .as_deref()
            .filter(|cert| !cert.is_empty() && !is_reference(cert))
        {
            validate_cert(tls_cert)?;
        }

        if self.dns_challenge.unwrap_or_default()
            && self.tls_alpn_challenge.unwrap_or_default()
        {
            return Err(Error::Invalid {
                message: "dns_challenge and tls_alpn_challenge cannot both be enabled"
                    .to_string(),
            });
        }
        if self.tls_alpn_challenge.unwrap_or_default()
            && self.domains.as_deref().is_some_and(|domains| {
                domains
                    .split(',')
                    .any(|domain| domain.trim().starts_with("*."))
            })
        {
            return Err(Error::Invalid {
                message: "tls_alpn_challenge does not support wildcard domains; use dns_challenge instead"
                    .to_string(),
            });
        }

        // An unrecognised dns provider used to fall through to the manual task,
        // which just waits for a TXT record nobody is going to add. Reject it
        // here so `pingap -t` reports the typo instead.
        if let Some(dns_provider) = &self.dns_provider
            && !is_reference(dns_provider)
            && normalize_dns_provider(dns_provider).is_none()
        {
            return Err(Error::Invalid {
                message: format!(
                    "Invalid dns_provider({dns_provider}), expect one of: {}",
                    DnsProvider::ALL.map(DnsProvider::as_str).join(", ")
                ),
            });
        }

        self.validate_local_ca()?;
        self.validate_client_auth()?;
        self.validate_acme_server()
    }
}

const LOCAL_DEV_SUFFIXES: [&str; 6] = [
    ".localhost",
    ".test",
    ".local",
    ".internal",
    ".home.arpa",
    ".lan",
];

fn is_local_dev_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    ip.is_loopback() || ip.is_private() || ip.is_link_local() || is_cgnat
}

fn is_local_dev_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_local_dev_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_local_dev_ipv4(v4);
            }
            v6.is_loopback()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        },
    }
}

fn is_valid_local_dns_label(label: &str) -> bool {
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

fn is_local_dev_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    let without_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if without_dot.is_empty() {
        return false;
    }
    let lower = without_dot.to_ascii_lowercase();
    if let Some(inner) = lower
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return inner
            .parse::<Ipv6Addr>()
            .is_ok_and(|ip| is_local_dev_ip(IpAddr::V6(ip)));
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        return is_local_dev_ip(ip);
    }
    let dns = lower.strip_prefix("*.").unwrap_or(lower.as_str());
    if dns.is_empty() || dns.len() > 253 || dns.starts_with('.') {
        return false;
    }
    if !dns.split('.').all(is_valid_local_dns_label) {
        return false;
    }
    dns == "localhost"
        || LOCAL_DEV_SUFFIXES
            .iter()
            .any(|suffix| dns.ends_with(suffix))
}

impl CertificateConf {
    fn validate_local_ca(&self) -> Result<()> {
        if !self.local_ca.unwrap_or_default() {
            return Ok(());
        }
        if self.acme.as_deref().is_some_and(|v| !v.trim().is_empty()) {
            return Err(Error::Invalid {
                message: "local_ca cannot be combined with acme".to_string(),
            });
        }
        if self.dns_challenge.unwrap_or_default()
            || self.tls_alpn_challenge.unwrap_or_default()
        {
            return Err(Error::Invalid {
                message: "local_ca cannot be combined with dns_challenge or tls_alpn_challenge"
                    .to_string(),
            });
        }
        let raw = self.domains.as_deref().map(str::trim).unwrap_or_default();
        if raw.is_empty() {
            return Err(Error::Invalid {
                message: "local_ca requires non-empty domains".to_string(),
            });
        }
        if is_reference(raw) {
            return Ok(());
        }
        for entry in raw.split(',') {
            let host = entry.trim();
            if host.is_empty() {
                return Err(Error::Invalid {
                    message: "local_ca domains cannot contain empty entries"
                        .to_string(),
                });
            }
            if !is_local_dev_host(host) {
                return Err(Error::Invalid {
                    message: format!(
                        "local_ca host {host:?} is not allowed; only local/private IPs and localhost/.localhost/.test/.local/.internal/.home.arpa/.lan domains are permitted"
                    ),
                });
            }
        }
        Ok(())
    }
    fn validate_client_auth(&self) -> Result<()> {
        fn given(value: Option<&str>) -> Option<&str> {
            value.map(str::trim).filter(|value| !value.is_empty())
        }
        let ca = given(self.tls_client_ca.as_deref());
        let auth = given(self.tls_client_auth.as_deref());
        let crl = given(self.tls_client_crl.as_deref());
        let invalid = |message: &str| Error::Invalid {
            message: message.to_string(),
        };
        match auth {
            None | Some("require") | Some("optional") | Some("none") => {},
            Some(value) if is_reference(value) => {},
            Some(_) => {
                return Err(invalid(
                    "tls_client_auth should be require, optional or none",
                ));
            },
        }
        if auth == Some("none") {
            if ca.is_some() || crl.is_some() {
                return Err(invalid(
                    "tls_client_auth = \"none\" cannot be combined with tls_client_ca or tls_client_crl",
                ));
            }
            return Ok(());
        }
        if auth.is_some_and(|v| !is_reference(v)) && ca.is_none() {
            return Err(invalid("tls_client_auth needs tls_client_ca"));
        }
        if let Some(ca) = ca
            && is_pem(ca)
        {
            validate_cert(ca)?;
        }
        if let Some(crl) = crl {
            if ca.is_none() {
                return Err(invalid("tls_client_crl needs tls_client_ca"));
            }
            if is_pem(crl) {
                validate_inline_crl_pem(crl)?;
            }
        }
        Ok(())
    }
    /// What says where a certificate is ordered and how: each of them is
    /// read when an order is made, which is weeks after the entry was
    /// written, so a slip is reported here.
    fn validate_acme_server(&self) -> Result<()> {
        let invalid = |message: String| Err(Error::Invalid { message });
        let set = |value: &Option<String>| {
            value
                .as_deref()
                .is_some_and(|value| !value.trim().is_empty())
        };
        if let Some(directory) = self
            .acme_directory
            .as_deref()
            .filter(|value| !value.is_empty() && !is_reference(value))
        {
            // ACME is spoken over https, to a host.
            let valid = url::Url::parse(directory).is_ok_and(|url| {
                url.scheme() == "https" && url.host_str().is_some()
            });
            if !valid {
                return invalid(format!(
                    "acme_directory({directory}) should be an https url"
                ));
            }
        }
        // A file, which is what the ACME client takes it as: the root in
        // the entry itself would be read as the name of one.
        if let Some(ca) = self
            .acme_ca
            .as_deref()
            .map(str::trim)
            .filter(|ca| !ca.is_empty() && !is_reference(ca))
        {
            let path = pingap_util::resolve_path(ca);
            if pingap_util::is_pem(ca) || !std::path::Path::new(&path).is_file()
            {
                return invalid(format!(
                    "acme_ca({ca}) should be the path of a PEM file"
                ));
            }
            validate_cert(&path).map_err(|e| Error::Invalid {
                message: format!("acme_ca({ca}): {e}"),
            })?;
        }
        if set(&self.acme_eab_kid) != set(&self.acme_eab_hmac) {
            return invalid(
                "acme_eab_kid and acme_eab_hmac should be set together"
                    .to_string(),
            );
        }
        if let Some(hmac) = self
            .acme_eab_hmac
            .as_deref()
            .filter(|value| !value.is_empty() && !is_reference(value))
            && decode_eab_hmac(hmac).is_none()
        {
            return invalid("acme_eab_hmac is not base64".to_string());
        }
        if let Some(contact) = &self.acme_contact
            && !is_reference(contact)
            && let Some(address) = acme_contacts(contact).find(|address| {
                !is_reference(address) && !is_mail_address(address)
            })
        {
            return invalid(format!(
                "acme_contact({address}) is not an e-mail address"
            ));
        }
        if let Some(key_type) = self
            .acme_key_type
            .as_deref()
            .filter(|value| !value.is_empty() && !is_reference(value))
            && !matches!(key_type, "ecdsa" | "rsa")
        {
            return invalid(format!(
                "acme_key_type({key_type}) should be ecdsa or rsa"
            ));
        }

        Ok(())
    }
}

/// The key of an external account binding, from the text a CA gives it
/// as: base64 with the url alphabet and no padding by the specification,
/// and with padding or the standard alphabet from some.
pub fn decode_eab_hmac(value: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    use base64::engine::general_purpose::{
        STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
    };
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    URL_SAFE_NO_PAD
        .decode(value)
        .or_else(|_| URL_SAFE.decode(value))
        .or_else(|_| STANDARD_NO_PAD.decode(value))
        .or_else(|_| STANDARD.decode(value))
        .ok()
        .filter(|key| !key.is_empty())
}

/// The addresses of `acme_contact`, without a `mailto:` in front.
pub fn acme_contacts(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(',')
        .map(|address| address.trim())
        .map(|address| address.strip_prefix("mailto:").unwrap_or(address))
        .filter(|address| !address.is_empty())
}

fn is_mail_address(address: &str) -> bool {
    address.split_once('@').is_some_and(|(user, host)| {
        !user.is_empty()
            && host.contains('.')
            && !address.contains(char::is_whitespace)
    })
}

#[cfg(test)]
mod tests {
    use super::super::{ServerConf, StreamConf};
    use super::{
        CertificateConf, DnsProvider, Hashable, Validate, acme_contacts,
        decode_eab_hmac, normalize_dns_provider, validate_cert,
    };
    use pingap_util::base64_encode;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_validate_cert() {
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
        let result = validate_cert(pem);
        assert_eq!(true, result.is_ok());

        let value = base64_encode(pem);
        let result = validate_cert(&value);
        assert_eq!(true, result.is_ok());
    }

    /// The CA a certificate is ordered from, and how: read when an order
    /// is made, so what is wrong with it is said when it is written.
    #[test]
    fn test_certificate_acme_server_is_validated() {
        let error = |conf: &str| {
            toml::from_str::<CertificateConf>(conf)
                .unwrap()
                .validate()
                .err()
                .map(|e| e.to_string())
        };
        assert_eq!(
            None,
            error("domains = \"example.com\"\nacme = \"lets_encrypt\"")
        );
        assert_eq!(
            None,
            error(
                "acme_directory = \"https://acme.zerossl.com/v2/DV90\"\nacme_eab_kid = \"kid\"\nacme_eab_hmac = \"c2VjcmV0LWtleQ\"\nacme_contact = \"ops@example.com, mailto:sec@example.com\"\nacme_key_type = \"rsa\""
            )
        );
        // the forms of base64 a CA may give the key in
        for hmac in ["c2VjcmV0LWtleQ", "c2VjcmV0LWtleQ==", "-_-_", "+/+/"] {
            assert_eq!(
                None,
                error(&format!(
                    "acme_eab_kid = \"kid\"\nacme_eab_hmac = \"{hmac}\""
                )),
                "{hmac}"
            );
        }
        for (conf, message) in [
            (
                "acme_directory = \"http://ca.internal/acme\"",
                "acme_directory(http://ca.internal/acme) should be an https url",
            ),
            (
                "acme_directory = \"ca.internal\"",
                "acme_directory(ca.internal) should be an https url",
            ),
            (
                "acme_eab_kid = \"kid\"",
                "acme_eab_kid and acme_eab_hmac should be set together",
            ),
            (
                "acme_eab_hmac = \"c2VjcmV0LWtleQ\"",
                "acme_eab_kid and acme_eab_hmac should be set together",
            ),
            (
                "acme_eab_kid = \"kid\"\nacme_eab_hmac = \"not base64!\"",
                "acme_eab_hmac is not base64",
            ),
            (
                "acme_contact = \"ops@example.com, nobody\"",
                "acme_contact(nobody) is not an e-mail address",
            ),
            (
                "acme_key_type = \"ed25519\"",
                "acme_key_type(ed25519) should be ecdsa or rsa",
            ),
            (
                "acme_ca = \"/nowhere/root.pem\"",
                "acme_ca(/nowhere/root.pem) should be the path of a PEM file",
            ),
            (
                "acme_ca = \"-----BEGIN CERTIFICATE-----\"",
                "acme_ca(-----BEGIN CERTIFICATE-----) should be the path of a PEM file",
            ),
        ] {
            assert_eq!(
                Some(format!("Invalid error {message}")),
                error(conf),
                "{conf}"
            );
        }
    }

    /// The challenge of an entry is answered over HTTP when it is ordered
    /// through ACME, for a domain, and not through the DNS: the same thing
    /// for the server that is added on port 80, the path that is answered
    /// there, and the reload that is given the entry.
    #[test]
    fn test_certificate_acme_http_challenge() {
        let conf = |acme: &str, domains: Option<&str>, dns: Option<bool>| {
            CertificateConf {
                acme: Some(acme.to_string()),
                domains: domains.map(str::to_string),
                dns_challenge: dns,
                ..Default::default()
            }
        };
        let http = conf("lets_encrypt", Some("example.com"), None);
        assert_eq!(true, http.is_acme_http_challenge());
        assert_eq!(
            true,
            conf("lets_encrypt", Some("example.com"), Some(false))
                .is_acme_http_challenge()
        );
        for other in [
            conf("lets_encrypt", Some("example.com"), Some(true)),
            conf("lets_encrypt", None, None),
            conf("lets_encrypt", Some(""), None),
            conf("", Some("example.com"), None),
            CertificateConf { acme: None, ..http },
        ] {
            assert_eq!(false, other.is_acme_http_challenge(), "{other:?}");
        }
    }

    /// Aliases and the empty value are the names the documentation used.
    /// The validation error lists [`DnsProvider::ALL`], so it cannot name
    /// a provider the enum does not.
    #[test]
    fn test_certificate_tls_alpn_challenge_validation() {
        let alpn = CertificateConf {
            domains: Some("example.com".to_string()),
            acme: Some("lets_encrypt".to_string()),
            tls_alpn_challenge: Some(true),
            ..Default::default()
        };
        assert_eq!(true, alpn.validate().is_ok());
        assert_eq!(false, alpn.is_acme_http_challenge());

        let both = CertificateConf {
            dns_challenge: Some(true),
            ..alpn.clone()
        };
        assert_eq!(true, both.validate().is_err());

        let wildcard = CertificateConf {
            domains: Some("*.example.com".to_string()),
            ..alpn
        };
        assert_eq!(true, wildcard.validate().is_err());
    }

    #[test]
    fn test_dns_provider() {
        assert_eq!(Some(DnsProvider::Ali), DnsProvider::parse("aliyun"));
        assert_eq!(Some(DnsProvider::Ali), DnsProvider::parse(" ALI "));
        assert_eq!(Some(DnsProvider::Cf), DnsProvider::parse("Cloudflare"));
        assert_eq!(Some(DnsProvider::Cf), DnsProvider::parse("cf"));
        assert_eq!(Some(DnsProvider::Tencent), DnsProvider::parse("tencent"));
        assert_eq!(Some(DnsProvider::Huawei), DnsProvider::parse("Huawei"));
        assert_eq!(Some(DnsProvider::Webhook), DnsProvider::parse("webhook"));
        assert_eq!(Some(DnsProvider::Manual), DnsProvider::parse(""));
        assert_eq!(Some(DnsProvider::Manual), DnsProvider::parse("  manual "));
        assert_eq!(None, DnsProvider::parse("route53"));

        for provider in DnsProvider::ALL {
            let name = provider.as_str();
            assert_eq!(Some(provider), DnsProvider::parse(name), "{name}");
            assert_eq!(Some(name), normalize_dns_provider(name), "{name}");
        }
        assert_eq!(Some("ali"), normalize_dns_provider("aliyun"));
        assert_eq!(Some("cf"), normalize_dns_provider("cloudflare"));
        assert_eq!(Some("manual"), normalize_dns_provider(""));
        assert_eq!(None, normalize_dns_provider("route53"));

        let unknown = CertificateConf {
            dns_provider: Some("route53".to_string()),
            ..Default::default()
        };
        match unknown.validate() {
            Ok(()) => panic!("route53 is not a dns provider"),
            Err(err) => assert_eq!(
                "Invalid error Invalid dns_provider(route53), expect one of: ali, cf, tencent, huawei, webhook, manual",
                err.to_string()
            ),
        }

        let alias = CertificateConf {
            dns_provider: Some("aliyun".to_string()),
            ..Default::default()
        };
        match alias.validate() {
            Ok(()) => {},
            Err(err) => panic!("aliyun is a known provider: {err}"),
        }
        let empty = CertificateConf {
            dns_provider: Some(String::new()),
            ..Default::default()
        };
        match empty.validate() {
            Ok(()) => {},
            Err(err) => panic!("an empty provider is manual: {err}"),
        }
    }

    #[test]
    fn test_certificate_conf() {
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
        let key = r#"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7ifJWBI/bn+Ih
PYYLgEqu63vOzafsyXNsf3qq9XEf0oF0UrQbI8aiO4t8cDEalwLoQJzOpLZRrqon
Zew/cugDf1HIaoF/AHrbJUSU6QnBA3y/6tuM8tDKjktBZWBIIbODyI1rEjaIJQQ3
miHVKTfXDP+uCJAALR53Tbdqdrz346z3osS43rHtPekihJ2TP8QXVhePdYcdOiMs
47Viqi5vTlJmGQfXf4Axpw7CqagpcPJveaKSg+EwRwKBP/1ryJtZmZ4zUzUdu71W
5p3Oe3di8diG9nqiRuczLD9oTwaKkvAihMDERSxwHHJTZCOu1JHEhBmloK9eUBhy
TzfxbYw7AgMBAAECggEALjed0FMJfO+XE+gMm9L/FMKV3W5TXwh6eJemDHG2ckg3
fQpQtouHjT2tb3par5ndro0V19tBzzmDV3hH048m3I3JAuI0ja75l/5EO4p+y+Fn
IgjoGIFSsUiGBVTNeJlNm0GWkHeJlt3Af09t3RFuYIIklKgpjNGRu4ccl5ExmslF
WHv7/1dwzeJCi8iOY2gJZz6N7qHD95VkgVyDj/EtLltONAtIGVdorgq70CYmtwSM
9XgXszqOTtSJxle+UBmeQTL4ZkUR0W+h6JSpcTn0P9c3fiNDrHSKFZbbpAhO/wHd
Ab4IK8IksVyg+tem3m5W9QiXn3WbgcvjJTi83Y3syQKBgQD5IsaSbqwEG3ruttQe
yfMeq9NUGVfmj7qkj2JiF4niqXwTpvoaSq/5gM/p7lAtSMzhCKtlekP8VLuwx8ih
n4hJAr8pGfyu/9IUghXsvP2DXsCKyypbhzY/F2m4WNIjtyLmed62Nt1PwWWUlo9Q
igHI6pieT45vJTBICsRyqC/a/wKBgQDAtLXUsCABQDTPHdy/M/dHZA/QQ/xU8NOs
ul5UMJCkSfFNk7b2etQG/iLlMSNup3bY3OPvaCGwwEy/gZ31tTSymgooXQMFxJ7G
1S/DF45yKD6xJEmAUhwz/Hzor1cM95g78UpZFCEVMnEmkBNb9pmrXRLDuWb0vLE6
B6YgiEP6xQKBgBOXuooVjg2co6RWWIQ7WZVV6f65J4KIVyNN62zPcRaUQZ/CB/U9
Xm1+xdsd1Mxa51HjPqdyYBpeB4y1iX+8bhlfz+zJkGeq0riuKk895aoJL5c6txAP
qCJ6EuReh9grNOFvQCaQVgNJsFVpKcgpsk48tNfuZcMz54Ii5qQlue29AoGAA2Sr
Nv2K8rqws1zxQCSoHAe1B5PK46wB7i6x7oWUZnAu4ZDSTfDHvv/GmYaN+yrTuunY
0aRhw3z/XPfpUiRIs0RnHWLV5MobiaDDYIoPpg7zW6cp7CqF+JxfjrFXtRC/C38q
MftawcbLm0Q6MwpallvjMrMXDwQrkrwDvtrnZ4kCgYEA0oSvmSK5ADD0nqYFdaro
K+hM90AVD1xmU7mxy3EDPwzjK1wZTj7u0fvcAtZJztIfL+lmVpkvK8KDLQ9wCWE7
SGToOzVHYX7VazxioA9nhNne9kaixvnIUg3iowAz07J7o6EU8tfYsnHxsvjlIkBU
ai02RHnemmqJaNepfmCdyec=
-----END PRIVATE KEY-----"#;
        // spellchecker:on
        let conf = CertificateConf {
            tls_cert: Some(pem.to_string()),
            tls_key: Some(key.to_string()),
            ..Default::default()
        };
        let result = conf.validate();
        assert_eq!(true, result.is_ok());

        // spellchecker:off
        assert_eq!("5dddaabf647be5b9", conf.hash_key());
        // spellchecker:on
    }

    #[test]
    fn test_certificate_local_ca_validation() {
        for domains in [
            "localhost",
            "app.localhost,*.app.test,svc.local,api.internal,nas.home.arpa,router.lan",
            "127.0.0.1,::1,[::1],10.0.0.1,172.16.5.1,192.168.1.10,100.64.0.1,169.254.1.1,fd00::1,fe80::1",
            "$ENV:LOCAL_DOMAINS",
            "$FILE:/run/secrets/local_domains.txt",
        ] {
            let conf = CertificateConf {
                local_ca: Some(true),
                domains: Some(domains.to_string()),
                ..Default::default()
            };
            assert_eq!(false, conf.is_acme(), "{domains}");
            assert_eq!(false, conf.is_acme_http_challenge(), "{domains}");
            assert_eq!(
                Ok(()),
                conf.validate().map_err(|e| e.to_string()),
                "{domains}"
            );
        }

        // `is_acme()` remains false even when invalid `acme` is set alongside `local_ca`.
        let with_acme = CertificateConf {
            local_ca: Some(true),
            domains: Some("localhost".to_string()),
            acme: Some("lets_encrypt".to_string()),
            ..Default::default()
        };
        assert_eq!(false, with_acme.is_acme());
        assert!(
            with_acme
                .validate()
                .unwrap_err()
                .to_string()
                .contains("local_ca cannot be combined with acme")
        );

        for (conf, expected) in [
            (
                CertificateConf {
                    local_ca: Some(true),
                    domains: Some("localhost".to_string()),
                    dns_challenge: Some(true),
                    ..Default::default()
                },
                "dns_challenge or tls_alpn_challenge",
            ),
            (
                CertificateConf {
                    local_ca: Some(true),
                    domains: Some("localhost".to_string()),
                    tls_alpn_challenge: Some(true),
                    ..Default::default()
                },
                "dns_challenge or tls_alpn_challenge",
            ),
            (
                CertificateConf {
                    local_ca: Some(true),
                    domains: None,
                    ..Default::default()
                },
                "local_ca requires non-empty domains",
            ),
            (
                CertificateConf {
                    local_ca: Some(true),
                    domains: Some("   ".to_string()),
                    ..Default::default()
                },
                "local_ca requires non-empty domains",
            ),
            (
                CertificateConf {
                    local_ca: Some(true),
                    domains: Some("localhost,,app.test".to_string()),
                    ..Default::default()
                },
                "empty entries",
            ),
            (
                CertificateConf {
                    local_ca: Some(true),
                    domains: Some("example.com".to_string()),
                    ..Default::default()
                },
                "not allowed",
            ),
            (
                CertificateConf {
                    local_ca: Some(true),
                    domains: Some("localhost,8.8.8.8".to_string()),
                    ..Default::default()
                },
                "not allowed",
            ),
            (
                CertificateConf {
                    local_ca: Some(true),
                    domains: Some("*.com".to_string()),
                    ..Default::default()
                },
                "not allowed",
            ),
        ] {
            let err = conf.validate().unwrap_err().to_string();
            assert!(err.contains(expected), "expected {expected:?} in {err}");
        }
    }

    #[test]
    fn test_certificate_client_auth_validation_and_hash() {
        let fake_ca = base64_encode(
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
        );
        let fake_crl = base64_encode(
            "-----BEGIN X509 CRL-----\nMIIB\n-----END X509 CRL-----",
        );
        for mode in [None, Some("require"), Some("optional")] {
            let conf = CertificateConf {
                tls_client_ca: Some(fake_ca.clone()),
                tls_client_auth: mode.map(str::to_string),
                tls_client_crl: Some(fake_crl.clone()),
                ..Default::default()
            };
            assert_eq!(true, conf.validate().is_ok(), "mode={mode:?}");
        }
        let none_conf = CertificateConf {
            tls_client_auth: Some("none".to_string()),
            ..Default::default()
        };
        assert_eq!(true, none_conf.validate().is_ok());

        for (conf, expected) in [
            (
                CertificateConf {
                    tls_client_ca: Some(fake_ca.clone()),
                    tls_client_auth: Some("none".to_string()),
                    ..Default::default()
                },
                "tls_client_auth = \"none\" cannot be combined",
            ),
            (
                CertificateConf {
                    tls_client_crl: Some(fake_crl.clone()),
                    tls_client_auth: Some("none".to_string()),
                    ..Default::default()
                },
                "tls_client_auth = \"none\" cannot be combined",
            ),
            (
                CertificateConf {
                    tls_client_auth: Some("require".to_string()),
                    ..Default::default()
                },
                "tls_client_auth needs tls_client_ca",
            ),
            (
                CertificateConf {
                    tls_client_crl: Some(fake_crl),
                    ..Default::default()
                },
                "tls_client_crl needs tls_client_ca",
            ),
            (
                CertificateConf {
                    tls_client_ca: Some(fake_ca.clone()),
                    tls_client_auth: Some("verify".to_string()),
                    ..Default::default()
                },
                "tls_client_auth should be require, optional or none",
            ),
        ] {
            let err = conf.validate().unwrap_err().to_string();
            assert!(err.contains(expected), "{err}");
        }

        // Raw inline malformed PEM is rejected by CertificateConf::validate_client_auth.
        let bad_ca = CertificateConf {
            tls_client_ca: Some(
                "-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----"
                    .to_string(),
            ),
            ..Default::default()
        };
        assert_eq!(true, bad_ca.validate_client_auth().is_err());
        assert_eq!(true, bad_ca.validate().is_err());

        let bad_crl = CertificateConf {
            tls_client_ca: Some(fake_ca),
            tls_client_crl: Some(
                "-----BEGIN X509 CRL-----\ninvalid\n-----END X509 CRL-----"
                    .to_string(),
            ),
            ..Default::default()
        };
        let crl_err = bad_crl.validate_client_auth().unwrap_err().to_string();
        assert_eq!(
            true,
            crl_err.contains("tls_client_crl is invalid"),
            "{crl_err}"
        );
        assert_eq!(true, bad_crl.validate().is_err());

        // Hash reflects file contents on disk for tls_client_ca and tls_client_crl.
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        let crl_path = dir.path().join("crl.pem");
        std::fs::write(
            &ca_path,
            "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----",
        )
        .unwrap();
        std::fs::write(
            &crl_path,
            "-----BEGIN X509 CRL-----\nBBB\n-----END X509 CRL-----",
        )
        .unwrap();
        let conf = CertificateConf {
            tls_client_ca: Some(ca_path.to_string_lossy().into_owned()),
            tls_client_crl: Some(crl_path.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let initial_hash = conf.hash_key();
        std::fs::write(
            &crl_path,
            "-----BEGIN X509 CRL-----\nCCC\n-----END X509 CRL-----",
        )
        .unwrap();
        assert_ne!(initial_hash, conf.hash_key());
    }

    #[test]
    fn test_listener_tls_files_hash() {
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        let crl_path = dir.path().join("crl.pem");
        std::fs::write(&ca_path, "ca-v1").unwrap();
        std::fs::write(&crl_path, "crl-v1").unwrap();

        let empty_server = ServerConf::default();
        assert_eq!(None, empty_server.tls_files_hash());
        let empty_stream = StreamConf::default();
        assert_eq!(None, empty_stream.tls_files_hash());

        let mut server = ServerConf {
            tls_client_ca: Some(ca_path.to_string_lossy().into_owned()),
            tls_client_crl: Some(crl_path.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let mut stream = StreamConf {
            tls_client_ca: Some(ca_path.to_string_lossy().into_owned()),
            tls_client_crl: Some(crl_path.to_string_lossy().into_owned()),
            ..Default::default()
        };
        assert_eq!(None, server.tls_files_hash());
        assert_eq!(None, stream.tls_files_hash());

        server.global_certificates = Some(true);
        stream.global_certificates = Some(true);
        let s_hash_1 = server.tls_files_hash();
        let st_hash_1 = stream.tls_files_hash();
        assert!(s_hash_1.is_some());
        assert_eq!(s_hash_1, st_hash_1);

        std::fs::write(&crl_path, "crl-v2").unwrap();
        assert_ne!(s_hash_1, server.tls_files_hash());
        assert_ne!(st_hash_1, stream.tls_files_hash());
    }

    #[test]
    fn test_decode_eab_hmac_and_acme_contacts_edge_cases() {
        assert_eq!(None, decode_eab_hmac(""));
        assert_eq!(None, decode_eab_hmac("   \t\n  "));
        assert_eq!(None, decode_eab_hmac("===="));
        assert_eq!(None, decode_eab_hmac("not!valid!base64"));

        // URL-safe without padding, URL-safe with padding, standard without/with padding.
        // Bytes [0xfb, 0xff, 0xbf] -> URL-safe "-_-_", standard "+/+/"
        let expected = vec![0xfb, 0xff, 0xbf];
        assert_eq!(Some(expected.clone()), decode_eab_hmac(" -_-_ "));
        assert_eq!(Some(expected.clone()), decode_eab_hmac("+/+/"));
        assert_eq!(
            Some(b"secret-key".to_vec()),
            decode_eab_hmac("c2VjcmV0LWtleQ")
        );
        assert_eq!(
            Some(b"secret-key".to_vec()),
            decode_eab_hmac("c2VjcmV0LWtleQ==")
        );
        // Padded 2-byte URL-safe input: [0xfb, 0xff] -> "-_8="
        assert_eq!(Some(vec![0xfb, 0xff]), decode_eab_hmac("-_8="));
        assert_eq!(Some(vec![0xfb, 0xff]), decode_eab_hmac("-_8"));

        // acme_contacts strips mailto:, trims whitespace, and ignores empty entries.
        let parsed: Vec<&str> = acme_contacts(
            " , mailto:ops@example.com , , sec@example.com, mailto: , ",
        )
        .collect();
        assert_eq!(vec!["ops@example.com", "sec@example.com"], parsed);
        assert_eq!(true, acme_contacts("  , mailto: ").next().is_none());
    }
}
