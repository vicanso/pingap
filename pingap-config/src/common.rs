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

use super::{Category, Error, Result};
use crate::PingapTomlConfig;
use crate::reference::{
    MissingReference, has_reference, is_reference, label_to_check,
    labels_have_variable, resolve_entry_for_category, resolve_label_values,
};
use crate::secrets::{masked_entry_for_category, masked_fragment};
use bytesize::ByteSize;
use pingap_core::ACCESS_LOG_PRESETS;
use pingap_discovery::{
    CONSUL_DISCOVERY, DNS_DISCOVERY, DOCKER_DISCOVERY, HTTP_DISCOVERY,
    KUBERNETES_DISCOVERY, SRV_DISCOVERY, STATIC_DISCOVERY,
    TRANSPARENT_DISCOVERY, is_static_discovery, validate_http_discovery_addr,
    validate_kubernetes_discovery_addr,
};
use pingap_util::{IpRules, is_pem, resolve_path};
use regex::Regex;
use rustls_pki_types::pem::PemObject;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize, Serializer};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::time::Duration;
use std::{collections::HashMap, str::FromStr};
use strum::EnumString;
use tempfile::tempfile_in;
use toml::Table;
use toml::{Value, map::Map};
use url::Url;

pub const CATEGORY_BASIC: &str = "basic";
pub const CATEGORY_SERVER: &str = "server";
pub const CATEGORY_STREAM: &str = "stream";
pub const CATEGORY_LOCATION: &str = "location";
pub const CATEGORY_UPSTREAM: &str = "upstream";
pub const CATEGORY_PLUGIN: &str = "plugin";
pub const CATEGORY_CERTIFICATE: &str = "certificate";
pub const CATEGORY_STORAGE: &str = "storage";

pub trait Validate {
    fn validate(&self) -> Result<()>;
}

#[derive(PartialEq, Debug, Default, Clone, EnumString, strum::Display)]
#[strum(serialize_all = "snake_case")]
pub enum PluginCategory {
    /// Statistics and metrics collection
    #[default]
    Stats,
    /// Rate limiting and throttling
    Limit,
    /// Response compression (gzip, deflate, etc)
    Compression,
    /// Administrative interface and controls
    Admin,
    /// Static file serving and directory listing
    Directory,
    /// Mock/stub responses for testing
    Mock,
    /// Request ID generation and tracking
    RequestId,
    /// IP-based access control
    IpRestriction,
    /// API key authentication
    KeyAuth,
    /// HTTP Basic authentication
    BasicAuth,
    /// Combined authentication methods
    CombinedAuth,
    /// JSON Web Token (JWT) authentication
    Jwt,
    /// Response caching
    Cache,
    /// URL redirection rules
    Redirect,
    /// Health check endpoint
    Ping,
    /// Custom response header manipulation
    ResponseHeaders,
    /// Substring filter
    SubFilter,
    /// Referer-based access control
    RefererRestriction,
    /// User-Agent based access control
    UaRestriction,
    /// Cross-Site Request Forgery protection
    Csrf,
    /// Cross-Origin Resource Sharing
    Cors,
    /// Accept-Encoding header processing
    AcceptEncoding,
    /// Traffic splitting
    TrafficSplitting,
    /// AI/LLM token quota enforcement and telemetry
    TokenQuota,
    /// Weighted upstream API credential pool with cooldown and retry
    CredentialPool,
    /// Request-based LLM model routing and virtual model alias rewriting
    LlmRouter,
    /// Automatic temporary IP banning on scanner paths and error thresholds
    AutoBan,
    /// Public site health and availability status page
    StatusPage,
}
impl Serialize for PluginCategory {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.to_string().as_ref())
    }
}

impl<'de> Deserialize<'de> for PluginCategory {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value: String = serde::Deserialize::deserialize(deserializer)?;
        PluginCategory::from_str(&value).map_err(|_| {
            serde::de::Error::custom(format!(
                "invalid plugin category: {value}"
            ))
        })
    }
}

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
fn validate_cert(value: &str) -> Result<()> {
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

fn hash_file_contents(path: &std::path::Path, hasher: &mut DefaultHasher) {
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

fn collect_tls_file_paths(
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

fn hash_labeled_tls_files(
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
}

/// Reports whether a single-token `rewrite` string contains an unescaped `$`
/// replacement expansion (`$$`, `${...}`, `$var`, `$0`..`$9`, or `$_var`)
/// rather than a regex `$` end-anchor or escaped `\$` literal.
pub fn has_rewrite_expansion(s: &str) -> bool {
    let mut escaped = false;
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '$'
            && let Some(&next) = chars.peek()
            && (next == '$'
                || next == '{'
                || next.is_ascii_alphanumeric()
                || next == '_')
        {
            return true;
        }
    }
    false
}

/// Parses `"<regex> <replacement>"` into `(pattern, replacement)` using the
/// same rules at config validation and location build time.
///
/// A single token holding an unescaped `$` expansion (`"/v1$1"`,
/// `"/${var}"`, `"/$$"`) rewrites the whole path via `"^(.*)$"`; a single
/// pattern token deletes its match; whitespace separates pattern and
/// replacement; three or more whitespace-separated tokens are rejected.
pub fn parse_rewrite_rule(
    value: &str,
) -> std::result::Result<(&str, &str), String> {
    let mut parts = value.split_whitespace();
    let (pattern, replacement) = match (parts.next(), parts.next()) {
        (Some(only), None) if has_rewrite_expansion(only) => ("^(.*)$", only),
        (Some(pattern), replacement) => (pattern, replacement.unwrap_or("")),
        (None, _) => (".*", ""),
    };
    if parts.next().is_some() {
        return Err(format!(
            "rewrite {value:?} is invalid, expected \"<regex> <replacement>\""
        ));
    }
    Ok((pattern, replacement))
}

impl Validate for LocationConf {
    fn validate(&self) -> Result<()> {
        self.validate_with_upstream(None)?;

        Ok(())
    }
}

/// Configuration for a location/route that handles incoming requests
#[derive(Debug, Default, Deserialize, Clone, Serialize, Hash)]
pub struct LocationConf {
    /// Name of the upstream service to proxy requests to
    pub upstream: Option<String>,

    /// The upstream a request goes to when the upstream has no backend to
    /// give it, or one it could not connect to and no retry is left: see
    /// the proxy's `upstream_peer`.
    pub fallback_upstream: Option<String>,

    /// URL path pattern to match requests against
    /// Can start with:
    /// - "=" for exact match
    /// - "~" for regex match
    /// - No prefix for prefix match
    pub path: Option<String>,

    /// Host/domain name to match requests against
    pub host: Option<String>,

    /// Optional HTTP methods (e.g. `["GET", "HEAD"]`, case-insensitive) that
    /// this location matches; unmatched methods fall through to lower-priority
    /// locations.
    pub match_methods: Option<Vec<String>>,
    /// Optional request match conditions ("name:value" for an exact value, or
    /// "name" for presence) on headers / query params / cookies respectively.
    /// The location matches only when path/host match AND every listed
    /// condition holds.
    pub match_headers: Option<Vec<String>>,
    pub match_query: Option<Vec<String>>,
    pub match_cookies: Option<Vec<String>>,

    /// Headers to set on proxied requests (overwrites existing)
    pub proxy_set_headers: Option<Vec<String>>,

    /// Headers to add to proxied requests (appends to existing)
    pub proxy_add_headers: Option<Vec<String>>,

    /// URL rewrite rule in format "pattern replacement"
    pub rewrite: Option<String>,

    /// Manual weight for location matching priority
    /// Higher weight = higher priority
    pub weight: Option<u16>,

    /// List of plugins to apply to requests matching this location
    pub plugins: Option<Vec<String>>,

    /// Maximum allowed size of request body
    #[serde(default, serialize_with = "serialize_byte_size")]
    pub client_max_body_size: Option<ByteSize>,

    /// Maximum number of concurrent requests being processed
    pub max_processing: Option<i32>,

    /// List of included configuration files
    pub includes: Option<Vec<String>>,

    /// Whether to enable gRPC-Web protocol support
    pub grpc_web: Option<bool>,

    /// Whether to enable reverse proxy headers
    pub enable_reverse_proxy_headers: Option<bool>,

    /// Maximum number of retries for failed connections
    pub max_retries: Option<u8>,

    /// Maximum window for retries
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub max_retry_window: Option<Duration>,

    /// Comma-separated upstream HTTP status codes (400..=599) on which an
    /// idempotent request is retried before response headers are sent downstream.
    pub retry_status_codes: Option<String>,

    /// Whether buffered non-idempotent requests (such as `POST`) may be
    /// retried on `retry_status_codes` or pre-header `error_while_proxy`
    /// errors while Pingora's retry buffer has not been truncated. Defaults
    /// to `false` when unset.
    pub retry_non_idempotent: Option<bool>,

    /// Whether a request may fail over once to `fallback_upstream` after
    /// primary upstream retries are exhausted on `retry_status_codes` or a
    /// pre-header `error_while_proxy` error. Defaults to `false` when unset.
    pub fallback_on_status: Option<bool>,

    /// Timeout for establishing a connection to the upstream, for the
    /// requests of this location, in place of the upstream's own.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub connection_timeout: Option<Duration>,

    /// Timeout for each read from the upstream, for the requests of this
    /// location, in place of the upstream's own.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub read_timeout: Option<Duration>,

    /// Timeout for each write to the upstream, for the requests of this
    /// location, in place of the upstream's own.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub write_timeout: Option<Duration>,

    /// Optional description/notes about this location
    pub remark: Option<String>,

    /// Whether to display this location as an application card in the service
    /// portal (`/api/portal` and Web Admin home page)
    pub portal_show: Option<bool>,

    /// Display name for this location in the service portal
    pub portal_name: Option<String>,

    /// Short description for this location in the service portal
    pub portal_description: Option<String>,

    /// Icon identifier or URL for this location in the service portal
    pub portal_icon: Option<String>,

    /// Explicit destination URL (`http://`, `https://`, or relative `/...`)
    /// opened from the service portal card
    pub portal_url: Option<String>,
}

impl LocationConf {
    /// Validates all concrete fields on an unexpanded location entry whose
    /// `includes` fragments may supply `upstream` or shared settings.
    pub fn validate_with_includes(&self) -> Result<()> {
        self.validate_with_upstream(None)
    }

    /// Validates the location configuration:
    /// 1. Validates that headers are properly formatted as "name: value"
    /// 2. Validates header names and values are valid HTTP headers
    /// 3. Validates upstream exists if specified
    /// 4. Validates rewrite pattern is valid regex if specified
    fn validate_with_upstream(
        &self,
        upstream_names: Option<&[String]>,
    ) -> Result<()> {
        // A timeout of nothing is every request timing out: of the three
        // a location may set in place of its upstream's.
        for (name, timeout) in [
            ("connection_timeout", self.connection_timeout),
            ("read_timeout", self.read_timeout),
            ("write_timeout", self.write_timeout),
        ] {
            if timeout.is_some_and(|timeout| timeout.is_zero()) {
                return Err(Error::Invalid {
                    message: format!("{name} must be greater than zero"),
                });
            }
        }
        // The same parse the proxy applies when it builds the location, so
        // what validates here is what loads there.
        let validate = |headers: &Option<Vec<String>>| -> Result<()> {
            for header in headers.iter().flatten() {
                if is_reference(header) {
                    continue;
                }
                match pingap_core::convert_header(header) {
                    Ok(Some(_)) => {},
                    Ok(None) => {
                        return Err(Error::Invalid {
                            message: format!("header {header} is invalid"),
                        });
                    },
                    Err(err) => {
                        return Err(Error::Invalid {
                            message: format!(
                                "header {header} is invalid: {err}"
                            ),
                        });
                    },
                }
            }
            Ok(())
        };

        // Validate upstream exists if specified
        if let Some(upstream_names) = upstream_names {
            for upstream in [&self.upstream, &self.fallback_upstream] {
                let upstream = upstream.clone().unwrap_or_default();
                if !upstream.is_empty()
                    && !upstream.starts_with("$")
                    && !upstream_names.contains(&upstream)
                {
                    return Err(Error::Invalid {
                        message: format!("upstream({upstream}) is not found"),
                    });
                }
            }
            // Without an upstream every request would go to the "fallback",
            // which is the upstream then, by another name. Only said of the
            // whole configuration, where what a location includes from a
            // storage is a part of it: an entry saved on its own may have
            // its upstream there.
            if let Some(fallback) = self.fallback_upstream.as_deref()
                && !fallback.is_empty()
                && self.upstream.as_deref().is_none_or(str::is_empty)
            {
                return Err(Error::Invalid {
                    message: format!(
                        "fallback_upstream({fallback}) needs an upstream"
                    ),
                });
            }
        }
        // A fallback that is the upstream itself is no other place to go.
        if let Some(fallback) = self.fallback_upstream.as_deref()
            && !fallback.is_empty()
            && self.upstream.as_deref() == Some(fallback)
        {
            return Err(Error::Invalid {
                message: format!(
                    "fallback_upstream({fallback}) is the upstream itself"
                ),
            });
        }

        // Validate headers
        validate(&self.proxy_add_headers)?;
        validate(&self.proxy_set_headers)?;

        // Validate rewrite rule syntax and regex pattern
        if let Some(value) = &self.rewrite
            && !is_reference(value.trim())
        {
            let (pattern, _) = parse_rewrite_rule(value)
                .map_err(|message| Error::Invalid { message })?;
            let _ =
                Regex::new(pattern).map_err(|e| Error::Regex { source: e })?;
        }

        self.validate_retry_status_codes()?;
        self.validate_match_methods()?;
        self.validate_portal_url()?;

        Ok(())
    }

    fn validate_portal_url(&self) -> Result<()> {
        let Some(raw) = self.portal_url.as_deref() else {
            return Ok(());
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() || is_reference(trimmed) {
            return Ok(());
        }
        if trimmed.starts_with('/') {
            let valid = !trimmed.starts_with("//")
                && !trimmed
                    .chars()
                    .any(|ch| ch.is_control() || ch.is_whitespace());
            if valid {
                return Ok(());
            }
            return Err(Error::Invalid {
                message: "portal_url relative path must start with a single / and contain no whitespace"
                    .to_string(),
            });
        }
        let valid_url = Url::parse(trimmed).is_ok_and(|url| {
            matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some_and(|host| !host.is_empty())
        });
        if !valid_url {
            return Err(Error::Invalid {
                message: "portal_url must be an http:// or https:// URL or a relative path starting with /"
                    .to_string(),
            });
        }
        Ok(())
    }

    fn validate_match_methods(&self) -> Result<()> {
        let Some(methods) = self.match_methods.as_deref() else {
            return Ok(());
        };
        for entry in methods {
            let trimmed = entry.trim();
            if is_reference(trimmed) {
                continue;
            }
            let valid = !trimmed.is_empty()
                && !trimmed
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b == b',')
                && http::Method::from_bytes(trimmed.as_bytes()).is_ok();
            if !valid {
                return Err(Error::Invalid {
                    message: format!(
                        "match_methods {entry:?} is invalid HTTP method"
                    ),
                });
            }
        }
        Ok(())
    }

    fn validate_retry_status_codes(&self) -> Result<()> {
        let Some(codes) = self.retry_status_codes.as_deref() else {
            return Ok(());
        };
        if is_reference(codes.trim()) {
            return Ok(());
        }
        let mut count = 0usize;
        for token in codes.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            count += 1;
            let valid = token
                .parse::<u16>()
                .ok()
                .is_some_and(|code| (400..=599).contains(&code));
            if !valid {
                return Err(Error::Invalid {
                    message: format!(
                        "retry_status_codes {token:?} is invalid, expected HTTP status codes in 400..=599"
                    ),
                });
            }
        }
        if count == 0 {
            return Err(Error::Invalid {
                message: "retry_status_codes must not be empty".to_string(),
            });
        }
        Ok(())
    }

    /// Calculates the matching priority weight for this location
    /// Higher weight = higher priority
    /// Weight is based on:
    /// - Path match type (exact=1024, prefix=512, regex=256)
    /// - Path length (up to 64)
    /// - Host presence (+128)
    ///
    /// Returns either the manual weight if set, or calculated weight
    pub fn get_weight(&self) -> u16 {
        // Return manual weight if set
        if let Some(weight) = self.weight {
            return weight;
        }

        let mut weight: u16 = 0;
        let path = self.path.as_deref().unwrap_or_default();

        // Add weight based on path match type and length
        if path.len() > 1 {
            if path.starts_with('=') {
                weight += 1024; // Exact match
            } else if path.starts_with('~') {
                weight += 256; // Regex match
            } else {
                weight += 512; // Prefix match
            }
            weight += path.len().min(64) as u16;
        };
        // Add weight if host is specified
        if let Some(host) = &self.host {
            let exist_regex = host.split(',').any(|item| item.starts_with("~"));
            // exact host weight is 128
            // regexp host weight is host length
            if !exist_regex && !host.is_empty() {
                weight += 128;
            } else {
                weight += host.len() as u16;
            }
        }

        weight
    }

    /// Returns the number of active route-predicate dimensions (`0..=4`) across
    /// `match_methods`, `match_headers`, `match_query`, and `match_cookies`.
    pub fn predicate_count(&self) -> u8 {
        let has_items = |opt: Option<&[String]>| {
            opt.is_some_and(|items| {
                items.iter().any(|item| !item.trim().is_empty())
            })
        };
        u8::from(has_items(self.match_methods.as_deref()))
            + u8::from(has_items(self.match_headers.as_deref()))
            + u8::from(has_items(self.match_query.as_deref()))
            + u8::from(has_items(self.match_cookies.as_deref()))
    }

    /// Returns the `(weight, predicate_count)` priority key used when ordering
    /// a server's locations (higher sorts first).
    pub fn priority_key(&self) -> (u16, u8) {
        (self.get_weight(), self.predicate_count())
    }
}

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
fn validate_access_log(access_log: &str, example: &str) -> Result<()> {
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

fn validate_inline_crl_pem(crl: &str) -> Result<()> {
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

/// Validates mTLS client authentication fields (`tls_client_ca`,
/// `tls_client_auth`, `tls_client_crl`) against `global_certificates`.
fn validate_tls_client_auth_syntax(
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
fn validate_tls_client_auth(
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

fn validate_ip_rule_list(field: &str, ips: Option<&[String]>) -> Result<()> {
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
    fn validate_with_locations(&self, location_names: &[String]) -> Result<()> {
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

/// Largest HTTP/2 flow-control window the protocol allows (RFC 9113 §6.9.2).
const H2_MAX_WINDOW_SIZE: u64 = (1 << 31) - 1;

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

    fn uses_upstream(&self, name: &str) -> bool {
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

/// Basic configuration options for the application
#[derive(Debug, Default, Deserialize, Clone, Serialize)]
pub struct BasicConf {
    /// What this deployment is called, `pingap` unless set. It is who a
    /// notification is from, and `{$name}` in an access log.
    pub name: Option<String>,
    /// What tells this deployment from the others, each `key:value`:
    /// `cluster:sh-prod`, `env:prod`. They go into notifications, into the
    /// access log where its format asks for one (`{$label:cluster}`) and
    /// into the traces. A value may be `$ENV:NAME`.
    pub labels: Option<Vec<String>>,
    /// Error page template
    pub error_template: Option<String>,
    /// Path to PID file (default: /run/pingap.pid)
    pub pid_file: Option<String>,
    /// File the daemon redirects its stderr to. Only used with `--daemon`:
    /// without it the daemonized process keeps whatever stderr it inherited,
    /// which is the spawning terminal for a manual start and `/dev/null` for a
    /// process spawned by an auto restart. Set this to keep the panics and the
    /// early startup errors that happen before the logger is initialized.
    pub error_log: Option<String>,
    /// Unix domain socket path for graceful upgrades(default: /tmp/pingap_upgrade.sock)
    pub upgrade_sock: Option<String>,
    /// Working directory the daemon switches to right after forking, only
    /// used together with `--daemon`. Unset keeps pingora's default.
    pub working_directory: Option<String>,
    /// How long `--autorestart` waits for the replacement process to report
    /// that it is ready for the listening sockets before abandoning the
    /// restart and keeping the current process(default: 1m)
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub restart_ready_timeout: Option<Duration>,
    /// User for daemon
    pub user: Option<String>,
    /// Group for daemon
    pub group: Option<String>,
    /// Number of worker threads(default: 1)
    pub threads: Option<usize>,
    /// Upper bound of each worker runtime's blocking thread pool, which
    /// serves `spawn_blocking` work such as file cache I/O. Unset keeps
    /// tokio's default of 512.
    pub max_blocking_threads: Option<usize>,
    /// Enable work stealing between worker threads(default: true)
    pub work_stealing: Option<bool>,
    /// Number of listener tasks to use per fd. This allows for parallel accepts.
    pub listener_tasks_per_fd: Option<usize>,
    /// Number of dedicated thread pools that run downstream TLS handshakes
    /// off the worker threads, sharded by connection. Only takes effect
    /// together with `downstream_tls_offload_thread_per_pool`; both unset
    /// keeps handshakes on the workers, which is pingora's default.
    pub downstream_tls_offload_threadpools: Option<usize>,
    /// Threads in each of those pools. Only takes effect together with
    /// `downstream_tls_offload_threadpools`.
    pub downstream_tls_offload_thread_per_pool: Option<usize>,
    /// Number of dedicated thread pools that establish upstream connections
    /// (TCP connect and TLS handshake) off the worker threads. Only takes
    /// effect together with `upstream_connect_offload_thread_per_pool`; both
    /// unset keeps connecting on the workers, which is pingora's default.
    pub upstream_connect_offload_threadpools: Option<usize>,
    /// Threads in each of those pools. Only takes effect together with
    /// `upstream_connect_offload_threadpools`.
    pub upstream_connect_offload_thread_per_pool: Option<usize>,
    /// Grace period before forcefully terminating during shutdown(default: 5m)
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub grace_period: Option<Duration>,
    /// Maximum time to wait for graceful shutdown
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub graceful_shutdown_timeout: Option<Duration>,
    /// Optional pre-drain delay after `SIGTERM` before closing listening
    /// sockets (default: none / immediate close). While waiting, `/health`
    /// immediately answers `503` with `"draining":true` so load balancers
    /// and Kubernetes can pull the instance out of rotation while listeners
    /// keep serving in-flight and propagation-delayed requests.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub shutdown_drain_delay: Option<Duration>,
    /// Maximum number of idle connections to keep in upstream connection pool
    pub upstream_keepalive_pool_size: Option<usize>,
    /// Trusted downstream proxy IPs/CIDRs. When set, `X-Forwarded-For` /
    /// `X-Real-IP` are only honoured for connections coming directly from one
    /// of these addresses; otherwise the direct peer address is used as the
    /// client IP. Leave unset to trust forwarded headers unconditionally.
    pub trusted_proxies: Option<Vec<String>>,
    /// Webhook URL for notifications
    pub webhook: Option<String>,
    /// Type of webhook (e.g. "wecom", "dingtalk", "ntfy")
    pub webhook_type: Option<String>,
    /// List of events to send webhook notifications for
    pub webhook_notifications: Option<Vec<String>>,
    /// Notifications no more than this far apart are merged into one webhook
    /// post; each one extends the wait (default: 10s, 0s posts every
    /// notification on its own)
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub webhook_batch_window: Option<Duration>,
    /// A batch is posted as soon as it holds this many notifications
    /// (default: 5, 1 posts every notification on its own)
    pub webhook_batch_max_events: Option<usize>,
    /// Notifications below this level are not sent: "info" (default),
    /// "warn" or "error"
    pub webhook_min_level: Option<String>,
    /// Headers of the webhook request, each "Name: value": the token a
    /// receiver asks for
    pub webhook_headers: Option<Vec<String>>,
    /// What a post is signed with: the secret of a dingtalk robot with
    /// signing on, or, for a receiver of one's own, the key of the
    /// `X-Pingap-Signature` of the body
    pub webhook_secret: Option<String>,
    /// The text of the message in place of the built-in one, with
    /// `{{title}}`, `{{message}}`, `{{level}}`, `{{category}}`,
    /// `{{hostname}}`, `{{ip}}`, `{{name}}`, `{{version}}`, `{{labels}}`,
    /// `{{label.<key>}}` and `{{count}}` in it
    pub webhook_template: Option<String>,
    /// How many times a post that failed is tried again (default: 0)
    pub webhook_retries: Option<u32>,
    /// Log level (debug, info, warn, error)
    pub log_level: Option<String>,
    /// Size of log buffer before flushing
    #[serde(default, serialize_with = "serialize_byte_size")]
    pub log_buffered_size: Option<ByteSize>,
    /// Whether to format logs as JSON
    pub log_format_json: Option<bool>,
    /// Sentry DSN for error reporting
    pub sentry: Option<String>,
    /// Pyroscope server URL for continuous profiling
    pub pyroscope: Option<String>,
    /// How often to check for configuration changes that require restart
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub auto_restart_check_interval: Option<Duration>,

    // log compress algorithm: gzip, zstd
    pub log_compress_algorithm: Option<String>,
    /// Log compress level
    pub log_compress_level: Option<u8>,
    /// Log compress days ago
    pub log_compress_days_ago: Option<u16>,
    /// Log compress time point hour
    pub log_compress_time_point_hour: Option<u8>,
    /// Enable automatic runtime route discovery from Docker container labels (`pingap.*`)
    pub docker_labels_enabled: Option<bool>,
    /// Target HTTP server name for Docker-label discovered routes (defaults to first server)
    pub docker_labels_server: Option<String>,
    /// Target HTTPS server name for Docker-label routes with `pingap.tls=acme`
    pub docker_labels_tls_server: Option<String>,
    /// Enable in-memory multi-window traffic & analytics collection (default: true)
    pub traffic_enabled: Option<bool>,
    /// Path to persist multi-window traffic snapshots across restarts (default: auto; set `"off"` to disable disk persistence)
    pub traffic_file: Option<String>,
    /// Interval for scheduled automatic backups (disabled when unset or `0s`; minimum `1m` when enabled)
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub auto_backup_interval: Option<Duration>,
    /// Directory where scheduled automatic backups are written (default: `~/.pingap/backups`)
    pub auto_backup_dir: Option<String>,
    /// Maximum number of scheduled automatic backups retained in `auto_backup_dir` (default: 7)
    pub auto_backup_max_count: Option<usize>,
    /// Optional passphrase to encrypt scheduled automatic backups (`pingap-backup-encrypted-v1`)
    pub auto_backup_passphrase: Option<String>,
}

impl Validate for BasicConf {
    fn validate(&self) -> Result<()> {
        // Anything shorter than the restart's own polling would abandon
        // every restart before the replacement can even fork.
        if let Some(value) = self.restart_ready_timeout
            && value < Duration::from_secs(1)
        {
            return Err(Error::Invalid {
                message: "restart ready timeout should be at least 1s"
                    .to_string(),
            });
        }
        // pingora rejects a zero-sized blocking pool at startup; fail the
        // config check instead.
        if self.max_blocking_threads == Some(0) {
            return Err(Error::Invalid {
                message: "max blocking threads should be greater than 0"
                    .to_string(),
            });
        }
        // The interval is the period of a timer, and a timer with a period
        // of zero panics the moment it is created: the config check passed
        // and the background service died at startup.
        if let Some(value) = self.auto_restart_check_interval
            && value < Duration::from_secs(1)
        {
            return Err(Error::Invalid {
                message: "auto restart check interval should be at least 1s"
                    .to_string(),
            });
        }
        // The number of accept loops per listening socket. With none the
        // socket is bound and nothing ever accepts on it.
        if self.listener_tasks_per_fd == Some(0) {
            return Err(Error::Invalid {
                message: "listener tasks per fd should be greater than 0"
                    .to_string(),
            });
        }
        // Anything else was taken for zstd without a word.
        if let Some(value) = &self.log_compress_algorithm
            && !is_reference(value)
            && !["", "gzip", "zstd"].contains(&value.as_str())
        {
            return Err(Error::Invalid {
                message: format!(
                    "log compress algorithm {value} is invalid, expected gzip or zstd"
                ),
            });
        }
        // An hour of the day; past 23 the compression never ran.
        if self
            .log_compress_time_point_hour
            .is_some_and(|hour| hour > 23)
        {
            return Err(Error::Invalid {
                message: "log compress time point hour should be 0 to 23"
                    .to_string(),
            });
        }
        // pingora only offloads when both values of a pair are set and
        // non-zero, and says nothing otherwise; refuse the half-configured
        // states instead.
        validate_offload_pair(
            "downstream tls offload",
            self.downstream_tls_offload_threadpools,
            self.downstream_tls_offload_thread_per_pool,
        )?;
        validate_offload_pair(
            "upstream connect offload",
            self.upstream_connect_offload_threadpools,
            self.upstream_connect_offload_thread_per_pool,
        )?;
        // What the webhook would not take when it is built: there it can
        // only be reported, and the notifications of a typo are lost.
        let invalid = |message: String| Error::Invalid { message };
        if !self.webhook_min_level.as_deref().is_some_and(is_reference) {
            pingap_core::parse_notification_level(
                self.webhook_min_level.as_deref(),
            )
            .map_err(invalid)?;
        }
        let webhook_headers: Vec<String> = self
            .webhook_headers
            .iter()
            .flatten()
            .filter(|item| !is_reference(item))
            .cloned()
            .collect();
        pingap_core::parse_notification_headers(&webhook_headers)
            .map_err(invalid)?;
        pingap_core::parse_notification_retries(self.webhook_retries)
            .map_err(invalid)?;
        // The name and the labels of the deployment: a name of one
        // line, keys that can be written wherever one is named, and
        // values. A value that is still a reference is for another
        // machine to read, and its key is checked all the same.
        if !self.name.as_deref().is_some_and(is_reference) {
            pingap_core::parse_identity_name(self.name.as_deref())
                .map_err(invalid)?;
        }
        let labels: Vec<String> = self
            .labels
            .iter()
            .flatten()
            .filter_map(|item| label_to_check(item))
            .collect();
        pingap_core::parse_labels(&labels).map_err(invalid)?;
        // A topic of ntfy has a url of a shape of its own. One that is
        // still a reference is for another machine to read.
        let webhook_type = self.webhook_type.as_deref().unwrap_or_default();
        let webhook = self.webhook.as_deref().unwrap_or_default();
        if pingap_core::is_ntfy_notification(webhook_type)
            && !webhook.trim().is_empty()
            && !crate::reference::is_reference(webhook)
        {
            pingap_core::parse_ntfy_url(webhook).map_err(invalid)?;
        }
        if webhook_type.trim().eq_ignore_ascii_case("telegram")
            && !webhook.trim().is_empty()
            && !crate::reference::is_reference(webhook)
        {
            validate_telegram_webhook_url(webhook).map_err(invalid)?;
        }
        if let Some(value) = &self.traffic_file
            && value.contains('\0')
        {
            return Err(Error::Invalid {
                message: "traffic_file contains null byte".to_string(),
            });
        }
        if let Some(value) = self.auto_backup_interval
            && !value.is_zero()
            && value < Duration::from_secs(60)
        {
            return Err(Error::Invalid {
                message: "auto_backup_interval should be at least 1m"
                    .to_string(),
            });
        }
        if self.auto_backup_max_count == Some(0) {
            return Err(Error::Invalid {
                message: "auto_backup_max_count should be at least 1"
                    .to_string(),
            });
        }
        if let Some(value) = &self.auto_backup_dir
            && value.contains('\0')
        {
            return Err(Error::Invalid {
                message: "auto_backup_dir contains null byte".to_string(),
            });
        }

        Ok(())
    }
}

fn validate_telegram_webhook_url(raw: &str) -> std::result::Result<(), String> {
    let parsed = Url::parse(raw.trim())
        .map_err(|_| "telegram webhook url is invalid".to_string())?;
    if !["http", "https"].contains(&parsed.scheme())
        || parsed.host_str().is_none_or(str::is_empty)
    {
        return Err("telegram webhook url must be http or https".to_string());
    }
    let mut has_chat_id = false;
    for (key, value) in parsed.query_pairs() {
        let trimmed = value.trim();
        if key == "chat_id" && !trimmed.is_empty() {
            has_chat_id = true;
        } else if key == "message_thread_id"
            && !trimmed.is_empty()
            && trimmed.parse::<i64>().is_err()
        {
            return Err(
                "telegram webhook message_thread_id must be an integer"
                    .to_string(),
            );
        }
    }
    if !has_chat_id {
        return Err("telegram webhook url is missing chat_id query parameter"
            .to_string());
    }
    Ok(())
}

/// The keepalive timings go to the kernel in whole seconds, and it refuses
/// a zero for any of the three (`EINVAL`). An idle time or interval under
/// one second, or a probe count of zero, passed the config check and then
/// failed every connection the option was applied to.
fn validate_tcp_keepalive(
    idle: Option<Duration>,
    interval: Option<Duration>,
    probe_count: Option<usize>,
) -> Result<()> {
    for (name, value) in [("tcp idle", idle), ("tcp interval", interval)] {
        if value.is_some_and(|value| value < Duration::from_secs(1)) {
            return Err(Error::Invalid {
                message: format!("{name} should be at least 1s"),
            });
        }
    }
    if probe_count == Some(0) {
        return Err(Error::Invalid {
            message: "tcp probe count should be greater than 0".to_string(),
        });
    }
    Ok(())
}

/// A size as text that reads back to the same number of bytes.
///
/// The size type writes itself rounded to one decimal of the nearest binary
/// unit, so `10MB` was saved as `9.5 MiB`, which is 38528 bytes less: a
/// size changed the first time its entry was saved through the admin.
///
/// The largest unit that divides the size is used (`10 MB`, `64 KiB`), and
/// kilobytes with up to three decimals for the sizes that have none.
fn format_byte_size(size: ByteSize) -> String {
    const UNITS: [(u64, &str); 6] = [
        (1 << 30, "GiB"),
        (1_000_000_000, "GB"),
        (1 << 20, "MiB"),
        (1_000_000, "MB"),
        (1 << 10, "KiB"),
        (1_000, "KB"),
    ];
    let bytes = size.as_u64();
    if bytes == 0 {
        return "0 KB".to_string();
    }
    for (unit, name) in UNITS {
        if bytes.is_multiple_of(unit) {
            return format!("{} {name}", bytes / unit);
        }
    }
    let decimals = format!("{:03}", bytes % 1000);
    let text =
        format!("{}.{} KB", bytes / 1000, decimals.trim_end_matches('0'));
    // The parser goes through a float; fall back to plain bytes should
    // that ever land on another number.
    if text.parse::<ByteSize>().is_ok_and(|parsed| parsed == size) {
        text
    } else {
        bytes.to_string()
    }
}

// `serialize_with` hands the field over by reference: `&Option<ByteSize>`.
#[allow(clippy::ref_option)]
fn serialize_byte_size<S: serde::Serializer>(
    value: &Option<ByteSize>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    match value {
        Some(size) => serializer.serialize_some(&format_byte_size(*size)),
        None => serializer.serialize_none(),
    }
}

/// An offload pool is described by two numbers that only mean something
/// together: how many pools, and how many threads in each.
fn validate_offload_pair(
    name: &str,
    pools: Option<usize>,
    threads: Option<usize>,
) -> Result<()> {
    match (pools, threads) {
        (None, None) => Ok(()),
        (Some(pools), Some(threads)) if pools > 0 && threads > 0 => Ok(()),
        (Some(_), Some(_)) => Err(Error::Invalid {
            message: format!(
                "{name} threadpools and thread per pool should be greater than 0"
            ),
        }),
        _ => Err(Error::Invalid {
            message: format!(
                "{name} threadpools and thread per pool should be set together"
            ),
        }),
    }
}

impl BasicConf {
    /// Returns the path to the PID file
    /// - If pid_file is explicitly configured, uses that value
    /// - Otherwise tries to use /run/pingap.pid or /var/run/pingap.pid if writable
    /// - Falls back to /tmp/pingap.pid if neither system directories are writable
    pub fn get_pid_file(&self) -> String {
        if let Some(pid_file) = &self.pid_file {
            return pid_file.clone();
        }
        for dir in ["/run", "/var/run"] {
            if tempfile_in(dir).is_ok() {
                return format!("{dir}/pingap.pid");
            }
        }
        "/tmp/pingap.pid".to_string()
    }
}

#[derive(Debug, Default, Deserialize, Clone, Serialize)]
pub struct StorageConf {
    pub category: String,
    pub value: String,
    pub secret: Option<String>,
    pub remark: Option<String>,
    /// Unix timestamp (seconds) of when the entry was written. Optional so
    /// entries from before the field existed still deserialize; short-lived
    /// entries (ACME http-01 tokens) rely on it for age based cleanup.
    pub created_at: Option<u64>,
}

impl Validate for StorageConf {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

pub trait Hashable: Hash {
    fn hash_key(&self) -> String {
        let mut hasher = DefaultHasher::new();
        self.hash(&mut hasher);
        format!("{:x}", hasher.finish())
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

impl UpstreamConf {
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
impl Hashable for LocationConf {}

pub type PluginConf = Map<String, Value>;

impl Validate for PluginConf {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
pub struct PingapConfig {
    pub basic: BasicConf,
    pub upstreams: HashMap<String, UpstreamConf>,
    pub locations: HashMap<String, LocationConf>,
    pub servers: HashMap<String, ServerConf>,
    #[serde(default)]
    pub streams: HashMap<String, StreamConf>,
    pub plugins: HashMap<String, PluginConf>,
    pub certificates: HashMap<String, CertificateConf>,
    pub storages: HashMap<String, StorageConf>,
    /// What the `$ENV:` and `$FILE:` references of this configuration
    /// stood for, when it is one to run with
    /// ([`PingapTomlConfig::to_running_config`]). Kept so that these
    /// values stay out of what is printed about the configuration, see
    /// [`PingapConfig::diff`]; not a part of the configuration itself.
    #[serde(skip)]
    pub referenced: HashSet<String>,
    /// Per-entry resolved `$ENV:` and `$FILE:` values keyed by
    /// `(Category, entry_name)` (`Category::Basic` uses `""`) so masking
    /// never leaks non-secret resolved strings across unrelated entries.
    #[serde(skip)]
    pub referenced_entries: HashMap<(Category, String), HashSet<String>>,
}

impl PingapConfig {
    /// Returns values present in [`Self::referenced`] that are not tracked under
    /// any specific entry in [`Self::referenced_entries`].
    pub fn unscoped_referenced(&self) -> HashSet<String> {
        if self.referenced.is_empty() {
            return HashSet::new();
        }
        if self.referenced_entries.is_empty() {
            return self.referenced.clone();
        }
        let scoped: HashSet<&str> = self
            .referenced_entries
            .values()
            .flat_map(|set| set.iter().map(String::as_str))
            .collect();
        self.referenced
            .iter()
            .filter(|item| !scoped.contains(item.as_str()))
            .cloned()
            .collect()
    }

    /// Returns the effective resolved-reference set for `(category, name)`,
    /// combining that entry's scoped references with any unscoped fallback
    /// entries in [`Self::referenced`].
    pub fn referenced_for(
        &self,
        category: &Category,
        name: &str,
    ) -> HashSet<String> {
        let mut out = self.unscoped_referenced();
        let key = (
            category.clone(),
            if *category == Category::Basic {
                String::new()
            } else {
                name.to_string()
            },
        );
        if let Some(items) = self.referenced_entries.get(&key) {
            out.extend(items.iter().cloned());
        }
        out
    }

    /// Merges both [`Self::referenced`] and [`Self::referenced_entries`] from
    /// `other` into `self` (used across hot-reload planning).
    pub fn extend_referenced_from(&mut self, other: &Self) {
        self.referenced.extend(other.referenced.iter().cloned());
        for (key, vals) in &other.referenced_entries {
            self.referenced_entries
                .entry(key.clone())
                .or_default()
                .extend(vals.iter().cloned());
        }
    }
    // 需要一个辅助函数来避免重复
    fn get_value_for_category<T: Serialize>(
        &self,
        map: &HashMap<String, T>,
        name: Option<&str>,
    ) -> Result<toml::Value> {
        match name {
            // 如果指定了名称，只序列化那一个项
            Some(name) => {
                if let Some(item) = map.get(name) {
                    let mut table = Map::new();
                    table.insert(
                        name.to_string(),
                        toml::Value::try_from(item)
                            .map_err(|e| Error::Ser { source: e })?,
                    );
                    Ok(toml::Value::Table(table))
                } else {
                    Ok(toml::Value::Table(Map::new())) // 未找到，返回空表
                }
            },
            // 否则，序列化整个类别
            None => Ok(toml::Value::try_from(map)
                .map_err(|e| Error::Ser { source: e })?),
        }
    }
    pub fn get_toml(
        &self,
        category: &str,
        name: Option<&str>,
    ) -> Result<(String, String)> {
        let (key, value_to_serialize) = match category {
            CATEGORY_SERVER => {
                ("servers", self.get_value_for_category(&self.servers, name)?)
            },
            CATEGORY_STREAM => {
                ("streams", self.get_value_for_category(&self.streams, name)?)
            },
            CATEGORY_LOCATION => (
                "locations",
                self.get_value_for_category(&self.locations, name)?,
            ),
            CATEGORY_UPSTREAM => (
                "upstreams",
                self.get_value_for_category(&self.upstreams, name)?,
            ),
            CATEGORY_PLUGIN => {
                ("plugins", self.get_value_for_category(&self.plugins, name)?)
            },
            CATEGORY_CERTIFICATE => (
                "certificates",
                self.get_value_for_category(&self.certificates, name)?,
            ),
            CATEGORY_STORAGE => (
                "storages",
                self.get_value_for_category(&self.storages, name)?,
            ),
            _ => (
                CATEGORY_BASIC,
                toml::Value::try_from(&self.basic)
                    .map_err(|e| Error::Ser { source: e })?,
            ),
        };

        let path = {
            let name = name.unwrap_or_default();
            if key == CATEGORY_BASIC || name.is_empty() {
                format!("/{key}.toml")
            } else {
                format!("/{key}/{name}.toml")
            }
        };

        if let Some(table) = value_to_serialize.as_table()
            && table.is_empty()
        {
            return Ok((path, "".to_string()));
        }

        let mut wrapper = Map::new();
        wrapper.insert(key.to_string(), value_to_serialize);

        let toml_string = toml::to_string_pretty(&wrapper)
            .map_err(|e| Error::Ser { source: e })?;

        Ok((path, toml_string))
    }
    pub fn get_storage_value(&self, name: &str) -> Result<String> {
        let Some(item) = self.storages.get(name) else {
            return Ok(String::new());
        };
        match &item.secret {
            Some(key) => {
                pingap_util::aes_decrypt(key, &item.value).map_err(|e| {
                    Error::Invalid {
                        message: e.to_string(),
                    }
                })
            },
            None => Ok(item.value.clone()),
        }
    }
}

/// Deserializes one entry straight from its `toml::Value`, naming the
/// entry in the error.
fn parse_entry<T: DeserializeOwned>(
    kind: &str,
    name: &str,
    value: Value,
) -> Result<T> {
    value.try_into().map_err(|e| Error::Invalid {
        message: if name.is_empty() {
            format!("{kind}: {e}")
        } else {
            format!("{kind}({name}): {e}")
        },
    })
}

/// Expands an entry's `includes`. Each named storage holds a TOML fragment
/// whose keys are merged into the entry; a fragment overrides the entry's
/// own keys and a later fragment overrides an earlier one, as before. An
/// include that names no storage, or a storage whose value is not TOML,
/// is a configuration error: it used to be dropped without a word, leaving
/// the entry without the settings it was meant to share.
pub(crate) fn expand_includes(
    storages: &HashMap<String, StorageConf>,
    kind: &str,
    name: &str,
    value: &mut Value,
) -> Result<()> {
    let Some(table) = value.as_table_mut() else {
        return Ok(());
    };
    let Some(includes) = table.remove("includes") else {
        return Ok(());
    };
    let invalid = |message: String| Error::Invalid {
        message: format!("{kind}({name}): {message}"),
    };
    let Some(includes) = includes.as_array() else {
        return Err(invalid("includes must be an array".to_string()));
    };
    for include in includes {
        let Some(include_name) = include.as_str() else {
            return Err(invalid("includes must be storage names".to_string()));
        };
        let Some(storage) = storages.get(include_name) else {
            return Err(invalid(format!(
                "include({include_name}) is not found"
            )));
        };
        let fragment: Table = toml::from_str(&storage.value).map_err(|e| {
            invalid(format!("include({include_name}) is not valid toml: {e}"))
        })?;
        table.extend(fragment);
    }
    Ok(())
}

pub(crate) fn convert_pingap_config(
    data: &[u8],
    replace_include: bool,
) -> Result<PingapConfig, Error> {
    let config = PingapTomlConfig::from_toml(&String::from_utf8_lossy(data))?;
    convert_toml_config(&config, replace_include)
}

/// Resolves the loose document into typed configuration. Every entry is
/// deserialized from its `toml::Value`, not printed back to text and
/// parsed a second time.
pub(crate) fn convert_toml_config(
    data: &PingapTomlConfig,
    replace_include: bool,
) -> Result<PingapConfig> {
    convert_document(data, replace_include, None)
}

/// The configuration to run with: every include replaced by what it names,
/// and then every `$ENV:` and `$FILE:` reference (see [`crate::reference`]).
pub(crate) fn convert_running_config(
    data: &PingapTomlConfig,
    missing: MissingReference,
) -> Result<PingapConfig> {
    convert_document(data, true, Some(missing))
}

/// Deserializes an entry, with its references replaced first when
/// `references` says what to do with those that name nothing.
///
/// An entry with a reference has to read as an entry as it is written as
/// well. That is what the admin shows and edits, and it keeps a reference
/// to where the value is text: for a duration or a size the admin could
/// neither show the entry nor save it. It is also checked first, so that a
/// value of the wrong type is reported as the reference it is written as,
/// and not as what the reference stood for.
struct ReferenceCollector<'a> {
    missing: MissingReference,
    referenced: &'a mut HashSet<String>,
    referenced_entries: &'a mut HashMap<(Category, String), HashSet<String>>,
}

fn parse_entry_with_references<T: DeserializeOwned>(
    category: &Category,
    kind: &str,
    name: &str,
    mut value: Value,
    references: Option<&mut ReferenceCollector<'_>>,
) -> Result<T> {
    let Some(collector) = references else {
        return parse_entry(kind, name, value);
    };
    // The labels of a deployment, which take their value from a variable
    // in a form of their own: `cluster:$ENV:CLUSTER`.
    let with_labels = kind == CATEGORY_BASIC && labels_have_variable(&value);
    if !has_reference(&value) && !with_labels {
        return parse_entry(kind, name, value);
    }
    let label = if name.is_empty() {
        kind.to_string()
    } else {
        format!("{kind}({name})")
    };
    parse_entry::<T>(kind, name, value.clone()).map_err(|e| match e {
        Error::Invalid { message } if message.contains("$ENV:") || message.contains("$FILE:") => {
            Error::Invalid {
                // toml ends its message with the key, on a line of its
                // own.
                message: format!(
                    "{} (a $ENV: or $FILE: reference is only read where the value is text)",
                    message.trim_end().replace('\n', " ")
                ),
            }
        },
        other => other,
    })?;
    let located = |message: String| Error::Invalid {
        message: format!("{label}: {message}"),
    };
    if with_labels {
        resolve_label_values(&mut value, collector.missing).map_err(located)?;
    }
    let mut entry_resolved = HashSet::new();
    resolve_entry_for_category(
        Some(category),
        &mut value,
        collector.missing,
        &mut entry_resolved,
    )
    .map_err(located)?;
    if !entry_resolved.is_empty() {
        collector.referenced.extend(entry_resolved.iter().cloned());
        let entry_name = if *category == Category::Basic {
            String::new()
        } else {
            name.to_string()
        };
        collector
            .referenced_entries
            .entry((category.clone(), entry_name))
            .or_default()
            .extend(entry_resolved);
    }
    parse_entry(kind, name, value)
}

fn convert_document(
    data: &PingapTomlConfig,
    replace_include: bool,
    references: Option<MissingReference>,
) -> Result<PingapConfig> {
    fn entries<T: DeserializeOwned>(
        section: Option<&Map<String, Value>>,
        category: Category,
        kind: &str,
        storages: &HashMap<String, StorageConf>,
        replace_include: bool,
        mut collector: Option<&mut ReferenceCollector<'_>>,
    ) -> Result<HashMap<String, T>> {
        let mut out = HashMap::new();
        for (name, value) in section.into_iter().flatten() {
            let mut value = value.clone();
            if replace_include {
                expand_includes(storages, kind, name, &mut value)?;
            }
            out.insert(
                name.clone(),
                parse_entry_with_references(
                    &category,
                    kind,
                    name,
                    value,
                    collector.as_deref_mut(),
                )?,
            );
        }
        Ok(out)
    }

    let mut referenced = HashSet::new();
    let mut referenced_entries = HashMap::new();
    let mut collector = references.map(|missing| ReferenceCollector {
        missing,
        referenced: &mut referenced,
        referenced_entries: &mut referenced_entries,
    });
    let basic = match &data.basic {
        Some(value) => parse_entry_with_references(
            &Category::Basic,
            "basic",
            "",
            value.clone(),
            collector.as_mut(),
        )?,
        None => BasicConf::default(),
    };
    // As they are written: a storage is a fragment that other entries
    // include, and what it holds is looked at where it ends up.
    let storages = entries(
        data.storages.as_ref(),
        Category::Storage,
        "storage",
        &HashMap::new(),
        false,
        None,
    )?;
    let upstreams = entries(
        data.upstreams.as_ref(),
        Category::Upstream,
        "upstream",
        &storages,
        replace_include,
        collector.as_mut(),
    )?;
    let locations = entries(
        data.locations.as_ref(),
        Category::Location,
        "location",
        &storages,
        replace_include,
        collector.as_mut(),
    )?;
    let servers = entries(
        data.servers.as_ref(),
        Category::Server,
        "server",
        &storages,
        replace_include,
        collector.as_mut(),
    )?;
    let streams = entries(
        data.streams.as_ref(),
        Category::Stream,
        "stream",
        &storages,
        replace_include,
        collector.as_mut(),
    )?;
    let plugins = entries(
        data.plugins.as_ref(),
        Category::Plugin,
        "plugin",
        &storages,
        false,
        collector.as_mut(),
    )?;
    let certificates = entries(
        data.certificates.as_ref(),
        Category::Certificate,
        "certificate",
        &storages,
        false,
        collector.as_mut(),
    )?;
    Ok(PingapConfig {
        basic,
        upstreams,
        locations,
        servers,
        streams,
        plugins,
        certificates,
        storages,
        referenced,
        referenced_entries,
    })
}

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
struct Description {
    category: String,
    name: String,
    data: String,
}

impl PingapConfig {
    pub fn new(data: &[u8], replace_includes: bool) -> Result<Self> {
        convert_pingap_config(data, replace_includes)
    }
    /// Validate the options of pinggap config.
    pub fn validate(&self) -> Result<()> {
        // `basic` carries the restart hand-over timeout; a bad one used to
        // slip through because nothing ever called this.
        self.basic.validate()?;
        // An entry that still has a `$ENV:` or `$FILE:` reference in it
        // is one this machine could not look up: a control panel node, a
        // command that only prints or copies the configuration. What its
        // values are is known where it runs, and their form is not
        // judged here: the address of a server written as a reference is
        // no address, and refusing it would refuse every entry of that
        // kind on the node that stores them. The configuration a process
        // runs with has no such entry, a reference that names nothing is
        // an error there before this is reached.
        let mut upstream_names = vec![];
        for (name, upstream) in self.upstreams.iter() {
            // With the name of the upstream: `upstream addrs is empty`
            // does not say which of them.
            upstream.validate().map_err(|e| Error::Invalid {
                message: match e {
                    Error::Invalid { message } => {
                        format!("upstream({name}): {message}")
                    },
                    other => format!("upstream({name}): {other}"),
                },
            })?;
            upstream_names.push(name.to_string());
        }
        let mut location_names = vec![];
        for (name, location) in self.locations.iter() {
            location_names.push(name.to_string());
            location.validate_with_upstream(Some(&upstream_names))?;
        }
        let mut listen_addr_list: Vec<(&'static str, String)> = vec![];
        for (name, server) in self.servers.iter() {
            // Whoever may send the header says who the client is. With
            // nobody named, the choice was between everybody and nobody,
            // and either is a server that does not do what it was told.
            if server.proxy_protocol.unwrap_or_default()
                && self
                    .basic
                    .trusted_proxies
                    .as_ref()
                    .is_none_or(|proxies| proxies.is_empty())
            {
                return Err(Error::Invalid {
                    message: format!(
                        "server({name}): proxy_protocol needs basic.trusted_proxies, the addresses the header is taken from"
                    ),
                });
            }
            for addr in server.addr.split(',') {
                let trimmed = addr.trim();
                if trimmed.is_empty() || is_reference(trimmed) {
                    continue;
                }
                let key = ("tcp", addr.to_string());
                if listen_addr_list.contains(&key) {
                    return Err(Error::Invalid {
                        message: format!("{addr} is inused by other server"),
                    });
                }
                listen_addr_list.push(key);
            }
            server.validate_with_locations(&location_names)?;
        }
        self.validate_streams(&upstream_names, &mut listen_addr_list)?;
        // Plugin configs are validated by the binary (`src/main.rs`) through
        // the plugin factory: that factory lives in a higher layer than this
        // crate, so it cannot be reached from here without a dependency cycle.
        // What a plugin names of the other entries is checked here, with
        // the other references: a `traffic_splitting` plugin sending its
        // share of the requests to an upstream that does not exist used to
        // pass, and those requests then failed.
        for (name, upstream) in self.plugin_upstreams() {
            if !upstream_names.iter().any(|item| item == upstream) {
                return Err(Error::Invalid {
                    message: format!(
                        "plugin({name}): upstream({upstream}) is not found"
                    ),
                });
            }
        }
        for certificate in self.certificates.values() {
            certificate.validate()?;
        }
        for (field, target) in [
            ("docker_labels_server", &self.basic.docker_labels_server),
            (
                "docker_labels_tls_server",
                &self.basic.docker_labels_tls_server,
            ),
        ] {
            if let Some(server_name) = target
                .as_deref()
                .map(str::trim)
                .filter(|name| !name.is_empty() && !is_reference(name))
                && !self.servers.contains_key(server_name)
            {
                return Err(Error::Invalid {
                    message: format!(
                        "basic.{field}({server_name}) is not found in servers"
                    ),
                });
            }
        }
        // Round trip through the loose form with includes expanded: proves
        // the config serializes and that every include resolves.
        convert_toml_config(
            &PingapTomlConfig::from_pingap_config(self)?,
            true,
        )?;
        Ok(())
    }
    fn validate_streams(
        &self,
        upstream_names: &[String],
        listen_addr_list: &mut Vec<(&'static str, String)>,
    ) -> Result<()> {
        let mut udp_bound: Vec<UdpBoundAddr> = Vec::new();
        for (stream_idx, (name, stream)) in self.streams.iter().enumerate() {
            if stream.proxy_protocol.unwrap_or_default()
                && self
                    .basic
                    .trusted_proxies
                    .as_ref()
                    .is_none_or(|proxies| proxies.is_empty())
            {
                return Err(Error::Invalid {
                    message: format!(
                        "stream({name}): proxy_protocol needs basic.trusted_proxies, the addresses the header is taken from"
                    ),
                });
            }
            self.validate_stream_addrs(
                stream_idx,
                stream,
                listen_addr_list,
                &mut udp_bound,
            )?;
            self.validate_udp_upstream_proxy_protocol(name, stream)?;
            stream
                .validate_with_upstreams(Some(upstream_names))
                .map_err(|e| Error::Invalid {
                    message: match e {
                        Error::Invalid { message } => {
                            format!("stream({name}): {message}")
                        },
                        other => format!("stream({name}): {other}"),
                    },
                })?;
        }
        Ok(())
    }

    fn validate_stream_addrs(
        &self,
        stream_idx: usize,
        stream: &StreamConf,
        listen_addr_list: &mut Vec<(&'static str, String)>,
        udp_bound: &mut Vec<UdpBoundAddr>,
    ) -> Result<()> {
        let proto = if stream.is_udp() { "udp" } else { "tcp" };
        let raw_addrs: Vec<&str> = stream
            .addr
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty() && !is_reference(v))
            .collect();
        let parsed_udp: Vec<Option<(std::net::IpAddr, u16)>> =
            if stream.is_udp() {
                raw_addrs
                    .iter()
                    .map(|raw| parse_normalized_udp_addr(raw))
                    .collect()
            } else {
                Vec::new()
            };
        let has_paired_v4 =
            parsed_udp.iter().flatten().any(|(ip, _)| ip.is_ipv4());
        for (addr_idx, &addr) in raw_addrs.iter().enumerate() {
            let key = (proto, addr.to_string());
            if listen_addr_list.contains(&key) {
                return Err(Error::Invalid {
                    message: if stream.is_udp() {
                        format!("{addr} (udp) is inused by other stream")
                    } else {
                        format!("{addr} is inused by other server or stream")
                    },
                });
            }
            if let Some((ip, port)) =
                parsed_udp.get(addr_idx).copied().flatten()
            {
                let candidate = UdpBoundAddr {
                    stream_idx,
                    ip,
                    port,
                    has_paired_v4,
                    raw: addr.to_string(),
                };
                if let Some(conflict) = udp_bound
                    .iter()
                    .find(|existing| udp_addrs_overlap(existing, &candidate))
                {
                    return Err(Error::Invalid {
                        message: if conflict.stream_idx == stream_idx {
                            format!("{addr} (udp) is duplicated in stream")
                        } else {
                            format!(
                                "{addr} (udp) overlaps with other stream {}",
                                conflict.raw
                            )
                        },
                    });
                }
                udp_bound.push(candidate);
            }
            listen_addr_list.push(key);
        }
        Ok(())
    }

    fn validate_udp_upstream_proxy_protocol(
        &self,
        name: &str,
        stream: &StreamConf,
    ) -> Result<()> {
        if !stream.is_udp() {
            return Ok(());
        }
        let overridden = stream
            .send_proxy_protocol
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty());
        if overridden {
            return Ok(());
        }
        for up_name in [
            stream.upstream.as_deref(),
            stream.fallback_upstream.as_deref(),
        ]
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        {
            let Some(up_conf) = self.upstreams.get(up_name) else {
                continue;
            };
            let upstream_is_v1 =
                up_conf.send_proxy_protocol.as_deref().is_some_and(|v| {
                    !v.trim().is_empty()
                        && !is_reference(v)
                        && pingap_core::ProxyProtocolVersion::parse(v)
                            == Some(pingap_core::ProxyProtocolVersion::V1)
                });
            if upstream_is_v1 {
                return Err(Error::Invalid {
                    message: format!(
                        "stream({name}): UDP stream does not support upstream({up_name}) with send_proxy_protocol = \"v1\""
                    ),
                });
            }
        }
        Ok(())
    }

    /// The upstreams that plugins send requests to, with the name of the
    /// plugin: the `upstream` of each `traffic_splitting` plugin, the
    /// `default_upstream`, `rules`, and `fallback_models` targets of each
    /// `llm_router` plugin, and the `upstreams` scope of each
    /// `credential_pool` plugin.
    fn plugin_upstreams(&self) -> impl Iterator<Item = (&str, &str)> {
        fn parse_rule_upstream(rule: &str) -> Option<&str> {
            let (_, rhs) = rule.split_once("->")?;
            let upstream = rhs.split_once('=').map_or(rhs, |(u, _)| u).trim();
            (!upstream.is_empty() && !is_reference(upstream))
                .then_some(upstream)
        }

        fn parse_fallback_upstream(item: &str) -> Option<&str> {
            let (upstream, _) = item.split_once('=')?;
            let upstream = upstream.trim();
            (!upstream.is_empty() && !is_reference(upstream))
                .then_some(upstream)
        }

        fn str_or_array(value: Option<&toml::Value>) -> Vec<&str> {
            match value {
                Some(toml::Value::String(s)) => vec![s.as_str()],
                Some(toml::Value::Array(items)) => {
                    items.iter().filter_map(|v| v.as_str()).collect()
                },
                _ => Vec::new(),
            }
        }

        fn extract(plugin: &PluginConf) -> Vec<&str> {
            let text =
                |key: &str| plugin.get(key).and_then(|value| value.as_str());
            match text("category") {
                Some("traffic_splitting") => text("upstream")
                    .filter(|item| !item.is_empty() && !is_reference(item))
                    .into_iter()
                    .collect(),
                Some("llm_router") => {
                    let mut refs = Vec::new();
                    if let Some(upstream) = text("default_upstream")
                        .map(str::trim)
                        .filter(|item| !item.is_empty() && !is_reference(item))
                    {
                        refs.push(upstream);
                    }
                    refs.extend(
                        str_or_array(plugin.get("rules"))
                            .into_iter()
                            .filter_map(parse_rule_upstream),
                    );
                    refs.extend(
                        str_or_array(plugin.get("fallback_models"))
                            .into_iter()
                            .filter_map(parse_fallback_upstream),
                    );
                    refs
                },
                Some("credential_pool") => {
                    str_or_array(plugin.get("upstreams"))
                        .into_iter()
                        .map(str::trim)
                        .filter(|item| !item.is_empty() && !is_reference(item))
                        .collect()
                },
                _ => Vec::new(),
            }
        }

        self.plugins.iter().flat_map(|(name, plugin)| {
            extract(plugin)
                .into_iter()
                .map(move |upstream| (name.as_str(), upstream))
        })
    }
    /// Drops from [`PingapConfig::referenced`] what no entry holds any
    /// more.
    ///
    /// A reload puts the running configuration together from the entries
    /// of the new one and those of the old one it could not replace, and
    /// carries what the references of both stood for. Without this every
    /// secret that was ever rotated stayed in the set for as long as the
    /// process ran.
    pub fn prune_referenced(&mut self) {
        if self.referenced.is_empty() && self.referenced_entries.is_empty() {
            return;
        }
        fn collect<'a>(value: &'a Value, found: &mut HashSet<&'a str>) {
            match value {
                Value::String(text) => {
                    found.insert(text);
                },
                Value::Array(items) => {
                    for item in items {
                        collect(item, found);
                    }
                },
                Value::Table(table) => {
                    for item in table.values() {
                        collect(item, found);
                    }
                },
                _ => {},
            }
        }
        fn retain_in_entry<T: Serialize>(
            entry: Option<&T>,
            set: &mut HashSet<String>,
        ) {
            let Some(entry) = entry else {
                set.clear();
                return;
            };
            let Ok(value) = Value::try_from(entry) else {
                return;
            };
            let mut present = HashSet::new();
            collect(&value, &mut present);
            set.retain(|item| present.contains(item.as_str()));
        }

        let pre_scoped: HashSet<String> = self
            .referenced_entries
            .values()
            .flatten()
            .cloned()
            .collect();
        let mut unscoped: HashSet<String> =
            self.referenced.difference(&pre_scoped).cloned().collect();

        for ((cat, name), set) in &mut self.referenced_entries {
            match cat {
                Category::Basic => retain_in_entry(Some(&self.basic), set),
                Category::Server => {
                    retain_in_entry(self.servers.get(name), set);
                },
                Category::Stream => {
                    retain_in_entry(self.streams.get(name), set);
                },
                Category::Location => {
                    retain_in_entry(self.locations.get(name), set);
                },
                Category::Upstream => {
                    retain_in_entry(self.upstreams.get(name), set);
                },
                Category::Plugin => {
                    retain_in_entry(self.plugins.get(name), set);
                },
                Category::Certificate => {
                    retain_in_entry(self.certificates.get(name), set);
                },
                Category::Storage => {
                    retain_in_entry(self.storages.get(name), set);
                },
            }
        }
        self.referenced_entries.retain(|_, set| !set.is_empty());

        if !unscoped.is_empty()
            && let Ok(value) = Value::try_from(&*self)
        {
            let mut present = HashSet::new();
            collect(&value, &mut present);
            unscoped.retain(|item| present.contains(item.as_str()));
        }

        let mut rebuilt: HashSet<String> = self
            .referenced_entries
            .values()
            .flatten()
            .cloned()
            .collect();
        rebuilt.extend(unscoped);
        self.referenced = rebuilt;
    }
    /// Generate the content hash of config.
    pub fn hash(&self) -> Result<String> {
        let mut lines = vec![];
        for desc in self.descriptions() {
            lines.push(desc.category);
            lines.push(desc.name);
            lines.push(desc.data);
        }
        let hash = crc32fast::hash(lines.join("\n").as_bytes());
        Ok(format!("{hash:X}"))
    }
    /// Whether `name` in `category` can be removed: an upstream, location,
    /// plugin or storage still referenced by another entry cannot. The
    /// `includes` that refer to a storage are only there in a config
    /// loaded without replacing them.
    pub fn check_removable(&self, category: &str, name: &str) -> Result<()> {
        let in_use = |kind: &str, by: &str, by_name: &str| Error::Invalid {
            message: format!("{kind}({name}) is in used by {by}({by_name})"),
        };
        match category {
            CATEGORY_UPSTREAM => {
                if let Some((location_name, _)) =
                    self.locations.iter().find(|(_, location)| {
                        location.upstream.as_deref() == Some(name)
                            || location.fallback_upstream.as_deref()
                                == Some(name)
                    })
                {
                    return Err(in_use("upstream", "location", location_name));
                }
                if let Some((stream_name, _)) = self
                    .streams
                    .iter()
                    .find(|(_, stream)| stream.uses_upstream(name))
                {
                    return Err(in_use("upstream", "stream", stream_name));
                }
                if let Some((plugin_name, _)) = self
                    .plugin_upstreams()
                    .find(|(_, upstream)| *upstream == name)
                {
                    return Err(in_use("upstream", "plugin", plugin_name));
                }
            },
            CATEGORY_SERVER => {
                for (field, target) in [
                    ("docker_labels_server", &self.basic.docker_labels_server),
                    (
                        "docker_labels_tls_server",
                        &self.basic.docker_labels_tls_server,
                    ),
                ] {
                    if target.as_deref().map(str::trim) == Some(name) {
                        return Err(in_use("server", "basic", field));
                    }
                }
            },
            CATEGORY_LOCATION => {
                if let Some((server_name, _)) =
                    self.servers.iter().find(|(_, server)| {
                        server.locations.as_ref().is_some_and(|locations| {
                            locations.iter().any(|l| l == name)
                        })
                    })
                {
                    return Err(in_use("location", "server", server_name));
                }
            },
            CATEGORY_PLUGIN => {
                if let Some((location_name, _)) =
                    self.locations.iter().find(|(_, location)| {
                        location.plugins.as_ref().is_some_and(|plugins| {
                            plugins.iter().any(|p| p == name)
                        })
                    })
                {
                    return Err(in_use(
                        "proxy plugin",
                        "location",
                        location_name,
                    ));
                }
            },
            CATEGORY_STORAGE => {
                let includes = |list: &Option<Vec<String>>| {
                    list.iter().flatten().any(|item| item == name)
                };
                let upstreams = self
                    .upstreams
                    .iter()
                    .filter(|(_, conf)| includes(&conf.includes))
                    .map(|(by, _)| ("upstream", by));
                let locations = self
                    .locations
                    .iter()
                    .filter(|(_, conf)| includes(&conf.includes))
                    .map(|(by, _)| ("location", by));
                let servers = self
                    .servers
                    .iter()
                    .filter(|(_, conf)| includes(&conf.includes))
                    .map(|(by, _)| ("server", by));
                let streams = self
                    .streams
                    .iter()
                    .filter(|(_, conf)| includes(&conf.includes))
                    .map(|(by, _)| ("stream", by));
                if let Some((by, by_name)) = upstreams
                    .chain(locations)
                    .chain(servers)
                    .chain(streams)
                    .next()
                {
                    return Err(in_use("storage", by, by_name));
                }
            },
            _ => {},
        }
        Ok(())
    }
    /// Remove the config by name.
    pub fn remove(&mut self, category: &str, name: &str) -> Result<()> {
        self.check_removable(category, name)?;
        match category {
            CATEGORY_UPSTREAM => {
                self.upstreams.remove(name);
            },
            CATEGORY_LOCATION => {
                self.locations.remove(name);
            },
            CATEGORY_SERVER => {
                self.servers.remove(name);
            },
            CATEGORY_STREAM => {
                self.streams.remove(name);
            },
            CATEGORY_PLUGIN => {
                self.plugins.remove(name);
            },
            CATEGORY_CERTIFICATE => {
                self.certificates.remove(name);
            },
            CATEGORY_STORAGE => {
                self.storages.remove(name);
            },
            _ => {},
        };
        Ok(())
    }
    fn descriptions(&self) -> Vec<Description> {
        /// `[basic]` on its own, so the whole config need not be cloned and
        /// emptied to print that one table.
        #[derive(Serialize)]
        struct BasicOnly<'a> {
            basic: &'a BasicConf,
        }
        let value = self;
        let mut descriptions = vec![];
        // Every entry is printed with its credentials replaced by their
        // checksums (see `secrets`): what is made here ends up in the log
        // and in the webhook as the difference of a reload. A checksum
        // changes with the value, so a changed secret still shows as a
        // change, here and to whoever goes by `diff` to decide what to
        // reload.
        for (name, data) in value.servers.iter() {
            let entry_ref = self.referenced_for(&Category::Server, name);
            descriptions.push(Description {
                category: CATEGORY_SERVER.to_string(),
                name: format!("server:{name}"),
                data: masked_entry_for_category(
                    Some(&Category::Server),
                    data,
                    &entry_ref,
                ),
            });
        }
        for (name, data) in value.streams.iter() {
            let entry_ref = self.referenced_for(&Category::Stream, name);
            descriptions.push(Description {
                category: CATEGORY_STREAM.to_string(),
                name: format!("stream:{name}"),
                data: masked_entry_for_category(
                    Some(&Category::Stream),
                    data,
                    &entry_ref,
                ),
            });
        }
        for (name, data) in value.locations.iter() {
            let entry_ref = self.referenced_for(&Category::Location, name);
            descriptions.push(Description {
                category: CATEGORY_LOCATION.to_string(),
                name: format!("location:{name}"),
                data: masked_entry_for_category(
                    Some(&Category::Location),
                    data,
                    &entry_ref,
                ),
            });
        }
        for (name, data) in value.upstreams.iter() {
            let entry_ref = self.referenced_for(&Category::Upstream, name);
            descriptions.push(Description {
                category: CATEGORY_UPSTREAM.to_string(),
                name: format!("upstream:{name}"),
                data: masked_entry_for_category(
                    Some(&Category::Upstream),
                    data,
                    &entry_ref,
                ),
            });
        }
        for (name, data) in value.plugins.iter() {
            let entry_ref = self.referenced_for(&Category::Plugin, name);
            descriptions.push(Description {
                category: CATEGORY_PLUGIN.to_string(),
                name: format!("plugin:{name}"),
                data: masked_entry_for_category(
                    Some(&Category::Plugin),
                    data,
                    &entry_ref,
                ),
            });
        }
        for (name, data) in value.certificates.iter() {
            let entry_ref = self.referenced_for(&Category::Certificate, name);
            descriptions.push(Description {
                category: CATEGORY_CERTIFICATE.to_string(),
                name: format!("certificate:{name}"),
                data: masked_entry_for_category(
                    Some(&Category::Certificate),
                    data,
                    &entry_ref,
                ),
            });
        }
        for (name, data) in value.storages.iter() {
            let entry_ref = self.referenced_for(&Category::Storage, name);
            // What a storage holds is a fragment of configuration or a
            // secret, and either may carry credentials.
            let mut clone_data = data.clone();
            clone_data.value = masked_fragment(&clone_data.value);
            descriptions.push(Description {
                category: CATEGORY_STORAGE.to_string(),
                name: format!("storage:{name}"),
                data: masked_entry_for_category(
                    Some(&Category::Storage),
                    &clone_data,
                    &entry_ref,
                ),
            });
        }
        let basic_ref = self.referenced_for(&Category::Basic, "");
        descriptions.push(Description {
            category: CATEGORY_BASIC.to_string(),
            name: CATEGORY_BASIC.to_string(),
            data: masked_entry_for_category(
                Some(&Category::Basic),
                &BasicOnly {
                    basic: &value.basic,
                },
                &basic_ref,
            ),
        });
        descriptions.sort_by_key(|d| d.name.clone());
        descriptions
    }
    /// Get the different content of two config.
    pub fn diff(&self, other: &PingapConfig) -> (Vec<String>, Vec<String>) {
        // 1. 将描述列表转换为 HashMap，以便进行高效的键查找。
        let current_map: HashMap<_, _> = self
            .descriptions()
            .into_iter()
            .map(|d| (d.name.clone(), d))
            .collect();
        let new_map: HashMap<_, _> = other
            .descriptions()
            .into_iter()
            .map(|d| (d.name.clone(), d))
            .collect();

        // 使用 HashSet 存储受影响的类别，以自动处理重复。
        let mut affected_categories = HashSet::new();

        // 分别存储新增、删除和修改的项，以便最后格式化输出。
        let mut added_items = vec![];
        let mut removed_items = vec![];
        let mut modified_items = vec![];

        // 2. 遍历当前配置，查找被删除或被修改的项。
        for (name, current_item) in &current_map {
            match new_map.get(name) {
                Some(new_item) => {
                    // 键存在于两个配置中，检查内容是否发生变化。
                    if current_item.data != new_item.data {
                        affected_categories
                            .insert(current_item.category.clone());

                        // 使用 diff::lines 生成逐行差异
                        let mut item_diff_result = vec![];
                        for diff in
                            diff::lines(&current_item.data, &new_item.data)
                        {
                            match diff {
                                diff::Result::Left(l) => {
                                    item_diff_result.push(format!("- {l}"))
                                },
                                diff::Result::Right(r) => {
                                    item_diff_result.push(format!("+ {r}"))
                                },
                                _ => (),
                            }
                        }

                        if !item_diff_result.is_empty() {
                            modified_items.push(format!("[MODIFIED] {name}"));
                            modified_items.extend(item_diff_result);
                            modified_items.push("".to_string()); // 添加空行分隔
                        }
                    }
                },
                None => {
                    // 在新配置中不存在，说明该项已被删除。
                    removed_items.push(format!("-- [REMOVED] {name}"));
                    affected_categories.insert(current_item.category.clone());
                },
            }
        }

        // 3. 遍历新配置，查找新增的项。
        for (name, new_item) in &new_map {
            if !current_map.contains_key(name) {
                added_items.push(format!("++ [ADDED] {name}"));
                affected_categories.insert(new_item.category.clone());
            }
        }

        // 4. 组合所有差异，生成最终的可读输出。
        let mut final_diff = Vec::new();
        if !added_items.is_empty() {
            final_diff.extend(added_items);
            final_diff.push("".to_string()); // 添加空行分隔
        }
        if !removed_items.is_empty() {
            final_diff.extend(removed_items);
            final_diff.push("".to_string());
        }
        if !modified_items.is_empty() {
            final_diff.extend(modified_items);
        }

        // 将 HashSet 转换为 Vec 并返回结果
        (affected_categories.into_iter().collect(), final_diff)
    }
}

struct UdpBoundAddr {
    stream_idx: usize,
    ip: std::net::IpAddr,
    port: u16,
    has_paired_v4: bool,
    raw: String,
}

fn parse_normalized_udp_addr(raw: &str) -> Option<(std::net::IpAddr, u16)> {
    let trimmed = raw.trim();
    if let Ok(sa) = trimmed.parse::<std::net::SocketAddr>() {
        return Some((sa.ip(), sa.port()));
    }
    let (host, port_str) = trimmed.rsplit_once(':')?;
    if host.eq_ignore_ascii_case("localhost")
        && let Ok(port) = port_str.parse::<u16>()
    {
        return Some((
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            port,
        ));
    }
    None
}

fn udp_binder_covers(
    binder: &UdpBoundAddr,
    other_ip: std::net::IpAddr,
) -> bool {
    if binder.ip == other_ip {
        return true;
    }
    match binder.ip {
        std::net::IpAddr::V4(v4) if v4.is_unspecified() => other_ip.is_ipv4(),
        std::net::IpAddr::V6(v6) if v6.is_unspecified() => {
            other_ip.is_ipv6() || (!binder.has_paired_v4 && other_ip.is_ipv4())
        },
        _ => false,
    }
}

fn udp_addrs_overlap(a: &UdpBoundAddr, b: &UdpBoundAddr) -> bool {
    if a.port != b.port {
        return false;
    }
    if a.stream_idx == b.stream_idx {
        return a.ip == b.ip;
    }
    udp_binder_covers(a, b.ip) || udp_binder_covers(b, a.ip)
}

#[cfg(test)]
mod tests {
    use super::{
        BasicConf, LocationConf, PluginCategory, ServerConf, StreamConf,
        UpstreamConf,
    };
    use super::{
        CATEGORY_BASIC, CATEGORY_STORAGE, CATEGORY_UPSTREAM,
        convert_pingap_config,
    };
    use super::{
        CertificateConf, DnsProvider, Hashable, PingapConfig, Validate,
        normalize_dns_provider, validate_cert,
    };
    use bytesize::ByteSize;
    use pingap_core::PluginStep;
    use pingap_util::base64_encode;
    use pretty_assertions::assert_eq;
    use serde::{Deserialize, Serialize};
    use std::str::FromStr;
    use std::time::Duration;

    #[test]
    fn test_plugin_step() {
        let step = PluginStep::from_str("early_request").unwrap();
        assert_eq!(step, PluginStep::EarlyRequest);

        assert_eq!("early_request", step.to_string());
    }

    #[test]
    fn test_config_diff() {
        let base = convert_pingap_config(
            br#"
[upstreams.charts]
addrs = ["127.0.0.1:5000"]

[upstreams.api]
addrs = ["127.0.0.1:6000"]
"#,
            false,
        )
        .unwrap();

        // No change: identical config -> nothing affected, empty diff.
        let (categories, detail) = base.diff(&base.clone());
        assert_eq!(true, categories.is_empty());
        assert_eq!(true, detail.is_empty());

        // Modify one upstream -> only the upstream category is affected.
        let mut modified = base.clone();
        modified.upstreams.get_mut("charts").unwrap().addrs =
            vec!["127.0.0.1:5001".to_string()];
        let (categories, detail) = base.diff(&modified);
        assert_eq!(vec![CATEGORY_UPSTREAM.to_string()], categories);
        assert_eq!(
            true,
            detail
                .iter()
                .any(|l| l.contains("[MODIFIED]") && l.contains("charts"))
        );

        // Add an upstream -> upstream category affected, ADDED marker.
        let mut added = base.clone();
        added
            .upstreams
            .insert("new".to_string(), base.upstreams["api"].clone());
        let (categories, detail) = base.diff(&added);
        assert_eq!(vec![CATEGORY_UPSTREAM.to_string()], categories);
        assert_eq!(true, detail.iter().any(|l| l.contains("[ADDED]")));

        // Remove an upstream -> upstream category affected, REMOVED marker.
        let mut removed = base.clone();
        removed.upstreams.remove("api");
        let (categories, detail) = base.diff(&removed);
        assert_eq!(vec![CATEGORY_UPSTREAM.to_string()], categories);
        assert_eq!(true, detail.iter().any(|l| l.contains("[REMOVED]")));

        // Change basic -> only the basic category is affected.
        let mut basic_changed = base.clone();
        basic_changed.basic.name = Some("renamed".to_string());
        let (categories, _) = base.diff(&basic_changed);
        assert_eq!(vec![CATEGORY_BASIC.to_string()], categories);
    }

    /// Regression: the difference of a reload goes to the log and to the
    /// webhook, and carried the credentials of whatever had changed - the
    /// old value and the new - as they are written in the config.
    #[test]
    fn test_config_diff_has_no_credentials() {
        let config = |secret: &str| {
            convert_pingap_config(
                format!(
                    r#"
[basic]
webhook = "https://hook.test/send?key={secret}"

[plugins.auth]
category = "basic_auth"
authorizations = ["{secret}"]

[plugins.token]
category = "jwt"
secret = "{secret}"
header = "Authorization"

[plugins.api]
category = "key_auth"
query = "apikey"
keys = ["{secret}", "other"]

[plugins.limiter]
category = "limit"
tag = "header"
key = "X-Client"
max = 10

[plugins.console]
category = "admin"
authorizations = ["{secret}"]
readonly_authorizations = ["{secret}"]
tokens = ["deploy:{secret}"]
readonly_tokens = ["monitor:{secret}"]

[certificates.site]
domains = "example.com"
acme = "lets_encrypt"
acme_eab_kid = "kid"
acme_eab_hmac = "{secret}"

[locations.app]
proxy_set_headers = ["Authorization: Bearer {secret}", "X-Mode: {secret}"]

[servers.web]
addr = "127.0.0.1:80"
prometheus_metrics = "http://user:{secret}@push.test/metrics"

[storages.shared]
category = "config"
value = 'proxy_add_headers = ["X-Api-Key: {secret}"]'
"#
                )
                .as_bytes(),
                false,
            )
            .unwrap()
        };
        let old = config("0ld-s3cret");
        let new = config("n3w-s3cret");

        let (mut categories, detail) = old.diff(&new);
        categories.sort();
        // Every one of them is still seen to have changed.
        assert_eq!(
            vec![
                "basic",
                "certificate",
                "location",
                "plugin",
                "server",
                "storage"
            ],
            categories
        );
        let text = detail.join("\n");
        // `plugin:console`: regression, the accounts that may only look
        // were written out where the others were masked.
        for name in [
            "plugin:auth",
            "plugin:token",
            "plugin:api",
            "plugin:console",
            "certificate:site",
            "basic",
        ] {
            assert_eq!(
                true,
                text.contains(&format!("[MODIFIED] {name}")),
                "{name}: {text}"
            );
        }
        // The one header that is no credential is the only place either
        // value may show.
        let leaked: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("s3cret"))
            .collect();
        assert_eq!(2, leaked.len(), "{leaked:?}");
        assert_eq!(
            true,
            leaked.iter().all(|line| line.contains("X-Mode")),
            "{leaked:?}"
        );
        // What is not a credential reads as before.
        let (_, detail) = old.diff(&{
            let mut renamed = old.clone();
            renamed
                .plugins
                .get_mut("limiter")
                .unwrap()
                .insert("key".to_string(), "X-User".into());
            renamed
        });
        let text = detail.join("\n");
        assert_eq!(true, text.contains(r#"- key = "X-Client""#), "{text}");
        assert_eq!(true, text.contains(r#"+ key = "X-User""#), "{text}");

        // The hash goes by the same text and still tells the two apart.
        assert_ne!(old.hash().unwrap(), new.hash().unwrap());
    }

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

    #[test]
    fn test_plugin_category_serde() {
        #[derive(Deserialize, Serialize)]
        struct TmpPluginCategory {
            category: PluginCategory,
        }
        for (category, expected) in [
            (PluginCategory::RequestId, "request_id"),
            (PluginCategory::TokenQuota, "token_quota"),
            (PluginCategory::CredentialPool, "credential_pool"),
            (PluginCategory::LlmRouter, "llm_router"),
            (PluginCategory::AutoBan, "auto_ban"),
            (PluginCategory::StatusPage, "status_page"),
        ] {
            let tmp = TmpPluginCategory {
                category: category.clone(),
            };
            let data = serde_json::to_string(&tmp).unwrap();
            assert_eq!(format!(r#"{{"category":"{expected}"}}"#), data);

            let parsed: TmpPluginCategory =
                serde_json::from_str(&data).unwrap();
            assert_eq!(category, parsed.category);
            assert_eq!(expected, category.to_string());
            assert_eq!(category, PluginCategory::from_str(expected).unwrap());
        }
    }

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

    /// The upstream an error is about is named.
    #[test]
    fn test_validate_names_the_upstream() {
        let config = PingapConfig::new(
            b"[upstreams.api]\naddrs = []\n\n[upstreams.web]\naddrs = [\"127.0.0.1:80\"]\n",
            false,
        )
        .unwrap();
        assert_eq!(
            "Invalid error upstream(api): upstream addrs is empty",
            config.validate().unwrap_err().to_string()
        );
    }

    /// A storage that an entry includes cannot be removed. The includes
    /// are there in a config loaded as it is written.
    #[test]
    fn test_storage_in_use_is_not_removable() {
        let config = PingapConfig::new(
            br#"
[servers.web]
addr = "127.0.0.1:80"
includes = ["tls"]

[upstreams.api]
addrs = ["127.0.0.1:9001"]
includes = ["timeouts"]

[storages.timeouts]
category = "config"
value = 'read_timeout = "7s"'

[storages.tls]
category = "config"
value = 'tls_min_version = "tlsv1.2"'

[storages.unused]
category = "config"
value = ''
"#,
            false,
        )
        .unwrap();
        assert_eq!(
            "Invalid error storage(timeouts) is in used by upstream(api)",
            config
                .check_removable(CATEGORY_STORAGE, "timeouts")
                .unwrap_err()
                .to_string()
        );
        assert_eq!(
            "Invalid error storage(tls) is in used by server(web)",
            config
                .check_removable(CATEGORY_STORAGE, "tls")
                .unwrap_err()
                .to_string()
        );
        assert_eq!(
            true,
            config.check_removable(CATEGORY_STORAGE, "unused").is_ok()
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
    fn test_location_conf() {
        let mut conf = LocationConf::default();
        let upstream_names = vec!["upstream1".to_string()];

        conf.upstream = Some("upstream2".to_string());
        let result = conf.validate_with_upstream(Some(&upstream_names));
        assert_eq!(true, result.is_err());
        assert_eq!(
            "Invalid error upstream(upstream2) is not found",
            result.expect_err("").to_string()
        );

        // The fallback is an upstream there is, and another one.
        let upstream_names = vec!["upstream1".to_string(), "spare".to_string()];
        conf.upstream = Some("upstream1".to_string());
        conf.fallback_upstream = Some("missing".to_string());
        assert_eq!(
            "Invalid error upstream(missing) is not found",
            conf.validate_with_upstream(Some(&upstream_names))
                .expect_err("")
                .to_string()
        );
        conf.fallback_upstream = Some("upstream1".to_string());
        assert_eq!(
            "Invalid error fallback_upstream(upstream1) is the upstream itself",
            conf.validate_with_upstream(Some(&upstream_names))
                .expect_err("")
                .to_string()
        );
        conf.fallback_upstream = Some("spare".to_string());
        assert_eq!(
            true,
            conf.validate_with_upstream(Some(&upstream_names)).is_ok()
        );
        conf.upstream = None;
        assert_eq!(
            "Invalid error fallback_upstream(spare) needs an upstream",
            conf.validate_with_upstream(Some(&upstream_names))
                .expect_err("")
                .to_string()
        );
        // An entry saved on its own, whose upstream may come with what it
        // includes, is not refused for it.
        assert_eq!(true, conf.validate_with_upstream(None).is_ok());
        conf.fallback_upstream = None;

        conf.upstream = Some("upstream1".to_string());
        conf.proxy_set_headers = Some(vec!["X-Request-Id".to_string()]);
        let result = conf.validate_with_upstream(Some(&upstream_names));
        assert_eq!(true, result.is_err());
        assert_eq!(
            "Invalid error header X-Request-Id is invalid",
            result.expect_err("").to_string()
        );

        conf.proxy_set_headers = Some(vec!["请求:响应".to_string()]);
        let result = conf.validate_with_upstream(Some(&upstream_names));
        assert_eq!(true, result.is_err());
        assert_eq!(
            "Invalid error header 请求:响应 is invalid: invalid header name: 请求 - invalid HTTP header name",
            result.expect_err("").to_string()
        );

        conf.proxy_set_headers = Some(vec!["X-Request-Id: abcd".to_string()]);
        let result = conf.validate_with_upstream(Some(&upstream_names));
        assert_eq!(true, result.is_ok());

        conf.rewrite = Some(r"foo(bar".to_string());
        let result = conf.validate_with_upstream(Some(&upstream_names));
        assert_eq!(true, result.is_err());
        assert_eq!(
            true,
            result
                .expect_err("")
                .to_string()
                .starts_with("Regex error regex parse error")
        );

        conf.rewrite = Some(r"^/api /".to_string());
        let result = conf.validate_with_upstream(Some(&upstream_names));
        assert_eq!(true, result.is_ok());

        for valid_rewrite in [
            "/t/${subd}",
            "/(v1$1",
            "/$$literal(1",
            "/$_var",
            "/+$",
            r"\.html$",
            "^/old$",
            r"\$1",
            "^/api/(.*)\t/v2/${subd}/$1",
            "^/a   /b",
            "  $ENV:PINGAP_REWRITE  ",
        ] {
            conf.rewrite = Some(valid_rewrite.to_string());
            assert_eq!(
                true,
                conf.validate_with_upstream(Some(&upstream_names)).is_ok(),
                "expected valid rewrite {valid_rewrite:?}"
            );
        }

        for invalid_regex_rewrite in ["foo(bar", "/t/{subd}", "^/api/( /v2/$1"]
        {
            conf.rewrite = Some(invalid_regex_rewrite.to_string());
            let err = conf
                .validate_with_upstream(Some(&upstream_names))
                .expect_err(invalid_regex_rewrite)
                .to_string();
            assert_eq!(
                true,
                err.starts_with("Regex error regex parse error"),
                "{invalid_regex_rewrite:?}: {err}"
            );
        }

        conf.rewrite = Some("^/a /b /c".to_string());
        assert_eq!(
            "Invalid error rewrite \"^/a /b /c\" is invalid, expected \"<regex> <replacement>\"",
            conf.validate_with_upstream(Some(&upstream_names))
                .expect_err("three-token rewrite")
                .to_string()
        );

        // The timeouts of a location, as they are written.
        let conf: LocationConf = toml::from_str(
            r#"
upstream = "upstream1"
connection_timeout = "2s"
read_timeout = "5m"
write_timeout = "1m"
"#,
        )
        .unwrap();
        assert_eq!(Some(Duration::from_secs(2)), conf.connection_timeout);
        assert_eq!(Some(Duration::from_secs(300)), conf.read_timeout);
        assert_eq!(Some(Duration::from_secs(60)), conf.write_timeout);
        assert_eq!(None, LocationConf::default().read_timeout);
        assert_eq!(
            true,
            conf.validate_with_upstream(Some(&upstream_names)).is_ok()
        );
        // Zero is not a timeout.
        for name in ["connection_timeout", "read_timeout", "write_timeout"] {
            let conf: LocationConf = toml::from_str(&format!(
                "upstream = \"upstream1\"\n{name} = \"0s\"\n"
            ))
            .unwrap();
            assert_eq!(
                format!("Invalid error {name} must be greater than zero"),
                conf.validate_with_upstream(Some(&upstream_names))
                    .expect_err("")
                    .to_string()
            );
        }

        // retry_status_codes: defaults to None, accepts 400..=599, rejects invalid/empty.
        assert_eq!(None, LocationConf::default().retry_status_codes);
        for ok_codes in ["502,503,504,429", " 400 , 599 ", "502, , 503"] {
            let loc: LocationConf = toml::from_str(&format!(
                "upstream = \"upstream1\"\nretry_status_codes = \"{ok_codes}\"\n"
            ))
            .unwrap();
            assert_eq!(
                true,
                loc.validate_with_upstream(Some(&upstream_names)).is_ok(),
                "{ok_codes}"
            );
        }
        for bad_codes in ["", "   ", ",,,", "200", "399", "600", "502,abc"] {
            let loc: LocationConf = toml::from_str(&format!(
                "upstream = \"upstream1\"\nretry_status_codes = \"{bad_codes}\"\n"
            ))
            .unwrap();
            let err = loc
                .validate_with_upstream(Some(&upstream_names))
                .expect_err(bad_codes)
                .to_string();
            assert!(err.contains("retry_status_codes"), "{bad_codes}: {err}");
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
    fn test_location_get_wegiht() {
        let mut conf = LocationConf {
            weight: Some(2048),
            ..Default::default()
        };

        assert_eq!(2048, conf.get_weight());

        conf.weight = None;
        conf.path = Some("=/api".to_string());
        assert_eq!(1029, conf.get_weight());

        conf.path = Some("~/api".to_string());
        assert_eq!(261, conf.get_weight());

        conf.path = Some("/api".to_string());
        assert_eq!(516, conf.get_weight());

        conf.path = None;
        conf.host = Some("github.com".to_string());
        assert_eq!(128, conf.get_weight());

        conf.host = Some("~github.com".to_string());
        assert_eq!(11, conf.get_weight());

        conf.host = Some("".to_string());
        assert_eq!(0, conf.get_weight());
    }

    #[test]
    fn test_location_match_methods_validation_and_priority_key() {
        let upstream_names = vec!["upstream1".to_string()];
        for ok in [
            vec![],
            vec!["GET".to_string(), "head".to_string(), "PURGE".to_string()],
        ] {
            let conf = LocationConf {
                upstream: Some("upstream1".to_string()),
                match_methods: Some(ok.clone()),
                ..Default::default()
            };
            assert!(
                conf.validate_with_upstream(Some(&upstream_names)).is_ok(),
                "{ok:?}"
            );
        }

        for bad in ["", "   ", "GET,POST", "GET POST", "G:T"] {
            let conf = LocationConf {
                upstream: Some("upstream1".to_string()),
                match_methods: Some(vec![bad.to_string()]),
                ..Default::default()
            };
            let err = conf
                .validate_with_upstream(Some(&upstream_names))
                .expect_err(bad)
                .to_string();
            assert!(err.contains("match_methods"), "{bad}: {err}");
        }

        let base = LocationConf {
            path: Some("/v1/items".to_string()),
            ..Default::default()
        };
        assert_eq!(0, base.predicate_count());
        assert_eq!((521, 0), base.priority_key());

        let with_methods = LocationConf {
            match_methods: Some(vec!["GET".to_string(), "HEAD".to_string()]),
            ..base.clone()
        };
        assert_eq!(1, with_methods.predicate_count());
        assert_eq!((521, 1), with_methods.priority_key());

        let with_all = LocationConf {
            match_headers: Some(vec!["x-canary:1".to_string()]),
            match_query: Some(vec!["v:2".to_string()]),
            match_cookies: Some(vec!["beta".to_string()]),
            ..with_methods
        };
        assert_eq!(4, with_all.predicate_count());
        assert_eq!((521, 4), with_all.priority_key());
    }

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

    /// Regression: the upstream a `traffic_splitting` plugin names was not
    /// checked, and could be removed while the plugin still used it.
    /// `tls_client_ca` and `tls_client_auth` of a server.
    /// A PROXY protocol header says who the client is: it is read from
    /// the proxies that are trusted, and there have to be some.
    #[test]
    fn test_proxy_protocol_needs_trusted_proxies() {
        let config = |basic: &str, server: &str| {
            let mut conf = PingapConfig {
                basic: toml::from_str(basic).unwrap(),
                ..Default::default()
            };
            conf.servers.insert(
                "web".to_string(),
                toml::from_str(&format!("addr = \"127.0.0.1:80\"\n{server}"))
                    .unwrap(),
            );
            conf.validate().err().map(|e| e.to_string())
        };
        let trusted = "trusted_proxies = [\"10.0.0.0/8\"]";
        assert_eq!(None, config("", ""));
        assert_eq!(None, config("", "proxy_protocol = false"));
        assert_eq!(None, config(trusted, "proxy_protocol = true"));
        for basic in ["", "trusted_proxies = []"] {
            assert_eq!(
                Some(
                    "Invalid error server(web): proxy_protocol needs basic.trusted_proxies, the addresses the header is taken from"
                        .to_string()
                ),
                config(basic, "proxy_protocol = true"),
                "{basic}"
            );
        }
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

    #[test]
    fn test_plugin_upstream_reference() {
        let new_config = |upstream: &str| {
            PingapConfig::new(
                format!(
                    r#"
[upstreams.main]
addrs = ["127.0.0.1:5000"]

[upstreams.canary]
addrs = ["127.0.0.1:5001"]

[plugins.split]
category = "traffic_splitting"
upstream = "{upstream}"
weight = 10

[plugins.other]
category = "mock"
upstream = "not-a-reference"
"#
                )
                .as_bytes(),
                false,
            )
            .unwrap()
        };
        assert_eq!(
            "Invalid error plugin(split): upstream(canery) is not found",
            new_config("canery").validate().unwrap_err().to_string()
        );
        let config = new_config("canary");
        config.validate().unwrap();
        assert_eq!(
            "Invalid error upstream(canary) is in used by plugin(split)",
            config
                .check_removable(CATEGORY_UPSTREAM, "canary")
                .unwrap_err()
                .to_string()
        );
        config.check_removable(CATEGORY_UPSTREAM, "main").unwrap();
    }

    #[test]
    fn test_llm_router_upstream_references_validated_and_blocked() {
        let build = |extra: &str| {
            PingapConfig::new(
                format!(
                    r#"
[upstreams.openai]
addrs = ["127.0.0.1:5000"]

[upstreams.anthropic]
addrs = ["127.0.0.1:5001"]

[upstreams.fallback]
addrs = ["127.0.0.1:5002"]

[plugins.router]
category = "llm_router"
{extra}
"#
                )
                .as_bytes(),
                false,
            )
            .unwrap()
        };

        assert_eq!(
            "Invalid error plugin(router): upstream(missing_up) is not found",
            build("rules = [\"gpt-* -> missing_up\"]")
                .validate()
                .unwrap_err()
                .to_string()
        );
        assert_eq!(
            "Invalid error plugin(router): upstream(missing_def) is not found",
            build("default_upstream = \"missing_def\"")
                .validate()
                .unwrap_err()
                .to_string()
        );
        assert_eq!(
            "Invalid error plugin(router): upstream(missing_fb) is not found",
            build("fallback_models = [\"missing_fb = gpt-4o-mini\"]")
                .validate()
                .unwrap_err()
                .to_string()
        );

        let valid = build(
            r#"
rules = ["claude-* -> anthropic = claude-3-5-sonnet", "gpt-* -> openai"]
default_upstream = "fallback"
fallback_models = ["fallback = gpt-4o-mini"]
"#,
        );
        valid.validate().unwrap();
        for used in ["openai", "anthropic", "fallback"] {
            assert_eq!(
                format!(
                    "Invalid error upstream({used}) is in used by plugin(router)"
                ),
                valid
                    .check_removable(CATEGORY_UPSTREAM, used)
                    .unwrap_err()
                    .to_string()
            );
        }

        // Single-string rules / fallback_models and $ENV: references.
        assert_eq!(
            "Invalid error plugin(router): upstream(missing_str) is not found",
            build("rules = \"gpt-* -> missing_str\"")
                .validate()
                .unwrap_err()
                .to_string()
        );
        assert_eq!(
            "Invalid error plugin(router): upstream(missing_fb_str) is not found",
            build("fallback_models = \"missing_fb_str = gpt-4o\"")
                .validate()
                .unwrap_err()
                .to_string()
        );
        build(
            r#"
rules = "gpt-* -> $ENV:LLM_UP"
default_upstream = "$ENV:DEF_UP"
fallback_models = "$ENV:FB_UP = gpt-4o"
"#,
        )
        .validate()
        .unwrap();

        // credential_pool.upstreams validation and delete-blocking.
        let bad_pool = PingapConfig::new(
            br#"
[upstreams.openai]
addrs = ["127.0.0.1:5000"]

[plugins.pool]
category = "credential_pool"
credentials = ["sk-1"]
upstreams = ["missing_pool_up"]
"#,
            false,
        )
        .unwrap();
        assert_eq!(
            "Invalid error plugin(pool): upstream(missing_pool_up) is not found",
            bad_pool.validate().unwrap_err().to_string()
        );

        let good_pool = PingapConfig::new(
            br#"
[upstreams.openai]
addrs = ["127.0.0.1:5000"]

[plugins.pool]
category = "credential_pool"
credentials = ["sk-1"]
upstreams = ["openai", "$ENV:OPTIONAL_POOL_UP"]
"#,
            false,
        )
        .unwrap();
        good_pool.validate().unwrap();
        assert_eq!(
            "Invalid error upstream(openai) is in used by plugin(pool)",
            good_pool
                .check_removable(CATEGORY_UPSTREAM, "openai")
                .unwrap_err()
                .to_string()
        );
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

    #[test]
    fn test_basic_daemon_conf() {
        let conf: BasicConf = toml::from_str(
            r#"
working_directory = "/var/lib/pingap"
restart_ready_timeout = "2m"
"#,
        )
        .unwrap();
        assert_eq!(Some("/var/lib/pingap".to_string()), conf.working_directory);
        assert_eq!(Some(Duration::from_secs(120)), conf.restart_ready_timeout);
        assert_eq!(true, conf.validate().is_ok());

        // Unset everywhere is the default and validates.
        assert_eq!(true, BasicConf::default().validate().is_ok());

        // A sub-second wait is refused up front.
        let conf = BasicConf {
            restart_ready_timeout: Some(Duration::from_millis(500)),
            ..Default::default()
        };
        let result = conf.validate();
        assert_eq!(true, result.is_err());
        assert_eq!(
            "Invalid error restart ready timeout should be at least 1s",
            result.expect_err("").to_string()
        );
    }

    /// Regression: a size was written rounded to one decimal of a binary
    /// unit, so the first save of an entry changed it.
    #[test]
    fn test_byte_size_is_saved_exactly() {
        for (text, bytes) in [
            ("10 MB", 10_000_000),
            ("1 MB", 1_000_000),
            ("100 KB", 100_000),
            ("1 MiB", 1 << 20),
            ("64 KiB", 64 << 10),
            ("2 GiB", 2 << 30),
            ("3 GB", 3_000_000_000),
            ("1000 KiB", 1_024_000),
            ("1.5 KB", 1_500),
            ("1.234 KB", 1_234),
            ("0.001 KB", 1),
            ("12345.678 KB", 12_345_678),
            ("0 KB", 0),
        ] {
            let size = ByteSize(bytes);
            assert_eq!(text, super::format_byte_size(size), "{bytes}");
            assert_eq!(size, text.parse::<ByteSize>().unwrap(), "{text}");
        }

        // Through a config entry and back, as the admin saves one.
        let conf: LocationConf =
            toml::from_str("client_max_body_size = \"10MB\"").unwrap();
        let saved = toml::to_string(&conf).unwrap();
        assert_eq!(
            true,
            saved.contains("client_max_body_size = \"10 MB\""),
            "{saved}"
        );
        let restored: LocationConf = toml::from_str(&saved).unwrap();
        assert_eq!(Some(ByteSize(10_000_000)), restored.client_max_body_size);
        // What an earlier version wrote still loads.
        let conf: LocationConf =
            toml::from_str("client_max_body_size = \"9.5 MiB\"").unwrap();
        assert_eq!(Some(ByteSize(9_961_472)), conf.client_max_body_size);
        // Unset stays unset.
        assert_eq!(
            false,
            toml::to_string(&LocationConf::default())
                .unwrap()
                .contains("client_max_body_size")
        );
    }

    /// Values that used to pass the check and only fail, or silently do
    /// nothing, in the running process.
    #[test]
    fn test_basic_values_that_fail_at_runtime() {
        let invalid = |conf: &str| {
            toml::from_str::<BasicConf>(conf)
                .unwrap()
                .validate()
                .unwrap_err()
                .to_string()
        };
        // A timer with a period of zero panics when it is created.
        for value in ["0s", "500ms"] {
            assert_eq!(
                "Invalid error auto restart check interval should be at least 1s",
                invalid(&format!("auto_restart_check_interval = \"{value}\""))
            );
        }
        // No accept loop: the listener is bound and never answers.
        assert_eq!(
            "Invalid error listener tasks per fd should be greater than 0",
            invalid("listener_tasks_per_fd = 0")
        );
        assert_eq!(
            "Invalid error log compress algorithm brotli is invalid, expected gzip or zstd",
            invalid("log_compress_algorithm = \"brotli\"")
        );
        assert_eq!(
            "Invalid error log compress time point hour should be 0 to 23",
            invalid("log_compress_time_point_hour = 24")
        );
        assert_eq!(
            "Invalid error traffic_file contains null byte",
            invalid("traffic_file = \"bad\\u0000path\"")
        );
        assert_eq!(
            "Invalid error auto_backup_interval should be at least 1m",
            invalid("auto_backup_interval = \"30s\"")
        );
        assert_eq!(
            "Invalid error auto_backup_max_count should be at least 1",
            invalid("auto_backup_max_count = 0")
        );
        assert_eq!(
            "Invalid error auto_backup_dir contains null byte",
            invalid("auto_backup_dir = \"bad\\u0000dir\"")
        );

        for conf in [
            "auto_restart_check_interval = \"1s\"",
            "listener_tasks_per_fd = 1",
            "log_compress_algorithm = \"gzip\"",
            "log_compress_algorithm = \"zstd\"",
            "log_compress_time_point_hour = 23",
            "log_compress_time_point_hour = 0",
            "traffic_enabled = true\ntraffic_file = \"off\"",
            "traffic_enabled = false\ntraffic_file = \"/var/lib/pingap/traffic.json\"",
            "auto_backup_interval = \"0s\"",
            "auto_backup_interval = \"1m\"\nauto_backup_max_count = 1\nauto_backup_dir = \"/tmp/backups\"",
        ] {
            let result = toml::from_str::<BasicConf>(conf).unwrap().validate();
            assert_eq!(true, result.is_ok(), "{conf}: {result:?}");
        }
    }

    /// The kernel takes the keepalive timings in whole seconds and refuses
    /// a zero, so a value under one second failed every connection.
    #[test]
    fn test_tcp_keepalive_values() {
        let upstream = |conf: &str| {
            toml::from_str::<UpstreamConf>(&format!(
                "addrs = [\"127.0.0.1:8080\"]\n{conf}"
            ))
            .unwrap()
            .validate()
            .map_err(|e| e.to_string())
        };
        let server = |conf: &str| {
            toml::from_str::<ServerConf>(&format!(
                "addr = \"127.0.0.1:8080\"\n{conf}"
            ))
            .unwrap()
            .validate()
            .map_err(|e| e.to_string())
        };
        for (conf, expected) in [
            ("tcp_idle = \"500ms\"", "tcp idle should be at least 1s"),
            ("tcp_idle = \"0s\"", "tcp idle should be at least 1s"),
            (
                "tcp_interval = \"999ms\"",
                "tcp interval should be at least 1s",
            ),
            (
                "tcp_probe_count = 0",
                "tcp probe count should be greater than 0",
            ),
        ] {
            let expected = Err(format!("Invalid error {expected}"));
            assert_eq!(expected, upstream(conf), "upstream: {conf}");
            assert_eq!(expected, server(conf), "server: {conf}");
        }
        for conf in [
            "tcp_idle = \"1s\"\ntcp_interval = \"1s\"\ntcp_probe_count = 1",
            // on its own: the other three take the kernel's defaults
            "tcp_user_timeout = \"30s\"",
            "tcp_idle = \"2m\"",
        ] {
            assert_eq!(Ok(()), upstream(conf), "upstream: {conf}");
            assert_eq!(Ok(()), server(conf), "server: {conf}");
        }
    }

    /// What the webhook would not take when it is built is refused with
    /// the rest of the configuration.
    #[test]
    fn test_basic_webhook_options() {
        let basic = |conf: &str| {
            toml::from_str::<BasicConf>(conf)
                .unwrap()
                .validate()
                .map_err(|e| e.to_string())
        };
        assert_eq!(
            Ok(()),
            basic(
                "webhook_min_level = \"warn\"\nwebhook_headers = [\"Authorization: Bearer t0ken\"]\nwebhook_secret = \"SECabc\"\nwebhook_template = \"{{message}}\"\nwebhook_retries = 3"
            )
        );
        for (conf, message) in [
            (
                "webhook_min_level = \"fatal\"",
                "webhook_min_level(fatal) should be info, warn or error",
            ),
            (
                "webhook_headers = [\"Authorization Bearer t0ken\"]",
                "should be `Name: value`",
            ),
            (
                "webhook_headers = [\"X Y: t0ken\"]",
                "webhook_headers: \"X\" should be `Name: value`",
            ),
            (
                "webhook_retries = 11",
                "webhook_retries(11) should be at most 10",
            ),
            (
                "webhook_type = \"ntfy\"\nwebhook = \"https://ntfy.sh\"",
                "the url of ntfy names no topic",
            ),
        ] {
            let error = basic(conf).unwrap_err();
            assert_eq!(true, error.contains(message), "{conf}: {error}");
            // the token of a header is not in what is reported
            assert_eq!(false, error.contains("t0ken"), "{conf}: {error}");
        }
        // The labels of a deployment.
        for conf in [
            "labels = [\"cluster:sh-prod\", \"env:prod\"]",
            // read by another machine, or not read yet
            "labels = [\"cluster:$ENV:CLUSTER\", \"$ENV:PINGAP_LABEL\"]",
            "labels = []",
        ] {
            assert_eq!(Ok(()), basic(conf), "{conf}");
        }
        for (conf, message) in [
            (
                "labels = [\"cluster\"]",
                "labels: \"cluster\" should be `key:value`",
            ),
            ("labels = [\"a.b:c\"]", "labels: \"a.b\" should be a key of"),
            // Also where the value is for another machine to read.
            (
                "labels = [\"my cluster:$ENV:C\"]",
                "labels: \"my cluster\" should be a key of",
            ),
            (
                "labels = [\"a:$ENV:C\", \"a:b\"]",
                "labels: \"a\" is there twice",
            ),
            ("labels = [\"a:$FILE:/etc/a\"]", "starts with $"),
            ("name = \"a\\nb\"", "name should be one line"),
            (
                "labels = [\"a:b\", \"a:c\"]",
                "labels: \"a\" is there twice",
            ),
        ] {
            let error = basic(conf).unwrap_err();
            assert_eq!(true, error.contains(message), "{conf}: {error}");
        }
        // ntfy: the url of a topic, a reference that another machine
        // reads, or no webhook at all. Any other type takes any url.
        for conf in [
            "webhook_type = \"ntfy\"\nwebhook = \"https://ntfy.sh/alerts\"",
            "webhook_type = \"ntfy\"\nwebhook = \"$ENV:NTFY_URL\"",
            "webhook_type = \"ntfy\"",
            "webhook_type = \"telegram\"\nwebhook = \"https://api.telegram.org/botTOKEN/sendMessage?chat_id=-100123456\"",
            "webhook_type = \"telegram\"\nwebhook = \"https://api.telegram.org/botTOKEN/sendMessage?chat_id=@ops&message_thread_id=42\"",
            "webhook_type = \"telegram\"\nwebhook = \"$ENV:TELEGRAM_WEBHOOK\"",
            "webhook_type = \"telegram\"",
            "webhook_type = \"normal\"\nwebhook = \"https://example.com\"",
        ] {
            assert_eq!(Ok(()), basic(conf), "{conf}");
        }
        for (conf, message) in [
            (
                "webhook_type = \"telegram\"\nwebhook = \"not-a-url\"",
                "telegram webhook url is invalid",
            ),
            (
                "webhook_type = \"telegram\"\nwebhook = \"ftp://api.telegram.org/bot/sendMessage?chat_id=1\"",
                "telegram webhook url must be http or https",
            ),
            (
                "webhook_type = \"telegram\"\nwebhook = \"https://api.telegram.org/botTOKEN/sendMessage\"",
                "missing chat_id query parameter",
            ),
            (
                "webhook_type = \"telegram\"\nwebhook = \"https://api.telegram.org/botTOKEN/sendMessage?chat_id=  \"",
                "missing chat_id query parameter",
            ),
            (
                "webhook_type = \"telegram\"\nwebhook = \"https://api.telegram.org/botTOKEN/sendMessage?chat_id=1&message_thread_id=abc\"",
                "message_thread_id must be an integer",
            ),
        ] {
            let error = basic(conf).unwrap_err();
            assert_eq!(true, error.contains(message), "{conf}: {error}");
            assert_eq!(false, error.contains("TOKEN"), "{conf}: {error}");
        }
    }

    #[test]
    fn test_basic_max_blocking_threads() {
        let conf: BasicConf =
            toml::from_str("max_blocking_threads = 64").unwrap();
        assert_eq!(Some(64), conf.max_blocking_threads);
        assert_eq!(true, conf.validate().is_ok());

        // Unset keeps tokio's default; zero is refused up front.
        let conf = BasicConf::default();
        assert_eq!(None, conf.max_blocking_threads);
        assert_eq!(true, conf.validate().is_ok());
        let conf = BasicConf {
            max_blocking_threads: Some(0),
            ..Default::default()
        };
        let err = conf.validate().unwrap_err().to_string();
        assert_eq!(true, err.contains("max blocking threads"), "{err}");
    }

    #[test]
    fn test_basic_tls_offload_conf() {
        let conf: BasicConf = toml::from_str(
            r#"
downstream_tls_offload_threadpools = 2
downstream_tls_offload_thread_per_pool = 4
"#,
        )
        .unwrap();
        assert_eq!(Some(2), conf.downstream_tls_offload_threadpools);
        assert_eq!(Some(4), conf.downstream_tls_offload_thread_per_pool);
        assert_eq!(true, conf.validate().is_ok());

        // Half a configuration would be a silent no-op in pingora.
        let conf = BasicConf {
            downstream_tls_offload_threadpools: Some(2),
            ..Default::default()
        };
        assert_eq!(
            "Invalid error downstream tls offload threadpools and thread per pool should be set together",
            conf.validate().expect_err("").to_string()
        );
        // So would a zero.
        let conf = BasicConf {
            downstream_tls_offload_threadpools: Some(2),
            downstream_tls_offload_thread_per_pool: Some(0),
            ..Default::default()
        };
        assert_eq!(
            "Invalid error downstream tls offload threadpools and thread per pool should be greater than 0",
            conf.validate().expect_err("").to_string()
        );

        // The upstream pair follows the same rule.
        let conf: BasicConf = toml::from_str(
            r#"
upstream_connect_offload_threadpools = 1
upstream_connect_offload_thread_per_pool = 8
"#,
        )
        .unwrap();
        assert_eq!(Some(1), conf.upstream_connect_offload_threadpools);
        assert_eq!(Some(8), conf.upstream_connect_offload_thread_per_pool);
        assert_eq!(true, conf.validate().is_ok());
        let conf = BasicConf {
            upstream_connect_offload_thread_per_pool: Some(8),
            ..Default::default()
        };
        assert_eq!(
            "Invalid error upstream connect offload threadpools and thread per pool should be set together",
            conf.validate().expect_err("").to_string()
        );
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
    fn test_location_portal_validation() {
        for url in [
            "http://127.0.0.1:8080/ui",
            "https://grafana.home.arpa/dashboards",
            "/",
            "/grafana?orgId=1",
            "$ENV:PORTAL_URL",
            "$FILE:/run/secrets/portal_url",
            "   ",
        ] {
            let conf = LocationConf {
                upstream: Some("u1".to_string()),
                portal_show: Some(true),
                portal_name: Some("Grafana".to_string()),
                portal_description: Some("Metrics dashboard".to_string()),
                portal_icon: Some("activity".to_string()),
                portal_url: Some(url.to_string()),
                ..Default::default()
            };
            assert_eq!(
                Ok(()),
                conf.validate().map_err(|e| e.to_string()),
                "{url}"
            );
        }

        for bad_url in [
            "javascript:alert(1)",
            "ftp://files.local/share",
            "//evil.example.com/phish",
            "http://",
            "https://",
            "app.local/ui",
            "/has space",
        ] {
            let conf = LocationConf {
                upstream: Some("u1".to_string()),
                portal_url: Some(bad_url.to_string()),
                ..Default::default()
            };
            let err = conf.validate().unwrap_err().to_string();
            assert!(err.contains("portal_url"), "{bad_url}: {err}");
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
    fn test_includes() {
        let base = r#"
[storages.timeouts]
category = "config"
value = """
connection_timeout = "5s"
read_timeout = "30s"
"""

[storages.longer]
category = "config"
value = """
read_timeout = "60s"
"""

[storages.broken]
category = "config"
value = "read_timeout = "

[upstreams.api]
addrs = ["127.0.0.1:8080"]
read_timeout = "1s"
"#;
        let load = |includes: &str, replace: bool| {
            PingapConfig::new(
                format!("{base}includes = {includes}").as_bytes(),
                replace,
            )
        };

        // A fragment overrides the entry, a later fragment an earlier one.
        let config = load(r#"["timeouts", "longer"]"#, true).unwrap();
        let api = &config.upstreams["api"];
        assert_eq!(Some(Duration::from_secs(5)), api.connection_timeout);
        assert_eq!(Some(Duration::from_secs(60)), api.read_timeout);
        assert_eq!(None, api.includes);

        // Left as written when includes are not expanded.
        let config = load(r#"["timeouts", "longer"]"#, false).unwrap();
        let api = &config.upstreams["api"];
        assert_eq!(None, api.connection_timeout);
        assert_eq!(Some(Duration::from_secs(1)), api.read_timeout);
        assert_eq!(
            Some(vec!["timeouts".to_string(), "longer".to_string()]),
            api.includes
        );

        // A broken include is an error, not a silently missing setting.
        let err =
            |includes: &str| load(includes, true).unwrap_err().to_string();
        assert_eq!(
            "Invalid error upstream(api): include(missing) is not found",
            err(r#"["missing"]"#)
        );
        assert!(err(r#"["broken"]"#).starts_with(
            "Invalid error upstream(api): include(broken) is not valid toml: "
        ));
        assert_eq!(
            "Invalid error upstream(api): includes must be an array",
            err(r#""timeouts""#)
        );
        assert_eq!(
            "Invalid error upstream(api): includes must be storage names",
            err("[1]")
        );
    }

    #[test]
    fn test_stream_config_validation_and_conflicts() {
        // Valid plain TCP + TLS SNI stream coexisting with HTTP server on different ports.
        let ok_cfg = convert_pingap_config(
            br#"
[basic]
trusted_proxies = ["127.0.0.1"]

[upstreams.pg]
addrs = ["127.0.0.1:5432"]

[upstreams.tls_a]
addrs = ["127.0.0.1:9443"]

[servers.web]
addr = "0.0.0.0:8080"

[streams.tls_gw]
addr = "0.0.0.0:8443"
upstream = "pg"
proxy_protocol = true
connect_timeout = "3s"
sni_read_timeout = "5s"
idle_timeout = "5m"
max_connections = 500
allow_ips = ["127.0.0.1", "10.0.0.0/8"]
deny_ips = ["10.0.0.5"]
[streams.tls_gw.sni_routes]
"api.example.com" = "tls_a"
"*.app.example.com" = "tls_a"
"#,
            false,
        )
        .unwrap();
        ok_cfg.validate().unwrap();

        // Removing referenced upstream is blocked.
        let remove_err = ok_cfg
            .clone()
            .remove(super::CATEGORY_UPSTREAM, "tls_a")
            .unwrap_err()
            .to_string();
        assert_eq!(
            "Invalid error upstream(tls_a) is in used by stream(tls_gw)",
            remove_err
        );

        // Removing stream works.
        let mut after_remove = ok_cfg.clone();
        after_remove
            .remove(super::CATEGORY_STREAM, "tls_gw")
            .unwrap();
        assert_eq!(true, after_remove.streams.is_empty());

        // Validation error cases.
        for (toml_str, expected_substr) in [
            (
                "[streams.s]\naddr = \"127.0.0.1:7000\"",
                "one of upstream or sni_routes is required",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nupstream = \"missing\"",
                "upstream(missing) is not found",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\n[streams.s.sni_routes]\n\"*.*.bad.com\" = \"u\"",
                "invalid wildcard",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nupstream = \"u\"\nallow_ips = [\"not-an-ip\"]",
                "allow_ips invalid",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nupstream = \"u\"\nproxy_protocol = true",
                "proxy_protocol needs basic.trusted_proxies",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[servers.web]\naddr = \"0.0.0.0:8080\"\n[streams.s]\naddr = \"0.0.0.0:8080\"\nupstream = \"u\"",
                "is inused by other server or stream",
            ),
        ] {
            let err = convert_pingap_config(toml_str.as_bytes(), false)
                .unwrap()
                .validate()
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(expected_substr),
                "expected {expected_substr:?} in {err:?}"
            );
        }
    }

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

    #[test]
    fn test_udp_stream_config_validation_and_port_sharing() {
        let ok_cfg = convert_pingap_config(
            br#"
[upstreams.dns]
addrs = ["127.0.0.1:5353"]

[streams.dns_tcp]
addr = "127.0.0.1:5353"
protocol = "tcp"
upstream = "dns"

[streams.dns_udp]
addr = "127.0.0.1:5353"
protocol = "udp"
upstream = "dns"
udp_responses = 1
send_proxy_protocol = "v2"
idle_timeout = "5s"
max_connections = 100
allow_ips = ["127.0.0.1"]
deny_ips = ["10.0.0.5"]
access_log = "tiny"
"#,
            false,
        )
        .unwrap();
        ok_cfg.validate().unwrap();
        let udp_stream = &ok_cfg.streams["dns_udp"];
        assert_eq!(true, udp_stream.is_udp());
        assert_eq!(Some(true), udp_stream.effective_reuse_port());
        let tcp_stream = &ok_cfg.streams["dns_tcp"];
        assert_eq!(false, tcp_stream.is_udp());
        assert_eq!(None, tcp_stream.effective_reuse_port());

        // HTTP server and UDP stream can also share the same host:port.
        let shared_http_udp = convert_pingap_config(
            br#"
[upstreams.u]
addrs = ["127.0.0.1:1"]
[servers.web]
addr = "127.0.0.1:8053"
[streams.udp]
addr = "127.0.0.1:8053"
protocol = "udp"
upstream = "u"
"#,
            false,
        )
        .unwrap();
        shared_http_udp.validate().unwrap();

        for (toml_str, expected_substr) in [
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nprotocol = \"sctp\"\nupstream = \"u\"",
                "should be one of tcp, udp",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nupstream = \"u\"\nudp_responses = 1",
                "udp_responses is only supported when protocol = \"udp\"",
            ),
            (
                "[streams.s]\naddr = \"127.0.0.1:7000\"\nprotocol = \"udp\"",
                "UDP stream requires upstream",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"unix:/tmp/udp.sock\"\nprotocol = \"udp\"\nupstream = \"u\"",
                "UDP stream does not support unix socket addresses",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nprotocol = \"udp\"\nupstream = \"u\"\n[streams.s.sni_routes]\n\"a.test\" = \"u\"",
                "UDP stream does not support sni_routes",
            ),
            (
                "[basic]\ntrusted_proxies = [\"127.0.0.1\"]\n[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nprotocol = \"udp\"\nupstream = \"u\"\nproxy_protocol = true",
                "UDP stream does not support inbound proxy_protocol",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nprotocol = \"udp\"\nupstream = \"u\"\nsend_proxy_protocol = \"v1\"",
                "UDP stream only supports send_proxy_protocol = \"v2\"",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nprotocol = \"udp\"\nupstream = \"u\"\nglobal_certificates = true",
                "UDP stream does not support TLS options",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nprotocol = \"udp\"\nupstream = \"u\"\nconnect_timeout = \"1s\"",
                "UDP stream does not support TCP-only option connect_timeout",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s1]\naddr = \"127.0.0.1:5353\"\nprotocol = \"udp\"\nupstream = \"u\"\n[streams.s2]\naddr = \"127.0.0.1:5353\"\nprotocol = \"udp\"\nupstream = \"u\"",
                "127.0.0.1:5353 (udp) is inused by other stream",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nupstream = \"u\"\nfallback_upstream = \"missing\"",
                "upstream(missing) is not found",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nupstream = \"u\"\nfallback_upstream = \"u\"",
                "fallback_upstream(u) is the upstream itself",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[upstreams.fb]\naddrs = [\"127.0.0.1:2\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nfallback_upstream = \"fb\"\n[streams.s.sni_routes]\n\"a.test\" = \"u\"",
                "fallback_upstream(fb) needs an upstream",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[upstreams.fb]\naddrs = [\"127.0.0.1:2\"]\nsend_proxy_protocol = \"v1\"\n[streams.s]\naddr = \"127.0.0.1:7000\"\nprotocol = \"udp\"\nupstream = \"u\"\nfallback_upstream = \"fb\"",
                "UDP stream does not support upstream(fb) with send_proxy_protocol = \"v1\"",
            ),
        ] {
            let err = convert_pingap_config(toml_str.as_bytes(), false)
                .unwrap()
                .validate()
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(expected_substr),
                "expected {expected_substr:?} in {err:?}"
            );
        }

        // Valid TCP and UDP streams with fallback_upstream (including overriding
        // v1 on UDP fallback upstream and guarding upstream removal).
        let fb_cfg = convert_pingap_config(
            br#"
[upstreams.u1]
addrs = ["127.0.0.1:1"]

[upstreams.fb]
addrs = ["127.0.0.1:2"]
send_proxy_protocol = "v1"

[streams.tcp_fb]
addr = "127.0.0.1:7001"
upstream = "u1"
fallback_upstream = "fb"

[streams.udp_fb]
addr = "127.0.0.1:7002"
protocol = "udp"
upstream = "u1"
fallback_upstream = "fb"
send_proxy_protocol = "v2"
"#,
            false,
        )
        .unwrap();
        fb_cfg.validate().unwrap();
        let remove_fb_err = fb_cfg
            .clone()
            .remove(super::CATEGORY_UPSTREAM, "fb")
            .unwrap_err()
            .to_string();
        assert!(remove_fb_err.contains("is in used by stream("));
    }

    #[test]
    fn test_udp_stream_rejects_v1_upstream() {
        let cfg = convert_pingap_config(
            br#"
[upstreams.u]
addrs = ["127.0.0.1:1"]
send_proxy_protocol = "v1"

[streams.s]
addr = "127.0.0.1:7000"
protocol = "udp"
upstream = "u"
"#,
            false,
        )
        .unwrap();
        assert_eq!(
            true,
            cfg.validate().is_err(),
            "UDP stream must reject upstream with send_proxy_protocol = \"v1\""
        );

        // Overriding send_proxy_protocol = "v2" on the UDP stream itself is valid.
        let cfg_v2 = convert_pingap_config(
            br#"
[upstreams.u]
addrs = ["127.0.0.1:1"]
send_proxy_protocol = "v1"

[streams.s]
addr = "127.0.0.1:7000"
protocol = "udp"
upstream = "u"
send_proxy_protocol = "v2"
"#,
            false,
        )
        .unwrap();
        assert_eq!(true, cfg_v2.validate().is_ok());
    }

    #[test]
    fn test_udp_stream_rejects_normalized_and_wildcard_overlaps() {
        for toml_str in [
            "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s1]\naddr = \"localhost:5353\"\nprotocol = \"udp\"\nupstream = \"u\"\n[streams.s2]\naddr = \"127.0.0.1:5353\"\nprotocol = \"udp\"\nupstream = \"u\"",
            "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s1]\naddr = \"[::]:5353\"\nprotocol = \"udp\"\nupstream = \"u\"\n[streams.s2]\naddr = \"0.0.0.0:5353\"\nprotocol = \"udp\"\nupstream = \"u\"",
            "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s1]\naddr = \"0.0.0.0:5353,[::]:5353\"\nprotocol = \"udp\"\nupstream = \"u\"\n[streams.s2]\naddr = \"127.0.0.1:5353\"\nprotocol = \"udp\"\nupstream = \"u\"",
        ] {
            let err = convert_pingap_config(toml_str.as_bytes(), false)
                .unwrap()
                .validate()
                .unwrap_err()
                .to_string();
            assert_eq!(true, err.contains("overlaps with"), "{err}");
        }

        // Single dual-stack stream pairing 0.0.0.0 and [::] on one port is valid.
        let paired = convert_pingap_config(
            br#"
[upstreams.u]
addrs = ["127.0.0.1:1"]

[streams.dns]
addr = "0.0.0.0:5353,[::]:5353"
protocol = "udp"
upstream = "u"
"#,
            false,
        )
        .unwrap();
        assert_eq!(true, paired.validate().is_ok());
    }

    #[test]
    fn test_upstream_host_and_location_retry_fallback_opts() {
        assert_eq!(None, UpstreamConf::default().host);
        assert_eq!(None, LocationConf::default().retry_non_idempotent);
        assert_eq!(None, LocationConf::default().fallback_on_status);

        for ok_host in [
            "backend.internal",
            "backend.internal:8443",
            "[::1]:8443",
            "127.0.0.1:8080",
            "$ENV:UPSTREAM_HOST",
        ] {
            let cfg = UpstreamConf {
                addrs: vec!["127.0.0.1:8080".to_string()],
                host: Some(ok_host.to_string()),
                ..Default::default()
            };
            assert_eq!(true, cfg.validate().is_ok(), "{ok_host:?}");
        }

        for bad_host in [
            "",
            "   ",
            "bad host",
            " a.com ",
            "a.com\r\nb",
            "a.com\n",
            "user@a.com",
            "http://a.com",
            "a.com/path",
            "$host",
        ] {
            let cfg = UpstreamConf {
                addrs: vec!["127.0.0.1:8080".to_string()],
                host: Some(bad_host.to_string()),
                ..Default::default()
            };
            let err = cfg.validate().expect_err(bad_host).to_string();
            assert_eq!(
                true,
                err.contains("upstream host"),
                "{bad_host:?}: {err}"
            );
        }

        let loc_cfg = convert_pingap_config(
            br#"
[upstreams.primary]
addrs = ["127.0.0.1:8080"]
host = "primary.internal"

[upstreams.backup]
addrs = ["127.0.0.1:8081"]
host = "backup.internal:8443"

[locations.api]
upstream = "primary"
fallback_upstream = "backup"
retry_status_codes = "429,503"
retry_non_idempotent = true
fallback_on_status = true
"#,
            false,
        )
        .unwrap();
        loc_cfg.validate().unwrap();
        assert_eq!(
            Some("primary.internal".to_string()),
            loc_cfg.upstreams["primary"].host
        );
        assert_eq!(Some(true), loc_cfg.locations["api"].retry_non_idempotent);
        assert_eq!(Some(true), loc_cfg.locations["api"].fallback_on_status);

        // Standalone StreamConf::validate() rejects fallback_upstream without upstream,
        // and uses_upstream() trims whitespace.
        let orphan_fb = StreamConf {
            addr: "127.0.0.1:9000".to_string(),
            fallback_upstream: Some("backup".to_string()),
            sni_routes: Some(std::collections::BTreeMap::from([(
                "a.example.com".to_string(),
                "primary".to_string(),
            )])),
            ..Default::default()
        };
        assert_eq!(
            true,
            orphan_fb
                .validate()
                .unwrap_err()
                .to_string()
                .contains("needs an upstream")
        );

        let padded_stream = StreamConf {
            addr: "127.0.0.1:9001".to_string(),
            upstream: Some(" primary ".to_string()),
            fallback_upstream: Some(" backup ".to_string()),
            sni_routes: Some(std::collections::BTreeMap::from([(
                "b.example.com".to_string(),
                " sni_up ".to_string(),
            )])),
            ..Default::default()
        };
        assert_eq!(true, padded_stream.uses_upstream("primary"));
        assert_eq!(true, padded_stream.uses_upstream("backup"));
        assert_eq!(true, padded_stream.uses_upstream("sni_up"));

        // $FILE: host reference passes raw validation, resolves in to_running_config,
        // and rejects invalid authority after resolution.
        let dir = tempfile::tempdir().unwrap();
        let host_file = dir.path().join("up-host.txt");
        std::fs::write(&host_file, "resolved.internal:8443\n").unwrap();
        let toml_host = format!(
            "[upstreams.u]\naddrs = [\"127.0.0.1:8080\"]\nhost = \"$FILE:{}\"\n",
            host_file.display()
        );
        let raw_host = crate::PingapTomlConfig::from_toml(&toml_host).unwrap();
        let resolved = raw_host
            .to_running_config(crate::MissingReference::Refuse)
            .unwrap();
        assert_eq!(
            Some("resolved.internal:8443".to_string()),
            resolved.upstreams["u"].host
        );
        resolved.validate().unwrap();

        std::fs::write(&host_file, "bad host\n").unwrap();
        let bad_resolved = raw_host
            .to_running_config(crate::MissingReference::Refuse)
            .unwrap();
        assert_eq!(true, bad_resolved.validate().is_err());
    }

    #[test]
    fn test_check_removable_and_remove_location_fallback_docker_servers_and_storage()
     {
        let mut config = PingapConfig::new(
            br#"
[basic]
docker_labels_server = "docker_http"
docker_labels_tls_server = "docker_https"

[upstreams.primary]
addrs = ["127.0.0.1:8080"]

[upstreams.backup]
addrs = ["127.0.0.1:8081"]

[locations.api]
upstream = "primary"
fallback_upstream = "backup"
path = "/api"

[servers.docker_http]
addr = "0.0.0.0:80"
locations = ["api"]

[servers.docker_https]
addr = "0.0.0.0:443"
locations = ["api"]

[servers.extra]
addr = "0.0.0.0:8088"

[storages.used_frag]
category = "config"
value = 'remark = "in-use"'

[storages.unused_sec]
category = "secret"
value = "top-secret"

[plugins.with_inc]
category = "mock"
includes = ["used_frag"]
"#,
            false,
        )
        .unwrap();

        let err_fb = config
            .check_removable(CATEGORY_UPSTREAM, "backup")
            .unwrap_err()
            .to_string();
        assert_eq!(
            "Invalid error upstream(backup) is in used by location(api)",
            err_fb
        );
        assert_eq!(true, config.remove(CATEGORY_UPSTREAM, "backup").is_err());

        let err_http = config
            .check_removable(crate::CATEGORY_SERVER, "docker_http")
            .unwrap_err()
            .to_string();
        assert_eq!(
            "Invalid error server(docker_http) is in used by basic(docker_labels_server)",
            err_http
        );
        assert_eq!(
            true,
            config
                .remove(crate::CATEGORY_SERVER, "docker_http")
                .is_err()
        );

        let err_tls = config
            .check_removable(crate::CATEGORY_SERVER, "docker_https")
            .unwrap_err()
            .to_string();
        assert_eq!(
            "Invalid error server(docker_https) is in used by basic(docker_labels_tls_server)",
            err_tls
        );
        assert_eq!(
            true,
            config
                .remove(crate::CATEGORY_SERVER, "docker_https")
                .is_err()
        );

        config.remove(crate::CATEGORY_SERVER, "extra").unwrap();
        assert_eq!(false, config.servers.contains_key("extra"));

        config.remove(CATEGORY_STORAGE, "unused_sec").unwrap();
        assert_eq!(false, config.storages.contains_key("unused_sec"));
        assert_eq!(true, config.storages.contains_key("used_frag"));
    }

    #[test]
    fn test_includes_backed_addresses_default_and_validate() {
        let raw = br#"
[storages.up_pool]
category = "config"
value = 'addrs = ["127.0.0.1:9001"]'

[storages.srv_addr]
category = "config"
value = 'addr = "127.0.0.1:18080"'

[storages.st_addr]
category = "config"
value = 'addr = "127.0.0.1:19090"'

[upstreams.u_inc]
includes = ["up_pool"]

[locations.l_inc]
upstream = "u_inc"
path = "/api"

[servers.s_inc]
includes = ["srv_addr"]
locations = ["l_inc"]

[streams.st_inc]
includes = ["st_addr"]
upstream = "u_inc"
"#;
        // Unexpanded form deserializes cleanly with default empty addresses.
        let unexpanded = convert_pingap_config(raw, false).unwrap();
        assert_eq!(true, unexpanded.upstreams["u_inc"].addrs.is_empty());
        assert_eq!("", unexpanded.servers["s_inc"].addr);
        assert_eq!("", unexpanded.streams["st_inc"].addr);
        assert_eq!(true, unexpanded.validate().is_err());

        // Expanded form populates addr/addrs and passes PingapConfig::validate.
        let expanded = convert_pingap_config(raw, true).unwrap();
        assert_eq!(
            vec!["127.0.0.1:9001".to_string()],
            expanded.upstreams["u_inc"].addrs
        );
        assert_eq!("127.0.0.1:18080", expanded.servers["s_inc"].addr);
        assert_eq!("127.0.0.1:19090", expanded.streams["st_inc"].addr);
        expanded.validate().unwrap();
    }

    #[test]
    fn test_basic_and_sibling_references_validate_when_kept() {
        let raw = r#"
[basic]
log_compress_algorithm = "$ENV:PINGAP_TEST_MISSING_ALG"
webhook_min_level = "$ENV:PINGAP_TEST_MISSING_LVL"
webhook_headers = ["$ENV:PINGAP_TEST_MISSING_HDR"]

[upstreams.u]
addrs = ["127.0.0.1:9001"]
send_proxy_protocol = "$ENV:PINGAP_TEST_MISSING_PP"
h1_upgrade = "$ENV:PINGAP_TEST_MISSING_H1"
discovery = "$ENV:PINGAP_TEST_MISSING_DISC"

[certificates.c]
domains = "example.com"
dns_provider = "$ENV:PINGAP_TEST_MISSING_DNS"
tls_client_auth = "$ENV:PINGAP_TEST_MISSING_CAUTH"
acme_key_type = "$ENV:PINGAP_TEST_MISSING_KTYPE"
acme_directory = "$ENV:PINGAP_TEST_MISSING_DIR"
"#;
        let toml_cfg = crate::PingapTomlConfig::from_toml(raw).unwrap();
        let kept = toml_cfg
            .to_running_config(crate::MissingReference::Keep)
            .unwrap();
        kept.validate().unwrap();
        kept.basic.validate().unwrap();
        kept.upstreams["u"].validate().unwrap();
        kept.certificates["c"].validate().unwrap();

        // Non-reference invalid values still fail BasicConf::validate.
        let bad_alg = BasicConf {
            log_compress_algorithm: Some("lz4".to_string()),
            ..Default::default()
        };
        assert_eq!(true, bad_alg.validate().is_err());

        let bad_lvl = BasicConf {
            webhook_min_level: Some("debug".to_string()),
            ..Default::default()
        };
        assert_eq!(true, bad_lvl.validate().is_err());
    }

    #[test]
    fn test_empty_addr_serialization_omitted_and_sibling_ref_still_requires_addr()
     {
        let up = UpstreamConf {
            includes: Some(vec!["pool".to_string()]),
            ..Default::default()
        };
        let srv = ServerConf {
            includes: Some(vec!["srv".to_string()]),
            ..Default::default()
        };
        let st = StreamConf {
            includes: Some(vec!["st".to_string()]),
            ..Default::default()
        };
        let up_toml = toml::to_string(&up).unwrap();
        let srv_toml = toml::to_string(&srv).unwrap();
        let st_toml = toml::to_string(&st).unwrap();
        assert_eq!(false, up_toml.contains("addrs"), "{up_toml}");
        assert_eq!(false, srv_toml.contains("addr"), "{srv_toml}");
        assert_eq!(false, st_toml.contains("addr"), "{st_toml}");
        assert_eq!(None, serde_json::to_value(&up).unwrap().get("addrs"));
        assert_eq!(None, serde_json::to_value(&srv).unwrap().get("addr"));
        assert_eq!(None, serde_json::to_value(&st).unwrap().get("addr"));

        // Sibling `$ENV:` reference must NOT waive non-empty `addrs`/`addr` validation.
        for bad_toml in [
            "[upstreams.u]\naddrs = []\nhost = \"$ENV:PINGAP_MISSING_HOST\"\n",
            "[upstreams.u]\nsni = \"$ENV:PINGAP_MISSING_SNI\"\n",
            "[upstreams.u]\naddrs = [\"127.0.0.1:80\"]\n[servers.s]\naddr = \"\"\naccess_log = \"$ENV:PINGAP_MISSING_LOG\"\n",
            "[upstreams.u]\naddrs = [\"127.0.0.1:80\"]\n[streams.st]\naddr = \"\"\nprotocol = \"$ENV:PINGAP_MISSING_PROTO\"\nupstream = \"u\"\n",
        ] {
            let cfg = crate::PingapTomlConfig::from_toml(bad_toml)
                .unwrap()
                .to_running_config(crate::MissingReference::Keep)
                .unwrap();
            assert_eq!(true, cfg.validate().is_err(), "{bad_toml}");
        }
    }
}
