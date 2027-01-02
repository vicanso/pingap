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

use super::LoadedCertificate;
use super::chain::get_lets_encrypt_chain_certificate;
use super::client_auth::ClientAuthPolicy;
use super::local_ca::{
    default_local_ca_dir, ensure_local_ca, is_local_dev_host, parse_ip_literal,
    validate_local_dev_domains,
};
use super::ocsp::Stapling;
use super::self_signed::{
    SelfSignedCertificate, add_self_signed_certificate,
    get_self_signed_certificate,
};
use super::{
    Certificate, Error, LOG_TARGET, Result, parse_leaf_chain_certificates,
};
use pingap_config::CertificateConf;
use pingap_config::Hashable;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use tracing::{info, warn};

// Constants for categorizing different types of certificates and errors
const LETS_ENCRYPT: &str = "lets_encrypt";
const ERROR_CERTIFICATE: &str = "certificate";
const ERROR_CA: &str = "ca";

/// Represents a TLS certificate with its associated data
#[derive(Debug, Clone, Default)]
pub struct TlsCertificate {
    // Optional name identifier for the certificate
    pub name: Option<String>,
    // Intermediate certificates as PEM blocks: sent after the leaf and
    // attached to every certificate a CA entry issues
    pub chain_certificates: Vec<Vec<u8>>,
    // Leaf, key and chain in the TLS backend's own form
    pub certificate: Option<Arc<LoadedCertificate>>,
    // List of domain names this certificate is valid for
    pub domains: Vec<String>,
    // Additional certificate information
    pub info: Option<Certificate>,
    // Unique hash key for identifying the certificate
    pub hash_key: String,
    // Indicates if this certificate is a Certificate Authority
    pub is_ca: bool,
    /// Restricts on-the-fly CA issuance to local development hosts and
    /// private/loopback IPs (`is_local_dev_host`).
    pub local_only: bool,
    // Buffer days for certificate renewal
    pub buffer_days: u16,
    // What to ask the OCSP responder of the certificate, where its
    // handshakes are to carry the answer (`ocsp_stapling`)
    pub ocsp: Option<Arc<Stapling>>,
    /// Per-certificate client TLS authentication override, if configured.
    /// `None` inherits the listener's client auth policy.
    pub client_auth: Option<ClientAuthPolicy>,
}

impl TryFrom<&CertificateConf> for TlsCertificate {
    type Error = Error;
    fn try_from(value: &CertificateConf) -> Result<Self, Self::Error> {
        // parse certificate
        let (mut info, x509_certificates) = parse_leaf_chain_certificates(
            value.tls_cert.as_deref().unwrap_or_default(),
            value.tls_key.as_deref().unwrap_or_default(),
        )
        .map_err(|e| Error::Invalid {
            message: e.to_string(),
            category: ERROR_CERTIFICATE.to_string(),
        })?;
        // Whose certificate this is to renew. Never set, the expiry check
        // took every ACME certificate for one somebody has to replace by
        // hand, and warned about each of them daily from a week before
        // the end, while its renewal was not due for days.
        info.acme = value.acme.clone().filter(|acme| !acme.is_empty());
        let category = if value.acme.is_some() {
            LETS_ENCRYPT
        } else {
            ""
        };
        let hash_key = value.hash_key();
        if x509_certificates.is_empty() {
            return Err(Error::Invalid {
                message: "x509 certificates is empty".to_string(),
                category: ERROR_CERTIFICATE.to_string(),
            });
        }
        let mut pems = x509_certificates;
        if pems.len() == 1
            && category == LETS_ENCRYPT
            && let Some(chain_certificate) = get_lets_encrypt_chain_certificate(
                info.get_issuer_common_name().as_str(),
            )
        {
            pems.push(chain_certificate);
        }
        let certificate = LoadedCertificate::from_pem(&pems, &info.key)?;
        // The chain is kept on its own: a CA entry attaches it to every
        // certificate it issues.
        let chain_certificates = pems.split_off(1);
        let is_ca = value.is_ca.unwrap_or_default();
        // A certificate that can not have an answer stapled is served
        // without, and says why: no responder is named in it, or the
        // certificate of its issuer did not come with it.
        let ocsp = if value.ocsp_stapling.unwrap_or_default() && !is_ca {
            match Stapling::new(&info.pem, &chain_certificates) {
                Ok(stapling) => Some(Arc::new(stapling)),
                Err(error) => {
                    warn!(
                        target: LOG_TARGET,
                        domains = info.domains.join(","),
                        error,
                        "ocsp stapling is not possible for this certificate"
                    );
                    None
                },
            }
        } else {
            None
        };
        let client_auth =
            ClientAuthPolicy::from_certificate_conf("certificate", value)?;
        Ok(TlsCertificate {
            hash_key,
            chain_certificates,
            ocsp,
            client_auth,
            domains: info.domains.clone(),
            certificate: Some(Arc::new(certificate)),
            info: Some(info),
            is_ca,
            buffer_days: value.buffer_days.unwrap_or_default(),
            ..Default::default()
        })
    }
}

/// Creates a new certificate with explicit SAN entries signed by `root_ca`.
fn new_certificate_with_ca_sans(
    root_ca: &TlsCertificate,
    common_name: &str,
    sans: Vec<rcgen::SanType>,
) -> Result<(LoadedCertificate, i64)> {
    let Some(info) = &root_ca.info else {
        return Err(Error::Invalid {
            message: "root ca is invalid".to_string(),
            category: ERROR_CA.to_string(),
        });
    };
    let ca_pem = String::from_utf8_lossy(&info.pem);
    let ca_key = String::from_utf8_lossy(&info.key);

    let ca_kp =
        rcgen::KeyPair::from_pem(&ca_key).map_err(|e| Error::Invalid {
            message: e.to_string(),
            category: ERROR_CA.to_string(),
        })?;

    // rcgen 0.14's `Issuer` no longer exposes the CA's validity bound or
    // distinguished name, so read them straight from the CA certificate via
    // x509-parser before handing the PEM to `Issuer::from_ca_cert_pem`.
    let (_, ca_pem_block) = x509_parser::pem::parse_x509_pem(ca_pem.as_bytes())
        .map_err(|e| Error::Invalid {
            message: e.to_string(),
            category: ERROR_CA.to_string(),
        })?;
    let ca_x509 = ca_pem_block.parse_x509().map_err(|e| Error::Invalid {
        message: e.to_string(),
        category: ERROR_CA.to_string(),
    })?;
    let ca_organization = ca_x509
        .subject()
        .iter_organization()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(str::to_string);
    let ca_organizational_unit = ca_x509
        .subject()
        .iter_organizational_unit()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(str::to_string);
    let ca_not_after_ts = ca_x509.validity().not_after.timestamp();

    let not_before = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    let two_years_from_now =
        time::OffsetDateTime::now_utc() + time::Duration::days(365 * 2);
    let ca_not_after =
        time::OffsetDateTime::from_unix_timestamp(ca_not_after_ts)
            .unwrap_or(two_years_from_now);
    let not_after = ca_not_after.min(two_years_from_now);

    // `Issuer` takes ownership of the CA key pair and captures the CA's
    // distinguished name as the issuer of the certificates it signs.
    let issuer =
        rcgen::Issuer::from_ca_cert_pem(&ca_pem, ca_kp).map_err(|e| {
            Error::Invalid {
                message: e.to_string(),
                category: ERROR_CA.to_string(),
            }
        })?;

    let mut params = rcgen::CertificateParams::default();
    params.subject_alt_names = sans;
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, common_name);
    if let Some(organ) = ca_organization {
        dn.push(rcgen::DnType::OrganizationName, organ);
    }
    if let Some(unit) = ca_organizational_unit {
        dn.push(rcgen::DnType::OrganizationalUnitName, unit);
    }

    params.distinguished_name = dn;
    params.not_before = not_before;
    params.not_after = not_after;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages =
        vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;

    let cert_key = rcgen::KeyPair::generate().map_err(|e| Error::Invalid {
        message: e.to_string(),
        category: ERROR_CA.to_string(),
    })?;

    let cert =
        params
            .signed_by(&cert_key, &issuer)
            .map_err(|e| Error::Invalid {
                message: e.to_string(),
                category: ERROR_CA.to_string(),
            })?;

    // Include [leaf_pem, ca_pem] plus any upstream chain certificates on the
    // CA entry so clients trusting the root CA receive the complete chain.
    let mut pems = Vec::with_capacity(2 + root_ca.chain_certificates.len());
    pems.push(cert.pem().into_bytes());
    if !info.pem.is_empty()
        && !root_ca
            .chain_certificates
            .iter()
            .any(|item| item == &info.pem)
    {
        pems.push(info.pem.clone());
    }
    pems.extend(root_ca.chain_certificates.iter().cloned());
    let certificate = LoadedCertificate::from_pem(
        &pems,
        cert_key.serialize_pem().as_bytes(),
    )?;

    Ok((certificate, not_after.unix_timestamp()))
}

/// Creates a new certificate signed by the given CA certificate
///
/// # Arguments
/// * `root_ca` - The CA certificate to sign with
/// * `cn` - The common name for the new certificate
///
/// # Returns
/// A tuple containing the new certificate, private key, and expiration timestamp
fn new_certificate_with_ca(
    root_ca: &TlsCertificate,
    cn: &str,
) -> Result<(LoadedCertificate, i64)> {
    let (common_name, san) =
        if let Some(ip) = parse_ip_literal(cn) {
            let ip = ip.to_canonical();
            (ip.to_string(), rcgen::SanType::IpAddress(ip))
        } else {
            let trimmed = cn.trim();
            let stripped = trimmed
                .strip_suffix('.')
                .filter(|s| !s.is_empty())
                .unwrap_or(trimmed);
            if stripped.is_empty() {
                return Err(Error::Invalid {
                    message: "server name cannot be empty".to_string(),
                    category: ERROR_CA.to_string(),
                });
            }
            let dns = stripped.to_string().try_into().map_err(|e| {
                Error::Invalid {
                    message: format!("{e}"),
                    category: ERROR_CA.to_string(),
                }
            })?;
            (stripped.to_string(), rcgen::SanType::DnsName(dns))
        };
    new_certificate_with_ca_sans(root_ca, &common_name, vec![san])
}

impl TlsCertificate {
    /// Constructs a local-development CA [`TlsCertificate`] backed by an
    /// auto-generated ECDSA P-256 Root CA in `dir` (or [`default_local_ca_dir`]
    /// when `dir` is `None`).
    ///
    /// Rejects non-local domains and public IPs via
    /// [`validate_local_dev_domains`], and sets `is_ca = true` and
    /// `local_only = true`.
    pub fn new_local_ca(domains: &str, dir: Option<&Path>) -> Result<Self> {
        validate_local_dev_domains(domains).map_err(|message| {
            Error::Invalid {
                category: ERROR_CA.to_string(),
                message,
            }
        })?;
        let ca_dir = match dir {
            Some(path) => path.to_path_buf(),
            None => default_local_ca_dir(),
        };
        let (cert_pem, key_pem) = ensure_local_ca(&ca_dir)?;
        let (mut info, x509_certificates) = parse_leaf_chain_certificates(
            &cert_pem, &key_pem,
        )
        .map_err(|e| Error::Invalid {
            message: e.to_string(),
            category: ERROR_CA.to_string(),
        })?;
        if x509_certificates.is_empty() {
            return Err(Error::Invalid {
                message: "local CA certificate is empty".to_string(),
                category: ERROR_CA.to_string(),
            });
        }
        let certificate =
            LoadedCertificate::from_pem(&x509_certificates, &info.key)?;
        let parsed_domains: Vec<String> = domains
            .split(',')
            .map(|entry| {
                let trimmed = entry.trim();
                let stripped = trimmed
                    .strip_suffix('.')
                    .filter(|s| !s.is_empty())
                    .unwrap_or(trimmed);
                if let Some(ip) = parse_ip_literal(stripped) {
                    ip.to_canonical().to_string()
                } else {
                    stripped.to_ascii_lowercase()
                }
            })
            .collect();
        info.domains = parsed_domains.clone();

        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"local-ca\0");
        hasher.update(cert_pem.as_bytes());
        hasher.update(b"\0");
        hasher.update(key_pem.as_bytes());
        hasher.update(b"\0");
        for domain in &parsed_domains {
            hasher.update(domain.as_bytes());
            hasher.update(b",");
        }
        let digest = hasher.finalize();
        let mut hash_key = String::with_capacity(digest.len() * 2);
        for byte in digest {
            use std::fmt::Write;
            let _ = write!(hash_key, "{byte:02x}");
        }

        Ok(TlsCertificate {
            domains: parsed_domains,
            certificate: Some(Arc::new(certificate)),
            info: Some(info),
            hash_key,
            is_ca: true,
            local_only: true,
            ..Default::default()
        })
    }
    /// Returns whether this certificate defines a per-SNI `Client Auth Policy` override.
    #[inline]
    #[must_use]
    pub fn has_client_auth_override(&self) -> bool {
        self.client_auth.is_some()
    }

    #[cfg(all(test, feature = "openssl"))]
    pub(crate) fn client_auth_override_token(
        &self,
    ) -> Option<pingap_core::TlsHandshakeState> {
        self.client_auth
            .as_ref()
            .map(ClientAuthPolicy::policy_token)
    }

    /// Whether what this serves has an RSA key. A domain can have one
    /// certificate of that kind and one of the other.
    ///
    /// Not so for a CA, whatever its own key is: the certificates it
    /// issues are ECDSA ones.
    pub fn is_rsa(&self) -> bool {
        !self.is_ca
            && self
                .certificate
                .as_ref()
                .is_some_and(|certificate| certificate.is_rsa())
    }

    /// Gets or creates a self-signed certificate for the given server name.
    /// If a cached certificate exists for the server name, returns that.
    /// Otherwise creates a new certificate signed by this CA.
    ///
    /// # Arguments
    /// * `server_name` - The server name to create the certificate for
    ///
    /// # Returns
    /// An Arc containing the self-signed certificate
    pub fn get_self_signed_certificate(
        &self,
        server_name: &str,
    ) -> Result<Arc<SelfSignedCertificate>> {
        if self.local_only && !is_local_dev_host(server_name) {
            return Err(Error::Invalid {
                category: ERROR_CA.to_string(),
                message: format!(
                    "host {server_name:?} is not allowed for local_only CA"
                ),
            });
        }
        // Format the common name (converts subdomain.example.com to
        // *.example.com, and keeps IP literals intact for IP SANs).
        let cn = if self.local_only {
            Self::format_local_ca_common_name(&self.domains, server_name)
        } else {
            Self::format_common_name(server_name)
        };
        // The key has the CA's content in it, not only its name: a CA that
        // is replaced under the same name used to go on handing out what
        // the old one had signed, for as long as the names stayed in use.
        let cache_key = format!(
            "{}:{}:{cn}",
            self.name.as_deref().unwrap_or_default(),
            self.hash_key
        );

        // Try to get existing certificate from cache. One that has expired
        // is issued again - unless the CA has expired as well, when a new
        // one would be no better and would be made on every handshake.
        if let Some(cert) = get_self_signed_certificate(&cache_key) {
            let now = pingap_core::now_sec() as i64;
            let ca_expired =
                self.info.as_ref().is_some_and(|info| info.not_after <= now);
            if !cert.is_expired(now) || ca_expired {
                return Ok(cert);
            }
        }

        // Generate new certificate if not found in cache
        let (certificate, not_after) = new_certificate_with_ca(self, &cn)?;
        info!(
            target: LOG_TARGET,
            ca_common_name = self.name,
            common_name = cn,
            "create new self signed certificate"
        );
        Ok(add_self_signed_certificate(
            cache_key,
            certificate,
            not_after,
        ))
    }

    /// Gets or creates a leaf certificate carrying IP SANs for all IP literals
    /// configured on a `local_ca` entry, used for SNI-less TLS connections
    /// (such as `https://127.0.0.1` or `https://[::1]` per RFC 6066 §3).
    pub fn get_self_signed_ip_certificate(
        &self,
    ) -> Result<Arc<SelfSignedCertificate>> {
        let ips: Vec<IpAddr> = self
            .domains
            .iter()
            .filter_map(|d| parse_ip_literal(d).map(|ip| ip.to_canonical()))
            .collect();
        if ips.is_empty() {
            return Err(Error::Invalid {
                category: ERROR_CA.to_string(),
                message: "no IP address configured in local_ca domains for SNI-less connection"
                    .to_string(),
            });
        }
        let cache_key = format!(
            "{}:{}:@ips",
            self.name.as_deref().unwrap_or_default(),
            self.hash_key
        );
        if let Some(cert) = get_self_signed_certificate(&cache_key) {
            let now = pingap_core::now_sec() as i64;
            let ca_expired =
                self.info.as_ref().is_some_and(|info| info.not_after <= now);
            if !cert.is_expired(now) || ca_expired {
                return Ok(cert);
            }
        }
        let common_name = ips[0].to_string();
        let sans = ips.into_iter().map(rcgen::SanType::IpAddress).collect();
        let (certificate, not_after) =
            new_certificate_with_ca_sans(self, &common_name, sans)?;
        info!(
            target: LOG_TARGET,
            ca_common_name = self.name,
            common_name,
            "create new self signed ip certificate"
        );
        Ok(add_self_signed_certificate(
            cache_key,
            certificate,
            not_after,
        ))
    }

    fn normalize_host(server_name: &str) -> String {
        let trimmed = server_name.trim();
        let stripped = trimmed
            .strip_suffix('.')
            .filter(|s| !s.is_empty())
            .unwrap_or(trimmed);
        if stripped.bytes().any(|b| b.is_ascii_uppercase()) {
            stripped.to_ascii_lowercase()
        } else {
            stripped.to_string()
        }
    }

    fn format_local_ca_common_name(
        configured_domains: &[String],
        server_name: &str,
    ) -> String {
        if let Some(ip) = parse_ip_literal(server_name) {
            return ip.to_canonical().to_string();
        }
        let normalized = Self::normalize_host(server_name);
        // Never broaden `.home.arpa` (two-label special-use suffix) or concrete
        // configured subdomains into unconfigured wildcards.
        if let Some((_, parent)) = normalized.split_once('.')
            && parent.contains('.')
            && !parent.eq_ignore_ascii_case("home.arpa")
        {
            let wild = format!("*.{parent}");
            if is_local_dev_host(&wild)
                && configured_domains.iter().any(|d| d == &wild)
            {
                return wild;
            }
        }
        normalized
    }

    /// Formats a server name into a common name by converting subdomain patterns
    /// For example, converts "subdomain.example.com" into "*.example.com".
    /// IP literals (e.g., "127.0.0.1", "::1", "[::1]") are returned as
    /// canonical IP strings rather than DNS wildcards.
    fn format_common_name(server_name: &str) -> String {
        if let Some(ip) = parse_ip_literal(server_name) {
            return ip.to_canonical().to_string();
        }
        let normalized = Self::normalize_host(server_name);
        // Three labels or more (sub.example.com) become the wildcard of the
        // parent (*.example.com); the parent itself is kept as is.
        match normalized.split_once('.') {
            Some((_, parent))
                if parent.contains('.')
                    && !parent.eq_ignore_ascii_case("home.arpa") =>
            {
                format!("*.{parent}")
            },
            _ => normalized,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::TlsCertificate;
    use pingap_config::CertificateConf;
    use pretty_assertions::assert_eq;
    use std::sync::Arc;

    #[test]
    fn test_format_common_name() {
        assert_eq!(
            "*.example.com",
            TlsCertificate::format_common_name("subdomain.example.com")
        );
        assert_eq!(
            "example.com",
            TlsCertificate::format_common_name("example.com")
        );
        assert_eq!(
            "*.b.example.com",
            TlsCertificate::format_common_name("a.b.example.com")
        );
        assert_eq!(
            "localhost",
            TlsCertificate::format_common_name("localhost")
        );
    }

    #[test]
    fn test_get_self_signed_certificate() {
        // spellchecker:off
        let pem = r#"-----BEGIN CERTIFICATE-----
MIIENzCCAp+gAwIBAgIRALESVNFwfk4BBxPnZLHdLaMwDQYJKoZIhvcNAQELBQAw
bTEeMBwGA1UEChMVbWtjZXJ0IGRldmVsb3BtZW50IENBMSEwHwYDVQQLDBh0cmVl
QGFub255bW91cyAoVHJlZVhpZSkxKDAmBgNVBAMMH21rY2VydCB0cmVlQGFub255
bW91cyAoVHJlZVhpZSkwHhcNMjUwMTI4MDczODE4WhcNMjcwNDI4MDczODE4WjBd
MScwJQYDVQQKEx5ta2NlcnQgZGV2ZWxvcG1lbnQgY2VydGlmaWNhdGUxMjAwBgNV
BAsMKXRyZWVAVHJlZVhpZXMtTWFjQm9vay1Qcm8ubG9jYWwgKFRyZWVYaWUpMIIB
IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAv/Wt6HfiFrIOnW3eZx7A+iF7
tywiyqRYX0CoecStk4n0H2s0V2nk6zmPwEvF1Qxd4OjUkwrVtIWCNyC3SXzoG+62
dYMMCRmDZGqiUPaZjKcpObsxIcWIt1lO6mqZaf7hPNPtAb3gO4lLOgy4Ipv7q0Oy
BY2myg7X9xOTzXmI6va8XSdGHsoilpic/mF95BE3D7FINx3j12HAwnMGY5/xPAFp
QTa/3zoE22TCUpZHb1v9X3N2olPCUWRNbgCFWl5vKpfvqLlP19th1jhr2DkUVeWs
RXYaB2ULwkNKkdhO0ka3hZipu6C3qDmfssfkm+lVhUvgUYWElaKDZG88ia26rQID
AQABo2IwYDAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHwYD
VR0jBBgwFoAU210uBCmUnt7NVBOP3t3kjNq6XlEwGAYDVR0RBBEwD4INKi5leGFt
cGxlLmNvbTANBgkqhkiG9w0BAQsFAAOCAYEATOEErFNYpxuxFkO/fDoUvuD9c9n3
UetdrQ3u1E5EeYy+LaCWjEtDLf8t2NYKfuqQGxWgkdQYU6GIF4pbuZeARrReoind
4SRSaA4Zwc8BvmA+UeCgm0uGAY2B3FQ6oUK7sY+wtIr0ob6nGLUtstZVesvA3elG
xVcUM5tmBlm2rjLjvumIsfNK7VdKUY6yV2Z50nXNDkpT+achL1sJVMUIRokUezNB
Pn1UjgblgpjuIA0A+e1XIm0Co/1JtJv8FOfUWGFE0oYJNSqp0sX51ZZ+5flV/3nS
inJvDyFSfTsSNlgEeFb0Ek8XmFpQqFXd8O20owgkcO/XFCkovFzuPdJwQ0hxTAzU
yOFUVc2HLxISKWJmyZ2XCoSrZgHjnOxdqY187J9Xv2T7P59H4JYvSB90iwqKLKTW
GEVKsWU+0lbeWGwpAe46HfSg3xl/zoL62SCNsC0ruoJofprLDF0e6vxJQy9s4Dp6
DiHunXjaGjAc2C1GAdLdkLDokENUTFp9nZJv
-----END CERTIFICATE-----"#;
        let key = r#"-----BEGIN PRIVATE KEY-----
MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQC/9a3od+IWsg6d
bd5nHsD6IXu3LCLKpFhfQKh5xK2TifQfazRXaeTrOY/AS8XVDF3g6NSTCtW0hYI3
ILdJfOgb7rZ1gwwJGYNkaqJQ9pmMpyk5uzEhxYi3WU7qaplp/uE80+0BveA7iUs6
DLgim/urQ7IFjabKDtf3E5PNeYjq9rxdJ0YeyiKWmJz+YX3kETcPsUg3HePXYcDC
cwZjn/E8AWlBNr/fOgTbZMJSlkdvW/1fc3aiU8JRZE1uAIVaXm8ql++ouU/X22HW
OGvYORRV5axFdhoHZQvCQ0qR2E7SRreFmKm7oLeoOZ+yx+Sb6VWFS+BRhYSVooNk
bzyJrbqtAgMBAAECggEBAJIME8KY43UtB52TZ/DBH0Wvj/bvJ5FRtMLT6NqsXvuv
rALzh6EyOi8VXl+JxvyvKgXiX0l4pttv8ICM7aaF1/rYhg2mJNQPiz4tO02qMW0o
CV+ZImp1Ze1Jj5cef5Z7i1bCTsJSenYRoSCLaNU8JCBLovhCq7Fz1bBwPrXIT/mj
aoDF68eWuxefM0EiUh0xqNSF/eglyXOIt6Fz6p3gMvTKwYsSM02CXaui6rNbU5aN
YJ5M6Sem/FqtwIyb48UHMvI26ajVwtMSiNwR2XXV6gxg8xWFpjU+Uh3u1Qxacj2K
aW5jBFiLQegcZetGvL+z65VYV/cKHkYl4PhULep3CmkCgYEA45BpCntOVP/2ThUP
oXTDJnRJ8YfiYgP41zPAfK8daeOCuJRNhGXUr8fI/PiAmLIRbs8hJ8TeZTa8nzSE
0zBJ7CEbjSXbKR6UDCvm85QPGnog7fDpkjk2qcFRbXFZbolerMzHuQfUvFH/t48Q
SScn64aSq/Ymjkz9O0jPJ4xrK7sCgYEA1/JQEkUdbFsOO/mRA+YEtS1C359UD5Au
n413sI/D/C8dbTveQ4lNnd5s/JLZEvBCIX6+mczvm7ZAKLv4k9uYHw6mzdEQbUNR
uf6BNbAeRUxoN90qWzSVqkK9S4vs8x3zWkREqSJeSwW7Kh2DAz8HM4u36gxQhz2V
+eHz0a1Q6LcCgYEAoQOV/y+eDjCJ81edlq0KQ9Q2Waq++IE8+fAJO2+gTUMIRFfS
vWJb6gBfavbd7qzX/uKZ4AzBGzZuoetELDXXqDcIyodFmcOkFzSdFi3lveM6F4HF
kove7J/3YIu6LqcOERBYJMiwsosGd7fHWytUaKbwcrIZN8iryN3MjXwifG8CgYEA
qt0oq/wR1t2JOr0yF+KVUQGaCzSXH6VWrpoR3Rsz2EMzRm37ZHasekA2/fX3WjvO
J5CQoUL9R7iBtXldqygyikhehTVpiPqeHMuaUu+iU/Sr9Z/CVt4ZmdkqzC7P8mF9
Xqvro+P0tem3+Q/WzOe++/MON1s9EHUTSN+Wuw4mmasCgYBqzSZro05J6U+74g5X
1QRl97OzlCgzaIWLHlv9nZzHivIrQxPtK1QStFiJOeQTq5XqdLywkGHWHsgBYQhl
iama6sNZgokeRWVL1QJBaC2q0312AG8xeOZ7oWqfAtfxGpjhvNpgPJfZi8NA7+WE
kknq2XUsBMCyIW1BqgLVEyeNxg==
-----END PRIVATE KEY-----"#;
        // spellchecker:on
        let new_ca = || {
            TlsCertificate::try_from(&CertificateConf {
                tls_cert: Some(pem.to_string()),
                tls_key: Some(key.to_string()),
                ..Default::default()
            })
            .unwrap()
        };
        let ca = new_ca();

        let server_name = format!("{}.test.example.com", nanoid::nanoid!(10));
        let cert = ca.get_self_signed_certificate(&server_name).unwrap();
        // The same CA hands out what it issued before.
        let again = ca.get_self_signed_certificate(&server_name).unwrap();
        assert_eq!(true, Arc::ptr_eq(&cert, &again));
        // Regression: so did a CA that replaced it under the same name.
        let mut replaced = new_ca();
        replaced.hash_key = format!("{}-replaced", ca.hash_key);
        let other = replaced.get_self_signed_certificate(&server_name).unwrap();
        assert_eq!(false, Arc::ptr_eq(&cert, &other));

        let der = cert.certificate.leaf_der().unwrap();
        let (_, x509) = x509_parser::parse_x509_certificate(&der).unwrap();
        assert_eq!(
            "CN=*.test.example.com, O=mkcert development certificate, OU=tree@TreeXies-MacBook-Pro.local (TreeXie)",
            x509.subject().to_string()
        );
    }

    #[test]
    fn test_tls_certificate_errors_and_common_name_formatting() {
        assert_eq!(
            true,
            TlsCertificate::try_from(&CertificateConf::default()).is_err()
        );
        assert_eq!(
            true,
            TlsCertificate::try_from(&CertificateConf {
                tls_cert: Some("not-pem".to_string()),
                tls_key: Some("not-key".to_string()),
                ..Default::default()
            })
            .is_err()
        );

        let err = super::new_certificate_with_ca(
            &TlsCertificate::default(),
            "leaf.example.com",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("root ca is invalid"), "{err}");

        assert_eq!(
            "example.com",
            TlsCertificate::format_common_name("example.com")
        );
        assert_eq!("::1", TlsCertificate::format_common_name("::1"));
        assert_eq!("::1", TlsCertificate::format_common_name("[::1]"));
        assert_eq!(
            "127.0.0.1",
            TlsCertificate::format_common_name("127.0.0.1")
        );
        assert_eq!(
            "192.168.1.5",
            TlsCertificate::format_common_name("192.168.1.5")
        );
        assert_eq!("app.test", TlsCertificate::format_common_name("App.Test."));
        assert_eq!(
            "*.b.c.example.com",
            TlsCertificate::format_common_name("a.b.c.example.com")
        );
    }

    #[test]
    fn test_local_ca_issuance_chain_and_public_sni_refusal() {
        use crate::{export_local_ca_cert, parse_ip_addr};
        use std::net::IpAddr;
        use x509_parser::extensions::GeneralName;

        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();

        // Rejects non-local or empty domains.
        assert_eq!(
            true,
            TlsCertificate::new_local_ca("example.com", Some(dir1.path()))
                .is_err()
        );
        assert_eq!(
            true,
            TlsCertificate::new_local_ca("", Some(dir1.path())).is_err()
        );

        let ca1 = TlsCertificate::new_local_ca(
            "localhost,*.app.test,127.0.0.1,[::1]",
            Some(dir1.path()),
        )
        .unwrap();
        let ca2 = TlsCertificate::new_local_ca(
            "localhost,*.app.test,127.0.0.1,[::1]",
            Some(dir2.path()),
        )
        .unwrap();
        assert_eq!(true, ca1.is_ca);
        assert_eq!(true, ca1.local_only);
        assert_ne!(ca1.hash_key, ca2.hash_key);

        let ca1_der = ca1.certificate.as_ref().unwrap().leaf_der().unwrap();
        let (_, ca1_x509) =
            x509_parser::parse_x509_certificate(&ca1_der).unwrap();

        // Hash key distinctiveness: two local CAs do not share cache entries.
        let leaf_ca1 = ca1.get_self_signed_certificate("localhost").unwrap();
        let leaf_ca2 = ca2.get_self_signed_certificate("localhost").unwrap();
        assert_eq!(false, Arc::ptr_eq(&leaf_ca1, &leaf_ca2));

        // Concrete DNS, wildcard DNS, IPv4 literal, IPv6 literal SANs
        let concrete = ca1.get_self_signed_certificate("app.test").unwrap();
        let wildcard = ca1.get_self_signed_certificate("api.app.test").unwrap();
        let ipv4 = ca1.get_self_signed_certificate("127.0.0.1").unwrap();
        let ipv6_bracketed = ca1.get_self_signed_certificate("[::1]").unwrap();
        let ipv6_bare = ca1.get_self_signed_certificate("::1").unwrap();
        assert_eq!(true, Arc::ptr_eq(&ipv6_bracketed, &ipv6_bare));

        let parse_sans = |cert: &super::SelfSignedCertificate| {
            let der = cert.certificate.leaf_der().unwrap();
            let (_, x509) = x509_parser::parse_x509_certificate(&der).unwrap();
            // Signature verifies under Root CA public key.
            x509.verify_signature(Some(ca1_x509.public_key())).unwrap();
            let eku = x509.extended_key_usage().unwrap().unwrap().value;
            assert_eq!(true, eku.server_auth);
            let mut dns = Vec::new();
            let mut ips = Vec::new();
            for item in &x509
                .subject_alternative_name()
                .unwrap()
                .unwrap()
                .value
                .general_names
            {
                match item {
                    GeneralName::DNSName(name) => dns.push((*name).to_string()),
                    GeneralName::IPAddress(raw) => {
                        ips.push(parse_ip_addr(raw).unwrap());
                    },
                    _ => {},
                }
            }
            (dns, ips)
        };

        assert_eq!(
            (vec!["app.test".to_string()], vec![]),
            parse_sans(&concrete)
        );
        assert_eq!(
            (vec!["*.app.test".to_string()], vec![]),
            parse_sans(&wildcard)
        );
        assert_eq!(
            (vec![], vec!["127.0.0.1".parse::<IpAddr>().unwrap()]),
            parse_sans(&ipv4)
        );
        assert_eq!(
            (vec![], vec!["::1".parse::<IpAddr>().unwrap()]),
            parse_sans(&ipv6_bracketed)
        );

        // `.home.arpa` never collapses to `*.home.arpa`, and concrete
        // local_ca subdomains stay concrete when no wildcard is configured.
        let concrete_ca = TlsCertificate::new_local_ca(
            "api.concrete.test,nas.home.arpa,127.0.0.1,[::1]",
            Some(dir1.path()),
        )
        .unwrap();
        let home_leaf = concrete_ca
            .get_self_signed_certificate("nas.home.arpa")
            .unwrap();
        assert_eq!(
            (vec!["nas.home.arpa".to_string()], vec![]),
            parse_sans(&home_leaf)
        );
        let concrete_sub = concrete_ca
            .get_self_signed_certificate("api.concrete.test")
            .unwrap();
        assert_eq!(
            (vec!["api.concrete.test".to_string()], vec![]),
            parse_sans(&concrete_sub)
        );
        assert_eq!(
            "nas.home.arpa",
            TlsCertificate::format_common_name("nas.home.arpa")
        );

        // SNI-less IP certificate packs all configured IP literals into IP SANs,
        // and DNS-only local_ca refuses SNI-less IP issuance.
        let ip_bundle = concrete_ca.get_self_signed_ip_certificate().unwrap();
        let (ip_dns, ip_addrs) = parse_sans(&ip_bundle);
        assert_eq!(Vec::<String>::new(), ip_dns);
        assert_eq!(
            vec![
                "127.0.0.1".parse::<IpAddr>().unwrap(),
                "::1".parse::<IpAddr>().unwrap()
            ],
            ip_addrs
        );
        let dns_only_ca =
            TlsCertificate::new_local_ca("localhost", Some(dir1.path()))
                .unwrap();
        assert_eq!(true, dns_only_ca.get_self_signed_ip_certificate().is_err());

        // Public SNIs and bare "*" are immediately refused.
        for forbidden in [
            "example.com",
            "pingap.io",
            "localhost.com",
            "8.8.8.8",
            "2001:4860::1",
            "*",
            "",
        ] {
            let err = ca1.get_self_signed_certificate(forbidden).unwrap_err();
            assert!(
                matches!(err, super::Error::Invalid { .. }),
                "expected Error::Invalid for {forbidden:?}, got {err:?}"
            );
        }

        // Export only public cert and verify full [leaf, ca] chain in TLS.
        let export_dir = tempfile::tempdir().unwrap();
        let exported_ca_path =
            export_local_ca_cert(dir1.path(), export_dir.path()).unwrap();
        let exported_pem = std::fs::read_to_string(&exported_ca_path).unwrap();
        assert!(!exported_pem.contains("PRIVATE KEY"));

        #[cfg(feature = "tls-rustls")]
        {
            use pingora::tls::{ClientConfig, RootCertStore, TlsConnector};
            use rustls_pki_types::pem::PemObject;
            use rustls_pki_types::{CertificateDer, ServerName};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            assert_eq!(2, wildcard.certificate.certified_key().cert.len());
            assert_eq!(
                ca1_der,
                wildcard.certificate.certified_key().cert[1].as_ref()
            );

            let mut roots = RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(exported_pem.as_bytes())
            {
                roots.add(cert.unwrap()).unwrap();
            }
            let client_config = ClientConfig::builder_with_provider(
                crate::default_crypto_provider(),
            )
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(client_config));

            let mut server_config =
                pingora::tls::ServerConfig::builder_with_provider(
                    crate::default_crypto_provider(),
                )
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(
                    RustlsSingleCertResolver(
                        wildcard.certificate.certified_key(),
                    ),
                ));
            server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
            let acceptor =
                pingora::tls::TlsAcceptor::from(Arc::new(server_config));

            tokio_test::block_on(async {
                let listener =
                    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let server = tokio::spawn(async move {
                    let (stream, _) = listener.accept().await.unwrap();
                    let mut tls = acceptor.accept(stream).await.unwrap();
                    tls.write_all(b"ok").await.unwrap();
                    tls.flush().await.unwrap();
                });

                let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
                let mut tls = connector
                    .connect(ServerName::try_from("api.app.test").unwrap(), tcp)
                    .await
                    .unwrap();
                let mut buf = [0u8; 2];
                tls.read_exact(&mut buf).await.unwrap();
                assert_eq!(b"ok", &buf);
                server.await.unwrap();
            });
        }

        #[cfg(feature = "openssl")]
        {
            use pingora::tls::ssl::{
                Ssl, SslAcceptor, SslConnector, SslMethod, SslVerifyMode,
            };
            use pingora::tls::x509::X509;
            use std::io::{Read, Write};
            use std::net::{TcpListener, TcpStream};

            let acceptor =
                SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())
                    .unwrap()
                    .build();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let leaf_loaded = wildcard.certificate.clone();

            let server = std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let mut ssl = Ssl::new(acceptor.context()).unwrap();
                leaf_loaded.apply(&mut ssl);
                let mut tls = ssl.accept(stream).unwrap();
                tls.write_all(b"ok").unwrap();
                tls.flush().unwrap();
            });

            let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
            builder.set_verify(SslVerifyMode::PEER);
            let ca_x509 = X509::from_pem(exported_pem.as_bytes()).unwrap();
            builder.cert_store_mut().add_cert(ca_x509).unwrap();
            let tcp = TcpStream::connect(addr).unwrap();
            let mut tls = builder.build().connect("api.app.test", tcp).unwrap();
            let chain_len = tls.ssl().peer_cert_chain().unwrap().len();
            assert_eq!(2, chain_len);
            let mut buf = [0u8; 2];
            tls.read_exact(&mut buf).unwrap();
            assert_eq!(b"ok", &buf);
            server.join().unwrap();
        }
    }

    #[cfg(feature = "tls-rustls")]
    #[derive(Debug)]
    struct RustlsSingleCertResolver(Arc<pingora::tls::sign::CertifiedKey>);

    #[cfg(feature = "tls-rustls")]
    impl pingora::tls::ResolvesServerCert for RustlsSingleCertResolver {
        fn resolve(
            &self,
            _client_hello: pingora::tls::ClientHello<'_>,
        ) -> Option<Arc<pingora::tls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    #[test]
    fn test_get_self_signed_ip_certificate_reuse_and_no_ip_error() {
        use crate::parse_ip_addr;
        use std::net::IpAddr;
        use x509_parser::extensions::GeneralName;

        let dir = tempfile::tempdir().unwrap();
        let ca = TlsCertificate::new_local_ca(
            "localhost,127.0.0.1,[::1]",
            Some(dir.path()),
        )
        .unwrap();

        let first = ca.get_self_signed_ip_certificate().unwrap();
        let second = ca.get_self_signed_ip_certificate().unwrap();
        assert_eq!(true, Arc::ptr_eq(&first, &second));

        let der = first.certificate.leaf_der().unwrap();
        let (_, x509) = x509_parser::parse_x509_certificate(&der).unwrap();
        let mut dns = Vec::new();
        let mut ips = Vec::new();
        for item in &x509
            .subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names
        {
            match item {
                GeneralName::DNSName(name) => dns.push((*name).to_string()),
                GeneralName::IPAddress(raw) => {
                    ips.push(parse_ip_addr(raw).unwrap());
                },
                _ => {},
            }
        }
        assert_eq!(Vec::<String>::new(), dns);
        assert_eq!(
            vec![
                "127.0.0.1".parse::<IpAddr>().unwrap(),
                "::1".parse::<IpAddr>().unwrap(),
            ],
            ips
        );

        // A local_ca entry without IP literals cannot mint an SNI-less IP cert.
        let dns_only = TlsCertificate::new_local_ca(
            "localhost,api.app.test",
            Some(dir.path()),
        )
        .unwrap();
        let err = dns_only.get_self_signed_ip_certificate().unwrap_err();
        assert_eq!(
            true,
            err.to_string().contains("no IP address configured"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn test_get_self_signed_certificate_expired_leaf_vs_expired_ca_guard()
    {
        use super::{LoadedCertificate, add_self_signed_certificate};

        let _guard = crate::self_signed::tests::SELF_SIGNED_TEST_LOCK
            .lock()
            .await;

        let make_ca = |not_before_offset: time::Duration,
                       not_after_offset: time::Duration| {
            let now_utc = time::OffsetDateTime::now_utc();
            let mut params =
                rcgen::CertificateParams::new(vec!["ca.test".to_string()])
                    .unwrap();
            params.is_ca =
                rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::DigitalSignature,
            ];
            params.not_before = now_utc + not_before_offset;
            params.not_after = now_utc + not_after_offset;
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = params.self_signed(&key).unwrap();
            TlsCertificate::try_from(&CertificateConf {
                tls_cert: Some(cert.pem()),
                tls_key: Some(key.serialize_pem()),
                is_ca: Some(true),
                ..Default::default()
            })
            .unwrap()
        };

        let make_dummy_leaf = || {
            let key = rcgen::KeyPair::generate().unwrap();
            let params =
                rcgen::CertificateParams::new(vec!["leaf.test".to_string()])
                    .unwrap();
            let cert = params.self_signed(&key).unwrap();
            LoadedCertificate::from_pem(
                &[cert.pem().into_bytes()],
                key.serialize_pem().as_bytes(),
            )
            .unwrap()
        };

        let now = pingap_core::now_sec() as i64;
        let host = format!("reissue-{}.example.com", nanoid::nanoid!(10));
        let cn = TlsCertificate::format_common_name(&host);

        // 1. Expired cached leaf + valid CA -> re-issues a fresh unexpired cert.
        let valid_ca =
            make_ca(time::Duration::days(-10), time::Duration::days(30));
        let valid_key = format!(
            "{}:{}:{cn}",
            valid_ca.name.as_deref().unwrap_or_default(),
            valid_ca.hash_key
        );
        let expired_cached =
            add_self_signed_certificate(valid_key, make_dummy_leaf(), now - 60);
        assert_eq!(true, expired_cached.is_expired(now));
        let reissued = valid_ca.get_self_signed_certificate(&host).unwrap();
        assert_eq!(false, Arc::ptr_eq(&expired_cached, &reissued));
        assert_eq!(false, reissued.is_expired(now));

        // 2. Expired cached leaf + expired CA -> keeps returning cached entry
        //    rather than minting a new expired cert on every handshake.
        let expired_ca =
            make_ca(time::Duration::days(-30), time::Duration::days(-1));
        let expired_key = format!(
            "{}:{}:{cn}",
            expired_ca.name.as_deref().unwrap_or_default(),
            expired_ca.hash_key
        );
        let cached_for_expired_ca = add_self_signed_certificate(
            expired_key,
            make_dummy_leaf(),
            now - 60,
        );
        let returned = expired_ca.get_self_signed_certificate(&host).unwrap();
        assert_eq!(true, Arc::ptr_eq(&cached_for_expired_ca, &returned));
    }
}
