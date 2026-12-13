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

    let mut params = rcgen::CertificateParams::new(vec![cn.to_string()])
        .map_err(|e| Error::Invalid {
            message: e.to_string(),
            category: ERROR_CA.to_string(),
        })?;
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, cn.to_string());
    if let Some(organ) = ca_organization {
        dn.push(rcgen::DnType::OrganizationName, organ);
    }
    if let Some(unit) = ca_organizational_unit {
        dn.push(rcgen::DnType::OrganizationalUnitName, unit);
    }

    params.distinguished_name = dn;
    params.not_before = not_before;
    params.not_after = not_after;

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

    // The issued leaf travels with the CA's own chain.
    let mut pems = Vec::with_capacity(1 + root_ca.chain_certificates.len());
    pems.push(cert.pem().into_bytes());
    pems.extend(root_ca.chain_certificates.iter().cloned());
    let certificate = LoadedCertificate::from_pem(
        &pems,
        cert_key.serialize_pem().as_bytes(),
    )?;

    Ok((certificate, not_after.unix_timestamp()))
}

impl TlsCertificate {
    /// Returns the per-certificate client authentication override ID (`None` if
    /// unset/inheriting listener, `Some(0)` for `"none"`, or `Some(id)`).
    pub fn client_auth_override_id(&self) -> Option<u128> {
        self.client_auth.as_ref().map(ClientAuthPolicy::policy_id)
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
        // Format the common name (converts subdomain.example.com to *.example.com)
        let cn = Self::format_common_name(server_name);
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

    /// Formats a server name into a common name by converting subdomain patterns
    /// For example, converts "subdomain.example.com" into "*.example.com"
    ///
    /// # Arguments
    /// * `server_name` - The server name to format
    ///
    /// # Returns
    /// The formatted common name as a String
    fn format_common_name(server_name: &str) -> String {
        // Three labels or more (sub.example.com) become the wildcard of the
        // parent (*.example.com); the parent itself is kept as is.
        match server_name.split_once('.') {
            Some((_, parent)) if parent.contains('.') => format!("*.{parent}"),
            _ => server_name.to_string(),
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
        assert_eq!(
            "*.b.c.example.com",
            TlsCertificate::format_common_name("a.b.c.example.com")
        );
    }
}
