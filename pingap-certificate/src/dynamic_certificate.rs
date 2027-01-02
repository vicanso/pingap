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

use super::client_auth::ListenerClientAuth;
use super::{CertificateProvider, Error, LOG_TARGET, LoadedCertificate};
use std::fmt;
use std::sync::Arc;
use tracing::error;

#[cfg(feature = "openssl")]
mod openssl_accept;
#[cfg(feature = "tls-rustls")]
mod rustls_accept;
mod store_update;
mod x509_extract;

#[cfg(test)]
mod tests_common;
#[cfg(all(test, feature = "openssl"))]
mod tests_openssl;
#[cfg(all(test, feature = "tls-rustls"))]
mod tests_rustls;

pub use store_update::{parse_certificates, update_certificates};
#[cfg(feature = "openssl")]
pub(crate) use x509_extract::add_client_crls_to_store;
#[cfg(feature = "tls-rustls")]
pub(crate) use x509_extract::collect_client_crls;
pub(crate) use x509_extract::{
    client_ca_error, client_ca_pems, client_crl_error, format_owner_error,
    load_crl_pems,
};

type Result<T, E = Error> = std::result::Result<T, E>;

// Fallback server name used when:
// - No SNI (Server Name Indication) is provided in TLS handshake
// - No matching certificate is found for the requested domain
pub static DEFAULT_SERVER_NAME: &str = "*";

/// ALPN protocol identifier defined by RFC 8737 for ACME TLS-ALPN-01.
pub const ACME_TLS_ALPN_PROTOCOL: &[u8] = b"acme-tls/1";

static ACME_ALPN_CERTS: std::sync::LazyLock<
    dashmap::DashMap<String, Arc<LoadedCertificate>>,
> = std::sync::LazyLock::new(dashmap::DashMap::new);

/// Registers an ephemeral RFC 8737 self-signed challenge certificate for
/// `domain` so HTTPS listeners using [`GlobalCertificate`] answer `acme-tls/1`
/// handshakes for it.
pub fn set_acme_alpn_cert(
    domain: &str,
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<()> {
    let domain =
        crate::normalize_lookup_sni(domain).ok_or_else(|| Error::Invalid {
            category: "acme_alpn".to_string(),
            message: format!("invalid ACME TLS-ALPN-01 domain `{domain}`"),
        })?;
    let loaded = LoadedCertificate::from_pem(&[cert_pem.to_vec()], key_pem)?;
    ACME_ALPN_CERTS.insert(domain.to_ascii_lowercase(), Arc::new(loaded));
    Ok(())
}

/// Removes any active ACME TLS-ALPN-01 challenge certificate for `domain`.
pub fn remove_acme_alpn_cert(domain: &str) {
    if let Some(domain) = crate::normalize_lookup_sni(domain) {
        ACME_ALPN_CERTS.remove(&domain.to_ascii_lowercase());
    }
}

/// Parameters for configuring listener TLS protocol versions and cipher suites.
///
/// Listener `Client Auth Policy` is attached via
/// [`GlobalCertificate::with_listener_auth`].
#[derive(Debug, Default)]
pub struct TlsSettingParams {
    pub server_name: String,
    pub enabled_h2: bool,            // Enable HTTP/2 support
    pub cipher_list: Option<String>, // Legacy cipher list
    pub cipher_suites: Option<String>, // Modern cipher suites
    pub tls_min_version: Option<String>, // Minimum TLS version
    pub tls_max_version: Option<String>, // Maximum TLS version
}

pub(super) fn select_provider_certificates_for_handshake(
    provider: &dyn CertificateProvider,
    raw_sni: Option<&str>,
) -> [Option<Arc<LoadedCertificate>>; 2] {
    let sni_opt = raw_sni.and_then(crate::normalize_lookup_sni);
    let lookup = sni_opt.unwrap_or(DEFAULT_SERVER_NAME);
    let lower;
    let lookup = if lookup.bytes().any(|byte| byte.is_ascii_uppercase()) {
        lower = lookup.to_ascii_lowercase();
        lower.as_str()
    } else {
        lookup
    };
    let pair = provider.get_pair(lookup);
    if pair.is_empty() {
        error!(target: LOG_TARGET, sni = lookup, "no match certificate");
    }
    [pair.other, pair.rsa].map(|d| {
        let d = d?;
        if d.is_ca {
            let cert = if sni_opt.is_none() && d.local_only {
                d.get_self_signed_ip_certificate()
            } else {
                d.get_self_signed_certificate(lookup)
            };
            return match cert {
                Ok(cert) => Some(cert.certificate.clone()),
                Err(err) => {
                    error!(target: LOG_TARGET, error = %err, "get self signed cert fail");
                    None
                },
            };
        }
        d.certificate.clone()
    })
}

#[cfg(test)]
pub(super) fn select_provider_certificates(
    provider: &dyn CertificateProvider,
    sni: &str,
) -> [Option<Arc<LoadedCertificate>>; 2] {
    let raw_sni = (sni != DEFAULT_SERVER_NAME).then_some(sni);
    select_provider_certificates_for_handshake(provider, raw_sni)
}

/// Serves certificates to pingora's listener: exact, wildcard and default
/// SNI matches come from the provider, CA entries issue certificates on the
/// fly. The selection is shared by both TLS backends; only the hand-over
/// differs (`TlsAccept` for OpenSSL, `ResolvesServerCert` for rustls).
#[derive(Clone)]
pub struct GlobalCertificate {
    provider: Arc<dyn CertificateProvider>,
    listener_auth: Option<ListenerClientAuth>,
}

impl fmt::Debug for GlobalCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GlobalCertificate").finish_non_exhaustive()
    }
}

impl GlobalCertificate {
    pub fn new(provider: Arc<dyn CertificateProvider>) -> Self {
        Self {
            provider,
            listener_auth: None,
        }
    }

    /// Attaches a live [`ListenerClientAuth`] updated when server/stream
    /// `tls_client_*` config or CA/CRL files reload.
    #[must_use]
    pub fn with_listener_auth(mut self, auth: ListenerClientAuth) -> Self {
        self.listener_auth = Some(auth);
        self
    }

    fn resolve_listener_auth(&self) -> ListenerClientAuth {
        self.listener_auth.clone().unwrap_or_default()
    }
}
