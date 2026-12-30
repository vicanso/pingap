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

use super::client_auth::{
    ClientAuthMode, ClientAuthPolicy, ClientAuthPolicyInner, ListenerClientAuth,
};
use super::local_ca::parse_ip_literal;
use super::{
    CertificateProvider, DynamicCertificates, Error, LOG_TARGET,
    LoadedCertificate, TlsCertificate, certificate_key, split_certificate_key,
    unused_certificate_key,
};
use ahash::AHashMap;
use async_trait::async_trait;
use pingap_config::CertificateConf;
use pingap_config::Hashable;
use pingap_core::{TlsClientCert, TlsHandshakeInfo, TlsHandshakeState};
use pingora::listeners::tls::TlsSettings;
#[cfg(feature = "openssl")]
use pingora::tls::ssl::{
    ClientHelloResponse, NameType, Ssl, SslAcceptor, SslContext,
    SslContextBuilder, SslMethod, SslOptions, SslRef, SslVerifyMode,
    SslVersion,
};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::Arc;
#[cfg(feature = "openssl")]
use tracing::info;
use tracing::{debug, error, warn};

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

#[cfg(feature = "openssl")]
fn get_acme_alpn_cert(domain: &str) -> Option<Arc<LoadedCertificate>> {
    let trimmed = crate::normalize_lookup_sni(domain)?;
    if !trimmed.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return ACME_ALPN_CERTS
            .get(trimmed)
            .map(|entry| Arc::clone(entry.value()));
    }
    ACME_ALPN_CERTS
        .get(&trimmed.to_ascii_lowercase())
        .map(|entry| Arc::clone(entry.value()))
}

#[cfg(all(test, feature = "openssl"))]
fn find_alpn_protocol<'a>(
    alpn_in: &'a [u8],
    target: &[u8],
) -> Option<&'a [u8]> {
    let mut rest = alpn_in;
    while !rest.is_empty() {
        let len = usize::from(rest[0]);
        rest = &rest[1..];
        if rest.len() < len {
            return None;
        }
        let proto = &rest[..len];
        if proto == target {
            return Some(proto);
        }
        rest = &rest[len..];
    }
    None
}

#[cfg(feature = "openssl")]
fn normalize_sni_digest(sni: Option<&str>) -> Option<[u8; 32]> {
    let sni = crate::normalize_lookup_sni(sni?)?;
    use sha2::Digest;
    if !sni.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Some(sha2::Sha256::digest(sni.as_bytes()).into());
    }
    let mut hasher = sha2::Sha256::new();
    for byte in sni.as_bytes() {
        hasher.update([byte.to_ascii_lowercase()]);
    }
    Some(hasher.finalize().into())
}

#[cfg(feature = "openssl")]
fn mark_acme_alpn_session(ssl: &mut SslRef) {
    ssl.set_verify(SslVerifyMode::NONE);
    let _ = ssl.set_num_tickets(0);
    set_applied_policy(
        ssl,
        AppliedPolicy {
            policy_token: TlsHandshakeState::ACME_ALPN,
            is_require: false,
            evaluated_sni_digest: None,
        },
    );
}

#[cfg(feature = "openssl")]
fn select_alpn_protocol<'a>(
    ssl: &mut SslRef,
    alpn_in: &'a [u8],
    enabled_h2: bool,
) -> std::result::Result<&'a [u8], pingora::tls::ssl::AlpnError> {
    use pingora::tls::ssl::{AlpnError, select_next_proto};

    // RFC 8737 §4 requires the ACME validation server to offer `acme-tls/1`
    // as the sole ALPN protocol; only exempt mTLS in that exact case.
    if alpn_in == b"\x0aacme-tls/1"
        && ssl
            .servername(NameType::HOST_NAME)
            .and_then(get_acme_alpn_cert)
            .is_some()
    {
        mark_acme_alpn_session(ssl);
        return Ok(ACME_TLS_ALPN_PROTOCOL);
    }
    if !enabled_h2 {
        return Err(AlpnError::NOACK);
    }
    select_next_proto(b"\x02h2\x08http/1.1", alpn_in).ok_or(AlpnError::NOACK)
}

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

fn update_certificates_with_local_ca_dir(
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

pub(crate) fn format_owner_error(
    owner: &str,
    message: impl fmt::Display,
) -> String {
    if owner.starts_with("certificate ") || owner.starts_with("server ") {
        format!("{owner}: {message}")
    } else {
        format!("server {owner}: {message}")
    }
}

pub(crate) fn client_ca_error(
    server: &str,
    message: impl fmt::Display,
) -> Error {
    Error::Invalid {
        category: "tls_client_ca".to_string(),
        message: format_owner_error(server, message),
    }
}

pub(crate) fn client_crl_error(
    server: &str,
    message: impl fmt::Display,
) -> Error {
    Error::Invalid {
        category: "tls_client_crl".to_string(),
        message: format_owner_error(server, message),
    }
}

/// The certificates of `tls_client_ca` as PEM blocks; an error when
/// there is none in it.
pub(crate) fn client_ca_pems(
    server: &str,
    value: &str,
) -> Result<Vec<Vec<u8>>> {
    let pems = pingap_util::convert_pem(value)
        .map_err(|e| client_ca_error(server, e))?;
    if pems.is_empty() {
        return Err(client_ca_error(server, "no certificate found"));
    }
    Ok(pems)
}

/// Parses `tls_client_crl` (inline PEM, file path, or base64-encoded PEM)
/// into individual `X509 CRL` PEM blocks. Rejects empty input or non-CRL PEMs.
pub(crate) fn load_crl_pems(server: &str, value: &str) -> Result<Vec<Vec<u8>>> {
    let pems = pingap_util::convert_pem(value)
        .map_err(|e| client_crl_error(server, e))?;
    if pems.is_empty() {
        return Err(client_crl_error(server, "no CRL found"));
    }
    for pem in &pems {
        let (_, block) = x509_parser::pem::parse_x509_pem(pem)
            .map_err(|e| client_crl_error(server, e))?;
        if block.label != "X509 CRL" {
            return Err(client_crl_error(
                server,
                format!("expected X509 CRL PEM block, got {}", block.label),
            ));
        }
    }
    Ok(pems)
}

#[cfg(feature = "openssl")]
struct TempCrlFile {
    path: std::path::PathBuf,
}

#[cfg(feature = "openssl")]
impl TempCrlFile {
    fn write(pems: &[Vec<u8>]) -> std::io::Result<Self> {
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..16 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!("pingap-crl-{pid}-{seq}.pem"));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut file) => {
                    let guard = Self { path };
                    for pem in pems {
                        file.write_all(pem)?;
                        if !pem.ends_with(b"\n") {
                            file.write_all(b"\n")?;
                        }
                    }
                    file.flush()?;
                    return Ok(guard);
                },
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    continue;
                },
                Err(err) => return Err(err),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "unable to create temporary CRL file",
        ))
    }
}

#[cfg(feature = "openssl")]
impl Drop for TempCrlFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(feature = "openssl")]
pub(crate) fn add_client_crls_to_store(
    server: &str,
    store: &mut pingora::tls::x509::store::X509StoreBuilder,
    client_crl: &str,
) -> Result<()> {
    use pingora::tls::ssl::SslFiletype;
    use pingora::tls::x509::X509Crl;
    use pingora::tls::x509::store::X509Lookup;
    use pingora::tls::x509::verify::X509VerifyFlags;

    let pems = load_crl_pems(server, client_crl)?;
    for pem in &pems {
        let _ =
            X509Crl::from_pem(pem).map_err(|e| client_crl_error(server, e))?;
    }
    let temp =
        TempCrlFile::write(&pems).map_err(|e| client_crl_error(server, e))?;
    let lookup = store
        .add_lookup(X509Lookup::file())
        .map_err(|e| client_crl_error(server, e))?;
    let count = lookup
        .load_crl_file(&temp.path, SslFiletype::PEM)
        .map_err(|e| client_crl_error(server, e))?;
    if count <= 0 {
        return Err(client_crl_error(server, "no CRL found"));
    }
    store
        .set_flags(X509VerifyFlags::CRL_CHECK)
        .map_err(|e| client_crl_error(server, e))?;
    Ok(())
}

#[cfg(feature = "tls-rustls")]
pub(crate) fn collect_client_crls(
    server: &str,
    client_crl: &str,
) -> Result<Vec<rustls_pki_types::CertificateRevocationListDer<'static>>> {
    use rustls_pki_types::CertificateRevocationListDer;
    use rustls_pki_types::pem::PemObject;

    let mut crls = Vec::new();
    for pem in load_crl_pems(server, client_crl)? {
        for crl in CertificateRevocationListDer::pem_slice_iter(&pem) {
            crls.push(crl.map_err(|e| client_crl_error(server, e))?);
        }
    }
    if crls.is_empty() {
        return Err(client_crl_error(server, "no CRL found"));
    }
    Ok(crls)
}

/// What is kept of the certificate a client showed, for the requests of
/// its connection: who it is for, and what tells it from any other.
///
/// `der` is a certificate the handshake has verified.
fn tls_client_cert(
    der: &[u8],
    fingerprint: &[u8],
) -> Option<Arc<TlsClientCert>> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let hex = |bytes: &[u8]| {
        bytes.iter().fold(
            String::with_capacity(bytes.len() * 2),
            |mut text, byte| {
                use std::fmt::Write;
                let _ = write!(text, "{byte:02x}");
                text
            },
        )
    };
    // Without the zero that DER puts in front of a number whose first
    // bit is set: the number as `openssl x509 -serial` prints it, which
    // is what a list of serials to refuse is made of.
    let serial = cert.raw_serial();
    let serial = &serial[serial
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(serial.len().saturating_sub(1))..];
    // Stored as an `Arc` of its own, so that a request takes a reference
    // and no copy.
    Some(Arc::new(TlsClientCert {
        subject: subject_text(cert.subject()),
        fingerprint: hex(fingerprint),
        serial: hex(serial),
    }))
}

/// The extension value stored on the connection's [`SslDigest`] once its
/// handshake finishes: the SNI, client certificate, and handshake security state.
fn tls_handshake_info(
    server_name: Option<&str>,
    client_cert: Option<Arc<TlsClientCert>>,
    state: TlsHandshakeState,
) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
    let server_name = server_name
        .filter(|name| !name.is_empty())
        .map(Arc::<str>::from);
    if server_name.is_none() && client_cert.is_none() && state.is_empty() {
        return None;
    }
    Some(Arc::new(TlsHandshakeInfo {
        server_name,
        client_cert,
        state,
    }))
}

/// The value of one part of a name, with what could be taken for the end
/// of it escaped the way RFC 4514 escapes it.
///
/// The subject goes into a header and into the access log as one string,
/// and whoever reads it there splits it again. Written as it is, an
/// organization called `x, CN=admin` reads as an organization and a
/// common name, and a line break in a value starts a line of the log that
/// no request made. A CA signs such a name without a second look when it
/// only checks what it is asked to check.
fn escape_name_value(value: &str) -> String {
    let mut text = String::with_capacity(value.len());
    let last = value.len().saturating_sub(1);
    for (index, c) in value.char_indices() {
        match c {
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=' => {
                text.push('\\');
                text.push(c);
            },
            '#' | ' ' if index == 0 => {
                text.push('\\');
                text.push(c);
            },
            ' ' if index == last => text.push_str("\\ "),
            c if c.is_control() => {
                use std::fmt::Write;
                let mut bytes = [0u8; 4];
                for byte in c.encode_utf8(&mut bytes).bytes() {
                    let _ = write!(text, "\\{byte:02X}");
                }
            },
            c => text.push(c),
        }
    }
    text
}

/// A name as one string: its parts in the order the certificate has
/// them, `O=Example, CN=device-42`, each value escaped.
fn subject_text(name: &x509_parser::x509::X509Name<'_>) -> String {
    use x509_parser::objects::{oid_registry, oid2abbrev};
    name.iter_rdn()
        .map(|rdn| {
            rdn.iter()
                .map(|attr| {
                    let key = oid2abbrev(attr.attr_type(), oid_registry())
                        .map(str::to_string)
                        .unwrap_or_else(|_| attr.attr_type().to_id_string());
                    // What is no text is written as its bytes, which is
                    // how RFC 4514 writes it.
                    let value = match attr.as_str() {
                        Ok(value) => escape_name_value(value),
                        Err(_) => attr.attr_value().data.iter().fold(
                            String::from("#"),
                            |mut text, byte| {
                                use std::fmt::Write;
                                let _ = write!(text, "{byte:02x}");
                                text
                            },
                        ),
                    };
                    format!("{key}={value}")
                })
                .collect::<Vec<_>>()
                .join("+")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The certificates a handshake was given, kept with it: OpenSSL goes on
/// with one of them, and the OCSP answer to staple is that one's.
#[cfg(feature = "openssl")]
type Applied = [Option<Arc<LoadedCertificate>>; 2];

/// How the certificates of a handshake are put with it and found again.
///
/// They are extra data of the `Ssl`, under an index whose type pingora
/// does not hand on (`openssl::ex_data::Index`): the two closures are made
/// where the index is, and it is never named.
#[cfg(feature = "openssl")]
struct AppliedData {
    set: SetApplied,
    get: GetApplied,
}

#[cfg(feature = "openssl")]
type SetApplied = Box<dyn Fn(&mut SslRef, Applied) + Send + Sync>;

#[cfg(feature = "openssl")]
type GetApplied =
    Box<dyn for<'a> Fn(&'a SslRef) -> Option<&'a Applied> + Send + Sync>;

#[cfg(feature = "openssl")]
static APPLIED: std::sync::LazyLock<Option<AppliedData>> =
    std::sync::LazyLock::new(|| {
        let index = Ssl::new_ex_index::<Applied>().ok()?;
        Some(AppliedData {
            set: Box::new(move |ssl, applied| ssl.set_ex_data(index, applied)),
            get: Box::new(move |ssl| ssl.ex_data(index)),
        })
    });

/// OCSP stapling under OpenSSL: a handshake whose client asks for the
/// status of the certificate is given the answer of the certificate it
/// goes on with, when there is one that has not run out.
#[cfg(feature = "openssl")]
fn set_status_callback(
    builder: &mut SslContextBuilder,
) -> std::result::Result<(), pingora::tls::error::ErrorStack> {
    builder.set_status_callback(|ssl| {
        let Some(data) = APPLIED.as_ref() else {
            return Ok(false);
        };
        let now = pingap_core::now_sec() as i64;
        let staple = (data.get)(ssl).and_then(|applied| {
            let chosen = ssl.certificate()?;
            applied
                .iter()
                .flatten()
                .find(|certificate| certificate.is_certificate(chosen))
                .and_then(|certificate| certificate.staple(now))
        });
        match staple {
            Some(staple) => ssl.set_ocsp_status(&staple.0).map(|_| true),
            None => Ok(false),
        }
    })
}

/// The OpenSSL protocol version named by a `tls_min_version` /
/// `tls_max_version` value. An unknown name is an error; it used to be
/// TLS 1.2 without a word.
#[cfg(feature = "openssl")]
fn convert_tls_version(version: Option<&str>) -> Result<Option<SslVersion>> {
    let Some(version) = version.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let ssl_version = match version.to_lowercase().as_str() {
        "tlsv1.1" => SslVersion::TLS1_1,
        "tlsv1.2" => SslVersion::TLS1_2,
        "tlsv1.3" => SslVersion::TLS1_3,
        _ => {
            return Err(Error::Invalid {
                category: "tls_version".to_string(),
                message: format!(
                    "tls version {version:?} is invalid, expected tlsv1.1, tlsv1.2 or tlsv1.3"
                ),
            });
        },
    };
    Ok(Some(ssl_version))
}

#[cfg(feature = "openssl")]
#[derive(Clone, Copy)]
struct AppliedPolicy {
    policy_token: TlsHandshakeState,
    is_require: bool,
    evaluated_sni_digest: Option<[u8; 32]>,
}

#[cfg(feature = "openssl")]
type SetAppliedPolicyFn = Box<dyn Fn(&mut SslRef, AppliedPolicy) + Send + Sync>;

#[cfg(feature = "openssl")]
type GetAppliedPolicyFn =
    Box<dyn Fn(&SslRef) -> Option<AppliedPolicy> + Send + Sync>;

#[cfg(feature = "openssl")]
struct AppliedPolicyData {
    set: SetAppliedPolicyFn,
    get: GetAppliedPolicyFn,
}

#[cfg(feature = "openssl")]
static APPLIED_POLICY: std::sync::LazyLock<Option<AppliedPolicyData>> =
    std::sync::LazyLock::new(|| {
        let index = Ssl::new_ex_index::<AppliedPolicy>().ok()?;
        Some(AppliedPolicyData {
            set: Box::new(move |ssl, applied| ssl.set_ex_data(index, applied)),
            get: Box::new(move |ssl| ssl.ex_data(index).copied()),
        })
    });

#[cfg(feature = "openssl")]
fn set_applied_policy(ssl: &mut SslRef, applied: AppliedPolicy) {
    if let Some(data) = APPLIED_POLICY.as_ref() {
        (data.set)(ssl, applied);
    }
}

#[cfg(feature = "openssl")]
fn get_applied_policy(ssl: &SslRef) -> Option<AppliedPolicy> {
    APPLIED_POLICY.as_ref().and_then(|data| (data.get)(ssl))
}

#[cfg(feature = "openssl")]
struct BaseTlsConfig {
    server_name: String,
    enabled_h2: bool,
    cipher_list: Option<String>,
    cipher_suites: Option<String>,
    min_version: Option<SslVersion>,
    max_version: Option<SslVersion>,
}

#[cfg(feature = "openssl")]
fn apply_base_tls_settings(
    builder: &mut SslContextBuilder,
    base: &BaseTlsConfig,
) -> Result<()> {
    let name = base.server_name.as_str();
    let invalid = |what: &str, e: &dyn std::fmt::Display| Error::Invalid {
        category: "new_tls_settings".to_string(),
        message: format!("server {name}: {what} fail: {e}"),
    };
    let enabled_h2 = base.enabled_h2;
    builder.set_alpn_select_callback(move |ssl, alpn_in| {
        select_alpn_protocol(ssl, alpn_in, enabled_h2)
    });
    if let Some(cipher_list) = &base.cipher_list {
        builder
            .set_cipher_list(cipher_list)
            .map_err(|e| invalid("set cipher list", &e))?;
    }
    if let Some(cipher_suites) = &base.cipher_suites {
        builder
            .set_ciphersuites(cipher_suites)
            .map_err(|e| invalid("set cipher suites", &e))?;
    }
    if let Some(version) = base.min_version {
        builder
            .set_min_proto_version(Some(version))
            .map_err(|e| invalid("set tls min proto version", &e))?;
        if version == SslVersion::TLS1_1 {
            builder.set_security_level(0);
            builder.clear_options(pingora::tls::ssl::SslOptions::NO_TLSV1_1);
        }
    }
    builder
        .set_max_proto_version(base.max_version)
        .map_err(|e| invalid("set tls max proto version", &e))?;
    set_status_callback(builder)
        .map_err(|e| invalid("set status callback", &e))?;
    Ok(())
}

#[cfg(feature = "openssl")]
const MAX_POLICY_CONTEXTS: usize = 64;

#[cfg(feature = "openssl")]
struct PolicyContextCache {
    base: BaseTlsConfig,
    provider: Arc<dyn CertificateProvider>,
    listener_auth: ListenerClientAuth,
    self_weak: std::sync::Weak<Self>,
    contexts: arc_swap::ArcSwap<AHashMap<TlsHandshakeState, SslContext>>,
    disabled_context: std::sync::OnceLock<SslContext>,
    acme_context: std::sync::OnceLock<SslContext>,
    build_lock: parking_lot::Mutex<()>,
}

#[cfg(feature = "openssl")]
fn install_client_hello_callback(
    builder: &mut SslContextBuilder,
    provider: Arc<dyn CertificateProvider>,
    listener_auth: ListenerClientAuth,
    cache: std::sync::Weak<PolicyContextCache>,
) {
    builder.set_client_hello_callback(move |ssl, _alert| {
        let Some(cache) = cache.upgrade() else {
            return Err(pingora::tls::error::ErrorStack::get());
        };
        if apply_sni_client_auth(provider.as_ref(), &listener_auth, &cache, ssl)
        {
            Ok(ClientHelloResponse::SUCCESS)
        } else {
            Err(pingora::tls::error::ErrorStack::get())
        }
    });
}

#[cfg(feature = "openssl")]
impl PolicyContextCache {
    fn new_arc(
        base: BaseTlsConfig,
        provider: Arc<dyn CertificateProvider>,
        listener_auth: ListenerClientAuth,
    ) -> Arc<Self> {
        Arc::new_cyclic(|self_weak| Self {
            base,
            provider,
            listener_auth,
            self_weak: self_weak.clone(),
            contexts: arc_swap::ArcSwap::from_pointee(AHashMap::new()),
            disabled_context: std::sync::OnceLock::new(),
            acme_context: std::sync::OnceLock::new(),
            build_lock: parking_lot::Mutex::new(()),
        })
    }

    fn build_context_with(
        &self,
        sid_ctx: &[u8],
        acme: bool,
    ) -> Result<SslContext> {
        let name = self.base.server_name.as_str();
        let invalid = |what: &str, e: &dyn std::fmt::Display| Error::Invalid {
            category: "new_tls_settings".to_string(),
            message: format!("server {name}: {what} fail: {e}"),
        };
        let mut acceptor =
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())
                .map_err(|e| invalid("new tls settings", &e))?;
        apply_base_tls_settings(&mut acceptor, &self.base)?;
        if acme {
            acceptor.set_options(SslOptions::NO_TICKET);
            let _ = acceptor.set_num_tickets(0);
        }
        acceptor
            .set_session_id_context(sid_ctx)
            .map_err(|e| client_ca_error(name, e))?;
        // Install the ClientHello callback on policy-switched contexts too so
        // an HRR second ClientHello re-evaluates SNI client authentication.
        install_client_hello_callback(
            &mut acceptor,
            self.provider.clone(),
            self.listener_auth.clone(),
            self.self_weak.clone(),
        );
        Ok(acceptor.build().into_context())
    }

    fn get_or_try_build_singleton(
        &self,
        slot: &std::sync::OnceLock<SslContext>,
        sid_ctx: &[u8],
        acme: bool,
    ) -> Result<SslContext> {
        if let Some(existing) = slot.get() {
            return Ok(existing.clone());
        }
        let _guard = self.build_lock.lock();
        if let Some(existing) = slot.get() {
            return Ok(existing.clone());
        }
        let ctx = self.build_context_with(sid_ctx, acme)?;
        let _ = slot.set(ctx.clone());
        Ok(ctx)
    }

    fn get_or_try_build_verify(
        &self,
        key: TlsHandshakeState,
        sid_ctx: &[u8],
    ) -> Result<SslContext> {
        if let Some(existing) = self.contexts.load().get(&key) {
            return Ok(existing.clone());
        }
        let _guard = self.build_lock.lock();
        let current = self.contexts.load();
        if let Some(existing) = current.get(&key) {
            return Ok(existing.clone());
        }
        let ctx = self.build_context_with(sid_ctx, false)?;
        let mut next = if current.len() >= MAX_POLICY_CONTEXTS {
            AHashMap::new()
        } else {
            (**current).clone()
        };
        next.insert(key, ctx.clone());
        self.contexts.store(Arc::new(next));
        Ok(ctx)
    }

    fn get_or_try_build(
        &self,
        policy: &ClientAuthPolicy,
    ) -> Result<SslContext> {
        match &policy.0 {
            ClientAuthPolicyInner::Disabled => self.get_or_try_build_singleton(
                &self.disabled_context,
                b"pingap:none",
                false,
            ),
            ClientAuthPolicyInner::Verify(auth) => self
                .get_or_try_build_verify(
                    auth.policy_token,
                    &auth.session_id_context,
                ),
        }
    }

    fn get_or_try_build_acme(&self) -> Result<SslContext> {
        self.get_or_try_build_singleton(
            &self.acme_context,
            b"pingap:acme",
            true,
        )
    }
}

#[cfg(feature = "openssl")]
fn apply_ssl_verify_policy(
    ssl: &mut SslRef,
    policy: &ClientAuthPolicy,
    evaluated_sni_digest: Option<[u8; 32]>,
) -> std::result::Result<(), pingora::tls::error::ErrorStack> {
    match &policy.0 {
        ClientAuthPolicyInner::Disabled => {
            ssl.set_verify(SslVerifyMode::NONE);
            set_applied_policy(
                ssl,
                AppliedPolicy {
                    policy_token: TlsHandshakeState::NONE,
                    is_require: false,
                    evaluated_sni_digest: None,
                },
            );
        },
        ClientAuthPolicyInner::Verify(auth) => {
            pingora::tls::ext::ssl_set_verify_cert_store(ssl, &auth.store)?;
            for ca in &auth.ca_certs {
                ssl.add_client_ca(ca)?;
            }
            ssl.set_verify(auth.verify_mode);
            set_applied_policy(
                ssl,
                AppliedPolicy {
                    policy_token: auth.policy_token,
                    is_require: auth.mode == ClientAuthMode::Require,
                    evaluated_sni_digest,
                },
            );
        },
    }
    Ok(())
}

#[cfg(feature = "openssl")]
fn parse_sni_extension(ext: &[u8]) -> Option<&str> {
    let list_len =
        usize::from(u16::from_be_bytes([*ext.first()?, *ext.get(1)?]));
    let mut rest = ext.get(2..2_usize.checked_add(list_len)?)?;
    while let [name_type, len_hi, len_lo, tail @ ..] = rest {
        let name_len = usize::from(u16::from_be_bytes([*len_hi, *len_lo]));
        let name = tail.get(..name_len)?;
        if *name_type == 0 {
            return std::str::from_utf8(name).ok();
        }
        rest = tail.get(name_len..)?;
    }
    None
}

#[cfg(feature = "openssl")]
fn client_hello_ext(ssl: &SslRef, ext_type: std::ffi::c_uint) -> Option<&[u8]> {
    let mut ext_ptr: *const std::ffi::c_uchar = std::ptr::null();
    let mut ext_len: usize = 0;
    let raw_ssl = std::ptr::from_ref(ssl)
        .cast::<pingora::tls::ssl_sys::SSL>()
        .cast_mut();
    // SAFETY: `SslRef` is a `foreign_types::ForeignTypeRef` whose address is
    // the live `SSL *` passed by OpenSSL into `client_hello_callback`. When
    // `SSL_client_hello_get0_ext` returns 1 with non-null/non-zero bounds, the
    // slice stays valid in OpenSSL's ClientHello buffer for the borrow of `ssl`.
    let ext = unsafe {
        if pingora::tls::ssl_sys::SSL_client_hello_get0_ext(
            raw_ssl,
            ext_type,
            &mut ext_ptr,
            &mut ext_len,
        ) != 1
            || ext_ptr.is_null()
            || ext_len == 0
        {
            return None;
        }
        std::slice::from_raw_parts(ext_ptr, ext_len)
    };
    Some(ext)
}

#[cfg(feature = "openssl")]
fn client_hello_sni(ssl: &SslRef) -> Option<&str> {
    const TLSEXT_TYPE_SERVER_NAME: std::ffi::c_uint = 0;
    client_hello_ext(ssl, TLSEXT_TYPE_SERVER_NAME).and_then(parse_sni_extension)
}

#[cfg(feature = "openssl")]
fn client_hello_is_acme_alpn_only(ssl: &SslRef) -> bool {
    const TLSEXT_TYPE_ALPN: std::ffi::c_uint = 16;
    let Some(ext) = client_hello_ext(ssl, TLSEXT_TYPE_ALPN) else {
        return false;
    };
    if ext.len() < 2 {
        return false;
    }
    let list_len = usize::from(u16::from_be_bytes([ext[0], ext[1]]));
    ext.len() == 2 + list_len && &ext[2..] == b"\x0aacme-tls/1"
}

#[cfg(feature = "openssl")]
fn can_skip_client_auth_switch(ssl: &SslRef) -> bool {
    APPLIED_POLICY.is_some() && get_applied_policy(ssl).is_none()
}

#[cfg(feature = "openssl")]
fn finish_client_hello_cert(
    provider: &dyn CertificateProvider,
    ssl: &mut SslRef,
    had_cert: bool,
) {
    if had_cert {
        apply_selected_certificates(provider, ssl);
    } else {
        // `SSL_set_SSL_CTX` resets `ssl->cert`, clearing Pingora's
        // `raw_cert_block` suspension hook installed by `start_accept`.
        pingora::tls::ext::suspend_when_need_ssl_cert(ssl);
    }
}

#[cfg(feature = "openssl")]
fn apply_acme_alpn_context(
    provider: &dyn CertificateProvider,
    cache: &PolicyContextCache,
    ssl: &mut SslRef,
) -> bool {
    let acme_ctx = match cache.get_or_try_build_acme() {
        Ok(ctx) => ctx,
        Err(err) => {
            error!(target: LOG_TARGET, error = %err, "build ACME context fail");
            return false;
        },
    };
    let had_cert = ssl.certificate().is_some();
    if let Err(err) = ssl.set_ssl_context(&acme_ctx) {
        error!(target: LOG_TARGET, error = %err, "switch ACME SSL context fail");
        return false;
    }
    mark_acme_alpn_session(ssl);
    finish_client_hello_cert(provider, ssl, had_cert);
    true
}

#[cfg(feature = "openssl")]
fn apply_resolved_client_auth(
    provider: &dyn CertificateProvider,
    listener_policy: &ClientAuthPolicy,
    cache: &PolicyContextCache,
    ssl: &mut SslRef,
) -> bool {
    let sni = client_hello_sni(ssl);
    let policy =
        crate::resolve_host_client_auth(provider, listener_policy, sni);
    if policy.is_disabled() && can_skip_client_auth_switch(ssl) {
        return true;
    }
    let evaluated_sni_digest = policy
        .is_verify()
        .then(|| normalize_sni_digest(sni))
        .flatten();
    let policy_ctx = match cache.get_or_try_build(&policy) {
        Ok(ctx) => ctx,
        Err(err) => {
            error!(target: LOG_TARGET, error = %err, "build SNI policy context fail");
            return false;
        },
    };
    let had_cert = ssl.certificate().is_some();
    if let Err(err) = ssl.set_ssl_context(&policy_ctx) {
        error!(target: LOG_TARGET, error = %err, "switch SNI SSL context fail");
        return false;
    }
    if let Err(err) =
        apply_ssl_verify_policy(ssl, &policy, evaluated_sni_digest)
    {
        error!(target: LOG_TARGET, error = %err, "apply SNI client auth policy fail");
        return false;
    }
    finish_client_hello_cert(provider, ssl, had_cert);
    true
}

#[cfg(feature = "openssl")]
fn apply_sni_client_auth(
    provider: &dyn CertificateProvider,
    listener_auth: &ListenerClientAuth,
    cache: &PolicyContextCache,
    ssl: &mut SslRef,
) -> bool {
    if client_hello_is_acme_alpn_only(ssl)
        && client_hello_sni(ssl).and_then(get_acme_alpn_cert).is_some()
    {
        return apply_acme_alpn_context(provider, cache, ssl);
    }
    let listener_policy = listener_auth.load();
    if listener_policy.is_disabled()
        && !provider.has_client_auth_overrides()
        && can_skip_client_auth_switch(ssl)
    {
        return true;
    }
    apply_resolved_client_auth(provider, &listener_policy, cache, ssl)
}

fn select_provider_certificates_for_handshake(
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
fn select_provider_certificates(
    provider: &dyn CertificateProvider,
    sni: &str,
) -> [Option<Arc<LoadedCertificate>>; 2] {
    let raw_sni = (sni != DEFAULT_SERVER_NAME).then_some(sni);
    select_provider_certificates_for_handshake(provider, raw_sni)
}

#[cfg(feature = "openssl")]
fn apply_selected_certificates(
    provider: &dyn CertificateProvider,
    ssl: &mut SslRef,
) {
    let raw_sni = ssl.servername(NameType::HOST_NAME);
    let sni = raw_sni.unwrap_or(DEFAULT_SERVER_NAME);
    if ssl.selected_alpn_protocol() == Some(ACME_TLS_ALPN_PROTOCOL)
        && let Some(challenge_cert) = get_acme_alpn_cert(sni)
    {
        debug!(
            target: LOG_TARGET,
            server_name = sni,
            "serving ACME TLS-ALPN-01 challenge certificate"
        );
        mark_acme_alpn_session(ssl);
        challenge_cert.apply(ssl);
        return;
    }
    debug!(
        target: LOG_TARGET,
        ssl = format!("{ssl:?}"),
        server_name = sni
    );
    // Both of them where the name has two: OpenSSL keeps one
    // certificate for each kind of key, each with its own chain, and
    // signs with the one the client can verify.
    let certificates =
        select_provider_certificates_for_handshake(provider, raw_sni);
    for certificate in certificates.iter().flatten() {
        certificate.apply(ssl);
    }
    // For the status callback, which comes when OpenSSL has settled
    // on one of them and the client asks for its OCSP answer.
    if let Some(data) = APPLIED.as_ref() {
        (data.set)(ssl, certificates);
    }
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

#[cfg(feature = "openssl")]
impl GlobalCertificate {
    /// The listener's TLS settings. A cipher list, cipher suite or protocol
    /// version OpenSSL rejects is an error here, so the server does not
    /// come up with settings other than the ones configured; it used to
    /// log the rejection and carry on with OpenSSL's defaults.
    pub fn new_tls_settings(
        &self,
        params: &TlsSettingParams,
    ) -> Result<TlsSettings> {
        let name = params.server_name.as_str();
        let invalid = |what: &str, e: &dyn std::fmt::Display| Error::Invalid {
            category: "new_tls_settings".to_string(),
            message: format!("server {name}: {what} fail: {e}"),
        };
        let listener_auth = self.resolve_listener_auth();
        let mut cb_cert = self.clone();
        cb_cert.listener_auth = Some(listener_auth.clone());
        let mut tls_settings = TlsSettings::with_callbacks(Box::new(cb_cert))
            .map_err(|e| invalid("new tls settings", &e))?;

        let min_version =
            convert_tls_version(params.tls_min_version.as_deref())?;
        let max_version =
            convert_tls_version(params.tls_max_version.as_deref())?;
        let base = BaseTlsConfig {
            server_name: params.server_name.clone(),
            enabled_h2: params.enabled_h2,
            cipher_list: params.cipher_list.clone(),
            cipher_suites: params.cipher_suites.clone(),
            min_version,
            max_version,
        };
        apply_base_tls_settings(&mut tls_settings, &base)?;
        tls_settings.set_verify(SslVerifyMode::NONE);
        tls_settings
            .set_session_id_context(b"pingap:none")
            .map_err(|e| client_ca_error(name, e))?;

        let cache = PolicyContextCache::new_arc(
            base,
            self.provider.clone(),
            listener_auth.clone(),
        );
        // Eagerly build the initial policy context so any OpenSSL error is
        // surfaced at startup/config check rather than on the first client.
        let _ = cache.get_or_try_build(&listener_auth.load())?;

        let cb_provider = self.provider.clone();
        let cb_listener_auth = listener_auth;
        let cb_cache = cache;
        // Run before OpenSSL's PSK extension check (`tls_parse_ctos_psk`) so
        // `SSL_set_SSL_CTX` updates `sid_ctx` before TLS 1.3 ticket lookup.
        // Keep the strong `Arc<PolicyContextCache>` anchored here so the weak
        // handles held by switched contexts stay alive with the acceptor.
        tls_settings.set_client_hello_callback(move |ssl, _alert| {
            if apply_sni_client_auth(
                cb_provider.as_ref(),
                &cb_listener_auth,
                &cb_cache,
                ssl,
            ) {
                Ok(ClientHelloResponse::SUCCESS)
            } else {
                Err(pingora::tls::error::ErrorStack::get())
            }
        });

        if let Some(min_version) = tls_settings.min_proto_version() {
            info!(
                target: LOG_TARGET,
                name,
                min_version = format!("{min_version:?}"),
                "tls proto"
            );
        }
        if let Some(max_version) = tls_settings.max_proto_version() {
            info!(
                target: LOG_TARGET,
                name,
                max_version = format!("{max_version:?}"),
                "tls proto"
            );
        }

        Ok(tls_settings)
    }
}

#[cfg(feature = "tls-rustls")]
impl GlobalCertificate {
    pub fn new_tls_settings(
        &self,
        params: &TlsSettingParams,
    ) -> Result<TlsSettings> {
        let name = params.server_name.clone();
        crate::install_default_crypto_provider();
        let listener_auth = self.resolve_listener_auth();
        let mut cb_cert = self.clone();
        cb_cert.listener_auth = Some(listener_auth.clone());
        let mut tls_settings = TlsSettings::with_callbacks(Box::new(cb_cert))
            .map_err(|e| Error::Invalid {
            category: "new_tls_settings".to_string(),
            message: e.to_string(),
        })?;
        tls_settings.set_cert_resolver(Arc::new(self.clone()));
        tls_settings.set_client_cert_verifier(Arc::new(
            super::client_auth::DynamicRustlsClientVerifier::new(listener_auth),
        ));
        if params.enabled_h2 {
            tls_settings.enable_h2();
        }
        // pingora's rustls listener fixes TLS 1.2 + 1.3 with rustls' default
        // cipher suites; say so rather than silently dropping the settings.
        for (setting, value) in [
            ("tls_cipher_list", &params.cipher_list),
            ("tls_ciphersuites", &params.cipher_suites),
            ("tls_min_version", &params.tls_min_version),
            ("tls_max_version", &params.tls_max_version),
        ] {
            if value.is_some() {
                warn!(
                    target: LOG_TARGET,
                    name,
                    setting,
                    "ignored with the rustls backend, which fixes TLS 1.2/1.3 and its default cipher suites"
                );
            }
        }
        Ok(tls_settings)
    }
}

#[cfg(feature = "openssl")]
#[async_trait]
impl pingora::listeners::TlsAccept for GlobalCertificate {
    async fn certificate_callback(&self, ssl: &mut SslRef) {
        apply_selected_certificates(self.provider.as_ref(), ssl);
    }

    /// Keeps the server name (SNI) and what a request is told of the
    /// client's certificate (on a server that asks for it, once verified).
    async fn handshake_complete_callback(
        &self,
        ssl: &SslRef,
    ) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        let server_name = ssl.servername(NameType::HOST_NAME);
        let client_cert = ssl.peer_certificate().and_then(|cert| {
            let der = cert.to_der().ok()?;
            let fingerprint = cert
                .digest(pingora::tls::hash::MessageDigest::sha256())
                .ok()?;
            tls_client_cert(&der, &fingerprint)
        });
        let applied = get_applied_policy(ssl);
        let state = if let Some(applied) = applied {
            if applied.policy_token.is_acme_alpn() {
                TlsHandshakeState::ACME_ALPN
            } else if !applied.policy_token.has_client_auth_policy()
                || (applied.is_require && client_cert.is_none())
                || applied.evaluated_sni_digest
                    != normalize_sni_digest(server_name)
            {
                TlsHandshakeState::NONE
            } else {
                applied
                    .policy_token
                    .with_client_cert_verified(client_cert.is_some())
            }
        } else {
            TlsHandshakeState::NONE
        };
        tls_handshake_info(server_name, client_cert, state)
    }
}

#[cfg(feature = "tls-rustls")]
fn evaluate_rustls_client_auth(
    policy: &ClientAuthPolicy,
    chain: Option<&[pingora::tls::CertificateDer<'static>]>,
) -> (Option<Arc<TlsClientCert>>, TlsHandshakeState) {
    let ClientAuthPolicyInner::Verify(compiled) = &policy.0 else {
        return (None, TlsHandshakeState::NONE);
    };
    let Some((end_entity, intermediates)) =
        chain.and_then(|certs| certs.split_first())
    else {
        let state = match compiled.mode {
            ClientAuthMode::Require => TlsHandshakeState::NONE,
            ClientAuthMode::Optional => compiled.policy_token,
        };
        return (None, state);
    };
    if compiled
        .verifier
        .verify_client_cert(
            end_entity,
            intermediates,
            rustls_pki_types::UnixTime::now(),
        )
        .is_err()
    {
        return (None, TlsHandshakeState::NONE);
    }
    let fingerprint = pingora::tls::hash_certificate(end_entity);
    let cert = tls_client_cert(end_entity.as_ref(), &fingerprint);
    if cert.is_none() {
        return (None, TlsHandshakeState::NONE);
    }
    (cert, compiled.policy_token.with_client_cert_verified(true))
}

/// With rustls the certificates come from the resolver below; what is
/// left for the callbacks is the server name (SNI) and the client's
/// certificate, once the handshake is done.
#[cfg(feature = "tls-rustls")]
#[async_trait]
impl pingora::listeners::TlsAccept for GlobalCertificate {
    async fn handshake_complete_callback(
        &self,
        tls: &pingora::protocols::tls::TlsRef,
    ) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        let server_name = tls.server_name();
        let policy = match &self.listener_auth {
            Some(auth) => {
                let listener_policy = auth.load();
                crate::resolve_host_client_auth(
                    self.provider.as_ref(),
                    &listener_policy,
                    server_name,
                )
            },
            None => ClientAuthPolicy::disabled(),
        };
        let (client_cert, state) =
            evaluate_rustls_client_auth(&policy, tls.peer_cert_chain_der());
        tls_handshake_info(server_name, client_cert, state)
    }
}

/// Whether the handshake of this client can be signed with `key`: the
/// client takes one of the key's signature schemes and, for what is below
/// TLS 1.3, where the cipher suite says what kind of key signs, offers a
/// suite that goes with it.
#[cfg(feature = "tls-rustls")]
fn is_usable_for(
    key: &pingora::tls::sign::CertifiedKey,
    client_hello: &pingora::tls::ClientHello<'_>,
) -> bool {
    if key
        .key
        .choose_scheme(client_hello.signature_schemes())
        .is_none()
    {
        return false;
    }
    let Some(provider) = pingora::tls::CryptoProvider::get_default() else {
        return true;
    };
    let algorithm = key.key.algorithm();
    let offered = client_hello.cipher_suites();
    provider.cipher_suites.iter().any(|suite| {
        suite.usable_for_signature_algorithm(algorithm)
            && offered.contains(&suite.suite())
    })
}

#[cfg(feature = "tls-rustls")]
impl pingora::tls::ResolvesServerCert for GlobalCertificate {
    fn resolve(
        &self,
        client_hello: pingora::tls::ClientHello<'_>,
    ) -> Option<Arc<pingora::tls::sign::CertifiedKey>> {
        let raw_sni = client_hello.server_name();
        debug!(
            target: LOG_TARGET,
            server_name = raw_sni.unwrap_or(DEFAULT_SERVER_NAME)
        );
        let [other, rsa] = select_provider_certificates_for_handshake(
            self.provider.as_ref(),
            raw_sni,
        )
        .map(|certificate| Some(certificate?.certified_key()));
        // Where the name has one of each kind of key: the one that is not
        // RSA for every client that can verify it, which is the cheaper
        // signature, and the RSA one for the rest. A client that can
        // verify neither is given the first, for the handshake to fail
        // the way it does with one certificate.
        match (other, rsa) {
            (Some(other), Some(rsa)) => {
                if !is_usable_for(&other, &client_hello)
                    && is_usable_for(&rsa, &client_hello)
                {
                    Some(rsa)
                } else {
                    Some(other)
                }
            },
            (other, rsa) => other.or(rsa),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lookup_certificates;
    use pingap_config::CertificateConf;
    use pretty_assertions::assert_eq;

    /// The certificate `name` is served with, where it has one.
    fn of(certs: &DynamicCertificates, name: &str) -> Arc<TlsCertificate> {
        lookup_certificates(certs, name).first().cloned().unwrap()
    }

    fn get_tls_pem() -> (String, String) {
        // spellchecker:off
        (
            r###"-----BEGIN CERTIFICATE-----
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
-----END CERTIFICATE-----"###
                .to_string(),
            r###"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC/l1vKVI9A0BGu
lP9Gfupl/omYfdy54ylh06ly249h559PQl2CnrtuDXt9Tml/JHYFZh3DK8cI2Yqo
t1g/H8nr2HBOJUUw5zCVVAmNvNLLyvmvZxIEwyxFoBmilEOc/LsuzsmL4AhPi+yF
SAvnl5HsAK4gml21RiZPMzH09MDQFQOSK3rPttMxoRuMOZyIgEN96lXiCgea/IEm
hgwiOcDCdMVEZGz9Ak13aKQWr3319Eg3NMNtEM/UrQqTr7NigUCIIyz2UQPKa7dG
aJZcFekg1H9K/wJe3Pb1FNXBOSPKIw49j32oF9plOLL5UKNzBMYo/K6zVrFEx9/j
GOA4F7A7AgMBAAECggEAWNDkx2XtxsDuAX2m3VpGdSPLS3rFURMCgwwpGEq6LEvA
qXB9gujswHbVkWBBPaR8ZcJR98EaknquccoUyaaF56Q9Y6yZZ7M07XS4vREUs06T
8wEX9Ec6BcjTOW/77BGpAGjyO7qOf7nA2oRsqF62Ua57CjglSryLU9nKxeCUZaEa
HWbpn/AVieddIBdCSK1ANFgXb1ySA3Rh2IaMggql1n2+gk2s4qyAScarNSz0PDps
v65iK1ZAABmQEItsklBE8XddIK0BE5ciaLShK+BLX/bnPjCle2QGdDOtbNKfn3Ab
8gMmY9q4/isO0i8njeNWtgrmOKpL8ETxbzCDGwqdEQKBgQDxe3nuxeDJSXUaj4Vl
LMJ+jln8AZTEegt5T0lm3kke4vJTyQAjwCtWrxB8xario5uWwf0Np/NvLvqJI7e4
+KIJF/5Vy15QngUHJ0c5D8Fm0DufWI9btuZDG3EYeqs4NRbc1Vu+QBziwZXvemkU
2hHwnVYn3lc2WKgiEXcLf2SAQwKBgQDLHAkc9JzWOnj6YIb/WWLGQxu7kVW6T3Fr
f+c4IZN9IhbjxrRilMG0Z/kQDX8dD2b3suOD+QjBZ1rJR34xDVGPPhbHx+3j+2rK
piUZLPAqk+vODHlx9ST9V7RklZnsitQpxZLI5OhylIKXkTk6I92jDUJNRF9ooeoV
zi2FHQasqQKBgFJg0g7PeEiSg51k+peyNkNgInhivbJtA/8FOkAaco1T1GEav65y
fxZaMGCwOgSI1aoPUVlYQyZZu2QPSDyUrQo3Ii94ahtMXOC82IIxysNdJAnO91DN
Sy33bZRxPHm3Oq5pJpv3WSNN8O06MCDJ57bSpbKCGfRTOEAu/xJwCgPrAoGBALtv
GN3WwvFTrpboA0yb8XIjNfGHMkSn0XQx6W+8VH5SuirjEU40FvnkRUzSF676qrwF
Ir6ET9cjCP3ccxDTSKPW2XDuCJOuTaPLZUrxVIUGUsKocl5+qu78Q+XaxNwsVZRi
1o176SLr+APlKZmExaEVuEzTvvQxD3Ol/A3udl1ZAoGBAKztzGZc2YG5nw62kJ8J
1XBrQG1rWuAMgrVbo/aDnPs04E31tPEOrZ2m7pKr/uGmf74OQeQrUaQ0+A5YZxrD
vmkKQHwfyX6cFGxuXwyCZa7q1E83qFNLPSZ0ZF8DHiJqeunLchxYm4uA4Y8BO1jK
aqcrKJfS+xaKWxXPiNlpBMG5
-----END PRIVATE KEY-----"###
                .to_string(),
        )
        // spellchecker:on
    }

    // A CA, and a certificate it issued to `O=Pingap Test, CN=test-client`.
    // spellchecker:off
    const CLIENT_CA: &str = "-----BEGIN CERTIFICATE-----\nMIIBiDCCAS2gAwIBAgIUPFcjdGbZUo9hlQgHujn4VpJ+Bn8wCgYIKoZIzj0EAwIw\nGTEXMBUGA1UEAwwOcGluZ2FwIHRlc3QgY2EwHhcNMjYxMDA3MDk0MzQyWhcNMzYx\nMDA0MDk0MzQyWjAZMRcwFQYDVQQDDA5waW5nYXAgdGVzdCBjYTBZMBMGByqGSM49\nAgEGCCqGSM49AwEHA0IABEZvQgSvXHdnKYjnIDH30XZhifq/sLXbRk8RAoL9AWMd\nVqqPTi9rXv3+oH+HesJxsE1QXYDE9IykyX3GcMeiMvKjUzBRMB0GA1UdDgQWBBTi\nKcHWkQmZqdsiHyjrgovGsqq12DAfBgNVHSMEGDAWgBTiKcHWkQmZqdsiHyjrgovG\nsqq12DAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kAMEYCIQDop5xPPcHB\n8M0GimlIbBfuVc6SkesW3MZiAeXHXOLhwgIhAPfmPP5CFvYZQisvjUuQz+VdTkwc\nFRoVRUyQmQTSRid3\n-----END CERTIFICATE-----";
    const CLIENT_CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBiTCCAS+gAwIBAgIUNClp5P/VCqYvyxD/pG2zGGDTQlEwCgYIKoZIzj0EAwIw\nGTEXMBUGA1UEAwwOcGluZ2FwIHRlc3QgY2EwHhcNMjYxMDA3MDk0MzQyWhcNMzYx\nMDA0MDk0MzQyWjAsMRQwEgYDVQQKDAtQaW5nYXAgVGVzdDEUMBIGA1UEAwwLdGVz\ndC1jbGllbnQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQP4q5L3ngZ+aX9Ii7v\nI7ySNugQuzvMBIkx0DvmW9IYtpSKfrRvP10t0xSwQU3Xv4wslFixRT4mTfQNVgJD\n52Ato0IwQDAdBgNVHQ4EFgQU1Z/2+9o7WTm1B5SiK6o3qGsoPgswHwYDVR0jBBgw\nFoAU4inB1pEJmanbIh8o64KLxrKqtdgwCgYIKoZIzj0EAwIDSAAwRQIhAL5oqSvF\n56C0NkEz2nIdK6Ni8UET4SqhR6RzAshJRDNwAiByIrZeLMG/rOHoUs81cXF5u+k/\nxOuznx6ERPEBpBhckQ==\n-----END CERTIFICATE-----";
    // spellchecker:on

    struct NoCertificates;

    impl CertificateProvider for NoCertificates {
        fn get(&self, _sni: &str) -> Option<Arc<TlsCertificate>> {
            None
        }
        fn list(&self) -> Arc<DynamicCertificates> {
            Arc::new(DynamicCertificates::default())
        }
        fn store(&self, _data: DynamicCertificates) {}
    }

    /// `tls_client_ca`: the settings of a listener that verifies its
    /// clients are made from a CA that reads, in both modes, and refused
    /// from one that does not.
    #[test]
    fn test_tls_settings_with_client_ca() {
        let settings = |client_ca: Option<&str>, optional: bool| {
            let policy = ClientAuthPolicy::from_listener(
                "web",
                client_ca,
                optional.then_some("optional"),
                None,
            )?;
            let certificates = GlobalCertificate::new(Arc::new(NoCertificates))
                .with_listener_auth(ListenerClientAuth::new(policy));
            certificates.new_tls_settings(&TlsSettingParams {
                server_name: "web".to_string(),
                ..Default::default()
            })
        };
        assert_eq!(true, settings(None, false).is_ok());
        assert_eq!(true, settings(Some(CLIENT_CA), false).is_ok());
        assert_eq!(true, settings(Some(CLIENT_CA), true).is_ok());
        // As base64, like the other certificates of a configuration.
        let encoded = pingap_util::base64_encode(CLIENT_CA);
        assert_eq!(true, settings(Some(&encoded), false).is_ok());

        for client_ca in ["not a certificate", "/pingap/not/there.pem"] {
            let message = settings(Some(client_ca), false)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert_eq!(
                true,
                message.contains("category: tls_client_ca")
                    && message.contains("server web: "),
                "{client_ca}: {message}"
            );
        }
    }

    /// What a request is told of the certificate a client showed.
    #[test]
    fn test_tls_client_cert() {
        let (_, pem) =
            x509_parser::pem::parse_x509_pem(CLIENT_CERT.as_bytes()).unwrap();
        let cert =
            tls_client_cert(&pem.contents, &[0xb5, 0x45, 0x0d, 0x00]).unwrap();
        assert_eq!("O=Pingap Test, CN=test-client", cert.subject);
        // The digest the handshake made of the certificate, in hex.
        assert_eq!("b5450d00", cert.fingerprint);
        assert_eq!("342969e4ffd50aa62fcb10ffa46db31860d34251", cert.serial);
        // What is no certificate gives nothing.
        assert_eq!(true, tls_client_cert(b"junk", &[1]).is_none());

        assert_eq!(
            true,
            tls_handshake_info(None, None, TlsHandshakeState::NONE).is_none()
        );
        assert_eq!(
            true,
            tls_handshake_info(Some(""), None, TlsHandshakeState::NONE)
                .is_none()
        );
        let acme_only =
            tls_handshake_info(None, None, TlsHandshakeState::ACME_ALPN)
                .unwrap();
        assert_eq!(
            TlsHandshakeState::ACME_ALPN,
            acme_only.downcast_ref::<TlsHandshakeInfo>().unwrap().state
        );
        let sample_token = TlsHandshakeState::from_policy_sha256([7; 32], true);
        let policy_only = tls_handshake_info(None, None, sample_token).unwrap();
        assert_eq!(
            sample_token,
            policy_only
                .downcast_ref::<TlsHandshakeInfo>()
                .unwrap()
                .state
        );
        let extension = tls_handshake_info(
            Some("a.example.com"),
            Some(cert.clone()),
            sample_token,
        )
        .unwrap();
        let info = extension.downcast_ref::<TlsHandshakeInfo>().unwrap();
        assert_eq!(Some("a.example.com"), info.server_name.as_deref());
        assert_eq!(Some(&cert), info.client_cert.as_ref());
        assert_eq!(sample_token, info.state);
        assert_eq!(false, info.state.is_acme_alpn());

        // A value can not pass for more parts of the name than it is, nor
        // for the start of another line.
        for (value, expected) in [
            ("device-42", "device-42"),
            ("x, CN=admin", "x\\, CN\\=admin"),
            ("a+b \"c\" <d>; e\\", "a\\+b \\\"c\\\" \\<d\\>\\; e\\\\"),
            ("line\nbreak\r", "line\\0Abreak\\0D"),
            (" padded ", "\\ padded\\ "),
            ("#hash", "\\#hash"),
            ("张三", "张三"),
            ("", ""),
        ] {
            assert_eq!(expected, escape_name_value(value), "{value:?}");
        }
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn test_convert_tls_version() {
        let convert = |value: &str| convert_tls_version(Some(value));
        assert_eq!(Some(SslVersion::TLS1_1), convert("tlsv1.1").unwrap());
        assert_eq!(Some(SslVersion::TLS1_2), convert("TLSv1.2").unwrap());
        assert_eq!(Some(SslVersion::TLS1_3), convert("tlsv1.3").unwrap());
        assert_eq!(None, convert("").unwrap());
        assert_eq!(None, convert_tls_version(None).unwrap());
        assert_eq!(
            "Invalid error, category: tls_version, tls version \"tlsv1.0\" is invalid, expected tlsv1.1, tlsv1.2 or tlsv1.3",
            convert("tlsv1.0").expect_err("error").to_string()
        );
    }

    /// A reload keeps the certificates whose configuration did not change
    /// and reports only the rebuilt ones.
    #[test]
    fn test_update_certificates_reuses_unchanged() {
        let (tls_cert, tls_key) = get_tls_pem();
        let conf = CertificateConf {
            tls_cert: Some(tls_cert),
            tls_key: Some(tls_key),
            domains: Some("a.example.com, b.example.com".to_string()),
            ..Default::default()
        };
        let configs = HashMap::from([("first".to_string(), conf.clone())]);
        let (certs, errors, updated) =
            update_certificates(&configs, &AHashMap::new());
        assert_eq!(true, errors.is_empty());
        assert_eq!(vec!["first".to_string()], updated);
        assert_eq!(2, certs.len());
        assert_eq!(
            true,
            Arc::ptr_eq(
                &of(&certs, "a.example.com"),
                &of(&certs, "b.example.com")
            )
        );

        // Same configuration: the same certificate object, nothing updated.
        let (again, errors, updated) = update_certificates(&configs, &certs);
        assert_eq!(true, errors.is_empty());
        assert_eq!(true, updated.is_empty());
        assert_eq!(
            true,
            Arc::ptr_eq(
                &of(&certs, "a.example.com"),
                &of(&again, "a.example.com")
            )
        );

        // A changed configuration is rebuilt; a broken one is reported and
        // left out.
        let mut changed = conf.clone();
        changed.is_default = Some(true);
        let configs = HashMap::from([
            ("first".to_string(), changed),
            (
                "broken".to_string(),
                CertificateConf {
                    tls_cert: Some("nope".to_string()),
                    tls_key: Some("nope".to_string()),
                    ..Default::default()
                },
            ),
        ]);
        let (next, errors, updated) = update_certificates(&configs, &again);
        assert_eq!(vec!["first".to_string()], updated);
        assert_eq!(1, errors.len());
        assert_eq!("broken", errors[0].0);
        assert_eq!(3, next.len());
        assert_eq!(
            false,
            Arc::ptr_eq(
                &of(&again, "a.example.com"),
                &of(&next, "a.example.com")
            )
        );
        // The certificate of the tests has an RSA key.
        assert_eq!(
            true,
            next.contains_key(&certificate_key(DEFAULT_SERVER_NAME, true))
        );
        assert_eq!(false, next.contains_key(DEFAULT_SERVER_NAME));
    }

    /// Regression: a certificate with the key of another one loaded and
    /// validated under OpenSSL, which only objects when the pair is put on
    /// a handshake - every handshake of its domains, then.
    #[test]
    fn test_key_has_to_be_the_one_of_the_certificate() {
        let (tls_cert, tls_key) = get_tls_pem();
        let other_key = rcgen::KeyPair::generate().unwrap().serialize_pem();
        let conf = |key: &str| CertificateConf {
            tls_cert: Some(tls_cert.clone()),
            tls_key: Some(key.to_string()),
            ..Default::default()
        };
        assert_eq!(true, TlsCertificate::try_from(&conf(&tls_key)).is_ok());
        let err = TlsCertificate::try_from(&conf(&other_key))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert_eq!(false, err.is_empty(), "a mismatched key was accepted");
    }

    /// Regression: an entry that failed to build was dropped from the
    /// store, so a bad upload took the domains of a working certificate
    /// off the air. The one that was serving stays.
    #[test]
    fn test_update_certificates_keeps_the_previous_one_on_failure() {
        let (tls_cert, tls_key) = get_tls_pem();
        let conf = CertificateConf {
            tls_cert: Some(tls_cert.clone()),
            tls_key: Some(tls_key),
            domains: Some("a.example.com".to_string()),
            ..Default::default()
        };
        let configs = HashMap::from([("site".to_string(), conf.clone())]);
        let (certs, errors, _) =
            update_certificates(&configs, &AHashMap::new());
        assert_eq!(true, errors.is_empty());

        let mut broken = conf;
        broken.tls_key =
            Some(rcgen::KeyPair::generate().unwrap().serialize_pem());
        // Changed along with the key; it is the old certificate that
        // stays, for the domains it had.
        broken.domains = Some("b.example.com".to_string());
        broken.is_default = Some(true);
        let configs = HashMap::from([("site".to_string(), broken)]);
        let (next, errors, updated) = update_certificates(&configs, &certs);
        assert_eq!(1, errors.len());
        assert_eq!("site", errors[0].0);
        assert_eq!(true, updated.is_empty());
        assert_eq!(
            true,
            Arc::ptr_eq(
                &of(&certs, "a.example.com"),
                &of(&next, "a.example.com")
            )
        );
        assert_eq!(1, next.len());
    }

    /// A certificate of `domains` signed by itself, with an RSA key or
    /// with an ECDSA one, as an entry of the configuration.
    fn new_conf(domains: &str, rsa: bool) -> CertificateConf {
        let key = if rsa {
            rcgen::KeyPair::generate_rsa_for(
                &rcgen::PKCS_RSA_SHA256,
                rcgen::RsaKeySize::_2048,
            )
        } else {
            rcgen::KeyPair::generate()
        }
        .unwrap();
        let names: Vec<String> =
            domains.split(',').map(str::to_string).collect();
        let cert = rcgen::CertificateParams::new(names)
            .unwrap()
            .self_signed(&key)
            .unwrap();
        CertificateConf {
            domains: Some(domains.to_string()),
            tls_cert: Some(cert.pem()),
            tls_key: Some(key.serialize_pem()),
            ..Default::default()
        }
    }

    fn names(pair: &crate::CertificatePair) -> Vec<&str> {
        pair.iter()
            .map(|cert| cert.name.as_deref().unwrap_or_default())
            .collect()
    }

    /// A domain is served with two certificates when their keys are of
    /// different kinds, and each level of the lookup - the name, its
    /// wildcard, the default - answers with the ones it has.
    #[test]
    fn test_two_certificates_for_one_domain() {
        let default_rsa = CertificateConf {
            is_default: Some(true),
            ..new_conf("fallback.test", true)
        };
        let default_ecdsa = CertificateConf {
            is_default: Some(true),
            ..new_conf("fallback.test", false)
        };
        let configs = HashMap::from([
            ("site-ecdsa".to_string(), new_conf("site.test", false)),
            ("site-rsa".to_string(), new_conf("site.test", true)),
            ("wild-ecdsa".to_string(), new_conf("*.site.test", false)),
            ("wild-rsa".to_string(), new_conf("*.site.test", true)),
            ("only-rsa".to_string(), new_conf("old.site.test", true)),
            ("default-rsa".to_string(), default_rsa),
            ("default-ecdsa".to_string(), default_ecdsa),
        ]);
        let (certs, errors, updated) =
            update_certificates(&configs, &AHashMap::new());
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        assert_eq!(7, updated.len());
        // site.test, *.site.test, fallback.test and the default twice
        // each, old.site.test once.
        assert_eq!(9, certs.len());

        // The one that is not RSA comes first.
        let pair = lookup_certificates(&certs, "site.test");
        assert_eq!(vec!["site-ecdsa", "site-rsa"], names(&pair));
        assert_eq!(false, pair.other.as_ref().unwrap().is_rsa());
        assert_eq!(true, pair.rsa.as_ref().unwrap().is_rsa());
        assert_eq!(
            "site-ecdsa",
            pair.first().unwrap().name.as_deref().unwrap()
        );

        // Without regard to the case the client wrote the name in.
        let pair = lookup_certificates(&certs, "SITE.Test");
        assert_eq!(vec!["site-ecdsa", "site-rsa"], names(&pair));

        let pair = lookup_certificates(&certs, "www.site.test");
        assert_eq!(vec!["wild-ecdsa", "wild-rsa"], names(&pair));

        // A name with a certificate of its own is served with that, and
        // not with the other kind from its wildcard as well.
        let pair = lookup_certificates(&certs, "old.site.test");
        assert_eq!(vec!["only-rsa"], names(&pair));
        assert_eq!(true, pair.other.is_none());

        for name in ["other.test", "*", "a.b.site.test"] {
            let pair = lookup_certificates(&certs, name);
            assert_eq!(
                vec!["default-ecdsa", "default-rsa"],
                names(&pair),
                "{name}"
            );
        }

        // Nothing for a name: nothing.
        let (certs, _, _) = update_certificates(
            &HashMap::from([(
                "site-rsa".to_string(),
                new_conf("site.test", true),
            )]),
            &AHashMap::new(),
        );
        assert_eq!(true, lookup_certificates(&certs, "other.test").is_empty());
        assert_eq!(
            vec!["site-rsa"],
            names(&lookup_certificates(&certs, "site.test"))
        );
    }

    /// Regression: of two certificates for one domain the one that served
    /// was whichever the map gave last, another one in every process. With
    /// keys of the same kind it is one of them, and the same every time.
    #[test]
    fn test_one_certificate_for_each_kind_of_key() {
        let acme = |conf: CertificateConf| CertificateConf {
            acme: Some("lets_encrypt".to_string()),
            ..conf
        };
        // Enough entries for the order of a map to differ.
        let mut configs = HashMap::new();
        for index in 0..8 {
            configs
                .insert(format!("ecdsa-{index}"), new_conf("dup.test", false));
        }
        configs.insert("rsa-b".to_string(), new_conf("dup.test", true));
        configs.insert("rsa-a".to_string(), acme(new_conf("dup.test", true)));
        configs.insert("rsa-c".to_string(), new_conf("dup.test", true));
        for _ in 0..4 {
            // A new map each time, with a new order.
            let configs: HashMap<_, _> = configs
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let (certs, errors, _) =
                update_certificates(&configs, &AHashMap::new());
            assert_eq!(true, errors.is_empty(), "{errors:?}");
            // Two of them serve the domain. The others are in the store
            // as well, under keys no client asks for: they are
            // configured, and are looked after like the rest.
            let serving = certs
                .keys()
                .filter(|key| !crate::is_unused_certificate_key(key))
                .count();
            assert_eq!(2, serving);
            assert_eq!(11, certs.len());
            let mut entries: Vec<_> = certs
                .values()
                .filter_map(|cert| cert.name.clone())
                .collect();
            entries.sort();
            entries.dedup();
            assert_eq!(11, entries.len());
            // The first by name, and of the RSA ones the first that is
            // not of ACME.
            assert_eq!(
                vec!["ecdsa-0", "rsa-b"],
                names(&lookup_certificates(&certs, "dup.test"))
            );
        }
    }

    /// Regression: `domains = "Example.com"` was a name no handshake asked
    /// for - the name of a client is in lower case, or is put there.
    #[test]
    fn test_domains_are_matched_without_regard_to_case() {
        let configs = HashMap::from([(
            "site".to_string(),
            CertificateConf {
                domains: Some("Case.Test, *.Case.Test,".to_string()),
                ..new_conf("case.test", false)
            },
        )]);
        let (certs, errors, _) =
            update_certificates(&configs, &AHashMap::new());
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        // The comma at the end names no third domain.
        assert_eq!(2, certs.len());

        // An entry that names none at all serves nothing, and is in the
        // store for whoever goes through the certificates there are.
        let configs = HashMap::from([(
            "nothing".to_string(),
            CertificateConf {
                domains: Some(" , ".to_string()),
                ..new_conf("none.test", false)
            },
        )]);
        let (none, errors, _) = update_certificates(&configs, &AHashMap::new());
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        assert_eq!(
            vec![crate::unused_certificate_key("nothing")],
            none.keys().cloned().collect::<Vec<_>>()
        );
        assert_eq!(true, lookup_certificates(&none, "none.test").is_empty());
        // Carried over as it is by the next update.
        let (again, _, updated) = update_certificates(&configs, &none);
        assert_eq!(true, updated.is_empty());
        assert_eq!(1, again.len());
        for name in ["case.test", "CASE.test", "www.case.test", "WWW.Case.Test"]
        {
            assert_eq!(
                vec!["site"],
                names(&lookup_certificates(&certs, name)),
                "{name}"
            );
        }
    }

    #[test]
    fn test_local_ca_certificate_loading_reuse_and_public_domain_rejection() {
        let ca_dir = tempfile::tempdir().unwrap();
        let configs = HashMap::from([(
            "dev".to_string(),
            CertificateConf {
                local_ca: Some(true),
                domains: Some(
                    "localhost, *.Dev.Test, 127.0.0.1, local.internal."
                        .to_string(),
                ),
                is_default: Some(true),
                ..Default::default()
            },
        )]);

        let (certs, errors, updated) = update_certificates_with_local_ca_dir(
            &configs,
            &AHashMap::new(),
            Some(ca_dir.path()),
        );
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        assert_eq!(vec!["dev".to_string()], updated);
        let cert = of(&certs, "localhost");
        assert_eq!(true, cert.is_ca);
        assert_eq!(true, cert.local_only);
        assert_eq!(
            vec!["dev"],
            names(&lookup_certificates(&certs, "api.dev.test"))
        );
        assert_eq!(
            vec!["dev"],
            names(&lookup_certificates(&certs, "127.0.0.1"))
        );
        assert_eq!(
            vec!["dev"],
            names(&lookup_certificates(&certs, "local.internal"))
        );

        // Unchanged local_ca config reuses the same Arc<TlsCertificate>.
        let (reused, errors, updated) = update_certificates_with_local_ca_dir(
            &configs,
            &certs,
            Some(ca_dir.path()),
        );
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        assert_eq!(true, updated.is_empty());
        assert_eq!(true, Arc::ptr_eq(&cert, &of(&reused, "localhost")));

        // GlobalCertificate selects leaf certs on local SNIs and refuses public SNIs
        // under both OpenSSL and rustls.
        let provider = Arc::new(Store(certs.clone()));
        let selected_local =
            select_provider_certificates(provider.as_ref(), "api.dev.test");
        assert_eq!(true, selected_local[0].is_some());
        let selected_public =
            select_provider_certificates(provider.as_ref(), "example.com");
        assert_eq!(true, selected_public[0].is_none());
        assert_eq!(true, selected_public[1].is_none());

        #[cfg(feature = "tls-rustls")]
        {
            let global = GlobalCertificate::new(provider.clone());
            let _settings = global
                .new_tls_settings(&TlsSettingParams {
                    server_name: "local-rustls".to_string(),
                    enabled_h2: true,
                    ..Default::default()
                })
                .unwrap();
        }
        #[cfg(feature = "openssl")]
        {
            let global = GlobalCertificate::new(provider);
            let _settings = global
                .new_tls_settings(&TlsSettingParams {
                    server_name: "local-openssl".to_string(),
                    enabled_h2: true,
                    ..Default::default()
                })
                .unwrap();
        }

        // Public domains, empty domains, and ACME combinations are rejected,
        // and the previous valid local_ca entry keeps serving.
        for bad_conf in [
            CertificateConf {
                local_ca: Some(true),
                domains: Some("example.com".to_string()),
                ..Default::default()
            },
            CertificateConf {
                local_ca: Some(true),
                domains: Some("localhost,8.8.8.8".to_string()),
                ..Default::default()
            },
            CertificateConf {
                local_ca: Some(true),
                domains: None,
                ..Default::default()
            },
            CertificateConf {
                local_ca: Some(true),
                domains: Some("localhost".to_string()),
                acme: Some("lets_encrypt".to_string()),
                ..Default::default()
            },
        ] {
            let bad_configs = HashMap::from([("dev".to_string(), bad_conf)]);
            let (kept, errors, updated) = update_certificates_with_local_ca_dir(
                &bad_configs,
                &certs,
                Some(ca_dir.path()),
            );
            assert_eq!(1, errors.len());
            assert_eq!("dev", errors[0].0);
            assert_eq!(true, updated.is_empty());
            assert_eq!(true, Arc::ptr_eq(&cert, &of(&kept, "localhost")));
        }

        // SNI-less IP literal handshakes (e.g. https://127.0.0.1) succeed
        // for both is_default=true and is_default=false when IP literals
        // are configured, and refuse when only DNS domains are configured.
        let sni_less_default = select_provider_certificates_for_handshake(
            &Store(certs.clone()),
            None,
        );
        assert_eq!(true, sni_less_default[0].is_some());

        let non_default_ip_configs = HashMap::from([(
            "ip_only".to_string(),
            CertificateConf {
                local_ca: Some(true),
                domains: Some("127.0.0.1, [::1]".to_string()),
                is_default: Some(false),
                ..Default::default()
            },
        )]);
        let (ip_certs, ip_errors, _) = update_certificates_with_local_ca_dir(
            &non_default_ip_configs,
            &AHashMap::new(),
            Some(ca_dir.path()),
        );
        assert_eq!(true, ip_errors.is_empty(), "{ip_errors:?}");
        let sni_less_non_default =
            select_provider_certificates_for_handshake(&Store(ip_certs), None);
        assert_eq!(true, sni_less_non_default[0].is_some());

        let dns_only_configs = HashMap::from([(
            "dns_only".to_string(),
            CertificateConf {
                local_ca: Some(true),
                domains: Some("localhost".to_string()),
                is_default: Some(true),
                ..Default::default()
            },
        )]);
        let (dns_certs, dns_errors, _) = update_certificates_with_local_ca_dir(
            &dns_only_configs,
            &AHashMap::new(),
            Some(ca_dir.path()),
        );
        assert_eq!(true, dns_errors.is_empty(), "{dns_errors:?}");
        let sni_less_dns_only =
            select_provider_certificates_for_handshake(&Store(dns_certs), None);
        assert_eq!(true, sni_less_dns_only[0].is_none());
    }

    /// A store as the binary keeps it: both certificates of a name.
    struct Store(DynamicCertificates);

    impl CertificateProvider for Store {
        fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>> {
            self.get_pair(sni).first().cloned()
        }
        fn get_pair(&self, sni: &str) -> crate::CertificatePair {
            lookup_certificates(&self.0, sni)
        }
        fn list(&self) -> Arc<DynamicCertificates> {
            Arc::new(self.0.clone())
        }
        fn store(&self, _data: DynamicCertificates) {}
    }

    /// The default certificates given, by kind of key.
    fn default_store(kinds: &[bool]) -> DynamicCertificates {
        let configs = kinds
            .iter()
            .map(|rsa| {
                let conf = CertificateConf {
                    is_default: Some(true),
                    ..new_conf("fallback.test", *rsa)
                };
                (format!("default-{rsa}"), conf)
            })
            .collect();
        let (certs, errors, _) =
            update_certificates(&configs, &AHashMap::new());
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        certs
    }

    /// A store with the default certificates given, by kind of key.
    fn default_certificates(kinds: &[bool]) -> GlobalCertificate {
        GlobalCertificate::new(Arc::new(Store(default_store(kinds))))
    }

    /// The answer of the responder about the certificate of
    /// `issued_store` with that kind of key.
    fn answer(rsa: bool) -> Vec<u8> {
        use crate::ocsp::tests::{GOOD, GOOD_RSA};
        pingap_util::base64_decode(if rsa { GOOD_RSA } else { GOOD }).unwrap()
    }

    /// Two default certificates a CA issued, one for each kind of key,
    /// with the certificate of the CA after them: the ones the responder
    /// of the OCSP tests answered about. OpenSSL staples an answer only
    /// to the certificate it is about, and to none that signed itself.
    fn issued_store() -> DynamicCertificates {
        use crate::ocsp::tests::{CA, LEAF, LEAF_KEY, RSA_LEAF, RSA_LEAF_KEY};
        let conf = |cert: &str, key: &str| CertificateConf {
            is_default: Some(true),
            tls_cert: Some(format!("{cert}\n{CA}")),
            tls_key: Some(key.to_string()),
            ocsp_stapling: Some(true),
            ..Default::default()
        };
        let configs = HashMap::from([
            ("ecdsa".to_string(), conf(LEAF, LEAF_KEY)),
            ("rsa".to_string(), conf(RSA_LEAF, RSA_LEAF_KEY)),
        ]);
        let (certs, errors, _) =
            update_certificates(&configs, &AHashMap::new());
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        certs
    }

    /// Gives every certificate of `certs` the OCSP answer for its kind of
    /// key, good for `lasts` seconds from now.
    fn staple(certs: &DynamicCertificates, lasts: i64) {
        let until = pingap_core::now_sec() as i64 + lasts;
        for cert in certs.values() {
            cert.certificate
                .as_ref()
                .unwrap()
                .set_staple(Some((answer(cert.is_rsa()), until)));
        }
    }

    /// OCSP stapling under OpenSSL: a client that asks for the status of
    /// the certificate gets the answer of the one the handshake went on
    /// with, of the two a name may have, and none once it has run out.
    #[cfg(feature = "openssl")]
    #[test]
    fn test_openssl_staples_the_answer_of_the_certificate() {
        use pingora::listeners::TlsAccept;
        use pingora::tls::ssl::{
            SslAcceptor, SslConnector, SslMethod, SslVerifyMode, StatusType,
        };
        use std::net::{TcpListener, TcpStream};

        // What a client that verifies `sigalgs` is stapled.
        let stapled = |certs: &DynamicCertificates, sigalgs: &str| {
            let certificates =
                GlobalCertificate::new(Arc::new(Store(certs.clone())));
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let mut acceptor =
                SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
            set_status_callback(&mut acceptor).unwrap();
            let acceptor = acceptor.build();
            let mut ssl = Ssl::new(acceptor.context()).unwrap();
            tokio_test::block_on(certificates.certificate_callback(&mut ssl));
            let server = std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let _ = ssl.accept(stream);
            });
            let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
            builder.set_verify(SslVerifyMode::NONE);
            builder.set_sigalgs_list(sigalgs).unwrap();
            // The answer is the client's to look at when it comes, in
            // the callback OpenSSL has for that.
            let answer = Arc::new(std::sync::Mutex::new(None));
            let seen = answer.clone();
            builder
                .set_status_callback(move |ssl| {
                    *seen.lock().unwrap() =
                        ssl.ocsp_status().map(<[u8]>::to_vec);
                    Ok(true)
                })
                .unwrap();
            let mut client = builder
                .build()
                .configure()
                .unwrap()
                .into_ssl("fallback.test")
                .unwrap();
            client.set_status_type(StatusType::OCSP).unwrap();
            client.connect(TcpStream::connect(addr).unwrap()).unwrap();
            server.join().unwrap();
            let mut seen = answer.lock().unwrap();
            seen.take()
        };
        const RSA_ONLY: &str = "RSA-PSS+SHA256:RSA+SHA256";
        const ECDSA_ONLY: &str = "ECDSA+SHA256";

        let certs = issued_store();
        // What to ask the responder is known for both.
        assert_eq!(true, certs.values().all(|cert| cert.ocsp.is_some()));
        // Nothing to staple yet.
        assert_eq!(None, stapled(&certs, ECDSA_ONLY));
        staple(&certs, 3600);
        assert_eq!(Some(answer(false)), stapled(&certs, ECDSA_ONLY));
        assert_eq!(Some(answer(true)), stapled(&certs, RSA_ONLY));
        // One that has run out is not sent.
        staple(&certs, -1);
        assert_eq!(None, stapled(&certs, ECDSA_ONLY));
        assert_eq!(None, stapled(&certs, RSA_ONLY));
        // And taken away.
        staple(&certs, 3600);
        for cert in certs.values() {
            cert.certificate.as_ref().unwrap().set_staple(None);
        }
        assert_eq!(None, stapled(&certs, RSA_ONLY));
    }

    /// With OpenSSL both certificates of a name are put on the handshake,
    /// which signs with the one its client can verify: the ECDSA one for
    /// a client that takes either, the RSA one for a client that takes
    /// nothing else.
    #[cfg(feature = "openssl")]
    #[test]
    fn test_openssl_signs_with_what_the_client_verifies() {
        use pingora::listeners::TlsAccept;
        use pingora::tls::pkey::Id;
        use pingora::tls::ssl::{
            Ssl, SslAcceptor, SslConnector, SslMethod, SslVerifyMode,
        };
        use std::net::{TcpListener, TcpStream};

        // The kind of key of the certificate a client is shown: one that
        // verifies `sigalgs` only, up to TLS 1.2 or 1.3. `None` when the
        // handshake fails.
        let handshake = |certificates: &GlobalCertificate,
                         sigalgs: Option<&str>,
                         tls12: bool| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            // The settings pingora makes a listener with.
            let acceptor =
                SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())
                    .unwrap()
                    .build();
            let mut ssl = Ssl::new(acceptor.context()).unwrap();
            // No name has been read yet: the default certificates.
            tokio_test::block_on(certificates.certificate_callback(&mut ssl));
            let server = std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let _ = ssl.accept(stream);
            });
            let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
            builder.set_verify(SslVerifyMode::NONE);
            if let Some(sigalgs) = sigalgs {
                builder.set_sigalgs_list(sigalgs).unwrap();
            }
            if tls12 {
                builder
                    .set_max_proto_version(Some(SslVersion::TLS1_2))
                    .unwrap();
            }
            let id = builder
                .build()
                .connect("fallback.test", TcpStream::connect(addr).unwrap())
                .ok()
                .and_then(|stream| stream.ssl().peer_certificate())
                .and_then(|cert| cert.public_key().ok())
                .map(|key| key.id());
            server.join().unwrap();
            id
        };
        const RSA_ONLY: &str = "RSA-PSS+SHA256:RSA+SHA256";
        const ECDSA_ONLY: &str = "ECDSA+SHA384:ECDSA+SHA256";

        let both = default_certificates(&[false, true]);
        for tls12 in [false, true] {
            assert_eq!(Some(Id::EC), handshake(&both, None, tls12), "{tls12}");
            assert_eq!(
                Some(Id::EC),
                handshake(&both, Some(ECDSA_ONLY), tls12),
                "{tls12}"
            );
            assert_eq!(
                Some(Id::RSA),
                handshake(&both, Some(RSA_ONLY), tls12),
                "{tls12}"
            );
        }

        // What it is with one certificate: a client that cannot verify it
        // has no handshake.
        let ecdsa = default_certificates(&[false]);
        assert_eq!(Some(Id::EC), handshake(&ecdsa, None, false));
        assert_eq!(None, handshake(&ecdsa, Some(RSA_ONLY), false));
        let rsa = default_certificates(&[true]);
        assert_eq!(Some(Id::RSA), handshake(&rsa, None, false));
        assert_eq!(None, handshake(&rsa, Some(ECDSA_ONLY), false));
    }

    /// With rustls the handshake is given one certificate, picked by what
    /// its client said it verifies: the ECDSA one for a client that takes
    /// either, the RSA one for a client that takes nothing else.
    #[cfg(feature = "tls-rustls")]
    #[test]
    fn test_rustls_resolves_what_the_client_verifies() {
        use pingora::tls::ResolvesServerCert;
        use rustls::client::danger::{
            HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
        };
        use rustls::crypto::CryptoProvider;
        use rustls::{
            SignatureAlgorithm, SignatureScheme, SupportedCipherSuite,
        };

        // A client that says it verifies these schemes.
        #[derive(Debug)]
        struct Verifies(Vec<SignatureScheme>);
        impl ServerCertVerifier for Verifies {
            fn verify_server_cert(
                &self,
                _end_entity: &rustls_pki_types::CertificateDer<'_>,
                _intermediates: &[rustls_pki_types::CertificateDer<'_>],
                _server_name: &rustls_pki_types::ServerName<'_>,
                _ocsp_response: &[u8],
                _now: rustls_pki_types::UnixTime,
            ) -> Result<ServerCertVerified, rustls::Error> {
                Ok(ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &rustls_pki_types::CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &rustls_pki_types::CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                self.0.clone()
            }
        }

        crate::install_default_crypto_provider();
        let provider = CryptoProvider::get_default().unwrap();
        const RSA: &[SignatureScheme] = &[
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
        ];
        const ECDSA: &[SignatureScheme] = &[
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ];
        let either = [ECDSA, RSA].concat();

        // Whether the certificate for a client is the RSA one: a client
        // that verifies `schemes` and, with `suites_of`, speaks TLS 1.2
        // with the cipher suites of that kind of key only.
        let resolve =
            |certificates: &GlobalCertificate,
             schemes: &[SignatureScheme],
             suites_of: Option<SignatureAlgorithm>| {
                let verifier = Arc::new(Verifies(schemes.to_vec()));
                let config = match suites_of {
                    Some(algorithm) => {
                        let mut provider = provider.as_ref().clone();
                        provider.cipher_suites.retain(|suite| {
                            matches!(suite, SupportedCipherSuite::Tls12(_))
                                && suite
                                    .usable_for_signature_algorithm(algorithm)
                        });
                        rustls::ClientConfig::builder_with_provider(Arc::new(
                            provider,
                        ))
                        .with_protocol_versions(&[&rustls::version::TLS12])
                        .unwrap()
                    },
                    None => rustls::ClientConfig::builder_with_provider(
                        Arc::clone(provider),
                    )
                    .with_safe_default_protocol_versions()
                    .unwrap(),
                }
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth();
                let mut client = rustls::ClientConnection::new(
                    Arc::new(config),
                    "fallback.test".try_into().unwrap(),
                )
                .unwrap();
                let mut hello = vec![];
                client.write_tls(&mut hello).unwrap();
                let mut acceptor = rustls::server::Acceptor::default();
                acceptor.read_tls(&mut hello.as_slice()).unwrap();
                let accepted = acceptor.accept().ok().flatten().unwrap();
                certificates
                    .resolve(accepted.client_hello())
                    .map(|key| key.key.algorithm() == SignatureAlgorithm::RSA)
            };

        let both = default_certificates(&[false, true]);
        assert_eq!(Some(false), resolve(&both, &either, None));
        assert_eq!(Some(false), resolve(&both, ECDSA, None));
        assert_eq!(Some(true), resolve(&both, RSA, None));
        // Below TLS 1.3 the cipher suite has to go with the key as well:
        // a client that verifies either but offers the suites of RSA
        // alone can not be served with the other.
        assert_eq!(
            Some(true),
            resolve(&both, &either, Some(SignatureAlgorithm::RSA))
        );
        assert_eq!(
            Some(false),
            resolve(&both, &either, Some(SignatureAlgorithm::ECDSA))
        );

        // One certificate is the answer for every client, as before.
        let ecdsa = default_certificates(&[false]);
        assert_eq!(Some(false), resolve(&ecdsa, &either, None));
        assert_eq!(Some(false), resolve(&ecdsa, RSA, None));
        let rsa = default_certificates(&[true]);
        assert_eq!(Some(true), resolve(&rsa, ECDSA, None));
        // And with both, a client that verifies neither gets the first.
        assert_eq!(
            Some(false),
            resolve(&both, &[SignatureScheme::ED25519], None)
        );
    }

    /// OCSP stapling under rustls: the certificate handed to a handshake
    /// has the answer with it while it holds, and rustls sends it to the
    /// clients that ask.
    #[cfg(feature = "tls-rustls")]
    #[test]
    fn test_rustls_staples_the_answer_of_the_certificate() {
        let certs = issued_store();
        // The answer that goes with each of the two certificates, the one
        // that is not RSA first.
        let answers = |certs: &DynamicCertificates| {
            lookup_certificates(certs, "ocsp.test")
                .iter()
                .map(|cert| {
                    let key =
                        cert.certificate.as_ref().unwrap().certified_key();
                    key.ocsp.clone()
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(vec![None, None], answers(&certs));
        staple(&certs, 3600);
        assert_eq!(
            vec![Some(answer(false)), Some(answer(true))],
            answers(&certs)
        );
        let now = pingap_core::now_sec() as i64;
        for cert in certs.values() {
            let certificate = cert.certificate.as_ref().unwrap();
            assert_eq!(true, certificate.has_staple(now));
            // The certificate and its key are the ones they were.
            assert_eq!(
                certificate.leaf_der().unwrap(),
                certificate.certified_key().cert[0].to_vec()
            );
        }
        // One that has run out is not sent.
        staple(&certs, -1);
        assert_eq!(vec![None, None], answers(&certs));
        staple(&certs, 3600);
        for cert in certs.values() {
            cert.certificate.as_ref().unwrap().set_staple(None);
        }
        assert_eq!(vec![None, None], answers(&certs));
    }

    /// What a CA entry serves is what it issues, an ECDSA certificate,
    /// whatever the key of the CA is.
    #[test]
    fn test_kind_of_key() {
        let rsa =
            TlsCertificate::try_from(&new_conf("kind.test", true)).unwrap();
        assert_eq!(true, rsa.is_rsa());
        let ecdsa =
            TlsCertificate::try_from(&new_conf("kind.test", false)).unwrap();
        assert_eq!(false, ecdsa.is_rsa());
        let ca = TlsCertificate {
            is_ca: true,
            ..rsa.clone()
        };
        assert_eq!(false, ca.is_rsa());
        assert_eq!(false, TlsCertificate::default().is_rsa());

        assert_eq!("a.test", certificate_key("a.test", false));
        assert_eq!(("a.test", false), split_certificate_key("a.test"));
        let key = certificate_key("a.test", true);
        assert_eq!(true, key != "a.test");
        assert_eq!(("a.test", true), split_certificate_key(&key));
    }

    #[test]
    fn test_parse_certificate() {
        let (tls_cert, tls_key) = get_tls_pem();
        let cert_info = CertificateConf {
            tls_cert: Some(tls_cert),
            tls_key: Some(tls_key),
            is_default: Some(true),
            ..Default::default()
        };
        let dynamic_certificate: TlsCertificate =
            (&cert_info).try_into().unwrap();
        let info = dynamic_certificate.info.unwrap_or_default();

        assert_eq!("pingap.io", dynamic_certificate.domains.join(","));
        assert_eq!(
            "O=mkcert development CA, OU=vicanso@tree, CN=mkcert vicanso@tree",
            info.issuer
        );
        assert_eq!(1720232616, info.not_before);
        assert_eq!(1791253416, info.not_after);
        assert_eq!(true, dynamic_certificate.certificate.is_some());
    }

    #[test]
    fn test_sni_matches_host() {
        use crate::sni_matches_host;

        let mut configs = HashMap::new();
        let mut wild = new_conf("*.example.com", false);
        wild.is_default = Some(true);
        configs.insert("wild".to_string(), wild);
        configs.insert(
            "specific".to_string(),
            new_conf("specific.example.com", false),
        );
        configs.insert(
            "san".to_string(),
            new_conf("one.san.test, two.san.test", false),
        );
        let mut ca = new_conf("*.ca.test", false);
        ca.is_ca = Some(true);
        configs.insert("ca".to_string(), ca);

        let (certs, errors) = parse_certificates(&configs);
        assert_eq!(true, errors.is_empty(), "{errors:?}");

        // Same name (case-insensitively, with or without root dot): always ok.
        assert_eq!(
            true,
            sni_matches_host(&certs, Some("a.example.com"), "a.example.com")
        );
        assert_eq!(
            true,
            sni_matches_host(&certs, Some("A.Example.COM"), "a.example.com.")
        );

        // Missing SNI or missing Host: refused.
        assert_eq!(false, sni_matches_host(&certs, None, "a.example.com"));
        assert_eq!(false, sni_matches_host(&certs, Some(""), "a.example.com"));
        assert_eq!(false, sni_matches_host(&certs, Some("a.example.com"), ""));

        // Two names covered by the same wildcard (neither has a specific cert): ok.
        assert_eq!(
            true,
            sni_matches_host(&certs, Some("a.example.com"), "b.example.com")
        );

        // Two names on the same SAN certificate: ok.
        assert_eq!(
            true,
            sni_matches_host(&certs, Some("one.san.test"), "two.san.test")
        );

        // Coalescing from wildcard to a host that has its own cert, or vice versa: 421.
        assert_eq!(
            false,
            sni_matches_host(
                &certs,
                Some("a.example.com"),
                "specific.example.com"
            )
        );
        assert_eq!(
            false,
            sni_matches_host(
                &certs,
                Some("specific.example.com"),
                "a.example.com"
            )
        );

        // Different certificates: 421.
        assert_eq!(
            false,
            sni_matches_host(&certs, Some("a.example.com"), "one.san.test")
        );

        // Unknown host must not pass merely because `wild` is `is_default = true`.
        assert_eq!(
            false,
            sni_matches_host(&certs, Some("a.example.com"), "other.org")
        );
        assert_eq!(
            false,
            sni_matches_host(&certs, Some("other.org"), "another.org")
        );

        // Dynamic CA mints per-SNI leaf certs, so two different hosts never share a cert.
        assert_eq!(
            true,
            sni_matches_host(&certs, Some("a.ca.test"), "a.ca.test")
        );
        assert_eq!(
            false,
            sni_matches_host(&certs, Some("a.ca.test"), "b.ca.test")
        );
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn test_acme_alpn_registry_and_wire_lookup() {
        let (cert_pem, key_pem) = get_tls_pem();
        let domain = "alpn-unit.example.test";
        set_acme_alpn_cert(domain, cert_pem.as_bytes(), key_pem.as_bytes())
            .unwrap();
        assert_eq!(
            true,
            get_acme_alpn_cert("ALPN-UNIT.EXAMPLE.TEST").is_some()
        );
        assert_eq!(
            true,
            get_acme_alpn_cert("ALPN-UNIT.EXAMPLE.TEST.").is_some()
        );
        assert_eq!(
            true,
            get_acme_alpn_cert("alpn-unit.example.test..").is_none()
        );

        let wire = b"\x02h2\x0aacme-tls/1\x08http/1.1";
        assert_eq!(
            Some(ACME_TLS_ALPN_PROTOCOL),
            find_alpn_protocol(wire, ACME_TLS_ALPN_PROTOCOL)
        );
        assert_eq!(
            None,
            find_alpn_protocol(b"\x02h2\x08http/1.1", ACME_TLS_ALPN_PROTOCOL)
        );

        remove_acme_alpn_cert(domain);
        assert_eq!(true, get_acme_alpn_cert(domain).is_none());

        set_acme_alpn_cert(
            "alpn-root.example.test.",
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
        )
        .unwrap();
        assert_eq!(
            true,
            get_acme_alpn_cert("alpn-root.example.test").is_some()
        );
        remove_acme_alpn_cert("alpn-root.example.test.");
        assert_eq!(
            true,
            get_acme_alpn_cert("alpn-root.example.test").is_none()
        );
    }

    #[cfg(feature = "openssl")]
    fn generate_self_signed_leaf(
        domain: &str,
        serial: u64,
    ) -> (String, String, Vec<u8>) {
        let mut params =
            rcgen::CertificateParams::new(vec![domain.to_string()]).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from(serial));
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let der = cert.der().to_vec();
        (cert.pem(), key.serialize_pem(), der)
    }

    #[cfg(feature = "openssl")]
    async fn run_alpn_loopback(
        acceptor: &pingora::tls::ssl::SslAcceptor,
        certificates: &GlobalCertificate,
        sni: &str,
        alpn_wire: &[u8],
    ) -> (Option<Vec<u8>>, Vec<u8>) {
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use pingora::protocols::tls::server::handshake_with_callback;
        use pingora::tls::ssl::{SslConnector, SslMethod, SslVerifyMode};

        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = acceptor.clone();
        let certs_cb = certificates.clone();
        let server = tokio::spawn(async move {
            let (tcp_stream, _) = listener.accept().await.unwrap();
            let _ = handshake_with_callback(
                &acceptor,
                L4Stream::from(tcp_stream),
                &certs_cb,
            )
            .await;
        });

        let sni = sni.to_string();
        let alpn_wire = alpn_wire.to_vec();
        let client = tokio::task::spawn_blocking(move || {
            let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
            builder.set_verify(SslVerifyMode::NONE);
            builder.set_alpn_protos(&alpn_wire).unwrap();
            let tcp = std::net::TcpStream::connect(addr).unwrap();
            let tls = builder.build().connect(&sni, tcp).unwrap();
            let selected =
                tls.ssl().selected_alpn_protocol().map(<[u8]>::to_vec);
            let der = tls.ssl().peer_certificate().unwrap().to_der().unwrap();
            (selected, der)
        })
        .await
        .unwrap();

        server.await.unwrap();
        client
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn test_openssl_acme_alpn_loopback_handshake() {
        use pingora::tls::ssl::{SslAcceptor, SslMethod};

        struct AcmeCertGuard(&'static str);
        impl Drop for AcmeCertGuard {
            fn drop(&mut self) {
                remove_acme_alpn_cert(self.0);
            }
        }

        const DOMAIN: &str = "alpn-live.example.test";
        let _guard = AcmeCertGuard(DOMAIN);

        let (regular_pem, regular_key, regular_der) =
            generate_self_signed_leaf(DOMAIN, 101);
        let (acme_pem, acme_key, acme_der) =
            generate_self_signed_leaf(DOMAIN, 202);
        assert_ne!(regular_der, acme_der);

        let configs = HashMap::from([(
            "regular".to_string(),
            CertificateConf {
                is_default: Some(true),
                tls_cert: Some(regular_pem),
                tls_key: Some(regular_key),
                ..Default::default()
            },
        )]);
        let (certs, errors) = parse_certificates(&configs);
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        let certificates = GlobalCertificate::new(Arc::new(Store(certs)));

        set_acme_alpn_cert(DOMAIN, acme_pem.as_bytes(), acme_key.as_bytes())
            .unwrap();
        let mut tls_settings = certificates
            .new_tls_settings(&TlsSettingParams {
                server_name: "web".to_string(),
                enabled_h2: true,
                ..Default::default()
            })
            .unwrap();
        let acceptor = std::mem::replace(
            &mut *tls_settings,
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap(),
        )
        .build();

        tokio_test::block_on(async {
            // `acme-tls/1` client for the registered domain receives the challenge cert.
            let (selected, der) = run_alpn_loopback(
                &acceptor,
                &certificates,
                DOMAIN,
                b"\x0aacme-tls/1",
            )
            .await;
            assert_eq!(Some(ACME_TLS_ALPN_PROTOCOL.to_vec()), selected);
            assert_eq!(acme_der, der);

            // Normal browser ALPN (`h2`, `http/1.1`) on the same listener gets the regular cert.
            let (selected, der) = run_alpn_loopback(
                &acceptor,
                &certificates,
                DOMAIN,
                b"\x02h2\x08http/1.1",
            )
            .await;
            assert_eq!(Some(b"h2".to_vec()), selected);
            assert_eq!(regular_der, der);

            // `acme-tls/1` for a domain without an active challenge falls back cleanly.
            let (selected, der) = run_alpn_loopback(
                &acceptor,
                &certificates,
                "other.example.test",
                b"\x0aacme-tls/1\x08http/1.1",
            )
            .await;
            assert_eq!(Some(b"http/1.1".to_vec()), selected);
            assert_eq!(regular_der, der);

            // Removing the ACME challenge stops serving it immediately.
            remove_acme_alpn_cert(DOMAIN);
            let (selected, der) = run_alpn_loopback(
                &acceptor,
                &certificates,
                DOMAIN,
                b"\x0aacme-tls/1\x08http/1.1",
            )
            .await;
            assert_eq!(Some(b"http/1.1".to_vec()), selected);
            assert_eq!(regular_der, der);
        });
    }

    struct MtlsCrlFixture {
        ca_pem: String,
        crl_pem: String,
        server_cert_pem: String,
        server_key_pem: String,
        valid_cert_pem: String,
        valid_key_pem: String,
        revoked_cert_pem: String,
        revoked_key_pem: String,
        untrusted_cert_pem: String,
        untrusted_key_pem: String,
    }

    fn sign_test_client(
        issuer: &rcgen::Issuer<'_, &rcgen::KeyPair>,
        cn: &str,
        serial: u64,
    ) -> (String, String) {
        let mut params =
            rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from(serial));
        params.extended_key_usages =
            vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, cn);
        params.distinguished_name = dn;
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn build_test_ca(cn: &str) -> (String, rcgen::KeyPair) {
        let mut ca_params =
            rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        ca_params.is_ca =
            rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        (ca_cert.pem(), ca_key)
    }

    fn build_mtls_crl_fixture() -> MtlsCrlFixture {
        let (ca_pem, ca_key) = build_test_ca("pingap-ca.test");
        let issuer = rcgen::Issuer::from_ca_cert_pem(&ca_pem, &ca_key).unwrap();

        let mut server_params =
            rcgen::CertificateParams::new(vec!["server.test".to_string()])
                .unwrap();
        server_params.extended_key_usages =
            vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let server_key = rcgen::KeyPair::generate().unwrap();
        let server_cert =
            server_params.signed_by(&server_key, &issuer).unwrap();

        let (valid_cert_pem, valid_key_pem) =
            sign_test_client(&issuer, "valid-client", 1001);
        let (revoked_cert_pem, revoked_key_pem) =
            sign_test_client(&issuer, "revoked-client", 1002);

        let (other_ca_pem, other_ca_key) = build_test_ca("untrusted-ca.test");
        let other_issuer =
            rcgen::Issuer::from_ca_cert_pem(&other_ca_pem, &other_ca_key)
                .unwrap();
        let (untrusted_cert_pem, untrusted_key_pem) =
            sign_test_client(&other_issuer, "untrusted-client", 2001);

        let now = time::OffsetDateTime::now_utc();
        let crl = rcgen::CertificateRevocationListParams {
            this_update: now - time::Duration::hours(1),
            next_update: now + time::Duration::hours(24),
            crl_number: rcgen::SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: vec![rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from(1002u64),
                revocation_time: now - time::Duration::minutes(5),
                reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                invalidity_date: None,
            }],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&issuer)
        .unwrap();

        MtlsCrlFixture {
            ca_pem,
            crl_pem: crl.pem().unwrap(),
            server_cert_pem: server_cert.pem(),
            server_key_pem: server_key.serialize_pem(),
            valid_cert_pem,
            valid_key_pem,
            revoked_cert_pem,
            revoked_key_pem,
            untrusted_cert_pem,
            untrusted_key_pem,
        }
    }

    #[test]
    fn test_tls_settings_with_client_crl_validation() {
        let fixture = build_mtls_crl_fixture();
        let make = |ca: Option<&str>, crl: Option<&str>| {
            let policy = ClientAuthPolicy::from_listener("web", ca, None, crl)?;
            let certificates = GlobalCertificate::new(Arc::new(NoCertificates))
                .with_listener_auth(ListenerClientAuth::new(policy));
            certificates.new_tls_settings(&TlsSettingParams {
                server_name: "web".to_string(),
                ..Default::default()
            })
        };

        // CRL without CA fails clearly.
        let err = make(None, Some(&fixture.crl_pem))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(err.contains("tls_client_crl needs tls_client_ca"), "{err}");

        // Valid CRL in inline PEM, base64, and file path forms succeeds.
        assert!(make(Some(&fixture.ca_pem), Some(&fixture.crl_pem)).is_ok());
        let encoded_crl = pingap_util::base64_encode(&fixture.crl_pem);
        assert!(make(Some(&fixture.ca_pem), Some(&encoded_crl)).is_ok());
        let crl_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(crl_file.path(), &fixture.crl_pem).unwrap();
        assert!(
            make(
                Some(&fixture.ca_pem),
                Some(&crl_file.path().to_string_lossy())
            )
            .is_ok()
        );

        // Non-CRL PEM, junk, and missing file path are rejected.
        let bad_der_crl =
            "-----BEGIN X509 CRL-----\nZm9v\n-----END X509 CRL-----\n";
        for bad in [
            fixture.ca_pem.as_str(),
            "not a crl",
            "/pingap/not/there-crl.pem",
            bad_der_crl,
        ] {
            let err = make(Some(&fixture.ca_pem), Some(bad))
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert!(
                err.contains("category: tls_client_crl")
                    && err.contains("server web: "),
                "{bad}: {err}"
            );
        }
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn test_openssl_mtls_crl_loopback_handshake() {
        use pingora::listeners::TlsAccept;
        use pingora::tls::pkey::PKey;
        use pingora::tls::ssl::{
            Ssl, SslAcceptor, SslConnector, SslMethod, SslVerifyMode,
        };
        use pingora::tls::x509::X509;
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};

        let fixture = build_mtls_crl_fixture();
        let configs = HashMap::from([(
            "server".to_string(),
            CertificateConf {
                is_default: Some(true),
                tls_cert: Some(fixture.server_cert_pem.clone()),
                tls_key: Some(fixture.server_key_pem.clone()),
                ..Default::default()
            },
        )]);
        let (certs, errors) = parse_certificates(&configs);
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        let store_provider = Arc::new(Store(certs));

        let run_handshake = |with_crl: bool,
                             optional: bool,
                             client_auth: Option<(&str, &str)>|
         -> bool {
            let policy = ClientAuthPolicy::from_listener(
                "web",
                Some(&fixture.ca_pem),
                optional.then_some("optional"),
                with_crl.then_some(fixture.crl_pem.as_str()),
            )
            .unwrap();
            let certificates = GlobalCertificate::new(Arc::clone(
                &store_provider,
            )
                as Arc<dyn CertificateProvider>)
            .with_listener_auth(ListenerClientAuth::new(policy));
            let mut tls_settings = certificates
                .new_tls_settings(&TlsSettingParams {
                    server_name: "web".to_string(),
                    ..Default::default()
                })
                .unwrap();
            let acceptor = std::mem::replace(
                &mut *tls_settings,
                SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap(),
            )
            .build();

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let certs_cb = certificates.clone();
            let server = std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let mut ssl = Ssl::new(acceptor.context()).unwrap();
                tokio_test::block_on(certs_cb.certificate_callback(&mut ssl));
                match ssl.accept(stream) {
                    Ok(mut tls) => {
                        let _ = tls.write_all(b"ok");
                        let _ = tls.flush();
                        true
                    },
                    Err(_) => false,
                }
            });

            let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
            builder.set_verify(SslVerifyMode::NONE);
            if let Some((cert_pem, key_pem)) = client_auth {
                let cert = X509::from_pem(cert_pem.as_bytes()).unwrap();
                let key =
                    PKey::private_key_from_pem(key_pem.as_bytes()).unwrap();
                builder.set_certificate(&cert).unwrap();
                builder.set_private_key(&key).unwrap();
            }
            let client_ok = match builder
                .build()
                .connect("server.test", TcpStream::connect(addr).unwrap())
            {
                Ok(mut tls) => {
                    let mut buf = [0u8; 2];
                    tls.read_exact(&mut buf).is_ok() && &buf == b"ok"
                },
                Err(_) => false,
            };
            let server_ok = server.join().unwrap();
            client_ok && server_ok
        };

        for with_crl in [true, false] {
            assert_eq!(
                true,
                run_handshake(
                    with_crl,
                    false,
                    Some((&fixture.valid_cert_pem, &fixture.valid_key_pem))
                )
            );
            assert_eq!(false, run_handshake(with_crl, false, None));
            assert_eq!(
                false,
                run_handshake(
                    with_crl,
                    false,
                    Some((
                        &fixture.untrusted_cert_pem,
                        &fixture.untrusted_key_pem
                    ))
                )
            );
            assert_eq!(
                true,
                run_handshake(
                    with_crl,
                    true,
                    Some((&fixture.valid_cert_pem, &fixture.valid_key_pem))
                )
            );
            assert_eq!(true, run_handshake(with_crl, true, None));
            assert_eq!(
                false,
                run_handshake(
                    with_crl,
                    true,
                    Some((
                        &fixture.untrusted_cert_pem,
                        &fixture.untrusted_key_pem
                    ))
                )
            );
        }
        assert_eq!(
            false,
            run_handshake(
                true,
                false,
                Some((&fixture.revoked_cert_pem, &fixture.revoked_key_pem))
            )
        );
        assert_eq!(
            false,
            run_handshake(
                true,
                true,
                Some((&fixture.revoked_cert_pem, &fixture.revoked_key_pem))
            )
        );
    }

    #[cfg(feature = "tls-rustls")]
    #[test]
    fn test_rustls_mtls_crl_loopback_handshake() {
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use pingora::tls::{ClientConfig, RootCertStore, TlsConnector};
        use rustls_pki_types::pem::PemObject;
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let fixture = build_mtls_crl_fixture();
        let configs = HashMap::from([(
            "server".to_string(),
            CertificateConf {
                is_default: Some(true),
                tls_cert: Some(fixture.server_cert_pem.clone()),
                tls_key: Some(fixture.server_key_pem.clone()),
                ..Default::default()
            },
        )]);
        let (certs, errors) = parse_certificates(&configs);
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        let store_provider = Arc::new(Store(certs));

        let run_handshake = |with_crl: bool,
                             optional: bool,
                             client_auth: Option<(&str, &str)>|
         -> bool {
            tokio_test::block_on(async {
                let policy = ClientAuthPolicy::from_listener(
                    "web",
                    Some(&fixture.ca_pem),
                    optional.then_some("optional"),
                    with_crl.then_some(fixture.crl_pem.as_str()),
                )
                .unwrap();
                let certificates =
                    GlobalCertificate::new(Arc::clone(&store_provider)
                        as Arc<dyn CertificateProvider>)
                    .with_listener_auth(ListenerClientAuth::new(policy));
                let tls_settings = certificates
                    .new_tls_settings(&TlsSettingParams {
                        server_name: "web".to_string(),
                        ..Default::default()
                    })
                    .unwrap();
                let acceptor = tls_settings.build();
                let listener =
                    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();

                let server = tokio::spawn(async move {
                    let (tcp_stream, _) = listener.accept().await.unwrap();
                    match acceptor
                        .tls_handshake(L4Stream::from(tcp_stream))
                        .await
                    {
                        Ok(mut tls) => {
                            let _ = tls.write_all(b"ok").await;
                            let _ = tls.flush().await;
                            true
                        },
                        Err(_) => false,
                    }
                });

                let mut roots = RootCertStore::empty();
                for cert in
                    CertificateDer::pem_slice_iter(fixture.ca_pem.as_bytes())
                {
                    roots.add(cert.unwrap()).unwrap();
                }
                let builder = ClientConfig::builder_with_provider(
                    crate::default_crypto_provider(),
                )
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots);
                let client_config = match client_auth {
                    Some((cert_pem, key_pem)) => {
                        let certs: Vec<CertificateDer<'static>> =
                            CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                                .map(|c| c.unwrap())
                                .collect();
                        let key =
                            PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
                                .unwrap();
                        builder.with_client_auth_cert(certs, key).unwrap()
                    },
                    None => builder.with_no_client_auth(),
                };

                let connector = TlsConnector::from(Arc::new(client_config));
                let stream =
                    tokio::net::TcpStream::connect(addr).await.unwrap();
                let server_name = ServerName::try_from("server.test").unwrap();
                let client_ok =
                    match connector.connect(server_name, stream).await {
                        Ok(mut tls) => {
                            let mut buf = [0u8; 2];
                            tls.read_exact(&mut buf).await.is_ok()
                                && &buf == b"ok"
                        },
                        Err(_) => false,
                    };
                let server_ok = server.await.unwrap();
                client_ok && server_ok
            })
        };

        for with_crl in [true, false] {
            assert_eq!(
                true,
                run_handshake(
                    with_crl,
                    false,
                    Some((&fixture.valid_cert_pem, &fixture.valid_key_pem))
                )
            );
            assert_eq!(false, run_handshake(with_crl, false, None));
            assert_eq!(
                false,
                run_handshake(
                    with_crl,
                    false,
                    Some((
                        &fixture.untrusted_cert_pem,
                        &fixture.untrusted_key_pem
                    ))
                )
            );
            assert_eq!(
                true,
                run_handshake(
                    with_crl,
                    true,
                    Some((&fixture.valid_cert_pem, &fixture.valid_key_pem))
                )
            );
            assert_eq!(true, run_handshake(with_crl, true, None));
            assert_eq!(
                false,
                run_handshake(
                    with_crl,
                    true,
                    Some((
                        &fixture.untrusted_cert_pem,
                        &fixture.untrusted_key_pem
                    ))
                )
            );
        }
        assert_eq!(
            false,
            run_handshake(
                true,
                false,
                Some((&fixture.revoked_cert_pem, &fixture.revoked_key_pem))
            )
        );
        assert_eq!(
            false,
            run_handshake(
                true,
                true,
                Some((&fixture.revoked_cert_pem, &fixture.revoked_key_pem))
            )
        );
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn test_parse_sni_extension() {
        // Valid ServerNameList: len=16, type=0, name_len=13, "a.example.com".
        let mut wire = Vec::new();
        wire.extend_from_slice(&16_u16.to_be_bytes());
        wire.push(0);
        wire.extend_from_slice(&13_u16.to_be_bytes());
        wire.extend_from_slice(b"a.example.com");
        assert_eq!(Some("a.example.com"), parse_sni_extension(&wire));

        assert_eq!(None, parse_sni_extension(&[]));
        assert_eq!(None, parse_sni_extension(&[0, 5, 0]));
        assert_eq!(None, parse_sni_extension(&[0, 2, 0, 5]));
        // Unknown name_type=1 only -> returns None cleanly.
        assert_eq!(None, parse_sni_extension(&[0, 4, 1, 0, 1, b'x']));
        // Invalid UTF-8 returns None.
        assert_eq!(None, parse_sni_extension(&[0, 4, 0, 0, 1, 0xff]));
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn test_openssl_per_sni_client_auth_resumption_acme_and_hot_reload() {
        use crate::{ClientAuthPolicy, ListenerClientAuth};
        use arc_swap::ArcSwap;
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use pingora::protocols::tls::server::handshake_with_callback;
        use pingora::tls::pkey::PKey;
        use pingora::tls::ssl::{
            SslAcceptor, SslConnector, SslMethod, SslSession,
            SslSessionCacheMode, SslVerifyMode, SslVersion,
        };
        use pingora::tls::x509::X509;
        use tokio::io::AsyncWriteExt;

        struct LiveStore(ArcSwap<DynamicCertificates>);
        impl CertificateProvider for LiveStore {
            fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>> {
                self.0.load().get(sni).cloned()
            }
            fn list(&self) -> Arc<DynamicCertificates> {
                self.0.load_full()
            }
            fn store(&self, data: DynamicCertificates) {
                self.0.store(Arc::new(data));
            }
        }

        let (ca_a, ca_a_key) = build_test_ca("ca-a.test");
        let issuer_a =
            rcgen::Issuer::from_ca_cert_pem(&ca_a, &ca_a_key).unwrap();
        let (client_a_valid, client_a_valid_key) =
            sign_test_client(&issuer_a, "client-a-valid", 1001);
        let now = time::OffsetDateTime::now_utc();
        let crl_a = rcgen::CertificateRevocationListParams {
            this_update: now - time::Duration::hours(1),
            next_update: now + time::Duration::hours(24),
            crl_number: rcgen::SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: vec![rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from(1001u64),
                revocation_time: now - time::Duration::minutes(5),
                reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                invalidity_date: None,
            }],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&issuer_a)
        .unwrap()
        .pem()
        .unwrap();

        let (ca_b, ca_b_key) = build_test_ca("ca-b.test");
        let issuer_b =
            rcgen::Issuer::from_ca_cert_pem(&ca_b, &ca_b_key).unwrap();
        let (client_b_valid, client_b_valid_key) =
            sign_test_client(&issuer_b, "client-b-valid", 2001);

        let leaf_conf = |domain: &str,
                         is_default: bool,
                         ca: Option<&str>,
                         auth: Option<&str>,
                         crl: Option<&str>| {
            let (cert, key, _) = generate_self_signed_leaf(domain, 10);
            CertificateConf {
                domains: (!is_default).then(|| domain.to_string()),
                is_default: is_default.then_some(true),
                tls_cert: Some(cert),
                tls_key: Some(key),
                tls_client_ca: ca.map(str::to_string),
                tls_client_auth: auth.map(str::to_string),
                tls_client_crl: crl.map(str::to_string),
                ..Default::default()
            }
        };

        let mut configs = HashMap::from([
            (
                "mtls-a".to_string(),
                leaf_conf(
                    "mtls-a.test",
                    false,
                    Some(&ca_a),
                    Some("require"),
                    None,
                ),
            ),
            (
                "mtls-b".to_string(),
                leaf_conf(
                    "mtls-b.test",
                    false,
                    Some(&ca_b),
                    Some("require"),
                    None,
                ),
            ),
            (
                "opt".to_string(),
                leaf_conf(
                    "opt.test",
                    false,
                    Some(&ca_a),
                    Some("optional"),
                    None,
                ),
            ),
            (
                "public".to_string(),
                leaf_conf("public.test", false, None, Some("none"), None),
            ),
            (
                "inherit".to_string(),
                leaf_conf("inherit.test", false, None, None, None),
            ),
            (
                "default".to_string(),
                leaf_conf("default.test", true, None, Some("none"), None),
            ),
        ]);
        let (initial_certs, errors) = parse_certificates(&configs);
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        let p_a = initial_certs["mtls-a.test"]
            .client_auth_override_token()
            .unwrap();
        let p_b = initial_certs["mtls-b.test"]
            .client_auth_override_token()
            .unwrap();
        let p_opt = initial_certs["opt.test"]
            .client_auth_override_token()
            .unwrap();
        assert_ne!(TlsHandshakeState::NONE, p_a);
        assert_ne!(TlsHandshakeState::NONE, p_b);
        assert_ne!(p_a, p_b);
        assert_ne!(p_a, p_opt);

        let provider =
            Arc::new(LiveStore(ArcSwap::from_pointee(initial_certs)));
        let listener_auth = ListenerClientAuth::new(
            ClientAuthPolicy::from_listener("web", Some(&ca_a), None, None)
                .unwrap(),
        );
        let p_listener = listener_auth.policy_token();
        assert_ne!(TlsHandshakeState::NONE, p_listener);

        let certificates = GlobalCertificate::new(provider.clone())
            .with_listener_auth(listener_auth.clone());
        let mut tls_settings = certificates
            .new_tls_settings(&TlsSettingParams {
                server_name: "web".to_string(),
                ..Default::default()
            })
            .unwrap();
        let acceptor = std::mem::replace(
            &mut *tls_settings,
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap(),
        )
        .build();

        let make_connector = |client_auth: Option<(&str, &str)>| {
            let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
            builder.set_verify(SslVerifyMode::NONE);
            builder
                .set_min_proto_version(Some(SslVersion::TLS1_3))
                .unwrap();
            builder
                .set_max_proto_version(Some(SslVersion::TLS1_3))
                .unwrap();
            if let Some((cert_pem, key_pem)) = client_auth {
                let cert = X509::from_pem(cert_pem.as_bytes()).unwrap();
                let key =
                    PKey::private_key_from_pem(key_pem.as_bytes()).unwrap();
                builder.set_certificate(&cert).unwrap();
                builder.set_private_key(&key).unwrap();
            }
            let captured = Arc::new(parking_lot::Mutex::new(None));
            builder.set_session_cache_mode(SslSessionCacheMode::CLIENT);
            let slot = Arc::clone(&captured);
            builder.set_new_session_callback(move |_, sess| {
                *slot.lock() = Some(sess);
            });
            (builder.build(), captured)
        };
        let (no_cert_connector, no_cert_slot) = make_connector(None);
        let (ca_a_connector, ca_a_slot) =
            make_connector(Some((&client_a_valid, &client_a_valid_key)));
        let (ca_b_connector, ca_b_slot) =
            make_connector(Some((&client_b_valid, &client_b_valid_key)));

        let connect = async |sni: Option<String>,
                             alpn: Option<&'static [u8]>,
                             client_pair: &(
            SslConnector,
            Arc<parking_lot::Mutex<Option<SslSession>>>,
        ),
                             resume_from: Option<SslSession>|
               -> (
            bool,
            Option<TlsHandshakeInfo>,
            Option<SslSession>,
            bool,
        ) {
            use std::io::Read;

            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let acceptor_srv = acceptor.clone();
            let certs_cb = certificates.clone();
            let server = tokio::spawn(async move {
                let (tcp_stream, _) = listener.accept().await.unwrap();
                match handshake_with_callback(
                    &acceptor_srv,
                    L4Stream::from(tcp_stream),
                    &certs_cb,
                )
                .await
                {
                    Ok(mut tls) => {
                        let srv_reused = tls.ssl().session_reused();
                        let info = tls.ssl_digest().and_then(|d| {
                            d.extension.get::<TlsHandshakeInfo>().cloned()
                        });
                        let _ = tls.write_all(b"ok").await;
                        let _ = tls.flush().await;
                        let _ = tls.shutdown().await;
                        tokio::time::sleep(std::time::Duration::from_millis(
                            10,
                        ))
                        .await;
                        (true, info, srv_reused)
                    },
                    Err(_) => (false, None, false),
                }
            });

            let connector = client_pair.0.clone();
            let slot = Arc::clone(&client_pair.1);
            *slot.lock() = None;
            let client_task = tokio::task::spawn_blocking(move || {
                let mut config = connector.configure().unwrap();
                if sni.is_none() {
                    config.set_use_server_name_indication(false);
                }
                let mut ssl = config
                    .into_ssl(sni.as_deref().unwrap_or("localhost"))
                    .unwrap();
                if let Some(proto) = alpn {
                    ssl.set_alpn_protos(proto).unwrap();
                }
                if let Some(sess) = resume_from {
                    // SAFETY: `sess` was produced by the same client SslConnector format.
                    unsafe {
                        ssl.set_session(&sess).unwrap();
                    }
                }
                let tcp = std::net::TcpStream::connect(addr).unwrap();
                let (client_ok, reused) = match ssl.connect(tcp) {
                    Ok(mut tls) => {
                        let reused = tls.ssl().session_reused();
                        let mut buf = [0u8; 2];
                        let ok =
                            tls.read_exact(&mut buf).is_ok() && &buf == b"ok";
                        let _ = tls.shutdown();
                        (ok, reused)
                    },
                    Err(_) => (false, false),
                };
                let sess = slot.lock().take();
                (client_ok, sess, reused)
            });

            let (srv_ok, info, srv_reused) = server.await.unwrap();
            let (cli_ok, sess, cli_reused) = client_task.await.unwrap();
            (srv_ok && cli_ok, info, sess, srv_reused && cli_reused)
        };

        let no_cert_client = (no_cert_connector, no_cert_slot);
        let ca_a_client = (ca_a_connector, ca_a_slot);
        let ca_b_client = (ca_b_connector, ca_b_slot);

        tokio_test::block_on(async {
            // 1. Per-SNI mTLS isolation on one live Acceptor.
            let (ok, info, _, _) =
                connect(Some("mtls-a.test".into()), None, &ca_a_client, None)
                    .await;
            assert_eq!(true, ok);
            let info = info.unwrap();
            assert_eq!(p_a, info.state.policy_commitment());
            assert_eq!(true, info.state.client_cert_verified());
            let (ok, _, _, _) =
                connect(Some("mtls-a.test".into()), None, &ca_b_client, None)
                    .await;
            assert_eq!(false, ok);
            let (ok, _, _, _) = connect(
                Some("mtls-a.test".into()),
                None,
                &no_cert_client,
                None,
            )
            .await;
            assert_eq!(false, ok);

            let (ok, info, _, _) =
                connect(Some("mtls-b.test".into()), None, &ca_b_client, None)
                    .await;
            assert_eq!(true, ok);
            assert_eq!(p_b, info.unwrap().state.policy_commitment());
            let (ok, _, _, _) =
                connect(Some("mtls-b.test".into()), None, &ca_a_client, None)
                    .await;
            assert_eq!(false, ok);

            // `optional`: accepts client with valid CA or no client cert, rejects wrong CA.
            let (ok, info, _, _) =
                connect(Some("opt.test".into()), None, &no_cert_client, None)
                    .await;
            assert_eq!(true, ok);
            let info = info.unwrap();
            assert_eq!(p_opt, info.state.policy_commitment());
            assert_eq!(false, info.state.client_cert_verified());
            assert_eq!(true, info.client_cert.is_none());
            let (ok, info, _, _) =
                connect(Some("opt.test".into()), None, &ca_a_client, None)
                    .await;
            assert_eq!(true, ok);
            let info = info.unwrap();
            assert_eq!(p_opt, info.state.policy_commitment());
            assert_eq!(true, info.state.client_cert_verified());
            assert_eq!(true, info.client_cert.is_some());
            let (ok, _, _, _) =
                connect(Some("opt.test".into()), None, &ca_b_client, None)
                    .await;
            assert_eq!(false, ok);

            // `public.test` (`"none"`) opts out of listener CA-A; omitted SNI hits `"*"` (`"none"`).
            let (ok, info, public_ticket, _) = connect(
                Some("public.test".into()),
                None,
                &no_cert_client,
                None,
            )
            .await;
            assert_eq!(true, ok);
            assert_eq!(
                TlsHandshakeState::NONE,
                info.map_or(TlsHandshakeState::NONE, |i| i.state)
            );
            let public_ticket = public_ticket.expect("public TLS 1.3 ticket");
            let (pub_ok, _, _, pub_reused) = connect(
                Some("public.test".into()),
                None,
                &no_cert_client,
                Some(public_ticket.clone()),
            )
            .await;
            assert_eq!((true, true), (pub_ok, pub_reused));

            let (ok, info, _, _) =
                connect(None, None, &no_cert_client, None).await;
            assert_eq!(true, ok);
            assert_eq!(
                TlsHandshakeState::NONE,
                info.map_or(TlsHandshakeState::NONE, |i| i.state)
            );

            // `inherit.test` inherits listener CA-A.
            let (ok, info, _, _) =
                connect(Some("inherit.test".into()), None, &ca_a_client, None)
                    .await;
            assert_eq!(true, ok);
            assert_eq!(p_listener, info.unwrap().state.policy_commitment());
            let (ok, _, _, _) =
                connect(Some("inherit.test".into()), None, &ca_b_client, None)
                    .await;
            assert_eq!(false, ok);

            // 2. TLS 1.3 session ticket isolation across SNI policies and CRL update.
            let (ok, _, _, _) = connect(
                Some("mtls-a.test".into()),
                None,
                &no_cert_client,
                Some(public_ticket),
            )
            .await;
            assert_eq!(false, ok);

            let (ok, _, mtls_ticket, _) =
                connect(Some("mtls-a.test".into()), None, &ca_a_client, None)
                    .await;
            assert_eq!(true, ok);
            let mtls_ticket = mtls_ticket.expect("mtls TLS 1.3 ticket");
            let (ok, _, _, reused) = connect(
                Some("mtls-a.test".into()),
                None,
                &ca_a_client,
                Some(mtls_ticket.clone()),
            )
            .await;
            assert_eq!((true, true), (ok, reused));

            // Update `mtls-a.test` with CRL revoking `client_a_valid`; old ticket is rejected!
            configs.insert(
                "mtls-a".to_string(),
                leaf_conf(
                    "mtls-a.test",
                    false,
                    Some(&ca_a),
                    Some("require"),
                    Some(&crl_a),
                ),
            );
            let (reloaded_certs, errors) = parse_certificates(&configs);
            assert_eq!(true, errors.is_empty(), "{errors:?}");
            provider.store(reloaded_certs);
            let (ok, _, _, _) = connect(
                Some("mtls-a.test".into()),
                None,
                &ca_a_client,
                Some(mtls_ticket),
            )
            .await;
            assert_eq!(false, ok);

            // 3. ACME `acme-tls/1` challenge succeeds without client cert under `require`.
            let (acme_cert, acme_key, _) =
                generate_self_signed_leaf("mtls-a.test", 99);
            set_acme_alpn_cert(
                "mtls-a.test",
                acme_cert.as_bytes(),
                acme_key.as_bytes(),
            )
            .unwrap();
            let (ok, info, _, _) = connect(
                Some("mtls-a.test".into()),
                Some(b"\x0aacme-tls/1"),
                &no_cert_client,
                None,
            )
            .await;
            remove_acme_alpn_cert("mtls-a.test");
            assert_eq!(true, ok);
            assert_eq!(
                TlsHandshakeState::ACME_ALPN,
                info.map_or(TlsHandshakeState::NONE, |i| i.state)
            );

            // 4. Live listener hot reload (`Require` -> `Optional` -> `CRL` -> `Disabled`).
            let opt_policy = ClientAuthPolicy::from_listener(
                "web",
                Some(&ca_a),
                Some("optional"),
                None,
            )
            .unwrap();
            let opt_token = opt_policy.policy_token();
            listener_auth.store(opt_policy);
            let (ok, info, _, _) = connect(
                Some("inherit.test".into()),
                None,
                &no_cert_client,
                None,
            )
            .await;
            assert_eq!(true, ok);
            assert_eq!(opt_token, info.unwrap().state);

            let crl_policy = ClientAuthPolicy::from_listener(
                "web",
                Some(&ca_a),
                None,
                Some(&crl_a),
            )
            .unwrap();
            listener_auth.store(crl_policy);
            let (ok, _, _, _) =
                connect(Some("inherit.test".into()), None, &ca_a_client, None)
                    .await;
            assert_eq!(false, ok);

            listener_auth.store(ClientAuthPolicy::disabled());
            let (ok, info, _, _) = connect(
                Some("inherit.test".into()),
                None,
                &no_cert_client,
                None,
            )
            .await;
            assert_eq!(true, ok);
            assert_eq!(
                TlsHandshakeState::NONE,
                info.map_or(TlsHandshakeState::NONE, |i| i.state)
            );
        });
    }

    #[cfg(feature = "tls-rustls")]
    #[test]
    fn test_rustls_listener_client_auth_hot_reload() {
        use crate::{ClientAuthPolicy, ListenerClientAuth};
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use pingora::tls::{ClientConfig, RootCertStore, TlsConnector};
        use rustls_pki_types::pem::PemObject;
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let fixture = build_mtls_crl_fixture();
        let configs = HashMap::from([(
            "server".to_string(),
            CertificateConf {
                is_default: Some(true),
                tls_cert: Some(fixture.server_cert_pem.clone()),
                tls_key: Some(fixture.server_key_pem.clone()),
                ..Default::default()
            },
        )]);
        let (certs, errors) = parse_certificates(&configs);
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        let listener_auth = ListenerClientAuth::disabled();
        let certificates = GlobalCertificate::new(Arc::new(Store(certs)))
            .with_listener_auth(listener_auth.clone());
        let tls_settings = certificates
            .new_tls_settings(&TlsSettingParams {
                server_name: "web".to_string(),
                ..Default::default()
            })
            .unwrap();
        let acceptor = Arc::new(tls_settings.build());

        tokio_test::block_on(async {
            let connect = async |client_auth: Option<(String, String)>|
                   -> (bool, TlsHandshakeState) {
                let listener =
                    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let acceptor = Arc::clone(&acceptor);
                let server = tokio::spawn(async move {
                    let (tcp_stream, _) = listener.accept().await.unwrap();
                    match acceptor
                        .tls_handshake(L4Stream::from(tcp_stream))
                        .await
                    {
                        Ok(mut tls) => {
                            let state = tls.ssl_digest().map_or(
                                TlsHandshakeState::NONE,
                                |d| {
                                    d.extension
                                        .get::<TlsHandshakeInfo>()
                                        .map_or(TlsHandshakeState::NONE, |i| {
                                            i.state
                                        })
                                },
                            );
                            let _ = tls.write_all(b"ok").await;
                            let _ = tls.flush().await;
                            (true, state)
                        },
                        Err(_) => (false, TlsHandshakeState::NONE),
                    }
                });

                let mut roots = RootCertStore::empty();
                for cert in
                    CertificateDer::pem_slice_iter(fixture.ca_pem.as_bytes())
                {
                    roots.add(cert.unwrap()).unwrap();
                }
                let builder = ClientConfig::builder_with_provider(
                    crate::default_crypto_provider(),
                )
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots);
                let client_config = match client_auth {
                    Some((cert_pem, key_pem)) => {
                        let certs: Vec<CertificateDer<'static>> =
                            CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                                .map(|c| c.unwrap())
                                .collect();
                        let key = PrivateKeyDer::from_pem_slice(
                            key_pem.as_bytes(),
                        )
                        .unwrap();
                        builder.with_client_auth_cert(certs, key).unwrap()
                    },
                    None => builder.with_no_client_auth(),
                };
                let connector = TlsConnector::from(Arc::new(client_config));
                let stream =
                    tokio::net::TcpStream::connect(addr).await.unwrap();
                let server_name = ServerName::try_from("server.test").unwrap();
                let client_ok =
                    match connector.connect(server_name, stream).await {
                        Ok(mut tls) => {
                            let mut buf = [0u8; 2];
                            tls.read_exact(&mut buf).await.is_ok()
                                && &buf == b"ok"
                        },
                        Err(_) => false,
                    };
                let (srv_ok, state) = server.await.unwrap();
                (client_ok && srv_ok, state)
            };

            let valid = Some((
                fixture.valid_cert_pem.clone(),
                fixture.valid_key_pem.clone(),
            ));
            let revoked = Some((
                fixture.revoked_cert_pem.clone(),
                fixture.revoked_key_pem.clone(),
            ));

            // 1. Starts Disabled -> allows unauthenticated client, NONE state.
            let (ok, state) = connect(None).await;
            assert_eq!((true, TlsHandshakeState::NONE), (ok, state));

            // 2. Reload -> Require(CA).
            let req_policy = ClientAuthPolicy::from_listener(
                "web",
                Some(&fixture.ca_pem),
                None,
                None,
            )
            .unwrap();
            let req_token = req_policy.policy_token();
            listener_auth.store(req_policy);
            assert_eq!(false, connect(None).await.0);
            assert_eq!(
                (true, req_token.with_client_cert_verified(true)),
                connect(valid.clone()).await
            );

            // 3. Reload -> Optional(CA).
            let opt_policy = ClientAuthPolicy::from_listener(
                "web",
                Some(&fixture.ca_pem),
                Some("optional"),
                None,
            )
            .unwrap();
            let opt_token = opt_policy.policy_token();
            listener_auth.store(opt_policy);
            assert_eq!((true, opt_token), connect(None).await);
            assert_eq!(
                (true, opt_token.with_client_cert_verified(true)),
                connect(valid.clone()).await
            );

            // 4. Reload -> Require(CA + CRL).
            let crl_policy = ClientAuthPolicy::from_listener(
                "web",
                Some(&fixture.ca_pem),
                None,
                Some(&fixture.crl_pem),
            )
            .unwrap();
            let crl_token = crl_policy.policy_token();
            listener_auth.store(crl_policy);
            assert_eq!(false, connect(revoked).await.0);
            assert_eq!(
                (true, crl_token.with_client_cert_verified(true)),
                connect(valid).await
            );

            // 5. Reload -> Disabled.
            listener_auth.store(ClientAuthPolicy::disabled());
            assert_eq!((true, TlsHandshakeState::NONE), connect(None).await);
        });
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn test_openssl_acme_alpn_ticket_does_not_resume_without_client_cert() {
        use crate::ListenerClientAuth;
        use arc_swap::ArcSwap;
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use pingora::protocols::tls::server::handshake_with_callback;
        use pingora::tls::ssl::{
            SslAcceptor, SslConnector, SslMethod, SslSession,
            SslSessionCacheMode, SslVerifyMode, SslVersion,
        };
        use tokio::io::AsyncWriteExt;

        struct LiveStore(ArcSwap<DynamicCertificates>);
        impl CertificateProvider for LiveStore {
            fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>> {
                self.0.load().get(sni).cloned()
            }
            fn list(&self) -> Arc<DynamicCertificates> {
                self.0.load_full()
            }
            fn store(&self, data: DynamicCertificates) {
                self.0.store(Arc::new(data));
            }
        }

        const DOMAIN: &str = "acme-mtls-ticket.test";
        let (ca_a, _ca_a_key) = build_test_ca("ca-a-acme.test");
        let (cert, key, _) = generate_self_signed_leaf(DOMAIN, 10);
        let (def_cert, def_key, _) =
            generate_self_signed_leaf("default-acme-mtls.test", 11);
        let configs = HashMap::from([
            (
                "mtls-acme".to_string(),
                CertificateConf {
                    domains: Some(DOMAIN.to_string()),
                    tls_cert: Some(cert),
                    tls_key: Some(key),
                    tls_client_ca: Some(ca_a),
                    tls_client_auth: Some("require".to_string()),
                    ..Default::default()
                },
            ),
            (
                "default".to_string(),
                CertificateConf {
                    is_default: Some(true),
                    tls_cert: Some(def_cert),
                    tls_key: Some(def_key),
                    tls_client_auth: Some("none".to_string()),
                    ..Default::default()
                },
            ),
        ]);
        let (initial_certs, errors) = parse_certificates(&configs);
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        let provider =
            Arc::new(LiveStore(ArcSwap::from_pointee(initial_certs)));
        let listener_auth = ListenerClientAuth::disabled();
        let certificates =
            GlobalCertificate::new(provider).with_listener_auth(listener_auth);
        let mut tls_settings = certificates
            .new_tls_settings(&TlsSettingParams {
                server_name: "web".to_string(),
                ..Default::default()
            })
            .unwrap();
        let acceptor = std::mem::replace(
            &mut *tls_settings,
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap(),
        )
        .build();

        let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
        builder.set_verify(SslVerifyMode::NONE);
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        builder
            .set_max_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        let captured = Arc::new(parking_lot::Mutex::new(None));
        builder.set_session_cache_mode(SslSessionCacheMode::CLIENT);
        let slot = Arc::clone(&captured);
        builder.set_new_session_callback(move |_, sess| {
            *slot.lock() = Some(sess);
        });
        let connector = builder.build();

        let connect = async |alpn: Option<&'static [u8]>,
                             resume_from: Option<SslSession>|
               -> (bool, Option<SslSession>) {
            use std::io::Read;

            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let acceptor_srv = acceptor.clone();
            let certs_cb = certificates.clone();
            let server = tokio::spawn(async move {
                let (tcp_stream, _) = listener.accept().await.unwrap();
                match handshake_with_callback(
                    &acceptor_srv,
                    L4Stream::from(tcp_stream),
                    &certs_cb,
                )
                .await
                {
                    Ok(mut tls) => {
                        let _ = tls.write_all(b"ok").await;
                        let _ = tls.flush().await;
                        let _ = tls.shutdown().await;
                        tokio::time::sleep(std::time::Duration::from_millis(
                            10,
                        ))
                        .await;
                        true
                    },
                    Err(_) => false,
                }
            });

            let connector = connector.clone();
            let slot = Arc::clone(&captured);
            *slot.lock() = None;
            let client_task = tokio::task::spawn_blocking(move || {
                let config = connector.configure().unwrap();
                let mut ssl = config.into_ssl(DOMAIN).unwrap();
                if let Some(proto) = alpn {
                    ssl.set_alpn_protos(proto).unwrap();
                }
                if let Some(sess) = resume_from {
                    // SAFETY: `sess` came from this same SslConnector.
                    unsafe {
                        ssl.set_session(&sess).unwrap();
                    }
                }
                let tcp = std::net::TcpStream::connect(addr).unwrap();
                let ok = match ssl.connect(tcp) {
                    Ok(mut tls) => {
                        let mut buf = [0u8; 2];
                        let ok =
                            tls.read_exact(&mut buf).is_ok() && &buf == b"ok";
                        let _ = tls.shutdown();
                        ok
                    },
                    Err(_) => false,
                };
                (ok, slot.lock().take())
            });

            let srv_ok = server.await.unwrap();
            let (cli_ok, sess) = client_task.await.unwrap();
            (srv_ok && cli_ok, sess)
        };

        tokio_test::block_on(async {
            let (acme_cert, acme_key, _) =
                generate_self_signed_leaf(DOMAIN, 99);
            set_acme_alpn_cert(
                DOMAIN,
                acme_cert.as_bytes(),
                acme_key.as_bytes(),
            )
            .unwrap();
            let (ok, acme_ticket) =
                connect(Some(b"\x0aacme-tls/1"), None).await;
            remove_acme_alpn_cert(DOMAIN);
            assert_eq!(true, ok);
            if let Some(ticket) = acme_ticket {
                let (resumed_ok, _) = connect(None, Some(ticket)).await;
                assert_eq!(
                    false, resumed_ok,
                    "acme-tls/1 ticket must not resume without client certificate"
                );
            }
        });
    }

    #[cfg(feature = "tls-rustls")]
    #[test]
    fn test_rustls_resumption_rechecks_reloaded_client_auth() {
        use crate::{ClientAuthPolicy, ListenerClientAuth};
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use pingora::tls::{ClientConfig, RootCertStore, TlsConnector};
        use rustls_pki_types::pem::PemObject;
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let fixture = build_mtls_crl_fixture();
        let configs = HashMap::from([(
            "server".to_string(),
            CertificateConf {
                is_default: Some(true),
                tls_cert: Some(fixture.server_cert_pem.clone()),
                tls_key: Some(fixture.server_key_pem.clone()),
                ..Default::default()
            },
        )]);
        let (certs, errors) = parse_certificates(&configs);
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        let listener_auth = ListenerClientAuth::disabled();
        let certificates = GlobalCertificate::new(Arc::new(Store(certs)))
            .with_listener_auth(listener_auth.clone());
        let tls_settings = certificates
            .new_tls_settings(&TlsSettingParams {
                server_name: "web".to_string(),
                ..Default::default()
            })
            .unwrap();
        let acceptor = Arc::new(tls_settings.build());

        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(fixture.ca_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let client_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(fixture.revoked_cert_pem.as_bytes())
                .map(|c| c.unwrap())
                .collect();
        let client_key =
            PrivateKeyDer::from_pem_slice(fixture.revoked_key_pem.as_bytes())
                .unwrap();
        let client_config = Arc::new(
            ClientConfig::builder_with_provider(
                crate::default_crypto_provider(),
            )
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(client_certs, client_key)
            .unwrap(),
        );
        let connector = TlsConnector::from(client_config);

        tokio_test::block_on(async {
            let connect = async || -> (bool, TlsHandshakeState) {
                let listener =
                    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let acceptor = Arc::clone(&acceptor);
                let server = tokio::spawn(async move {
                    let (tcp_stream, _) = listener.accept().await.unwrap();
                    match acceptor
                        .tls_handshake(L4Stream::from(tcp_stream))
                        .await
                    {
                        Ok(mut tls) => {
                            let state = tls.ssl_digest().map_or(
                                TlsHandshakeState::NONE,
                                |d| {
                                    d.extension
                                        .get::<TlsHandshakeInfo>()
                                        .map_or(TlsHandshakeState::NONE, |i| {
                                            i.state
                                        })
                                },
                            );
                            let _ = tls.write_all(b"ok").await;
                            let _ = tls.flush().await;
                            (true, state)
                        },
                        Err(_) => (false, TlsHandshakeState::NONE),
                    }
                });

                let stream =
                    tokio::net::TcpStream::connect(addr).await.unwrap();
                let server_name = ServerName::try_from("server.test").unwrap();
                let client_ok =
                    match connector.connect(server_name, stream).await {
                        Ok(mut tls) => {
                            let mut buf = [0u8; 2];
                            tls.read_exact(&mut buf).await.is_ok()
                                && &buf == b"ok"
                        },
                        Err(_) => false,
                    };
                let (srv_ok, state) = server.await.unwrap();
                (client_ok && srv_ok, state)
            };

            let req_policy = ClientAuthPolicy::from_listener(
                "web",
                Some(&fixture.ca_pem),
                None,
                None,
            )
            .unwrap();
            let req_token = req_policy.policy_token();
            listener_auth.store(req_policy);
            assert_eq!(
                (true, req_token.with_client_cert_verified(true)),
                connect().await
            );

            let crl_policy = ClientAuthPolicy::from_listener(
                "web",
                Some(&fixture.ca_pem),
                None,
                Some(&fixture.crl_pem),
            )
            .unwrap();
            let crl_token = crl_policy.policy_token();
            listener_auth.store(crl_policy);
            assert_ne!(
                (true, crl_token.with_client_cert_verified(true)),
                connect().await,
                "resumed rustls session bypassed CRL reload"
            );
        });
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn test_openssl_wildcard_vs_specific_per_sni_client_auth_ticket_and_crl_reload()
     {
        use arc_swap::ArcSwap;
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use pingora::protocols::tls::server::handshake_with_callback;
        use pingora::tls::pkey::PKey;
        use pingora::tls::ssl::{
            SslAcceptor, SslConnector, SslMethod, SslSession,
            SslSessionCacheMode, SslVerifyMode, SslVersion,
        };
        use pingora::tls::x509::X509;
        use tokio::io::AsyncWriteExt;

        struct LookupStore(ArcSwap<DynamicCertificates>);
        impl CertificateProvider for LookupStore {
            fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>> {
                self.get_pair(sni).first().cloned()
            }
            fn get_pair(&self, sni: &str) -> crate::CertificatePair {
                crate::lookup_certificates(&self.0.load(), sni)
            }
            fn list(&self) -> Arc<DynamicCertificates> {
                self.0.load_full()
            }
            fn store(&self, data: DynamicCertificates) {
                self.0.store(Arc::new(data));
            }
            fn has_client_auth_overrides(&self) -> bool {
                self.0
                    .load()
                    .values()
                    .any(|cert| cert.client_auth.is_some())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let (ca_wild, ca_wild_key) = build_test_ca("ca-wild.test");
        let issuer_wild =
            rcgen::Issuer::from_ca_cert_pem(&ca_wild, &ca_wild_key).unwrap();
        let (client_wild_pem, client_wild_key) =
            sign_test_client(&issuer_wild, "client-wild", 1001);

        let now = time::OffsetDateTime::now_utc();
        let make_crl = |crl_num: u64, revoked: Vec<u64>| {
            rcgen::CertificateRevocationListParams {
                this_update: now - time::Duration::hours(1),
                next_update: now + time::Duration::hours(24),
                crl_number: rcgen::SerialNumber::from(crl_num),
                issuing_distribution_point: None,
                revoked_certs: revoked
                    .into_iter()
                    .map(|serial| rcgen::RevokedCertParams {
                        serial_number: rcgen::SerialNumber::from(serial),
                        revocation_time: now - time::Duration::minutes(5),
                        reason_code: Some(
                            rcgen::RevocationReason::KeyCompromise,
                        ),
                        invalidity_date: None,
                    })
                    .collect(),
                key_identifier_method: rcgen::KeyIdMethod::Sha256,
            }
            .signed_by(&issuer_wild)
            .unwrap()
            .pem()
            .unwrap()
        };
        let crl_path = dir.path().join("wild.crl.pem");
        std::fs::write(&crl_path, make_crl(1, vec![])).unwrap();

        let (ca_admin, ca_admin_key) = build_test_ca("ca-admin.test");
        let issuer_admin =
            rcgen::Issuer::from_ca_cert_pem(&ca_admin, &ca_admin_key).unwrap();
        let (client_admin_pem, client_admin_key) =
            sign_test_client(&issuer_admin, "client-admin", 2001);

        let (wild_cert, wild_key, _) =
            generate_self_signed_leaf("*.example.com", 10);
        let (admin_cert, admin_key, _) =
            generate_self_signed_leaf("admin.example.com", 11);
        let (def_cert, def_key, _) =
            generate_self_signed_leaf("default.test", 12);

        let configs = HashMap::from([
            (
                "wild".to_string(),
                CertificateConf {
                    domains: Some("*.example.com".to_string()),
                    tls_cert: Some(wild_cert),
                    tls_key: Some(wild_key),
                    tls_client_ca: Some(ca_wild.clone()),
                    tls_client_auth: Some("require".to_string()),
                    tls_client_crl: Some(crl_path.to_string_lossy().into()),
                    ..Default::default()
                },
            ),
            (
                "admin".to_string(),
                CertificateConf {
                    domains: Some("admin.example.com".to_string()),
                    tls_cert: Some(admin_cert),
                    tls_key: Some(admin_key),
                    tls_client_ca: Some(ca_admin),
                    tls_client_auth: Some("require".to_string()),
                    ..Default::default()
                },
            ),
            (
                "default".to_string(),
                CertificateConf {
                    is_default: Some(true),
                    tls_cert: Some(def_cert),
                    tls_key: Some(def_key),
                    ..Default::default()
                },
            ),
        ]);

        let (initial_certs, errors) = parse_certificates(&configs);
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        let p_wild = initial_certs["*.example.com"]
            .client_auth_override_token()
            .unwrap();
        let p_admin = initial_certs["admin.example.com"]
            .client_auth_override_token()
            .unwrap();
        assert_ne!(TlsHandshakeState::NONE, p_wild);
        assert_ne!(TlsHandshakeState::NONE, p_admin);
        assert_ne!(p_wild, p_admin);

        let provider =
            Arc::new(LookupStore(ArcSwap::from_pointee(initial_certs)));
        assert_eq!(true, provider.has_client_auth_overrides());

        let certificates = GlobalCertificate::new(provider.clone());
        let mut tls_settings = certificates
            .new_tls_settings(&TlsSettingParams {
                server_name: "web".to_string(),
                ..Default::default()
            })
            .unwrap();
        let acceptor = std::mem::replace(
            &mut *tls_settings,
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap(),
        )
        .build();

        let make_connector = |client_auth: Option<(&str, &str)>| {
            let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
            builder.set_verify(SslVerifyMode::NONE);
            builder
                .set_min_proto_version(Some(SslVersion::TLS1_3))
                .unwrap();
            builder
                .set_max_proto_version(Some(SslVersion::TLS1_3))
                .unwrap();
            if let Some((cert_pem, key_pem)) = client_auth {
                let cert = X509::from_pem(cert_pem.as_bytes()).unwrap();
                let key =
                    PKey::private_key_from_pem(key_pem.as_bytes()).unwrap();
                builder.set_certificate(&cert).unwrap();
                builder.set_private_key(&key).unwrap();
            }
            let captured = Arc::new(parking_lot::Mutex::new(None));
            builder.set_session_cache_mode(SslSessionCacheMode::CLIENT);
            let slot = Arc::clone(&captured);
            builder.set_new_session_callback(move |_, sess| {
                *slot.lock() = Some(sess);
            });
            (builder.build(), captured)
        };
        let no_cert_client = make_connector(None);
        let wild_client =
            make_connector(Some((&client_wild_pem, &client_wild_key)));
        let admin_client =
            make_connector(Some((&client_admin_pem, &client_admin_key)));

        let connect = async |sni: &str,
                             client_pair: &(
            SslConnector,
            Arc<parking_lot::Mutex<Option<SslSession>>>,
        ),
                             resume_from: Option<SslSession>|
               -> (
            bool,
            Option<TlsHandshakeInfo>,
            Option<SslSession>,
            bool,
        ) {
            use std::io::Read;

            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let acceptor_srv = acceptor.clone();
            let certs_cb = certificates.clone();
            let server = tokio::spawn(async move {
                let (tcp_stream, _) = listener.accept().await.unwrap();
                match handshake_with_callback(
                    &acceptor_srv,
                    L4Stream::from(tcp_stream),
                    &certs_cb,
                )
                .await
                {
                    Ok(mut tls) => {
                        let srv_reused = tls.ssl().session_reused();
                        let info = tls.ssl_digest().and_then(|d| {
                            d.extension.get::<TlsHandshakeInfo>().cloned()
                        });
                        let _ = tls.write_all(b"ok").await;
                        let _ = tls.flush().await;
                        let _ = tls.shutdown().await;
                        tokio::time::sleep(std::time::Duration::from_millis(
                            10,
                        ))
                        .await;
                        (true, info, srv_reused)
                    },
                    Err(_) => (false, None, false),
                }
            });

            let connector = client_pair.0.clone();
            let slot = Arc::clone(&client_pair.1);
            *slot.lock() = None;
            let sni = sni.to_string();
            let client_task = tokio::task::spawn_blocking(move || {
                let config = connector.configure().unwrap();
                let mut ssl = config.into_ssl(&sni).unwrap();
                if let Some(sess) = resume_from {
                    // SAFETY: `sess` was created by the same SslConnector layout.
                    unsafe {
                        ssl.set_session(&sess).unwrap();
                    }
                }
                let tcp = std::net::TcpStream::connect(addr).unwrap();
                let (client_ok, reused) = match ssl.connect(tcp) {
                    Ok(mut tls) => {
                        let reused = tls.ssl().session_reused();
                        let mut buf = [0u8; 2];
                        let ok =
                            tls.read_exact(&mut buf).is_ok() && &buf == b"ok";
                        let _ = tls.shutdown();
                        (ok, reused)
                    },
                    Err(_) => (false, false),
                };
                let sess = slot.lock().take();
                (client_ok, sess, reused)
            });

            let (srv_ok, info, srv_reused) = server.await.unwrap();
            let (cli_ok, sess, cli_reused) = client_task.await.unwrap();
            (srv_ok && cli_ok, info, sess, srv_reused && cli_reused)
        };

        tokio_test::block_on(async {
            // 1. Wildcard (`app.example.com` -> `*.example.com`) vs specific (`admin.example.com`).
            let (ok, info, wild_ticket, _) =
                connect("app.example.com", &wild_client, None).await;
            assert_eq!(true, ok);
            assert_eq!(p_wild, info.unwrap().state.policy_commitment());
            let wild_ticket = wild_ticket.expect("TLS 1.3 wildcard ticket");

            let (ok, _, _, _) =
                connect("app.example.com", &admin_client, None).await;
            assert_eq!(false, ok);
            let (ok, _, _, _) =
                connect("app.example.com", &no_cert_client, None).await;
            assert_eq!(false, ok);

            let (ok, info, admin_ticket, _) =
                connect("admin.example.com", &admin_client, None).await;
            assert_eq!(true, ok);
            assert_eq!(p_admin, info.unwrap().state.policy_commitment());
            let admin_ticket = admin_ticket.expect("TLS 1.3 admin ticket");

            let (ok, _, _, _) =
                connect("admin.example.com", &wild_client, None).await;
            assert_eq!(false, ok);

            // 2. Same-SNI ticket resumes, whereas cross-SNI across the override MUST NOT resume.
            let (ok, _, _, reused) = connect(
                "app.example.com",
                &wild_client,
                Some(wild_ticket.clone()),
            )
            .await;
            assert_eq!((true, true), (ok, reused));

            let (ok, _, _, reused) = connect(
                "admin.example.com",
                &wild_client,
                Some(wild_ticket.clone()),
            )
            .await;
            assert_eq!((false, false), (ok, reused));

            let (ok, info, _, reused) = connect(
                "admin.example.com",
                &admin_client,
                Some(wild_ticket.clone()),
            )
            .await;
            assert_eq!((true, false), (ok, reused));
            assert_eq!(p_admin, info.unwrap().state.policy_commitment());

            let (ok, info, _, reused) =
                connect("app.example.com", &wild_client, Some(admin_ticket))
                    .await;
            assert_eq!((true, false), (ok, reused));
            assert_eq!(p_wild, info.unwrap().state.policy_commitment());

            // 3. Overwrite CRL file on disk to revoke client 1001 and reload store:
            //    fresh handshakes AND stale wildcard tickets fail while admin stays healthy.
            std::fs::write(&crl_path, make_crl(2, vec![1001])).unwrap();
            let (reloaded, reload_errs) = parse_certificates(&configs);
            assert_eq!(true, reload_errs.is_empty(), "{reload_errs:?}");
            let p_wild_reloaded = reloaded["*.example.com"]
                .client_auth_override_token()
                .unwrap();
            assert_ne!(p_wild, p_wild_reloaded);
            provider.store(reloaded);

            let (ok, _, _, _) =
                connect("app.example.com", &wild_client, None).await;
            assert_eq!(false, ok);
            let (ok, _, _, reused) =
                connect("app.example.com", &wild_client, Some(wild_ticket))
                    .await;
            assert_eq!((false, false), (ok, reused));

            let (ok, info, _, _) =
                connect("admin.example.com", &admin_client, None).await;
            assert_eq!(true, ok);
            assert_eq!(p_admin, info.unwrap().state.policy_commitment());
        });
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn test_openssl_non_mtls_fast_path_resumption_acme_hrr_and_hot_reload() {
        use crate::{ClientAuthPolicy, ListenerClientAuth};
        use arc_swap::ArcSwap;
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use pingora::protocols::tls::server::handshake_with_callback;
        use pingora::tls::pkey::PKey;
        use pingora::tls::ssl::{
            SslAcceptor, SslConnector, SslMethod, SslSession,
            SslSessionCacheMode, SslVerifyMode, SslVersion,
        };
        use pingora::tls::x509::X509;
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::AsyncWriteExt;

        struct FastStore {
            certs: ArcSwap<DynamicCertificates>,
            flip_to_require_on_first_override_check:
                Option<(ListenerClientAuth, ClientAuthPolicy, AtomicBool)>,
        }

        impl CertificateProvider for FastStore {
            fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>> {
                self.get_pair(sni).first().cloned()
            }
            fn get_pair(&self, sni: &str) -> crate::CertificatePair {
                crate::lookup_certificates(&self.certs.load(), sni)
            }
            fn list(&self) -> Arc<DynamicCertificates> {
                self.certs.load_full()
            }
            fn store(&self, data: DynamicCertificates) {
                self.certs.store(Arc::new(data));
            }
            fn has_client_auth_overrides(&self) -> bool {
                if let Some((auth, target, flipped)) =
                    &self.flip_to_require_on_first_override_check
                    && !flipped.swap(true, Ordering::AcqRel)
                {
                    auth.store(target.clone());
                }
                false
            }
        }

        struct AcmeGuard(&'static str);
        impl Drop for AcmeGuard {
            fn drop(&mut self) {
                remove_acme_alpn_cert(self.0);
            }
        }

        const FAST_DOMAIN: &str = "fast-path.example.test";
        let _acme_guard = AcmeGuard(FAST_DOMAIN);

        let (fast_pem, fast_key, fast_der) =
            generate_self_signed_leaf(FAST_DOMAIN, 301);
        let (def_pem, def_key, def_der) =
            generate_self_signed_leaf("default-fast.test", 302);
        let (acme_pem, acme_key, acme_der) =
            generate_self_signed_leaf(FAST_DOMAIN, 303);

        let configs = HashMap::from([
            (
                "fast".to_string(),
                CertificateConf {
                    domains: Some(FAST_DOMAIN.to_string()),
                    tls_cert: Some(fast_pem),
                    tls_key: Some(fast_key),
                    ..Default::default()
                },
            ),
            (
                "default".to_string(),
                CertificateConf {
                    is_default: Some(true),
                    tls_cert: Some(def_pem),
                    tls_key: Some(def_key),
                    ..Default::default()
                },
            ),
        ]);
        let (certs, errors) = parse_certificates(&configs);
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        let provider = Arc::new(FastStore {
            certs: ArcSwap::from_pointee(certs),
            flip_to_require_on_first_override_check: None,
        });
        assert_eq!(false, provider.has_client_auth_overrides());

        let (ca_pem, ca_key) = build_test_ca("fast-ca.test");
        let issuer = rcgen::Issuer::from_ca_cert_pem(&ca_pem, &ca_key).unwrap();
        let (client_pem, client_key) =
            sign_test_client(&issuer, "fast-client", 5001);

        let listener_auth = ListenerClientAuth::disabled();
        let certificates = GlobalCertificate::new(provider.clone())
            .with_listener_auth(listener_auth.clone());
        let mut tls_settings = certificates
            .new_tls_settings(&TlsSettingParams {
                server_name: "web".to_string(),
                enabled_h2: true,
                ..Default::default()
            })
            .unwrap();
        let acceptor = std::mem::replace(
            &mut *tls_settings,
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap(),
        )
        .build();

        let make_connector =
            |ver: SslVersion,
             client_auth: Option<(&str, &str)>,
             groups: Option<&str>| {
                let mut builder =
                    SslConnector::builder(SslMethod::tls()).unwrap();
                builder.set_verify(SslVerifyMode::NONE);
                builder.set_min_proto_version(Some(ver)).unwrap();
                builder.set_max_proto_version(Some(ver)).unwrap();
                if let Some(groups) = groups {
                    builder.set_groups_list(groups).unwrap();
                }
                if let Some((cert_pem, key_pem)) = client_auth {
                    let cert = X509::from_pem(cert_pem.as_bytes()).unwrap();
                    let key =
                        PKey::private_key_from_pem(key_pem.as_bytes()).unwrap();
                    builder.set_certificate(&cert).unwrap();
                    builder.set_private_key(&key).unwrap();
                }
                let captured = Arc::new(parking_lot::Mutex::new(None));
                builder.set_session_cache_mode(SslSessionCacheMode::CLIENT);
                let slot = Arc::clone(&captured);
                builder.set_new_session_callback(move |_, sess| {
                    *slot.lock() = Some(sess);
                });
                (builder.build(), captured)
            };

        let tls13_no_cert = make_connector(SslVersion::TLS1_3, None, None);
        let tls13_valid_cert = make_connector(
            SslVersion::TLS1_3,
            Some((&client_pem, &client_key)),
            None,
        );
        let tls12_no_cert = make_connector(SslVersion::TLS1_2, None, None);
        let tls13_hrr_client =
            make_connector(SslVersion::TLS1_3, None, Some("X25519:P-256"));

        struct HandshakeOutcome {
            ok: bool,
            info: Option<TlsHandshakeInfo>,
            session: Option<SslSession>,
            reused: bool,
            peer_cert_der: Vec<u8>,
            alpn: Option<Vec<u8>>,
            applied_present: bool,
        }

        let run_handshake = async |acceptor: &SslAcceptor,
                                   certs_cb: &GlobalCertificate,
                                   sni: &str,
                                   alpn: &'static [u8],
                                   client_pair: &(
            SslConnector,
            Arc<parking_lot::Mutex<Option<SslSession>>>,
        ),
                                   resume_from: Option<SslSession>|
               -> HandshakeOutcome {
            use std::io::Read;

            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let acceptor_srv = acceptor.clone();
            let certs_cb = certs_cb.clone();
            let server = tokio::spawn(async move {
                let (tcp_stream, _) = listener.accept().await.unwrap();
                match handshake_with_callback(
                    &acceptor_srv,
                    L4Stream::from(tcp_stream),
                    &certs_cb,
                )
                .await
                {
                    Ok(mut tls) => {
                        let srv_reused = tls.ssl().session_reused();
                        let applied_present =
                            get_applied_policy(tls.ssl()).is_some();
                        let info = tls.ssl_digest().and_then(|d| {
                            d.extension.get::<TlsHandshakeInfo>().cloned()
                        });
                        let _ = tls.write_all(b"ok").await;
                        let _ = tls.flush().await;
                        let _ = tls.shutdown().await;
                        tokio::time::sleep(std::time::Duration::from_millis(
                            10,
                        ))
                        .await;
                        (true, info, srv_reused, applied_present)
                    },
                    Err(_) => (false, None, false, false),
                }
            });

            let connector = client_pair.0.clone();
            let slot = Arc::clone(&client_pair.1);
            *slot.lock() = None;
            let sni = sni.to_string();
            let client_task = tokio::task::spawn_blocking(move || {
                let config = connector.configure().unwrap();
                let mut ssl = config.into_ssl(&sni).unwrap();
                ssl.set_alpn_protos(alpn).unwrap();
                if let Some(sess) = resume_from {
                    // SAFETY: `sess` was produced by the same client SslConnector format.
                    unsafe {
                        ssl.set_session(&sess).unwrap();
                    }
                }
                let tcp = std::net::TcpStream::connect(addr).unwrap();
                let (ok, reused, der, selected_alpn) = match ssl.connect(tcp) {
                    Ok(mut tls) => {
                        let reused = tls.ssl().session_reused();
                        let der = tls
                            .ssl()
                            .peer_certificate()
                            .and_then(|c| c.to_der().ok())
                            .unwrap_or_default();
                        let selected = tls
                            .ssl()
                            .selected_alpn_protocol()
                            .map(<[u8]>::to_vec);
                        let mut buf = [0u8; 2];
                        let ok =
                            tls.read_exact(&mut buf).is_ok() && &buf == b"ok";
                        let _ = tls.shutdown();
                        (ok, reused, der, selected)
                    },
                    Err(_) => (false, false, Vec::new(), None),
                };
                (ok, slot.lock().take(), reused, der, selected_alpn)
            });

            let (srv_ok, info, srv_reused, applied_present) =
                server.await.unwrap();
            let (cli_ok, session, cli_reused, peer_cert_der, alpn) =
                client_task.await.unwrap();
            HandshakeOutcome {
                ok: srv_ok && cli_ok,
                info,
                session,
                reused: srv_reused && cli_reused,
                peer_cert_der,
                alpn,
                applied_present,
            }
        };

        let req_policy =
            ClientAuthPolicy::from_listener("web", Some(&ca_pem), None, None)
                .unwrap();
        let req_token = req_policy.policy_token();
        let opt_policy = ClientAuthPolicy::from_listener(
            "web",
            Some(&ca_pem),
            Some("optional"),
            None,
        )
        .unwrap();
        let opt_token = opt_policy.policy_token();
        assert_ne!(TlsHandshakeState::NONE, req_token);
        assert_ne!(TlsHandshakeState::NONE, opt_token);

        tokio_test::block_on(async {
            // 1. TLS 1.3 fast path: skips set_applied_policy/set_ssl_context,
            //    selects SNI/default cert, negotiates h2, and resumes tickets.
            let out = run_handshake(
                &acceptor,
                &certificates,
                FAST_DOMAIN,
                b"\x02h2\x08http/1.1",
                &tls13_no_cert,
                None,
            )
            .await;
            assert_eq!(true, out.ok);
            assert_eq!(false, out.applied_present);
            assert_eq!(fast_der, out.peer_cert_der);
            assert_eq!(Some(b"h2".to_vec()), out.alpn);
            let info = out.info.unwrap();
            assert_eq!(Some(FAST_DOMAIN), info.server_name.as_deref());
            assert_eq!(TlsHandshakeState::NONE, info.state);
            let tls13_ticket = out.session.expect("fast path TLS 1.3 ticket");

            let resumed = run_handshake(
                &acceptor,
                &certificates,
                FAST_DOMAIN,
                b"\x02h2\x08http/1.1",
                &tls13_no_cert,
                Some(tls13_ticket.clone()),
            )
            .await;
            assert_eq!(
                (true, true, false),
                (resumed.ok, resumed.reused, resumed.applied_present)
            );
            assert_eq!(TlsHandshakeState::NONE, resumed.info.unwrap().state);

            let alt = run_handshake(
                &acceptor,
                &certificates,
                "alt.example.test",
                b"\x02h2\x08http/1.1",
                &tls13_no_cert,
                None,
            )
            .await;
            assert_eq!(true, alt.ok);
            assert_eq!(def_der, alt.peer_cert_der);
            assert_eq!(false, alt.applied_present);

            // 2. TLS 1.2 fast path + resumption.
            let tls12_first = run_handshake(
                &acceptor,
                &certificates,
                FAST_DOMAIN,
                b"\x08http/1.1",
                &tls12_no_cert,
                None,
            )
            .await;
            assert_eq!(true, tls12_first.ok);
            assert_eq!(false, tls12_first.applied_present);
            assert_eq!(fast_der, tls12_first.peer_cert_der);
            assert_eq!(
                TlsHandshakeState::NONE,
                tls12_first.info.unwrap().state
            );
            let tls12_sess =
                tls12_first.session.expect("fast path TLS 1.2 session");
            let tls12_resumed = run_handshake(
                &acceptor,
                &certificates,
                FAST_DOMAIN,
                b"\x08http/1.1",
                &tls12_no_cert,
                Some(tls12_sess),
            )
            .await;
            assert_eq!(
                (true, true, false),
                (
                    tls12_resumed.ok,
                    tls12_resumed.reused,
                    tls12_resumed.applied_present,
                )
            );
            assert_eq!(
                TlsHandshakeState::NONE,
                tls12_resumed
                    .info
                    .map_or(TlsHandshakeState::NONE, |i| i.state)
            );

            // 3. `acme-tls/1` works on a non-mTLS listener without breaking normal ALPN.
            set_acme_alpn_cert(
                FAST_DOMAIN,
                acme_pem.as_bytes(),
                acme_key.as_bytes(),
            )
            .unwrap();
            let acme_out = run_handshake(
                &acceptor,
                &certificates,
                FAST_DOMAIN,
                b"\x0aacme-tls/1",
                &tls13_no_cert,
                None,
            )
            .await;
            remove_acme_alpn_cert(FAST_DOMAIN);
            assert_eq!(true, acme_out.ok);
            assert_eq!(true, acme_out.applied_present);
            assert_eq!(acme_der, acme_out.peer_cert_der);
            assert_eq!(Some(ACME_TLS_ALPN_PROTOCOL.to_vec()), acme_out.alpn);
            let acme_info = acme_out.info.unwrap();
            assert_eq!(TlsHandshakeState::ACME_ALPN, acme_info.state);

            // 4. TLS 1.3 HelloRetryRequest (client offers X25519 key_share, server
            //    only enables P-256) keeps fast-path and certificate selection intact.
            let mut hrr_settings = certificates
                .new_tls_settings(&TlsSettingParams {
                    server_name: "web-hrr".to_string(),
                    enabled_h2: true,
                    ..Default::default()
                })
                .unwrap();
            hrr_settings.set_groups_list("P-256").unwrap();
            let hrr_acceptor = std::mem::replace(
                &mut *hrr_settings,
                SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap(),
            )
            .build();
            let hrr_ok = run_handshake(
                &hrr_acceptor,
                &certificates,
                FAST_DOMAIN,
                b"\x02h2\x08http/1.1",
                &tls13_hrr_client,
                None,
            )
            .await;
            assert_eq!(true, hrr_ok.ok);
            assert_eq!(false, hrr_ok.applied_present);
            assert_eq!(fast_der, hrr_ok.peer_cert_der);
            assert_eq!(TlsHandshakeState::NONE, hrr_ok.info.unwrap().state);

            // HRR when listener_auth reloads from Disabled -> Require after ClientHello #1
            // must enforce Require on ClientHello #2 rather than staying bypassed.
            let hrr_auth = ListenerClientAuth::disabled();
            let flip_provider = Arc::new(FastStore {
                certs: ArcSwap::from_pointee(parse_certificates(&configs).0),
                flip_to_require_on_first_override_check: Some((
                    hrr_auth.clone(),
                    req_policy.clone(),
                    AtomicBool::new(false),
                )),
            });
            let flip_certs = GlobalCertificate::new(flip_provider)
                .with_listener_auth(hrr_auth.clone());
            let mut flip_settings = flip_certs
                .new_tls_settings(&TlsSettingParams {
                    server_name: "web-hrr-flip".to_string(),
                    enabled_h2: true,
                    ..Default::default()
                })
                .unwrap();
            flip_settings.set_groups_list("P-256").unwrap();
            let flip_acceptor = std::mem::replace(
                &mut *flip_settings,
                SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap(),
            )
            .build();
            let hrr_flipped = run_handshake(
                &flip_acceptor,
                &flip_certs,
                FAST_DOMAIN,
                b"\x02h2\x08http/1.1",
                &tls13_hrr_client,
                None,
            )
            .await;
            assert_eq!(false, hrr_flipped.ok);
            assert_eq!(req_token, hrr_auth.policy_token());

            // 5. Hot reload Disabled -> Require -> Optional -> Disabled on the live Acceptor:
            //    old Disabled tickets cannot resume under Require, and Reload back to Disabled
            //    restores the fast path.
            listener_auth.store(req_policy);
            let rejected = run_handshake(
                &acceptor,
                &certificates,
                FAST_DOMAIN,
                b"\x02h2\x08http/1.1",
                &tls13_no_cert,
                Some(tls13_ticket),
            )
            .await;
            assert_eq!(false, rejected.ok);

            let mtls_ok = run_handshake(
                &acceptor,
                &certificates,
                FAST_DOMAIN,
                b"\x02h2\x08http/1.1",
                &tls13_valid_cert,
                None,
            )
            .await;
            assert_eq!(true, mtls_ok.ok);
            assert_eq!(true, mtls_ok.applied_present);
            let mtls_info = mtls_ok.info.unwrap();
            assert_eq!(
                req_token.with_client_cert_verified(true),
                mtls_info.state
            );
            assert_eq!(true, mtls_info.client_cert.is_some());
            let mtls_ticket = mtls_ok.session.expect("mTLS TLS 1.3 ticket");

            listener_auth.store(opt_policy);
            let opt_out = run_handshake(
                &acceptor,
                &certificates,
                FAST_DOMAIN,
                b"\x02h2\x08http/1.1",
                &tls13_no_cert,
                None,
            )
            .await;
            assert_eq!(true, opt_out.ok);
            assert_eq!(true, opt_out.applied_present);
            assert_eq!(opt_token, opt_out.info.unwrap().state);

            listener_auth.store(ClientAuthPolicy::disabled());
            let back_fast = run_handshake(
                &acceptor,
                &certificates,
                FAST_DOMAIN,
                b"\x02h2\x08http/1.1",
                &tls13_no_cert,
                Some(mtls_ticket),
            )
            .await;
            assert_eq!(
                (true, false, false),
                (back_fast.ok, back_fast.reused, back_fast.applied_present)
            );
            assert_eq!(TlsHandshakeState::NONE, back_fast.info.unwrap().state);
        });
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn test_policy_context_cache_lock_free_concurrent_hits_and_eviction() {
        use crate::{ClientAuthPolicy, ListenerClientAuth};
        use std::collections::HashSet;

        let base = BaseTlsConfig {
            server_name: "cache-test".to_string(),
            enabled_h2: true,
            cipher_list: None,
            cipher_suites: None,
            min_version: None,
            max_version: None,
        };
        let cache = PolicyContextCache::new_arc(
            base,
            Arc::new(NoCertificates),
            ListenerClientAuth::disabled(),
        );

        let disabled_1 = cache
            .get_or_try_build(&ClientAuthPolicy::disabled())
            .unwrap();
        let disabled_2 = cache
            .get_or_try_build(&ClientAuthPolicy::disabled())
            .unwrap();
        let disabled_ptr = std::ptr::from_ref(&*disabled_1) as usize;
        assert_eq!(disabled_ptr, std::ptr::from_ref(&*disabled_2) as usize);

        let acme_1 = cache.get_or_try_build_acme().unwrap();
        let acme_2 = cache.get_or_try_build_acme().unwrap();
        let acme_ptr = std::ptr::from_ref(&*acme_1) as usize;
        assert_eq!(acme_ptr, std::ptr::from_ref(&*acme_2) as usize);
        assert_ne!(disabled_ptr, acme_ptr);

        let policies: Vec<ClientAuthPolicy> = (0..4)
            .map(|idx| {
                let (ca_pem, _) = build_test_ca(&format!("ca-{idx}.test"));
                ClientAuthPolicy::from_listener(
                    "cache-test",
                    Some(&ca_pem),
                    None,
                    None,
                )
                .unwrap()
            })
            .collect();

        // Concurrent cold misses followed by lock-free hits must yield the
        // exact same `SSL_CTX *` pointer for every policy across all threads.
        let thread_results: Vec<Vec<Vec<usize>>> =
            std::thread::scope(|scope| {
                let handles: Vec<_> = (0..8)
                    .map(|_| {
                        let cache = Arc::clone(&cache);
                        let policies = &policies;
                        scope.spawn(move || {
                            let mut seen = vec![Vec::new(); policies.len()];
                            for _ in 0..50 {
                                for (idx, policy) in policies.iter().enumerate()
                                {
                                    let ctx =
                                        cache.get_or_try_build(policy).unwrap();
                                    seen[idx].push(
                                        std::ptr::from_ref(&*ctx) as usize
                                    );
                                }
                            }
                            seen
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });

        let mut distinct_per_policy = vec![HashSet::new(); policies.len()];
        for seen_by_thread in thread_results {
            for (idx, ptrs) in seen_by_thread.into_iter().enumerate() {
                distinct_per_policy[idx].extend(ptrs);
            }
        }
        for set in &distinct_per_policy {
            assert_eq!(1, set.len());
        }

        // Fill up to `MAX_POLICY_CONTEXTS` and verify eviction bounds the map
        // without clearing the `Disabled` or ACME singletons.
        for i in 0..=(MAX_POLICY_CONTEXTS * 2) {
            let mut digest = [0_u8; 32];
            digest[..8].copy_from_slice(&(10_000_u64 + i as u64).to_be_bytes());
            let key = TlsHandshakeState::from_policy_sha256(digest, false);
            let mut sid_ctx = [0u8; 32];
            sid_ctx[..8].copy_from_slice(&i.to_be_bytes());
            let _ = cache.get_or_try_build_verify(key, &sid_ctx).unwrap();
            let count = cache.contexts.load().len();
            assert_eq!(true, (1..=MAX_POLICY_CONTEXTS).contains(&count));
        }
        assert_eq!(
            disabled_ptr,
            std::ptr::from_ref(
                &*cache
                    .get_or_try_build(&ClientAuthPolicy::disabled())
                    .unwrap()
            ) as usize
        );
        assert_eq!(
            acme_ptr,
            std::ptr::from_ref(&*cache.get_or_try_build_acme().unwrap())
                as usize
        );
    }

    fn make_self_signed_leaf_cert(
        domain: &str,
        serial: u64,
    ) -> (String, String, Vec<u8>) {
        let mut params =
            rcgen::CertificateParams::new(vec![domain.to_string()]).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from(serial));
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem(), cert.der().to_vec())
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn test_openssl_trailing_dot_sni_mtls_and_cert_selection_alignment() {
        use crate::{ClientAuthPolicy, ListenerClientAuth};
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use pingora::protocols::tls::server::handshake_with_callback;
        use pingora::tls::pkey::PKey;
        use pingora::tls::ssl::{
            SslAcceptor, SslConnector, SslMethod, SslVerifyMode,
        };
        use pingora::tls::x509::X509;
        use tokio::io::AsyncWriteExt;

        let fixture = build_mtls_crl_fixture();
        let (default_pem, default_key, default_der) =
            make_self_signed_leaf_cert("default.example.com", 10);
        let (public_pem, public_key, public_der) =
            make_self_signed_leaf_cert("public.example.com", 20);
        let (api_pem, api_key, api_der) =
            make_self_signed_leaf_cert("api.example.com", 30);

        let configs = HashMap::from([
            (
                "default".to_string(),
                CertificateConf {
                    is_default: Some(true),
                    tls_cert: Some(default_pem),
                    tls_key: Some(default_key),
                    ..Default::default()
                },
            ),
            (
                "public".to_string(),
                CertificateConf {
                    domains: Some("public.example.com".to_string()),
                    tls_cert: Some(public_pem),
                    tls_key: Some(public_key),
                    tls_client_auth: Some("none".to_string()),
                    ..Default::default()
                },
            ),
            (
                "api".to_string(),
                CertificateConf {
                    // Configured with an FQDN trailing root dot.
                    domains: Some("api.example.com.".to_string()),
                    tls_cert: Some(api_pem),
                    tls_key: Some(api_key),
                    tls_client_auth: Some("none".to_string()),
                    ..Default::default()
                },
            ),
        ]);
        let (certs, errors) = parse_certificates(&configs);
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        let provider = Arc::new(Store(certs));
        let listener_policy = ClientAuthPolicy::from_listener(
            "web",
            Some(&fixture.ca_pem),
            Some("require"),
            None,
        )
        .unwrap();
        let req_token = listener_policy.policy_token();
        let global = GlobalCertificate::new(provider)
            .with_listener_auth(ListenerClientAuth::new(listener_policy));
        let mut tls_settings = global
            .new_tls_settings(&TlsSettingParams {
                server_name: "web".to_string(),
                enabled_h2: true,
                ..Default::default()
            })
            .unwrap();
        let acceptor = std::mem::replace(
            &mut *tls_settings,
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap(),
        )
        .build();

        let build_client = |with_cert: bool| {
            let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
            builder.set_verify(SslVerifyMode::NONE);
            if with_cert {
                let cert =
                    X509::from_pem(fixture.valid_cert_pem.as_bytes()).unwrap();
                let pkey = PKey::private_key_from_pem(
                    fixture.valid_key_pem.as_bytes(),
                )
                .unwrap();
                builder.set_certificate(&cert).unwrap();
                builder.set_private_key(&pkey).unwrap();
            }
            builder.build()
        };
        let no_cert_client = build_client(false);
        let mtls_client = build_client(true);

        let connect = |sni: &str, client: &SslConnector| {
            let acceptor = acceptor.clone();
            let global = global.clone();
            let client = client.clone();
            let sni = sni.to_string();
            async move {
                let listener =
                    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let server = tokio::spawn(async move {
                    let (tcp_stream, _) = listener.accept().await.unwrap();
                    match handshake_with_callback(
                        &acceptor,
                        L4Stream::from(tcp_stream),
                        &global,
                    )
                    .await
                    {
                        Ok(mut tls) => {
                            let info = tls.ssl_digest().and_then(|d| {
                                d.extension.get::<TlsHandshakeInfo>().cloned()
                            });
                            let _ = tls.write_all(b"ok").await;
                            let _ = tls.flush().await;
                            let _ = tls.shutdown().await;
                            (true, info)
                        },
                        Err(_) => (false, None),
                    }
                });
                let cli = tokio::task::spawn_blocking(move || {
                    use std::io::Read;

                    let cfg = client.configure().unwrap();
                    let ssl = cfg.into_ssl(&sni).unwrap();
                    let tcp = std::net::TcpStream::connect(addr).unwrap();
                    match ssl.connect(tcp) {
                        Ok(mut tls) => {
                            let der = tls
                                .ssl()
                                .peer_certificate()
                                .and_then(|c| c.to_der().ok())
                                .unwrap_or_default();
                            let mut buf = [0u8; 2];
                            let ok = tls.read_exact(&mut buf).is_ok()
                                && &buf == b"ok";
                            let _ = tls.shutdown();
                            (ok, der)
                        },
                        Err(_) => (false, Vec::new()),
                    }
                });
                let (srv_ok, info) = server.await.unwrap();
                let (cli_ok, der) = cli.await.unwrap();
                (srv_ok && cli_ok, info, der)
            }
        };

        tokio_test::block_on(async {
            // `public.example.com.` gets `tls_client_auth = "none"` AND
            // serves `public`'s cert (never falling back to default `*`).
            let (ok, info, der) =
                connect("public.example.com.", &no_cert_client).await;
            assert_eq!(true, ok);
            assert_eq!(TlsHandshakeState::NONE, info.unwrap().state);
            assert_eq!(public_der, der);

            // `domains = "api.example.com."` serves normal `api.example.com`
            // handshakes and FQDN `API.EXAMPLE.COM.` handshakes alike.
            let (ok, info, der) =
                connect("api.example.com", &no_cert_client).await;
            assert_eq!(true, ok);
            assert_eq!(TlsHandshakeState::NONE, info.unwrap().state);
            assert_eq!(api_der, der);

            let (ok, info, der) =
                connect("API.EXAMPLE.COM.", &no_cert_client).await;
            assert_eq!(true, ok);
            assert_eq!(TlsHandshakeState::NONE, info.unwrap().state);
            assert_eq!(api_der, der);

            // Double trailing dot (`public.example.com..`) is rejected to
            // `*` in BOTH policy resolution and certificate selection.
            let (ok, _, _) =
                connect("public.example.com..", &no_cert_client).await;
            assert_eq!(false, ok);

            let (ok, info, der) =
                connect("public.example.com..", &mtls_client).await;
            assert_eq!(true, ok);
            assert_eq!(
                req_token.with_client_cert_verified(true),
                info.unwrap().state
            );
            assert_eq!(default_der, der);
        });
    }

    #[cfg(feature = "tls-rustls")]
    #[test]
    fn test_rustls_trailing_dot_sni_mtls_and_cert_selection_alignment() {
        use crate::{
            ClientAuthPolicy, ListenerClientAuth, TlsAccessError,
            resolve_host_client_auth,
        };
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use pingora::tls::ClientConfig;
        use rustls::SignatureScheme;
        use rustls::client::danger::{
            HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
        };
        use rustls_pki_types::{CertificateDer, ServerName};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        #[derive(Debug)]
        struct CaptureVerifier(std::sync::Mutex<Option<Vec<u8>>>);
        impl ServerCertVerifier for CaptureVerifier {
            fn verify_server_cert(
                &self,
                end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName<'_>,
                _ocsp_response: &[u8],
                _now: rustls_pki_types::UnixTime,
            ) -> std::result::Result<ServerCertVerified, rustls::Error>
            {
                *self.0.lock().unwrap() = Some(end_entity.to_vec());
                Ok(ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> std::result::Result<HandshakeSignatureValid, rustls::Error>
            {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> std::result::Result<HandshakeSignatureValid, rustls::Error>
            {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                vec![
                    SignatureScheme::ECDSA_NISTP256_SHA256,
                    SignatureScheme::ECDSA_NISTP384_SHA384,
                    SignatureScheme::RSA_PSS_SHA256,
                    SignatureScheme::RSA_PKCS1_SHA256,
                ]
            }
        }

        crate::install_default_crypto_provider();
        let fixture = build_mtls_crl_fixture();
        let (default_pem, default_key, default_der) =
            make_self_signed_leaf_cert("default.example.com", 11);
        let (public_pem, public_key, public_der) =
            make_self_signed_leaf_cert("public.example.com", 21);
        let (api_pem, api_key, api_der) =
            make_self_signed_leaf_cert("api.example.com", 31);

        let configs = HashMap::from([
            (
                "default".to_string(),
                CertificateConf {
                    is_default: Some(true),
                    tls_cert: Some(default_pem),
                    tls_key: Some(default_key),
                    ..Default::default()
                },
            ),
            (
                "public".to_string(),
                CertificateConf {
                    domains: Some("public.example.com".to_string()),
                    tls_cert: Some(public_pem),
                    tls_key: Some(public_key),
                    ..Default::default()
                },
            ),
            (
                "api".to_string(),
                CertificateConf {
                    domains: Some("api.example.com.".to_string()),
                    tls_cert: Some(api_pem),
                    tls_key: Some(api_key),
                    ..Default::default()
                },
            ),
        ]);
        let (base_certs, errors) = parse_certificates(&configs);
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        let mut override_certs = base_certs.clone();
        for key in ["public.example.com", "api.example.com"] {
            let mut cert = override_certs
                .get(key)
                .expect("indexed domain")
                .as_ref()
                .clone();
            cert.client_auth = Some(ClientAuthPolicy::disabled());
            override_certs.insert(key.to_string(), Arc::new(cert));
        }
        let provider = Store(override_certs);
        let listener_policy = ClientAuthPolicy::from_listener(
            "web",
            Some(&fixture.ca_pem),
            Some("require"),
            None,
        )
        .unwrap();
        let listener_auth = ListenerClientAuth::new(listener_policy.clone());

        let selected_der = |raw_sni: Option<&str>| {
            select_provider_certificates_for_handshake(&provider, raw_sni)
                .into_iter()
                .flatten()
                .next()
                .map(|c| c.certified_key().cert[0].to_vec())
        };

        // Trailing single dot aligns certificate selection and client-auth policy.
        assert_eq!(Some(public_der), selected_der(Some("public.example.com.")));
        assert_eq!(
            ClientAuthPolicy::disabled().policy_token(),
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

        // FQDN-indexed certificate (`api.example.com.`) matches standard SNI.
        assert_eq!(
            Some(api_der.clone()),
            selected_der(Some("api.example.com"))
        );
        assert_eq!(
            Some(api_der.clone()),
            selected_der(Some("API.EXAMPLE.COM."))
        );

        // Double trailing dot falls back to `*` in both selection and mTLS policy.
        assert_eq!(
            Some(default_der),
            selected_der(Some("public.example.com.."))
        );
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

        // Verify real rustls loopback handshake picks the `api.example.com.` cert for `api.example.com`.
        let global = GlobalCertificate::new(Arc::new(Store(base_certs)));
        let tls_settings = global
            .new_tls_settings(&TlsSettingParams {
                server_name: "web".to_string(),
                ..Default::default()
            })
            .unwrap();
        let acceptor = Arc::new(tls_settings.build());

        tokio_test::block_on(async {
            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let (tcp_stream, _) = listener.accept().await.unwrap();
                let mut tls = acceptor
                    .tls_handshake(L4Stream::from(tcp_stream))
                    .await
                    .unwrap();
                let _ = tls.write_all(b"ok").await;
                let _ = tls.flush().await;
            });

            let verifier = Arc::new(CaptureVerifier(Default::default()));
            let client_cfg = ClientConfig::builder_with_provider(
                crate::default_crypto_provider(),
            )
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();
            let connector =
                pingora::tls::TlsConnector::from(Arc::new(client_cfg));
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let server_name = ServerName::try_from("api.example.com").unwrap();
            let mut tls = connector
                .connect(server_name, L4Stream::from(stream))
                .await
                .unwrap();
            let mut buf = [0u8; 2];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(b"ok", &buf);
            srv.await.unwrap();
            assert_eq!(Some(api_der), verifier.0.lock().unwrap().clone());
        });
    }
}
