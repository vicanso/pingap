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

use super::Error;
#[cfg(feature = "openssl")]
use super::dynamic_certificate::add_client_crls_to_store;
#[cfg(feature = "tls-rustls")]
use super::dynamic_certificate::collect_client_crls;
use super::dynamic_certificate::{
    client_ca_error, client_ca_pems, client_crl_error, load_crl_pems,
};
use arc_swap::{ArcSwap, Guard};
use pingap_config::CertificateConf;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, CertificateRevocationListDer};
use sha2::{Digest, Sha256};
use std::fmt;
use std::sync::Arc;
#[cfg(feature = "tls-rustls")]
use std::sync::LazyLock;

type Result<T, E = Error> = std::result::Result<T, E>;

/// Client certificate verification mode when `tls_client_ca` is configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuthMode {
    /// Reject handshakes where the client presents no certificate.
    Require,
    /// Request a client certificate and verify it if presented, allowing empty chains.
    Optional,
}

/// Precompiled mTLS trust store, CRLs, and deterministic policy identifier.
pub struct CompiledClientAuth {
    /// Whether client certificates are required or optional.
    pub mode: ClientAuthMode,
    /// Deterministic 128-bit digest (never 0) identifying mode + CA DERs + CRL DERs.
    pub policy_id: u128,
    #[cfg(feature = "openssl")]
    pub verify_mode: pingora::tls::ssl::SslVerifyMode,
    #[cfg(feature = "openssl")]
    pub store: pingora::tls::x509::store::X509Store,
    #[cfg(feature = "openssl")]
    pub ca_certs: Vec<pingora::tls::x509::X509>,
    #[cfg(feature = "openssl")]
    pub session_id_context: [u8; 32],
    #[cfg(feature = "tls-rustls")]
    pub verifier: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    #[cfg(feature = "tls-rustls")]
    pub root_hint_subjects: &'static [rustls::DistinguishedName],
}

impl fmt::Debug for CompiledClientAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledClientAuth")
            .field("mode", &self.mode)
            .field("policy_id", &self.policy_id)
            .finish_non_exhaustive()
    }
}

/// Effective client authentication policy for a listener or SNI host.
#[derive(Debug, Clone)]
pub enum ClientAuthPolicy {
    /// Client certificates are neither requested nor verified.
    Disabled,
    /// Client certificates are verified against the compiled trust store.
    Verify(Arc<CompiledClientAuth>),
}

impl ClientAuthPolicy {
    /// Returns the policy identifier (`0` when disabled, non-zero otherwise).
    #[inline]
    pub fn policy_id(&self) -> u128 {
        match self {
            Self::Disabled => 0,
            Self::Verify(auth) => auth.policy_id,
        }
    }

    /// Returns whether a client certificate is mandatory under this policy.
    #[inline]
    pub fn is_require(&self) -> bool {
        matches!(self, Self::Verify(auth) if auth.mode == ClientAuthMode::Require)
    }

    /// Compiles a listener-level client auth policy (`[servers.*]` / `[streams.*]`).
    pub fn from_listener(
        server_name: &str,
        client_ca: Option<&str>,
        client_auth_optional: bool,
        client_crl: Option<&str>,
    ) -> Result<Self> {
        let ca = non_empty_trimmed(client_ca);
        let crl = non_empty_trimmed(client_crl);
        if crl.is_some() && ca.is_none() {
            return Err(client_crl_error(
                server_name,
                "tls_client_crl needs tls_client_ca",
            ));
        }
        let Some(ca) = ca else {
            return Ok(Self::Disabled);
        };
        let mode = if client_auth_optional {
            ClientAuthMode::Optional
        } else {
            ClientAuthMode::Require
        };
        let compiled = CompiledClientAuth::compile(server_name, ca, mode, crl)?;
        Ok(Self::Verify(Arc::new(compiled)))
    }

    /// Compiles an optional per-certificate override (`Ok(None)` when all fields unset).
    pub fn from_certificate_conf(
        cert_name: &str,
        conf: &CertificateConf,
    ) -> Result<Option<Self>> {
        let ca = non_empty_trimmed(conf.tls_client_ca.as_deref());
        let auth = non_empty_trimmed(conf.tls_client_auth.as_deref());
        let crl = non_empty_trimmed(conf.tls_client_crl.as_deref());
        if ca.is_none() && auth.is_none() && crl.is_none() {
            return Ok(None);
        }
        #[cfg(feature = "tls-rustls")]
        {
            let _ = (auth, ca, crl);
            Err(Error::Invalid {
                category: "tls_backend".to_string(),
                message: format!(
                    "certificate `{cert_name}` sets per-certificate client authentication which the rustls backend does not support; build with the openssl feature or configure mTLS on the listener"
                ),
            })
        }
        #[cfg(not(feature = "tls-rustls"))]
        {
            let owner = format!("certificate {cert_name}");
            let Some(mode) =
                parse_cert_auth_mode(&owner, cert_name, auth, ca, crl)?
            else {
                return Ok(Some(Self::Disabled));
            };
            let ca = ca.ok_or_else(|| {
                client_ca_error(&owner, "tls_client_ca is required")
            })?;
            let compiled = CompiledClientAuth::compile(&owner, ca, mode, crl)?;
            Ok(Some(Self::Verify(Arc::new(compiled))))
        }
    }
}

/// Computes the per-certificate override policy ID without requiring OpenSSL,
/// for cross-checking dual-certificate domain pairs on any backend.
pub(crate) fn certificate_client_auth_override_id(
    cert_name: &str,
    conf: &CertificateConf,
) -> Result<Option<u128>> {
    let ca = non_empty_trimmed(conf.tls_client_ca.as_deref());
    let auth = non_empty_trimmed(conf.tls_client_auth.as_deref());
    let crl = non_empty_trimmed(conf.tls_client_crl.as_deref());
    if ca.is_none() && auth.is_none() && crl.is_none() {
        return Ok(None);
    }
    let owner = format!("certificate {cert_name}");
    let Some(mode) = parse_cert_auth_mode(&owner, cert_name, auth, ca, crl)?
    else {
        return Ok(Some(0));
    };
    let ca =
        ca.ok_or_else(|| client_ca_error(&owner, "tls_client_ca is required"))?;
    let ExtractedCaMaterial { ders: ca_ders, .. } =
        extract_ca_ders(&owner, ca)?;
    let crl_ders = match crl {
        Some(crl) => extract_crl_ders(&owner, crl)?,
        None => Vec::new(),
    };
    Ok(Some(compute_policy_id(mode, &ca_ders, &crl_ders)))
}

fn non_empty_trimmed(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|v| !v.is_empty())
}

fn parse_cert_auth_mode(
    owner: &str,
    cert_name: &str,
    auth: Option<&str>,
    ca: Option<&str>,
    crl: Option<&str>,
) -> Result<Option<ClientAuthMode>> {
    match auth {
        None | Some("require") => {
            check_ca_for_crl_or_mode(owner, auth, ca, crl)?;
            Ok(Some(ClientAuthMode::Require))
        },
        Some("optional") => {
            check_ca_for_crl_or_mode(owner, auth, ca, crl)?;
            Ok(Some(ClientAuthMode::Optional))
        },
        Some("none") => {
            if ca.is_some() || crl.is_some() {
                return Err(Error::Invalid {
                    category: "tls_client_auth".to_string(),
                    message: format!(
                        "certificate `{cert_name}`: tls_client_auth = \"none\" cannot be combined with tls_client_ca or tls_client_crl"
                    ),
                });
            }
            Ok(None)
        },
        Some(other) => Err(Error::Invalid {
            category: "tls_client_auth".to_string(),
            message: format!(
                "certificate `{cert_name}`: tls_client_auth {other:?} should be require, optional or none"
            ),
        }),
    }
}

fn check_ca_for_crl_or_mode(
    owner: &str,
    auth: Option<&str>,
    ca: Option<&str>,
    crl: Option<&str>,
) -> Result<()> {
    if ca.is_none() {
        if crl.is_some() {
            return Err(client_crl_error(
                owner,
                "tls_client_crl needs tls_client_ca",
            ));
        }
        if auth.is_some() {
            return Err(client_ca_error(
                owner,
                "tls_client_auth needs tls_client_ca",
            ));
        }
    }
    Ok(())
}

struct ExtractedCaMaterial {
    pems: Vec<Vec<u8>>,
    ders: Vec<Vec<u8>>,
}

fn extract_ca_ders(owner: &str, ca: &str) -> Result<ExtractedCaMaterial> {
    let pems = client_ca_pems(owner, ca)?;
    let mut ders = Vec::new();
    for pem in &pems {
        for item in CertificateDer::pem_slice_iter(pem) {
            let der = item.map_err(|e| client_ca_error(owner, e))?;
            ders.push(der.as_ref().to_vec());
        }
    }
    if ders.is_empty() {
        return Err(client_ca_error(owner, "no certificate found"));
    }
    Ok(ExtractedCaMaterial { pems, ders })
}

fn extract_crl_ders(owner: &str, crl: &str) -> Result<Vec<Vec<u8>>> {
    let pems = load_crl_pems(owner, crl)?;
    let mut ders = Vec::new();
    for pem in &pems {
        for item in CertificateRevocationListDer::pem_slice_iter(pem) {
            let der = item.map_err(|e| client_crl_error(owner, e))?;
            ders.push(der.as_ref().to_vec());
        }
    }
    Ok(ders)
}

fn compute_policy_id(
    mode: ClientAuthMode,
    ca_ders: &[Vec<u8>],
    crl_ders: &[Vec<u8>],
) -> u128 {
    let mut hasher = Sha256::new();
    let mode_byte = match mode {
        ClientAuthMode::Require => 1_u8,
        ClientAuthMode::Optional => 2_u8,
    };
    hasher.update([mode_byte]);
    hasher.update((ca_ders.len() as u32).to_be_bytes());
    for der in ca_ders {
        hasher.update((der.len() as u32).to_be_bytes());
        hasher.update(der);
    }
    hasher.update((crl_ders.len() as u32).to_be_bytes());
    for der in crl_ders {
        hasher.update((der.len() as u32).to_be_bytes());
        hasher.update(der);
    }
    let digest = hasher.finalize();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    let raw = u128::from_be_bytes(bytes);
    if raw == 0 { 1 } else { raw }
}

impl CompiledClientAuth {
    fn compile(
        owner: &str,
        ca: &str,
        mode: ClientAuthMode,
        crl: Option<&str>,
    ) -> Result<Self> {
        let ExtractedCaMaterial {
            pems: ca_pems,
            ders: ca_ders,
        } = extract_ca_ders(owner, ca)?;
        let crl_ders = match crl {
            Some(crl_str) => extract_crl_ders(owner, crl_str)?,
            None => Vec::new(),
        };
        let policy_id = compute_policy_id(mode, &ca_ders, &crl_ders);

        #[cfg(feature = "openssl")]
        {
            let _ = &ca_ders;
            build_openssl_auth(owner, mode, policy_id, &ca_pems, crl)
        }
        #[cfg(feature = "tls-rustls")]
        {
            let _ = (&ca_pems, &crl_ders);
            build_rustls_auth(owner, mode, policy_id, &ca_ders, crl)
        }
    }
}

#[cfg(feature = "openssl")]
fn build_openssl_auth(
    owner: &str,
    mode: ClientAuthMode,
    policy_id: u128,
    ca_pems: &[Vec<u8>],
    crl: Option<&str>,
) -> Result<CompiledClientAuth> {
    use pingora::tls::ssl::SslVerifyMode;
    use pingora::tls::x509::X509;
    use pingora::tls::x509::store::X509StoreBuilder;

    let invalid = |e: &dyn fmt::Display| client_ca_error(owner, e);
    let mut store = X509StoreBuilder::new().map_err(|e| invalid(&e))?;
    let mut ca_certs = Vec::new();
    for pem in ca_pems {
        for cert in X509::stack_from_pem(pem).map_err(|e| invalid(&e))? {
            store.add_cert(cert.clone()).map_err(|e| invalid(&e))?;
            ca_certs.push(cert);
        }
    }
    if ca_certs.is_empty() {
        return Err(client_ca_error(owner, "no certificate found"));
    }
    if let Some(crl_str) = crl {
        add_client_crls_to_store(owner, &mut store, crl_str)?;
    }
    let verify_mode = match mode {
        ClientAuthMode::Require => {
            SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT
        },
        ClientAuthMode::Optional => SslVerifyMode::PEER,
    };
    let mut session_id_context = [0_u8; 32];
    let hex = format!("{policy_id:032x}");
    session_id_context.copy_from_slice(hex.as_bytes());
    Ok(CompiledClientAuth {
        mode,
        policy_id,
        verify_mode,
        store: store.build(),
        ca_certs,
        session_id_context,
    })
}

#[cfg(feature = "tls-rustls")]
const MAX_INTERNED_HINT_SUBJECT_SETS: usize = 4_096;

#[cfg(feature = "tls-rustls")]
type InternedHintSubjects = Vec<(u64, &'static [rustls::DistinguishedName])>;

#[cfg(feature = "tls-rustls")]
static INTERNED_HINT_SUBJECTS: LazyLock<
    parking_lot::Mutex<InternedHintSubjects>,
> = LazyLock::new(|| parking_lot::Mutex::new(Vec::new()));

#[cfg(feature = "tls-rustls")]
fn hash_hint_subjects(subjects: &[rustls::DistinguishedName]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    subjects.len().hash(&mut hasher);
    for dn in subjects {
        dn.as_ref().hash(&mut hasher);
    }
    hasher.finish()
}

#[cfg(feature = "tls-rustls")]
fn intern_root_hint_subjects(
    subjects: &[rustls::DistinguishedName],
) -> &'static [rustls::DistinguishedName] {
    if subjects.is_empty() {
        return &[];
    }
    let digest = hash_hint_subjects(subjects);
    let mut table = INTERNED_HINT_SUBJECTS.lock();
    if let Some((_, existing)) = table.iter().find(|(h, existing)| {
        *h == digest
            && existing.len() == subjects.len()
            && existing
                .iter()
                .zip(subjects)
                .all(|(a, b)| a.as_ref() == b.as_ref())
    }) {
        return existing;
    }
    if table.len() >= MAX_INTERNED_HINT_SUBJECT_SETS {
        tracing::warn!(
            limit = MAX_INTERNED_HINT_SUBJECT_SETS,
            "rustls client CA hint subject interning table is full; omitting hints"
        );
        return &[];
    }
    let leaked: &'static [rustls::DistinguishedName] =
        Box::leak(subjects.to_vec().into_boxed_slice());
    table.push((digest, leaked));
    leaked
}

#[cfg(feature = "tls-rustls")]
fn build_rustls_auth(
    owner: &str,
    mode: ClientAuthMode,
    policy_id: u128,
    ca_ders: &[Vec<u8>],
    crl: Option<&str>,
) -> Result<CompiledClientAuth> {
    use pingora::tls::WebPkiClientVerifier;

    let mut roots = rustls::RootCertStore::empty();
    for der in ca_ders {
        roots
            .add(CertificateDer::from(der.clone()))
            .map_err(|e| client_ca_error(owner, e))?;
    }
    // The verifier takes the process crypto provider; install aws-lc-rs if
    // not already set so builder.build() never panics.
    crate::install_default_crypto_provider();
    let roots = Arc::new(roots);
    let mut builder = WebPkiClientVerifier::builder(Arc::clone(&roots));
    if let Some(crl_str) = crl {
        let crls = collect_client_crls(owner, crl_str)?;
        builder = builder.with_crls(crls).only_check_end_entity_revocation();
    }
    if mode == ClientAuthMode::Optional {
        builder = builder.allow_unauthenticated();
    }
    let verifier = builder.build().map_err(|e| match e {
        rustls::server::VerifierBuilderError::InvalidCrl(_) => {
            client_crl_error(owner, e)
        },
        other => client_ca_error(owner, other),
    })?;
    let root_hint_subjects =
        intern_root_hint_subjects(verifier.root_hint_subjects());
    Ok(CompiledClientAuth {
        mode,
        policy_id,
        verifier,
        root_hint_subjects,
    })
}

/// Live listener-level client auth policy swapped atomically on hot/file reload.
#[derive(Debug, Clone)]
pub struct ListenerClientAuth(Arc<ArcSwap<ClientAuthPolicy>>);

impl Default for ListenerClientAuth {
    fn default() -> Self {
        Self::disabled()
    }
}

impl ListenerClientAuth {
    /// Creates a live listener client auth handle initialized with `initial`.
    pub fn new(initial: ClientAuthPolicy) -> Self {
        Self(Arc::new(ArcSwap::from_pointee(initial)))
    }

    /// Creates a disabled listener client auth handle.
    pub fn disabled() -> Self {
        Self::new(ClientAuthPolicy::Disabled)
    }

    /// Returns a lock-free guard to the current [`ClientAuthPolicy`].
    pub fn load(&self) -> Guard<Arc<ClientAuthPolicy>> {
        self.0.load()
    }

    /// Atomically replaces the active [`ClientAuthPolicy`].
    pub fn store(&self, policy: ClientAuthPolicy) {
        self.0.store(Arc::new(policy));
    }
}

/// Rustls `ClientCertVerifier` delegating dynamically to [`ListenerClientAuth`]
/// so listener mTLS policy/CA/CRL reloads apply without rebuilding `Acceptor`.
#[cfg(feature = "tls-rustls")]
#[derive(Debug)]
pub struct DynamicRustlsClientVerifier {
    auth: ListenerClientAuth,
}

#[cfg(feature = "tls-rustls")]
impl DynamicRustlsClientVerifier {
    /// Wraps `auth` for installation on a rustls `ServerConfig`.
    pub fn new(auth: ListenerClientAuth) -> Self {
        Self { auth }
    }
}

#[cfg(feature = "tls-rustls")]
impl rustls::server::danger::ClientCertVerifier
    for DynamicRustlsClientVerifier
{
    fn offer_client_auth(&self) -> bool {
        match self.auth.load().as_ref() {
            ClientAuthPolicy::Disabled => false,
            ClientAuthPolicy::Verify(v) => v.verifier.offer_client_auth(),
        }
    }

    fn client_auth_mandatory(&self) -> bool {
        match self.auth.load().as_ref() {
            ClientAuthPolicy::Disabled => false,
            ClientAuthPolicy::Verify(v) => v.verifier.client_auth_mandatory(),
        }
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        match self.auth.load().as_ref() {
            ClientAuthPolicy::Disabled => &[],
            ClientAuthPolicy::Verify(v) => v.root_hint_subjects,
        }
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: rustls_pki_types::UnixTime,
    ) -> std::result::Result<
        rustls::server::danger::ClientCertVerified,
        rustls::Error,
    > {
        match self.auth.load().as_ref() {
            ClientAuthPolicy::Disabled => Err(rustls::Error::General(
                "client authentication disabled".into(),
            )),
            ClientAuthPolicy::Verify(v) => {
                v.verifier
                    .verify_client_cert(end_entity, intermediates, now)
            },
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<
        rustls::client::danger::HandshakeSignatureValid,
        rustls::Error,
    > {
        match self.auth.load().as_ref() {
            ClientAuthPolicy::Disabled => Err(rustls::Error::General(
                "client authentication disabled".into(),
            )),
            ClientAuthPolicy::Verify(v) => {
                v.verifier.verify_tls12_signature(message, cert, dss)
            },
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<
        rustls::client::danger::HandshakeSignatureValid,
        rustls::Error,
    > {
        match self.auth.load().as_ref() {
            ClientAuthPolicy::Disabled => Err(rustls::Error::General(
                "client authentication disabled".into(),
            )),
            ClientAuthPolicy::Verify(v) => {
                v.verifier.verify_tls13_signature(message, cert, dss)
            },
        }
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        match self.auth.load().as_ref() {
            ClientAuthPolicy::Disabled => Vec::new(),
            ClientAuthPolicy::Verify(v) => {
                v.verifier.supported_verify_schemes()
            },
        }
    }

    fn requires_raw_public_keys(&self) -> bool {
        match self.auth.load().as_ref() {
            ClientAuthPolicy::Disabled => false,
            ClientAuthPolicy::Verify(v) => {
                v.verifier.requires_raw_public_keys()
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ClientAuthPolicy, certificate_client_auth_override_id};
    use crate::{
        CertificateProvider, DynamicCertificates, TlsCertificate,
        resolve_host_client_auth, validate_dual_certificate_client_auth,
    };
    use pingap_config::CertificateConf;
    use pretty_assertions::assert_eq;
    use std::collections::HashMap;
    use std::sync::Arc;

    struct MapProvider(Arc<DynamicCertificates>);

    impl CertificateProvider for MapProvider {
        fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>> {
            self.0.get(sni).cloned()
        }

        fn get_pair(&self, sni: &str) -> crate::CertificatePair {
            crate::lookup_certificates(&self.0, sni)
        }

        fn list(&self) -> Arc<DynamicCertificates> {
            Arc::clone(&self.0)
        }

        fn store(&self, _data: DynamicCertificates) {}
    }

    fn build_ca_and_leaf(domain: &str) -> (String, String, String, String) {
        let mut ca_params =
            rcgen::CertificateParams::new(vec!["ca.test".to_string()]).unwrap();
        ca_params.is_ca =
            rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer =
            rcgen::Issuer::from_ca_cert_pem(&ca_cert.pem(), &ca_key).unwrap();

        let leaf_params =
            rcgen::CertificateParams::new(vec![domain.to_string()]).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let now = time::OffsetDateTime::now_utc();
        let crl = rcgen::CertificateRevocationListParams {
            this_update: now - time::Duration::hours(1),
            next_update: now + time::Duration::hours(24),
            crl_number: rcgen::SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: vec![],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&issuer)
        .unwrap();

        (
            ca_cert.pem(),
            crl.pem().unwrap(),
            leaf_cert.pem(),
            leaf_key.serialize_pem(),
        )
    }

    #[test]
    fn test_validate_dual_certificate_client_auth() {
        let (ca1, crl1, cert_ec, key_ec) =
            build_ca_and_leaf("dual.example.com");
        let (ca2, _, cert_rsa, key_rsa) = build_ca_and_leaf("dual.example.com");

        // 1. Matching policies pass (both unset, both "none", both identical CA+CRL).
        let base_ec = CertificateConf {
            domains: Some("dual.example.com".to_string()),
            tls_cert: Some(cert_ec.clone()),
            tls_key: Some(key_ec.clone()),
            ..Default::default()
        };
        let base_rsa = CertificateConf {
            domains: Some("dual.example.com".to_string()),
            tls_cert: Some(cert_rsa.clone()),
            tls_key: Some(key_rsa.clone()),
            ..Default::default()
        };
        assert_eq!(
            true,
            validate_dual_certificate_client_auth(&HashMap::from([
                ("ec".to_string(), base_ec.clone()),
                ("rsa".to_string(), base_rsa.clone()),
            ]))
            .is_ok()
        );

        let with_policy = |ca: Option<&str>,
                           auth: Option<&str>,
                           crl: Option<&str>,
                           base: &CertificateConf| {
            CertificateConf {
                tls_client_ca: ca.map(str::to_string),
                tls_client_auth: auth.map(str::to_string),
                tls_client_crl: crl.map(str::to_string),
                ..base.clone()
            }
        };
        assert_eq!(
            true,
            validate_dual_certificate_client_auth(&HashMap::from([
                (
                    "ec".to_string(),
                    with_policy(
                        Some(&ca1),
                        Some("require"),
                        Some(&crl1),
                        &base_ec
                    )
                ),
                (
                    "rsa".to_string(),
                    with_policy(
                        Some(&ca1),
                        Some("require"),
                        Some(&crl1),
                        &base_rsa
                    )
                ),
            ]))
            .is_ok()
        );
        assert_eq!(
            true,
            validate_dual_certificate_client_auth(&HashMap::from([
                (
                    "ec".to_string(),
                    with_policy(None, Some("none"), None, &base_ec)
                ),
                (
                    "rsa".to_string(),
                    with_policy(None, Some("none"), None, &base_rsa)
                ),
            ]))
            .is_ok()
        );

        // 2. Mismatched overrides (override vs inherit, different CA, CRL vs no CRL, default `*` mismatch) fail.
        for (a, b) in [
            (
                with_policy(Some(&ca1), None, None, &base_ec),
                base_rsa.clone(),
            ),
            (
                with_policy(None, Some("none"), None, &base_ec),
                base_rsa.clone(),
            ),
            (
                with_policy(Some(&ca1), None, Some(&crl1), &base_ec),
                with_policy(Some(&ca1), None, None, &base_rsa),
            ),
            (
                with_policy(Some(&ca1), None, None, &base_ec),
                with_policy(Some(&ca2), None, None, &base_rsa),
            ),
            (
                CertificateConf {
                    is_default: Some(true),
                    tls_client_auth: Some("none".to_string()),
                    ..Default::default()
                },
                CertificateConf {
                    is_default: Some(true),
                    ..Default::default()
                },
            ),
        ] {
            let err = validate_dual_certificate_client_auth(&HashMap::from([
                ("a".to_string(), a),
                ("b".to_string(), b),
            ]))
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("different client authentication policies"),
                "{err}"
            );
        }

        // Override signatures distinguish unset vs none vs verify.
        assert_eq!(
            None,
            certificate_client_auth_override_id("x", &base_ec).unwrap()
        );
        assert_eq!(
            Some(0),
            certificate_client_auth_override_id(
                "x",
                &with_policy(None, Some("none"), None, &base_ec)
            )
            .unwrap()
        );
    }

    #[test]
    fn test_resolve_host_client_auth() {
        let (ca1, _, cert_a, key_a) = build_ca_and_leaf("api.example.com");
        let (ca2, _, _, _) = build_ca_and_leaf("listener.test");
        let listener_policy =
            ClientAuthPolicy::from_listener("web", Some(&ca2), false, None)
                .unwrap();

        #[cfg(feature = "openssl")]
        {
            let api_conf = CertificateConf {
                domains: Some("api.example.com".to_string()),
                tls_cert: Some(cert_a.clone()),
                tls_key: Some(key_a.clone()),
                tls_client_ca: Some(ca1),
                tls_client_auth: Some("optional".to_string()),
                ..Default::default()
            };
            let public_conf = CertificateConf {
                domains: Some("*.wild.example.com".to_string()),
                tls_cert: Some(cert_a.clone()),
                tls_key: Some(key_a.clone()),
                tls_client_auth: Some("none".to_string()),
                ..Default::default()
            };
            let default_conf = CertificateConf {
                is_default: Some(true),
                tls_cert: Some(cert_a),
                tls_key: Some(key_a),
                ..Default::default()
            };
            let (dynamic, errors) =
                crate::parse_certificates(&HashMap::from([
                    ("api".to_string(), api_conf),
                    ("public".to_string(), public_conf),
                    ("default".to_string(), default_conf),
                ]));
            assert_eq!(true, errors.is_empty(), "{errors:?}");
            let provider = MapProvider(Arc::new(dynamic));
            assert_eq!(true, provider.has_client_auth_overrides());

            let api_policy = resolve_host_client_auth(
                &provider,
                &listener_policy,
                Some("API.EXAMPLE.COM."),
            );
            assert_ne!(0, api_policy.policy_id());
            assert_ne!(listener_policy.policy_id(), api_policy.policy_id());
            assert_eq!(false, api_policy.is_require());

            let wild_policy = resolve_host_client_auth(
                &provider,
                &listener_policy,
                Some("sub.wild.example.com"),
            );
            assert_eq!(0, wild_policy.policy_id());

            let fallback_policy = resolve_host_client_auth(
                &provider,
                &listener_policy,
                Some("other.example.com"),
            );
            assert_eq!(
                listener_policy.policy_id(),
                fallback_policy.policy_id()
            );

            let omitted_policy =
                resolve_host_client_auth(&provider, &listener_policy, None);
            assert_eq!(listener_policy.policy_id(), omitted_policy.policy_id());
        }

        #[cfg(feature = "tls-rustls")]
        {
            let empty_provider =
                MapProvider(Arc::new(DynamicCertificates::new()));
            assert_eq!(false, empty_provider.has_client_auth_overrides());
            let resolved = resolve_host_client_auth(
                &empty_provider,
                &listener_policy,
                Some("api.example.com"),
            );
            assert_eq!(listener_policy.policy_id(), resolved.policy_id());
            let err = ClientAuthPolicy::from_certificate_conf(
                "api",
                &CertificateConf {
                    tls_cert: Some(cert_a),
                    tls_key: Some(key_a),
                    tls_client_ca: Some(ca1),
                    ..Default::default()
                },
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("rustls backend does not support"), "{err}");
        }
    }

    #[cfg(feature = "tls-rustls")]
    #[test]
    fn test_rustls_hint_subjects_survive_many_policies() {
        let mut last = ClientAuthPolicy::Disabled;
        for i in 0..80 {
            let (ca, _, _, _) = build_ca_and_leaf(&format!("hint-{i}.test"));
            last =
                ClientAuthPolicy::from_listener("web", Some(&ca), false, None)
                    .unwrap();
        }
        if let ClientAuthPolicy::Verify(auth) = last {
            assert_eq!(
                false,
                auth.root_hint_subjects.is_empty(),
                "root_hint_subjects became empty after 64 policies"
            );
        } else {
            panic!("expected verify policy");
        }

        // Reloading the same CA (e.g. toggling optional/require) must reuse the
        // existing interned hint slice rather than consuming a new slot.
        let (reused_ca, _, _, _) = build_ca_and_leaf("hint-reuse.test");
        let p1 = ClientAuthPolicy::from_listener(
            "web",
            Some(&reused_ca),
            false,
            None,
        )
        .unwrap();
        let p2 = ClientAuthPolicy::from_listener(
            "web",
            Some(&reused_ca),
            true,
            None,
        )
        .unwrap();
        match (p1, p2) {
            (ClientAuthPolicy::Verify(a1), ClientAuthPolicy::Verify(a2)) => {
                assert_ne!(a1.policy_id, a2.policy_id);
                assert_eq!(
                    true,
                    std::ptr::eq(a1.root_hint_subjects, a2.root_hint_subjects)
                );
            },
            _ => panic!("expected verify policies"),
        }
    }
}
