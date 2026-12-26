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
    client_ca_error, client_ca_pems, client_crl_error, format_owner_error,
    load_crl_pems,
};
use arc_swap::{ArcSwap, Guard};
use parking_lot::Mutex;
use pingap_config::{
    CertificateConf, ServerConf, StreamConf, listener_tls_files_hash,
};
use pingap_core::TlsHandshakeState;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, CertificateRevocationListDer};
use sha2::{Digest, Sha256};
use std::fmt;
use std::sync::Arc;
#[cfg(feature = "tls-rustls")]
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};

type Result<T, E = Error> = std::result::Result<T, E>;

/// Client certificate verification mode when `tls_client_ca` is configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientAuthMode {
    /// Reject handshakes where the client presents no certificate.
    Require,
    /// Request a client certificate and verify it if presented, allowing empty chains.
    Optional,
}

/// Precompiled mTLS trust store, CRLs, and deterministic policy commitment.
pub(crate) struct CompiledClientAuth {
    /// Whether client certificates are required or optional.
    pub(crate) mode: ClientAuthMode,
    /// Deterministic commitment identifying mode + CA DERs + CRL DERs.
    pub(crate) policy_token: TlsHandshakeState,
    #[cfg(feature = "openssl")]
    pub(crate) verify_mode: pingora::tls::ssl::SslVerifyMode,
    #[cfg(feature = "openssl")]
    pub(crate) store: pingora::tls::x509::store::X509Store,
    #[cfg(feature = "openssl")]
    pub(crate) ca_certs: Vec<pingora::tls::x509::X509>,
    #[cfg(feature = "openssl")]
    pub(crate) session_id_context: [u8; 32],
    #[cfg(feature = "tls-rustls")]
    pub(crate) verifier: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    #[cfg(feature = "tls-rustls")]
    pub(crate) root_hint_subjects: &'static [rustls::DistinguishedName],
}

impl fmt::Debug for CompiledClientAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledClientAuth")
            .field("mode", &self.mode)
            .field("policy_token", &self.policy_token)
            .finish_non_exhaustive()
    }
}

/// Reason a post-handshake HTTP request or terminated-TLS `Stream` session is
/// rejected by [`ListenerClientAuth::verify_handshake`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsAccessError {
    /// Handshake negotiated `acme-tls/1` ALPN and cannot carry application traffic.
    AcmeAlpn,
    /// Target host or SNI requires a different `Client Auth Policy` or a
    /// verified client certificate that was not witnessed during the handshake.
    ClientAuthRejected,
}

#[derive(Debug, Clone, Default)]
pub(crate) enum ClientAuthPolicyInner {
    #[default]
    Disabled,
    Verify(Arc<CompiledClientAuth>),
}

/// Opaque compiled `Client Auth Policy` staged for listener or per-SNI TLS
/// verification and atomic hot-reload swaps.
#[derive(Debug, Clone, Default)]
pub struct ClientAuthPolicy(pub(crate) ClientAuthPolicyInner);

impl ClientAuthPolicy {
    /// Disabled `Client Auth Policy` (client certificates neither requested
    /// nor verified).
    #[inline]
    #[must_use]
    pub const fn disabled() -> Self {
        Self(ClientAuthPolicyInner::Disabled)
    }

    /// Returns the opaque [`TlsHandshakeState`] commitment representing this
    /// policy (`TlsHandshakeState::NONE` when disabled).
    #[inline]
    #[must_use]
    pub fn policy_token(&self) -> TlsHandshakeState {
        match &self.0 {
            ClientAuthPolicyInner::Disabled => TlsHandshakeState::NONE,
            ClientAuthPolicyInner::Verify(auth) => auth.policy_token,
        }
    }

    #[inline]
    pub(crate) fn is_verify(&self) -> bool {
        matches!(self.0, ClientAuthPolicyInner::Verify(_))
    }

    #[inline]
    pub(crate) fn is_disabled(&self) -> bool {
        matches!(self.0, ClientAuthPolicyInner::Disabled)
    }

    /// Parses raw listener `tls_client_auth` (`None`, `"require"`, or
    /// `"optional"`) and compiles any CA/CRL trust store for a TLS listener.
    pub fn from_listener(
        owner: &str,
        client_ca: Option<&str>,
        client_auth: Option<&str>,
        client_crl: Option<&str>,
    ) -> Result<Self> {
        let ca = non_empty_trimmed(client_ca);
        let auth = non_empty_trimmed(client_auth);
        let crl = non_empty_trimmed(client_crl);
        let mode = parse_listener_auth_mode(owner, auth, ca, crl)?;
        let Some(ca) = ca else {
            return Ok(Self::disabled());
        };
        let compiled = CompiledClientAuth::compile(owner, ca, mode, crl)?;
        Ok(Self(ClientAuthPolicyInner::Verify(Arc::new(compiled))))
    }

    /// Compiles an optional per-certificate override (`Ok(None)` when all fields unset).
    pub(crate) fn from_certificate_conf(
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
                return Ok(Some(Self::disabled()));
            };
            let ca = ca.ok_or_else(|| {
                client_ca_error(&owner, "tls_client_ca is required")
            })?;
            let compiled = CompiledClientAuth::compile(&owner, ca, mode, crl)?;
            Ok(Some(Self(ClientAuthPolicyInner::Verify(Arc::new(
                compiled,
            )))))
        }
    }
}

/// Declarative specification of a `[servers.*]` or `[streams.*]` listener's
/// TLS `Client Auth Policy` inputs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ListenerClientAuthConf<'a> {
    /// Owner label included in compilation diagnostics (`"web"`, `"server(web)"`, etc.).
    pub owner: &'a str,
    /// Whether this listener terminates TLS (`global_certificates = true`).
    pub tls_enabled: bool,
    /// `tls_client_ca`: PEM file path, inline PEM, or base64-encoded PEM.
    pub client_ca: Option<&'a str>,
    /// Raw `tls_client_auth` mode (`None`, `"require"`, or `"optional"`).
    pub client_auth: Option<&'a str>,
    /// `tls_client_crl`: PEM file path, inline PEM, or base64-encoded PEM.
    pub client_crl: Option<&'a str>,
}

impl<'a> ListenerClientAuthConf<'a> {
    /// Extracts a listener `Client Auth Policy` specification from a [`ServerConf`].
    #[inline]
    #[must_use]
    pub fn from_server_conf(name: &'a str, conf: &'a ServerConf) -> Self {
        Self {
            owner: name,
            tls_enabled: conf.global_certificates.unwrap_or_default(),
            client_ca: conf.tls_client_ca.as_deref(),
            client_auth: conf.tls_client_auth.as_deref(),
            client_crl: conf.tls_client_crl.as_deref(),
        }
    }

    /// Extracts a listener `Client Auth Policy` specification from a [`StreamConf`].
    #[inline]
    #[must_use]
    pub fn from_stream_conf(name: &'a str, conf: &'a StreamConf) -> Self {
        Self {
            owner: name,
            tls_enabled: conf.global_certificates.unwrap_or_default(),
            client_ca: conf.tls_client_ca.as_deref(),
            client_auth: conf.tls_client_auth.as_deref(),
            client_crl: conf.tls_client_crl.as_deref(),
        }
    }

    /// Overrides the owner label used in reload diagnostics.
    #[inline]
    #[must_use]
    pub const fn with_owner(mut self, owner: &'a str) -> Self {
        self.owner = owner;
        self
    }

    /// Hashes on-disk `tls_client_ca` / `tls_client_crl` files when `tls_enabled`.
    #[inline]
    #[must_use]
    pub fn files_hash(self) -> Option<u64> {
        listener_tls_files_hash(
            Some(self.tls_enabled),
            self.client_ca,
            self.client_crl,
        )
    }

    /// Snapshots the on-disk CA/CRL file hash before loading PEMs and compiles
    /// the [`PreparedClientAuth`]. Returns `Ok(None)` when `!self.tls_enabled`.
    pub fn prepare(self) -> Result<Option<PreparedClientAuth>> {
        if !self.tls_enabled {
            return Ok(None);
        }
        let files_hash = self.files_hash();
        let policy = ClientAuthPolicy::from_listener(
            self.owner,
            self.client_ca,
            self.client_auth,
            self.client_crl,
        )?;
        Ok(Some(PreparedClientAuth { policy, files_hash }))
    }

    /// Compiles a live [`ListenerClientAuth`] handle (`disabled()` when
    /// `!self.tls_enabled`).
    pub fn build_listener(self) -> Result<ListenerClientAuth> {
        Ok(self.prepare()?.map_or_else(
            ListenerClientAuth::disabled,
            ListenerClientAuth::from_prepared,
        ))
    }
}

/// Precompiled listener `Client Auth Policy` paired with the on-disk CA/CRL
/// file hash captured prior to loading trust material.
#[derive(Debug, Clone)]
pub struct PreparedClientAuth {
    pub(crate) policy: ClientAuthPolicy,
    pub(crate) files_hash: Option<u64>,
}

impl PreparedClientAuth {
    /// Returns the opaque [`TlsHandshakeState`] commitment for this prepared policy.
    #[inline]
    #[must_use]
    pub fn policy_token(&self) -> TlsHandshakeState {
        self.policy.policy_token()
    }
}

/// Computes the per-certificate override policy commitment without requiring
/// OpenSSL, for cross-checking dual-certificate domain pairs on any backend.
pub(crate) fn certificate_client_auth_override_token(
    cert_name: &str,
    conf: &CertificateConf,
) -> Result<Option<TlsHandshakeState>> {
    let ca = non_empty_trimmed(conf.tls_client_ca.as_deref());
    let auth = non_empty_trimmed(conf.tls_client_auth.as_deref());
    let crl = non_empty_trimmed(conf.tls_client_crl.as_deref());
    if ca.is_none() && auth.is_none() && crl.is_none() {
        return Ok(None);
    }
    let owner = format!("certificate {cert_name}");
    let Some(mode) = parse_cert_auth_mode(&owner, cert_name, auth, ca, crl)?
    else {
        return Ok(Some(TlsHandshakeState::NONE));
    };
    let ca =
        ca.ok_or_else(|| client_ca_error(&owner, "tls_client_ca is required"))?;
    let ExtractedCaMaterial { ders: ca_ders, .. } =
        extract_ca_ders(&owner, ca)?;
    let crl_ders = match crl {
        Some(crl) => extract_crl_ders(&owner, crl)?,
        None => Vec::new(),
    };
    Ok(Some(compute_policy_token(mode, &ca_ders, &crl_ders)))
}

fn non_empty_trimmed(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|v| !v.is_empty())
}

fn parse_listener_auth_mode(
    owner: &str,
    auth: Option<&str>,
    ca: Option<&str>,
    crl: Option<&str>,
) -> Result<ClientAuthMode> {
    let mode = match auth {
        None | Some("require") => ClientAuthMode::Require,
        Some("optional") => ClientAuthMode::Optional,
        Some(_) => {
            return Err(Error::Invalid {
                category: "tls_client_auth".to_string(),
                message: format_owner_error(
                    owner,
                    "tls_client_auth should be require or optional",
                ),
            });
        },
    };
    if ca.is_none() {
        if crl.is_some() {
            return Err(client_crl_error(
                owner,
                "tls_client_crl needs tls_client_ca",
            ));
        }
        if auth.is_some() {
            return Err(Error::Invalid {
                category: "tls_client_auth".to_string(),
                message: format_owner_error(
                    owner,
                    "tls_client_auth needs tls_client_ca",
                ),
            });
        }
    }
    Ok(mode)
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

fn compute_policy_token(
    mode: ClientAuthMode,
    ca_ders: &[Vec<u8>],
    crl_ders: &[Vec<u8>],
) -> TlsHandshakeState {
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
    let digest: [u8; 32] = hasher.finalize().into();
    TlsHandshakeState::from_policy_sha256(digest, false)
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
        let policy_token = compute_policy_token(mode, &ca_ders, &crl_ders);

        #[cfg(feature = "openssl")]
        {
            let _ = &ca_ders;
            build_openssl_auth(owner, mode, policy_token, &ca_pems, crl)
        }
        #[cfg(feature = "tls-rustls")]
        {
            let _ = (&ca_pems, &crl_ders);
            build_rustls_auth(owner, mode, policy_token, &ca_ders, crl)
        }
    }
}

#[cfg(feature = "openssl")]
fn build_openssl_auth(
    owner: &str,
    mode: ClientAuthMode,
    policy_token: TlsHandshakeState,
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
    let [hi, lo] = policy_token.words();
    let hex = format!("{hi:016x}{lo:016x}");
    session_id_context.copy_from_slice(hex.as_bytes());
    Ok(CompiledClientAuth {
        mode,
        policy_token,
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
    policy_token: TlsHandshakeState,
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
    let roots = Arc::new(roots);
    let mut builder = WebPkiClientVerifier::builder_with_provider(
        Arc::clone(&roots),
        crate::default_crypto_provider(),
    );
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
        policy_token,
        verifier,
        root_hint_subjects,
    })
}

#[derive(Debug)]
struct ListenerClientAuthInner {
    enabled: AtomicBool,
    policy: ArcSwap<ClientAuthPolicy>,
    files_hash: Mutex<Option<u64>>,
}

/// Live listener-level `Client Auth Policy` handle combining atomic
/// hot/file-watch policy reloads with unified post-handshake verification.
#[derive(Debug, Clone)]
pub struct ListenerClientAuth(Arc<ListenerClientAuthInner>);

impl Default for ListenerClientAuth {
    fn default() -> Self {
        Self::disabled()
    }
}

impl ListenerClientAuth {
    /// Creates a live listener `Client Auth Policy` handle initialized with `initial`.
    #[must_use]
    pub fn new(initial: ClientAuthPolicy) -> Self {
        let is_verify = initial.is_verify();
        Self(Arc::new(ListenerClientAuthInner {
            enabled: AtomicBool::new(is_verify),
            policy: ArcSwap::from_pointee(initial),
            files_hash: Mutex::new(None),
        }))
    }

    /// Creates a live listener handle from a precompiled [`PreparedClientAuth`].
    #[must_use]
    pub fn from_prepared(prepared: PreparedClientAuth) -> Self {
        let is_verify = prepared.policy.is_verify();
        Self(Arc::new(ListenerClientAuthInner {
            enabled: AtomicBool::new(is_verify),
            policy: ArcSwap::from_pointee(prepared.policy),
            files_hash: Mutex::new(prepared.files_hash),
        }))
    }

    /// Creates a disabled listener `Client Auth Policy` handle.
    #[must_use]
    pub fn disabled() -> Self {
        Self::new(ClientAuthPolicy::disabled())
    }

    /// Returns the opaque [`TlsHandshakeState`] commitment of the active policy.
    #[must_use]
    pub fn policy_token(&self) -> TlsHandshakeState {
        self.0.policy.load().policy_token()
    }

    #[inline]
    pub(crate) fn load(&self) -> Guard<Arc<ClientAuthPolicy>> {
        self.0.policy.load()
    }

    fn store_with_hash(
        &self,
        policy: ClientAuthPolicy,
        files_hash: Option<u64>,
    ) {
        *self.0.files_hash.lock() = files_hash;
        let is_verify = policy.is_verify();
        // Store the policy before publishing `enabled` so a fast-path reader
        // seeing `enabled == false` (Acquire) never observes stale Verify state.
        self.0.policy.store(Arc::new(policy));
        self.0.enabled.store(is_verify, Ordering::Release);
    }

    /// Atomically replaces the active [`ClientAuthPolicy`], clearing any cached
    /// file-watch hash.
    pub fn store(&self, policy: ClientAuthPolicy) {
        self.store_with_hash(policy, None);
    }

    /// Atomically commits a precompiled [`PreparedClientAuth`] and its file hash.
    pub fn apply(&self, prepared: PreparedClientAuth) {
        self.store_with_hash(prepared.policy, prepared.files_hash);
    }

    /// Recompiles and swaps the active policy only when the on-disk CA/CRL file
    /// hash changed; preserves live state and hash on compile errors so
    /// transient partial file writes retry on the next tick.
    pub fn reload_if_hash_changed(
        &self,
        spec: ListenerClientAuthConf<'_>,
    ) -> std::result::Result<bool, String> {
        if !spec.tls_enabled {
            return Ok(false);
        }
        let new_hash = spec.files_hash();
        if *self.0.files_hash.lock() == new_hash {
            return Ok(false);
        }
        let policy = ClientAuthPolicy::from_listener(
            spec.owner,
            spec.client_ca,
            spec.client_auth,
            spec.client_crl,
        )
        .map_err(|e| {
            format!("{} TLS client auth reload fail: {e}", spec.owner)
        })?;
        self.store_with_hash(policy, new_hash);
        Ok(true)
    }

    /// Computes the expected [`TlsHandshakeState`] for `sni` and
    /// `client_cert_verified` under this listener's active policy and `provider`.
    #[must_use]
    pub fn handshake_state_for(
        &self,
        provider: &dyn crate::CertificateProvider,
        sni: Option<&str>,
        client_cert_verified: bool,
    ) -> TlsHandshakeState {
        let listener_policy = self.load();
        let expected =
            crate::resolve_host_client_auth(provider, &listener_policy, sni);
        match &expected.0 {
            ClientAuthPolicyInner::Disabled => TlsHandshakeState::NONE,
            ClientAuthPolicyInner::Verify(compiled) => {
                if compiled.mode == ClientAuthMode::Require
                    && !client_cert_verified
                {
                    TlsHandshakeState::NONE
                } else {
                    compiled
                        .policy_token
                        .with_client_cert_verified(client_cert_verified)
                }
            },
        }
    }

    /// Unified post-handshake enforcement for HTTP requests (RFC 9110 §15.5.20
    /// connection coalescing by `Host`) and terminated-TLS `Stream` sessions
    /// (by SNI).
    #[inline]
    pub fn verify_handshake<'a>(
        &self,
        provider: &dyn crate::CertificateProvider,
        handshake: TlsHandshakeState,
        host_or_sni: impl FnOnce() -> Option<&'a str>,
    ) -> std::result::Result<(), TlsAccessError> {
        if handshake.is_empty()
            && !self.0.enabled.load(Ordering::Acquire)
            && !provider.has_client_auth_overrides()
        {
            return Ok(());
        }
        self.verify_handshake_slow(provider, handshake, host_or_sni())
    }

    fn verify_handshake_slow(
        &self,
        provider: &dyn crate::CertificateProvider,
        handshake: TlsHandshakeState,
        host_or_sni: Option<&str>,
    ) -> std::result::Result<(), TlsAccessError> {
        if handshake.is_acme_alpn() {
            return Err(TlsAccessError::AcmeAlpn);
        }
        let listener_policy = self.load();
        if handshake.is_empty()
            && listener_policy.is_disabled()
            && !provider.has_client_auth_overrides()
        {
            return Ok(());
        }
        let expected = crate::resolve_host_client_auth(
            provider,
            &listener_policy,
            host_or_sni,
        );
        match &expected.0 {
            ClientAuthPolicyInner::Disabled => {
                if handshake.is_empty() {
                    Ok(())
                } else {
                    Err(TlsAccessError::ClientAuthRejected)
                }
            },
            ClientAuthPolicyInner::Verify(compiled) => {
                if handshake.policy_commitment() != compiled.policy_token
                    || (compiled.mode == ClientAuthMode::Require
                        && !handshake.client_cert_verified())
                {
                    Err(TlsAccessError::ClientAuthRejected)
                } else {
                    Ok(())
                }
            },
        }
    }
}

/// Rustls `ClientCertVerifier` delegating dynamically to [`ListenerClientAuth`]
/// so listener mTLS policy/CA/CRL reloads apply without rebuilding `Acceptor`.
#[cfg(feature = "tls-rustls")]
#[derive(Debug)]
pub(crate) struct DynamicRustlsClientVerifier {
    auth: ListenerClientAuth,
}

#[cfg(feature = "tls-rustls")]
impl DynamicRustlsClientVerifier {
    /// Wraps `auth` for installation on a rustls `ServerConfig`.
    pub(crate) fn new(auth: ListenerClientAuth) -> Self {
        Self { auth }
    }
}

#[cfg(feature = "tls-rustls")]
impl rustls::server::danger::ClientCertVerifier
    for DynamicRustlsClientVerifier
{
    fn offer_client_auth(&self) -> bool {
        match &self.auth.load().0 {
            ClientAuthPolicyInner::Disabled => false,
            ClientAuthPolicyInner::Verify(v) => v.verifier.offer_client_auth(),
        }
    }

    fn client_auth_mandatory(&self) -> bool {
        match &self.auth.load().0 {
            ClientAuthPolicyInner::Disabled => false,
            ClientAuthPolicyInner::Verify(v) => {
                v.verifier.client_auth_mandatory()
            },
        }
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        match &self.auth.load().0 {
            ClientAuthPolicyInner::Disabled => &[],
            ClientAuthPolicyInner::Verify(v) => v.root_hint_subjects,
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
        match &self.auth.load().0 {
            ClientAuthPolicyInner::Disabled => Err(rustls::Error::General(
                "client authentication disabled".into(),
            )),
            ClientAuthPolicyInner::Verify(v) => {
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
        match &self.auth.load().0 {
            ClientAuthPolicyInner::Disabled => Err(rustls::Error::General(
                "client authentication disabled".into(),
            )),
            ClientAuthPolicyInner::Verify(v) => {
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
        match &self.auth.load().0 {
            ClientAuthPolicyInner::Disabled => Err(rustls::Error::General(
                "client authentication disabled".into(),
            )),
            ClientAuthPolicyInner::Verify(v) => {
                v.verifier.verify_tls13_signature(message, cert, dss)
            },
        }
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        match &self.auth.load().0 {
            ClientAuthPolicyInner::Disabled => Vec::new(),
            ClientAuthPolicyInner::Verify(v) => {
                v.verifier.supported_verify_schemes()
            },
        }
    }

    fn requires_raw_public_keys(&self) -> bool {
        match &self.auth.load().0 {
            ClientAuthPolicyInner::Disabled => false,
            ClientAuthPolicyInner::Verify(v) => {
                v.verifier.requires_raw_public_keys()
            },
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "tls-rustls")]
    use super::ClientAuthPolicyInner;
    use super::{
        ClientAuthPolicy, ListenerClientAuth, ListenerClientAuthConf,
        TlsAccessError, certificate_client_auth_override_token,
    };
    use crate::{
        CertificateProvider, DynamicCertificates, TlsCertificate,
        resolve_host_client_auth, validate_dual_certificate_client_auth,
    };
    use pingap_config::CertificateConf;
    use pingap_core::TlsHandshakeState;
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
            certificate_client_auth_override_token("x", &base_ec).unwrap()
        );
        assert_eq!(
            Some(TlsHandshakeState::NONE),
            certificate_client_auth_override_token(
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
            ClientAuthPolicy::from_listener("web", Some(&ca2), None, None)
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
            assert_ne!(TlsHandshakeState::NONE, api_policy.policy_token());
            assert_ne!(
                listener_policy.policy_token(),
                api_policy.policy_token()
            );

            let wild_policy = resolve_host_client_auth(
                &provider,
                &listener_policy,
                Some("sub.wild.example.com"),
            );
            assert_eq!(TlsHandshakeState::NONE, wild_policy.policy_token());

            let fallback_policy = resolve_host_client_auth(
                &provider,
                &listener_policy,
                Some("other.example.com"),
            );
            assert_eq!(
                listener_policy.policy_token(),
                fallback_policy.policy_token()
            );

            let omitted_policy =
                resolve_host_client_auth(&provider, &listener_policy, None);
            assert_eq!(
                listener_policy.policy_token(),
                omitted_policy.policy_token()
            );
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
            assert_eq!(listener_policy.policy_token(), resolved.policy_token());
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

    #[test]
    fn test_listener_client_auth_verify_reload_and_mode_parsing() {
        let (ca1, crl1, _, _) = build_ca_and_leaf("ca1.test");
        let (ca2, _, _, _) = build_ca_and_leaf("ca2.test");
        let ca_file = tempfile::NamedTempFile::new().unwrap();
        let crl_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(ca_file.path(), &ca1).unwrap();
        std::fs::write(crl_file.path(), &crl1).unwrap();

        // Syntax validation rejects unknown modes and missing CA.
        let bad_mode = ClientAuthPolicy::from_listener(
            "web",
            Some(&ca1),
            Some("bad"),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(bad_mode.contains("require or optional"), "{bad_mode}");
        let missing_ca = ClientAuthPolicy::from_listener(
            "web",
            None,
            Some("optional"),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(
            missing_ca.contains("tls_client_auth needs tls_client_ca"),
            "{missing_ca}"
        );

        let empty_provider = MapProvider(Arc::new(DynamicCertificates::new()));
        let auth = ListenerClientAuth::disabled();
        assert_eq!(
            Ok(()),
            auth.verify_handshake(
                &empty_provider,
                TlsHandshakeState::NONE,
                || None
            )
        );
        assert_eq!(
            Err(TlsAccessError::AcmeAlpn),
            auth.verify_handshake(
                &empty_provider,
                TlsHandshakeState::ACME_ALPN,
                || Some("any.test")
            )
        );

        let req_policy =
            ClientAuthPolicy::from_listener("web", Some(&ca1), None, None)
                .unwrap();
        let other_policy =
            ClientAuthPolicy::from_listener("web", Some(&ca2), None, None)
                .unwrap();
        let opt_policy = ClientAuthPolicy::from_listener(
            "web",
            Some(&ca1),
            Some(" optional "),
            None,
        )
        .unwrap();
        auth.store(req_policy.clone());

        let tok_req_no_cert =
            req_policy.policy_token().with_client_cert_verified(false);
        let tok_req_with_cert =
            req_policy.policy_token().with_client_cert_verified(true);
        let tok_other =
            other_policy.policy_token().with_client_cert_verified(true);
        assert_eq!(
            Err(TlsAccessError::ClientAuthRejected),
            auth.verify_handshake(
                &empty_provider,
                TlsHandshakeState::NONE,
                || Some("a.test")
            )
        );
        assert_eq!(
            Err(TlsAccessError::ClientAuthRejected),
            auth.verify_handshake(&empty_provider, tok_req_no_cert, || Some(
                "a.test"
            ))
        );
        assert_eq!(
            Err(TlsAccessError::ClientAuthRejected),
            auth.verify_handshake(&empty_provider, tok_other, || Some(
                "a.test"
            ))
        );
        assert_eq!(
            Ok(()),
            auth.verify_handshake(&empty_provider, tok_req_with_cert, || Some(
                "a.test"
            ))
        );

        // Optional policy permits verified and unverified handshakes matching its commitment.
        auth.store(opt_policy.clone());
        assert_eq!(
            Ok(()),
            auth.verify_handshake(
                &empty_provider,
                opt_policy.policy_token(),
                || None
            )
        );
        assert_eq!(
            Ok(()),
            auth.verify_handshake(
                &empty_provider,
                opt_policy.policy_token().with_client_cert_verified(true),
                || None
            )
        );

        // Reloading back to Disabled rejects stale non-empty policy tokens.
        auth.store(ClientAuthPolicy::disabled());
        assert_eq!(
            Err(TlsAccessError::ClientAuthRejected),
            auth.verify_handshake(&empty_provider, tok_req_with_cert, || None)
        );

        // File-hash reload skips unchanged hashes, keeps prior state on error, and swaps on change.
        let ca_path = ca_file.path().to_string_lossy().into_owned();
        let crl_path = crl_file.path().to_string_lossy().into_owned();
        let spec = ListenerClientAuthConf {
            owner: "server(web)",
            tls_enabled: true,
            client_ca: Some(&ca_path),
            client_auth: Some("require"),
            client_crl: Some(&crl_path),
        };
        let prepared = spec.prepare().unwrap().unwrap();
        let live = ListenerClientAuth::from_prepared(prepared);
        assert_eq!(false, live.reload_if_hash_changed(spec).unwrap());
        let before_err_token = live.policy_token();

        std::fs::write(crl_file.path(), "corrupt crl").unwrap();
        assert_eq!(true, live.reload_if_hash_changed(spec).is_err());
        assert_eq!(before_err_token, live.policy_token());

        let (_, crl2, _, _) = build_ca_and_leaf("ca1-b.test");
        std::fs::write(crl_file.path(), &crl2).unwrap();
        assert_eq!(true, live.reload_if_hash_changed(spec).unwrap());
        assert_ne!(before_err_token, live.policy_token());
        assert_eq!(false, live.reload_if_hash_changed(spec).unwrap());
    }

    #[cfg(feature = "tls-rustls")]
    #[test]
    fn test_rustls_hint_subjects_survive_many_policies() {
        let mut last = ClientAuthPolicy::disabled();
        for i in 0..80 {
            let (ca, _, _, _) = build_ca_and_leaf(&format!("hint-{i}.test"));
            last =
                ClientAuthPolicy::from_listener("web", Some(&ca), None, None)
                    .unwrap();
        }
        if let ClientAuthPolicyInner::Verify(auth) = last.0 {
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
            None,
            None,
        )
        .unwrap();
        let p2 = ClientAuthPolicy::from_listener(
            "web",
            Some(&reused_ca),
            Some("optional"),
            None,
        )
        .unwrap();
        match (&p1.0, &p2.0) {
            (
                ClientAuthPolicyInner::Verify(a1),
                ClientAuthPolicyInner::Verify(a2),
            ) => {
                assert_ne!(a1.policy_token, a2.policy_token);
                assert_eq!(
                    true,
                    std::ptr::eq(a1.root_hint_subjects, a2.root_hint_subjects)
                );
            },
            _ => panic!("expected verify policies"),
        }
    }
}
