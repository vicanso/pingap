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

use super::super::client_auth::{
    ClientAuthMode, ClientAuthPolicy, ClientAuthPolicyInner, ListenerClientAuth,
};
use super::super::{CertificateProvider, Error, LOG_TARGET, LoadedCertificate};
use super::x509_extract::{
    client_ca_error, tls_client_cert, tls_handshake_info,
};
use super::{
    ACME_ALPN_CERTS, ACME_TLS_ALPN_PROTOCOL, DEFAULT_SERVER_NAME,
    GlobalCertificate, Result, TlsSettingParams,
    select_provider_certificates_for_handshake,
};
use ahash::AHashMap;
use async_trait::async_trait;
use pingap_core::TlsHandshakeState;
use pingora::listeners::tls::TlsSettings;
use pingora::tls::ssl::{
    ClientHelloResponse, NameType, Ssl, SslAcceptor, SslContext,
    SslContextBuilder, SslMethod, SslOptions, SslRef, SslVerifyMode,
    SslVersion,
};
use std::sync::Arc;
use tracing::{debug, error, info};

pub(super) fn get_acme_alpn_cert(
    domain: &str,
) -> Option<Arc<LoadedCertificate>> {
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

#[cfg(test)]
pub(super) fn find_alpn_protocol<'a>(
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

/// The certificates a handshake was given, kept with it: OpenSSL goes on
/// with one of them, and the OCSP answer to staple is that one's.
type Applied = [Option<Arc<LoadedCertificate>>; 2];

/// How the certificates of a handshake are put with it and found again.
///
/// They are extra data of the `Ssl`, under an index whose type pingora
/// does not hand on (`openssl::ex_data::Index`): the two closures are made
/// where the index is, and it is never named.
struct AppliedData {
    set: SetApplied,
    get: GetApplied,
}

type SetApplied = Box<dyn Fn(&mut SslRef, Applied) + Send + Sync>;

type GetApplied =
    Box<dyn for<'a> Fn(&'a SslRef) -> Option<&'a Applied> + Send + Sync>;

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
pub(super) fn set_status_callback(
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
pub(super) fn convert_tls_version(
    version: Option<&str>,
) -> Result<Option<SslVersion>> {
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

#[derive(Clone, Copy)]
pub(super) struct AppliedPolicy {
    policy_token: TlsHandshakeState,
    is_require: bool,
    evaluated_sni_digest: Option<[u8; 32]>,
}

type SetAppliedPolicyFn = Box<dyn Fn(&mut SslRef, AppliedPolicy) + Send + Sync>;

type GetAppliedPolicyFn =
    Box<dyn Fn(&SslRef) -> Option<AppliedPolicy> + Send + Sync>;

struct AppliedPolicyData {
    set: SetAppliedPolicyFn,
    get: GetAppliedPolicyFn,
}

static APPLIED_POLICY: std::sync::LazyLock<Option<AppliedPolicyData>> =
    std::sync::LazyLock::new(|| {
        let index = Ssl::new_ex_index::<AppliedPolicy>().ok()?;
        Some(AppliedPolicyData {
            set: Box::new(move |ssl, applied| ssl.set_ex_data(index, applied)),
            get: Box::new(move |ssl| ssl.ex_data(index).copied()),
        })
    });

fn set_applied_policy(ssl: &mut SslRef, applied: AppliedPolicy) {
    if let Some(data) = APPLIED_POLICY.as_ref() {
        (data.set)(ssl, applied);
    }
}

pub(super) fn get_applied_policy(ssl: &SslRef) -> Option<AppliedPolicy> {
    APPLIED_POLICY.as_ref().and_then(|data| (data.get)(ssl))
}

pub(super) struct BaseTlsConfig {
    pub(super) server_name: String,
    pub(super) enabled_h2: bool,
    pub(super) cipher_list: Option<String>,
    pub(super) cipher_suites: Option<String>,
    pub(super) min_version: Option<SslVersion>,
    pub(super) max_version: Option<SslVersion>,
}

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

pub(super) const MAX_POLICY_CONTEXTS: usize = 64;

pub(super) struct PolicyContextCache {
    base: BaseTlsConfig,
    provider: Arc<dyn CertificateProvider>,
    listener_auth: ListenerClientAuth,
    self_weak: std::sync::Weak<Self>,
    pub(super) contexts:
        arc_swap::ArcSwap<AHashMap<TlsHandshakeState, SslContext>>,
    disabled_context: std::sync::OnceLock<SslContext>,
    acme_context: std::sync::OnceLock<SslContext>,
    build_lock: parking_lot::Mutex<()>,
}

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

impl PolicyContextCache {
    pub(super) fn new_arc(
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

    pub(super) fn get_or_try_build_verify(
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

    pub(super) fn get_or_try_build(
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

    pub(super) fn get_or_try_build_acme(&self) -> Result<SslContext> {
        self.get_or_try_build_singleton(
            &self.acme_context,
            b"pingap:acme",
            true,
        )
    }
}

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

pub(super) fn parse_sni_extension(ext: &[u8]) -> Option<&str> {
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

fn client_hello_sni(ssl: &SslRef) -> Option<&str> {
    const TLSEXT_TYPE_SERVER_NAME: std::ffi::c_uint = 0;
    client_hello_ext(ssl, TLSEXT_TYPE_SERVER_NAME).and_then(parse_sni_extension)
}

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

fn can_skip_client_auth_switch(ssl: &SslRef) -> bool {
    APPLIED_POLICY.is_some() && get_applied_policy(ssl).is_none()
}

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
