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
    ClientAuthMode, ClientAuthPolicy, ClientAuthPolicyInner,
    DynamicRustlsClientVerifier,
};
use super::super::{Error, LOG_TARGET};
use super::x509_extract::{tls_client_cert, tls_handshake_info};
use super::{
    DEFAULT_SERVER_NAME, GlobalCertificate, Result, TlsSettingParams,
    select_provider_certificates_for_handshake,
};
use async_trait::async_trait;
use pingap_core::{TlsClientCert, TlsHandshakeState};
use pingora::listeners::tls::TlsSettings;
use std::sync::Arc;
use tracing::{debug, warn};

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
            DynamicRustlsClientVerifier::new(listener_auth),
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
