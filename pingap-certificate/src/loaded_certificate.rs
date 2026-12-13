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

//! A certificate in the form pingora's TLS backend consumes.
//!
//! [`TlsCertificate`](crate::TlsCertificate) and the self-signed cache keep
//! one of these per certificate so the handshake path does no parsing. What
//! is inside depends on the backend: OpenSSL installs `X509`/`PKey` objects
//! on the `SslRef` during the handshake, rustls hands a ready `CertifiedKey`
//! back from a `ResolvesServerCert`.

use super::{Error, Result};

const ERROR_X509: &str = "x509_from_pem";
const ERROR_PRIVATE_KEY: &str = "private_key_from_pem";

fn empty_certificate() -> Error {
    Error::Invalid {
        category: ERROR_X509.to_string(),
        message: "certificate is empty".to_string(),
    }
}

#[cfg(feature = "openssl")]
mod imp {
    use super::{
        ERROR_PRIVATE_KEY, ERROR_X509, Error, Result, empty_certificate,
    };
    use crate::LOG_TARGET;
    use arc_swap::ArcSwapOption;
    use pingora::tls::ext;
    use pingora::tls::pkey::{PKey, Private};
    use pingora::tls::ssl::SslRef;
    use pingora::tls::x509::{X509, X509Ref};
    use std::sync::Arc;
    use tracing::error;

    /// Leaf certificate, private key and intermediate chain as OpenSSL objects.
    #[derive(Debug)]
    pub struct LoadedCertificate {
        cert: X509,
        key: PKey<Private>,
        chain: Vec<X509>,
        /// The OCSP answer to staple, and the unix seconds it holds until.
        staple: ArcSwapOption<(Vec<u8>, i64)>,
    }

    impl LoadedCertificate {
        /// Builds from PEM blocks (the leaf first, then its chain) and a
        /// PEM-encoded private key.
        pub fn from_pem(cert_pems: &[Vec<u8>], key_pem: &[u8]) -> Result<Self> {
            let mut certs = Vec::with_capacity(cert_pems.len());
            for pem in cert_pems {
                certs.push(X509::from_pem(pem).map_err(|e| {
                    Error::Invalid {
                        category: ERROR_X509.to_string(),
                        message: e.to_string(),
                    }
                })?);
            }
            if certs.is_empty() {
                return Err(empty_certificate());
            }
            let key = PKey::private_key_from_pem(key_pem).map_err(|e| {
                Error::Invalid {
                    category: ERROR_PRIVATE_KEY.to_string(),
                    message: e.to_string(),
                }
            })?;
            let cert = certs.remove(0);
            // The key has to be the certificate's. OpenSSL finds out when
            // the pair is installed on a handshake, so a mismatch loaded
            // and validated fine and then failed every handshake of its
            // domains. rustls refuses the pair when it is built; this is
            // the same check, made at the same time.
            let is_pair = cert
                .public_key()
                .is_ok_and(|public_key| public_key.public_eq(&key));
            if !is_pair {
                return Err(Error::Invalid {
                    category: ERROR_PRIVATE_KEY.to_string(),
                    message: "private key does not match the certificate"
                        .to_string(),
                });
            }
            Ok(Self {
                cert,
                key,
                chain: certs,
                staple: ArcSwapOption::empty(),
            })
        }

        /// Sets the OCSP answer the handshakes with this certificate
        /// carry and the unix seconds it holds until, or takes it away.
        pub fn set_staple(&self, staple: Option<(Vec<u8>, i64)>) {
            self.staple.store(staple.map(Arc::new));
        }

        /// The OCSP answer to staple at `now`: none once it has run out,
        /// a client would turn it down.
        pub fn staple(&self, now: i64) -> Option<Arc<(Vec<u8>, i64)>> {
            self.staple.load_full().filter(|staple| now < staple.1)
        }

        /// Whether there is an OCSP answer to staple at `now`.
        pub fn has_staple(&self, now: i64) -> bool {
            self.staple(now).is_some()
        }

        /// Whether `cert` is the certificate of this one: of the two a
        /// name may have, the one OpenSSL went on with.
        pub fn is_certificate(&self, cert: &X509Ref) -> bool {
            *self.cert == *cert
        }

        /// Installs the certificate, key and chain on a handshake in progress.
        pub fn apply(&self, ssl: &mut SslRef) {
            if let Err(e) = ext::ssl_use_certificate(ssl, &self.cert) {
                error!(target: LOG_TARGET, error = %e, "ssl use certificate fail");
            }
            if let Err(e) = ext::ssl_use_private_key(ssl, &self.key) {
                error!(target: LOG_TARGET, error = %e, "ssl use private key fail");
            }
            for chain in self.chain.iter() {
                if let Err(e) = ext::ssl_add_chain_cert(ssl, chain) {
                    error!(target: LOG_TARGET, error = %e, "ssl add chain cert fail");
                }
            }
        }

        /// Whether the key is an RSA one. A domain can have one
        /// certificate of each kind, and the handshake takes the one the
        /// client can verify.
        pub fn is_rsa(&self) -> bool {
            use pingora::tls::pkey::Id;
            matches!(self.key.id(), Id::RSA | Id::RSA_PSS)
        }

        /// DER encoding of the leaf certificate.
        #[cfg(test)]
        pub fn leaf_der(&self) -> Result<Vec<u8>> {
            self.cert.to_der().map_err(|e| Error::X509 {
                category: "to_der".to_string(),
                message: e.to_string(),
            })
        }
    }
}

#[cfg(feature = "tls-rustls")]
mod imp {
    use super::{
        ERROR_PRIVATE_KEY, ERROR_X509, Error, Result, empty_certificate,
    };
    use arc_swap::ArcSwapOption;
    use pingora::tls::sign::CertifiedKey;
    use pingora::tls::{CertificateDer, CryptoProvider, PrivateKeyDer};
    use rustls_pki_types::pem::PemObject;
    use std::sync::Arc;

    /// Leaf, chain and signing key as one rustls `CertifiedKey`.
    #[derive(Debug)]
    pub struct LoadedCertificate {
        certified_key: Arc<CertifiedKey>,
        /// The same with an OCSP answer to staple, and the unix seconds
        /// that answer holds until.
        stapled: ArcSwapOption<(Arc<CertifiedKey>, i64)>,
    }

    /// The process-wide rustls crypto provider, installed on first use.
    ///
    /// pingap's ACME client and JWT plugin already link aws-lc-rs, so that is
    /// what gets installed; pingora's later attempt to install ring is then a
    /// no-op and the whole process shares one provider.
    fn crypto_provider() -> Arc<CryptoProvider> {
        if let Some(provider) = CryptoProvider::get_default() {
            return provider.clone();
        }
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        CryptoProvider::get_default().cloned().unwrap_or_else(|| {
            Arc::new(rustls::crypto::aws_lc_rs::default_provider())
        })
    }

    impl LoadedCertificate {
        /// Builds from PEM blocks (the leaf first, then its chain) and a
        /// PEM-encoded private key.
        pub fn from_pem(cert_pems: &[Vec<u8>], key_pem: &[u8]) -> Result<Self> {
            let mut certs = Vec::with_capacity(cert_pems.len());
            for pem in cert_pems {
                for cert in CertificateDer::pem_slice_iter(pem) {
                    certs.push(cert.map_err(|e| Error::Invalid {
                        category: ERROR_X509.to_string(),
                        message: e.to_string(),
                    })?);
                }
            }
            if certs.is_empty() {
                return Err(empty_certificate());
            }
            let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| {
                Error::Invalid {
                    category: ERROR_PRIVATE_KEY.to_string(),
                    message: e.to_string(),
                }
            })?;
            let certified_key =
                CertifiedKey::from_der(certs, key, &crypto_provider())
                    .map_err(|e| Error::Invalid {
                        category: ERROR_PRIVATE_KEY.to_string(),
                        message: e.to_string(),
                    })?;
            Ok(Self {
                certified_key: Arc::new(certified_key),
                stapled: ArcSwapOption::empty(),
            })
        }

        /// The key pingora's certificate resolver hands to the handshake:
        /// with the OCSP answer of the certificate, while there is one
        /// that has not run out. rustls sends it to the clients that ask.
        pub fn certified_key(&self) -> Arc<CertifiedKey> {
            if let Some(stapled) = self.stapled.load().as_ref()
                && (pingap_core::now_sec() as i64) < stapled.1
            {
                return stapled.0.clone();
            }
            self.certified_key.clone()
        }

        /// Sets the OCSP answer the handshakes with this certificate
        /// carry and the unix seconds it holds until, or takes it away.
        pub fn set_staple(&self, staple: Option<(Vec<u8>, i64)>) {
            self.stapled.store(staple.map(|(answer, until)| {
                let mut certified_key = self.certified_key.as_ref().clone();
                certified_key.ocsp = Some(answer);
                Arc::new((Arc::new(certified_key), until))
            }));
        }

        /// Whether there is an OCSP answer to staple at `now`.
        pub fn has_staple(&self, now: i64) -> bool {
            self.stapled
                .load()
                .as_ref()
                .is_some_and(|stapled| now < stapled.1)
        }

        /// Whether the key is an RSA one. A domain can have one
        /// certificate of each kind, and the handshake takes the one the
        /// client can verify.
        pub fn is_rsa(&self) -> bool {
            self.certified_key.key.algorithm()
                == rustls::SignatureAlgorithm::RSA
        }

        /// DER encoding of the leaf certificate.
        #[cfg(test)]
        pub fn leaf_der(&self) -> Result<Vec<u8>> {
            self.certified_key
                .cert
                .first()
                .map(|cert| cert.to_vec())
                .ok_or_else(empty_certificate)
        }
    }
}

pub use imp::LoadedCertificate;

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use rcgen::{
        BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair,
        PKCS_ECDSA_P256_SHA256, PKCS_RSA_SHA256,
    };

    fn ecdsa_chain_and_key() -> (Vec<Vec<u8>>, Vec<u8>) {
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params =
            CertificateParams::new(vec!["ca.test".to_string()]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_params =
            CertificateParams::new(vec!["leaf.test".to_string()]).unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();

        (
            vec![leaf_cert.pem().into_bytes(), ca_cert.pem().into_bytes()],
            leaf_key.serialize_pem().into_bytes(),
        )
    }

    #[test]
    fn test_loaded_certificate_common_paths_and_errors() {
        let (pems, key_pem) = ecdsa_chain_and_key();

        // Empty certs rejected
        assert_eq!(true, LoadedCertificate::from_pem(&[], &key_pem).is_err());
        // Invalid cert PEM rejected
        assert_eq!(
            true,
            LoadedCertificate::from_pem(&[b"not-a-cert".to_vec()], &key_pem)
                .is_err()
        );
        // Invalid key PEM rejected
        assert_eq!(
            true,
            LoadedCertificate::from_pem(&pems, b"not-a-key").is_err()
        );
        // Mismatched key rejected
        let other_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        assert_eq!(
            true,
            LoadedCertificate::from_pem(
                &pems,
                other_key.serialize_pem().as_bytes()
            )
            .is_err()
        );

        // Valid ECDSA leaf + chain
        let loaded = LoadedCertificate::from_pem(&pems, &key_pem).unwrap();
        assert_eq!(false, loaded.is_rsa());
        assert_eq!(true, !loaded.leaf_der().unwrap().is_empty());

        assert_eq!(false, loaded.has_staple(100));
        loaded.set_staple(Some((vec![1, 2, 3], 200)));
        assert_eq!(true, loaded.has_staple(199));
        assert_eq!(false, loaded.has_staple(200));
        loaded.set_staple(None);
        assert_eq!(false, loaded.has_staple(100));

        // RSA key detection
        let rsa_key = KeyPair::generate_for(&PKCS_RSA_SHA256).unwrap();
        let rsa_params =
            CertificateParams::new(vec!["rsa.test".to_string()]).unwrap();
        let rsa_cert = rsa_params.self_signed(&rsa_key).unwrap();
        let rsa_loaded = LoadedCertificate::from_pem(
            &[rsa_cert.pem().into_bytes()],
            rsa_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        assert_eq!(true, rsa_loaded.is_rsa());
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn test_loaded_certificate_openssl_specifics() {
        use pingora::tls::ssl::{Ssl, SslContext, SslMethod};
        use pingora::tls::x509::X509;

        let (pems, key_pem) = ecdsa_chain_and_key();
        let loaded = LoadedCertificate::from_pem(&pems, &key_pem).unwrap();

        let leaf_x509 = X509::from_pem(&pems[0]).unwrap();
        let ca_x509 = X509::from_pem(&pems[1]).unwrap();
        assert_eq!(true, loaded.is_certificate(&leaf_x509));
        assert_eq!(false, loaded.is_certificate(&ca_x509));

        loaded.set_staple(Some((vec![9, 8, 7], 500)));
        assert_eq!(vec![9, 8, 7], loaded.staple(499).unwrap().0);
        assert_eq!(true, loaded.staple(500).is_none());

        let ctx = SslContext::builder(SslMethod::tls_server())
            .unwrap()
            .build();
        let mut ssl = Ssl::new(&ctx).unwrap();
        loaded.apply(&mut ssl);
        assert_eq!(true, ssl.certificate().is_some());
    }

    #[cfg(feature = "tls-rustls")]
    #[test]
    fn test_loaded_certificate_rustls_specifics() {
        let (pems, key_pem) = ecdsa_chain_and_key();
        let loaded = LoadedCertificate::from_pem(&pems, &key_pem).unwrap();

        let base = loaded.certified_key();
        assert_eq!(None, base.ocsp);

        // Fresh OCSP staple is returned with CertifiedKey
        let future = (pingap_core::now_sec() as i64) + 3600;
        loaded.set_staple(Some((vec![4, 5, 6], future)));
        let stapled = loaded.certified_key();
        assert_eq!(Some(vec![4, 5, 6]), stapled.ocsp);

        // Expired staple falls back to unstapled key
        loaded.set_staple(Some((vec![4, 5, 6], 1)));
        let expired = loaded.certified_key();
        assert_eq!(None, expired.ocsp);
    }
}
