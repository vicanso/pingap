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

use super::tests_common::*;
use super::*;
use crate::{CertificateProvider, DynamicCertificates, lookup_certificates};
use pingap_config::CertificateConf;
use pingap_core::{TlsHandshakeInfo, TlsHandshakeState};
use pretty_assertions::assert_eq;
use std::collections::HashMap;
use std::sync::Arc;

/// With rustls the handshake is given one certificate, picked by what
/// its client said it verifies: the ECDSA one for a client that takes
/// either, the RSA one for a client that takes nothing else.
#[test]
fn test_rustls_resolves_what_the_client_verifies() {
    use pingora::tls::ResolvesServerCert;
    use rustls::client::danger::{
        HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    };
    use rustls::crypto::CryptoProvider;
    use rustls::{SignatureAlgorithm, SignatureScheme, SupportedCipherSuite};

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
        ) -> std::result::Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls_pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error>
        {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls_pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error>
        {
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
    let resolve = |certificates: &GlobalCertificate,
                   schemes: &[SignatureScheme],
                   suites_of: Option<SignatureAlgorithm>| {
        let verifier = Arc::new(Verifies(schemes.to_vec()));
        let config = match suites_of {
            Some(algorithm) => {
                let mut provider = provider.as_ref().clone();
                provider.cipher_suites.retain(|suite| {
                    matches!(suite, SupportedCipherSuite::Tls12(_))
                        && suite.usable_for_signature_algorithm(algorithm)
                });
                rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                    .with_protocol_versions(&[&rustls::version::TLS12])
                    .unwrap()
            },
            None => rustls::ClientConfig::builder_with_provider(Arc::clone(
                provider,
            ))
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
#[test]
fn test_rustls_staples_the_answer_of_the_certificate() {
    let certs = issued_store();
    // The answer that goes with each of the two certificates, the one
    // that is not RSA first.
    let answers = |certs: &DynamicCertificates| {
        lookup_certificates(certs, "ocsp.test")
            .iter()
            .map(|cert| {
                let key = cert.certificate.as_ref().unwrap().certified_key();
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

#[test]
fn test_rustls_mtls_crl_loopback_handshake() {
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
            let certificates = GlobalCertificate::new(Arc::clone(
                &store_provider,
            )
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
                match acceptor.tls_handshake(L4Stream::from(tcp_stream)).await {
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
                    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
                        .unwrap();
                    builder.with_client_auth_cert(certs, key).unwrap()
                },
                None => builder.with_no_client_auth(),
            };

            let connector = TlsConnector::from(Arc::new(client_config));
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let server_name = ServerName::try_from("server.test").unwrap();
            let client_ok = match connector.connect(server_name, stream).await {
                Ok(mut tls) => {
                    let mut buf = [0u8; 2];
                    tls.read_exact(&mut buf).await.is_ok() && &buf == b"ok"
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
                Some((&fixture.untrusted_cert_pem, &fixture.untrusted_key_pem))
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
                Some((&fixture.untrusted_cert_pem, &fixture.untrusted_key_pem))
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
                match acceptor.tls_handshake(L4Stream::from(tcp_stream)).await {
                    Ok(mut tls) => {
                        let state = tls
                            .ssl_digest()
                            .map_or(TlsHandshakeState::NONE, |d| {
                                d.extension
                                    .get::<TlsHandshakeInfo>()
                                    .map_or(TlsHandshakeState::NONE, |i| i.state)
                            });
                        let _ = tls.write_all(b"ok").await;
                        let _ = tls.flush().await;
                        (true, state)
                    },
                    Err(_) => (false, TlsHandshakeState::NONE),
                }
            });

            let mut roots = RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(fixture.ca_pem.as_bytes())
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
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let server_name = ServerName::try_from("server.test").unwrap();
            let client_ok = match connector.connect(server_name, stream).await {
                Ok(mut tls) => {
                    let mut buf = [0u8; 2];
                    tls.read_exact(&mut buf).await.is_ok() && &buf == b"ok"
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
        ClientConfig::builder_with_provider(crate::default_crypto_provider())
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
                match acceptor.tls_handshake(L4Stream::from(tcp_stream)).await {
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

            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let server_name = ServerName::try_from("server.test").unwrap();
            let client_ok = match connector.connect(server_name, stream).await {
                Ok(mut tls) => {
                    let mut buf = [0u8; 2];
                    tls.read_exact(&mut buf).await.is_ok() && &buf == b"ok"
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
        ) -> std::result::Result<ServerCertVerified, rustls::Error> {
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
    assert_eq!(Some(api_der.clone()), selected_der(Some("api.example.com")));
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
        let connector = pingora::tls::TlsConnector::from(Arc::new(client_cfg));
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
