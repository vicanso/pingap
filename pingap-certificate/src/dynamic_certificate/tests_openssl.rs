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

use super::openssl_accept::{
    BaseTlsConfig, MAX_POLICY_CONTEXTS, PolicyContextCache,
    convert_tls_version, find_alpn_protocol, get_acme_alpn_cert,
    get_applied_policy, parse_sni_extension, set_status_callback,
};
use super::tests_common::*;
use super::*;
use crate::{CertificateProvider, DynamicCertificates, TlsCertificate};
use pingap_config::CertificateConf;
use pingap_core::{TlsHandshakeInfo, TlsHandshakeState};
use pingora::tls::ssl::{Ssl, SslVersion};
use pretty_assertions::assert_eq;
use std::collections::HashMap;
use std::sync::Arc;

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

/// OCSP stapling under OpenSSL: a client that asks for the status of
/// the certificate gets the answer of the one the handshake went on
/// with, of the two a name may have, and none once it has run out.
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
                *seen.lock().unwrap() = ssl.ocsp_status().map(<[u8]>::to_vec);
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
        let acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())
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

#[test]
fn test_acme_alpn_registry_and_wire_lookup() {
    let (cert_pem, key_pem) = get_tls_pem();
    let domain = "alpn-unit.example.test";
    set_acme_alpn_cert(domain, cert_pem.as_bytes(), key_pem.as_bytes())
        .unwrap();
    assert_eq!(true, get_acme_alpn_cert("ALPN-UNIT.EXAMPLE.TEST").is_some());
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
    assert_eq!(true, get_acme_alpn_cert("alpn-root.example.test").is_some());
    remove_acme_alpn_cert("alpn-root.example.test.");
    assert_eq!(true, get_acme_alpn_cert("alpn-root.example.test").is_none());
}

#[cfg(test)]
async fn run_alpn_loopback(
    acceptor: &pingora::tls::ssl::SslAcceptor,
    certificates: &GlobalCertificate,
    sni: &str,
    alpn_wire: &[u8],
) -> (Option<Vec<u8>>, Vec<u8>) {
    use pingora::protocols::l4::stream::Stream as L4Stream;
    use pingora::protocols::tls::server::handshake_with_callback;
    use pingora::tls::ssl::{SslConnector, SslMethod, SslVerifyMode};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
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
        let selected = tls.ssl().selected_alpn_protocol().map(<[u8]>::to_vec);
        let der = tls.ssl().peer_certificate().unwrap().to_der().unwrap();
        (selected, der)
    })
    .await
    .unwrap();

    server.await.unwrap();
    client
}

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
        make_self_signed_leaf_cert(DOMAIN, 101);
    let (acme_pem, acme_key, acme_der) =
        make_self_signed_leaf_cert(DOMAIN, 202);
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

#[test]
fn test_openssl_mtls_crl_loopback_handshake() {
    use crate::{ClientAuthPolicy, ListenerClientAuth};
    use pingora::listeners::TlsAccept;
    use pingora::tls::pkey::PKey;
    use pingora::tls::ssl::{
        SslAcceptor, SslConnector, SslMethod, SslVerifyMode,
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
        let certificates = GlobalCertificate::new(
            Arc::clone(&store_provider) as Arc<dyn CertificateProvider>
        )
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
            let key = PKey::private_key_from_pem(key_pem.as_bytes()).unwrap();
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

#[test]
fn test_openssl_per_sni_client_auth_resumption_acme_and_hot_reload() {
    use crate::{ClientAuthPolicy, ListenerClientAuth};
    use arc_swap::ArcSwap;
    use pingora::protocols::l4::stream::Stream as L4Stream;
    use pingora::protocols::tls::server::handshake_with_callback;
    use pingora::tls::pkey::PKey;
    use pingora::tls::ssl::{
        SslAcceptor, SslConnector, SslMethod, SslSession, SslSessionCacheMode,
        SslVerifyMode,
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
    let issuer_a = rcgen::Issuer::from_ca_cert_pem(&ca_a, &ca_a_key).unwrap();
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
    let issuer_b = rcgen::Issuer::from_ca_cert_pem(&ca_b, &ca_b_key).unwrap();
    let (client_b_valid, client_b_valid_key) =
        sign_test_client(&issuer_b, "client-b-valid", 2001);

    let leaf_conf = |domain: &str,
                     is_default: bool,
                     ca: Option<&str>,
                     auth: Option<&str>,
                     crl: Option<&str>| {
        let (cert, key, _) = make_self_signed_leaf_cert(domain, 10);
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
            leaf_conf("mtls-a.test", false, Some(&ca_a), Some("require"), None),
        ),
        (
            "mtls-b".to_string(),
            leaf_conf("mtls-b.test", false, Some(&ca_b), Some("require"), None),
        ),
        (
            "opt".to_string(),
            leaf_conf("opt.test", false, Some(&ca_a), Some("optional"), None),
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

    let provider = Arc::new(LiveStore(ArcSwap::from_pointee(initial_certs)));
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
            let key = PKey::private_key_from_pem(key_pem.as_bytes()).unwrap();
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
                    tokio::time::sleep(std::time::Duration::from_millis(10))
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
                    let ok = tls.read_exact(&mut buf).is_ok() && &buf == b"ok";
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
            connect(Some("mtls-a.test".into()), None, &ca_a_client, None).await;
        assert_eq!(true, ok);
        let info = info.unwrap();
        assert_eq!(p_a, info.state.policy_commitment());
        assert_eq!(true, info.state.client_cert_verified());
        let (ok, _, _, _) =
            connect(Some("mtls-a.test".into()), None, &ca_b_client, None).await;
        assert_eq!(false, ok);
        let (ok, _, _, _) =
            connect(Some("mtls-a.test".into()), None, &no_cert_client, None)
                .await;
        assert_eq!(false, ok);

        let (ok, info, _, _) =
            connect(Some("mtls-b.test".into()), None, &ca_b_client, None).await;
        assert_eq!(true, ok);
        assert_eq!(p_b, info.unwrap().state.policy_commitment());
        let (ok, _, _, _) =
            connect(Some("mtls-b.test".into()), None, &ca_a_client, None).await;
        assert_eq!(false, ok);

        // `optional`: accepts client with valid CA or no client cert, rejects wrong CA.
        let (ok, info, _, _) =
            connect(Some("opt.test".into()), None, &no_cert_client, None).await;
        assert_eq!(true, ok);
        let info = info.unwrap();
        assert_eq!(p_opt, info.state.policy_commitment());
        assert_eq!(false, info.state.client_cert_verified());
        assert_eq!(true, info.client_cert.is_none());
        let (ok, info, _, _) =
            connect(Some("opt.test".into()), None, &ca_a_client, None).await;
        assert_eq!(true, ok);
        let info = info.unwrap();
        assert_eq!(p_opt, info.state.policy_commitment());
        assert_eq!(true, info.state.client_cert_verified());
        assert_eq!(true, info.client_cert.is_some());
        let (ok, _, _, _) =
            connect(Some("opt.test".into()), None, &ca_b_client, None).await;
        assert_eq!(false, ok);

        // `public.test` (`"none"`) opts out of listener CA-A; omitted SNI hits `"*"` (`"none"`).
        let (ok, info, public_ticket, _) =
            connect(Some("public.test".into()), None, &no_cert_client, None)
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

        let (ok, info, _, _) = connect(None, None, &no_cert_client, None).await;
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
            connect(Some("mtls-a.test".into()), None, &ca_a_client, None).await;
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
            make_self_signed_leaf_cert("mtls-a.test", 99);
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
        let (ok, info, _, _) =
            connect(Some("inherit.test".into()), None, &no_cert_client, None)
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
        let (ok, info, _, _) =
            connect(Some("inherit.test".into()), None, &no_cert_client, None)
                .await;
        assert_eq!(true, ok);
        assert_eq!(
            TlsHandshakeState::NONE,
            info.map_or(TlsHandshakeState::NONE, |i| i.state)
        );
    });
}

#[test]
fn test_openssl_acme_alpn_ticket_does_not_resume_without_client_cert() {
    use crate::ListenerClientAuth;
    use arc_swap::ArcSwap;
    use pingora::protocols::l4::stream::Stream as L4Stream;
    use pingora::protocols::tls::server::handshake_with_callback;
    use pingora::tls::ssl::{
        SslAcceptor, SslConnector, SslMethod, SslSession, SslSessionCacheMode,
        SslVerifyMode,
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
    let (cert, key, _) = make_self_signed_leaf_cert(DOMAIN, 10);
    let (def_cert, def_key, _) =
        make_self_signed_leaf_cert("default-acme-mtls.test", 11);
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
    let provider = Arc::new(LiveStore(ArcSwap::from_pointee(initial_certs)));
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
                    tokio::time::sleep(std::time::Duration::from_millis(10))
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
                    let ok = tls.read_exact(&mut buf).is_ok() && &buf == b"ok";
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
        let (acme_cert, acme_key, _) = make_self_signed_leaf_cert(DOMAIN, 99);
        set_acme_alpn_cert(DOMAIN, acme_cert.as_bytes(), acme_key.as_bytes())
            .unwrap();
        let (ok, acme_ticket) = connect(Some(b"\x0aacme-tls/1"), None).await;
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

#[test]
fn test_openssl_wildcard_vs_specific_per_sni_client_auth_ticket_and_crl_reload()
{
    use arc_swap::ArcSwap;
    use pingora::protocols::l4::stream::Stream as L4Stream;
    use pingora::protocols::tls::server::handshake_with_callback;
    use pingora::tls::pkey::PKey;
    use pingora::tls::ssl::{
        SslAcceptor, SslConnector, SslMethod, SslSession, SslSessionCacheMode,
        SslVerifyMode,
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
                    reason_code: Some(rcgen::RevocationReason::KeyCompromise),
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
        make_self_signed_leaf_cert("*.example.com", 10);
    let (admin_cert, admin_key, _) =
        make_self_signed_leaf_cert("admin.example.com", 11);
    let (def_cert, def_key, _) = make_self_signed_leaf_cert("default.test", 12);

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

    let provider = Arc::new(LookupStore(ArcSwap::from_pointee(initial_certs)));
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
            let key = PKey::private_key_from_pem(key_pem.as_bytes()).unwrap();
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
                    tokio::time::sleep(std::time::Duration::from_millis(10))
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
                    let ok = tls.read_exact(&mut buf).is_ok() && &buf == b"ok";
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
        let (ok, _, _, reused) =
            connect("app.example.com", &wild_client, Some(wild_ticket.clone()))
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
            connect("app.example.com", &wild_client, Some(admin_ticket)).await;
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
            connect("app.example.com", &wild_client, Some(wild_ticket)).await;
        assert_eq!((false, false), (ok, reused));

        let (ok, info, _, _) =
            connect("admin.example.com", &admin_client, None).await;
        assert_eq!(true, ok);
        assert_eq!(p_admin, info.unwrap().state.policy_commitment());
    });
}

#[test]
fn test_openssl_non_mtls_fast_path_resumption_acme_hrr_and_hot_reload() {
    use crate::{ClientAuthPolicy, ListenerClientAuth};
    use arc_swap::ArcSwap;
    use pingora::protocols::l4::stream::Stream as L4Stream;
    use pingora::protocols::tls::server::handshake_with_callback;
    use pingora::tls::pkey::PKey;
    use pingora::tls::ssl::{
        SslAcceptor, SslConnector, SslMethod, SslSession, SslSessionCacheMode,
        SslVerifyMode,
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
        make_self_signed_leaf_cert(FAST_DOMAIN, 301);
    let (def_pem, def_key, def_der) =
        make_self_signed_leaf_cert("default-fast.test", 302);
    let (acme_pem, acme_key, acme_der) =
        make_self_signed_leaf_cert(FAST_DOMAIN, 303);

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

    let make_connector = |ver: SslVersion,
                          client_auth: Option<(&str, &str)>,
                          groups: Option<&str>| {
        let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
        builder.set_verify(SslVerifyMode::NONE);
        builder.set_min_proto_version(Some(ver)).unwrap();
        builder.set_max_proto_version(Some(ver)).unwrap();
        if let Some(groups) = groups {
            builder.set_groups_list(groups).unwrap();
        }
        if let Some((cert_pem, key_pem)) = client_auth {
            let cert = X509::from_pem(cert_pem.as_bytes()).unwrap();
            let key = PKey::private_key_from_pem(key_pem.as_bytes()).unwrap();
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
                    tokio::time::sleep(std::time::Duration::from_millis(10))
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
                    let selected =
                        tls.ssl().selected_alpn_protocol().map(<[u8]>::to_vec);
                    let mut buf = [0u8; 2];
                    let ok = tls.read_exact(&mut buf).is_ok() && &buf == b"ok";
                    let _ = tls.shutdown();
                    (ok, reused, der, selected)
                },
                Err(_) => (false, false, Vec::new(), None),
            };
            (ok, slot.lock().take(), reused, der, selected_alpn)
        });

        let (srv_ok, info, srv_reused, applied_present) = server.await.unwrap();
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
        assert_eq!(TlsHandshakeState::NONE, tls12_first.info.unwrap().state);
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
        assert_eq!(req_token.with_client_cert_verified(true), mtls_info.state);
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
    let thread_results: Vec<Vec<Vec<usize>>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let policies = &policies;
                scope.spawn(move || {
                    let mut seen = vec![Vec::new(); policies.len()];
                    for _ in 0..50 {
                        for (idx, policy) in policies.iter().enumerate() {
                            let ctx = cache.get_or_try_build(policy).unwrap();
                            seen[idx].push(std::ptr::from_ref(&*ctx) as usize);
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
        std::ptr::from_ref(&*cache.get_or_try_build_acme().unwrap()) as usize
    );
}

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
            let pkey =
                PKey::private_key_from_pem(fixture.valid_key_pem.as_bytes())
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
                        let ok =
                            tls.read_exact(&mut buf).is_ok() && &buf == b"ok";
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
        let (ok, info, der) = connect("api.example.com", &no_cert_client).await;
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
        let (ok, _, _) = connect("public.example.com..", &no_cert_client).await;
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
