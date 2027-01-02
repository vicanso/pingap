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

use super::store_update::update_certificates_with_local_ca_dir;
use super::x509_extract::{
    escape_name_value, tls_client_cert, tls_handshake_info,
};
use super::*;
use crate::{
    ClientAuthPolicy, DynamicCertificates, ListenerClientAuth, TlsCertificate,
    certificate_key, lookup_certificates, split_certificate_key,
};
use ahash::AHashMap;
use pingap_config::CertificateConf;
use pingap_core::{TlsHandshakeInfo, TlsHandshakeState};
use pretty_assertions::assert_eq;
use std::collections::HashMap;
use std::sync::Arc;

/// The certificate `name` is served with, where it has one.
fn of(certs: &DynamicCertificates, name: &str) -> Arc<TlsCertificate> {
    lookup_certificates(certs, name).first().cloned().unwrap()
}

pub(super) fn get_tls_pem() -> (String, String) {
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

pub(super) struct NoCertificates;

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
        tls_handshake_info(Some(""), None, TlsHandshakeState::NONE).is_none()
    );
    let acme_only =
        tls_handshake_info(None, None, TlsHandshakeState::ACME_ALPN).unwrap();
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
        Arc::ptr_eq(&of(&certs, "a.example.com"), &of(&certs, "b.example.com"))
    );

    // Same configuration: the same certificate object, nothing updated.
    let (again, errors, updated) = update_certificates(&configs, &certs);
    assert_eq!(true, errors.is_empty());
    assert_eq!(true, updated.is_empty());
    assert_eq!(
        true,
        Arc::ptr_eq(&of(&certs, "a.example.com"), &of(&again, "a.example.com"))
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
        Arc::ptr_eq(&of(&again, "a.example.com"), &of(&next, "a.example.com"))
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
    let (certs, errors, _) = update_certificates(&configs, &AHashMap::new());
    assert_eq!(true, errors.is_empty());

    let mut broken = conf;
    broken.tls_key = Some(rcgen::KeyPair::generate().unwrap().serialize_pem());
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
        Arc::ptr_eq(&of(&certs, "a.example.com"), &of(&next, "a.example.com"))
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
    let names: Vec<String> = domains.split(',').map(str::to_string).collect();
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
    assert_eq!("site-ecdsa", pair.first().unwrap().name.as_deref().unwrap());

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
        &HashMap::from([("site-rsa".to_string(), new_conf("site.test", true))]),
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
        configs.insert(format!("ecdsa-{index}"), new_conf("dup.test", false));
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
    let (certs, errors, _) = update_certificates(&configs, &AHashMap::new());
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
    for name in ["case.test", "CASE.test", "www.case.test", "WWW.Case.Test"] {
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
                "localhost, *.Dev.Test, 127.0.0.1, local.internal.".to_string(),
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
    let sni_less_default =
        select_provider_certificates_for_handshake(&Store(certs.clone()), None);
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
pub(super) struct Store(pub(super) DynamicCertificates);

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
    let (certs, errors, _) = update_certificates(&configs, &AHashMap::new());
    assert_eq!(true, errors.is_empty(), "{errors:?}");
    certs
}

/// A store with the default certificates given, by kind of key.
pub(super) fn default_certificates(kinds: &[bool]) -> GlobalCertificate {
    GlobalCertificate::new(Arc::new(Store(default_store(kinds))))
}

/// The answer of the responder about the certificate of
/// `issued_store` with that kind of key.
pub(super) fn answer(rsa: bool) -> Vec<u8> {
    use crate::ocsp::tests::{GOOD, GOOD_RSA};
    pingap_util::base64_decode(if rsa { GOOD_RSA } else { GOOD }).unwrap()
}

/// Two default certificates a CA issued, one for each kind of key,
/// with the certificate of the CA after them: the ones the responder
/// of the OCSP tests answered about. OpenSSL staples an answer only
/// to the certificate it is about, and to none that signed itself.
pub(super) fn issued_store() -> DynamicCertificates {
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
    let (certs, errors, _) = update_certificates(&configs, &AHashMap::new());
    assert_eq!(true, errors.is_empty(), "{errors:?}");
    certs
}

/// Gives every certificate of `certs` the OCSP answer for its kind of
/// key, good for `lasts` seconds from now.
pub(super) fn staple(certs: &DynamicCertificates, lasts: i64) {
    let until = pingap_core::now_sec() as i64 + lasts;
    for cert in certs.values() {
        cert.certificate
            .as_ref()
            .unwrap()
            .set_staple(Some((answer(cert.is_rsa()), until)));
    }
}

/// What a CA entry serves is what it issues, an ECDSA certificate,
/// whatever the key of the CA is.
#[test]
fn test_kind_of_key() {
    let rsa = TlsCertificate::try_from(&new_conf("kind.test", true)).unwrap();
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
    let dynamic_certificate: TlsCertificate = (&cert_info).try_into().unwrap();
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
        sni_matches_host(&certs, Some("a.example.com"), "specific.example.com")
    );
    assert_eq!(
        false,
        sni_matches_host(&certs, Some("specific.example.com"), "a.example.com")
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

pub(super) struct MtlsCrlFixture {
    pub(super) ca_pem: String,
    pub(super) crl_pem: String,
    pub(super) server_cert_pem: String,
    pub(super) server_key_pem: String,
    pub(super) valid_cert_pem: String,
    pub(super) valid_key_pem: String,
    pub(super) revoked_cert_pem: String,
    pub(super) revoked_key_pem: String,
    pub(super) untrusted_cert_pem: String,
    pub(super) untrusted_key_pem: String,
}

pub(super) fn sign_test_client(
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

pub(super) fn build_test_ca(cn: &str) -> (String, rcgen::KeyPair) {
    let mut ca_params =
        rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    (ca_cert.pem(), ca_key)
}

pub(super) fn build_mtls_crl_fixture() -> MtlsCrlFixture {
    let (ca_pem, ca_key) = build_test_ca("pingap-ca.test");
    let issuer = rcgen::Issuer::from_ca_cert_pem(&ca_pem, &ca_key).unwrap();

    let mut server_params =
        rcgen::CertificateParams::new(vec!["server.test".to_string()]).unwrap();
    server_params.extended_key_usages =
        vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let server_key = rcgen::KeyPair::generate().unwrap();
    let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();

    let (valid_cert_pem, valid_key_pem) =
        sign_test_client(&issuer, "valid-client", 1001);
    let (revoked_cert_pem, revoked_key_pem) =
        sign_test_client(&issuer, "revoked-client", 1002);

    let (other_ca_pem, other_ca_key) = build_test_ca("untrusted-ca.test");
    let other_issuer =
        rcgen::Issuer::from_ca_cert_pem(&other_ca_pem, &other_ca_key).unwrap();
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

pub(super) fn make_self_signed_leaf_cert(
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
