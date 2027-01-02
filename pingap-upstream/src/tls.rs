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

use crate::Error;
use pingap_config::UpstreamConf;
use pingora::protocols::tls::CaType;
#[cfg(feature = "openssl")]
use pingora::tls::x509::X509;
use pingora::utils::tls::CertKey;
#[cfg(feature = "tls-rustls")]
use pingora::utils::tls::{WrappedX509, parse_x509};
#[cfg(feature = "tls-rustls")]
use rustls_pki_types::{CertificateDer, pem::PemObject};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;

type Result<T, E = Error> = std::result::Result<T, E>;

/// Parses the configured CA bundle (a PEM file path, base64-encoded PEM or
/// raw PEM holding one or more certificates) into the certificate list that
/// pingora installs as the peer's verify store.
#[cfg(feature = "openssl")]
pub(crate) fn new_ca(conf: &UpstreamConf) -> Result<Option<Arc<CaType>>> {
    let Some(value) = &conf.ca else {
        return Ok(None);
    };
    let ca_error = |message: String| Error::Common {
        category: "ca".to_string(),
        message,
    };
    let mut certs = vec![];
    for pem in
        pingap_util::convert_pem(value).map_err(|e| ca_error(e.to_string()))?
    {
        let mut parsed =
            X509::stack_from_pem(&pem).map_err(|e| ca_error(e.to_string()))?;
        certs.append(&mut parsed);
    }
    if certs.is_empty() {
        return Err(ca_error("no certificate found in ca".to_string()));
    }
    Ok(Some(Arc::new(certs.into_boxed_slice())))
}

/// Parses the configured CA bundle (a PEM file path, base64-encoded PEM or
/// raw PEM holding one or more certificates) into the certificate list that
/// pingora installs as the peer's root store.
#[cfg(feature = "tls-rustls")]
pub(crate) fn new_ca(conf: &UpstreamConf) -> Result<Option<Arc<CaType>>> {
    let Some(value) = &conf.ca else {
        return Ok(None);
    };
    let ca_error = |message: String| Error::Common {
        category: "ca".to_string(),
        message,
    };
    let mut certs = vec![];
    for pem in
        pingap_util::convert_pem(value).map_err(|e| ca_error(e.to_string()))?
    {
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let der = cert.map_err(|e| ca_error(e.to_string()))?.to_vec();
            // pingora's wrapper parses eagerly and panics on malformed DER,
            // so check the certificate here first.
            x509_parser::parse_x509_certificate(&der)
                .map_err(|e| ca_error(e.to_string()))?;
            certs.push(WrappedX509::new(der, parse_x509));
        }
    }
    if certs.is_empty() {
        return Err(ca_error("no certificate found in ca".to_string()));
    }
    Ok(Some(Arc::from(certs.into_boxed_slice())))
}

/// Reads `client_cert` and `client_key` (each a PEM file path,
/// base64-encoded PEM or raw PEM) into what pingora presents to a backend
/// that asks for a certificate. The key has to be the certificate's:
/// found here, when the upstream is made, and not by every connection
/// that then fails its handshake.
#[cfg(feature = "openssl")]
pub(crate) fn new_client_cert(
    conf: &UpstreamConf,
) -> Result<Option<Arc<CertKey>>> {
    let Some((cert, key)) = client_cert_and_key(conf)? else {
        return Ok(None);
    };
    let mut certs = vec![];
    for pem in cert {
        let mut parsed = X509::stack_from_pem(&pem)
            .map_err(|e| client_cert_error(format!("client_cert: {e}")))?;
        certs.append(&mut parsed);
    }
    let Some(leaf) = certs.first() else {
        return Err(client_cert_error(
            "no certificate found in client_cert".to_string(),
        ));
    };
    let key = key
        .iter()
        .find_map(|pem| {
            pingora::tls::pkey::PKey::private_key_from_pem(pem).ok()
        })
        .ok_or_else(|| {
            client_cert_error("no private key found in client_key".to_string())
        })?;
    if !leaf
        .public_key()
        .is_ok_and(|public_key| public_key.public_eq(&key))
    {
        return Err(client_cert_error(
            "client_key is not the key of client_cert".to_string(),
        ));
    }
    Ok(Some(Arc::new(CertKey::new(certs, key))))
}

/// The same for the rustls backend, which takes both as DER.
#[cfg(feature = "tls-rustls")]
pub(crate) fn new_client_cert(
    conf: &UpstreamConf,
) -> Result<Option<Arc<CertKey>>> {
    use pingora::tls::sign::CertifiedKey;
    use pingora::tls::{CryptoProvider, PrivateKeyDer};
    let Some((cert, key)) = client_cert_and_key(conf)? else {
        return Ok(None);
    };
    let mut certs = vec![];
    for pem in cert {
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let der = cert
                .map_err(|e| client_cert_error(format!("client_cert: {e}")))?;
            // pingora's wrapper parses eagerly and panics on malformed
            // DER, so check the certificate here first.
            x509_parser::parse_x509_certificate(&der)
                .map_err(|e| client_cert_error(format!("client_cert: {e}")))?;
            certs.push(der);
        }
    }
    if certs.is_empty() {
        return Err(client_cert_error(
            "no certificate found in client_cert".to_string(),
        ));
    }
    let key = key
        .iter()
        .find_map(|pem| PrivateKeyDer::from_pem_slice(pem).ok())
        .ok_or_else(|| {
            client_cert_error("no private key found in client_key".to_string())
        })?;
    // Whether the key is the certificate's, the way rustls finds out
    // when it is handed both.
    pingora::tls::install_default_crypto_provider();
    let provider = CryptoProvider::get_default().ok_or_else(|| {
        client_cert_error("no crypto provider is installed".to_string())
    })?;
    CertifiedKey::from_der(certs.clone(), key.clone_key(), provider).map_err(
        |e| {
            client_cert_error(format!(
                "client_key is not the key of client_cert: {e}"
            ))
        },
    )?;
    Ok(Some(Arc::new(CertKey::new(
        certs.into_iter().map(|cert| cert.to_vec()).collect(),
        key.secret_der().to_vec(),
    ))))
}

fn client_cert_error(message: String) -> Error {
    Error::Common {
        category: "client_cert".to_string(),
        message,
    }
}

/// The PEM blocks of `client_cert` and of `client_key`, `None` when the
/// upstream presents no certificate.
#[allow(clippy::type_complexity)]
fn client_cert_and_key(
    conf: &UpstreamConf,
) -> Result<Option<(Vec<Vec<u8>>, Vec<Vec<u8>>)>> {
    let given = |value: &Option<String>| {
        value
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    };
    let (cert, key) = match (given(&conf.client_cert), given(&conf.client_key))
    {
        (None, None) => return Ok(None),
        (Some(cert), Some(key)) => (cert, key),
        _ => {
            return Err(client_cert_error(
                "client_cert and client_key are set together".to_string(),
            ));
        },
    };
    // A certificate is shown in a TLS handshake, and an upstream
    // without `sni` is spoken to in plain text: it would never be shown,
    // to a backend that was meant to see it.
    if conf.sni.as_deref().is_none_or(|sni| sni.trim().is_empty()) {
        return Err(client_cert_error(
            "client_cert needs an upstream that uses TLS (set sni)".to_string(),
        ));
    }
    let read = |name: &str, value: &str| {
        pingap_util::convert_pem(value)
            .map_err(|e| client_cert_error(format!("{name}: {e}")))
    };
    Ok(Some((
        read("client_cert", &cert)?,
        read("client_key", &key)?,
    )))
}

/// Derives the pool-isolation key for a CA bundle. pingora's connection reuse
/// key covers the address, SNI and verify flags but not `ca`, so without this
/// an upstream could ride on a connection that another upstream at the same
/// address verified against a different CA (or that this upstream itself
/// could never have verified).
///
/// The client certificate goes into it too. pingora has it in the reuse
/// key, but by the serial number of the certificate alone, and two CAs
/// that each count from one hand out the same numbers: an upstream could
/// then be given a connection that was opened as somebody else.
pub(crate) fn ca_group_key(conf: &UpstreamConf) -> u64 {
    if conf.ca.is_none() && conf.client_cert.is_none() {
        return 0;
    }
    let mut hasher = DefaultHasher::new();
    conf.ca.hash(&mut hasher);
    conf.client_cert.hash(&mut hasher);
    if let Some(files_hash) = conf.tls_files_hash() {
        files_hash.hash(&mut hasher);
    }
    hasher.finish()
}

// A certificate (`O=Pingap Test, CN=test-client`), its key, and a key
// that is not its.
// spellchecker:off
#[cfg(test)]
pub(crate) const CLIENT_CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBiTCCAS+gAwIBAgIUNClp5P/VCqYvyxD/pG2zGGDTQlEwCgYIKoZIzj0EAwIw\nGTEXMBUGA1UEAwwOcGluZ2FwIHRlc3QgY2EwHhcNMjYxMDA3MDk0MzQyWhcNMzYx\nMDA0MDk0MzQyWjAsMRQwEgYDVQQKDAtQaW5nYXAgVGVzdDEUMBIGA1UEAwwLdGVz\ndC1jbGllbnQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQP4q5L3ngZ+aX9Ii7v\nI7ySNugQuzvMBIkx0DvmW9IYtpSKfrRvP10t0xSwQU3Xv4wslFixRT4mTfQNVgJD\n52Ato0IwQDAdBgNVHQ4EFgQU1Z/2+9o7WTm1B5SiK6o3qGsoPgswHwYDVR0jBBgw\nFoAU4inB1pEJmanbIh8o64KLxrKqtdgwCgYIKoZIzj0EAwIDSAAwRQIhAL5oqSvF\n56C0NkEz2nIdK6Ni8UET4SqhR6RzAshJRDNwAiByIrZeLMG/rOHoUs81cXF5u+k/\nxOuznx6ERPEBpBhckQ==\n-----END CERTIFICATE-----";
#[cfg(test)]
pub(crate) const CLIENT_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQglS0KcPHC4A6RJNrv\nNPChq2wQ+7PN0djBzWtgIPYfNH6hRANCAAQP4q5L3ngZ+aX9Ii7vI7ySNugQuzvM\nBIkx0DvmW9IYtpSKfrRvP10t0xSwQU3Xv4wslFixRT4mTfQNVgJD52At\n-----END PRIVATE KEY-----";
#[cfg(test)]
const OTHER_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgT8m71ZSr1d7aRQne\nvfBqeCN68I7nyA2UxSfsgUk76puhRANCAARJFiTBKupuS2Xrz5daZAAegLjc/0uc\nDQffoibr1IvEsihSvW74Qh9DMq8qRp3405Yh46Ag4F+Jy6kixZvvJHd5\n-----END PRIVATE KEY-----";
// spellchecker:on

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::Upstream;
    use pretty_assertions::assert_eq;

    /// `client_cert` and `client_key`: what a backend that asks its
    /// clients for a certificate is shown.
    #[test]
    fn test_new_client_cert() {
        let conf = |cert: Option<&str>, key: Option<&str>| UpstreamConf {
            addrs: vec!["127.0.0.1:5001".to_string()],
            sni: Some("api.example.com".to_string()),
            client_cert: cert.map(str::to_string),
            client_key: key.map(str::to_string),
            ..Default::default()
        };
        // Shown in a handshake, which an upstream without `sni` has none
        // of.
        assert_eq!(
            "Common error, category: client_cert, client_cert needs an upstream that uses TLS (set sni)",
            new_client_cert(&UpstreamConf {
                sni: None,
                ..conf(Some(CLIENT_CERT), Some(CLIENT_KEY))
            })
            .err()
            .unwrap()
            .to_string()
        );
        // Two upstreams that show different certificates never share a
        // connection, also when the certificates have the same serial.
        let key_of = |cert: Option<&str>| {
            ca_group_key(&UpstreamConf {
                client_cert: cert.map(str::to_string),
                ..Default::default()
            })
        };
        assert_eq!(0, key_of(None));
        assert_eq!(false, key_of(Some("a")) == key_of(Some("b")));
        assert_eq!(false, key_of(Some("a")) == 0);

        // On-disk CA or client_cert rotation changes ca_group_key so keepalive
        // pools do not reuse connections from the prior CA or client cert.
        struct TempFile(std::path::PathBuf);
        impl Drop for TempFile {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let ca_file = TempFile(
            std::env::temp_dir().join(format!("pingap-ca-group-{unique}.pem")),
        );
        std::fs::write(&ca_file.0, CLIENT_CERT).unwrap();
        let ca_conf = UpstreamConf {
            ca: Some(ca_file.0.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let group_v1 = ca_group_key(&ca_conf);
        std::fs::write(&ca_file.0, format!("{CLIENT_CERT}\n")).unwrap();
        let group_v2 = ca_group_key(&ca_conf);
        assert_ne!(group_v1, group_v2);
        assert_eq!(true, new_client_cert(&conf(None, None)).unwrap().is_none());
        assert_eq!(
            true,
            new_client_cert(&conf(Some(" "), Some("")))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            true,
            new_client_cert(&conf(Some(CLIENT_CERT), Some(CLIENT_KEY)))
                .unwrap()
                .is_some()
        );
        // As base64, the way the other certificates of a configuration
        // may be written.
        let encoded = pingap_util::base64_encode(CLIENT_CERT);
        assert_eq!(
            true,
            new_client_cert(&conf(Some(&encoded), Some(CLIENT_KEY)))
                .unwrap()
                .is_some()
        );

        let error = |cert: Option<&str>, key: Option<&str>| {
            new_client_cert(&conf(cert, key)).err().unwrap().to_string()
        };
        let prefix = "Common error, category: client_cert, ";
        for (cert, key) in [(Some(CLIENT_CERT), None), (None, Some(CLIENT_KEY))]
        {
            assert_eq!(
                format!("{prefix}client_cert and client_key are set together"),
                error(cert, key)
            );
        }
        // Found when the upstream is made, not by each connection.
        assert_eq!(
            true,
            error(Some(CLIENT_CERT), Some(OTHER_KEY)).starts_with(&format!(
                "{prefix}client_key is not the key of client_cert"
            )),
        );
        assert_eq!(
            format!("{prefix}no private key found in client_key"),
            error(Some(CLIENT_CERT), Some(CLIENT_CERT))
        );
        assert_eq!(
            true,
            error(Some(CLIENT_KEY), Some(CLIENT_KEY)).starts_with(&format!(
                "{prefix}no certificate found in client_cert"
            )),
        );

        // And it is on the peer of a request.
        assert_eq!(
            true,
            Upstream::new(
                "mtls",
                &conf(Some(CLIENT_CERT), Some(OTHER_KEY)),
                None
            )
            .is_err()
        );
    }
}
