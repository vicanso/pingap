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

use super::super::{Error, LOG_TARGET, Result};
use instant_acme::{
    Account, AccountBuilder, AccountCredentials, ExternalAccountKey,
    LetsEncrypt, NewAccount,
};
use pingap_config::{
    Category, CertificateConf, ConfigManager, StorageConf, acme_contacts,
    decode_eab_hmac,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tracing::{info, warn};

/// The remark the ACME account credentials are stored with.
pub(super) static ACCOUNT_REMARK: &str = "let's encrypt account credentials";

/// Where a certificate is ordered, and as whom: Let's Encrypt, as an
/// account that says nothing of itself, unless the certificate's entry
/// says otherwise.
#[derive(Clone, Default, PartialEq)]
pub(super) struct AcmeServer {
    /// The directory url of the CA; Let's Encrypt's production
    /// environment when `None`.
    pub(super) directory: Option<String>,
    /// A PEM file with the root the CA's own certificate is verified
    /// with; the roots of the system when `None`.
    pub(super) ca: Option<String>,
    /// External account binding: the key id and its key.
    pub(super) eab: Option<(String, Vec<u8>)>,
    /// The contacts of the account, as `mailto:` urls.
    pub(super) contact: Vec<String>,
    /// An RSA key for the certificate, and not the ECDSA one that is
    /// made otherwise.
    pub(super) rsa: bool,
}

// Without the key of the binding: the parameters of an order are logged.
impl std::fmt::Debug for AcmeServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeServer")
            .field("directory", &self.url())
            .field("ca", &self.ca)
            .field("eab", &self.eab.as_ref().map(|(kid, _)| kid))
            .field("contact", &self.contact)
            .field("rsa", &self.rsa)
            .finish()
    }
}

impl AcmeServer {
    pub(super) fn new(certificate: &CertificateConf) -> Self {
        let text = |value: &Option<String>| {
            value
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
        };
        Self {
            directory: text(&certificate.acme_directory),
            ca: text(&certificate.acme_ca),
            // Validated with the entry: a key that does not decode is no
            // binding, and the CA says so.
            eab: text(&certificate.acme_eab_kid).zip(
                certificate
                    .acme_eab_hmac
                    .as_deref()
                    .and_then(decode_eab_hmac),
            ),
            contact: certificate
                .acme_contact
                .as_deref()
                .map(|contact| {
                    acme_contacts(contact)
                        .map(|address| format!("mailto:{address}"))
                        .collect()
                })
                .unwrap_or_default(),
            rsa: certificate.acme_key_type.as_deref() == Some("rsa"),
        }
    }

    pub(super) fn url(&self) -> &str {
        self.directory
            .as_deref()
            .unwrap_or(LetsEncrypt::Production.url())
    }

    /// The storage entry the credentials of the account live in: one per
    /// CA, and per binding at a CA that binds accounts. Let's Encrypt's
    /// two keep the names they had.
    pub(super) fn account_storage_name(&self) -> String {
        let url = self.url();
        let kid = self.eab.as_ref().map(|(kid, _)| kid.as_str());
        match (url, kid) {
            (url, None) if url == LetsEncrypt::Production.url() => {
                account_storage_name(true).to_string()
            },
            (url, None) if url == LetsEncrypt::Staging.url() => {
                account_storage_name(false).to_string()
            },
            _ => {
                let mut hasher = Sha256::new();
                hasher.update(url.as_bytes());
                hasher.update([0]);
                hasher.update(kid.unwrap_or_default().as_bytes());
                let digest = hex::encode(hasher.finalize());
                format!("acme_account_{}", &digest[..16])
            },
        }
    }

    /// What an account is made or loaded with: the roots of the system,
    /// or the one root of a CA of one's own.
    fn account_builder(&self) -> Result<AccountBuilder> {
        match &self.ca {
            Some(path) => {
                Account::builder_with_root(pingap_util::resolve_path(path))
            },
            None => Account::builder(),
        }
        .map_err(|e| Error::Instant {
            category: "create_account".to_string(),
            source: e,
        })
    }
}

/// The storage entry the ACME account credentials live in, one per CA
/// environment.
pub(super) fn account_storage_name(production: bool) -> &'static str {
    if production {
        "lets_encrypt_account"
    } else {
        "lets_encrypt_staging_account"
    }
}

/// The ACME account: the one stored from an earlier order when it still
/// works, otherwise a new one, stored for the next time. Every order used to
/// register a new account, which Let's Encrypt rate-limits per IP and which
/// left a trail of one-shot accounts behind.
pub(super) async fn load_or_create_account(
    config_manager: &Arc<ConfigManager>,
    server: &AcmeServer,
) -> Result<Account> {
    let name = server.account_storage_name();
    let name = name.as_str();
    let stored: Option<StorageConf> = config_manager
        .get(Category::Storage, name)
        .await
        .unwrap_or_else(|e| {
            warn!(
                target: LOG_TARGET,
                error = %e,
                "load let's encrypt account fail, create a new one"
            );
            None
        });
    if let Some(stored) = stored {
        let account = match serde_json::from_str::<AccountCredentials>(
            &stored.value,
        ) {
            Ok(credentials) => {
                server
                    .account_builder()?
                    .from_credentials(credentials)
                    .await
            },
            Err(e) => {
                warn!(
                    target: LOG_TARGET,
                    error = %e,
                    "stored let's encrypt account is invalid, create a new one"
                );
                return create_account(config_manager, server, name).await;
            },
        };
        match account {
            Ok(account) => return Ok(account),
            Err(e) => warn!(
                target: LOG_TARGET,
                error = %e,
                "stored let's encrypt account is not usable, create a new one"
            ),
        }
    }
    create_account(config_manager, server, name).await
}

async fn create_account(
    config_manager: &Arc<ConfigManager>,
    server: &AcmeServer,
    name: &str,
) -> Result<Account> {
    let contact: Vec<&str> =
        server.contact.iter().map(String::as_str).collect();
    let external_account = server
        .eab
        .as_ref()
        .map(|(kid, key)| ExternalAccountKey::new(kid.clone(), key));
    let (account, credentials) = server
        .account_builder()?
        .create(
            &NewAccount {
                contact: &contact,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            server.url().to_string(),
            external_account.as_ref(),
        )
        .await
        .map_err(|e| Error::Instant {
            category: "create_account".to_string(),
            source: e,
        })?;
    info!(target: LOG_TARGET, "create let's encrypt account success");
    // Best effort: an order can proceed with an account that could not be
    // stored; the next one registers again.
    let value = match serde_json::to_string(&credentials) {
        Ok(value) => value,
        Err(e) => {
            warn!(
                target: LOG_TARGET,
                error = %e,
                "serialize let's encrypt account fail"
            );
            return Ok(account);
        },
    };
    let conf = StorageConf {
        category: "config".to_string(),
        value,
        secret: None,
        remark: Some(ACCOUNT_REMARK.to_string()),
        created_at: Some(pingap_core::now_sec()),
    };
    if let Err(e) = config_manager.update(Category::Storage, name, &conf).await
    {
        warn!(
            target: LOG_TARGET,
            error = %e,
            "save let's encrypt account fail"
        );
    }
    Ok(account)
}

#[cfg(test)]
mod tests {
    use super::{
        ACCOUNT_REMARK, AcmeServer, account_storage_name,
        load_or_create_account,
    };
    use instant_acme::{AccountCredentials, LetsEncrypt};
    use pingap_certificate::rcgen;
    use pingap_config::{
        Category, CertificateConf, StorageConf, new_file_config_manager,
    };
    use pretty_assertions::assert_eq;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    #[test]
    fn test_account_storage_name() {
        assert_eq!("lets_encrypt_account", account_storage_name(true));
        assert_eq!("lets_encrypt_staging_account", account_storage_name(false));
    }

    /// What a certificate's entry says of the CA, as an order uses it.
    #[test]
    fn test_acme_server() {
        let server = |conf: &str| {
            AcmeServer::new(&toml::from_str::<CertificateConf>(conf).unwrap())
        };

        // Nothing said: Let's Encrypt, under the name the account has
        // always been stored by.
        let default = server("domains = \"example.com\"");
        assert_eq!(AcmeServer::default(), default);
        assert_eq!(LetsEncrypt::Production.url(), default.url());
        assert_eq!("lets_encrypt_account", default.account_storage_name());
        assert_eq!(
            "lets_encrypt_staging_account",
            server(&format!(
                "acme_directory = \"{}\"",
                LetsEncrypt::Staging.url()
            ))
            .account_storage_name()
        );

        let zero = server(
            "acme_directory = \"https://acme.zerossl.com/v2/DV90\"\nacme_eab_kid = \"kid-1\"\nacme_eab_hmac = \"c2VjcmV0LWtleQ\"\nacme_contact = \"ops@example.com, mailto:sec@example.com\"\nacme_key_type = \"rsa\"\nacme_ca = \" /etc/ssl/ca.pem \"",
        );
        assert_eq!("https://acme.zerossl.com/v2/DV90", zero.url());
        assert_eq!(
            Some(("kid-1".to_string(), b"secret-key".to_vec())),
            zero.eab
        );
        assert_eq!(
            vec!["mailto:ops@example.com", "mailto:sec@example.com"],
            zero.contact
        );
        assert_eq!(true, zero.rsa);
        assert_eq!(Some("/etc/ssl/ca.pem".to_string()), zero.ca);
        // The key of the binding is not in what gets logged.
        let debug = format!("{zero:?}");
        assert_eq!(true, debug.contains("kid-1"), "{debug}");
        assert_eq!(false, debug.contains("115, 101"), "{debug}");

        // One account per CA, and per binding at one CA.
        let name = zero.account_storage_name();
        assert_eq!(true, name.starts_with("acme_account_"), "{name}");
        assert_eq!(29, name.len());
        let other_kid = server(
            "acme_directory = \"https://acme.zerossl.com/v2/DV90\"\nacme_eab_kid = \"kid-2\"\nacme_eab_hmac = \"c2VjcmV0LWtleQ\"",
        );
        let other_ca = server("acme_directory = \"https://ca.internal/acme\"");
        assert_eq!(true, name != other_kid.account_storage_name());
        assert_eq!(true, name != other_ca.account_storage_name());
        assert_eq!(
            true,
            other_kid.account_storage_name() != other_ca.account_storage_name()
        );
        // Let's Encrypt with a binding is not the account without one.
        let bound = server(
            "acme_eab_kid = \"kid-1\"\nacme_eab_hmac = \"c2VjcmV0LWtleQ\"",
        );
        assert_eq!(true, bound.account_storage_name().starts_with("acme_"));
    }

    #[test]
    fn test_acme_server_rejects_malformed_eab_hmac_and_bad_ca_builder() {
        super::super::order::ensure_crypto_provider();

        // Malformed base64 EAB HMAC values are rejected (eab remains None)
        // and leave the storage name unbound.
        for bad_hmac in [
            "not!valid!base64",
            "====",
            "",
            "   \t\n  ",
            "a",
            "abcde",
            "a=b=c",
        ] {
            let conf = CertificateConf {
                acme_eab_kid: Some("kid-bad".to_string()),
                acme_eab_hmac: Some(bad_hmac.to_string()),
                ..Default::default()
            };
            let server = AcmeServer::new(&conf);
            assert_eq!(
                None, server.eab,
                "accepted malformed hmac {bad_hmac:?}"
            );
            assert_eq!("lets_encrypt_account", server.account_storage_name());
        }

        // Valid base64url / standard base64 EAB HMAC keys are accepted.
        let valid_conf = CertificateConf {
            acme_eab_kid: Some("kid-ok".to_string()),
            acme_eab_hmac: Some(" -_8 ".to_string()),
            ..Default::default()
        };
        let valid = AcmeServer::new(&valid_conf);
        assert_eq!(Some(("kid-ok".to_string(), vec![0xfb, 0xff])), valid.eab);

        // `account_builder` with missing CA PEM file fails under `create_account`.
        let missing_ca = AcmeServer {
            ca: Some("/nonexistent/pingap-acme-missing-ca.pem".to_string()),
            ..Default::default()
        };
        let err = match missing_ca.account_builder() {
            Ok(_) => panic!("missing CA file must fail account_builder"),
            Err(err) => err.to_string(),
        };
        assert!(err.contains("category: create_account"), "{err}");

        // `account_builder` with invalid PEM content fails cleanly as well.
        let bad_ca_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(bad_ca_file.path(), b"not a pem certificate").unwrap();
        let bad_ca = AcmeServer {
            ca: Some(bad_ca_file.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let err = match bad_ca.account_builder() {
            Ok(_) => panic!("malformed CA file must fail account_builder"),
            Err(err) => err.to_string(),
        };
        assert!(err.contains("category: create_account"), "{err}");

        // Default system-root builder succeeds.
        assert_eq!(true, AcmeServer::default().account_builder().is_ok());
    }

    struct MockAcmeServer {
        port: u16,
        _ca_file: tempfile::NamedTempFile,
        new_acct_calls: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for MockAcmeServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = std::net::TcpStream::connect(("127.0.0.1", self.port));
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn spawn_mock_acme_server() -> MockAcmeServer {
        super::super::order::ensure_crypto_provider();

        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params =
            rcgen::CertificateParams::new(vec!["Mock ACME CA".to_string()])
                .unwrap();
        ca_params.is_ca =
            rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();

        let ca_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(ca_file.path(), &ca_pem).unwrap();

        let issuer = rcgen::Issuer::from_ca_cert_pem(&ca_pem, &ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let mut leaf_params =
            rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()])
                .unwrap();
        leaf_params.extended_key_usages =
            vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let cert_der =
            rustls::pki_types::CertificateDer::from(leaf_cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(
                leaf_key.serialize_der(),
            ),
        );
        let tls_config = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let new_acct_calls = Arc::new(AtomicUsize::new(0));
        let new_acct_calls_bg = new_acct_calls.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();

        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                let Ok((stream, _)) = listener.accept() else {
                    break;
                };
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let Ok(conn) =
                    rustls::ServerConnection::new(tls_config.clone())
                else {
                    continue;
                };
                let mut tls = rustls::StreamOwned::new(conn, stream);
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 2048];
                let header_end = loop {
                    match tls.read(&mut tmp) {
                        Ok(0) | Err(_) => break None,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) =
                                buf.windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                break Some(pos);
                            }
                        },
                    }
                };
                let Some(header_end) = header_end else {
                    continue;
                };
                let head =
                    String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let mut lines = head.split("\r\n");
                let req_line = lines.next().unwrap_or_default();
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let path = parts.next().unwrap_or_default().to_string();
                let content_length = lines
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let body_start = header_end + 4;
                while buf.len() < body_start + content_length {
                    match tls.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }

                let response = match (method.as_str(), path.as_str()) {
                    ("GET", "/directory") => {
                        let body = format!(
                            r#"{{"newNonce":"https://127.0.0.1:{port}/new-nonce","newAccount":"https://127.0.0.1:{port}/new-acct","newOrder":"https://127.0.0.1:{port}/new-order"}}"#
                        );
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    },
                    ("HEAD", "/new-nonce") | ("GET", "/new-nonce") => {
                        "HTTP/1.1 200 OK\r\nReplay-Nonce: test-nonce-1\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    },
                    ("POST", "/new-acct") => {
                        let idx =
                            new_acct_calls_bg.fetch_add(1, Ordering::SeqCst)
                                + 1;
                        let body = format!(
                            r#"{{"status":"valid","contact":[],"orders":"https://127.0.0.1:{port}/acct/{idx}/orders"}}"#
                        );
                        format!(
                            "HTTP/1.1 201 Created\r\nLocation: https://127.0.0.1:{port}/acct/{idx}\r\nReplay-Nonce: test-nonce-{idx}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    },
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string(),
                };
                let _ = tls.write_all(response.as_bytes());
                let _ = tls.flush();
            }
        });

        MockAcmeServer {
            port,
            _ca_file: ca_file,
            new_acct_calls,
            stop,
            handle: Some(handle),
        }
    }

    #[tokio::test]
    async fn test_load_or_create_account_handles_corrupted_stored_credentials()
    {
        let mock = spawn_mock_acme_server();
        let dir = tempfile::TempDir::new().unwrap();
        let manager = Arc::new(
            new_file_config_manager(&format!(
                "{}?separation=true",
                dir.path().to_string_lossy()
            ))
            .unwrap(),
        );
        let server = AcmeServer {
            directory: Some(format!(
                "https://127.0.0.1:{}/directory",
                mock.port
            )),
            ca: Some(mock._ca_file.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let storage_name = server.account_storage_name();

        // 1. Completely malformed JSON falls back to create_account and replaces
        // the corrupted storage entry cleanly.
        manager
            .update(
                Category::Storage,
                &storage_name,
                &StorageConf {
                    category: "config".to_string(),
                    value: "{not-valid-json".to_string(),
                    secret: None,
                    remark: Some(ACCOUNT_REMARK.to_string()),
                    created_at: None,
                },
            )
            .await
            .unwrap();
        let _account = load_or_create_account(&manager, &server).await.unwrap();
        assert_eq!(1, mock.new_acct_calls.load(Ordering::SeqCst));

        let stored: StorageConf = manager
            .get(Category::Storage, &storage_name)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(Some(ACCOUNT_REMARK.to_string()), stored.remark);
        let _ =
            serde_json::from_str::<AccountCredentials>(&stored.value).unwrap();

        // 2. Subsequent load uses the newly persisted valid credentials without
        // registering another account.
        let _reloaded =
            load_or_create_account(&manager, &server).await.unwrap();
        assert_eq!(1, mock.new_acct_calls.load(Ordering::SeqCst));

        // 3. Valid JSON missing required AccountCredentials fields also triggers
        // graceful fallback to create_account.
        manager
            .update(
                Category::Storage,
                &storage_name,
                &StorageConf {
                    category: "config".to_string(),
                    value: "{}".to_string(),
                    secret: None,
                    remark: Some(ACCOUNT_REMARK.to_string()),
                    created_at: None,
                },
            )
            .await
            .unwrap();
        let _recreated =
            load_or_create_account(&manager, &server).await.unwrap();
        assert_eq!(2, mock.new_acct_calls.load(Ordering::SeqCst));

        // 4. Valid AccountCredentials JSON shape with invalid PKCS#8 DER key
        // fails `from_credentials` and falls back to create_account.
        let broken_creds = serde_json::json!({
            "id": format!("https://127.0.0.1:{}/acct/broken", mock.port),
            "key_pkcs8": "bm90LWEta2V5",
            "directory": format!("https://127.0.0.1:{}/directory", mock.port),
        });
        manager
            .update(
                Category::Storage,
                &storage_name,
                &StorageConf {
                    category: "config".to_string(),
                    value: broken_creds.to_string(),
                    secret: None,
                    remark: Some(ACCOUNT_REMARK.to_string()),
                    created_at: None,
                },
            )
            .await
            .unwrap();
        let _recovered =
            load_or_create_account(&manager, &server).await.unwrap();
        assert_eq!(3, mock.new_acct_calls.load(Ordering::SeqCst));
    }
}
