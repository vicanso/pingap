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

use super::super::{AcmeDnsTask, Error, LOG_TARGET, Result};
use super::UpdateCertificateParams;
use super::account::load_or_create_account;
use super::http_challenge::{
    HTTP_01_TOKEN_REMARK, TOKEN_SETTLE_DELAY, remember_own_token,
};
use crate::dns_ali::AliDnsTask;
use crate::dns_cf::CfDnsTask;
use crate::dns_huawei::HuaweiDnsTask;
use crate::dns_manual::ManualDnsTask;
use crate::dns_tencent::TencentDnsTask;
use crate::dns_webhook::WebhookDnsTask;
use hickory_resolver::Resolver;
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RecordType;
use hickory_resolver::system_conf::read_system_conf;
use instant_acme::{
    ChallengeType, Identifier, NewOrder, OrderStatus, RetryPolicy,
};
use pingap_config::{Category, ConfigManager, DnsProvider, StorageConf};
use std::future::Future;
use std::sync::Arc;
#[cfg(feature = "openssl")]
use std::sync::Once;
use std::time::Duration;
use tracing::{error, info, warn};

/// ACME talks rustls even when the proxy TLS backend is OpenSSL, so the
/// process still needs a CryptoProvider. Prefer the shared installer when
/// the rustls backend owns it; otherwise install aws-lc-rs here once.
pub(super) fn ensure_crypto_provider() {
    #[cfg(feature = "tls-rustls")]
    {
        pingap_certificate::install_default_crypto_provider();
    }
    #[cfg(feature = "openssl")]
    {
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            let _ =
                rustls::crypto::aws_lc_rs::default_provider().install_default();
        });
    }
}

/// Adds the TXT record of a challenge with `task` and keeps the task in
/// `dns_tasks`, for the cleanup at the end of the order. `false` when the
/// record could not be added and the order goes on all the same, with one
/// that is `published` already.
///
/// The task is kept whatever became of the call: what it has added is
/// removed when the order ends, also when a step after this one fails or
/// the order runs out of time. It used to be kept only once its record
/// had been seen in the DNS, a minute and a half later, and an order that
/// ended in between left the record where it was.
///
/// A record left behind - by that, or by a process that was stopped in
/// the middle of an order - is refused as a duplicate by a provider when
/// the next order asks for it, which it does: the CA hands the unfinished
/// order out again, with the challenge it had. That failed every order
/// from then on, for as long as the CA kept that one. What the CA is to
/// find is there, so the order goes on.
async fn add_challenge_record(
    task: Box<dyn AcmeDnsTask>,
    dns_tasks: &mut Vec<Box<dyn AcmeDnsTask>>,
    name: &str,
    value: &str,
    published: impl Future<Output = bool>,
) -> Result<bool> {
    let added = task.add_txt_record(name, value).await;
    dns_tasks.push(task);
    let Err(e) = added else {
        return Ok(true);
    };
    if !published.await {
        return Err(e);
    }
    warn!(
        target: LOG_TARGET,
        error = %e,
        "the dns txt record of {name} could not be added and is published already, going on with it: it was left by an order that did not finish and is not removed by this one, remove it by hand"
    );
    Ok(false)
}

/// The values of the TXT records `name` has in the DNS, as this host
/// sees it.
async fn lookup_txt(
    resolver: &Resolver<TokioRuntimeProvider>,
    name: &str,
) -> std::result::Result<Vec<String>, hickory_resolver::net::NetError> {
    let response = resolver.lookup(name, RecordType::TXT).await?;
    Ok(response
        .answers()
        .iter()
        .filter_map(|record| match &record.data {
            hickory_resolver::proto::rr::RData::TXT(txt) => {
                Some(txt.to_string())
            },
            _ => None,
        })
        .collect())
}

/// A resolver on the system's DNS configuration for confirming that a TXT
/// record has propagated. No caching: the first lookup runs before the
/// record exists, and a cached NXDOMAIN (negative TTL is the SOA minimum -
/// often 600s, longer than the whole wait) would be replayed for every
/// remaining attempt, so the check could never see the record appear.
fn new_txt_resolver() -> Result<Resolver<TokioRuntimeProvider>> {
    // The system resolver, like everything else on this host uses; the
    // previous hardcoded default (Google public DNS) is only the fallback
    // when the system configuration is unreadable.
    let (resolver_config, mut resolver_options) = read_system_conf()
        .unwrap_or_else(|e| {
            warn!(
                target: LOG_TARGET,
                error = %e,
                "read system dns conf fail, use default resolver"
            );
            (ResolverConfig::default(), ResolverOpts::default())
        });
    resolver_options.cache_size = 0;
    let mut resolver_builder = Resolver::builder_with_config(
        resolver_config,
        TokioRuntimeProvider::default(),
    );
    *resolver_builder.options_mut() = resolver_options;
    resolver_builder.build().map_err(|e| Error::Fail {
        category: "build_resolver".to_string(),
        message: e.to_string(),
    })
}

/// How long one exchange with the CA, or with a dns provider, may take.
const ACME_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// The share of one domain in the time an order's authorizations may take:
/// the wait for its dns record (ten lookups, ten seconds apart) and the
/// requests around it.
const ACME_AUTHORIZATION_TIMEOUT: Duration = Duration::from_secs(150);

/// Runs `future` for at most `limit`.
///
/// Nothing in the client sets a timeout of its own, and a connection that
/// simply goes quiet never fails. The certificate task shares a background
/// service with others (log flush, log compression, certificate expiry),
/// which waits for every task before its next round: one request that
/// hung kept all of them from ever running again.
async fn bounded<T>(
    category: &str,
    limit: Duration,
    future: impl Future<Output = T>,
) -> Result<T> {
    tokio::time::timeout(limit, future)
        .await
        .map_err(|_| Error::Fail {
            category: category.to_string(),
            message: format!("no answer within {}s", limit.as_secs()),
        })
}

/// A certificate request for `names` with a new RSA key of 2048 bits: the
/// request in DER, the key in PEM.
fn rsa_request(names: Vec<String>) -> Result<(Vec<u8>, String)> {
    use pingap_certificate::rcgen;
    let fail = |e: rcgen::Error| Error::Fail {
        category: "finalize".to_string(),
        message: e.to_string(),
    };
    let key = rcgen::KeyPair::generate_rsa_for(
        &rcgen::PKCS_RSA_SHA256,
        rcgen::RsaKeySize::_2048,
    )
    .map_err(fail)?;
    let mut params = rcgen::CertificateParams::new(names).map_err(fail)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let request = params.serialize_request(&key).map_err(fail)?;
    Ok((request.der().to_vec(), key.serialize_pem()))
}

/// `name` as a provider this build can answer a DNS-01 challenge with.
fn parsed_dns_provider(name: &str) -> Result<DnsProvider> {
    match DnsProvider::parse(name) {
        Some(provider) => Ok(provider),
        None => Err(Error::Fail {
            category: "dns_provider".to_string(),
            message: format!(
                "Invalid dns_provider({name}), expect one of: {}",
                DnsProvider::ALL.map(DnsProvider::as_str).join(", ")
            ),
        }),
    }
}

/// The task that adds the TXT record for `provider`. An unknown name is an
/// error: it used to become the manual task and wait for a record nobody
/// adds.
fn new_dns_task(
    provider: &str,
    service_url: &str,
    config_manager: Arc<ConfigManager>,
) -> Result<Box<dyn AcmeDnsTask>> {
    match parsed_dns_provider(provider)? {
        DnsProvider::Ali => Ok(Box::new(AliDnsTask::new(service_url)?)),
        DnsProvider::Cf => Ok(Box::new(CfDnsTask::new(service_url)?)),
        DnsProvider::Tencent => Ok(Box::new(TencentDnsTask::new(service_url)?)),
        DnsProvider::Huawei => Ok(Box::new(HuaweiDnsTask::new(service_url)?)),
        DnsProvider::Webhook => Ok(Box::new(WebhookDnsTask::new(service_url)?)),
        DnsProvider::Manual => Ok(Box::new(ManualDnsTask::new(config_manager))),
    }
}

/// Builds an RFC 8737 self-signed certificate for TLS-ALPN-01 containing the
/// critical `id-pe-acmeIdentifier` (`1.3.6.1.5.5.7.1.31`) extension carrying
/// the DER-encoded 32-byte SHA-256 key-authorization digest.
fn build_tls_alpn_01_cert(
    domain: &str,
    key_auth_digest: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    use pingap_certificate::rcgen::{
        CertificateParams, CustomExtension, KeyPair, PKCS_ECDSA_P256_SHA256,
    };

    if key_auth_digest.len() != 32 {
        return Err(Error::Fail {
            category: "tls_alpn".to_string(),
            message: format!(
                "expected 32-byte key authorization digest, got {}",
                key_auth_digest.len()
            ),
        });
    }
    let mut der_octet_string = Vec::with_capacity(2 + 32);
    der_octet_string.push(0x04); // ASN.1 OCTET STRING tag
    der_octet_string.push(0x20); // length 32
    der_octet_string.extend_from_slice(key_auth_digest);

    let mut params =
        CertificateParams::new(vec![domain.to_string()]).map_err(|source| {
            Error::Rcgen {
                category: "tls_alpn".to_string(),
                source,
            }
        })?;
    let mut ext = CustomExtension::from_oid_content(
        &[1, 3, 6, 1, 5, 5, 7, 1, 31],
        der_octet_string,
    );
    ext.set_criticality(true);
    params.custom_extensions.push(ext);

    let key_pair =
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|source| {
            Error::Rcgen {
                category: "tls_alpn".to_string(),
                source,
            }
        })?;
    let cert =
        params
            .self_signed(&key_pair)
            .map_err(|source| Error::Rcgen {
                category: "tls_alpn".to_string(),
                source,
            })?;
    Ok((
        cert.pem().into_bytes(),
        key_pair.serialize_pem().into_bytes(),
    ))
}

/// Generates a new certificate from Let's Encrypt for the given domains.
/// The ACME protocol flow:
/// 1. Creates/retrieves an ACME account with Let's Encrypt
/// 2. Creates a new order for the domains to be certified
/// 3. For each domain:
///    - Gets the HTTP-01 challenge details
///    - Stores the challenge token response
///    - Notifies Let's Encrypt that the challenge is ready
/// 4. Waits for Let's Encrypt to verify domain ownership
/// 5. Generates a CSR (Certificate Signing Request)
/// 6. Submits the CSR and retrieves the signed certificate
///
/// Returns a tuple of (certificate_chain_pem, private_key_pem)
pub(super) async fn new_lets_encrypt(
    config_manager: Arc<ConfigManager>,
    params: UpdateCertificateParams,
) -> Result<(String, String)> {
    let mut domains: Vec<String> = params.domains.to_vec();
    // sort domain for comparing later
    domains.sort();
    info!(
        target: LOG_TARGET,
        domains = domains.join(","),
        directory = params.server.url(),
        "order a certificate by acme"
    );
    ensure_crypto_provider();
    // Before an account or an order. An unknown name used to become the
    // manual task and wait for a TXT record nobody adds.
    parsed_dns_provider(&params.dns_provider)?;

    let account = bounded(
        "create_account",
        ACME_REQUEST_TIMEOUT,
        load_or_create_account(&config_manager, &params.server),
    )
    .await??;

    let identifiers = domains
        .iter()
        .map(|item| Identifier::Dns(item.to_owned()))
        .collect::<Vec<Identifier>>();
    let mut order = bounded(
        "new_order",
        ACME_REQUEST_TIMEOUT,
        account.new_order(&NewOrder::new(&identifiers)),
    )
    .await?
    .map_err(|e| Error::Instant {
        category: "new_order".to_string(),
        source: e,
    })?;

    // `Ready` is an order whose authorizations are all valid already: the
    // CA keeps a validation for a while and reuses it. There is nothing
    // left to prove, the loop below finds every authorization valid and the
    // order goes straight on to be finalized. Only `Pending` used to be
    // accepted, so for as long as the CA remembered the validation every
    // attempt failed here, ten minutes apart.
    let state = order.state();
    if !matches!(state.status, OrderStatus::Pending | OrderStatus::Ready) {
        return Err(Error::Fail {
            message: format!(
                "order is neither pending nor ready, status: {:?}",
                state.status
            ),
            category: "order_status".to_string(),
        });
    }

    let mut dns_tasks = vec![];
    let mut alpn_domains = vec![];
    // Built on the first DNS-01 challenge and shared by the order's others.
    let mut resolver = None;

    // Every authorization may wait for its dns record to show up, on top of
    // the CA's own validation.
    let authorize_timeout = ACME_REQUEST_TIMEOUT * 3
        + ACME_AUTHORIZATION_TIMEOUT * domains.len() as u32;
    let result = bounded("authorize", authorize_timeout, async {
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut authz = result.map_err(|e| Error::Instant {
                category: "authorizations".to_string(),
                source: e,
            })?;
            info!(
                target: LOG_TARGET,
                status = format!("{:?}", authz.status),
                "authorization from let's encrypt"
            );
            match authz.status {
                instant_acme::AuthorizationStatus::Pending => {},
                instant_acme::AuthorizationStatus::Valid => continue,
                // Invalid / Revoked / Deactivated / Expired: surface an error
                // instead of panicking the renewal background task.
                _ => {
                    return Err(Error::Fail {
                        category: "authorization_status".to_string(),
                        message: format!(
                            "unexpected authorization status: {:?}",
                            authz.status
                        ),
                    });
                },
            }

            let mut challenge = if params.dns_challenge {
                let challenge = authz
                    .challenge(ChallengeType::Dns01)
                    .ok_or_else(|| Error::NotFound {
                        message: "Dns01 challenge not found".to_string(),
                    })?;
                let identifier = challenge.identifier().to_string();
                let identifier =
                    identifier.strip_prefix("*.").unwrap_or(&identifier);
                let dns_txt_value = challenge.key_authorization().dns_value();
                let acme_dns_name = format!("_acme-challenge.{identifier}");
                let task = new_dns_task(
                    &params.dns_provider,
                    &params.dns_service_url,
                    config_manager.clone(),
                )?;

                info!(
                    target: LOG_TARGET,
                    dns_provider = params.dns_provider,
                    dns_txt_value,
                    "start add dns txt record for {acme_dns_name}"
                );
                // Before the record is added: this can fail, and a record
                // that is there by then would be left behind.
                let resolver = match &resolver {
                    Some(resolver) => resolver,
                    None => resolver.insert(new_txt_resolver()?),
                };
                let added = add_challenge_record(
                    task,
                    &mut dns_tasks,
                    &acme_dns_name,
                    &dns_txt_value,
                    async {
                        lookup_txt(resolver, &acme_dns_name).await.is_ok_and(
                            |records| records.contains(&dns_txt_value),
                        )
                    },
                )
                .await?;
                if added {
                    info!(
                        target: LOG_TARGET,
                        dns_provider = params.dns_provider,
                        dns_txt_value,
                        "add dns txt record success for {acme_dns_name}"
                    );
                }
                // dns txt record may take a while to propagate, so we need to retry
                let mut confirmed = false;
                for i in 0..10 {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    info!(
                        target: LOG_TARGET,
                        "lookup dns txt record of {acme_dns_name}, times:{i}"
                    );
                    match lookup_txt(resolver, &acme_dns_name).await {
                        Ok(txt_records) => {
                            let matched =
                                txt_records.contains(&dns_txt_value);
                            // The name accumulates stale values when earlier
                            // runs were killed before their cleanup, so a
                            // `matched: false` is only interpretable next to
                            // the value this run is actually waiting for.
                            info!(
                                target: LOG_TARGET,
                                expected = dns_txt_value,
                                "get dns txt records: {:?}, matched: {matched}",
                                txt_records
                            );
                            if matched {
                                confirmed = true;
                                break;
                            }
                        },
                        // Expected on the early attempts - NXDOMAIN until the
                        // record propagates - but it has to be visible: these
                        // errors were silently swallowed before, which made a
                        // check that never succeeded look like one that never
                        // ran.
                        Err(e) => {
                            warn!(
                                target: LOG_TARGET,
                                error = %e,
                                "lookup dns txt record of {acme_dns_name} fail"
                            );
                        },
                    }
                }
                if !confirmed {
                    // Not fatal by design: this check watches propagation from
                    // this host's viewpoint, while the CA resolves against the
                    // authoritative servers itself - so proceed and let it
                    // decide. Say so, though, or a validation failure right
                    // after looks inexplicable.
                    warn!(
                        target: LOG_TARGET,
                        expected = dns_txt_value,
                        "dns txt record of {acme_dns_name} was not confirmed, proceeding to let the CA validate"
                    );
                }
                challenge
            } else if params.tls_alpn_challenge {
                let challenge = authz
                    .challenge(ChallengeType::TlsAlpn01)
                    .ok_or_else(|| Error::NotFound {
                        message: "TlsAlpn01 challenge not found".to_string(),
                    })?;
                let identifier = challenge.identifier().to_string();
                let digest = challenge.key_authorization().digest();
                let (cert_pem, key_pem) =
                    build_tls_alpn_01_cert(&identifier, digest.as_ref())?;
                pingap_certificate::set_acme_alpn_cert(
                    &identifier,
                    &cert_pem,
                    &key_pem,
                )
                .map_err(|e| Error::Fail {
                    category: "tls_alpn".to_string(),
                    message: e.to_string(),
                })?;
                alpn_domains.push(identifier.clone());
                info!(
                    target: LOG_TARGET,
                    identifier,
                    "installed acme tls-alpn-01 challenge certificate"
                );
                challenge
            } else {
                let challenge = authz
                    .challenge(ChallengeType::Http01)
                    .ok_or_else(|| Error::NotFound {
                        message: "Http01 challenge not found".to_string(),
                    })?;

                let identifier = challenge.identifier().to_string();
                let key_auth = challenge.key_authorization();
                remember_own_token(&challenge.token, key_auth.as_str());
                config_manager
                    .update(
                        Category::Storage,
                        &challenge.token,
                        &StorageConf {
                            value: key_auth.as_str().to_string(),
                            category: "config".to_string(),
                            secret: None,
                            remark: Some(HTTP_01_TOKEN_REMARK.to_string()),
                            // Tokens are never deleted on completion (another
                            // process may still be serving them); the age
                            // based cleanup keys off this instead.
                            created_at: Some(pingap_core::now_sec()),
                        },
                    )
                    .await
                    .map_err(|e| Error::Fail {
                        category: "save_token".to_string(),
                        message: e.to_string(),
                    })?;
                // The identifier ties the token to its authorization: an
                // order for apex + wildcard runs several of these, and a
                // later validation failure names the domain, not the token.
                info!(
                    target: LOG_TARGET,
                    token = challenge.token,
                    identifier,
                    "save let's encrypt http-01 challenge token",
                );
                // Another instance may be the one the CA reaches, and it
                // answers from what it last read from the storage.
                tokio::time::sleep(TOKEN_SETTLE_DELAY).await;
                challenge
            };
            challenge.set_ready().await.map_err(|e| Error::Instant {
                category: "set_challenge_ready".to_string(),
                source: e,
            })?;
        }

        let status = order
            .poll_ready(
                &RetryPolicy::default().timeout(Duration::from_secs(60)),
            )
            .await
            .map_err(|e| Error::Instant {
                category: "poll_ready".to_string(),
                source: e,
            })?;

        if status != OrderStatus::Ready {
            return Err(Error::Fail {
                category: "poll_ready".to_string(),
                message: format!("unexpected order status: {status:?}"),
            });
        }
        Ok(())
    })
    .await
    .and_then(|result| result);

    // Always remove ephemeral TLS-ALPN-01 challenge certificates once
    // authorization finishes or times out.
    for domain in &alpn_domains {
        pingap_certificate::remove_acme_alpn_cert(domain);
    }

    // After a timeout as well: the records that were added are still there.
    for task in dns_tasks.iter() {
        // ignore done error
        let done = bounded("dns_done", ACME_REQUEST_TIMEOUT, task.done())
            .await
            .and_then(|result| result);
        if let Err(err) = done {
            error!(
                target: LOG_TARGET,
                error = err.to_string(),
                "remove acme dns text record fail"
            );
        }
    }
    result?;

    let private_key_pem = if params.server.rsa {
        // The order makes an ECDSA key itself and nothing else: for an
        // RSA one the request is made here. Off the threads that serve
        // requests, a key of this kind takes its time.
        let names = domains.clone();
        let (csr, key) =
            tokio::task::spawn_blocking(move || rsa_request(names))
                .await
                .map_err(|e| Error::Fail {
                    category: "finalize".to_string(),
                    message: e.to_string(),
                })??;
        bounded("finalize", ACME_REQUEST_TIMEOUT, order.finalize_csr(&csr))
            .await?
            .map_err(|e| Error::Instant {
                category: "finalize".to_string(),
                source: e,
            })?;
        key
    } else {
        bounded("finalize", ACME_REQUEST_TIMEOUT, order.finalize())
            .await?
            .map_err(|e| Error::Instant {
                category: "finalize".to_string(),
                source: e,
            })?
    };
    let cert_chain_pem = bounded(
        "poll_certificate",
        ACME_REQUEST_TIMEOUT * 2,
        order.poll_certificate(
            &RetryPolicy::default().timeout(Duration::from_secs(60)),
        ),
    )
    .await?
    .map_err(|e| Error::Instant {
        category: "poll_certificate".to_string(),
        source: e,
    })?;

    Ok((cert_chain_pem, private_key_pem))
}

#[cfg(test)]
mod tests {
    use super::super::UpdateCertificateParams;
    use super::{
        AcmeDnsTask, Error, Result, add_challenge_record, bounded,
        build_tls_alpn_01_cert, new_dns_task, new_txt_resolver, rsa_request,
    };
    use pingap_certificate::rcgen;
    use pingap_config::{CertificateConf, new_memory_config_manager};
    use pretty_assertions::assert_eq;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// A DNS task that says what was asked of it, and whose record can
    /// not be added when it is told so.
    struct RecordedTask {
        refuses: bool,
        calls: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait::async_trait]
    impl AcmeDnsTask for RecordedTask {
        async fn add_txt_record(
            &self,
            domain: &str,
            value: &str,
        ) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("add {domain} {value}"));
            if self.refuses {
                return Err(Error::Fail {
                    category: "ali".to_string(),
                    message: "DomainRecordDuplicate".to_string(),
                });
            }
            Ok(())
        }
        async fn done(&self) -> Result<()> {
            self.calls.lock().unwrap().push("done".to_string());
            Ok(())
        }
    }

    /// The task of a challenge is kept for the cleanup from the moment it
    /// is asked to add its record, and a record that cannot be added and
    /// is published already does not end the order.
    ///
    /// Regression: the task was kept only after its record had been seen
    /// in the DNS, a minute and a half later, so an order that ended in
    /// between left the record behind. The CA hands an unfinished order
    /// out again with the challenge it had, the provider refused the
    /// record that was there as a duplicate, and every order failed from
    /// then on.
    #[tokio::test]
    async fn test_challenge_record_is_kept_for_the_cleanup() {
        let calls = Arc::new(Mutex::new(vec![]));
        let task = |refuses: bool| -> Box<dyn AcmeDnsTask> {
            Box::new(RecordedTask {
                refuses,
                calls: calls.clone(),
            })
        };
        let name = "_acme-challenge.example.com";
        let mut kept = vec![];

        // Added: kept, and nobody looks whether it is published.
        let added = add_challenge_record(
            task(false),
            &mut kept,
            name,
            "value",
            async { panic!("not asked when the record was added") },
        )
        .await
        .unwrap();
        assert_eq!((true, 1), (added, kept.len()));

        // Refused and there already: the order goes on, and the task is
        // kept all the same.
        let added =
            add_challenge_record(task(true), &mut kept, name, "value", async {
                true
            })
            .await
            .unwrap();
        assert_eq!((false, 2), (added, kept.len()));

        // Refused and not there: the error of the provider, and the task
        // is kept for what it may have done.
        let error =
            add_challenge_record(task(true), &mut kept, name, "value", async {
                false
            })
            .await
            .unwrap_err();
        assert_eq!(true, error.to_string().contains("DomainRecordDuplicate"));
        assert_eq!(3, kept.len());

        for task in kept.iter() {
            task.done().await.unwrap();
        }
        assert_eq!(
            3,
            calls
                .lock()
                .unwrap()
                .iter()
                .filter(|call| *call == "done")
                .count()
        );
    }

    /// An exchange that gets no answer ends, with an error that says so.
    #[tokio::test]
    async fn test_bounded() {
        let result = bounded("new_order", Duration::from_millis(20), async {
            tokio::time::sleep(Duration::from_secs(30)).await;
        })
        .await;
        assert_eq!(
            "Let's Encrypt operation failed: no answer within 0s, category: new_order",
            result.unwrap_err().to_string()
        );
        let result =
            bounded("new_order", Duration::from_secs(5), async { 7 }).await;
        assert_eq!(7, result.unwrap());
    }

    /// An RSA key and a request for it that names the domains.
    #[test]
    fn test_rsa_request() {
        let (csr, key) = rsa_request(vec![
            "example.com".to_string(),
            "*.example.com".to_string(),
        ])
        .unwrap();
        assert_eq!(true, key.starts_with("-----BEGIN PRIVATE KEY-----"));
        let key = rcgen::KeyPair::from_pem(&key).unwrap();
        assert_eq!(true, key.is_compatible(&rcgen::PKCS_RSA_SHA256));
        let request = rcgen::CertificateSigningRequestParams::from_der(
            &csr.as_slice().into(),
        )
        .unwrap();
        assert_eq!(
            vec![
                rcgen::SanType::DnsName("example.com".try_into().unwrap()),
                rcgen::SanType::DnsName("*.example.com".try_into().unwrap()),
            ],
            request.params.subject_alt_names
        );
    }

    /// The name an order stores is the canonical spelling. An unknown name
    /// is kept, and the task for it fails instead of waiting on a TXT
    /// record nobody adds.
    #[test]
    fn test_dns_task_follows_the_provider() {
        let provider_of = |dns_provider: Option<&str>| {
            let certificate = CertificateConf {
                acme: Some("lets_encrypt".to_string()),
                domains: Some("example.com".to_string()),
                dns_provider: dns_provider.map(str::to_string),
                ..Default::default()
            };
            match UpdateCertificateParams::of("site", &certificate) {
                Some(params) => params.dns_provider,
                None => panic!("an entry with acme and a domain is ordered"),
            }
        };
        assert_eq!("manual", provider_of(None).as_str());
        assert_eq!("manual", provider_of(Some("")).as_str());
        assert_eq!("manual", provider_of(Some("  manual ")).as_str());
        assert_eq!("cf", provider_of(Some("Cloudflare")).as_str());
        assert_eq!("ali", provider_of(Some(" ALI ")).as_str());
        assert_eq!("route53", provider_of(Some("  route53")).as_str());

        let manager = Arc::new(new_memory_config_manager("", None));
        let task =
            |name: &str, url: &str| new_dns_task(name, url, manager.clone());
        match task("manual", "") {
            Ok(_built) => {},
            Err(err) => panic!("manual needs no service url: {err}"),
        }
        match task("", "") {
            Ok(_built) => {},
            Err(err) => panic!("an empty provider is manual: {err}"),
        }
        match task("nope", "") {
            Ok(_built) => {
                panic!("an unknown provider must not become the manual task")
            },
            Err(err) => assert_eq!(
                "Let's Encrypt operation failed: Invalid dns_provider(nope), expect one of: ali, cf, tencent, huawei, webhook, manual, category: dns_provider",
                err.to_string()
            ),
        }
        match task("aliyun", "https://alidns.aliyuncs.com/") {
            Ok(_built) => panic!("ali without credentials must fail"),
            Err(err) => assert_eq!(
                "Let's Encrypt operation failed: access_key_id or access_key_secret is required, category: ali",
                err.to_string()
            ),
        }
    }

    #[test]
    fn test_build_tls_alpn_01_cert_contains_critical_acme_extension() {
        let digest = [0xab_u8; 32];
        let (cert_pem, key_pem) =
            build_tls_alpn_01_cert("alpn.example.com", &digest).unwrap();
        assert_eq!(true, !key_pem.is_empty());

        let (_, pem) = x509_parser::pem::parse_x509_pem(&cert_pem).unwrap();
        let (_, x509) =
            x509_parser::parse_x509_certificate(&pem.contents).unwrap();
        let acme_ext = x509
            .extensions()
            .iter()
            .find(|ext| ext.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
            .expect("missing id-pe-acmeIdentifier extension");
        assert_eq!(true, acme_ext.critical);
        let mut expected = vec![0x04, 0x20];
        expected.extend_from_slice(&digest);
        assert_eq!(expected.as_slice(), acme_ext.value);
    }

    #[test]
    fn test_build_tls_alpn_01_cert_rejects_bad_digest_length() {
        let err = build_tls_alpn_01_cert("alpn.example.com", &[0u8; 31])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("expected 32-byte key authorization digest, got 31"),
            "{err}"
        );
    }

    #[test]
    fn test_new_dns_task_all_providers() {
        let manager = Arc::new(new_memory_config_manager("", None));
        assert_eq!(
            true,
            new_dns_task(
                "cf",
                "https://api.cloudflare.com?token=tok",
                manager.clone()
            )
            .is_ok()
        );
        assert_eq!(
            true,
            new_dns_task(
                "tencent",
                "https://dnspod.tencentcloudapi.com?access_key_id=id&access_key_secret=sec",
                manager.clone()
            )
            .is_ok()
        );
        assert_eq!(
            true,
            new_dns_task(
                "huawei",
                "https://dns.myhuaweicloud.com?access_key_id=id&access_key_secret=sec",
                manager.clone()
            )
            .is_ok()
        );
        assert_eq!(
            true,
            new_dns_task(
                "webhook",
                "https://example.com/hook?token=tok",
                manager
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn test_new_txt_resolver_builds_uncached() {
        let resolver = new_txt_resolver().unwrap();
        assert_eq!(0, resolver.options().cache_size);
    }
}
