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

use super::{Error, LOG_TARGET, Result, dns_service_url_from_env};
use account::AcmeServer;
use async_trait::async_trait;
use http_challenge::{TOKEN_CLEAR_INTERVAL, clear_stale_http_tokens};
use instant_acme::LetsEncrypt;
use order::new_lets_encrypt;
use parking_lot::Mutex;
use pingap_certificate::{
    Certificate, CertificateProvider, parse_leaf_chain_certificates,
    update_certificates,
};
use pingap_config::{
    Category, CertificateConf, ConfigManager, DNS_PROVIDER_MANUAL,
    PingapConfig, normalize_dns_provider,
};
use pingap_core::{
    BackgroundTask, Error as ServiceError, NotificationData, NotificationLevel,
    NotificationSender,
};
use scopeguard::defer;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tracing::{debug, error, info, warn};

mod account;
mod http_challenge;
mod order;
#[cfg(test)]
mod tests;

pub use http_challenge::{handle_lets_encrypt, is_http_challenge_path};

/// Updates the certificate for the given name and domains using Let's Encrypt.
/// Result of an ACME order attempt under distributed locking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OrderOutcome {
    /// A new certificate was issued and persisted to storage.
    Renewed,
    /// Another instance held the distributed renewal lock for this entry.
    SkippedLockHeld,
    /// Storage already held a valid matching certificate after lock acquisition.
    AlreadyFresh,
}

/// This function will:
/// 1. Verify the certificate configuration can be addressed for saving
/// 2. Generate a new certificate from Let's Encrypt
/// 3. Update the configuration with the new certificate
async fn update_certificate_lets_encrypt(
    config_manager: Arc<ConfigManager>,
    params: UpdateCertificateParams,
) -> Result<OrderOutcome> {
    // Resolve the certificate conf BEFORE talking to the CA, and treat a miss
    // as an error. `get` addresses the conf by its canonical file
    // (`certificates.toml` / `certificates/<name>.toml`), while the loader
    // accepts any layout it can glob - so a certificate defined in a combined
    // file starts up fine but cannot be found here. This used to be a silent
    // `if let Some`, which dropped the freshly issued certificate on the
    // floor: renewal logged success, no error anywhere, every handshake
    // failed with "no match certificate", and the next cycle re-issued from
    // scratch until Let's Encrypt's duplicate-certificate rate limit cut it
    // off. Checking first also means a config that cannot take the
    // certificate never burns an issuance against that rate limit.
    //
    // A storage that takes no writes at all comes first: a directory of hcl
    // or kdl files is read but never written, and the lookup below misses
    // there as well, with advice about layouts that does not apply.
    config_manager.ensure_writable().map_err(|e| Error::Fail {
        category: "save_config".to_string(),
        message: e.to_string(),
    })?;
    let cert: Option<CertificateConf> = config_manager
        .get(Category::Certificate, &params.name)
        .await
        .map_err(|e| Error::Fail {
            category: "load_config".to_string(),
            message: e.to_string(),
        })?;
    let Some(cert) = cert else {
        return Err(Error::Fail {
            category: "save_config".to_string(),
            message: format!(
                "certificate({}) is not stored where this config layout saves it, so the issued certificate could not be persisted. Pingap normalizes the layout at startup; restart to migrate, or move the [certificates.{}] section into its canonical file.",
                params.name, params.name
            ),
        });
    };
    // Nor does one that the storage no longer gives to ACME: the entry is
    // ordered for by a process that runs with what the storage held
    // before - one that does not reload, or whose reload fails on another
    // part of the document. The certificate would be issued and dropped,
    // at every attempt.
    if !cert.is_acme() {
        return Err(Error::Fail {
            category: "save_config".to_string(),
            message: format!(
                "certificate({}) is no longer one of acme in the storage, so nothing is ordered for it; the running configuration is not the stored one",
                params.name
            ),
        });
    }
    // And one whose write would be refused: a file beside the ones of the
    // layout, put there while the process runs, defines certificates as
    // well, and writing this one would define them twice. The certificate
    // would be issued, and dropped when it could not be stored.
    //
    // The same for what the order stores on its way, the account and the
    // token of an http-01 challenge: where a category is one file, a
    // table of the storages in another file has both refused, the first
    // with a new account registered at every attempt and the second once
    // the order is made.
    let account = params.server.account_storage_name();
    for (category, name) in [
        (Category::Certificate, params.name.as_str()),
        (Category::Storage, account.as_str()),
    ] {
        config_manager
            .ensure_entry_writable(category, name)
            .await
            .map_err(|e| Error::Fail {
                category: "save_config".to_string(),
                message: e.to_string(),
            })?;
    }

    if params.server.url() == LetsEncrypt::Staging.url() {
        warn!(
            target: LOG_TARGET,
            name = params.name,
            "using Let's Encrypt staging directory; issued certificates are not trusted by browsers"
        );
    }

    // Acquire a distributed renewal lock before creating an ACME order so
    // multiple instances sharing etcd never race to order duplicate
    // certificates against the CA's rate limit. Single-node file/memory
    // storage returns a no-op lock immediately.
    let lock_key = format!("acme/{}", params.name);
    let Some(lock) = config_manager
        .try_acquire_lock(&lock_key, Duration::from_secs(60))
        .await
        .map_err(|e| Error::Fail {
            category: "lock".to_string(),
            message: e.to_string(),
        })?
    else {
        info!(
            target: LOG_TARGET,
            name = params.name,
            "acme renewal lock held by another instance, skipping"
        );
        return Ok(OrderOutcome::SkippedLockHeld);
    };

    // Re-check stored certificate after acquiring the lock: another instance
    // may have completed renewal while we waited.
    let already_fresh = config_manager
        .get::<CertificateConf>(Category::Certificate, &params.name)
        .await
        .ok()
        .flatten()
        .is_some_and(|latest| latest.is_acme() && is_usable(&latest, &params));
    if already_fresh {
        info!(
            target: LOG_TARGET,
            name = params.name,
            "certificate already renewed by another instance, skipping"
        );
        lock.release().await;
        return Ok(OrderOutcome::AlreadyFresh);
    }

    // get new certificate from lets encrypt
    let order_result =
        new_lets_encrypt(config_manager.clone(), params.clone()).await;
    let store_result = match order_result {
        Ok((pem, key)) => {
            store_certificate(&config_manager, &params.name, pem, key)
                .await
                .map(|()| OrderOutcome::Renewed)
        },
        Err(err) => Err(err),
    };
    lock.release().await;
    store_result
}

/// Stores the certificate an order gave into its entry, as the entry is
/// stored now.
///
/// It used to go into the entry as it was read before the order, and an
/// order takes its time: seconds at the least, minutes with a DNS record to
/// wait for. Whatever was changed in the entry meanwhile was written over
/// with what it had been, and an entry that was removed meanwhile was
/// written back. One that was taken from ACME meanwhile - `acme` removed,
/// a certificate of one's own put in - is left as it is: the certificate
/// it has is not the task's to replace. Now that an entry is ordered for while its configuration
/// is being worked on, and not only when the process starts, that is no
/// longer a matter of bad luck.
async fn store_certificate(
    config_manager: &ConfigManager,
    name: &str,
    pem: String,
    key: String,
) -> Result<()> {
    // `None` while the entry has not been seen: it is not there.
    let mut of_acme = None;
    config_manager
        .modify(Category::Certificate, name, |cert: &mut CertificateConf| {
            of_acme = Some(cert.is_acme());
            if !cert.is_acme() {
                return false;
            }
            cert.tls_cert = Some(pem);
            cert.tls_key = Some(key);
            true
        })
        .await
        .map_err(|e| Error::Fail {
            category: "save_config".to_string(),
            message: e.to_string(),
        })?;
    let gone = match of_acme {
        Some(true) => return Ok(()),
        Some(false) => "is no longer one of acme",
        None => "was removed",
    };
    Err(Error::Fail {
        category: "save_config".to_string(),
        message: format!(
            "certificate({name}) {gone} since it was ordered, the new certificate is not stored"
        ),
    })
}

/// What a certificate is ordered with: the settings of its entry that the
/// order goes by.
#[derive(Debug, Clone, PartialEq)]
struct UpdateCertificateParams {
    name: String,
    domains: Vec<String>,
    buffer_days: u16,
    dns_challenge: bool,
    tls_alpn_challenge: bool,
    dns_provider: String,
    dns_service_url: String,
    server: AcmeServer,
}

impl UpdateCertificateParams {
    /// What the entry `name` is ordered with, `None` when it is not one
    /// that is ordered: no `acme`, or no domains.
    fn of(name: &str, certificate: &CertificateConf) -> Option<Self> {
        let acme = certificate.acme.as_deref().unwrap_or_default();
        let domains = certificate.domains.as_deref().unwrap_or_default();
        if acme.is_empty() || domains.is_empty() {
            return None;
        }
        let dns_service_url = dns_service_url_from_env(
            certificate.dns_service_url.as_deref().unwrap_or_default(),
        );
        Some(Self {
            name: name.to_string(),
            buffer_days: certificate.buffer_days.unwrap_or_default(),
            domains: ordered_domains(domains),
            dns_challenge: certificate.dns_challenge.unwrap_or_default(),
            tls_alpn_challenge: certificate
                .tls_alpn_challenge
                .unwrap_or_default(),
            // A known name is stored in its canonical spelling. An empty
            // value is manual. A name `validate` rejects is kept as
            // written, so the order fails instead of waiting on a TXT
            // record nobody will add.
            dns_provider: {
                let configured =
                    certificate.dns_provider.as_deref().unwrap_or_default();
                match normalize_dns_provider(configured) {
                    Some(name) => name.to_string(),
                    None => configured.trim().to_string(),
                }
            },
            dns_service_url,
            server: AcmeServer::new(certificate),
        })
    }
}

/// The entries a reload has handed over and the task has not come for
/// yet, with when they were.
static HANDED_OVER: LazyLock<Mutex<HashMap<String, Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// How long a name that was handed over is kept for the task. It comes
/// by every minute, or after however long the orders of a run take; a
/// name that is still there after a day is of an entry that was taken out
/// again before it did.
const HANDED_OVER_KEPT: Duration = Duration::from_secs(24 * 3600);

/// Tells the ACME task of the entries a reload has just given it, new or
/// with other settings: it looks at them at its next run.
///
/// The task finds most of them by itself, by what they are ordered with
/// now and were the run before. Not every one: an entry that was taken
/// out and put back as it was between two runs looks the same to it, and
/// so does one that was changed and changed back. A minute lies between
/// two runs, or the minutes an order takes.
pub fn hand_over(names: &[String]) {
    if names.is_empty() {
        return;
    }
    let now = Instant::now();
    let mut handed = HANDED_OVER.lock();
    handed.extend(names.iter().map(|name| (name.clone(), now)));
}

/// The orders of one certificate that failed in a row, and when the next
/// one may be tried.
#[derive(Clone, Copy, Default)]
struct Retry {
    failures: u32,
    not_before: u64,
}

const RETRY_FIRST_DELAY: u64 = 10 * 60;
const RETRY_MAX_DELAY: u64 = 6 * 3600;

/// How long to wait after `failures` failed orders in a row: ten minutes,
/// doubled each time, six hours at most.
///
/// A failed order used to be tried again at the next check, ten minutes
/// later and for ever, which is more than the five failed validations an
/// hour a CA allows a name: a domain that could not be validated locked
/// itself out, and so did every other order for it.
fn retry_delay(failures: u32) -> u64 {
    let doublings = failures.saturating_sub(1).min(16);
    (RETRY_FIRST_DELAY << doublings).min(RETRY_MAX_DELAY)
}

/// The names a certificate is ordered for, from the `domains` of its
/// entry: in lower case, which is how a CA writes them into the
/// certificate. Written as `Example.com`, the name was never one the
/// certificate that came back was for: its domains had "changed" every
/// time they were looked at, and it was ordered again every time.
fn ordered_domains(domains: &str) -> Vec<String> {
    domains
        .split(',')
        .map(|item| item.trim().to_lowercase())
        .filter(|item| !item.is_empty())
        .collect()
}

/// Whether `conf` holds a certificate that `params` can go on with: one
/// that parses, is for the same domains, and is not due for renewal.
fn same_domain_set(wanted: &[String], held: &[String]) -> bool {
    if wanted.len() != held.len() {
        return false;
    }
    let mut wanted: Vec<String> =
        wanted.iter().map(|d| d.to_ascii_lowercase()).collect();
    let mut held: Vec<String> =
        held.iter().map(|d| d.to_ascii_lowercase()).collect();
    wanted.sort_unstable();
    held.sort_unstable();
    wanted == held
}

fn is_usable(conf: &CertificateConf, params: &UpdateCertificateParams) -> bool {
    let pem = conf.tls_cert.as_deref().unwrap_or_default();
    let key = conf.tls_key.as_deref().unwrap_or_default();
    if pem.is_empty() || key.is_empty() {
        return false;
    }
    let Ok((certificate, _)) = parse_leaf_chain_certificates(pem, key) else {
        return false;
    };
    same_domain_set(&params.domains, &certificate.domains)
        && certificate.valid(params.buffer_days)
}

/// Asks the CA for a certificate and stores it. A field of the task, so
/// that a test can stand in for the CA.
type Order = Box<
    dyn Fn(
            Arc<ConfigManager>,
            UpdateCertificateParams,
        )
            -> Pin<Box<dyn Future<Output = Result<OrderOutcome>> + Send>>
        + Send
        + Sync,
>;

struct LetsEncryptTask {
    config_manager: Arc<ConfigManager>,
    certificate_provider: Arc<dyn CertificateProvider>,
    sender: Option<Arc<NotificationSender>>,
    running: AtomicBool,
    order: Order,
    retries: Mutex<HashMap<String, Retry>>,
    /// What each entry was ordered with when the task last ran.
    seen: Mutex<HashMap<String, UpdateCertificateParams>>,
}

impl LetsEncryptTask {
    async fn notify(&self, data: NotificationData) {
        if let Some(sender) = &self.sender {
            sender.notify(data).await;
        }
    }

    fn retry_of(&self, name: &str) -> Option<Retry> {
        let retries = self.retries.lock();
        retries.get(name).copied()
    }

    fn clear_retry(&self, name: &str) {
        let mut retries = self.retries.lock();
        retries.remove(name);
    }

    /// Notes what the entries are ordered with now, and returns the names
    /// of those that are news: an entry that was not there the last time,
    /// or whose settings are not what they were. That is how a reload
    /// hands an entry over - the task reads the running configuration at
    /// every run, and a change to it used to wait for a restart.
    ///
    /// Whatever was held against an entry goes with its old settings: the
    /// wait after a failed order was for a domain that could not be
    /// validated, or a CA that refused, and the entry that was corrected
    /// is not to wait six hours for it. An entry that is gone is forgotten,
    /// so that it is news again when it comes back.
    fn take_news(&self, params: &[UpdateCertificateParams]) -> HashSet<String> {
        // Of what was handed over, the entries that are this task's:
        // the names it has an entry of. The rest stays for whose it is.
        let handed: HashSet<String> = {
            let mut handed = HANDED_OVER.lock();
            handed.retain(|_, at| at.elapsed() < HANDED_OVER_KEPT);
            params
                .iter()
                .filter(|item| handed.remove(&item.name).is_some())
                .map(|item| item.name.clone())
                .collect()
        };
        let mut seen = self.seen.lock();
        let news: HashSet<String> = params
            .iter()
            .filter(|item| {
                seen.get(&item.name) != Some(item)
                    || handed.contains(&item.name)
            })
            .map(|item| item.name.clone())
            .collect();
        *seen = params
            .iter()
            .map(|item| (item.name.clone(), item.clone()))
            .collect();
        let mut retries = self.retries.lock();
        retries
            .retain(|name, _| seen.contains_key(name) && !news.contains(name));
        news
    }

    /// Periodically checks and updates certificates that need renewal.
    /// A certificate needs renewal if:
    /// - It is invalid or expired
    /// - The configured domains have changed
    /// - The certificate cannot be loaded
    ///
    /// Every entry is checked every UPDATE_INTERVAL iterations, and the
    /// ones in `news` at once: see [`Self::take_news`].
    ///
    /// `started_with` is the running configuration `params` were made of.
    async fn update_certificates(
        &self,
        count: u32,
        started_with: &PingapConfig,
        params: &[UpdateCertificateParams],
        news: &HashSet<String>,
    ) -> Result<bool, ServiceError> {
        if params.is_empty() {
            return Ok(false);
        }
        const UPDATE_INTERVAL: u32 = 10;
        let scheduled = count.is_multiple_of(UPDATE_INTERVAL);
        if !scheduled && news.is_empty() {
            return Ok(false);
        }
        for item in params.iter() {
            let name = &item.name;
            let domains = &item.domains;
            let is_news = news.contains(name);
            if !scheduled && !is_news {
                continue;
            }
            // The entry as it is running now, which is not what it was
            // when this run began if an order for one before it took its
            // minutes and a reload came by meanwhile. An entry that was
            // changed, taken out or taken from ACME since is left for the
            // next run, where it is news with the settings it then has:
            // ordered for here, it got a certificate for what it no longer
            // says, and another one a minute later.
            let ordered_with = |config: &PingapConfig| {
                config.certificates.get(name).and_then(|certificate| {
                    UpdateCertificateParams::of(name, certificate)
                })
            };
            // And once it is the next run's it is news there whatever it
            // says then, the same as now included.
            let left_for_the_next_run = || {
                let config = self.config_manager.get_current_config();
                if ordered_with(&config) == ordered_with(started_with) {
                    return None;
                }
                debug!(
                    target: LOG_TARGET,
                    name, "the entry was changed during this run"
                );
                let mut seen = self.seen.lock();
                seen.remove(name);
                Some(())
            };
            if left_for_the_next_run().is_some() {
                continue;
            }
            let config = self.config_manager.get_current_config();
            let is_manual = item.dns_provider == DNS_PROVIDER_MANUAL;
            // The challenge answered by hand is asked for once: when the
            // process starts, or when its entry is new to it.
            if item.dns_challenge && is_manual && count > 0 && !is_news {
                continue;
            }

            let should_renew = match get_lets_encrypt_certificate(&config, name)
            {
                Ok(Some(certificate)) => {
                    // check if certificate is valid or domains changed
                    let needs_renewal = !certificate.valid(item.buffer_days);
                    let domains_changed =
                        !same_domain_set(domains, &certificate.domains);
                    needs_renewal || domains_changed
                },
                Ok(None) => true,
                Err(e) => {
                    error!(
                        target: LOG_TARGET,
                        error = %e,
                        name,
                        "failed to get certificate"
                    );
                    true
                },
            };

            if !should_renew {
                debug!(
                    target: LOG_TARGET,
                    domains = domains.join(","),
                    name,
                    "certificate still valid"
                );
                continue;
            }

            // The storage first: an instance that shares it may have this
            // certificate already. The check above goes by the running
            // configuration, which only learns of a certificate here, so
            // every instance used to order its own and half a dozen of
            // them ran into the CA's limit on duplicates.
            match self.adopt_stored_certificate(item).await {
                Ok(true) => {
                    self.clear_retry(name);
                    continue;
                },
                Ok(false) => {},
                Err(e) => {
                    warn!(
                        target: LOG_TARGET,
                        error = %e,
                        name,
                        "the certificate in the storage could not be used"
                    );
                },
            }

            // Looked at again: the certificate of the storage was put to
            // use while no reload was changing the running configuration,
            // and one that was may have taken its time. An entry it took
            // from ACME, whose certificate was refused above for that, is
            // not ordered for.
            if left_for_the_next_run().is_some() {
                continue;
            }

            let now = pingap_core::now_sec();
            if let Some(retry) = self.retry_of(name)
                && now < retry.not_before
            {
                debug!(
                    target: LOG_TARGET,
                    name,
                    failures = retry.failures,
                    "waiting before the next order"
                );
                continue;
            }

            let ordered =
                (self.order)(self.config_manager.clone(), item.clone()).await;
            match ordered {
                Ok(OrderOutcome::Renewed) => {
                    match self.install_renewed_certificate(item).await {
                        Ok(()) => self.clear_retry(name),
                        Err(e) => self.order_failed(item, &e, now).await,
                    }
                },
                Ok(OrderOutcome::SkippedLockHeld) => {},
                Ok(OrderOutcome::AlreadyFresh) => {
                    match self.adopt_stored_certificate(item).await {
                        Ok(true) => self.clear_retry(name),
                        Ok(false) => {},
                        Err(e) => self.order_failed(item, &e, now).await,
                    }
                },
                Err(e) => self.order_failed(item, &e, now).await,
            }
        }
        Ok(true)
    }

    /// Records a failed order, says so, and puts the next one off.
    async fn order_failed(
        &self,
        params: &UpdateCertificateParams,
        error: &Error,
        now: u64,
    ) {
        let failures = self
            .retry_of(&params.name)
            .map_or(1, |retry| retry.failures.saturating_add(1));
        let delay = retry_delay(failures);
        {
            let mut retries = self.retries.lock();
            retries.insert(
                params.name.clone(),
                Retry {
                    failures,
                    not_before: now + delay,
                },
            );
        }
        // The challenge answered by hand is asked for once: when the
        // process starts, or when its entry is changed.
        let manual =
            params.dns_challenge && params.dns_provider == DNS_PROVIDER_MANUAL;
        let retry_in = if manual {
            "the next start, or a change to the entry".to_string()
        } else {
            format!("{}m", delay / 60)
        };
        error!(
            target: LOG_TARGET,
            error = %error,
            domains = params.domains.join(","),
            name = params.name,
            failures,
            retry_in,
            "certificate renewal failed"
        );
        self.notify(NotificationData {
            category: "lets_encrypt".to_string(),
            level: NotificationLevel::Error,
            title: "Generate cert from let's encrypt failed".to_string(),
            message: format!(
                "Certificate: {}, domains: {:?}, error: {error}, failures: {failures}, next attempt: {retry_in}",
                params.name, params.domains
            ),
        })
        .await;
    }

    /// Takes the certificate the storage holds for this entry when it is
    /// one to go on with. `Ok(false)` when it is not.
    async fn adopt_stored_certificate(
        &self,
        params: &UpdateCertificateParams,
    ) -> Result<bool> {
        let stored: Option<CertificateConf> = self
            .config_manager
            .get(Category::Certificate, &params.name)
            .await
            .map_err(|e| Error::Fail {
                category: "load_config".to_string(),
                message: e.to_string(),
            })?;
        let Some(conf) = stored.filter(|conf| is_usable(conf, params)) else {
            return Ok(false);
        };
        self.install(&params.name, conf).await?;
        info!(
            target: LOG_TARGET,
            domains = params.domains.join(","),
            name = params.name,
            "certificate taken from the storage, no order needed"
        );
        Ok(true)
    }

    /// Installs the certificate an order just stored.
    async fn install_renewed_certificate(
        &self,
        params: &UpdateCertificateParams,
    ) -> Result<()> {
        let stored: Option<CertificateConf> = self
            .config_manager
            .get(Category::Certificate, &params.name)
            .await
            .map_err(|e| Error::Fail {
                category: "load_config".to_string(),
                message: e.to_string(),
            })?;
        let Some(conf) = stored else {
            return Err(Error::Fail {
                category: "load_config".to_string(),
                message: format!(
                    "certificate({}) is not in the storage",
                    params.name
                ),
            });
        };
        let usable = is_usable(&conf, params);
        self.install(&params.name, conf).await?;
        // Told once the certificate is in use, and not before: with the
        // notification on its way first, a reload that came by found a
        // certificate in the storage that was not the running one - which
        // restarts a process that restarts by itself - and an entry that
        // could not be installed was reported as a new certificate and
        // as a failure.
        info!(
            target: LOG_TARGET,
            domains = params.domains.join(","),
            "renew certificate success"
        );
        self.notify(NotificationData {
            category: "lets_encrypt".to_string(),
            title: "Generate new cert from let's encrypt".to_string(),
            message: format!("Domains: {:?}", params.domains),
            ..Default::default()
        })
        .await;
        // The certificate is in use, and the next check would order
        // another all the same: `buffer_days` is not less than what a
        // certificate is good for, or `domains` is not what the CA put
        // into it (a name twice). That is a failure of
        // this entry, to be told about and to wait after, not an order to
        // repeat every ten minutes.
        if !usable {
            return Err(Error::Fail {
                category: "new_certificate".to_string(),
                message: "the new certificate is already due for renewal by this entry's buffer_days, or is not for its domains".to_string(),
            });
        }
        Ok(())
    }

    /// Puts `conf` to work as the entry `name`: its certificate into the
    /// certificate store, the entry into the running configuration.
    ///
    /// Only this entry. The whole stored configuration used to be read and
    /// made the running one, which marked as applied whatever else had
    /// changed in the storage and was not. And it was made so only when
    /// every certificate of it loaded: with one broken entry anywhere the
    /// new certificate was installed and served but never recorded, the
    /// next check found the old one still due, and ordered again - every
    /// ten minutes, until the CA refused.
    ///
    /// Of `conf`, which is the entry as the storage holds it, only the
    /// certificate and its key. The settings stay those of the running
    /// entry: the storage has them as they are written, a
    /// `dns_service_url` or `domains` that is read from the environment
    /// or a file as the reference to it, and the running configuration
    /// has what the reference stands for. With the stored entry put in
    /// whole, the next renewal asked the provider at the address
    /// `$FILE:/run/secrets/dns`, and the next reload found an entry that
    /// had changed and restarted for it. A setting that was changed in
    /// the storage is the reload's to apply, as for any other entry.
    async fn install(&self, name: &str, conf: CertificateConf) -> Result<()> {
        let errors = {
            // A reload reads the running configuration and sets what it
            // made of it as well: one at a time.
            let _guard = self.config_manager.lock_current_config().await;
            let mut config =
                self.config_manager.get_current_config().as_ref().clone();
            // An entry that a reload took out while its certificate was
            // on the way is not put back: nothing of the configuration
            // names it any more.
            // Nor is the certificate put into an entry that was taken
            // from ACME meanwhile: the one it has now was put there by
            // whoever did that.
            let running = config
                .certificates
                .get(name)
                .filter(|running| running.is_acme());
            let Some(running) = running else {
                return Err(Error::Fail {
                    category: "install_certificate".to_string(),
                    message: format!(
                        "certificate({name}) is no longer one of acme in the running configuration"
                    ),
                });
            };
            let conf = CertificateConf {
                tls_cert: conf.tls_cert,
                tls_key: conf.tls_key,
                ..running.clone()
            };
            config.certificates.insert(name.to_string(), conf);
            let (certificates, errors, _) = update_certificates(
                &config.certificates,
                &self.certificate_provider.list(),
            );
            self.certificate_provider.store(certificates);
            if !errors.iter().any(|(failed, _)| failed == name) {
                self.config_manager.set_current_config(config);
            }
            errors
        };

        let (own, others): (Vec<_>, Vec<_>) =
            errors.into_iter().partition(|(failed, _)| failed == name);
        if !others.is_empty() {
            let message = others
                .into_iter()
                .map(|(failed, message)| format!("{message}({failed})"))
                .collect::<Vec<_>>()
                .join(";");
            error!(target: LOG_TARGET, error = message, "parse certificate fail");
            self.notify(NotificationData {
                category: "parse_certificate_fail".to_string(),
                level: NotificationLevel::Error,
                message,
                ..Default::default()
            })
            .await;
        }
        if let Some((_, message)) = own.into_iter().next() {
            return Err(Error::Fail {
                category: "install_certificate".to_string(),
                message,
            });
        }
        Ok(())
    }
}

#[async_trait]
impl BackgroundTask for LetsEncryptTask {
    async fn execute(&self, count: u32) -> Result<bool, ServiceError> {
        if self.running.swap(true, Ordering::Relaxed) {
            return Ok(true);
        }
        defer!(self.running.store(false, Ordering::Relaxed););
        let config = self.config_manager.get_current_config();
        let params: Vec<UpdateCertificateParams> = config
            .certificates
            .iter()
            .filter_map(|(name, certificate)| {
                UpdateCertificateParams::of(name, certificate)
            })
            .collect();
        let news = self.take_news(&params);
        self.update_certificates(count, &config, &params, &news)
            .await?;

        // Hourly (the service ticks once a minute), and never on the first
        // cycle: during a rolling upgrade an old instance may still be mid
        // order, and its tokens - written by a version without `created_at` -
        // are exactly the ones the ageless rule below would remove.
        if count > 0 && count.is_multiple_of(TOKEN_CLEAR_INTERVAL) {
            match clear_stale_http_tokens(
                &self.config_manager,
                pingap_core::now_sec(),
            )
            .await
            {
                Ok(0) => {},
                Ok(removed) => {
                    info!(
                        target: LOG_TARGET,
                        removed, "clear stale http-01 challenge tokens"
                    );
                },
                Err(e) => {
                    error!(
                        target: LOG_TARGET,
                        error = %e,
                        "clear stale http-01 challenge tokens fail"
                    );
                },
            }
        }
        Ok(true)
    }
}

/// Create a Let's Encrypt service to generate the certificate,
/// and regenerate if the certificate is invalid or will be expired.
pub fn new_lets_encrypt_service(
    config_manager: Arc<ConfigManager>,
    certificate_provider: Arc<dyn CertificateProvider>,
    sender: Option<Arc<NotificationSender>>,
) -> Box<dyn BackgroundTask> {
    Box::new(LetsEncryptTask {
        config_manager,
        certificate_provider,
        sender,
        running: AtomicBool::new(false),
        order: Box::new(|config_manager, params| {
            Box::pin(update_certificate_lets_encrypt(config_manager, params))
        }),
        retries: Mutex::new(HashMap::new()),
        seen: Mutex::new(HashMap::new()),
    })
}

/// Get the cert from file and convert it to certificate struct.
fn get_lets_encrypt_certificate(
    config: &PingapConfig,
    name: &str,
) -> Result<Option<Certificate>> {
    let Some(cert) = config.certificates.get(name) else {
        return Err(Error::NotFound {
            message: "cert not found".to_string(),
        });
    };

    let pem = cert.tls_cert.as_deref().unwrap_or_default();
    let key = cert.tls_key.as_deref().unwrap_or_default();
    if pem.is_empty() || key.is_empty() {
        return Ok(None);
    }

    let (cert, _) =
        parse_leaf_chain_certificates(pem, key).map_err(|e| Error::Fail {
            category: "new_certificate".to_string(),
            message: e.to_string(),
        })?;
    Ok(Some(cert))
}
