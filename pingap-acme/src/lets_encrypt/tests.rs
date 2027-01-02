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

use super::account::AcmeServer;
use super::http_challenge::HTTP_01_TOKEN_REMARK;
use super::{
    Error, LetsEncryptTask, Order, OrderOutcome, Retry,
    UpdateCertificateParams, get_lets_encrypt_certificate, hand_over,
    ordered_domains, retry_delay, store_certificate,
    update_certificate_lets_encrypt,
};
use pingap_certificate::{
    CertificateProvider, DynamicCertificates, TlsCertificate, rcgen,
};
use pingap_config::{
    Category, CertificateConf, ConfigManager, StorageConf,
    new_file_config_manager,
};
use pingap_core::{
    BackgroundTask, Notification, NotificationData, NotificationLevel,
    NotificationSender,
};
use pretty_assertions::assert_eq;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default)]
struct Store(Mutex<Arc<DynamicCertificates>>);
impl CertificateProvider for Store {
    fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>> {
        self.list().get(sni).cloned()
    }
    fn list(&self) -> Arc<DynamicCertificates> {
        self.0.lock().unwrap().clone()
    }
    fn store(&self, data: DynamicCertificates) {
        *self.0.lock().unwrap() = Arc::new(data);
    }
}

struct Recorder(Arc<Mutex<Vec<NotificationData>>>);
#[async_trait::async_trait]
impl Notification for Recorder {
    async fn notify(&self, data: NotificationData) {
        self.0.lock().unwrap().push(data);
    }
}

/// A certificate for `example.com` as the CA would give it, good for
/// years or over since 2020.
fn certificate(expired: bool) -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params =
        rcgen::CertificateParams::new(vec!["example.com".to_string()]).unwrap();
    if expired {
        params.not_before = rcgen::date_time_ymd(2019, 10, 1);
        params.not_after = rcgen::date_time_ymd(2020, 1, 1);
    }
    (params.self_signed(&key).unwrap().pem(), key.serialize_pem())
}

fn params() -> UpdateCertificateParams {
    UpdateCertificateParams {
        name: "site".to_string(),
        domains: vec!["example.com".to_string()],
        buffer_days: 30,
        dns_challenge: false,
        tls_alpn_challenge: false,
        dns_provider: "".to_string(),
        dns_service_url: "".to_string(),
        server: Default::default(),
    }
}

/// [`params`] with a CA that is nowhere: what is to stop before the CA
/// is asked does not reach one when it does not stop.
fn nowhere() -> UpdateCertificateParams {
    UpdateCertificateParams {
        server: AcmeServer {
            directory: Some("https://127.0.0.1:1/directory".to_string()),
            ..Default::default()
        },
        ..params()
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    manager: Arc<ConfigManager>,
    store: Arc<Store>,
    orders: Arc<AtomicU32>,
    notifications: Arc<Mutex<Vec<NotificationData>>>,
    task: LetsEncryptTask,
}

/// A task on a config directory of its own holding `certificates`, the
/// running configuration being what is stored. An order is `order`,
/// counted.
async fn fixture(certificates: &str, order: Order) -> Fixture {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("certificates.toml"), certificates).unwrap();
    let manager = Arc::new(
        new_file_config_manager(dir.path().to_string_lossy().as_ref()).unwrap(),
    );
    let config = manager.load_all().await.unwrap();
    manager.set_current_config(config.to_pingap_config(true).unwrap());
    let store = Arc::new(Store::default());
    let orders = Arc::new(AtomicU32::new(0));
    let notifications = Arc::new(Mutex::new(vec![]));
    let sender: NotificationSender = Box::new(Recorder(notifications.clone()));
    let counter = orders.clone();
    let task = LetsEncryptTask {
        config_manager: manager.clone(),
        certificate_provider: store.clone(),
        sender: Some(Arc::new(sender)),
        running: AtomicBool::new(false),
        order: Box::new(move |manager, params| {
            counter.fetch_add(1, Ordering::Relaxed);
            order(manager, params)
        }),
        // The task's own locks are parking_lot's; the helpers of these
        // tests keep std's.
        retries: parking_lot::Mutex::new(HashMap::new()),
        seen: parking_lot::Mutex::new(HashMap::new()),
    };
    Fixture {
        _dir: dir,
        manager,
        store,
        orders,
        notifications,
        task,
    }
}

/// An order that works: a new certificate, stored where the real one
/// stores it.
fn issuing() -> Order {
    Box::new(|manager, params| {
        Box::pin(async move {
            let mut conf: CertificateConf = manager
                .get(Category::Certificate, &params.name)
                .await
                .unwrap()
                .unwrap();
            let (pem, key) = certificate(false);
            conf.tls_cert = Some(pem);
            conf.tls_key = Some(key);
            manager
                .update(Category::Certificate, &params.name, &conf)
                .await
                .unwrap();
            Ok(OrderOutcome::Renewed)
        })
    })
}

const SITE: &str =
    "[certificates.site]\ndomains = \"example.com\"\nacme = \"lets_encrypt\"\n";

/// Regression: the entry a new certificate was installed with was the
/// stored one, whole. A setting written as a reference is the
/// reference there, and became the setting of the running entry: the
/// next renewal went to the provider at `$FILE:...`, and the next
/// reload saw a changed entry.
#[tokio::test]
async fn test_install_keeps_the_settings_that_are_running() {
    use std::io::Write;
    let mut secret = tempfile::NamedTempFile::new().unwrap();
    secret
        .write_all(b"https://api.cloudflare.com?token=abc")
        .unwrap();
    let reference = format!("$FILE:{}", secret.path().to_string_lossy());
    let fixture = fixture(
        &format!(
            "{SITE}dns_challenge = true\ndns_provider = \"cf\"\ndns_service_url = \"{reference}\"\n"
        ),
        issuing(),
    )
    .await;
    // What a process runs with.
    let document = fixture.manager.load_all().await.unwrap();
    let running = document
        .to_running_config(pingap_config::MissingReference::Refuse)
        .unwrap();
    let before = running.certificates["site"].clone();
    assert_eq!(
        Some("https://api.cloudflare.com?token=abc".to_string()),
        before.dns_service_url
    );
    fixture.manager.set_current_config(running);

    fixture
        .task
        .update_certificates(
            0,
            &fixture.manager.get_current_config(),
            &[params()],
            &HashSet::new(),
        )
        .await
        .unwrap();
    assert_eq!(1, fixture.orders.load(Ordering::Relaxed));
    let after =
        fixture.manager.get_current_config().certificates["site"].clone();
    // The certificate is the new one, the settings are what they were.
    assert_eq!(true, after.tls_cert.is_some());
    assert_eq!(
        before,
        CertificateConf {
            tls_cert: None,
            tls_key: None,
            ..after
        }
    );
    // The storage still has the reference.
    let stored: CertificateConf = fixture
        .manager
        .get(Category::Certificate, "site")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(Some(reference), stored.dns_service_url);
    assert_eq!(true, stored.tls_cert.is_some());
}

/// Regression: a new certificate was recorded as the running one only
/// when every certificate of the configuration loaded. With a broken
/// entry anywhere it was installed and served but the next check still
/// found the old one, and ordered again: every ten minutes.
#[tokio::test]
async fn test_renewal_does_not_depend_on_the_other_certificates() {
    // spellchecker:off
    let broken = "[certificates.broken]\ndomains = \"broken.test\"\ntls_cert = \"bm90IGEgY2VydGlmaWNhdGU=\"\ntls_key = \"bm90IGEga2V5\"\n";
    // spellchecker:on
    let fixture = fixture(&format!("{SITE}\n{broken}"), issuing()).await;

    fixture
        .task
        .update_certificates(
            0,
            &fixture.manager.get_current_config(),
            &[params()],
            &HashSet::new(),
        )
        .await
        .unwrap();
    assert_eq!(1, fixture.orders.load(Ordering::Relaxed));
    assert_eq!(true, fixture.store.get("example.com").is_some());
    let running = fixture.manager.get_current_config();
    assert_eq!(
        true,
        running.certificates["site"].tls_cert.is_some(),
        "the new certificate is not in the running configuration"
    );
    // The broken one is reported, and is nobody's reason to order.
    assert_eq!(
        true,
        fixture
            .notifications
            .lock()
            .unwrap()
            .iter()
            .any(|data| data.category == "parse_certificate_fail"
                && data.message.contains("broken"))
    );

    fixture
        .task
        .update_certificates(
            0,
            &fixture.manager.get_current_config(),
            &[params()],
            &HashSet::new(),
        )
        .await
        .unwrap();
    assert_eq!(1, fixture.orders.load(Ordering::Relaxed));
}

/// Regression: `domains = "Example.com"` was never the name of the
/// certificate the CA gave for it, which has it in lower case. The
/// domains had changed at every check, and every check ordered again.
#[tokio::test]
async fn test_domains_in_capitals_are_not_ordered_again() {
    assert_eq!(
        vec!["example.com".to_string(), "www.example.com".to_string()],
        ordered_domains(" Example.com ,, WWW.Example.COM")
    );

    let site = SITE.replace("example.com", "Example.com");
    let fixture = fixture(&site, issuing()).await;
    fixture.task.execute(0).await.unwrap();
    assert_eq!(1, fixture.orders.load(Ordering::Relaxed));
    assert_eq!(true, fixture.store.get("example.com").is_some());
    // The certificate that came back is the entry's: nothing is
    // reported about it, and no order is put off for later. (That
    // is what the count of orders alone does not show - an order
    // that failed this way is not repeated for ten minutes.)
    assert_eq!(
        false,
        fixture
            .notifications
            .lock()
            .unwrap()
            .iter()
            .any(|data| data.level != NotificationLevel::Info),
    );
    assert_eq!(true, fixture.task.retries.lock().is_empty());
    // The next time the certificates are looked at.
    fixture.task.execute(10).await.unwrap();
    assert_eq!(1, fixture.orders.load(Ordering::Relaxed));
}

/// Regression: whether to order went by the running configuration
/// alone, which only learns of a certificate from an order of its own.
/// Of two instances on one storage each ordered its certificate.
#[tokio::test]
async fn test_certificate_in_the_storage_is_taken_instead_of_ordered() {
    let (pem, key) = certificate(true);
    let stored = |pem: &str, key: &str| {
        format!(
            "{SITE}tls_cert = \"\"\"\n{pem}\"\"\"\ntls_key = \"\"\"\n{key}\"\"\"\n"
        )
    };
    let fixture = fixture(&stored(&pem, &key), issuing()).await;
    // What is stored is as old as what is running: nothing to take.
    assert_eq!(
        false,
        fixture
            .task
            .adopt_stored_certificate(&params())
            .await
            .unwrap()
    );

    // Another instance renews it.
    let (pem, key) = certificate(false);
    let mut conf: CertificateConf = fixture
        .manager
        .get(Category::Certificate, "site")
        .await
        .unwrap()
        .unwrap();
    conf.tls_cert = Some(pem.clone());
    conf.tls_key = Some(key);
    fixture
        .manager
        .update(Category::Certificate, "site", &conf)
        .await
        .unwrap();

    fixture
        .task
        .update_certificates(
            0,
            &fixture.manager.get_current_config(),
            &[params()],
            &HashSet::new(),
        )
        .await
        .unwrap();
    assert_eq!(0, fixture.orders.load(Ordering::Relaxed));
    assert_eq!(true, fixture.store.get("example.com").is_some());
    assert_eq!(
        Some(pem),
        fixture.manager.get_current_config().certificates["site"]
            .tls_cert
            .clone()
    );

    // One for other domains is not this entry's certificate.
    let other = UpdateCertificateParams {
        domains: vec!["example.com".to_string(), "www.example.com".to_string()],
        ..params()
    };
    assert_eq!(
        false,
        fixture.task.adopt_stored_certificate(&other).await.unwrap()
    );
}

/// An order that works for whatever domains it is asked for.
fn issuing_for_the_domains() -> Order {
    Box::new(|manager, params| {
        Box::pin(async move {
            let mut conf: CertificateConf = manager
                .get(Category::Certificate, &params.name)
                .await
                .unwrap()
                .unwrap();
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = rcgen::CertificateParams::new(params.domains.clone())
                .unwrap()
                .self_signed(&key)
                .unwrap();
            conf.tls_cert = Some(cert.pem());
            conf.tls_key = Some(key.serialize_pem());
            manager
                .update(Category::Certificate, &params.name, &conf)
                .await
                .unwrap();
            Ok(OrderOutcome::Renewed)
        })
    })
}

/// What a reload does with an entry of ACME: the entry as it is
/// written goes into the storage and into the running configuration,
/// the certificate of an entry that had one staying what it is.
async fn reload(fixture: &Fixture, name: &str, entry: &str) {
    let conf: CertificateConf = toml::from_str(entry).unwrap();
    let stored = fixture
        .manager
        .get::<CertificateConf>(Category::Certificate, name)
        .await
        .unwrap();
    let stored = CertificateConf {
        tls_cert: stored.as_ref().and_then(|c| c.tls_cert.clone()),
        tls_key: stored.as_ref().and_then(|c| c.tls_key.clone()),
        ..conf.clone()
    };
    fixture
        .manager
        .update(Category::Certificate, name, &stored)
        .await
        .unwrap();
    let mut running = fixture.manager.get_current_config().as_ref().clone();
    let merged = match running.certificates.get(name) {
        Some(before) => CertificateConf {
            tls_cert: before.tls_cert.clone(),
            tls_key: before.tls_key.clone(),
            ..conf
        },
        None => conf,
    };
    running.certificates.insert(name.to_string(), merged);
    fixture.manager.set_current_config(running);
}

/// Regression: an entry of ACME that a reload added, or whose domains
/// it changed, was not ordered for until the process was restarted.
/// Once a reload hands such an entry over, the task that looks at
/// every certificate each ten minutes is to see it at its next run.
#[tokio::test]
async fn test_entry_that_is_news_is_ordered_for_at_once() {
    let acme = "acme = \"lets_encrypt\"\n";
    let fixture = fixture(SITE, issuing_for_the_domains()).await;
    fixture.task.execute(0).await.unwrap();
    assert_eq!(1, fixture.orders.load(Ordering::Relaxed));
    // Not the time to look at the certificates, and nothing new.
    fixture.task.execute(1).await.unwrap();
    assert_eq!(1, fixture.orders.load(Ordering::Relaxed));

    // A new entry.
    reload(
        &fixture,
        "other",
        &format!("domains = \"other.test\"\n{acme}"),
    )
    .await;
    fixture.task.execute(2).await.unwrap();
    assert_eq!(2, fixture.orders.load(Ordering::Relaxed));
    assert_eq!(true, fixture.store.get("other.test").is_some());
    assert_eq!(
        true,
        fixture.manager.get_current_config().certificates["other"]
            .tls_cert
            .is_some()
    );
    // Once: its certificate is not news.
    fixture.task.execute(3).await.unwrap();
    assert_eq!(2, fixture.orders.load(Ordering::Relaxed));

    // Another domain for the first one. The other entry is not looked
    // at on the way, it has its time: with a certificate that is over
    // it would be ordered for, were it looked at.
    let (over, over_key) = certificate(true);
    let mut running = fixture.manager.get_current_config().as_ref().clone();
    let entry = running.certificates.get_mut("other").unwrap();
    entry.tls_cert = Some(over.clone());
    entry.tls_key = Some(over_key.clone());
    fixture.manager.set_current_config(running);
    fixture
        .manager
        .modify(
            Category::Certificate,
            "other",
            |entry: &mut CertificateConf| {
                entry.tls_cert = Some(over);
                entry.tls_key = Some(over_key);
                true
            },
        )
        .await
        .unwrap();
    reload(
        &fixture,
        "site",
        &format!("domains = \"example.com,www.example.com\"\n{acme}"),
    )
    .await;
    fixture.task.execute(4).await.unwrap();
    assert_eq!(3, fixture.orders.load(Ordering::Relaxed));
    assert_eq!(true, fixture.store.get("www.example.com").is_some());
    // At its time it is.
    fixture.task.execute(10).await.unwrap();
    assert_eq!(4, fixture.orders.load(Ordering::Relaxed));

    // A setting no order goes by is no reason for one, nor is the
    // entry being looked at ahead of its time.
    reload(
        &fixture,
        "site",
        &format!(
            "domains = \"example.com,www.example.com\"\n{acme}remark = \"mine\"\n"
        ),
    )
    .await;
    fixture.task.execute(11).await.unwrap();
    assert_eq!(4, fixture.orders.load(Ordering::Relaxed));
    assert_eq!(
        false,
        fixture
            .notifications
            .lock()
            .unwrap()
            .iter()
            .any(|data| data.level != NotificationLevel::Info),
    );
}

/// Regression: a reload and this task each read the running
/// configuration, made another of it and set that. Whichever set last
/// had not seen what the other did: a renewed certificate was written
/// over with the one from before, and ordered again.
#[tokio::test]
async fn test_install_waits_for_who_is_changing_the_running_configuration() {
    let fixture = fixture(SITE, issuing()).await;
    let (pem, key) = certificate(false);
    let conf = CertificateConf {
        tls_cert: Some(pem),
        tls_key: Some(key),
        ..Default::default()
    };
    let running = |fixture: &Fixture| {
        fixture.manager.get_current_config().as_ref().clone()
    };

    // A reload is under way.
    let guard = fixture.manager.lock_current_config().await;
    let waited = tokio::time::timeout(
        Duration::from_millis(100),
        fixture.task.install("site", conf.clone()),
    )
    .await;
    assert_eq!(true, waited.is_err(), "the reload was not waited for");
    assert_eq!(None, running(&fixture).certificates["site"].tls_cert);
    // It sets what it made of the configuration, and is done.
    let mut config = running(&fixture);
    config.certificates.get_mut("site").unwrap().buffer_days = Some(7);
    fixture.manager.set_current_config(config);
    drop(guard);

    // The certificate goes into what the reload made.
    fixture.task.install("site", conf.clone()).await.unwrap();
    let entry = running(&fixture).certificates["site"].clone();
    assert_eq!(conf.tls_cert, entry.tls_cert);
    assert_eq!(Some(7), entry.buffer_days);

    // An entry that a reload took from ACME meanwhile keeps the
    // certificate it was given there.
    let mut config = running(&fixture);
    let entry = config.certificates.get_mut("site").unwrap();
    entry.acme = None;
    entry.tls_cert = Some("my own".to_string());
    fixture.manager.set_current_config(config);
    let error = fixture
        .task
        .install("site", conf.clone())
        .await
        .unwrap_err();
    assert_eq!(
        true,
        error.to_string().contains("no longer one of acme"),
        "{error}"
    );
    assert_eq!(
        Some("my own".to_string()),
        running(&fixture).certificates["site"].tls_cert
    );

    // And one that a reload took out meanwhile is not put back.
    let mut config = running(&fixture);
    config.certificates.remove("site");
    fixture.manager.set_current_config(config);
    let error = fixture.task.install("site", conf).await.unwrap_err();
    assert_eq!(
        true,
        error.to_string().contains("no longer one of acme"),
        "{error}"
    );
    assert_eq!(true, running(&fixture).certificates.is_empty());
}

/// Regression: the certificate of an order went into the entry as it
/// had been read before the order. What was changed in the entry while
/// the CA was at work was written over with what it had been, and an
/// entry that was removed came back.
#[tokio::test]
async fn test_certificate_is_stored_into_the_entry_as_it_is_now() {
    let fixture = fixture(SITE, issuing()).await;
    // Changed while the order is on its way.
    reload(
        &fixture,
        "site",
        "domains = \"example.com,www.example.com\"\nacme = \"lets_encrypt\"\nbuffer_days = 20\n",
    )
    .await;
    let (pem, key) = certificate(false);
    store_certificate(&fixture.manager, "site", pem.clone(), key)
        .await
        .unwrap();
    let stored: CertificateConf = fixture
        .manager
        .get(Category::Certificate, "site")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(Some(pem), stored.tls_cert);
    assert_eq!(
        Some("example.com,www.example.com".to_string()),
        stored.domains
    );
    assert_eq!(Some(20), stored.buffer_days);

    // Taken from ACME while the order is on its way, with a
    // certificate of one's own: that one stays.
    let own = CertificateConf {
        domains: Some("example.com".to_string()),
        tls_cert: Some("my own".to_string()),
        tls_key: Some("my own key".to_string()),
        ..Default::default()
    };
    fixture
        .manager
        .update(Category::Certificate, "site", &own)
        .await
        .unwrap();
    let (pem, key) = certificate(false);
    let error = store_certificate(&fixture.manager, "site", pem, key)
        .await
        .unwrap_err();
    assert_eq!(
        true,
        error.to_string().contains("is no longer one of acme"),
        "{error}"
    );
    assert_eq!(
        Some(own),
        fixture
            .manager
            .get::<CertificateConf>(Category::Certificate, "site")
            .await
            .unwrap()
    );

    // Removed while the order is on its way.
    fixture
        .manager
        .delete(Category::Certificate, "site")
        .await
        .unwrap();
    let (pem, key) = certificate(false);
    let error = store_certificate(&fixture.manager, "site", pem, key)
        .await
        .unwrap_err();
    assert_eq!(
        true,
        error
            .to_string()
            .contains("was removed since it was ordered"),
        "{error}"
    );
    assert_eq!(
        None,
        fixture
            .manager
            .get::<CertificateConf>(Category::Certificate, "site")
            .await
            .unwrap()
    );
}

/// Regression: every entry was ordered for with the settings it had
/// when the run began. An order takes its time, and an entry that a
/// reload changed while the one before it was ordered for got a
/// certificate for what it no longer said - and another one at the
/// next run, for what it did say.
#[tokio::test]
async fn test_entry_changed_during_a_run_is_left_for_the_next() {
    // The first order of the two, whichever entry it is for, takes
    // long enough for a reload to give the other entry another domain.
    let changed: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let ordered: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec![]));
    let (noted, seen) = (changed.clone(), ordered.clone());
    let order: Order = Box::new(move |manager, params| {
        let (noted, seen) = (noted.clone(), seen.clone());
        Box::pin(async move {
            seen.lock().unwrap().push(params.domains.join(","));
            let other = if params.name == "a" { "b" } else { "a" };
            let first = noted.lock().unwrap().is_none();
            if first {
                *noted.lock().unwrap() = Some(other.to_string());
                let domains = Some(format!("{other}-new.test"));
                let mut running = manager.get_current_config().as_ref().clone();
                running.certificates.get_mut(other).unwrap().domains =
                    domains.clone();
                manager.set_current_config(running);
                manager
                    .modify(
                        Category::Certificate,
                        other,
                        |entry: &mut CertificateConf| {
                            entry.domains = domains;
                            true
                        },
                    )
                    .await
                    .unwrap();
            }
            issuing_for_the_domains()(manager, params).await
        })
    });
    let acme = "acme = \"lets_encrypt\"\n";
    let fixture = fixture(
        &format!(
            "[certificates.a]\ndomains = \"a.test\"\n{acme}\n[certificates.b]\ndomains = \"b.test\"\n{acme}"
        ),
        order,
    )
    .await;

    fixture.task.execute(0).await.unwrap();
    assert_eq!(1, fixture.orders.load(Ordering::Relaxed));
    let other = changed.lock().unwrap().clone().unwrap();
    // The next run has it as news, with what it says now.
    fixture.task.execute(1).await.unwrap();
    assert_eq!(2, fixture.orders.load(Ordering::Relaxed));
    assert_eq!(
        true,
        fixture.store.get(&format!("{other}-new.test")).is_some()
    );
    // Nothing was ordered for what it said before.
    assert_eq!(
        false,
        ordered.lock().unwrap().contains(&format!("{other}.test")),
        "{:?}",
        ordered.lock().unwrap()
    );
    fixture.task.execute(2).await.unwrap();
    assert_eq!(2, fixture.orders.load(Ordering::Relaxed));
}

/// An entry that was taken out and put back as it was between two
/// runs looks to the task as it did: what it is ordered with has not
/// changed. The reload that put it back says so.
#[tokio::test]
async fn test_entry_that_a_reload_hands_over_is_news() {
    let manual = "acme = \"lets_encrypt\"\ndns_challenge = true\ndns_provider = \"manual\"\n";
    let failing: Order = Box::new(|_, _| {
        Box::pin(async {
            Err(Error::Fail {
                category: "order".to_string(),
                message: "nobody set the record".to_string(),
            })
        })
    });
    let fixture = fixture(
        &format!(
            "[certificates.handed-over]\ndomains = \"example.com\"\n{manual}"
        ),
        failing,
    )
    .await;
    fixture.task.execute(0).await.unwrap();
    assert_eq!(1, fixture.orders.load(Ordering::Relaxed));
    // The challenge that is answered by hand is asked for once, and
    // the entry waits after its failure.
    fixture.task.execute(1).await.unwrap();
    fixture.task.execute(10).await.unwrap();
    assert_eq!(1, fixture.orders.load(Ordering::Relaxed));

    // Taken out and put back, as it was: a new entry to whoever did
    // it, the same one to the task.
    hand_over(&["handed-over".to_string()]);
    fixture.task.execute(11).await.unwrap();
    assert_eq!(2, fixture.orders.load(Ordering::Relaxed));
    // Said once.
    fixture.task.retries.lock().clear();
    fixture.task.execute(12).await.unwrap();
    assert_eq!(2, fixture.orders.load(Ordering::Relaxed));

    // One that is no entry of the task is nothing to it.
    hand_over(&["no-such-entry".to_string()]);
    fixture.task.execute(13).await.unwrap();
    assert_eq!(2, fixture.orders.load(Ordering::Relaxed));
}

/// Regression: the certificate of the storage is put to use once no
/// reload is changing the running configuration. When that reload had
/// taken the entry from ACME the certificate was refused, as it has to
/// be - and the entry was then ordered for, with a certificate that
/// was dropped when it came.
#[tokio::test]
async fn test_entry_taken_from_acme_meanwhile_is_not_ordered_for() {
    // The storage has a certificate to go on with, as from another
    // instance; what is running is due.
    let (pem, key) = certificate(false);
    let fixture = fixture(
        &format!(
            "{SITE}tls_cert = \"\"\"\n{pem}\"\"\"\ntls_key = \"\"\"\n{key}\"\"\"\n"
        ),
        issuing(),
    )
    .await;
    let (over, over_key) = certificate(true);
    let mut running = fixture.manager.get_current_config().as_ref().clone();
    let entry = running.certificates.get_mut("site").unwrap();
    entry.tls_cert = Some(over);
    entry.tls_key = Some(over_key);
    fixture.manager.set_current_config(running);
    let started_with = fixture.manager.get_current_config();
    let params =
        UpdateCertificateParams::of("site", &started_with.certificates["site"])
            .unwrap();

    // A reload is under way, and takes the entry from ACME with a
    // certificate of one's own while the task waits to put the one of
    // the storage to use.
    let guard = fixture.manager.lock_current_config().await;
    let (own, own_key) = certificate(false);
    let reload = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut running = started_with.as_ref().clone();
        running.certificates.insert(
            "site".to_string(),
            CertificateConf {
                domains: Some("example.com".to_string()),
                tls_cert: Some(own.clone()),
                tls_key: Some(own_key),
                ..Default::default()
            },
        );
        fixture.manager.set_current_config(running);
        drop(guard);
    };
    let no_news = HashSet::new();
    let run = fixture.task.update_certificates(
        0,
        &started_with,
        std::slice::from_ref(&params),
        &no_news,
    );
    let (run, _) = tokio::join!(run, reload);
    run.unwrap();

    assert_eq!(0, fixture.orders.load(Ordering::Relaxed));
    assert_eq!(
        Some(own),
        fixture.manager.get_current_config().certificates["site"]
            .tls_cert
            .clone()
    );
    // Nothing failed: there is nothing to report.
    assert_eq!(true, fixture.notifications.lock().unwrap().is_empty());
    // The entry is the next run's, whatever it says then.
    assert_eq!(false, fixture.task.seen.lock().contains_key("site"));
}

/// Regression: an entry that the storage no longer gives to ACME was
/// ordered for all the same by a process still running with what the
/// storage held before. The certificate came, was not stored, and was
/// ordered again after the wait: five times in a few hours, which is
/// what a CA allows of one certificate in a week.
#[tokio::test]
async fn test_nothing_is_ordered_for_an_entry_the_storage_took_from_acme() {
    let fixture = fixture(
        "[certificates.site]\ndomains = \"example.com\"\n",
        issuing(),
    )
    .await;
    // Before the CA is asked for anything.
    let error = tokio::time::timeout(
        Duration::from_secs(2),
        update_certificate_lets_encrypt(fixture.manager.clone(), nowhere()),
    )
    .await
    .expect("it went on to the CA")
    .unwrap_err();
    assert_eq!(
        true,
        error
            .to_string()
            .contains("no longer one of acme in the storage"),
        "{error}"
    );
}

/// The wait after a failed order belongs to the settings it failed
/// with. A domain that was mistyped and is corrected is not to wait
/// out the hours its mistake earned.
#[tokio::test]
async fn test_changed_entry_does_not_wait_for_its_old_failures() {
    let failing: Order = Box::new(|_, _| {
        Box::pin(async {
            Err(Error::Fail {
                category: "order".to_string(),
                message: "the CA says no".to_string(),
            })
        })
    });
    let fixture = fixture(SITE, failing).await;
    fixture.task.execute(0).await.unwrap();
    assert_eq!(1, fixture.orders.load(Ordering::Relaxed));
    assert_eq!(1, fixture.task.retries.lock()["site"].failures);
    // The same entry waits, also when the certificates are looked at.
    fixture.task.execute(10).await.unwrap();
    assert_eq!(1, fixture.orders.load(Ordering::Relaxed));

    reload(
        &fixture,
        "site",
        "domains = \"example.org\"\nacme = \"lets_encrypt\"\n",
    )
    .await;
    fixture.task.execute(11).await.unwrap();
    assert_eq!(2, fixture.orders.load(Ordering::Relaxed));
    // It failed again, with these settings: once.
    assert_eq!(1, fixture.task.retries.lock()["site"].failures);
    fixture.task.execute(12).await.unwrap();
    assert_eq!(2, fixture.orders.load(Ordering::Relaxed));

    // An entry that is gone leaves nothing behind.
    let mut running = fixture.manager.get_current_config().as_ref().clone();
    running.certificates.clear();
    fixture.manager.set_current_config(running);
    fixture.task.execute(13).await.unwrap();
    assert_eq!(true, fixture.task.retries.lock().is_empty());
    assert_eq!(true, fixture.task.seen.lock().is_empty());
}

/// The challenge that is answered by hand is asked for when the
/// process starts, and never again while it runs. An entry that comes
/// with a reload has its start then.
#[tokio::test]
async fn test_manual_challenge_of_an_entry_that_is_news() {
    let manual = "acme = \"lets_encrypt\"\ndns_challenge = true\ndns_provider = \"manual\"\n";
    let failing: Order = Box::new(|_, _| {
        Box::pin(async {
            Err(Error::Fail {
                category: "order".to_string(),
                message: "nobody set the record".to_string(),
            })
        })
    });
    let fixture = fixture(
        &format!("[certificates.site]\ndomains = \"example.com\"\n{manual}"),
        failing,
    )
    .await;
    fixture.task.execute(0).await.unwrap();
    assert_eq!(1, fixture.orders.load(Ordering::Relaxed));
    // Not at the later checks, whatever became of the wait.
    fixture.task.retries.lock().clear();
    fixture.task.execute(10).await.unwrap();
    assert_eq!(1, fixture.orders.load(Ordering::Relaxed));

    reload(
        &fixture,
        "other",
        &format!("domains = \"other.test\"\n{manual}"),
    )
    .await;
    fixture.task.execute(11).await.unwrap();
    assert_eq!(2, fixture.orders.load(Ordering::Relaxed));
    fixture.task.retries.lock().clear();
    fixture.task.execute(20).await.unwrap();
    assert_eq!(2, fixture.orders.load(Ordering::Relaxed));
}

/// Regression: a failed order was logged and tried again at the next
/// check, ten minutes later, without end and without a word to
/// whoever could do something about it.
#[tokio::test]
async fn test_failed_order_is_reported_and_put_off() {
    let failing: Order = Box::new(|_, _| {
        Box::pin(async {
            Err(Error::Fail {
                category: "order".to_string(),
                message: "the CA says no".to_string(),
            })
        })
    });
    let fixture = fixture(SITE, failing).await;

    fixture
        .task
        .update_certificates(
            0,
            &fixture.manager.get_current_config(),
            &[params()],
            &HashSet::new(),
        )
        .await
        .unwrap();
    assert_eq!(1, fixture.orders.load(Ordering::Relaxed));
    {
        let notifications = fixture.notifications.lock().unwrap();
        assert_eq!(1, notifications.len());
        assert_eq!("lets_encrypt", notifications[0].category);
        assert_eq!(NotificationLevel::Error, notifications[0].level);
        assert_eq!(
            true,
            notifications[0].message.contains("the CA says no"),
            "{}",
            notifications[0].message
        );
    }
    // The next check comes too soon for another order.
    fixture
        .task
        .update_certificates(
            0,
            &fixture.manager.get_current_config(),
            &[params()],
            &HashSet::new(),
        )
        .await
        .unwrap();
    assert_eq!(1, fixture.orders.load(Ordering::Relaxed));

    // Once the wait is over it is tried again, and waits longer.
    let wait_over = |fixture: &Fixture| {
        let mut retries = fixture.task.retries.lock();
        let retry = retries.get_mut("site").unwrap();
        let waited = retry.not_before - pingap_core::now_sec();
        retry.not_before = 0;
        (retry.failures, waited)
    };
    let (failures, waited) = wait_over(&fixture);
    assert_eq!(1, failures);
    assert_eq!(true, (590..=600).contains(&waited), "{waited}");
    fixture
        .task
        .update_certificates(
            0,
            &fixture.manager.get_current_config(),
            &[params()],
            &HashSet::new(),
        )
        .await
        .unwrap();
    assert_eq!(2, fixture.orders.load(Ordering::Relaxed));
    let (failures, waited) = wait_over(&fixture);
    assert_eq!(2, failures);
    assert_eq!(true, (1190..=1200).contains(&waited), "{waited}");
}

/// An order that works and gives a certificate the entry takes for due
/// at once - `buffer_days` longer than the certificate lasts - was
/// made again at every check.
#[tokio::test]
async fn test_certificate_that_is_due_at_once_is_not_ordered_again() {
    // Good for ninety days, with a margin of a hundred.
    let short: Order = Box::new(|manager, params| {
        Box::pin(async move {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut cert =
                rcgen::CertificateParams::new(params.domains.clone()).unwrap();
            let now = std::time::SystemTime::now();
            let day = std::time::Duration::from_secs(24 * 3600);
            cert.not_before = (now - day).into();
            cert.not_after = (now + 90 * day).into();
            let mut conf: CertificateConf = manager
                .get(Category::Certificate, &params.name)
                .await
                .unwrap()
                .unwrap();
            conf.tls_cert = Some(cert.self_signed(&key).unwrap().pem());
            conf.tls_key = Some(key.serialize_pem());
            manager
                .update(Category::Certificate, &params.name, &conf)
                .await
                .unwrap();
            Ok(OrderOutcome::Renewed)
        })
    });
    let fixture = fixture(SITE, short).await;
    let params = UpdateCertificateParams {
        buffer_days: 100,
        ..params()
    };
    for _ in 0..3 {
        fixture
            .task
            .update_certificates(
                0,
                &fixture.manager.get_current_config(),
                std::slice::from_ref(&params),
                &HashSet::new(),
            )
            .await
            .unwrap();
    }
    // Ordered once, installed, and reported as something to look at.
    assert_eq!(1, fixture.orders.load(Ordering::Relaxed));
    assert_eq!(true, fixture.store.get("example.com").is_some());
    let notifications = fixture.notifications.lock().unwrap();
    assert_eq!(
        true,
        notifications
            .iter()
            .any(|data| data.level == NotificationLevel::Error
                && data.message.contains("already due")),
        "{notifications:?}"
    );
}

#[test]
fn test_retry_delay() {
    assert_eq!(600, retry_delay(1));
    assert_eq!(1200, retry_delay(2));
    assert_eq!(4800, retry_delay(4));
    assert_eq!(6 * 3600, retry_delay(7));
    assert_eq!(6 * 3600, retry_delay(u32::MAX));
    // Never asked with none, and no shorter than the first if it is.
    assert_eq!(600, retry_delay(0));
}

/// Issue #213: a certificate defined in a combined file loads and serves,
/// but cannot be addressed by the canonical key the save path uses. That
/// used to be a silent no-op AFTER issuance - success logged, certificate
/// dropped, re-issued every cycle until the CA's rate limit. It must be a
/// loud error, and it must fire BEFORE an issuance is burned (which is
/// also what makes this testable offline: reaching the CA would be a
/// network call).
#[tokio::test]
async fn test_renewal_fails_loudly_when_conf_is_not_addressable() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(
        dir.path().join("combined.toml"),
        "[certificates.panel]\ndomains = \"example.com\"\nacme = \"lets_encrypt\"\n",
    )
    .unwrap();
    let manager = Arc::new(
        new_file_config_manager(dir.path().to_string_lossy().as_ref()).unwrap(),
    );

    let err = update_certificate_lets_encrypt(
        manager,
        UpdateCertificateParams {
            name: "panel".to_string(),
            domains: vec!["example.com".to_string()],
            buffer_days: 30,
            dns_challenge: false,
            tls_alpn_challenge: false,
            dns_provider: "".to_string(),
            dns_service_url: "".to_string(),
            server: Default::default(),
        },
    )
    .await
    .unwrap_err();
    let message = err.to_string();
    assert!(message.contains("panel"), "{message}");
    assert!(message.contains("could not be persisted"), "{message}");
}

/// Regression: a file beside the ones of the layout that defines
/// certificates too has the write of every certificate refused. The
/// order was made all the same, and its certificate dropped: at every
/// attempt, until the CA had given all it gives of one in a week.
#[tokio::test]
async fn test_nothing_is_ordered_when_the_write_would_be_refused() {
    let fixture = fixture(SITE, issuing()).await;
    std::fs::write(
        fixture._dir.path().join("extra.toml"),
        "[certificates.other]\ndomains = \"other.test\"\n",
    )
    .unwrap();
    let error = tokio::time::timeout(
        Duration::from_secs(2),
        update_certificate_lets_encrypt(fixture.manager.clone(), nowhere()),
    )
    .await
    .expect("it went on to the CA")
    .unwrap_err();
    assert_eq!(
        true,
        error
            .to_string()
            .contains("extra.toml defines certificates.other"),
        "{error}"
    );

    // What the order stores on its way is written to the storages:
    // the account, the token of its challenge.
    std::fs::write(
        fixture._dir.path().join("extra.toml"),
        "[storages.fragment]\ncategory = \"config\"\nvalue = \"\"\n",
    )
    .unwrap();
    let error = tokio::time::timeout(
        Duration::from_secs(2),
        update_certificate_lets_encrypt(fixture.manager.clone(), nowhere()),
    )
    .await
    .expect("it went on to the CA")
    .unwrap_err();
    assert_eq!(
        true,
        error
            .to_string()
            .contains("extra.toml defines storages.fragment"),
        "{error}"
    );
}

/// A directory of hcl files is read-only, and the certificate could
/// not be saved: said so, before anything is asked of the CA.
#[tokio::test]
async fn test_renewal_refuses_a_read_only_storage() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(
        dir.path().join("main.hcl"),
        "certificate \"panel\" {\n  domains = \"example.com\"\n  acme = \"lets_encrypt\"\n}\n",
    )
    .unwrap();
    let manager = Arc::new(
        new_file_config_manager(dir.path().to_string_lossy().as_ref()).unwrap(),
    );
    let message = update_certificate_lets_encrypt(
        manager,
        UpdateCertificateParams {
            name: "panel".to_string(),
            domains: vec!["example.com".to_string()],
            buffer_days: 30,
            dns_challenge: false,
            tls_alpn_challenge: false,
            dns_provider: "".to_string(),
            dns_service_url: "".to_string(),
            server: Default::default(),
        },
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(message.contains("read but not written"), "{message}");
}

#[tokio::test]
async fn test_acme_renewal_lock_skips_when_held() {
    use async_trait::async_trait;
    use pingap_config::{ConfigMode, Storage, StorageLock};

    struct ContendedStorage(Arc<dyn Storage>);

    #[async_trait]
    impl Storage for ContendedStorage {
        async fn fetch(
            &self,
            key: &str,
        ) -> std::result::Result<String, pingap_config::Error> {
            self.0.fetch(key).await
        }
        async fn save(
            &self,
            key: &str,
            value: &str,
        ) -> std::result::Result<(), pingap_config::Error> {
            self.0.save(key, value).await
        }
        async fn delete(
            &self,
            key: &str,
        ) -> std::result::Result<(), pingap_config::Error> {
            self.0.delete(key).await
        }
        async fn try_acquire_lock(
            &self,
            _key: &str,
            _ttl: Duration,
        ) -> std::result::Result<Option<StorageLock>, pingap_config::Error>
        {
            Ok(None)
        }
    }

    let inner = Arc::new(pingap_config::MemoryStorage::new(
        "[certificates.site]\ndomains = \"example.com\"\nacme = \"lets_encrypt\"\n",
    ));
    let manager = Arc::new(ConfigManager::new(
        Arc::new(ContendedStorage(inner)),
        ConfigMode::Single,
    ));
    // Points at an unreachable CA directory; if the lock were bypassed,
    // this would fail instead of skipping cleanly.
    let result = update_certificate_lets_encrypt(manager, nowhere()).await;
    assert_eq!(OrderOutcome::SkippedLockHeld, result.unwrap());
}

#[tokio::test]
async fn test_update_certificate_lock_error_and_post_lock_fresh_skip() {
    use async_trait::async_trait;
    use pingap_config::{ConfigMode, Storage, StorageLock};

    struct LockFailStorage(Arc<dyn Storage>);

    #[async_trait]
    impl Storage for LockFailStorage {
        async fn fetch(
            &self,
            key: &str,
        ) -> std::result::Result<String, pingap_config::Error> {
            self.0.fetch(key).await
        }
        async fn save(
            &self,
            key: &str,
            value: &str,
        ) -> std::result::Result<(), pingap_config::Error> {
            self.0.save(key, value).await
        }
        async fn delete(
            &self,
            key: &str,
        ) -> std::result::Result<(), pingap_config::Error> {
            self.0.delete(key).await
        }
        async fn try_acquire_lock(
            &self,
            _key: &str,
            _ttl: Duration,
        ) -> std::result::Result<Option<StorageLock>, pingap_config::Error>
        {
            Err(pingap_config::Error::Invalid {
                message: "lock backend down".to_string(),
            })
        }
    }

    // Lock error propagates as category "lock".
    let inner = Arc::new(pingap_config::MemoryStorage::new(
        "[certificates.site]\ndomains = \"example.com\"\nacme = \"lets_encrypt\"\n",
    ));
    let fail_mgr = Arc::new(ConfigManager::new(
        Arc::new(LockFailStorage(inner)),
        ConfigMode::Single,
    ));
    let err = update_certificate_lets_encrypt(fail_mgr, nowhere())
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("category: lock"), "{err}");

    // Already-fresh stored cert is skipped after acquiring the lock, even
    // when the CA directory is unreachable.
    let (cert_pem, key_pem) = certificate(false);
    let dir = tempfile::TempDir::new().unwrap();
    let manager = Arc::new(
        new_file_config_manager(&format!(
            "{}?separation=true",
            dir.path().to_string_lossy()
        ))
        .unwrap(),
    );
    let conf = CertificateConf {
        domains: Some("example.com".to_string()),
        acme: Some("lets_encrypt".to_string()),
        tls_cert: Some(cert_pem),
        tls_key: Some(key_pem),
        ..Default::default()
    };
    manager
        .update(Category::Certificate, "site", &conf)
        .await
        .unwrap();
    let result = update_certificate_lets_encrypt(manager, nowhere()).await;
    assert_eq!(OrderOutcome::AlreadyFresh, result.unwrap());
}

#[test]
fn test_get_lets_encrypt_certificate_cases() {
    let mut cfg = pingap_config::PingapConfig::default();
    let err = get_lets_encrypt_certificate(&cfg, "missing")
        .unwrap_err()
        .to_string();
    assert!(err.contains("cert not found"), "{err}");

    cfg.certificates.insert(
        "empty".to_string(),
        CertificateConf {
            domains: Some("example.com".to_string()),
            ..Default::default()
        },
    );
    assert_eq!(
        true,
        get_lets_encrypt_certificate(&cfg, "empty")
            .unwrap()
            .is_none()
    );

    cfg.certificates.insert(
        "corrupt".to_string(),
        CertificateConf {
            domains: Some("example.com".to_string()),
            tls_cert: Some("not-pem".to_string()),
            tls_key: Some("not-key".to_string()),
            ..Default::default()
        },
    );
    let err = get_lets_encrypt_certificate(&cfg, "corrupt")
        .unwrap_err()
        .to_string();
    assert!(err.contains("category: new_certificate"), "{err}");

    let (pem, key) = certificate(false);
    cfg.certificates.insert(
        "valid".to_string(),
        CertificateConf {
            domains: Some("example.com".to_string()),
            tls_cert: Some(pem),
            tls_key: Some(key),
            ..Default::default()
        },
    );
    let parsed = get_lets_encrypt_certificate(&cfg, "valid")
        .unwrap()
        .unwrap();
    assert_eq!(true, parsed.domains.contains(&"example.com".to_string()));
}

#[tokio::test]
async fn test_lets_encrypt_task_execute_reentry_and_token_cleanup() {
    let dir = tempfile::TempDir::new().unwrap();
    let manager = Arc::new(
        new_file_config_manager(&format!(
            "{}?separation=true",
            dir.path().to_string_lossy()
        ))
        .unwrap(),
    );
    manager
        .update(
            Category::Storage,
            "old-token",
            &StorageConf {
                category: "secret".to_string(),
                value: "v".to_string(),
                secret: None,
                remark: Some(HTTP_01_TOKEN_REMARK.to_string()),
                created_at: Some(1),
            },
        )
        .await
        .unwrap();
    manager
        .update(
            Category::Storage,
            "user-entry",
            &StorageConf {
                category: "secret".to_string(),
                value: "keep".to_string(),
                secret: None,
                remark: Some("user".to_string()),
                created_at: Some(1),
            },
        )
        .await
        .unwrap();

    let order_calls = Arc::new(AtomicU32::new(0));
    let order_calls_cb = order_calls.clone();
    let order: Order = Box::new(move |_, _| {
        order_calls_cb.fetch_add(1, Ordering::Relaxed);
        Box::pin(async { Ok(OrderOutcome::Renewed) })
    });
    let task = LetsEncryptTask {
        config_manager: manager.clone(),
        certificate_provider: Arc::new(Store::default()),
        sender: None,
        running: AtomicBool::new(true),
        order,
        retries: parking_lot::Mutex::new(HashMap::new()),
        seen: parking_lot::Mutex::new(HashMap::new()),
    };

    // Re-entry while already running returns Ok(true) and skips execution.
    assert_eq!(true, task.execute(60).await.unwrap());
    let left = manager.load_all().await.unwrap().storages.unwrap();
    assert!(left.contains_key("old-token"));

    // Clear running flag; cycle 60 runs cleanup of stale tokens.
    task.running.store(false, Ordering::Relaxed);
    assert_eq!(true, task.execute(60).await.unwrap());
    let left = manager.load_all().await.unwrap().storages.unwrap();
    assert!(!left.contains_key("old-token"));
    assert!(left.contains_key("user-entry"));
    assert_eq!(0, order_calls.load(Ordering::Relaxed));
}

#[tokio::test]
async fn test_update_certificate_domain_shrink_is_not_already_fresh() {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec![
        "a.example.com".to_string(),
        "b.example.com".to_string(),
    ])
    .unwrap()
    .self_signed(&key)
    .unwrap();

    let dir = tempfile::TempDir::new().unwrap();
    let manager = Arc::new(
        new_file_config_manager(&format!(
            "{}?separation=true",
            dir.path().to_string_lossy()
        ))
        .unwrap(),
    );
    let conf = CertificateConf {
        domains: Some("a.example.com,b.example.com".to_string()),
        acme: Some("lets_encrypt".to_string()),
        tls_cert: Some(cert.pem()),
        tls_key: Some(key.serialize_pem()),
        ..Default::default()
    };
    manager
        .update(Category::Certificate, "site", &conf)
        .await
        .unwrap();

    // Case-insensitive exact match returns AlreadyFresh without hitting CA.
    let matching = UpdateCertificateParams {
        domains: vec!["B.EXAMPLE.COM".to_string(), "a.example.com".to_string()],
        ..nowhere()
    };
    let result =
        update_certificate_lets_encrypt(manager.clone(), matching).await;
    assert_eq!(OrderOutcome::AlreadyFresh, result.unwrap());

    // Shrinking configured domains must NOT satisfy `already_fresh`, so it
    // proceeds to the CA (which fails here against the unreachable URL).
    let shrunk = UpdateCertificateParams {
        domains: vec!["a.example.com".to_string()],
        ..nowhere()
    };
    let err = update_certificate_lets_encrypt(manager, shrunk)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        !err.contains("lock") && !err.contains("save_config"),
        "{err}"
    );
}

#[tokio::test]
async fn test_lets_encrypt_task_skipped_lock_and_already_fresh_outcomes() {
    // 1. SkippedLockHeld: skips quietly without install, notifications, or retry increment.
    let skip_order: Order =
        Box::new(|_, _| Box::pin(async { Ok(OrderOutcome::SkippedLockHeld) }));
    let skip_fixture = fixture(SITE, skip_order).await;
    skip_fixture.task.retries.lock().insert(
        "site".to_string(),
        Retry {
            failures: 1,
            not_before: 0,
        },
    );
    let started_with = skip_fixture.manager.get_current_config();
    let entry = vec![params()];
    let news = HashSet::new();
    assert_eq!(
        true,
        skip_fixture
            .task
            .update_certificates(0, &started_with, &entry, &news)
            .await
            .unwrap()
    );
    assert_eq!(1, skip_fixture.orders.load(Ordering::Relaxed));
    assert_eq!(true, skip_fixture.store.list().is_empty());
    assert_eq!(true, skip_fixture.notifications.lock().unwrap().is_empty());
    assert_eq!(
        Some(1),
        skip_fixture.task.retry_of("site").map(|r| r.failures)
    );

    // 2. AlreadyFresh: adopts peer-renewed cert from storage and clears retry quietly.
    let adopt_order: Order = Box::new(|manager, params| {
        Box::pin(async move {
            let mut conf: CertificateConf = manager
                .get(Category::Certificate, &params.name)
                .await
                .unwrap()
                .unwrap();
            let (pem, key) = certificate(false);
            conf.tls_cert = Some(pem);
            conf.tls_key = Some(key);
            manager
                .update(Category::Certificate, &params.name, &conf)
                .await
                .unwrap();
            Ok(OrderOutcome::AlreadyFresh)
        })
    });
    let adopt_fixture = fixture(SITE, adopt_order).await;
    adopt_fixture.task.retries.lock().insert(
        "site".to_string(),
        Retry {
            failures: 2,
            not_before: 0,
        },
    );
    let started_with = adopt_fixture.manager.get_current_config();
    assert_eq!(
        true,
        adopt_fixture
            .task
            .update_certificates(0, &started_with, &entry, &news)
            .await
            .unwrap()
    );
    assert_eq!(1, adopt_fixture.orders.load(Ordering::Relaxed));
    assert_eq!(true, adopt_fixture.store.get("example.com").is_some());
    assert_eq!(true, adopt_fixture.task.retry_of("site").is_none());
    assert_eq!(true, adopt_fixture.notifications.lock().unwrap().is_empty());
}
