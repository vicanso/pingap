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

use ahash::AHashMap;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use pingap_certificate::{
    CertificatePair, CertificateProvider, DynamicCertificates, TlsCertificate,
    is_unused_certificate_key, lookup_certificates, unused_certificate_key,
    update_certificates,
};
use pingap_config::{CertificateConf, Hashable};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::LazyLock;

struct CertificateSnapshot {
    map: Arc<DynamicCertificates>,
    has_client_auth_overrides: bool,
}

impl CertificateSnapshot {
    fn new(data: DynamicCertificates) -> Self {
        let has_client_auth_overrides =
            data.values().any(|cert| cert.client_auth.is_some());
        Self {
            map: Arc::new(data),
            has_client_auth_overrides,
        }
    }
}

struct Provider {
    certificates: ArcSwap<CertificateSnapshot>,
}

impl CertificateProvider for Provider {
    fn store(&self, data: DynamicCertificates) {
        self.certificates
            .store(Arc::new(CertificateSnapshot::new(data)));
    }
    fn get(
        &self,
        sni: &str,
    ) -> Option<Arc<pingap_certificate::TlsCertificate>> {
        self.get_pair(sni).first().cloned()
    }
    // The name itself, its wildcard, then the default certificate: each
    // with the two certificates it may have.
    fn get_pair(&self, sni: &str) -> CertificatePair {
        lookup_certificates(&self.certificates.load().map, sni)
    }
    fn list(&self) -> Arc<DynamicCertificates> {
        self.certificates.load().map.clone()
    }
    fn has_client_auth_overrides(&self) -> bool {
        self.certificates.load().has_client_auth_overrides
    }
}

static CERTIFICATE_PROVIDER: LazyLock<Arc<Provider>> = LazyLock::new(|| {
    Arc::new(Provider {
        certificates: ArcSwap::from_pointee(CertificateSnapshot::new(
            AHashMap::new(),
        )),
    })
});

pub fn new_certificate_provider() -> Arc<dyn CertificateProvider> {
    CERTIFICATE_PROVIDER.clone()
}

/// Updates the global certificate store with new configurations
///
/// # Arguments
/// * `certificate_configs` - HashMap of certificate names to their configurations
///
/// # Returns
/// * `Vec<String>` - List of domain names whose certificates were updated
/// * `String` - Semicolon-separated list of parsing errors
///
/// Updates certificates atomically using ArcSwap, detecting changes by comparing hash_keys.
/// Supports multiple domains per certificate and wildcard certificates.
pub fn try_update_certificates(
    certificate_configs: &HashMap<String, CertificateConf>,
) -> (Vec<String>, String) {
    // Certificates whose configuration did not change are carried over
    // as they are, not parsed and loaded again.
    let (new_certs, errors, updated_certificates) =
        update_certificates(certificate_configs, &CERTIFICATE_PROVIDER.list());

    let error_messages: Vec<String> = errors
        .into_iter()
        .map(|(name, msg)| format!("{}({})", msg, name))
        .collect();

    CERTIFICATE_PROVIDER.store(new_certs);
    (updated_certificates, error_messages.join(";"))
}

/// Brings the certificates of `certificate_configs` up to date, and takes
/// those that are no longer in it out of the store, without touching the
/// ones `is_left(name)` names: they are built from `certificate_configs`
/// by someone else.
///
/// That someone is the ACME service. It stores a renewed certificate by
/// itself, and a store rebuilt here from the configuration as it was read
/// a moment earlier would put the certificate from before the renewal back
/// in its place. So the result goes into the store as a change to what the
/// store holds at that moment, as `try_reload_certificate_files` does it.
///
/// A domain that two entries name is served by one of them. When that one
/// goes, the domain is given to the other, a certificate that was left
/// alone included: it is not in the store under a name it lost to the
/// certificate that is now gone, and without this the domain had none.
///
/// Which of the two serves it is what it is when the store is built from
/// the whole configuration (`update_certificates`): an entry of ACME gives
/// way to one that is not, and of two of ACME the first by name has it. A
/// certificate of ACME is among the ones brought up to date here when a
/// reload hands its entry over, and it does not take a domain from one
/// that was left alone and comes before it.
pub fn try_update_certificates_except(
    certificate_configs: &HashMap<String, CertificateConf>,
    is_left: impl Fn(&str) -> bool,
) -> (Vec<String>, String) {
    let (updated, errors) = update_except(certificate_configs, is_left);
    let error_messages: Vec<String> = errors
        .into_iter()
        .map(|(name, msg)| format!("{msg}({name})"))
        .collect();
    (updated, error_messages.join(";"))
}

/// [`try_update_certificates_except`], with the errors by the name of
/// their entry.
fn update_except(
    certificate_configs: &HashMap<String, CertificateConf>,
    is_left: impl Fn(&str) -> bool,
) -> (Vec<String>, Vec<(String, String)>) {
    let (theirs, ours): (HashMap<_, _>, HashMap<_, _>) = certificate_configs
        .iter()
        .map(|(name, conf)| (name.clone(), conf.clone()))
        .partition(|(name, _)| is_left(name));
    let current = CERTIFICATE_PROVIDER.list();
    let (rebuilt, errors, updated) = update_certificates(&ours, &current);
    // The domains of the certificates left alone, as their entries have
    // them. Only looked at for a domain nothing else serves.
    let (claimed, _, _) = update_certificates(&theirs, &current);
    CERTIFICATE_PROVIDER.certificates.rcu(|snapshot| {
        let certificates = &snapshot.map;
        let mut merged: DynamicCertificates = certificates
            .iter()
            .filter(|(_, cert)| cert.name.as_deref().is_none_or(&is_left))
            .map(|(domain, cert)| (domain.clone(), cert.clone()))
            .collect();
        for (domain, cert) in rebuilt.iter() {
            // By what the ones left alone, all of ACME, have a claim to,
            // and not by what they hold in the store: one of them may
            // have lost this name to a certificate that is going now, or
            // that is itself of ACME from now on.
            let gives_way = claimed.get(domain).is_some_and(|theirs| {
                match (&theirs.name, &cert.name) {
                    (Some(theirs), Some(name)) => {
                        ours.get(name).is_some_and(|conf| conf.is_acme())
                            && theirs < name
                    },
                    _ => false,
                }
            });
            if !gives_way {
                merged.insert(domain.clone(), cert.clone());
            }
        }
        for (domain, cert) in claimed.iter() {
            if merged.contains_key(domain) {
                continue;
            }
            // The certificate the store has under that name now, which
            // may be newer than the entry this was built from.
            let stored = certificates.values().find(|stored| {
                stored.name.is_some() && stored.name == cert.name
            });
            merged.insert(domain.clone(), stored.unwrap_or(cert).clone());
        }
        // A certificate that was left alone and has lost every name to
        // the ones that were rebuilt stays in the store, under the key of
        // one that serves nothing: it is configured, and is looked after
        // like the rest. One that serves again does not need that key.
        let serving: std::collections::HashSet<String> = merged
            .iter()
            .filter(|(key, _)| !is_unused_certificate_key(key))
            .filter_map(|(_, cert)| cert.name.clone())
            .collect();
        merged.retain(|key, cert| {
            !is_unused_certificate_key(key)
                || cert
                    .name
                    .as_ref()
                    .is_none_or(|name| !serving.contains(name))
        });
        for cert in certificates.values().chain(claimed.values()) {
            if let Some(name) = &cert.name
                && theirs.contains_key(name)
                && !serving.contains(name)
            {
                merged
                    .entry(unused_certificate_key(name))
                    .or_insert_with(|| cert.clone());
            }
        }
        // And so does one that was brought up to date and gave way with
        // every name it has.
        for cert in rebuilt.values() {
            if let Some(name) = &cert.name
                && !serving.contains(name)
            {
                merged
                    .entry(unused_certificate_key(name))
                    .or_insert_with(|| cert.clone());
            }
        }
        CertificateSnapshot::new(merged)
    });
    // Said at every reload it is so, as for the entries that are rebuilt.
    let store = CERTIFICATE_PROVIDER.list();
    for (key, cert) in store.iter() {
        if is_unused_certificate_key(key)
            && let Some(name) = &cert.name
            && theirs.contains_key(name)
        {
            tracing::warn!(
                target: "pingap::certificate",
                ignored = name,
                "the certificate serves no domain: others with the same kind of key have them all"
            );
        }
    }
    (updated, errors)
}

/// The hash a certificate given as files had when loading it last failed,
/// by name: a file that does not load is reported once, not on every pass.
static FAILED_FILES: LazyLock<Mutex<HashMap<String, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn is_loaded_certificate_current(
    cert: &TlsCertificate,
    name: &str,
    conf: &CertificateConf,
    hash: &str,
) -> bool {
    if cert.name.as_deref() != Some(name) {
        return false;
    }
    let is_local_ca = conf.local_ca.unwrap_or_default()
        && conf.tls_cert.as_deref().is_none_or(|s| s.trim().is_empty())
        && conf.tls_key.as_deref().is_none_or(|s| s.trim().is_empty());
    if is_local_ca {
        cert.hash_key
            .split_once(':')
            .is_some_and(|(base, _)| base == hash)
    } else {
        cert.hash_key == hash
    }
}

fn stale_file_certificates(
    certificate_configs: &HashMap<String, CertificateConf>,
    current: &DynamicCertificates,
    failed: &mut HashMap<String, String>,
    hashes: &mut HashMap<String, String>,
) -> HashMap<String, CertificateConf> {
    let stale: HashMap<String, CertificateConf> = certificate_configs
        .iter()
        .filter(|(_, conf)| conf.reads_files())
        .filter(|(name, conf)| {
            let hash = conf.hash_key();
            let loaded = current.values().any(|cert| {
                is_loaded_certificate_current(cert, name, conf, &hash)
            });
            let reported = failed.get(*name) == Some(&hash);
            hashes.insert((*name).clone(), hash);
            !loaded && !reported
        })
        .map(|(name, conf)| (name.clone(), conf.clone()))
        .collect();
    // What is no longer a certificate from files has nothing to report.
    failed.retain(|name, _| hashes.contains_key(name));
    stale
}

/// Loads again the certificates given as files whose files are not the
/// ones that are loaded, and leaves every other certificate as it is.
///
/// It goes by what is loaded and not by what the last pass saw, so a
/// reload that another writer of the store overwrote is made again. A
/// certificate that serves no name - another one has them all - is in the
/// store as well (`unused_certificate_key`), and is loaded like any
/// other. And it puts its result into the store as a change to whatever
/// the store holds at that moment (`rcu`), not as a new store built from
/// an earlier look at it: the certificates of ACME are written by their
/// own service, and a renewal stored in between must not be undone.
pub fn try_reload_certificate_files(
    certificate_configs: &HashMap<String, CertificateConf>,
) -> (Vec<String>, String) {
    let current = CERTIFICATE_PROVIDER.list();
    let mut failed = FAILED_FILES.lock();
    let mut hashes = HashMap::new();
    let stale = stale_file_certificates(
        certificate_configs,
        &current,
        &mut failed,
        &mut hashes,
    );
    if stale.is_empty() {
        return (vec![], String::new());
    }
    // The store is made from all of the configuration, not from what is
    // stale alone: a domain two entries name goes to the one that has it
    // at a reload, whichever of the two it is whose file changed. Made
    // from the stale ones alone, each of two such entries took the domain
    // from the other at its turn - every pass, with a reload reported for
    // each. What did not change is not built again, and what is not of
    // this configuration, or is ACME's, stays as the store has it.
    let (updated, errors) = update_except(certificate_configs, |name| {
        certificate_configs
            .get(name)
            .is_none_or(|conf| conf.is_acme())
    });
    // Of this pass is what was stale. An entry that fails at every reload
    // was reported when it did.
    let updated: Vec<String> = updated
        .into_iter()
        .filter(|name| stale.contains_key(name))
        .collect();
    let errors: Vec<(String, String)> = errors
        .into_iter()
        .filter(|(name, _)| stale.contains_key(name))
        .collect();
    for name in stale.keys() {
        failed.remove(name);
    }
    for (name, _) in errors.iter() {
        if let Some(hash) = hashes.remove(name) {
            failed.insert(name.clone(), hash);
        }
    }
    let error_messages: Vec<String> = errors
        .into_iter()
        .map(|(name, msg)| format!("{msg}({name})"))
        .collect();
    (updated, error_messages.join(";"))
}

#[cfg(test)]
pub(crate) static CERTIFICATE_PROVIDER_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_certificate::rcgen;
    use pretty_assertions::assert_eq;

    fn new_conf(domain: &str) -> CertificateConf {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec![domain.to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        CertificateConf {
            domains: Some(domain.to_string()),
            tls_cert: Some(cert.pem()),
            tls_key: Some(key.serialize_pem()),
            ..Default::default()
        }
    }

    /// The same with an RSA key.
    fn new_rsa_conf(domain: &str) -> CertificateConf {
        let key = rcgen::KeyPair::generate_rsa_for(
            &rcgen::PKCS_RSA_SHA256,
            rcgen::RsaKeySize::_2048,
        )
        .unwrap();
        let cert = rcgen::CertificateParams::new(vec![domain.to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        CertificateConf {
            domains: Some(domain.to_string()),
            tls_cert: Some(cert.pem()),
            tls_key: Some(key.serialize_pem()),
            ..Default::default()
        }
    }

    fn loaded(domain: &str) -> Option<String> {
        CERTIFICATE_PROVIDER
            .list()
            .get(domain)
            .map(|cert| cert.hash_key.clone())
    }

    /// Regression: with one certificate of ACME in the configuration none
    /// was reloaded at all. Now the others are, and the one of ACME is not
    /// touched: not by a change to it, and not by what the configuration
    /// said of it before its service stored a renewal.
    #[test]
    fn test_update_certificates_except_leaves_the_others() {
        let _cert_lock = CERTIFICATE_PROVIDER_TEST_LOCK.blocking_lock();
        // The store is the process's, shared with every other test.
        let mine = |name: &str| name.starts_with("cfg8-");
        let static_v1 = new_conf("cfg8-static.test");
        let acme_v1 = CertificateConf {
            acme: Some("lets_encrypt".to_string()),
            ..new_conf("cfg8-acme.test")
        };
        let configs = |items: &[(&str, &CertificateConf)]| {
            items
                .iter()
                .map(|(name, conf)| (name.to_string(), (*conf).clone()))
                .collect::<HashMap<_, _>>()
        };

        let (updated, errors) = try_update_certificates_except(
            &configs(&[("cfg8-static", &static_v1), ("cfg8-acme", &acme_v1)]),
            |name| !mine(name),
        );
        assert_eq!("", errors);
        assert_eq!(2, updated.len());
        assert_eq!(Some(static_v1.hash_key()), loaded("cfg8-static.test"));
        assert_eq!(Some(acme_v1.hash_key()), loaded("cfg8-acme.test"));

        // The ACME service stores a renewal.
        let acme_v2 = CertificateConf {
            acme: Some("lets_encrypt".to_string()),
            ..new_conf("cfg8-acme.test")
        };
        try_update_certificates_except(
            &configs(&[("cfg8-acme", &acme_v2)]),
            |name| name != "cfg8-acme",
        );
        assert_eq!(Some(acme_v2.hash_key()), loaded("cfg8-acme.test"));

        // A reload that changes the other certificate, with the entry of
        // ACME as the configuration had it before the renewal.
        let static_v2 = new_conf("cfg8-static.test");
        let left = |name: &str| name == "cfg8-acme" || !mine(name);
        let (updated, errors) = try_update_certificates_except(
            &configs(&[("cfg8-static", &static_v2), ("cfg8-acme", &acme_v1)]),
            left,
        );
        assert_eq!("", errors);
        assert_eq!(vec!["cfg8-static".to_string()], updated);
        assert_eq!(Some(static_v2.hash_key()), loaded("cfg8-static.test"));
        assert_eq!(Some(acme_v2.hash_key()), loaded("cfg8-acme.test"));

        // One that does not load keeps the certificate that is serving.
        let broken = CertificateConf {
            tls_key: new_conf("cfg8-static.test").tls_key,
            ..static_v2.clone()
        };
        let (updated, errors) = try_update_certificates_except(
            &configs(&[("cfg8-static", &broken), ("cfg8-acme", &acme_v1)]),
            left,
        );
        assert_eq!(true, updated.is_empty());
        assert_eq!(true, errors.contains("cfg8-static"), "{errors}");
        assert_eq!(Some(static_v2.hash_key()), loaded("cfg8-static.test"));

        // Taken out of the configuration, it is taken out of the store.
        let (updated, errors) = try_update_certificates_except(
            &configs(&[("cfg8-acme", &acme_v1)]),
            left,
        );
        assert_eq!("", errors);
        assert_eq!(true, updated.is_empty());
        assert_eq!(None, loaded("cfg8-static.test"));
        assert_eq!(Some(acme_v2.hash_key()), loaded("cfg8-acme.test"));

        try_update_certificates_except(&HashMap::new(), |name| !mine(name));
        assert_eq!(None, loaded("cfg8-acme.test"));
    }

    /// A domain named by a certificate that is reloaded and by one that is
    /// left alone is served by the first. Taken out, it left the domain
    /// with no certificate at all: the other was not in the store under a
    /// name it had lost.
    #[test]
    fn test_update_certificates_except_hands_a_domain_over() {
        let _cert_lock = CERTIFICATE_PROVIDER_TEST_LOCK.blocking_lock();
        let mine = |name: &str| name.starts_with("cfg8b-");
        let configs = |items: &[(&str, &CertificateConf)]| {
            items
                .iter()
                .map(|(name, conf)| (name.to_string(), (*conf).clone()))
                .collect::<HashMap<_, _>>()
        };
        let shared = CertificateConf {
            is_default: None,
            ..new_conf("cfg8b-shared.test")
        };
        let acme = CertificateConf {
            acme: Some("lets_encrypt".to_string()),
            domains: Some("cfg8b-shared.test,cfg8b-own.test".to_string()),
            ..new_conf("cfg8b-shared.test")
        };
        let left = |name: &str| name == "cfg8b-acme" || !mine(name);

        // The certificate of ACME is in the store, the one of the
        // configuration comes in over the domain they share.
        try_update_certificates_except(
            &configs(&[("cfg8b-acme", &acme)]),
            |name| !mine(name),
        );
        try_update_certificates_except(
            &configs(&[("cfg8b-static", &shared), ("cfg8b-acme", &acme)]),
            left,
        );
        assert_eq!(Some(shared.hash_key()), loaded("cfg8b-shared.test"));
        assert_eq!(Some(acme.hash_key()), loaded("cfg8b-own.test"));

        // It goes: the domain is the other one's again.
        try_update_certificates_except(
            &configs(&[("cfg8b-acme", &acme)]),
            left,
        );
        assert_eq!(Some(acme.hash_key()), loaded("cfg8b-shared.test"));
        assert_eq!(Some(acme.hash_key()), loaded("cfg8b-own.test"));

        try_update_certificates_except(&HashMap::new(), |name| !mine(name));
        assert_eq!(None, loaded("cfg8b-shared.test"));
    }

    /// A reload hands an entry of ACME over with the settings it has now,
    /// and its certificate is brought up to date like the ones that are
    /// not of ACME. It is not one of those: a domain that another entry of
    /// ACME has, which was left alone and comes first by name, stays with
    /// that one, as it does when the store is built from the whole
    /// configuration. It used to be so by construction, when no entry of
    /// ACME was ever among the ones brought up to date.
    #[test]
    fn test_update_certificates_except_keeps_the_order_among_acme() {
        let _cert_lock = CERTIFICATE_PROVIDER_TEST_LOCK.blocking_lock();
        let mine = |name: &str| name.starts_with("cfg8c-");
        let configs = |items: &[(&str, &CertificateConf)]| {
            items
                .iter()
                .map(|(name, conf)| (name.to_string(), (*conf).clone()))
                .collect::<HashMap<_, _>>()
        };
        let acme = |domains: &str| CertificateConf {
            acme: Some("lets_encrypt".to_string()),
            domains: Some(domains.to_string()),
            ..new_conf("cfg8c-x.test")
        };
        let first = acme("cfg8c-x.test");
        let second = acme("cfg8c-y.test");
        let all = [("cfg8c-a", &first), ("cfg8c-b", &second)];
        try_update_certificates_except(&configs(&all), |name| !mine(name));
        assert_eq!(Some(first.hash_key()), loaded("cfg8c-x.test"));
        assert_eq!(Some(second.hash_key()), loaded("cfg8c-y.test"));

        // The second is given the domain of the first as well, and is
        // handed over: it serves its own, with the certificate it has.
        let second = CertificateConf {
            domains: Some("cfg8c-x.test,cfg8c-y.test".to_string()),
            ..second
        };
        let all = [("cfg8c-a", &first), ("cfg8c-b", &second)];
        let (updated, errors) =
            try_update_certificates_except(&configs(&all), |name| {
                name == "cfg8c-a" || !mine(name)
            });
        assert_eq!("", errors);
        assert_eq!(vec!["cfg8c-b".to_string()], updated);
        assert_eq!(Some(first.hash_key()), loaded("cfg8c-x.test"));
        assert_eq!(Some(second.hash_key()), loaded("cfg8c-y.test"));
        // The same as when all of them are built.
        let (whole, _, _) =
            update_certificates(&configs(&all), &AHashMap::new());
        assert_eq!(
            Some(first.hash_key()),
            whole.get("cfg8c-x.test").map(|cert| cert.hash_key.clone())
        );

        // The other way round the domain goes to the one that is handed
        // over, which comes first; the one that was left alone and has no
        // name any more is still loaded.
        let first = CertificateConf {
            domains: Some("cfg8c-x.test,cfg8c-y.test".to_string()),
            ..first
        };
        let second = acme("cfg8c-y.test");
        let all = [("cfg8c-a", &first), ("cfg8c-b", &second)];
        try_update_certificates_except(&configs(&all), |name| !mine(name));
        try_update_certificates_except(&configs(&all), |name| {
            name == "cfg8c-b" || !mine(name)
        });
        assert_eq!(Some(first.hash_key()), loaded("cfg8c-x.test"));
        assert_eq!(Some(first.hash_key()), loaded("cfg8c-y.test"));
        assert_eq!(
            Some(second.hash_key()),
            loaded(&unused_certificate_key("cfg8c-b"))
        );

        // One that is handed over and gives way with every name it has
        // is still loaded as well.
        let first = acme("cfg8c-x.test");
        let second = acme("cfg8c-y.test");
        let all = [("cfg8c-a", &first), ("cfg8c-b", &second)];
        try_update_certificates_except(&configs(&all), |name| !mine(name));
        let second = CertificateConf {
            domains: Some("cfg8c-x.test".to_string()),
            ..second
        };
        let all = [("cfg8c-a", &first), ("cfg8c-b", &second)];
        try_update_certificates_except(&configs(&all), |name| {
            name == "cfg8c-a" || !mine(name)
        });
        assert_eq!(Some(first.hash_key()), loaded("cfg8c-x.test"));
        assert_eq!(None, loaded("cfg8c-y.test"));
        assert_eq!(
            Some(second.hash_key()),
            loaded(&unused_certificate_key("cfg8c-b"))
        );

        // A name that an entry left alone has a claim to and does not
        // hold - it lost it to a certificate that is not of ACME - goes
        // to that entry when the certificate that has it becomes one of
        // ACME that comes after it.
        let first = acme("cfg8c-x.test");
        let plain = CertificateConf {
            acme: None,
            ..acme("cfg8c-x.test")
        };
        let all = [("cfg8c-a", &first), ("cfg8c-s", &plain)];
        try_update_certificates_except(&configs(&all), |name| !mine(name));
        assert_eq!(Some(plain.hash_key()), loaded("cfg8c-x.test"));
        let handed = CertificateConf {
            acme: Some("lets_encrypt".to_string()),
            ..plain.clone()
        };
        let all = [("cfg8c-a", &first), ("cfg8c-s", &handed)];
        try_update_certificates_except(&configs(&all), |name| {
            name == "cfg8c-a" || !mine(name)
        });
        assert_eq!(Some(first.hash_key()), loaded("cfg8c-x.test"));
        let (whole, _, _) =
            update_certificates(&configs(&all), &AHashMap::new());
        assert_eq!(
            Some(first.hash_key()),
            whole.get("cfg8c-x.test").map(|cert| cert.hash_key.clone())
        );
        assert_eq!(
            Some(handed.hash_key()),
            loaded(&unused_certificate_key("cfg8c-s"))
        );

        try_update_certificates_except(&HashMap::new(), |name| !mine(name));
        assert_eq!(None, loaded("cfg8c-x.test"));
    }

    /// A domain with a certificate for each kind of key is served with
    /// both, and keeps both through a reload that leaves one of them
    /// alone: they are two keys of the store, not one that the reloaded
    /// certificate takes from the other.
    #[test]
    fn test_two_certificates_of_a_domain_through_a_reload() {
        let _cert_lock = CERTIFICATE_PROVIDER_TEST_LOCK.blocking_lock();
        let mine = |name: &str| name.starts_with("feat63-");
        let configs = |items: &[(&str, &CertificateConf)]| {
            items
                .iter()
                .map(|(name, conf)| (name.to_string(), (*conf).clone()))
                .collect::<HashMap<_, _>>()
        };
        let names = |sni: &str| {
            CERTIFICATE_PROVIDER
                .get_pair(sni)
                .iter()
                .map(|cert| cert.name.clone().unwrap_or_default())
                .collect::<Vec<_>>()
        };
        let acme = CertificateConf {
            acme: Some("lets_encrypt".to_string()),
            ..new_conf("feat63.test")
        };
        let rsa = new_rsa_conf("feat63.test");
        let left = |name: &str| name == "feat63-acme" || !mine(name);

        try_update_certificates_except(
            &configs(&[("feat63-acme", &acme)]),
            |name| !mine(name),
        );
        assert_eq!(vec!["feat63-acme"], names("feat63.test"));

        // The RSA one comes in with a reload: the two of them.
        let (updated, errors) = try_update_certificates_except(
            &configs(&[("feat63-rsa", &rsa), ("feat63-acme", &acme)]),
            left,
        );
        assert_eq!("", errors);
        assert_eq!(vec!["feat63-rsa".to_string()], updated);
        assert_eq!(vec!["feat63-acme", "feat63-rsa"], names("feat63.test"));
        assert_eq!(vec!["feat63-acme", "feat63-rsa"], names("FEAT63.test"));
        // Where one is asked for, the one that is not RSA.
        assert_eq!(
            Some("feat63-acme"),
            CERTIFICATE_PROVIDER
                .get("feat63.test")
                .and_then(|cert| cert.name.clone())
                .as_deref()
        );

        // A second RSA one is one too many, and the first by name stays.
        let (_, errors) = try_update_certificates_except(
            &configs(&[
                ("feat63-rsa", &rsa),
                ("feat63-rsa2", &new_rsa_conf("feat63.test")),
                ("feat63-acme", &acme),
            ]),
            left,
        );
        assert_eq!("", errors);
        assert_eq!(vec!["feat63-acme", "feat63-rsa"], names("feat63.test"));

        // The RSA ones go: the other is still there.
        try_update_certificates_except(
            &configs(&[("feat63-acme", &acme)]),
            left,
        );
        assert_eq!(vec!["feat63-acme"], names("feat63.test"));

        // One that is not of ACME comes in with the same kind of key: it
        // has the domain, and the one of ACME, which is left alone, is
        // still in the store - under a key that serves nothing.
        let in_store = |name: &str| {
            CERTIFICATE_PROVIDER
                .list()
                .iter()
                .filter(|(_, cert)| cert.name.as_deref() == Some(name))
                .map(|(key, _)| is_unused_certificate_key(key))
                .collect::<Vec<_>>()
        };
        let ecdsa = new_conf("feat63.test");
        try_update_certificates_except(
            &configs(&[("feat63-ecdsa", &ecdsa), ("feat63-acme", &acme)]),
            left,
        );
        assert_eq!(vec!["feat63-ecdsa"], names("feat63.test"));
        assert_eq!(vec![true], in_store("feat63-acme"));
        // And through the next reload.
        try_update_certificates_except(
            &configs(&[("feat63-ecdsa", &ecdsa), ("feat63-acme", &acme)]),
            left,
        );
        assert_eq!(vec![true], in_store("feat63-acme"));
        // It has the domain again when the other goes, and that key no
        // more.
        try_update_certificates_except(
            &configs(&[("feat63-acme", &acme)]),
            left,
        );
        assert_eq!(vec!["feat63-acme"], names("feat63.test"));
        assert_eq!(vec![false], in_store("feat63-acme"));

        // Not by `names`: the store is shared, and a default certificate
        // of another test would answer for the domain.
        try_update_certificates_except(&HashMap::new(), |name| !mine(name));
        assert_eq!(
            false,
            CERTIFICATE_PROVIDER
                .list()
                .values()
                .any(|cert| cert.name.as_deref().is_some_and(mine))
        );
    }

    /// Regression: two entries that name one domain with keys of one
    /// kind, both from files. Each pass of the file reloader took the one
    /// that was not serving for a certificate it had not loaded, loaded
    /// it alone and gave it the domain: the certificate of the domain
    /// changed at every pass, with a reload reported each time.
    #[test]
    fn test_reload_certificate_files_with_two_for_a_domain() {
        let _cert_lock = CERTIFICATE_PROVIDER_TEST_LOCK.blocking_lock();
        let mine = |name: &str| name.starts_with("rl-");
        let dir = tempfile::tempdir().unwrap();
        // `conf` with its certificate and key in files of `dir`.
        let write = |file: &str, conf: &CertificateConf| {
            let cert = dir.path().join(format!("{file}.pem"));
            let key = dir.path().join(format!("{file}.key"));
            std::fs::write(&cert, conf.tls_cert.as_deref().unwrap()).unwrap();
            std::fs::write(&key, conf.tls_key.as_deref().unwrap()).unwrap();
            CertificateConf {
                tls_cert: Some(cert.to_string_lossy().to_string()),
                tls_key: Some(key.to_string_lossy().to_string()),
                ..conf.clone()
            }
        };
        let served = || {
            CERTIFICATE_PROVIDER
                .get_pair("rl.test")
                .iter()
                .map(|cert| cert.name.clone().unwrap_or_default())
                .collect::<Vec<_>>()
        };
        // The last one names no domain at all: it serves nothing, and is
        // loaded once like the others.
        let nothing_named = CertificateConf {
            domains: Some(",".to_string()),
            ..write("none", &new_conf("rl-none.test"))
        };
        let all = HashMap::from([
            ("rl-a".to_string(), write("a", &new_conf("rl.test"))),
            ("rl-b".to_string(), write("b", &new_conf("rl.test"))),
            ("rl-rsa".to_string(), write("rsa", &new_rsa_conf("rl.test"))),
            ("rl-none".to_string(), nothing_named),
        ]);
        let nothing = (Vec::<String>::new(), String::new());

        try_update_certificates_except(&all, |name| !mine(name));
        assert_eq!(vec!["rl-a", "rl-rsa"], served());
        // Nothing changed: nothing is loaded again, pass after pass, and
        // the domain stays with the one that has it.
        for _ in 0..3 {
            assert_eq!(nothing, try_reload_certificate_files(&all));
            assert_eq!(vec!["rl-a", "rl-rsa"], served());
        }

        // The file of the one that does not serve is replaced: it is
        // loaded, once, and the domain is still not its.
        write("b", &new_conf("rl.test"));
        let (updated, errors) = try_reload_certificate_files(&all);
        assert_eq!("", errors);
        assert_eq!(vec!["rl-b".to_string()], updated);
        assert_eq!(vec!["rl-a", "rl-rsa"], served());
        assert_eq!(nothing, try_reload_certificate_files(&all));

        // The file of the one that serves: the new certificate serves.
        let hash = |index: usize| {
            CERTIFICATE_PROVIDER
                .get_pair("rl.test")
                .iter()
                .nth(index)
                .map(|cert| cert.hash_key.clone())
        };
        let (first, rsa) = (hash(0), hash(1));
        write("a", &new_conf("rl.test"));
        let (updated, errors) = try_reload_certificate_files(&all);
        assert_eq!("", errors);
        assert_eq!(vec!["rl-a".to_string()], updated);
        assert_eq!(vec!["rl-a", "rl-rsa"], served());
        assert_eq!(true, first != hash(0));
        // The other one of the domain is the one it was.
        assert_eq!(rsa, hash(1));

        // A file that does not load is reported once, and what was
        // serving goes on.
        let first = hash(0);
        std::fs::write(dir.path().join("a.pem"), "junk").unwrap();
        let (updated, errors) = try_reload_certificate_files(&all);
        assert_eq!(true, updated.is_empty());
        assert_eq!(true, errors.contains("rl-a"), "{errors}");
        assert_eq!(nothing, try_reload_certificate_files(&all));
        assert_eq!(vec!["rl-a", "rl-rsa"], served());
        assert_eq!(first, hash(0));

        // The RSA one gets a file with an ECDSA certificate: a third of
        // that kind, and the domain has none with an RSA key any more.
        write("a", &new_conf("rl.test"));
        try_reload_certificate_files(&all);
        write("rsa", &new_conf("rl.test"));
        let (updated, errors) = try_reload_certificate_files(&all);
        assert_eq!("", errors);
        assert_eq!(vec!["rl-rsa".to_string()], updated);
        assert_eq!(vec!["rl-a"], served());
        assert_eq!(nothing, try_reload_certificate_files(&all));

        try_update_certificates_except(&HashMap::new(), |name| !mine(name));
        assert_eq!(
            false,
            CERTIFICATE_PROVIDER
                .list()
                .values()
                .any(|cert| cert.name.as_deref().is_some_and(mine))
        );
    }

    #[cfg(feature = "openssl")]
    fn new_ca_pem(cn: &str) -> String {
        let mut ca_params =
            rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        ca_params.is_ca =
            rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        ca_cert.pem()
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn test_client_auth_overrides_flag_transitions_and_file_reload() {
        struct ProviderCleanup;
        impl Drop for ProviderCleanup {
            fn drop(&mut self) {
                try_update_certificates_except(&HashMap::new(), |_| false);
            }
        }

        let _cert_lock = CERTIFICATE_PROVIDER_TEST_LOCK.blocking_lock();
        let _cleanup = ProviderCleanup;
        try_update_certificates_except(&HashMap::new(), |_| false);
        assert_eq!(false, CERTIFICATE_PROVIDER.has_client_auth_overrides());

        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("leaf.pem");
        let key_path = dir.path().join("leaf.key");
        let ca_path = dir.path().join("ca.pem");

        let leaf_v1 = new_conf("caflag.test");
        std::fs::write(&cert_path, leaf_v1.tls_cert.as_deref().unwrap())
            .unwrap();
        std::fs::write(&key_path, leaf_v1.tls_key.as_deref().unwrap()).unwrap();
        std::fs::write(&ca_path, new_ca_pem("Client CA v1")).unwrap();

        let plain = CertificateConf {
            domains: Some("caflag-plain.test".to_string()),
            ..new_conf("caflag-plain.test")
        };
        let auth_file_conf = CertificateConf {
            domains: Some("caflag.test".to_string()),
            tls_cert: Some(cert_path.to_string_lossy().to_string()),
            tls_key: Some(key_path.to_string_lossy().to_string()),
            tls_client_ca: Some(ca_path.to_string_lossy().to_string()),
            tls_client_auth: Some("require".to_string()),
            ..Default::default()
        };

        // 1. Only plain certificate -> flag remains false.
        let mut map =
            HashMap::from([("caflag-plain".to_string(), plain.clone())]);
        let (updated, errors) = try_update_certificates_except(&map, |_| false);
        assert_eq!("", errors);
        assert_eq!(vec!["caflag-plain".to_string()], updated);
        assert_eq!(false, CERTIFICATE_PROVIDER.has_client_auth_overrides());

        // 2. Adding a certificate with per-SNI client auth flips flag false -> true.
        map.insert("caflag-auth".to_string(), auth_file_conf.clone());
        let (updated, errors) = try_update_certificates_except(&map, |_| false);
        assert_eq!("", errors);
        assert_eq!(vec!["caflag-auth".to_string()], updated);
        assert_eq!(true, CERTIFICATE_PROVIDER.has_client_auth_overrides());
        assert_eq!(
            (Vec::<String>::new(), String::new()),
            try_reload_certificate_files(&map)
        );

        // 3. Invalid CA PEM overwrite keeps active cert + override intact.
        std::fs::write(&ca_path, "-----BEGIN CERTIFICATE-----\nbad\n").unwrap();
        let (updated, errors) = try_reload_certificate_files(&map);
        assert_eq!(true, updated.is_empty());
        assert_eq!(true, errors.contains("caflag-auth"), "{errors}");
        assert_eq!(true, CERTIFICATE_PROVIDER.has_client_auth_overrides());

        // 4. Valid CA PEM rotation reloads via try_reload_certificate_files (stays true).
        std::fs::write(&ca_path, new_ca_pem("Client CA v2")).unwrap();
        let (updated, errors) = try_reload_certificate_files(&map);
        assert_eq!("", errors);
        assert_eq!(vec!["caflag-auth".to_string()], updated);
        assert_eq!(true, CERTIFICATE_PROVIDER.has_client_auth_overrides());

        // 5. Removing client auth from the file-backed certificate flips true -> false
        //    through try_reload_certificate_files.
        let leaf_v2 = new_conf("caflag.test");
        std::fs::write(&cert_path, leaf_v2.tls_cert.as_deref().unwrap())
            .unwrap();
        std::fs::write(&key_path, leaf_v2.tls_key.as_deref().unwrap()).unwrap();
        let auth_removed = CertificateConf {
            tls_client_ca: None,
            tls_client_auth: None,
            tls_client_crl: None,
            ..auth_file_conf.clone()
        };
        map.insert("caflag-auth".to_string(), auth_removed);
        let (updated, errors) = try_reload_certificate_files(&map);
        assert_eq!("", errors);
        assert_eq!(vec!["caflag-auth".to_string()], updated);
        assert_eq!(false, CERTIFICATE_PROVIDER.has_client_auth_overrides());

        // 6. Re-enable and then drop via try_update_certificates_except: false -> true -> false.
        map.insert("caflag-auth".to_string(), auth_file_conf);
        let (_, errors) = try_update_certificates_except(&map, |_| false);
        assert_eq!("", errors);
        assert_eq!(true, CERTIFICATE_PROVIDER.has_client_auth_overrides());

        map.remove("caflag-auth");
        let (_, errors) = try_update_certificates_except(&map, |_| false);
        assert_eq!("", errors);
        assert_eq!(false, CERTIFICATE_PROVIDER.has_client_auth_overrides());
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn test_local_ca_with_client_ca_file_does_not_churn_reload() {
        use pingap_config::Hashable;

        let dir = tempfile::tempdir().unwrap();
        let ca_dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("client-ca.pem");
        std::fs::write(&ca_path, new_ca_pem("Local CA Client Root")).unwrap();

        let conf = CertificateConf {
            local_ca: Some(true),
            domains: Some("localhost".to_string()),
            tls_client_ca: Some(ca_path.to_string_lossy().to_string()),
            tls_client_auth: Some("optional".to_string()),
            ..Default::default()
        };
        let map = HashMap::from([("local_dev".to_string(), conf.clone())]);
        let mut cert =
            TlsCertificate::new_local_ca("localhost", Some(ca_dir.path()))
                .unwrap();
        cert.name = Some("local_dev".to_string());
        cert.hash_key = format!("{}:{}", conf.hash_key(), cert.hash_key);
        let mut current = DynamicCertificates::new();
        current.insert("localhost".to_string(), Arc::new(cert));

        // Unchanged client CA file must not mark local_ca entry stale.
        let mut failed = HashMap::new();
        let mut hashes = HashMap::new();
        let stale =
            stale_file_certificates(&map, &current, &mut failed, &mut hashes);
        assert_eq!(true, stale.is_empty());

        // Rotating the client CA file changes conf.hash_key(), marking it stale.
        std::fs::write(&ca_path, new_ca_pem("Local CA Client Root v2"))
            .unwrap();
        let mut hashes2 = HashMap::new();
        let stale2 =
            stale_file_certificates(&map, &current, &mut failed, &mut hashes2);
        assert_eq!(true, stale2.contains_key("local_dev"));
    }
}
