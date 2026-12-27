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

use crate::plugin::{
    ADMIN_SERVER_PLUGIN, get_builtin_proxy_plugins, get_hash_key,
    get_step_conf, parse_admin_plugin, stage_plugins,
};
use ahash::AHashMap;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use pingap_certificate::{
    CertificateProvider, DynamicCertificates, TlsCertificate,
    is_unused_certificate_key, unused_certificate_key, update_certificates,
};
use pingap_config::{
    CertificateConf, Hashable, LocationConf, PluginConf,
    ServerConf as PingapServerConf, StreamConf, UpstreamConf,
};
use pingap_core::{
    ClusterQuotaRegistry, Error as CoreError, NotificationSender, Plugin,
    PluginProvider, PluginStep, Plugins,
};
use pingap_location::{
    Location, LocationProvider, LocationStats, Locations, ServerLocationRoute,
};
use pingap_proxy::{
    ListenerRegistry, PreparedStreamTls, ServerLocations,
    ServerLocationsProvider, StreamProvider, StreamRuntime,
};
use pingap_upstream::{
    PreparedUpstreams, Upstream, UpstreamProvider, Upstreams,
    new_ahash_upstreams, prepare_upstreams,
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::{error, info, warn};

static LOG_TARGET: &str = "main::runtime_stores";

/// Instance-owned upstream provider store and failed TLS file tracker.
pub struct UpstreamStore {
    upstreams: ArcSwap<Upstreams>,
    failed_tls_files: Mutex<HashMap<String, String>>,
}

impl Default for UpstreamStore {
    fn default() -> Self {
        Self::new()
    }
}

impl UpstreamStore {
    /// Creates an empty [`UpstreamStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            upstreams: ArcSwap::from_pointee(AHashMap::new()),
            failed_tls_files: Mutex::new(HashMap::new()),
        }
    }

    /// Initializes the store synchronously using existing instances where
    /// configuration hashes match.
    pub fn try_init(
        self: &Arc<Self>,
        configs: &HashMap<String, UpstreamConf>,
        sender: Option<Arc<NotificationSender>>,
    ) -> Result<(), CoreError> {
        let provider: Arc<dyn UpstreamProvider> = self.clone();
        let (upstreams, _) = new_ahash_upstreams(configs, provider, sender)
            .map_err(|e| CoreError::Invalid {
                message: e.to_string(),
            })?;
        self.upstreams.store(Arc::new(upstreams));
        self.failed_tls_files.lock().clear();
        Ok(())
    }

    /// Resolves and builds modified upstreams off-lock so callers can prepare a
    /// hot reload without holding the config mutex.
    pub async fn prepare(
        self: &Arc<Self>,
        configs: &HashMap<String, UpstreamConf>,
        sender: Option<Arc<NotificationSender>>,
    ) -> Result<PreparedUpstreams, CoreError> {
        let owned = configs.clone();
        let provider: Arc<dyn UpstreamProvider> = self.clone();
        tokio::task::spawn_blocking(move || {
            prepare_upstreams(&owned, provider, sender)
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| CoreError::Invalid {
            message: e.to_string(),
        })?
        .map_err(|message| CoreError::Invalid { message })
    }

    /// Activates previously prepared upstreams, keeping removed names alive
    /// until routes finish switching in [`Self::remove_unconfigured`].
    pub fn commit_activated(
        &self,
        mut upstreams: Upstreams,
        updated: &[String],
    ) {
        for (name, upstream) in self.upstreams.load().iter() {
            upstreams
                .entry(name.clone())
                .or_insert_with(|| upstream.clone());
        }
        self.upstreams.store(Arc::new(upstreams));
        if !updated.is_empty() {
            let mut failed = self.failed_tls_files.lock();
            for name in updated {
                failed.remove(name.as_str());
            }
        }
    }

    /// Drops upstreams absent from `configs` once locations/streams no longer
    /// reference them.
    pub fn remove_unconfigured(&self, configs: &HashMap<String, UpstreamConf>) {
        self.failed_tls_files
            .lock()
            .retain(|name, _| configs.contains_key(name));
        let current = self.upstreams.load();
        if current.keys().all(|name| configs.contains_key(name)) {
            return;
        }
        let filtered: Upstreams = current
            .iter()
            .filter(|(name, _)| configs.contains_key(name.as_str()))
            .map(|(name, up)| (name.clone(), up.clone()))
            .collect();
        self.upstreams.store(Arc::new(filtered));
    }

    /// Rebuilds live upstreams whose on-disk TLS files changed, throttling
    /// repeated error reports when broken files have not changed.
    pub async fn try_reload_tls_files(
        self: &Arc<Self>,
        configs: &HashMap<String, UpstreamConf>,
        sender: Option<Arc<NotificationSender>>,
    ) -> (Vec<String>, Vec<String>) {
        let stale = self.collect_stale_tls_upstreams(configs);
        if stale.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let provider: Arc<dyn UpstreamProvider> = self.clone();
        let PreparedStaleTls {
            prepared: prepared_list,
            failed: failed_list,
        } = match tokio::task::spawn_blocking(move || {
            prepare_stale_tls_upstreams(stale, provider, sender)
        })
        .await
        {
            Ok(res) => res,
            Err(e) => {
                return (
                    Vec::new(),
                    vec![format!("upstream TLS reload task failed: {e}")],
                );
            },
        };

        let mut rebuilt = Vec::with_capacity(prepared_list.len());
        for (name, prepared) in prepared_list {
            let (mut upstreams, _) = prepared.activate().await;
            if let Some(upstream) = upstreams.remove(&name) {
                rebuilt.push((name, upstream));
            }
        }
        if !rebuilt.is_empty() {
            self.upstreams.rcu(|current| {
                let mut next = current.as_ref().clone();
                for (name, upstream) in &rebuilt {
                    next.insert(name.clone(), upstream.clone());
                }
                next
            });
        }
        self.record_tls_reload_outcomes(&rebuilt, &failed_list);

        let updated = rebuilt.into_iter().map(|(name, _)| name).collect();
        let errors = failed_list.into_iter().map(|(_, _, msg)| msg).collect();
        (updated, errors)
    }

    fn collect_stale_tls_upstreams(
        &self,
        configs: &HashMap<String, UpstreamConf>,
    ) -> Vec<(String, UpstreamConf, String)> {
        let mut file_upstreams: Vec<(&String, &UpstreamConf)> = configs
            .iter()
            .filter(|(_, conf)| conf.reads_tls_files())
            .collect();
        file_upstreams.sort_by_key(|(name, _)| *name);

        let current = self.upstreams.load();
        let mut failed = self.failed_tls_files.lock();
        let mut stale = Vec::new();
        for &(name, conf) in &file_upstreams {
            let Some(existing) = current.get(name.as_str()) else {
                continue;
            };
            let hash = conf.hash_key();
            if existing.key() == hash {
                failed.remove(name.as_str());
            } else if failed.get(name.as_str()) != Some(&hash) {
                stale.push((name.clone(), conf.clone(), hash));
            }
        }
        failed.retain(|name, _| {
            file_upstreams
                .iter()
                .any(|(active, _)| active.as_str() == name.as_str())
        });
        stale
    }

    fn record_tls_reload_outcomes(
        &self,
        rebuilt: &[(String, Arc<Upstream>)],
        failed_list: &[(String, String, String)],
    ) {
        let mut failed = self.failed_tls_files.lock();
        for (name, _) in rebuilt {
            failed.remove(name.as_str());
        }
        for (name, hash, _) in failed_list {
            failed.insert(name.clone(), hash.clone());
        }
    }
}

struct PreparedStaleTls {
    prepared: Vec<(String, PreparedUpstreams)>,
    failed: Vec<(String, String, String)>,
}

fn prepare_stale_tls_upstreams(
    stale: Vec<(String, UpstreamConf, String)>,
    provider: Arc<dyn UpstreamProvider>,
    sender: Option<Arc<NotificationSender>>,
) -> PreparedStaleTls {
    let mut prepared = Vec::new();
    let mut failed = Vec::new();
    for (name, conf, hash) in stale {
        let single = HashMap::from([(name.clone(), conf)]);
        match prepare_upstreams(&single, provider.clone(), sender.clone()) {
            Ok(item) => prepared.push((name, item)),
            Err(e) => failed.push((
                name.clone(),
                hash,
                format!("upstream({name}) TLS reload fail: {e}"),
            )),
        }
    }
    PreparedStaleTls { prepared, failed }
}

impl UpstreamProvider for UpstreamStore {
    fn get(&self, name: &str) -> Option<Arc<Upstream>> {
        self.upstreams.load().get(name).cloned()
    }

    fn list(&self) -> Vec<(String, Arc<Upstream>)> {
        self.upstreams
            .load()
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }
}

#[derive(Default)]
struct CertificateSnapshot {
    map: Arc<DynamicCertificates>,
    has_client_auth_overrides: bool,
}

impl CertificateSnapshot {
    fn new(data: DynamicCertificates) -> Self {
        let has_client_auth_overrides =
            data.values().any(|cert| cert.has_client_auth_override());
        Self {
            map: Arc::new(data),
            has_client_auth_overrides,
        }
    }
}

/// Result of updating [`CertificateStore`] while leaving ACME-managed entries
/// untouched.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertificateUpdateReport {
    pub updated: Vec<String>,
    pub failed_names: HashSet<String>,
    pub error_messages: String,
}

/// Instance-owned TLS certificate store and per-file failure cache.
pub struct CertificateStore {
    certificates: ArcSwap<CertificateSnapshot>,
    failed_files: Mutex<HashMap<String, String>>,
}

impl Default for CertificateStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CertificateStore {
    /// Creates an empty [`CertificateStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            certificates: ArcSwap::from_pointee(CertificateSnapshot::default()),
            failed_files: Mutex::new(HashMap::new()),
        }
    }

    /// Replaces certificates except entries matched by `is_left`, preserving
    /// concurrent store updates made for left-alone ACME entries.
    pub fn try_update_except(
        &self,
        configs: &HashMap<String, CertificateConf>,
        is_left: impl Fn(&str) -> bool,
    ) -> CertificateUpdateReport {
        let (updated, errors) = self.update_except_raw(configs, is_left);
        let failed_names: HashSet<String> =
            errors.iter().map(|(name, _)| name.clone()).collect();
        let messages: Vec<String> = errors
            .into_iter()
            .map(|(name, msg)| format!("{msg}({name})"))
            .collect();
        CertificateUpdateReport {
            updated,
            failed_names,
            error_messages: messages.join(";"),
        }
    }

    fn update_except_raw(
        &self,
        configs: &HashMap<String, CertificateConf>,
        is_left: impl Fn(&str) -> bool,
    ) -> (Vec<String>, Vec<(String, String)>) {
        let (theirs, ours): (HashMap<_, _>, HashMap<_, _>) = configs
            .iter()
            .map(|(name, conf)| (name.clone(), conf.clone()))
            .partition(|(name, _)| is_left(name));
        let current = self.list();
        let (rebuilt, errors, updated) = update_certificates(&ours, &current);
        let (claimed, _, _) = update_certificates(&theirs, &current);

        self.certificates.rcu(|snapshot| {
            merge_certificate_snapshot(
                &snapshot.map,
                &ours,
                &theirs,
                &rebuilt,
                &claimed,
                &is_left,
            )
        });

        let store = self.list();
        for (key, cert) in store.iter() {
            if is_unused_certificate_key(key)
                && let Some(name) = &cert.name
                && theirs.contains_key(name)
            {
                warn!(
                    target: "pingap::certificate",
                    ignored = name,
                    "the certificate serves no domain: others with the same kind of key have them all"
                );
            }
        }
        (updated, errors)
    }

    /// Reloads file-backed non-ACME certificates whose underlying files
    /// changed on disk.
    pub fn try_reload_certificate_files(
        &self,
        configs: &HashMap<String, CertificateConf>,
    ) -> (Vec<String>, String) {
        let current = self.list();
        let mut failed = self.failed_files.lock();
        let mut hashes = HashMap::new();
        let stale = stale_file_certificates(
            configs,
            &current,
            &mut failed,
            &mut hashes,
        );
        if stale.is_empty() {
            return (Vec::new(), String::new());
        }
        drop(failed);

        let (updated, errors) = self.update_except_raw(configs, |name| {
            configs.get(name).is_none_or(|conf| conf.is_acme())
        });
        let updated: Vec<String> = updated
            .into_iter()
            .filter(|name| stale.contains_key(name))
            .collect();
        let errors: Vec<(String, String)> = errors
            .into_iter()
            .filter(|(name, _)| stale.contains_key(name))
            .collect();

        let mut failed = self.failed_files.lock();
        for name in stale.keys() {
            failed.remove(name);
        }
        for (name, _) in &errors {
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
}

impl CertificateProvider for CertificateStore {
    fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>> {
        self.get_pair(sni).first().cloned()
    }

    fn get_pair(&self, sni: &str) -> pingap_certificate::CertificatePair {
        pingap_certificate::lookup_certificates(
            &self.certificates.load().map,
            sni,
        )
    }

    fn list(&self) -> Arc<DynamicCertificates> {
        self.certificates.load().map.clone()
    }

    fn store(&self, data: DynamicCertificates) {
        self.certificates
            .store(Arc::new(CertificateSnapshot::new(data)));
    }

    fn has_client_auth_overrides(&self) -> bool {
        self.certificates.load().has_client_auth_overrides
    }
}

fn merge_certificate_snapshot(
    certificates: &DynamicCertificates,
    ours: &HashMap<String, CertificateConf>,
    theirs: &HashMap<String, CertificateConf>,
    rebuilt: &DynamicCertificates,
    claimed: &DynamicCertificates,
    is_left: &impl Fn(&str) -> bool,
) -> CertificateSnapshot {
    let mut merged: DynamicCertificates = certificates
        .iter()
        .filter(|(_, cert)| cert.name.as_deref().is_none_or(is_left))
        .map(|(domain, cert)| (domain.clone(), cert.clone()))
        .collect();

    for (domain, cert) in rebuilt {
        let gives_way = claimed.get(domain).is_some_and(|their_cert| {
            match (&their_cert.name, &cert.name) {
                (Some(their_name), Some(our_name)) => {
                    ours.get(our_name).is_some_and(|conf| conf.is_acme())
                        && their_name < our_name
                },
                _ => false,
            }
        });
        if !gives_way {
            merged.insert(domain.clone(), cert.clone());
        }
    }

    for (domain, cert) in claimed {
        if merged.contains_key(domain) {
            continue;
        }
        let stored = certificates
            .values()
            .find(|stored| stored.name.is_some() && stored.name == cert.name);
        merged.insert(domain.clone(), stored.unwrap_or(cert).clone());
    }

    retain_unused_certificates(
        &mut merged,
        certificates,
        theirs,
        rebuilt,
        claimed,
    );
    CertificateSnapshot::new(merged)
}

fn retain_unused_certificates(
    merged: &mut DynamicCertificates,
    certificates: &DynamicCertificates,
    theirs: &HashMap<String, CertificateConf>,
    rebuilt: &DynamicCertificates,
    claimed: &DynamicCertificates,
) {
    let serving: HashSet<String> = merged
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
    for cert in rebuilt.values() {
        if let Some(name) = &cert.name
            && !serving.contains(name)
        {
            merged
                .entry(unused_certificate_key(name))
                .or_insert_with(|| cert.clone());
        }
    }
}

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
    configs: &HashMap<String, CertificateConf>,
    current: &DynamicCertificates,
    failed: &mut HashMap<String, String>,
    hashes: &mut HashMap<String, String>,
) -> HashMap<String, CertificateConf> {
    let stale: HashMap<String, CertificateConf> = configs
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
    failed.retain(|name, _| hashes.contains_key(name));
    stale
}

/// Instance-owned location store.
pub struct LocationStore {
    locations: ArcSwap<Locations>,
}

impl Default for LocationStore {
    fn default() -> Self {
        Self::new()
    }
}

impl LocationStore {
    /// Creates an empty [`LocationStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            locations: ArcSwap::from_pointee(AHashMap::new()),
        }
    }

    /// Builds a new location table off-lock, reusing unchanged `Location` arcs.
    pub fn prepare(
        &self,
        configs: &HashMap<String, LocationConf>,
    ) -> Result<(Locations, Vec<String>), pingap_config::Error> {
        let mut locations = AHashMap::new();
        let mut updated = Vec::new();
        for (name, conf) in configs {
            if let Some(found) = self.get(name)
                && found.key == conf.hash_key()
            {
                locations.insert(name.clone(), found);
                continue;
            }
            let location = Location::new(name, conf).map_err(|e| {
                pingap_config::Error::Invalid {
                    message: e.to_string(),
                }
            })?;
            locations.insert(name.clone(), Arc::new(location));
            updated.push(name.clone());
        }
        Ok((locations, updated))
    }

    /// Atomically swaps in `next` locations and invalidates plugin caches.
    pub fn commit(&self, next: Locations) {
        self.locations.store(Arc::new(next));
        self.clear_resolved_plugins();
    }

    /// Builds and commits `configs` in one step.
    pub fn try_init(
        &self,
        configs: &HashMap<String, LocationConf>,
    ) -> Result<Vec<String>, pingap_config::Error> {
        let (next, updated) = self.prepare(configs)?;
        self.commit(next);
        Ok(updated)
    }

    /// Drops cached plugin chains on every live location.
    pub fn clear_resolved_plugins(&self) {
        for location in self.locations.load().values() {
            location.clear_resolved_plugins();
        }
    }
}

impl LocationProvider for LocationStore {
    fn get(&self, name: &str) -> Option<Arc<Location>> {
        self.locations.load().get(name).cloned()
    }

    fn stats(&self) -> HashMap<String, LocationStats> {
        let mut stats = HashMap::new();
        for (name, loc) in self.locations.load().iter() {
            stats.insert(name.clone(), loc.stats());
        }
        stats
    }
}

/// Returns `items` sorted descending by configured `LocationConf::priority_key`.
#[must_use]
pub(crate) fn order_location_names(
    items: &[String],
    locations: &HashMap<String, LocationConf>,
) -> Vec<String> {
    let mut ordered = items.to_vec();
    ordered.sort_by_key(|name| {
        let priority = locations
            .get(name.as_str())
            .map(LocationConf::priority_key)
            .unwrap_or_default();
        std::cmp::Reverse(priority)
    });
    ordered
}

/// Instance-owned per-server route index store.
pub struct ServerLocationsStore {
    server_locations: ArcSwap<ServerLocations>,
    version: AtomicU64,
}

impl Default for ServerLocationsStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerLocationsStore {
    /// Creates an empty [`ServerLocationsStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            server_locations: ArcSwap::from_pointee(AHashMap::new()),
            version: AtomicU64::new(0),
        }
    }

    /// Builds server route indices off-lock against either `prepared_locations`
    /// or `location_store`.
    #[must_use]
    pub fn prepare(
        &self,
        servers: &HashMap<String, PingapServerConf>,
        locations_conf: &HashMap<String, LocationConf>,
        prepared_locations: Option<&Locations>,
        location_store: &LocationStore,
    ) -> (ServerLocations, Vec<String>) {
        let mut server_locations = AHashMap::new();
        let mut updated = Vec::new();
        for (name, server) in servers {
            let Some(items) = &server.locations else {
                continue;
            };
            let ordered = order_location_names(items, locations_conf);
            let unchanged = self.get(name).is_some_and(|current| {
                current.ordered.as_slice() == ordered.as_slice()
            });
            if !unchanged {
                updated.push(name.clone());
            }
            let route = ServerLocationRoute::build(ordered, |loc_name| {
                prepared_locations
                    .and_then(|map| map.get(loc_name).cloned())
                    .or_else(|| location_store.get(loc_name))
            });
            server_locations.insert(name.clone(), Arc::new(route));
        }
        (server_locations, updated)
    }

    /// Commits prepared server route indices and advances the route version.
    pub fn commit(&self, next: ServerLocations) {
        self.server_locations.store(Arc::new(next));
        self.version.fetch_add(1, Ordering::Release);
    }

    /// Builds and commits routes from `location_store`.
    pub fn try_init(
        &self,
        servers: &HashMap<String, PingapServerConf>,
        locations_conf: &HashMap<String, LocationConf>,
        location_store: &LocationStore,
    ) -> Vec<String> {
        let (next, updated) =
            self.prepare(servers, locations_conf, None, location_store);
        self.commit(next);
        updated
    }
}

impl ServerLocationsProvider for ServerLocationsStore {
    fn get(&self, name: &str) -> Option<Arc<ServerLocationRoute>> {
        self.server_locations.load().get(name).cloned()
    }

    fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }
}

type StreamMap = AHashMap<String, Arc<StreamRuntime>>;

/// Pre-validated stream runtimes and listener TLS/config changes ready to
/// commit.
pub struct PreparedStreams {
    streams: StreamMap,
    configs: HashMap<String, StreamConf>,
    updated: Vec<String>,
    tls: HashMap<String, Option<PreparedStreamTls>>,
    changed_listeners: Vec<String>,
}

/// Outcome of committing [`PreparedStreams`] across live listeners.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamCommitReport {
    pub updated: Vec<String>,
    pub error_messages: Vec<String>,
    pub failed_names: HashSet<String>,
}

/// Instance-owned L4 `Stream` runtime store.
pub struct StreamStore {
    streams: ArcSwap<StreamMap>,
    configs: ArcSwap<HashMap<String, StreamConf>>,
}

impl Default for StreamStore {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamStore {
    /// Creates an empty [`StreamStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            streams: ArcSwap::from_pointee(AHashMap::new()),
            configs: ArcSwap::from_pointee(HashMap::new()),
        }
    }

    /// Validates and builds all modified/added `StreamRuntime` instances and
    /// their TLS client-auth policies off-lock.
    pub fn prepare(
        &self,
        configs: &HashMap<String, StreamConf>,
    ) -> Result<PreparedStreams, pingap_proxy::Error> {
        let current = self.streams.load();
        let prev_configs = self.configs.load();
        let mut new_streams = AHashMap::new();
        let mut updated = Vec::new();
        let mut tls = HashMap::new();
        let mut changed_listeners = Vec::new();

        for (name, conf) in configs {
            if prev_configs.get(name) == Some(conf)
                && let Some(existing) = current.get(name.as_str())
            {
                new_streams.insert(name.clone(), existing.clone());
                continue;
            }
            let runtime = StreamRuntime::try_from_conf(name, conf)?;
            let prepared_tls = PreparedStreamTls::try_from_conf(name, conf)?;
            tls.insert(name.clone(), prepared_tls);
            changed_listeners.push(name.clone());
            updated.push(name.clone());
            new_streams.insert(name.clone(), Arc::new(runtime));
        }
        changed_listeners.sort();

        Ok(PreparedStreams {
            streams: new_streams,
            configs: configs.clone(),
            updated,
            tls,
            changed_listeners,
        })
    }

    /// Commits prepared `Stream` updates onto `listeners`, isolating individual
    /// listener failures so healthy streams update and only failed entries roll
    /// back.
    pub fn commit(
        &self,
        mut prepared: PreparedStreams,
        listeners: &ListenerRegistry,
    ) -> StreamCommitReport {
        let prev_streams = self.streams.load();
        let prev_configs = self.configs.load();
        let mut report = StreamCommitReport::default();

        for name in &prepared.changed_listeners {
            let tls_opt = prepared.tls.remove(name).flatten();
            let access_log = prepared
                .configs
                .get(name)
                .and_then(|conf| conf.access_log.as_deref());
            match listeners.commit_stream_listener(name, tls_opt, access_log) {
                Ok(_) => report.updated.push(name.clone()),
                Err(err) => {
                    report.failed_names.insert(name.clone());
                    report
                        .error_messages
                        .push(format!("stream({name}) reload fail: {err}"));
                    restore_stream_entry(
                        name,
                        &prev_streams,
                        &prev_configs,
                        &mut prepared.streams,
                        &mut prepared.configs,
                    );
                },
            }
        }

        if report.failed_names.is_empty() {
            report.updated = prepared.updated;
        }
        self.streams.store(Arc::new(prepared.streams));
        self.configs.store(Arc::new(prepared.configs));
        report
    }

    /// Prepares and commits `configs` onto `listeners` synchronously.
    pub fn try_init(
        &self,
        configs: &HashMap<String, StreamConf>,
        listeners: &ListenerRegistry,
    ) -> Result<Vec<String>, pingap_proxy::Error> {
        let prepared = self.prepare(configs)?;
        let report = self.commit(prepared, listeners);
        if let Some(first_err) = report.error_messages.first() {
            return Err(pingap_proxy::Error::Common {
                category: "stream".to_string(),
                message: first_err.clone(),
            });
        }
        Ok(report.updated)
    }
}

fn restore_stream_entry(
    name: &str,
    prev_streams: &StreamMap,
    prev_configs: &HashMap<String, StreamConf>,
    streams: &mut StreamMap,
    configs: &mut HashMap<String, StreamConf>,
) {
    match prev_streams.get(name) {
        Some(prev) => {
            streams.insert(name.to_string(), prev.clone());
        },
        None => {
            streams.remove(name);
        },
    }
    match prev_configs.get(name) {
        Some(prev) => {
            configs.insert(name.to_string(), prev.clone());
        },
        None => {
            configs.remove(name);
        },
    }
}

impl StreamProvider for StreamStore {
    fn get(&self, name: &str) -> Option<Arc<StreamRuntime>> {
        self.streams.load().get(name).cloned()
    }
}

/// Pre-built plugin map ready for atomic commit alongside uncommitted side effects.
pub struct PreparedPlugins {
    plugins: Plugins,
    updated: Vec<String>,
    errors: Vec<crate::plugin::Error>,
    staged_effects: pingap_plugin::PluginEffects,
}

/// Instance-owned plugin store with monotonic invalidation counter and
/// dedicated `Cluster Quota Sync` registry.
pub struct PluginStore {
    plugins: ArcSwap<Plugins>,
    version: AtomicU64,
    quota_registry: Arc<ClusterQuotaRegistry>,
}

impl Default for PluginStore {
    fn default() -> Self {
        Self::new()
    }
}

impl PluginStore {
    /// Creates an empty [`PluginStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            plugins: ArcSwap::from_pointee(AHashMap::new()),
            version: AtomicU64::new(0),
            quota_registry: Arc::new(ClusterQuotaRegistry::new()),
        }
    }

    /// Returns this store's isolated `Cluster Quota Sync` registry.
    #[must_use]
    pub fn quota_registry(&self) -> &Arc<ClusterQuotaRegistry> {
        &self.quota_registry
    }

    fn build_prepared(
        &self,
        configs: &HashMap<String, PluginConf>,
        admin_addr: Option<&str>,
        dry_run: bool,
    ) -> PreparedPlugins {
        let mut plugin_configs: Vec<(String, PluginConf)> = configs
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();

        let mut errors = Vec::new();
        if let Some(addr) = admin_addr {
            match parse_admin_plugin(addr) {
                Ok((_, name, proxy_plugin_info)) => {
                    plugin_configs.push((name, proxy_plugin_info));
                },
                Err(e) => errors.push(e),
            }
        }
        plugin_configs.extend(get_builtin_proxy_plugins());

        let mut pending_names = Vec::new();
        let mut plugins = AHashMap::new();
        let to_build = self.partition_unchanged_plugins(
            plugin_configs,
            &mut plugins,
            &mut pending_names,
            dry_run,
        );

        let (mut new_plugins, staged_effects, build_errors) =
            stage_plugins(to_build, dry_run, &self.quota_registry);
        errors.extend(build_errors);
        let mut updated = Vec::new();
        for name in pending_names {
            if let Some(plugin) = new_plugins.remove(&name) {
                plugins.insert(name.clone(), plugin);
                updated.push(name);
            } else if let Some(prev) = self.get(&name) {
                if !dry_run {
                    warn!(
                        target: LOG_TARGET,
                        name,
                        "plugin reload failed, the previous instance stays in use"
                    );
                }
                plugins.insert(name, prev);
            }
        }

        PreparedPlugins {
            plugins,
            updated,
            errors,
            staged_effects,
        }
    }

    /// Instantiates all changed or new plugins off-lock while preserving
    /// unchanged instances. Must be called inside `ProxyRuntime`'s plugin
    /// scope when binary plugins (`admin`, `health`, `status_page`) are
    /// included.
    #[must_use]
    pub fn prepare(
        &self,
        configs: &HashMap<String, PluginConf>,
        admin_addr: Option<&str>,
    ) -> PreparedPlugins {
        self.build_prepared(configs, admin_addr, pingap_cache::is_dry_run())
    }

    /// Strict pre-flight preparation used by hot reload: dry-runs all changed
    /// plugins first so invalid trailing entries cannot mutate cache backends,
    /// then stages live plugins without committing side effects until lock-held
    /// [`Self::commit_prepared`].
    pub fn prepare_strict(
        &self,
        configs: &HashMap<String, PluginConf>,
        admin_addr: Option<&str>,
    ) -> Result<PreparedPlugins, String> {
        let preflight = self.build_prepared(configs, admin_addr, true);
        if !preflight.errors.is_empty() {
            let message = preflight
                .errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(";");
            return Err(message);
        }
        drop(preflight);

        let prepared = self.build_prepared(configs, admin_addr, false);
        if prepared.errors.is_empty() {
            return Ok(prepared);
        }
        let message = prepared
            .errors
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(";");
        Err(message)
    }

    fn partition_unchanged_plugins(
        &self,
        plugin_configs: Vec<(String, PluginConf)>,
        plugins: &mut Plugins,
        pending_names: &mut Vec<String>,
        dry_run: bool,
    ) -> Vec<(String, PluginConf)> {
        plugin_configs
            .into_iter()
            .filter(|(name, conf)| {
                let conf_hash_key = get_hash_key(conf);
                let existing = self.get(name);
                if let Some(plugin) = &existing
                    && plugin.config_key() == conf_hash_key
                {
                    plugins.insert(name.clone(), plugin.clone());
                    return false;
                }
                if !dry_run {
                    let step =
                        get_step_conf(conf, PluginStep::Request).to_string();
                    let category = conf
                        .get("category")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    if existing.is_some() {
                        info!(target: LOG_TARGET, name, step, category, "plugin will be reloaded");
                    } else {
                        info!(target: LOG_TARGET, name, step, category, "plugin will be created");
                    }
                }
                pending_names.push(name.clone());
                true
            })
            .collect()
    }

    /// Commits prepared plugins while retaining unconfigured plugins until
    /// locations swap in [`Self::remove_unconfigured`].
    pub fn commit_prepared(
        &self,
        mut prepared: PreparedPlugins,
        location_store: &LocationStore,
    ) -> (Vec<String>, String) {
        for (name, plugin) in self.plugins.load().iter() {
            prepared
                .plugins
                .entry(name.clone())
                .or_insert_with(|| plugin.clone());
        }
        prepared.staged_effects.commit();
        self.store_and_invalidate(prepared.plugins, location_store);
        let error = prepared
            .errors
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(";");
        if !error.is_empty() {
            error!(target: LOG_TARGET, error, "parse plugins failed");
        }
        (prepared.updated, error)
    }

    /// Convenience startup/test initializer allowing partial keep-previous on
    /// individual build errors.
    pub fn try_init(
        &self,
        configs: &HashMap<String, PluginConf>,
        admin_addr: Option<&str>,
        location_store: &LocationStore,
    ) -> (Vec<String>, String) {
        let prepared = self.prepare(configs, admin_addr);
        self.commit_prepared(prepared, location_store)
    }

    /// Drops unconfigured plugins after locations finish swapping.
    pub fn remove_unconfigured(
        &self,
        configs: &HashMap<String, PluginConf>,
        location_store: &LocationStore,
    ) {
        let builtin: Vec<String> = get_builtin_proxy_plugins()
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        let configured = |name: &String| {
            configs.contains_key(name)
                || builtin.contains(name)
                || name == ADMIN_SERVER_PLUGIN
        };
        let current = self.plugins.load();
        if current.keys().all(configured) {
            return;
        }
        let filtered: Plugins = current
            .iter()
            .filter(|(name, _)| configured(name))
            .map(|(name, plugin)| (name.clone(), plugin.clone()))
            .collect();
        self.store_and_invalidate(filtered, location_store);
    }

    fn store_and_invalidate(
        &self,
        plugins: Plugins,
        location_store: &LocationStore,
    ) {
        self.plugins.store(Arc::new(plugins));
        self.version.fetch_add(1, Ordering::Release);
        location_store.clear_resolved_plugins();
    }
}

impl PluginProvider for PluginStore {
    fn get(&self, name: &str) -> Option<Arc<dyn Plugin>> {
        self.plugins.load().get(name).cloned()
    }

    fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_certificate::rcgen;
    use pretty_assertions::assert_eq;

    fn test_cert_conf(domain: &str) -> CertificateConf {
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

    #[test]
    fn test_plugin_store_keeps_old_on_failure_and_bumps_location_cache() {
        let loc_store = LocationStore::new();
        let plugin_store = PluginStore::new();

        let initial = HashMap::from([(
            "mock".to_string(),
            toml::from_str::<PluginConf>("category = \"mock\"\n").unwrap(),
        )]);
        let (_, err) = plugin_store.try_init(&initial, None, &loc_store);
        assert_eq!("", err);
        assert_eq!(true, plugin_store.get("mock").is_some());

        loc_store
            .try_init(&HashMap::from([(
                "api".to_string(),
                LocationConf {
                    path: Some("/api".to_string()),
                    plugins: Some(vec!["mock".to_string()]),
                    ..Default::default()
                },
            )]))
            .unwrap();
        let loc = loc_store.get("api").unwrap();
        assert_eq!(
            1,
            loc.plugin_chain_for(&plugin_store).unwrap().plugins.len()
        );

        // Broken update leaves prior plugin live.
        let broken = HashMap::from([
            (
                "mock".to_string(),
                toml::from_str::<PluginConf>("category = \"\"\n").unwrap(),
            ),
            (
                "typo".to_string(),
                toml::from_str::<PluginConf>("category = \"not_a_plugin\"\n")
                    .unwrap(),
            ),
        ]);
        let (_, err) = plugin_store.try_init(&broken, None, &loc_store);
        assert_eq!(false, err.is_empty());
        assert_eq!(true, plugin_store.get("mock").is_some());
        assert_eq!(None, plugin_store.get("typo").map(|_| ()));

        let strict_err = plugin_store.prepare_strict(&broken, None);
        assert_eq!(true, strict_err.is_err());

        // Drop plugin cleanly after locations drop reference.
        let empty = HashMap::new();
        let v_before = plugin_store.version();
        let _ = plugin_store.try_init(&empty, None, &loc_store);
        assert_eq!(true, plugin_store.get("mock").is_some());
        plugin_store.remove_unconfigured(&empty, &loc_store);
        assert_eq!(None, plugin_store.get("mock").map(|_| ()));
        assert_eq!(true, plugin_store.version() > v_before);
    }

    #[test]
    fn test_plugin_store_clears_idle_location_resolved_plugins() {
        let loc_store = LocationStore::new();
        let plugin_store = PluginStore::new();
        let make_mock = |body: &str| {
            toml::from_str::<PluginConf>(&format!(
                "category = \"mock\"\npath = \"/idle\"\nstatus = 200\ndata = \"{body}\"\n"
            ))
            .unwrap()
        };

        let (_, err) = plugin_store.try_init(
            &HashMap::from([("idle:mock".to_string(), make_mock("v1"))]),
            None,
            &loc_store,
        );
        assert_eq!("", err);

        loc_store
            .try_init(&HashMap::from([(
                "idle:loc".to_string(),
                LocationConf {
                    upstream: Some("up".to_string()),
                    plugins: Some(vec!["idle:mock".to_string()]),
                    ..Default::default()
                },
            )]))
            .unwrap();
        let loc = loc_store.get("idle:loc").unwrap();
        let chain_v1 = loc
            .plugin_chain_for(&plugin_store)
            .expect("v1 plugin chain");
        let weak_v1 = Arc::downgrade(&chain_v1.plugins[0].1);
        drop(chain_v1);
        assert_eq!(2, weak_v1.strong_count());

        let (updated, err) = plugin_store.try_init(
            &HashMap::from([("idle:mock".to_string(), make_mock("v2"))]),
            None,
            &loc_store,
        );
        assert_eq!(vec!["idle:mock".to_string()], updated);
        assert_eq!("", err);
        assert_eq!(0, weak_v1.strong_count());

        let chain_v2 = loc
            .plugin_chain_for(&plugin_store)
            .expect("v2 plugin chain");
        let weak_v2 = Arc::downgrade(&chain_v2.plugins[0].1);
        drop(chain_v2);
        let empty = HashMap::new();
        let (_, err) = plugin_store.try_init(&empty, None, &loc_store);
        assert_eq!("", err);
        assert_eq!(true, weak_v2.strong_count() >= 1);
        plugin_store.remove_unconfigured(&empty, &loc_store);
        assert_eq!(0, weak_v2.strong_count());
    }

    #[test]
    fn test_certificate_store_acme_handover_and_partial_failure_names() {
        let store = CertificateStore::new();
        let static_v1 = test_cert_conf("static.example.test");
        let acme_v1 = CertificateConf {
            acme: Some("lets_encrypt".to_string()),
            ..test_cert_conf("acme.example.test")
        };

        let report = store.try_update_except(
            &HashMap::from([
                ("static".to_string(), static_v1.clone()),
                ("acme".to_string(), acme_v1.clone()),
            ]),
            |_| false,
        );
        assert_eq!("", report.error_messages);
        assert_eq!(2, report.updated.len());

        // Failed update records exact failed name while keeping working entries.
        let broken = CertificateConf {
            tls_key: test_cert_conf("other.test").tls_key,
            ..static_v1.clone()
        };
        let static_ok = test_cert_conf("ok.example.test");
        let report = store.try_update_except(
            &HashMap::from([
                ("static".to_string(), broken),
                ("ok".to_string(), static_ok),
            ]),
            |name| name == "acme",
        );
        assert_eq!(HashSet::from(["static".to_string()]), report.failed_names);
        assert_eq!(vec!["ok".to_string()], report.updated);
        assert_eq!(
            Some("acme.example.test"),
            store
                .get("acme.example.test")
                .and_then(|c| c.domains.first().cloned())
                .as_deref()
        );
    }

    #[test]
    fn test_server_locations_store_orders_and_bumps_version() {
        let loc_store = LocationStore::new();
        let sl_store = ServerLocationsStore::new();
        let locations_conf = HashMap::from([
            (
                "broad".to_string(),
                LocationConf {
                    host: Some("api.example.com".to_string()),
                    path: Some("/v1/items".to_string()),
                    ..Default::default()
                },
            ),
            (
                "specific".to_string(),
                LocationConf {
                    host: Some("api.example.com".to_string()),
                    path: Some("/v1/items".to_string()),
                    match_methods: Some(vec!["GET".to_string()]),
                    ..Default::default()
                },
            ),
        ]);
        loc_store.try_init(&locations_conf).unwrap();
        let servers = HashMap::from([(
            "web".to_string(),
            PingapServerConf {
                addr: "127.0.0.1:0".to_string(),
                locations: Some(vec![
                    "broad".to_string(),
                    "specific".to_string(),
                ]),
                ..Default::default()
            },
        )]);

        let v0 = sl_store.version();
        let updated = sl_store.try_init(&servers, &locations_conf, &loc_store);
        assert_eq!(vec!["web".to_string()], updated);
        assert_eq!(true, sl_store.version() > v0);
        let route = sl_store.get("web").unwrap();
        assert_eq!(
            vec!["specific".to_string(), "broad".to_string()],
            *route.ordered
        );
    }

    #[tokio::test]
    async fn test_upstream_store_isolated_init_and_unconfigured_removal() {
        let store = Arc::new(UpstreamStore::new());
        let configs = HashMap::from([(
            "api".to_string(),
            UpstreamConf {
                addrs: vec!["127.0.0.1:18080".to_string()],
                ..Default::default()
            },
        )]);
        let prepared = store.prepare(&configs, None).await.unwrap();
        let (upstreams, updated) = prepared.activate().await;
        store.commit_activated(upstreams, &updated);
        assert_eq!(true, store.get("api").is_some());

        store.remove_unconfigured(&HashMap::new());
        assert_eq!(None, store.get("api").map(|_| ()));
    }

    #[test]
    fn test_stream_store_prepared_commit_isolates_failed_listener() {
        let listeners = ListenerRegistry::new();
        let store = StreamStore::new();
        let ok_conf = StreamConf {
            addr: "127.0.0.1:19100".to_string(),
            upstream: Some("api".to_string()),
            ..Default::default()
        };
        let initial =
            HashMap::from([("ok_stream".to_string(), ok_conf.clone())]);
        store.try_init(&initial, &listeners).unwrap();
        assert_eq!(true, store.get("ok_stream").is_some());
    }

    fn test_cert_with_alg(
        domain: &str,
        rsa: bool,
        is_default: bool,
    ) -> CertificateConf {
        let alg = if rsa {
            &rcgen::PKCS_RSA_SHA256
        } else {
            &rcgen::PKCS_ECDSA_P256_SHA256
        };
        let key = rcgen::KeyPair::generate_for(alg).unwrap();
        let cert = rcgen::CertificateParams::new(vec![domain.to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        CertificateConf {
            domains: Some(domain.to_string()),
            tls_cert: Some(cert.pem()),
            tls_key: Some(key.serialize_pem()),
            is_default: is_default.then_some(true),
            ..Default::default()
        }
    }

    #[test]
    fn test_certificate_store_lookup_rsa_wildcard_default_dual_and_client_auth()
    {
        let store = CertificateStore::new();
        let rsa_only = test_cert_with_alg("rsa-only.example.com", true, false);
        let wildcard = test_cert_with_alg("*.wild.example.com", false, false);
        let default_cert =
            test_cert_with_alg("default.example.com", false, true);
        let dual_ec = test_cert_with_alg("dual.example.com", false, false);
        let dual_rsa = test_cert_with_alg("dual.example.com", true, false);

        let report = store.try_update_except(
            &HashMap::from([
                ("rsa_only".to_string(), rsa_only),
                ("wildcard".to_string(), wildcard),
                ("default".to_string(), default_cert),
                ("dual_ec".to_string(), dual_ec),
                ("dual_rsa".to_string(), dual_rsa),
            ]),
            |_| false,
        );
        assert_eq!("", report.error_messages);

        // RSA-only entry stored under `<domain>\0rsa` resolves via get() & get_pair().
        let rsa_cert = store.get("RSA-ONLY.example.com").expect("rsa cert");
        assert_eq!(true, rsa_cert.is_rsa());
        assert_eq!(Some("rsa_only"), rsa_cert.name.as_deref());
        let rsa_pair = store.get_pair("rsa-only.example.com");
        assert_eq!(true, rsa_pair.other.is_none());
        assert_eq!(true, rsa_pair.rsa.is_some());

        // Wildcard entry matches subdomain case-insensitively.
        let wild_cert =
            store.get("App.Wild.Example.com").expect("wildcard cert");
        assert_eq!(Some("wildcard"), wild_cert.name.as_deref());
        assert_eq!(
            Some("wildcard"),
            store
                .get_pair("api.wild.example.com")
                .first()
                .and_then(|c| c.name.as_deref())
        );

        // Unknown SNI falls back to the `*` default entry (`is_default = true`).
        let fallback_cert = store
            .get("unknown.other.org")
            .expect("default fallback cert");
        assert_eq!(Some("default"), fallback_cert.name.as_deref());
        assert_eq!(
            Some("default"),
            store
                .get_pair("unknown.other.org")
                .first()
                .and_then(|c| c.name.as_deref())
        );

        // Dual ECDSA + RSA pair returns both certs in get_pair() and ECDSA first in get().
        let dual_pair = store.get_pair("dual.example.com");
        assert_eq!(
            Some("dual_ec"),
            dual_pair.other.as_ref().and_then(|c| c.name.as_deref())
        );
        assert_eq!(
            Some("dual_rsa"),
            dual_pair.rsa.as_ref().and_then(|c| c.name.as_deref())
        );
        assert_eq!(
            Some("dual_ec"),
            store
                .get("dual.example.com")
                .and_then(|c| c.name.clone())
                .as_deref()
        );

        // Wildcard per-certificate ClientAuthPolicy override lookup through CertificateStore.
        #[cfg(feature = "openssl")]
        {
            use pingap_certificate::{
                ClientAuthPolicy, ListenerClientAuth, TlsAccessError,
            };
            use pingap_core::TlsHandshakeState;

            let mk_ca = |cn: &str| {
                let mut params =
                    rcgen::CertificateParams::new(vec![cn.to_string()])
                        .unwrap();
                params.is_ca =
                    rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
                let key = rcgen::KeyPair::generate().unwrap();
                params.self_signed(&key).unwrap().pem()
            };
            let listener_ca = mk_ca("listener-ca.test");
            let strict_ca = mk_ca("strict-ca.test");

            let mut mtls_none =
                test_cert_with_alg("*.mtls-none.example.com", false, false);
            mtls_none.tls_client_auth = Some("none".to_string());

            let mut mtls_custom =
                test_cert_with_alg("*.mtls-custom.example.com", true, false);
            mtls_custom.tls_client_ca = Some(strict_ca.clone());
            mtls_custom.tls_client_auth = Some("require".to_string());

            let mtls_store = CertificateStore::new();
            let report = mtls_store.try_update_except(
                &HashMap::from([
                    ("wild_none".to_string(), mtls_none),
                    ("wild_custom".to_string(), mtls_custom),
                ]),
                |_| false,
            );
            assert_eq!("", report.error_messages);
            assert_eq!(true, mtls_store.has_client_auth_overrides());

            let listener_policy = ClientAuthPolicy::from_listener(
                "web",
                Some(&listener_ca),
                Some("require"),
                None,
            )
            .unwrap();
            let listener_auth =
                ListenerClientAuth::new(listener_policy.clone());

            // Wildcard `tls_client_auth = "none"` disables mTLS requirement for subdomains.
            assert_eq!(
                TlsHandshakeState::NONE,
                listener_auth.handshake_state_for(
                    &mtls_store,
                    Some("sub.mtls-none.example.com"),
                    false
                )
            );
            assert_eq!(
                Ok(()),
                listener_auth.verify_handshake(
                    &mtls_store,
                    TlsHandshakeState::NONE,
                    || Some("sub.mtls-none.example.com"),
                )
            );

            // Wildcard RSA cert with custom `tls_client_ca` overrides listener policy.
            let custom_state = listener_auth.handshake_state_for(
                &mtls_store,
                Some("api.mtls-custom.example.com"),
                true,
            );
            assert_ne!(TlsHandshakeState::NONE, custom_state);
            assert_ne!(
                listener_policy.policy_token(),
                custom_state.policy_commitment()
            );
            assert_eq!(
                Ok(()),
                listener_auth.verify_handshake(
                    &mtls_store,
                    custom_state,
                    || Some("api.mtls-custom.example.com"),
                )
            );
            assert_eq!(
                Err(TlsAccessError::ClientAuthRejected),
                listener_auth.verify_handshake(
                    &mtls_store,
                    TlsHandshakeState::NONE,
                    || Some("other.example.com"),
                )
            );
        }
    }
}
