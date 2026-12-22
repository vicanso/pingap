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

use ahash::{AHashMap, AHashSet};
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use pingap_config::{Hashable, PingapConfig, UpstreamConf};
use pingap_core::{Error, NotificationSender};
use pingap_upstream::{
    PreparedUpstreams, Upstream, UpstreamProvider, Upstreams,
    new_ahash_upstreams, prepare_upstreams,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::LazyLock;

type Result<T, E = Error> = std::result::Result<T, E>;

struct Provider {
    upstreams: ArcSwap<Upstreams>,
}

impl Provider {
    fn store(&self, data: Upstreams) {
        self.upstreams.store(Arc::new(data));
    }
}

impl UpstreamProvider for Provider {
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

/// Returns a cloned upstream map where upstreams used exclusively by UDP
/// streams and lacking an explicit `health_check` default to `"none"`,
/// avoiding spurious TCP connect checks against UDP-only backends.
pub fn effective_upstreams_for_config(
    config: &PingapConfig,
) -> HashMap<String, UpstreamConf> {
    let mut non_udp_refs = AHashSet::new();
    for loc in config.locations.values() {
        for up in [loc.upstream.as_deref(), loc.fallback_upstream.as_deref()]
            .into_iter()
            .flatten()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            non_udp_refs.insert(up);
        }
    }
    let mut udp_refs = AHashSet::new();
    for stream in config.streams.values() {
        let targets = if stream.is_udp() {
            &mut udp_refs
        } else {
            &mut non_udp_refs
        };
        for up in [
            stream.upstream.as_deref(),
            stream.fallback_upstream.as_deref(),
        ]
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        {
            targets.insert(up);
        }
        if !stream.is_udp()
            && let Some(routes) = &stream.sni_routes
        {
            for upstream in routes.values() {
                let trimmed = upstream.trim();
                if !trimmed.is_empty() {
                    targets.insert(trimmed);
                }
            }
        }
    }
    let mut upstreams = config.upstreams.clone();
    for (name, up) in &mut upstreams {
        let is_udp_only = udp_refs.contains(name.as_str())
            && !non_udp_refs.contains(name.as_str());
        if is_udp_only
            && up
                .health_check
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
        {
            up.health_check = Some("none".to_string());
        }
    }
    upstreams
}

static UPSTREAM_PROVIDER: LazyLock<Arc<Provider>> = LazyLock::new(|| {
    Arc::new(Provider {
        upstreams: ArcSwap::from_pointee(AHashMap::new()),
    })
});

/// Hash a failing upstream's TLS-file-backed configuration had when reloading
/// it last failed, keyed by upstream name so repeated ticks do not spam errors.
static FAILED_TLS_FILES: LazyLock<Mutex<HashMap<String, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn new_upstream_provider() -> Arc<dyn UpstreamProvider> {
    UPSTREAM_PROVIDER.clone()
}

/// Returns the process-wide shared [`UpstreamProvider`].
pub fn get_upstream_provider() -> Arc<dyn UpstreamProvider> {
    UPSTREAM_PROVIDER.clone()
}

/// Initialize the upstreams
///
/// # Arguments
/// * `upstream_configs` - The upstream configurations
/// * `sender` - The notification sender
///
/// # Returns
pub fn try_init_upstreams(
    upstream_configs: &HashMap<String, UpstreamConf>,
    sender: Option<Arc<NotificationSender>>,
) -> Result<()> {
    let (upstreams, _) = new_ahash_upstreams(
        upstream_configs,
        UPSTREAM_PROVIDER.clone(),
        sender,
    )
    .map_err(|e| Error::Invalid {
        message: e.to_string(),
    })?;

    UPSTREAM_PROVIDER.store(upstreams);
    FAILED_TLS_FILES.lock().clear();
    Ok(())
}

/// Brings the upstreams up to date with `upstream_configs`. The ones it no
/// longer has are kept for now, see [`remove_unconfigured_upstreams`].
pub async fn try_update_upstreams(
    upstream_configs: &HashMap<String, UpstreamConf>,
    sender: Option<Arc<NotificationSender>>,
) -> Result<Vec<String>> {
    // Built off the thread the reload runs on: an upstream with static
    // addresses resolves their names when it is built or refreshed, with a
    // blocking call.
    let configs = upstream_configs.clone();
    let prepared = tokio::task::spawn_blocking(move || {
        prepare_upstreams(&configs, UPSTREAM_PROVIDER.clone(), sender)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|prepared| prepared)
    .map_err(|message| Error::Invalid { message })?;

    let (mut upstreams, updated_upstreams) = prepared.activate().await;
    for (name, upstream) in UPSTREAM_PROVIDER.list() {
        upstreams.entry(name).or_insert(upstream);
    }
    UPSTREAM_PROVIDER.store(upstreams);
    if !updated_upstreams.is_empty() {
        let mut failed = FAILED_TLS_FILES.lock();
        for name in &updated_upstreams {
            failed.remove(name.as_str());
        }
    }
    Ok(updated_upstreams)
}

type PreparedTlsEntry = (String, PreparedUpstreams);
type FailedTlsEntry = (String, String, String);

fn collect_stale_tls_upstreams(
    upstream_configs: &HashMap<String, UpstreamConf>,
) -> Vec<(String, UpstreamConf, String)> {
    let mut file_upstreams: Vec<(&String, &UpstreamConf)> = upstream_configs
        .iter()
        .filter(|(_, conf)| conf.reads_tls_files())
        .collect();
    file_upstreams.sort_by_key(|(name, _)| *name);

    let current = UPSTREAM_PROVIDER.upstreams.load();
    let mut failed = FAILED_TLS_FILES.lock();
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

fn prepare_stale_tls_upstreams(
    stale: Vec<(String, UpstreamConf, String)>,
    sender: Option<Arc<NotificationSender>>,
) -> (Vec<PreparedTlsEntry>, Vec<FailedTlsEntry>) {
    let mut prepared_list = Vec::new();
    let mut failed_list = Vec::new();
    for (name, conf, hash) in stale {
        let single = HashMap::from([(name.clone(), conf)]);
        match prepare_upstreams(
            &single,
            UPSTREAM_PROVIDER.clone(),
            sender.clone(),
        ) {
            Ok(prepared) => prepared_list.push((name, prepared)),
            Err(e) => failed_list.push((
                name.clone(),
                hash,
                format!("upstream({name}) TLS reload fail: {e}"),
            )),
        }
    }
    (prepared_list, failed_list)
}

fn record_tls_reload_outcomes(
    rebuilt: &[(String, Arc<Upstream>)],
    failed_list: &[FailedTlsEntry],
) {
    let mut failed = FAILED_TLS_FILES.lock();
    for (name, _) in rebuilt {
        failed.remove(name.as_str());
    }
    for (name, hash, _) in failed_list {
        failed.insert(name.clone(), hash.clone());
    }
}

/// Reloads live upstreams whose on-disk `ca`, `client_cert`, or `client_key`
/// files changed, running state-migrating rebuilds only for affected
/// upstreams and throttling repeated error reports for unchanged broken files.
pub async fn try_reload_upstream_tls_files(
    upstream_configs: &HashMap<String, UpstreamConf>,
    sender: Option<Arc<NotificationSender>>,
) -> (Vec<String>, Vec<String>) {
    let stale = collect_stale_tls_upstreams(upstream_configs);
    if stale.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let (prepared_list, failed_list) =
        match tokio::task::spawn_blocking(move || {
            prepare_stale_tls_upstreams(stale, sender)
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
        UPSTREAM_PROVIDER.upstreams.rcu(|current| {
            let mut next = current.as_ref().clone();
            for (name, upstream) in &rebuilt {
                next.insert(name.clone(), upstream.clone());
            }
            next
        });
    }
    record_tls_reload_outcomes(&rebuilt, &failed_list);

    let updated = rebuilt.into_iter().map(|(name, _)| name).collect();
    let errors = failed_list.into_iter().map(|(_, _, msg)| msg).collect();
    (updated, errors)
}

/// Drops the upstreams that `upstream_configs` no longer has, the second
/// half of an upstream reload.
///
/// A change that takes an upstream away takes it away from the locations
/// too, and those are replaced after the upstreams. Removed at once, the
/// upstream was gone while the locations still in place went on routing
/// to it, and their requests failed until the reload had got to them.
pub fn remove_unconfigured_upstreams(
    upstream_configs: &HashMap<String, UpstreamConf>,
) {
    FAILED_TLS_FILES
        .lock()
        .retain(|name, _| upstream_configs.contains_key(name));
    let current = UPSTREAM_PROVIDER.upstreams.load();
    if current
        .keys()
        .all(|name| upstream_configs.contains_key(name))
    {
        return;
    }
    let upstreams: Upstreams = current
        .iter()
        .filter(|(name, _)| upstream_configs.contains_key(*name))
        .map(|(name, upstream)| (name.clone(), upstream.clone()))
        .collect();
    UPSTREAM_PROVIDER.store(upstreams);
}

#[cfg(test)]
pub(crate) static UPSTREAM_PROVIDER_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_core::UpstreamInstance;
    use pretty_assertions::assert_eq;
    use std::net::TcpListener;
    use std::time::Duration;

    #[tokio::test]
    async fn test_upstreams_endpoint_refresh_remark_and_rebuild() {
        let _upstream_lock = UPSTREAM_PROVIDER_TEST_LOCK.lock().await;

        let listener_a = TcpListener::bind("127.0.0.1:0").unwrap();
        let listener_b = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_a = listener_a.local_addr().unwrap().to_string();
        let addr_b = listener_b.local_addr().unwrap().to_string();

        let mut conf = UpstreamConf {
            addrs: vec![addr_a.clone()],
            enable_tracer: Some(true),
            enable_backend_stats: Some(true),
            read_timeout: Some(Duration::from_secs(5)),
            ..Default::default()
        };
        try_init_upstreams(
            &HashMap::from([("up_reload_test".to_string(), conf.clone())]),
            None,
        )
        .unwrap();

        let provider = new_upstream_provider();
        let u0 = provider.get("up_reload_test").unwrap();

        // 1. Endpoint Refresh preserves Arc<Upstream>.
        conf.addrs = vec![addr_a.clone(), addr_b.clone()];
        let updated = try_update_upstreams(
            &HashMap::from([("up_reload_test".to_string(), conf.clone())]),
            None,
        )
        .await
        .unwrap();
        assert_eq!(vec!["up_reload_test".to_string()], updated);
        let u1 = provider.get("up_reload_test").unwrap();
        assert!(Arc::ptr_eq(&u0, &u1));
        assert_eq!(2, u1.backend_count());

        // 2. Remark-only change keeps Arc<Upstream> in 0ms and reports modified.
        conf.remark = Some("canary".to_string());
        let updated = try_update_upstreams(
            &HashMap::from([("up_reload_test".to_string(), conf.clone())]),
            None,
        )
        .await
        .unwrap();
        assert_eq!(vec!["up_reload_test".to_string()], updated);
        let u2 = provider.get("up_reload_test").unwrap();
        assert!(Arc::ptr_eq(&u1, &u2));

        // 3. Policy change triggers Upstream Rebuild and migrates runtime stats.
        u2.on_transport_failure(&addr_a);
        conf.read_timeout = Some(Duration::from_secs(15));
        let updated = try_update_upstreams(
            &HashMap::from([("up_reload_test".to_string(), conf)]),
            None,
        )
        .await
        .unwrap();
        assert_eq!(vec!["up_reload_test".to_string()], updated);
        let u3 = provider.get("up_reload_test").unwrap();
        assert!(!Arc::ptr_eq(&u2, &u3));
        assert_eq!(Some(0), u3.connected());
        assert_eq!(
            1,
            u3.stats()
                .backend_stats
                .get(&addr_a)
                .unwrap()
                .total_requests
        );

        // 4. Two-step removal keeps upstream until remove_unconfigured_upstreams.
        let empty = HashMap::new();
        let updated = try_update_upstreams(&empty, None).await.unwrap();
        assert!(updated.is_empty());
        assert!(provider.get("up_reload_test").is_some());
        remove_unconfigured_upstreams(&empty);
        assert!(provider.get("up_reload_test").is_none());
    }

    #[test]
    fn test_effective_upstreams_for_config_disables_check_for_udp_only() {
        use pingap_config::{LocationConf, StreamConf};

        let mut cfg = PingapConfig::default();
        cfg.upstreams.insert(
            "udp_only".to_string(),
            UpstreamConf {
                addrs: vec!["127.0.0.1:5353".to_string()],
                ..Default::default()
            },
        );
        cfg.upstreams.insert(
            "udp_explicit".to_string(),
            UpstreamConf {
                addrs: vec!["127.0.0.1:5354".to_string()],
                health_check: Some("udp://udp_explicit".to_string()),
                ..Default::default()
            },
        );
        cfg.upstreams.insert(
            "shared".to_string(),
            UpstreamConf {
                addrs: vec!["127.0.0.1:5355".to_string()],
                ..Default::default()
            },
        );
        cfg.upstreams.insert(
            "udp_fallback".to_string(),
            UpstreamConf {
                addrs: vec!["127.0.0.1:5356".to_string()],
                ..Default::default()
            },
        );
        cfg.streams.insert(
            "s_udp_only".to_string(),
            StreamConf {
                addr: "127.0.0.1:15353".to_string(),
                protocol: Some("udp".to_string()),
                upstream: Some("udp_only".to_string()),
                fallback_upstream: Some("udp_fallback".to_string()),
                ..Default::default()
            },
        );
        cfg.streams.insert(
            "s_udp_explicit".to_string(),
            StreamConf {
                addr: "127.0.0.1:15354".to_string(),
                protocol: Some("udp".to_string()),
                upstream: Some("udp_explicit".to_string()),
                ..Default::default()
            },
        );
        cfg.streams.insert(
            "s_udp_shared".to_string(),
            StreamConf {
                addr: "127.0.0.1:15355".to_string(),
                protocol: Some("udp".to_string()),
                upstream: Some("shared".to_string()),
                ..Default::default()
            },
        );
        cfg.locations.insert(
            "http_shared".to_string(),
            LocationConf {
                upstream: Some("shared".to_string()),
                ..Default::default()
            },
        );
        cfg.upstreams.insert(
            "shared_fallback".to_string(),
            UpstreamConf {
                addrs: vec!["127.0.0.1:5357".to_string()],
                ..Default::default()
            },
        );
        cfg.streams.insert(
            "s_udp_with_shared_fb".to_string(),
            StreamConf {
                addr: "127.0.0.1:15356".to_string(),
                protocol: Some("udp".to_string()),
                upstream: Some("udp_only".to_string()),
                fallback_upstream: Some(" shared_fallback ".to_string()),
                ..Default::default()
            },
        );
        cfg.locations.insert(
            "http_shared_fb".to_string(),
            LocationConf {
                upstream: Some("shared_fallback".to_string()),
                ..Default::default()
            },
        );

        let effective = effective_upstreams_for_config(&cfg);
        assert_eq!(Some("none"), effective["udp_only"].health_check.as_deref());
        assert_eq!(
            Some("none"),
            effective["udp_fallback"].health_check.as_deref()
        );
        assert_eq!(
            Some("udp://udp_explicit"),
            effective["udp_explicit"].health_check.as_deref()
        );
        assert_eq!(None, effective["shared"].health_check.as_deref());
        assert_eq!(None, effective["shared_fallback"].health_check.as_deref());
    }

    fn generate_ca_and_client(cn: &str) -> (String, String, String) {
        use pingap_certificate::rcgen;

        let mut ca_params =
            rcgen::CertificateParams::new(vec![format!("{cn}-ca")]).unwrap();
        ca_params.is_ca =
            rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();

        let issuer = rcgen::Issuer::from_ca_cert_pem(&ca_pem, &ca_key).unwrap();
        let mut client_params =
            rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        client_params.extended_key_usages =
            vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let client_key = rcgen::KeyPair::generate().unwrap();
        let client_cert =
            client_params.signed_by(&client_key, &issuer).unwrap();

        (ca_pem, client_cert.pem(), client_key.serialize_pem())
    }

    #[tokio::test]
    async fn test_try_reload_upstream_tls_files_and_isolation() {
        let _upstream_lock = UPSTREAM_PROVIDER_TEST_LOCK.lock().await;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        let cert_path = dir.path().join("client.pem");
        let key_path = dir.path().join("client.key");

        let (ca_v1, cert_v1, key_v1) = generate_ca_and_client("v1");
        let (ca_v2, cert_v2, key_v2) = generate_ca_and_client("v2");
        let (ca_v3, cert_v3, key_v3) = generate_ca_and_client("v3");
        std::fs::write(&ca_path, &ca_v1).unwrap();
        std::fs::write(&cert_path, &cert_v1).unwrap();
        std::fs::write(&key_path, &key_v1).unwrap();

        let configs = HashMap::from([
            (
                "up_ca".to_string(),
                UpstreamConf {
                    addrs: vec![addr.clone()],
                    sni: Some("ca.example.com".to_string()),
                    verify_cert: Some(true),
                    ca: Some(ca_path.to_string_lossy().into_owned()),
                    health_check: Some("none".to_string()),
                    ..Default::default()
                },
            ),
            (
                "up_mtls".to_string(),
                UpstreamConf {
                    addrs: vec![addr.clone()],
                    sni: Some("mtls.example.com".to_string()),
                    client_cert: Some(cert_path.to_string_lossy().into_owned()),
                    client_key: Some(key_path.to_string_lossy().into_owned()),
                    enable_backend_stats: Some(true),
                    health_check: Some("none".to_string()),
                    ..Default::default()
                },
            ),
            (
                "up_inline".to_string(),
                UpstreamConf {
                    addrs: vec![addr.clone()],
                    sni: Some("inline.example.com".to_string()),
                    ca: Some(pingap_util::base64_encode(&ca_v1)),
                    client_cert: Some(cert_v1.clone()),
                    client_key: Some(key_v1.clone()),
                    health_check: Some("none".to_string()),
                    ..Default::default()
                },
            ),
            (
                "up_untouched".to_string(),
                UpstreamConf {
                    addrs: vec![addr.clone()],
                    health_check: Some("none".to_string()),
                    ..Default::default()
                },
            ),
        ]);

        try_init_upstreams(&configs, None).unwrap();
        let provider = new_upstream_provider();

        let ca_0 = provider.get("up_ca").unwrap();
        let mtls_0 = provider.get("up_mtls").unwrap();
        let inline_0 = provider.get("up_inline").unwrap();
        let untouched_0 = provider.get("up_untouched").unwrap();

        // Seed runtime stats on up_mtls to verify state-migrating rebuild.
        mtls_0.on_transport_failure(&addr);

        // 1. No file changes -> no reloads and all Arcs preserved.
        let (updated, errors) =
            try_reload_upstream_tls_files(&configs, None).await;
        assert_eq!(Vec::<String>::new(), updated);
        assert_eq!(Vec::<String>::new(), errors);
        assert_eq!(true, Arc::ptr_eq(&ca_0, &provider.get("up_ca").unwrap()));
        assert_eq!(
            true,
            Arc::ptr_eq(&mtls_0, &provider.get("up_mtls").unwrap())
        );
        assert_eq!(
            true,
            Arc::ptr_eq(&inline_0, &provider.get("up_inline").unwrap())
        );
        assert_eq!(
            true,
            Arc::ptr_eq(&untouched_0, &provider.get("up_untouched").unwrap())
        );

        // 2. Rotate only ca.pem -> only up_ca rebuilds.
        std::fs::write(&ca_path, &ca_v2).unwrap();
        let (updated, errors) =
            try_reload_upstream_tls_files(&configs, None).await;
        assert_eq!(vec!["up_ca".to_string()], updated);
        assert_eq!(Vec::<String>::new(), errors);
        let ca_1 = provider.get("up_ca").unwrap();
        assert_eq!(false, Arc::ptr_eq(&ca_0, &ca_1));
        assert_eq!(
            true,
            Arc::ptr_eq(&mtls_0, &provider.get("up_mtls").unwrap())
        );
        assert_eq!(
            true,
            Arc::ptr_eq(&inline_0, &provider.get("up_inline").unwrap())
        );
        assert_eq!(
            true,
            Arc::ptr_eq(&untouched_0, &provider.get("up_untouched").unwrap())
        );

        // 3. Rotate only client_cert/client_key -> only up_mtls rebuilds & preserves stats.
        std::fs::write(&cert_path, &cert_v2).unwrap();
        std::fs::write(&key_path, &key_v2).unwrap();
        let (updated, errors) =
            try_reload_upstream_tls_files(&configs, None).await;
        assert_eq!(vec!["up_mtls".to_string()], updated);
        assert_eq!(Vec::<String>::new(), errors);
        let mtls_1 = provider.get("up_mtls").unwrap();
        assert_eq!(false, Arc::ptr_eq(&mtls_0, &mtls_1));
        assert_eq!(
            1,
            mtls_1
                .stats()
                .backend_stats
                .get(&addr)
                .unwrap()
                .total_requests
        );
        assert_eq!(true, Arc::ptr_eq(&ca_1, &provider.get("up_ca").unwrap()));
        assert_eq!(
            true,
            Arc::ptr_eq(&inline_0, &provider.get("up_inline").unwrap())
        );
        assert_eq!(
            true,
            Arc::ptr_eq(&untouched_0, &provider.get("up_untouched").unwrap())
        );

        // 4. Corrupt ca.pem while rotating client_cert/key to v3:
        //    up_mtls still reloads, up_ca fails once & keeps ca_1 intact.
        std::fs::write(&ca_path, "-----BEGIN CERTIFICATE-----\nbad\n").unwrap();
        std::fs::write(&cert_path, &cert_v3).unwrap();
        std::fs::write(&key_path, &key_v3).unwrap();
        let (updated, errors) =
            try_reload_upstream_tls_files(&configs, None).await;
        assert_eq!(vec!["up_mtls".to_string()], updated);
        assert_eq!(1, errors.len());
        assert_eq!(true, errors[0].contains("up_ca"), "{errors:?}");
        assert_eq!(true, Arc::ptr_eq(&ca_1, &provider.get("up_ca").unwrap()));
        let mtls_2 = provider.get("up_mtls").unwrap();
        assert_eq!(false, Arc::ptr_eq(&mtls_1, &mtls_2));

        // 5. Repeated poll with same corrupt ca.pem is throttled (no duplicate error).
        let (updated, errors) =
            try_reload_upstream_tls_files(&configs, None).await;
        assert_eq!(Vec::<String>::new(), updated);
        assert_eq!(Vec::<String>::new(), errors);

        // 6. Fixing ca.pem to valid v3 recovers and rebuilds up_ca.
        std::fs::write(&ca_path, &ca_v3).unwrap();
        let (updated, errors) =
            try_reload_upstream_tls_files(&configs, None).await;
        assert_eq!(vec!["up_ca".to_string()], updated);
        assert_eq!(Vec::<String>::new(), errors);
        let ca_2 = provider.get("up_ca").unwrap();
        assert_eq!(false, Arc::ptr_eq(&ca_1, &ca_2));
        assert_eq!(
            true,
            Arc::ptr_eq(&mtls_2, &provider.get("up_mtls").unwrap())
        );

        // 7. Missing non-existent file path behaves cleanly without panicking/reloads.
        let mut with_missing = configs.clone();
        with_missing.insert(
            "up_missing".to_string(),
            UpstreamConf {
                addrs: vec![addr],
                ca: Some(
                    dir.path()
                        .join("does-not-exist.pem")
                        .to_string_lossy()
                        .into(),
                ),
                health_check: Some("none".to_string()),
                ..Default::default()
            },
        );
        let (updated, errors) =
            try_reload_upstream_tls_files(&with_missing, None).await;
        assert_eq!(Vec::<String>::new(), updated);
        assert_eq!(Vec::<String>::new(), errors);

        // 8. Non-atomic two-file mTLS rotation (cert updated first -> key mismatch preserved,
        //    then key updated -> recovers cleanly) + temporarily unlinked ca.pem resilience.
        std::fs::write(&cert_path, &cert_v1).unwrap();
        let _ = try_reload_upstream_tls_files(&configs, None).await;
        let pre_split = provider.get("up_mtls").unwrap();
        std::fs::write(&cert_path, &cert_v2).unwrap();
        let (updated_split, errors_split) =
            try_reload_upstream_tls_files(&configs, None).await;
        assert_eq!(Vec::<String>::new(), updated_split);
        assert_eq!(1, errors_split.len());
        assert_eq!(
            true,
            Arc::ptr_eq(&pre_split, &provider.get("up_mtls").unwrap())
        );

        std::fs::write(&key_path, &key_v2).unwrap();
        let (updated_sync, errors_sync) =
            try_reload_upstream_tls_files(&configs, None).await;
        assert_eq!(vec!["up_mtls".to_string()], updated_sync);
        assert_eq!(Vec::<String>::new(), errors_sync);
        assert_eq!(
            false,
            Arc::ptr_eq(&pre_split, &provider.get("up_mtls").unwrap())
        );

        let ca_before_unlink = provider.get("up_ca").unwrap();
        std::fs::remove_file(&ca_path).unwrap();
        let (updated_unlinked, errors_unlinked) =
            try_reload_upstream_tls_files(&configs, None).await;
        assert_eq!(Vec::<String>::new(), updated_unlinked);
        assert_eq!(Vec::<String>::new(), errors_unlinked);
        assert_eq!(
            true,
            Arc::ptr_eq(&ca_before_unlink, &provider.get("up_ca").unwrap())
        );
        std::fs::write(&ca_path, &ca_v2).unwrap();
        let (updated_recreated, errors_recreated) =
            try_reload_upstream_tls_files(&configs, None).await;
        assert_eq!(vec!["up_ca".to_string()], updated_recreated);
        assert_eq!(Vec::<String>::new(), errors_recreated);

        remove_unconfigured_upstreams(&HashMap::new());
    }
}
