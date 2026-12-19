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
use pingap_config::{PingapConfig, UpstreamConf};
use pingap_core::{Error, NotificationSender};
use pingap_upstream::{
    Upstream, UpstreamProvider, Upstreams, new_ahash_upstreams,
    prepare_upstreams,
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
        if let Some(up) = loc.upstream.as_deref() {
            non_udp_refs.insert(up);
        }
    }
    let mut udp_refs = AHashSet::new();
    for stream in config.streams.values() {
        if stream.is_udp() {
            if let Some(up) = stream.upstream.as_deref() {
                udp_refs.insert(up);
            }
            continue;
        }
        if let Some(up) = stream.upstream.as_deref() {
            non_udp_refs.insert(up);
        }
        if let Some(routes) = &stream.sni_routes {
            for upstream in routes.values() {
                non_udp_refs.insert(upstream.as_str());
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

pub fn new_upstream_provider() -> Arc<dyn UpstreamProvider> {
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
    Ok(updated_upstreams)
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
        cfg.streams.insert(
            "s_udp_only".to_string(),
            StreamConf {
                addr: "127.0.0.1:15353".to_string(),
                protocol: Some("udp".to_string()),
                upstream: Some("udp_only".to_string()),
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

        let effective = effective_upstreams_for_config(&cfg);
        assert_eq!(Some("none"), effective["udp_only"].health_check.as_deref());
        assert_eq!(
            Some("udp://udp_explicit"),
            effective["udp_explicit"].health_check.as_deref()
        );
        assert_eq!(None, effective["shared"].health_check.as_deref());
    }
}
