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

use arc_swap::ArcSwap;
use async_trait::async_trait;
use pingora::lb::Backend;
use pingora::lb::discovery::ServiceDiscovery;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::Arc;

#[derive(Debug)]
struct StaticSnapshot {
    backends: BTreeSet<Backend>,
    enablement: HashMap<u64, bool>,
}

/// Live-updatable static service discovery backed by an atomic snapshot.
#[derive(Clone, Debug)]
pub struct StaticDiscovery {
    snapshot: Arc<ArcSwap<StaticSnapshot>>,
}

impl StaticDiscovery {
    /// Creates a new [`StaticDiscovery`] with all supplied backends enabled.
    pub fn new(backends: BTreeSet<Backend>) -> Self {
        Self::with_enablement(backends, HashMap::new())
    }

    /// Creates a new [`StaticDiscovery`] with an explicit initial enablement map.
    pub fn with_enablement(
        backends: BTreeSet<Backend>,
        enablement: HashMap<u64, bool>,
    ) -> Self {
        Self {
            snapshot: Arc::new(ArcSwap::from_pointee(StaticSnapshot {
                backends,
                enablement,
            })),
        }
    }

    /// Atomically replaces the published backend set and initial enablement map.
    pub fn replace(
        &self,
        backends: BTreeSet<Backend>,
        enablement: HashMap<u64, bool>,
    ) {
        self.snapshot.store(Arc::new(StaticSnapshot {
            backends,
            enablement,
        }));
    }

    /// Updates the stored initial enablement state for backends matching
    /// `backend.addr`.
    pub fn set_enabled(&self, backend: &Backend, enabled: bool) {
        self.snapshot.rcu(|current| {
            let mut enablement = current.enablement.clone();
            let mut matched = false;
            for item in &current.backends {
                if item.addr == backend.addr {
                    enablement.insert(backend_hash_key(item), enabled);
                    matched = true;
                }
            }
            if !matched {
                enablement.insert(backend_hash_key(backend), enabled);
            }
            Arc::new(StaticSnapshot {
                backends: current.backends.clone(),
                enablement,
            })
        });
    }

    /// Returns a clone of the currently published backend set.
    pub fn backends(&self) -> BTreeSet<Backend> {
        self.snapshot.load().backends.clone()
    }
}

#[async_trait]
impl ServiceDiscovery for StaticDiscovery {
    async fn discover(
        &self,
    ) -> pingora::Result<(BTreeSet<Backend>, HashMap<u64, bool>)> {
        let snapshot = self.snapshot.load();
        Ok((snapshot.backends.clone(), snapshot.enablement.clone()))
    }
}

/// Computes the enablement-map key used by Pingora's `ServiceDiscovery::discover`.
pub fn backend_hash_key(backend: &Backend) -> u64 {
    let mut hasher = DefaultHasher::new();
    backend.hash(&mut hasher);
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Discovery;
    use crate::resolve_static_backends;
    use pingora::lb::Backends;
    use pretty_assertions::assert_eq;

    #[tokio::test]
    async fn test_static_discovery_live_refresh_and_enablement() {
        let mut d1 = Discovery::new(vec!["127.0.0.1:8001".to_string()]);
        d1.tls = false;
        let b1_set = resolve_static_backends(&d1).unwrap();
        assert_eq!(1, b1_set.len());
        let b1 = b1_set.iter().next().unwrap().clone();

        let live = StaticDiscovery::new(b1_set.clone());
        let backends = Backends::new(Box::new(live.clone()));
        backends.update(|_| {}).await.unwrap();
        assert_eq!(true, backends.ready(&b1));

        let mut d2 = Discovery::new(vec![
            "127.0.0.1:8001".to_string(),
            "127.0.0.1:8002".to_string(),
        ]);
        d2.tls = false;
        let b2_set = resolve_static_backends(&d2).unwrap();
        let b2 = b2_set
            .iter()
            .find(|b| b.addr.to_string() == "127.0.0.1:8002")
            .unwrap()
            .clone();

        let mut enablement = HashMap::new();
        enablement.insert(backend_hash_key(&b2), false);
        live.replace(b2_set, enablement);
        backends.update(|_| {}).await.unwrap();

        assert_eq!(true, backends.ready(&b1));
        assert_eq!(false, backends.ready(&b2));

        backends.set_enable(&b2, true);
        assert_eq!(true, backends.ready(&b2));

        // set_enable on unknown backend leaves existing readiness unchanged.
        let unknown = Backend::new("127.0.0.1:9999").unwrap();
        backends.set_enable(&unknown, false);
        assert_eq!(true, backends.ready(&b2));
        assert_eq!(false, backends.ready(&unknown));

        // Empty discovery succeeds and lists zero backends.
        let empty = crate::new_static_discovery(&crate::Discovery::new(vec![]))
            .unwrap();
        assert_eq!(true, empty.get_backend().is_empty());

        // Invalid address is rejected by new_static_discovery.
        assert_eq!(
            true,
            crate::new_static_discovery(&crate::Discovery::new(vec![
                "unix:@abstract".to_string()
            ]))
            .is_err()
        );
    }

    #[tokio::test]
    async fn test_static_discovery_set_enabled_matches_addr_across_weights() {
        let b_w1 = Backend::new_with_weight("127.0.0.1:8011", 1).unwrap();
        let b_w2 = Backend::new_with_weight("127.0.0.1:8011", 2).unwrap();

        let live = StaticDiscovery::with_enablement(
            BTreeSet::from([b_w2.clone()]),
            HashMap::from([(backend_hash_key(&b_w2), false)]),
        );
        let backends = Backends::new(Box::new(live.clone()));
        backends.update(|_| {}).await.unwrap();
        assert_eq!(false, backends.ready(&b_w2));

        // Enabling via a handle with the old weight still matches by addr
        // and explicitly records `(key, true)` in `enablement`.
        live.set_enabled(&b_w1, true);
        let (_, enablement) = live.discover().await.unwrap();
        assert_eq!(Some(&true), enablement.get(&backend_hash_key(&b_w2)));

        backends.update(|_| {}).await.unwrap();
        assert_eq!(true, backends.ready(&b_w2));
    }
}
