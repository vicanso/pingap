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
use snafu::Snafu;
use std::collections::HashMap;
use std::sync::Arc;

mod backend_circuit_state;
mod backend_stats;
mod first_round;
mod hash_strategy;
mod health_task;
mod peer_tracer;
mod reload;
mod slow_start;
mod tls;
mod transparent_dns;
mod upstream;

#[cfg(not(any(feature = "openssl", feature = "tls-rustls")))]
compile_error!(
    "pingap-upstream needs a TLS backend: enable the `openssl` (default) or `tls-rustls` feature"
);
#[cfg(all(feature = "openssl", feature = "tls-rustls"))]
compile_error!(
    "the `openssl` and `tls-rustls` features are mutually exclusive; build the rustls variant with `--no-default-features --features tls-rustls`"
);
static LOG_TARGET: &str = "pingap::upstream";

#[derive(Debug, Snafu)]
pub enum Error {
    #[snafu(display("Common error, category: {category}, {message}"))]
    Common { message: String, category: String },
}

pub type Upstreams = AHashMap<String, Arc<Upstream>>;

/// Upstream provider trait
pub trait UpstreamProvider: Send + Sync {
    /// Get an upstream by name
    ///
    /// # Arguments
    /// * `name` - The name of the upstream to get
    ///
    /// # Returns
    /// * `Option<Arc<Upstream>>` - The upstream if found, None otherwise
    fn get(&self, name: &str) -> Option<Arc<Upstream>>;
    /// Get the list of upstreams
    ///
    /// # Returns
    /// * `Vec<(String, Arc<Upstream>)>` - The list of upstreams
    fn list(&self) -> Vec<(String, Arc<Upstream>)>;

    /// Get the healthy status of all upstreams
    ///
    /// # Returns
    /// * `HashMap<String, UpstreamHealthyStatus>` - Healthy status of all upstreams
    ///
    /// This function iterates through all upstreams and checks their health status.
    fn healthy_status(&self) -> HashMap<String, UpstreamHealthyStatus> {
        let upstreams = self.list();
        let mut healthy_status = HashMap::with_capacity(upstreams.len());
        for (k, v) in upstreams.iter() {
            let mut total = 0;
            let mut healthy = 0;
            let mut unhealthy_backends = vec![];
            if let Some(backends) = v.get_backends() {
                let backend_set = backends.get_backend();
                total = backend_set.len();
                for backend in backend_set.iter() {
                    if backends.ready(backend) {
                        healthy += 1;
                    } else {
                        unhealthy_backends.push(backend.to_string());
                    }
                }
            }
            healthy_status.insert(
                k.to_string(),
                UpstreamHealthyStatus {
                    healthy,
                    total: total as u32,
                    unhealthy_backends,
                },
            );
        }
        healthy_status
    }

    /// Get the stats of all upstreams
    ///
    /// # Returns
    /// * `HashMap<String, UpstreamStats>` - Stats of all upstreams
    fn get_all_stats(&self) -> HashMap<String, UpstreamStats> {
        self.list()
            .iter()
            .map(|(k, v)| (k.to_string(), v.stats()))
            .collect()
    }
}

pub use backend_stats::{BackendStats, WindowStats};
pub use hash_strategy::HashStrategy;
pub use reload::{PreparedUpstreams, prepare_upstreams};
pub use upstream::*;

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_config::UpstreamConf;
    use pingap_discovery::TRANSPARENT_DISCOVERY;
    use pretty_assertions::assert_eq;

    struct VecProvider(Vec<(String, Arc<Upstream>)>);

    impl UpstreamProvider for VecProvider {
        fn get(&self, name: &str) -> Option<Arc<Upstream>> {
            self.0
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        }

        fn list(&self) -> Vec<(String, Arc<Upstream>)> {
            self.0.clone()
        }
    }

    #[test]
    fn test_error_display_and_provider_default_methods() {
        let err = Error::Common {
            category: "static_discovery".to_string(),
            message: "empty addrs".to_string(),
        };
        assert_eq!(
            "Common error, category: static_discovery, empty addrs",
            err.to_string()
        );

        let up_static = Arc::new(
            Upstream::new(
                "api",
                &UpstreamConf {
                    addrs: vec![
                        "127.0.0.1:8080".to_string(),
                        "127.0.0.1:8081".to_string(),
                    ],
                    ..Default::default()
                },
                None,
            )
            .unwrap(),
        );
        let disabled = up_static
            .get_backends()
            .unwrap()
            .get_backend()
            .iter()
            .find(|b| b.addr.to_string() == "127.0.0.1:8081")
            .unwrap()
            .clone();
        up_static.set_enable_backend(&disabled, false);

        // Transparent upstream has `get_backends() == None` -> 0/0 status.
        let up_transparent = Arc::new(
            Upstream::new(
                "dyn",
                &UpstreamConf {
                    discovery: Some(TRANSPARENT_DISCOVERY.to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap(),
        );

        let provider = VecProvider(vec![
            ("api".to_string(), up_static),
            ("dyn".to_string(), up_transparent),
        ]);

        let status = provider.healthy_status();
        let api_status = status.get("api").unwrap();
        assert_eq!(1, api_status.healthy);
        assert_eq!(2, api_status.total);
        assert_eq!(1, api_status.unhealthy_backends.len());
        assert_eq!(true, api_status.unhealthy_backends[0].contains("8081"));

        let dyn_status = status.get("dyn").unwrap();
        assert_eq!(0, dyn_status.healthy);
        assert_eq!(0, dyn_status.total);
        assert_eq!(true, dyn_status.unhealthy_backends.is_empty());

        let stats = provider.get_all_stats();
        assert_eq!(2, stats.len());
        assert_eq!(true, stats.contains_key("api"));
        assert_eq!(true, stats.contains_key("dyn"));
    }
}
