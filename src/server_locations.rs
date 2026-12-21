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

use crate::locations::new_location_provider;
use ahash::AHashMap;
use arc_swap::ArcSwap;
use pingap_core::Error;
use pingap_location::ServerLocationRoute;
use pingap_proxy::{ServerLocations, ServerLocationsProvider};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};

type Result<T> = std::result::Result<T, Error>;

struct Provider {
    server_locations: ArcSwap<ServerLocations>,
    version: AtomicU64,
}

impl Provider {
    fn store(&self, data: ServerLocations) {
        self.server_locations.store(Arc::new(data));
        self.version.fetch_add(1, Ordering::Release);
    }
}

impl ServerLocationsProvider for Provider {
    fn get(&self, name: &str) -> Option<Arc<ServerLocationRoute>> {
        self.server_locations.load().get(name).cloned()
    }

    fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }
}

static SERVER_LOCATIONS_PROVIDER: LazyLock<Arc<Provider>> =
    LazyLock::new(|| {
        Arc::new(Provider {
            server_locations: ArcSwap::from_pointee(AHashMap::new()),
            version: AtomicU64::new(1),
        })
    });

/// Creates a new instance of the server locations provider
///
/// # Returns
/// * `Arc<dyn ServerLocationsProvider>` - The server locations provider
pub fn new_server_locations_provider() -> Arc<dyn ServerLocationsProvider> {
    SERVER_LOCATIONS_PROVIDER.clone()
}

/// Sorts `items` by `(weight, predicate_count)` descending so conditional routes
/// beat same-weight unconditional routes while preserving list order on ties.
pub(crate) fn order_location_names(
    items: &[String],
    locations: &HashMap<String, pingap_config::LocationConf>,
) -> Vec<String> {
    let mut ordered = items.to_vec();
    ordered.sort_by_key(|name| {
        let priority = locations
            .get(name.as_str())
            .map(pingap_config::LocationConf::priority_key)
            .unwrap_or_default();
        std::cmp::Reverse(priority)
    });
    ordered
}

pub fn try_init_server_locations(
    servers: &HashMap<String, pingap_config::ServerConf>,
    locations: &HashMap<String, pingap_config::LocationConf>,
) -> Result<Vec<String>> {
    let location_provider = new_location_provider();
    let mut server_locations = AHashMap::new();
    let mut updated_servers = vec![];
    for (name, server) in servers.iter() {
        if let Some(items) = &server.locations {
            let items = order_location_names(items, locations);
            let mut not_modified = false;
            if let Some(current) = SERVER_LOCATIONS_PROVIDER.get(name)
                && current.ordered.as_slice() == items.as_slice()
            {
                not_modified = true;
            }
            if !not_modified {
                updated_servers.push(name.to_string());
            }

            let route = ServerLocationRoute::build(items, |loc_name| {
                location_provider.get(loc_name)
            });
            server_locations.insert(name.to_string(), Arc::new(route));
        }
    }
    SERVER_LOCATIONS_PROVIDER.store(server_locations);
    Ok(updated_servers)
}

#[cfg(test)]
mod tests {
    use super::order_location_names;
    use pingap_config::LocationConf;
    use pretty_assertions::assert_eq;
    use std::collections::HashMap;

    #[test]
    fn test_order_location_names_breaks_ties_by_predicate_count() {
        let locations = HashMap::from([
            (
                "items_all".to_string(),
                LocationConf {
                    host: Some("api.example.com".to_string()),
                    path: Some("/v1/items".to_string()),
                    ..Default::default()
                },
            ),
            (
                "items_read".to_string(),
                LocationConf {
                    host: Some("api.example.com".to_string()),
                    path: Some("/v1/items".to_string()),
                    match_methods: Some(vec![
                        "GET".to_string(),
                        "HEAD".to_string(),
                    ]),
                    ..Default::default()
                },
            ),
            (
                "items_canary_read".to_string(),
                LocationConf {
                    host: Some("api.example.com".to_string()),
                    path: Some("/v1/items".to_string()),
                    match_methods: Some(vec!["GET".to_string()]),
                    match_headers: Some(vec!["x-canary:yes".to_string()]),
                    ..Default::default()
                },
            ),
            (
                "items_post".to_string(),
                LocationConf {
                    host: Some("api.example.com".to_string()),
                    path: Some("/v1/items".to_string()),
                    match_methods: Some(vec!["POST".to_string()]),
                    ..Default::default()
                },
            ),
            (
                "longer_unconditional".to_string(),
                LocationConf {
                    host: Some("api.example.com".to_string()),
                    path: Some("/v1/items/export".to_string()),
                    ..Default::default()
                },
            ),
            (
                "explicit_higher".to_string(),
                LocationConf {
                    host: Some("api.example.com".to_string()),
                    path: Some("/v1".to_string()),
                    weight: Some(2000),
                    ..Default::default()
                },
            ),
        ]);

        let ordered = order_location_names(
            &[
                "items_all".to_string(),
                "items_read".to_string(),
                "longer_unconditional".to_string(),
                "items_post".to_string(),
                "items_canary_read".to_string(),
                "explicit_higher".to_string(),
            ],
            &locations,
        );
        assert_eq!(
            vec![
                "explicit_higher",
                "longer_unconditional",
                "items_canary_read",
                "items_read",
                "items_post",
                "items_all",
            ],
            ordered
        );
    }

    #[test]
    fn test_order_and_host_index_exact_vs_wildcard_predicates_and_ties() {
        use pingap_location::{Location, LocationHostIndex};
        use std::sync::Arc;

        let make_loc = |host: Option<&str>,
                        methods: Option<&[&str]>,
                        headers: Option<&[&str]>,
                        query: Option<&[&str]>,
                        cookies: Option<&[&str]>| {
            LocationConf {
                upstream: Some("api".to_string()),
                host: host.map(str::to_string),
                path: Some("/v1".to_string()),
                weight: Some(1000),
                match_methods: methods
                    .map(|v| v.iter().map(|s| (*s).to_string()).collect()),
                match_headers: headers
                    .map(|v| v.iter().map(|s| (*s).to_string()).collect()),
                match_query: query
                    .map(|v| v.iter().map(|s| (*s).to_string()).collect()),
                match_cookies: cookies
                    .map(|v| v.iter().map(|s| (*s).to_string()).collect()),
                ..Default::default()
            }
        };

        let locations = HashMap::from([
            (
                "wild_4".to_string(),
                make_loc(
                    Some("*.example.com"),
                    Some(&["GET"]),
                    Some(&["x-canary:1"]),
                    Some(&["v:2"]),
                    Some(&["role:admin"]),
                ),
            ),
            (
                "exact_3_first".to_string(),
                make_loc(
                    Some("api.example.com"),
                    Some(&["GET", "HEAD"]),
                    Some(&["x-canary:1"]),
                    Some(&["v:2"]),
                    None,
                ),
            ),
            (
                "wild_3_second".to_string(),
                make_loc(
                    Some("*.example.com"),
                    Some(&["POST"]),
                    None,
                    Some(&["v:2"]),
                    Some(&["role:user"]),
                ),
            ),
            (
                "exact_2".to_string(),
                make_loc(
                    Some("api.example.com"),
                    Some(&["GET"]),
                    None,
                    None,
                    Some(&["session"]),
                ),
            ),
            (
                "anyhost_2".to_string(),
                make_loc(
                    None,
                    Some(&["OPTIONS"]),
                    Some(&["x-cors:1"]),
                    None,
                    None,
                ),
            ),
            (
                "wild_1".to_string(),
                make_loc(
                    Some("*.example.com"),
                    None,
                    Some(&["x-env:staging"]),
                    None,
                    None,
                ),
            ),
            (
                "wild_0_first".to_string(),
                make_loc(Some("*.example.com"), None, None, None, None),
            ),
            (
                "exact_0_second".to_string(),
                make_loc(Some("api.example.com"), None, None, None, None),
            ),
            (
                "anyhost_0_third".to_string(),
                make_loc(None, None, None, None, None),
            ),
        ]);

        // Unsorted input declaration order; equal `(weight, predicate_count)` ties
        // must preserve their declaration order across exact/wildcard/hostless hosts.
        let ordered = order_location_names(
            &[
                "wild_0_first".to_string(),
                "exact_0_second".to_string(),
                "anyhost_0_third".to_string(),
                "wild_1".to_string(),
                "exact_2".to_string(),
                "anyhost_2".to_string(),
                "exact_3_first".to_string(),
                "wild_3_second".to_string(),
                "wild_4".to_string(),
            ],
            &locations,
        );
        assert_eq!(
            vec![
                "wild_4",
                "exact_3_first",
                "wild_3_second",
                "exact_2",
                "anyhost_2",
                "wild_1",
                "wild_0_first",
                "exact_0_second",
                "anyhost_0_third",
            ],
            ordered
        );

        let index = LocationHostIndex::build(&ordered, |name| {
            locations
                .get(name)
                .map(|conf| Arc::new(Location::new(name, conf).unwrap()))
        });
        assert_eq!(
            vec![
                "wild_4",
                "exact_3_first",
                "wild_3_second",
                "exact_2",
                "anyhost_2",
                "wild_1",
                "wild_0_first",
                "exact_0_second",
                "anyhost_0_third",
            ],
            index.candidate_names("api.example.com")
        );
        assert_eq!(
            vec![
                "wild_4",
                "wild_3_second",
                "anyhost_2",
                "wild_1",
                "wild_0_first",
                "anyhost_0_third",
            ],
            index.candidate_names("other.example.com")
        );
        assert_eq!(
            vec!["anyhost_2", "anyhost_0_third"],
            index.candidate_names("unrelated.test")
        );
    }

    #[test]
    fn test_server_locations_provider_version_increments_on_store() {
        let provider = super::Provider {
            server_locations: super::ArcSwap::from_pointee(
                super::AHashMap::new(),
            ),
            version: super::AtomicU64::new(1),
        };
        assert_eq!(1, super::ServerLocationsProvider::version(&provider));
        provider.store(super::AHashMap::new());
        assert_eq!(2, super::ServerLocationsProvider::version(&provider));
        provider.store(super::AHashMap::new());
        assert_eq!(3, super::ServerLocationsProvider::version(&provider));
    }
}
