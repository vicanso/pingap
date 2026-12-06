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
use std::sync::Arc;
use std::sync::LazyLock;

type Result<T> = std::result::Result<T, Error>;

struct Provider {
    server_locations: ArcSwap<ServerLocations>,
}

impl Provider {
    fn store(&self, data: ServerLocations) {
        self.server_locations.store(Arc::new(data));
    }
}

impl ServerLocationsProvider for Provider {
    fn get(&self, name: &str) -> Option<Arc<ServerLocationRoute>> {
        self.server_locations.load().get(name).cloned()
    }
}

static SERVER_LOCATIONS_PROVIDER: LazyLock<Arc<Provider>> =
    LazyLock::new(|| {
        Arc::new(Provider {
            server_locations: ArcSwap::from_pointee(AHashMap::new()),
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
}
