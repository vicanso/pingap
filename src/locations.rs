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
use pingap_config::Error;
use pingap_config::{Hashable, LocationConf};
use pingap_location::{Location, LocationProvider, LocationStats, Locations};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::LazyLock;

type Result<T> = std::result::Result<T, Error>;

struct Provider {
    locations: ArcSwap<Locations>,
}

impl Provider {
    fn store(&self, data: Locations) {
        self.locations.store(Arc::new(data));
    }
}

impl LocationProvider for Provider {
    fn get(&self, name: &str) -> Option<Arc<Location>> {
        if name.is_empty() {
            return None;
        }
        self.locations.load().get(name).cloned()
    }
    fn stats(&self) -> HashMap<String, LocationStats> {
        let mut stats = HashMap::new();
        self.locations.load().iter().for_each(|(k, v)| {
            stats.insert(k.to_string(), v.stats());
        });
        stats
    }
}

static LOCATION_PROVIDER: LazyLock<Arc<Provider>> = LazyLock::new(|| {
    Arc::new(Provider {
        locations: ArcSwap::from_pointee(AHashMap::new()),
    })
});
pub fn new_location_provider() -> Arc<dyn LocationProvider> {
    LOCATION_PROVIDER.clone()
}

/// Drops cached resolved plugin lists on all loaded locations so idle
/// locations release references to replaced plugin instances immediately.
pub(crate) fn clear_location_resolved_plugins() {
    for location in LOCATION_PROVIDER.locations.load().values() {
        location.clear_resolved_plugins();
    }
}

#[cfg(test)]
pub(crate) static LOCATION_PROVIDER_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

/// Initializes or updates the global location configurations
/// Returns list of location names that were updated
pub fn try_init_locations(
    location_configs: &HashMap<String, LocationConf>,
) -> Result<Vec<String>> {
    let mut locations = AHashMap::new();
    let mut updated_locations = vec![];
    for (name, conf) in location_configs.iter() {
        if let Some(found) = LOCATION_PROVIDER.get(name)
            && found.key == conf.hash_key()
        {
            locations.insert(name.to_string(), found);
            continue;
        }
        updated_locations.push(name.clone());
        let lo = Location::new(name, conf).map_err(|e| Error::Invalid {
            message: e.to_string(),
        })?;
        locations.insert(name.to_string(), Arc::new(lo));
    }
    LOCATION_PROVIDER.store(locations);
    Ok(updated_locations)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_location_provider_store_get_stats_and_invalid_init_guard() {
        let local = Provider {
            locations: ArcSwap::from_pointee(AHashMap::new()),
        };
        assert!(local.get("").is_none());
        assert!(local.get("missing").is_none());
        assert!(local.stats().is_empty());

        let loc = Arc::new(
            Location::new(
                "api",
                &LocationConf {
                    path: Some("/v1".to_string()),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let mut map = AHashMap::new();
        map.insert("api".to_string(), loc.clone());
        local.store(map);

        assert!(local.get("").is_none());
        assert!(Arc::ptr_eq(&loc, &local.get("api").unwrap()));
        let stats = local.stats();
        assert_eq!(1, stats.len());
        assert!(stats.contains_key("api"));

        // Public global provider rejects empty names cleanly and fails on invalid
        // config before overwriting any registered locations.
        let global = new_location_provider();
        assert!(global.get("").is_none());
        let bad = HashMap::from([(
            "invalid_loc".to_string(),
            LocationConf {
                path: Some("~(".to_string()),
                ..Default::default()
            },
        )]);
        assert!(try_init_locations(&bad).is_err());
    }
}
