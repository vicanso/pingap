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

use pingap_config::ConfigManager;
use pingap_config::{Error, new_config_manager, new_memory_config_manager};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::OnceLock;

type Result<T> = std::result::Result<T, Error>;

static CONFIG_MANAGER: OnceLock<Result<Arc<ConfigManager>>> = OnceLock::new();

fn try_init_in<F>(
    cell: &OnceLock<Result<Arc<ConfigManager>>>,
    new_manager: F,
) -> Result<Arc<ConfigManager>>
where
    F: FnOnce() -> Result<ConfigManager>,
{
    let result_ref = cell.get_or_init(|| {
        new_manager().map(Arc::new).map_err(|e| Error::Invalid {
            message: e.to_string(),
        })
    });
    result_ref
        .as_ref()
        .map(|arc_cm| arc_cm.clone())
        .map_err(|e| Error::Invalid {
            message: e.to_string(),
        })
}

fn try_init<F>(new_manager: F) -> Result<Arc<ConfigManager>>
where
    F: FnOnce() -> Result<ConfigManager>,
{
    try_init_in(&CONFIG_MANAGER, new_manager)
}

pub fn try_init_config_manager(value: &str) -> Result<Arc<ConfigManager>> {
    try_init(|| new_config_manager(value))
}

/// Initializes the config manager from a config that is already in memory,
/// used by the command line proxy (`--upstream`) where there is no file or
/// etcd backing store to read from. `path` receives the acme state so an issued
/// certificate is not thrown away on restart.
pub fn try_init_memory_config_manager(
    data: &str,
    path: Option<PathBuf>,
) -> Result<Arc<ConfigManager>> {
    try_init(move || Ok(new_memory_config_manager(data, path)))
}

fn get_in(
    cell: &OnceLock<Result<Arc<ConfigManager>>>,
) -> Result<Arc<ConfigManager>> {
    cell.get()
        .ok_or_else(|| Error::Invalid {
            message: "config manager not initialized".to_string(),
        })
        .and_then(|result_ref| {
            result_ref
                .as_ref()
                .map(|arc_cm| arc_cm.clone())
                .map_err(|e| Error::Invalid {
                    message: e.to_string(),
                })
        })
}

pub fn get_config_manager() -> Result<Arc<ConfigManager>> {
    get_in(&CONFIG_MANAGER)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_try_init_in_and_get_in_lifecycle() {
        let cell: OnceLock<Result<Arc<ConfigManager>>> = OnceLock::new();
        let Err(uninit_err) = get_in(&cell) else {
            panic!("expected uninitialized error");
        };
        assert!(
            uninit_err
                .to_string()
                .contains("config manager not initialized"),
            "{uninit_err}"
        );

        let first =
            try_init_in(&cell, || Ok(new_memory_config_manager("", None)))
                .unwrap();
        // Second init does not invoke closure again and returns the same Arc.
        let second = try_init_in(&cell, || {
            Err(Error::Invalid {
                message: "should not overwrite".to_string(),
            })
        })
        .unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        let fetched = get_in(&cell).unwrap();
        assert!(Arc::ptr_eq(&first, &fetched));

        // Cached init failure stays observable via both `try_init_in` and `get_in`.
        let err_cell: OnceLock<Result<Arc<ConfigManager>>> = OnceLock::new();
        let Err(err) = try_init_in(&err_cell, || {
            Err(Error::Invalid {
                message: "bad store".to_string(),
            })
        }) else {
            panic!("expected init error");
        };
        assert!(err.to_string().contains("bad store"), "{err}");
        let Err(cached_err) = get_in(&err_cell) else {
            panic!("expected cached init error");
        };
        assert!(cached_err.to_string().contains("bad store"), "{cached_err}");
    }
}
