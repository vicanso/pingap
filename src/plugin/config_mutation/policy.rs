// Copyright 2024-2026 Tree xie.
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

//! Admin plugin/location/storage/server security invariants, target
//! normalization, and Credential Checksum entry unmasking/validation.

use super::super::ADMIN_SERVER_PLUGIN;
use super::MutationError;
use pingap_config::{
    BasicConf, Category, CertificateConf, LocationConf, PingapTomlConfig,
    PluginConf, ServerConf, StorageConf, StreamConf, UpstreamConf, Validate,
    strip_json_nulls, unmask_and_verify_entry_secrets,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AdminPluginPolicy {
    AllowCustomAdmin,
    ForbidAllAdmin,
}

pub(super) fn is_admin_category_str(value: &str) -> bool {
    value.trim().eq_ignore_ascii_case("admin")
}

pub(super) fn is_admin_plugin_toml(value: &toml::Value) -> bool {
    value
        .get("category")
        .and_then(toml::Value::as_str)
        .is_some_and(is_admin_category_str)
}

pub(super) fn is_stored_admin_plugin(
    stored: &PingapTomlConfig,
    name: &str,
) -> bool {
    name == ADMIN_SERVER_PLUGIN
        || stored
            .get(&Category::Plugin, name)
            .is_some_and(is_admin_plugin_toml)
}

pub(super) fn admin_plugins_map(
    cfg: &PingapTomlConfig,
) -> BTreeMap<String, toml::Value> {
    cfg.plugins
        .iter()
        .flatten()
        .filter(|(_, val)| is_admin_plugin_toml(val))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

pub(super) fn normalize_target(
    raw_category: &str,
    raw_name: &str,
    allow_pingap_alias: bool,
) -> std::result::Result<(Category, String), MutationError> {
    let trimmed_cat = raw_category.trim();
    let category = if allow_pingap_alias && trimmed_cat == "pingap" {
        Category::Basic
    } else {
        Category::from_str(trimmed_cat)
            .map_err(|e| MutationError::BadRequest(e.to_string()))?
    };
    let trimmed_name = raw_name.trim();
    if trimmed_name.contains(['/', '\\', '\0']) {
        return Err(MutationError::BadRequest(format!(
            "invalid config name: {trimmed_name:?}"
        )));
    }
    if category != Category::Basic && trimmed_name.is_empty() {
        return Err(MutationError::BadRequest("name is empty".to_string()));
    }
    let effective_name = if category == Category::Basic {
        String::new()
    } else {
        trimmed_name.to_string()
    };
    Ok((category, effective_name))
}

fn has_non_empty_includes(value: &toml::Value) -> bool {
    value
        .get("includes")
        .and_then(toml::Value::as_array)
        .is_some_and(|items| !items.is_empty())
}

fn deserialize_typed_and_unmask<T>(
    category: &Category,
    name: &str,
    stored_entry: Option<&toml::Value>,
    clean_json: serde_json::Value,
    validate_includes: fn(&T) -> std::result::Result<(), pingap_config::Error>,
) -> std::result::Result<toml::Value, MutationError>
where
    T: DeserializeOwned + Serialize + Validate,
{
    let conf: T = serde_json::from_value(clean_json)
        .map_err(|e| MutationError::BadRequest(e.to_string()))?;
    let mut value = toml::Value::try_from(&conf)
        .map_err(|e| MutationError::BadRequest(e.to_string()))?;
    unmask_and_verify_entry_secrets(category, name, stored_entry, &mut value)
        .map_err(|e| MutationError::BadRequest(e.to_string()))?;
    let unmasked: T = value.try_into().map_err(|e: toml::de::Error| {
        MutationError::BadRequest(e.to_string())
    })?;
    let candidate_toml = toml::Value::try_from(&unmasked)
        .map_err(|e| MutationError::BadRequest(e.to_string()))?;
    if *category != Category::Storage {
        let res = if has_non_empty_includes(&candidate_toml) {
            validate_includes(&unmasked)
        } else {
            unmasked.validate()
        };
        res.map_err(|e| MutationError::BadRequest(e.to_string()))?;
    }
    Ok(candidate_toml)
}

pub(super) fn convert_and_unmask_json_entry(
    category: &Category,
    name: &str,
    stored_entry: Option<&toml::Value>,
    raw_json: serde_json::Value,
) -> std::result::Result<toml::Value, MutationError> {
    let clean = strip_json_nulls(raw_json);
    match category {
        Category::Upstream => deserialize_typed_and_unmask::<UpstreamConf>(
            category,
            name,
            stored_entry,
            clean,
            UpstreamConf::validate_with_includes,
        ),
        Category::Location => deserialize_typed_and_unmask::<LocationConf>(
            category,
            name,
            stored_entry,
            clean,
            LocationConf::validate_with_includes,
        ),
        Category::Server => deserialize_typed_and_unmask::<ServerConf>(
            category,
            name,
            stored_entry,
            clean,
            ServerConf::validate_with_includes,
        ),
        Category::Stream => deserialize_typed_and_unmask::<StreamConf>(
            category,
            name,
            stored_entry,
            clean,
            StreamConf::validate_with_includes,
        ),
        Category::Plugin => deserialize_typed_and_unmask::<PluginConf>(
            category,
            name,
            stored_entry,
            clean,
            Validate::validate,
        ),
        Category::Certificate => {
            deserialize_typed_and_unmask::<CertificateConf>(
                category,
                name,
                stored_entry,
                clean,
                Validate::validate,
            )
        },
        Category::Storage => deserialize_typed_and_unmask::<StorageConf>(
            category,
            name,
            stored_entry,
            clean,
            Validate::validate,
        ),
        Category::Basic => deserialize_typed_and_unmask::<BasicConf>(
            category,
            name,
            stored_entry,
            clean,
            Validate::validate,
        ),
    }
}

pub(super) fn parse_raw_json_for_admin_check(
    raw_json: serde_json::Value,
) -> serde_json::Value {
    strip_json_nulls(raw_json)
}

pub(super) fn json_entry_is_admin(
    name: &str,
    json_val: &serde_json::Value,
) -> bool {
    name == ADMIN_SERVER_PLUGIN
        || json_val
            .get("category")
            .and_then(serde_json::Value::as_str)
            .is_some_and(is_admin_category_str)
}

fn expand_entry_includes(
    storages: Option<&toml::map::Map<String, toml::Value>>,
    value: &toml::Value,
) -> std::result::Result<toml::Table, ()> {
    let Some(table) = value.as_table() else {
        return Err(());
    };
    let mut expanded = table.clone();
    let Some(includes) = expanded.remove("includes") else {
        return Ok(expanded);
    };
    let Some(includes) = includes.as_array() else {
        return Err(());
    };
    for include in includes {
        let Some(include_name) = include.as_str() else {
            return Err(());
        };
        let Some(raw_val) = storages
            .and_then(|map| map.get(include_name))
            .and_then(|entry| entry.get("value"))
            .and_then(toml::Value::as_str)
        else {
            return Err(());
        };
        let fragment: toml::Table = toml::from_str(raw_val).map_err(|_| ())?;
        expanded.extend(fragment);
    }
    Ok(expanded)
}

fn table_str_list(
    table: &toml::Table,
    key: &str,
) -> std::result::Result<Vec<String>, ()> {
    let Some(val) = table.get(key) else {
        return Ok(Vec::new());
    };
    let Some(arr) = val.as_array() else {
        return Err(());
    };
    arr.iter()
        .map(|item| item.as_str().map(str::to_string).ok_or(()))
        .collect()
}

fn location_has_admin_plugin(
    plugins: &[String],
    admin_plugins: &HashSet<String>,
) -> bool {
    plugins
        .iter()
        .any(|p| p == ADMIN_SERVER_PLUGIN || admin_plugins.contains(p))
}

pub(super) fn collect_admin_guard_plugins(
    doc: &PingapTomlConfig,
    admin_plugins: &HashSet<String>,
) -> HashSet<String> {
    let mut guards = HashSet::new();
    for loc_val in doc.locations.iter().flatten().map(|(_, v)| v) {
        let table = match expand_entry_includes(doc.storages.as_ref(), loc_val)
        {
            Ok(tbl) => Some(tbl),
            Err(()) => loc_val.as_table().cloned(),
        };
        let Some(table) = table else {
            continue;
        };
        if let Ok(plugins) = table_str_list(&table, "plugins")
            && location_has_admin_plugin(&plugins, admin_plugins)
        {
            guards.extend(plugins);
        }
    }
    guards
}

fn expanded_location_admin_table(
    storages: Option<&toml::map::Map<String, toml::Value>>,
    entry: Option<&toml::Value>,
    admin_plugins: &HashSet<String>,
) -> std::result::Result<Option<toml::Table>, ()> {
    let Some(entry) = entry else {
        return Ok(None);
    };
    let table = expand_entry_includes(storages, entry)?;
    let plugins = table_str_list(&table, "plugins")?;
    Ok(location_has_admin_plugin(&plugins, admin_plugins).then_some(table))
}

pub(super) fn enforce_admin_locations(
    stored: &PingapTomlConfig,
    candidate: &PingapTomlConfig,
    admin_plugins: &HashSet<String>,
    reason: &str,
) -> std::result::Result<BTreeSet<String>, MutationError> {
    let all_locs: BTreeSet<&str> = stored
        .locations
        .iter()
        .flatten()
        .chain(candidate.locations.iter().flatten())
        .map(|(k, _)| k.as_str())
        .collect();
    let mut admin_locs = BTreeSet::new();
    for loc_name in all_locs {
        let st_val = stored.locations.as_ref().and_then(|m| m.get(loc_name));
        let st_state = expanded_location_admin_table(
            stored.storages.as_ref(),
            st_val,
            admin_plugins,
        )
        .ok()
        .flatten();
        let cand_val =
            candidate.locations.as_ref().and_then(|m| m.get(loc_name));
        let Ok(cand_state) = expanded_location_admin_table(
            candidate.storages.as_ref(),
            cand_val,
            admin_plugins,
        ) else {
            if st_state.is_some() {
                return Err(MutationError::Forbidden(reason.to_string()));
            }
            continue;
        };
        match (st_state, cand_state) {
            (None, None) => {},
            (Some(st_tbl), Some(c_tbl)) => {
                if st_tbl != c_tbl || st_val != cand_val {
                    return Err(MutationError::Forbidden(reason.to_string()));
                }
                admin_locs.insert(loc_name.to_string());
            },
            _ => return Err(MutationError::Forbidden(reason.to_string())),
        }
    }
    Ok(admin_locs)
}

const FROZEN_ADMIN_SERVER_FIELDS: &[&str] = &[
    "addr",
    "allow_ips",
    "deny_ips",
    "strict_sni",
    "certificate",
    "tls_cert",
    "tls_key",
    "tls_client_auth",
    "tls_client_ca",
    "tls_client_crl",
    "tls_cipher_list",
    "tls_ciphersuites",
    "tls_min_version",
    "tls_max_version",
    "enabled",
    "proxy_protocol",
    "global_certificates",
];

fn expanded_server_admin_state(
    storages: Option<&toml::map::Map<String, toml::Value>>,
    entry: Option<&toml::Value>,
    admin_locs: &BTreeSet<String>,
) -> std::result::Result<Option<(toml::Table, Vec<String>)>, ()> {
    let Some(entry) = entry else {
        return Ok(None);
    };
    let table = expand_entry_includes(storages, entry)?;
    let locs = table_str_list(&table, "locations")?;
    let bindings = locs
        .into_iter()
        .filter(|loc| admin_locs.contains(loc))
        .collect();
    Ok(Some((table, bindings)))
}

fn server_frozen_fields_unchanged(
    st_tbl: &toml::Table,
    c_tbl: &toml::Table,
) -> bool {
    FROZEN_ADMIN_SERVER_FIELDS
        .iter()
        .all(|field| st_tbl.get(*field) == c_tbl.get(*field))
}

pub(super) fn enforce_admin_servers(
    stored: &PingapTomlConfig,
    candidate: &PingapTomlConfig,
    admin_locs: &BTreeSet<String>,
    reason: &str,
) -> std::result::Result<(), MutationError> {
    let all_srvs: BTreeSet<&str> = stored
        .servers
        .iter()
        .flatten()
        .chain(candidate.servers.iter().flatten())
        .map(|(k, _)| k.as_str())
        .collect();
    for srv_name in all_srvs {
        let st_val = stored.servers.as_ref().and_then(|m| m.get(srv_name));
        let st_state = expanded_server_admin_state(
            stored.storages.as_ref(),
            st_val,
            admin_locs,
        )
        .ok()
        .flatten();
        let st_bindings = st_state
            .as_ref()
            .map(|(_, b)| b.as_slice())
            .unwrap_or_default();
        let cand_val = candidate.servers.as_ref().and_then(|m| m.get(srv_name));
        let Ok(cand_state) = expanded_server_admin_state(
            candidate.storages.as_ref(),
            cand_val,
            admin_locs,
        ) else {
            if !st_bindings.is_empty() {
                return Err(MutationError::Forbidden(reason.to_string()));
            }
            continue;
        };
        let cand_bindings = cand_state
            .as_ref()
            .map(|(_, b)| b.as_slice())
            .unwrap_or_default();
        if st_bindings != cand_bindings {
            return Err(MutationError::Forbidden(reason.to_string()));
        }
        if !st_bindings.is_empty()
            && let (Some((st_tbl, _)), Some((c_tbl, _))) =
                (st_state.as_ref(), cand_state.as_ref())
            && !server_frozen_fields_unchanged(st_tbl, c_tbl)
        {
            return Err(MutationError::Forbidden(reason.to_string()));
        }
    }
    Ok(())
}

pub(super) fn enforce_repair_admin_policy(
    policy: AdminPluginPolicy,
    category: &Category,
    effective_name: &str,
    incoming_json: Option<&serde_json::Value>,
    stored_entry: Option<&toml::Value>,
) -> std::result::Result<(), MutationError> {
    if *category != Category::Plugin {
        return Ok(());
    }
    let forbidden = effective_name == ADMIN_SERVER_PLUGIN
        || (policy == AdminPluginPolicy::ForbidAllAdmin
            && (incoming_json
                .is_some_and(|v| json_entry_is_admin(effective_name, v))
                || stored_entry.is_some_and(is_admin_plugin_toml)));
    if forbidden {
        return Err(MutationError::Forbidden(
            "Forbidden: admin plugins cannot be created, modified, or deleted"
                .to_string(),
        ));
    }
    Ok(())
}
