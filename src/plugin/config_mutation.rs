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

//! Unified configuration mutation module for REST Admin, MCP tools, and
//! offline backup restoration.
//!
//! All configuration mutations flow through [`ConfigMutator`], which holds
//! channel-bound policy defaults and coordinates write-lock serialization,
//! Entry Digest optimistic concurrency, Credential Checksum resolution,
//! two-tier validation (`check_change` vs `validate_stored`), delta/CAS
//! commits, pre-commit snapshots, and conditional runtime synchronization.

use super::ADMIN_SERVER_PLUGIN;
use crate::runtime::{
    HotReloadPlan, ProxyRuntime, ReloadMode, RuntimeCapabilities,
};
use http::{HeaderValue, StatusCode, header};
use pingap_config::{
    BasicConf, Category, CertificateConf, CommitOptions, CommitReceipt,
    ConfigDelta, ConfigManager, ConfigMode, ConfigSnapshot, ConfigWriteTx,
    ConflictDetail, EntryCondition, LocationConf, MissingReference,
    PingapConfig, PingapTomlConfig, PluginConf, ServerConf, SnapshotSpec,
    StorageConf, StreamConf, UpstreamConf, Validate, check_entry_condition,
    check_removable_in_doc, entry_digest_from_toml, format_category,
    normalize_entry_json, strip_json_nulls, unmask_and_verify_document_secrets,
    unmask_and_verify_entry_secrets,
};
use pingap_core::HttpResponse;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::future::Future;
use std::str::FromStr;
use std::sync::Arc;
use tracing::warn;

static LOG_TARGET: &str = "main::admin";

const IMPORT_SECTIONS: [&str; 8] = [
    "basic",
    "servers",
    "streams",
    "upstreams",
    "locations",
    "plugins",
    "certificates",
    "storages",
];

#[derive(Debug, Serialize)]
pub(super) struct ConfigDiffResponse {
    pub valid: bool,
    pub updated_categories: Vec<String>,
    pub diff: Vec<String>,
    pub restart_required: bool,
    pub left_for_restart: Vec<String>,
    pub restart_unsupported: String,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub(super) struct PresetPluginDef {
    pub(super) name: String,
    pub(super) config: toml::map::Map<String, toml::Value>,
}

#[derive(Debug, Deserialize)]
pub(super) struct ApplyPluginPresetRequest {
    save_preset_name: Option<String>,
    save_preset_description: Option<String>,
    #[serde(default)]
    pub(super) plugins: Vec<PresetPluginDef>,
    #[serde(default)]
    pub(super) plugin_names: Vec<String>,
    #[serde(default)]
    locations: Vec<String>,
    position: Option<String>,
    #[serde(default)]
    overwrite_plugins: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct ApplyPluginPresetResponse {
    pub created_plugins: Vec<String>,
    pub reused_plugins: Vec<String>,
    pub updated_locations: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_preset: Option<String>,
}

#[derive(Debug, Serialize)]
struct SavedPluginPreset {
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    plugin_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    plugins: Vec<PresetPluginDef>,
}

#[derive(Debug, Deserialize)]
pub(super) struct QuickSiteRequest {
    pub(super) name: String,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    upstreams: Vec<String>,
    path: Option<String>,
    addr: Option<String>,
    existing_server: Option<String>,
    tls_mode: Option<String>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    enable_reverse_proxy_headers: Option<bool>,
    pub(super) enable_compression: Option<bool>,
    pub(super) enable_security_headers: Option<bool>,
}

#[derive(Debug, Serialize)]
pub(super) struct QuickSiteResponse {
    pub server: String,
    pub server_created: bool,
    pub location: String,
    pub upstream: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
    pub plugins: Vec<String>,
}

fn deserialize_null_default<'de, D, T>(
    deserializer: D,
) -> std::result::Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

#[derive(Debug, Deserialize)]
struct BatchUpsertEntry {
    category: String,
    #[serde(default)]
    name: String,
    config: serde_json::Value,
    expected_digest: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BatchDeleteEntry {
    category: String,
    #[serde(default)]
    name: String,
    expected_digest: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BatchConfigRequest {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    upserts: Vec<BatchUpsertEntry>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    deletes: Vec<BatchDeleteEntry>,
    remark: Option<String>,
}

#[derive(Serialize)]
struct ErrorPayload<'a> {
    message: &'a str,
}

#[derive(Serialize)]
struct ConflictResponse {
    code: &'static str,
    message: String,
    category: String,
    name: String,
    expected_digest: String,
    current_digest: Option<String>,
    current_config: Option<serde_json::Value>,
}

pub(super) fn with_etag(mut resp: HttpResponse, digest: &str) -> HttpResponse {
    if let Ok(val) = HeaderValue::from_str(&format!("\"{digest}\"")) {
        resp.headers
            .get_or_insert_default()
            .push((header::ETAG, val));
    }
    resp
}

pub(super) fn conflict_json_value(
    detail: &ConflictDetail,
) -> serde_json::Value {
    let name = if detail.category == Category::Basic && detail.name.is_empty() {
        "basic".to_string()
    } else {
        detail.name.clone()
    };
    let payload = ConflictResponse {
        code: "conflict",
        message: detail.to_string(),
        category: detail.category.to_string(),
        name,
        expected_digest: detail.expected_digest.clone(),
        current_digest: detail.current_digest.clone(),
        current_config: normalize_entry_json(
            &detail.category,
            detail.current_value.as_ref(),
        ),
    };
    serde_json::to_value(payload).unwrap_or_default()
}

pub(super) fn conflict_http_response(detail: &ConflictDetail) -> HttpResponse {
    let payload = conflict_json_value(detail);
    let resp =
        HttpResponse::try_from_json_status(&payload, StatusCode::CONFLICT)
            .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail"));
    match &detail.current_digest {
        Some(current) => with_etag(resp, current),
        None => resp,
    }
}

#[derive(Debug)]
pub(super) enum MutationError {
    BadRequest(String),
    Forbidden(String),
    NotFound(String),
    Conflict(Box<ConflictDetail>),
    Internal(String),
}

impl From<pingap_config::Error> for MutationError {
    fn from(err: pingap_config::Error) -> Self {
        match err {
            pingap_config::Error::Conflict { detail } => Self::Conflict(detail),
            other => Self::BadRequest(other.to_string()),
        }
    }
}

impl MutationError {
    pub(super) fn message(&self) -> &str {
        match self {
            Self::BadRequest(msg)
            | Self::Forbidden(msg)
            | Self::NotFound(msg)
            | Self::Internal(msg) => msg,
            Self::Conflict(_) => "config conflict",
        }
    }

    pub(super) fn status_code(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub(super) fn into_http_response(self) -> HttpResponse {
        match self {
            Self::Conflict(detail) => conflict_http_response(&detail),
            other => HttpResponse::try_from_json_status(
                &ErrorPayload {
                    message: other.message(),
                },
                other.status_code(),
            )
            .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail")),
        }
    }

    pub(super) fn into_pingora_result(self) -> pingora::Result<HttpResponse> {
        match self {
            Self::Conflict(detail) => Ok(conflict_http_response(&detail)),
            Self::Forbidden(_) => Ok(self.into_http_response()),
            other => Err(pingap_core::new_internal_error(
                other.status_code().as_u16(),
                other.message().to_string(),
            )),
        }
    }
}

#[derive(Debug)]
pub(super) enum UpsertOutcome {
    Committed { digest: String },
    Preview(ConfigDiffResponse),
}

#[derive(Debug)]
pub(super) enum DeleteOutcome {
    Committed,
    Preview(ConfigDiffResponse),
}

#[derive(Debug)]
pub(super) enum ImportOutcome {
    Committed,
    Preview(ConfigDiffResponse),
}

#[derive(Debug)]
pub(super) enum SnapshotRestoreOutcome {
    Committed { snapshot: ConfigSnapshot },
    Preview(ConfigDiffResponse),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChannelPolicy {
    Rest,
    Mcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdminPluginPolicy {
    AllowCustomAdmin,
    ForbidAllAdmin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValidationTier {
    IncrementalChange,
    FullStored,
}

fn is_admin_category_str(value: &str) -> bool {
    value.trim().eq_ignore_ascii_case("admin")
}

fn is_admin_plugin_toml(value: &toml::Value) -> bool {
    value
        .get("category")
        .and_then(toml::Value::as_str)
        .is_some_and(is_admin_category_str)
}

fn is_stored_admin_plugin(stored: &PingapTomlConfig, name: &str) -> bool {
    name == ADMIN_SERVER_PLUGIN
        || stored
            .get(&Category::Plugin, name)
            .is_some_and(is_admin_plugin_toml)
}

fn admin_plugins_map(cfg: &PingapTomlConfig) -> BTreeMap<String, toml::Value> {
    cfg.plugins
        .iter()
        .flatten()
        .filter(|(_, val)| is_admin_plugin_toml(val))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

fn normalize_target(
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

fn convert_and_unmask_json_entry(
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

fn parse_raw_json_for_admin_check(
    raw_json: serde_json::Value,
) -> serde_json::Value {
    strip_json_nulls(raw_json)
}

fn json_entry_is_admin(name: &str, json_val: &serde_json::Value) -> bool {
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

fn collect_admin_guard_plugins(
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

fn enforce_admin_locations(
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

fn enforce_admin_servers(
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

/// Private guarded working draft ensuring every staged write satisfies admin
/// plugin guards, Entry Digest preconditions, Credential Checksum resolution,
/// and delete reference integrity before validation/commit.
struct MutationDraft {
    stored: PingapTomlConfig,
    candidate: PingapTomlConfig,
    policy: AdminPluginPolicy,
    conditions: Vec<(Category, String, EntryCondition)>,
    upserted: Vec<(Category, String)>,
    deleted: Vec<(Category, String)>,
}

impl MutationDraft {
    fn new(stored: &PingapTomlConfig, policy: AdminPluginPolicy) -> Self {
        Self {
            stored: stored.clone(),
            candidate: stored.clone(),
            policy,
            conditions: Vec::new(),
            upserted: Vec::new(),
            deleted: Vec::new(),
        }
    }

    fn enforce_admin_entry(
        &self,
        category: &Category,
        name: &str,
        incoming_json: Option<&serde_json::Value>,
    ) -> std::result::Result<(), MutationError> {
        if *category != Category::Plugin {
            return Ok(());
        }
        if name == ADMIN_SERVER_PLUGIN {
            return Err(MutationError::Forbidden(
                "Forbidden: admin plugins cannot be created, modified, or deleted"
                    .to_string(),
            ));
        }
        if self.policy == AdminPluginPolicy::ForbidAllAdmin {
            if incoming_json.is_some_and(|v| json_entry_is_admin(name, v))
                || is_stored_admin_plugin(&self.stored, name)
            {
                return Err(MutationError::Forbidden(
                    "Forbidden: admin plugins cannot be created, modified, or deleted"
                        .to_string(),
                ));
            }
            let admin_names: HashSet<String> =
                admin_plugins_map(&self.stored).into_keys().collect();
            if collect_admin_guard_plugins(&self.stored, &admin_names)
                .contains(name)
            {
                return Err(MutationError::Forbidden(
                    "Forbidden: admin plugins cannot be created, modified, or deleted"
                        .to_string(),
                ));
            }
        }
        Ok(())
    }

    fn enforce_admin_doc(
        &self,
        candidate: &PingapTomlConfig,
        reason: &str,
    ) -> std::result::Result<(), MutationError> {
        let touches_builtin = candidate
            .plugins
            .as_ref()
            .is_some_and(|m| m.contains_key(ADMIN_SERVER_PLUGIN))
            || self
                .stored
                .plugins
                .as_ref()
                .is_some_and(|m| m.contains_key(ADMIN_SERVER_PLUGIN));
        if touches_builtin {
            let stored_val =
                self.stored.get(&Category::Plugin, ADMIN_SERVER_PLUGIN);
            let cand_val =
                candidate.get(&Category::Plugin, ADMIN_SERVER_PLUGIN);
            if stored_val != cand_val {
                return Err(MutationError::Forbidden(reason.to_string()));
            }
        }
        if self.policy == AdminPluginPolicy::ForbidAllAdmin {
            let stored_admins = admin_plugins_map(&self.stored);
            if stored_admins != admin_plugins_map(candidate) {
                return Err(MutationError::Forbidden(reason.to_string()));
            }
            let admin_names: HashSet<String> =
                stored_admins.into_keys().collect();
            let guard_plugins =
                collect_admin_guard_plugins(&self.stored, &admin_names);
            for guard_name in &guard_plugins {
                if self.stored.get(&Category::Plugin, guard_name)
                    != candidate.get(&Category::Plugin, guard_name)
                {
                    return Err(MutationError::Forbidden(reason.to_string()));
                }
            }
            let admin_locs = enforce_admin_locations(
                &self.stored,
                candidate,
                &admin_names,
                reason,
            )?;
            enforce_admin_servers(
                &self.stored,
                candidate,
                &admin_locs,
                reason,
            )?;
        }
        Ok(())
    }

    fn record_condition(
        &mut self,
        category: &Category,
        name: &str,
        cond: Option<&EntryCondition>,
    ) -> std::result::Result<(), MutationError> {
        let Some(cond) = cond else {
            return Ok(());
        };
        check_entry_condition(&self.stored, category, name, cond)?;
        self.conditions.push((
            category.clone(),
            name.to_string(),
            cond.clone(),
        ));
        Ok(())
    }

    fn stage_json_upsert(
        &mut self,
        category: Category,
        name: &str,
        raw_json: serde_json::Value,
        cond: Option<&EntryCondition>,
    ) -> std::result::Result<String, MutationError> {
        let clean = parse_raw_json_for_admin_check(raw_json);
        self.enforce_admin_entry(&category, name, Some(&clean))?;
        self.record_condition(&category, name, cond)?;
        let stored_entry = self.stored.get(&category, name);
        let toml_val = convert_and_unmask_json_entry(
            &category,
            name,
            stored_entry,
            clean,
        )?;
        let digest = entry_digest_from_toml(&category, Some(&toml_val))
            .unwrap_or_default();
        self.candidate.update(&category, name, toml_val);
        self.upserted.push((category, name.to_string()));
        Ok(digest)
    }

    fn stage_delete(
        &mut self,
        category: Category,
        name: &str,
        cond: Option<&EntryCondition>,
    ) -> std::result::Result<(), MutationError> {
        self.enforce_admin_entry(&category, name, None)?;
        self.record_condition(&category, name, cond)?;
        self.candidate.delete(&category, name);
        self.deleted.push((category, name.to_string()));
        Ok(())
    }

    fn stage_unmasked_document(
        &mut self,
        mut doc: PingapTomlConfig,
        admin_reason: &str,
    ) -> std::result::Result<(), MutationError> {
        self.enforce_admin_doc(&doc, admin_reason)?;
        unmask_and_verify_document_secrets(&self.stored, &mut doc)
            .map_err(|e| MutationError::BadRequest(e.to_string()))?;
        self.candidate = doc;
        Ok(())
    }

    fn stage_raw_document(
        &mut self,
        doc: PingapTomlConfig,
        admin_reason: &str,
    ) -> std::result::Result<(), MutationError> {
        self.enforce_admin_doc(&doc, admin_reason)?;
        self.candidate = doc;
        Ok(())
    }

    fn verify_net_deletes(&self) -> std::result::Result<(), MutationError> {
        for (cat, name) in &self.deleted {
            if self
                .upserted
                .iter()
                .any(|(u_cat, u_name)| u_cat == cat && u_name == name)
            {
                continue;
            }
            check_removable_in_doc(&self.candidate, cat, name)
                .map_err(|e| MutationError::BadRequest(e.to_string()))?;
        }
        Ok(())
    }

    fn into_parts(
        self,
    ) -> (PingapTomlConfig, Vec<(Category, String, EntryCondition)>) {
        (self.candidate, self.conditions)
    }
}

async fn commit_draft(
    tx: ConfigWriteTx<'_>,
    draft: MutationDraft,
    pre_snapshot: Option<SnapshotSpec<'_>>,
    full_replacement: bool,
) -> std::result::Result<CommitReceipt, MutationError> {
    let (candidate, conditions) = draft.into_parts();
    tx.commit(
        &candidate,
        CommitOptions {
            conditions: &conditions,
            pre_snapshot,
            full_replacement,
        },
    )
    .await
    .map_err(MutationError::from)
}

fn toml_to_running_config(
    toml_conf: &PingapTomlConfig,
) -> std::result::Result<PingapConfig, String> {
    match toml_conf.to_running_config(MissingReference::Refuse) {
        Ok(cfg) => Ok(cfg),
        Err(_) => toml_conf
            .to_running_config(MissingReference::Keep)
            .map_err(|e| e.to_string()),
    }
}

async fn validate_and_build_diff(
    manager: &ConfigManager,
    stored: PingapTomlConfig,
    candidate: PingapTomlConfig,
    tier: ValidationTier,
    capabilities: RuntimeCapabilities,
) -> std::result::Result<ConfigDiffResponse, MutationError> {
    struct Preview {
        updated_categories: Vec<String>,
        diff: Vec<String>,
        left_for_restart: Vec<String>,
    }
    let fallback_current = manager.get_current_config();
    let has_running = manager.current_config_hash().is_some();

    let mut preview = tokio::task::spawn_blocking(
        move || -> std::result::Result<Preview, String> {
            pingap_cache::dry_run(|| {
                match tier {
                    ValidationTier::IncrementalChange => {
                        crate::validate::check_change(&stored, &candidate)
                            .map_err(|e| e.to_string())?;
                    },
                    ValidationTier::FullStored => {
                        crate::validate::validate_stored(&candidate)
                            .map_err(|e| e.to_string())?;
                    },
                }
                let cand_running = toml_to_running_config(&candidate)?;
                let current = if stored.is_empty() && has_running {
                    fallback_current.as_ref().clone()
                } else {
                    toml_to_running_config(&stored)
                        .or_else(|_| {
                            stored
                                .to_pingap_config(true)
                                .map_err(|e| e.to_string())
                        })
                        .unwrap_or_else(|_| fallback_current.as_ref().clone())
                };
                let (updated_categories, diff) = current.diff(&cand_running);
                let left_for_restart =
                    HotReloadPlan::build(&current, &cand_running, capabilities)
                        .left_for_restart;
                Ok(Preview {
                    updated_categories,
                    diff,
                    left_for_restart,
                })
            })
        },
    )
    .await
    .map_err(|e| MutationError::BadRequest(e.to_string()))?
    .map_err(MutationError::BadRequest)?;

    let restart_required = !preview.left_for_restart.is_empty();
    preview.updated_categories.sort();
    let restart_unsupported = crate::process::no_restart()
        .map(|obstacle| obstacle.code().to_string())
        .unwrap_or_default();

    Ok(ConfigDiffResponse {
        valid: true,
        updated_categories: preview.updated_categories,
        diff: preview.diff,
        restart_required,
        left_for_restart: preview.left_for_restart,
        restart_unsupported,
    })
}

async fn sync_basic_runtime_if_needed(
    manager: &ConfigManager,
    receipt: &CommitReceipt,
    full_replacement: bool,
) {
    let should_sync =
        receipt.basic_changed || (full_replacement && receipt.changed);
    if should_sync {
        crate::validate::apply_stored_trusted_proxies(manager).await;
        crate::process::apply_stored_traffic_config(manager).await;
    }
}

fn parse_import_table(
    buf: &[u8],
    format_hint: Option<&str>,
    content_type: Option<&str>,
) -> std::result::Result<toml::Table, String> {
    let text = std::str::from_utf8(buf).map_err(|e| e.to_string())?;
    let hint = format_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .or_else(|| {
            let ct = content_type?.to_ascii_lowercase();
            if ct.contains("hcl") {
                Some("hcl".to_string())
            } else if ct.contains("kdl") {
                Some("kdl".to_string())
            } else if ct.contains("toml") {
                Some("toml".to_string())
            } else {
                None
            }
        });
    let toml_text = match hint.as_deref() {
        Some("toml") => Cow::Borrowed(text),
        Some("hcl") => Cow::Owned(
            pingap_config::hcl::convert_hcl_to_toml(text)
                .map_err(|e| e.to_string())?,
        ),
        Some("kdl") => Cow::Owned(
            pingap_config::kdl::convert_kdl_to_toml(text)
                .map_err(|e| e.to_string())?,
        ),
        Some(other) => {
            return Err(format!(
                "unsupported config format: {other} (expected toml, hcl, or kdl)"
            ));
        },
        None => match toml::from_str::<toml::Table>(text) {
            Ok(table) => return Ok(table),
            Err(toml_err) => {
                if let Ok(hcl_toml) =
                    pingap_config::hcl::convert_hcl_to_toml(text)
                {
                    Cow::Owned(hcl_toml)
                } else if let Ok(kdl_toml) =
                    pingap_config::kdl::convert_kdl_to_toml(text)
                {
                    Cow::Owned(kdl_toml)
                } else {
                    return Err(toml_err.to_string());
                }
            },
        },
    };
    toml::from_str::<toml::Table>(toml_text.as_ref()).map_err(|e| e.to_string())
}

fn parse_import_document(
    buf: &[u8],
    format_hint: Option<&str>,
    content_type: Option<&str>,
) -> std::result::Result<PingapTomlConfig, MutationError> {
    let table = parse_import_table(buf, format_hint, content_type)
        .map_err(MutationError::BadRequest)?;
    if table.is_empty() {
        return Err(MutationError::BadRequest(
            "the config to import is empty".to_string(),
        ));
    }
    if let Some(key) = table
        .keys()
        .find(|key| !IMPORT_SECTIONS.contains(&key.as_str()))
    {
        return Err(MutationError::BadRequest(format!(
            "unknown section: {key}, expect one of {}",
            IMPORT_SECTIONS.join(", ")
        )));
    }
    toml::Value::Table(table)
        .try_into()
        .map_err(|e: toml::de::Error| MutationError::BadRequest(e.to_string()))
}

struct ParsedBatch {
    deletes: Vec<(Category, String, Option<EntryCondition>)>,
    upserts: Vec<(Category, String, serde_json::Value, Option<EntryCondition>)>,
    remark: Option<String>,
}

fn parse_batch_entry_meta(
    category_raw: &str,
    name_raw: &str,
    expected_digest: Option<&str>,
) -> std::result::Result<
    (Category, String, Option<EntryCondition>),
    MutationError,
> {
    let (category, effective_name) =
        normalize_target(category_raw, name_raw, false)?;
    let condition = match expected_digest {
        Some(raw) => Some(
            EntryCondition::from_expected_digest(raw)
                .map_err(|e| MutationError::BadRequest(e.to_string()))?,
        ),
        None => None,
    };
    Ok((category, effective_name, condition))
}

fn parse_batch_request(
    json_bytes: &[u8],
) -> std::result::Result<ParsedBatch, MutationError> {
    let req: BatchConfigRequest = serde_json::from_slice(json_bytes)
        .map_err(|e| MutationError::BadRequest(e.to_string()))?;
    let mut deletes = Vec::with_capacity(req.deletes.len());
    for item in req.deletes {
        let (cat, name, cond) = parse_batch_entry_meta(
            &item.category,
            &item.name,
            item.expected_digest.as_deref(),
        )?;
        deletes.push((cat, name, cond));
    }
    let mut upserts = Vec::with_capacity(req.upserts.len());
    for item in req.upserts {
        let (cat, name, cond) = parse_batch_entry_meta(
            &item.category,
            &item.name,
            item.expected_digest.as_deref(),
        )?;
        if !item.config.is_object() {
            return Err(MutationError::BadRequest(
                "config must be a JSON object".to_string(),
            ));
        }
        upserts.push((cat, name, item.config, cond));
    }
    Ok(ParsedBatch {
        deletes,
        upserts,
        remark: req.remark,
    })
}

fn clean_list(items: &[String]) -> Vec<String> {
    items
        .iter()
        .map(|item| item.trim())
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

fn validate_wizard_name(name: &str) -> std::result::Result<&str, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("site name should not be empty".to_string());
    }
    if trimmed == "."
        || trimmed == ".."
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(
            "site name may only contain letters, digits, '.', '-' and '_'"
                .to_string(),
        );
    }
    Ok(trimmed)
}

fn toml_value_of<T: Serialize>(
    value: &T,
) -> std::result::Result<toml::Value, String> {
    toml::Value::try_from(value).map_err(|e| e.to_string())
}

fn insert_unique_entry(
    section: &mut Option<toml::map::Map<String, toml::Value>>,
    category: &str,
    name: &str,
    value: toml::Value,
) -> std::result::Result<(), String> {
    let map = section.get_or_insert_with(toml::map::Map::new);
    if map.contains_key(name) {
        return Err(format!("{category} '{name}' already exists"));
    }
    map.insert(name.to_string(), value);
    Ok(())
}

fn build_quick_site_certificate(
    req: &QuickSiteRequest,
    domains: &[String],
) -> std::result::Result<Option<CertificateConf>, String> {
    let mode = req
        .tls_mode
        .as_deref()
        .map(str::trim)
        .unwrap_or("none")
        .to_ascii_lowercase();
    match mode.as_str() {
        "" | "none" => Ok(None),
        "acme" => {
            if domains.is_empty() {
                return Err(
                    "domains are required when tls_mode is acme".to_string()
                );
            }
            Ok(Some(CertificateConf {
                domains: Some(domains.join(",")),
                acme: Some("lets_encrypt".to_string()),
                ..Default::default()
            }))
        },
        "local_ca" => {
            if domains.is_empty() {
                return Err("domains are required when tls_mode is local_ca"
                    .to_string());
            }
            Ok(Some(CertificateConf {
                domains: Some(domains.join(",")),
                local_ca: Some(true),
                ..Default::default()
            }))
        },
        "custom" => {
            let cert = req
                .tls_cert
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    "tls_cert is required when tls_mode is custom".to_string()
                })?;
            let key = req
                .tls_key
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    "tls_key is required when tls_mode is custom".to_string()
                })?;
            Ok(Some(CertificateConf {
                domains: (!domains.is_empty()).then(|| domains.join(",")),
                tls_cert: Some(cert.to_string()),
                tls_key: Some(key.to_string()),
                ..Default::default()
            }))
        },
        other => Err(format!(
            "invalid tls_mode: {other} (expected none, acme, local_ca, or custom)"
        )),
    }
}

fn insert_quick_site_plugins(
    plugins_section: &mut Option<toml::map::Map<String, toml::Value>>,
    req: &QuickSiteRequest,
    name: &str,
) -> std::result::Result<Vec<String>, String> {
    let mut created = Vec::new();
    if req.enable_compression.unwrap_or(false) {
        let plugin_name = format!("{name}-compression");
        let mut table = toml::map::Map::new();
        table.insert(
            "category".to_string(),
            toml::Value::String("compression".to_string()),
        );
        table.insert("gzip_level".to_string(), toml::Value::Integer(6));
        table.insert("br_level".to_string(), toml::Value::Integer(6));
        table.insert("zstd_level".to_string(), toml::Value::Integer(3));
        insert_unique_entry(
            plugins_section,
            "plugin",
            &plugin_name,
            toml::Value::Table(table),
        )?;
        created.push(plugin_name);
    }
    if req.enable_security_headers.unwrap_or(false) {
        let plugin_name = format!("{name}-security-headers");
        let mut table = toml::map::Map::new();
        table.insert(
            "category".to_string(),
            toml::Value::String("response_headers".to_string()),
        );
        table.insert(
            "preset".to_string(),
            toml::Value::String("security".to_string()),
        );
        insert_unique_entry(
            plugins_section,
            "plugin",
            &plugin_name,
            toml::Value::Table(table),
        )?;
        created.push(plugin_name);
    }
    Ok(created)
}

fn attach_location_to_server(
    servers_section: &mut Option<toml::map::Map<String, toml::Value>>,
    req: &QuickSiteRequest,
    name: &str,
    has_tls: bool,
) -> std::result::Result<(String, bool), String> {
    if let Some(existing) = req
        .existing_server
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        let map = servers_section
            .as_mut()
            .ok_or_else(|| format!("server '{existing}' does not exist"))?;
        let entry = map
            .get_mut(existing)
            .ok_or_else(|| format!("server '{existing}' does not exist"))?;
        let table = entry
            .as_table_mut()
            .ok_or_else(|| format!("server '{existing}' is not a table"))?;
        let locations = table
            .entry("locations".to_string())
            .or_insert_with(|| toml::Value::Array(Vec::new()));
        let list = locations.as_array_mut().ok_or_else(|| {
            format!("server '{existing}' locations is not an array")
        })?;
        let loc_value = toml::Value::String(name.to_string());
        if !list.contains(&loc_value) {
            list.push(loc_value);
        }
        if has_tls {
            if !table.contains_key("global_certificates") {
                table.insert(
                    "global_certificates".to_string(),
                    toml::Value::Boolean(true),
                );
            }
            if !table.contains_key("enabled_h2") {
                table.insert(
                    "enabled_h2".to_string(),
                    toml::Value::Boolean(true),
                );
            }
        }
        return Ok((existing.to_string(), false));
    }

    let addr = req
        .addr
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if has_tls {
                "0.0.0.0:443".to_string()
            } else {
                "0.0.0.0:80".to_string()
            }
        });
    let server = ServerConf {
        addr,
        access_log: Some("combined".to_string()),
        locations: Some(vec![name.to_string()]),
        global_certificates: has_tls.then_some(true),
        enabled_h2: has_tls.then_some(true),
        ..Default::default()
    };
    insert_unique_entry(
        servers_section,
        "server",
        name,
        toml_value_of(&server)?,
    )?;
    Ok((name.to_string(), true))
}

fn apply_quick_site_to_doc(
    config: &mut PingapTomlConfig,
    req: &QuickSiteRequest,
) -> std::result::Result<QuickSiteResponse, String> {
    let name = validate_wizard_name(&req.name)?;
    let upstreams = clean_list(&req.upstreams);
    if upstreams.is_empty() {
        return Err("at least one upstream address is required".to_string());
    }
    let domains = clean_list(&req.domains);
    let cert = build_quick_site_certificate(req, &domains)?;
    let has_tls = cert.is_some();

    let upstream = UpstreamConf {
        addrs: upstreams,
        ..Default::default()
    };
    insert_unique_entry(
        &mut config.upstreams,
        "upstream",
        name,
        toml_value_of(&upstream)?,
    )?;
    let plugins = insert_quick_site_plugins(&mut config.plugins, req, name)?;
    let path = req
        .path
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("/")
        .to_string();
    let location = LocationConf {
        path: Some(path),
        host: (!domains.is_empty()).then(|| domains.join(",")),
        upstream: Some(name.to_string()),
        enable_reverse_proxy_headers: req
            .enable_reverse_proxy_headers
            .unwrap_or(true)
            .then_some(true),
        plugins: (!plugins.is_empty()).then(|| plugins.clone()),
        ..Default::default()
    };
    insert_unique_entry(
        &mut config.locations,
        "location",
        name,
        toml_value_of(&location)?,
    )?;
    let certificate = if let Some(cert_conf) = cert {
        insert_unique_entry(
            &mut config.certificates,
            "certificate",
            name,
            toml_value_of(&cert_conf)?,
        )?;
        Some(name.to_string())
    } else {
        None
    };
    let (server, server_created) =
        attach_location_to_server(&mut config.servers, req, name, has_tls)?;

    Ok(QuickSiteResponse {
        server,
        server_created,
        location: name.to_string(),
        upstream: name.to_string(),
        certificate,
        plugins,
    })
}

fn parse_preset_position(
    position: Option<&str>,
) -> std::result::Result<bool, String> {
    let normalized = position
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("prepend")
        .to_ascii_lowercase();
    match normalized.as_str() {
        "prepend" => Ok(true),
        "append" => Ok(false),
        other => Err(format!(
            "invalid position: {other} (expected prepend or append)"
        )),
    }
}

struct AppliedPresetPlugins {
    created: Vec<String>,
    reused: Vec<String>,
    def_names: Vec<String>,
}

fn apply_preset_plugins(
    plugins_section: &mut Option<toml::map::Map<String, toml::Value>>,
    defs: &[PresetPluginDef],
    overwrite: bool,
) -> std::result::Result<AppliedPresetPlugins, String> {
    let mut created = Vec::new();
    let mut reused = Vec::new();
    let mut def_names = Vec::new();
    for def in defs {
        let name = validate_wizard_name(&def.name)?.to_string();
        let has_category = def
            .config
            .get("category")
            .and_then(|v| v.as_str())
            .is_some_and(|v| !v.trim().is_empty());
        if !has_category {
            return Err(format!("plugin '{name}' requires a category"));
        }
        let map = plugins_section.get_or_insert_with(toml::map::Map::new);
        if map.contains_key(&name) && !overwrite {
            reused.push(name.clone());
        } else {
            map.insert(name.clone(), toml::Value::Table(def.config.clone()));
            created.push(name.clone());
        }
        if !def_names.contains(&name) {
            def_names.push(name);
        }
    }
    Ok(AppliedPresetPlugins {
        created,
        reused,
        def_names,
    })
}

fn resolve_preset_plugin_names(
    plugins_section: Option<&toml::map::Map<String, toml::Value>>,
    explicit_names: &[String],
    def_names: Vec<String>,
) -> std::result::Result<Vec<String>, String> {
    let candidates = if explicit_names.is_empty() {
        def_names
    } else {
        clean_list(explicit_names)
    };
    let mut ordered = Vec::with_capacity(candidates.len());
    for name in candidates {
        let exists = name.starts_with("pingap:")
            || plugins_section.is_some_and(|map| map.contains_key(&name));
        if !exists {
            return Err(format!("plugin '{name}' does not exist"));
        }
        if !ordered.contains(&name) {
            ordered.push(name);
        }
    }
    Ok(ordered)
}

fn save_plugin_preset_template(
    storages_section: &mut Option<toml::map::Map<String, toml::Value>>,
    req: &ApplyPluginPresetRequest,
    plugin_names: &[String],
) -> std::result::Result<Option<String>, String> {
    let Some(raw_name) = req
        .save_preset_name
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    else {
        return Ok(None);
    };
    let preset_name = validate_wizard_name(raw_name)?.to_string();
    if plugin_names.is_empty() {
        return Err(
            "saving a plugin preset requires at least one plugin".to_string()
        );
    }
    if let Some(existing) = storages_section
        .as_ref()
        .and_then(|map| map.get(&preset_name))
    {
        let existing_cat = existing
            .get("category")
            .and_then(toml::Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if !existing_cat.is_empty() && existing_cat != "plugin_preset" {
            return Err(format!(
                "storage '{preset_name}' already exists with category '{existing_cat}' and cannot be overwritten as a plugin preset"
            ));
        }
    }
    let description = req
        .save_preset_description
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    let doc = SavedPluginPreset {
        description: description.clone(),
        plugin_names: plugin_names.to_vec(),
        plugins: req.plugins.clone(),
    };
    let value =
        serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    let storage = StorageConf {
        category: "plugin_preset".to_string(),
        value,
        secret: None,
        remark: description,
        created_at: Some(pingap_core::now_sec()),
    };
    storages_section
        .get_or_insert_with(toml::map::Map::new)
        .insert(preset_name.clone(), toml_value_of(&storage)?);
    Ok(Some(preset_name))
}

fn mount_plugins_to_locations(
    locations_section: &mut Option<toml::map::Map<String, toml::Value>>,
    location_names: &[String],
    attach_plugins: &[String],
    prepend: bool,
) -> std::result::Result<Vec<String>, String> {
    let targets = clean_list(location_names);
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    if attach_plugins.is_empty() {
        return Err("at least one plugin is required to mount onto locations"
            .to_string());
    }
    let map = locations_section
        .as_mut()
        .ok_or_else(|| "no locations are configured".to_string())?;
    let mut updated = Vec::new();
    for loc_name in targets {
        if updated.contains(&loc_name) {
            continue;
        }
        let entry = map
            .get_mut(&loc_name)
            .ok_or_else(|| format!("location '{loc_name}' does not exist"))?;
        let table = entry
            .as_table_mut()
            .ok_or_else(|| format!("location '{loc_name}' is not a table"))?;
        let existing: Vec<toml::Value> = match table.get("plugins") {
            Some(toml::Value::Array(items)) => items.clone(),
            Some(_) => {
                return Err(format!(
                    "location '{loc_name}' plugins is not an array"
                ));
            },
            None => Vec::new(),
        };
        let to_add: Vec<toml::Value> = attach_plugins
            .iter()
            .map(|name| toml::Value::String(name.clone()))
            .filter(|val| !existing.contains(val))
            .collect();
        let merged = if prepend {
            let mut list = to_add;
            list.extend(existing);
            list
        } else {
            let mut list = existing;
            list.extend(to_add);
            list
        };
        table.insert("plugins".to_string(), toml::Value::Array(merged));
        updated.push(loc_name);
    }
    Ok(updated)
}

fn apply_plugin_preset_to_doc(
    config: &mut PingapTomlConfig,
    req: &ApplyPluginPresetRequest,
) -> std::result::Result<ApplyPluginPresetResponse, String> {
    let prepend = parse_preset_position(req.position.as_deref())?;
    let AppliedPresetPlugins {
        created: created_plugins,
        reused: reused_plugins,
        def_names,
    } = apply_preset_plugins(
        &mut config.plugins,
        &req.plugins,
        req.overwrite_plugins,
    )?;
    let attach_plugins = resolve_preset_plugin_names(
        config.plugins.as_ref(),
        &req.plugin_names,
        def_names,
    )?;
    let saved_preset = save_plugin_preset_template(
        &mut config.storages,
        req,
        &attach_plugins,
    )?;
    let updated_locations = mount_plugins_to_locations(
        &mut config.locations,
        &req.locations,
        &attach_plugins,
        prepend,
    )?;
    if created_plugins.is_empty()
        && saved_preset.is_none()
        && updated_locations.is_empty()
    {
        return Err(
            "specify plugins to create, a template to save, or locations to update"
                .to_string(),
        );
    }
    Ok(ApplyPluginPresetResponse {
        created_plugins,
        reused_plugins,
        updated_locations,
        saved_preset,
    })
}

fn check_quick_site_admin_guard(
    stored: &PingapTomlConfig,
    req: &QuickSiteRequest,
) -> std::result::Result<(), MutationError> {
    let name = req.name.trim();
    let checks = [
        (
            req.enable_compression.unwrap_or(false),
            format!("{name}-compression"),
        ),
        (
            req.enable_security_headers.unwrap_or(false),
            format!("{name}-security-headers"),
        ),
    ];
    for (enabled, plugin_name) in checks {
        if enabled && is_stored_admin_plugin(stored, &plugin_name) {
            return Err(MutationError::Forbidden(
                "Forbidden: quick_site cannot overwrite an admin plugin"
                    .to_string(),
            ));
        }
    }
    Ok(())
}

fn check_preset_admin_guard(
    stored: &PingapTomlConfig,
    req: &ApplyPluginPresetRequest,
) -> std::result::Result<(), MutationError> {
    for def in &req.plugins {
        let name = def.name.trim();
        let incoming_admin = def
            .config
            .get("category")
            .and_then(toml::Value::as_str)
            .is_some_and(is_admin_category_str);
        if name == ADMIN_SERVER_PLUGIN
            || incoming_admin
            || is_stored_admin_plugin(stored, name)
        {
            return Err(MutationError::Forbidden(
                "Forbidden: apply_plugin_preset cannot create, modify, or target admin plugins"
                    .to_string(),
            ));
        }
    }
    for name in &req.plugin_names {
        if is_stored_admin_plugin(stored, name.trim()) {
            return Err(MutationError::Forbidden(
                "Forbidden: apply_plugin_preset cannot create, modify, or target admin plugins"
                    .to_string(),
            ));
        }
    }
    Ok(())
}

fn unmask_preset_plugins(
    stored: &PingapTomlConfig,
    plugins: &mut [PresetPluginDef],
) -> std::result::Result<(), MutationError> {
    for def in plugins {
        let name = validate_wizard_name(&def.name)
            .map_err(MutationError::BadRequest)?;
        let mut val = toml::Value::Table(std::mem::take(&mut def.config));
        unmask_and_verify_entry_secrets(
            &Category::Plugin,
            name,
            stored.get(&Category::Plugin, name),
            &mut val,
        )
        .map_err(|e| MutationError::BadRequest(e.to_string()))?;
        if let toml::Value::Table(table) = val {
            def.config = table;
        }
    }
    Ok(())
}

fn parse_preset_request(
    json_bytes: &[u8],
) -> std::result::Result<ApplyPluginPresetRequest, MutationError> {
    let raw: serde_json::Value = serde_json::from_slice(json_bytes)
        .map_err(|e| MutationError::BadRequest(e.to_string()))?;
    let clean = strip_json_nulls(raw);
    serde_json::from_value(clean)
        .map_err(|e| MutationError::BadRequest(e.to_string()))
}

async fn fetch_repair_stored_entry(
    tx: &ConfigWriteTx<'_>,
    category: &Category,
    effective_name: &str,
) -> std::result::Result<Option<toml::Value>, MutationError> {
    match tx.fetch_item_entry(category, effective_name).await {
        Ok(entry) => Ok(entry),
        Err(pingap_config::Error::De { .. }) => Ok(None),
        Err(pingap_config::Error::Invalid { ref message })
            if !message.contains("permission denied")
                && !message.starts_with("invalid config name:") =>
        {
            Ok(None)
        },
        Err(err) => Err(MutationError::from(err)),
    }
}

fn enforce_repair_admin_policy(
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

fn check_repair_entry_condition(
    category: &Category,
    effective_name: &str,
    stored_entry: Option<&toml::Value>,
    condition: Option<&EntryCondition>,
) -> std::result::Result<(), MutationError> {
    let Some(cond) = condition else {
        return Ok(());
    };
    let mut doc = PingapTomlConfig::default();
    if let Some(val) = stored_entry {
        doc.update(category, effective_name, val.clone());
    }
    check_entry_condition(&doc, category, effective_name, cond)
        .map_err(MutationError::from)
}

fn repair_preview_diff(category: Category) -> ConfigDiffResponse {
    ConfigDiffResponse {
        valid: true,
        updated_categories: vec![category.to_string()],
        diff: vec![],
        restart_required: false,
        left_for_restart: vec![],
        restart_unsupported: crate::process::no_restart()
            .map(|o| o.code().to_string())
            .unwrap_or_default(),
    }
}

/// Capability-scoped configuration mutation seam shared by REST Admin, MCP
/// tools, and offline backup restoration.
pub(super) struct ConfigMutator<'a> {
    manager: &'a Arc<ConfigManager>,
    capabilities: RuntimeCapabilities,
    channel: ChannelPolicy,
}

impl<'a> ConfigMutator<'a> {
    /// Creates a REST Admin mutator allowing direct single-entry/import
    /// management of custom `admin` plugins while guarding bulk/wizard paths.
    #[must_use]
    pub(super) fn rest(manager: &'a Arc<ConfigManager>) -> Self {
        let capabilities = ProxyRuntime::try_process_default()
            .filter(|rt| Arc::ptr_eq(rt.config_manager(), manager))
            .map(|rt| rt.capabilities())
            .unwrap_or_default();
        Self {
            manager,
            capabilities,
            channel: ChannelPolicy::Rest,
        }
    }

    /// Creates an MCP tool mutator blocking all creation, modification,
    /// targeting, or deletion of `admin`-category plugins across every tool.
    #[must_use]
    pub(super) fn mcp(manager: &'a Arc<ConfigManager>) -> Self {
        let capabilities = ProxyRuntime::try_process_default()
            .filter(|rt| Arc::ptr_eq(rt.config_manager(), manager))
            .map(|rt| rt.capabilities())
            .unwrap_or_default();
        Self {
            manager,
            capabilities,
            channel: ChannelPolicy::Mcp,
        }
    }

    /// Overrides the [`RuntimeCapabilities`] used for hot-reload vs restart
    /// diff previews.
    #[must_use]
    pub(super) fn with_capabilities(
        mut self,
        capabilities: RuntimeCapabilities,
    ) -> Self {
        self.capabilities = capabilities;
        self
    }

    fn single_entry_policy(&self) -> AdminPluginPolicy {
        match self.channel {
            ChannelPolicy::Rest => AdminPluginPolicy::AllowCustomAdmin,
            ChannelPolicy::Mcp => AdminPluginPolicy::ForbidAllAdmin,
        }
    }

    async fn enforce_repair_doc_invariants(
        &self,
        tx: &ConfigWriteTx<'_>,
        policy: AdminPluginPolicy,
        category: &Category,
        effective_name: &str,
        next_value: Option<&toml::Value>,
    ) -> std::result::Result<(), MutationError> {
        if policy != AdminPluginPolicy::ForbidAllAdmin {
            return Ok(());
        }
        let partial_stored = tx.load_parseable_items_best_effort().await?;
        let mut candidate = partial_stored.clone();
        match next_value {
            Some(val) => {
                candidate.update(category, effective_name, val.clone())
            },
            None => candidate.delete(category, effective_name),
        }
        MutationDraft::new(&partial_stored, policy).enforce_admin_doc(
            &candidate,
            "Forbidden: admin plugins cannot be created, modified, or deleted",
        )
    }

    async fn repair_single_item_upsert(
        &self,
        tx: ConfigWriteTx<'_>,
        category: Category,
        effective_name: &str,
        raw_json: serde_json::Value,
        condition: Option<&EntryCondition>,
        dry_run: bool,
    ) -> std::result::Result<UpsertOutcome, MutationError> {
        let policy = self.single_entry_policy();
        let clean = parse_raw_json_for_admin_check(raw_json);
        let stored_entry =
            fetch_repair_stored_entry(&tx, &category, effective_name).await?;
        enforce_repair_admin_policy(
            policy,
            &category,
            effective_name,
            Some(&clean),
            stored_entry.as_ref(),
        )?;
        check_repair_entry_condition(
            &category,
            effective_name,
            stored_entry.as_ref(),
            condition,
        )?;
        let toml_val = convert_and_unmask_json_entry(
            &category,
            effective_name,
            stored_entry.as_ref(),
            clean,
        )?;
        self.enforce_repair_doc_invariants(
            &tx,
            policy,
            &category,
            effective_name,
            Some(&toml_val),
        )
        .await?;
        let digest = entry_digest_from_toml(&category, Some(&toml_val))
            .unwrap_or_default();
        if dry_run {
            return Ok(UpsertOutcome::Preview(repair_preview_diff(category)));
        }
        let receipt = tx
            .commit_raw_item_repair(
                category,
                effective_name,
                Some(&toml_val),
                condition,
            )
            .await
            .map_err(MutationError::from)?;
        sync_basic_runtime_if_needed(self.manager, &receipt, false).await;
        Ok(UpsertOutcome::Committed { digest })
    }

    async fn repair_single_item_delete(
        &self,
        tx: ConfigWriteTx<'_>,
        category: Category,
        effective_name: &str,
        condition: Option<&EntryCondition>,
        dry_run: bool,
    ) -> std::result::Result<DeleteOutcome, MutationError> {
        let policy = self.single_entry_policy();
        let stored_entry =
            fetch_repair_stored_entry(&tx, &category, effective_name).await?;
        enforce_repair_admin_policy(
            policy,
            &category,
            effective_name,
            None,
            stored_entry.as_ref(),
        )?;
        check_repair_entry_condition(
            &category,
            effective_name,
            stored_entry.as_ref(),
            condition,
        )?;
        self.enforce_repair_doc_invariants(
            &tx,
            policy,
            &category,
            effective_name,
            None,
        )
        .await?;
        if dry_run {
            return Ok(DeleteOutcome::Preview(repair_preview_diff(category)));
        }
        let receipt = tx
            .commit_raw_item_repair(category, effective_name, None, condition)
            .await
            .map_err(MutationError::from)?;
        sync_basic_runtime_if_needed(self.manager, &receipt, false).await;
        Ok(DeleteOutcome::Committed)
    }

    /// Creates or updates a single configuration entry using `check_change`
    /// incremental validation in both `dry_run` and live modes.
    pub(super) async fn upsert_entry(
        &self,
        raw_category: &str,
        raw_name: &str,
        json_bytes: &[u8],
        condition: Option<&EntryCondition>,
        dry_run: bool,
    ) -> std::result::Result<UpsertOutcome, MutationError> {
        let (category, effective_name) =
            normalize_target(raw_category, raw_name, true)?;
        let raw_json: serde_json::Value = serde_json::from_slice(json_bytes)
            .map_err(|e| MutationError::BadRequest(e.to_string()))?;

        let tx = self.manager.begin_write().await?;
        if !tx.is_stored_healthy() && *tx.mode() == ConfigMode::MultiByItem {
            return self
                .repair_single_item_upsert(
                    tx,
                    category,
                    &effective_name,
                    raw_json,
                    condition,
                    dry_run,
                )
                .await;
        }
        tx.require_stored()?;

        let mut draft =
            MutationDraft::new(tx.stored(), self.single_entry_policy());
        let digest = draft.stage_json_upsert(
            category.clone(),
            &effective_name,
            raw_json,
            condition,
        )?;
        draft.enforce_admin_doc(
            &draft.candidate,
            "Forbidden: admin plugins cannot be created, modified, or deleted",
        )?;
        let diff = validate_and_build_diff(
            self.manager,
            tx.stored().clone(),
            draft.candidate.clone(),
            ValidationTier::IncrementalChange,
            self.capabilities,
        )
        .await?;
        if dry_run {
            return Ok(UpsertOutcome::Preview(diff));
        }

        let remark = if effective_name.is_empty() {
            category.to_string()
        } else {
            format!("{}/{}", format_category(&category), effective_name)
        };
        let receipt = commit_draft(
            tx,
            draft,
            Some(SnapshotSpec {
                source: "before_update",
                remark: &remark,
                dedup_auto: true,
            }),
            false,
        )
        .await?;
        sync_basic_runtime_if_needed(self.manager, &receipt, false).await;
        Ok(UpsertOutcome::Committed { digest })
    }

    /// Deletes a single configuration entry after checking references and
    /// validating through `check_change` in both `dry_run` and live modes.
    pub(super) async fn delete_entry(
        &self,
        raw_category: &str,
        raw_name: &str,
        condition: Option<&EntryCondition>,
        dry_run: bool,
    ) -> std::result::Result<DeleteOutcome, MutationError> {
        let (category, effective_name) =
            normalize_target(raw_category, raw_name, true)?;
        let tx = self.manager.begin_write().await?;
        if !tx.is_stored_healthy() && *tx.mode() == ConfigMode::MultiByItem {
            return self
                .repair_single_item_delete(
                    tx,
                    category,
                    &effective_name,
                    condition,
                    dry_run,
                )
                .await;
        }
        tx.require_stored()?;

        let mut draft =
            MutationDraft::new(tx.stored(), self.single_entry_policy());
        draft.stage_delete(category.clone(), &effective_name, condition)?;
        draft.enforce_admin_doc(
            &draft.candidate,
            "Forbidden: admin plugins cannot be created, modified, or deleted",
        )?;
        draft.verify_net_deletes()?;
        let diff = validate_and_build_diff(
            self.manager,
            tx.stored().clone(),
            draft.candidate.clone(),
            ValidationTier::IncrementalChange,
            self.capabilities,
        )
        .await?;
        if dry_run {
            return Ok(DeleteOutcome::Preview(diff));
        }

        let remark = if effective_name.is_empty() {
            format_category(&category).to_string()
        } else {
            format!("{}/{}", format_category(&category), effective_name)
        };
        let receipt = commit_draft(
            tx,
            draft,
            Some(SnapshotSpec {
                source: "before_delete",
                remark: &remark,
                dedup_auto: true,
            }),
            false,
        )
        .await?;
        sync_basic_runtime_if_needed(self.manager, &receipt, false).await;
        Ok(DeleteOutcome::Committed)
    }

    /// Atomically applies multiple deletes and upserts in a single transaction.
    pub(super) async fn apply_batch(
        &self,
        json_bytes: &[u8],
        dry_run: bool,
    ) -> std::result::Result<ConfigDiffResponse, MutationError> {
        let batch = parse_batch_request(json_bytes)?;
        let tx = self.manager.begin_write().await?;
        tx.require_stored()?;

        let mut draft =
            MutationDraft::new(tx.stored(), AdminPluginPolicy::ForbidAllAdmin);
        for (cat, name, cond) in &batch.deletes {
            draft.stage_delete(cat.clone(), name, cond.as_ref())?;
        }
        for (cat, name, cfg, cond) in batch.upserts {
            draft.stage_json_upsert(cat, &name, cfg, cond.as_ref())?;
        }
        draft.enforce_admin_doc(
            &draft.candidate,
            "Forbidden: admin plugins cannot be created, modified, or deleted",
        )?;
        draft.verify_net_deletes()?;

        let diff = validate_and_build_diff(
            self.manager,
            tx.stored().clone(),
            draft.candidate.clone(),
            ValidationTier::IncrementalChange,
            self.capabilities,
        )
        .await?;
        if dry_run || (draft.deleted.is_empty() && draft.upserted.is_empty()) {
            return Ok(diff);
        }

        let remark = batch
            .remark
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("batch");
        let receipt = commit_draft(
            tx,
            draft,
            Some(SnapshotSpec {
                source: "before_batch",
                remark,
                dedup_auto: true,
            }),
            false,
        )
        .await?;
        sync_basic_runtime_if_needed(self.manager, &receipt, false).await;
        Ok(diff)
    }

    /// Imports or diffs a full TOML/HCL/KDL document with Credential Checksum
    /// resolution and full `validate_stored` validation.
    pub(super) async fn import_document(
        &self,
        buf: &[u8],
        format_hint: Option<&str>,
        content_type: Option<&str>,
        dry_run: bool,
    ) -> std::result::Result<ImportOutcome, MutationError> {
        let candidate = parse_import_document(buf, format_hint, content_type)?;
        let tx = self.manager.begin_write().await?;
        let policy = if dry_run {
            AdminPluginPolicy::AllowCustomAdmin
        } else {
            self.single_entry_policy()
        };
        let mut draft = MutationDraft::new(tx.stored(), policy);
        draft.stage_unmasked_document(
            candidate,
            "Forbidden: admin plugins cannot be created, modified, or deleted",
        )?;

        let diff = validate_and_build_diff(
            self.manager,
            tx.stored().clone(),
            draft.candidate.clone(),
            ValidationTier::FullStored,
            self.capabilities,
        )
        .await?;
        if dry_run {
            return Ok(ImportOutcome::Preview(diff));
        }

        let receipt = commit_draft(
            tx,
            draft,
            Some(SnapshotSpec {
                source: "before_import",
                remark: "import",
                dedup_auto: true,
            }),
            true,
        )
        .await?;
        sync_basic_runtime_if_needed(self.manager, &receipt, true).await;
        Ok(ImportOutcome::Committed)
    }

    /// Previews diff/restart impact of a full TOML/HCL/KDL candidate config.
    pub(super) async fn preview_diff(
        &self,
        raw_text: &str,
    ) -> std::result::Result<ConfigDiffResponse, MutationError> {
        match self
            .import_document(raw_text.as_bytes(), None, None, true)
            .await?
        {
            ImportOutcome::Preview(diff) => Ok(diff),
            ImportOutcome::Committed => Err(MutationError::Internal(
                "dry_run import unexpectedly returned Committed".to_string(),
            )),
        }
    }

    /// Restores configuration from a saved snapshot ID (`full_replacement`).
    pub(super) async fn restore_snapshot(
        &self,
        snapshot_id: &str,
        dry_run: bool,
    ) -> std::result::Result<SnapshotRestoreOutcome, MutationError> {
        let Some(snapshot) = self.manager.get_snapshot(snapshot_id).await
        else {
            return Err(MutationError::NotFound(format!(
                "snapshot '{snapshot_id}' not found"
            )));
        };
        let parsed =
            PingapTomlConfig::from_toml(&snapshot.toml).map_err(|e| {
                MutationError::Internal(format!("invalid snapshot TOML: {e}"))
            })?;

        let tx = self.manager.begin_write().await?;
        let mut draft =
            MutationDraft::new(tx.stored(), self.single_entry_policy());
        draft.stage_raw_document(
            parsed,
            "Forbidden: restore_snapshot cannot add, remove, or modify admin plugins",
        )?;

        let diff = validate_and_build_diff(
            self.manager,
            tx.stored().clone(),
            draft.candidate.clone(),
            ValidationTier::FullStored,
            self.capabilities,
        )
        .await?;
        if dry_run {
            return Ok(SnapshotRestoreOutcome::Preview(diff));
        }

        let receipt = commit_draft(
            tx,
            draft,
            Some(SnapshotSpec {
                source: "before_import",
                remark: "import",
                dedup_auto: true,
            }),
            true,
        )
        .await?;
        sync_basic_runtime_if_needed(self.manager, &receipt, true).await;
        Ok(SnapshotRestoreOutcome::Committed { snapshot })
    }

    /// Atomically creates a server, location, upstream, optional TLS cert, and
    /// starter plugins via the Quick Site wizard.
    pub(super) async fn create_quick_site(
        &self,
        json_bytes: &[u8],
    ) -> std::result::Result<QuickSiteResponse, MutationError> {
        let req: QuickSiteRequest = serde_json::from_slice(json_bytes)
            .map_err(|e| MutationError::BadRequest(e.to_string()))?;

        let tx = self.manager.begin_write().await?;
        tx.require_stored()?;
        check_quick_site_admin_guard(tx.stored(), &req)?;

        let mut draft =
            MutationDraft::new(tx.stored(), AdminPluginPolicy::ForbidAllAdmin);
        let resp = apply_quick_site_to_doc(&mut draft.candidate, &req)
            .map_err(MutationError::BadRequest)?;
        draft.enforce_admin_doc(
            &draft.candidate,
            "Forbidden: quick_site cannot overwrite an admin plugin",
        )?;

        validate_and_build_diff(
            self.manager,
            tx.stored().clone(),
            draft.candidate.clone(),
            ValidationTier::FullStored,
            self.capabilities,
        )
        .await?;

        let remark = format!("quick-site/{}", req.name.trim());
        let receipt = commit_draft(
            tx,
            draft,
            Some(SnapshotSpec {
                source: "before_quick_site",
                remark: &remark,
                dedup_auto: true,
            }),
            false,
        )
        .await?;
        sync_basic_runtime_if_needed(self.manager, &receipt, false).await;
        Ok(resp)
    }

    /// Atomically creates/reuses preset plugins, optionally saves a preset
    /// storage template, and mounts plugins onto target locations.
    pub(super) async fn apply_plugin_preset(
        &self,
        json_bytes: &[u8],
    ) -> std::result::Result<ApplyPluginPresetResponse, MutationError> {
        let mut req = parse_preset_request(json_bytes)?;

        let tx = self.manager.begin_write().await?;
        tx.require_stored()?;
        check_preset_admin_guard(tx.stored(), &req)?;
        unmask_preset_plugins(tx.stored(), &mut req.plugins)?;

        let mut draft =
            MutationDraft::new(tx.stored(), AdminPluginPolicy::ForbidAllAdmin);
        let resp = apply_plugin_preset_to_doc(&mut draft.candidate, &req)
            .map_err(MutationError::BadRequest)?;
        draft.enforce_admin_doc(
            &draft.candidate,
            "Forbidden: apply_plugin_preset cannot create, modify, or target admin plugins",
        )?;

        validate_and_build_diff(
            self.manager,
            tx.stored().clone(),
            draft.candidate.clone(),
            ValidationTier::FullStored,
            self.capabilities,
        )
        .await?;

        let receipt = commit_draft(
            tx,
            draft,
            Some(SnapshotSpec {
                source: "before_preset",
                remark: "plugin-preset",
                dedup_auto: true,
            }),
            false,
        )
        .await?;
        sync_basic_runtime_if_needed(self.manager, &receipt, false).await;
        Ok(resp)
    }

    /// Restores an offline backup configuration untouched (no Credential
    /// Checksum rewriting), invoking `after_storage_commit` before runtime sync
    /// and immediate hot reload.
    pub(super) async fn restore_raw_document<T, F, Fut>(
        manager: &Arc<ConfigManager>,
        candidate_toml: PingapTomlConfig,
        dry_run: bool,
        summarize: impl FnOnce(&PingapConfig, &PingapConfig, &ConfigDelta) -> T
        + Send
        + 'static,
        after_storage_commit: F,
    ) -> std::result::Result<T, MutationError>
    where
        T: Send + 'static,
        F: FnOnce() -> Fut + Send,
        Fut: Future<Output = std::result::Result<(), String>> + Send,
    {
        let tx = manager.begin_write().await?;
        let mut draft = MutationDraft::new(
            tx.stored(),
            AdminPluginPolicy::AllowCustomAdmin,
        );
        draft.stage_raw_document(
            candidate_toml,
            "Forbidden: builtin admin plugin cannot be modified via backup restore",
        )?;

        let stored_for_summary = tx.stored().clone();
        let cand_for_summary = draft.candidate.clone();
        let delta = pingap_config::compute_toml_delta(
            &stored_for_summary,
            &cand_for_summary,
        );
        let summary = tokio::task::spawn_blocking(
            move || -> std::result::Result<T, String> {
                pingap_cache::dry_run(|| {
                    crate::validate::validate_stored(&cand_for_summary)
                        .map_err(|e| e.to_string())?;
                    let cand_running = cand_for_summary
                        .to_running_config(MissingReference::Keep)
                        .map_err(|e| e.to_string())?;
                    let curr_running = stored_for_summary
                        .to_running_config(MissingReference::Keep)
                        .unwrap_or_default();
                    Ok(summarize(&curr_running, &cand_running, &delta))
                })
            },
        )
        .await
        .map_err(|e| MutationError::BadRequest(e.to_string()))?
        .map_err(MutationError::BadRequest)?;

        if dry_run {
            return Ok(summary);
        }

        let receipt = commit_draft(
            tx,
            draft,
            Some(SnapshotSpec {
                source: "before_restore",
                remark: "restore",
                dedup_auto: true,
            }),
            true,
        )
        .await?;

        after_storage_commit()
            .await
            .map_err(MutationError::BadRequest)?;

        let _ = receipt;
        crate::validate::apply_stored_trusted_proxies(manager).await;
        crate::process::apply_stored_traffic_config(manager).await;
        if !crate::validate::is_control_panel()
            && let Some(rt) = ProxyRuntime::try_process_default()
                .filter(|rt| Arc::ptr_eq(rt.config_manager(), manager))
            && let Err(err) = rt.sync_storage(ReloadMode::HotReloadOnly).await
        {
            warn!(
                target: LOG_TARGET,
                error = err,
                "hot reload after restore reported an error"
            );
        }

        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_config::{mask_pingap_config, new_file_config_manager};
    use pretty_assertions::assert_eq;
    use serde_json::json;

    fn setup_manager_with_toml(
        toml_body: &str,
        separation: bool,
    ) -> (tempfile::TempDir, Arc<ConfigManager>) {
        let dir = tempfile::tempdir().unwrap();
        let url = if separation {
            let root = dir.path().join("conf");
            std::fs::create_dir_all(&root).unwrap();
            let mgr = new_file_config_manager(&format!(
                "{}?separation=true&enable_history=true",
                root.display()
            ))
            .unwrap();
            let parsed = PingapTomlConfig::from_toml(toml_body).unwrap();
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current()
                    .block_on(mgr.save_all(&parsed))
                    .unwrap();
            });
            return (dir, Arc::new(mgr));
        } else {
            let file = dir.path().join("pingap.toml");
            std::fs::write(&file, toml_body).unwrap();
            file.to_string_lossy().to_string()
        };
        (dir, Arc::new(new_file_config_manager(&url).unwrap()))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_incremental_repair_dry_run_parity_vs_import_validate_stored()
    {
        let broken_toml = r#"
[upstreams.ok]
addrs = ["127.0.0.1:9001"]

[locations.broken]
path = "/broken"
upstream = "missing_upstream"
"#;
        let (_dir, manager) = setup_manager_with_toml(broken_toml, false);
        let rest = ConfigMutator::rest(&manager);

        // Incremental single-entry dry_run uses check_change: allows repairing/updating items even while stored has another error.
        let dry_upsert = rest
            .upsert_entry(
                "upstream",
                "added",
                &serde_json::to_vec(&json!({ "addrs": ["127.0.0.1:9002"] }))
                    .unwrap(),
                None,
                true,
            )
            .await
            .unwrap();
        assert!(matches!(dry_upsert, UpsertOutcome::Preview(d) if d.valid));

        let dry_del = rest
            .delete_entry("location", "broken", None, true)
            .await
            .unwrap();
        assert!(matches!(dry_del, DeleteOutcome::Preview(d) if d.valid));

        // Applying the repair live succeeds and fixes the config.
        let live_del = rest
            .delete_entry("location", "broken", None, false)
            .await
            .unwrap();
        assert!(matches!(live_del, DeleteOutcome::Committed));

        // Full import/diff dry_run uses validate_stored: rejects an invalid candidate even on empty/broken candidates.
        let bad_import = rest
            .import_document(broken_toml.as_bytes(), None, None, true)
            .await
            .unwrap_err();
        assert_eq!(StatusCode::BAD_REQUEST, bad_import.status_code());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_uniform_checksum_unmasking_null_strip_and_rejection() {
        let initial = r#"
[basic]
name = "gw"
webhook_secret = "wh-secret-xyz"

[upstreams.api]
addrs = ["127.0.0.1:9001"]
health_check = "http://user:hc-pass@127.0.0.1:9001/ping"

[plugins.jwt_auth]
category = "jwt"
secret = "jwt-secret-123"
header = "Authorization"

[storages.frag]
category = "config"
value = "read_timeout = \"5s\"\nsecret = \"frag-secret-abc\"\n"
secret = "aes-key-999"
"#;
        let (_dir, manager) = setup_manager_with_toml(initial, false);
        let stored_cfg = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        let masked_cfg = mask_pingap_config(&stored_cfg);
        let masked_toml = PingapTomlConfig::from_pingap_config(&masked_cfg)
            .unwrap()
            .to_toml()
            .unwrap();

        let rest = ConfigMutator::rest(&manager);
        let mcp = ConfigMutator::mcp(&manager);

        // 1. Single-entry MCP & REST upsert unmasks unchanged crc32: secrets and strips JSON nulls.
        let masked_jwt =
            masked_cfg.plugins["jwt_auth"]["secret"].as_str().unwrap();
        assert!(masked_jwt.starts_with("crc32:"));
        let res = mcp
            .upsert_entry(
                "plugin",
                "jwt_auth",
                &serde_json::to_vec(&json!({
                    "category": "jwt",
                    "secret": masked_jwt,
                    "header": "X-JWT",
                    "remark": null
                }))
                .unwrap(),
                None,
                false,
            )
            .await
            .unwrap();
        assert!(matches!(res, UpsertOutcome::Committed { .. }));

        let masked_frag_val = &masked_cfg.storages["frag"].value;
        let masked_frag_sec =
            masked_cfg.storages["frag"].secret.as_deref().unwrap();
        rest.upsert_entry(
            "storage",
            "frag",
            &serde_json::to_vec(&json!({
                "category": "config",
                "value": masked_frag_val,
                "secret": masked_frag_sec
            }))
            .unwrap(),
            None,
            false,
        )
        .await
        .unwrap();

        let loaded_after = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        assert_eq!(
            "jwt-secret-123",
            loaded_after.plugins["jwt_auth"]["secret"].as_str().unwrap()
        );
        assert_eq!(
            "X-JWT",
            loaded_after.plugins["jwt_auth"]["header"].as_str().unwrap()
        );
        assert!(loaded_after.plugins["jwt_auth"].get("remark").is_none());
        assert_eq!(
            Some("aes-key-999"),
            loaded_after.storages["frag"].secret.as_deref()
        );
        assert!(
            loaded_after.storages["frag"]
                .value
                .contains("frag-secret-abc")
        );

        // 2. Full import with masked values unmasks unchanged secrets cleanly.
        let edited_masked_toml = masked_toml.replace("gw", "gw-v2");
        let imp = rest
            .import_document(edited_masked_toml.as_bytes(), None, None, false)
            .await
            .unwrap();
        assert!(matches!(imp, ImportOutcome::Committed));
        let after_import = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        assert_eq!(Some("gw-v2"), after_import.basic.name.as_deref());
        assert_eq!(
            Some("wh-secret-xyz"),
            after_import.basic.webhook_secret.as_deref()
        );
        assert_eq!(
            Some("http://user:hc-pass@127.0.0.1:9001/ping"),
            after_import.upstreams["api"].health_check.as_deref()
        );

        // 3. Unmatched crc32:<hex> in sensitive fields rejects with 400 naming field path across paths.
        let err_single = rest
            .upsert_entry(
                "plugin",
                "jwt_auth",
                &serde_json::to_vec(&json!({
                    "category": "jwt",
                    "secret": "crc32:DEADBEEF",
                    "header": "Authorization"
                }))
                .unwrap(),
                None,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::BAD_REQUEST, err_single.status_code());
        assert!(err_single.message().contains("plugins.jwt_auth.secret"));

        let err_batch = rest
            .apply_batch(
                &serde_json::to_vec(&json!({
                    "upserts": [{
                        "category": "upstream",
                        "name": "api",
                        "config": {
                            "addrs": ["127.0.0.1:9001"],
                            "health_check": "http://u:crc32:BAD123@127.0.0.1:9001/ping"
                        }
                    }]
                }))
                .unwrap(),
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::BAD_REQUEST, err_batch.status_code());
        assert!(err_batch.message().contains("upstreams.api.health_check"));

        let bad_import = initial.replace("wh-secret-xyz", "crc32:CAFE0001");
        let err_import = rest
            .import_document(bad_import.as_bytes(), None, None, false)
            .await
            .unwrap_err();
        assert_eq!(StatusCode::BAD_REQUEST, err_import.status_code());
        assert!(err_import.message().contains("basic.webhook_secret"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_unified_admin_plugin_policy_boundaries() {
        let initial = r#"
[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[locations.l1]
path = "/"
upstream = "u1"

[plugins.custom_adm]
category = "admin"
path = "/admin"

[plugins.col-compression]
category = "admin"
path = "/col-adm"
"#;
        let (_dir, manager) = setup_manager_with_toml(initial, false);
        let rest = ConfigMutator::rest(&manager);
        let mcp = ConfigMutator::mcp(&manager);

        // 1. Built-in ADMIN_SERVER_PLUGIN ("pingap:admin") forbidden everywhere.
        let rest_builtin = rest
            .upsert_entry(
                "plugin",
                ADMIN_SERVER_PLUGIN,
                &serde_json::to_vec(
                    &json!({ "category": "admin", "path": "/x" }),
                )
                .unwrap(),
                None,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, rest_builtin.status_code());

        let with_builtin = format!(
            "{initial}\n[plugins.\"{ADMIN_SERVER_PLUGIN}\"]\ncategory = \"admin\"\npath = \"/x\"\n"
        );
        let imp_builtin = rest
            .import_document(with_builtin.as_bytes(), None, None, false)
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, imp_builtin.status_code());

        let raw_builtin = PingapTomlConfig::from_toml(&with_builtin).unwrap();
        let res_builtin = ConfigMutator::restore_raw_document(
            &manager,
            raw_builtin,
            false,
            |_, _, _| (),
            || async { Ok(()) },
        )
        .await
        .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, res_builtin.status_code());

        // 2. REST single-entry & import allow custom `admin`-category plugins.
        let ok_custom = rest
            .upsert_entry(
                "plugin",
                "custom_adm_2",
                &serde_json::to_vec(
                    &json!({ "category": "admin", "path": "/adm2" }),
                )
                .unwrap(),
                None,
                false,
            )
            .await
            .unwrap();
        assert!(matches!(ok_custom, UpsertOutcome::Committed { .. }));
        rest.delete_entry("plugin", "custom_adm_2", None, false)
            .await
            .unwrap();

        // 3. REST batch / quick-site / apply-plugin-preset forbid admin plugins (403).
        let err_batch = rest
            .apply_batch(
                &serde_json::to_vec(&json!({
                    "upserts": [{
                        "category": "plugin",
                        "name": "bad_adm",
                        "config": { "category": "admin", "path": "/b" }
                    }]
                }))
                .unwrap(),
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, err_batch.status_code());

        let err_qs = rest
            .create_quick_site(
                &serde_json::to_vec(&json!({
                    "name": "col",
                    "upstreams": ["127.0.0.1:6000"],
                    "enable_compression": true
                }))
                .unwrap(),
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, err_qs.status_code());

        let err_preset_create = rest
            .apply_plugin_preset(
                &serde_json::to_vec(&json!({
                    "plugins": [{
                        "name": "bad_adm",
                        "config": { "category": "admin", "path": "/b" }
                    }],
                    "locations": ["l1"]
                }))
                .unwrap(),
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, err_preset_create.status_code());

        let err_preset_target = rest
            .apply_plugin_preset(
                &serde_json::to_vec(&json!({
                    "plugin_names": ["custom_adm"],
                    "locations": ["l1"]
                }))
                .unwrap(),
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, err_preset_target.status_code());

        // 4. MCP forbids custom admin plugins across upsert/delete as well.
        let err_mcp = mcp
            .delete_entry("plugin", "custom_adm", None, false)
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, err_mcp.status_code());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_multi_by_item_mutator_does_not_rewrite_untouched_history() {
        let initial = r#"
[basic]
name = "item-gw"

[upstreams.keep_up]
addrs = ["127.0.0.1:9001"]

[upstreams.edit_up]
addrs = ["127.0.0.1:9002"]
"#;
        let (_dir, manager) = setup_manager_with_toml(initial, true);
        let rest = ConfigMutator::rest(&manager);
        rest.upsert_entry(
            "upstream",
            "edit_up",
            &serde_json::to_vec(&json!({ "addrs": ["127.0.0.1:9022"] }))
                .unwrap(),
            None,
            false,
        )
        .await
        .unwrap();

        assert_eq!(
            0,
            manager
                .history(Category::Upstream, "keep_up")
                .await
                .unwrap()
                .unwrap_or_default()
                .len()
        );
        assert_eq!(
            1,
            manager
                .history(Category::Upstream, "edit_up")
                .await
                .unwrap()
                .unwrap_or_default()
                .len()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_multi_by_item_repair_dry_run_enforces_conditions_and_corrupted_items()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("conf");
        std::fs::create_dir_all(&root).unwrap();
        let mgr = Arc::new(
            new_file_config_manager(&format!(
                "{}?separation=true",
                root.display()
            ))
            .unwrap(),
        );
        let base = PingapTomlConfig::from_toml(
            r#"
[upstreams.good]
addrs = ["127.0.0.1:9001"]

[plugins.custom_adm]
category = "admin"
path = "/adm"
"#,
        )
        .unwrap();
        mgr.save_all(&base).await.unwrap();

        // Corrupt a separate file AND another item file with broken TOML syntax.
        let locations_dir = root.join("locations");
        std::fs::create_dir_all(&locations_dir).unwrap();
        std::fs::write(locations_dir.join("broken.toml"), "invalid = [\n")
            .unwrap();
        let upstreams_dir = root.join("upstreams");
        std::fs::write(
            upstreams_dir.join("corrupted.toml"),
            "[upstreams.corrupted]\naddrs = [\n",
        )
        .unwrap();

        let stored_good = {
            let tx = mgr.begin_write().await.unwrap();
            assert!(!tx.is_stored_healthy());
            tx.fetch_item_entry(&Category::Upstream, "good")
                .await
                .unwrap()
                .unwrap()
        };
        let good_digest =
            entry_digest_from_toml(&Category::Upstream, Some(&stored_good))
                .unwrap();

        let rest = ConfigMutator::rest(&mgr);
        let mcp = ConfigMutator::mcp(&mgr);

        // dry_run upsert with wrong If-Match -> 409 Conflict.
        let wrong_match =
            EntryCondition::from_expected_digest("deadbeef").unwrap();
        let err_wrong = rest
            .upsert_entry(
                "upstream",
                "good",
                &serde_json::to_vec(&json!({ "addrs": ["127.0.0.1:9002"] }))
                    .unwrap(),
                Some(&wrong_match),
                true,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::CONFLICT, err_wrong.status_code());

        // dry_run upsert with If-None-Match: * on existing -> 409 Conflict.
        let err_absent = rest
            .upsert_entry(
                "upstream",
                "good",
                &serde_json::to_vec(&json!({ "addrs": ["127.0.0.1:9002"] }))
                    .unwrap(),
                Some(&EntryCondition::Absent),
                true,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::CONFLICT, err_absent.status_code());

        // dry_run upsert with matching If-Match -> Preview.
        let ok_match =
            EntryCondition::from_expected_digest(&good_digest).unwrap();
        let preview = rest
            .upsert_entry(
                "upstream",
                "good",
                &serde_json::to_vec(&json!({ "addrs": ["127.0.0.1:9002"] }))
                    .unwrap(),
                Some(&ok_match),
                true,
            )
            .await
            .unwrap();
        assert!(matches!(preview, UpsertOutcome::Preview(d) if d.valid));

        // dry_run delete with wrong If-Match -> 409 Conflict.
        let del_wrong = rest
            .delete_entry("upstream", "good", Some(&wrong_match), true)
            .await
            .unwrap_err();
        assert_eq!(StatusCode::CONFLICT, del_wrong.status_code());

        // dry_run delete with If-Match: * on missing entry -> 409 Conflict.
        let del_missing = rest
            .delete_entry(
                "upstream",
                "absent_up",
                Some(&EntryCondition::AnyExisting),
                true,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::CONFLICT, del_missing.status_code());

        // dry_run delete with matching If-Match -> Preview.
        let del_ok = rest
            .delete_entry("upstream", "good", Some(&ok_match), true)
            .await
            .unwrap();
        assert!(matches!(del_ok, DeleteOutcome::Preview(d) if d.valid));

        // Admin guards remain active in MultiByItem repair mode.
        let builtin_err = rest
            .upsert_entry(
                "plugin",
                ADMIN_SERVER_PLUGIN,
                &serde_json::to_vec(
                    &json!({ "category": "admin", "path": "/x" }),
                )
                .unwrap(),
                None,
                true,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, builtin_err.status_code());

        let mcp_adm_err = mcp
            .delete_entry("plugin", "custom_adm", None, true)
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, mcp_adm_err.status_code());

        // Corrupted target item syntax can be repaired (overwritten / deleted) cleanly.
        let repair_corrupt = rest
            .upsert_entry(
                "upstream",
                "corrupted",
                &serde_json::to_vec(&json!({ "addrs": ["127.0.0.1:9005"] }))
                    .unwrap(),
                None,
                false,
            )
            .await
            .unwrap();
        assert!(matches!(repair_corrupt, UpsertOutcome::Committed { .. }));

        // And corrupted location file can be deleted via repair mode.
        let del_corrupt_loc = rest
            .delete_entry("location", "broken", None, false)
            .await
            .unwrap();
        assert!(matches!(del_corrupt_loc, DeleteOutcome::Committed));
        assert!(mgr.begin_write().await.unwrap().is_stored_healthy());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_apply_plugin_preset_unmasks_all_modes_and_guards_storage_category()
     {
        let initial = r#"
[upstreams.u1]
addrs = ["127.0.0.1:9001"]

[locations.l1]
path = "/"
upstream = "u1"

[plugins.jwt_auth]
category = "jwt"
secret = "preset-jwt-secret"
header = "Authorization"

[storages.cfg_frag]
category = "config"
value = "threads = 2"

[storages.existing_preset]
category = "plugin_preset"
value = "{}"
"#;
        let (_dir, manager) = setup_manager_with_toml(initial, false);
        let stored_cfg = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        let masked_cfg = mask_pingap_config(&stored_cfg);
        let masked_secret = masked_cfg.plugins["jwt_auth"]["secret"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(masked_secret.starts_with("crc32:"));

        let rest = ConfigMutator::rest(&manager);

        // 1. overwrite_plugins = false with valid crc32: unmasks saved preset template and reuses plugin.
        let res_reuse = rest
            .apply_plugin_preset(
                &serde_json::to_vec(&json!({
                    "save_preset_name": "tpl_reuse",
                    "overwrite_plugins": false,
                    "plugins": [{
                        "name": "jwt_auth",
                        "config": {
                            "category": "jwt",
                            "secret": masked_secret,
                            "header": "X-Ignored-When-Reused"
                        }
                    }],
                    "locations": ["l1"]
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        assert!(res_reuse.created_plugins.is_empty());
        assert_eq!(vec!["jwt_auth".to_string()], res_reuse.reused_plugins);
        assert_eq!(Some("tpl_reuse".to_string()), res_reuse.saved_preset);

        let after_reuse = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        assert_eq!(
            "Authorization",
            after_reuse.plugins["jwt_auth"]["header"].as_str().unwrap()
        );
        let tpl_reuse_val = &after_reuse.storages["tpl_reuse"].value;
        assert!(
            tpl_reuse_val.contains("preset-jwt-secret"),
            "{tpl_reuse_val}"
        );
        assert!(!tpl_reuse_val.contains("crc32:"), "{tpl_reuse_val}");

        // 2. overwrite_plugins = false MUST still reject bogus crc32: placeholders.
        let err_bogus_reuse = rest
            .apply_plugin_preset(
                &serde_json::to_vec(&json!({
                    "save_preset_name": "tpl_bad",
                    "overwrite_plugins": false,
                    "plugins": [{
                        "name": "jwt_auth",
                        "config": {
                            "category": "jwt",
                            "secret": "crc32:DEADBEEF",
                            "header": "Authorization"
                        }
                    }],
                    "locations": ["l1"]
                }))
                .unwrap(),
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::BAD_REQUEST, err_bogus_reuse.status_code());

        // 3. overwrite_plugins = true unmasks both the updated plugin and the saved preset template.
        let res_overwrite = rest
            .apply_plugin_preset(
                &serde_json::to_vec(&json!({
                    "save_preset_name": "existing_preset",
                    "overwrite_plugins": true,
                    "plugins": [{
                        "name": "jwt_auth",
                        "config": {
                            "category": "jwt",
                            "secret": masked_secret,
                            "header": "X-Updated-Jwt"
                        }
                    }],
                    "locations": ["l1"]
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(vec!["jwt_auth".to_string()], res_overwrite.created_plugins);
        let after_overwrite = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        assert_eq!(
            "preset-jwt-secret",
            after_overwrite.plugins["jwt_auth"]["secret"]
                .as_str()
                .unwrap()
        );
        assert_eq!(
            "X-Updated-Jwt",
            after_overwrite.plugins["jwt_auth"]["header"]
                .as_str()
                .unwrap()
        );
        let existing_tpl_val =
            &after_overwrite.storages["existing_preset"].value;
        assert!(
            existing_tpl_val.contains("preset-jwt-secret"),
            "{existing_tpl_val}"
        );
        assert!(!existing_tpl_val.contains("crc32:"), "{existing_tpl_val}");

        // 4. Saving a preset onto an existing non-plugin_preset storage is rejected with 400.
        let err_collision = rest
            .apply_plugin_preset(
                &serde_json::to_vec(&json!({
                    "save_preset_name": "cfg_frag",
                    "plugin_names": ["jwt_auth"],
                    "locations": ["l1"]
                }))
                .unwrap(),
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::BAD_REQUEST, err_collision.status_code());
        assert!(
            err_collision.message().contains("cfg_frag")
                && err_collision.message().contains("config"),
            "{}",
            err_collision.message()
        );
        let after_collision = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        assert_eq!("config", after_collision.storages["cfg_frag"].category);
        assert_eq!("threads = 2", after_collision.storages["cfg_frag"].value);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_forbid_all_admin_location_storage_server_invariants() {
        let initial = r#"
[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[plugins.ip_allow]
category = "ip_restriction"
ip_list = ["127.0.0.1"]

[plugins.my_admin]
category = "admin"
path = "/admin"

[locations.adm]
host = "admin.internal"
path = "/admin"
match_methods = ["GET", "POST"]
plugins = ["ip_allow", "my_admin"]

[locations.l1]
upstream = "u1"
path = "/api"

[storages.adm_frag]
category = "config"
value = 'plugins = ["ip_allow", "my_admin"]'

[storages.srv_frag]
category = "config"
value = 'locations = ["adm"]'

[locations.adm_inc]
path = "/adm-inc"
includes = ["adm_frag"]

[servers.adm_srv]
addr = "127.0.0.1:18080"
locations = ["adm", "l1"]

[servers.adm_inc_srv]
addr = "127.0.0.1:18081"
includes = ["srv_frag"]
"#;
        let (_dir, manager) = setup_manager_with_toml(initial, false);
        let rest = ConfigMutator::rest(&manager);
        let mcp = ConfigMutator::mcp(&manager);

        // 1. Batch (ForbidAllAdmin) blocks mounting admin on l1 or stripping ip_allow on adm.
        let batch_mount = rest
            .apply_batch(
                &serde_json::to_vec(&json!({
                    "upserts": [{
                        "category": "location",
                        "name": "l1",
                        "config": { "upstream": "u1", "path": "/api", "plugins": ["my_admin"] }
                    }]
                }))
                .unwrap(),
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, batch_mount.status_code());

        let batch_strip = rest
            .apply_batch(
                &serde_json::to_vec(&json!({
                    "upserts": [{
                        "category": "storage",
                        "name": "adm_frag",
                        "config": { "category": "config", "value": "plugins = [\"my_admin\"]" }
                    }]
                }))
                .unwrap(),
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, batch_strip.status_code());

        // 2. MCP upsert/delete blocks server binding removal & storage include tampering.
        let mcp_srv_remove = mcp
            .upsert_entry(
                "server",
                "adm_srv",
                &serde_json::to_vec(&json!({
                    "addr": "127.0.0.1:18080",
                    "locations": ["l1"]
                }))
                .unwrap(),
                None,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, mcp_srv_remove.status_code());

        let mcp_srv_inc = mcp
            .upsert_entry(
                "storage",
                "srv_frag",
                &serde_json::to_vec(&json!({
                    "category": "config",
                    "value": "locations = [\"l1\"]"
                }))
                .unwrap(),
                None,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, mcp_srv_inc.status_code());

        let mcp_del_srv = mcp
            .delete_entry("server", "adm_srv", None, false)
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, mcp_del_srv.status_code());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_includes_omit_empty_addrs_and_sibling_ref_still_validates() {
        let initial = r#"
[storages.inc_up]
category = "config"
value = 'addrs = ["127.0.0.1:9001"]'

[storages.inc_srv]
category = "config"
value = 'addr = "127.0.0.1:18080"'

[storages.inc_st]
category = "config"
value = 'addr = "127.0.0.1:19090"'
"#;
        let (_dir, manager) = setup_manager_with_toml(initial, false);
        let rest = ConfigMutator::rest(&manager);

        // 1. Sibling `$ENV:` reference without `includes` does not waive required addr/addrs.
        for (cat, name, body) in [
            (
                "upstream",
                "u_sib_ref",
                json!({ "addrs": [], "sni": "$ENV:PINGAP_TEST_SNI" }),
            ),
            (
                "server",
                "s_sib_ref",
                json!({ "addr": "", "tls_cert": "$ENV:PINGAP_TEST_CERT" }),
            ),
            (
                "stream",
                "st_sib_ref",
                json!({ "addr": "", "upstream": "$ENV:PINGAP_TEST_UP" }),
            ),
        ] {
            let err = rest
                .upsert_entry(
                    cat,
                    name,
                    &serde_json::to_vec(&body).unwrap(),
                    None,
                    false,
                )
                .await
                .unwrap_err();
            assert_eq!(
                StatusCode::BAD_REQUEST,
                err.status_code(),
                "{cat}/{name}: {}",
                err.message()
            );
        }

        // 2. Concrete invalid fields still fail on `includes`-backed entries.
        let bad_inc = rest
            .upsert_entry(
                "upstream",
                "u_inc_bad",
                &serde_json::to_vec(&json!({
                    "includes": ["inc_up"],
                    "health_check": "not a url"
                }))
                .unwrap(),
                None,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::BAD_REQUEST, bad_inc.status_code());

        // 3. Valid `includes`-backed entries succeed and omit `addrs = []` / `addr = ""` in TOML.
        rest.upsert_entry(
            "upstream",
            "u_inc_ok",
            &serde_json::to_vec(&json!({
                "includes": ["inc_up"],
                "addrs": []
            }))
            .unwrap(),
            None,
            false,
        )
        .await
        .unwrap();
        rest.upsert_entry(
            "server",
            "s_inc_ok",
            &serde_json::to_vec(&json!({
                "includes": ["inc_srv"],
                "addr": ""
            }))
            .unwrap(),
            None,
            false,
        )
        .await
        .unwrap();
        rest.upsert_entry(
            "stream",
            "st_inc_ok",
            &serde_json::to_vec(&json!({
                "includes": ["inc_st"],
                "addr": "",
                "upstream": "u_inc_ok"
            }))
            .unwrap(),
            None,
            false,
        )
        .await
        .unwrap();

        let stored_toml = manager.load_all().await.unwrap().to_toml().unwrap();
        assert!(!stored_toml.contains("addrs = []"), "{stored_toml}");
        assert!(!stored_toml.contains("addr = \"\""), "{stored_toml}");

        // 4. MultiByItem repair mode also rejects invalid concrete fields on includes-backed entries.
        let (rep_dir, rep_mgr) = setup_manager_with_toml(initial, true);
        std::fs::create_dir_all(rep_dir.path().join("conf/upstreams")).unwrap();
        std::fs::write(
            rep_dir.path().join("conf/upstreams/broken.toml"),
            "bad = [unclosed",
        )
        .unwrap();
        let rep_rest = ConfigMutator::rest(&rep_mgr);
        let rep_bad = rep_rest
            .upsert_entry(
                "upstream",
                "u_inc_bad",
                &serde_json::to_vec(&json!({
                    "includes": ["inc_up"],
                    "health_check": "not a url"
                }))
                .unwrap(),
                None,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::BAD_REQUEST, rep_bad.status_code());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_forbid_all_admin_tightened_location_guard_server_and_repair()
    {
        let initial = r#"
[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[plugins.ip_allow]
category = "ip_restriction"
ip_list = ["127.0.0.1"]

[plugins.inc_guard]
category = "ip_restriction"
ip_list = ["10.0.0.1"]

[plugins.other_plug]
category = "ip_restriction"
ip_list = ["192.168.0.1"]

[plugins.my_admin]
category = "admin"
path = "/admin"

[locations.adm]
host = "admin.internal"
path = "/admin"
plugins = ["ip_allow", "my_admin"]

[locations.l1]
upstream = "u1"
path = "/api"

[locations.l2]
upstream = "u1"
path = "/v2"

[storages.adm_frag]
category = "config"
value = 'plugins = ["inc_guard", "my_admin"]'

[storages.srv_frag]
category = "config"
value = 'locations = ["adm"]'

[locations.adm_inc]
path = "/adm-inc"
includes = ["adm_frag"]

[servers.adm_srv]
addr = "127.0.0.1:18080"
locations = ["adm", "l1"]

[servers.adm_inc_srv]
addr = "127.0.0.1:18081"
includes = ["srv_frag"]
"#;
        let (_dir, manager) = setup_manager_with_toml(initial, false);
        let rest = ConfigMutator::rest(&manager);
        let mcp = ConfigMutator::mcp(&manager);

        // (a) Admin location table is fully frozen (trailing plugins, weight, rewrite, remark, etc.).
        for payload in [
            json!({
                "host": "admin.internal",
                "path": "/admin",
                "plugins": ["ip_allow", "my_admin", "other_plug"]
            }),
            json!({
                "host": "admin.internal",
                "path": "/admin",
                "plugins": ["ip_allow", "my_admin"],
                "weight": 100
            }),
            json!({
                "host": "admin.internal",
                "path": "/admin",
                "plugins": ["ip_allow", "my_admin"],
                "rewrite": "^/admin/(.*)$ /$1"
            }),
            json!({
                "host": "admin.internal",
                "path": "/admin",
                "plugins": ["ip_allow", "my_admin"],
                "remark": "bypass"
            }),
        ] {
            let err = mcp
                .upsert_entry(
                    "location",
                    "adm",
                    &serde_json::to_vec(&payload).unwrap(),
                    None,
                    false,
                )
                .await
                .unwrap_err();
            assert_eq!(StatusCode::FORBIDDEN, err.status_code(), "{payload}");

            let batch_err = rest
                .apply_batch(
                    &serde_json::to_vec(&json!({
                        "upserts": [{
                            "category": "location",
                            "name": "adm",
                            "config": payload
                        }]
                    }))
                    .unwrap(),
                    false,
                )
                .await
                .unwrap_err();
            assert_eq!(StatusCode::FORBIDDEN, batch_err.status_code());
        }

        // Trailing plugin via included storage or weight change on adm_inc is also forbidden.
        let frag_trail = mcp
            .upsert_entry(
                "storage",
                "adm_frag",
                &serde_json::to_vec(&json!({
                    "category": "config",
                    "value": "plugins = [\"inc_guard\", \"my_admin\", \"other_plug\"]"
                }))
                .unwrap(),
                None,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, frag_trail.status_code());

        // (b) Guard plugins referenced on admin locations (direct and via include) are frozen,
        //     while unrelated plugins can still be modified.
        for guard in ["ip_allow", "inc_guard"] {
            let mod_err = mcp
                .upsert_entry(
                    "plugin",
                    guard,
                    &serde_json::to_vec(&json!({
                        "category": "ip_restriction",
                        "ip_list": ["0.0.0.0/0"]
                    }))
                    .unwrap(),
                    None,
                    false,
                )
                .await
                .unwrap_err();
            assert_eq!(StatusCode::FORBIDDEN, mod_err.status_code(), "{guard}");

            let del_err = mcp
                .delete_entry("plugin", guard, None, false)
                .await
                .unwrap_err();
            assert_eq!(StatusCode::FORBIDDEN, del_err.status_code(), "{guard}");
        }
        mcp.upsert_entry(
            "plugin",
            "other_plug",
            &serde_json::to_vec(&json!({
                "category": "ip_restriction",
                "ip_list": ["192.168.1.0/24"]
            }))
            .unwrap(),
            None,
            false,
        )
        .await
        .unwrap();

        // (c) Server-level fields on admin-hosting servers are frozen, while non-admin locations
        //     on those servers can still be added/removed.
        for bad_srv in [
            json!({
                "addr": "0.0.0.0:18080",
                "locations": ["adm", "l1"]
            }),
            json!({
                "addr": "127.0.0.1:18080",
                "locations": ["adm", "l1"],
                "allow_ips": ["127.0.0.1"]
            }),
            json!({
                "addr": "127.0.0.1:18080",
                "locations": ["adm", "l1"],
                "deny_ips": ["10.0.0.0/8"]
            }),
            json!({
                "addr": "127.0.0.1:18080",
                "locations": ["adm", "l1"],
                "proxy_protocol": true
            }),
            json!({
                "addr": "127.0.0.1:18080",
                "locations": ["adm", "l1"],
                "global_certificates": true,
                "tls_min_version": "TLSv1.2"
            }),
        ] {
            let err = mcp
                .upsert_entry(
                    "server",
                    "adm_srv",
                    &serde_json::to_vec(&bad_srv).unwrap(),
                    None,
                    false,
                )
                .await
                .unwrap_err();
            assert_eq!(StatusCode::FORBIDDEN, err.status_code(), "{bad_srv}");
        }
        let bad_srv_frag = mcp
            .upsert_entry(
                "storage",
                "srv_frag",
                &serde_json::to_vec(&json!({
                    "category": "config",
                    "value": "locations = [\"adm\"]\nallow_ips = [\"0.0.0.0/0\"]"
                }))
                .unwrap(),
                None,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, bad_srv_frag.status_code());

        // Adding/removing non-admin location l2 on adm_srv succeeds.
        mcp.upsert_entry(
            "server",
            "adm_srv",
            &serde_json::to_vec(&json!({
                "addr": "127.0.0.1:18080",
                "locations": ["adm", "l1", "l2"]
            }))
            .unwrap(),
            None,
            false,
        )
        .await
        .unwrap();

        // (d) MultiByItem repair mode enforces the same admin location, guard plugin, and server
        //     invariants while still permitting non-admin repair.
        let (rep_dir, rep_mgr) = setup_manager_with_toml(initial, true);
        std::fs::write(
            rep_dir.path().join("conf/upstreams/broken.toml"),
            "bad = [unclosed",
        )
        .unwrap();
        let rep_mcp = ConfigMutator::mcp(&rep_mgr);

        assert_eq!(
            StatusCode::FORBIDDEN,
            rep_mcp
                .upsert_entry(
                    "location",
                    "adm",
                    &serde_json::to_vec(&json!({
                        "host": "admin.internal",
                        "path": "/admin",
                        "plugins": ["ip_allow", "my_admin", "other_plug"]
                    }))
                    .unwrap(),
                    None,
                    false,
                )
                .await
                .unwrap_err()
                .status_code()
        );
        assert_eq!(
            StatusCode::FORBIDDEN,
            rep_mcp
                .upsert_entry(
                    "plugin",
                    "ip_allow",
                    &serde_json::to_vec(&json!({
                        "category": "ip_restriction",
                        "ip_list": ["0.0.0.0/0"]
                    }))
                    .unwrap(),
                    None,
                    false,
                )
                .await
                .unwrap_err()
                .status_code()
        );
        assert_eq!(
            StatusCode::FORBIDDEN,
            rep_mcp
                .delete_entry("plugin", "inc_guard", None, false)
                .await
                .unwrap_err()
                .status_code()
        );
        assert_eq!(
            StatusCode::FORBIDDEN,
            rep_mcp
                .upsert_entry(
                    "server",
                    "adm_srv",
                    &serde_json::to_vec(&json!({
                        "addr": "0.0.0.0:18080",
                        "locations": ["adm", "l1"]
                    }))
                    .unwrap(),
                    None,
                    false,
                )
                .await
                .unwrap_err()
                .status_code()
        );
        rep_mcp
            .upsert_entry(
                "upstream",
                "broken",
                &serde_json::to_vec(&json!({ "addrs": ["127.0.0.1:5001"] }))
                    .unwrap(),
                None,
                false,
            )
            .await
            .unwrap();
    }
}
