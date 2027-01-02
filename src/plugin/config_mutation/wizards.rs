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

//! Quick-Site and Plugin-Preset wizard document transformations and guards.

use super::super::ADMIN_SERVER_PLUGIN;
use super::policy::{is_admin_category_str, is_stored_admin_plugin};
use super::{
    ApplyPluginPresetRequest, ApplyPluginPresetResponse, MutationError,
    PresetPluginDef, QuickSiteRequest, QuickSiteResponse,
};
use pingap_config::{
    Category, CertificateConf, LocationConf, PingapTomlConfig, ServerConf,
    StorageConf, UpstreamConf, strip_json_nulls,
    unmask_and_verify_entry_secrets,
};
use serde::Serialize;

#[derive(Debug, Serialize)]
struct SavedPluginPreset {
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    plugin_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    plugins: Vec<PresetPluginDef>,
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

pub(super) fn apply_quick_site_to_doc(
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

pub(super) fn apply_plugin_preset_to_doc(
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

pub(super) fn check_quick_site_admin_guard(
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

pub(super) fn check_preset_admin_guard(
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

pub(super) fn unmask_preset_plugins(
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

pub(super) fn parse_preset_request(
    json_bytes: &[u8],
) -> std::result::Result<ApplyPluginPresetRequest, MutationError> {
    let raw: serde_json::Value = serde_json::from_slice(json_bytes)
        .map_err(|e| MutationError::BadRequest(e.to_string()))?;
    let clean = strip_json_nulls(raw);
    serde_json::from_value(clean)
        .map_err(|e| MutationError::BadRequest(e.to_string()))
}
