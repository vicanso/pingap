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

//! Transactional mutation draft, validation + diff generation, import/batch
//! document parsing, and `MultiByItem` repair helpers.

use super::super::ADMIN_SERVER_PLUGIN;
use super::policy::{
    AdminPluginPolicy, admin_plugins_map, collect_admin_guard_plugins,
    convert_and_unmask_json_entry, enforce_admin_locations,
    enforce_admin_servers, is_stored_admin_plugin, json_entry_is_admin,
    normalize_target, parse_raw_json_for_admin_check,
};
use super::{ConfigDiffResponse, MutationError};
use crate::runtime::{HotReloadPlan, RuntimeCapabilities};
use pingap_config::{
    Category, CommitOptions, CommitReceipt, ConfigManager, ConfigWriteTx,
    EntryCondition, MissingReference, PingapConfig, PingapTomlConfig,
    SnapshotSpec, check_entry_condition, check_removable_in_doc,
    entry_digest_from_toml, unmask_and_verify_document_secrets,
};
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::HashSet;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ValidationTier {
    IncrementalChange,
    FullStored,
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

/// Private guarded working draft ensuring every staged write satisfies admin
/// plugin guards, Entry Digest preconditions, Credential Checksum resolution,
/// and delete reference integrity before validation/commit.
pub(super) struct MutationDraft {
    stored: PingapTomlConfig,
    pub(super) candidate: PingapTomlConfig,
    policy: AdminPluginPolicy,
    conditions: Vec<(Category, String, EntryCondition)>,
    pub(super) upserted: Vec<(Category, String)>,
    pub(super) deleted: Vec<(Category, String)>,
}

impl MutationDraft {
    pub(super) fn new(
        stored: &PingapTomlConfig,
        policy: AdminPluginPolicy,
    ) -> Self {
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

    pub(super) fn enforce_admin_doc(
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

    pub(super) fn stage_json_upsert(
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

    pub(super) fn stage_delete(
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

    pub(super) fn stage_unmasked_document(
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

    pub(super) fn stage_raw_document(
        &mut self,
        doc: PingapTomlConfig,
        admin_reason: &str,
    ) -> std::result::Result<(), MutationError> {
        self.enforce_admin_doc(&doc, admin_reason)?;
        self.candidate = doc;
        Ok(())
    }

    pub(super) fn verify_net_deletes(
        &self,
    ) -> std::result::Result<(), MutationError> {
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

pub(super) async fn commit_draft(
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

pub(super) async fn validate_and_build_diff(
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

pub(super) async fn sync_basic_runtime_if_needed(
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

pub(super) fn parse_import_document(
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

pub(super) struct ParsedBatch {
    pub(super) deletes: Vec<(Category, String, Option<EntryCondition>)>,
    pub(super) upserts:
        Vec<(Category, String, serde_json::Value, Option<EntryCondition>)>,
    pub(super) remark: Option<String>,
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

pub(super) fn parse_batch_request(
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

pub(super) async fn fetch_repair_stored_entry(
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

pub(super) fn check_repair_entry_condition(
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

pub(super) fn repair_preview_diff(category: Category) -> ConfigDiffResponse {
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
