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

use crate::runtime::{ProxyRuntime, ReloadMode, RuntimeCapabilities};
use draft::{
    MutationDraft, ValidationTier, check_repair_entry_condition, commit_draft,
    fetch_repair_stored_entry, parse_batch_request, parse_import_document,
    repair_preview_diff, sync_basic_runtime_if_needed, validate_and_build_diff,
};
use http::{HeaderValue, StatusCode, header};
use pingap_config::{
    Category, ConfigDelta, ConfigManager, ConfigMode, ConfigSnapshot,
    ConfigWriteTx, ConflictDetail, EntryCondition, MissingReference,
    PingapConfig, PingapTomlConfig, SnapshotSpec, entry_digest_from_toml,
    format_category, normalize_entry_json,
};
use pingap_core::HttpResponse;
use policy::{
    AdminPluginPolicy, convert_and_unmask_json_entry,
    enforce_repair_admin_policy, normalize_target,
    parse_raw_json_for_admin_check,
};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::sync::Arc;
use tracing::warn;
use wizards::{
    apply_plugin_preset_to_doc, apply_quick_site_to_doc,
    check_preset_admin_guard, check_quick_site_admin_guard,
    parse_preset_request, unmask_preset_plugins,
};

mod draft;
mod policy;
#[cfg(test)]
mod tests;
mod wizards;

static LOG_TARGET: &str = "main::admin";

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
