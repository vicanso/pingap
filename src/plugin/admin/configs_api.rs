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

//! Configuration CRUD, snapshots, history, wizard endpoints, and basic
//! process info for AdminServe.

use super::super::config_mutation::{
    ConfigMutator, DeleteOutcome, ImportOutcome, UpsertOutcome, with_etag,
};
use super::router::{get_request_body, is_dry_run_query, query_param};
use super::{AdminServe, LOG_TARGET};
use crate::process::{Mark, abnormal_exit, get_start_time, no_restart};
use http::StatusCode;
#[cfg(test)]
use pingap_config::PingapTomlConfig;
use pingap_config::hcl::convert_toml_to_hcl;
use pingap_config::kdl::convert_toml_to_kdl;
use pingap_config::{
    CATEGORY_BASIC, CATEGORY_CERTIFICATE, CATEGORY_LOCATION, CATEGORY_PLUGIN,
    CATEGORY_SERVER, CATEGORY_STREAM, CATEGORY_UPSTREAM, Category,
    PingapConfig, format_category,
};
use pingap_core::{HttpResponse, PluginStep};
use pingap_performance::{get_process_system_info, get_processing_accepted};
use pingap_upstream::UpstreamHealthyStatus;
use pingora::http::RequestHeader;
use pingora::proxy::Session;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::{Arc, LazyLock};
use tracing::error;

/// How many versions of an entry the history shows.
const MAX_HISTORY_VERSIONS: usize = 20;

/// How many full-config snapshots are kept per config manager (persisted when
/// backed by file/etcd storage, or kept in-memory for memory storage).
#[cfg(test)]
pub(super) const MAX_CONFIG_SNAPSHOTS: usize =
    pingap_config::MAX_CONFIG_SNAPSHOTS;

pub(super) type ConfigSnapshotItem = pingap_config::ConfigSnapshot;

#[derive(Serialize, Deserialize)]
pub(super) struct BuiltinPluginInfo {
    pub(super) name: String,
    pub(super) category: String,
    pub(super) step: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct BasicInfo {
    start_time: u64,
    version: String,
    rustc_version: String,
    kernel: String,
    config_hash: String,
    pid: String,
    user: String,
    group: String,
    threads: i64,
    processing: i32,
    accepted: u64,
    memory_mb: usize,
    memory: String,
    arch: String,
    cpus: usize,
    physical_cpus: usize,
    total_memory: String,
    used_memory: String,
    features: Vec<String>,
    fd_count: usize,
    tcp_count: usize,
    tcp6_count: usize,
    supported_plugins: Vec<String>,
    pub(super) builtin_plugins: Vec<BuiltinPluginInfo>,
    upstream_healthy_status: HashMap<String, UpstreamHealthyStatus>,
    support_history: bool,
    /// Whether who is asking may look and not change: for the page, which
    /// leaves out what such an account can not do. What it can not do is
    /// settled where a request that changes something is refused, not by
    /// what the page shows.
    read_only: bool,
    /// Why this process cannot be restarted from here, where it cannot:
    /// `container`, `foreground` or `platform`, for the page to say
    /// instead of offering it. Nothing where it can.
    restart_unsupported: String,
    mcp_enabled: bool,
    totp_enabled: bool,
    admin_auth_enabled: bool,
    admin_insecure_http: bool,
    git_hash: String,
    now: u64,
    /// The run before this one, where it did not end cleanly: it crashed,
    /// panicked or was killed, and was started again.
    abnormal_exit: Option<Mark>,
}

#[derive(Serialize, Deserialize)]
struct FullConfigJson {
    pub hcl: String,
    pub kdl: String,
    pub full: String,
    pub original: String,
    pub digests: pingap_config::ConfigDigests,
}

#[derive(Serialize)]
struct ConfigsResponse<'a> {
    #[serde(flatten)]
    config: &'a PingapConfig,
    digests: pingap_config::ConfigDigests,
}

#[derive(Serialize)]
struct SnapshotsResponse {
    snapshots: Vec<ConfigSnapshotItem>,
}

#[derive(Deserialize, Default)]
struct CreateSnapshotRequest {
    remark: Option<String>,
}

pub(super) fn parse_request_entry_condition(
    req_header: &RequestHeader,
) -> pingora::Result<Option<pingap_config::EntryCondition>> {
    let if_match = pingap_core::get_req_header_value(req_header, "if-match")
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let if_none_match =
        pingap_core::get_req_header_value(req_header, "if-none-match")
            .map(str::trim)
            .filter(|v| !v.is_empty());
    match (if_match, if_none_match) {
        (Some(_), Some(_)) => Err(pingap_core::new_internal_error(
            400,
            "cannot specify both If-Match and If-None-Match",
        )),
        (Some(val), None) => pingap_config::EntryCondition::parse_if_match(val)
            .map(Some)
            .map_err(|e| pingap_core::new_internal_error(400, e)),
        (None, Some(val)) => {
            pingap_config::EntryCondition::parse_if_none_match(val)
                .map(Some)
                .map_err(|e| pingap_core::new_internal_error(400, e))
        },
        (None, None) => Ok(None),
    }
}

fn builtin_plugin_infos() -> Vec<BuiltinPluginInfo> {
    static BUILTIN_INFOS: LazyLock<Vec<(String, String, String)>> =
        LazyLock::new(|| {
            let factory = super::super::plugin_factory();
            super::super::get_builtin_proxy_plugins()
                .into_iter()
                .map(|(name, conf)| {
                    let category =
                        super::super::get_str_conf(&conf, "category");
                    let step = factory
                        .create(&conf)
                        .map(|plugin| plugin.step())
                        .unwrap_or_else(|_| {
                            super::super::get_step_conf(
                                &conf,
                                PluginStep::Request,
                            )
                        })
                        .to_string();
                    (name, category, step)
                })
                .collect()
        });
    BUILTIN_INFOS
        .iter()
        .map(|(name, category, step)| BuiltinPluginInfo {
            name: name.clone(),
            category: category.clone(),
            step: step.clone(),
        })
        .collect()
}

impl AdminServe {
    pub(super) async fn load_config(
        &self,
        replace_include: bool,
    ) -> pingora::Result<PingapConfig> {
        let config = self.manager.load_all().await.map_err(|e| {
            error!(target: LOG_TARGET, "failed to load config: {e}");
            pingap_core::new_internal_error(400, e)
        })?;
        let config = config.to_pingap_config(replace_include).map_err(|e| {
            error!(target: LOG_TARGET, "failed to convert config: {e}");
            pingap_core::new_internal_error(400, e)
        })?;
        Ok(config)
    }

    #[cfg(test)]
    pub(in crate::plugin) async fn record_snapshot_from_toml(
        &self,
        stored: &PingapTomlConfig,
        source: &str,
        remark: &str,
        dedup_auto: bool,
    ) -> Option<ConfigSnapshotItem> {
        self.manager
            .record_snapshot_from_toml(stored, source, remark, dedup_auto)
            .await
    }

    pub(in crate::plugin) async fn record_config_snapshot(
        &self,
        source: &str,
        remark: &str,
        dedup_auto: bool,
    ) -> Option<ConfigSnapshotItem> {
        self.manager
            .record_current_snapshot(source, remark, dedup_auto)
            .await
    }

    pub(in crate::plugin) async fn list_config_snapshots(
        &self,
        read_only: bool,
    ) -> Vec<ConfigSnapshotItem> {
        self.manager.list_snapshots(read_only).await
    }

    pub(super) async fn create_snapshot(
        &self,
        session: &mut Session,
    ) -> pingora::Result<HttpResponse> {
        let buf = get_request_body(session).await?;
        let req: CreateSnapshotRequest =
            if buf.iter().all(u8::is_ascii_whitespace) {
                CreateSnapshotRequest::default()
            } else {
                serde_json::from_slice(&buf)
                    .map_err(|e| pingap_core::new_internal_error(400, e))?
            };
        let remark = req.remark.as_deref().map(str::trim).unwrap_or("");
        let Some(item) =
            self.record_config_snapshot("manual", remark, false).await
        else {
            return Err(pingap_core::new_internal_error(
                400,
                "no stored configuration available for snapshot",
            ));
        };
        HttpResponse::try_from_json(&item)
    }

    pub(in crate::plugin) async fn get_config(
        &self,
        category: &str,
        read_only: bool,
    ) -> pingora::Result<HttpResponse> {
        if category == "snapshots" {
            return HttpResponse::try_from_json(&SnapshotsResponse {
                snapshots: self.list_config_snapshots(read_only).await,
            });
        }
        let conf = self.load_config(false).await?;
        let current = read_only.then(|| self.manager.get_current_config());
        let conf = if let Some(ref current) = current {
            pingap_config::mask_pingap_config_with_entry_referenced(
                &conf,
                &current.referenced,
                &current.referenced_entries,
            )
        } else {
            conf
        };
        let digests = pingap_config::ConfigDigests::from_pingap_config(&conf);
        if category == "full" {
            let full_conf = self.load_config(true).await?;
            let full_conf = if let Some(ref current) = current {
                pingap_config::mask_pingap_config_with_entry_referenced(
                    &full_conf,
                    &current.referenced,
                    &current.referenced_entries,
                )
            } else {
                full_conf
            };
            let mut full_toml = toml::to_string_pretty(&full_conf)
                .map_err(|e| pingap_core::new_internal_error(400, e))?;
            if let Ok(value) = pingap_util::toml_omit_empty_value(&full_toml) {
                full_toml = value;
            };
            let hcl = convert_toml_to_hcl(&full_toml)
                .unwrap_or_else(|e| format!("# {e}\n"));
            let kdl = convert_toml_to_kdl(&full_toml)
                .unwrap_or_else(|e| format!("// {e}\n"));
            let mut original_toml = toml::to_string_pretty(&conf)
                .map_err(|e| pingap_core::new_internal_error(400, e))?;
            if let Ok(value) =
                pingap_util::toml_omit_empty_value(&original_toml)
            {
                original_toml = value;
            };
            return HttpResponse::try_from_json(&FullConfigJson {
                hcl,
                kdl,
                full: full_toml,
                original: original_toml,
                digests,
            });
        }
        let resp = match category {
            CATEGORY_UPSTREAM => HttpResponse::try_from_json(&conf.upstreams)?,
            CATEGORY_LOCATION => HttpResponse::try_from_json(&conf.locations)?,
            CATEGORY_SERVER => HttpResponse::try_from_json(&conf.servers)?,
            CATEGORY_STREAM => HttpResponse::try_from_json(&conf.streams)?,
            CATEGORY_PLUGIN => HttpResponse::try_from_json(&conf.plugins)?,
            CATEGORY_CERTIFICATE => {
                HttpResponse::try_from_json(&conf.certificates)?
            },
            _ => HttpResponse::try_from_json(&ConfigsResponse {
                config: &conf,
                digests,
            })?,
        };
        Ok(resp)
    }

    pub(in crate::plugin) async fn get_config_entry(
        &self,
        category: &str,
        name: &str,
        read_only: bool,
    ) -> pingora::Result<HttpResponse> {
        let cat = if matches!(category, CATEGORY_BASIC | "pingap") {
            Category::Basic
        } else if let Ok(cat) = Category::from_str(category) {
            cat
        } else {
            return Ok(HttpResponse::not_found("Not Found"));
        };
        let conf = self.load_config(false).await?;
        let conf = if read_only {
            let current = self.manager.get_current_config();
            pingap_config::mask_pingap_config_with_entry_referenced(
                &conf,
                &current.referenced,
                &current.referenced_entries,
            )
        } else {
            conf
        };
        let digests = pingap_config::ConfigDigests::from_pingap_config(&conf);
        let entry = match &cat {
            Category::Basic => serde_json::to_value(&conf.basic).ok(),
            Category::Server => conf
                .servers
                .get(name)
                .and_then(|v| serde_json::to_value(v).ok()),
            Category::Stream => conf
                .streams
                .get(name)
                .and_then(|v| serde_json::to_value(v).ok()),
            Category::Location => conf
                .locations
                .get(name)
                .and_then(|v| serde_json::to_value(v).ok()),
            Category::Upstream => conf
                .upstreams
                .get(name)
                .and_then(|v| serde_json::to_value(v).ok()),
            Category::Plugin => conf
                .plugins
                .get(name)
                .and_then(|v| serde_json::to_value(v).ok()),
            Category::Certificate => conf
                .certificates
                .get(name)
                .and_then(|v| serde_json::to_value(v).ok()),
            Category::Storage => conf
                .storages
                .get(name)
                .and_then(|v| serde_json::to_value(v).ok()),
        };
        let Some(entry) = entry else {
            return Ok(HttpResponse::not_found("Not Found"));
        };
        let resp = HttpResponse::try_from_json(&entry)?;
        Ok(match digests.get(&cat, name) {
            Some(digest) => with_etag(resp, digest),
            None => resp,
        })
    }

    pub(super) async fn remove_config_with_condition(
        &self,
        category: &str,
        name: &str,
        dry_run: bool,
        condition: Option<&pingap_config::EntryCondition>,
    ) -> pingora::Result<HttpResponse> {
        match ConfigMutator::rest(&self.manager)
            .with_capabilities(self.capabilities())
            .delete_entry(category, name, condition, dry_run)
            .await
        {
            Ok(DeleteOutcome::Preview(diff)) => {
                HttpResponse::try_from_json(&diff)
            },
            Ok(DeleteOutcome::Committed) => Ok(HttpResponse::no_content()),
            Err(err) => err.into_pingora_result(),
        }
    }

    async fn update_config_from_bytes_with_condition(
        &self,
        category: &str,
        name: &str,
        buf: &[u8],
        dry_run: bool,
        condition: Option<&pingap_config::EntryCondition>,
    ) -> pingora::Result<HttpResponse> {
        match ConfigMutator::rest(&self.manager)
            .with_capabilities(self.capabilities())
            .upsert_entry(category, name, buf, condition, dry_run)
            .await
        {
            Ok(UpsertOutcome::Preview(diff)) => {
                HttpResponse::try_from_json(&diff)
            },
            Ok(UpsertOutcome::Committed { digest }) => {
                Ok(with_etag(HttpResponse::no_content(), &digest))
            },
            Err(err) => err.into_pingora_result(),
        }
    }

    pub(super) async fn update_config(
        &self,
        session: &mut Session,
        category: &str,
        name: &str,
    ) -> pingora::Result<HttpResponse> {
        if name.is_empty() {
            return Err(pingap_core::new_internal_error(
                400,
                "name is empty".to_string(),
            ));
        }
        let condition = parse_request_entry_condition(session.req_header())?;
        let dry_run = is_dry_run_query(session.req_header().uri.query());
        let buf = get_request_body(session).await?;
        self.update_config_from_bytes_with_condition(
            category,
            name,
            &buf,
            dry_run,
            condition.as_ref(),
        )
        .await
    }

    async fn import_config_from_bytes(
        &self,
        buf: &[u8],
        format_hint: Option<&str>,
        content_type: Option<&str>,
        dry_run: bool,
    ) -> pingora::Result<HttpResponse> {
        match ConfigMutator::rest(&self.manager)
            .with_capabilities(self.capabilities())
            .import_document(buf, format_hint, content_type, dry_run)
            .await
        {
            Ok(ImportOutcome::Preview(diff)) => {
                HttpResponse::try_from_json(&diff)
            },
            Ok(ImportOutcome::Committed) => Ok(HttpResponse::no_content()),
            Err(err) => err.into_pingora_result(),
        }
    }

    pub(super) async fn import_config(
        &self,
        session: &mut Session,
        force_diff: bool,
    ) -> pingora::Result<HttpResponse> {
        let query = session.req_header().uri.query().map(str::to_string);
        let dry_run = force_diff || is_dry_run_query(query.as_deref());
        let format_hint =
            query_param(query.as_deref(), "format").map(|v| v.into_owned());
        let content_type = pingap_core::get_req_header_value(
            session.req_header(),
            "content-type",
        )
        .map(str::to_string);
        let buf = get_request_body(session).await?;
        self.import_config_from_bytes(
            &buf,
            format_hint.as_deref(),
            content_type.as_deref(),
            dry_run,
        )
        .await
    }

    async fn batch_config_from_bytes(
        &self,
        buf: &[u8],
        dry_run: bool,
    ) -> pingora::Result<HttpResponse> {
        match ConfigMutator::rest(&self.manager)
            .with_capabilities(self.capabilities())
            .apply_batch(buf, dry_run)
            .await
        {
            Ok(diff) => HttpResponse::try_from_json(&diff),
            Err(err) => err.into_pingora_result(),
        }
    }

    pub(super) async fn batch_config(
        &self,
        session: &mut Session,
    ) -> pingora::Result<HttpResponse> {
        let dry_run = is_dry_run_query(session.req_header().uri.query());
        let buf = get_request_body(session).await?;
        self.batch_config_from_bytes(&buf, dry_run).await
    }

    #[cfg(test)]
    pub(super) async fn create_quick_site_from_bytes(
        &self,
        buf: &[u8],
    ) -> pingora::Result<HttpResponse> {
        match ConfigMutator::rest(&self.manager)
            .with_capabilities(self.capabilities())
            .create_quick_site(buf)
            .await
        {
            Ok(resp) => {
                HttpResponse::try_from_json_status(&resp, StatusCode::CREATED)
                    .map_err(|e| pingap_core::new_internal_error(500, e))
            },
            Err(err) => err.into_pingora_result(),
        }
    }

    pub(super) async fn create_quick_site(
        &self,
        session: &mut Session,
    ) -> pingora::Result<HttpResponse> {
        let buf = get_request_body(session).await?;
        match ConfigMutator::rest(&self.manager)
            .with_capabilities(self.capabilities())
            .create_quick_site(&buf)
            .await
        {
            Ok(resp) => {
                HttpResponse::try_from_json_status(&resp, StatusCode::CREATED)
                    .map_err(|e| pingap_core::new_internal_error(500, e))
            },
            Err(err) => err.into_pingora_result(),
        }
    }

    pub(super) async fn apply_plugin_preset(
        &self,
        session: &mut Session,
    ) -> pingora::Result<HttpResponse> {
        let buf = get_request_body(session).await?;
        match ConfigMutator::rest(&self.manager)
            .with_capabilities(self.capabilities())
            .apply_plugin_preset(&buf)
            .await
        {
            Ok(resp) => {
                HttpResponse::try_from_json_status(&resp, StatusCode::OK)
                    .map_err(|e| pingap_core::new_internal_error(500, e))
            },
            Err(err) => err.into_pingora_result(),
        }
    }

    pub(in crate::plugin) async fn basic_info_json(
        &self,
        read_only: bool,
    ) -> pingora::Result<serde_json::Value> {
        let (current_config, config_hash) =
            match self.manager.current_config_hash() {
                Some(hash) => {
                    (self.manager.get_current_config(), hash.as_ref().clone())
                },
                None => {
                    let stored = Arc::new(self.load_config(true).await?);
                    let hash = self
                        .manager
                        .get_current_config()
                        .hash()
                        .unwrap_or_default();
                    (stored, hash)
                },
            };
        let info = get_process_system_info();
        let (processing, accepted) = get_processing_accepted();

        let mut basic_info = BasicInfo {
            start_time: get_start_time(),
            version: pingap_util::get_pkg_version().to_string(),
            rustc_version: pingap_util::get_rustc_version().to_string(),
            config_hash,
            user: current_config.basic.user.clone().unwrap_or_default(),
            group: current_config.basic.group.clone().unwrap_or_default(),
            pid: info.pid.to_string(),
            threads: info.threads,
            accepted,
            processing,
            kernel: info.kernel,
            memory_mb: info.memory_mb,
            memory: info.memory,
            arch: info.arch,
            cpus: info.cpus,
            physical_cpus: info.physical_cpus,
            total_memory: info.total_memory,
            used_memory: info.used_memory,
            features: vec![],
            fd_count: info.fd_count,
            tcp_count: info.tcp_count,
            tcp6_count: info.tcp6_count,
            supported_plugins: super::super::plugin_factory()
                .supported_plugins(),
            builtin_plugins: builtin_plugin_infos(),
            upstream_healthy_status: self
                .runtime()
                .map(|rt| rt.upstream_provider().healthy_status())
                .unwrap_or_default(),
            support_history: self.manager.support_history(),
            read_only,
            restart_unsupported: no_restart()
                .map(|obstacle| obstacle.code().to_string())
                .unwrap_or_default(),
            mcp_enabled: self.enable_mcp,
            totp_enabled: self.totp_secret.is_some()
                && (!self.authorizations.is_empty()
                    || !self.readonly_authorizations.is_empty()),
            admin_auth_enabled: self.has_credentials(),
            admin_insecure_http:
                super::super::admin_security::is_admin_insecure_http(),
            git_hash: crate::git_hash().to_string(),
            now: pingap_core::now_sec(),
            abnormal_exit: abnormal_exit(),
        };
        basic_info.features.push("default".to_string());
        basic_info
            .features
            .push(pingap_certificate::TLS_BACKEND.to_string());

        cfg_if::cfg_if! {
            if #[cfg(feature = "tracing")] {
                basic_info.features.push("tracing".to_string());
            }
        }
        cfg_if::cfg_if! {
            if #[cfg(feature = "full")] {
                basic_info.features.push("full".to_string());
            }
        }
        cfg_if::cfg_if! {
            if #[cfg(feature = "pyro")] {
                basic_info.features.push("pyroscope".to_string());
            }
        }

        serde_json::to_value(&basic_info)
            .map_err(|e| pingap_core::new_internal_error(500, e))
    }

    pub(in crate::plugin) async fn config_history_json(
        &self,
        category: &str,
        name: &str,
        read_only: bool,
    ) -> pingora::Result<serde_json::Value> {
        let category = Category::from_str(category).map_err(|e| {
            error!(target: LOG_TARGET, error = e.to_string(), "get config category fail");
            pingap_core::new_internal_error(400, e)
        })?;
        let arr = self
            .manager
            .history(category.clone(), name)
            .await
            .map_err(|e| {
                error!(target: LOG_TARGET, error = e.to_string(), "get config history fail");
                pingap_core::new_internal_error(400, e)
            })?
            .unwrap_or_default();

        let key = format_category(&category);
        let entry_of = |text: &str| -> Option<toml::Value> {
            let data: toml::Table = toml::from_str(text).ok()?;
            let data = data.get(key)?;
            if name.is_empty() {
                Some(data.clone())
            } else {
                data.get(name).cloned()
            }
        };
        let current_referenced = if read_only {
            self.manager
                .get_current_config()
                .referenced_for(&category, name)
        } else {
            HashSet::new()
        };
        let mut last = self
            .manager
            .fetch_raw(category.clone(), name)
            .await
            .ok()
            .and_then(|text| entry_of(&text));
        let mut history = vec![];
        for item in arr {
            let Some(data) = entry_of(&item.data) else {
                continue;
            };
            if last.as_ref() == Some(&data) {
                continue;
            }
            let out_data = if read_only {
                pingap_config::mask_category_toml_value(
                    category.clone(),
                    &data,
                    &current_referenced,
                )
            } else {
                data.clone()
            };
            history.push(json!({
                "created_at": item.created_at,
                "data": out_data,
            }));
            if history.len() >= MAX_HISTORY_VERSIONS {
                break;
            }
            last = Some(data);
        }
        Ok(json!({
            "history": history,
        }))
    }
}
