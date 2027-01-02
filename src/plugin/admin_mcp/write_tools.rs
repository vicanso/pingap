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

//! Mutating MCP tool handlers and `MutationError` -> JSON-RPC mapping.

use super::super::admin::{AdminServe, Identity, audit};
use super::super::admin_cache::{CachePurgeRequest, execute_cache_purge};
use super::super::config_mutation::{
    ApplyPluginPresetRequest, ConfigMutator, DeleteOutcome, MutationError,
    QuickSiteRequest, SnapshotRestoreOutcome, UpsertOutcome,
    conflict_json_value,
};
use super::protocol::{
    JsonRpcFailure, opt_bool, opt_str, req_str, tool_error_text, tool_ok_json,
    validate_config_category,
};
use http::{Method, StatusCode};
use serde_json::{Map, Value, json};

pub(super) async fn call_write_tool(
    plugin: &AdminServe,
    identity: &Identity,
    ip: &str,
    name: &str,
    args: Map<String, Value>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    match name {
        "preview_config_diff" => {
            tool_preview_config_diff(plugin, identity, ip, &args, id).await
        },
        "upsert_config" => {
            tool_upsert_config(plugin, identity, ip, &args, id).await
        },
        "delete_config" => {
            tool_delete_config(plugin, identity, ip, &args, id).await
        },
        "quick_site" => tool_quick_site(plugin, identity, ip, &args, id).await,
        "apply_plugin_preset" => {
            tool_apply_plugin_preset(plugin, identity, ip, &args, id).await
        },
        "create_snapshot" => {
            tool_create_snapshot(plugin, identity, ip, &args, id).await
        },
        "restore_snapshot" => {
            tool_restore_snapshot(plugin, identity, ip, &args, id).await
        },
        "purge_cache" => {
            tool_purge_cache(plugin, identity, ip, &args, id).await
        },
        "clear_traffic" => tool_clear_traffic(identity, ip).await,
        _ => Err(JsonRpcFailure::ok(
            id.clone(),
            -32602,
            format!("Unknown tool: {name}"),
        )),
    }
}

fn forbid_mcp_tool(
    identity: &Identity,
    ip: &str,
    tool_name: &str,
    id: &Value,
    message: &str,
) -> JsonRpcFailure {
    audit(
        identity,
        ip,
        &Method::POST,
        &format!("/mcp/{tool_name}"),
        StatusCode::FORBIDDEN,
    );
    JsonRpcFailure::ok(id.clone(), -32003, message)
}

fn map_mutation_error(
    identity: &Identity,
    ip: &str,
    tool_name: &str,
    id: &Value,
    err: MutationError,
) -> std::result::Result<Value, JsonRpcFailure> {
    match err {
        MutationError::Forbidden(msg) => {
            Err(forbid_mcp_tool(identity, ip, tool_name, id, &msg))
        },
        MutationError::Conflict(detail) => {
            audit(
                identity,
                ip,
                &Method::POST,
                &format!("/mcp/{tool_name}"),
                StatusCode::CONFLICT,
            );
            let conflict = conflict_json_value(&detail);
            let text = serde_json::to_string_pretty(&conflict)
                .unwrap_or_else(|_| "{}".to_string());
            Ok(tool_error_text(text))
        },
        other => {
            audit(
                identity,
                ip,
                &Method::POST,
                &format!("/mcp/{tool_name}"),
                other.status_code(),
            );
            Ok(tool_error_text(other.message().to_string()))
        },
    }
}

fn parse_expected_digest(
    args: &Map<String, Value>,
    id: &Value,
) -> std::result::Result<Option<pingap_config::EntryCondition>, JsonRpcFailure>
{
    let Some(raw) = opt_str(args, "expected_digest", id)? else {
        return Ok(None);
    };
    pingap_config::EntryCondition::from_expected_digest(&raw)
        .map(Some)
        .map_err(|e| {
            JsonRpcFailure::ok(
                id.clone(),
                -32602,
                format!("Invalid params: {e}"),
            )
        })
}

async fn tool_preview_config_diff(
    plugin: &AdminServe,
    identity: &Identity,
    ip: &str,
    args: &Map<String, Value>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    let data = req_str(args, "data", id)?;
    match ConfigMutator::mcp(&plugin.manager)
        .with_capabilities(plugin.capabilities())
        .preview_diff(&data)
        .await
    {
        Ok(diff) => {
            audit(
                identity,
                ip,
                &Method::POST,
                "/mcp/preview_config_diff",
                StatusCode::OK,
            );
            Ok(tool_ok_json(
                &serde_json::to_value(&diff).unwrap_or_default(),
            ))
        },
        Err(err) => {
            map_mutation_error(identity, ip, "preview_config_diff", id, err)
        },
    }
}

async fn tool_upsert_config(
    plugin: &AdminServe,
    identity: &Identity,
    ip: &str,
    args: &Map<String, Value>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    let raw_cat = req_str(args, "category", id)?;
    let category = validate_config_category(&raw_cat, false, id)?;
    let name = req_str(args, "name", id)?;
    if category != "basic" && name.trim().is_empty() {
        return Err(JsonRpcFailure::ok(
            id.clone(),
            -32602,
            "Invalid params: 'name' must not be empty",
        ));
    }
    let Some(config_val @ Value::Object(_)) = args.get("config") else {
        return Err(JsonRpcFailure::ok(
            id.clone(),
            -32602,
            "Invalid params: 'config' must be an object",
        ));
    };
    let dry_run = opt_bool(args, "dry_run", id)?;
    let buf = serde_json::to_vec(config_val).map_err(|e| {
        JsonRpcFailure::ok(id.clone(), -32602, format!("Invalid params: {e}"))
    })?;
    let condition = parse_expected_digest(args, id)?;
    match ConfigMutator::mcp(&plugin.manager)
        .with_capabilities(plugin.capabilities())
        .upsert_entry(&category, &name, &buf, condition.as_ref(), dry_run)
        .await
    {
        Ok(UpsertOutcome::Preview(diff)) => {
            audit(
                identity,
                ip,
                &Method::POST,
                "/mcp/upsert_config",
                StatusCode::OK,
            );
            Ok(tool_ok_json(
                &serde_json::to_value(&diff).unwrap_or_default(),
            ))
        },
        Ok(UpsertOutcome::Committed { digest }) => {
            audit(
                identity,
                ip,
                &Method::POST,
                "/mcp/upsert_config",
                StatusCode::NO_CONTENT,
            );
            Ok(tool_ok_json(&json!({
                "saved": true,
                "category": category,
                "name": name,
                "digest": digest,
            })))
        },
        Err(err) => map_mutation_error(identity, ip, "upsert_config", id, err),
    }
}

async fn tool_delete_config(
    plugin: &AdminServe,
    identity: &Identity,
    ip: &str,
    args: &Map<String, Value>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    let raw_cat = req_str(args, "category", id)?;
    let category = validate_config_category(&raw_cat, false, id)?;
    let name = req_str(args, "name", id)?;
    if category != "basic" && name.trim().is_empty() {
        return Err(JsonRpcFailure::ok(
            id.clone(),
            -32602,
            "Invalid params: 'name' must not be empty",
        ));
    }
    let dry_run = opt_bool(args, "dry_run", id)?;
    let condition = parse_expected_digest(args, id)?;
    let effective_name = if category == "basic" && name == "basic" {
        ""
    } else {
        name.as_str()
    };
    match ConfigMutator::mcp(&plugin.manager)
        .with_capabilities(plugin.capabilities())
        .delete_entry(&category, effective_name, condition.as_ref(), dry_run)
        .await
    {
        Ok(DeleteOutcome::Preview(diff)) => {
            audit(
                identity,
                ip,
                &Method::POST,
                "/mcp/delete_config",
                StatusCode::OK,
            );
            Ok(tool_ok_json(
                &serde_json::to_value(&diff).unwrap_or_default(),
            ))
        },
        Ok(DeleteOutcome::Committed) => {
            audit(
                identity,
                ip,
                &Method::POST,
                "/mcp/delete_config",
                StatusCode::NO_CONTENT,
            );
            Ok(tool_ok_json(&json!({
                "deleted": true,
                "category": category,
                "name": name,
            })))
        },
        Err(err) => map_mutation_error(identity, ip, "delete_config", id, err),
    }
}

async fn tool_quick_site(
    plugin: &AdminServe,
    identity: &Identity,
    ip: &str,
    args: &Map<String, Value>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    let bytes = serde_json::to_vec(args).map_err(|e| {
        JsonRpcFailure::ok(id.clone(), -32602, format!("Invalid params: {e}"))
    })?;
    let _: QuickSiteRequest = serde_json::from_slice(&bytes).map_err(|e| {
        JsonRpcFailure::ok(id.clone(), -32602, format!("Invalid params: {e}"))
    })?;
    match ConfigMutator::mcp(&plugin.manager)
        .with_capabilities(plugin.capabilities())
        .create_quick_site(&bytes)
        .await
    {
        Ok(resp) => {
            audit(
                identity,
                ip,
                &Method::POST,
                "/mcp/quick_site",
                StatusCode::CREATED,
            );
            Ok(tool_ok_json(
                &serde_json::to_value(&resp).unwrap_or_default(),
            ))
        },
        Err(err) => map_mutation_error(identity, ip, "quick_site", id, err),
    }
}

async fn tool_apply_plugin_preset(
    plugin: &AdminServe,
    identity: &Identity,
    ip: &str,
    args: &Map<String, Value>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    let clean = pingap_config::strip_json_nulls(Value::Object(args.clone()));
    let _: ApplyPluginPresetRequest = serde_json::from_value(clean.clone())
        .map_err(|e| {
            JsonRpcFailure::ok(
                id.clone(),
                -32602,
                format!("Invalid params: {e}"),
            )
        })?;
    let bytes = serde_json::to_vec(&clean).map_err(|e| {
        JsonRpcFailure::ok(id.clone(), -32602, format!("Invalid params: {e}"))
    })?;
    match ConfigMutator::mcp(&plugin.manager)
        .with_capabilities(plugin.capabilities())
        .apply_plugin_preset(&bytes)
        .await
    {
        Ok(resp) => {
            audit(
                identity,
                ip,
                &Method::POST,
                "/mcp/apply_plugin_preset",
                StatusCode::OK,
            );
            Ok(tool_ok_json(
                &serde_json::to_value(&resp).unwrap_or_default(),
            ))
        },
        Err(err) => {
            map_mutation_error(identity, ip, "apply_plugin_preset", id, err)
        },
    }
}

async fn tool_create_snapshot(
    plugin: &AdminServe,
    identity: &Identity,
    ip: &str,
    args: &Map<String, Value>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    let remark = opt_str(args, "remark", id)?.unwrap_or_default();
    let Some(item) = plugin
        .record_config_snapshot("manual", remark.trim(), false)
        .await
    else {
        audit(
            identity,
            ip,
            &Method::POST,
            "/mcp/create_snapshot",
            StatusCode::BAD_REQUEST,
        );
        return Ok(tool_error_text(
            "no stored configuration available for snapshot",
        ));
    };
    audit(
        identity,
        ip,
        &Method::POST,
        "/mcp/create_snapshot",
        StatusCode::OK,
    );
    Ok(tool_ok_json(
        &serde_json::to_value(&item).unwrap_or_else(|_| json!({})),
    ))
}

async fn tool_purge_cache(
    plugin: &AdminServe,
    identity: &Identity,
    ip: &str,
    args: &Map<String, Value>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    let clear_all = match args.get("clear_all") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(val)) => Some(*val),
        Some(_) => {
            return Err(JsonRpcFailure::ok(
                id.clone(),
                -32602,
                "Invalid params: 'clear_all' must be a boolean",
            ));
        },
    };
    let req = CachePurgeRequest {
        plugin: opt_str(args, "plugin", id)?,
        location: opt_str(args, "location", id)?,
        directory: opt_str(args, "directory", id)?,
        namespace: opt_str(args, "namespace", id)?,
        key: opt_str(args, "key", id)?,
        url: opt_str(args, "url", id)?,
        tag: opt_str(args, "tag", id)?,
        clear_all,
    };
    match execute_cache_purge(&plugin.manager, req).await {
        Ok(val) => {
            audit(
                identity,
                ip,
                &Method::POST,
                "/mcp/purge_cache",
                StatusCode::OK,
            );
            Ok(tool_ok_json(&val))
        },
        Err(err) => {
            audit(
                identity,
                ip,
                &Method::POST,
                "/mcp/purge_cache",
                StatusCode::BAD_REQUEST,
            );
            Ok(tool_error_text(err))
        },
    }
}

async fn tool_clear_traffic(
    identity: &Identity,
    ip: &str,
) -> std::result::Result<Value, JsonRpcFailure> {
    match crate::process::clear_traffic_all() {
        Ok(()) => {
            audit(
                identity,
                ip,
                &Method::POST,
                "/mcp/clear_traffic",
                StatusCode::OK,
            );
            Ok(tool_ok_json(&json!({
                "cleared": true,
                "memory_bytes": pingap_performance::traffic_memory_bytes(),
            })))
        },
        Err(err) => {
            audit(
                identity,
                ip,
                &Method::POST,
                "/mcp/clear_traffic",
                StatusCode::INTERNAL_SERVER_ERROR,
            );
            Ok(tool_error_text(err))
        },
    }
}

async fn tool_restore_snapshot(
    plugin: &AdminServe,
    identity: &Identity,
    ip: &str,
    args: &Map<String, Value>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    let snapshot_id = req_str(args, "snapshot_id", id)?;
    let dry_run = opt_bool(args, "dry_run", id)?;
    match ConfigMutator::mcp(&plugin.manager)
        .with_capabilities(plugin.capabilities())
        .restore_snapshot(&snapshot_id, dry_run)
        .await
    {
        Ok(SnapshotRestoreOutcome::Preview(diff)) => {
            audit(
                identity,
                ip,
                &Method::POST,
                "/mcp/restore_snapshot",
                StatusCode::OK,
            );
            Ok(tool_ok_json(
                &serde_json::to_value(&diff).unwrap_or_default(),
            ))
        },
        Ok(SnapshotRestoreOutcome::Committed { snapshot }) => {
            audit(
                identity,
                ip,
                &Method::POST,
                "/mcp/restore_snapshot",
                StatusCode::NO_CONTENT,
            );
            Ok(tool_ok_json(&json!({
                "restored": true,
                "snapshot_id": snapshot.id,
                "hash": snapshot.hash,
                "source": snapshot.source,
                "remark": snapshot.remark,
            })))
        },
        Err(MutationError::Internal(msg)) => {
            Err(JsonRpcFailure::ok(id.clone(), -32603, msg))
        },
        Err(err) => {
            map_mutation_error(identity, ip, "restore_snapshot", id, err)
        },
    }
}
