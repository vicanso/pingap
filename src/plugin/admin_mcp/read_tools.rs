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

//! Read-only MCP tool handlers and `pingap://schema/*` / status resource
//! readers.

use super::super::admin::{
    AdminServe, Identity, admin_traffic_snapshot, certificates_json,
    config_error_response, convert_config_from_bytes,
    recent_events_from_params, upstreams_status_json,
};
use super::super::admin_cache::{
    CacheLookupRequest, cache_status_json, execute_cache_lookup,
};
use super::protocol::{
    JsonRpcFailure, error_to_jsonrpc, opt_bool, opt_str, parse_response_json,
    req_str, response_error_message, tool_error_text, tool_ok_json,
    validate_config_category,
};
use http::{StatusCode, header};
use pingap_core::HttpResponse;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

const SCHEMA_URI_PREFIX: &str = "pingap://schema/";

pub(super) async fn call_read_tool(
    plugin: &AdminServe,
    identity: &Identity,
    name: &str,
    args: Map<String, Value>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    match name {
        "get_basic" => {
            let val = plugin
                .basic_info_json(identity.read_only)
                .await
                .map_err(|e| error_to_jsonrpc(id, &e))?;
            Ok(tool_ok_json(&val))
        },
        "get_config" => {
            tool_get_config(plugin, identity.read_only, &args, id).await
        },
        "get_traffic" => {
            let raw_window = opt_str(&args, "window", id)?;
            let Some(window) =
                pingap_performance::TrafficWindow::parse(raw_window.as_deref())
            else {
                return Err(JsonRpcFailure::ok(
                    id.clone(),
                    -32602,
                    "Invalid params: 'window' must be one of 15m, 1h, 24h, 7d",
                ));
            };
            let val = serde_json::to_value(admin_traffic_snapshot(window))
                .unwrap_or_else(|_| json!({}));
            Ok(tool_ok_json(&val))
        },
        "list_certificates" => {
            let certs = plugin.runtime().map(|rt| rt.certificate_provider());
            Ok(tool_ok_json(&certificates_json(certs.as_deref())))
        },
        "get_recent_events" => tool_get_recent_events(&args, id),
        "get_recent_requests" => {
            tool_get_recent_requests(&args, identity.read_only, id)
        },
        "list_banned_ips" => Ok(tool_ok_json(&json!({
            "bans": pingap_core::list_active_bans()
        }))),
        "simulate_route_match" => {
            tool_simulate_route_match(plugin, &args, id).await
        },
        "convert_config" => tool_convert_config(&args, id),
        "list_snapshots" => {
            let snapshots =
                plugin.list_config_snapshots(identity.read_only).await;
            Ok(tool_ok_json(&json!({ "snapshots": snapshots })))
        },
        "get_upstreams_status" => {
            let ups = plugin.runtime().map(|rt| rt.upstream_provider());
            Ok(tool_ok_json(&upstreams_status_json(ups.as_deref())))
        },
        "get_cache_status" => {
            Ok(tool_ok_json(&cache_status_json(&plugin.manager)))
        },
        "lookup_cache" => {
            tool_lookup_cache(plugin, identity.read_only, &args, id).await
        },
        "get_config_history" => {
            tool_get_config_history(plugin, identity.read_only, &args, id).await
        },
        _ => Err(JsonRpcFailure::ok(
            id.clone(),
            -32602,
            format!("Unknown tool: {name}"),
        )),
    }
}

fn category_section_key(category: &str) -> &str {
    match category {
        "basic" => "basic",
        "server" => "servers",
        "stream" => "streams",
        "location" => "locations",
        "upstream" => "upstreams",
        "plugin" => "plugins",
        "certificate" => "certificates",
        "storage" => "storages",
        other => other,
    }
}

fn response_etag(resp: &HttpResponse) -> Option<String> {
    resp.headers.as_ref()?.iter().find_map(|(k, v)| {
        k.as_str()
            .eq_ignore_ascii_case(header::ETAG.as_str())
            .then(|| v.to_str().ok().map(|s| s.trim_matches('"').to_string()))
            .flatten()
    })
}

async fn tool_get_config(
    plugin: &AdminServe,
    read_only: bool,
    args: &Map<String, Value>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    let raw_cat = req_str(args, "category", id)?;
    let category = validate_config_category(&raw_cat, true, id)?;
    let name = opt_str(args, "name", id)?;
    let include_digests = opt_bool(args, "include_digests", id)?;
    if let Some(entry_name) = name {
        if category == "full" {
            return Err(JsonRpcFailure::ok(
                id.clone(),
                -32602,
                "Invalid params: 'name' is not supported when category is 'full'",
            ));
        }
        if category != "basic" && entry_name.trim().is_empty() {
            return Err(JsonRpcFailure::ok(
                id.clone(),
                -32602,
                "Invalid params: 'name' must not be empty",
            ));
        }
        let query_name = if category == "basic" && entry_name.trim().is_empty()
        {
            "basic"
        } else {
            entry_name.as_str()
        };
        let resp = match plugin
            .get_config_entry(&category, query_name, read_only)
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                let err_resp = config_error_response(&err);
                return Ok(tool_error_text(response_error_message(&err_resp)));
            },
        };
        if resp.status == StatusCode::NOT_FOUND {
            return Ok(tool_ok_json(&json!({
                "category": category,
                "name": entry_name,
                "exists": false,
                "config": Value::Null,
                "digest": Value::Null,
            })));
        }
        return Ok(tool_ok_json(&json!({
            "category": category,
            "name": query_name,
            "exists": true,
            "config": parse_response_json(&resp),
            "digest": response_etag(&resp),
        })));
    }
    if include_digests && category != "full" {
        let resp = match plugin.get_config("toml", read_only).await {
            Ok(resp) => resp,
            Err(err) => {
                let err_resp = config_error_response(&err);
                return Ok(tool_error_text(response_error_message(&err_resp)));
            },
        };
        let full = parse_response_json(&resp);
        let section = category_section_key(&category);
        return Ok(tool_ok_json(&json!({
            "config": full.get(section).cloned().unwrap_or_else(|| json!({})),
            "digests": full["digests"].get(section).cloned().unwrap_or(Value::Null),
        })));
    }
    let resp = match plugin.get_config(&category, read_only).await {
        Ok(resp) => resp,
        Err(err) => {
            let err_resp = config_error_response(&err);
            return Ok(tool_error_text(response_error_message(&err_resp)));
        },
    };
    let mut val = parse_response_json(&resp);
    if category == "basic" {
        val = val.get("basic").cloned().unwrap_or_else(|| json!({}));
    } else if category == "storage" {
        val = val.get("storages").cloned().unwrap_or_else(|| json!({}));
    }
    Ok(tool_ok_json(&val))
}

fn tool_get_recent_events(
    args: &Map<String, Value>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    let kind = opt_str(args, "kind", id)?;
    let limit = match args.get("limit") {
        None | Some(Value::Null) => None,
        Some(Value::Number(num)) => {
            let Some(val) = num.as_u64() else {
                return Err(JsonRpcFailure::ok(
                    id.clone(),
                    -32602,
                    "Invalid params: 'limit' must be a positive integer",
                ));
            };
            Some(val as usize)
        },
        Some(_) => {
            return Err(JsonRpcFailure::ok(
                id.clone(),
                -32602,
                "Invalid params: 'limit' must be an integer",
            ));
        },
    };
    match recent_events_from_params(kind.as_deref(), limit) {
        Ok(resp) => Ok(tool_ok_json(&parse_response_json(&resp))),
        Err(err) => {
            let err_resp = config_error_response(&err);
            Ok(tool_error_text(response_error_message(&err_resp)))
        },
    }
}

fn parse_live_requests_limit(
    args: &Map<String, Value>,
    id: &Value,
) -> std::result::Result<usize, JsonRpcFailure> {
    match args.get("limit") {
        None | Some(Value::Null) => Ok(100),
        Some(Value::Number(num)) => {
            let Some(val) = num.as_u64() else {
                return Err(JsonRpcFailure::ok(
                    id.clone(),
                    -32602,
                    "Invalid params: 'limit' must be a positive integer",
                ));
            };
            Ok((val as usize).clamp(1, pingap_core::MAX_LIVE_REQUESTS))
        },
        Some(_) => Err(JsonRpcFailure::ok(
            id.clone(),
            -32602,
            "Invalid params: 'limit' must be an integer",
        )),
    }
}

fn parse_live_requests_lease(
    args: &Map<String, Value>,
    id: &Value,
) -> std::result::Result<u64, JsonRpcFailure> {
    match args.get("lease_secs") {
        None | Some(Value::Null) => Ok(15),
        Some(Value::Number(num)) => {
            let Some(val) = num.as_u64() else {
                return Err(JsonRpcFailure::ok(
                    id.clone(),
                    -32602,
                    "Invalid params: 'lease_secs' must be a non-negative integer",
                ));
            };
            Ok(val.clamp(0, 30))
        },
        Some(_) => Err(JsonRpcFailure::ok(
            id.clone(),
            -32602,
            "Invalid params: 'lease_secs' must be an integer",
        )),
    }
}

fn opt_trimmed_str(
    args: &Map<String, Value>,
    key: &str,
    id: &Value,
) -> std::result::Result<Option<String>, JsonRpcFailure> {
    Ok(opt_str(args, key, id)?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty()))
}

fn tool_get_recent_requests(
    args: &Map<String, Value>,
    read_only: bool,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    let lease_secs = parse_live_requests_lease(args, id)?;
    pingap_core::touch_live_tail_lease(lease_secs);
    let filter = pingap_core::LiveRequestFilter {
        host: opt_trimmed_str(args, "host", id)?,
        status: opt_trimmed_str(args, "status", id)?,
        path_prefix: opt_trimmed_str(args, "path_prefix", id)?,
        location: opt_trimmed_str(args, "location", id)?,
        method: opt_trimmed_str(args, "method", id)?,
        limit: parse_live_requests_limit(args, id)?,
    };
    let requests: Vec<_> = pingap_core::query_live_requests(&filter)
        .into_iter()
        .map(|mut entry| {
            if read_only {
                entry.uri = pingap_config::mask_uri_query_secrets(&entry.uri);
            }
            entry
        })
        .collect();
    Ok(tool_ok_json(&json!({
        "active": pingap_core::is_live_tail_active(),
        "sample_rate": pingap_core::live_tail_sample_rate(),
        "requests": requests,
    })))
}

async fn tool_simulate_route_match(
    plugin: &AdminServe,
    args: &Map<String, Value>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    let _ = req_str(args, "path", id)?;
    let bytes = serde_json::to_vec(args).map_err(|e| {
        JsonRpcFailure::ok(id.clone(), -32602, format!("Invalid params: {e}"))
    })?;
    match plugin.simulate_route_match_from_bytes(&bytes).await {
        Ok(resp) => Ok(tool_ok_json(&parse_response_json(&resp))),
        Err(err) => {
            let err_resp = config_error_response(&err);
            Ok(tool_error_text(response_error_message(&err_resp)))
        },
    }
}

fn tool_convert_config(
    args: &Map<String, Value>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    let format = req_str(args, "format", id)?;
    let content = req_str(args, "content", id)?;
    let payload = json!({ "format": format, "content": content });
    let bytes = serde_json::to_vec(&payload).map_err(|e| {
        JsonRpcFailure::ok(id.clone(), -32602, format!("Invalid params: {e}"))
    })?;
    match convert_config_from_bytes(&bytes) {
        Ok(resp) => Ok(tool_ok_json(&parse_response_json(&resp))),
        Err(err) => {
            let err_resp = config_error_response(&err);
            Ok(tool_error_text(response_error_message(&err_resp)))
        },
    }
}

async fn tool_get_config_history(
    plugin: &AdminServe,
    read_only: bool,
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
    let effective_name = if category == "basic" && name == "basic" {
        ""
    } else {
        name.as_str()
    };
    match plugin
        .config_history_json(&category, effective_name, read_only)
        .await
    {
        Ok(val) => Ok(tool_ok_json(&val)),
        Err(err) => {
            let err_resp = config_error_response(&err);
            Ok(tool_error_text(response_error_message(&err_resp)))
        },
    }
}

async fn tool_lookup_cache(
    plugin: &AdminServe,
    read_only: bool,
    args: &Map<String, Value>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    let headers = match args.get("headers") {
        None | Some(Value::Null) => None,
        Some(Value::Object(map)) => {
            let mut parsed = BTreeMap::new();
            for (k, v) in map {
                let Some(val) = v.as_str() else {
                    return Err(JsonRpcFailure::ok(
                        id.clone(),
                        -32602,
                        format!(
                            "Invalid params: headers['{k}'] must be a string"
                        ),
                    ));
                };
                parsed.insert(k.clone(), val.to_string());
            }
            Some(parsed)
        },
        Some(_) => {
            return Err(JsonRpcFailure::ok(
                id.clone(),
                -32602,
                "Invalid params: 'headers' must be an object",
            ));
        },
    };
    let req = CacheLookupRequest {
        plugin: opt_str(args, "plugin", id)?,
        location: opt_str(args, "location", id)?,
        directory: opt_str(args, "directory", id)?,
        namespace: opt_str(args, "namespace", id)?,
        method: opt_str(args, "method", id)?,
        url: opt_str(args, "url", id)?,
        key: opt_str(args, "key", id)?,
        headers,
    };
    match execute_cache_lookup(&plugin.manager, req, read_only).await {
        Ok(val) => Ok(tool_ok_json(&val)),
        Err(err) => Ok(tool_error_text(err)),
    }
}

pub(super) async fn handle_resources_read(
    plugin: &AdminServe,
    read_only: bool,
    params: Option<Value>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    let Some(Value::Object(obj)) = params else {
        return Err(JsonRpcFailure::ok(
            id.clone(),
            -32602,
            "Invalid params: expected object with 'uri'",
        ));
    };
    let Some(uri) = obj.get("uri").and_then(Value::as_str) else {
        return Err(JsonRpcFailure::ok(
            id.clone(),
            -32602,
            "Invalid params: missing string 'uri'",
        ));
    };
    let (mime_type, text) = match uri {
        "pingap://basic" => {
            let val = plugin
                .basic_info_json(read_only)
                .await
                .map_err(|e| error_to_jsonrpc(id, &e))?;
            (
                "application/json",
                serde_json::to_string_pretty(&val).unwrap_or_default(),
            )
        },
        "pingap://config/full" => {
            let resp = plugin
                .get_config("full", read_only)
                .await
                .map_err(|e| error_to_jsonrpc(id, &e))?;
            let val = parse_response_json(&resp);
            let text = val
                .get("full")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            ("application/toml", text)
        },
        "pingap://traffic" => (
            "application/json",
            serde_json::to_string_pretty(&admin_traffic_snapshot(
                pingap_performance::TrafficWindow::FifteenMinutes,
            ))
            .unwrap_or_default(),
        ),
        "pingap://certificates" => {
            let certs = plugin.runtime().map(|rt| rt.certificate_provider());
            (
                "application/json",
                serde_json::to_string_pretty(&certificates_json(
                    certs.as_deref(),
                ))
                .unwrap_or_default(),
            )
        },
        _ => return read_schema_resource(uri, id),
    };
    Ok(json!({
        "contents": [{
            "uri": uri,
            "mimeType": mime_type,
            "text": text,
        }]
    }))
}

fn field_schema_json(spec: &pingap_config::PluginFieldSpec) -> Value {
    let mut obj = json!({
        "name": spec.name,
        "type": spec.field_type.type_name(),
        "is_list": spec.field_type.is_list(),
        "secret": spec.is_secret(),
    });
    if let Some(table_fields) = spec.field_type.table_fields() {
        let nested: Vec<Value> =
            table_fields.iter().map(field_schema_json).collect();
        obj["fields"] = json!(nested);
    }
    obj
}

fn plugin_schema_json(
    schema: &pingap_config::PluginSchema,
    supported: &[String],
) -> Value {
    let fields: Vec<Value> =
        schema.all_fields().map(field_schema_json).collect();
    let allowed_steps: Vec<String> = schema
        .allowed_steps
        .iter()
        .map(ToString::to_string)
        .collect();
    let available = supported.iter().any(|name| name == schema.category);
    json!({
        "category": schema.category,
        "default_step": schema.default_step.to_string(),
        "allowed_steps": allowed_steps,
        "feature": schema.feature,
        "available": available,
        "keys": schema.known_keys(),
        "fields": fields,
    })
}

fn read_plugin_schema_resource(
    uri: &str,
    plugin_category: Option<&str>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    let supported = super::super::plugin_factory().supported_plugins();
    let body = match plugin_category {
        None => {
            let schemas: Vec<Value> = pingap_config::all_plugin_schemas()
                .iter()
                .map(|schema| plugin_schema_json(schema, &supported))
                .collect();
            json!({
                "category": "plugin",
                "count": schemas.len(),
                "plugins": schemas,
            })
        },
        Some(subpath) => {
            let normalized = subpath.trim().to_ascii_lowercase();
            let Some(schema) = pingap_config::plugin_schema(&normalized) else {
                return Err(JsonRpcFailure::ok(
                    id.clone(),
                    -32002,
                    format!("Unknown plugin schema category: {subpath}"),
                ));
            };
            plugin_schema_json(&schema, &supported)
        },
    };
    let text = serde_json::to_string_pretty(&body).unwrap_or_default();
    Ok(json!({
        "contents": [{
            "uri": uri,
            "mimeType": "application/json",
            "text": text,
        }]
    }))
}

fn read_schema_resource(
    uri: &str,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    let Some(category) = uri.strip_prefix(SCHEMA_URI_PREFIX) else {
        return Err(JsonRpcFailure::ok(
            id.clone(),
            -32002,
            format!("Resource not found: {uri}"),
        ));
    };
    if category.eq_ignore_ascii_case("plugin") {
        return read_plugin_schema_resource(uri, None, id);
    }
    if let Some((prefix, plugin_cat)) = category.split_once('/')
        && prefix.eq_ignore_ascii_case("plugin")
    {
        return read_plugin_schema_resource(uri, Some(plugin_cat), id);
    }
    let Some(keys) = pingap_config::known_keys_for_category(category) else {
        return Err(JsonRpcFailure::ok(
            id.clone(),
            -32002,
            format!("Unknown schema category: {category}"),
        ));
    };
    let text = serde_json::to_string_pretty(&json!({
        "category": category.trim().to_ascii_lowercase(),
        "keys": keys,
    }))
    .unwrap_or_default();
    Ok(json!({
        "contents": [{
            "uri": uri,
            "mimeType": "application/json",
            "text": text,
        }]
    }))
}
