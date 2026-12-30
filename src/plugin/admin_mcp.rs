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

//! Stateless MCP Streamable HTTP endpoint (`POST <admin_path>/api/mcp`) for
//! inspecting and managing Pingap configuration with explicit opt-in and
//! admin-plugin / restart safety boundaries.

use super::admin::{
    AdminServe, Identity, admin_traffic_snapshot, audit, certificates_json,
    config_error_response, convert_config_from_bytes, get_request_body,
    recent_events_from_params, upstreams_status_json,
};
use super::admin_cache::{
    CacheLookupRequest, CachePurgeRequest, cache_status_json,
    execute_cache_lookup, execute_cache_purge,
};
use super::config_mutation::{
    ApplyPluginPresetRequest, ConfigMutator, DeleteOutcome, MutationError,
    QuickSiteRequest, SnapshotRestoreOutcome, UpsertOutcome,
    conflict_json_value,
};
use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode, header};
use pingap_core::HttpResponse;
use pingora::proxy::Session;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const SCHEMA_URI_PREFIX: &str = "pingap://schema/";

const READ_TOOLS: [&str; 14] = [
    "get_basic",
    "get_config",
    "get_traffic",
    "list_certificates",
    "get_recent_events",
    "get_recent_requests",
    "list_banned_ips",
    "simulate_route_match",
    "convert_config",
    "list_snapshots",
    "get_config_history",
    "get_upstreams_status",
    "get_cache_status",
    "lookup_cache",
];

const WRITE_TOOLS: [&str; 9] = [
    "preview_config_diff",
    "upsert_config",
    "delete_config",
    "quick_site",
    "apply_plugin_preset",
    "create_snapshot",
    "restore_snapshot",
    "purge_cache",
    "clear_traffic",
];

const CONFIG_CATEGORIES: [&str; 8] = [
    "basic",
    "server",
    "stream",
    "location",
    "upstream",
    "plugin",
    "certificate",
    "storage",
];

struct JsonRpcRequest {
    id: Option<Value>,
    method: String,
    params: Option<Value>,
}

struct JsonRpcFailure {
    status: StatusCode,
    id: Value,
    code: i64,
    message: String,
}

impl JsonRpcFailure {
    fn bad_request(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            id,
            code,
            message: message.into(),
        }
    }

    fn ok(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::OK,
            id,
            code,
            message: message.into(),
        }
    }

    fn into_response(self) -> HttpResponse {
        jsonrpc_error_http(self.status, self.id, self.code, &self.message)
    }
}

fn jsonrpc_http(status: StatusCode, payload: &Value) -> HttpResponse {
    HttpResponse::try_from_json_status(payload, status)
        .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail"))
}

fn jsonrpc_result_http(id: Value, result: Value) -> HttpResponse {
    jsonrpc_http(
        StatusCode::OK,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        }),
    )
}

fn jsonrpc_error_http(
    status: StatusCode,
    id: Value,
    code: i64,
    message: &str,
) -> HttpResponse {
    jsonrpc_http(
        status,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": message,
            },
        }),
    )
}

fn accepted_empty() -> HttpResponse {
    HttpResponse {
        status: StatusCode::ACCEPTED,
        headers: Some(vec![(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )]),
        body: Bytes::new(),
        ..Default::default()
    }
}

fn is_valid_jsonrpc_id(value: &Value) -> bool {
    matches!(value, Value::String(_) | Value::Number(_))
}

fn parse_jsonrpc_request(
    raw: Value,
) -> std::result::Result<JsonRpcRequest, JsonRpcFailure> {
    let Value::Object(mut obj) = raw else {
        return Err(JsonRpcFailure::bad_request(
            Value::Null,
            -32600,
            "Invalid Request: expected JSON object",
        ));
    };
    let id = obj.remove("id");
    let err_id = id
        .as_ref()
        .filter(|v| is_valid_jsonrpc_id(v))
        .cloned()
        .unwrap_or(Value::Null);

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(JsonRpcFailure::bad_request(
            err_id,
            -32600,
            "Invalid Request: jsonrpc must be \"2.0\"",
        ));
    }
    let Some(method) = obj
        .get("method")
        .and_then(Value::as_str)
        .filter(|m| !m.is_empty())
        .map(str::to_string)
    else {
        return Err(JsonRpcFailure::bad_request(
            err_id,
            -32600,
            "Invalid Request: missing method",
        ));
    };
    if let Some(id_val) = &id
        && !is_valid_jsonrpc_id(id_val)
    {
        return Err(JsonRpcFailure::bad_request(
            Value::Null,
            -32600,
            "Invalid Request: id must be a string or number",
        ));
    }
    let params = match obj.remove("params") {
        None | Some(Value::Null) => None,
        Some(v @ (Value::Object(_) | Value::Array(_))) => Some(v),
        Some(_) => {
            return Err(JsonRpcFailure::bad_request(
                err_id,
                -32600,
                "Invalid Request: params must be an object or array",
            ));
        },
    };
    Ok(JsonRpcRequest { id, method, params })
}

pub(super) async fn handle_mcp_request(
    plugin: &AdminServe,
    session: &mut Session,
    identity: &Identity,
    ip: &str,
) -> pingora::Result<HttpResponse> {
    let buf = match get_request_body(session).await {
        Ok(buf) => buf,
        Err(err) => return Ok(config_error_response(&err)),
    };
    let raw: Value = match serde_json::from_slice(&buf) {
        Ok(value) => value,
        Err(err) => {
            return Ok(JsonRpcFailure::bad_request(
                Value::Null,
                -32700,
                format!("Parse error: {err}"),
            )
            .into_response());
        },
    };
    let req = match parse_jsonrpc_request(raw) {
        Ok(req) => req,
        Err(failure) => return Ok(failure.into_response()),
    };
    let Some(id) = req.id else {
        return Ok(accepted_empty());
    };
    let resp = match Box::pin(dispatch_method(
        plugin,
        identity,
        ip,
        &req.method,
        req.params,
        &id,
    ))
    .await
    {
        Ok(result) => jsonrpc_result_http(id, result),
        Err(failure) => failure.into_response(),
    };
    Ok(resp)
}

async fn dispatch_method(
    plugin: &AdminServe,
    identity: &Identity,
    ip: &str,
    method: &str,
    params: Option<Value>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    match method {
        "initialize" => Ok(initialize_result()),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({
            "tools": tool_definitions(identity.read_only),
        })),
        "tools/call" => {
            handle_tools_call(plugin, identity, ip, params, id).await
        },
        "resources/list" => Ok(json!({
            "resources": static_resources(),
        })),
        "resources/templates/list" => Ok(json!({
            "resourceTemplates": resource_templates(),
        })),
        "resources/read" => {
            handle_resources_read(plugin, identity.read_only, params, id).await
        },
        _ => Err(JsonRpcFailure::ok(
            id.clone(),
            -32601,
            format!("Method not found: {method}"),
        )),
    }
}

fn initialize_result() -> Value {
    json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "capabilities": {
            "tools": { "listChanged": false },
            "resources": { "subscribe": false, "listChanged": false },
        },
        "serverInfo": {
            "name": "pingap-admin",
            "version": pingap_util::get_pkg_version(),
        },
        "instructions": "Manage Pingap proxy configuration via MCP. Preview changes with preview_config_diff or dry_run: true before mutating. Entries with category \"admin\" cannot be created, modified, or deleted via MCP, and server restarts are not exposed via MCP.",
    })
}

fn tool_annotations(
    read_only: bool,
    destructive: bool,
    idempotent: bool,
) -> Value {
    json!({
        "readOnlyHint": read_only,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": false,
    })
}

fn tool_def(
    name: &str,
    description: &str,
    input_schema: Value,
    annotations: Value,
) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
        "annotations": annotations,
    })
}

fn empty_object_schema() -> Value {
    json!({
        "type": "object",
        "properties": {},
        "additionalProperties": false,
    })
}

fn read_only_tool_definitions() -> Vec<Value> {
    let ro_idem = tool_annotations(true, false, true);
    vec![
        tool_def(
            "get_basic",
            "Read Pingap process info, enabled features, supported plugins, upstream health summary, and runtime counters.",
            empty_object_schema(),
            ro_idem.clone(),
        ),
        tool_def(
            "get_config",
            "Read Pingap configuration for one category, a single named entry (with its Entry Digest), or 'full' (rendered TOML/HCL/KDL). Secrets are masked for read-only credentials.",
            json!({
                "type": "object",
                "properties": {
                    "category": {
                        "type": "string",
                        "enum": ["basic", "server", "stream", "location", "upstream", "plugin", "certificate", "storage", "full"]
                    },
                    "name": {
                        "type": "string",
                        "description": "Optional single entry name to inspect along with its canonical Entry Digest."
                    },
                    "include_digests": {
                        "type": "boolean",
                        "description": "When true (and name is omitted), wraps the category config with per-entry digests as { config, digests }."
                    }
                },
                "required": ["category"],
                "additionalProperties": false
            }),
            ro_idem.clone(),
        ),
        tool_def(
            "get_traffic",
            "Read in-memory traffic analytics over a window ('15m', '1h', '24h', or '7d'): global series, per-host/location/upstream breakdowns, stream summaries, memory footprint, and persistence status.",
            json!({
                "type": "object",
                "properties": {
                    "window": {
                        "type": "string",
                        "enum": ["15m", "1h", "24h", "7d"],
                        "description": "Time window to query (default: '15m')."
                    }
                },
                "additionalProperties": false
            }),
            ro_idem.clone(),
        ),
        tool_def(
            "list_certificates",
            "List loaded TLS certificate metadata (domains, ACME provider, validity window, issuer, OCSP status, renewal days) without private keys or raw PEM bodies.",
            empty_object_schema(),
            ro_idem.clone(),
        ),
        tool_def(
            "get_recent_events",
            "Read recent in-memory diagnostic events (5xx, slow, stream_error, dry_run, reload_fail).",
            json!({
                "type": "object",
                "properties": {
                    "kind": {
                        "type": "string",
                        "enum": ["all", "5xx", "slow", "stream_error", "dry_run", "reload_fail"]
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 200
                    }
                },
                "additionalProperties": false
            }),
            ro_idem.clone(),
        ),
        tool_def(
            "get_recent_requests",
            "Query recent sampled live requests from the in-memory live tail ring buffer.",
            json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string" },
                    "status": { "type": "string" },
                    "path_prefix": { "type": "string" },
                    "location": { "type": "string" },
                    "method": { "type": "string" },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": pingap_core::MAX_LIVE_REQUESTS
                    },
                    "lease_secs": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 30
                    }
                },
                "additionalProperties": false
            }),
            ro_idem.clone(),
        ),
        tool_def(
            "list_banned_ips",
            "List currently active automatic and manual IP bans in the in-memory auto-ban store.",
            empty_object_schema(),
            ro_idem.clone(),
        ),
        tool_def(
            "simulate_route_match",
            "Simulate HTTP route matching without side effects and return matched location, plugin chain, rewritten URI, and candidate evaluation reasons.",
            json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string" },
                    "path": { "type": "string" },
                    "method": { "type": "string" },
                    "server": { "type": "string" },
                    "headers": {
                        "type": "object",
                        "additionalProperties": { "type": "string" }
                    },
                    "query": { "type": "string" },
                    "cookies": { "type": "string" }
                },
                "required": ["path"],
                "additionalProperties": false
            }),
            ro_idem.clone(),
        ),
        tool_def(
            "convert_config",
            "Convert an Nginx configuration or Caddyfile snippet into Pingap TOML and conversion warnings.",
            json!({
                "type": "object",
                "properties": {
                    "format": {
                        "type": "string",
                        "enum": ["nginx", "caddy"]
                    },
                    "content": { "type": "string" }
                },
                "required": ["format", "content"],
                "additionalProperties": false
            }),
            ro_idem.clone(),
        ),
        tool_def(
            "list_snapshots",
            "List up to 20 recent full-config snapshots (persisted on disk/etcd when supported). Secrets in TOML are masked for read-only credentials.",
            empty_object_schema(),
            ro_idem.clone(),
        ),
        tool_def(
            "get_upstreams_status",
            "Read live per-upstream healthy/total backend counts alongside per-backend address health, circuit-breaker state, and sliding-window request/failure stats.",
            empty_object_schema(),
            ro_idem.clone(),
        ),
        tool_def(
            "get_cache_status",
            "Read live HTTP cache backend status (capacity, disk usage, phase hit/miss/stale/revalidate/bypass counters, hit rate, meta-index size, and mounted cache plugins/locations).",
            empty_object_schema(),
            ro_idem.clone(),
        ),
        tool_def(
            "lookup_cache",
            "Inspect cached HTTP response metadata (headers, status, TTL/freshness, tags, body byte size, storage tier, and slice manifest) by URL or raw key without side effects.",
            json!({
                "type": "object",
                "properties": {
                    "plugin": { "type": "string" },
                    "location": { "type": "string" },
                    "directory": { "type": "string" },
                    "namespace": { "type": "string" },
                    "method": { "type": "string", "enum": ["GET", "HEAD"] },
                    "url": { "type": "string" },
                    "key": { "type": "string" },
                    "headers": {
                        "type": "object",
                        "additionalProperties": { "type": "string" }
                    }
                },
                "additionalProperties": false
            }),
            ro_idem.clone(),
        ),
        tool_def(
            "get_config_history",
            "Read previous saved versions of a configuration entry when the storage backend supports history.",
            json!({
                "type": "object",
                "properties": {
                    "category": {
                        "type": "string",
                        "enum": CONFIG_CATEGORIES
                    },
                    "name": { "type": "string" }
                },
                "required": ["category", "name"],
                "additionalProperties": false
            }),
            ro_idem,
        ),
    ]
}

fn write_tool_definitions() -> Vec<Value> {
    vec![
        tool_def(
            "preview_config_diff",
            "Validate a candidate full configuration (TOML, HCL, or KDL) without saving and return diff, restart_required, and left_for_restart.",
            json!({
                "type": "object",
                "properties": {
                    "data": { "type": "string" }
                },
                "required": ["data"],
                "additionalProperties": false
            }),
            tool_annotations(true, false, true),
        ),
        tool_def(
            "upsert_config",
            "Create or update a configuration entry. Pass dry_run: true to preview diff without saving, or optional expected_digest ('<digest>', '' for create-only, '*' for update-only) for Entry Digest optimistic concurrency. Cannot create or modify admin plugins.",
            json!({
                "type": "object",
                "properties": {
                    "category": {
                        "type": "string",
                        "enum": CONFIG_CATEGORIES
                    },
                    "name": { "type": "string" },
                    "config": { "type": "object" },
                    "dry_run": { "type": "boolean" },
                    "expected_digest": { "type": "string" }
                },
                "required": ["category", "name", "config"],
                "additionalProperties": false
            }),
            tool_annotations(false, false, true),
        ),
        tool_def(
            "delete_config",
            "Delete a configuration entry after checking references. Pass dry_run: true to validate without saving, or optional expected_digest for Entry Digest optimistic concurrency. Cannot delete admin plugins.",
            json!({
                "type": "object",
                "properties": {
                    "category": {
                        "type": "string",
                        "enum": CONFIG_CATEGORIES
                    },
                    "name": { "type": "string" },
                    "dry_run": { "type": "boolean" },
                    "expected_digest": { "type": "string" }
                },
                "required": ["category", "name"],
                "additionalProperties": false
            }),
            tool_annotations(false, true, true),
        ),
        tool_def(
            "quick_site",
            "Atomically create a full site (upstream, location, optional TLS cert/plugins, and server binding).",
            json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "domains": { "type": "array", "items": { "type": "string" } },
                    "upstreams": { "type": "array", "items": { "type": "string" } },
                    "path": { "type": "string" },
                    "addr": { "type": "string" },
                    "existing_server": { "type": "string" },
                    "tls_mode": { "type": "string", "enum": ["none", "acme", "local_ca", "custom"] },
                    "tls_cert": { "type": "string" },
                    "tls_key": { "type": "string" },
                    "enable_reverse_proxy_headers": { "type": "boolean" },
                    "enable_compression": { "type": "boolean" },
                    "enable_security_headers": { "type": "boolean" }
                },
                "required": ["name", "upstreams"],
                "additionalProperties": false
            }),
            tool_annotations(false, false, false),
        ),
        tool_def(
            "apply_plugin_preset",
            "Atomically create/reuse plugins, optionally save a plugin_preset template, and attach plugins to locations. Cannot target admin plugins.",
            json!({
                "type": "object",
                "properties": {
                    "save_preset_name": { "type": "string" },
                    "save_preset_description": { "type": "string" },
                    "plugins": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": { "type": "string" },
                                "config": { "type": "object" }
                            },
                            "required": ["name", "config"]
                        }
                    },
                    "plugin_names": { "type": "array", "items": { "type": "string" } },
                    "locations": { "type": "array", "items": { "type": "string" } },
                    "position": { "type": "string", "enum": ["prepend", "append"] },
                    "overwrite_plugins": { "type": "boolean" }
                },
                "additionalProperties": false
            }),
            tool_annotations(false, false, false),
        ),
        tool_def(
            "create_snapshot",
            "Capture a manual full-config snapshot (persisted on file/etcd storage when supported) with an optional remark.",
            json!({
                "type": "object",
                "properties": {
                    "remark": { "type": "string" }
                },
                "additionalProperties": false
            }),
            tool_annotations(false, false, false),
        ),
        tool_def(
            "restore_snapshot",
            "Restore stored configuration to an earlier snapshot ID. Pass dry_run: true to preview diff without saving. Cannot alter admin plugins.",
            json!({
                "type": "object",
                "properties": {
                    "snapshot_id": { "type": "string" },
                    "dry_run": { "type": "boolean" }
                },
                "required": ["snapshot_id"],
                "additionalProperties": false
            }),
            tool_annotations(false, true, true),
        ),
        tool_def(
            "purge_cache",
            "Purge cached HTTP responses by url/key, cache-tag, namespace, or clear_all (with optional plugin/location context) and broadcast cluster invalidation.",
            json!({
                "type": "object",
                "properties": {
                    "plugin": { "type": "string" },
                    "location": { "type": "string" },
                    "directory": { "type": "string" },
                    "namespace": { "type": "string" },
                    "key": { "type": "string" },
                    "url": { "type": "string" },
                    "tag": { "type": "string" },
                    "clear_all": { "type": "boolean" }
                },
                "additionalProperties": false
            }),
            tool_annotations(false, true, false),
        ),
        tool_def(
            "clear_traffic",
            "Clear all in-memory multi-window traffic analytics buckets and delete persisted traffic snapshot files.",
            empty_object_schema(),
            tool_annotations(false, true, false),
        ),
    ]
}

fn tool_definitions(read_only: bool) -> Vec<Value> {
    let mut tools = read_only_tool_definitions();
    if !read_only {
        tools.extend(write_tool_definitions());
    }
    tools
}

fn static_resources() -> Value {
    json!([
        {
            "uri": "pingap://basic",
            "name": "Process Basic Info",
            "description": "Pingap runtime status, version, features, supported plugins, and upstream health.",
            "mimeType": "application/json",
        },
        {
            "uri": "pingap://config/full",
            "name": "Full Configuration (TOML)",
            "description": "Complete expanded Pingap TOML configuration (secrets masked for read-only credentials).",
            "mimeType": "application/toml",
        },
        {
            "uri": "pingap://traffic",
            "name": "Traffic Snapshot",
            "description": "Last 15 minutes of 10-second traffic, latency, upstream, and stream buckets.",
            "mimeType": "application/json",
        },
        {
            "uri": "pingap://certificates",
            "name": "Loaded Certificates",
            "description": "Loaded TLS certificate metadata without private keys or raw PEM bodies.",
            "mimeType": "application/json",
        },
    ])
}

fn resource_templates() -> Value {
    json!([
        {
            "uriTemplate": "pingap://schema/{category}",
            "name": "Configuration Schema Keys",
            "description": "Known configuration field names for basic, server, stream, location, upstream, certificate, storage, or plugin.",
            "mimeType": "application/json",
        },
        {
            "uriTemplate": "pingap://schema/plugin/{category}",
            "name": "Plugin Configuration Schema",
            "description": "Typed field schema, allowed steps, and feature availability for a built-in or registered plugin category.",
            "mimeType": "application/json",
        }
    ])
}

fn tool_ok_json(value: &Value) -> Value {
    let text =
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".into());
    json!({
        "content": [{
            "type": "text",
            "text": text,
        }]
    })
}

fn tool_error_text(message: impl Into<String>) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": message.into(),
        }],
        "isError": true,
    })
}

fn parse_tool_call_params(
    params: Option<Value>,
    id: &Value,
) -> std::result::Result<(String, Map<String, Value>), JsonRpcFailure> {
    let invalid = |msg: &str| JsonRpcFailure::ok(id.clone(), -32602, msg);
    let Some(Value::Object(mut obj)) = params else {
        return Err(invalid("Invalid params: expected object"));
    };
    let Some(name) = obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
    else {
        return Err(invalid("Invalid params: missing tool name"));
    };
    let arguments = match obj.remove("arguments") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err(invalid(
                "Invalid params: tool arguments must be an object",
            ));
        },
    };
    Ok((name, arguments))
}

fn req_str(
    args: &Map<String, Value>,
    key: &str,
    id: &Value,
) -> std::result::Result<String, JsonRpcFailure> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| {
            JsonRpcFailure::ok(
                id.clone(),
                -32602,
                format!("Invalid params: '{key}' must be a string"),
            )
        })
}

fn opt_str(
    args: &Map<String, Value>,
    key: &str,
    id: &Value,
) -> std::result::Result<Option<String>, JsonRpcFailure> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(val)) => Ok(Some(val.clone())),
        Some(_) => Err(JsonRpcFailure::ok(
            id.clone(),
            -32602,
            format!("Invalid params: '{key}' must be a string"),
        )),
    }
}

fn opt_bool(
    args: &Map<String, Value>,
    key: &str,
    id: &Value,
) -> std::result::Result<bool, JsonRpcFailure> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(val)) => Ok(*val),
        Some(_) => Err(JsonRpcFailure::ok(
            id.clone(),
            -32602,
            format!("Invalid params: '{key}' must be a boolean"),
        )),
    }
}

fn validate_config_category(
    raw: &str,
    allow_full: bool,
    id: &Value,
) -> std::result::Result<String, JsonRpcFailure> {
    let normalized = raw.trim().to_ascii_lowercase();
    let valid = CONFIG_CATEGORIES.contains(&normalized.as_str())
        || (allow_full && normalized == "full");
    if valid {
        return Ok(normalized);
    }
    Err(JsonRpcFailure::ok(
        id.clone(),
        -32602,
        format!("Invalid params: unknown category '{raw}'"),
    ))
}

fn response_error_message(resp: &HttpResponse) -> String {
    let raw = String::from_utf8_lossy(&resp.body);
    serde_json::from_str::<Value>(&raw)
        .ok()
        .and_then(|v| {
            v.get("message").and_then(Value::as_str).map(str::to_string)
        })
        .unwrap_or_else(|| raw.into_owned())
}

fn parse_response_json(resp: &HttpResponse) -> Value {
    serde_json::from_slice::<Value>(&resp.body).unwrap_or_else(|_| json!({}))
}

async fn handle_tools_call(
    plugin: &AdminServe,
    identity: &Identity,
    ip: &str,
    params: Option<Value>,
    id: &Value,
) -> std::result::Result<Value, JsonRpcFailure> {
    let (name, args) = parse_tool_call_params(params, id)?;
    if READ_TOOLS.contains(&name.as_str()) {
        return call_read_tool(plugin, identity, &name, args, id).await;
    }
    if WRITE_TOOLS.contains(&name.as_str()) {
        if identity.read_only {
            audit(
                identity,
                ip,
                &Method::POST,
                &format!("/mcp/{name}"),
                StatusCode::FORBIDDEN,
            );
            return Err(JsonRpcFailure::ok(
                id.clone(),
                -32003,
                format!(
                    "Forbidden: read-only account cannot execute mutating tool '{name}'"
                ),
            ));
        }
        return call_write_tool(plugin, identity, ip, &name, args, id).await;
    }
    Err(JsonRpcFailure::ok(
        id.clone(),
        -32602,
        format!("Unknown tool: {name}"),
    ))
}

async fn call_read_tool(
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

fn error_to_jsonrpc(id: &Value, err: &pingora::Error) -> JsonRpcFailure {
    let resp = config_error_response(err);
    JsonRpcFailure::ok(id.clone(), -32603, response_error_message(&resp))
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

async fn call_write_tool(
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

async fn handle_resources_read(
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
    let supported = super::plugin_factory().supported_plugins();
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin::admin::AdminServe;
    use crate::runtime::ProxyRuntime;
    use hex::ToHex;
    use pingap_config::{ConfigManager, PingapTomlConfig, PluginConf};
    use pingap_core::Ctx;
    use pingora::proxy::Session;
    use pretty_assertions::assert_eq;
    use sha2::{Digest, Sha256};
    use std::sync::Arc;
    use tokio_test::io::Builder;

    fn token_entry(name: &str, token: &str) -> String {
        format!(
            "{name}:{}",
            Sha256::digest(token.as_bytes()).encode_hex::<String>()
        )
    }

    fn setup_admin(
        toml_body: &str,
        extra_admin_conf: &str,
    ) -> (
        tempfile::TempDir,
        std::path::PathBuf,
        AdminServe,
        Arc<ConfigManager>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, toml_body).unwrap();
        let url = format!("{}?enable_history=true", file.to_string_lossy());
        let manager =
            Arc::new(pingap_config::new_config_manager(&url).unwrap());
        let rt = ProxyRuntime::new(manager.clone(), None, None, false);
        let mut admin = rt.with_plugin_scope(|| {
            AdminServe::try_from(
                &toml::from_str::<PluginConf>(&format!(
                    "category = \"admin\"\n{extra_admin_conf}"
                ))
                .unwrap(),
            )
            .unwrap()
        });
        admin.test_runtime = Some(rt);
        (dir, file, admin, manager)
    }

    async fn send_http(
        admin: &AdminServe,
        server_addr: &str,
        raw_req: &str,
    ) -> (u16, Vec<(String, String)>, String) {
        let mock_io = Builder::new().read(raw_req.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.conn.server_addr = Some(server_addr.into());
        let resp = super::super::admin::handle_request_admin(
            admin,
            &mut session,
            &mut ctx,
        )
        .await
        .unwrap()
        .unwrap();
        let headers = resp
            .headers
            .unwrap_or_default()
            .into_iter()
            .map(|(k, v)| {
                (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())
            })
            .collect();
        (
            resp.status.as_u16(),
            headers,
            String::from_utf8_lossy(&resp.body).into_owned(),
        )
    }

    async fn mcp_call(
        admin: &AdminServe,
        auth: Option<&str>,
        body: &str,
    ) -> (u16, Value) {
        let auth_hdr = auth
            .map(|a| format!("Authorization: {a}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "POST /api/mcp HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nContent-Type: application/json\r\n{auth_hdr}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (status, _, resp_body) =
            send_http(admin, "127.0.0.1:3018", &req).await;
        let json = serde_json::from_str::<Value>(&resp_body)
            .unwrap_or_else(|_| json!({ "raw": resp_body }));
        (status, json)
    }

    async fn tool_call(
        admin: &AdminServe,
        auth: &str,
        tool_name: &str,
        arguments: Value,
    ) -> Value {
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments,
            }
        });
        let (status, resp) =
            Box::pin(mcp_call(admin, Some(auth), &payload.to_string())).await;
        assert_eq!(200, status, "{resp}");
        resp
    }

    fn parse_tool_json(resp: &Value) -> Value {
        assert_eq!(None, resp.get("error"), "unexpected jsonrpc error: {resp}");
        let result = &resp["result"];
        assert_eq!(
            false,
            result
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            "unexpected tool error: {resp}"
        );
        let text = result["content"][0]["text"].as_str().unwrap();
        serde_json::from_str(text).unwrap()
    }

    const SAMPLE_TOML: &str = r#"
[basic]
name = "pingap-mcp-test"
threads = 2
webhook_secret = "wh-mcp-secret"

[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[locations.l1]
upstream = "u1"
path = "/api"

[servers.web]
addr = "127.0.0.1:18080"
locations = ["l1"]

[plugins.jwt_auth]
category = "jwt"
secret = "jwt-mcp-secret"
header = "Authorization"

[plugins.my_admin]
category = "admin"
path = "/admin"
authorizations = ["YWRtaW46cGFzc3dvcmQ="]
enable_mcp = true
"#;

    #[tokio::test]
    async fn test_mcp_gate_methods_auth_and_protocol() {
        // 1. Disabled by default -> 404.
        let (_d0, _f0, disabled_admin, _) = setup_admin(SAMPLE_TOML, "");
        assert_eq!(false, disabled_admin.enable_mcp);
        let (status, _, body) = send_http(
            &disabled_admin,
            "127.0.0.1:3018",
            "POST /api/mcp HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert_eq!(404, status, "{body}");

        // 2. Enabled without credentials -> cross-origin POST refused with 403.
        let (_d1, _f1, open_admin, _) =
            setup_admin(SAMPLE_TOML, "enable_mcp = true");
        let (cross_status, _, _) = send_http(
            &open_admin,
            "127.0.0.1:3018",
            "POST /api/mcp HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nOrigin: https://evil.test\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert_eq!(403, cross_status);

        // 3. Enabled with tokens -> auth, method check, parse errors, initialize, ping, notifications.
        let (_d2, _f2, admin, _) = setup_admin(
            SAMPLE_TOML,
            &format!(
                "enable_mcp = true\ntokens = [\"{}\"]\nreadonly_tokens = [\"{}\"]",
                token_entry("rw", "tok-rw"),
                token_entry("ro", "tok-ro"),
            ),
        );
        let rw = "Bearer tok-rw";
        let ro = "Bearer tok-ro";

        // Unauthenticated -> 401.
        let (unauth_status, _) = mcp_call(&admin, None, "{}").await;
        assert_eq!(401, unauth_status);

        // GET /api/mcp -> 405 + Allow: POST.
        let (get_status, headers, _) = send_http(
            &admin,
            "127.0.0.1:3018",
            "GET /api/mcp HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nAuthorization: Bearer tok-rw\r\n\r\n",
        )
        .await;
        assert_eq!(405, get_status);
        assert_eq!(
            true,
            headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("allow") && v == "POST"),
            "{headers:?}"
        );

        // Invalid JSON -> 400 + -32700.
        let (bad_json_status, bad_json) =
            mcp_call(&admin, Some(rw), "{not json").await;
        assert_eq!(400, bad_json_status);
        assert_eq!(-32700, bad_json["error"]["code"]);

        // Invalid JSON-RPC -> 400 + -32600.
        let (bad_rpc_status, bad_rpc) = mcp_call(
            &admin,
            Some(rw),
            r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
        )
        .await;
        assert_eq!(400, bad_rpc_status);
        assert_eq!(-32600, bad_rpc["error"]["code"]);

        // Notification -> 202 empty body.
        let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let (notif_status, _, notif_body) = send_http(
            &admin,
            "127.0.0.1:3018",
            &format!(
                "POST /api/mcp HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nAuthorization: {rw}\r\nContent-Length: {}\r\n\r\n{notif}",
                notif.len()
            ),
        )
        .await;
        assert_eq!(202, notif_status);
        assert_eq!("", notif_body);

        // Initialize.
        let (init_status, init) = mcp_call(
            &admin,
            Some(ro),
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
        )
        .await;
        assert_eq!(200, init_status);
        assert_eq!(MCP_PROTOCOL_VERSION, init["result"]["protocolVersion"]);
        assert_eq!("pingap-admin", init["result"]["serverInfo"]["name"]);
        let instructions = init["result"]["instructions"].as_str().unwrap();
        assert_eq!(true, instructions.contains("dry_run"));
        assert_eq!(true, instructions.contains("admin"));
        assert_eq!(true, instructions.contains("restart"));

        // Ping.
        let (ping_status, ping) = mcp_call(
            &admin,
            Some(ro),
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        )
        .await;
        assert_eq!(200, ping_status);
        assert_eq!(json!({}), ping["result"]);

        // Unknown method -> -32601.
        let (unk_status, unk) = mcp_call(
            &admin,
            Some(rw),
            r#"{"jsonrpc":"2.0","id":3,"method":"unknown/method"}"#,
        )
        .await;
        assert_eq!(200, unk_status);
        assert_eq!(-32601, unk["error"]["code"]);

        // tools/list: RW = 18 (no restart), RO = 10 read-only.
        let (_, rw_tools) = mcp_call(
            &admin,
            Some(rw),
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#,
        )
        .await;
        let rw_names: Vec<&str> = rw_tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            READ_TOOLS.len() + WRITE_TOOLS.len(),
            rw_names.len(),
            "{rw_names:?}"
        );
        assert_eq!(
            false,
            rw_names.iter().any(|n| n.contains("restart")),
            "{rw_names:?}"
        );

        let (_, ro_tools) = mcp_call(
            &admin,
            Some(ro),
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/list"}"#,
        )
        .await;
        let ro_names: Vec<&str> = ro_tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(READ_TOOLS.len(), ro_names.len(), "{ro_names:?}");
        for expected in READ_TOOLS {
            assert_eq!(true, ro_names.contains(&expected), "{ro_names:?}");
        }
        for forbidden in WRITE_TOOLS {
            assert_eq!(false, ro_names.contains(&forbidden), "{ro_names:?}");
        }
    }

    #[tokio::test]
    async fn test_mcp_resources_and_read_tools() {
        let (_dir, file, admin, manager) = setup_admin(
            SAMPLE_TOML,
            &format!(
                "enable_mcp = true\ntokens = [\"{}\"]\nreadonly_tokens = [\"{}\"]",
                token_entry("rw", "tok-rw"),
                token_entry("ro", "tok-ro"),
            ),
        );
        let cfg = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(true)
            .unwrap();
        manager.set_current_config(cfg.clone());

        // Create history entry for u1.
        let history_dir = file.parent().unwrap().join("pingap.toml-history");
        std::fs::create_dir_all(&history_dir).unwrap();
        std::fs::write(
            history_dir.join("pingap.toml-100"),
            SAMPLE_TOML.replace("127.0.0.1:5000", "127.0.0.1:5099"),
        )
        .unwrap();

        let rw = "Bearer tok-rw";
        let ro = "Bearer tok-ro";

        // resources/list & resources/templates/list.
        let (_, res_list) = mcp_call(
            &admin,
            Some(ro),
            r#"{"jsonrpc":"2.0","id":1,"method":"resources/list"}"#,
        )
        .await;
        let uris: Vec<&str> = res_list["result"]["resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["uri"].as_str().unwrap())
            .collect();
        assert_eq!(
            vec![
                "pingap://basic",
                "pingap://config/full",
                "pingap://traffic",
                "pingap://certificates",
            ],
            uris
        );
        let (_, tpl_list) = mcp_call(
            &admin,
            Some(ro),
            r#"{"jsonrpc":"2.0","id":2,"method":"resources/templates/list"}"#,
        )
        .await;
        assert_eq!(
            "pingap://schema/{category}",
            tpl_list["result"]["resourceTemplates"][0]["uriTemplate"]
        );

        // resources/read: pingap://basic, pingap://config/full (RO masked vs RW raw), pingap://schema/upstream.
        let (_, basic_res) = mcp_call(
            &admin,
            Some(ro),
            r#"{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"pingap://basic"}}"#,
        )
        .await;
        let basic_json: Value = serde_json::from_str(
            basic_res["result"]["contents"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(true, basic_json["mcp_enabled"].as_bool().unwrap());
        assert_eq!(true, basic_json["read_only"].as_bool().unwrap());

        let (_, full_ro) = mcp_call(
            &admin,
            Some(ro),
            r#"{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"pingap://config/full"}}"#,
        )
        .await;
        let ro_toml =
            full_ro["result"]["contents"][0]["text"].as_str().unwrap();
        assert_eq!(false, ro_toml.contains("jwt-mcp-secret"), "{ro_toml}");
        assert_eq!(false, ro_toml.contains("wh-mcp-secret"), "{ro_toml}");
        assert_eq!(true, ro_toml.contains("crc32:"), "{ro_toml}");

        let (_, full_rw) = mcp_call(
            &admin,
            Some(rw),
            r#"{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"pingap://config/full"}}"#,
        )
        .await;
        let rw_toml =
            full_rw["result"]["contents"][0]["text"].as_str().unwrap();
        assert_eq!(true, rw_toml.contains("jwt-mcp-secret"), "{rw_toml}");

        let (_, schema_res) = mcp_call(
            &admin,
            Some(ro),
            r#"{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"pingap://schema/upstream"}}"#,
        )
        .await;
        let schema_json: Value = serde_json::from_str(
            schema_res["result"]["contents"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!("upstream", schema_json["category"]);
        assert_eq!(
            true,
            schema_json["keys"]
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k == "addrs")
        );

        let (_, schema_plugin) = mcp_call(
            &admin,
            Some(ro),
            r#"{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"pingap://schema/plugin"}}"#,
        )
        .await;
        assert!(schema_plugin["error"].is_null(), "{schema_plugin}");
        let plugin_catalog: serde_json::Value = serde_json::from_str(
            schema_plugin["result"]["contents"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!("plugin", plugin_catalog["category"]);
        assert!(
            plugin_catalog["count"].as_u64().unwrap_or(0) >= 41,
            "{plugin_catalog}"
        );
        let plugins = plugin_catalog["plugins"].as_array().unwrap();
        assert!(plugins.iter().any(|item| item["category"] == "mock"));
        assert!(plugins.iter().any(|item| item["category"] == "token_quota"));

        let (_, schema_quota) = mcp_call(
            &admin,
            Some(ro),
            r#"{"jsonrpc":"2.0","id":8,"method":"resources/read","params":{"uri":"pingap://schema/plugin/token_quota"}}"#,
        )
        .await;
        let quota_schema: serde_json::Value = serde_json::from_str(
            schema_quota["result"]["contents"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!("token_quota", quota_schema["category"]);
        assert_eq!("request", quota_schema["default_step"]);
        assert_eq!(true, quota_schema["available"]);
        assert!(
            quota_schema["fields"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["name"] == "max" && f["type"] == "int")
        );

        let (_, schema_combined) = mcp_call(
            &admin,
            Some(ro),
            r#"{"jsonrpc":"2.0","id":9,"method":"resources/read","params":{"uri":"pingap://schema/plugin/combined_auth"}}"#,
        )
        .await;
        let combined_schema: serde_json::Value = serde_json::from_str(
            schema_combined["result"]["contents"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let auth_field = combined_schema["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["name"] == "authorizations")
            .unwrap();
        assert_eq!("table_list", auth_field["type"]);
        assert!(
            auth_field["fields"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["name"] == "ip_list" && f["type"] == "string_list")
        );

        let (_, schema_plugin_missing) = mcp_call(
            &admin,
            Some(ro),
            r#"{"jsonrpc":"2.0","id":10,"method":"resources/read","params":{"uri":"pingap://schema/plugin/nope"}}"#,
        )
        .await;
        assert_eq!(-32002, schema_plugin_missing["error"]["code"]);

        let (_, schema_missing) = mcp_call(
            &admin,
            Some(ro),
            r#"{"jsonrpc":"2.0","id":11,"method":"resources/read","params":{"uri":"pingap://schema/nope"}}"#,
        )
        .await;
        assert_eq!(-32002, schema_missing["error"]["code"]);

        let (_, traffic_res) = mcp_call(
            &admin,
            Some(ro),
            r#"{"jsonrpc":"2.0","id":8,"method":"resources/read","params":{"uri":"pingap://traffic"}}"#,
        )
        .await;
        assert_eq!(
            true,
            traffic_res["result"]["contents"][0]["text"]
                .as_str()
                .unwrap()
                .contains("requests")
        );

        let (_, certs_res) = mcp_call(
            &admin,
            Some(ro),
            r#"{"jsonrpc":"2.0","id":9,"method":"resources/read","params":{"uri":"pingap://certificates"}}"#,
        )
        .await;
        assert_eq!(
            "application/json",
            certs_res["result"]["contents"][0]["mimeType"]
        );

        // Read tools: get_basic, get_config (basic & plugin masked for RO), get_traffic, list_certificates.
        let basic_tool = parse_tool_json(
            &tool_call(&admin, rw, "get_basic", json!({})).await,
        );
        assert_eq!(false, basic_tool["read_only"].as_bool().unwrap());
        assert_eq!(true, basic_tool["mcp_enabled"].as_bool().unwrap());

        let basic_cfg = parse_tool_json(
            &tool_call(
                &admin,
                ro,
                "get_config",
                json!({ "category": "basic" }),
            )
            .await,
        );
        assert_eq!("pingap-mcp-test", basic_cfg["name"]);
        assert_eq!(
            false,
            basic_cfg.to_string().contains("wh-mcp-secret"),
            "{basic_cfg}"
        );

        let plugin_ro = parse_tool_json(
            &tool_call(
                &admin,
                ro,
                "get_config",
                json!({ "category": "plugin" }),
            )
            .await,
        );
        assert_eq!(
            false,
            plugin_ro.to_string().contains("jwt-mcp-secret"),
            "{plugin_ro}"
        );
        assert_eq!(
            true,
            plugin_ro.to_string().contains("crc32:"),
            "{plugin_ro}"
        );

        let traffic = parse_tool_json(
            &tool_call(&admin, ro, "get_traffic", json!({})).await,
        );
        assert_eq!(true, traffic.get("requests").is_some());

        let certs = parse_tool_json(
            &tool_call(&admin, ro, "list_certificates", json!({})).await,
        );
        assert_eq!(true, certs.is_object());

        // get_recent_events.
        pingap_core::record_recent_event(pingap_core::RecentEvent {
            kind: pingap_core::RecentEventKind::DryRun,
            location: Some("l1".to_string()),
            category: Some("limit".to_string()),
            message: "mcp event test".to_string(),
            ..Default::default()
        });
        let events = parse_tool_json(
            &tool_call(
                &admin,
                ro,
                "get_recent_events",
                json!({ "kind": "dry_run", "limit": 5 }),
            )
            .await,
        );
        assert_eq!(false, events["events"].as_array().unwrap().is_empty());

        pingap_core::record_recent_event(pingap_core::RecentEvent {
            kind: pingap_core::RecentEventKind::Slow,
            category: Some("api".to_string()),
            message: "mcp slow event test".to_string(),
            ..Default::default()
        });
        let slow_events = parse_tool_json(
            &tool_call(
                &admin,
                ro,
                "get_recent_events",
                json!({ "kind": "slow", "limit": 5 }),
            )
            .await,
        );
        assert_eq!(false, slow_events["events"].as_array().unwrap().is_empty());

        pingap_core::record_recent_event(pingap_core::RecentEvent {
            kind: pingap_core::RecentEventKind::StreamError,
            server: Some("s1".to_string()),
            message: "mcp stream error test".to_string(),
            ..Default::default()
        });
        let stream_events = parse_tool_json(
            &tool_call(
                &admin,
                ro,
                "get_recent_events",
                json!({ "kind": "stream_error", "limit": 5 }),
            )
            .await,
        );
        assert_eq!(
            false,
            stream_events["events"].as_array().unwrap().is_empty()
        );

        // simulate_route_match (with cookies).
        {
            let rt = admin.runtime().unwrap();
            rt.location_store().try_init(&cfg.locations).unwrap();
            rt.server_locations_store().try_init(
                &cfg.servers,
                &cfg.locations,
                rt.location_store(),
            );
            let sim = parse_tool_json(
                &tool_call(
                    &admin,
                    ro,
                    "simulate_route_match",
                    json!({
                        "server": "web",
                        "path": "/api/users",
                        "cookies": "session=1"
                    }),
                )
                .await,
            );
            assert_eq!("l1", sim["matched"]["name"]);
        }

        // convert_config.
        let conv = parse_tool_json(
            &tool_call(
                &admin,
                ro,
                "convert_config",
                json!({
                    "format": "nginx",
                    "content": "server { listen 80; location / { proxy_pass http://127.0.0.1:4000; } }"
                }),
            )
            .await,
        );
        assert_eq!(
            true,
            conv["toml"].as_str().unwrap().contains("127.0.0.1:4000")
        );

        // get_config_history.
        let hist = parse_tool_json(
            &tool_call(
                &admin,
                ro,
                "get_config_history",
                json!({ "category": "upstream", "name": "u1" }),
            )
            .await,
        );
        assert_eq!(1, hist["history"].as_array().unwrap().len());

        // list_snapshots (empty initially, then non-empty after RW edit).
        let snaps0 = parse_tool_json(
            &tool_call(&admin, ro, "list_snapshots", json!({})).await,
        );
        assert_eq!(0, snaps0["snapshots"].as_array().unwrap().len());
    }

    #[tokio::test]
    async fn test_mcp_write_tools_and_safety_prohibitions() {
        let (_dir, file, admin, manager) = setup_admin(
            SAMPLE_TOML,
            &format!(
                "enable_mcp = true\ntokens = [\"{}\"]\nreadonly_tokens = [\"{}\"]",
                token_entry("rw", "tok-rw"),
                token_entry("ro", "tok-ro"),
            ),
        );
        let rw = "Bearer tok-rw";
        let ro = "Bearer tok-ro";

        // 1. Unknown/prohibited restart_server -> -32602 error.
        let restart_resp =
            tool_call(&admin, rw, "restart_server", json!({})).await;
        assert_eq!(-32602, restart_resp["error"]["code"]);

        // 2. RO calling EVERY write tool -> refused (-32003).
        for (tool, args) in [
            ("preview_config_diff", json!({ "data": SAMPLE_TOML })),
            (
                "upsert_config",
                json!({ "category": "upstream", "name": "u2", "config": { "addrs": ["127.0.0.1:5002"] } }),
            ),
            (
                "delete_config",
                json!({ "category": "upstream", "name": "u1" }),
            ),
            (
                "quick_site",
                json!({ "name": "s1", "upstreams": ["127.0.0.1:6000"], "addr": "127.0.0.1:18081" }),
            ),
            (
                "apply_plugin_preset",
                json!({
                    "plugins": [{ "name": "sec", "config": { "category": "response_headers", "preset": "security" } }],
                    "locations": ["l1"]
                }),
            ),
            ("restore_snapshot", json!({ "snapshot_id": "missing" })),
            ("create_snapshot", json!({ "remark": "ro-blocked" })),
            ("purge_cache", json!({ "url": "https://mcp.example/a" })),
        ] {
            let resp = tool_call(&admin, ro, tool, args).await;
            assert_eq!(
                -32003, resp["error"]["code"],
                "expected 403 error for RO calling {tool}: {resp}"
            );
        }

        // 3. Prohibited admin plugin mutations (RW):
        // 3a. Creating new category="admin" plugin (mixed case too).
        for cat in ["admin", "Admin"] {
            let resp = tool_call(
                &admin,
                rw,
                "upsert_config",
                json!({
                    "category": "plugin",
                    "name": "evil_admin",
                    "config": { "category": cat, "path": "/evil" }
                }),
            )
            .await;
            assert_eq!(-32003, resp["error"]["code"], "{resp}");
        }
        // 3b. Modifying existing admin plugin (same category, changed category, or dry_run).
        for (cat_cfg, dry) in [
            (json!({ "category": "ping", "path": "/ping" }), false),
            (json!({ "category": "admin", "path": "/changed" }), false),
            (json!({ "category": "admin", "path": "/changed" }), true),
        ] {
            let mod_admin = tool_call(
                &admin,
                rw,
                "upsert_config",
                json!({
                    "category": "plugin",
                    "name": "my_admin",
                    "config": cat_cfg,
                    "dry_run": dry,
                }),
            )
            .await;
            assert_eq!(-32003, mod_admin["error"]["code"], "{mod_admin}");
        }
        // 3c. Deleting existing admin plugin (both dry_run and live).
        for dry in [true, false] {
            let del_admin = tool_call(
                &admin,
                rw,
                "delete_config",
                json!({ "category": "plugin", "name": "my_admin", "dry_run": dry }),
            )
            .await;
            assert_eq!(-32003, del_admin["error"]["code"], "{del_admin}");
        }
        // 3d. apply_plugin_preset creating/targeting admin plugin.
        let preset_create_admin = tool_call(
            &admin,
            rw,
            "apply_plugin_preset",
            json!({
                "plugins": [{ "name": "new_adm", "config": { "category": "admin", "path": "/adm2" } }],
                "locations": ["l1"]
            }),
        )
        .await;
        assert_eq!(
            -32003, preset_create_admin["error"]["code"],
            "{preset_create_admin}"
        );
        let preset_target_admin = tool_call(
            &admin,
            rw,
            "apply_plugin_preset",
            json!({
                "plugin_names": ["my_admin"],
                "locations": ["l1"]
            }),
        )
        .await;
        assert_eq!(
            -32003, preset_target_admin["error"]["code"],
            "{preset_target_admin}"
        );

        // 4. preview_config_diff + upsert_config (dry_run + real) + delete_config (dry_run + real).
        let diff = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "preview_config_diff",
                json!({
                    "data": SAMPLE_TOML.replace("threads = 2", "threads = 4")
                }),
            )
            .await,
        );
        assert_eq!(true, diff["valid"].as_bool().unwrap());
        assert_eq!(true, diff["restart_required"].as_bool().unwrap());

        let before = std::fs::read_to_string(&file).unwrap();
        let upsert_dry = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "upsert_config",
                json!({
                    "category": "upstream",
                    "name": "u2",
                    "config": { "addrs": ["127.0.0.1:5002"] },
                    "dry_run": true
                }),
            )
            .await,
        );
        assert_eq!(true, upsert_dry["valid"].as_bool().unwrap());
        assert_eq!(before, std::fs::read_to_string(&file).unwrap());

        let upsert_live = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "upsert_config",
                json!({
                    "category": "upstream",
                    "name": "u2",
                    "config": { "addrs": ["127.0.0.1:5002"] }
                }),
            )
            .await,
        );
        assert_eq!(true, upsert_live["saved"].as_bool().unwrap());

        // Deleting referenced upstream u1 fails validation in dry_run.
        let del_ref_dry = tool_call(
            &admin,
            rw,
            "delete_config",
            json!({ "category": "upstream", "name": "u1", "dry_run": true }),
        )
        .await;
        assert_eq!(true, del_ref_dry["result"]["isError"].as_bool().unwrap());

        // Deleting unreferenced u2 dry_run succeeds without removing u2, then real delete removes u2.
        let del_dry = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "delete_config",
                json!({ "category": "upstream", "name": "u2", "dry_run": true }),
            )
            .await,
        );
        assert_eq!(true, del_dry["valid"].as_bool().unwrap());
        assert_eq!(
            true,
            manager
                .load_all()
                .await
                .unwrap()
                .upstreams
                .unwrap()
                .contains_key("u2")
        );

        let del_live = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "delete_config",
                json!({ "category": "upstream", "name": "u2" }),
            )
            .await,
        );
        assert_eq!(true, del_live["deleted"].as_bool().unwrap());

        // 5. quick_site + apply_plugin_preset + restore_snapshot.
        let qs = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "quick_site",
                json!({
                    "name": "mcp_site",
                    "domains": ["mcp.example.com"],
                    "upstreams": ["127.0.0.1:7001"],
                    "addr": "127.0.0.1:18082",
                    "enable_compression": true
                }),
            )
            .await,
        );
        assert_eq!("mcp_site", qs["server"]);

        let preset = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "apply_plugin_preset",
                json!({
                    "plugins": [{
                        "name": "mcp_sec_hdr",
                        "config": { "category": "response_headers", "preset": "security" }
                    }],
                    "locations": ["l1"]
                }),
            )
            .await,
        );
        assert_eq!(
            vec![json!("mcp_sec_hdr")],
            *preset["created_plugins"].as_array().unwrap()
        );

        // List snapshots: find the earliest before_update snapshot (before u2 was added).
        let snaps = parse_tool_json(
            &tool_call(&admin, rw, "list_snapshots", json!({})).await,
        );
        let arr = snaps["snapshots"].as_array().unwrap();
        assert_eq!(false, arr.is_empty());
        let first_snap_id =
            arr.last().unwrap()["id"].as_str().unwrap().to_string();

        // Dry run restore_snapshot works and doesn't mutate.
        let restore_dry = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "restore_snapshot",
                json!({ "snapshot_id": first_snap_id, "dry_run": true }),
            )
            .await,
        );
        assert_eq!(true, restore_dry["valid"].as_bool().unwrap());
        assert_eq!(
            true,
            manager
                .load_all()
                .await
                .unwrap()
                .servers
                .unwrap()
                .contains_key("mcp_site")
        );

        // Live restore_snapshot rolls back mcp_site and mcp_sec_hdr while preserving my_admin.
        let restore_live = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "restore_snapshot",
                json!({ "snapshot_id": first_snap_id }),
            )
            .await,
        );
        assert_eq!(true, restore_live["restored"].as_bool().unwrap());
        let restored_toml = manager.load_all().await.unwrap();
        assert_eq!(
            false,
            restored_toml
                .servers
                .as_ref()
                .is_some_and(|s| s.contains_key("mcp_site"))
        );
        assert_eq!(
            true,
            restored_toml
                .plugins
                .as_ref()
                .is_some_and(|p| p.contains_key("my_admin"))
        );

        // 6. Prohibited restore_snapshot altering an admin plugin -> -32003.
        let mut altered_toml = SAMPLE_TOML.replace(
            "authorizations = [\"YWRtaW46cGFzc3dvcmQ=\"]",
            "authorizations = [\"YWRtaW46bmV3cGFzcw==\"]",
        );
        // Ensure valid TOML with modified admin plugin is captured into a snapshot directly.
        let altered_parsed =
            PingapTomlConfig::from_toml(&altered_toml).unwrap();
        let altered_snap = admin
            .record_snapshot_from_toml(
                &altered_parsed,
                "manual",
                "altered-admin",
                false,
            )
            .await
            .unwrap();
        let blocked_restore = tool_call(
            &admin,
            rw,
            "restore_snapshot",
            json!({ "snapshot_id": altered_snap.id }),
        )
        .await;
        assert_eq!(
            -32003, blocked_restore["error"]["code"],
            "{blocked_restore}"
        );

        // Also snapshot missing the admin plugin -> blocked.
        altered_toml = SAMPLE_TOML
            .split("[plugins.my_admin]")
            .next()
            .unwrap()
            .to_string();
        let missing_admin_parsed =
            PingapTomlConfig::from_toml(&altered_toml).unwrap();
        let missing_snap = admin
            .record_snapshot_from_toml(
                &missing_admin_parsed,
                "manual",
                "missing-admin",
                false,
            )
            .await
            .unwrap();
        let blocked_restore2 = tool_call(
            &admin,
            rw,
            "restore_snapshot",
            json!({ "snapshot_id": missing_snap.id }),
        )
        .await;
        assert_eq!(
            -32003, blocked_restore2["error"]["code"],
            "{blocked_restore2}"
        );

        // Also snapshot adding a new admin plugin -> blocked.
        let added_admin_toml = format!(
            "{SAMPLE_TOML}\n[plugins.extra_admin]\ncategory = \"admin\"\npath = \"/extra\"\n"
        );
        let added_admin_parsed =
            PingapTomlConfig::from_toml(&added_admin_toml).unwrap();
        let added_snap = admin
            .record_snapshot_from_toml(
                &added_admin_parsed,
                "manual",
                "added-admin",
                false,
            )
            .await
            .unwrap();
        let blocked_restore3 = tool_call(
            &admin,
            rw,
            "restore_snapshot",
            json!({ "snapshot_id": added_snap.id }),
        )
        .await;
        assert_eq!(
            -32003, blocked_restore3["error"]["code"],
            "{blocked_restore3}"
        );

        // 7. Entry Digest via MCP get_config / upsert_config / delete_config.
        let entry_rw = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "get_config",
                json!({ "category": "upstream", "name": "u1" }),
            )
            .await,
        );
        assert_eq!(true, entry_rw["exists"].as_bool().unwrap());
        let u1_digest = entry_rw["digest"].as_str().unwrap().to_string();
        assert_eq!(64, u1_digest.len());

        // RO get_config(name) + include_digests compute digests over masked secrets.
        let jwt_rw = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "get_config",
                json!({ "category": "plugin", "name": "jwt_auth" }),
            )
            .await,
        );
        let jwt_ro = parse_tool_json(
            &tool_call(
                &admin,
                ro,
                "get_config",
                json!({ "category": "plugin", "name": "jwt_auth" }),
            )
            .await,
        );
        assert_ne!(jwt_rw["digest"], jwt_ro["digest"]);

        let cat_with_digests = parse_tool_json(
            &tool_call(
                &admin,
                ro,
                "get_config",
                json!({ "category": "upstream", "include_digests": true }),
            )
            .await,
        );
        assert_eq!(u1_digest, cat_with_digests["digests"]["u1"]);

        // Create-only expected_digest = "" succeeds on absent u_cas, conflicts once present.
        let cas_create = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "upsert_config",
                json!({
                    "category": "upstream",
                    "name": "u_cas",
                    "config": { "addrs": ["127.0.0.1:9101"] },
                    "expected_digest": ""
                }),
            )
            .await,
        );
        assert_eq!(true, cas_create["saved"].as_bool().unwrap());
        let cas_d1 = cas_create["digest"].as_str().unwrap().to_string();

        let dup_create = tool_call(
            &admin,
            rw,
            "upsert_config",
            json!({
                "category": "upstream",
                "name": "u_cas",
                "config": { "addrs": ["127.0.0.1:9102"] },
                "expected_digest": ""
            }),
        )
        .await;
        assert_eq!(true, dup_create["result"]["isError"].as_bool().unwrap());
        let conflict_json: Value = serde_json::from_str(
            dup_create["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!("conflict", conflict_json["code"]);
        assert_eq!(cas_d1, conflict_json["current_digest"]);

        // Matching expected_digest succeeds and rotates digest.
        let cas_upd = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "upsert_config",
                json!({
                    "category": "upstream",
                    "name": "u_cas",
                    "config": { "addrs": ["127.0.0.1:9102"] },
                    "expected_digest": cas_d1
                }),
            )
            .await,
        );
        let cas_d2 = cas_upd["digest"].as_str().unwrap().to_string();
        assert_ne!(cas_d1, cas_d2);

        // Stale delete fails with conflict, matching delete succeeds.
        let stale_del = tool_call(
            &admin,
            rw,
            "delete_config",
            json!({
                "category": "upstream",
                "name": "u_cas",
                "expected_digest": cas_d1
            }),
        )
        .await;
        assert_eq!(true, stale_del["result"]["isError"].as_bool().unwrap());

        let ok_del = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "delete_config",
                json!({
                    "category": "upstream",
                    "name": "u_cas",
                    "expected_digest": cas_d2
                }),
            )
            .await,
        );
        assert_eq!(true, ok_del["deleted"].as_bool().unwrap());

        // Admin plugin protection still returns -32003 before checking expected_digest.
        let admin_stale = tool_call(
            &admin,
            rw,
            "upsert_config",
            json!({
                "category": "plugin",
                "name": "my_admin",
                "config": { "category": "admin", "path": "/x" },
                "expected_digest": "wrong"
            }),
        )
        .await;
        assert_eq!(-32003, admin_stale["error"]["code"], "{admin_stale}");
    }

    #[tokio::test]
    async fn test_mcp_cas_edge_cases_and_get_config_full_missing() {
        let (_dir, _file, admin, _manager) = setup_admin(
            SAMPLE_TOML,
            &format!(
                "enable_mcp = true\ntokens = [\"{}\"]",
                token_entry("rw", "tok-rw"),
            ),
        );
        let rw = "Bearer tok-rw";

        let u1 = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "get_config",
                json!({ "category": "upstream", "name": "u1" }),
            )
            .await,
        );
        let u1_digest = u1["digest"].as_str().unwrap().to_string();

        // 1. upsert_config stale expected_digest for both dry_run=false and dry_run=true.
        for dry_run in [false, true] {
            let stale = tool_call(
                &admin,
                rw,
                "upsert_config",
                json!({
                    "category": "upstream",
                    "name": "u1",
                    "config": { "addrs": ["127.0.0.1:9999"] },
                    "expected_digest": "stale000",
                    "dry_run": dry_run
                }),
            )
            .await;
            assert_eq!(
                true,
                stale["result"]["isError"].as_bool().unwrap(),
                "dry_run={dry_run}: {stale}"
            );
            let conflict: Value = serde_json::from_str(
                stale["result"]["content"][0]["text"].as_str().unwrap(),
            )
            .unwrap();
            assert_eq!("conflict", conflict["code"], "dry_run={dry_run}");
            assert_eq!(
                u1_digest, conflict["current_digest"],
                "dry_run={dry_run}"
            );
        }

        // 2. expected_digest: "*" on an absent entry returns conflict with current_digest: null.
        let star_absent = tool_call(
            &admin,
            rw,
            "upsert_config",
            json!({
                "category": "upstream",
                "name": "missing_u",
                "config": { "addrs": ["127.0.0.1:9999"] },
                "expected_digest": "*"
            }),
        )
        .await;
        assert_eq!(true, star_absent["result"]["isError"].as_bool().unwrap());
        let conflict: Value = serde_json::from_str(
            star_absent["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!("conflict", conflict["code"]);
        assert_eq!(Value::Null, conflict["current_digest"]);

        // 3. Malformed expected_digest returns JSON-RPC -32602.
        for bad in ["\"unclosed", "\"\""] {
            let bad_upsert = tool_call(
                &admin,
                rw,
                "upsert_config",
                json!({
                    "category": "upstream",
                    "name": "u1",
                    "config": { "addrs": ["127.0.0.1:9999"] },
                    "expected_digest": bad
                }),
            )
            .await;
            assert_eq!(
                -32602, bad_upsert["error"]["code"],
                "upsert {bad}: {bad_upsert}"
            );

            let bad_del = tool_call(
                &admin,
                rw,
                "delete_config",
                json!({
                    "category": "upstream",
                    "name": "u1",
                    "expected_digest": bad
                }),
            )
            .await;
            assert_eq!(
                -32602, bad_del["error"]["code"],
                "delete {bad}: {bad_del}"
            );
        }

        // 4. get_config on missing entry returns exists: false, config: null, digest: null.
        let missing = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "get_config",
                json!({ "category": "upstream", "name": "never_existed" }),
            )
            .await,
        );
        assert_eq!(false, missing["exists"].as_bool().unwrap());
        assert_eq!(Value::Null, missing["config"]);
        assert_eq!(Value::Null, missing["digest"]);

        // 5. "full" rejection: get_config(category="full", name=...) and write tools(category="full") return -32602.
        let full_named = tool_call(
            &admin,
            rw,
            "get_config",
            json!({ "category": "full", "name": "u1" }),
        )
        .await;
        assert_eq!(-32602, full_named["error"]["code"], "{full_named}");

        let full_upsert = tool_call(
            &admin,
            rw,
            "upsert_config",
            json!({
                "category": "full",
                "name": "u1",
                "config": {}
            }),
        )
        .await;
        assert_eq!(-32602, full_upsert["error"]["code"], "{full_upsert}");

        // 8. MCP create_snapshot, get_upstreams_status, and purge_cache tools.
        let created_snap = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "create_snapshot",
                json!({ "remark": "mcp-snap" }),
            )
            .await,
        );
        assert_eq!("manual", created_snap["source"]);
        assert_eq!("mcp-snap", created_snap["remark"]);

        {
            let rt = admin.runtime().unwrap();
            rt.upstream_store()
                .try_init(
                    &std::collections::HashMap::from([(
                        "mcp_up".to_string(),
                        pingap_config::UpstreamConf {
                            addrs: vec!["127.0.0.1:5055".to_string()],
                            ..Default::default()
                        },
                    )]),
                    None,
                )
                .unwrap();
            let up_status = parse_tool_json(
                &tool_call(&admin, rw, "get_upstreams_status", json!({})).await,
            );
            let found_up = up_status["upstreams"]
                .as_array()
                .unwrap()
                .iter()
                .find(|u| u["name"] == "mcp_up")
                .unwrap();
            assert_eq!(1, found_up["healthy"]);
            assert_eq!("closed", found_up["backends"][0]["circuit_state"]);
        }

        let cache_dir = tempfile::tempdir().unwrap();
        let dir_str = cache_dir.path().to_string_lossy().to_string();
        let cache = pingap_cache::new_cache_backend(&dir_str).unwrap();
        let mut req_hdr =
            pingora::http::RequestHeader::build("GET", b"/mcp-cached", None)
                .unwrap();
        let _ = req_hdr.insert_header(header::HOST, "mcp.example");
        let ctx = pingap_core::Ctx {
            cache: Some(Box::new(pingap_core::CacheInfo {
                namespace: Some("mcpns".to_string()),
                ..Default::default()
            })),
            ..Default::default()
        };
        use pingora::cache::key::CacheHashKey;
        let key = pingap_core::get_cache_key(&ctx, "GET", &req_hdr);
        let resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        let meta = pingora::cache::CacheMeta::new(
            std::time::SystemTime::now() + std::time::Duration::from_secs(60),
            std::time::SystemTime::now(),
            0,
            0,
            resp,
        );
        let internal = meta.serialize().unwrap();
        cache
            .cache
            .put(
                &key.combined(),
                b"mcpns",
                pingap_cache::CacheObject {
                    meta: (Bytes::from(internal.0), Bytes::from(internal.1)),
                    body: Bytes::from_static(b"mcp-body"),
                },
            )
            .await
            .unwrap();

        let purge_res = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "purge_cache",
                json!({
                    "directory": dir_str,
                    "namespace": "mcpns",
                    "url": "https://mcp.example/mcp-cached"
                }),
            )
            .await,
        );
        assert!(purge_res["removed"].as_u64().unwrap() >= 1);
    }

    #[tokio::test]
    async fn test_mcp_ro_upstreams_status_and_snapshot_purge_invalid_args() {
        let rw = "Bearer mcp-rw-err-tok";
        let ro = "Bearer mcp-ro-err-tok";
        let extra = format!(
            "enable_mcp = true\ntokens = [\"{}\"]\nreadonly_tokens = [\"{}\"]",
            token_entry("rw", "mcp-rw-err-tok"),
            token_entry("ro", "mcp-ro-err-tok"),
        );
        let (_dir, _file, admin, _mgr) = setup_admin("", &extra);

        // RO token can inspect upstreams status via MCP.
        let status_res = parse_tool_json(
            &tool_call(&admin, ro, "get_upstreams_status", json!({})).await,
        );
        assert_eq!(true, status_res["upstreams"].is_array());

        // `create_snapshot` on an empty stored config returns an error payload.
        let empty_snap = tool_call(
            &admin,
            rw,
            "create_snapshot",
            json!({ "remark": "empty" }),
        )
        .await;
        assert_eq!(
            true,
            empty_snap["result"]["isError"].as_bool() == Some(true)
                || empty_snap["error"].is_object(),
            "{empty_snap}"
        );

        // `purge_cache` rejects empty selectors, mutually exclusive fields,
        // malformed URLs, and namespace-only purge on memory:// backends.
        for bad_args in [
            json!({}),
            json!({ "key": "abc", "url": "https://mcp.example/x" }),
            json!({ "url": "not-a-valid-url" }),
            json!({ "directory": "memory://8m", "namespace": "ns_bad" }),
        ] {
            let res = tool_call(&admin, rw, "purge_cache", bad_args).await;
            assert_eq!(
                true,
                res["result"]["isError"].as_bool() == Some(true)
                    || res["error"].is_object(),
                "expected error for purge_cache args: {res}"
            );
        }
    }

    #[tokio::test]
    async fn test_mcp_cache_tools_status_lookup_masking_and_clear_all() {
        let _traffic_lock =
            crate::process::TRAFFIC_RUNTIME_TEST_LOCK.lock().await;
        use bytes::Bytes;
        use http::header;
        use pingap_core::{CacheInfo, CacheQueryRule, get_cache_key};
        use pingora::cache::{CacheMeta, Storage};
        use pingora::http::{RequestHeader, ResponseHeader};

        let rw = "Bearer mcp-cache-rw-tok";
        let ro = "Bearer mcp-cache-ro-tok";
        let cache_dir = tempfile::tempdir().unwrap();
        let dir_str = cache_dir.path().to_string_lossy().to_string();
        let backend_url = format!("{dir_str}?cache_max=0");

        let cache_toml = format!(
            r#"{SAMPLE_TOML}

[locations.mcp_loc]
upstream = "u1"
path = "/mcp"
plugins = ["mcp_cache"]

[plugins.mcp_cache]
category = "cache"
directory = "{backend_url}"
namespace = "mcpns_ui"
ignore_query = ["fbclid"]
"#
        );
        let extra = format!(
            "enable_mcp = true\ntokens = [\"{}\"]\nreadonly_tokens = [\"{}\"]",
            token_entry("rw", "mcp-cache-rw-tok"),
            token_entry("ro", "mcp-cache-ro-tok"),
        );
        let (_dir, _file, admin, mgr) = setup_admin(&cache_toml, &extra);
        let cfg = mgr
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(true)
            .unwrap();
        mgr.set_current_config(cfg);

        // Verify RO and RW tool counts and cache tool visibility.
        let (ro_list_code, ro_list) = mcp_call(
            &admin,
            Some(ro),
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        )
        .await;
        assert_eq!(200, ro_list_code);
        let ro_names: Vec<&str> = ro_list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(READ_TOOLS.len(), ro_names.len(), "{ro_names:?}");
        assert_eq!(true, ro_names.contains(&"get_cache_status"));
        assert_eq!(true, ro_names.contains(&"lookup_cache"));
        assert_eq!(false, ro_names.contains(&"purge_cache"));

        let (rw_list_code, rw_list) = mcp_call(
            &admin,
            Some(rw),
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        )
        .await;
        assert_eq!(200, rw_list_code);
        let rw_names: Vec<&str> = rw_list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            READ_TOOLS.len() + WRITE_TOOLS.len(),
            rw_names.len(),
            "{rw_names:?}"
        );

        // Seed entry directly on isolated FileCache backend.
        let file_cache = pingap_cache::new_cache_backend(&backend_url).unwrap();
        let query_rule =
            Some(Arc::new(CacheQueryRule::Ignore(vec!["fbclid".to_string()])));
        let ctx = Ctx {
            cache: Some(Box::new(CacheInfo {
                namespace: Some("mcpns_ui".to_string()),
                query_rule,
                ..Default::default()
            })),
            ..Default::default()
        };
        let mut req = RequestHeader::build("GET", b"/page?a=1", None).unwrap();
        let _ = req.insert_header(header::HOST, "mcp.example");
        let cache_key = get_cache_key(&ctx, "GET", &req);
        let mut resp = ResponseHeader::build(200, None).unwrap();
        let _ = resp.insert_header(header::SET_COOKIE, "tok=secret99");
        let meta = CacheMeta::new(
            std::time::SystemTime::now() + std::time::Duration::from_secs(60),
            std::time::SystemTime::now(),
            0,
            0,
            resp,
        );
        let span = pingora::cache::trace::Span::inactive().handle();
        let mut miss =
            Storage::get_miss_handler(file_cache, &cache_key, &meta, &span)
                .await
                .unwrap();
        miss.write_body(Bytes::from_static(b"MCP_SECRET_BODY"), true)
            .await
            .unwrap();
        miss.finish().await.unwrap();

        // RO `get_cache_status` exposes configured `mcp_cache` plugin and backend.
        let status_json = parse_tool_json(
            &tool_call(&admin, ro, "get_cache_status", json!({})).await,
        );
        assert_eq!(
            true,
            status_json["plugins"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["name"] == "mcp_cache")
        );

        // RO `lookup_cache` masks `set-cookie` and omits payload bytes.
        let ro_lookup_raw = tool_call(
            &admin,
            ro,
            "lookup_cache",
            json!({
                "plugin": "mcp_cache",
                "url": "https://mcp.example/page?a=1&fbclid=xyz"
            }),
        )
        .await;
        let ro_lookup = parse_tool_json(&ro_lookup_raw);
        let ro_entry = &ro_lookup["entries"][0];
        assert_eq!("disk", ro_entry["storage_tier"]);
        assert_eq!(
            "******",
            ro_entry["headers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|h| h[0]
                    .as_str()
                    .unwrap()
                    .eq_ignore_ascii_case("set-cookie"))
                .unwrap()[1]
        );
        assert_eq!(false, ro_lookup.to_string().contains("MCP_SECRET_BODY"));

        // RW `lookup_cache` returns unmasked header value.
        let rw_lookup = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "lookup_cache",
                json!({
                    "plugin": "mcp_cache",
                    "url": "https://mcp.example/page?a=1&fbclid=xyz"
                }),
            )
            .await,
        );
        assert_eq!(true, rw_lookup.to_string().contains("tok=secret99"));
        assert_eq!(false, rw_lookup.to_string().contains("MCP_SECRET_BODY"));

        // RW `purge_cache` with `clear_all: true` empties the backend.
        let clear_res = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "purge_cache",
                json!({ "plugin": "mcp_cache", "clear_all": true }),
            )
            .await,
        );
        assert_eq!(true, clear_res["removed"].as_u64().unwrap() >= 1);

        let after_lookup = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "lookup_cache",
                json!({
                    "plugin": "mcp_cache",
                    "url": "https://mcp.example/page?a=1"
                }),
            )
            .await,
        );
        assert_eq!(
            true,
            after_lookup["entries"].as_array().unwrap().is_empty()
        );

        // `get_traffic` supports multi-window queries & `clear_traffic` enforces RO/RW.
        let traffic_24h = parse_tool_json(
            &tool_call(&admin, ro, "get_traffic", json!({ "window": "24h" }))
                .await,
        );
        assert_eq!("24h", traffic_24h["window"]);

        let bad_window =
            tool_call(&admin, ro, "get_traffic", json!({ "window": "30d" }))
                .await;
        assert_eq!(-32602, bad_window["error"]["code"], "{bad_window}");

        let ro_clear_traffic =
            tool_call(&admin, ro, "clear_traffic", json!({})).await;
        assert_eq!(
            -32003, ro_clear_traffic["error"]["code"],
            "{ro_clear_traffic}"
        );

        let rw_clear_traffic = parse_tool_json(
            &tool_call(&admin, rw, "clear_traffic", json!({})).await,
        );
        assert_eq!(true, rw_clear_traffic["cleared"]);
    }

    #[tokio::test]
    async fn test_mcp_live_requests_and_bans_read_tools() {
        let (_dir, _file, admin, _manager) = setup_admin(
            SAMPLE_TOML,
            &format!(
                "enable_mcp = true\ntokens = [\"{}\"]\nreadonly_tokens = [\"{}\"]",
                token_entry("rw", "tok-rw"),
                token_entry("ro", "tok-ro"),
            ),
        );
        let ro = "Bearer tok-ro";

        {
            let _live_lock =
                crate::plugin::admin_live::LIVE_TAIL_TEST_LOCK.lock().await;
            pingap_core::set_live_tail_sample_rate(100);
            pingap_core::touch_live_tail_lease(0);
            pingap_core::record_live_request(pingap_core::LiveRequestEntry {
                id: 0,
                timestamp: 1_700_000_000_000,
                server: "web".to_string(),
                scheme: "https".to_string(),
                host: "mcp-live.example".to_string(),
                method: "GET".to_string(),
                uri: "/v1/health?ok=1&token=super-secret-val".to_string(),
                path: "/v1/health".to_string(),
                location: "l1".to_string(),
                upstream: "u1".to_string(),
                upstream_addr: "127.0.0.1:4000".to_string(),
                client_ip: "198.51.100.10".to_string(),
                status: 200,
                latency_ms: 4,
                upstream_latency_ms: Some(3),
                req_bytes: 0,
                resp_bytes: 128,
                request_id: None,
                proto: "HTTP/1.1".to_string(),
                tls_version: None,
            });

            let live = parse_tool_json(
                &tool_call(
                    &admin,
                    ro,
                    "get_recent_requests",
                    json!({
                        "host": "mcp-live.example",
                        "limit": 5,
                        "lease_secs": 20
                    }),
                )
                .await,
            );
            assert_eq!(true, live["active"]);
            let reqs = live["requests"].as_array().unwrap();
            assert_eq!(1, reqs.len());
            assert_eq!("/v1/health", reqs[0]["path"]);
            let uri = reqs[0]["uri"].as_str().unwrap();
            assert!(uri.contains("ok=1"), "{uri}");
            assert!(!uri.contains("super-secret-val"), "{uri}");
            pingap_core::touch_live_tail_lease(0);
        }

        let ban_ip = "203.0.113.77";
        pingap_core::ban_ip_manual(ban_ip, 60, "mcp ro check").unwrap();
        let bans_json = parse_tool_json(
            &tool_call(&admin, ro, "list_banned_ips", json!({})).await,
        );
        let bans = bans_json["bans"].as_array().unwrap();
        assert_eq!(true, bans.iter().any(|b| b["ip"].as_str() == Some(ban_ip)));
        assert_eq!(true, pingap_core::unban_ip(ban_ip));
    }

    #[tokio::test]
    async fn test_mcp_forbid_all_admin_location_storage_server_and_snapshot_invariants()
     {
        let doc = r#"
[basic]
name = "mcp-admin-inv"

[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[plugins.ip_allow]
category = "ip_restriction"
ip_list = ["127.0.0.1"]

[plugins.trail_hdr]
category = "response_headers"
add_headers = ["X-After: 1"]

[plugins.my_admin]
category = "admin"
path = "/admin"
authorizations = ["YWRtaW46cGFzc3dvcmQ="]
enable_mcp = true

[locations.adm]
host = "admin.internal"
path = "/admin"
match_methods = ["GET", "POST"]
match_headers = ["X-Gate: 1"]
plugins = ["ip_allow", "my_admin"]

[locations.l1]
upstream = "u1"
path = "/api"

[storages.adm_frag]
category = "config"
value = 'plugins = ["ip_allow", "my_admin"]'

[storages.srv_frag]
category = "config"
value = 'locations = ["adm_inc"]'

[locations.adm_inc]
path = "/adm-inc"
includes = ["adm_frag"]

[servers.web]
addr = "127.0.0.1:18080"
locations = ["adm", "l1"]

[servers.pub_web]
addr = "127.0.0.1:18081"
locations = ["l1"]

[servers.inc_srv]
addr = "127.0.0.1:18082"
includes = ["srv_frag"]
"#;
        let (_dir, _file, admin, _mgr) = setup_admin(
            doc,
            &format!(
                "enable_mcp = true\ntokens = [\"{}\"]",
                token_entry("rw", "tok-rw"),
            ),
        );
        let rw = "Bearer tok-rw";

        // 1. Mounting admin plugin (`my_admin` or `pingap:admin`) on any location -> -32003.
        for plugin_name in ["my_admin", "pingap:admin"] {
            let mount_existing = tool_call(
                &admin,
                rw,
                "upsert_config",
                json!({
                    "category": "location",
                    "name": "l1",
                    "config": { "upstream": "u1", "path": "/api", "plugins": [plugin_name] }
                }),
            )
            .await;
            assert_eq!(
                -32003, mount_existing["error"]["code"],
                "mount {plugin_name}: {mount_existing}"
            );

            let mount_new = tool_call(
                &admin,
                rw,
                "upsert_config",
                json!({
                    "category": "location",
                    "name": "shadow_adm",
                    "config": { "path": "/shadow", "plugins": [plugin_name] }
                }),
            )
            .await;
            assert_eq!(
                -32003, mount_new["error"]["code"],
                "new {plugin_name}: {mount_new}"
            );
        }

        // 2. Unmounting admin plugin, stripping ip_restriction, reordering plugins before admin,
        // or modifying host/path/match conditions on `adm` -> -32003.
        for bad_cfg in [
            json!({
                "host": "admin.internal",
                "path": "/admin",
                "match_methods": ["GET", "POST"],
                "match_headers": ["X-Gate: 1"],
                "plugins": ["ip_allow"]
            }),
            json!({
                "host": "admin.internal",
                "path": "/admin",
                "match_methods": ["GET", "POST"],
                "match_headers": ["X-Gate: 1"],
                "plugins": ["my_admin"]
            }),
            json!({
                "host": "admin.internal",
                "path": "/admin",
                "match_methods": ["GET", "POST"],
                "match_headers": ["X-Gate: 1"],
                "plugins": ["my_admin", "ip_allow"]
            }),
            json!({
                "host": "admin.internal",
                "path": "/admin",
                "match_methods": ["GET", "POST"],
                "match_headers": ["X-Gate: 1"],
                "plugins": ["trail_hdr", "ip_allow", "my_admin"]
            }),
            json!({
                "host": "public.example.com",
                "path": "/admin",
                "match_methods": ["GET", "POST"],
                "match_headers": ["X-Gate: 1"],
                "plugins": ["ip_allow", "my_admin"]
            }),
            json!({
                "host": "admin.internal",
                "path": "/other-admin",
                "match_methods": ["GET", "POST"],
                "match_headers": ["X-Gate: 1"],
                "plugins": ["ip_allow", "my_admin"]
            }),
            json!({
                "host": "admin.internal",
                "path": "/admin",
                "match_methods": ["GET"],
                "match_headers": ["X-Gate: 1"],
                "plugins": ["ip_allow", "my_admin"]
            }),
            json!({
                "host": "admin.internal",
                "path": "/admin",
                "match_methods": ["GET", "POST"],
                "match_headers": [],
                "plugins": ["ip_allow", "my_admin"]
            }),
        ] {
            let resp = tool_call(
                &admin,
                rw,
                "upsert_config",
                json!({
                    "category": "location",
                    "name": "adm",
                    "config": bad_cfg
                }),
            )
            .await;
            assert_eq!(-32003, resp["error"]["code"], "{resp}");
        }

        // Deleting an admin location -> -32003.
        let del_adm_loc = tool_call(
            &admin,
            rw,
            "delete_config",
            json!({ "category": "location", "name": "adm" }),
        )
        .await;
        assert_eq!(-32003, del_adm_loc["error"]["code"], "{del_adm_loc}");

        // apply_plugin_preset prepending a plugin to `adm` -> -32003.
        let preset_prepend = tool_call(
            &admin,
            rw,
            "apply_plugin_preset",
            json!({
                "plugin_names": ["trail_hdr"],
                "locations": ["adm"],
                "position": "prepend"
            }),
        )
        .await;
        assert_eq!(-32003, preset_prepend["error"]["code"], "{preset_prepend}");

        // 3. Storage `includes` bypasses: stripping ip_restriction, unmounting admin,
        // mounting admin onto l1 via includes, or tampering server includes -> -32003.
        let strip_via_storage = tool_call(
            &admin,
            rw,
            "upsert_config",
            json!({
                "category": "storage",
                "name": "adm_frag",
                "config": { "category": "config", "value": "plugins = [\"my_admin\"]" }
            }),
        )
        .await;
        assert_eq!(
            -32003, strip_via_storage["error"]["code"],
            "{strip_via_storage}"
        );

        let del_adm_storage = tool_call(
            &admin,
            rw,
            "delete_config",
            json!({ "category": "storage", "name": "adm_frag" }),
        )
        .await;
        assert_eq!(
            -32003, del_adm_storage["error"]["code"],
            "{del_adm_storage}"
        );

        let mount_l1_via_inc = tool_call(
            &admin,
            rw,
            "upsert_config",
            json!({
                "category": "location",
                "name": "l1",
                "config": { "upstream": "u1", "path": "/api", "includes": ["adm_frag"] }
            }),
        )
        .await;
        assert_eq!(
            -32003, mount_l1_via_inc["error"]["code"],
            "{mount_l1_via_inc}"
        );

        // 4. Server location bindings: removing `adm` from `web`, adding `adm` to `pub_web`,
        // deleting `web`, or changing `srv_frag` -> -32003.
        let unbind_srv = tool_call(
            &admin,
            rw,
            "upsert_config",
            json!({
                "category": "server",
                "name": "web",
                "config": { "addr": "127.0.0.1:18080", "locations": ["l1"] }
            }),
        )
        .await;
        assert_eq!(-32003, unbind_srv["error"]["code"], "{unbind_srv}");

        let bind_pub = tool_call(
            &admin,
            rw,
            "upsert_config",
            json!({
                "category": "server",
                "name": "pub_web",
                "config": { "addr": "127.0.0.1:18081", "locations": ["l1", "adm"] }
            }),
        )
        .await;
        assert_eq!(-32003, bind_pub["error"]["code"], "{bind_pub}");

        let del_srv = tool_call(
            &admin,
            rw,
            "delete_config",
            json!({ "category": "server", "name": "web" }),
        )
        .await;
        assert_eq!(-32003, del_srv["error"]["code"], "{del_srv}");

        let unbind_via_srv_storage = tool_call(
            &admin,
            rw,
            "upsert_config",
            json!({
                "category": "storage",
                "name": "srv_frag",
                "config": { "category": "config", "value": "locations = [\"l1\"]" }
            }),
        )
        .await;
        assert_eq!(
            -32003, unbind_via_srv_storage["error"]["code"],
            "{unbind_via_srv_storage}"
        );

        // 5. restore_snapshot altering admin location/ip_restriction/server binding -> -32003.
        let stripped_doc = doc.replace(
            r#"plugins = ["ip_allow", "my_admin"]"#,
            r#"plugins = ["my_admin"]"#,
        );
        let stripped_snap = admin
            .record_snapshot_from_toml(
                &PingapTomlConfig::from_toml(&stripped_doc).unwrap(),
                "manual",
                "strip-ip-allow",
                false,
            )
            .await
            .unwrap();
        let blocked_snap1 = tool_call(
            &admin,
            rw,
            "restore_snapshot",
            json!({ "snapshot_id": stripped_snap.id }),
        )
        .await;
        assert_eq!(-32003, blocked_snap1["error"]["code"], "{blocked_snap1}");

        let mounted_doc = doc.replace(
            "[locations.l1]\nupstream = \"u1\"\npath = \"/api\"",
            "[locations.l1]\nupstream = \"u1\"\npath = \"/api\"\nplugins = [\"pingap:admin\"]",
        );
        let mounted_snap = admin
            .record_snapshot_from_toml(
                &PingapTomlConfig::from_toml(&mounted_doc).unwrap(),
                "manual",
                "mount-builtin-admin",
                false,
            )
            .await
            .unwrap();
        let blocked_snap2 = tool_call(
            &admin,
            rw,
            "restore_snapshot",
            json!({ "snapshot_id": mounted_snap.id }),
        )
        .await;
        assert_eq!(-32003, blocked_snap2["error"]["code"], "{blocked_snap2}");

        // 6. Benign non-admin quick_site on existing `web` server & non-security update on `adm` succeed.
        let qs_ok = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "quick_site",
                json!({
                    "name": "blog",
                    "domains": ["blog.example.com"],
                    "upstreams": ["127.0.0.1:7002"],
                    "existing_server": "web"
                }),
            )
            .await,
        );
        assert_eq!("web", qs_ok["server"]);

        let adm_remark_ok = parse_tool_json(
            &tool_call(
                &admin,
                rw,
                "upsert_config",
                json!({
                    "category": "location",
                    "name": "adm",
                    "config": {
                        "host": "admin.internal",
                        "path": "/admin",
                        "match_methods": ["GET", "POST"],
                        "match_headers": ["X-Gate: 1"],
                        "plugins": ["ip_allow", "my_admin"],
                        "remark": "updated remark"
                    }
                }),
            )
            .await,
        );
        assert_eq!(true, adm_remark_ok["saved"]);
    }
}
