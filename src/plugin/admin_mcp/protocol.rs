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

//! JSON-RPC 2.0 wire framing, method dispatcher, shared parameter parsing,
//! and protocol error mapping for the Admin MCP endpoint.

use super::super::admin::{
    AdminServe, Identity, audit, config_error_response, get_request_body,
};
use super::definitions::{
    resource_templates, static_resources, tool_definitions,
};
use super::read_tools::{call_read_tool, handle_resources_read};
use super::write_tools::call_write_tool;
use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode, header};
use pingap_core::HttpResponse;
use pingora::proxy::Session;
use serde_json::{Map, Value, json};

pub(super) const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

pub(super) const READ_TOOLS: [&str; 14] = [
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

pub(super) const WRITE_TOOLS: [&str; 9] = [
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

pub(super) const CONFIG_CATEGORIES: [&str; 8] = [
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

pub(super) struct JsonRpcFailure {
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

    pub(super) fn ok(id: Value, code: i64, message: impl Into<String>) -> Self {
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

pub(in crate::plugin) async fn handle_mcp_request(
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

pub(super) fn tool_ok_json(value: &Value) -> Value {
    let text =
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".into());
    json!({
        "content": [{
            "type": "text",
            "text": text,
        }]
    })
}

pub(super) fn tool_error_text(message: impl Into<String>) -> Value {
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

pub(super) fn req_str(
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

pub(super) fn opt_str(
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

pub(super) fn opt_bool(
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

pub(super) fn validate_config_category(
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

pub(super) fn response_error_message(resp: &HttpResponse) -> String {
    let raw = String::from_utf8_lossy(&resp.body);
    serde_json::from_str::<Value>(&raw)
        .ok()
        .and_then(|v| {
            v.get("message").and_then(Value::as_str).map(str::to_string)
        })
        .unwrap_or_else(|| raw.into_owned())
}

pub(super) fn parse_response_json(resp: &HttpResponse) -> Value {
    serde_json::from_slice::<Value>(&resp.body).unwrap_or_else(|_| json!({}))
}

pub(super) fn error_to_jsonrpc(
    id: &Value,
    err: &pingora::Error,
) -> JsonRpcFailure {
    let resp = config_error_response(err);
    JsonRpcFailure::ok(id.clone(), -32603, response_error_message(&resp))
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
