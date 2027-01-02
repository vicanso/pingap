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

//! MCP tool and resource JSON Schema catalogs.

use super::protocol::CONFIG_CATEGORIES;
use serde_json::{Value, json};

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

pub(super) fn tool_definitions(read_only: bool) -> Vec<Value> {
    let mut tools = read_only_tool_definitions();
    if !read_only {
        tools.extend(write_tool_definitions());
    }
    tools
}

pub(super) fn static_resources() -> Value {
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

pub(super) fn resource_templates() -> Value {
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
