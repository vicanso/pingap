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

use crate::config_convert::{
    ConfigBlock, ParsedLocation, ParsedServer, assemble_toml,
};
use crate::{Error, Result};
use kdl::{KdlDocument, KdlNode, KdlValue};
use toml::Value as TomlValue;
use toml::map::Map as TomlMap;
use tracing::warn;

/// Fields that are always TOML arrays in pingap configs, even with a single
/// value, when no per-category [`crate::PluginSchema`] overrides the scope.
fn is_always_list(field: &str) -> bool {
    matches!(
        field,
        "addrs"
            | "locations"
            | "plugins"
            | "includes"
            | "modules"
            | "proxy_set_headers"
            | "proxy_add_headers"
            | "webhook_notifications"
            | "webhook_headers"
            | "match_methods"
            | "match_headers"
            | "match_query"
            | "match_cookies"
            | "trusted_proxies"
            | "labels"
            | "allow_ips"
            | "deny_ips"
            | "credentials"
            | "cooldown_status_codes"
            | "block_paths"
            | "whitelist"
            | "tokens"
            | "readonly_tokens"
            | "authorizations"
            | "readonly_authorizations"
    )
}

#[derive(Clone, Copy)]
enum ListScope {
    Default,
    Plugin(Option<crate::PluginSchema>),
    Subfields(&'static [crate::PluginFieldSpec]),
}

impl ListScope {
    fn is_list(self, field: &str) -> bool {
        match self {
            Self::Default | Self::Plugin(None) => is_always_list(field),
            Self::Plugin(Some(schema)) => schema.is_list_field(field),
            Self::Subfields(fields) => fields
                .iter()
                .find(|spec| spec.name == field)
                .is_some_and(|spec| spec.field_type.is_list()),
        }
    }

    fn table_subfields(
        self,
        field: &str,
    ) -> Option<&'static [crate::PluginFieldSpec]> {
        match self {
            Self::Plugin(Some(schema)) => schema
                .field(field)
                .and_then(|spec| spec.field_type.table_fields()),
            Self::Subfields(fields) => fields
                .iter()
                .find(|spec| spec.name == field)
                .and_then(|spec| spec.field_type.table_fields()),
            Self::Default | Self::Plugin(None) => None,
        }
    }
}

fn peek_kdl_plugin_category(node: &KdlNode) -> Option<&str> {
    if let Some(category) = node
        .entries()
        .iter()
        .find(|e| e.name().is_some_and(|n| n.value() == "category"))
        .and_then(|e| e.value().as_string())
    {
        return Some(category);
    }
    node.children()?.nodes().iter().find_map(|child| {
        if child.name().value() != "category" {
            return None;
        }
        child
            .entries()
            .iter()
            .find(|e| e.name().is_none())
            .and_then(|e| e.value().as_string())
    })
}

fn plugin_list_scope(node: &KdlNode) -> ListScope {
    ListScope::Plugin(
        peek_kdl_plugin_category(node).and_then(crate::plugin_schema),
    )
}

/// Collect all positional args of a node into a TOML array.
fn collect_args_as_array(node: &KdlNode) -> TomlValue {
    let items: Vec<TomlValue> = node
        .entries()
        .iter()
        .filter(|e| e.name().is_none())
        .map(|e| kdl_value_to_toml(e.value()))
        .collect();
    TomlValue::Array(items)
}

/// Insert `value` into `map` under `key`, with merge semantics:
///
/// - If the existing value is an Array, the new value (or its elements if
///   also an Array) are **appended** rather than overwriting. This supports
///   the common KDL pattern of multiple same-name nodes for a list:
///   ```kdl
///   addrs "127.0.0.1:8080"
///   addrs "127.0.0.1:8081"
///   ```
/// - Otherwise (existing scalar or no existing value) the new value wins.
fn map_insert_or_append(
    map: &mut TomlMap<String, TomlValue>,
    key: String,
    value: TomlValue,
) {
    if let Some(TomlValue::Array(existing)) = map.get_mut(&key) {
        match value {
            TomlValue::Array(new_items) => existing.extend(new_items),
            other => existing.push(other),
        }
    } else {
        map.insert(key, value);
    }
}

/// Convert a KdlValue to a TomlValue.
fn kdl_value_to_toml(value: &KdlValue) -> TomlValue {
    match value {
        KdlValue::String(s) => TomlValue::String(s.clone()),
        KdlValue::Integer(i) => TomlValue::Integer(*i as i64),
        KdlValue::Float(f) => TomlValue::Float(*f),
        KdlValue::Bool(b) => TomlValue::Boolean(*b),
        KdlValue::Null => TomlValue::String(String::new()),
    }
}

/// Get the first positional argument from a node as a String (used as item name).
fn get_node_name_arg(node: &KdlNode) -> Result<String> {
    node.entries()
        .iter()
        .find(|e| e.name().is_none())
        .map(|e| match e.value() {
            KdlValue::String(s) => s.clone(),
            KdlValue::Integer(i) => i.to_string(),
            KdlValue::Float(f) => f.to_string(),
            KdlValue::Bool(b) => b.to_string(),
            KdlValue::Null => String::new(),
        })
        .ok_or_else(|| Error::Invalid {
            message: format!(
                "'{}' node requires a name as first argument",
                node.name().value()
            ),
        })
}

/// One element of an `item` list. `item "a"` is the value itself; an `item`
/// with a block or named properties is a table.
///
/// The plain value used to be read as a table too, an empty one, so the
/// `item "a"` the writer produced came back as `{}`.
fn item_node_to_toml_scoped(
    node: &KdlNode,
    scope: ListScope,
) -> Result<TomlValue> {
    let plain = node.children().is_none()
        && node.entries().iter().all(|e| e.name().is_none());
    if !plain {
        return Ok(TomlValue::Table(node_to_toml_map_scoped(node, scope)?));
    }
    let mut values: Vec<TomlValue> = node
        .entries()
        .iter()
        .map(|e| kdl_value_to_toml(e.value()))
        .collect();
    Ok(match values.len() {
        0 => TomlValue::Table(TomlMap::new()),
        1 => values.remove(0),
        _ => TomlValue::Array(values),
    })
}

fn child_node_to_toml_with_subfields(
    node: &KdlNode,
    subfields: Option<&'static [crate::PluginFieldSpec]>,
) -> Result<TomlValue> {
    let Some(subfields) = subfields else {
        return child_node_to_toml(node);
    };
    if node.entries().is_empty()
        && node.children().is_none_or(|c| c.nodes().is_empty())
    {
        return Ok(TomlValue::Array(Vec::new()));
    }
    let sub_scope = ListScope::Subfields(subfields);
    if let Some(children) = node.children() {
        let nodes = children.nodes();
        if !nodes.is_empty() && nodes.iter().all(|n| n.name().value() == "item")
        {
            let arr: Result<Vec<TomlValue>> = nodes
                .iter()
                .map(|n| item_node_to_toml_scoped(n, sub_scope))
                .collect();
            return Ok(TomlValue::Array(arr?));
        }
        return Ok(TomlValue::Array(vec![TomlValue::Table(
            node_to_toml_map_scoped(node, sub_scope)?,
        )]));
    }
    let val = child_node_to_toml(node)?;
    Ok(match val {
        TomlValue::Table(_) => TomlValue::Array(vec![val]),
        other => other,
    })
}

/// Convert a child property node to a TOML value:
/// - No args/props/children → empty string
/// - Has children, all named `item` → Array of Tables (matches `write_kdl_property` output)
/// - Has children (mixed/other) → recursive table
/// - Single positional arg → scalar
/// - Multiple positional args → array
/// - Named props only → table
fn child_node_to_toml(node: &KdlNode) -> Result<TomlValue> {
    if let Some(children) = node.children() {
        let nodes = children.nodes();
        // All-`item` children → an array, one element per `item`
        // (produced by write_kdl_property).
        if !nodes.is_empty() && nodes.iter().all(|n| n.name().value() == "item")
        {
            let arr: Result<Vec<TomlValue>> = nodes
                .iter()
                .map(|n| item_node_to_toml_scoped(n, ListScope::Default))
                .collect();
            return Ok(TomlValue::Array(arr?));
        }
        return Ok(TomlValue::Table(node_to_toml_map_scoped(
            node,
            ListScope::Default,
        )?));
    }

    let positional: Vec<TomlValue> = node
        .entries()
        .iter()
        .filter(|e| e.name().is_none())
        .map(|e| kdl_value_to_toml(e.value()))
        .collect();

    let named: TomlMap<String, TomlValue> = node
        .entries()
        .iter()
        .filter_map(|e| {
            e.name()
                .map(|n| (n.value().to_string(), kdl_value_to_toml(e.value())))
        })
        .collect();

    if positional.is_empty() && named.is_empty() {
        return Ok(TomlValue::String(String::new()));
    }
    if positional.is_empty() {
        return Ok(TomlValue::Table(named));
    }
    if positional.len() == 1 {
        Ok(positional
            .into_iter()
            .next()
            .unwrap_or(TomlValue::String(String::new())))
    } else {
        Ok(TomlValue::Array(positional))
    }
}

/// Convert a node's inline named properties + child nodes to a TOML map.
fn node_to_toml_map(node: &KdlNode) -> Result<TomlMap<String, TomlValue>> {
    node_to_toml_map_scoped(node, ListScope::Default)
}

fn node_to_toml_map_scoped(
    node: &KdlNode,
    scope: ListScope,
) -> Result<TomlMap<String, TomlValue>> {
    let mut map = TomlMap::new();

    // Inline named properties (e.g., `upstream "name" health_check="http://..."`)
    // Known list fields are wrapped in a single-element array.
    for entry in node.entries() {
        if let Some(key) = entry.name() {
            let key_str = key.value().to_string();
            let val = if scope.is_list(&key_str) {
                TomlValue::Array(vec![kdl_value_to_toml(entry.value())])
            } else {
                kdl_value_to_toml(entry.value())
            };
            map.insert(key_str, val);
        }
    }

    if let Some(children) = node.children() {
        for child in children.nodes() {
            let key = child.name().value().to_string();
            let subfields = scope.table_subfields(&key);
            let value = if subfields.is_none()
                && scope.is_list(&key)
                && child.children().is_none()
            {
                let discarded: Vec<&str> = child
                    .entries()
                    .iter()
                    .filter_map(|e| e.name().map(|n| n.value()))
                    .collect();
                if !discarded.is_empty() {
                    warn!(
                        field = key,
                        discarded = discarded.join(", "),
                        "KDL list field has named properties that will be ignored; \
                         only positional arguments are collected into the array"
                    );
                }
                collect_args_as_array(child)
            } else {
                child_node_to_toml_with_subfields(child, subfields)?
            };
            map_insert_or_append(&mut map, key, value);
        }
    }

    Ok(map)
}

/// Insert a named entry into a section table in root.
/// Process a location node, extracting nested upstream/plugin blocks.
///
/// ```kdl
/// location "api" {
///     path "/api"
///     plugins "rate-limit"
///     upstream "backend" {
///         addrs "127.0.0.1:8080"
///     }
/// }
/// ```
///
/// Nested upstreams are extracted to top-level upstreams.
/// If no explicit `upstream "..."` child exists, auto-set from nested block name.
/// Nested plugin blocks are extracted to top-level plugins.
fn process_location_node(node: &KdlNode) -> Result<ParsedLocation> {
    let mut upstreams = TomlMap::new();
    let mut plugins = TomlMap::new();
    let mut first_upstream_name: Option<String> = None;
    let mut plugin_names: Vec<String> = Vec::new();
    let mut loc_map = TomlMap::new();

    // Inline named properties (skip positional = item name)
    for entry in node.entries() {
        if let Some(key) = entry.name() {
            let key_str = key.value().to_string();
            let val = if is_always_list(&key_str) {
                TomlValue::Array(vec![kdl_value_to_toml(entry.value())])
            } else {
                kdl_value_to_toml(entry.value())
            };
            loc_map.insert(key_str, val);
        }
    }

    if let Some(children) = node.children() {
        for child in children.nodes() {
            let child_name = child.name().value();
            match child_name {
                "upstream" | "upstreams" => {
                    if child.children().is_some() {
                        // Nested upstream block with its own attrs
                        let up_name = get_node_name_arg(child)?;
                        if first_upstream_name.is_none() {
                            first_upstream_name = Some(up_name.clone());
                        }
                        upstreams.insert(
                            up_name,
                            TomlValue::Table(node_to_toml_map(child)?),
                        );
                    } else {
                        // Reference: `upstream "backend"`
                        loc_map.insert(
                            child_name.to_string(),
                            child_node_to_toml(child)?,
                        );
                    }
                },
                "plugin" | "plugins" => {
                    // A plugin *definition* has either a child block OR inline named
                    // properties (key=value). A plain reference list has only
                    // positional args: `plugins "rate-limit" "auth"`.
                    let is_definition = child.children().is_some()
                        || child.entries().iter().any(|e| e.name().is_some());
                    if is_definition {
                        let plug_name = get_node_name_arg(child)?;
                        plugin_names.push(plug_name.clone());
                        plugins.insert(
                            plug_name,
                            TomlValue::Table(node_to_toml_map_scoped(
                                child,
                                plugin_list_scope(child),
                            )?),
                        );
                    } else {
                        // Plugin reference list: `plugins "rate-limit" "auth"`
                        loc_map.insert(
                            "plugins".to_string(),
                            collect_args_as_array(child),
                        );
                    }
                },
                _ => {
                    let key = child_name.to_string();
                    let value = if is_always_list(child_name)
                        && child.children().is_none()
                    {
                        collect_args_as_array(child)
                    } else {
                        child_node_to_toml(child)?
                    };
                    map_insert_or_append(&mut loc_map, key, value);
                },
            }
        }
    }

    // Auto-set upstream reference from nested block
    if let Some(up_name) = first_upstream_name
        && !loc_map.contains_key("upstream")
    {
        loc_map.insert("upstream".to_string(), TomlValue::String(up_name));
    }

    // Auto-populate plugins list from nested plugin blocks
    if !plugin_names.is_empty() {
        let mut all: Vec<String> = loc_map
            .get("plugins")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        for pname in plugin_names {
            if !all.contains(&pname) {
                all.push(pname);
            }
        }
        loc_map.insert(
            "plugins".to_string(),
            TomlValue::Array(all.into_iter().map(TomlValue::String).collect()),
        );
    }

    Ok(ParsedLocation {
        location: loc_map,
        upstreams,
        plugins,
    })
}

/// Process a server node, extracting nested location/plugin/certificate blocks.
///
/// ```kdl
/// server "web" {
///     addr "0.0.0.0:443"
///     location "api" {
///         path "/api"
///         upstream "backend" {
///             addrs "127.0.0.1:8080"
///         }
///     }
/// }
/// ```
///
/// Nested locations are extracted to top-level and auto-added to `locations` list.
fn process_server_node(node: &KdlNode) -> Result<ParsedServer> {
    let mut locations = TomlMap::new();
    let mut upstreams = TomlMap::new();
    let mut plugins = TomlMap::new();
    let mut certificates = TomlMap::new();
    let mut location_names: Vec<String> = Vec::new();
    let mut server_map = TomlMap::new();

    // Inline named properties
    for entry in node.entries() {
        if let Some(key) = entry.name() {
            let key_str = key.value().to_string();
            let val = if is_always_list(&key_str) {
                TomlValue::Array(vec![kdl_value_to_toml(entry.value())])
            } else {
                kdl_value_to_toml(entry.value())
            };
            server_map.insert(key_str, val);
        }
    }

    if let Some(children) = node.children() {
        for child in children.nodes() {
            let child_name = child.name().value();
            match child_name {
                "location" | "locations" => {
                    if child.children().is_some() {
                        let loc_name = get_node_name_arg(child)?;
                        location_names.push(loc_name.clone());
                        let parsed = process_location_node(child)?;
                        locations.insert(
                            loc_name,
                            TomlValue::Table(parsed.location),
                        );
                        upstreams.extend(parsed.upstreams);
                        plugins.extend(parsed.plugins);
                    } else {
                        // Locations reference list: `locations "api" "static"` → always array
                        server_map.insert(
                            "locations".to_string(),
                            collect_args_as_array(child),
                        );
                    }
                },
                "plugin" | "plugins" => {
                    let is_definition = child.children().is_some()
                        || child.entries().iter().any(|e| e.name().is_some());
                    if is_definition {
                        let plug_name = get_node_name_arg(child)?;
                        plugins.insert(
                            plug_name,
                            TomlValue::Table(node_to_toml_map_scoped(
                                child,
                                plugin_list_scope(child),
                            )?),
                        );
                    } else {
                        server_map.insert(
                            "plugins".to_string(),
                            collect_args_as_array(child),
                        );
                    }
                },
                "certificate" | "certificates" => {
                    if child.children().is_some() {
                        let cert_name = get_node_name_arg(child)?;
                        certificates.insert(
                            cert_name,
                            TomlValue::Table(node_to_toml_map(child)?),
                        );
                    } else {
                        server_map.insert(
                            child_name.to_string(),
                            child_node_to_toml(child)?,
                        );
                    }
                },
                _ => {
                    let key = child_name.to_string();
                    let value = if is_always_list(child_name)
                        && child.children().is_none()
                    {
                        collect_args_as_array(child)
                    } else {
                        child_node_to_toml(child)?
                    };
                    map_insert_or_append(&mut server_map, key, value);
                },
            }
        }
    }

    // Auto-populate locations list from nested location blocks
    if !location_names.is_empty() {
        let mut all: Vec<String> = server_map
            .get("locations")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        for lname in location_names {
            if !all.contains(&lname) {
                all.push(lname);
            }
        }
        server_map.insert(
            "locations".to_string(),
            TomlValue::Array(all.into_iter().map(TomlValue::String).collect()),
        );
    }

    Ok(ParsedServer {
        server: server_map,
        locations,
        upstreams,
        plugins,
        certificates,
    })
}

/// Convert KDL configuration text to TOML format string.
///
/// Supports both flat and nested block styles:
///
/// Flat style:
/// ```kdl
/// server "web" {
///     addr "0.0.0.0:443"
///     locations "api"
/// }
/// upstream "backend" {
///     addrs "127.0.0.1:8080" "127.0.0.1:8081"
/// }
/// location "api" {
///     upstream "backend"
///     path "/api"
/// }
/// ```
///
/// Nested style:
/// ```kdl
/// server "web" {
///     addr "0.0.0.0:443"
///     location "api" {
///         path "/api"
///         upstream "backend" {
///             addrs "127.0.0.1:8080"
///         }
///     }
/// }
/// ```
pub fn convert_kdl_to_toml(input: &str) -> Result<String> {
    let doc: KdlDocument = input.parse().map_err(|e| Error::Invalid {
        message: format!("KDL parse error: {e}"),
    })?;

    let mut blocks = Vec::new();
    for node in doc.nodes() {
        let node_type = node.name().value();

        let parsed = match node_type {
            "basic" => ConfigBlock::Basic(node_to_toml_map(node)?),
            "server" | "servers" => ConfigBlock::Server(
                get_node_name_arg(node)?,
                process_server_node(node)?,
            ),
            "stream" | "streams" => ConfigBlock::Stream(
                get_node_name_arg(node)?,
                node_to_toml_map(node)?,
            ),
            "location" | "locations" => ConfigBlock::Location(
                get_node_name_arg(node)?,
                process_location_node(node)?,
            ),
            "upstream" | "upstreams" => ConfigBlock::Upstream(
                get_node_name_arg(node)?,
                node_to_toml_map(node)?,
            ),
            "plugin" | "plugins" => ConfigBlock::Plugin(
                get_node_name_arg(node)?,
                node_to_toml_map_scoped(node, plugin_list_scope(node))?,
            ),
            "certificate" | "certificates" => ConfigBlock::Certificate(
                get_node_name_arg(node)?,
                node_to_toml_map(node)?,
            ),
            "storage" | "storages" => ConfigBlock::Storage(
                get_node_name_arg(node)?,
                node_to_toml_map(node)?,
            ),
            _ => {
                return Err(Error::Invalid {
                    message: format!("unknown KDL node type: {node_type}"),
                });
            },
        };
        blocks.push(parsed);
    }

    assemble_toml(blocks)
}

// ── TOML → KDL ──────────────────────────────────────────────────────────────

fn kdl_escape_string(s: &str) -> String {
    let escaped = s
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    format!("\"{escaped}\"")
}

/// A float that reads back as a float: `50.0`, not `50`, which is an
/// integer to the parser.
fn format_float(value: f64) -> String {
    if value.is_finite() && value.fract() == 0.0 {
        format!("{value:.1}")
    } else {
        value.to_string()
    }
}

/// Render a single TOML value as a KDL argument token.
/// Arrays are rendered as space-separated tokens (for child nodes).
fn toml_value_to_kdl_arg(value: &TomlValue) -> Result<String> {
    match value {
        TomlValue::String(s) => Ok(kdl_escape_string(s)),
        TomlValue::Integer(i) => Ok(i.to_string()),
        TomlValue::Float(f) => Ok(format_float(*f)),
        TomlValue::Boolean(b) => Ok(format!("#{b}")), // KDL v2: #true / #false
        TomlValue::Datetime(dt) => Ok(kdl_escape_string(&dt.to_string())),
        TomlValue::Array(arr) => Ok(arr
            .iter()
            .map(toml_value_to_kdl_arg)
            .collect::<Result<Vec<_>>>()?
            .join(" ")),
        // Tables must be handled by write_kdl_property, never rendered inline.
        TomlValue::Table(_) => Err(Error::Invalid {
            message: "nested TOML table inside a scalar or nested array cannot be serialized inline in KDL"
                .to_string(),
        }),
    }
}

fn kdl_indent(n: usize) -> String {
    "    ".repeat(n)
}

fn format_kdl_key(key: &str) -> String {
    let bare = !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && !key.bytes().next().is_some_and(|b| b.is_ascii_digit());
    if bare {
        key.to_string()
    } else {
        kdl_escape_string(key)
    }
}

/// Write one TOML key-value pair as a KDL child node at the given indent.
fn write_kdl_property(
    out: &mut String,
    key: &str,
    value: &TomlValue,
    indent: usize,
    scope: ListScope,
) -> Result<()> {
    let pad = kdl_indent(indent);
    let rendered_key = format_kdl_key(key);
    let always_list = scope.is_list(key);
    let sub_scope = scope
        .table_subfields(key)
        .map_or(ListScope::Default, ListScope::Subfields);
    match value {
        TomlValue::Table(t) => {
            out.push_str(&format!("{pad}{rendered_key} {{\n"));
            for (k, v) in t {
                write_kdl_property(out, k, v, indent + 1, sub_scope)?;
            }
            out.push_str(&format!("{pad}}}\n"));
        },
        TomlValue::Array(arr) => {
            if arr.iter().any(|v| matches!(v, TomlValue::Table(_))) {
                // Array of inline tables → each Table becomes an `item { }` child block.
                // This preserves all data without silently dropping nested structure.
                // KDL syntax: `key { item { k1 v1; k2 v2 }  item { ... } }`
                out.push_str(&format!("{pad}{rendered_key} {{\n"));
                for elem in arr {
                    match elem {
                        TomlValue::Table(t) => {
                            out.push_str(&format!(
                                "{}item {{\n",
                                kdl_indent(indent + 1)
                            ));
                            for (k, v) in t {
                                write_kdl_property(
                                    out,
                                    k,
                                    v,
                                    indent + 2,
                                    sub_scope,
                                )?;
                            }
                            out.push_str(&format!(
                                "{}}}\n",
                                kdl_indent(indent + 1)
                            ));
                        },
                        other => {
                            // Scalar mixed into a table array (unusual in TOML, but valid)
                            out.push_str(&format!(
                                "{}item {}\n",
                                kdl_indent(indent + 1),
                                toml_value_to_kdl_arg(other)?
                            ));
                        },
                    }
                }
                out.push_str(&format!("{pad}}}\n"));
            } else if arr.is_empty() && scope.table_subfields(key).is_some() {
                out.push_str(&format!("{pad}{rendered_key} {{\n{pad}}}\n"));
            } else if arr.is_empty() && !always_list {
                // Nothing to write: a node without values reads back as an
                // empty string, which is not what an empty list is. Left
                // out, the key is simply unset.
            } else if arr.len() == 1 && !always_list {
                // One value on the line reads back as that value, not as a
                // list of one: `ip_list "1.2.3.4"` came back a string, and
                // the plugin, finding no list, had no addresses to deny.
                // The `item` form keeps it a list. Fields marked as lists in
                // the active `ListScope` stay lists whatever they look like.
                out.push_str(&format!("{pad}{rendered_key} {{\n"));
                for elem in arr {
                    out.push_str(&format!(
                        "{}item {}\n",
                        kdl_indent(indent + 1),
                        toml_value_to_kdl_arg(elem)?
                    ));
                }
                out.push_str(&format!("{pad}}}\n"));
            } else {
                // Homogeneous scalar array → space-separated args on one line
                let items: Vec<String> = arr
                    .iter()
                    .map(toml_value_to_kdl_arg)
                    .collect::<Result<Vec<_>>>()?;
                out.push_str(&format!(
                    "{pad}{rendered_key} {}\n",
                    items.join(" ")
                ));
            }
        },
        _ => {
            out.push_str(&format!(
                "{pad}{rendered_key} {}\n",
                toml_value_to_kdl_arg(value)?
            ));
        },
    }
    Ok(())
}

/// Write a named section entry (e.g., `upstream "backend" { ... }`) to `out`.
fn write_kdl_section(
    out: &mut String,
    node_type: &str,
    name: &str,
    value: &TomlValue,
) -> Result<()> {
    out.push_str(&format!("{node_type} {} {{\n", kdl_escape_string(name)));
    if let TomlValue::Table(t) = value {
        let scope = if node_type == "plugin" {
            ListScope::Plugin(
                t.get("category")
                    .and_then(TomlValue::as_str)
                    .and_then(crate::plugin_schema),
            )
        } else {
            ListScope::Default
        };
        for (k, v) in t {
            write_kdl_property(out, k, v, 1, scope)?;
        }
    }
    out.push_str("}\n\n");
    Ok(())
}

/// Convert a TOML configuration string to KDL format.
///
/// The output uses a flat per-item style:
/// ```kdl
/// upstream "backend" {
///     addrs "127.0.0.1:8080" "127.0.0.1:8081"
///     health_check "http://backend/health"
/// }
/// ```
pub fn convert_toml_to_kdl(input: &str) -> Result<String> {
    let value: TomlValue =
        toml::from_str(input).map_err(|e| Error::De { source: e })?;
    let TomlValue::Table(root) = value else {
        return Err(Error::Invalid {
            message: "expected TOML root table".to_string(),
        });
    };

    let mut out = String::new();

    // basic
    if let Some(TomlValue::Table(basic)) = root.get("basic") {
        out.push_str("basic {\n");
        for (k, v) in basic {
            write_kdl_property(&mut out, k, v, 1, ListScope::Default)?;
        }
        out.push_str("}\n\n");
    }

    for (section, node_type) in [
        ("upstreams", "upstream"),
        ("locations", "location"),
        ("servers", "server"),
        ("streams", "stream"),
        ("plugins", "plugin"),
        ("certificates", "certificate"),
        ("storages", "storage"),
    ] {
        if let Some(TomlValue::Table(items)) = root.get(section) {
            for (name, value) in items {
                write_kdl_section(&mut out, node_type, name, value)?;
            }
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_basic_flat_kdl_to_toml() {
        let kdl_input = r#"
upstream "backend" {
    addrs "127.0.0.1:8080" "127.0.0.1:8081"
    health_check "http://backend/health?connection_timeout=3s"
}

location "api" {
    upstream "backend"
    path "/api"
}

server "web" {
    addr "0.0.0.0:3000"
    locations "api"
}
"#;
        let toml_str = convert_kdl_to_toml(kdl_input).unwrap();
        let value: toml::Value = toml::from_str(&toml_str).unwrap();
        let root = value.as_table().unwrap();

        let upstream = &root["upstreams"]["backend"];
        let addrs = upstream["addrs"].as_array().unwrap();
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0].as_str().unwrap(), "127.0.0.1:8080");

        let location = &root["locations"]["api"];
        assert_eq!(location["upstream"].as_str().unwrap(), "backend");
        assert_eq!(location["path"].as_str().unwrap(), "/api");

        let server = &root["servers"]["web"];
        assert_eq!(server["addr"].as_str().unwrap(), "0.0.0.0:3000");
        let locs = server["locations"].as_array().unwrap();
        assert_eq!(locs[0].as_str().unwrap(), "api");
    }

    #[test]
    fn test_basic_section_kdl_to_toml() {
        let kdl_input = r#"
basic {
    worker_threads 4
    daemon #true
    grace_period "10s"
    shutdown_drain_delay "10s"
}
"#;
        let toml_str = convert_kdl_to_toml(kdl_input).unwrap();
        let value: toml::Value = toml::from_str(&toml_str).unwrap();
        let basic = &value["basic"];
        assert_eq!(basic["worker_threads"].as_integer().unwrap(), 4);
        assert_eq!(basic["daemon"].as_bool().unwrap(), true);
        assert_eq!(basic["grace_period"].as_str().unwrap(), "10s");
        assert_eq!(basic["shutdown_drain_delay"].as_str().unwrap(), "10s");
    }

    #[test]
    fn test_nested_server_location_upstream() {
        let kdl_input = r#"
server "web" {
    addr "0.0.0.0:3000"
    location "api" {
        path "/api"
        upstream "backend" {
            addrs "127.0.0.1:8080"
        }
    }
}
"#;
        let toml_str = convert_kdl_to_toml(kdl_input).unwrap();
        let value: toml::Value = toml::from_str(&toml_str).unwrap();
        let root = value.as_table().unwrap();

        // Server has locations list
        let server = &root["servers"]["web"];
        let locs = server["locations"].as_array().unwrap();
        assert_eq!(locs[0].as_str().unwrap(), "api");

        // Location has auto-set upstream ref
        let loc = &root["locations"]["api"];
        assert_eq!(loc["upstream"].as_str().unwrap(), "backend");

        // Upstream was extracted to top-level
        let up = &root["upstreams"]["backend"];
        let addrs = up["addrs"].as_array().unwrap();
        assert_eq!(addrs[0].as_str().unwrap(), "127.0.0.1:8080");
    }

    #[test]
    fn test_inline_properties() {
        let kdl_input = r#"
upstream "backend" health_check="http://backend/health" {
    addrs "127.0.0.1:8080"
}
"#;
        let toml_str = convert_kdl_to_toml(kdl_input).unwrap();
        let value: toml::Value = toml::from_str(&toml_str).unwrap();
        let up = &value["upstreams"]["backend"];
        assert_eq!(
            up["health_check"].as_str().unwrap(),
            "http://backend/health"
        );
        assert_eq!(
            up["addrs"].as_array().unwrap()[0].as_str().unwrap(),
            "127.0.0.1:8080"
        );
    }

    #[test]
    fn test_duplicate_same_name_nodes_appended() {
        // Multiple same-name nodes should be merged into one array, not overwritten
        let kdl_input = r#"
upstream "backend" {
    addrs "127.0.0.1:8080"
    addrs "127.0.0.1:8081"
    addrs "127.0.0.1:8082"
}
"#;
        let toml_str = convert_kdl_to_toml(kdl_input).unwrap();
        let value: toml::Value = toml::from_str(&toml_str).unwrap();
        let addrs = value["upstreams"]["backend"]["addrs"].as_array().unwrap();
        assert_eq!(addrs.len(), 3);
        assert_eq!(addrs[0].as_str().unwrap(), "127.0.0.1:8080");
        assert_eq!(addrs[1].as_str().unwrap(), "127.0.0.1:8081");
        assert_eq!(addrs[2].as_str().unwrap(), "127.0.0.1:8082");
    }

    #[test]
    fn test_mixed_bulk_and_single_addrs() {
        // Mix of multi-value and single-value addrs nodes
        let kdl_input = r#"
upstream "backend" {
    addrs "127.0.0.1:8080" "127.0.0.1:8081"
    addrs "127.0.0.1:8082"
}
"#;
        let toml_str = convert_kdl_to_toml(kdl_input).unwrap();
        let value: toml::Value = toml::from_str(&toml_str).unwrap();
        let addrs = value["upstreams"]["backend"]["addrs"].as_array().unwrap();
        assert_eq!(addrs.len(), 3);
        assert_eq!(addrs[2].as_str().unwrap(), "127.0.0.1:8082");
    }

    #[test]
    fn test_inline_plugin_definition() {
        // Plugin defined fully inline (no {} block) inside a location
        let kdl_input = r#"
location "static" {
    plugin "staticServe" category="directory" path="~/Downloads" step="request"
}
"#;
        let toml_str = convert_kdl_to_toml(kdl_input).unwrap();
        let value: toml::Value = toml::from_str(&toml_str).unwrap();
        let root = value.as_table().unwrap();

        // Plugin should appear in top-level plugins
        let plugin = &root["plugins"]["staticServe"];
        assert_eq!(plugin["category"].as_str().unwrap(), "directory");
        assert_eq!(plugin["path"].as_str().unwrap(), "~/Downloads");
        assert_eq!(plugin["step"].as_str().unwrap(), "request");

        // Location's plugins list should reference the plugin
        let loc = &root["locations"]["static"];
        let plugin_list = loc["plugins"].as_array().unwrap();
        assert_eq!(plugin_list[0].as_str().unwrap(), "staticServe");
    }

    #[test]
    fn test_fully_inline_no_block() {
        // All scalar properties on one line, no child block needed
        let kdl_input = r#"
upstream "backend" health_check="http://backend/health" sni="backend.com" discovery="dns"

location "api" path="/api" upstream="backend"

server "web" addr="0.0.0.0:3000" locations="api"
"#;
        let toml_str = convert_kdl_to_toml(kdl_input).unwrap();
        let value: toml::Value = toml::from_str(&toml_str).unwrap();
        let root = value.as_table().unwrap();

        let up = &root["upstreams"]["backend"];
        assert_eq!(
            up["health_check"].as_str().unwrap(),
            "http://backend/health"
        );
        assert_eq!(up["sni"].as_str().unwrap(), "backend.com");

        let loc = &root["locations"]["api"];
        assert_eq!(loc["path"].as_str().unwrap(), "/api");
        assert_eq!(loc["upstream"].as_str().unwrap(), "backend");

        // Single-element list fields are wrapped into arrays
        let server = &root["servers"]["web"];
        assert_eq!(server["addr"].as_str().unwrap(), "0.0.0.0:3000");
        let locs = server["locations"].as_array().unwrap();
        assert_eq!(locs[0].as_str().unwrap(), "api");
    }

    #[test]
    fn test_mixed_inline_and_block() {
        // Mix: some props inline, some in child block
        let kdl_input = r#"
upstream "backend" sni="api.github.com" discovery="dns" {
    addrs "api.github.com:443"
    health_check "http://api.github.com/health"
}

location "github-api" path="/api" upstream="backend" {
    proxy_set_headers "Host:api.github.com"
    rewrite "^/api/(?<path>.+)$ /$1"
}

server "web" addr="0.0.0.0:3000" {
    locations "github-api"
}
"#;
        let toml_str = convert_kdl_to_toml(kdl_input).unwrap();
        let value: toml::Value = toml::from_str(&toml_str).unwrap();
        let root = value.as_table().unwrap();

        let up = &root["upstreams"]["backend"];
        assert_eq!(up["sni"].as_str().unwrap(), "api.github.com");
        assert_eq!(
            up["addrs"].as_array().unwrap()[0].as_str().unwrap(),
            "api.github.com:443"
        );

        let loc = &root["locations"]["github-api"];
        assert_eq!(loc["path"].as_str().unwrap(), "/api");
        assert_eq!(loc["upstream"].as_str().unwrap(), "backend");
        assert_eq!(
            loc["proxy_set_headers"].as_array().unwrap()[0]
                .as_str()
                .unwrap(),
            "Host:api.github.com"
        );
    }

    #[test]
    fn test_array_of_tables_roundtrip() {
        // Array of inline tables: TOML → KDL → TOML must preserve all data.
        // This tests the fix for the silent data-loss bug where Table elements
        // inside an array were previously rendered as empty strings.
        let toml_simple = "[basic]\nrules = [{path = \"/a\", weight = 1}, {path = \"/b\", weight = 2}]\n";

        let kdl_str = convert_toml_to_kdl(toml_simple).unwrap();

        // KDL output must NOT contain empty strings for table elements
        // (old bug: tables were silently dropped → output would be `rules \n`)
        assert!(
            !kdl_str.contains("rules \n") && !kdl_str.contains("rules\n"),
            "Table array elements must not be silently dropped; got:\n{kdl_str}"
        );
        // Must contain `item {` blocks
        assert!(
            kdl_str.contains("item {"),
            "Expected item blocks in: {kdl_str}"
        );

        // Round-trip: KDL → TOML → compare
        let toml_rt = convert_kdl_to_toml(&kdl_str).unwrap();
        let orig: toml::Value = toml::from_str(toml_simple).unwrap();
        let rt: toml::Value = toml::from_str(&toml_rt).unwrap();
        assert_eq!(orig["basic"]["rules"], rt["basic"]["rules"]);
    }

    /// Regression: a list of one value was written as `key "value"`, which
    /// reads back as a string. An ip deny list of one address was not a
    /// list any more after `--to-kdl`, and the plugin denied nobody.
    #[test]
    fn test_single_value_list_roundtrip() {
        let toml_input = r#"
[basic]
labels = ["cluster:sh-prod"]
trusted_proxies = ["10.0.0.0/8"]

[locations.app]
match_methods = ["GET"]
match_headers = ["X-Env=prod"]
plugins = ["deny"]

[plugins.deny]
category = "ip_restriction"
ip_list = ["1.2.3.4"]
message = "denied"
mixed = [{ name = "a" }, "b"]
type = "deny"

[plugins.custom_3p]
category = "custom_plugin"
custom_list = ["only"]
"#;
        // An empty list is left out, for a known list field or not: it
        // used to be written as a bare node, which reads back as "".
        let kdl =
            convert_toml_to_kdl(&format!("{toml_input}empty = []\n")).unwrap();
        assert_eq!(false, kdl.contains("empty"), "{kdl}");
        let kdl = convert_toml_to_kdl(toml_input).unwrap();
        // Schematized list fields stay on one line; unschematized fallback lists use `item`.
        assert_eq!(true, kdl.contains("    plugins \"deny\"\n"), "{kdl}");
        assert_eq!(true, kdl.contains("    ip_list \"1.2.3.4\"\n"), "{kdl}");
        assert_eq!(
            true,
            kdl.contains("    custom_list {\n        item \"only\"\n    }\n"),
            "{kdl}"
        );

        let original: TomlValue = toml::from_str(toml_input).unwrap();
        let roundtrip: TomlValue =
            toml::from_str(&convert_kdl_to_toml(&kdl).unwrap()).unwrap();
        assert_eq!(original, roundtrip);
    }

    /// Written by hand, the known list fields are lists with one value too.
    #[test]
    fn test_known_list_fields_single_value() {
        let toml_str = convert_kdl_to_toml(
            r#"
basic {
    trusted_proxies "10.0.0.0/8"
    labels "cluster:$ENV:CLUSTER"
}
location "app" {
    match_methods "GET"
    match_headers "X-Env=prod"
    match_query "debug=1"
    match_cookies "beta=1"
}
"#,
        )
        .unwrap();
        let value: TomlValue = toml::from_str(&toml_str).unwrap();
        let list = |section: &str, name: Option<&str>, key: &str| {
            let mut current = &value[section];
            if let Some(name) = name {
                current = &current[name];
            }
            current[key].as_array().map(|arr| arr.len())
        };
        assert_eq!(Some(1), list("basic", None, "trusted_proxies"));
        assert_eq!(Some(1), list("basic", None, "labels"));
        for key in [
            "match_methods",
            "match_headers",
            "match_query",
            "match_cookies",
        ] {
            assert_eq!(Some(1), list("locations", Some("app"), key), "{key}");
        }
    }

    #[test]
    fn test_boolean_roundtrip() {
        // KDL v2 (kdl crate 6.x) uses #true / #false as boolean literals.
        // Plain `true`/`false` are identifiers in v2, not booleans.
        // This test guards against accidentally switching to v1 syntax.

        // TOML → KDL: booleans must render as #true / #false
        let toml_input = "[basic]\ndaemon = true\nlog_format_json = false\n";
        let kdl_str = convert_toml_to_kdl(toml_input).unwrap();
        assert!(
            kdl_str.contains("#true"),
            "expected #true in KDL output, got: {kdl_str}"
        );
        assert!(
            kdl_str.contains("#false"),
            "expected #false in KDL output, got: {kdl_str}"
        );

        // KDL → TOML: #true / #false must parse back to booleans
        let kdl_input =
            "basic {\n    daemon #true\n    log_format_json #false\n}\n";
        let toml_str = convert_kdl_to_toml(kdl_input).unwrap();
        let value: toml::Value = toml::from_str(&toml_str).unwrap();
        assert_eq!(value["basic"]["daemon"].as_bool().unwrap(), true);
        assert_eq!(value["basic"]["log_format_json"].as_bool().unwrap(), false);

        // Full roundtrip preserves boolean values
        let orig: toml::Value = toml::from_str(toml_input).unwrap();
        let rt: toml::Value =
            toml::from_str(&convert_kdl_to_toml(&kdl_str).unwrap()).unwrap();
        assert_eq!(orig, rt);
    }

    #[test]
    fn test_roundtrip_toml_kdl_toml() {
        let toml_input = r#"
[basic]
worker_threads = 4
daemon = false
shutdown_drain_delay = "10s"

[upstreams.backend]
addrs = ["127.0.0.1:8080", "127.0.0.1:8081"]
health_check = "http://backend/health"

[locations.api]
upstream = "backend"
path = "/api"

[servers.web]
addr = "0.0.0.0:3000"
locations = ["api"]
"#;
        let kdl_str = convert_toml_to_kdl(toml_input).unwrap();
        let toml_roundtrip = convert_kdl_to_toml(&kdl_str).unwrap();

        let orig: toml::Value = toml::from_str(toml_input).unwrap();
        let rt: toml::Value = toml::from_str(&toml_roundtrip).unwrap();
        assert_eq!(orig, rt);
    }

    #[test]
    fn test_stream_roundtrip_toml_kdl_toml() {
        let toml_input = r#"
[upstreams.pg_up]
addrs = ["127.0.0.1:5432"]

[upstreams.pg_backup]
addrs = ["127.0.0.1:5433"]

[upstreams.tls_api]
addrs = ["127.0.0.1:9443"]

[streams.tls_gateway]
addr = "0.0.0.0:8443"
upstream = "pg_up"
fallback_upstream = "pg_backup"
allow_ips = ["10.0.0.0/8"]
proxy_protocol = true
[streams.tls_gateway.sni_routes]
"api.example.com" = "tls_api"
"*.app.example.com" = "tls_api"
"#;
        let kdl_str = convert_toml_to_kdl(toml_input).unwrap();
        let toml_roundtrip = convert_kdl_to_toml(&kdl_str).unwrap();

        let orig: toml::Value = toml::from_str(toml_input).unwrap();
        let rt: toml::Value = toml::from_str(&toml_roundtrip).unwrap();
        assert_eq!(orig, rt);
    }

    #[test]
    fn test_retry_status_codes_and_slow_start_kdl_roundtrip() {
        let toml_input = r#"
[upstreams.backend]
addrs = ["127.0.0.1:8080"]
host = "backend.internal:8443"
slow_start = "30s"

[locations.api]
upstream = "backend"
path = "/api"
max_retries = 2
retry_status_codes = "502,503,504,429"
retry_non_idempotent = true
fallback_on_status = true
"#;
        let kdl_str = convert_toml_to_kdl(toml_input).unwrap();
        let toml_roundtrip = convert_kdl_to_toml(&kdl_str).unwrap();
        let config =
            crate::convert_pingap_config(toml_roundtrip.as_bytes(), false)
                .unwrap();
        config.validate().unwrap();
        assert_eq!(
            Some("backend.internal:8443".to_string()),
            config.upstreams["backend"].host
        );
        assert_eq!(
            Some(std::time::Duration::from_secs(30)),
            config.upstreams["backend"].slow_start
        );
        assert_eq!(
            Some("502,503,504,429".to_string()),
            config.locations["api"].retry_status_codes
        );
        assert_eq!(Some(true), config.locations["api"].retry_non_idempotent);
        assert_eq!(Some(true), config.locations["api"].fallback_on_status);
    }

    #[test]
    fn test_server_and_stream_direction_d_kdl_roundtrip() {
        let toml_input = r#"
[upstreams.backend]
addrs = ["127.0.0.1:8080"]

[locations.api]
upstream = "backend"
path = "/api"

[servers.web]
addr = "0.0.0.0:443"
locations = ["api"]
global_certificates = true
tls_client_ca = "/etc/ca.pem"
tls_client_crl = "/etc/crl.pem"
tls_client_auth = "optional"
allow_ips = ["10.0.0.0/8"]
deny_ips = ["10.0.0.5"]
min_send_rate = "64 KiB"
total_drain_timeout = "5s"

[streams.tls_gw]
addr = "0.0.0.0:9443"
upstream = "backend"
global_certificates = true
tls_cipher_list = "ECDHE-RSA-AES128-GCM-SHA256"
tls_ciphersuites = "TLS_AES_128_GCM_SHA256"
tls_min_version = "tlsv1.2"
tls_max_version = "tlsv1.3"
tls_client_ca = "/etc/ca.pem"
tls_client_crl = "/etc/crl.pem"
tls_client_auth = "require"
access_log = "combined"
send_proxy_protocol = "v2"
allow_ips = ["192.168.0.0/16"]
deny_ips = ["192.168.1.99"]
"#;
        let kdl_str = convert_toml_to_kdl(toml_input).unwrap();
        let toml_roundtrip = convert_kdl_to_toml(&kdl_str).unwrap();
        let orig: TomlValue = toml::from_str(toml_input).unwrap();
        let rt: TomlValue = toml::from_str(&toml_roundtrip).unwrap();
        assert_eq!(orig, rt);

        let config =
            crate::convert_pingap_config(toml_roundtrip.as_bytes(), false)
                .unwrap();
        config.validate().unwrap();
    }

    #[test]
    fn test_v017_features_kdl_roundtrip() {
        // spellchecker:off
        let ca_pem = "-----BEGIN CERTIFICATE-----\nMIIEljCCAv6gAwIBAgIQeYUdeFj3gpzhQes3aGaMZTANBgkqhkiG9w0BAQsFADCB\npTEeMBwGA1UEChMVbWtjZXJ0IGRldmVsb3BtZW50IENBMT0wOwYDVQQLDDR4aWVz\naHV6aG91QHhpZXNodXpob3VzLU1hY0Jvb2stQWlyLmxvY2FsICjosKLmoJHmtLIp\nMUQwQgYDVQQDDDtta2NlcnQgeGllc2h1emhvdUB4aWVzaHV6aG91cy1NYWNCb29r\nLUFpci5sb2NhbCAo6LCi5qCR5rSyKTAeFw0yMzA5MjQxMzA1MjdaFw0yNTEyMjQx\nMzA1MjdaMGgxJzAlBgNVBAoTHm1rY2VydCBkZXZlbG9wbWVudCBjZXJ0aWZpY2F0\nZTE9MDsGA1UECww0eGllc2h1emhvdUB4aWVzaHV6aG91cy1NYWNCb29rLUFpci5s\nb2NhbCAo6LCi5qCR5rSyKTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\nALuJ8lYEj9uf4iE9hguASq7re87Np+zJc2x/eqr1cR/SgXRStBsjxqI7i3xwMRqX\nAuhAnM6ktlGuqidl7D9y6AN/UchqgX8AetslRJTpCcEDfL/q24zy0MqOS0FlYEgh\ns4PIjWsSNoglBDeaIdUpN9cM/64IkAAtHndNt2p2vPfjrPeixLjese096SKEnZM/\nxBdWF491hx06IyzjtWKqLm9OUmYZB9d/gDGnDsKpqClw8m95opKD4TBHAoE//WvI\nm1mZnjNTNR27vVbmnc57d2Lx2Ib2eqJG5zMsP2hPBoqS8CKEwMRFLHAcclNkI67U\nkcSEGaWgr15QGHJPN/FtjDsCAwEAAaN+MHwwDgYDVR0PAQH/BAQDAgWgMBMGA1Ud\nJQQMMAoGCCsGAQUFBwMBMB8GA1UdIwQYMBaAFJo0y9bYUM/OuenDjsJ1RyHJfL3n\nMDQGA1UdEQQtMCuCBm1lLmRldoIJbG9jYWxob3N0hwR/AAABhxAAAAAAAAAAAAAA\nAAAAAAABMA0GCSqGSIb3DQEBCwUAA4IBgQAlQbow3+4UyQx+E+J0RwmHBltU6i+K\nsoFfza6FWRfAbTyv+4KEWl2mx51IfHhJHYZvsZqPqGWxm5UvBecskegDExFMNFVm\nO5QixydQzHHY2krmBwmDZ6Ao88oW/qw4xmMUhzKAZbsqeQyE/uiUdyI4pfDcduLB\nrol31g9OFsgwZrZr0d1ZiezeYEhemnSlh9xRZW3veKx9axgFttzCMmWdpGTCvnav\nZVc3rB+KBMjdCwsS37zmrNm9syCjW1O5a1qphwuMpqSnDHBgKWNpbsgqyZM0oyOc\n9Bkja+BV5wFO+4zH5WtestcrNMeoQ83a5lI0m42u/bUEJ/T/5BQBSFidNuvS7Ylw\nIZpXa00xvlnm1BOHOfRI4Ehlfa5jmfcdnrGkQLGjiyygQtKcc7rOXGK+mSeyxwhs\nsIARwslSQd4q0dbYTPKvvUHxTYiCv78vQBAsE15T2GGS80pAFDBW9vOf3upANvOf\nEHjKf0Dweb4ppL4ddgeAKU5V0qn76K2fFaE=\n-----END CERTIFICATE-----\n";
        let crl_pem = "-----BEGIN X509 CRL-----\nMIIBpzCBkAIBATAKBggqhkjOPQQDAjAZMRcwFQYDVQQDDA5waW5nYXAgdGVzdCBj\nYhcNMjYxMDA3MDk0MzQyWhcNMzYxMDA0MDk0MzQyWjAiMCACAQEXDTI2MTAwNzA5\nNDM0MlowDDAKBgNVHRUEAwoBBKAOMAwGA1UdFAQFAgMBAAEwCgYIKoZIzj0EAwID\nSAAwRQIgG2y7nW6kA6b1E2s6a3c5m5j8h3p9y2d4e6f8g0h2i4kCIQD1k3n5p7r9\nt1v3x5z7b9d1f3h5j7l9n1p3r5t7v9x1zQ==\n-----END X509 CRL-----\n";
        // spellchecker:on

        let toml_input = format!(
            r#"
[upstreams.dns_up]
addrs = ["127.0.0.1:5353"]
backend_slow_threshold = "500ms"
h2_ping_interval = "15s"
health_check = "udp://127.0.0.1:5353?send=PING&expect=PONG"

[upstreams.api_up]
addrs = ["127.0.0.1:8080"]
backend_slow_threshold = "500ms"
h2_ping_interval = "15s"

[upstreams.udp_none]
addrs = ["127.0.0.1:5355"]
health_check = "none"

[locations.api]
upstream = "api_up"
path = "/api"
match_methods = ["GET", "HEAD"]
plugins = ["quota", "pool", "cache_slice", "rate_limit"]

[locations.standalone]
upstream = "api_up"
path = "/standalone"
match_methods = ["GET", "HEAD"]

[servers.web]
addr = "127.0.0.1:5353"
locations = ["api"]

[streams.dns_udp]
addr = "127.0.0.1:5353"
protocol = "udp"
udp_responses = 1
upstream = "dns_up"

[streams.tcp_gw]
addr = "127.0.0.1:5354"
protocol = "tcp"
upstream = "api_up"

[streams.udp_fire]
addr = "127.0.0.1:5354"
protocol = "udp"
udp_responses = 0
upstream = "udp_none"

[certificates.mtls_require]
domains = "mtls.example.com"
tls_client_ca = {ca_pem:?}
tls_client_crl = {crl_pem:?}
tls_client_auth = "require"

[certificates.mtls_optional]
domains = "opt.example.com"
tls_client_ca = "/etc/ca.pem"
tls_client_crl = "/etc/crl.pem"
tls_client_auth = "optional"

[certificates.mtls_none]
domains = "open.example.com"
tls_client_auth = "none"

[plugins.quota]
category = "token_quota"
max = 10000
tag = "header"
key = "X-Api-Key"
interval = "1m"
max_keys = 5000
cluster_sync = true
sync_interval = "2s"
headers = true
status = 429
dry_run = false

[plugins.pool]
category = "credential_pool"
credentials = ["sk-1 3", "sk-2 1"]
mode = "round_robin"
target = "header"
header = "Authorization"
prefix = "Bearer "
cooldown = "30s"
cooldown_status_codes = ["429", "503"]

[plugins.cache_slice]
category = "cache"
bypass_range = false
slice_size = "1MB"

[plugins.rate_limit]
category = "limit"
tag = "ip"
mode = "exact"
max = 100
interval = "1m"
cluster_sync = true
sync_interval = "2s"
"#
        );

        let kdl_str = convert_toml_to_kdl(&toml_input).unwrap();
        // Multiline inline PEM strings escape newlines as `\n` inside KDL quotes.
        assert_eq!(
            true,
            kdl_str.contains(r#"tls_client_ca "-----BEGIN CERTIFICATE-----\n"#),
            "{kdl_str}"
        );
        assert_eq!(
            true,
            kdl_str.contains(r#"tls_client_crl "-----BEGIN X509 CRL-----\n"#),
            "{kdl_str}"
        );

        let toml_roundtrip = convert_kdl_to_toml(&kdl_str).unwrap();
        let orig: TomlValue = toml::from_str(&toml_input).unwrap();
        let rt: TomlValue = toml::from_str(&toml_roundtrip).unwrap();
        assert_eq!(orig, rt);

        let config =
            crate::convert_pingap_config(toml_roundtrip.as_bytes(), false)
                .unwrap();
        config.validate().unwrap();

        assert_eq!(true, config.streams["dns_udp"].is_udp());
        assert_eq!(Some(1), config.streams["dns_udp"].udp_responses);
        assert_eq!(true, config.streams["udp_fire"].is_udp());
        assert_eq!(Some(0), config.streams["udp_fire"].udp_responses);
        assert_eq!(
            Some(vec!["GET".to_string(), "HEAD".to_string()]),
            config.locations["api"].match_methods
        );
        assert_eq!(
            Some(ca_pem.to_string()),
            config.certificates["mtls_require"].tls_client_ca
        );
        assert_eq!(
            Some(crl_pem.to_string()),
            config.certificates["mtls_require"].tls_client_crl
        );
        assert_eq!(
            Some("none".to_string()),
            config.upstreams["udp_none"].health_check
        );
        assert_eq!(
            Some(std::time::Duration::from_millis(500)),
            config.upstreams["dns_up"].backend_slow_threshold
        );
        assert_eq!(
            Some(std::time::Duration::from_secs(15)),
            config.upstreams["dns_up"].h2_ping_interval
        );
    }

    #[test]
    fn test_v017_kdl_multi_node_and_single_element_lists() {
        let kdl_input = r#"
location "api" {
    match_methods "GET"
    match_methods "HEAD"
}

location "single_method" {
    match_methods "POST"
}

plugin "pool" {
    category "credential_pool"
    credentials "sk-1 3"
    credentials "sk-2 1"
    cooldown_status_codes "429"
    cooldown_status_codes "503"
}

plugin "pool_single" {
    category "credential_pool"
    credentials "sk-only"
    cooldown_status_codes "429"
}
"#;
        let toml_str = convert_kdl_to_toml(kdl_input).unwrap();
        let value: TomlValue = toml::from_str(&toml_str).unwrap();

        let to_strs = |v: &TomlValue| -> Vec<String> {
            assert_eq!(true, v.is_array(), "expected array, got {v:?}");
            v.as_array()
                .unwrap()
                .iter()
                .map(|item| item.as_str().unwrap().to_string())
                .collect()
        };

        assert_eq!(
            vec!["GET".to_string(), "HEAD".to_string()],
            to_strs(&value["locations"]["api"]["match_methods"])
        );
        assert_eq!(
            vec!["POST".to_string()],
            to_strs(&value["locations"]["single_method"]["match_methods"])
        );
        assert_eq!(
            vec!["sk-1 3".to_string(), "sk-2 1".to_string()],
            to_strs(&value["plugins"]["pool"]["credentials"])
        );
        assert_eq!(
            vec!["429".to_string(), "503".to_string()],
            to_strs(&value["plugins"]["pool"]["cooldown_status_codes"])
        );
        assert_eq!(
            vec!["sk-only".to_string()],
            to_strs(&value["plugins"]["pool_single"]["credentials"])
        );
        assert_eq!(
            vec!["429".to_string()],
            to_strs(&value["plugins"]["pool_single"]["cooldown_status_codes"])
        );

        // Single-element TOML -> KDL -> TOML preserves Array via is_always_list.
        let single_toml = r#"
[plugins.pool_single]
category = "credential_pool"
credentials = ["sk-only"]
cooldown_status_codes = ["429"]
"#;
        let single_kdl = convert_toml_to_kdl(single_toml).unwrap();
        assert_eq!(
            true,
            single_kdl.contains("    credentials \"sk-only\"\n"),
            "{single_kdl}"
        );
        assert_eq!(
            true,
            single_kdl.contains("    cooldown_status_codes \"429\"\n"),
            "{single_kdl}"
        );
        let single_rt: TomlValue =
            toml::from_str(&convert_kdl_to_toml(&single_kdl).unwrap()).unwrap();
        let single_orig: TomlValue = toml::from_str(single_toml).unwrap();
        assert_eq!(single_orig, single_rt);
    }

    #[test]
    fn test_uri_block_and_discovery_urls_kdl_roundtrip() {
        let toml_input = r#"
[upstreams.http_sd]
discovery = "http"
addrs = ["http://127.0.0.1:8080/endpoints?port=9001 2"]

[upstreams.consul_sd]
discovery = "consul"
addrs = ["http://127.0.0.1:8500/v1/health/service/api?passing=true&dc=us1 3"]

[upstreams.k8s_sd]
discovery = "kubernetes"
addrs = ["https://k8s.internal:6443/apis/discovery.k8s.io/v1/namespaces/prod/endpointslices?port_name=http&labelSelector=app%3Dweb 4"]

[plugins.waf]
category = "uri_block"
presets = ["sqli_xss"]
headers = ["User-Agent"]
max_body_bytes = "64KiB"
"#;
        let kdl_str = convert_toml_to_kdl(toml_input).unwrap();
        let toml_back = convert_kdl_to_toml(&kdl_str).unwrap();
        let orig: TomlValue = toml::from_str(toml_input).unwrap();
        let rt: TomlValue = toml::from_str(&toml_back).unwrap();
        assert_eq!(orig, rt);
        let cfg =
            crate::convert_pingap_config(toml_back.as_bytes(), false).unwrap();
        cfg.validate().unwrap();
    }

    #[test]
    fn test_repeated_kdl_list_nodes_preserve_all_entries() {
        let kdl_input = r#"
plugin "ban" {
    category "auto_ban"
    block_paths "/.env"
    block_paths "/wp-admin"
    whitelist "127.0.0.1"
    whitelist "10.0.0.0/8"
}
plugin "adm" {
    category "admin"
    path "/admin"
    tokens "rw:abc"
    tokens "rw2:def"
    readonly_tokens "ro:123"
    readonly_tokens "ro2:456"
    authorizations "YWRtaW46cGFzcw=="
    authorizations "b3BzOnBhc3M="
    readonly_authorizations "cm86cGFzcw=="
    readonly_authorizations "cm8yOnBhc3M="
}
"#;
        let toml_out = convert_kdl_to_toml(kdl_input).unwrap();
        let value: TomlValue = toml::from_str(&toml_out).unwrap();
        let to_strs = |v: &TomlValue| -> Vec<String> {
            v.as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(
            vec!["/.env".to_string(), "/wp-admin".to_string()],
            to_strs(&value["plugins"]["ban"]["block_paths"])
        );
        assert_eq!(
            vec!["127.0.0.1".to_string(), "10.0.0.0/8".to_string()],
            to_strs(&value["plugins"]["ban"]["whitelist"])
        );
        assert_eq!(2, to_strs(&value["plugins"]["adm"]["tokens"]).len());
        assert_eq!(
            2,
            to_strs(&value["plugins"]["adm"]["readonly_tokens"]).len()
        );
        assert_eq!(
            2,
            to_strs(&value["plugins"]["adm"]["authorizations"]).len()
        );
        assert_eq!(
            2,
            to_strs(&value["plugins"]["adm"]["readonly_authorizations"]).len()
        );
    }

    #[test]
    fn test_kdl_per_category_plugin_schema_lists_and_bool_disambiguation() {
        // `headers` is a StringList in mock/cache/directory/uri_block (even when
        // `category` appears after `headers`!), and a Bool in token_quota/limit.
        // Nested combined_auth `authorizations` uses TableList subfields so
        // repeated blocks and single-element `ip_list` both round-trip cleanly.
        let kdl_input = r#"
plugin "stub" {
    headers "X-One: 1"
    headers "X-Two: 2"
    category "mock"
    status 200
}
plugin "tq" {
    category "token_quota"
    max 5000
    headers #true
}
plugin "comb" {
    category "combined_auth"
    authorizations {
        app_id "app-a"
        secret "sec-a"
        deviation 60
        ip_list "127.0.0.1"
    }
    authorizations {
        app_id "app-b"
        secret "sec-b"
        deviation 30
        ip_list "10.0.0.1" "10.0.0.2"
    }
}
plugin "geo" {
    category "geo_restriction"
    country_codes "US"
    country_codes "CA"
}
"#;
        let toml_out = convert_kdl_to_toml(kdl_input).unwrap();
        let val: TomlValue = toml::from_str(&toml_out).unwrap();
        let plugins = val["plugins"].as_table().unwrap();

        let stub_headers: Vec<&str> = plugins["stub"]["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(vec!["X-One: 1", "X-Two: 2"], stub_headers);
        assert_eq!(Some(true), plugins["tq"]["headers"].as_bool());

        let auths = plugins["comb"]["authorizations"].as_array().unwrap();
        assert_eq!(2, auths.len());
        assert_eq!(
            vec!["127.0.0.1"],
            auths[0]["ip_list"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect::<Vec<_>>()
        );
        assert_eq!(2, auths[1]["ip_list"].as_array().unwrap().len());

        assert_eq!(
            vec!["US", "CA"],
            plugins["geo"]["country_codes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect::<Vec<_>>()
        );

        let rt_kdl = convert_toml_to_kdl(&toml_out).unwrap();
        let rt_toml: TomlValue =
            toml::from_str(&convert_kdl_to_toml(&rt_kdl).unwrap()).unwrap();
        assert_eq!(val, rt_toml);
    }

    #[test]
    fn test_kdl_empty_table_list_roundtrip() {
        let toml_input = r#"
[plugins.auth_empty]
category = "combined_auth"
authorizations = []

[plugins.auth_non_empty]
category = "combined_auth"
[[plugins.auth_non_empty.authorizations]]
app_id = "app-1"
secret = "sec-1"
ip_list = ["127.0.0.1"]
"#;
        let kdl_str = convert_toml_to_kdl(toml_input).unwrap();
        assert_eq!(
            true,
            kdl_str.contains("authorizations {\n    }"),
            "expected empty authorizations block in:\n{kdl_str}"
        );
        assert_eq!(false, kdl_str.contains("authorizations \n"), "{kdl_str}");

        let toml_back = convert_kdl_to_toml(&kdl_str).unwrap();
        let parsed: TomlValue = toml::from_str(&toml_back).unwrap();
        assert_eq!(
            Some(true),
            parsed["plugins"]["auth_empty"]["authorizations"]
                .as_array()
                .map(Vec::is_empty),
            "{toml_back}"
        );
        let orig: TomlValue = toml::from_str(toml_input).unwrap();
        assert_eq!(orig, parsed);

        let cfg =
            crate::convert_pingap_config(toml_back.as_bytes(), false).unwrap();
        cfg.validate().unwrap();

        // Hand-written bare `authorizations` and empty `authorizations {}` both
        // parse as empty arrays rather than `""` or `[{}]`.
        let hand_kdl = r#"
plugin "bare_auth" {
    category "combined_auth"
    authorizations
}
plugin "braced_auth" {
    category "combined_auth"
    authorizations {}
}
"#;
        let hand_toml: TomlValue =
            toml::from_str(&convert_kdl_to_toml(hand_kdl).unwrap()).unwrap();
        for name in ["bare_auth", "braced_auth"] {
            let arr = hand_toml["plugins"][name]["authorizations"]
                .as_array()
                .unwrap();
            assert_eq!(0, arr.len(), "{name}: {hand_toml}");
        }

        // FileStorage `.kdl` save & fetch round-trip with empty `authorizations = []`.
        let dir = tempfile::tempdir().unwrap();
        let kdl_file = dir.path().join("pingap.kdl");
        let storage =
            crate::file_storage::FileStorage::new(&kdl_file.to_string_lossy())
                .unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            crate::Storage::save(&storage, "pingap.toml", toml_input)
                .await
                .unwrap();
            let loaded = crate::Storage::fetch(&storage, "pingap.toml")
                .await
                .unwrap();
            let loaded_cfg =
                crate::convert_pingap_config(loaded.as_bytes(), false).unwrap();
            loaded_cfg.validate().unwrap();
            let loaded_val: TomlValue = toml::from_str(&loaded).unwrap();
            assert_eq!(orig, loaded_val);
        });
    }

    #[test]
    fn test_convert_toml_to_kdl_rejects_nested_table_in_array() {
        let input =
            "[plugins.p]\ncategory = \"mock\"\nmatrix = [[{ a = 1 }]]\n";
        let err = convert_toml_to_kdl(input)
            .expect_err("must reject nested table in array");
        assert_eq!(
            true,
            err.to_string()
                .contains("cannot be serialized inline in KDL"),
            "{err}"
        );
    }
}
