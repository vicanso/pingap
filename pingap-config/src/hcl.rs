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
use serde_json::Value as JsonValue;
use std::collections::HashSet;
use toml::Value as TomlValue;
use toml::map::Map as TomlMap;

/// Convert a serde_json::Value to a toml::Value.
fn json_to_toml(value: JsonValue) -> Result<TomlValue> {
    match value {
        JsonValue::Null => Ok(TomlValue::String(String::new())),
        JsonValue::Bool(b) => Ok(TomlValue::Boolean(b)),
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(TomlValue::Integer(i))
            } else if let Some(f) = n.as_f64() {
                Ok(TomlValue::Float(f))
            } else {
                Err(Error::Invalid {
                    message: format!("unsupported number value: {n}"),
                })
            }
        },
        JsonValue::String(s) => Ok(TomlValue::String(s)),
        JsonValue::Array(arr) => {
            let items: Result<Vec<TomlValue>> =
                arr.into_iter().map(json_to_toml).collect();
            Ok(TomlValue::Array(items?))
        },
        JsonValue::Object(obj) => {
            let mut map = TomlMap::new();
            for (k, v) in obj {
                map.insert(k, json_to_toml(v)?);
            }
            Ok(TomlValue::Table(map))
        },
    }
}

/// Extract only attributes from a body (ignoring nested blocks)
/// and convert to a TOML table via serde_json intermediate.
fn body_attrs_to_toml(body: hcl::Body) -> Result<TomlMap<String, TomlValue>> {
    let attr_body: hcl::Body = body
        .into_iter()
        .filter(|s| matches!(s, hcl::Structure::Attribute(_)))
        .collect();
    let json: JsonValue =
        hcl::from_body(attr_body).map_err(|e| Error::Invalid {
            message: format!("HCL body conversion error: {e}"),
        })?;
    match json_to_toml(json)? {
        TomlValue::Table(t) => Ok(t),
        _ => Ok(TomlMap::new()),
    }
}

fn insert_unique_toml(
    dst: &mut TomlMap<String, TomlValue>,
    name: String,
    value: TomlValue,
    section: &str,
) -> Result<()> {
    if dst.contains_key(&name) {
        return Err(Error::Invalid {
            message: format!("duplicate \"{name}\" in {section}"),
        });
    }
    dst.insert(name, value);
    Ok(())
}

fn process_stream_block(body: hcl::Body) -> Result<TomlMap<String, TomlValue>> {
    let mut attr_structs = Vec::new();
    let mut sni_routes = TomlMap::new();
    let mut seen_sni_routes = false;
    for s in body.into_iter() {
        match s {
            hcl::Structure::Block(block) => {
                let ident = block.identifier.as_str();
                if ident == "sni_routes" {
                    if seen_sni_routes {
                        return Err(Error::Invalid {
                            message: "duplicate \"sni_routes\" block in stream"
                                .to_string(),
                        });
                    }
                    seen_sni_routes = true;
                    sni_routes.extend(body_attrs_to_toml(block.body)?);
                } else {
                    return Err(Error::Invalid {
                        message: format!(
                            "unknown HCL block type in stream: {ident}"
                        ),
                    });
                }
            },
            attr @ hcl::Structure::Attribute(_) => {
                attr_structs.push(attr);
            },
        }
    }
    let attr_body: hcl::Body = attr_structs.into_iter().collect();
    let mut map = body_attrs_to_toml(attr_body)?;
    if !sni_routes.is_empty() {
        let mut combined = match map.remove("sni_routes") {
            Some(TomlValue::Table(existing)) => existing,
            _ => TomlMap::new(),
        };
        combined.extend(sni_routes);
        map.insert("sni_routes".to_string(), TomlValue::Table(combined));
    }
    Ok(map)
}

/// Insert a named entry into a section table in root.
/// Process a location block body, extracting nested upstream blocks.
///
/// ```hcl
/// location "api" {
///     path = "/api"
///     plugins = ["rate-limit"]
///     upstream "backend" {
///         addrs = ["127.0.0.1:8080"]
///     }
/// }
/// ```
///
/// The nested upstream is extracted to top-level upstreams.
/// If no explicit `upstream = "..."` attribute exists, it is
/// auto-set to the first nested upstream's name.
/// Nested plugin blocks are extracted to top-level plugins,
/// and their names are auto-added to the location's `plugins` list.
fn process_location_block(body: hcl::Body) -> Result<ParsedLocation> {
    let mut upstreams = TomlMap::new();
    let mut plugins = TomlMap::new();
    let mut first_upstream_name: Option<String> = None;
    let mut plugin_names = Vec::new();
    let mut attr_structs = Vec::new();

    for s in body.into_iter() {
        match s {
            hcl::Structure::Block(block) => {
                let ident = block.identifier.as_str();
                let label =
                    block.labels.first().map(|l| l.as_str().to_string());
                match ident {
                    "upstream" | "upstreams" => {
                        let name = require_name(label, "upstream")?;
                        if first_upstream_name.is_none() {
                            first_upstream_name = Some(name.clone());
                        }
                        let table = body_attrs_to_toml(block.body)?;
                        insert_unique_toml(
                            &mut upstreams,
                            name,
                            TomlValue::Table(table),
                            "upstreams",
                        )?;
                    },
                    "plugin" | "plugins" => {
                        let name = require_name(label, "plugin")?;
                        plugin_names.push(name.clone());
                        let table = body_attrs_to_toml(block.body)?;
                        insert_unique_toml(
                            &mut plugins,
                            name,
                            TomlValue::Table(table),
                            "plugins",
                        )?;
                    },
                    _ => {
                        return Err(Error::Invalid {
                            message: format!(
                                "unknown HCL block type in location: {ident}"
                            ),
                        });
                    },
                }
            },
            attr @ hcl::Structure::Attribute(_) => {
                attr_structs.push(attr);
            },
        }
    }

    let attr_body: hcl::Body = attr_structs.into_iter().collect();
    let json: JsonValue =
        hcl::from_body(attr_body).map_err(|e| Error::Invalid {
            message: format!("HCL location body conversion error: {e}"),
        })?;
    let mut loc_table = match json_to_toml(json)? {
        TomlValue::Table(t) => t,
        _ => TomlMap::new(),
    };

    // Auto-set upstream reference from nested block
    if let Some(name) = first_upstream_name
        && !loc_table.contains_key("upstream")
    {
        loc_table.insert("upstream".to_string(), TomlValue::String(name));
    }

    // Auto-populate plugins list from nested plugin blocks
    if !plugin_names.is_empty() {
        let mut all: Vec<String> = loc_table
            .get("plugins")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        for name in plugin_names {
            if !all.contains(&name) {
                all.push(name);
            }
        }
        loc_table.insert(
            "plugins".to_string(),
            TomlValue::Array(all.into_iter().map(TomlValue::String).collect()),
        );
    }

    Ok(ParsedLocation {
        location: loc_table,
        upstreams,
        plugins,
    })
}

/// Process a server block body, extracting nested location blocks
/// (which may themselves contain nested upstream blocks).
///
/// ```hcl
/// server "web" {
///     addr = "0.0.0.0:443"
///     location "api" {
///         path = "/api"
///         upstream "backend" {
///             addrs = ["127.0.0.1:8080"]
///         }
///     }
/// }
/// ```
///
/// Nested locations are extracted to top-level locations.
/// Their names are auto-added to the server's `locations` list.
fn process_server_block(body: hcl::Body) -> Result<ParsedServer> {
    let mut locations = TomlMap::new();
    let mut upstreams = TomlMap::new();
    let mut plugins = TomlMap::new();
    let mut certificates = TomlMap::new();
    let mut location_names = Vec::new();
    let mut attr_structs = Vec::new();

    for s in body.into_iter() {
        match s {
            hcl::Structure::Block(block) => {
                let ident = block.identifier.as_str();
                let label =
                    block.labels.first().map(|l| l.as_str().to_string());
                match ident {
                    "location" | "locations" => {
                        let name = require_name(label, "location")?;
                        location_names.push(name.clone());
                        let parsed = process_location_block(block.body)?;
                        insert_unique_toml(
                            &mut locations,
                            name,
                            TomlValue::Table(parsed.location),
                            "locations",
                        )?;
                        for (k, v) in parsed.upstreams {
                            insert_unique_toml(
                                &mut upstreams,
                                k,
                                v,
                                "upstreams",
                            )?;
                        }
                        for (k, v) in parsed.plugins {
                            insert_unique_toml(&mut plugins, k, v, "plugins")?;
                        }
                    },
                    "plugin" | "plugins" => {
                        let name = require_name(label, "plugin")?;
                        let table = body_attrs_to_toml(block.body)?;
                        insert_unique_toml(
                            &mut plugins,
                            name,
                            TomlValue::Table(table),
                            "plugins",
                        )?;
                    },
                    "certificate" | "certificates" => {
                        let name = require_name(label, "certificate")?;
                        let table = body_attrs_to_toml(block.body)?;
                        insert_unique_toml(
                            &mut certificates,
                            name,
                            TomlValue::Table(table),
                            "certificates",
                        )?;
                    },
                    _ => {
                        return Err(Error::Invalid {
                            message: format!(
                                "unknown HCL block type in server: {ident}"
                            ),
                        });
                    },
                }
            },
            attr @ hcl::Structure::Attribute(_) => {
                attr_structs.push(attr);
            },
        }
    }

    let attr_body: hcl::Body = attr_structs.into_iter().collect();
    let json: JsonValue =
        hcl::from_body(attr_body).map_err(|e| Error::Invalid {
            message: format!("HCL server body conversion error: {e}"),
        })?;
    let mut server = match json_to_toml(json)? {
        TomlValue::Table(t) => t,
        _ => TomlMap::new(),
    };

    // Auto-populate locations list from nested location blocks
    if !location_names.is_empty() {
        let mut all: Vec<String> = server
            .get("locations")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        for name in location_names {
            if !all.contains(&name) {
                all.push(name);
            }
        }
        server.insert(
            "locations".to_string(),
            TomlValue::Array(all.into_iter().map(TomlValue::String).collect()),
        );
    }

    Ok(ParsedServer {
        server,
        locations,
        upstreams,
        plugins,
        certificates,
    })
}

/// Convert HCL configuration text to TOML format string.
///
/// Supports both flat and nested block styles:
///
/// Flat style (same as TOML relationships via string references):
/// ```hcl
/// server "web" {
///     addr = "0.0.0.0:443"
///     locations = ["api"]
/// }
/// upstream "backend" {
///     addrs = ["127.0.0.1:8080"]
/// }
/// location "api" {
///     upstream = "backend"
///     path = "/api"
/// }
/// ```
///
/// Nested style (structural relationships via nesting):
/// ```hcl
/// server "web" {
///     addr = "0.0.0.0:443"
///     location "api" {
///         path = "/api"
///         upstream "backend" {
///             addrs = ["127.0.0.1:8080"]
///         }
///     }
/// }
/// ```
fn require_name(label: Option<String>, kind: &str) -> Result<String> {
    label.ok_or_else(|| Error::Invalid {
        message: format!("{kind} block requires a name label"),
    })
}

pub fn convert_hcl_to_toml(input: &str) -> Result<String> {
    let body = hcl::parse(input).map_err(|e| Error::Invalid {
        message: format!("HCL parse error: {e}"),
    })?;

    let mut blocks = Vec::new();
    for structure in body.into_iter() {
        let hcl::Structure::Block(block) = structure else {
            continue;
        };

        let ident = block.identifier.as_str();
        let label = block.labels.first().map(|l| l.as_str().to_string());

        let parsed = match ident {
            "basic" => ConfigBlock::Basic(body_attrs_to_toml(block.body)?),
            "server" | "servers" => ConfigBlock::Server(
                require_name(label, "server")?,
                process_server_block(block.body)?,
            ),
            "stream" | "streams" => ConfigBlock::Stream(
                require_name(label, "stream")?,
                process_stream_block(block.body)?,
            ),
            "location" | "locations" => ConfigBlock::Location(
                require_name(label, "location")?,
                process_location_block(block.body)?,
            ),
            "upstream" | "upstreams" => ConfigBlock::Upstream(
                require_name(label, "upstream")?,
                body_attrs_to_toml(block.body)?,
            ),
            "plugin" | "plugins" => ConfigBlock::Plugin(
                require_name(label, "plugin")?,
                body_attrs_to_toml(block.body)?,
            ),
            "certificate" | "certificates" => ConfigBlock::Certificate(
                require_name(label, "certificate")?,
                body_attrs_to_toml(block.body)?,
            ),
            "storage" | "storages" => ConfigBlock::Storage(
                require_name(label, "storage")?,
                body_attrs_to_toml(block.body)?,
            ),
            _ => {
                return Err(Error::Invalid {
                    message: format!("unknown HCL block type: {ident}"),
                });
            },
        };
        blocks.push(parsed);
    }

    assemble_toml(blocks)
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

/// `${` and `%{` start a template in a quoted HCL string. Doubling the
/// first character writes them as they are.
fn escape_hcl_template(s: &str) -> String {
    s.replace("${", "$${").replace("%{", "%%{")
}

fn format_hcl_string(s: &str) -> String {
    let escaped = escape_hcl_template(s)
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    format!("\"{escaped}\"")
}

/// Convert a TOML value to its HCL attribute value representation.
fn toml_value_to_hcl(value: &TomlValue) -> String {
    match value {
        TomlValue::String(s) => format_hcl_string(s),
        TomlValue::Integer(i) => i.to_string(),
        TomlValue::Float(f) => format_float(*f),
        TomlValue::Boolean(b) => b.to_string(),
        TomlValue::Datetime(dt) => format!("\"{dt}\""),
        TomlValue::Array(arr) => {
            let items: Vec<String> =
                arr.iter().map(toml_value_to_hcl).collect();
            format!("[{}]", items.join(", "))
        },
        // An object. This used to be written `{}` whatever was in the
        // table, so a nested table in a plugin's config was lost.
        TomlValue::Table(table) => {
            if table.is_empty() {
                return "{}".to_string();
            }
            let items: Vec<String> = table
                .iter()
                .map(|(key, value)| {
                    format!(
                        "{} = {}",
                        format_hcl_string(key),
                        toml_value_to_hcl(value)
                    )
                })
                .collect();
            format!("{{ {} }}", items.join(", "))
        },
    }
}

fn hcl_indent(indent: usize) -> String {
    "    ".repeat(indent)
}

/// Whether an indented heredoc gives back exactly `s`.
///
/// A heredoc always ends its last line, strips the indentation its lines
/// have in common and stops at a line that is the marker, so it only holds
/// a string that ends with a newline and whose lines are neither blank nor
/// indented themselves. A template sequence has no literal form in one
/// either: the parser hands the escaped `$${` back as written. Anything
/// else - a certificate without the final newline, for one - is written as
/// a quoted string with escapes, which is exact. Every multi-line string
/// used to get a heredoc, and came back with a newline added, its own
/// indentation gone or its `\r` dropped.
fn fits_heredoc(s: &str) -> bool {
    s.ends_with('\n')
        && !s.contains('\r')
        && !s.contains("${")
        && !s.contains("%{")
        && s.lines().all(|line| {
            !line.is_empty()
                && !line.starts_with([' ', '\t'])
                && line.trim_end() != "EOT"
        })
}

/// Write an HCL attribute (key = value) at the given indentation level.
/// A multiline string is written as a heredoc (`<<-EOT ... EOT`) for
/// readability when that is exact, see `fits_heredoc`.
fn write_hcl_attr(
    output: &mut String,
    key: &str,
    value: &TomlValue,
    indent: usize,
) -> Result<()> {
    if hcl::Identifier::new(key).is_err() {
        return Err(Error::Invalid {
            message: format!(
                "HCL block attribute key {key:?} is not a valid HCL identifier"
            ),
        });
    }
    output.push_str(&hcl_indent(indent));
    output.push_str(key);
    output.push_str(" = ");

    if let TomlValue::String(s) = value
        && fits_heredoc(s)
    {
        let inner = hcl_indent(indent + 1);
        output.push_str("<<-EOT\n");
        for line in s.lines() {
            output.push_str(&inner);
            output.push_str(line);
            output.push('\n');
        }
        output.push_str(&inner);
        output.push_str("EOT\n");
        return Ok(());
    }

    output.push_str(&toml_value_to_hcl(value));
    output.push('\n');
    Ok(())
}

/// Write a named HCL block containing only attributes (no nested blocks).
fn write_named_block(
    output: &mut String,
    block_type: &str,
    label: Option<&str>,
    table: &TomlMap<String, TomlValue>,
    indent: usize,
) -> Result<()> {
    let prefix = hcl_indent(indent);
    match label {
        Some(l) => output.push_str(&format!(
            "{prefix}{block_type} {} {{\n",
            format_hcl_string(l)
        )),
        None => output.push_str(&format!("{prefix}{block_type} {{\n")),
    }
    for (key, value) in table {
        write_hcl_attr(output, key, value, indent + 1)?;
    }
    output.push_str(&format!("{prefix}}}\n"));
    Ok(())
}

struct EmbedContext<'a> {
    upstreams: &'a TomlMap<String, TomlValue>,
    plugins: &'a TomlMap<String, TomlValue>,
    embedded_upstreams: &'a mut HashSet<String>,
    embedded_plugins: &'a mut HashSet<String>,
}

/// Write a location block, embedding upstream and plugin blocks where
/// possible. Upstreams are embedded if not already claimed by another
/// location. Plugins use all-or-nothing embedding per location to
/// preserve ordering on round-trip.
fn write_location_hcl(
    output: &mut String,
    name: &str,
    loc_table: &TomlMap<String, TomlValue>,
    ctx: &mut EmbedContext,
    indent: usize,
) -> Result<()> {
    let prefix = hcl_indent(indent);

    let mut skip_upstream = false;
    let mut upstream_block: Option<String> = None;
    if let Some(upstream_name) =
        loc_table.get("upstream").and_then(|v| v.as_str())
        && !ctx.embedded_upstreams.contains(upstream_name)
        && let Some(up_table) =
            ctx.upstreams.get(upstream_name).and_then(|v| v.as_table())
    {
        ctx.embedded_upstreams.insert(upstream_name.to_string());
        skip_upstream = true;
        let mut block = String::new();
        write_named_block(
            &mut block,
            "upstream",
            Some(upstream_name),
            up_table,
            indent + 1,
        )?;
        upstream_block = Some(block);
    }

    let mut plugin_blocks = Vec::new();
    let mut skip_plugins = false;
    if let Some(plugin_arr) =
        loc_table.get("plugins").and_then(|v| v.as_array())
    {
        let plugin_names: Vec<&str> =
            plugin_arr.iter().filter_map(|v| v.as_str()).collect();
        let mut seen = HashSet::with_capacity(plugin_names.len());
        let no_duplicates = plugin_names.iter().all(|item| seen.insert(*item));
        let can_embed_all = !plugin_names.is_empty()
            && plugin_names.len() == plugin_arr.len()
            && no_duplicates
            && plugin_names.iter().all(|item| {
                !ctx.embedded_plugins.contains(*item)
                    && ctx.plugins.contains_key(*item)
            });
        if can_embed_all {
            skip_plugins = true;
            for plugin_name in &plugin_names {
                ctx.embedded_plugins.insert(plugin_name.to_string());
                if let Some(p_table) =
                    ctx.plugins.get(*plugin_name).and_then(|v| v.as_table())
                {
                    let mut block = String::new();
                    write_named_block(
                        &mut block,
                        "plugin",
                        Some(plugin_name),
                        p_table,
                        indent + 1,
                    )?;
                    plugin_blocks.push(block);
                }
            }
        }
    }

    output.push_str(&format!(
        "{prefix}location {} {{\n",
        format_hcl_string(name)
    ));

    for (key, value) in loc_table {
        if key == "upstream" && skip_upstream {
            continue;
        }
        if key == "plugins" && skip_plugins {
            continue;
        }
        write_hcl_attr(output, key, value, indent + 1)?;
    }

    if let Some(block) = upstream_block {
        output.push('\n');
        output.push_str(&block);
    }
    for block in plugin_blocks {
        output.push('\n');
        output.push_str(&block);
    }

    output.push_str(&format!("{prefix}}}\n"));
    Ok(())
}

/// Convert TOML configuration text to HCL format with nested/embedded
/// blocks.
///
/// The output uses a nested block style where:
/// - Locations are embedded inside their server blocks
/// - Upstreams are embedded inside location blocks (first reference)
/// - Plugins are embedded inside location blocks (first reference)
/// - Certificates and storages remain at the top level
///
/// ```text
/// basic {
///     name = "pingap"
/// }
///
/// server "web" {
///     addr = "0.0.0.0:6188"
///
///     location "api" {
///         path = "/api"
///
///         upstream "backend" {
///             addrs = ["127.0.0.1:8080"]
///         }
///     }
/// }
/// ```
/// Parse a TOML string into a TomlValue table, falling back through
/// PingapConfig round-trip when the raw string contains syntax that
/// the generic Value deserializer cannot handle (e.g. multiline basic
/// strings, literal strings with quotes).
fn parse_toml_to_value(input: &str) -> Result<TomlValue> {
    toml::from_str::<TomlValue>(input).or_else(|_| {
        let config = crate::convert_pingap_config(input.as_bytes(), false)?;
        let json_value =
            serde_json::to_value(&config).map_err(|e| Error::Invalid {
                message: format!("JSON serialization error: {e}"),
            })?;
        json_to_toml(json_value)
    })
}

pub fn convert_toml_to_hcl(input: &str) -> Result<String> {
    let value = parse_toml_to_value(input)?;
    let empty_table = TomlMap::new();
    let root = value.as_table().unwrap_or(&empty_table);

    let mut output = String::new();
    let mut embedded_upstreams = HashSet::new();
    let mut embedded_plugins = HashSet::new();
    let mut embedded_locations = HashSet::new();

    let servers = root
        .get("servers")
        .and_then(|v| v.as_table())
        .unwrap_or(&empty_table);
    let streams = root
        .get("streams")
        .and_then(|v| v.as_table())
        .unwrap_or(&empty_table);
    let locations_map = root
        .get("locations")
        .and_then(|v| v.as_table())
        .unwrap_or(&empty_table);
    let upstreams_map = root
        .get("upstreams")
        .and_then(|v| v.as_table())
        .unwrap_or(&empty_table);
    let plugins_map = root
        .get("plugins")
        .and_then(|v| v.as_table())
        .unwrap_or(&empty_table);
    let certificates = root
        .get("certificates")
        .and_then(|v| v.as_table())
        .unwrap_or(&empty_table);
    let storages = root
        .get("storages")
        .and_then(|v| v.as_table())
        .unwrap_or(&empty_table);

    // Basic block
    if let Some(basic) = root.get("basic").and_then(|v| v.as_table())
        && !basic.is_empty()
    {
        write_named_block(&mut output, "basic", None, basic, 0)?;
        output.push('\n');
    }

    // Server blocks with embedded locations
    for (server_name, server_value) in servers {
        if let Some(server_table) = server_value.as_table() {
            output.push_str(&format!(
                "server {} {{\n",
                format_hcl_string(server_name)
            ));

            let location_names: Vec<String> = server_table
                .get("locations")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();

            // A location is written once, inside the first server that
            // lists it. Every server used to get a copy of its own, and a
            // location shared by two servers - the same routes on 80 and
            // 443 - came out as two blocks of one name, which does not
            // read back (`duplicate "name" in locations`).
            let to_embed: Vec<&String> = location_names
                .iter()
                .filter(|name| {
                    locations_map.get(*name).is_some_and(|v| v.is_table())
                        && embedded_locations.insert((*name).clone())
                })
                .collect();
            // The server then names the ones written elsewhere. It names
            // all of them, in their order: read back, the list comes
            // first and the blocks add only what it lacks.
            let lists_locations = to_embed.len() != location_names.len();

            for (key, value) in server_table {
                if key == "locations" && !lists_locations {
                    continue;
                }
                write_hcl_attr(&mut output, key, value, 1)?;
            }

            for loc_name in to_embed {
                if let Some(loc_table) =
                    locations_map.get(loc_name).and_then(|v| v.as_table())
                {
                    output.push('\n');
                    write_location_hcl(
                        &mut output,
                        loc_name,
                        loc_table,
                        &mut EmbedContext {
                            upstreams: upstreams_map,
                            plugins: plugins_map,
                            embedded_upstreams: &mut embedded_upstreams,
                            embedded_plugins: &mut embedded_plugins,
                        },
                        1,
                    )?;
                }
            }

            output.push_str("}\n\n");
        }
    }

    // Un-embedded locations
    for (loc_name, loc_value) in locations_map {
        if embedded_locations.contains(loc_name) {
            continue;
        }
        if let Some(loc_table) = loc_value.as_table() {
            write_location_hcl(
                &mut output,
                loc_name,
                loc_table,
                &mut EmbedContext {
                    upstreams: upstreams_map,
                    plugins: plugins_map,
                    embedded_upstreams: &mut embedded_upstreams,
                    embedded_plugins: &mut embedded_plugins,
                },
                0,
            )?;
            output.push('\n');
        }
    }

    // Un-embedded upstreams
    for (name, value) in upstreams_map {
        if embedded_upstreams.contains(name) {
            continue;
        }
        if let Some(table) = value.as_table() {
            write_named_block(&mut output, "upstream", Some(name), table, 0)?;
            output.push('\n');
        }
    }

    // Un-embedded plugins
    for (name, value) in plugins_map {
        if embedded_plugins.contains(name) {
            continue;
        }
        if let Some(table) = value.as_table() {
            write_named_block(&mut output, "plugin", Some(name), table, 0)?;
            output.push('\n');
        }
    }

    // Certificates
    for (name, value) in certificates {
        if let Some(table) = value.as_table() {
            write_named_block(
                &mut output,
                "certificate",
                Some(name),
                table,
                0,
            )?;
            output.push('\n');
        }
    }

    // Storages
    for (name, value) in storages {
        if let Some(table) = value.as_table() {
            write_named_block(&mut output, "storage", Some(name), table, 0)?;
            output.push('\n');
        }
    }

    // Streams
    for (name, value) in streams {
        if let Some(table) = value.as_table() {
            write_named_block(&mut output, "stream", Some(name), table, 0)?;
            output.push('\n');
        }
    }

    Ok(format!("{}\n", output.trim_end()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::convert_pingap_config;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_flat_hcl() {
        let hcl_input = r#"
basic {
    name = "pingap"
    threads = 4
}

server "web" {
    addr = "0.0.0.0:6188"
    locations = ["api", "static"]
}

upstream "backend" {
    addrs = ["127.0.0.1:8080", "127.0.0.1:8081"]
    connection_timeout = "30s"
}

location "api" {
    upstream = "backend"
    path = "/api"
    plugins = ["rate-limit"]
}

location "static" {
    upstream = "backend"
    path = "/"
}

plugin "rate-limit" {
    category = "limit"
    step = "request"
}

certificate "default" {
    domains = "example.com"
}

storage "shared" {
    category = "kv"
    value = "test_data"
}
"#;

        let toml_str = convert_hcl_to_toml(hcl_input).unwrap();
        let config = convert_pingap_config(toml_str.as_bytes(), false).unwrap();

        assert_eq!("pingap", config.basic.name.unwrap());
        assert_eq!(4, config.basic.threads.unwrap());

        let server = config.servers.get("web").unwrap();
        assert_eq!("0.0.0.0:6188", server.addr);
        assert_eq!(
            vec!["api", "static"],
            server.locations.as_ref().unwrap().clone()
        );

        let upstream = config.upstreams.get("backend").unwrap();
        assert_eq!(vec!["127.0.0.1:8080", "127.0.0.1:8081"], upstream.addrs);
        assert_eq!(
            Some(std::time::Duration::from_secs(30)),
            upstream.connection_timeout
        );

        let loc = config.locations.get("api").unwrap();
        assert_eq!("backend", loc.upstream.as_ref().unwrap());
        assert_eq!("/api", loc.path.as_ref().unwrap());
        assert_eq!(vec!["rate-limit"], loc.plugins.as_ref().unwrap().clone());

        let plugin = config.plugins.get("rate-limit").unwrap();
        assert_eq!("limit", plugin.get("category").unwrap().as_str().unwrap());

        let cert = config.certificates.get("default").unwrap();
        assert_eq!("example.com", cert.domains.as_ref().unwrap());

        let storage = config.storages.get("shared").unwrap();
        assert_eq!("kv", storage.category);
    }

    #[test]
    fn test_nested_hcl() {
        let hcl_input = r#"
basic {
    name = "pingap"
}

server "web" {
    addr = "0.0.0.0:6188"

    location "api" {
        path = "/api"
        plugins = ["rate-limit"]

        upstream "backend" {
            addrs = ["127.0.0.1:8080"]
            connection_timeout = "30s"
        }
    }

    location "static" {
        path = "/"
        upstream = "backend"
    }
}

plugin "rate-limit" {
    category = "limit"
    step = "request"
}
"#;

        let toml_str = convert_hcl_to_toml(hcl_input).unwrap();
        let config = convert_pingap_config(toml_str.as_bytes(), false).unwrap();

        // server auto-populated locations from nested blocks
        let server = config.servers.get("web").unwrap();
        assert_eq!("0.0.0.0:6188", server.addr);
        let locations = server.locations.as_ref().unwrap();
        assert_eq!(true, locations.contains(&"api".to_string()));
        assert_eq!(true, locations.contains(&"static".to_string()));

        // location "api" auto-set upstream from nested block
        let loc_api = config.locations.get("api").unwrap();
        assert_eq!("backend", loc_api.upstream.as_ref().unwrap());
        assert_eq!("/api", loc_api.path.as_ref().unwrap());
        assert_eq!(
            vec!["rate-limit"],
            loc_api.plugins.as_ref().unwrap().clone()
        );

        // location "static" keeps explicit upstream attribute
        let loc_static = config.locations.get("static").unwrap();
        assert_eq!("backend", loc_static.upstream.as_ref().unwrap());

        // nested upstream extracted to top-level
        let upstream = config.upstreams.get("backend").unwrap();
        assert_eq!(vec!["127.0.0.1:8080"], upstream.addrs);
        assert_eq!(
            Some(std::time::Duration::from_secs(30)),
            upstream.connection_timeout
        );

        // top-level plugin still works
        let plugin = config.plugins.get("rate-limit").unwrap();
        assert_eq!("limit", plugin.get("category").unwrap().as_str().unwrap());
    }

    #[test]
    fn test_nested_with_explicit_upstream_attr() {
        // Both explicit upstream = "..." and nested upstream block
        let hcl_input = r#"
server "web" {
    addr = "0.0.0.0:6188"

    location "api" {
        path = "/api"
        upstream = "my-backend"

        upstream "my-backend" {
            addrs = ["127.0.0.1:8080"]
        }
    }
}
"#;

        let toml_str = convert_hcl_to_toml(hcl_input).unwrap();
        let config = convert_pingap_config(toml_str.as_bytes(), false).unwrap();

        let loc = config.locations.get("api").unwrap();
        assert_eq!("my-backend", loc.upstream.as_ref().unwrap());

        let upstream = config.upstreams.get("my-backend").unwrap();
        assert_eq!(vec!["127.0.0.1:8080"], upstream.addrs);
    }

    #[test]
    fn test_multiple_servers_nested() {
        let hcl_input = r#"
server "web" {
    addr = "0.0.0.0:443"
    location "api" {
        path = "/api"
        upstream "backend" {
            addrs = ["127.0.0.1:8080"]
        }
    }
}

server "admin" {
    addr = "0.0.0.0:8443"
    location "admin-panel" {
        path = "/admin"
        upstream "admin-backend" {
            addrs = ["127.0.0.1:9090"]
        }
    }
}
"#;

        let toml_str = convert_hcl_to_toml(hcl_input).unwrap();
        let config = convert_pingap_config(toml_str.as_bytes(), false).unwrap();

        assert_eq!(2, config.servers.len());
        assert_eq!(2, config.locations.len());
        assert_eq!(2, config.upstreams.len());

        let web = config.servers.get("web").unwrap();
        assert_eq!(vec!["api"], web.locations.as_ref().unwrap().clone());

        let admin = config.servers.get("admin").unwrap();
        assert_eq!(
            vec!["admin-panel"],
            admin.locations.as_ref().unwrap().clone()
        );

        assert_eq!(
            "backend",
            config
                .locations
                .get("api")
                .unwrap()
                .upstream
                .as_ref()
                .unwrap()
        );
        assert_eq!(
            "admin-backend",
            config
                .locations
                .get("admin-panel")
                .unwrap()
                .upstream
                .as_ref()
                .unwrap()
        );
    }

    #[test]
    fn test_nested_certificate_and_plugin() {
        let hcl_input = r#"
server "web" {
    addr = "0.0.0.0:443"

    location "api" {
        path = "/api"
        upstream "backend" {
            addrs = ["127.0.0.1:8080"]
        }
        plugin "rate-limit" {
            category = "limit"
            step = "request"
        }
    }

    certificate "default" {
        domains = "example.com"
        tls_cert = "cert.pem"
        tls_key = "key.pem"
    }

    plugin "server-auth" {
        category = "auth"
        step = "request"
    }
}

plugin "global-compress" {
    category = "compression"
    step = "response"
}
"#;

        let toml_str = convert_hcl_to_toml(hcl_input).unwrap();
        let config = convert_pingap_config(toml_str.as_bytes(), false).unwrap();

        // server has location auto-populated
        let server = config.servers.get("web").unwrap();
        assert_eq!(vec!["api"], server.locations.as_ref().unwrap().clone());

        // location's plugins list auto-populated from nested plugin block
        let loc = config.locations.get("api").unwrap();
        assert_eq!("backend", loc.upstream.as_ref().unwrap());
        assert_eq!(vec!["rate-limit"], loc.plugins.as_ref().unwrap().clone());

        // nested certificate extracted to top-level
        let cert = config.certificates.get("default").unwrap();
        assert_eq!("example.com", cert.domains.as_ref().unwrap());
        assert_eq!("cert.pem", cert.tls_cert.as_ref().unwrap());
        assert_eq!("key.pem", cert.tls_key.as_ref().unwrap());

        // nested plugin from location extracted to top-level
        let plugin = config.plugins.get("rate-limit").unwrap();
        assert_eq!("limit", plugin.get("category").unwrap().as_str().unwrap());

        // nested plugin from server extracted to top-level
        let server_plugin = config.plugins.get("server-auth").unwrap();
        assert_eq!(
            "auth",
            server_plugin.get("category").unwrap().as_str().unwrap()
        );

        // top-level plugin also works
        let global_plugin = config.plugins.get("global-compress").unwrap();
        assert_eq!(
            "compression",
            global_plugin.get("category").unwrap().as_str().unwrap()
        );

        // upstream extracted from nested location
        let upstream = config.upstreams.get("backend").unwrap();
        assert_eq!(vec!["127.0.0.1:8080"], upstream.addrs);
    }

    #[test]
    fn test_nested_plugin_in_location_only() {
        let hcl_input = r#"
server "test" {
    addr = "127.0.0.1:6118"

    location "github-api" {
        path = "/api"
        proxy_set_headers = ["Host:api.github.com"]
        rewrite = "^/api/(?<path>.+)$ /$1"

        upstream "api" {
            addrs     = ["api.github.com:443"]
            discovery = "dns"
            sni       = "api.github.com"
        }
    }

    location "static" {
        plugin "staticServe" {
            category = "directory"
            path     = "~/Downloads"
            step     = "request"
        }
    }
}
"#;

        let toml_str = convert_hcl_to_toml(hcl_input).unwrap();
        let config = convert_pingap_config(toml_str.as_bytes(), false).unwrap();

        // server auto-populated locations
        let server = config.servers.get("test").unwrap();
        assert_eq!(
            vec!["github-api", "static"],
            server.locations.as_ref().unwrap().clone()
        );

        // location "github-api" auto-set upstream
        let loc_api = config.locations.get("github-api").unwrap();
        assert_eq!("api", loc_api.upstream.as_ref().unwrap());
        assert_eq!("/api", loc_api.path.as_ref().unwrap());

        // location "static" auto-populated plugins from nested plugin block
        let loc_static = config.locations.get("static").unwrap();
        assert_eq!(
            vec!["staticServe"],
            loc_static.plugins.as_ref().unwrap().clone()
        );

        // nested plugin extracted to top-level
        let plugin = config.plugins.get("staticServe").unwrap();
        assert_eq!(
            "directory",
            plugin.get("category").unwrap().as_str().unwrap()
        );
        assert_eq!(
            "~/Downloads",
            plugin.get("path").unwrap().as_str().unwrap()
        );
        assert_eq!("request", plugin.get("step").unwrap().as_str().unwrap());

        // nested upstream extracted to top-level
        let upstream = config.upstreams.get("api").unwrap();
        assert_eq!(vec!["api.github.com:443"], upstream.addrs);
    }

    #[test]
    fn test_unknown_block() {
        let hcl_input = r#"
unknown_block "test" {
    key = "value"
}
"#;
        let result = convert_hcl_to_toml(hcl_input);
        assert_eq!(true, result.is_err());
        assert_eq!(
            true,
            result
                .unwrap_err()
                .to_string()
                .contains("unknown HCL block type")
        );
    }

    #[test]
    fn test_json_to_toml() {
        let v = json_to_toml(JsonValue::String("hello".to_string())).unwrap();
        assert_eq!(TomlValue::String("hello".to_string()), v);

        let v = json_to_toml(JsonValue::Number(42.into())).unwrap();
        assert_eq!(TomlValue::Integer(42), v);

        let v = json_to_toml(JsonValue::Bool(true)).unwrap();
        assert_eq!(TomlValue::Boolean(true), v);

        let v = json_to_toml(JsonValue::Null).unwrap();
        assert_eq!(TomlValue::String(String::new()), v);

        let v = json_to_toml(serde_json::json!(["a", "b"])).unwrap();
        assert_eq!(
            TomlValue::Array(vec![
                TomlValue::String("a".to_string()),
                TomlValue::String("b".to_string()),
            ]),
            v
        );
    }

    #[test]
    fn test_toml_to_hcl_roundtrip() {
        let toml_input = r#"
[basic]
name = "pingap"
threads = 4

[servers.web]
addr = "0.0.0.0:6188"
locations = ["api", "static"]

[locations.api]
path = "/api"
plugins = ["rate-limit"]
upstream = "backend"

[locations.static]
path = "/"
upstream = "backend"

[upstreams.backend]
addrs = ["127.0.0.1:8080", "127.0.0.1:8081"]
connection_timeout = "30s"

[plugins.rate-limit]
category = "limit"
step = "request"

[certificates.default]
domains = "example.com"

[storages.shared]
category = "kv"
value = "test_data"
"#;

        let hcl_output = convert_toml_to_hcl(toml_input).unwrap();
        let toml_roundtrip = convert_hcl_to_toml(&hcl_output).unwrap();
        let config =
            convert_pingap_config(toml_roundtrip.as_bytes(), false).unwrap();

        assert_eq!("pingap", config.basic.name.unwrap());
        assert_eq!(4, config.basic.threads.unwrap());

        let server = config.servers.get("web").unwrap();
        assert_eq!("0.0.0.0:6188", server.addr);
        let locations = server.locations.as_ref().unwrap();
        assert_eq!(true, locations.contains(&"api".to_string()));
        assert_eq!(true, locations.contains(&"static".to_string()));

        let loc_api = config.locations.get("api").unwrap();
        assert_eq!("backend", loc_api.upstream.as_ref().unwrap());
        assert_eq!("/api", loc_api.path.as_ref().unwrap());
        assert_eq!(
            true,
            loc_api
                .plugins
                .as_ref()
                .unwrap()
                .contains(&"rate-limit".to_string())
        );

        let loc_static = config.locations.get("static").unwrap();
        assert_eq!("backend", loc_static.upstream.as_ref().unwrap());

        let upstream = config.upstreams.get("backend").unwrap();
        assert_eq!(vec!["127.0.0.1:8080", "127.0.0.1:8081"], upstream.addrs);
        assert_eq!(
            Some(std::time::Duration::from_secs(30)),
            upstream.connection_timeout
        );

        let plugin = config.plugins.get("rate-limit").unwrap();
        assert_eq!("limit", plugin.get("category").unwrap().as_str().unwrap());

        let cert = config.certificates.get("default").unwrap();
        assert_eq!("example.com", cert.domains.as_ref().unwrap());

        let storage = config.storages.get("shared").unwrap();
        assert_eq!("kv", storage.category);
    }

    /// Regression: a location listed by two servers - the same routes on
    /// 80 and on 443 - was written inside each of them, two blocks of one
    /// name, and the output did not read back.
    #[test]
    fn test_toml_to_hcl_shared_location() {
        let toml_input = r#"
[servers.http]
addr = "0.0.0.0:80"
locations = ["site", "api"]

[servers.https]
addr = "0.0.0.0:443"
locations = ["api", "site", "secure"]

[locations.api]
path = "/api"
upstream = "backend"

[locations.site]
upstream = "backend"

[locations.secure]
path = "/secure"
upstream = "backend"

[upstreams.backend]
addrs = ["127.0.0.1:8080"]
"#;
        let hcl_output = convert_toml_to_hcl(toml_input).unwrap();
        for name in ["api", "site", "secure"] {
            assert_eq!(
                1,
                hcl_output
                    .matches(&format!("location \"{name}\" {{"))
                    .count(),
                "{name}: {hcl_output}"
            );
        }
        let toml_roundtrip = convert_hcl_to_toml(&hcl_output).unwrap();
        let config =
            convert_pingap_config(toml_roundtrip.as_bytes(), false).unwrap();
        let original =
            convert_pingap_config(toml_input.as_bytes(), false).unwrap();
        assert_eq!(3, config.locations.len());
        // Each server lists what it listed, in the order it had.
        for name in ["http", "https"] {
            assert_eq!(
                original.servers[name].locations,
                config.servers[name].locations,
                "{name}: {hcl_output}"
            );
        }
        assert_eq!(original.hash().unwrap(), config.hash().unwrap());
    }

    #[test]
    fn test_toml_to_hcl_multiple_servers() {
        let toml_input = r#"
[servers.web]
addr = "0.0.0.0:443"
locations = ["api"]

[servers.admin]
addr = "0.0.0.0:8443"
locations = ["admin-panel"]

[locations.api]
path = "/api"
upstream = "backend"

[locations.admin-panel]
path = "/admin"
upstream = "admin-backend"

[upstreams.backend]
addrs = ["127.0.0.1:8080"]

[upstreams.admin-backend]
addrs = ["127.0.0.1:9090"]
"#;

        let hcl_output = convert_toml_to_hcl(toml_input).unwrap();
        let toml_roundtrip = convert_hcl_to_toml(&hcl_output).unwrap();
        let config =
            convert_pingap_config(toml_roundtrip.as_bytes(), false).unwrap();

        assert_eq!(2, config.servers.len());
        assert_eq!(2, config.locations.len());
        assert_eq!(2, config.upstreams.len());

        assert_eq!(
            "backend",
            config
                .locations
                .get("api")
                .unwrap()
                .upstream
                .as_ref()
                .unwrap()
        );
        assert_eq!(
            "admin-backend",
            config
                .locations
                .get("admin-panel")
                .unwrap()
                .upstream
                .as_ref()
                .unwrap()
        );
    }

    #[test]
    fn test_toml_to_hcl_embedded_plugins() {
        let toml_input = r#"
[servers.web]
addr = "0.0.0.0:443"
locations = ["api"]

[locations.api]
path = "/api"
plugins = ["rate-limit", "cache"]
upstream = "backend"

[upstreams.backend]
addrs = ["127.0.0.1:8080"]

[plugins.rate-limit]
category = "limit"
step = "request"

[plugins.cache]
category = "cache"
step = "request"
"#;

        let hcl_output = convert_toml_to_hcl(toml_input).unwrap();
        let toml_roundtrip = convert_hcl_to_toml(&hcl_output).unwrap();
        let config =
            convert_pingap_config(toml_roundtrip.as_bytes(), false).unwrap();

        let loc = config.locations.get("api").unwrap();
        let plugins = loc.plugins.as_ref().unwrap();
        assert_eq!(true, plugins.contains(&"rate-limit".to_string()));
        assert_eq!(true, plugins.contains(&"cache".to_string()));

        assert_eq!(true, config.plugins.contains_key("rate-limit"));
        assert_eq!(true, config.plugins.contains_key("cache"));
    }

    #[test]
    fn test_toml_to_hcl_shared_upstream() {
        let toml_input = r#"
[servers.web]
addr = "0.0.0.0:443"
locations = ["api", "static"]

[locations.api]
path = "/api"
upstream = "backend"

[locations.static]
path = "/"
upstream = "backend"

[upstreams.backend]
addrs = ["127.0.0.1:8080"]
"#;

        let hcl_output = convert_toml_to_hcl(toml_input).unwrap();

        // "backend" is embedded in "api" (first reference),
        // "static" keeps `upstream = "backend"` as attribute
        assert_eq!(true, hcl_output.contains("upstream \"backend\""));
        assert_eq!(true, hcl_output.contains("upstream = \"backend\""));

        let toml_roundtrip = convert_hcl_to_toml(&hcl_output).unwrap();
        let config =
            convert_pingap_config(toml_roundtrip.as_bytes(), false).unwrap();

        assert_eq!(
            "backend",
            config
                .locations
                .get("api")
                .unwrap()
                .upstream
                .as_ref()
                .unwrap()
        );
        assert_eq!(
            "backend",
            config
                .locations
                .get("static")
                .unwrap()
                .upstream
                .as_ref()
                .unwrap()
        );
        assert_eq!(1, config.upstreams.len());
    }

    #[test]
    fn test_toml_to_hcl_value_types() {
        assert_eq!(
            "\"hello\"",
            toml_value_to_hcl(&TomlValue::String("hello".to_string()))
        );
        assert_eq!("42", toml_value_to_hcl(&TomlValue::Integer(42)));
        assert_eq!("true", toml_value_to_hcl(&TomlValue::Boolean(true)));
        assert_eq!(
            "[\"a\", \"b\"]",
            toml_value_to_hcl(&TomlValue::Array(vec![
                TomlValue::String("a".to_string()),
                TomlValue::String("b".to_string()),
            ]))
        );
        assert_eq!(
            "\"line1\\nline2\"",
            toml_value_to_hcl(&TomlValue::String("line1\nline2".to_string()))
        );
        assert_eq!(
            "\"say \\\"hi\\\"\"",
            toml_value_to_hcl(&TomlValue::String("say \"hi\"".to_string()))
        );
    }

    /// Regression: a table in a value position was written as `{}`.
    #[test]
    fn test_toml_to_hcl_nested_tables() {
        let toml_input = r#"
[plugins.custom]
category = "mock"
options = { name = "a", "content-type" = "text/plain", nested = { level = 2 } }
rules = [{ path = "/a", status = 200 }, { path = "/b", status = 404 }]
empty = {}
"#;
        let hcl = convert_toml_to_hcl(toml_input).unwrap();
        let original: TomlValue = toml::from_str(toml_input).unwrap();
        let roundtrip: TomlValue =
            toml::from_str(&convert_hcl_to_toml(&hcl).unwrap()).unwrap();
        assert_eq!(original, roundtrip, "{hcl}");
    }

    #[test]
    fn test_toml_to_hcl_real_config() {
        let toml_input = r##"[basic]
auto_restart_check_interval = "2m"
error_template = ""
grace_period = "1m"
graceful_shutdown_timeout = "20s"
shutdown_drain_delay = "10s"
log_buffered_size = "4.0 KiB"
log_compress_algorithm = "zstd"
log_compress_days_ago = 3
log_compress_level = 15
log_compress_time_point_hour = 2
log_level = "INFO"
name = "charts"
upstream_keepalive_pool_size = 16
webhook = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=6f2aaf3c-6642-49c1-a1c9-616fb60ad0f3"
webhook_notifications = [
    "upstream_status",
    "lets_encrypt",
    "reload_config",
    "reload_config_fail",
    "parse_certificate_fail",
    "tls_validity",
    "service_discover_fail",
]
webhook_type = "wecom"

[certificates.npmtrend]
acme = "lets_encrypt"
buffer_days = 10
dns_challenge = true
dns_provider = "ali"
dns_service_url = "$ENV:PINGAP_DNS_SERVICE_URL"
domains = "*.npmtrend.com,npmtrend.com"
is_default = true
tls_cert = """

"""
tls_key = """

"""

[locations.cybertect]
host = "cybertect.npmtrend.com"
path = ""
plugins = [
    "commonCache",
    "commonResponseHeaders",
]
rewrite = ""
upstream = "tibba-web"

[locations.cybertect-api]
enable_reverse_proxy_headers = true
host = "cybertect.npmtrend.com"
path = "/api/"
plugins = [
    "commonCache",
    "commonResponseHeaders",
    "pingap:acceptEncodingAdjustment",
]
rewrite = "^/api"
upstream = "tibba"

[locations.http2https]
plugins = ["http2https"]

[locations.npmtrend]
enable_reverse_proxy_headers = true
host = "~(?<upstream>.+).npmtrend.com"
max_retries = 1
max_retry_window = "1s"
path = "/"
plugins = [
    "pingap:stats",
    "customAdmin",
    "commonCache",
    "commonResponseHeaders",
]
upstream = "$upstream"

[plugins.commonCache]
category = "cache"
check_cache_control = true
directory = "/opt/pingap/cache?levels=2&inactive=7d"
eviction = false
headers = [
    "Host",
    "Accept-Encoding",
]
lock = "3s"
max_file_size = "1MB"
max_ttl = "7d"
predictor = true
remark = "通用缓存，缓存key添加了Host"

[plugins.commonResponseHeaders]
category = "response_headers"
remark = "通用的响应头"
set_headers = ["X-Server:$hostname"]

[plugins.customAdmin]
authorizations = ["dHJlZXhpZTpwd2Q0dHJlZXhpZQ=="]
category = "admin"
ip_fail_limit = 0
max_age = "30d"
path = "/pingap"
step = "request"

[plugins.http2https]
category = "redirect"
http_to_https = true
prefix = ""
remark = "将http重定向至https"
step = "request"

[servers.http80]
addr = "0.0.0.0:80"
locations = ["http2https"]

[servers.pingap]
access_log = '/opt/pingap/access_logs?flush_timeout=10s {when} {remote} "{method} {uri} {proto}" {status} {size_human} {latency_human} "{referer}" "{user_agent}" "tls:{:tls_version}-{:tls_cipher}-{:tls_handshake_time}" "{:connection_time} {:connection_reused}" {:upstream_addr}'
addr = "0.0.0.0:443"
enable_server_timing = true
enabled_h2 = true
global_certificates = true
locations = [
    "npmtrend",
    "cybertect",
    "cybertect-api",
]
otlp_exporter = "http://100.100.22.113:4317/?timeout=10s&max_queue_size=1000&scheduled_delay=10s&max_export_batch_size=100&max_export_timeout=10s&max_attributes=100&max_events=100"
prometheus_metrics = "http://n150:9091/metrics/job/pingap"
tcp_idle = "5m"
tcp_interval = "30s"
tcp_probe_count = 3
tcp_user_timeout = "30s"
tls_max_version = "tlsv1.3"
tls_min_version = "tlsv1.1"

[upstreams.charts]
addrs = [
    "tree:6107 10",
    "tx:6107 5",
]
discovery = "dns"
enable_backend_stats = true
enable_tracer = true
health_check = "http://charts/ping"
idle_timeout = "2m"
ipv4_only = true
update_frequency = "1m"

[upstreams.mermaid]
addrs = ["tx:6051"]
discovery = "dns"
ipv4_only = true
update_frequency = "1m"

[upstreams.tibba]
addrs = [
    "tx:6021",
    "tree:6021",
]
discovery = "dns"
enable_backend_stats = true
health_check = "http://n150:6021/ping"
ipv4_only = true
update_frequency = "1m"

[upstreams.tibba-web]
addrs = ["tx:6020"]
discovery = "dns"
enable_backend_stats = true
health_check = "http://tibba-web/health"
ipv4_only = true
update_frequency = "1m"
"##;

        let hcl_output = convert_toml_to_hcl(toml_input).unwrap();

        // Also test via PingapConfig serialization round-trip
        let config_orig =
            convert_pingap_config(toml_input.as_bytes(), false).unwrap();
        let pretty_toml = toml::to_string_pretty(&config_orig).unwrap();
        let hcl_from_pretty = convert_toml_to_hcl(&pretty_toml).unwrap();
        assert_eq!(false, hcl_from_pretty.is_empty());

        // Verify round-trip
        let toml_roundtrip = convert_hcl_to_toml(&hcl_output).unwrap();
        let config =
            convert_pingap_config(toml_roundtrip.as_bytes(), false).unwrap();

        assert_eq!("charts", config.basic.name.unwrap());
        assert_eq!(
            Some(std::time::Duration::from_secs(10)),
            config.basic.shutdown_drain_delay
        );
        assert_eq!(2, config.servers.len());
        assert_eq!(4, config.upstreams.len());
        assert_eq!(4, config.locations.len());

        let server_pingap = config.servers.get("pingap").unwrap();
        assert_eq!("0.0.0.0:443", server_pingap.addr);
        let locs = server_pingap.locations.as_ref().unwrap();
        assert_eq!(true, locs.contains(&"npmtrend".to_string()));
        assert_eq!(true, locs.contains(&"cybertect".to_string()));
        assert_eq!(true, locs.contains(&"cybertect-api".to_string()));

        let server_http = config.servers.get("http80").unwrap();
        assert_eq!("0.0.0.0:80", server_http.addr);

        let cert = config.certificates.get("npmtrend").unwrap();
        assert_eq!(
            "*.npmtrend.com,npmtrend.com",
            cert.domains.as_ref().unwrap()
        );

        let loc_cybertect = config.locations.get("cybertect").unwrap();
        assert_eq!("tibba-web", loc_cybertect.upstream.as_ref().unwrap());
        let loc_npmtrend = config.locations.get("npmtrend").unwrap();
        assert_eq!("$upstream", loc_npmtrend.upstream.as_ref().unwrap());

        assert_eq!(true, config.upstreams.contains_key("charts"));
        assert_eq!(true, config.upstreams.contains_key("mermaid"));
        assert_eq!(true, config.upstreams.contains_key("tibba"));
        assert_eq!(true, config.upstreams.contains_key("tibba-web"));

        assert_eq!(true, config.plugins.contains_key("commonCache"));
        assert_eq!(true, config.plugins.contains_key("http2https"));
        assert_eq!(true, config.plugins.contains_key("customAdmin"));
    }

    #[test]
    fn test_multiline_heredoc_roundtrip() {
        let tls_key = "-----BEGIN EC PRIVATE KEY-----\nAAAAAAAAAABBBBBBBBBBBBBBBCCCCCCCCCCCCCCCDDDDDDDDDD\nEEEEEEEEEEEEEEEEFFFFFFFFFFFFFFFFGGGGGGGGGGGGGGGGHH\n-----END EC PRIVATE KEY-----\n";
        let tls_cert = "-----BEGIN CERTIFICATE-----\nAAAAAAAAAAAABBBBBBBBBBBBBBCCCCCCCCCCCCCCDDDDDDDDDD\n-----END CERTIFICATE-----\n";

        let toml_input = format!(
            r#"[certificates.test]
domains = "example.com"
tls_cert = {tls_cert:?}
tls_key = {tls_key:?}
"#
        );

        let hcl_output = convert_toml_to_hcl(&toml_input).unwrap();

        // Should use heredoc, not escaped \n
        assert_eq!(true, hcl_output.contains("<<-EOT"));
        assert_eq!(true, hcl_output.contains("-----BEGIN EC PRIVATE KEY-----"));
        assert_eq!(false, hcl_output.contains("\\n"));

        // Round-trip back to TOML and verify
        let toml_roundtrip = convert_hcl_to_toml(&hcl_output).unwrap();
        let config =
            convert_pingap_config(toml_roundtrip.as_bytes(), false).unwrap();

        let cert = config.certificates.get("test").unwrap();
        assert_eq!("example.com", cert.domains.as_ref().unwrap());
        assert_eq!(tls_key.trim(), cert.tls_key.as_ref().unwrap().trim());
        assert_eq!(tls_cert.trim(), cert.tls_cert.as_ref().unwrap().trim());
    }

    #[test]
    fn test_hcl_heredoc_parse() {
        let hcl_input = r#"
certificate "test" {
    domains = "example.com"
    tls_key = <<-EOT
        -----BEGIN EC PRIVATE KEY-----
        AAAAAAAAAAAABBBBBBBBBBBBBBCCCCCCCCCCCCCCDDDDDDDDDD
        -----END EC PRIVATE KEY-----
        EOT
}
"#;

        let toml_str = convert_hcl_to_toml(hcl_input).unwrap();
        let config = convert_pingap_config(toml_str.as_bytes(), false).unwrap();

        let cert = config.certificates.get("test").unwrap();
        assert_eq!("example.com", cert.domains.as_ref().unwrap());
        let key = cert.tls_key.as_ref().unwrap();
        assert_eq!(true, key.contains("-----BEGIN EC PRIVATE KEY-----"));
        assert_eq!(true, key.contains("-----END EC PRIVATE KEY-----"));
    }

    #[test]
    fn test_parse_toml_to_value_fallback() {
        let toml_input = r#"
[basic]
name = "test"

[servers.web]
addr = "0.0.0.0:80"
locations = ["home"]

[locations.home]
path = "/"
upstream = "backend"

[upstreams.backend]
addrs = ["127.0.0.1:3000"]
"#;
        // The direct path should work fine
        let val = parse_toml_to_value(toml_input).unwrap();
        assert_eq!(true, val.as_table().is_some());

        // Verify the full conversion works
        let hcl = convert_toml_to_hcl(toml_input).unwrap();
        let toml_back = convert_hcl_to_toml(&hcl).unwrap();
        let config =
            convert_pingap_config(toml_back.as_bytes(), false).unwrap();
        assert_eq!("test", config.basic.name.unwrap());
    }

    #[test]
    fn test_stream_hcl_roundtrip() {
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
sni_routes = { "api.example.com" = "tls_api", "*.app.example.com" = "tls_api" }
"#;
        let hcl = convert_toml_to_hcl(toml_input).unwrap();
        assert!(hcl.contains("stream \"tls_gateway\""));
        let toml_back = convert_hcl_to_toml(&hcl).unwrap();
        let config =
            convert_pingap_config(toml_back.as_bytes(), false).unwrap();
        let stream = config.streams.get("tls_gateway").unwrap();
        assert_eq!("0.0.0.0:8443", stream.addr);
        assert_eq!(Some("pg_up".to_string()), stream.upstream);
        assert_eq!(Some("pg_backup".to_string()), stream.fallback_upstream);
        assert_eq!(Some(true), stream.proxy_protocol);
        assert_eq!(
            Some("tls_api".to_string()),
            stream
                .sni_routes
                .as_ref()
                .and_then(|r| r.get("*.app.example.com"))
                .cloned()
        );
    }

    #[test]
    fn test_retry_status_codes_and_slow_start_hcl_roundtrip() {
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
        let hcl = convert_toml_to_hcl(toml_input).unwrap();
        let toml_back = convert_hcl_to_toml(&hcl).unwrap();
        let config =
            convert_pingap_config(toml_back.as_bytes(), false).unwrap();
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
    fn test_server_and_stream_direction_d_hcl_roundtrip() {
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
        let hcl_str = convert_toml_to_hcl(toml_input).unwrap();
        let toml_roundtrip = convert_hcl_to_toml(&hcl_str).unwrap();
        let config =
            convert_pingap_config(toml_roundtrip.as_bytes(), false).unwrap();
        config.validate().unwrap();

        let web = &config.servers["web"];
        assert_eq!(Some("/etc/crl.pem".to_string()), web.tls_client_crl);
        assert_eq!(Some(vec!["10.0.0.0/8".to_string()]), web.allow_ips);
        assert_eq!(Some(vec!["10.0.0.5".to_string()]), web.deny_ips);
        assert_eq!(Some(bytesize::ByteSize::kib(64)), web.min_send_rate);
        assert_eq!(
            Some(std::time::Duration::from_secs(5)),
            web.total_drain_timeout
        );

        let stream = &config.streams["tls_gw"];
        assert_eq!(Some(true), stream.global_certificates);
        assert_eq!(Some("/etc/crl.pem".to_string()), stream.tls_client_crl);
        assert_eq!(Some("require".to_string()), stream.tls_client_auth);
        assert_eq!(Some("combined".to_string()), stream.access_log);
        assert_eq!(Some("v2".to_string()), stream.send_proxy_protocol);
    }

    #[test]
    fn test_v017_features_hcl_roundtrip() {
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

        let hcl_str = convert_toml_to_hcl(&toml_input).unwrap();
        assert_eq!(true, hcl_str.contains("<<-EOT"), "{hcl_str}");
        assert_eq!(
            true,
            hcl_str.contains("    location \"api\" {"),
            "{hcl_str}"
        );
        assert_eq!(
            true,
            hcl_str.contains("\nlocation \"standalone\" {"),
            "{hcl_str}"
        );
        assert_eq!(
            true,
            hcl_str.contains("match_methods = [\"GET\", \"HEAD\"]"),
            "{hcl_str}"
        );

        let toml_roundtrip = convert_hcl_to_toml(&hcl_str).unwrap();
        let orig: TomlValue = toml::from_str(&toml_input).unwrap();
        let rt: TomlValue = toml::from_str(&toml_roundtrip).unwrap();
        assert_eq!(orig, rt);

        let config =
            convert_pingap_config(toml_roundtrip.as_bytes(), false).unwrap();
        config.validate().unwrap();

        let dns_udp = &config.streams["dns_udp"];
        assert_eq!(true, dns_udp.is_udp());
        assert_eq!(Some(1), dns_udp.udp_responses);
        assert_eq!("127.0.0.1:5353", dns_udp.addr);

        let udp_fire = &config.streams["udp_fire"];
        assert_eq!(true, udp_fire.is_udp());
        assert_eq!(Some(0), udp_fire.udp_responses);
        assert_eq!("127.0.0.1:5354", udp_fire.addr);

        assert_eq!(
            Some(vec!["GET".to_string(), "HEAD".to_string()]),
            config.locations["api"].match_methods
        );
        assert_eq!(
            Some(vec!["GET".to_string(), "HEAD".to_string()]),
            config.locations["standalone"].match_methods
        );
        assert_eq!(
            Some(vec!["api".to_string()]),
            config.servers["web"].locations
        );

        let cert_req = &config.certificates["mtls_require"];
        assert_eq!(Some("require".to_string()), cert_req.tls_client_auth);
        assert_eq!(Some(ca_pem.to_string()), cert_req.tls_client_ca);
        assert_eq!(Some(crl_pem.to_string()), cert_req.tls_client_crl);
        assert_eq!(
            Some("optional".to_string()),
            config.certificates["mtls_optional"].tls_client_auth
        );
        assert_eq!(
            Some("none".to_string()),
            config.certificates["mtls_none"].tls_client_auth
        );

        let dns_up = &config.upstreams["dns_up"];
        assert_eq!(
            Some(std::time::Duration::from_millis(500)),
            dns_up.backend_slow_threshold
        );
        assert_eq!(
            Some(std::time::Duration::from_secs(15)),
            dns_up.h2_ping_interval
        );
        assert_eq!(
            Some("udp://127.0.0.1:5353?send=PING&expect=PONG".to_string()),
            dns_up.health_check
        );
        assert_eq!(
            Some("none".to_string()),
            config.upstreams["udp_none"].health_check
        );

        let quota = &config.plugins["quota"];
        assert_eq!(Some("token_quota"), quota["category"].as_str());
        assert_eq!(Some(10000), quota["max"].as_integer());
        assert_eq!(Some(5000), quota["max_keys"].as_integer());
        assert_eq!(Some(true), quota["cluster_sync"].as_bool());
        assert_eq!(Some("2s"), quota["sync_interval"].as_str());
        assert_eq!(Some(true), quota["headers"].as_bool());
        assert_eq!(Some(429), quota["status"].as_integer());
        assert_eq!(Some(false), quota["dry_run"].as_bool());

        let pool = &config.plugins["pool"];
        assert_eq!(Some("credential_pool"), pool["category"].as_str());
        assert_eq!(
            Some("sk-1 3"),
            pool["credentials"].as_array().and_then(|a| a[0].as_str())
        );
        assert_eq!(
            Some("503"),
            pool["cooldown_status_codes"]
                .as_array()
                .and_then(|a| a[1].as_str())
        );

        let cache = &config.plugins["cache_slice"];
        assert_eq!(Some(false), cache["bypass_range"].as_bool());
        assert_eq!(Some("1MB"), cache["slice_size"].as_str());

        let limit = &config.plugins["rate_limit"];
        assert_eq!(Some(true), limit["cluster_sync"].as_bool());
        assert_eq!(Some("2s"), limit["sync_interval"].as_str());

        // Direct flat HCL: server referencing top-level location with match_methods.
        let flat_hcl = r#"
upstream "u" {
    addrs = ["127.0.0.1:9000"]
}

location "api" {
    upstream = "u"
    path = "/api"
    match_methods = ["GET", "HEAD"]
}

server "web" {
    addr = "127.0.0.1:8081"
    locations = ["api"]
}
"#;
        let flat_toml = convert_hcl_to_toml(flat_hcl).unwrap();
        let flat_cfg =
            convert_pingap_config(flat_toml.as_bytes(), false).unwrap();
        flat_cfg.validate().unwrap();
        assert_eq!(
            Some(vec!["GET".to_string(), "HEAD".to_string()]),
            flat_cfg.locations["api"].match_methods
        );
        assert_eq!(
            Some(vec!["api".to_string()]),
            flat_cfg.servers["web"].locations
        );
    }

    #[test]
    fn test_uri_block_and_discovery_urls_hcl_roundtrip() {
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
headers = ["User-Agent", "Referer"]
max_body_bytes = "64KiB"
"#;
        let hcl = convert_toml_to_hcl(toml_input).unwrap();
        let toml_back = convert_hcl_to_toml(&hcl).unwrap();
        let cfg = convert_pingap_config(toml_back.as_bytes(), false).unwrap();
        cfg.validate().unwrap();
        assert_eq!(
            vec!["http://127.0.0.1:8080/endpoints?port=9001 2".to_string()],
            cfg.upstreams["http_sd"].addrs
        );
        assert_eq!(
            vec![
                "http://127.0.0.1:8500/v1/health/service/api?passing=true&dc=us1 3"
                    .to_string()
            ],
            cfg.upstreams["consul_sd"].addrs
        );
        assert_eq!(
            vec![
                "https://k8s.internal:6443/apis/discovery.k8s.io/v1/namespaces/prod/endpointslices?port_name=http&labelSelector=app%3Dweb 4"
                    .to_string()
            ],
            cfg.upstreams["k8s_sd"].addrs
        );
        let waf = &cfg.plugins["waf"];
        assert_eq!(Some("64KiB"), waf["max_body_bytes"].as_str());
        assert_eq!(Some(2), waf["headers"].as_array().map(Vec::len));
    }

    #[test]
    fn test_hcl_label_and_non_identifier_key_escaping() {
        let mut attr_out = String::new();
        for bad_key in ["foo.bar", "123key"] {
            let err = write_hcl_attr(
                &mut attr_out,
                bad_key,
                &TomlValue::String("v".to_string()),
                0,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("not a valid HCL identifier"),
                "{err}"
            );
        }
        write_hcl_attr(
            &mut attr_out,
            "valid_key-1",
            &TomlValue::Boolean(true),
            0,
        )
        .unwrap();
        assert_eq!("valid_key-1 = true\n", attr_out);

        // (a) Top-level block attribute keys that are not valid HCL identifiers
        //     fail conversion and therefore `.hcl` file saves are refused.
        for bad_toml in [
            "[plugins.custom]\ncategory = \"mock\"\n\"foo.bar\" = \"v\"\n",
            "[basic]\n\"123key\" = 1\n",
        ] {
            let err = convert_toml_to_hcl(bad_toml).unwrap_err();
            assert!(
                matches!(err, Error::Invalid { .. })
                    && err.to_string().contains("not a valid HCL identifier"),
                "{err}"
            );

            let dir = tempfile::tempdir().unwrap();
            let hcl_path = dir.path().join("pingap.hcl");
            let parsed = crate::PingapTomlConfig::from_toml(bad_toml).unwrap();
            let mgr =
                crate::new_file_config_manager(hcl_path.to_str().unwrap())
                    .unwrap();
            let save_res = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(mgr.save_all(&parsed));
            assert!(save_res.is_err(), "{bad_toml}");
            assert!(!hcl_path.exists());
        }

        // (b) Quoted arbitrary keys inside HCL2 object expressions (e.g. plugin
        //     nested maps and `sni_routes`) convert and round-trip identically.
        let nested_toml = r#"
[upstreams.up]
addrs = ["127.0.0.1:8080"]

[plugins.custom]
category = "mock"

[plugins.custom.meta]
"foo.bar" = "v"
"123key" = 1

[streams.gw]
addr = "0.0.0.0:9443"

[streams.gw.sni_routes]
"api.example.com" = "up"
"#;
        let nested_hcl = convert_toml_to_hcl(nested_toml).unwrap();
        let nested_back = convert_hcl_to_toml(&nested_hcl).unwrap();
        assert_eq!(
            toml::from_str::<TomlValue>(nested_toml).unwrap(),
            toml::from_str::<TomlValue>(&nested_back).unwrap(),
            "{nested_hcl}\n---\n{nested_back}"
        );

        let toml_input = r#"
[upstreams."up\"\\${a}"]
addrs = ["127.0.0.1:8080"]

[plugins."plug\"${b}"]
category = "mock"
data = "ok"

[locations."loc\"\\${c}"]
upstream = "up\"\\${a}"
plugins = ["plug\"${b}"]
path = "/api"

[servers."srv\"\\${d}"]
addr = "0.0.0.0:8080"
locations = ["loc\"\\${c}"]

[certificates."cert\"${e}"]
domains = "example.com"

[storages."store\"${f}"]
category = "config"
value = "remark = \"ok\""

[streams."st\"\\${g}"]
addr = "0.0.0.0:9090"
upstream = "up\"\\${a}"
"#;
        let hcl = convert_toml_to_hcl(toml_input).unwrap();
        let toml_back = convert_hcl_to_toml(&hcl).unwrap();
        let orig: TomlValue = toml::from_str(toml_input).unwrap();
        let rt: TomlValue = toml::from_str(&toml_back).unwrap();
        assert_eq!(orig, rt, "{hcl}\n---\n{toml_back}");
    }

    #[test]
    fn test_hcl_duplicate_location_plugins_falls_back_to_list_roundtrip() {
        let toml_input = r#"
[upstreams.u]
addrs = ["127.0.0.1:8080"]

[plugins.p1]
category = "mock"
data = "one"

[plugins.p2]
category = "response_headers"
add_headers = ["X-Test: 1"]

[locations.dup]
upstream = "u"
path = "/dup"
plugins = ["p1", "p2", "p1"]

[servers.web]
addr = "0.0.0.0:8080"
locations = ["dup"]
"#;
        let hcl = convert_toml_to_hcl(toml_input).unwrap();
        assert_eq!(
            true,
            hcl.contains(r#"plugins = ["p1", "p2", "p1"]"#),
            "{hcl}"
        );
        let toml_back = convert_hcl_to_toml(&hcl).unwrap();
        let orig: TomlValue = toml::from_str(toml_input).unwrap();
        let rt: TomlValue = toml::from_str(&toml_back).unwrap();
        assert_eq!(orig, rt, "{hcl}\n---\n{toml_back}");
        let cfg = convert_pingap_config(toml_back.as_bytes(), false).unwrap();
        assert_eq!(
            Some(vec!["p1".to_string(), "p2".to_string(), "p1".to_string()]),
            cfg.locations["dup"].plugins
        );
    }

    #[test]
    fn test_hcl_nested_block_rejects_unknown_and_duplicate_blocks() {
        let invalid_cases = [
            // Unknown nested blocks
            r#"stream "s" { addr = "127.0.0.1:9000" unknown_nested {} }"#,
            r#"location "l" { path = "/" unknown_nested {} }"#,
            r#"server "web" { addr = "127.0.0.1:8080" unknown_nested {} }"#,
            // Duplicate nested sni_routes in stream
            r#"
stream "s" {
    addr = "127.0.0.1:9000"
    sni_routes { a = "u1" }
    sni_routes { b = "u2" }
}
"#,
            // Duplicate nested upstream/plugin in location
            r#"
location "l" {
    path = "/"
    upstream "u" { addrs = ["127.0.0.1:1"] }
    upstream "u" { addrs = ["127.0.0.1:2"] }
}
"#,
            r#"
location "l" {
    path = "/"
    plugin "p" { category = "mock" }
    plugin "p" { category = "mock" }
}
"#,
            // Missing labels in location / server nested blocks
            r#"location "l" { path = "/" upstream { addrs = ["127.0.0.1:1"] } }"#,
            r#"server "s" { addr = "127.0.0.1:8080" location { path = "/" } }"#,
            // Duplicate nested location/plugin/certificate and upstream across locations in server
            r#"
server "s" {
    addr = "127.0.0.1:8080"
    location "l" { path = "/a" }
    location "l" { path = "/b" }
}
"#,
            r#"
server "s" {
    addr = "127.0.0.1:8080"
    location "l1" {
        path = "/a"
        upstream "u" { addrs = ["127.0.0.1:1"] }
    }
    location "l2" {
        path = "/b"
        upstream "u" { addrs = ["127.0.0.1:2"] }
    }
}
"#,
            r#"
server "s" {
    addr = "127.0.0.1:8080"
    plugin "p" { category = "mock" }
    plugin "p" { category = "mock" }
}
"#,
            r#"
server "s" {
    addr = "127.0.0.1:8080"
    certificate "c" { domains = "a.com" }
    certificate "c" { domains = "b.com" }
}
"#,
        ];

        for case in invalid_cases {
            assert_eq!(
                true,
                convert_hcl_to_toml(case).is_err(),
                "expected error for:\n{case}"
            );
        }
    }
}
