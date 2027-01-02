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

use super::{
    BasicConf, CATEGORY_BASIC, CATEGORY_CERTIFICATE, CATEGORY_LOCATION,
    CATEGORY_PLUGIN, CATEGORY_SERVER, CATEGORY_STORAGE, CATEGORY_STREAM,
    CATEGORY_UPSTREAM, CertificateConf, LocationConf, PluginConf, ServerConf,
    StorageConf, StreamConf, UpstreamConf, Validate,
};
use crate::reference::{
    MissingReference, has_reference, is_reference, labels_have_variable,
    resolve_entry_for_category, resolve_label_values,
};
use crate::secrets::{masked_entry_for_category, masked_fragment};
use crate::{Category, Error, PingapTomlConfig, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use toml::Table;
use toml::{Value, map::Map};

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
pub struct PingapConfig {
    pub basic: BasicConf,
    pub upstreams: HashMap<String, UpstreamConf>,
    pub locations: HashMap<String, LocationConf>,
    pub servers: HashMap<String, ServerConf>,
    #[serde(default)]
    pub streams: HashMap<String, StreamConf>,
    pub plugins: HashMap<String, PluginConf>,
    pub certificates: HashMap<String, CertificateConf>,
    pub storages: HashMap<String, StorageConf>,
    /// What the `$ENV:` and `$FILE:` references of this configuration
    /// stood for, when it is one to run with
    /// ([`PingapTomlConfig::to_running_config`]). Kept so that these
    /// values stay out of what is printed about the configuration, see
    /// [`PingapConfig::diff`]; not a part of the configuration itself.
    #[serde(skip)]
    pub referenced: HashSet<String>,
    /// Per-entry resolved `$ENV:` and `$FILE:` values keyed by
    /// `(Category, entry_name)` (`Category::Basic` uses `""`) so masking
    /// never leaks non-secret resolved strings across unrelated entries.
    #[serde(skip)]
    pub referenced_entries: HashMap<(Category, String), HashSet<String>>,
}

impl PingapConfig {
    /// Returns values present in [`Self::referenced`] that are not tracked under
    /// any specific entry in [`Self::referenced_entries`].
    pub fn unscoped_referenced(&self) -> HashSet<String> {
        if self.referenced.is_empty() {
            return HashSet::new();
        }
        if self.referenced_entries.is_empty() {
            return self.referenced.clone();
        }
        let scoped: HashSet<&str> = self
            .referenced_entries
            .values()
            .flat_map(|set| set.iter().map(String::as_str))
            .collect();
        self.referenced
            .iter()
            .filter(|item| !scoped.contains(item.as_str()))
            .cloned()
            .collect()
    }

    /// Returns the effective resolved-reference set for `(category, name)`,
    /// combining that entry's scoped references with any unscoped fallback
    /// entries in [`Self::referenced`].
    pub fn referenced_for(
        &self,
        category: &Category,
        name: &str,
    ) -> HashSet<String> {
        let mut out = self.unscoped_referenced();
        let key = (
            category.clone(),
            if *category == Category::Basic {
                String::new()
            } else {
                name.to_string()
            },
        );
        if let Some(items) = self.referenced_entries.get(&key) {
            out.extend(items.iter().cloned());
        }
        out
    }

    /// Merges both [`Self::referenced`] and [`Self::referenced_entries`] from
    /// `other` into `self` (used across hot-reload planning).
    pub fn extend_referenced_from(&mut self, other: &Self) {
        self.referenced.extend(other.referenced.iter().cloned());
        for (key, vals) in &other.referenced_entries {
            self.referenced_entries
                .entry(key.clone())
                .or_default()
                .extend(vals.iter().cloned());
        }
    }
    // 需要一个辅助函数来避免重复
    fn get_value_for_category<T: Serialize>(
        &self,
        map: &HashMap<String, T>,
        name: Option<&str>,
    ) -> Result<toml::Value> {
        match name {
            // 如果指定了名称，只序列化那一个项
            Some(name) => {
                if let Some(item) = map.get(name) {
                    let mut table = Map::new();
                    table.insert(
                        name.to_string(),
                        toml::Value::try_from(item)
                            .map_err(|e| Error::Ser { source: e })?,
                    );
                    Ok(toml::Value::Table(table))
                } else {
                    Ok(toml::Value::Table(Map::new())) // 未找到，返回空表
                }
            },
            // 否则，序列化整个类别
            None => Ok(toml::Value::try_from(map)
                .map_err(|e| Error::Ser { source: e })?),
        }
    }
    pub fn get_toml(
        &self,
        category: &str,
        name: Option<&str>,
    ) -> Result<(String, String)> {
        let (key, value_to_serialize) = match category {
            CATEGORY_SERVER => {
                ("servers", self.get_value_for_category(&self.servers, name)?)
            },
            CATEGORY_STREAM => {
                ("streams", self.get_value_for_category(&self.streams, name)?)
            },
            CATEGORY_LOCATION => (
                "locations",
                self.get_value_for_category(&self.locations, name)?,
            ),
            CATEGORY_UPSTREAM => (
                "upstreams",
                self.get_value_for_category(&self.upstreams, name)?,
            ),
            CATEGORY_PLUGIN => {
                ("plugins", self.get_value_for_category(&self.plugins, name)?)
            },
            CATEGORY_CERTIFICATE => (
                "certificates",
                self.get_value_for_category(&self.certificates, name)?,
            ),
            CATEGORY_STORAGE => (
                "storages",
                self.get_value_for_category(&self.storages, name)?,
            ),
            _ => (
                CATEGORY_BASIC,
                toml::Value::try_from(&self.basic)
                    .map_err(|e| Error::Ser { source: e })?,
            ),
        };

        let path = {
            let name = name.unwrap_or_default();
            if key == CATEGORY_BASIC || name.is_empty() {
                format!("/{key}.toml")
            } else {
                format!("/{key}/{name}.toml")
            }
        };

        if let Some(table) = value_to_serialize.as_table()
            && table.is_empty()
        {
            return Ok((path, "".to_string()));
        }

        let mut wrapper = Map::new();
        wrapper.insert(key.to_string(), value_to_serialize);

        let toml_string = toml::to_string_pretty(&wrapper)
            .map_err(|e| Error::Ser { source: e })?;

        Ok((path, toml_string))
    }
    pub fn get_storage_value(&self, name: &str) -> Result<String> {
        let Some(item) = self.storages.get(name) else {
            return Ok(String::new());
        };
        match &item.secret {
            Some(key) => {
                pingap_util::aes_decrypt(key, &item.value).map_err(|e| {
                    Error::Invalid {
                        message: e.to_string(),
                    }
                })
            },
            None => Ok(item.value.clone()),
        }
    }
}

/// Deserializes one entry straight from its `toml::Value`, naming the
/// entry in the error.
fn parse_entry<T: DeserializeOwned>(
    kind: &str,
    name: &str,
    value: Value,
) -> Result<T> {
    value.try_into().map_err(|e| Error::Invalid {
        message: if name.is_empty() {
            format!("{kind}: {e}")
        } else {
            format!("{kind}({name}): {e}")
        },
    })
}

/// Expands an entry's `includes`. Each named storage holds a TOML fragment
/// whose keys are merged into the entry; a fragment overrides the entry's
/// own keys and a later fragment overrides an earlier one, as before. An
/// include that names no storage, or a storage whose value is not TOML,
/// is a configuration error: it used to be dropped without a word, leaving
/// the entry without the settings it was meant to share.
pub(crate) fn expand_includes(
    storages: &HashMap<String, StorageConf>,
    kind: &str,
    name: &str,
    value: &mut Value,
) -> Result<()> {
    let Some(table) = value.as_table_mut() else {
        return Ok(());
    };
    let Some(includes) = table.remove("includes") else {
        return Ok(());
    };
    let invalid = |message: String| Error::Invalid {
        message: format!("{kind}({name}): {message}"),
    };
    let Some(includes) = includes.as_array() else {
        return Err(invalid("includes must be an array".to_string()));
    };
    for include in includes {
        let Some(include_name) = include.as_str() else {
            return Err(invalid("includes must be storage names".to_string()));
        };
        let Some(storage) = storages.get(include_name) else {
            return Err(invalid(format!(
                "include({include_name}) is not found"
            )));
        };
        let fragment: Table = toml::from_str(&storage.value).map_err(|e| {
            invalid(format!("include({include_name}) is not valid toml: {e}"))
        })?;
        table.extend(fragment);
    }
    Ok(())
}

pub(crate) fn convert_pingap_config(
    data: &[u8],
    replace_include: bool,
) -> Result<PingapConfig, Error> {
    let config = PingapTomlConfig::from_toml(&String::from_utf8_lossy(data))?;
    convert_toml_config(&config, replace_include)
}

/// Resolves the loose document into typed configuration. Every entry is
/// deserialized from its `toml::Value`, not printed back to text and
/// parsed a second time.
pub(crate) fn convert_toml_config(
    data: &PingapTomlConfig,
    replace_include: bool,
) -> Result<PingapConfig> {
    convert_document(data, replace_include, None)
}

/// The configuration to run with: every include replaced by what it names,
/// and then every `$ENV:` and `$FILE:` reference (see [`crate::reference`]).
pub(crate) fn convert_running_config(
    data: &PingapTomlConfig,
    missing: MissingReference,
) -> Result<PingapConfig> {
    convert_document(data, true, Some(missing))
}

/// Deserializes an entry, with its references replaced first when
/// `references` says what to do with those that name nothing.
///
/// An entry with a reference has to read as an entry as it is written as
/// well. That is what the admin shows and edits, and it keeps a reference
/// to where the value is text: for a duration or a size the admin could
/// neither show the entry nor save it. It is also checked first, so that a
/// value of the wrong type is reported as the reference it is written as,
/// and not as what the reference stood for.
struct ReferenceCollector<'a> {
    missing: MissingReference,
    referenced: &'a mut HashSet<String>,
    referenced_entries: &'a mut HashMap<(Category, String), HashSet<String>>,
}

fn parse_entry_with_references<T: DeserializeOwned>(
    category: &Category,
    kind: &str,
    name: &str,
    mut value: Value,
    references: Option<&mut ReferenceCollector<'_>>,
) -> Result<T> {
    let Some(collector) = references else {
        return parse_entry(kind, name, value);
    };
    // The labels of a deployment, which take their value from a variable
    // in a form of their own: `cluster:$ENV:CLUSTER`.
    let with_labels = kind == CATEGORY_BASIC && labels_have_variable(&value);
    if !has_reference(&value) && !with_labels {
        return parse_entry(kind, name, value);
    }
    let label = if name.is_empty() {
        kind.to_string()
    } else {
        format!("{kind}({name})")
    };
    parse_entry::<T>(kind, name, value.clone()).map_err(|e| match e {
        Error::Invalid { message } if message.contains("$ENV:") || message.contains("$FILE:") => {
            Error::Invalid {
                // toml ends its message with the key, on a line of its
                // own.
                message: format!(
                    "{} (a $ENV: or $FILE: reference is only read where the value is text)",
                    message.trim_end().replace('\n', " ")
                ),
            }
        },
        other => other,
    })?;
    let located = |message: String| Error::Invalid {
        message: format!("{label}: {message}"),
    };
    if with_labels {
        resolve_label_values(&mut value, collector.missing).map_err(located)?;
    }
    let mut entry_resolved = HashSet::new();
    resolve_entry_for_category(
        Some(category),
        &mut value,
        collector.missing,
        &mut entry_resolved,
    )
    .map_err(located)?;
    if !entry_resolved.is_empty() {
        collector.referenced.extend(entry_resolved.iter().cloned());
        let entry_name = if *category == Category::Basic {
            String::new()
        } else {
            name.to_string()
        };
        collector
            .referenced_entries
            .entry((category.clone(), entry_name))
            .or_default()
            .extend(entry_resolved);
    }
    parse_entry(kind, name, value)
}

fn convert_document(
    data: &PingapTomlConfig,
    replace_include: bool,
    references: Option<MissingReference>,
) -> Result<PingapConfig> {
    fn entries<T: DeserializeOwned>(
        section: Option<&Map<String, Value>>,
        category: Category,
        kind: &str,
        storages: &HashMap<String, StorageConf>,
        replace_include: bool,
        mut collector: Option<&mut ReferenceCollector<'_>>,
    ) -> Result<HashMap<String, T>> {
        let mut out = HashMap::new();
        for (name, value) in section.into_iter().flatten() {
            let mut value = value.clone();
            if replace_include {
                expand_includes(storages, kind, name, &mut value)?;
            }
            out.insert(
                name.clone(),
                parse_entry_with_references(
                    &category,
                    kind,
                    name,
                    value,
                    collector.as_deref_mut(),
                )?,
            );
        }
        Ok(out)
    }

    let mut referenced = HashSet::new();
    let mut referenced_entries = HashMap::new();
    let mut collector = references.map(|missing| ReferenceCollector {
        missing,
        referenced: &mut referenced,
        referenced_entries: &mut referenced_entries,
    });
    let basic = match &data.basic {
        Some(value) => parse_entry_with_references(
            &Category::Basic,
            "basic",
            "",
            value.clone(),
            collector.as_mut(),
        )?,
        None => BasicConf::default(),
    };
    // As they are written: a storage is a fragment that other entries
    // include, and what it holds is looked at where it ends up.
    let storages = entries(
        data.storages.as_ref(),
        Category::Storage,
        "storage",
        &HashMap::new(),
        false,
        None,
    )?;
    let upstreams = entries(
        data.upstreams.as_ref(),
        Category::Upstream,
        "upstream",
        &storages,
        replace_include,
        collector.as_mut(),
    )?;
    let locations = entries(
        data.locations.as_ref(),
        Category::Location,
        "location",
        &storages,
        replace_include,
        collector.as_mut(),
    )?;
    let servers = entries(
        data.servers.as_ref(),
        Category::Server,
        "server",
        &storages,
        replace_include,
        collector.as_mut(),
    )?;
    let streams = entries(
        data.streams.as_ref(),
        Category::Stream,
        "stream",
        &storages,
        replace_include,
        collector.as_mut(),
    )?;
    let plugins = entries(
        data.plugins.as_ref(),
        Category::Plugin,
        "plugin",
        &storages,
        false,
        collector.as_mut(),
    )?;
    let certificates = entries(
        data.certificates.as_ref(),
        Category::Certificate,
        "certificate",
        &storages,
        false,
        collector.as_mut(),
    )?;
    Ok(PingapConfig {
        basic,
        upstreams,
        locations,
        servers,
        streams,
        plugins,
        certificates,
        storages,
        referenced,
        referenced_entries,
    })
}

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
struct Description {
    category: String,
    name: String,
    data: String,
}

impl PingapConfig {
    pub fn new(data: &[u8], replace_includes: bool) -> Result<Self> {
        convert_pingap_config(data, replace_includes)
    }
    /// Validate the options of pinggap config.
    pub fn validate(&self) -> Result<()> {
        // `basic` carries the restart hand-over timeout; a bad one used to
        // slip through because nothing ever called this.
        self.basic.validate()?;
        // An entry that still has a `$ENV:` or `$FILE:` reference in it
        // is one this machine could not look up: a control panel node, a
        // command that only prints or copies the configuration. What its
        // values are is known where it runs, and their form is not
        // judged here: the address of a server written as a reference is
        // no address, and refusing it would refuse every entry of that
        // kind on the node that stores them. The configuration a process
        // runs with has no such entry, a reference that names nothing is
        // an error there before this is reached.
        let mut upstream_names = vec![];
        for (name, upstream) in self.upstreams.iter() {
            // With the name of the upstream: `upstream addrs is empty`
            // does not say which of them.
            upstream.validate().map_err(|e| Error::Invalid {
                message: match e {
                    Error::Invalid { message } => {
                        format!("upstream({name}): {message}")
                    },
                    other => format!("upstream({name}): {other}"),
                },
            })?;
            upstream_names.push(name.to_string());
        }
        let mut location_names = vec![];
        for (name, location) in self.locations.iter() {
            location_names.push(name.to_string());
            location.validate_with_upstream(Some(&upstream_names))?;
        }
        let mut listen_addr_list: Vec<(&'static str, String)> = vec![];
        for (name, server) in self.servers.iter() {
            // Whoever may send the header says who the client is. With
            // nobody named, the choice was between everybody and nobody,
            // and either is a server that does not do what it was told.
            if server.proxy_protocol.unwrap_or_default()
                && self
                    .basic
                    .trusted_proxies
                    .as_ref()
                    .is_none_or(|proxies| proxies.is_empty())
            {
                return Err(Error::Invalid {
                    message: format!(
                        "server({name}): proxy_protocol needs basic.trusted_proxies, the addresses the header is taken from"
                    ),
                });
            }
            for addr in server.addr.split(',') {
                let trimmed = addr.trim();
                if trimmed.is_empty() || is_reference(trimmed) {
                    continue;
                }
                let key = ("tcp", addr.to_string());
                if listen_addr_list.contains(&key) {
                    return Err(Error::Invalid {
                        message: format!("{addr} is inused by other server"),
                    });
                }
                listen_addr_list.push(key);
            }
            server.validate_with_locations(&location_names)?;
        }
        self.validate_streams(&upstream_names, &mut listen_addr_list)?;
        // Plugin configs are validated by the binary (`src/main.rs`) through
        // the plugin factory: that factory lives in a higher layer than this
        // crate, so it cannot be reached from here without a dependency cycle.
        // What a plugin names of the other entries is checked here, with
        // the other references: a `traffic_splitting` plugin sending its
        // share of the requests to an upstream that does not exist used to
        // pass, and those requests then failed.
        for (name, upstream) in self.plugin_upstreams() {
            if !upstream_names.iter().any(|item| item == upstream) {
                return Err(Error::Invalid {
                    message: format!(
                        "plugin({name}): upstream({upstream}) is not found"
                    ),
                });
            }
        }
        for certificate in self.certificates.values() {
            certificate.validate()?;
        }
        for (field, target) in [
            ("docker_labels_server", &self.basic.docker_labels_server),
            (
                "docker_labels_tls_server",
                &self.basic.docker_labels_tls_server,
            ),
        ] {
            if let Some(server_name) = target
                .as_deref()
                .map(str::trim)
                .filter(|name| !name.is_empty() && !is_reference(name))
                && !self.servers.contains_key(server_name)
            {
                return Err(Error::Invalid {
                    message: format!(
                        "basic.{field}({server_name}) is not found in servers"
                    ),
                });
            }
        }
        // Round trip through the loose form with includes expanded: proves
        // the config serializes and that every include resolves.
        convert_toml_config(
            &PingapTomlConfig::from_pingap_config(self)?,
            true,
        )?;
        Ok(())
    }
    fn validate_streams(
        &self,
        upstream_names: &[String],
        listen_addr_list: &mut Vec<(&'static str, String)>,
    ) -> Result<()> {
        let mut udp_bound: Vec<UdpBoundAddr> = Vec::new();
        for (stream_idx, (name, stream)) in self.streams.iter().enumerate() {
            if stream.proxy_protocol.unwrap_or_default()
                && self
                    .basic
                    .trusted_proxies
                    .as_ref()
                    .is_none_or(|proxies| proxies.is_empty())
            {
                return Err(Error::Invalid {
                    message: format!(
                        "stream({name}): proxy_protocol needs basic.trusted_proxies, the addresses the header is taken from"
                    ),
                });
            }
            self.validate_stream_addrs(
                stream_idx,
                stream,
                listen_addr_list,
                &mut udp_bound,
            )?;
            self.validate_udp_upstream_proxy_protocol(name, stream)?;
            stream
                .validate_with_upstreams(Some(upstream_names))
                .map_err(|e| Error::Invalid {
                    message: match e {
                        Error::Invalid { message } => {
                            format!("stream({name}): {message}")
                        },
                        other => format!("stream({name}): {other}"),
                    },
                })?;
        }
        Ok(())
    }

    fn validate_stream_addrs(
        &self,
        stream_idx: usize,
        stream: &StreamConf,
        listen_addr_list: &mut Vec<(&'static str, String)>,
        udp_bound: &mut Vec<UdpBoundAddr>,
    ) -> Result<()> {
        let proto = if stream.is_udp() { "udp" } else { "tcp" };
        let raw_addrs: Vec<&str> = stream
            .addr
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty() && !is_reference(v))
            .collect();
        let parsed_udp: Vec<Option<(std::net::IpAddr, u16)>> =
            if stream.is_udp() {
                raw_addrs
                    .iter()
                    .map(|raw| parse_normalized_udp_addr(raw))
                    .collect()
            } else {
                Vec::new()
            };
        let has_paired_v4 =
            parsed_udp.iter().flatten().any(|(ip, _)| ip.is_ipv4());
        for (addr_idx, &addr) in raw_addrs.iter().enumerate() {
            let key = (proto, addr.to_string());
            if listen_addr_list.contains(&key) {
                return Err(Error::Invalid {
                    message: if stream.is_udp() {
                        format!("{addr} (udp) is inused by other stream")
                    } else {
                        format!("{addr} is inused by other server or stream")
                    },
                });
            }
            if let Some((ip, port)) =
                parsed_udp.get(addr_idx).copied().flatten()
            {
                let candidate = UdpBoundAddr {
                    stream_idx,
                    ip,
                    port,
                    has_paired_v4,
                    raw: addr.to_string(),
                };
                if let Some(conflict) = udp_bound
                    .iter()
                    .find(|existing| udp_addrs_overlap(existing, &candidate))
                {
                    return Err(Error::Invalid {
                        message: if conflict.stream_idx == stream_idx {
                            format!("{addr} (udp) is duplicated in stream")
                        } else {
                            format!(
                                "{addr} (udp) overlaps with other stream {}",
                                conflict.raw
                            )
                        },
                    });
                }
                udp_bound.push(candidate);
            }
            listen_addr_list.push(key);
        }
        Ok(())
    }

    fn validate_udp_upstream_proxy_protocol(
        &self,
        name: &str,
        stream: &StreamConf,
    ) -> Result<()> {
        if !stream.is_udp() {
            return Ok(());
        }
        let overridden = stream
            .send_proxy_protocol
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty());
        if overridden {
            return Ok(());
        }
        for up_name in [
            stream.upstream.as_deref(),
            stream.fallback_upstream.as_deref(),
        ]
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        {
            let Some(up_conf) = self.upstreams.get(up_name) else {
                continue;
            };
            let upstream_is_v1 =
                up_conf.send_proxy_protocol.as_deref().is_some_and(|v| {
                    !v.trim().is_empty()
                        && !is_reference(v)
                        && pingap_core::ProxyProtocolVersion::parse(v)
                            == Some(pingap_core::ProxyProtocolVersion::V1)
                });
            if upstream_is_v1 {
                return Err(Error::Invalid {
                    message: format!(
                        "stream({name}): UDP stream does not support upstream({up_name}) with send_proxy_protocol = \"v1\""
                    ),
                });
            }
        }
        Ok(())
    }

    /// The upstreams that plugins send requests to, with the name of the
    /// plugin: the `upstream` of each `traffic_splitting` plugin, the
    /// `default_upstream`, `rules`, and `fallback_models` targets of each
    /// `llm_router` plugin, and the `upstreams` scope of each
    /// `credential_pool` plugin.
    fn plugin_upstreams(&self) -> impl Iterator<Item = (&str, &str)> {
        fn parse_rule_upstream(rule: &str) -> Option<&str> {
            let (_, rhs) = rule.split_once("->")?;
            let upstream = rhs.split_once('=').map_or(rhs, |(u, _)| u).trim();
            (!upstream.is_empty() && !is_reference(upstream))
                .then_some(upstream)
        }

        fn parse_fallback_upstream(item: &str) -> Option<&str> {
            let (upstream, _) = item.split_once('=')?;
            let upstream = upstream.trim();
            (!upstream.is_empty() && !is_reference(upstream))
                .then_some(upstream)
        }

        fn str_or_array(value: Option<&toml::Value>) -> Vec<&str> {
            match value {
                Some(toml::Value::String(s)) => vec![s.as_str()],
                Some(toml::Value::Array(items)) => {
                    items.iter().filter_map(|v| v.as_str()).collect()
                },
                _ => Vec::new(),
            }
        }

        fn extract(plugin: &PluginConf) -> Vec<&str> {
            let text =
                |key: &str| plugin.get(key).and_then(|value| value.as_str());
            match text("category") {
                Some("traffic_splitting") => text("upstream")
                    .filter(|item| !item.is_empty() && !is_reference(item))
                    .into_iter()
                    .collect(),
                Some("llm_router") => {
                    let mut refs = Vec::new();
                    if let Some(upstream) = text("default_upstream")
                        .map(str::trim)
                        .filter(|item| !item.is_empty() && !is_reference(item))
                    {
                        refs.push(upstream);
                    }
                    refs.extend(
                        str_or_array(plugin.get("rules"))
                            .into_iter()
                            .filter_map(parse_rule_upstream),
                    );
                    refs.extend(
                        str_or_array(plugin.get("fallback_models"))
                            .into_iter()
                            .filter_map(parse_fallback_upstream),
                    );
                    refs
                },
                Some("credential_pool") => {
                    str_or_array(plugin.get("upstreams"))
                        .into_iter()
                        .map(str::trim)
                        .filter(|item| !item.is_empty() && !is_reference(item))
                        .collect()
                },
                _ => Vec::new(),
            }
        }

        self.plugins.iter().flat_map(|(name, plugin)| {
            extract(plugin)
                .into_iter()
                .map(move |upstream| (name.as_str(), upstream))
        })
    }
    /// Drops from [`PingapConfig::referenced`] what no entry holds any
    /// more.
    ///
    /// A reload puts the running configuration together from the entries
    /// of the new one and those of the old one it could not replace, and
    /// carries what the references of both stood for. Without this every
    /// secret that was ever rotated stayed in the set for as long as the
    /// process ran.
    pub fn prune_referenced(&mut self) {
        if self.referenced.is_empty() && self.referenced_entries.is_empty() {
            return;
        }
        fn collect<'a>(value: &'a Value, found: &mut HashSet<&'a str>) {
            match value {
                Value::String(text) => {
                    found.insert(text);
                },
                Value::Array(items) => {
                    for item in items {
                        collect(item, found);
                    }
                },
                Value::Table(table) => {
                    for item in table.values() {
                        collect(item, found);
                    }
                },
                _ => {},
            }
        }
        fn retain_in_entry<T: Serialize>(
            entry: Option<&T>,
            set: &mut HashSet<String>,
        ) {
            let Some(entry) = entry else {
                set.clear();
                return;
            };
            let Ok(value) = Value::try_from(entry) else {
                return;
            };
            let mut present = HashSet::new();
            collect(&value, &mut present);
            set.retain(|item| present.contains(item.as_str()));
        }

        let pre_scoped: HashSet<String> = self
            .referenced_entries
            .values()
            .flatten()
            .cloned()
            .collect();
        let mut unscoped: HashSet<String> =
            self.referenced.difference(&pre_scoped).cloned().collect();

        for ((cat, name), set) in &mut self.referenced_entries {
            match cat {
                Category::Basic => retain_in_entry(Some(&self.basic), set),
                Category::Server => {
                    retain_in_entry(self.servers.get(name), set);
                },
                Category::Stream => {
                    retain_in_entry(self.streams.get(name), set);
                },
                Category::Location => {
                    retain_in_entry(self.locations.get(name), set);
                },
                Category::Upstream => {
                    retain_in_entry(self.upstreams.get(name), set);
                },
                Category::Plugin => {
                    retain_in_entry(self.plugins.get(name), set);
                },
                Category::Certificate => {
                    retain_in_entry(self.certificates.get(name), set);
                },
                Category::Storage => {
                    retain_in_entry(self.storages.get(name), set);
                },
            }
        }
        self.referenced_entries.retain(|_, set| !set.is_empty());

        if !unscoped.is_empty()
            && let Ok(value) = Value::try_from(&*self)
        {
            let mut present = HashSet::new();
            collect(&value, &mut present);
            unscoped.retain(|item| present.contains(item.as_str()));
        }

        let mut rebuilt: HashSet<String> = self
            .referenced_entries
            .values()
            .flatten()
            .cloned()
            .collect();
        rebuilt.extend(unscoped);
        self.referenced = rebuilt;
    }
    /// Generate the content hash of config.
    pub fn hash(&self) -> Result<String> {
        let mut lines = vec![];
        for desc in self.descriptions() {
            lines.push(desc.category);
            lines.push(desc.name);
            lines.push(desc.data);
        }
        let hash = crc32fast::hash(lines.join("\n").as_bytes());
        Ok(format!("{hash:X}"))
    }
    /// Whether `name` in `category` can be removed: an upstream, location,
    /// plugin or storage still referenced by another entry cannot. The
    /// `includes` that refer to a storage are only there in a config
    /// loaded without replacing them.
    pub fn check_removable(&self, category: &str, name: &str) -> Result<()> {
        let in_use = |kind: &str, by: &str, by_name: &str| Error::Invalid {
            message: format!("{kind}({name}) is in used by {by}({by_name})"),
        };
        match category {
            CATEGORY_UPSTREAM => {
                if let Some((location_name, _)) =
                    self.locations.iter().find(|(_, location)| {
                        location.upstream.as_deref() == Some(name)
                            || location.fallback_upstream.as_deref()
                                == Some(name)
                    })
                {
                    return Err(in_use("upstream", "location", location_name));
                }
                if let Some((stream_name, _)) = self
                    .streams
                    .iter()
                    .find(|(_, stream)| stream.uses_upstream(name))
                {
                    return Err(in_use("upstream", "stream", stream_name));
                }
                if let Some((plugin_name, _)) = self
                    .plugin_upstreams()
                    .find(|(_, upstream)| *upstream == name)
                {
                    return Err(in_use("upstream", "plugin", plugin_name));
                }
            },
            CATEGORY_SERVER => {
                for (field, target) in [
                    ("docker_labels_server", &self.basic.docker_labels_server),
                    (
                        "docker_labels_tls_server",
                        &self.basic.docker_labels_tls_server,
                    ),
                ] {
                    if target.as_deref().map(str::trim) == Some(name) {
                        return Err(in_use("server", "basic", field));
                    }
                }
            },
            CATEGORY_LOCATION => {
                if let Some((server_name, _)) =
                    self.servers.iter().find(|(_, server)| {
                        server.locations.as_ref().is_some_and(|locations| {
                            locations.iter().any(|l| l == name)
                        })
                    })
                {
                    return Err(in_use("location", "server", server_name));
                }
            },
            CATEGORY_PLUGIN => {
                if let Some((location_name, _)) =
                    self.locations.iter().find(|(_, location)| {
                        location.plugins.as_ref().is_some_and(|plugins| {
                            plugins.iter().any(|p| p == name)
                        })
                    })
                {
                    return Err(in_use(
                        "proxy plugin",
                        "location",
                        location_name,
                    ));
                }
            },
            CATEGORY_STORAGE => {
                let includes = |list: &Option<Vec<String>>| {
                    list.iter().flatten().any(|item| item == name)
                };
                let upstreams = self
                    .upstreams
                    .iter()
                    .filter(|(_, conf)| includes(&conf.includes))
                    .map(|(by, _)| ("upstream", by));
                let locations = self
                    .locations
                    .iter()
                    .filter(|(_, conf)| includes(&conf.includes))
                    .map(|(by, _)| ("location", by));
                let servers = self
                    .servers
                    .iter()
                    .filter(|(_, conf)| includes(&conf.includes))
                    .map(|(by, _)| ("server", by));
                let streams = self
                    .streams
                    .iter()
                    .filter(|(_, conf)| includes(&conf.includes))
                    .map(|(by, _)| ("stream", by));
                if let Some((by, by_name)) = upstreams
                    .chain(locations)
                    .chain(servers)
                    .chain(streams)
                    .next()
                {
                    return Err(in_use("storage", by, by_name));
                }
            },
            _ => {},
        }
        Ok(())
    }
    /// Remove the config by name.
    pub fn remove(&mut self, category: &str, name: &str) -> Result<()> {
        self.check_removable(category, name)?;
        match category {
            CATEGORY_UPSTREAM => {
                self.upstreams.remove(name);
            },
            CATEGORY_LOCATION => {
                self.locations.remove(name);
            },
            CATEGORY_SERVER => {
                self.servers.remove(name);
            },
            CATEGORY_STREAM => {
                self.streams.remove(name);
            },
            CATEGORY_PLUGIN => {
                self.plugins.remove(name);
            },
            CATEGORY_CERTIFICATE => {
                self.certificates.remove(name);
            },
            CATEGORY_STORAGE => {
                self.storages.remove(name);
            },
            _ => {},
        };
        Ok(())
    }
    fn descriptions(&self) -> Vec<Description> {
        /// `[basic]` on its own, so the whole config need not be cloned and
        /// emptied to print that one table.
        #[derive(Serialize)]
        struct BasicOnly<'a> {
            basic: &'a BasicConf,
        }
        let value = self;
        let mut descriptions = vec![];
        // Every entry is printed with its credentials replaced by their
        // checksums (see `secrets`): what is made here ends up in the log
        // and in the webhook as the difference of a reload. A checksum
        // changes with the value, so a changed secret still shows as a
        // change, here and to whoever goes by `diff` to decide what to
        // reload.
        for (name, data) in value.servers.iter() {
            let entry_ref = self.referenced_for(&Category::Server, name);
            descriptions.push(Description {
                category: CATEGORY_SERVER.to_string(),
                name: format!("server:{name}"),
                data: masked_entry_for_category(
                    Some(&Category::Server),
                    data,
                    &entry_ref,
                ),
            });
        }
        for (name, data) in value.streams.iter() {
            let entry_ref = self.referenced_for(&Category::Stream, name);
            descriptions.push(Description {
                category: CATEGORY_STREAM.to_string(),
                name: format!("stream:{name}"),
                data: masked_entry_for_category(
                    Some(&Category::Stream),
                    data,
                    &entry_ref,
                ),
            });
        }
        for (name, data) in value.locations.iter() {
            let entry_ref = self.referenced_for(&Category::Location, name);
            descriptions.push(Description {
                category: CATEGORY_LOCATION.to_string(),
                name: format!("location:{name}"),
                data: masked_entry_for_category(
                    Some(&Category::Location),
                    data,
                    &entry_ref,
                ),
            });
        }
        for (name, data) in value.upstreams.iter() {
            let entry_ref = self.referenced_for(&Category::Upstream, name);
            descriptions.push(Description {
                category: CATEGORY_UPSTREAM.to_string(),
                name: format!("upstream:{name}"),
                data: masked_entry_for_category(
                    Some(&Category::Upstream),
                    data,
                    &entry_ref,
                ),
            });
        }
        for (name, data) in value.plugins.iter() {
            let entry_ref = self.referenced_for(&Category::Plugin, name);
            descriptions.push(Description {
                category: CATEGORY_PLUGIN.to_string(),
                name: format!("plugin:{name}"),
                data: masked_entry_for_category(
                    Some(&Category::Plugin),
                    data,
                    &entry_ref,
                ),
            });
        }
        for (name, data) in value.certificates.iter() {
            let entry_ref = self.referenced_for(&Category::Certificate, name);
            descriptions.push(Description {
                category: CATEGORY_CERTIFICATE.to_string(),
                name: format!("certificate:{name}"),
                data: masked_entry_for_category(
                    Some(&Category::Certificate),
                    data,
                    &entry_ref,
                ),
            });
        }
        for (name, data) in value.storages.iter() {
            let entry_ref = self.referenced_for(&Category::Storage, name);
            // What a storage holds is a fragment of configuration or a
            // secret, and either may carry credentials.
            let mut clone_data = data.clone();
            clone_data.value = masked_fragment(&clone_data.value);
            descriptions.push(Description {
                category: CATEGORY_STORAGE.to_string(),
                name: format!("storage:{name}"),
                data: masked_entry_for_category(
                    Some(&Category::Storage),
                    &clone_data,
                    &entry_ref,
                ),
            });
        }
        let basic_ref = self.referenced_for(&Category::Basic, "");
        descriptions.push(Description {
            category: CATEGORY_BASIC.to_string(),
            name: CATEGORY_BASIC.to_string(),
            data: masked_entry_for_category(
                Some(&Category::Basic),
                &BasicOnly {
                    basic: &value.basic,
                },
                &basic_ref,
            ),
        });
        descriptions.sort_by_key(|d| d.name.clone());
        descriptions
    }
    /// Get the different content of two config.
    pub fn diff(&self, other: &PingapConfig) -> (Vec<String>, Vec<String>) {
        // 1. 将描述列表转换为 HashMap，以便进行高效的键查找。
        let current_map: HashMap<_, _> = self
            .descriptions()
            .into_iter()
            .map(|d| (d.name.clone(), d))
            .collect();
        let new_map: HashMap<_, _> = other
            .descriptions()
            .into_iter()
            .map(|d| (d.name.clone(), d))
            .collect();

        // 使用 HashSet 存储受影响的类别，以自动处理重复。
        let mut affected_categories = HashSet::new();

        // 分别存储新增、删除和修改的项，以便最后格式化输出。
        let mut added_items = vec![];
        let mut removed_items = vec![];
        let mut modified_items = vec![];

        // 2. 遍历当前配置，查找被删除或被修改的项。
        for (name, current_item) in &current_map {
            match new_map.get(name) {
                Some(new_item) => {
                    // 键存在于两个配置中，检查内容是否发生变化。
                    if current_item.data != new_item.data {
                        affected_categories
                            .insert(current_item.category.clone());

                        // 使用 diff::lines 生成逐行差异
                        let mut item_diff_result = vec![];
                        for diff in
                            diff::lines(&current_item.data, &new_item.data)
                        {
                            match diff {
                                diff::Result::Left(l) => {
                                    item_diff_result.push(format!("- {l}"))
                                },
                                diff::Result::Right(r) => {
                                    item_diff_result.push(format!("+ {r}"))
                                },
                                _ => (),
                            }
                        }

                        if !item_diff_result.is_empty() {
                            modified_items.push(format!("[MODIFIED] {name}"));
                            modified_items.extend(item_diff_result);
                            modified_items.push("".to_string()); // 添加空行分隔
                        }
                    }
                },
                None => {
                    // 在新配置中不存在，说明该项已被删除。
                    removed_items.push(format!("-- [REMOVED] {name}"));
                    affected_categories.insert(current_item.category.clone());
                },
            }
        }

        // 3. 遍历新配置，查找新增的项。
        for (name, new_item) in &new_map {
            if !current_map.contains_key(name) {
                added_items.push(format!("++ [ADDED] {name}"));
                affected_categories.insert(new_item.category.clone());
            }
        }

        // 4. 组合所有差异，生成最终的可读输出。
        let mut final_diff = Vec::new();
        if !added_items.is_empty() {
            final_diff.extend(added_items);
            final_diff.push("".to_string()); // 添加空行分隔
        }
        if !removed_items.is_empty() {
            final_diff.extend(removed_items);
            final_diff.push("".to_string());
        }
        if !modified_items.is_empty() {
            final_diff.extend(modified_items);
        }

        // 将 HashSet 转换为 Vec 并返回结果
        (affected_categories.into_iter().collect(), final_diff)
    }
}

struct UdpBoundAddr {
    stream_idx: usize,
    ip: std::net::IpAddr,
    port: u16,
    has_paired_v4: bool,
    raw: String,
}

fn parse_normalized_udp_addr(raw: &str) -> Option<(std::net::IpAddr, u16)> {
    let trimmed = raw.trim();
    if let Ok(sa) = trimmed.parse::<std::net::SocketAddr>() {
        return Some((sa.ip(), sa.port()));
    }
    let (host, port_str) = trimmed.rsplit_once(':')?;
    if host.eq_ignore_ascii_case("localhost")
        && let Ok(port) = port_str.parse::<u16>()
    {
        return Some((
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            port,
        ));
    }
    None
}

fn udp_binder_covers(
    binder: &UdpBoundAddr,
    other_ip: std::net::IpAddr,
) -> bool {
    if binder.ip == other_ip {
        return true;
    }
    match binder.ip {
        std::net::IpAddr::V4(v4) if v4.is_unspecified() => other_ip.is_ipv4(),
        std::net::IpAddr::V6(v6) if v6.is_unspecified() => {
            other_ip.is_ipv6() || (!binder.has_paired_v4 && other_ip.is_ipv4())
        },
        _ => false,
    }
}

fn udp_addrs_overlap(a: &UdpBoundAddr, b: &UdpBoundAddr) -> bool {
    if a.port != b.port {
        return false;
    }
    if a.stream_idx == b.stream_idx {
        return a.ip == b.ip;
    }
    udp_binder_covers(a, b.ip) || udp_binder_covers(b, a.ip)
}

#[cfg(test)]
mod tests {
    use super::super::{
        BasicConf, CATEGORY_BASIC, CATEGORY_CERTIFICATE, CATEGORY_LOCATION,
        CATEGORY_PLUGIN, CATEGORY_SERVER, CATEGORY_STORAGE, CATEGORY_STREAM,
        CATEGORY_UPSTREAM, ServerConf, StorageConf, StreamConf, UpstreamConf,
        Validate,
    };
    use super::{PingapConfig, convert_pingap_config};
    use crate::Category;
    use pretty_assertions::assert_eq;
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::time::Duration;

    #[test]
    fn test_config_diff() {
        let base = convert_pingap_config(
            br#"
[upstreams.charts]
addrs = ["127.0.0.1:5000"]

[upstreams.api]
addrs = ["127.0.0.1:6000"]
"#,
            false,
        )
        .unwrap();

        // No change: identical config -> nothing affected, empty diff.
        let (categories, detail) = base.diff(&base.clone());
        assert_eq!(true, categories.is_empty());
        assert_eq!(true, detail.is_empty());

        // Modify one upstream -> only the upstream category is affected.
        let mut modified = base.clone();
        modified.upstreams.get_mut("charts").unwrap().addrs =
            vec!["127.0.0.1:5001".to_string()];
        let (categories, detail) = base.diff(&modified);
        assert_eq!(vec![CATEGORY_UPSTREAM.to_string()], categories);
        assert_eq!(
            true,
            detail
                .iter()
                .any(|l| l.contains("[MODIFIED]") && l.contains("charts"))
        );

        // Add an upstream -> upstream category affected, ADDED marker.
        let mut added = base.clone();
        added
            .upstreams
            .insert("new".to_string(), base.upstreams["api"].clone());
        let (categories, detail) = base.diff(&added);
        assert_eq!(vec![CATEGORY_UPSTREAM.to_string()], categories);
        assert_eq!(true, detail.iter().any(|l| l.contains("[ADDED]")));

        // Remove an upstream -> upstream category affected, REMOVED marker.
        let mut removed = base.clone();
        removed.upstreams.remove("api");
        let (categories, detail) = base.diff(&removed);
        assert_eq!(vec![CATEGORY_UPSTREAM.to_string()], categories);
        assert_eq!(true, detail.iter().any(|l| l.contains("[REMOVED]")));

        // Change basic -> only the basic category is affected.
        let mut basic_changed = base.clone();
        basic_changed.basic.name = Some("renamed".to_string());
        let (categories, _) = base.diff(&basic_changed);
        assert_eq!(vec![CATEGORY_BASIC.to_string()], categories);
    }

    /// Regression: the difference of a reload goes to the log and to the
    /// webhook, and carried the credentials of whatever had changed - the
    /// old value and the new - as they are written in the config.
    #[test]
    fn test_config_diff_has_no_credentials() {
        let config = |secret: &str| {
            convert_pingap_config(
                format!(
                    r#"
[basic]
webhook = "https://hook.test/send?key={secret}"

[plugins.auth]
category = "basic_auth"
authorizations = ["{secret}"]

[plugins.token]
category = "jwt"
secret = "{secret}"
header = "Authorization"

[plugins.api]
category = "key_auth"
query = "apikey"
keys = ["{secret}", "other"]

[plugins.limiter]
category = "limit"
tag = "header"
key = "X-Client"
max = 10

[plugins.console]
category = "admin"
authorizations = ["{secret}"]
readonly_authorizations = ["{secret}"]
tokens = ["deploy:{secret}"]
readonly_tokens = ["monitor:{secret}"]

[certificates.site]
domains = "example.com"
acme = "lets_encrypt"
acme_eab_kid = "kid"
acme_eab_hmac = "{secret}"

[locations.app]
proxy_set_headers = ["Authorization: Bearer {secret}", "X-Mode: {secret}"]

[servers.web]
addr = "127.0.0.1:80"
prometheus_metrics = "http://user:{secret}@push.test/metrics"

[storages.shared]
category = "config"
value = 'proxy_add_headers = ["X-Api-Key: {secret}"]'
"#
                )
                .as_bytes(),
                false,
            )
            .unwrap()
        };
        let old = config("0ld-s3cret");
        let new = config("n3w-s3cret");

        let (mut categories, detail) = old.diff(&new);
        categories.sort();
        // Every one of them is still seen to have changed.
        assert_eq!(
            vec![
                "basic",
                "certificate",
                "location",
                "plugin",
                "server",
                "storage"
            ],
            categories
        );
        let text = detail.join("\n");
        // `plugin:console`: regression, the accounts that may only look
        // were written out where the others were masked.
        for name in [
            "plugin:auth",
            "plugin:token",
            "plugin:api",
            "plugin:console",
            "certificate:site",
            "basic",
        ] {
            assert_eq!(
                true,
                text.contains(&format!("[MODIFIED] {name}")),
                "{name}: {text}"
            );
        }
        // The one header that is no credential is the only place either
        // value may show.
        let leaked: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("s3cret"))
            .collect();
        assert_eq!(2, leaked.len(), "{leaked:?}");
        assert_eq!(
            true,
            leaked.iter().all(|line| line.contains("X-Mode")),
            "{leaked:?}"
        );
        // What is not a credential reads as before.
        let (_, detail) = old.diff(&{
            let mut renamed = old.clone();
            renamed
                .plugins
                .get_mut("limiter")
                .unwrap()
                .insert("key".to_string(), "X-User".into());
            renamed
        });
        let text = detail.join("\n");
        assert_eq!(true, text.contains(r#"- key = "X-Client""#), "{text}");
        assert_eq!(true, text.contains(r#"+ key = "X-User""#), "{text}");

        // The hash goes by the same text and still tells the two apart.
        assert_ne!(old.hash().unwrap(), new.hash().unwrap());
    }

    /// The upstream an error is about is named.
    #[test]
    fn test_validate_names_the_upstream() {
        let config = PingapConfig::new(
            b"[upstreams.api]\naddrs = []\n\n[upstreams.web]\naddrs = [\"127.0.0.1:80\"]\n",
            false,
        )
        .unwrap();
        assert_eq!(
            "Invalid error upstream(api): upstream addrs is empty",
            config.validate().unwrap_err().to_string()
        );
    }

    /// A storage that an entry includes cannot be removed. The includes
    /// are there in a config loaded as it is written.
    #[test]
    fn test_storage_in_use_is_not_removable() {
        let config = PingapConfig::new(
            br#"
[servers.web]
addr = "127.0.0.1:80"
includes = ["tls"]

[upstreams.api]
addrs = ["127.0.0.1:9001"]
includes = ["timeouts"]

[storages.timeouts]
category = "config"
value = 'read_timeout = "7s"'

[storages.tls]
category = "config"
value = 'tls_min_version = "tlsv1.2"'

[storages.unused]
category = "config"
value = ''
"#,
            false,
        )
        .unwrap();
        assert_eq!(
            "Invalid error storage(timeouts) is in used by upstream(api)",
            config
                .check_removable(CATEGORY_STORAGE, "timeouts")
                .unwrap_err()
                .to_string()
        );
        assert_eq!(
            "Invalid error storage(tls) is in used by server(web)",
            config
                .check_removable(CATEGORY_STORAGE, "tls")
                .unwrap_err()
                .to_string()
        );
        assert_eq!(
            true,
            config.check_removable(CATEGORY_STORAGE, "unused").is_ok()
        );
    }

    /// Regression: the upstream a `traffic_splitting` plugin names was not
    /// checked, and could be removed while the plugin still used it.
    /// `tls_client_ca` and `tls_client_auth` of a server.
    /// A PROXY protocol header says who the client is: it is read from
    /// the proxies that are trusted, and there have to be some.
    #[test]
    fn test_proxy_protocol_needs_trusted_proxies() {
        let config = |basic: &str, server: &str| {
            let mut conf = PingapConfig {
                basic: toml::from_str(basic).unwrap(),
                ..Default::default()
            };
            conf.servers.insert(
                "web".to_string(),
                toml::from_str(&format!("addr = \"127.0.0.1:80\"\n{server}"))
                    .unwrap(),
            );
            conf.validate().err().map(|e| e.to_string())
        };
        let trusted = "trusted_proxies = [\"10.0.0.0/8\"]";
        assert_eq!(None, config("", ""));
        assert_eq!(None, config("", "proxy_protocol = false"));
        assert_eq!(None, config(trusted, "proxy_protocol = true"));
        for basic in ["", "trusted_proxies = []"] {
            assert_eq!(
                Some(
                    "Invalid error server(web): proxy_protocol needs basic.trusted_proxies, the addresses the header is taken from"
                        .to_string()
                ),
                config(basic, "proxy_protocol = true"),
                "{basic}"
            );
        }
    }

    #[test]
    fn test_plugin_upstream_reference() {
        let new_config = |upstream: &str| {
            PingapConfig::new(
                format!(
                    r#"
[upstreams.main]
addrs = ["127.0.0.1:5000"]

[upstreams.canary]
addrs = ["127.0.0.1:5001"]

[plugins.split]
category = "traffic_splitting"
upstream = "{upstream}"
weight = 10

[plugins.other]
category = "mock"
upstream = "not-a-reference"
"#
                )
                .as_bytes(),
                false,
            )
            .unwrap()
        };
        // spellchecker:off
        assert_eq!(
            "Invalid error plugin(split): upstream(canery) is not found",
            new_config("canery").validate().unwrap_err().to_string()
        );
        // spellchecker:on
        let config = new_config("canary");
        config.validate().unwrap();
        assert_eq!(
            "Invalid error upstream(canary) is in used by plugin(split)",
            config
                .check_removable(CATEGORY_UPSTREAM, "canary")
                .unwrap_err()
                .to_string()
        );
        config.check_removable(CATEGORY_UPSTREAM, "main").unwrap();
    }

    #[test]
    fn test_llm_router_upstream_references_validated_and_blocked() {
        let build = |extra: &str| {
            PingapConfig::new(
                format!(
                    r#"
[upstreams.openai]
addrs = ["127.0.0.1:5000"]

[upstreams.anthropic]
addrs = ["127.0.0.1:5001"]

[upstreams.fallback]
addrs = ["127.0.0.1:5002"]

[plugins.router]
category = "llm_router"
{extra}
"#
                )
                .as_bytes(),
                false,
            )
            .unwrap()
        };

        assert_eq!(
            "Invalid error plugin(router): upstream(missing_up) is not found",
            build("rules = [\"gpt-* -> missing_up\"]")
                .validate()
                .unwrap_err()
                .to_string()
        );
        assert_eq!(
            "Invalid error plugin(router): upstream(missing_def) is not found",
            build("default_upstream = \"missing_def\"")
                .validate()
                .unwrap_err()
                .to_string()
        );
        assert_eq!(
            "Invalid error plugin(router): upstream(missing_fb) is not found",
            build("fallback_models = [\"missing_fb = gpt-4o-mini\"]")
                .validate()
                .unwrap_err()
                .to_string()
        );

        let valid = build(
            r#"
rules = ["claude-* -> anthropic = claude-3-5-sonnet", "gpt-* -> openai"]
default_upstream = "fallback"
fallback_models = ["fallback = gpt-4o-mini"]
"#,
        );
        valid.validate().unwrap();
        for used in ["openai", "anthropic", "fallback"] {
            assert_eq!(
                format!(
                    "Invalid error upstream({used}) is in used by plugin(router)"
                ),
                valid
                    .check_removable(CATEGORY_UPSTREAM, used)
                    .unwrap_err()
                    .to_string()
            );
        }

        // Single-string rules / fallback_models and $ENV: references.
        assert_eq!(
            "Invalid error plugin(router): upstream(missing_str) is not found",
            build("rules = \"gpt-* -> missing_str\"")
                .validate()
                .unwrap_err()
                .to_string()
        );
        assert_eq!(
            "Invalid error plugin(router): upstream(missing_fb_str) is not found",
            build("fallback_models = \"missing_fb_str = gpt-4o\"")
                .validate()
                .unwrap_err()
                .to_string()
        );
        build(
            r#"
rules = "gpt-* -> $ENV:LLM_UP"
default_upstream = "$ENV:DEF_UP"
fallback_models = "$ENV:FB_UP = gpt-4o"
"#,
        )
        .validate()
        .unwrap();

        // credential_pool.upstreams validation and delete-blocking.
        let bad_pool = PingapConfig::new(
            br#"
[upstreams.openai]
addrs = ["127.0.0.1:5000"]

[plugins.pool]
category = "credential_pool"
credentials = ["sk-1"]
upstreams = ["missing_pool_up"]
"#,
            false,
        )
        .unwrap();
        assert_eq!(
            "Invalid error plugin(pool): upstream(missing_pool_up) is not found",
            bad_pool.validate().unwrap_err().to_string()
        );

        let good_pool = PingapConfig::new(
            br#"
[upstreams.openai]
addrs = ["127.0.0.1:5000"]

[plugins.pool]
category = "credential_pool"
credentials = ["sk-1"]
upstreams = ["openai", "$ENV:OPTIONAL_POOL_UP"]
"#,
            false,
        )
        .unwrap();
        good_pool.validate().unwrap();
        assert_eq!(
            "Invalid error upstream(openai) is in used by plugin(pool)",
            good_pool
                .check_removable(CATEGORY_UPSTREAM, "openai")
                .unwrap_err()
                .to_string()
        );
    }

    #[test]
    fn test_includes() {
        let base = r#"
[storages.timeouts]
category = "config"
value = """
connection_timeout = "5s"
read_timeout = "30s"
"""

[storages.longer]
category = "config"
value = """
read_timeout = "60s"
"""

[storages.broken]
category = "config"
value = "read_timeout = "

[upstreams.api]
addrs = ["127.0.0.1:8080"]
read_timeout = "1s"
"#;
        let load = |includes: &str, replace: bool| {
            PingapConfig::new(
                format!("{base}includes = {includes}").as_bytes(),
                replace,
            )
        };

        // A fragment overrides the entry, a later fragment an earlier one.
        let config = load(r#"["timeouts", "longer"]"#, true).unwrap();
        let api = &config.upstreams["api"];
        assert_eq!(Some(Duration::from_secs(5)), api.connection_timeout);
        assert_eq!(Some(Duration::from_secs(60)), api.read_timeout);
        assert_eq!(None, api.includes);

        // Left as written when includes are not expanded.
        let config = load(r#"["timeouts", "longer"]"#, false).unwrap();
        let api = &config.upstreams["api"];
        assert_eq!(None, api.connection_timeout);
        assert_eq!(Some(Duration::from_secs(1)), api.read_timeout);
        assert_eq!(
            Some(vec!["timeouts".to_string(), "longer".to_string()]),
            api.includes
        );

        // A broken include is an error, not a silently missing setting.
        let err =
            |includes: &str| load(includes, true).unwrap_err().to_string();
        assert_eq!(
            "Invalid error upstream(api): include(missing) is not found",
            err(r#"["missing"]"#)
        );
        assert!(err(r#"["broken"]"#).starts_with(
            "Invalid error upstream(api): include(broken) is not valid toml: "
        ));
        assert_eq!(
            "Invalid error upstream(api): includes must be an array",
            err(r#""timeouts""#)
        );
        assert_eq!(
            "Invalid error upstream(api): includes must be storage names",
            err("[1]")
        );
    }

    #[test]
    fn test_stream_config_validation_and_conflicts() {
        // Valid plain TCP + TLS SNI stream coexisting with HTTP server on different ports.
        let ok_cfg = convert_pingap_config(
            br#"
[basic]
trusted_proxies = ["127.0.0.1"]

[upstreams.pg]
addrs = ["127.0.0.1:5432"]

[upstreams.tls_a]
addrs = ["127.0.0.1:9443"]

[servers.web]
addr = "0.0.0.0:8080"

[streams.tls_gw]
addr = "0.0.0.0:8443"
upstream = "pg"
proxy_protocol = true
connect_timeout = "3s"
sni_read_timeout = "5s"
idle_timeout = "5m"
max_connections = 500
allow_ips = ["127.0.0.1", "10.0.0.0/8"]
deny_ips = ["10.0.0.5"]
[streams.tls_gw.sni_routes]
"api.example.com" = "tls_a"
"*.app.example.com" = "tls_a"
"#,
            false,
        )
        .unwrap();
        ok_cfg.validate().unwrap();

        // Removing referenced upstream is blocked.
        let remove_err = ok_cfg
            .clone()
            .remove(CATEGORY_UPSTREAM, "tls_a")
            .unwrap_err()
            .to_string();
        assert_eq!(
            "Invalid error upstream(tls_a) is in used by stream(tls_gw)",
            remove_err
        );

        // Removing stream works.
        let mut after_remove = ok_cfg.clone();
        after_remove.remove(CATEGORY_STREAM, "tls_gw").unwrap();
        assert_eq!(true, after_remove.streams.is_empty());

        // Validation error cases.
        for (toml_str, expected_substr) in [
            (
                "[streams.s]\naddr = \"127.0.0.1:7000\"",
                "one of upstream or sni_routes is required",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nupstream = \"missing\"",
                "upstream(missing) is not found",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\n[streams.s.sni_routes]\n\"*.*.bad.com\" = \"u\"",
                "invalid wildcard",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nupstream = \"u\"\nallow_ips = [\"not-an-ip\"]",
                "allow_ips invalid",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nupstream = \"u\"\nproxy_protocol = true",
                "proxy_protocol needs basic.trusted_proxies",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[servers.web]\naddr = \"0.0.0.0:8080\"\n[streams.s]\naddr = \"0.0.0.0:8080\"\nupstream = \"u\"",
                "is inused by other server or stream",
            ),
        ] {
            let err = convert_pingap_config(toml_str.as_bytes(), false)
                .unwrap()
                .validate()
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(expected_substr),
                "expected {expected_substr:?} in {err:?}"
            );
        }
    }

    #[test]
    fn test_udp_stream_config_validation_and_port_sharing() {
        let ok_cfg = convert_pingap_config(
            br#"
[upstreams.dns]
addrs = ["127.0.0.1:5353"]

[streams.dns_tcp]
addr = "127.0.0.1:5353"
protocol = "tcp"
upstream = "dns"

[streams.dns_udp]
addr = "127.0.0.1:5353"
protocol = "udp"
upstream = "dns"
udp_responses = 1
send_proxy_protocol = "v2"
idle_timeout = "5s"
max_connections = 100
allow_ips = ["127.0.0.1"]
deny_ips = ["10.0.0.5"]
access_log = "tiny"
"#,
            false,
        )
        .unwrap();
        ok_cfg.validate().unwrap();
        let udp_stream = &ok_cfg.streams["dns_udp"];
        assert_eq!(true, udp_stream.is_udp());
        assert_eq!(Some(true), udp_stream.effective_reuse_port());
        let tcp_stream = &ok_cfg.streams["dns_tcp"];
        assert_eq!(false, tcp_stream.is_udp());
        assert_eq!(None, tcp_stream.effective_reuse_port());

        // HTTP server and UDP stream can also share the same host:port.
        let shared_http_udp = convert_pingap_config(
            br#"
[upstreams.u]
addrs = ["127.0.0.1:1"]
[servers.web]
addr = "127.0.0.1:8053"
[streams.udp]
addr = "127.0.0.1:8053"
protocol = "udp"
upstream = "u"
"#,
            false,
        )
        .unwrap();
        shared_http_udp.validate().unwrap();

        for (toml_str, expected_substr) in [
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nprotocol = \"sctp\"\nupstream = \"u\"",
                "should be one of tcp, udp",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nupstream = \"u\"\nudp_responses = 1",
                "udp_responses is only supported when protocol = \"udp\"",
            ),
            (
                "[streams.s]\naddr = \"127.0.0.1:7000\"\nprotocol = \"udp\"",
                "UDP stream requires upstream",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"unix:/tmp/udp.sock\"\nprotocol = \"udp\"\nupstream = \"u\"",
                "UDP stream does not support unix socket addresses",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nprotocol = \"udp\"\nupstream = \"u\"\n[streams.s.sni_routes]\n\"a.test\" = \"u\"",
                "UDP stream does not support sni_routes",
            ),
            (
                "[basic]\ntrusted_proxies = [\"127.0.0.1\"]\n[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nprotocol = \"udp\"\nupstream = \"u\"\nproxy_protocol = true",
                "UDP stream does not support inbound proxy_protocol",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nprotocol = \"udp\"\nupstream = \"u\"\nsend_proxy_protocol = \"v1\"",
                "UDP stream only supports send_proxy_protocol = \"v2\"",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nprotocol = \"udp\"\nupstream = \"u\"\nglobal_certificates = true",
                "UDP stream does not support TLS options",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nprotocol = \"udp\"\nupstream = \"u\"\nconnect_timeout = \"1s\"",
                "UDP stream does not support TCP-only option connect_timeout",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s1]\naddr = \"127.0.0.1:5353\"\nprotocol = \"udp\"\nupstream = \"u\"\n[streams.s2]\naddr = \"127.0.0.1:5353\"\nprotocol = \"udp\"\nupstream = \"u\"",
                "127.0.0.1:5353 (udp) is inused by other stream",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nupstream = \"u\"\nfallback_upstream = \"missing\"",
                "upstream(missing) is not found",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nupstream = \"u\"\nfallback_upstream = \"u\"",
                "fallback_upstream(u) is the upstream itself",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[upstreams.fb]\naddrs = [\"127.0.0.1:2\"]\n[streams.s]\naddr = \"127.0.0.1:7000\"\nfallback_upstream = \"fb\"\n[streams.s.sni_routes]\n\"a.test\" = \"u\"",
                "fallback_upstream(fb) needs an upstream",
            ),
            (
                "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[upstreams.fb]\naddrs = [\"127.0.0.1:2\"]\nsend_proxy_protocol = \"v1\"\n[streams.s]\naddr = \"127.0.0.1:7000\"\nprotocol = \"udp\"\nupstream = \"u\"\nfallback_upstream = \"fb\"",
                "UDP stream does not support upstream(fb) with send_proxy_protocol = \"v1\"",
            ),
        ] {
            let err = convert_pingap_config(toml_str.as_bytes(), false)
                .unwrap()
                .validate()
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(expected_substr),
                "expected {expected_substr:?} in {err:?}"
            );
        }

        // Valid TCP and UDP streams with fallback_upstream (including overriding
        // v1 on UDP fallback upstream and guarding upstream removal).
        let fb_cfg = convert_pingap_config(
            br#"
[upstreams.u1]
addrs = ["127.0.0.1:1"]

[upstreams.fb]
addrs = ["127.0.0.1:2"]
send_proxy_protocol = "v1"

[streams.tcp_fb]
addr = "127.0.0.1:7001"
upstream = "u1"
fallback_upstream = "fb"

[streams.udp_fb]
addr = "127.0.0.1:7002"
protocol = "udp"
upstream = "u1"
fallback_upstream = "fb"
send_proxy_protocol = "v2"
"#,
            false,
        )
        .unwrap();
        fb_cfg.validate().unwrap();
        let remove_fb_err = fb_cfg
            .clone()
            .remove(CATEGORY_UPSTREAM, "fb")
            .unwrap_err()
            .to_string();
        assert!(remove_fb_err.contains("is in used by stream("));
    }

    #[test]
    fn test_udp_stream_rejects_v1_upstream() {
        let cfg = convert_pingap_config(
            br#"
[upstreams.u]
addrs = ["127.0.0.1:1"]
send_proxy_protocol = "v1"

[streams.s]
addr = "127.0.0.1:7000"
protocol = "udp"
upstream = "u"
"#,
            false,
        )
        .unwrap();
        assert_eq!(
            true,
            cfg.validate().is_err(),
            "UDP stream must reject upstream with send_proxy_protocol = \"v1\""
        );

        // Overriding send_proxy_protocol = "v2" on the UDP stream itself is valid.
        let cfg_v2 = convert_pingap_config(
            br#"
[upstreams.u]
addrs = ["127.0.0.1:1"]
send_proxy_protocol = "v1"

[streams.s]
addr = "127.0.0.1:7000"
protocol = "udp"
upstream = "u"
send_proxy_protocol = "v2"
"#,
            false,
        )
        .unwrap();
        assert_eq!(true, cfg_v2.validate().is_ok());
    }

    #[test]
    fn test_udp_stream_rejects_normalized_and_wildcard_overlaps() {
        for toml_str in [
            "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s1]\naddr = \"localhost:5353\"\nprotocol = \"udp\"\nupstream = \"u\"\n[streams.s2]\naddr = \"127.0.0.1:5353\"\nprotocol = \"udp\"\nupstream = \"u\"",
            "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s1]\naddr = \"[::]:5353\"\nprotocol = \"udp\"\nupstream = \"u\"\n[streams.s2]\naddr = \"0.0.0.0:5353\"\nprotocol = \"udp\"\nupstream = \"u\"",
            "[upstreams.u]\naddrs = [\"127.0.0.1:1\"]\n[streams.s1]\naddr = \"0.0.0.0:5353,[::]:5353\"\nprotocol = \"udp\"\nupstream = \"u\"\n[streams.s2]\naddr = \"127.0.0.1:5353\"\nprotocol = \"udp\"\nupstream = \"u\"",
        ] {
            let err = convert_pingap_config(toml_str.as_bytes(), false)
                .unwrap()
                .validate()
                .unwrap_err()
                .to_string();
            assert_eq!(true, err.contains("overlaps with"), "{err}");
        }

        // Single dual-stack stream pairing 0.0.0.0 and [::] on one port is valid.
        let paired = convert_pingap_config(
            br#"
[upstreams.u]
addrs = ["127.0.0.1:1"]

[streams.dns]
addr = "0.0.0.0:5353,[::]:5353"
protocol = "udp"
upstream = "u"
"#,
            false,
        )
        .unwrap();
        assert_eq!(true, paired.validate().is_ok());
    }

    #[test]
    fn test_upstream_host_and_location_retry_fallback_opts() {
        use super::super::LocationConf;

        assert_eq!(None, UpstreamConf::default().host);
        assert_eq!(None, LocationConf::default().retry_non_idempotent);
        assert_eq!(None, LocationConf::default().fallback_on_status);

        for ok_host in [
            "backend.internal",
            "backend.internal:8443",
            "[::1]:8443",
            "127.0.0.1:8080",
            "$ENV:UPSTREAM_HOST",
        ] {
            let cfg = UpstreamConf {
                addrs: vec!["127.0.0.1:8080".to_string()],
                host: Some(ok_host.to_string()),
                ..Default::default()
            };
            assert_eq!(true, cfg.validate().is_ok(), "{ok_host:?}");
        }

        for bad_host in [
            "",
            "   ",
            "bad host",
            " a.com ",
            "a.com\r\nb",
            "a.com\n",
            "user@a.com",
            "http://a.com",
            "a.com/path",
            "$host",
        ] {
            let cfg = UpstreamConf {
                addrs: vec!["127.0.0.1:8080".to_string()],
                host: Some(bad_host.to_string()),
                ..Default::default()
            };
            let err = cfg.validate().expect_err(bad_host).to_string();
            assert_eq!(
                true,
                err.contains("upstream host"),
                "{bad_host:?}: {err}"
            );
        }

        let loc_cfg = convert_pingap_config(
            br#"
[upstreams.primary]
addrs = ["127.0.0.1:8080"]
host = "primary.internal"

[upstreams.backup]
addrs = ["127.0.0.1:8081"]
host = "backup.internal:8443"

[locations.api]
upstream = "primary"
fallback_upstream = "backup"
retry_status_codes = "429,503"
retry_non_idempotent = true
fallback_on_status = true
"#,
            false,
        )
        .unwrap();
        loc_cfg.validate().unwrap();
        assert_eq!(
            Some("primary.internal".to_string()),
            loc_cfg.upstreams["primary"].host
        );
        assert_eq!(Some(true), loc_cfg.locations["api"].retry_non_idempotent);
        assert_eq!(Some(true), loc_cfg.locations["api"].fallback_on_status);

        // Standalone StreamConf::validate() rejects fallback_upstream without upstream,
        // and uses_upstream() trims whitespace.
        let orphan_fb = StreamConf {
            addr: "127.0.0.1:9000".to_string(),
            fallback_upstream: Some("backup".to_string()),
            sni_routes: Some(BTreeMap::from([(
                "a.example.com".to_string(),
                "primary".to_string(),
            )])),
            ..Default::default()
        };
        assert_eq!(
            true,
            orphan_fb
                .validate()
                .unwrap_err()
                .to_string()
                .contains("needs an upstream")
        );

        let padded_stream = StreamConf {
            addr: "127.0.0.1:9001".to_string(),
            upstream: Some(" primary ".to_string()),
            fallback_upstream: Some(" backup ".to_string()),
            sni_routes: Some(BTreeMap::from([(
                "b.example.com".to_string(),
                " sni_up ".to_string(),
            )])),
            ..Default::default()
        };
        assert_eq!(true, padded_stream.uses_upstream("primary"));
        assert_eq!(true, padded_stream.uses_upstream("backup"));
        assert_eq!(true, padded_stream.uses_upstream("sni_up"));

        // $FILE: host reference passes raw validation, resolves in to_running_config,
        // and rejects invalid authority after resolution.
        let dir = tempfile::tempdir().unwrap();
        let host_file = dir.path().join("up-host.txt");
        std::fs::write(&host_file, "resolved.internal:8443\n").unwrap();
        let toml_host = format!(
            "[upstreams.u]\naddrs = [\"127.0.0.1:8080\"]\nhost = \"$FILE:{}\"\n",
            host_file.display()
        );
        let raw_host = crate::PingapTomlConfig::from_toml(&toml_host).unwrap();
        let resolved = raw_host
            .to_running_config(crate::MissingReference::Refuse)
            .unwrap();
        assert_eq!(
            Some("resolved.internal:8443".to_string()),
            resolved.upstreams["u"].host
        );
        resolved.validate().unwrap();

        std::fs::write(&host_file, "bad host\n").unwrap();
        let bad_resolved = raw_host
            .to_running_config(crate::MissingReference::Refuse)
            .unwrap();
        assert_eq!(true, bad_resolved.validate().is_err());
    }

    #[test]
    fn test_check_removable_and_remove_location_fallback_docker_servers_and_storage()
     {
        let mut config = PingapConfig::new(
            br#"
[basic]
docker_labels_server = "docker_http"
docker_labels_tls_server = "docker_https"

[upstreams.primary]
addrs = ["127.0.0.1:8080"]

[upstreams.backup]
addrs = ["127.0.0.1:8081"]

[locations.api]
upstream = "primary"
fallback_upstream = "backup"
path = "/api"

[servers.docker_http]
addr = "0.0.0.0:80"
locations = ["api"]

[servers.docker_https]
addr = "0.0.0.0:443"
locations = ["api"]

[servers.extra]
addr = "0.0.0.0:8088"

[storages.used_frag]
category = "config"
value = 'remark = "in-use"'

[storages.unused_sec]
category = "secret"
value = "top-secret"

[plugins.with_inc]
category = "mock"
includes = ["used_frag"]
"#,
            false,
        )
        .unwrap();

        let err_fb = config
            .check_removable(CATEGORY_UPSTREAM, "backup")
            .unwrap_err()
            .to_string();
        assert_eq!(
            "Invalid error upstream(backup) is in used by location(api)",
            err_fb
        );
        assert_eq!(true, config.remove(CATEGORY_UPSTREAM, "backup").is_err());

        let err_http = config
            .check_removable(CATEGORY_SERVER, "docker_http")
            .unwrap_err()
            .to_string();
        assert_eq!(
            "Invalid error server(docker_http) is in used by basic(docker_labels_server)",
            err_http
        );
        assert_eq!(
            true,
            config.remove(CATEGORY_SERVER, "docker_http").is_err()
        );

        let err_tls = config
            .check_removable(CATEGORY_SERVER, "docker_https")
            .unwrap_err()
            .to_string();
        assert_eq!(
            "Invalid error server(docker_https) is in used by basic(docker_labels_tls_server)",
            err_tls
        );
        assert_eq!(
            true,
            config.remove(CATEGORY_SERVER, "docker_https").is_err()
        );

        config.remove(CATEGORY_SERVER, "extra").unwrap();
        assert_eq!(false, config.servers.contains_key("extra"));

        config.remove(CATEGORY_STORAGE, "unused_sec").unwrap();
        assert_eq!(false, config.storages.contains_key("unused_sec"));
        assert_eq!(true, config.storages.contains_key("used_frag"));
    }

    #[test]
    fn test_includes_backed_addresses_default_and_validate() {
        let raw = br#"
[storages.up_pool]
category = "config"
value = 'addrs = ["127.0.0.1:9001"]'

[storages.srv_addr]
category = "config"
value = 'addr = "127.0.0.1:18080"'

[storages.st_addr]
category = "config"
value = 'addr = "127.0.0.1:19090"'

[upstreams.u_inc]
includes = ["up_pool"]

[locations.l_inc]
upstream = "u_inc"
path = "/api"

[servers.s_inc]
includes = ["srv_addr"]
locations = ["l_inc"]

[streams.st_inc]
includes = ["st_addr"]
upstream = "u_inc"
"#;
        // Unexpanded form deserializes cleanly with default empty addresses.
        let unexpanded = convert_pingap_config(raw, false).unwrap();
        assert_eq!(true, unexpanded.upstreams["u_inc"].addrs.is_empty());
        assert_eq!("", unexpanded.servers["s_inc"].addr);
        assert_eq!("", unexpanded.streams["st_inc"].addr);
        assert_eq!(true, unexpanded.validate().is_err());

        // Expanded form populates addr/addrs and passes PingapConfig::validate.
        let expanded = convert_pingap_config(raw, true).unwrap();
        assert_eq!(
            vec!["127.0.0.1:9001".to_string()],
            expanded.upstreams["u_inc"].addrs
        );
        assert_eq!("127.0.0.1:18080", expanded.servers["s_inc"].addr);
        assert_eq!("127.0.0.1:19090", expanded.streams["st_inc"].addr);
        expanded.validate().unwrap();
    }

    #[test]
    fn test_basic_and_sibling_references_validate_when_kept() {
        let raw = r#"
[basic]
log_compress_algorithm = "$ENV:PINGAP_TEST_MISSING_ALG"
webhook_min_level = "$ENV:PINGAP_TEST_MISSING_LVL"
webhook_headers = ["$ENV:PINGAP_TEST_MISSING_HDR"]

[upstreams.u]
addrs = ["127.0.0.1:9001"]
send_proxy_protocol = "$ENV:PINGAP_TEST_MISSING_PP"
h1_upgrade = "$ENV:PINGAP_TEST_MISSING_H1"
discovery = "$ENV:PINGAP_TEST_MISSING_DISC"

[certificates.c]
domains = "example.com"
dns_provider = "$ENV:PINGAP_TEST_MISSING_DNS"
tls_client_auth = "$ENV:PINGAP_TEST_MISSING_CAUTH"
acme_key_type = "$ENV:PINGAP_TEST_MISSING_KTYPE"
acme_directory = "$ENV:PINGAP_TEST_MISSING_DIR"
"#;
        let toml_cfg = crate::PingapTomlConfig::from_toml(raw).unwrap();
        let kept = toml_cfg
            .to_running_config(crate::MissingReference::Keep)
            .unwrap();
        kept.validate().unwrap();
        kept.basic.validate().unwrap();
        kept.upstreams["u"].validate().unwrap();
        kept.certificates["c"].validate().unwrap();

        // Non-reference invalid values still fail BasicConf::validate.
        let bad_alg = BasicConf {
            log_compress_algorithm: Some("lz4".to_string()),
            ..Default::default()
        };
        assert_eq!(true, bad_alg.validate().is_err());

        let bad_lvl = BasicConf {
            webhook_min_level: Some("debug".to_string()),
            ..Default::default()
        };
        assert_eq!(true, bad_lvl.validate().is_err());
    }

    #[test]
    fn test_empty_addr_serialization_omitted_and_sibling_ref_still_requires_addr()
     {
        let up = UpstreamConf {
            includes: Some(vec!["pool".to_string()]),
            ..Default::default()
        };
        let srv = ServerConf {
            includes: Some(vec!["srv".to_string()]),
            ..Default::default()
        };
        let st = StreamConf {
            includes: Some(vec!["st".to_string()]),
            ..Default::default()
        };
        let up_toml = toml::to_string(&up).unwrap();
        let srv_toml = toml::to_string(&srv).unwrap();
        let st_toml = toml::to_string(&st).unwrap();
        assert_eq!(false, up_toml.contains("addrs"), "{up_toml}");
        assert_eq!(false, srv_toml.contains("addr"), "{srv_toml}");
        assert_eq!(false, st_toml.contains("addr"), "{st_toml}");
        assert_eq!(None, serde_json::to_value(&up).unwrap().get("addrs"));
        assert_eq!(None, serde_json::to_value(&srv).unwrap().get("addr"));
        assert_eq!(None, serde_json::to_value(&st).unwrap().get("addr"));

        // Sibling `$ENV:` reference must NOT waive non-empty `addrs`/`addr` validation.
        for bad_toml in [
            "[upstreams.u]\naddrs = []\nhost = \"$ENV:PINGAP_MISSING_HOST\"\n",
            "[upstreams.u]\nsni = \"$ENV:PINGAP_MISSING_SNI\"\n",
            "[upstreams.u]\naddrs = [\"127.0.0.1:80\"]\n[servers.s]\naddr = \"\"\naccess_log = \"$ENV:PINGAP_MISSING_LOG\"\n",
            "[upstreams.u]\naddrs = [\"127.0.0.1:80\"]\n[streams.st]\naddr = \"\"\nprotocol = \"$ENV:PINGAP_MISSING_PROTO\"\nupstream = \"u\"\n",
        ] {
            let cfg = crate::PingapTomlConfig::from_toml(bad_toml)
                .unwrap()
                .to_running_config(crate::MissingReference::Keep)
                .unwrap();
            assert_eq!(true, cfg.validate().is_err(), "{bad_toml}");
        }
    }

    #[test]
    fn test_extend_referenced_from_and_unscoped_referenced() {
        let mut base = PingapConfig::default();
        assert_eq!(true, base.unscoped_referenced().is_empty());

        base.referenced.insert("global_a".to_string());
        assert_eq!(
            HashSet::from(["global_a".to_string()]),
            base.unscoped_referenced()
        );

        base.referenced.insert("scoped_u1".to_string());
        base.referenced_entries.insert(
            (Category::Upstream, "u1".to_string()),
            HashSet::from(["scoped_u1".to_string()]),
        );
        assert_eq!(
            HashSet::from(["global_a".to_string()]),
            base.unscoped_referenced()
        );
        assert_eq!(
            HashSet::from(["global_a".to_string(), "scoped_u1".to_string()]),
            base.referenced_for(&Category::Upstream, "u1")
        );
        assert_eq!(
            HashSet::from(["global_a".to_string()]),
            base.referenced_for(&Category::Upstream, "u2")
        );

        let mut other = PingapConfig::default();
        other.referenced.insert("global_b".to_string());
        other.referenced.insert("scoped_basic".to_string());
        other.referenced.insert("scoped_u1_extra".to_string());
        other.referenced_entries.insert(
            (Category::Basic, String::new()),
            HashSet::from(["scoped_basic".to_string()]),
        );
        other.referenced_entries.insert(
            (Category::Upstream, "u1".to_string()),
            HashSet::from(["scoped_u1_extra".to_string()]),
        );

        base.extend_referenced_from(&other);
        assert_eq!(
            HashSet::from(["global_a".to_string(), "global_b".to_string()]),
            base.unscoped_referenced()
        );
        assert_eq!(
            HashSet::from([
                "global_a".to_string(),
                "global_b".to_string(),
                "scoped_basic".to_string(),
            ]),
            base.referenced_for(&Category::Basic, "ignored")
        );
        assert_eq!(
            HashSet::from([
                "global_a".to_string(),
                "global_b".to_string(),
                "scoped_u1".to_string(),
                "scoped_u1_extra".to_string(),
            ]),
            base.referenced_for(&Category::Upstream, "u1")
        );
    }

    #[test]
    fn test_get_storage_value_and_get_toml() {
        let mut cfg = convert_pingap_config(
            br#"
[basic]
name = "gw"

[servers.web]
addr = "0.0.0.0:8080"

[streams.tcp]
addr = "0.0.0.0:5432"
upstream = "api"

[locations.root]
upstream = "api"
path = "/"

[upstreams.api]
addrs = ["127.0.0.1:9000"]

[plugins.ping]
category = "ping"

[certificates.cert1]
domains = "example.com"
"#,
            false,
        )
        .unwrap();

        let aes_key = "test-secret-key-0123456789abcdef";
        let encrypted =
            pingap_util::aes_encrypt(aes_key, "top-secret-payload").unwrap();
        cfg.storages = HashMap::from([
            (
                "plain".to_string(),
                StorageConf {
                    category: "config".to_string(),
                    value: "plain-text".to_string(),
                    ..Default::default()
                },
            ),
            (
                "enc".to_string(),
                StorageConf {
                    category: "secret".to_string(),
                    value: encrypted,
                    secret: Some(aes_key.to_string()),
                    ..Default::default()
                },
            ),
            (
                "bad_enc".to_string(),
                StorageConf {
                    category: "secret".to_string(),
                    value: "not-valid-base64-or-ciphertext!".to_string(),
                    secret: Some(aes_key.to_string()),
                    ..Default::default()
                },
            ),
        ]);

        // Missing storage returns empty string; plain returns verbatim; encrypted decrypts; bad errors.
        assert_eq!("", cfg.get_storage_value("missing").unwrap());
        assert_eq!("plain-text", cfg.get_storage_value("plain").unwrap());
        assert_eq!("top-secret-payload", cfg.get_storage_value("enc").unwrap());
        assert_eq!(true, cfg.get_storage_value("bad_enc").is_err());

        // get_toml paths and contents for category, named item, missing item, and basic.
        let (path, content) =
            cfg.get_toml(CATEGORY_BASIC, Some("any")).unwrap();
        assert_eq!("/basic.toml", path);
        assert_eq!(true, content.contains("name = \"gw\""), "{content}");

        let (path, content) =
            cfg.get_toml(CATEGORY_UPSTREAM, Some("api")).unwrap();
        assert_eq!("/upstreams/api.toml", path);
        assert_eq!(true, content.contains("[upstreams.api]"), "{content}");

        let (path, content) =
            cfg.get_toml(CATEGORY_UPSTREAM, Some("missing")).unwrap();
        assert_eq!("/upstreams/missing.toml", path);
        assert_eq!("", content);

        for (cat, expected_path) in [
            (CATEGORY_SERVER, "/servers.toml"),
            (CATEGORY_STREAM, "/streams.toml"),
            (CATEGORY_LOCATION, "/locations.toml"),
            (CATEGORY_UPSTREAM, "/upstreams.toml"),
            (CATEGORY_PLUGIN, "/plugins.toml"),
            (CATEGORY_CERTIFICATE, "/certificates.toml"),
            (CATEGORY_STORAGE, "/storages.toml"),
        ] {
            let (p, toml_str) = cfg.get_toml(cat, None).unwrap();
            assert_eq!(expected_path, p);
            assert_eq!(false, toml_str.is_empty(), "{cat}");
        }

        // Empty map for category returns empty content.
        let empty_cfg = PingapConfig::default();
        let (p, toml_str) = empty_cfg.get_toml(CATEGORY_SERVER, None).unwrap();
        assert_eq!("/servers.toml", p);
        assert_eq!("", toml_str);
    }
}
