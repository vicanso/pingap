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

use super::{get_bool_conf, get_int_conf, get_str_conf, get_str_slice_conf};
use pingap_cache::{
    CachePhaseCounts, CachePurgeEntry, CachePurgeEvent,
    CacheStorageRuntimeInfo, HttpCache, InspectedCacheEntry,
    InspectedSliceGroup, ResourcePurgeSpec,
};
use pingap_config::{ConfigManager, PingapConfig, PluginConf};
use pingap_core::{
    CacheCoding, CacheImageFormat, CacheQueryRule, CacheResourceKeyspace,
    CacheTargetUri, PrefixSegmentSpec, VariantAxis, VariantSpec,
};
use pingora::cache::key::CacheHashKey;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

#[derive(Deserialize, Default)]
pub(super) struct CachePurgeRequest {
    #[serde(default)]
    pub(super) directory: Option<String>,
    #[serde(default)]
    pub(super) namespace: Option<String>,
    #[serde(default)]
    pub(super) key: Option<String>,
    #[serde(default)]
    pub(super) url: Option<String>,
    #[serde(default)]
    pub(super) tag: Option<String>,
    #[serde(default)]
    pub(super) plugin: Option<String>,
    #[serde(default)]
    pub(super) location: Option<String>,
    #[serde(default)]
    pub(super) clear_all: Option<bool>,
}

#[derive(Deserialize, Default)]
pub(super) struct CacheLookupRequest {
    #[serde(default)]
    pub(super) plugin: Option<String>,
    #[serde(default)]
    pub(super) location: Option<String>,
    #[serde(default)]
    pub(super) directory: Option<String>,
    #[serde(default)]
    pub(super) namespace: Option<String>,
    #[serde(default)]
    pub(super) method: Option<String>,
    #[serde(default)]
    pub(super) url: Option<String>,
    #[serde(default)]
    pub(super) key: Option<String>,
    #[serde(default)]
    pub(super) headers: Option<BTreeMap<String, String>>,
}

#[derive(Serialize)]
struct CachePurgeResponse {
    removed: usize,
    broadcast: bool,
}

#[derive(Serialize)]
struct CachePluginSummary {
    name: String,
    backend_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    directory: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    namespace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_ttl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_ttl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    slice_size: Option<String>,
    cluster_purge: bool,
    headers: Vec<String>,
    ignore_query: Vec<String>,
    query_allow: Vec<String>,
    locations: Vec<String>,
}

#[derive(Serialize)]
struct CacheBackendStatusItem {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    directory: Option<String>,
    runtime: CacheStorageRuntimeInfo,
    meta_index_entries: usize,
    phases: CachePhaseCounts,
    #[serde(skip_serializing_if = "Option::is_none")]
    hit_rate_percent: Option<f64>,
    plugins: Vec<String>,
    locations: Vec<String>,
}

#[derive(Serialize)]
struct CacheStatusResponse {
    control_panel: bool,
    cluster_purge_enabled: bool,
    backends: Vec<CacheBackendStatusItem>,
    plugins: Vec<CachePluginSummary>,
}

#[derive(Serialize)]
struct CacheLookupResponse {
    backend_initialized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    computed_primary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    computed_key: Option<String>,
    namespace: String,
    entries: Vec<CacheLookupEntryItem>,
    slices: Vec<CacheLookupSliceInfo>,
}

#[derive(Serialize)]
struct CacheLookupEntryItem {
    backend_id: String,
    #[serde(flatten)]
    entry: InspectedCacheEntry,
}

#[derive(Serialize)]
struct CacheLookupSliceInfo {
    backend_id: String,
    manifest_key: String,
    groups: Vec<InspectedSliceGroup>,
}

struct ResolvedCacheContext {
    directory: Option<String>,
    namespace: Option<String>,
    key_headers: Option<Arc<Vec<String>>>,
    query_rule: Option<Arc<CacheQueryRule>>,
    variants: VariantSpec,
}

enum CachePurgeSelector {
    Key(String),
    Url {
        host: String,
        path_and_query: String,
        is_prefix: bool,
    },
    Tags(Vec<String>),
    NamespaceOnly,
    ClearAll,
}

fn trim_non_empty(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn normalize_backend_id(raw: &str) -> (String, Option<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with("memory://") {
        return ("memory://".to_string(), None);
    }
    let dir = trimmed.split_once('?').map_or(trimmed, |(d, _)| d);
    let resolved = pingap_util::resolve_path(dir);
    (resolved.clone(), Some(resolved))
}

fn normalize_target_directory(raw: Option<&str>) -> Option<Option<String>> {
    let value = trim_non_empty(raw)?;
    if value.starts_with("memory://") {
        Some(None)
    } else {
        let dir = value.split_once('?').map_or(value.as_str(), |(d, _)| d);
        Some(Some(pingap_util::resolve_path(dir)))
    }
}

fn is_cache_plugin(conf: &PluginConf) -> bool {
    get_str_conf(conf, "category") == "cache"
}

fn locations_mounting_plugin(
    config: &PingapConfig,
    plugin_name: &str,
) -> Vec<String> {
    let mut mounted: Vec<String> = config
        .locations
        .iter()
        .filter(|(_, loc)| {
            loc.plugins
                .as_ref()
                .is_some_and(|list| list.iter().any(|p| p == plugin_name))
        })
        .map(|(name, _)| name.clone())
        .collect();
    mounted.sort();
    mounted
}

fn build_plugin_summaries(config: &PingapConfig) -> Vec<CachePluginSummary> {
    let mut names: Vec<&String> = config
        .plugins
        .iter()
        .filter(|(_, conf)| is_cache_plugin(conf))
        .map(|(name, _)| name)
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let conf = &config.plugins[name];
            let raw_dir = get_str_conf(conf, "directory");
            let (backend_id, directory) = normalize_backend_id(&raw_dir);
            let cluster_purge = if conf.get("cluster_purge").is_some() {
                get_bool_conf(conf, "cluster_purge")
            } else {
                true
            };
            CachePluginSummary {
                name: name.clone(),
                backend_id,
                directory,
                namespace: trim_non_empty(Some(&get_str_conf(
                    conf,
                    "namespace",
                ))),
                max_ttl: trim_non_empty(Some(&get_str_conf(conf, "max_ttl"))),
                default_ttl: trim_non_empty(Some(&get_str_conf(
                    conf,
                    "default_ttl",
                ))),
                slice_size: trim_non_empty(Some(&get_str_conf(
                    conf,
                    "slice_size",
                ))),
                cluster_purge,
                headers: get_str_slice_conf(conf, "headers"),
                ignore_query: get_str_slice_conf(conf, "ignore_query"),
                query_allow: get_str_slice_conf(conf, "query_allow"),
                locations: locations_mounting_plugin(config, name),
            }
        })
        .collect()
}

fn compute_hit_rate(phases: &CachePhaseCounts) -> Option<f64> {
    let served = phases
        .hits
        .saturating_add(phases.stales)
        .saturating_add(phases.revalidated);
    let total = served
        .saturating_add(phases.misses)
        .saturating_add(phases.expired);
    if total == 0 {
        return None;
    }
    Some(((served as f64 / total as f64) * 10_000.0).round() / 100.0)
}

pub(super) fn cache_status_json(manager: &ConfigManager) -> serde_json::Value {
    let config = manager.get_current_config();
    let plugins = build_plugin_summaries(&config);
    let backends = pingap_cache::active_cache_backends()
        .into_iter()
        .map(|backend| {
            let id = backend
                .directory
                .clone()
                .unwrap_or_else(|| "memory://".to_string());
            let phases = backend.phase_counts();
            let hit_rate_percent = compute_hit_rate(&phases);
            let mut matched_plugins = Vec::new();
            let mut matched_locations = BTreeSet::new();
            for p in &plugins {
                if p.backend_id == id {
                    matched_plugins.push(p.name.clone());
                    for loc in &p.locations {
                        matched_locations.insert(loc.clone());
                    }
                }
            }
            CacheBackendStatusItem {
                id,
                directory: backend.directory.clone(),
                runtime: backend.runtime_info(),
                meta_index_entries: backend.meta_index_len(),
                phases,
                hit_rate_percent,
                plugins: matched_plugins,
                locations: matched_locations.into_iter().collect(),
            }
        })
        .collect();
    serde_json::to_value(&CacheStatusResponse {
        control_panel: crate::validate::is_control_panel(),
        cluster_purge_enabled: manager.support_events(),
        backends,
        plugins,
    })
    .unwrap_or_else(|_| json!({}))
}

fn find_plugin_for_location(
    config: &PingapConfig,
    location_name: &str,
) -> Result<Option<String>, String> {
    let Some(loc) = config.locations.get(location_name) else {
        return Err(format!("location '{location_name}' not found"));
    };
    let found = loc.plugins.as_ref().and_then(|list| {
        list.iter().find(|name| {
            config
                .plugins
                .get(name.as_str())
                .is_some_and(is_cache_plugin)
        })
    });
    Ok(found.cloned())
}

fn query_rule_from_conf(conf: &PluginConf) -> Option<Arc<CacheQueryRule>> {
    let ignore: Vec<String> = get_str_slice_conf(conf, "ignore_query")
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !ignore.is_empty() {
        return Some(Arc::new(CacheQueryRule::Ignore(ignore)));
    }
    let allow: Vec<String> = get_str_slice_conf(conf, "query_allow")
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    (!allow.is_empty()).then(|| Arc::new(CacheQueryRule::Allow(allow)))
}

fn location_variant_pipeline(
    config: &PingapConfig,
    location_name: &str,
) -> Option<Vec<PrefixSegmentSpec>> {
    let loc = config.locations.get(location_name)?;
    let mut segments = Vec::new();
    for plugin_name in loc.plugins.iter().flatten() {
        let Some(conf) = config.plugins.get(plugin_name) else {
            continue;
        };
        match get_str_conf(conf, "category").as_str() {
            "compression" if get_str_conf(conf, "mode") == "upstream" => {
                let codings = CacheCoding::from_levels(
                    get_int_conf(conf, "zstd_level").clamp(0, 22) as u32,
                    get_int_conf(conf, "br_level").clamp(0, 11) as u32,
                    get_int_conf(conf, "gzip_level").clamp(0, 9) as u32,
                );
                if !codings.is_empty() {
                    segments.push(PrefixSegmentSpec::Axis(
                        VariantAxis::Coding(codings),
                    ));
                }
            },
            "image_optim" => {
                let raw_types = get_str_conf(conf, "output_types");
                let formats =
                    CacheImageFormat::parse_list(raw_types.split(','));
                if !formats.is_empty() {
                    segments.push(PrefixSegmentSpec::Axis(
                        VariantAxis::ImageFormats(formats),
                    ));
                }
            },
            _ => {},
        }
    }
    Some(segments)
}

fn resolve_variant_spec(
    config: &PingapConfig,
    plugin_name: Option<&str>,
    location_name: Option<&str>,
) -> VariantSpec {
    if let Some(loc_name) = location_name
        && let Some(pipeline) = location_variant_pipeline(config, loc_name)
    {
        return VariantSpec::pipeline(pipeline);
    }
    if let Some(name) = plugin_name {
        let pipelines: Vec<Vec<PrefixSegmentSpec>> =
            locations_mounting_plugin(config, name)
                .into_iter()
                .filter_map(|loc| location_variant_pipeline(config, &loc))
                .collect();
        if !pipelines.is_empty() {
            return VariantSpec::Pipelines(pipelines);
        }
    }
    VariantSpec::BuiltinMatrix
}

fn resolve_cache_context(
    config: &PingapConfig,
    plugin: Option<&str>,
    location: Option<&str>,
    directory: Option<&str>,
    namespace: Option<&str>,
) -> Result<ResolvedCacheContext, String> {
    let trimmed_location = trim_non_empty(location);
    let plugin_name =
        match (trim_non_empty(plugin), trimmed_location.as_deref()) {
            (Some(p), _) => Some(p),
            (None, Some(loc)) => find_plugin_for_location(config, loc)?,
            (None, None) => None,
        };

    let mut plugin_dir = None;
    let mut plugin_ns = None;
    let mut key_headers = None;
    let mut query_rule = None;

    if let Some(name) = plugin_name.as_deref() {
        let Some(conf) = config.plugins.get(name) else {
            return Err(format!("plugin '{name}' not found"));
        };
        if !is_cache_plugin(conf) {
            return Err(format!("plugin '{name}' is not a cache plugin"));
        }
        let raw_dir = get_str_conf(conf, "directory");
        plugin_dir = Some(if raw_dir.trim().is_empty() {
            "memory://".to_string()
        } else {
            raw_dir
        });
        plugin_ns = trim_non_empty(Some(&get_str_conf(conf, "namespace")));
        let headers = get_str_slice_conf(conf, "headers");
        if !headers.is_empty() {
            key_headers = Some(Arc::new(headers));
        }
        query_rule = query_rule_from_conf(conf);
    }

    let variants = resolve_variant_spec(
        config,
        plugin_name.as_deref(),
        trimmed_location.as_deref(),
    );

    Ok(ResolvedCacheContext {
        directory: trim_non_empty(directory).or(plugin_dir),
        namespace: trim_non_empty(namespace).or(plugin_ns),
        key_headers,
        query_rule,
        variants,
    })
}

fn parse_purge_url(raw: &str) -> Result<(String, String, bool), String> {
    let parsed = url::Url::parse(raw)
        .map_err(|e| format!("invalid cache purge url '{raw}': {e}"))?;
    let Some(host_str) = parsed.host_str() else {
        return Err(format!("cache purge url '{raw}' is missing host"));
    };
    let host = host_str.to_string();
    let path = parsed.path();
    if path.ends_with('*') && parsed.query().is_none() {
        let prefix = path.trim_end_matches('*').to_string();
        return Ok((host, prefix, true));
    }
    let path_and_query = match parsed.query() {
        Some(query) => format!("{path}?{query}"),
        None => path.to_string(),
    };
    Ok((host, path_and_query, false))
}

fn parse_cache_purge_selector(
    req: &CachePurgeRequest,
    resolved_namespace: Option<&str>,
) -> Result<CachePurgeSelector, String> {
    let key = trim_non_empty(req.key.as_deref());
    let url = trim_non_empty(req.url.as_deref());
    let tag = trim_non_empty(req.tag.as_deref());
    let clear_all = req.clear_all.unwrap_or(false);

    let primary_count = usize::from(key.is_some())
        + usize::from(url.is_some())
        + usize::from(tag.is_some());
    if clear_all {
        if primary_count > 0
            || trim_non_empty(req.namespace.as_deref()).is_some()
        {
            return Err(
                "clear_all cannot be combined with key, url, tag, or namespace"
                    .to_string(),
            );
        }
        return Ok(CachePurgeSelector::ClearAll);
    }
    if primary_count > 1 {
        return Err("specify at most one of key, url, or tag".to_string());
    }
    if let Some(key) = key {
        return Ok(CachePurgeSelector::Key(key));
    }
    if let Some(raw_url) = url {
        let (host, path_and_query, is_prefix) = parse_purge_url(&raw_url)?;
        return Ok(CachePurgeSelector::Url {
            host,
            path_and_query,
            is_prefix,
        });
    }
    if let Some(raw_tag) = tag {
        let mut tags = Vec::new();
        pingap_cache::push_cache_tag_tokens(&raw_tag, &mut tags);
        if tags.is_empty() {
            return Err("tag must not be empty".to_string());
        }
        return Ok(CachePurgeSelector::Tags(tags));
    }
    if resolved_namespace.is_some() {
        return Ok(CachePurgeSelector::NamespaceOnly);
    }
    Err("one of key, url, tag, namespace, or clear_all is required".to_string())
}

fn build_url_keyspace(
    ctx: &ResolvedCacheContext,
    host: &str,
    path_and_query: &str,
    extra_headers: Option<&BTreeMap<String, String>>,
) -> CacheResourceKeyspace {
    CacheResourceKeyspace::from_url_parts(
        ctx.namespace.as_deref(),
        host,
        path_and_query,
        ctx.query_rule.as_deref(),
        ctx.key_headers.as_deref().map(Vec::as_slice),
        extra_headers,
    )
}

async fn purge_backend_with_selector(
    backend: &'static HttpCache,
    selector: &CachePurgeSelector,
    ctx: &ResolvedCacheContext,
) -> Result<usize, String> {
    let ns = ctx.namespace.as_deref().unwrap_or("");
    match selector {
        CachePurgeSelector::Key(key) => {
            let event = CachePurgeEvent::entries(
                backend.directory.clone(),
                vec![CachePurgeEntry {
                    key: key.clone(),
                    namespace: ns.to_string(),
                }],
            );
            let removed = pingap_cache::apply_purge_event(&event)
                .await
                .map_err(|e| e.to_string())?;
            if removed > 0 {
                pingap_cache::broadcast_purge(event);
            }
            Ok(removed)
        },
        CachePurgeSelector::Url {
            host,
            path_and_query,
            is_prefix,
        } => {
            if *is_prefix {
                let host_and_prefix =
                    CacheTargetUri::format_host_prefix(host, path_and_query);
                let purged = backend
                    .purge_by_prefix(ns, &host_and_prefix)
                    .await
                    .map_err(|e| e.to_string())?;
                let removed = purged.len();
                pingap_cache::broadcast_purge(CachePurgeEvent::prefix(
                    backend.directory.clone(),
                    ns.to_string(),
                    host_and_prefix,
                ));
                return Ok(removed);
            }
            let keyspace = build_url_keyspace(ctx, host, path_and_query, None);
            let spec =
                ResourcePurgeSpec::all_variants(keyspace, ctx.variants.clone());
            let purged = backend
                .purge_resource(&spec)
                .await
                .map_err(|e| e.to_string())?;
            let removed = purged.len();
            pingap_cache::broadcast_purge(CachePurgeEvent::resource(
                backend.directory.clone(),
                spec,
            ));
            Ok(removed)
        },
        CachePurgeSelector::Tags(tags) => {
            let purged = backend
                .purge_by_tags(ctx.namespace.as_deref(), tags)
                .await
                .map_err(|e| e.to_string())?;
            let removed = purged.len();
            pingap_cache::broadcast_purge(CachePurgeEvent::tags(
                backend.directory.clone(),
                ctx.namespace.clone(),
                tags.clone(),
            ));
            Ok(removed)
        },
        CachePurgeSelector::NamespaceOnly => {
            let event = CachePurgeEvent::namespace(
                backend.directory.clone(),
                ns.to_string(),
            );
            let removed = pingap_cache::apply_purge_event(&event)
                .await
                .map_err(|e| e.to_string())?;
            pingap_cache::broadcast_purge(event);
            Ok(removed)
        },
        CachePurgeSelector::ClearAll => {
            let removed =
                backend.clear_all().await.map_err(|e| e.to_string())?;
            pingap_cache::broadcast_purge(CachePurgeEvent::clear_all(
                backend.directory.clone(),
            ));
            Ok(removed)
        },
    }
}

fn control_panel_target_directories(
    config: &PingapConfig,
    ctx: &ResolvedCacheContext,
    selector: &CachePurgeSelector,
) -> Result<Vec<Option<String>>, String> {
    let mut dirs = if let Some(target) =
        normalize_target_directory(ctx.directory.as_deref())
    {
        vec![target]
    } else {
        let mut seen = HashSet::new();
        let mut list = Vec::new();
        for p in build_plugin_summaries(config) {
            if seen.insert(p.directory.clone()) {
                list.push(p.directory);
            }
        }
        if list.is_empty() {
            return Err("no cache backend or plugin is configured".to_string());
        }
        list
    };
    if matches!(selector, CachePurgeSelector::NamespaceOnly) {
        dirs.retain(|d| d.is_some());
        if dirs.is_empty() {
            return Err(
                "namespace purge is not supported by the memory cache backend"
                    .to_string(),
            );
        }
    }
    Ok(dirs)
}

fn build_control_panel_purge_event(
    dir: Option<String>,
    selector: &CachePurgeSelector,
    ctx: &ResolvedCacheContext,
) -> Result<CachePurgeEvent, String> {
    let ns = ctx.namespace.as_deref().unwrap_or("");
    match selector {
        CachePurgeSelector::Key(key) => Ok(CachePurgeEvent::entries(
            dir,
            vec![CachePurgeEntry {
                key: key.clone(),
                namespace: ns.to_string(),
            }],
        )),
        CachePurgeSelector::Url {
            host,
            path_and_query,
            is_prefix,
        } => {
            if *is_prefix {
                return Ok(CachePurgeEvent::prefix(
                    dir,
                    ns.to_string(),
                    CacheTargetUri::format_host_prefix(host, path_and_query),
                ));
            }
            let keyspace = build_url_keyspace(ctx, host, path_and_query, None);
            let spec =
                ResourcePurgeSpec::all_variants(keyspace, ctx.variants.clone());
            Ok(CachePurgeEvent::resource(dir, spec))
        },
        CachePurgeSelector::Tags(tags) => Ok(CachePurgeEvent::tags(
            dir,
            ctx.namespace.clone(),
            tags.clone(),
        )),
        CachePurgeSelector::NamespaceOnly => {
            Ok(CachePurgeEvent::namespace(dir, ns.to_string()))
        },
        CachePurgeSelector::ClearAll => Ok(CachePurgeEvent::clear_all(dir)),
    }
}

pub(super) async fn execute_cache_purge(
    manager: &ConfigManager,
    req: CachePurgeRequest,
) -> Result<serde_json::Value, String> {
    let config = manager.get_current_config();
    let ctx = resolve_cache_context(
        &config,
        req.plugin.as_deref(),
        req.location.as_deref(),
        req.directory.as_deref(),
        req.namespace.as_deref(),
    )?;
    let selector = parse_cache_purge_selector(&req, ctx.namespace.as_deref())?;

    let mut active = pingap_cache::active_cache_backends();
    if active.is_empty() && crate::validate::is_control_panel() {
        if !manager.support_events() {
            return Err("no active cache backend is initialized".to_string());
        }
        let dirs = control_panel_target_directories(&config, &ctx, &selector)?;
        for dir in dirs {
            let event = build_control_panel_purge_event(dir, &selector, &ctx)?;
            crate::process::publish_control_panel_purge_event(manager, event)
                .await?;
        }
        return Ok(serde_json::to_value(&CachePurgeResponse {
            removed: 0,
            broadcast: true,
        })
        .unwrap_or_else(|_| json!({ "removed": 0, "broadcast": true })));
    }

    let backends = if let Some(ref dir) = ctx.directory {
        let Some(backend) = pingap_cache::find_cache_backend(Some(dir)) else {
            return Err(format!(
                "cache backend for directory '{dir}' is not initialized"
            ));
        };
        if matches!(selector, CachePurgeSelector::NamespaceOnly)
            && backend.directory.is_none()
        {
            return Err(
                "namespace purge is not supported by the memory cache backend"
                    .to_string(),
            );
        }
        vec![backend]
    } else {
        if active.is_empty() {
            return Err("no active cache backend is initialized".to_string());
        }
        if matches!(selector, CachePurgeSelector::NamespaceOnly) {
            active.retain(|b| b.directory.is_some());
            if active.is_empty() {
                return Err(
                    "namespace purge is not supported by the memory cache backend"
                        .to_string(),
                );
            }
        }
        active
    };

    let mut total_removed = 0usize;
    for backend in backends {
        total_removed +=
            purge_backend_with_selector(backend, &selector, &ctx).await?;
    }
    let broadcast = manager.support_events();
    Ok(serde_json::to_value(&CachePurgeResponse {
        removed: total_removed,
        broadcast,
    })
    .unwrap_or_else(
        |_| json!({ "removed": total_removed, "broadcast": broadcast }),
    ))
}

fn mask_sensitive_entry_headers(entry: &mut InspectedCacheEntry) {
    for (name, value) in &mut entry.headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "set-cookie"
                | "cookie"
                | "authorization"
                | "proxy-authorization"
                | "x-api-key"
                | "x-auth-token"
        ) {
            *value = "******".to_string();
        }
    }
}

fn resolve_lookup_backends(
    directory: Option<&str>,
) -> Result<(bool, Vec<&'static HttpCache>), String> {
    if let Some(dir) = directory {
        return match pingap_cache::find_cache_backend(Some(dir)) {
            Some(backend) => Ok((true, vec![backend])),
            None => Ok((false, Vec::new())),
        };
    }
    let active = pingap_cache::active_cache_backends();
    if active.is_empty() {
        if crate::validate::is_control_panel() {
            return Err(
                "runtime cache lookup is unavailable in control-panel (--cp) mode"
                    .to_string(),
            );
        }
        return Ok((false, Vec::new()));
    }
    Ok((true, active))
}

async fn lookup_key_across_backends(
    backends: &[&'static HttpCache],
    key: &str,
    ns: &str,
    read_only: bool,
) -> Result<Vec<CacheLookupEntryItem>, String> {
    let mut entries = Vec::new();
    for backend in backends {
        let backend_id = backend
            .directory
            .clone()
            .unwrap_or_else(|| "memory://".to_string());
        if let Some(mut entry) = backend
            .inspect_entry(key, ns, None)
            .await
            .map_err(|e| e.to_string())?
        {
            if read_only {
                mask_sensitive_entry_headers(&mut entry);
            }
            entries.push(CacheLookupEntryItem { backend_id, entry });
        }
    }
    Ok(entries)
}

async fn lookup_url_across_backends(
    backends: &[&'static HttpCache],
    ctx: &ResolvedCacheContext,
    method: &str,
    host: &str,
    path_and_query: &str,
    extra_headers: Option<&BTreeMap<String, String>>,
    read_only: bool,
) -> Result<
    (
        String,
        String,
        Vec<CacheLookupEntryItem>,
        Vec<CacheLookupSliceInfo>,
    ),
    String,
> {
    let keyspace = build_url_keyspace(ctx, host, path_and_query, extra_headers);
    let base_key = keyspace.plain_representation_key(method);
    let computed_primary =
        base_key.primary_key_str().unwrap_or_default().to_string();
    let computed_combined = base_key.combined();

    let mut entries = Vec::new();
    let mut slices = Vec::new();
    for backend in backends {
        let backend_id = backend
            .directory
            .clone()
            .unwrap_or_else(|| "memory://".to_string());
        let inspected = backend
            .inspect_resource(&keyspace, method, &ctx.variants)
            .await
            .map_err(|e| e.to_string())?;
        for mut entry in inspected.entries {
            if read_only {
                mask_sensitive_entry_headers(&mut entry);
            }
            entries.push(CacheLookupEntryItem {
                backend_id: backend_id.clone(),
                entry,
            });
        }
        if let Some(manifest) = inspected.slice_manifest {
            slices.push(CacheLookupSliceInfo {
                backend_id,
                manifest_key: manifest.manifest_key,
                groups: manifest.groups,
            });
        }
    }
    Ok((computed_primary, computed_combined, entries, slices))
}

pub(super) async fn execute_cache_lookup(
    manager: &ConfigManager,
    req: CacheLookupRequest,
    read_only: bool,
) -> Result<serde_json::Value, String> {
    let config = manager.get_current_config();
    let ctx = resolve_cache_context(
        &config,
        req.plugin.as_deref(),
        req.location.as_deref(),
        req.directory.as_deref(),
        req.namespace.as_deref(),
    )?;
    enum LookupTarget {
        Key(String),
        Url(String),
    }
    let target = match (
        trim_non_empty(req.url.as_deref()),
        trim_non_empty(req.key.as_deref()),
    ) {
        (None, Some(raw_key)) => LookupTarget::Key(raw_key),
        (Some(raw_url), None) => LookupTarget::Url(raw_url),
        (Some(_), Some(_)) | (None, None) => {
            return Err("specify exactly one of url or key".to_string());
        },
    };
    let method = trim_non_empty(req.method.as_deref())
        .unwrap_or_else(|| "GET".to_string())
        .to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "HEAD") {
        return Err("lookup method must be GET or HEAD".to_string());
    }
    let (backend_initialized, backends) =
        resolve_lookup_backends(ctx.directory.as_deref())?;
    let ns = ctx.namespace.as_deref().unwrap_or("");
    let raw_url = match target {
        LookupTarget::Key(raw_key) => {
            let entries = if backend_initialized {
                lookup_key_across_backends(&backends, &raw_key, ns, read_only)
                    .await?
            } else {
                Vec::new()
            };
            return serde_json::to_value(&CacheLookupResponse {
                backend_initialized,
                computed_primary: None,
                computed_key: Some(raw_key),
                namespace: ns.to_string(),
                entries,
                slices: Vec::new(),
            })
            .map_err(|e| e.to_string());
        },
        LookupTarget::Url(raw_url) => raw_url,
    };
    let (host, path_and_query, is_prefix) = parse_purge_url(&raw_url)?;
    if is_prefix {
        return Err(
            "lookup does not support wildcard /* URLs; provide an exact URL or key"
                .to_string(),
        );
    }
    if !backend_initialized {
        let keyspace = build_url_keyspace(
            &ctx,
            &host,
            &path_and_query,
            req.headers.as_ref(),
        );
        let k = keyspace.plain_representation_key(&method);
        return serde_json::to_value(&CacheLookupResponse {
            backend_initialized: false,
            computed_primary: Some(
                k.primary_key_str().unwrap_or_default().to_string(),
            ),
            computed_key: Some(k.combined()),
            namespace: ns.to_string(),
            entries: Vec::new(),
            slices: Vec::new(),
        })
        .map_err(|e| e.to_string());
    }
    let (computed_primary, computed_key, entries, slices) =
        lookup_url_across_backends(
            &backends,
            &ctx,
            &method,
            &host,
            &path_and_query,
            req.headers.as_ref(),
            read_only,
        )
        .await?;
    serde_json::to_value(&CacheLookupResponse {
        backend_initialized: true,
        computed_primary: Some(computed_primary),
        computed_key: Some(computed_key),
        namespace: ns.to_string(),
        entries,
        slices,
    })
    .map_err(|e| e.to_string())
}

#[cfg(test)]
pub(crate) static CACHE_PURGE_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use pingap_cache::{CachePurgeAction, apply_purge_event};
    use pingap_config::new_file_config_manager;
    use pingap_core::{CacheSlot, SliceSlot};
    use pingora::cache::{CacheMeta, Storage};
    use pingora::http::ResponseHeader;
    use pretty_assertions::assert_eq;
    use std::time::{Duration, SystemTime};

    #[tokio::test]
    async fn test_admin_cold_disk_png_jpeg_ports_and_cp_slice_purge() {
        let _lock = CACHE_PURGE_TEST_LOCK.lock().await;
        let conf_dir = tempfile::tempdir().unwrap();
        let cache_dir = tempfile::tempdir().unwrap();
        let file = conf_dir.path().join("pingap.toml");
        let dir_str = cache_dir.path().to_string_lossy().to_string();
        let backend_a = format!("{dir_str}?inactive=1h");
        let backend_b = format!("{dir_str}?inactive=2h");

        std::fs::write(
            &file,
            format!(
                r#"[locations.media]
path = "/img"
plugins = ["img_opt", "media_cache"]

[plugins.img_opt]
category = "image_optim"
output_types = "png,jpeg"

[plugins.media_cache]
category = "cache"
directory = "{backend_a}"
namespace = "media"
"#
            ),
        )
        .unwrap();

        let mgr = new_file_config_manager(&file.to_string_lossy()).unwrap();
        let cfg = mgr
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(true)
            .unwrap();
        mgr.set_current_config(cfg);

        // Seed cold-disk `image/png` and `image/jpeg` variants + a Cache Slice
        // manifest & segment under writer instance `backend_a`.
        let writer = pingap_cache::new_cache_backend(&backend_a).unwrap();
        let ks = CacheResourceKeyspace::from_parts(
            Some("media"),
            "img.example",
            "/img/hero.bmp",
            Some("v=1"),
            None,
            vec![],
            vec![],
        );
        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();
        let seed_key = async |key: pingora::cache::CacheKey| {
            let meta = CacheMeta::new(
                now + Duration::from_secs(60),
                now,
                0,
                0,
                ResponseHeader::build(200, None).unwrap(),
            );
            let mut miss =
                Storage::get_miss_handler(writer, &key, &meta, &span)
                    .await
                    .unwrap();
            miss.write_body(Bytes::from_static(b"payload"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
        };
        let k_png = ks.key_for(CacheSlot::Representation {
            method: "GET",
            prefix_keys: &["image/png".to_string()],
        });
        let k_jpeg = ks.key_for(CacheSlot::Representation {
            method: "GET",
            prefix_keys: &["image/jpeg".to_string()],
        });
        let k_slice0 = ks.slice_key(SliceSlot::Segment { start: 0, end: 99 });
        seed_key(k_png.clone()).await;
        seed_key(k_jpeg.clone()).await;
        seed_key(k_slice0.clone()).await;
        writer.record_slice_cached(&ks, 100, 0).await.unwrap();

        // Re-open directory with empty `meta_index` (`backend_b`) to prove cold
        // lookup & purge find `image/png`, `image/jpeg`, and ignore `:8443` port.
        let cold_worker = pingap_cache::new_cache_backend(&backend_b).unwrap();
        assert_eq!(0, cold_worker.meta_index_len());

        let ctx = ResolvedCacheContext {
            directory: Some(backend_b.clone()),
            namespace: Some("media".to_string()),
            key_headers: None,
            query_rule: None,
            variants: VariantSpec::BuiltinMatrix,
        };
        let (_primary, _key, found_entries, found_slices) =
            lookup_url_across_backends(
                &[cold_worker],
                &ctx,
                "GET",
                "img.example",
                "/img/hero.bmp?v=1",
                None,
                true,
            )
            .await
            .unwrap();
        assert_eq!(2, found_entries.len());
        assert_eq!(1, found_slices.len());

        // Control-panel event built with explicit `:8443` strips port and
        // emits `CachePurgeAction::Resource`; applying it on the cold worker
        // removes PNG, JPEG, slice=meta, and slice 0.
        let selector = parse_cache_purge_selector(
            &CachePurgeRequest {
                directory: Some(backend_b.clone()),
                namespace: Some("media".to_string()),
                url: Some(
                    "https://img.example:8443/img/hero.bmp?v=1".to_string(),
                ),
                ..Default::default()
            },
            Some("media"),
        )
        .unwrap();
        let config = mgr.get_current_config();
        let plugin_ctx = resolve_cache_context(
            &config,
            Some("media_cache"),
            None,
            Some(&backend_b),
            None,
        )
        .unwrap();
        let cp_event = build_control_panel_purge_event(
            Some(dir_str),
            &selector,
            &plugin_ctx,
        )
        .unwrap();
        assert!(matches!(cp_event.action, CachePurgeAction::Resource { .. }));

        // Match worker backend directory url (`backend_b` uses path `dir_str`).
        let mut worker_ev = cp_event;
        worker_ev.directory = cold_worker.directory.clone();
        let removed = apply_purge_event(&worker_ev).await.unwrap();
        assert_eq!(4, removed);
        assert!(
            cold_worker
                .cache
                .get(&k_png.combined(), b"media")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            cold_worker
                .cache
                .get(&k_jpeg.combined(), b"media")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            cold_worker
                .cache
                .get(&k_slice0.combined(), b"media")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_worker_admin_prefix_and_tag_purge_broadcast_when_local_empty()
    {
        use pingap_cache::{
            CachePurgeAction, CachePurgeBroadcaster, set_purge_broadcaster,
        };
        use pingora::cache::{CacheKey, Storage};

        let _lock = CACHE_PURGE_TEST_LOCK.lock().await;
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                set_purge_broadcaster(None);
            }
        }
        let _reset = Reset;

        struct Recorder(std::sync::Mutex<Vec<CachePurgeEvent>>);
        impl CachePurgeBroadcaster for Recorder {
            fn broadcast(&self, event: CachePurgeEvent) {
                if let Ok(mut guard) = self.0.lock() {
                    guard.push(event);
                }
            }
        }

        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let backend_a =
            pingap_cache::new_cache_backend(&dir_a.path().to_string_lossy())
                .unwrap();
        let backend_b =
            pingap_cache::new_cache_backend(&dir_b.path().to_string_lossy())
                .unwrap();

        // Populate only peer node B while node A has 0 entries.
        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();
        let seed_b = async |primary: &str, tag: &str| {
            let key = CacheKey::new(primary, "ns1");
            let mut resp = ResponseHeader::build(200, None).unwrap();
            resp.insert_header("cache-tag", tag).unwrap();
            let meta =
                CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
            let mut miss =
                Storage::get_miss_handler(backend_b, &key, &meta, &span)
                    .await
                    .unwrap();
            miss.write_body(Bytes::from_static(b"peer"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
            key
        };
        let b_pfx =
            seed_b("ns1GET:shop.example.com/assets/app.js", "keep").await;
        let b_tag = seed_b("ns1GET:shop.example.com/other/page", "news").await;

        let recorder = Arc::new(Recorder(std::sync::Mutex::new(Vec::new())));
        set_purge_broadcaster(Some(recorder.clone()));

        let ctx = ResolvedCacheContext {
            directory: backend_a.directory.clone(),
            namespace: Some("ns1".to_string()),
            key_headers: None,
            query_rule: None,
            variants: VariantSpec::BuiltinMatrix,
        };
        let pfx_removed = purge_backend_with_selector(
            backend_a,
            &CachePurgeSelector::Url {
                host: "shop.example.com".to_string(),
                path_and_query: "/assets/".to_string(),
                is_prefix: true,
            },
            &ctx,
        )
        .await
        .unwrap();
        assert_eq!(0, pfx_removed);

        let tag_removed = purge_backend_with_selector(
            backend_a,
            &CachePurgeSelector::Tags(vec!["news".to_string()]),
            &ctx,
        )
        .await
        .unwrap();
        assert_eq!(0, tag_removed);

        let events = recorder.0.lock().unwrap().clone();
        assert_eq!(2, events.len());
        assert_eq!(backend_a.directory, events[0].directory);
        assert_eq!(
            CachePurgeAction::Prefix {
                namespace: "ns1".to_string(),
                host_and_prefix: "shop.example.com/assets/".to_string(),
            },
            events[0].action
        );
        assert_eq!(backend_a.directory, events[1].directory);
        assert_eq!(
            CachePurgeAction::Tags {
                namespace: Some("ns1".to_string()),
                tags: vec!["news".to_string()],
            },
            events[1].action
        );

        for mut ev in events {
            ev.directory = backend_b.directory.clone();
            assert_eq!(1, apply_purge_event(&ev).await.unwrap());
        }
        assert!(
            backend_b
                .cache
                .get(&b_pfx.combined(), b"ns1")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            backend_b
                .cache
                .get(&b_tag.combined(), b"ns1")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn test_normalize_backend_id_and_target_directory() {
        assert_eq!(("memory://".to_string(), None), normalize_backend_id(""));
        assert_eq!(
            ("memory://".to_string(), None),
            normalize_backend_id("  memory://?max_size=10mb ")
        );

        let expected_dir = pingap_util::resolve_path("/tmp/pingap-cache-test");
        assert_eq!(
            (expected_dir.clone(), Some(expected_dir.clone())),
            normalize_backend_id("/tmp/pingap-cache-test?levels=1:2")
        );

        assert_eq!(None, normalize_target_directory(None));
        assert_eq!(None, normalize_target_directory(Some("   ")));
        assert_eq!(
            Some(None),
            normalize_target_directory(Some("memory://?max_size=1mb"))
        );
        assert_eq!(
            Some(Some(expected_dir)),
            normalize_target_directory(Some(
                " /tmp/pingap-cache-test?levels=1:2 "
            ))
        );
    }

    #[test]
    fn test_parse_purge_url_valid_wildcard_and_errors() {
        let missing_scheme = parse_purge_url("example.com/assets/app.js");
        assert_eq!(true, missing_scheme.is_err());

        let missing_host = parse_purge_url("file:///etc/passwd");
        assert_eq!(true, missing_host.is_err());
        assert_eq!(true, missing_host.unwrap_err().contains("missing host"));

        let invalid = parse_purge_url("http://[::1");
        assert_eq!(true, invalid.is_err());

        assert_eq!(
            Ok(("example.com".to_string(), "/assets/".to_string(), true)),
            parse_purge_url("https://example.com/assets/*")
        );
        assert_eq!(
            Ok((
                "example.com".to_string(),
                "/assets/*?v=1".to_string(),
                false
            )),
            parse_purge_url("https://example.com/assets/*?v=1")
        );
        assert_eq!(
            Ok(("example.com".to_string(), "/items?id=42".to_string(), false)),
            parse_purge_url("https://example.com/items?id=42")
        );
        assert_eq!(
            Ok(("example.com".to_string(), "/".to_string(), false)),
            parse_purge_url("https://example.com")
        );
    }

    #[test]
    fn test_parse_cache_purge_selector_rejections_and_variants() {
        let empty_req = CachePurgeRequest::default();
        assert_eq!(true, parse_cache_purge_selector(&empty_req, None).is_err());
        assert_eq!(
            true,
            matches!(
                parse_cache_purge_selector(&empty_req, Some("ns1")),
                Ok(CachePurgeSelector::NamespaceOnly)
            )
        );

        let clear_with_key = CachePurgeRequest {
            clear_all: Some(true),
            key: Some("k1".to_string()),
            ..Default::default()
        };
        assert_eq!(
            true,
            parse_cache_purge_selector(&clear_with_key, None).is_err()
        );

        let clear_with_ns = CachePurgeRequest {
            clear_all: Some(true),
            namespace: Some("ns1".to_string()),
            ..Default::default()
        };
        assert_eq!(
            true,
            parse_cache_purge_selector(&clear_with_ns, None).is_err()
        );

        let key_and_url = CachePurgeRequest {
            key: Some("k1".to_string()),
            url: Some("https://example.com/a".to_string()),
            ..Default::default()
        };
        assert_eq!(
            true,
            parse_cache_purge_selector(&key_and_url, None).is_err()
        );

        let empty_tag = CachePurgeRequest {
            tag: Some(" , , ".to_string()),
            ..Default::default()
        };
        assert_eq!(true, parse_cache_purge_selector(&empty_tag, None).is_err());

        let valid_clear = CachePurgeRequest {
            clear_all: Some(true),
            ..Default::default()
        };
        assert_eq!(
            true,
            matches!(
                parse_cache_purge_selector(&valid_clear, None),
                Ok(CachePurgeSelector::ClearAll)
            )
        );

        let valid_key = CachePurgeRequest {
            key: Some(" abc ".to_string()),
            ..Default::default()
        };
        assert_eq!(
            true,
            matches!(
                parse_cache_purge_selector(&valid_key, None),
                Ok(CachePurgeSelector::Key(ref k)) if k == "abc"
            )
        );
    }

    #[test]
    fn test_compute_hit_rate() {
        let only_bypasses = CachePhaseCounts {
            bypasses: 10,
            ..Default::default()
        };
        assert_eq!(None, compute_hit_rate(&only_bypasses));

        let mixed = CachePhaseCounts {
            hits: 3,
            stales: 1,
            revalidated: 1,
            misses: 4,
            expired: 1,
            bypasses: 99,
        };
        assert_eq!(Some(50.0), compute_hit_rate(&mixed));

        let rounded = CachePhaseCounts {
            hits: 2,
            misses: 1,
            ..Default::default()
        };
        assert_eq!(Some(66.67), compute_hit_rate(&rounded));
    }

    #[test]
    fn test_mask_sensitive_entry_headers() {
        let mut entry = InspectedCacheEntry {
            key: "k1".to_string(),
            primary: None,
            namespace: "ns".to_string(),
            storage_tier: "memory",
            status: 200,
            headers: vec![
                ("Set-Cookie".to_string(), "sid=abc".to_string()),
                ("cookie".to_string(), "theme=dark".to_string()),
                ("AUTHORIZATION".to_string(), "Bearer tok".to_string()),
                ("Proxy-Authorization".to_string(), "Basic xyz".to_string()),
                ("X-Api-Key".to_string(), "key-123".to_string()),
                ("x-auth-token".to_string(), "auth-999".to_string()),
                ("Content-Type".to_string(), "application/json".to_string()),
                ("ETag".to_string(), "\"v1\"".to_string()),
            ],
            tags: vec![],
            body_size: 16,
            created_at: 1,
            updated_at: 1,
            fresh_until: 60,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            freshness: "fresh",
            has_variance: false,
        };

        mask_sensitive_entry_headers(&mut entry);

        assert_eq!(
            vec![
                ("Set-Cookie".to_string(), "******".to_string()),
                ("cookie".to_string(), "******".to_string()),
                ("AUTHORIZATION".to_string(), "******".to_string()),
                ("Proxy-Authorization".to_string(), "******".to_string()),
                ("X-Api-Key".to_string(), "******".to_string()),
                ("x-auth-token".to_string(), "******".to_string()),
                ("Content-Type".to_string(), "application/json".to_string()),
                ("ETag".to_string(), "\"v1\"".to_string()),
            ],
            entry.headers
        );
    }
}
