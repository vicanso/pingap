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

use super::{get_bool_conf, get_str_conf, get_str_slice_conf};
use http::{Method, header};
use pingap_cache::{
    CachePhaseCounts, CachePurgeEntry, CachePurgeEvent,
    CacheStorageRuntimeInfo, HttpCache, InspectedCacheEntry,
    InspectedSliceGroup,
};
use pingap_config::{ConfigManager, PingapConfig, PluginConf};
use pingap_core::{CacheInfo, CacheQueryRule, Ctx, get_cache_key};
use pingora::cache::key::CacheHashKey;
use pingora::http::RequestHeader;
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

fn resolve_cache_context(
    config: &PingapConfig,
    plugin: Option<&str>,
    location: Option<&str>,
    directory: Option<&str>,
    namespace: Option<&str>,
) -> Result<ResolvedCacheContext, String> {
    let plugin_name = match (trim_non_empty(plugin), trim_non_empty(location)) {
        (Some(p), _) => Some(p),
        (None, Some(loc)) => find_plugin_for_location(config, &loc)?,
        (None, None) => None,
    };

    let mut plugin_dir = None;
    let mut plugin_ns = None;
    let mut key_headers = None;
    let mut query_rule = None;

    if let Some(name) = plugin_name {
        let Some(conf) = config.plugins.get(&name) else {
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

    Ok(ResolvedCacheContext {
        directory: trim_non_empty(directory).or(plugin_dir),
        namespace: trim_non_empty(namespace).or(plugin_ns),
        key_headers,
        query_rule,
    })
}

fn parse_purge_url(raw: &str) -> Result<(String, String, bool), String> {
    let parsed = url::Url::parse(raw)
        .map_err(|e| format!("invalid cache purge url '{raw}': {e}"))?;
    let Some(host_str) = parsed.host_str() else {
        return Err(format!("cache purge url '{raw}' is missing host"));
    };
    let host = match parsed.port() {
        Some(port) => format!("{host_str}:{port}"),
        None => host_str.to_string(),
    };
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

fn build_cache_request_header(
    method: &str,
    host: &str,
    path_and_query: &str,
    extra_headers: Option<&BTreeMap<String, String>>,
) -> Result<RequestHeader, String> {
    let mut req_hdr =
        RequestHeader::build(method, path_and_query.as_bytes(), None)
            .map_err(|e| e.to_string())?;
    let _ = req_hdr.insert_header(header::HOST, host);
    if let Some(headers) = extra_headers {
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("host") {
                continue;
            }
            let _ = req_hdr.insert_header(k.clone(), v);
        }
    }
    Ok(req_hdr)
}

fn settled_host_and_path_query(
    host: &str,
    req_hdr: &RequestHeader,
    query_rule: Option<&Arc<CacheQueryRule>>,
) -> String {
    let mut host_norm = String::new();
    pingap_core::push_cache_key_host(&mut host_norm, host);
    let path = req_hdr.uri.path();
    let settled_query = match query_rule {
        Some(rule) => rule.key_query(req_hdr.uri.query().unwrap_or_default()),
        None => req_hdr.uri.query().unwrap_or_default().to_string(),
    };
    if settled_query.is_empty() {
        format!("{host_norm}{path}")
    } else {
        format!("{host_norm}{path}?{settled_query}")
    }
}

fn alternative_key_prefixes() -> Vec<Vec<String>> {
    let codings = ["", "gzip", "br", "zstd"];
    let images = [
        vec![],
        vec!["image/webp".to_string()],
        vec!["image/avif".to_string()],
        vec!["image/avif".to_string(), "image/webp".to_string()],
    ];
    let mut out = Vec::new();
    for coding in codings {
        for img in &images {
            let mut prefix = Vec::new();
            if !coding.is_empty() {
                prefix.push(coding.to_string());
            }
            prefix.extend(img.iter().cloned());
            out.push(prefix);
            if !coding.is_empty() && !img.is_empty() {
                let mut rev = img.clone();
                rev.push(coding.to_string());
                out.push(rev);
            }
        }
    }
    out
}

fn compute_url_candidate_keys(
    ctx: &ResolvedCacheContext,
    host: &str,
    path_and_query: &str,
    methods: &[&str],
    extra_headers: Option<&BTreeMap<String, String>>,
) -> Result<(String, Vec<(String, String)>), String> {
    let ns = ctx.namespace.clone();
    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    let mut host_and_settled = String::new();

    for &method in methods {
        let req_hdr = build_cache_request_header(
            method,
            host,
            path_and_query,
            extra_headers,
        )?;
        if host_and_settled.is_empty() {
            host_and_settled = settled_host_and_path_query(
                host,
                &req_hdr,
                ctx.query_rule.as_ref(),
            );
        }
        for prefix in alternative_key_prefixes() {
            let probe_ctx = Ctx {
                cache: Some(Box::new(CacheInfo {
                    namespace: ns.clone(),
                    keys: (!prefix.is_empty()).then_some(prefix),
                    key_headers: ctx.key_headers.clone(),
                    query_rule: ctx.query_rule.clone(),
                    ..Default::default()
                })),
                ..Default::default()
            };
            let key = get_cache_key(&probe_ctx, method, &req_hdr);
            let combined = key.combined();
            if seen.insert(combined.clone()) {
                let primary =
                    key.primary_key_str().unwrap_or_default().to_string();
                candidates.push((combined, primary));
            }
        }
    }
    Ok((host_and_settled, candidates))
}

async fn purge_exact_url_on_backend(
    backend: &'static HttpCache,
    ctx: &ResolvedCacheContext,
    host: &str,
    path_and_query: &str,
) -> Result<usize, String> {
    let ns = ctx.namespace.as_deref().unwrap_or("");
    let req_hdr =
        build_cache_request_header("GET", host, path_and_query, None)?;
    let core_ctx = Ctx {
        cache: Some(Box::new(CacheInfo {
            namespace: (!ns.is_empty()).then(|| ns.to_string()),
            key_headers: ctx.key_headers.clone(),
            query_rule: ctx.query_rule.clone(),
            ..Default::default()
        })),
        ..Default::default()
    };
    let mut entries: Vec<CachePurgeEntry> = [Method::GET, Method::HEAD]
        .iter()
        .map(|method| {
            let cache_key = get_cache_key(&core_ctx, method.as_ref(), &req_hdr);
            CachePurgeEntry {
                key: cache_key.combined(),
                namespace: ns.to_string(),
            }
        })
        .collect();
    let base_event =
        CachePurgeEvent::entries(backend.directory.clone(), entries.clone());
    let mut removed = pingap_cache::apply_purge_event(&base_event)
        .await
        .map_err(|e| e.to_string())?;

    let base_get_key = get_cache_key(&core_ctx, Method::GET.as_ref(), &req_hdr);
    let base_primary = base_get_key.primary_key_str().unwrap_or_default();
    let base_rest = base_primary.strip_prefix(ns).unwrap_or(base_primary);
    let slice_purged = backend
        .purge_slices_for_base(ns, base_primary, |slot| {
            pingora::cache::CacheKey::new(format!("{ns}{slot}:{base_rest}"), ns)
                .combined()
        })
        .await
        .map_err(|e| e.to_string())?;
    for entry in slice_purged {
        removed += 1;
        if !entries.contains(&entry) {
            entries.push(entry);
        }
    }

    let (host_and_settled, mut extra_candidates) = compute_url_candidate_keys(
        ctx,
        host,
        path_and_query,
        &["GET", "HEAD"],
        None,
    )?;
    for (variant_key, variant_primary) in
        backend.find_exact_variants(ns, None, &host_and_settled)
    {
        extra_candidates.push((variant_key, variant_primary));
    }
    let mut seen: HashSet<String> =
        entries.iter().map(|e| e.key.clone()).collect();
    for (candidate_key, _) in extra_candidates {
        if !seen.insert(candidate_key.clone()) {
            continue;
        }
        if backend
            .remove_existing(&candidate_key, ns)
            .await
            .map_err(|e| e.to_string())?
        {
            removed += 1;
            entries.push(CachePurgeEntry {
                key: candidate_key,
                namespace: ns.to_string(),
            });
        }
    }

    if removed > 0 {
        pingap_cache::broadcast_purge(CachePurgeEvent::entries(
            backend.directory.clone(),
            entries,
        ));
    }
    Ok(removed)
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
                let mut host_norm = String::new();
                pingap_core::push_cache_key_host(&mut host_norm, host);
                let host_and_prefix = format!("{host_norm}{path_and_query}");
                let purged = backend
                    .purge_by_prefix(ns, &host_and_prefix)
                    .await
                    .map_err(|e| e.to_string())?;
                let removed = purged.len();
                if !purged.is_empty() {
                    pingap_cache::broadcast_purge(CachePurgeEvent::entries(
                        backend.directory.clone(),
                        purged,
                    ));
                }
                return Ok(removed);
            }
            purge_exact_url_on_backend(backend, ctx, host, path_and_query).await
        },
        CachePurgeSelector::Tags(tags) => {
            let purged = backend
                .purge_by_tags(ctx.namespace.as_deref(), tags)
                .await
                .map_err(|e| e.to_string())?;
            let removed = purged.len();
            if !purged.is_empty() {
                pingap_cache::broadcast_purge(CachePurgeEvent::entries(
                    backend.directory.clone(),
                    purged,
                ));
            }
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
                let mut host_norm = String::new();
                pingap_core::push_cache_key_host(&mut host_norm, host);
                return Ok(CachePurgeEvent::prefix(
                    dir,
                    ns.to_string(),
                    format!("{host_norm}{path_and_query}"),
                ));
            }
            let (_, candidates) = compute_url_candidate_keys(
                ctx,
                host,
                path_and_query,
                &["GET", "HEAD"],
                None,
            )?;
            let entries = candidates
                .into_iter()
                .map(|(key, _)| CachePurgeEntry {
                    key,
                    namespace: ns.to_string(),
                })
                .collect();
            Ok(CachePurgeEvent::entries(dir, entries))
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
    let ns = ctx.namespace.as_deref().unwrap_or("");
    let req_hdr = build_cache_request_header(
        method,
        host,
        path_and_query,
        extra_headers,
    )?;
    let primary_ctx = Ctx {
        cache: Some(Box::new(CacheInfo {
            namespace: (!ns.is_empty()).then(|| ns.to_string()),
            key_headers: ctx.key_headers.clone(),
            query_rule: ctx.query_rule.clone(),
            ..Default::default()
        })),
        ..Default::default()
    };
    let base_key = get_cache_key(&primary_ctx, method, &req_hdr);
    let computed_primary =
        base_key.primary_key_str().unwrap_or_default().to_string();
    let computed_combined = base_key.combined();
    let (host_and_settled, base_candidates) = compute_url_candidate_keys(
        ctx,
        host,
        path_and_query,
        &[method],
        extra_headers,
    )?;

    let base_rest = computed_primary
        .strip_prefix(ns)
        .unwrap_or(computed_primary.as_str());
    let manifest_key = pingora::cache::CacheKey::new(
        format!("{ns}{}:{base_rest}", pingap_cache::SLICE_META_SLOT),
        ns,
    )
    .combined();

    let mut entries = Vec::new();
    let mut slices = Vec::new();
    for backend in backends {
        let backend_id = backend
            .directory
            .clone()
            .unwrap_or_else(|| "memory://".to_string());
        let mut seen = HashSet::new();
        let mut all_candidates = base_candidates.clone();
        for (k, p) in
            backend.find_exact_variants(ns, Some(method), &host_and_settled)
        {
            all_candidates.push((k, p));
        }
        for (candidate_key, primary_hint) in all_candidates {
            if !seen.insert(candidate_key.clone()) {
                continue;
            }
            if let Some(mut entry) = backend
                .inspect_entry(&candidate_key, ns, Some(&primary_hint))
                .await
                .map_err(|e| e.to_string())?
            {
                if read_only {
                    mask_sensitive_entry_headers(&mut entry);
                }
                entries.push(CacheLookupEntryItem {
                    backend_id: backend_id.clone(),
                    entry,
                });
            }
        }
        let slice_groups = backend
            .inspect_slice_manifest(&manifest_key, ns)
            .await
            .map_err(|e| e.to_string())?;
        if !slice_groups.is_empty() {
            slices.push(CacheLookupSliceInfo {
                backend_id,
                manifest_key: manifest_key.clone(),
                groups: slice_groups,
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
    let url = trim_non_empty(req.url.as_deref());
    let key = trim_non_empty(req.key.as_deref());
    match (&url, &key) {
        (Some(_), Some(_)) | (None, None) => {
            return Err("specify exactly one of url or key".to_string());
        },
        _ => {},
    }
    let method = trim_non_empty(req.method.as_deref())
        .unwrap_or_else(|| "GET".to_string())
        .to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "HEAD") {
        return Err("lookup method must be GET or HEAD".to_string());
    }
    let (backend_initialized, backends) =
        resolve_lookup_backends(ctx.directory.as_deref())?;
    let ns = ctx.namespace.as_deref().unwrap_or("");
    if let Some(raw_key) = key {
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
    }
    let raw_url = url.expect("checked above");
    let (host, path_and_query, is_prefix) = parse_purge_url(&raw_url)?;
    if is_prefix {
        return Err(
            "lookup does not support wildcard /* URLs; provide an exact URL or key"
                .to_string(),
        );
    }
    if !backend_initialized {
        let req_hdr = build_cache_request_header(
            &method,
            &host,
            &path_and_query,
            req.headers.as_ref(),
        )?;
        let primary_ctx = Ctx {
            cache: Some(Box::new(CacheInfo {
                namespace: (!ns.is_empty()).then(|| ns.to_string()),
                key_headers: ctx.key_headers.clone(),
                query_rule: ctx.query_rule.clone(),
                ..Default::default()
            })),
            ..Default::default()
        };
        let k = get_cache_key(&primary_ctx, &method, &req_hdr);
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
