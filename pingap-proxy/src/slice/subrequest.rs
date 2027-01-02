// Copyright 2024-2026 Tree xie.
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

use super::range::SliceValidator;
use crate::LOG_TARGET;
use ahash::AHashMap;
use http::{StatusCode, header};
use parking_lot::Mutex;
use pingap_cache::HttpCache;
use pingap_core::{
    AddrStr, CacheInfo, CacheQueryRule, CacheResourceKeyspace,
    CacheSliceConfig, CacheUseStale, Ctx, LocationInstance, NamedPlugin,
    PluginChainFlags, RequestPluginResult, SliceSlot,
};
use pingora::cache::{CacheOptionOverrides, CachePhase};
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::proxy::{RangeType, Session};
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;

/// Template carrying `cache` plugin policy fields into each slice subrequest.
#[derive(Clone)]
pub(crate) struct SliceCacheTemplate {
    namespace: Option<String>,
    query_rule: Option<Arc<CacheQueryRule>>,
    key_query: Option<String>,
    key_headers: Option<Arc<Vec<String>>>,
    check_cache_control: bool,
    max_ttl: Option<Duration>,
    vary_headers: Option<Arc<Vec<String>>>,
    default_ttl: Option<Duration>,
    status_ttl: Option<Arc<Vec<(u16, Duration)>>>,
    revalidate: bool,
    stale_if_error: Option<Duration>,
    stale_while_revalidate: Option<Duration>,
    use_stale: Option<CacheUseStale>,
    min_uses_blocked: bool,
}

impl SliceCacheTemplate {
    pub(super) fn from_cache_info(info: &CacheInfo) -> Self {
        Self {
            namespace: info.namespace.clone(),
            query_rule: info.query_rule.clone(),
            key_query: info.key_query.clone(),
            key_headers: info.key_headers.clone(),
            check_cache_control: info.check_cache_control,
            max_ttl: info.max_ttl,
            vary_headers: info.vary_headers.clone(),
            default_ttl: info.default_ttl,
            status_ttl: info.status_ttl.clone(),
            revalidate: info.revalidate,
            stale_if_error: info.stale_if_error,
            stale_while_revalidate: info.stale_while_revalidate,
            use_stale: info.use_stale,
            min_uses_blocked: info.min_uses_blocked,
        }
    }

    pub(super) fn to_cache_info(
        &self,
        keys: Vec<String>,
        slice_slot: Option<SliceSlot>,
        force_expired: bool,
    ) -> CacheInfo {
        CacheInfo {
            namespace: self.namespace.clone(),
            keys: Some(keys),
            key_variants: None,
            check_cache_control: self.check_cache_control,
            max_ttl: self.max_ttl,
            vary_headers: self.vary_headers.clone(),
            default_ttl: self.default_ttl,
            status_ttl: self.status_ttl.clone(),
            query_rule: self.query_rule.clone(),
            key_query: self.key_query.clone(),
            key_headers: self.key_headers.clone(),
            revalidate: self.revalidate || force_expired,
            stale_if_error: self.stale_if_error,
            stale_while_revalidate: self.stale_while_revalidate,
            use_stale: self.use_stale,
            min_uses_blocked: self.min_uses_blocked,
            slice: None,
            slice_slot,
            reading_count: None,
            writing_count: None,
            observer: None,
        }
    }
}

/// Key under `Ctx::set_plugin_value` tracking indices of main-request plugins
/// that registered an [`UpstreamAttemptHook`](pingap_core::UpstreamAttemptHook).
pub(super) const SLICE_ATTEMPT_HOOK_PLUGINS_KEY: &str =
    "__pingap_slice_attempt_hook_plugins";

/// Records the plugin index on `ctx` when a main-request plugin registers an
/// `UpstreamAttemptHook` so slice subrequests can re-register it without
/// re-running auth, rate-limit, or header-mutating plugins.
#[inline]
pub(crate) fn record_attempt_hook_plugin_index(ctx: &mut Ctx, index: usize) {
    if let Some(indices) =
        ctx.get_plugin_value_mut::<Vec<usize>>(SLICE_ATTEMPT_HOOK_PLUGINS_KEY)
    {
        if !indices.contains(&index) {
            indices.push(index);
        }
        return;
    }
    ctx.set_plugin_value(SLICE_ATTEMPT_HOOK_PLUGINS_KEY, vec![index]);
}

/// Snapshot of subrequest cache and upstream metadata captured on header arrival.
#[derive(Clone, Debug, Default)]
pub(crate) struct SliceResponseMeta {
    pub(crate) slice_index: u32,
    pub(crate) slice_start: u64,
    pub(crate) cache_phase: Option<CachePhase>,
    pub(crate) lookup_duration: Option<Duration>,
    pub(crate) lock_duration: Option<Duration>,
    pub(crate) upstream_name: Option<Arc<str>>,
    pub(crate) upstream_address: Option<Arc<str>>,
    pub(crate) upstream_status: Option<StatusCode>,
    pub(crate) stale_cache_evictable: bool,
    pub(crate) sub_range_applied: bool,
}

/// Per-slice subrequest specification shared via `pingora::proxy::subrequest::Ctx`.
pub(crate) struct SliceSubrequestSpec {
    pub(crate) slice_index: u32,
    pub(crate) slice_start: u64,
    pub(crate) slice_end: u64,
    pub(crate) sub_range: Option<(usize, usize)>,
    pub(crate) force_expired: bool,
    pub(crate) req_header: RequestHeader,
    pub(crate) location_name: Arc<str>,
    pub(crate) location_instance: Arc<dyn LocationInstance>,
    pub(crate) upstream_name: Arc<str>,
    pub(crate) max_retries: Option<u8>,
    pub(crate) max_retry_window: Option<Duration>,
    pub(crate) client_ip: Option<AddrStr>,
    pub(crate) remote_addr: Option<AddrStr>,
    pub(crate) remote_port: Option<u16>,
    pub(crate) server_addr: Option<AddrStr>,
    pub(crate) server_port: Option<u16>,
    pub(crate) variables: Option<AHashMap<String, String>>,
    pub(crate) plugins: Option<Arc<[NamedPlugin]>>,
    pub(crate) plugin_flags: PluginChainFlags,
    pub(crate) attempt_hook_plugins: Option<Arc<[NamedPlugin]>>,
    pub(crate) keyspace: CacheResourceKeyspace,
    pub(crate) cache_template: SliceCacheTemplate,
    pub(crate) slice_cfg: CacheSliceConfig,
    pub(crate) raw_header: Mutex<Option<ResponseHeader>>,
    pub(crate) outcome: Mutex<SliceResponseMeta>,
}

impl SliceSubrequestSpec {
    #[inline]
    pub(crate) fn slice_slot(&self) -> SliceSlot {
        SliceSlot::Segment {
            start: self.slice_start,
            end: self.slice_end,
        }
    }

    pub(crate) fn record_header_snapshot(
        &self,
        resp: &ResponseHeader,
        session: &Session,
        ctx: &Ctx,
    ) {
        {
            let mut raw = self.raw_header.lock();
            if raw.is_none() {
                *raw = Some(resp.clone());
            }
        }
        let mut outcome = self.outcome.lock();
        if outcome.cache_phase.is_none() {
            let phase = session.cache.phase();
            outcome.slice_index = self.slice_index;
            outcome.slice_start = self.slice_start;
            outcome.cache_phase = Some(phase);
            outcome.lookup_duration = session.cache.lookup_duration();
            outcome.lock_duration = session.cache.lock_duration();
            outcome.stale_cache_evictable = matches!(
                phase,
                CachePhase::Hit | CachePhase::Stale | CachePhase::StaleUpdating
            );
        }
        if !ctx.upstream.name.is_empty() {
            outcome.upstream_name = Some(ctx.upstream.name.clone());
        }
        if !ctx.upstream.address.is_empty() {
            outcome.upstream_address = Some(ctx.upstream.address.clone());
        }
        if outcome.upstream_status.is_none() {
            outcome.upstream_status = ctx.upstream.status;
        }
    }

    pub(crate) fn record_upstream_info(&self, ctx: &Ctx) {
        let mut outcome = self.outcome.lock();
        if !ctx.upstream.name.is_empty() {
            outcome.upstream_name = Some(ctx.upstream.name.clone());
        }
        if !ctx.upstream.address.is_empty() {
            outcome.upstream_address = Some(ctx.upstream.address.clone());
        }
        if outcome.upstream_status.is_none() {
            outcome.upstream_status = ctx.upstream.status;
        }
    }
}

/// Returns the attached [`SliceSubrequestSpec`] when `session` is an internal
/// cache slice subrequest.
#[inline]
pub(crate) fn slice_spec(
    session: &Session,
) -> Option<&Arc<SliceSubrequestSpec>> {
    session
        .subrequest_ctx
        .as_ref()?
        .user_ctx()?
        .downcast_ref::<Arc<SliceSubrequestSpec>>()
}

/// Applies `spec` onto the subrequest's `Session` and `Ctx` during
/// `early_request_filter`, enabling slice caching with aligned identity keys.
pub(crate) fn init_subrequest_context(
    spec: &SliceSubrequestSpec,
    session: &mut Session,
    ctx: &mut Ctx,
) {
    ctx.state.internal_subrequest = true;
    ctx.conn.client_ip.clone_from(&spec.client_ip);
    ctx.conn.remote_addr.clone_from(&spec.remote_addr);
    ctx.conn.remote_port = spec.remote_port;
    ctx.conn.server_addr.clone_from(&spec.server_addr);
    ctx.conn.server_port = spec.server_port;
    ctx.upstream.location = spec.location_name.clone();
    ctx.upstream.location_instance = Some(spec.location_instance.clone());
    ctx.upstream.name = spec.upstream_name.clone();
    ctx.upstream.max_retries = spec.max_retries;
    ctx.upstream.max_retry_window = spec.max_retry_window;
    if let Some(vars) = &spec.variables {
        ctx.extend_variables(vars.clone());
    }
    ctx.plugins.clone_from(&spec.plugins);
    ctx.plugin_flags = if spec.plugins.is_some() {
        spec.plugin_flags
    } else {
        PluginChainFlags::EMPTY
    };

    *session.req_header_mut() = spec.req_header.clone();

    ctx.cache = Some(Box::new(spec.cache_template.to_cache_info(
        spec.keyspace.fixed_keys().to_vec(),
        Some(spec.slice_slot()),
        spec.force_expired,
    )));

    let overrides = if spec.slice_cfg.lock_retries.is_some()
        || spec.slice_cfg.lock_timeout.is_some()
    {
        let mut o = CacheOptionOverrides::default();
        o.max_lock_retries = spec.slice_cfg.lock_retries;
        o.wait_timeout = spec.slice_cfg.lock_timeout;
        Some(o)
    } else {
        None
    };

    session.cache.enable(
        spec.slice_cfg.storage,
        spec.slice_cfg.eviction,
        None,
        spec.slice_cfg.lock,
        overrides,
    );
    if spec.slice_cfg.max_file_size > 0 {
        session
            .cache
            .set_max_file_size_bytes(spec.slice_cfg.max_file_size);
    }
}

/// Registers per-attempt [`UpstreamAttemptHook`]s (such as `credential_pool`)
/// onto a slice subrequest without re-running downstream request/auth/limit
/// plugins that already ran on the main request.
pub(crate) async fn register_subrequest_attempt_hooks(
    spec: &SliceSubrequestSpec,
    session: &mut Session,
    ctx: &mut Ctx,
) -> pingora::Result<bool> {
    let Some(plugins) = &spec.attempt_hook_plugins else {
        return Ok(false);
    };
    for (_, plugin) in plugins.iter() {
        if let RequestPluginResult::Respond(resp) =
            plugin.handle_request(plugin.step(), session, ctx).await?
        {
            if resp.status.as_u16() < 900 {
                ctx.state.status = Some(resp.status);
                resp.send(session).await?;
            }
            return Ok(true);
        }
    }
    Ok(false)
}

/// Filters upstream request headers on a slice subrequest after `ask_with_key_query`.
pub(crate) fn apply_upstream_request_headers(
    spec: &SliceSubrequestSpec,
    upstream_request: &mut RequestHeader,
) {
    upstream_request.remove_header(&header::ACCEPT_ENCODING);
    upstream_request.remove_header(&header::IF_RANGE);
    let _ = upstream_request.insert_header(
        header::RANGE,
        format!("bytes={}-{}", spec.slice_start, spec.slice_end),
    );
}

/// Snapshots unmodified response metadata and optionally computes a `RangeType::Single`
/// seek window when `spec.sub_range` requests a sub-slice.
pub(crate) fn slice_range_header_filter(
    spec: &SliceSubrequestSpec,
    session: &mut Session,
    resp: &mut ResponseHeader,
    ctx: &Ctx,
) -> RangeType {
    spec.record_header_snapshot(resp, session, ctx);
    let Some((rel_start, rel_end)) = spec.sub_range else {
        return RangeType::None;
    };
    let Some((_, start, end)) = SliceValidator::from_slice_response(
        resp,
        spec.slice_start,
        spec.slice_cfg.slice_size,
    ) else {
        return RangeType::None;
    };
    let slice_len = usize::try_from(end - start + 1).unwrap_or(usize::MAX);
    let actual_start = rel_start.min(slice_len);
    let actual_end = rel_end.min(slice_len);
    if actual_start >= actual_end {
        return RangeType::None;
    }
    let _ =
        resp.insert_header(header::CONTENT_LENGTH, actual_end - actual_start);
    spec.outcome.lock().sub_range_applied = true;
    RangeType::Single(actual_start..actual_end)
}

/// Persists `slice=meta` when a cacheable `206` slice miss finishes cleanly.
pub(crate) async fn finish_subrequest_logging(
    spec: &SliceSubrequestSpec,
    session: &Session,
    e: Option<&pingora::Error>,
    ctx: &mut Ctx,
) {
    if let Some(upstream_instance) = &ctx.upstream.upstream_instance {
        ctx.upstream.processing_count = Some(upstream_instance.completed());
    }
    spec.record_upstream_info(ctx);
    #[cfg(feature = "tracing")]
    crate::finish_otel_upstream_span(ctx, e.is_some());

    if e.is_some()
        || !matches!(session.cache.phase(), CachePhase::Miss)
        || ctx.upstream.status != Some(StatusCode::PARTIAL_CONTENT)
    {
        return;
    }
    let Some(http_cache) =
        spec.slice_cfg.storage.as_any().downcast_ref::<HttpCache>()
    else {
        return;
    };
    if let Err(err) = http_cache
        .record_slice_cached(
            &spec.keyspace,
            spec.slice_cfg.slice_size as u64,
            spec.slice_index,
        )
        .await
    {
        warn!(
            target: LOG_TARGET,
            error = %err,
            namespace = spec.keyspace.namespace(),
            target_uri = spec.keyspace.target().as_str(),
            "record slice manifest fail"
        );
    }
}
