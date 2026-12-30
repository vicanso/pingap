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

//! Coordinated byte-range `Cache Slice` execution and stitching over Pingora
//! subrequests.

use super::{LOG_TARGET, Server};
use ahash::AHashMap;
use bytes::Bytes;
use http::{Method, StatusCode, header};
use parking_lot::Mutex;
use pingap_cache::HttpCache;
use pingap_core::{
    AddrStr, CacheInfo, CacheQueryRule, CacheResourceKeyspace,
    CacheSliceConfig, CacheUseStale, Ctx, LocationInstance, NamedPlugin,
    PluginChainFlags, RequestPluginResult, SliceSlot,
};
use pingora::cache::{CacheOptionOverrides, CachePhase};
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::protocols::http::HttpTask;
use pingora::protocols::http::conditional_filter::{
    not_modified_filter, to_304,
};
use pingora::protocols::http::subrequest::server::SubrequestHandle;
use pingora::proxy::subrequest::{BodyMode, Ctx as SubrequestCtx};
use pingora::proxy::{ProxyHttp, RangeType, Session, range_header_filter};
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, warn};

/// Maximum slice count stitched in a single request as a safeguard against
/// pathological misconfiguration (e.g. tiny `slice_size` on huge files).
const MAX_SLICES_PER_REQUEST: u64 = 1_000_000;

/// Result of invoking [`serve_cache_slices`] in `proxy_upstream_filter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SliceAction {
    /// Complete response has been sent downstream; caller should stop proxying.
    Handled,
    /// Caller should proceed with normal uncached proxying.
    FallbackUncached,
}

/// Parsed single-range `Range` request header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientByteRange {
    /// No applicable `bytes=` `Range` header present.
    None,
    /// Explicit inclusive byte range `start-end`.
    FromTo(u64, u64),
    /// Open-ended byte range `start-`.
    From(u64),
    /// Suffix byte range `-suffix_len`.
    Suffix(u64),
    /// Syntactically invalid single `bytes=` range.
    Unsatisfiable,
}

fn parse_ascii_u64(raw: &[u8]) -> Option<u64> {
    if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(raw).ok()?.parse::<u64>().ok()
}

impl ClientByteRange {
    /// Parses single-range `bytes=` specifications per RFC 9110 §14.1.2.
    /// Non-`bytes` range units are ignored (`None`), while malformed `bytes=`
    /// specifications yield `Unsatisfiable`.
    pub(crate) fn parse(req: &RequestHeader) -> Self {
        let Some(value) = req.headers.get(header::RANGE) else {
            return Self::None;
        };
        let raw = value.as_bytes().trim_ascii();
        if raw.len() < 6 || !raw[..6].eq_ignore_ascii_case(b"bytes=") {
            return Self::None;
        }
        let spec = raw[6..].trim_ascii();
        if spec.is_empty() || spec.contains(&b',') {
            return Self::Unsatisfiable;
        }
        let Some(dash) = spec.iter().position(|&b| b == b'-') else {
            return Self::Unsatisfiable;
        };
        let left = spec[..dash].trim_ascii();
        let right = spec[dash + 1..].trim_ascii();
        match (left.is_empty(), right.is_empty()) {
            (true, true) => Self::Unsatisfiable,
            (true, false) => parse_ascii_u64(right)
                .filter(|&suffix| suffix > 0)
                .map_or(Self::Unsatisfiable, Self::Suffix),
            (false, true) => {
                parse_ascii_u64(left).map_or(Self::Unsatisfiable, Self::From)
            },
            (false, false) => {
                match (parse_ascii_u64(left), parse_ascii_u64(right)) {
                    (Some(start), Some(end)) if start <= end => {
                        Self::FromTo(start, end)
                    },
                    _ => Self::Unsatisfiable,
                }
            },
        }
    }

    /// Resolves this request range against `total_len` (in bytes), returning
    /// `Ok(None)` for full representation, `Ok(Some((start, end)))` for a
    /// satisfiable inclusive range, or `Err(())` for `416`.
    pub(crate) fn resolve(
        self,
        total_len: u64,
    ) -> Result<Option<(u64, u64)>, ()> {
        match self {
            Self::None => Ok(None),
            Self::Unsatisfiable => Err(()),
            Self::FromTo(start, end) => {
                if total_len == 0 || start >= total_len {
                    Err(())
                } else {
                    Ok(Some((start, end.min(total_len - 1))))
                }
            },
            Self::From(start) => {
                if total_len == 0 || start >= total_len {
                    Err(())
                } else {
                    Ok(Some((start, total_len - 1)))
                }
            },
            Self::Suffix(suffix) => {
                if total_len == 0 || suffix == 0 {
                    Err(())
                } else {
                    let start = total_len.saturating_sub(suffix);
                    Ok(Some((start, total_len - 1)))
                }
            },
        }
    }

    fn initial_slice_index(self, slice_size: u64) -> u32 {
        match self {
            Self::FromTo(start, _) | Self::From(start) => {
                u32::try_from(start / slice_size).unwrap_or(0)
            },
            Self::None | Self::Suffix(_) | Self::Unsatisfiable => 0,
        }
    }
}

fn validate_slice_range(
    req_start: u64,
    req_end: u64,
    slice_size: u64,
) -> pingora::Result<(u32, u32)> {
    let first_idx_u64 = req_start / slice_size;
    let last_idx_u64 = req_end / slice_size;
    let slice_count =
        last_idx_u64.saturating_sub(first_idx_u64).saturating_add(1);
    if first_idx_u64 > last_idx_u64
        || last_idx_u64 > u64::from(u32::MAX)
        || slice_count > MAX_SLICES_PER_REQUEST
    {
        return Err(pingap_core::new_internal_error(
            500,
            "requested slice count exceeds maximum limit",
        ));
    }
    Ok((first_idx_u64 as u32, last_idx_u64 as u32))
}

/// Parsed `Content-Range` response header in bytes unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParsedContentRange {
    /// `bytes <start>-<end>/<total_len>` with `start <= end < total_len`.
    Bytes {
        start: u64,
        end: u64,
        total_len: u64,
    },
    /// `bytes */<total_len>` typically accompanying a `416` response.
    Unsatisfied { total_len: u64 },
}

impl ParsedContentRange {
    pub(crate) fn parse(resp: &ResponseHeader) -> Option<Self> {
        let raw = resp
            .headers
            .get(header::CONTENT_RANGE)?
            .as_bytes()
            .trim_ascii();
        if raw.len() < 6 || !raw[..6].eq_ignore_ascii_case(b"bytes ") {
            return None;
        }
        let body = raw[6..].trim_ascii();
        let (range_part, total_part) = {
            let slash = body.iter().position(|&b| b == b'/')?;
            (body[..slash].trim_ascii(), body[slash + 1..].trim_ascii())
        };
        let total_len = parse_ascii_u64(total_part)?;
        if range_part == b"*" {
            return Some(Self::Unsatisfied { total_len });
        }
        let dash = range_part.iter().position(|&b| b == b'-')?;
        let start = parse_ascii_u64(range_part[..dash].trim_ascii())?;
        let end = parse_ascii_u64(range_part[dash + 1..].trim_ascii())?;
        if start <= end && end < total_len {
            Some(Self::Bytes {
                start,
                end,
                total_len,
            })
        } else {
            None
        }
    }
}

/// Shared representation validator carried across sibling cached slices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SliceValidator {
    pub(crate) etag: Option<Bytes>,
    pub(crate) last_modified: Option<Bytes>,
    pub(crate) total_len: u64,
}

fn strong_etag(resp: &ResponseHeader) -> Option<Bytes> {
    let raw = resp.headers.get(header::ETAG)?.as_bytes().trim_ascii();
    if raw.is_empty() || raw.starts_with(b"W/") || raw.starts_with(b"w/") {
        return None;
    }
    Some(Bytes::copy_from_slice(raw))
}

fn non_empty_last_modified(resp: &ResponseHeader) -> Option<Bytes> {
    let raw = resp
        .headers
        .get(header::LAST_MODIFIED)?
        .as_bytes()
        .trim_ascii();
    (!raw.is_empty()).then(|| Bytes::copy_from_slice(raw))
}

fn has_non_identity_content_encoding(resp: &ResponseHeader) -> bool {
    let values: Vec<_> = resp
        .headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .collect();
    if values.is_empty() {
        return false;
    }
    values.into_iter().any(|val| {
        let trimmed = val.as_bytes().trim_ascii();
        !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(b"identity")
    })
}

fn header_content_length(resp: &ResponseHeader) -> Option<u64> {
    let val = resp.headers.get(header::CONTENT_LENGTH)?;
    parse_ascii_u64(val.as_bytes().trim_ascii())
}

impl SliceValidator {
    /// Extracts validator + byte range metadata when `resp` is a valid,
    /// identity-encoded `206 Partial Content` segment matching
    /// `[expected_start .. expected_start + slice_size - 1]`.
    pub(crate) fn from_slice_response(
        resp: &ResponseHeader,
        expected_start: u64,
        slice_size: usize,
    ) -> Option<(Self, u64, u64)> {
        if resp.status != StatusCode::PARTIAL_CONTENT
            || has_non_identity_content_encoding(resp)
        {
            return None;
        }
        let ParsedContentRange::Bytes {
            start,
            end,
            total_len,
        } = ParsedContentRange::parse(resp)?
        else {
            return None;
        };
        let slice_size_u64 =
            u64::try_from(slice_size).ok().filter(|&s| s > 0)?;
        let expected_end = expected_start
            .saturating_add(slice_size_u64 - 1)
            .min(total_len.checked_sub(1)?);
        if start != expected_start || end != expected_end {
            return None;
        }
        let slice_len = end - start + 1;
        if let Some(cl) = header_content_length(resp)
            && cl != slice_len
        {
            return None;
        }
        let etag = strong_etag(resp);
        let last_modified = non_empty_last_modified(resp);
        if etag.is_none() && last_modified.is_none() {
            return None;
        }
        Some((
            Self {
                etag,
                last_modified,
                total_len,
            },
            start,
            end,
        ))
    }

    pub(crate) fn matches(&self, other: &Self) -> bool {
        self.total_len == other.total_len
            && self.etag == other.etag
            && self.last_modified == other.last_modified
    }
}

/// Evaluates `If-Range` against the origin representation headers per
/// RFC 9110 §13.1.5 (weak ETags are rejected).
pub(crate) fn if_range_matches(
    req: &RequestHeader,
    slice_resp: &ResponseHeader,
) -> bool {
    let Some(if_range) = req.headers.get(header::IF_RANGE) else {
        return true;
    };
    let ir = if_range.as_bytes().trim_ascii();
    if ir.starts_with(b"W/") || ir.starts_with(b"w/") {
        return false;
    }
    if ir.starts_with(b"\"") {
        return strong_etag(slice_resp).is_some_and(|etag| etag.as_ref() == ir);
    }
    non_empty_last_modified(slice_resp).is_some_and(|lm| lm.as_ref() == ir)
}

fn has_conditional_headers(req: &RequestHeader) -> bool {
    req.headers.contains_key(header::IF_NONE_MATCH)
        || req.headers.contains_key(header::IF_MODIFIED_SINCE)
        || req.headers.contains_key(header::IF_MATCH)
        || req.headers.contains_key(header::IF_UNMODIFIED_SINCE)
}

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
    fn from_cache_info(info: &CacheInfo) -> Self {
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

    fn to_cache_info(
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
const SLICE_ATTEMPT_HOOK_PLUGINS_KEY: &str =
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

/// Stream abstraction for one opened slice subrequest, hiding Pingora's
/// `SubrequestHandle` and `HttpTask` channels from `Cache Slice` orchestration.
pub(crate) trait SliceSubrequestStream: Sized {
    fn response_header(&self) -> &ResponseHeader;
    fn meta(&self) -> SliceResponseMeta;
    async fn next_body_chunk(&mut self) -> pingora::Result<Option<Bytes>>;
    fn take_proxy_error(&mut self) -> Option<pingora::BError>;
    async fn finish_drained(self);
    fn drain(self);
    async fn abort(self);
}

/// Narrow internal seam decoupling `Cache Slice` orchestration from `&Server`
/// and `&mut Session`.
///
/// Production uses [`ServerSliceRuntime`] (Pingora subrequests + [`HttpCache`] +
/// downstream filters); unit tests plug in `FakeSliceRuntime` for deterministic
/// in-memory verification without sockets or `Server`.
pub(crate) trait SliceRuntime {
    type Sub: SliceSubrequestStream;

    fn req_header(&self) -> &RequestHeader;
    fn slice_size(&self) -> usize;

    async fn open_slice(
        &mut self,
        slice_index: u32,
        sub_range: Option<(usize, usize)>,
        force_expired: bool,
    ) -> pingora::Result<Self::Sub>;

    async fn evict_slice_slot(&mut self, slot: SliceSlot);
    async fn purge_all_slices(&mut self);

    fn record_upstream_from_meta(
        &self,
        meta: &SliceResponseMeta,
        ctx: &mut Ctx,
    );

    async fn send_downstream_header(
        &mut self,
        ctx: &mut Ctx,
        meta: &SliceResponseMeta,
        header: ResponseHeader,
        end_of_stream: bool,
    ) -> pingora::Result<()>;

    async fn write_downstream_chunk(
        &mut self,
        ctx: &mut Ctx,
        chunk: Bytes,
    ) -> pingora::Result<()>;

    async fn finish_downstream_body(
        &mut self,
        ctx: &mut Ctx,
    ) -> pingora::Result<()>;

    fn disable_keepalive(&mut self);
}

struct PingoraSliceStream {
    spec: Arc<SliceSubrequestSpec>,
    header: ResponseHeader,
    handle: SubrequestHandle,
    join: tokio::task::JoinHandle<()>,
    eos: bool,
}

impl SliceSubrequestStream for PingoraSliceStream {
    fn response_header(&self) -> &ResponseHeader {
        &self.header
    }

    fn meta(&self) -> SliceResponseMeta {
        let mut meta = self.spec.outcome.lock().clone();
        meta.slice_index = self.spec.slice_index;
        meta.slice_start = self.spec.slice_start;
        meta
    }

    async fn next_body_chunk(&mut self) -> pingora::Result<Option<Bytes>> {
        if self.eos {
            return Ok(None);
        }
        while let Some(task) = self.handle.rx.recv().await {
            match task {
                HttpTask::Header(..) | HttpTask::Trailer(_) => continue,
                HttpTask::Body(Some(data), eos)
                | HttpTask::UpgradedBody(Some(data), eos) => {
                    self.eos = eos;
                    return Ok(Some(data));
                },
                HttpTask::Body(None, eos)
                | HttpTask::UpgradedBody(None, eos) => {
                    if eos {
                        self.eos = true;
                        return Ok(None);
                    }
                },
                HttpTask::Done => {
                    self.eos = true;
                    return Ok(None);
                },
                HttpTask::Failed(err) => return Err(err),
            }
        }
        self.eos = true;
        Ok(None)
    }

    fn take_proxy_error(&mut self) -> Option<pingora::BError> {
        self.handle.subreq_proxy_error.try_recv().ok()
    }

    async fn finish_drained(mut self) {
        while !self.eos && self.handle.rx.recv().await.is_some() {}
        if let Ok(err) = self.handle.subreq_proxy_error.try_recv() {
            debug!(
                target: LOG_TARGET,
                error = %err,
                "slice subrequest completed with proxy error"
            );
        }
        drop(self.handle.tx);
        let _ = self.join.await;
    }

    fn drain(self) {
        let join = self.join;
        let drain_handle = self.handle.drain_tasks();
        tokio::spawn(async move {
            let _ = drain_handle.await;
            let _ = join.await;
        });
    }

    async fn abort(self) {
        drop(self.handle);
        let mut join = self.join;
        if tokio::time::timeout(Duration::from_secs(1), &mut join)
            .await
            .is_err()
        {
            tokio::spawn(async move {
                let _ = join.await;
            });
        }
    }
}

fn sanitize_subrequest_header(
    main_req: &RequestHeader,
    force_get: bool,
) -> RequestHeader {
    let mut req = main_req.clone();
    if force_get {
        req.set_method(Method::GET);
    }
    req.remove_header(&header::RANGE);
    req.remove_header(&header::IF_RANGE);
    req.remove_header(&header::IF_MATCH);
    req.remove_header(&header::IF_NONE_MATCH);
    req.remove_header(&header::IF_MODIFIED_SINCE);
    req.remove_header(&header::IF_UNMODIFIED_SINCE);
    req.remove_header(&header::ACCEPT_ENCODING);
    req.remove_header(&header::CONTENT_LENGTH);
    req.remove_header(&header::TRANSFER_ENCODING);
    req
}

struct SliceRequestTemplate {
    sanitized_req: RequestHeader,
    slice_cfg: CacheSliceConfig,
    cache_template: SliceCacheTemplate,
    keyspace: CacheResourceKeyspace,
    location_name: Arc<str>,
    location_instance: Arc<dyn LocationInstance>,
    upstream_name: Arc<str>,
    max_retries: Option<u8>,
    max_retry_window: Option<Duration>,
    client_ip: Option<AddrStr>,
    remote_addr: Option<AddrStr>,
    remote_port: Option<u16>,
    server_addr: Option<AddrStr>,
    server_port: Option<u16>,
    variables: Option<AHashMap<String, String>>,
    plugins: Option<Arc<[NamedPlugin]>>,
    plugin_flags: PluginChainFlags,
    attempt_hook_plugins: Option<Arc<[NamedPlugin]>>,
    started_at: Instant,
}

fn select_attempt_hook_plugins(
    server: &Server,
    ctx: &Ctx,
) -> Option<Arc<[NamedPlugin]>> {
    let plugins = ctx.plugins.as_ref()?;
    let recorded =
        ctx.get_plugin_value::<Vec<usize>>(SLICE_ATTEMPT_HOOK_PLUGINS_KEY);
    let config = server.config_manager.get_current_config();
    let selected: Vec<NamedPlugin> = plugins
        .iter()
        .enumerate()
        .filter(|(idx, (name, _))| {
            if let Some(conf) = config.plugins.get(name.as_ref()) {
                conf.get("category").and_then(|v| v.as_str())
                    == Some("credential_pool")
            } else {
                recorded.is_some_and(|indices| indices.contains(idx))
            }
        })
        .map(|(_, named)| named.clone())
        .collect();
    (!selected.is_empty()).then(|| Arc::from(selected))
}

impl SliceRequestTemplate {
    fn from_main(
        req_header: &RequestHeader,
        ctx: &Ctx,
        attempt_hook_plugins: Option<Arc<[NamedPlugin]>>,
    ) -> Option<Self> {
        let cache = ctx.cache.as_ref()?;
        let slice_cfg = cache.slice.clone()?;
        let location_instance = ctx.upstream.location_instance.clone()?;
        // Slice subrequests always fetch slices with GET so cache keys
        // never get poisoned with empty bodies from a cold HEAD request.
        let sanitized_req = sanitize_subrequest_header(req_header, true);
        let keyspace = CacheResourceKeyspace::from_ctx(ctx, &sanitized_req)?;
        Some(Self {
            sanitized_req,
            slice_cfg,
            cache_template: SliceCacheTemplate::from_cache_info(cache),
            keyspace,
            location_name: ctx.upstream.location.clone(),
            location_instance,
            upstream_name: ctx.upstream.name.clone(),
            max_retries: ctx.upstream.max_retries,
            max_retry_window: ctx.upstream.max_retry_window,
            client_ip: ctx.conn.client_ip.clone(),
            remote_addr: ctx.conn.remote_addr.clone(),
            remote_port: ctx.conn.remote_port,
            server_addr: ctx.conn.server_addr.clone(),
            server_port: ctx.conn.server_port,
            variables: ctx.features.as_ref().and_then(|f| f.variables.clone()),
            plugins: ctx.plugins.clone(),
            plugin_flags: ctx.plugin_flags,
            attempt_hook_plugins,
            started_at: ctx.timing.created_at,
        })
    }

    fn build_spec(
        &self,
        slice_index: u32,
        sub_range: Option<(usize, usize)>,
        force_expired: bool,
    ) -> Arc<SliceSubrequestSpec> {
        let slice_size = self.slice_cfg.slice_size as u64;
        let slice_start = u64::from(slice_index).saturating_mul(slice_size);
        let slice_end = slice_start.saturating_add(slice_size - 1);
        Arc::new(SliceSubrequestSpec {
            slice_index,
            slice_start,
            slice_end,
            sub_range,
            force_expired,
            req_header: self.sanitized_req.clone(),
            location_name: self.location_name.clone(),
            location_instance: self.location_instance.clone(),
            upstream_name: self.upstream_name.clone(),
            max_retries: self.max_retries,
            max_retry_window: self.max_retry_window,
            client_ip: self.client_ip.clone(),
            remote_addr: self.remote_addr.clone(),
            remote_port: self.remote_port,
            server_addr: self.server_addr.clone(),
            server_port: self.server_port,
            variables: self.variables.clone(),
            plugins: self.plugins.clone(),
            plugin_flags: self.plugin_flags,
            attempt_hook_plugins: self.attempt_hook_plugins.clone(),
            keyspace: self.keyspace.clone(),
            cache_template: self.cache_template.clone(),
            slice_cfg: self.slice_cfg.clone(),
            raw_header: Mutex::new(None),
            outcome: Mutex::new(SliceResponseMeta {
                slice_index,
                slice_start,
                ..Default::default()
            }),
        })
    }
}

async fn recv_initial_header(
    spec: &Arc<SliceSubrequestSpec>,
    handle: &mut SubrequestHandle,
) -> pingora::Result<ResponseHeader> {
    let mut wired_header = None;
    while let Some(task) = handle.rx.recv().await {
        match task {
            HttpTask::Header(hdr, _eos) => {
                if hdr.status.is_informational()
                    && hdr.status != StatusCode::SWITCHING_PROTOCOLS
                {
                    continue;
                }
                wired_header = Some(*hdr);
                break;
            },
            HttpTask::Failed(err) => return Err(err),
            HttpTask::Done => break,
            HttpTask::Body(..)
            | HttpTask::UpgradedBody(..)
            | HttpTask::Trailer(_) => {
                break;
            },
        }
    }
    if wired_header.is_none()
        && let Ok(err) = handle.subreq_proxy_error.try_recv()
    {
        return Err(err);
    }
    if let Some(raw_hdr) = spec.raw_header.lock().clone() {
        return Ok(raw_hdr);
    }
    wired_header.ok_or_else(|| {
        pingora::Error::explain(
            pingora::ErrorType::ReadError,
            "slice subrequest closed before sending response header",
        )
    })
}

fn copy_upstream_meta(
    meta: &SliceResponseMeta,
    ctx: &mut Ctx,
    started_at: Instant,
) {
    if let Some(name) = &meta.upstream_name {
        ctx.upstream.name = name.clone();
    }
    if let Some(addr) = &meta.upstream_address {
        ctx.upstream.address = addr.clone();
    }
    if let Some(status) = meta.upstream_status {
        ctx.upstream.status = Some(status);
    }
    if meta.upstream_address.is_some()
        && !matches!(
            meta.cache_phase,
            Some(CachePhase::Hit | CachePhase::StaleUpdating)
        )
    {
        ctx.timing.upstream_response = Some(
            i32::try_from(started_at.elapsed().as_millis()).unwrap_or(i32::MAX),
        );
    }
}

fn apply_slice_cache_headers(
    meta: &SliceResponseMeta,
    resp: &mut ResponseHeader,
    ctx: &mut Ctx,
) {
    if let Some(phase) = meta.cache_phase {
        if let Some(observer) =
            ctx.cache.as_mut().and_then(|c| c.observer.take())
        {
            observer.on_cache_phase(phase);
        }
        crate::cache::apply_cache_headers_from_values(
            phase.as_str(),
            meta.lookup_duration,
            meta.lock_duration,
            resp,
            ctx,
        );
    }
}

struct ServerSliceRuntime<'a> {
    server: &'a Server,
    session: &'a mut Session,
    tpl: SliceRequestTemplate,
    header_sent: bool,
}

impl<'a> ServerSliceRuntime<'a> {
    fn try_new(
        server: &'a Server,
        session: &'a mut Session,
        ctx: &mut Ctx,
    ) -> Option<Self> {
        if ctx.state.internal_subrequest || session.subrequest_spawner.is_none()
        {
            return None;
        }
        if let Some(cache) = ctx.cache.as_mut() {
            cache.settle_key_query(session.req_header());
        }
        let attempt_hook_plugins = select_attempt_hook_plugins(server, ctx);
        let tpl = SliceRequestTemplate::from_main(
            session.req_header(),
            ctx,
            attempt_hook_plugins,
        )?;
        Some(Self {
            server,
            session,
            tpl,
            header_sent: false,
        })
    }
}

impl SliceRuntime for ServerSliceRuntime<'_> {
    type Sub = PingoraSliceStream;

    fn req_header(&self) -> &RequestHeader {
        self.session.req_header()
    }

    fn slice_size(&self) -> usize {
        self.tpl.slice_cfg.slice_size
    }

    async fn open_slice(
        &mut self,
        slice_index: u32,
        sub_range: Option<(usize, usize)>,
        force_expired: bool,
    ) -> pingora::Result<Self::Sub> {
        let spawner =
            self.session.subrequest_spawner.as_ref().ok_or_else(|| {
                pingora::Error::explain(
                    pingora::ErrorType::InternalError,
                    "subrequest spawner unavailable for cache slice",
                )
            })?;
        let spec = self.tpl.build_spec(slice_index, sub_range, force_expired);
        let sub_ctx = SubrequestCtx::builder()
            .body_mode(BodyMode::NoBody)
            .user_ctx(Box::new(Arc::clone(&spec)))
            .build();
        let (prepared, mut handle) =
            spawner.create_subrequest(self.session.as_downstream(), sub_ctx);
        let join = tokio::spawn(prepared.run());
        match recv_initial_header(&spec, &mut handle).await {
            Ok(header) => Ok(PingoraSliceStream {
                spec,
                header,
                handle,
                join,
                eos: false,
            }),
            Err(err) => {
                let drain_handle = handle.drain_tasks();
                tokio::spawn(async move {
                    let _ = drain_handle.await;
                    let _ = join.await;
                });
                Err(err)
            },
        }
    }

    async fn evict_slice_slot(&mut self, slot: SliceSlot) {
        if let Some(http_cache) = self
            .tpl
            .slice_cfg
            .storage
            .as_any()
            .downcast_ref::<HttpCache>()
        {
            let _ =
                http_cache.remove_slice_slot(&self.tpl.keyspace, slot).await;
        }
    }

    async fn purge_all_slices(&mut self) {
        if let Some(http_cache) = self
            .tpl
            .slice_cfg
            .storage
            .as_any()
            .downcast_ref::<HttpCache>()
        {
            let _ = http_cache.purge_slices(&self.tpl.keyspace).await;
        }
    }

    fn record_upstream_from_meta(
        &self,
        meta: &SliceResponseMeta,
        ctx: &mut Ctx,
    ) {
        copy_upstream_meta(meta, ctx, self.tpl.started_at);
    }

    async fn send_downstream_header(
        &mut self,
        ctx: &mut Ctx,
        meta: &SliceResponseMeta,
        mut header: ResponseHeader,
        end_of_stream: bool,
    ) -> pingora::Result<()> {
        copy_upstream_meta(meta, ctx, self.tpl.started_at);
        apply_slice_cache_headers(meta, &mut header, ctx);
        self.server
            .response_filter(self.session, &mut header, ctx)
            .await?;
        self.header_sent = true;
        self.session
            .write_response_header(Box::new(header), end_of_stream)
            .await
            .map_err(|e| e.into_down())?;
        if end_of_stream {
            self.session
                .as_mut()
                .finish_body()
                .await
                .map_err(|e| e.into_down())?;
        }
        Ok(())
    }

    async fn write_downstream_chunk(
        &mut self,
        ctx: &mut Ctx,
        chunk: Bytes,
    ) -> pingora::Result<()> {
        let mut opt = Some(chunk);
        if let Some(delay) = self.server.response_body_filter(
            self.session,
            &mut opt,
            false,
            ctx,
        )? {
            tokio::time::sleep(delay).await;
        }
        if opt.as_ref().is_some_and(|b| !b.is_empty()) {
            self.session
                .write_response_body(opt, false)
                .await
                .map_err(|e| e.into_down())?;
        }
        Ok(())
    }

    async fn finish_downstream_body(
        &mut self,
        ctx: &mut Ctx,
    ) -> pingora::Result<()> {
        let mut end_chunk = None;
        if let Some(delay) = self.server.response_body_filter(
            self.session,
            &mut end_chunk,
            true,
            ctx,
        )? {
            tokio::time::sleep(delay).await;
        }
        self.session
            .write_response_body(end_chunk, true)
            .await
            .map_err(|e| e.into_down())?;
        self.session
            .as_mut()
            .finish_body()
            .await
            .map_err(|e| e.into_down())?;
        Ok(())
    }

    fn disable_keepalive(&mut self) {
        self.session.set_keepalive(None);
    }
}

fn build_candidate_200_header(
    slice_resp: &ResponseHeader,
    total_len: u64,
) -> pingora::Result<ResponseHeader> {
    let mut hdr = slice_resp.clone();
    hdr.set_status(StatusCode::OK)?;
    hdr.remove_header(&header::CONTENT_RANGE);
    hdr.remove_header(&header::TRANSFER_ENCODING);
    let _ = hdr.insert_header(header::ACCEPT_RANGES, "bytes");
    let _ = hdr.insert_header(header::CONTENT_LENGTH, total_len.to_string());
    Ok(hdr)
}

fn build_downstream_slice_response_header(
    slice_resp: &ResponseHeader,
    resolved: Option<(u64, u64)>,
    total_len: u64,
) -> pingora::Result<ResponseHeader> {
    let mut hdr = slice_resp.clone();
    hdr.remove_header(&header::TRANSFER_ENCODING);
    if let Some((start, end)) = resolved {
        hdr.set_status(StatusCode::PARTIAL_CONTENT)?;
        hdr.remove_header(&header::ACCEPT_RANGES);
        let _ = hdr.insert_header(
            header::CONTENT_RANGE,
            format!("bytes {start}-{end}/{total_len}"),
        );
        let _ = hdr.insert_header(
            header::CONTENT_LENGTH,
            (end - start + 1).to_string(),
        );
    } else {
        hdr.set_status(StatusCode::OK)?;
        hdr.remove_header(&header::CONTENT_RANGE);
        let _ = hdr.insert_header(header::ACCEPT_RANGES, "bytes");
        let _ =
            hdr.insert_header(header::CONTENT_LENGTH, total_len.to_string());
    }
    Ok(hdr)
}

fn build_416_header(
    base: &ResponseHeader,
    total_len: u64,
) -> pingora::Result<ResponseHeader> {
    let mut hdr = base.clone();
    hdr.set_status(StatusCode::RANGE_NOT_SATISFIABLE)?;
    hdr.remove_header(&header::ACCEPT_RANGES);
    hdr.remove_header(&header::CONTENT_TYPE);
    hdr.remove_header(&header::CONTENT_ENCODING);
    hdr.remove_header(&header::TRANSFER_ENCODING);
    let _ = hdr.insert_header(header::CONTENT_LENGTH, "0");
    let _ = hdr
        .insert_header(header::CONTENT_RANGE, format!("bytes */{total_len}"));
    Ok(hdr)
}

fn trim_slice_chunk(
    chunk: Bytes,
    cursor: u64,
    want_start: u64,
    want_end: u64,
) -> Option<Bytes> {
    if chunk.is_empty() {
        return None;
    }
    let chunk_end = cursor.saturating_add(chunk.len() as u64);
    if chunk_end <= want_start || cursor >= want_end {
        return None;
    }
    let cut_start = usize::try_from(want_start.saturating_sub(cursor))
        .unwrap_or(usize::MAX);
    let cut_end = usize::try_from(want_end.saturating_sub(cursor))
        .unwrap_or(chunk.len())
        .min(chunk.len());
    if cut_start >= cut_end {
        return None;
    }
    Some(chunk.slice(cut_start..cut_end))
}

/// Streams a single already-opened slice `[want_start..want_end)` downstream.
async fn stream_open_slice_body<R: SliceRuntime>(
    rt: &mut R,
    ctx: &mut Ctx,
    mut sub: R::Sub,
    want_start: u64,
    want_end: u64,
    pre_trimmed: bool,
) -> pingora::Result<()> {
    let expected = want_end.saturating_sub(want_start);
    let mut cursor = if pre_trimmed { want_start } else { 0 };
    let mut sent = 0u64;

    loop {
        let data = match sub.next_body_chunk().await {
            Ok(Some(data)) => data,
            Ok(None) => break,
            Err(err) => {
                sub.drain();
                rt.disable_keepalive();
                return Err(err);
            },
        };
        let len = data.len() as u64;
        if let Some(piece) =
            trim_slice_chunk(data, cursor, want_start, want_end)
        {
            sent = sent.saturating_add(piece.len() as u64);
            if let Err(err) = rt.write_downstream_chunk(ctx, piece).await {
                sub.drain();
                rt.disable_keepalive();
                return Err(err);
            }
        }
        cursor = cursor.saturating_add(len);
    }

    if sent < expected {
        let proxy_err = sub.take_proxy_error();
        sub.drain();
        rt.disable_keepalive();
        return Err(proxy_err.unwrap_or_else(|| {
            pingora::Error::explain(
                pingora::ErrorType::ReadError,
                format!(
                    "upstream slice truncated: expected {expected} bytes, sent {sent}"
                ),
            )
        }));
    }

    sub.finish_drained().await;
    Ok(())
}

fn response_indicates_origin_change(resp: &ResponseHeader) -> bool {
    matches!(
        resp.status,
        StatusCode::OK
            | StatusCode::PARTIAL_CONTENT
            | StatusCode::RANGE_NOT_SATISFIABLE
    )
}

async fn open_validated_slice_with_retry<R: SliceRuntime>(
    rt: &mut R,
    expected: &SliceValidator,
    slice_index: u32,
    sub_range: Option<(usize, usize)>,
) -> pingora::Result<R::Sub> {
    let slice_size = rt.slice_size();
    let first = rt.open_slice(slice_index, sub_range, false).await?;
    let first_meta = first.meta();
    let valid_first = SliceValidator::from_slice_response(
        first.response_header(),
        first_meta.slice_start,
        slice_size,
    )
    .is_some_and(|(v, _, _)| v.matches(expected));
    if valid_first {
        return Ok(first);
    }

    let mut origin_changed =
        response_indicates_origin_change(first.response_header());
    let mut final_status = first.response_header().status;
    first.drain();
    if first_meta.stale_cache_evictable {
        if let Some(slot) =
            SliceSlot::aligned_segment(slice_size as u64, slice_index)
        {
            rt.evict_slice_slot(slot).await;
        }
        let retry = rt.open_slice(slice_index, sub_range, true).await?;
        let retry_meta = retry.meta();
        let valid_retry = SliceValidator::from_slice_response(
            retry.response_header(),
            retry_meta.slice_start,
            slice_size,
        )
        .is_some_and(|(v, _, _)| v.matches(expected));
        if valid_retry {
            return Ok(retry);
        }
        origin_changed =
            response_indicates_origin_change(retry.response_header());
        final_status = retry.response_header().status;
        retry.drain();
    }

    rt.disable_keepalive();
    if origin_changed {
        rt.purge_all_slices().await;
        return Err(pingora::Error::explain(
            pingora::ErrorType::ReadError,
            "upstream slice validator changed mid-transfer",
        ));
    }
    Err(pingora::Error::explain(
        pingora::ErrorType::ReadError,
        format!("unexpected upstream slice status {}", final_status.as_u16()),
    ))
}

#[allow(clippy::too_many_arguments)]
async fn stream_slice_plan<R: SliceRuntime>(
    rt: &mut R,
    ctx: &mut Ctx,
    expected: &SliceValidator,
    initial_sub: Option<R::Sub>,
    req_start: u64,
    req_end: u64,
) -> pingora::Result<()> {
    let slice_size = rt.slice_size() as u64;
    let (first_idx, last_idx) =
        match validate_slice_range(req_start, req_end, slice_size) {
            Ok(bounds) => bounds,
            Err(err) => {
                if let Some(sub) = initial_sub {
                    sub.drain();
                }
                rt.disable_keepalive();
                return Err(err);
            },
        };

    let mut pending_initial = match initial_sub {
        Some(sub) if sub.meta().slice_index == first_idx => Some(sub),
        Some(sub) => {
            sub.drain();
            None
        },
        None => None,
    };

    for idx in first_idx..=last_idx {
        let slice_start = u64::from(idx).saturating_mul(slice_size);
        let slice_end = slice_start
            .saturating_add(slice_size - 1)
            .min(expected.total_len - 1);
        let slice_len = slice_end - slice_start + 1;
        let want_start = req_start.saturating_sub(slice_start).min(slice_len);
        let want_end = (req_end - slice_start + 1).min(slice_len);

        let (sub, pre_trimmed) = match pending_initial.take() {
            Some(sub) => (sub, false),
            None => {
                let needs_sub = want_start > 0 || want_end < slice_len;
                let sub_range = needs_sub
                    .then_some((want_start as usize, want_end as usize));
                let sub = open_validated_slice_with_retry(
                    rt, expected, idx, sub_range,
                )
                .await?;
                let meta = sub.meta();
                rt.record_upstream_from_meta(&meta, ctx);
                let actual_trimmed = meta.sub_range_applied;
                (sub, actual_trimmed)
            },
        };

        stream_open_slice_body(rt, ctx, sub, want_start, want_end, pre_trimmed)
            .await?;
    }

    rt.finish_downstream_body(ctx).await
}

async fn forward_non_206_response<R: SliceRuntime>(
    rt: &mut R,
    ctx: &mut Ctx,
    sub: R::Sub,
) -> pingora::Result<SliceAction> {
    let mut hdr = sub.response_header().clone();
    let meta = sub.meta();
    rt.record_upstream_from_meta(&meta, ctx);
    let is_head = rt.req_header().method == Method::HEAD;

    let (body_range, header_only) = if hdr.status == StatusCode::OK {
        if not_modified_filter(rt.req_header(), &hdr) {
            to_304(&mut hdr);
            (RangeType::None, true)
        } else {
            let rt_range =
                range_header_filter(rt.req_header(), &mut hdr, Some(200));
            let invalid = matches!(rt_range, RangeType::Invalid);
            (rt_range, is_head || invalid)
        }
    } else {
        (
            RangeType::None,
            is_head || matches!(hdr.status.as_u16(), 204 | 304),
        )
    };

    if matches!(body_range, RangeType::Multi(_)) {
        sub.abort().await;
        return Ok(SliceAction::FallbackUncached);
    }

    if let Err(err) = rt
        .send_downstream_header(ctx, &meta, hdr, header_only)
        .await
    {
        sub.drain();
        return Err(err);
    }
    if header_only {
        sub.abort().await;
        return Ok(SliceAction::Handled);
    }

    stream_non_206_body(rt, ctx, sub, body_range).await?;
    Ok(SliceAction::Handled)
}

fn filter_single_range_chunk(
    range: Option<&Range<usize>>,
    cursor: usize,
    data: Bytes,
) -> Option<Bytes> {
    let Some(r) = range else {
        return (!data.is_empty()).then_some(data);
    };
    let data_end = cursor.saturating_add(data.len());
    if data_end <= r.start || cursor >= r.end {
        return None;
    }
    let start = r.start.saturating_sub(cursor);
    let end = data.len().min(r.end - cursor);
    (start < end).then(|| data.slice(start..end))
}

async fn stream_non_206_body<R: SliceRuntime>(
    rt: &mut R,
    ctx: &mut Ctx,
    mut sub: R::Sub,
    body_range: RangeType,
) -> pingora::Result<()> {
    let single_range = match body_range {
        RangeType::Single(r) => Some(r),
        _ => None,
    };
    let mut cursor = 0usize;

    loop {
        let data = match sub.next_body_chunk().await {
            Ok(Some(data)) => data,
            Ok(None) => break,
            Err(err) => {
                sub.drain();
                rt.disable_keepalive();
                return Err(err);
            },
        };
        let len = data.len();
        if let Some(piece) =
            filter_single_range_chunk(single_range.as_ref(), cursor, data)
            && let Err(err) = rt.write_downstream_chunk(ctx, piece).await
        {
            sub.drain();
            rt.disable_keepalive();
            return Err(err);
        }
        cursor = cursor.saturating_add(len);
    }

    if let Some(err) = sub.take_proxy_error() {
        sub.drain();
        rt.disable_keepalive();
        return Err(err);
    }

    sub.finish_drained().await;
    rt.finish_downstream_body(ctx).await
}

async fn handle_validated_206_probe<R: SliceRuntime>(
    rt: &mut R,
    ctx: &mut Ctx,
    sub: R::Sub,
    validator: SliceValidator,
    client_range: ClientByteRange,
) -> pingora::Result<SliceAction> {
    let meta = sub.meta();
    rt.record_upstream_from_meta(&meta, ctx);
    let total_len = validator.total_len;
    let mut candidate_200 =
        match build_candidate_200_header(sub.response_header(), total_len) {
            Ok(hdr) => hdr,
            Err(err) => {
                sub.drain();
                return Err(err);
            },
        };
    if not_modified_filter(rt.req_header(), &candidate_200) {
        to_304(&mut candidate_200);
        sub.drain();
        rt.send_downstream_header(ctx, &meta, candidate_200, true)
            .await?;
        return Ok(SliceAction::Handled);
    }

    let effective_range =
        if if_range_matches(rt.req_header(), sub.response_header()) {
            client_range
        } else {
            ClientByteRange::None
        };

    let resolved = match effective_range.resolve(total_len) {
        Ok(resolved) => resolved,
        Err(()) => {
            let hdr_416 =
                match build_416_header(sub.response_header(), total_len) {
                    Ok(hdr) => hdr,
                    Err(err) => {
                        sub.drain();
                        return Err(err);
                    },
                };
            sub.drain();
            rt.send_downstream_header(ctx, &meta, hdr_416, true).await?;
            return Ok(SliceAction::Handled);
        },
    };

    let (req_start, req_end) = resolved.unwrap_or((0, total_len - 1));
    if let Err(err) =
        validate_slice_range(req_start, req_end, rt.slice_size() as u64)
    {
        sub.drain();
        return Err(err);
    }
    let down_hdr = match build_downstream_slice_response_header(
        sub.response_header(),
        resolved,
        total_len,
    ) {
        Ok(hdr) => hdr,
        Err(err) => {
            sub.drain();
            return Err(err);
        },
    };
    let is_head = rt.req_header().method == Method::HEAD;
    if let Err(err) = rt
        .send_downstream_header(ctx, &meta, down_hdr, is_head)
        .await
    {
        sub.drain();
        return Err(err);
    }
    if is_head {
        sub.drain();
        return Ok(SliceAction::Handled);
    }

    stream_slice_plan(rt, ctx, &validator, Some(sub), req_start, req_end)
        .await?;
    Ok(SliceAction::Handled)
}

enum Probe416Outcome<S> {
    Handled(SliceAction),
    Reprobed(S),
}

async fn handle_416_probe<R: SliceRuntime>(
    rt: &mut R,
    ctx: &mut Ctx,
    sub: R::Sub,
    total_len: u64,
    client_range: ClientByteRange,
) -> pingora::Result<Probe416Outcome<R::Sub>> {
    let meta = sub.meta();
    rt.record_upstream_from_meta(&meta, ctx);
    let has_if_range = rt.req_header().headers.contains_key(header::IF_RANGE);
    if total_len == 0
        && (matches!(client_range, ClientByteRange::None) || has_if_range)
    {
        sub.abort().await;
        return Ok(Probe416Outcome::Handled(SliceAction::FallbackUncached));
    }
    if client_range.resolve(total_len).is_err() {
        let hdr_416 = build_416_header(sub.response_header(), total_len)?;
        sub.abort().await;
        rt.send_downstream_header(ctx, &meta, hdr_416, true).await?;
        return Ok(Probe416Outcome::Handled(SliceAction::Handled));
    }
    // Origin size grew or shifted past `initial_idx`: re-probe slice 0.
    sub.abort().await;
    let reprobed = rt.open_slice(0, None, false).await?;
    Ok(Probe416Outcome::Reprobed(reprobed))
}

/// Core `Cache Slice` orchestrator decoupled from `&Server` and `&mut Session`
/// via [`SliceRuntime`], directly exercised by both production proxying and
/// deterministic in-memory unit tests.
pub(crate) async fn execute_cache_slices<R: SliceRuntime>(
    rt: &mut R,
    ctx: &mut Ctx,
) -> pingora::Result<SliceAction> {
    let slice_size = rt.slice_size();
    let Ok(slice_size_u64) = u64::try_from(slice_size) else {
        return Ok(SliceAction::FallbackUncached);
    };
    if ctx.state.internal_subrequest || slice_size_u64 == 0 {
        return Ok(SliceAction::FallbackUncached);
    }

    let client_range = ClientByteRange::parse(rt.req_header());
    let initial_idx = if rt.req_header().headers.contains_key(header::IF_RANGE)
        || has_conditional_headers(rt.req_header())
    {
        0
    } else {
        client_range.initial_slice_index(slice_size_u64)
    };

    let mut sub = rt.open_slice(initial_idx, None, false).await?;

    if sub.response_header().status == StatusCode::RANGE_NOT_SATISFIABLE
        && let Some(ParsedContentRange::Unsatisfied { total_len }) =
            ParsedContentRange::parse(sub.response_header())
    {
        sub = match handle_416_probe(rt, ctx, sub, total_len, client_range)
            .await?
        {
            Probe416Outcome::Handled(action) => return Ok(action),
            Probe416Outcome::Reprobed(next) => next,
        };
    }

    if sub.response_header().status == StatusCode::PARTIAL_CONTENT {
        let meta = sub.meta();
        if let Some((validator, _, _)) = SliceValidator::from_slice_response(
            sub.response_header(),
            meta.slice_start,
            slice_size,
        ) {
            return handle_validated_206_probe(
                rt,
                ctx,
                sub,
                validator,
                client_range,
            )
            .await;
        }
        // Unvalidated or compressed 206: never cache or stitch partial guesses.
        sub.drain();
        return Ok(SliceAction::FallbackUncached);
    }

    forward_non_206_response(rt, ctx, sub).await
}

/// Orchestrates byte-range slice fetching, caching, cross-slice validation, and
/// sequential response stitching when the `cache` plugin enabled `slice_size`.
pub(crate) async fn serve_cache_slices(
    server: &Server,
    session: &mut Session,
    ctx: &mut Ctx,
) -> pingora::Result<SliceAction> {
    let Some(mut rt) = ServerSliceRuntime::try_new(server, session, ctx) else {
        return Ok(SliceAction::FallbackUncached);
    };
    let res = execute_cache_slices(&mut rt, ctx).await;
    if res.is_err() && rt.header_sent {
        rt.disable_keepalive();
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use pingap_cache::{ResourcePurgeSpec, new_cache_backend};
    use pingap_certificate::{DynamicCertificates, TlsCertificate};
    use pingap_config::{PingapConfig, new_file_config_manager};
    use pingap_core::{
        CacheTargetUri, HttpResponse, Plugin, PluginProvider, PluginStep,
        RequestPluginResult, VariantSpec,
    };
    use pingap_location::{Location, LocationProvider, LocationStats};
    use pingap_upstream::{Upstream, UpstreamProvider};
    use pingora::apps::{HttpServerOptions, ServerApp};
    use pingora::cache::key::CacheHashKey;
    use pingora::cache::lock::{CacheKeyLock, CacheLock};
    use pingora::protocols::GetSocketDigest;
    use pingora::protocols::l4::stream::Stream as L4Stream;
    use pingora::proxy::http_proxy;
    use pingora::server::configuration;
    use pretty_assertions::assert_eq;
    use std::borrow::Cow;
    use std::collections::HashMap;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_client_byte_range_parse_and_resolve() {
        let mut req = RequestHeader::build("GET", b"/file", None).unwrap();
        assert_eq!(ClientByteRange::None, ClientByteRange::parse(&req));

        req.insert_header("Range", "items=0-5").unwrap();
        assert_eq!(ClientByteRange::None, ClientByteRange::parse(&req));

        req.insert_header("Range", "bytes=0-3, 5-7").unwrap();
        assert_eq!(
            ClientByteRange::Unsatisfiable,
            ClientByteRange::parse(&req)
        );

        req.insert_header("Range", "bytes=5-2").unwrap();
        assert_eq!(
            ClientByteRange::Unsatisfiable,
            ClientByteRange::parse(&req)
        );

        req.insert_header("Range", "bytes=-0").unwrap();
        assert_eq!(
            ClientByteRange::Unsatisfiable,
            ClientByteRange::parse(&req)
        );

        req.insert_header("Range", "bytes=2-99").unwrap();
        assert_eq!(
            ClientByteRange::FromTo(2, 99),
            ClientByteRange::parse(&req)
        );
        assert_eq!(
            Ok(Some((2, 9))),
            ClientByteRange::FromTo(2, 99).resolve(10)
        );
        assert_eq!(Err(()), ClientByteRange::FromTo(10, 12).resolve(10));
        assert_eq!(Err(()), ClientByteRange::FromTo(0, 0).resolve(0));

        req.insert_header("Range", "bytes=7-").unwrap();
        assert_eq!(ClientByteRange::From(7), ClientByteRange::parse(&req));
        assert_eq!(Ok(Some((7, 9))), ClientByteRange::From(7).resolve(10));
        assert_eq!(Err(()), ClientByteRange::From(10).resolve(10));

        req.insert_header("Range", "bytes=-4").unwrap();
        assert_eq!(ClientByteRange::Suffix(4), ClientByteRange::parse(&req));
        assert_eq!(Ok(Some((6, 9))), ClientByteRange::Suffix(4).resolve(10));
        assert_eq!(Ok(Some((0, 9))), ClientByteRange::Suffix(50).resolve(10));
        assert_eq!(Err(()), ClientByteRange::Suffix(4).resolve(0));
    }

    #[test]
    fn test_parsed_content_range_and_slice_validator() {
        let mut resp = ResponseHeader::build(206, None).unwrap();
        resp.insert_header("Content-Range", "bytes 4-7/10").unwrap();
        assert_eq!(
            Some(ParsedContentRange::Bytes {
                start: 4,
                end: 7,
                total_len: 10,
            }),
            ParsedContentRange::parse(&resp)
        );

        resp.insert_header("Content-Range", "bytes */0").unwrap();
        assert_eq!(
            Some(ParsedContentRange::Unsatisfied { total_len: 0 }),
            ParsedContentRange::parse(&resp)
        );

        // Weak ETag alone is rejected; adding Last-Modified permits validation via Last-Modified.
        let mut resp = ResponseHeader::build(206, None).unwrap();
        resp.insert_header("Content-Range", "bytes 0-3/10").unwrap();
        resp.insert_header("Content-Length", "4").unwrap();
        resp.insert_header("ETag", r#"W/"weak""#).unwrap();
        assert!(SliceValidator::from_slice_response(&resp, 0, 4).is_none());

        resp.insert_header("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT")
            .unwrap();
        let (v_lm, s, e) =
            SliceValidator::from_slice_response(&resp, 0, 4).unwrap();
        assert_eq!((0, 3), (s, e));
        assert_eq!(None, v_lm.etag);
        assert!(v_lm.last_modified.is_some());

        // Strong ETag validates; non-identity Content-Encoding or mismatched length is rejected.
        let mut resp_strong = ResponseHeader::build(206, None).unwrap();
        resp_strong
            .insert_header("Content-Range", "bytes 8-9/10")
            .unwrap();
        resp_strong.insert_header("Content-Length", "2").unwrap();
        resp_strong.insert_header("ETag", r#""abc""#).unwrap();
        let (v_etag, s, e) =
            SliceValidator::from_slice_response(&resp_strong, 8, 4).unwrap();
        assert_eq!((8, 9), (s, e));
        assert!(!v_etag.matches(&v_lm));

        resp_strong
            .insert_header("Content-Encoding", "gzip")
            .unwrap();
        assert!(
            SliceValidator::from_slice_response(&resp_strong, 8, 4).is_none()
        );
    }

    #[test]
    fn test_if_range_and_chunk_trimming() {
        let mut slice_resp = ResponseHeader::build(206, None).unwrap();
        slice_resp.insert_header("ETag", r#""strong-1""#).unwrap();
        slice_resp
            .insert_header("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT")
            .unwrap();

        let mut req = RequestHeader::build("GET", b"/f", None).unwrap();
        assert!(if_range_matches(&req, &slice_resp));

        req.insert_header("If-Range", r#""strong-1""#).unwrap();
        assert!(if_range_matches(&req, &slice_resp));

        req.insert_header("If-Range", r#""strong-2""#).unwrap();
        assert!(!if_range_matches(&req, &slice_resp));

        req.insert_header("If-Range", r#"W/"strong-1""#).unwrap();
        assert!(!if_range_matches(&req, &slice_resp));

        req.insert_header("If-Range", "Wed, 21 Oct 2015 07:28:00 GMT")
            .unwrap();
        assert!(if_range_matches(&req, &slice_resp));

        let trimmed =
            trim_slice_chunk(Bytes::from_static(b"0123456789"), 2, 4, 8);
        assert_eq!(Some(Bytes::from_static(b"2345")), trimmed);
        assert_eq!(
            Some(Bytes::from_static(b"cd")),
            filter_single_range_chunk(
                Some(&(2..4)),
                0,
                Bytes::from_static(b"abcdef"),
            )
        );
    }

    #[derive(Clone, Debug)]
    struct RecordedOriginReq {
        method: String,
        target: String,
        headers: HashMap<String, String>,
    }

    #[derive(Clone)]
    enum OriginBehavior {
        Ranged {
            payload: Bytes,
            etag: Option<String>,
            last_modified: Option<String>,
            cache_control: Option<String>,
            cache_tag: Option<String>,
            rotate_after_slice0: Option<(Bytes, String)>,
        },
        RangedWithContentType {
            payload: Bytes,
            etag: Option<String>,
            last_modified: Option<String>,
            content_type: String,
        },
        RangedRotateLm {
            payload: Bytes,
            last_modified: String,
            cache_control: Option<String>,
            next_after_slice0: Option<(Bytes, String)>,
        },
        GrowOnReprobe {
            initial_416_total: usize,
            trigger_range: String,
            next_payload: Bytes,
            next_etag: String,
        },
        FixedStatus {
            status: u16,
            reason: &'static str,
            body: Bytes,
        },
        Compressed206 {
            slice_body: Bytes,
            range_body: Bytes,
            full_body: Bytes,
            etag: String,
        },
        TruncateSlice0 {
            payload: Bytes,
            etag: String,
            send_bytes: usize,
        },
        Force200 {
            payload: Bytes,
            etag: Option<String>,
        },
        Unvalidated206 {
            payload: Bytes,
            weak_etag: Option<String>,
        },
    }

    type OriginOverrideFn =
        Box<dyn FnMut(&RecordedOriginReq) -> Option<Vec<u8>> + Send + Sync>;

    struct MockOrigin {
        behavior: Mutex<OriginBehavior>,
        requests: Mutex<Vec<RecordedOriginReq>>,
        custom_override: Mutex<Option<OriginOverrideFn>>,
    }

    impl MockOrigin {
        fn new_ranged(payload: &[u8], etag: &str) -> Arc<Self> {
            Arc::new(Self {
                behavior: Mutex::new(OriginBehavior::Ranged {
                    payload: Bytes::copy_from_slice(payload),
                    etag: Some(etag.to_string()),
                    last_modified: Some(
                        "Wed, 21 Oct 2015 07:28:00 GMT".to_string(),
                    ),
                    cache_control: Some("max-age=60".to_string()),
                    cache_tag: None,
                    rotate_after_slice0: None,
                }),
                requests: Mutex::new(Vec::new()),
                custom_override: Mutex::new(None),
            })
        }

        fn set_behavior(&self, next: OriginBehavior) {
            *self.behavior.lock() = next;
        }

        fn set_custom_override(&self, handler: Option<OriginOverrideFn>) {
            *self.custom_override.lock() = handler;
        }

        fn take_requests(&self) -> Vec<RecordedOriginReq> {
            std::mem::take(&mut *self.requests.lock())
        }

        fn build_response(&self, req: &RecordedOriginReq) -> Vec<u8> {
            if let Some(handler) = self.custom_override.lock().as_mut()
                && let Some(resp) = handler(req)
            {
                return resp;
            }
            let range = req.headers.get("range").map(String::as_str);
            let mut state = self.behavior.lock();
            match &mut *state {
                OriginBehavior::Ranged {
                    payload,
                    etag,
                    last_modified,
                    cache_control,
                    cache_tag,
                    rotate_after_slice0,
                } => {
                    let out = format_ranged_response(
                        payload,
                        range,
                        etag.as_deref(),
                        last_modified.as_deref(),
                        cache_control.as_deref(),
                        cache_tag.as_deref(),
                        None,
                        req.method == "HEAD",
                    );
                    if range == Some("bytes=0-3")
                        && let Some((next_payload, next_etag)) =
                            rotate_after_slice0.take()
                    {
                        *payload = next_payload;
                        *etag = Some(next_etag);
                    }
                    out
                },
                OriginBehavior::RangedWithContentType {
                    payload,
                    etag,
                    last_modified,
                    content_type,
                } => format_ranged_response(
                    payload,
                    range,
                    etag.as_deref(),
                    last_modified.as_deref(),
                    Some("max-age=60"),
                    None,
                    Some(content_type.as_str()),
                    req.method == "HEAD",
                ),
                OriginBehavior::RangedRotateLm {
                    payload,
                    last_modified,
                    cache_control,
                    next_after_slice0,
                } => {
                    let out = format_ranged_response(
                        payload,
                        range,
                        None,
                        Some(last_modified.as_str()),
                        cache_control.as_deref(),
                        None,
                        None,
                        req.method == "HEAD",
                    );
                    if range == Some("bytes=0-3")
                        && let Some((next_payload, next_lm)) =
                            next_after_slice0.take()
                    {
                        *payload = next_payload;
                        *last_modified = next_lm;
                    }
                    out
                },
                OriginBehavior::GrowOnReprobe {
                    initial_416_total,
                    trigger_range,
                    next_payload,
                    next_etag,
                } => {
                    if range == Some(trigger_range.as_str()) {
                        let out = format!(
                            "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{initial_416_total}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .into_bytes();
                        let payload = next_payload.clone();
                        let etag = next_etag.clone();
                        *state = OriginBehavior::Ranged {
                            payload,
                            etag: Some(etag),
                            last_modified: None,
                            cache_control: Some("max-age=60".to_string()),
                            cache_tag: None,
                            rotate_after_slice0: None,
                        };
                        out
                    } else {
                        format_ranged_response(
                            next_payload,
                            range,
                            Some(next_etag.as_str()),
                            None,
                            Some("max-age=60"),
                            None,
                            None,
                            req.method == "HEAD",
                        )
                    }
                },
                OriginBehavior::FixedStatus {
                    status,
                    reason,
                    body,
                } => {
                    let head = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nCache-Control: max-age=60\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let mut out = head.into_bytes();
                    if req.method != "HEAD" {
                        out.extend_from_slice(body);
                    }
                    out
                },
                OriginBehavior::Compressed206 {
                    slice_body,
                    range_body,
                    full_body,
                    etag,
                } => {
                    let is_head = req.method == "HEAD";
                    if range == Some("bytes=0-3") {
                        let mut head = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-3/10\r\nContent-Length: {}\r\nContent-Encoding: gzip\r\nConnection: close\r\n",
                            slice_body.len()
                        );
                        append_common_headers(
                            &mut head,
                            Some(etag.as_str()),
                            None,
                            Some("max-age=60"),
                            None,
                            None,
                        );
                        head.push_str("\r\n");
                        let mut out = head.into_bytes();
                        if !is_head {
                            out.extend_from_slice(slice_body);
                        }
                        out
                    } else if let Ok(Some((start, end))) =
                        parse_single_range_header(range, 10)
                    {
                        let mut head = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/10\r\nContent-Length: {}\r\nContent-Encoding: gzip\r\nConnection: close\r\n",
                            range_body.len()
                        );
                        append_common_headers(
                            &mut head,
                            Some(etag.as_str()),
                            None,
                            Some("max-age=60"),
                            None,
                            None,
                        );
                        head.push_str("\r\n");
                        let mut out = head.into_bytes();
                        if !is_head {
                            out.extend_from_slice(range_body);
                        }
                        out
                    } else {
                        let mut head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Encoding: gzip\r\nConnection: close\r\n",
                            full_body.len()
                        );
                        append_common_headers(
                            &mut head,
                            Some(etag.as_str()),
                            None,
                            Some("max-age=60"),
                            None,
                            None,
                        );
                        head.push_str("\r\n");
                        let mut out = head.into_bytes();
                        if !is_head {
                            out.extend_from_slice(full_body);
                        }
                        out
                    }
                },
                OriginBehavior::TruncateSlice0 {
                    payload,
                    etag,
                    send_bytes,
                } => {
                    if range == Some("bytes=0-3") {
                        let end = 3.min(payload.len().saturating_sub(1));
                        let declared_len = end + 1;
                        let actual = (*send_bytes).min(declared_len);
                        let mut head = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-{end}/{}\r\nContent-Length: {declared_len}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n",
                            payload.len()
                        );
                        append_common_headers(
                            &mut head,
                            Some(etag.as_str()),
                            None,
                            Some("max-age=60"),
                            None,
                            None,
                        );
                        head.push_str("\r\n");
                        let mut out = head.into_bytes();
                        if req.method != "HEAD" {
                            out.extend_from_slice(&payload[..actual]);
                        }
                        out
                    } else {
                        format_ranged_response(
                            payload,
                            range,
                            Some(etag.as_str()),
                            None,
                            Some("max-age=60"),
                            None,
                            None,
                            req.method == "HEAD",
                        )
                    }
                },
                OriginBehavior::Force200 { payload, etag } => {
                    format_full_200_response(
                        payload,
                        etag.as_deref(),
                        req.method == "HEAD",
                    )
                },
                OriginBehavior::Unvalidated206 { payload, weak_etag } => {
                    if let Some(raw_range) = range
                        && raw_range.starts_with("bytes=0-")
                    {
                        let end = (3).min(payload.len().saturating_sub(1));
                        let mut head = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-{end}/{}\r\nContent-Length: {}\r\nCache-Control: max-age=60\r\nConnection: close\r\n",
                            payload.len(),
                            end + 1
                        );
                        if let Some(we) = weak_etag {
                            head.push_str(&format!("ETag: {we}\r\n"));
                        }
                        head.push_str("\r\n");
                        let mut bytes = head.into_bytes();
                        if req.method != "HEAD" {
                            bytes.extend_from_slice(&payload[..=end]);
                        }
                        return bytes;
                    }
                    format_full_200_response(
                        payload,
                        weak_etag.as_deref(),
                        req.method == "HEAD",
                    )
                },
            }
        }
    }

    fn parse_single_range_header(
        range: Option<&str>,
        total: usize,
    ) -> Result<Option<(usize, usize)>, ()> {
        let Some(raw) = range else {
            return Ok(None);
        };
        let Some(spec) = raw.strip_prefix("bytes=") else {
            return Ok(None);
        };
        let Some((l, r)) = spec.split_once('-') else {
            return Err(());
        };
        if total == 0 {
            return Err(());
        }
        let start = l.parse::<usize>().map_err(|_| ())?;
        if start >= total {
            return Err(());
        }
        let end = if r.is_empty() {
            total - 1
        } else {
            r.parse::<usize>().map_err(|_| ())?.min(total - 1)
        };
        (start <= end).then_some(Some((start, end))).ok_or(())
    }

    fn append_common_headers(
        head: &mut String,
        etag: Option<&str>,
        last_modified: Option<&str>,
        cache_control: Option<&str>,
        cache_tag: Option<&str>,
        content_type: Option<&str>,
    ) {
        if let Some(v) = etag {
            head.push_str(&format!("ETag: {v}\r\n"));
        }
        if let Some(v) = last_modified {
            head.push_str(&format!("Last-Modified: {v}\r\n"));
        }
        if let Some(v) = cache_control {
            head.push_str(&format!("Cache-Control: {v}\r\n"));
        }
        if let Some(v) = cache_tag {
            head.push_str(&format!("Cache-Tag: {v}\r\n"));
        }
        if let Some(v) = content_type {
            head.push_str(&format!("Content-Type: {v}\r\n"));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn format_ranged_response(
        payload: &Bytes,
        range: Option<&str>,
        etag: Option<&str>,
        last_modified: Option<&str>,
        cache_control: Option<&str>,
        cache_tag: Option<&str>,
        content_type: Option<&str>,
        is_head: bool,
    ) -> Vec<u8> {
        let total = payload.len();
        match parse_single_range_header(range, total) {
            Ok(Some((start, end))) => {
                let slice = &payload[start..=end];
                let mut head = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n",
                    slice.len()
                );
                append_common_headers(
                    &mut head,
                    etag,
                    last_modified,
                    cache_control,
                    cache_tag,
                    content_type,
                );
                head.push_str("\r\n");
                let mut out = head.into_bytes();
                if !is_head {
                    out.extend_from_slice(slice);
                }
                out
            },
            Ok(None) => {
                let mut head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n"
                );
                append_common_headers(
                    &mut head,
                    etag,
                    last_modified,
                    cache_control,
                    cache_tag,
                    content_type,
                );
                head.push_str("\r\n");
                let mut out = head.into_bytes();
                if !is_head {
                    out.extend_from_slice(payload);
                }
                out
            },
            Err(()) => format!(
                "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{total}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .into_bytes(),
        }
    }

    fn format_full_200_response(
        payload: &Bytes,
        etag: Option<&str>,
        is_head: bool,
    ) -> Vec<u8> {
        let mut head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n",
            payload.len()
        );
        append_common_headers(
            &mut head,
            etag,
            None,
            Some("max-age=60"),
            None,
            None,
        );
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        if !is_head {
            out.extend_from_slice(payload);
        }
        out
    }

    fn parse_recorded_request(raw: &[u8]) -> Option<RecordedOriginReq> {
        let head = std::str::from_utf8(raw).ok()?;
        let mut lines = head.split("\r\n");
        let req_line = lines.next()?;
        let mut parts = req_line.split_whitespace();
        let method = parts.next()?.to_string();
        let target = parts.next()?.to_string();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(
                    k.trim().to_ascii_lowercase(),
                    v.trim().to_string(),
                );
            }
        }
        Some(RecordedOriginReq {
            method,
            target,
            headers,
        })
    }

    async fn read_head_bytes(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = stream.read(&mut tmp).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        buf
    }

    async fn spawn_mock_origin(
        origin: Arc<MockOrigin>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let origin = origin.clone();
                tokio::spawn(async move {
                    let raw = read_head_bytes(&mut stream).await;
                    let Some(pos) =
                        raw.windows(4).position(|w| w == b"\r\n\r\n")
                    else {
                        return;
                    };
                    let Some(req) = parse_recorded_request(&raw[..pos]) else {
                        return;
                    };
                    origin.requests.lock().push(req.clone());
                    let resp = origin.build_response(&req);
                    let _ = stream.write_all(&resp).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (addr, task)
    }

    struct SliceTestPlugin {
        hash: String,
        http_cache: &'static HttpCache,
        lock: Option<&'static (dyn CacheKeyLock + Send + Sync)>,
        slice_size: usize,
        namespace: Option<String>,
        default_ttl: Option<Duration>,
    }

    #[async_trait]
    impl Plugin for SliceTestPlugin {
        fn config_key(&self) -> Cow<'_, str> {
            Cow::Borrowed(&self.hash)
        }

        async fn handle_request(
            &self,
            step: PluginStep,
            session: &mut Session,
            ctx: &mut Ctx,
        ) -> pingora::Result<RequestPluginResult> {
            if step != PluginStep::Request {
                return Ok(RequestPluginResult::Skipped);
            }
            let req_header = session.req_header().clone();
            let method = req_header.method.as_str();
            if method == "PURGE" {
                let cache_info = ctx.cache.get_or_insert_default();
                cache_info.namespace = self.namespace.clone();
                let ns = self.namespace.as_deref().unwrap_or("");
                if let Some(tag_val) = req_header.headers.get("cache-tag") {
                    let tags: Vec<String> = tag_val
                        .to_str()
                        .unwrap_or("")
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    let _ =
                        self.http_cache.purge_by_tags(Some(ns), &tags).await;
                    return Ok(RequestPluginResult::Respond(
                        HttpResponse::no_content(),
                    ));
                }
                let path = req_header.uri.path();
                if path.len() > 2 && path.ends_with('*') {
                    let prefix = &path[..path.len() - 1];
                    let host_and_prefix = CacheTargetUri::from_request_prefix(
                        &req_header,
                        prefix,
                    );
                    let _ = self
                        .http_cache
                        .purge_by_prefix(ns, &host_and_prefix)
                        .await;
                    return Ok(RequestPluginResult::Respond(
                        HttpResponse::no_content(),
                    ));
                }
                if let Some(ks) =
                    CacheResourceKeyspace::from_ctx(ctx, &req_header)
                {
                    let spec = ResourcePurgeSpec::scoped(
                        ks,
                        VariantSpec::plain_only(),
                    );
                    let _ = self.http_cache.purge_resource(&spec).await;
                }
                return Ok(RequestPluginResult::Respond(
                    HttpResponse::no_content(),
                ));
            }
            if method != "GET" && method != "HEAD" {
                return Ok(RequestPluginResult::Skipped);
            }
            let cache_info = ctx.cache.get_or_insert_default();
            cache_info.namespace = self.namespace.clone();
            cache_info.default_ttl = self.default_ttl;
            cache_info.slice = Some(CacheSliceConfig {
                slice_size: self.slice_size,
                max_file_size: 1024 * 1024,
                storage: self.http_cache,
                eviction: None,
                lock: self.lock,
                lock_retries: None,
                lock_timeout: None,
            });
            if req_header.headers.contains_key(header::RANGE) {
                ctx.keep_response_body_plain(None);
            }
            Ok(RequestPluginResult::Continue)
        }
    }

    struct Harness {
        _cache_dir: TempDir,
        http_cache: &'static HttpCache,
        upstream: Arc<Upstream>,
        proxy_addr: std::net::SocketAddr,
        origin: Arc<MockOrigin>,
        origin_task: tokio::task::JoinHandle<()>,
        proxy_task: tokio::task::JoinHandle<()>,
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            self.origin_task.abort();
            self.proxy_task.abort();
        }
    }

    async fn spawn_slice_harness(
        slice_size: usize,
        payload: &[u8],
        etag: &str,
    ) -> Harness {
        spawn_slice_harness_with(
            slice_size,
            payload,
            etag,
            Vec::new(),
            None,
            None,
            false,
        )
        .await
    }

    async fn spawn_slice_harness_with(
        slice_size: usize,
        payload: &[u8],
        etag: &str,
        extra_plugins: Vec<(&'static str, Arc<dyn Plugin>)>,
        access_log: Option<&str>,
        logger: Option<tokio::sync::mpsc::Sender<bytes::BytesMut>>,
        populate_config_manager: bool,
    ) -> Harness {
        let cache_dir = TempDir::new().unwrap();
        let http_cache =
            new_cache_backend(&cache_dir.path().to_string_lossy()).unwrap();
        let lock: &'static (dyn CacheKeyLock + Send + Sync) =
            Box::leak(Box::new(CacheLock::new(Duration::from_secs(1))));
        let origin = MockOrigin::new_ranged(payload, etag);
        let (origin_addr, origin_task) =
            spawn_mock_origin(origin.clone()).await;

        let plugin = Arc::new(SliceTestPlugin {
            hash: format!("slice-test-{}", cache_dir.path().display()),
            http_cache,
            lock: Some(lock),
            slice_size,
            namespace: Some("ns".to_string()),
            default_ttl: Some(Duration::from_secs(30)),
        });

        let mut plugin_names = vec!["\"sliceCache\"".to_string()];
        let mut extra_plugin_toml = String::new();
        for (name, _) in &extra_plugins {
            plugin_names.push(format!("\"{name}\""));
            let category = if name.contains("cred") {
                "credential_pool"
            } else if name.contains("quota") {
                "token_quota"
            } else {
                "response_headers"
            };
            extra_plugin_toml.push_str(&format!(
                "\n[plugins.{name}]\ncategory = \"{category}\"\n"
            ));
            if category == "credential_pool" {
                extra_plugin_toml.push_str("credentials = [\"dummy\"]\n");
            } else if category == "token_quota" {
                extra_plugin_toml.push_str("max = 100\n");
            }
        }
        let access_log_line = access_log
            .map(|fmt| format!("access_log = \"{fmt}\"\n"))
            .unwrap_or_default();

        let toml_conf = format!(
            r#"
[upstreams.origin]
addrs = ["{origin_addr}"]

[locations.lo]
upstream = "origin"
path = "/"
plugins = [{}]

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
threads = 1
{access_log_line}
[plugins.sliceCache]
category = "cache"
{extra_plugin_toml}
"#,
            plugin_names.join(", "),
        );
        let pingap_conf =
            PingapConfig::new(toml_conf.as_bytes(), false).unwrap();
        let location = Arc::new(
            Location::new("lo", pingap_conf.locations.get("lo").unwrap())
                .unwrap(),
        );
        let upstream = Arc::new(
            Upstream::new(
                "origin",
                pingap_conf.upstreams.get("origin").unwrap(),
                None,
            )
            .unwrap(),
        );

        struct MapPlugins(Vec<(&'static str, Arc<dyn Plugin>)>);
        impl PluginProvider for MapPlugins {
            fn get(&self, name: &str) -> Option<Arc<dyn Plugin>> {
                self.0
                    .iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| v.clone())
            }
        }
        let mut all_plugins: Vec<(&'static str, Arc<dyn Plugin>)> =
            vec![("sliceCache", plugin)];
        all_plugins.extend(extra_plugins);

        struct OneLocation(Arc<Location>);
        impl LocationProvider for OneLocation {
            fn get(&self, _name: &str) -> Option<Arc<Location>> {
                Some(self.0.clone())
            }
            fn stats(&self) -> HashMap<String, LocationStats> {
                HashMap::new()
            }
        }
        struct OneUpstream(Arc<Upstream>);
        impl UpstreamProvider for OneUpstream {
            fn get(&self, _name: &str) -> Option<Arc<Upstream>> {
                Some(self.0.clone())
            }
            fn list(&self) -> Vec<(String, Arc<Upstream>)> {
                vec![("origin".to_string(), self.0.clone())]
            }
        }
        struct OneRoutes(Arc<crate::ServerLocationRoute>);
        impl crate::ServerLocationsProvider for OneRoutes {
            fn get(
                &self,
                _name: &str,
            ) -> Option<Arc<crate::ServerLocationRoute>> {
                Some(self.0.clone())
            }
        }
        struct EmptyCerts;
        impl pingap_certificate::CertificateProvider for EmptyCerts {
            fn get(&self, _sni: &str) -> Option<Arc<TlsCertificate>> {
                None
            }
            fn list(&self) -> Arc<DynamicCertificates> {
                Arc::new(AHashMap::new())
            }
            fn store(&self, _data: DynamicCertificates) {}
        }

        let confs = crate::server_conf::parse_from_conf(pingap_conf.clone());
        let conf_file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        let config_manager = Arc::new(
            new_file_config_manager(&conf_file.path().to_string_lossy())
                .unwrap(),
        );
        if populate_config_manager {
            config_manager.set_current_config(pingap_conf);
        }
        let route_loc = location.clone();
        let route = Arc::new(crate::ServerLocationRoute::build(
            vec!["lo".to_string()],
            move |_| Some(route_loc.clone()),
        ));
        let server = Server::new(
            &confs[0],
            crate::AppContext {
                logger,
                config_manager,
                server_locations_provider: Arc::new(OneRoutes(route)),
                location_provider: Arc::new(OneLocation(location)),
                upstream_provider: Arc::new(OneUpstream(upstream.clone())),
                plugin_provider: Arc::new(MapPlugins(all_plugins)),
                certificate_provider: Arc::new(EmptyCerts),
                listeners: crate::ListenerRegistry::new(),
            },
        )
        .unwrap();

        let conf = Arc::new(configuration::ServerConf::default());
        let mut http_logic = http_proxy(&conf, server);
        http_logic.server_options = Some(HttpServerOptions::default());
        let app = Arc::new(http_logic);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let proxy_task = tokio::spawn(async move {
            while let Ok((accepted, _)) = listener.accept().await {
                let app = app.clone();
                let rx = rx.clone();
                tokio::spawn(async move {
                    let mut stream = L4Stream::from(accepted);
                    #[cfg(unix)]
                    {
                        use std::os::unix::io::AsRawFd;
                        let fd = stream.as_raw_fd();
                        stream.set_socket_digest(
                            pingora::protocols::SocketDigest::from_raw_fd(fd),
                        );
                    }
                    let _ = app.process_new(Box::new(stream), &rx).await;
                });
            }
        });

        Harness {
            _cache_dir: cache_dir,
            http_cache,
            upstream,
            proxy_addr,
            origin,
            origin_task,
            proxy_task,
        }
    }

    struct HttpResp {
        status: u16,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut rest = raw;
        while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
            let size_str = std::str::from_utf8(&rest[..pos])
                .unwrap_or("0")
                .split(';')
                .next()
                .unwrap_or("0")
                .trim();
            let size = usize::from_str_radix(size_str, 16).unwrap_or(0);
            rest = &rest[pos + 2..];
            if size == 0 || rest.len() < size + 2 {
                break;
            }
            out.extend_from_slice(&rest[..size]);
            rest = &rest[size + 2..];
        }
        out
    }

    async fn send_http(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
    ) -> HttpResp {
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: slice.test\r\nConnection: close\r\n"
        );
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");

        let mut client = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::TcpStream::connect(addr),
        )
        .await
        .unwrap()
        .unwrap();
        client.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = tokio::time::timeout(
                Duration::from_secs(5),
                client.read(&mut tmp),
            )
            .await
            .unwrap()
            .unwrap();
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        let pos = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("response missing CRLFCRLF");
        let head = std::str::from_utf8(&raw[..pos]).unwrap();
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap();
        let status = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(
                    k.trim().to_ascii_lowercase(),
                    v.trim().to_string(),
                );
            }
        }
        let raw_body = &raw[pos + 4..];
        let is_chunked = headers
            .get("transfer-encoding")
            .is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
        let body = if is_chunked {
            decode_chunked_body(raw_body)
        } else {
            raw_body.to_vec()
        };
        HttpResp {
            status,
            headers,
            body,
        }
    }

    #[tokio::test]
    async fn test_slice_full_get_miss_then_hit_and_unaligned_ranges() {
        let h = spawn_slice_harness(4, b"0123456789", r#""v1""#).await;

        // 1. Full GET miss stitches 3 aligned subrequests and strips Accept-Encoding.
        let r1 = send_http(
            h.proxy_addr,
            "GET",
            "/asset.bin",
            &[("Accept-Encoding", "gzip, br")],
        )
        .await;
        assert_eq!(200, r1.status);
        assert_eq!(b"0123456789", r1.body.as_slice());
        assert_eq!(
            Some("10"),
            r1.headers.get("content-length").map(String::as_str)
        );
        assert_eq!(
            Some("bytes"),
            r1.headers.get("accept-ranges").map(String::as_str)
        );
        assert_eq!(
            Some("miss"),
            r1.headers.get("x-cache-status").map(String::as_str)
        );
        let reqs1 = h.origin.take_requests();
        assert_eq!(3, reqs1.len());
        assert!(reqs1.iter().all(|r| r.target == "/asset.bin"));
        assert_eq!(
            vec!["bytes=0-3", "bytes=4-7", "bytes=8-11"],
            reqs1
                .iter()
                .map(|r| r.headers["range"].as_str())
                .collect::<Vec<_>>()
        );
        assert!(
            reqs1
                .iter()
                .all(|r| !r.headers.contains_key("accept-encoding"))
        );

        // 2. Full GET warm hit serves all slices with 0 origin calls.
        let r2 = send_http(h.proxy_addr, "GET", "/asset.bin", &[]).await;
        assert_eq!(200, r2.status);
        assert_eq!(b"0123456789", r2.body.as_slice());
        assert_eq!(
            Some("hit"),
            r2.headers.get("x-cache-status").map(String::as_str)
        );
        assert!(h.origin.take_requests().is_empty());

        // 3. Unaligned single-range, open-ended, suffix, and out-of-bounds 416 all serve cleanly.
        let r_mid = send_http(
            h.proxy_addr,
            "GET",
            "/asset.bin",
            &[("Range", "bytes=2-6")],
        )
        .await;
        assert_eq!(206, r_mid.status);
        assert_eq!(b"23456", r_mid.body.as_slice());
        assert_eq!(
            Some("bytes 2-6/10"),
            r_mid.headers.get("content-range").map(String::as_str)
        );
        assert_eq!(
            Some("5"),
            r_mid.headers.get("content-length").map(String::as_str)
        );

        let r_open = send_http(
            h.proxy_addr,
            "GET",
            "/asset.bin",
            &[("Range", "bytes=7-")],
        )
        .await;
        assert_eq!(206, r_open.status);
        assert_eq!(b"789", r_open.body.as_slice());
        assert_eq!(
            Some("bytes 7-9/10"),
            r_open.headers.get("content-range").map(String::as_str)
        );

        let r_suffix = send_http(
            h.proxy_addr,
            "GET",
            "/asset.bin",
            &[("Range", "bytes=-3")],
        )
        .await;
        assert_eq!(206, r_suffix.status);
        assert_eq!(b"789", r_suffix.body.as_slice());
        assert_eq!(
            Some("bytes 7-9/10"),
            r_suffix.headers.get("content-range").map(String::as_str)
        );
        assert!(h.origin.take_requests().is_empty());

        let r_416_cached = send_http(
            h.proxy_addr,
            "GET",
            "/asset.bin",
            &[("Range", "bytes=10-12")],
        )
        .await;
        assert_eq!(416, r_416_cached.status);
        assert!(r_416_cached.body.is_empty());
        assert_eq!(
            Some("bytes */10"),
            r_416_cached
                .headers
                .get("content-range")
                .map(String::as_str)
        );
        assert!(h.origin.take_requests().is_empty());

        let r_416 = send_http(
            h.proxy_addr,
            "GET",
            "/asset.bin",
            &[("Range", "bytes=20-30")],
        )
        .await;
        assert_eq!(416, r_416.status);
        assert!(r_416.body.is_empty());
        assert_eq!(
            Some("bytes */10"),
            r_416.headers.get("content-range").map(String::as_str)
        );
        let reqs_416 = h.origin.take_requests();
        assert_eq!(1, reqs_416.len());
        assert_eq!("bytes=20-23", reqs_416[0].headers["range"]);
    }

    #[tokio::test]
    async fn test_slice_partial_miss_head_and_conditionals() {
        let h = spawn_slice_harness(4, b"0123456789", r#""etag-1""#).await;

        // Cold range hits slice 1..2 only; slice 0 is not fetched yet.
        let r_range = send_http(
            h.proxy_addr,
            "GET",
            "/partial.bin",
            &[("Range", "bytes=5-9")],
        )
        .await;
        assert_eq!(206, r_range.status);
        assert_eq!(b"56789", r_range.body.as_slice());
        let reqs = h.origin.take_requests();
        assert_eq!(
            vec!["bytes=4-7", "bytes=8-11"],
            reqs.iter()
                .map(|r| r.headers["range"].as_str())
                .collect::<Vec<_>>()
        );

        // Cold HEAD fetches slice 0 only, reports total Content-Length: 10 and empty body.
        let r_head_miss =
            send_http(h.proxy_addr, "HEAD", "/head.bin", &[]).await;
        assert_eq!(200, r_head_miss.status);
        assert!(r_head_miss.body.is_empty());
        assert_eq!(
            Some("10"),
            r_head_miss
                .headers
                .get("content-length")
                .map(String::as_str)
        );
        let head_reqs = h.origin.take_requests();
        assert_eq!(1, head_reqs.len());
        assert_eq!("bytes=0-3", head_reqs[0].headers["range"]);

        // Warm HEAD uses cached slice 0 with 0 origin calls.
        let r_head_hit =
            send_http(h.proxy_addr, "HEAD", "/head.bin", &[]).await;
        assert_eq!(200, r_head_hit.status);
        assert!(r_head_hit.body.is_empty());
        assert!(h.origin.take_requests().is_empty());

        // If-None-Match -> 304; matching If-Range -> 206; mismatched If-Range -> 200 full body.
        let r_304 = send_http(
            h.proxy_addr,
            "GET",
            "/head.bin",
            &[("If-None-Match", r#""etag-1""#)],
        )
        .await;
        assert_eq!(304, r_304.status);
        assert!(r_304.body.is_empty());

        let r_ir_ok = send_http(
            h.proxy_addr,
            "GET",
            "/partial.bin",
            &[("Range", "bytes=5-7"), ("If-Range", r#""etag-1""#)],
        )
        .await;
        assert_eq!(206, r_ir_ok.status);
        assert_eq!(b"567", r_ir_ok.body.as_slice());

        let r_ir_mismatch = send_http(
            h.proxy_addr,
            "GET",
            "/partial.bin",
            &[("Range", "bytes=5-7"), ("If-Range", r#""other""#)],
        )
        .await;
        assert_eq!(200, r_ir_mismatch.status);
        assert_eq!(b"0123456789", r_ir_mismatch.body.as_slice());
    }

    #[tokio::test]
    async fn test_slice_validator_self_healing_and_rotation_abort() {
        // 1. Stale cached slice self-healing: slice 1 holds v1 while origin rotated to v2 and slice 0 is uncached.
        let h1 = spawn_slice_harness(4, b"OLD0OLD1OLD2", r#""v1""#).await;
        let warm = send_http(h1.proxy_addr, "GET", "/heal.bin", &[]).await;
        assert_eq!(b"OLD0OLD1OLD2", warm.body.as_slice());
        h1.origin.take_requests();

        h1.origin.set_behavior(OriginBehavior::Ranged {
            payload: Bytes::from_static(b"NEW0NEW1NEW2"),
            etag: Some(r#""v2""#.to_string()),
            last_modified: None,
            cache_control: Some("max-age=60".to_string()),
            cache_tag: None,
            rotate_after_slice0: None,
        });
        let s0_key = make_slice_cache_key(
            "/heal.bin",
            Some(SliceSlot::Segment { start: 0, end: 3 }),
        );
        h1.http_cache
            .remove(&s0_key.combined(), s0_key.user_tag())
            .await
            .unwrap();

        let healed = send_http(h1.proxy_addr, "GET", "/heal.bin", &[]).await;
        assert_eq!(200, healed.status);
        assert_eq!(b"NEW0NEW1NEW2", healed.body.as_slice());
        let cached_after =
            send_http(h1.proxy_addr, "GET", "/heal.bin", &[]).await;
        assert_eq!(b"NEW0NEW1NEW2", cached_after.body.as_slice());

        // 2. Mid-transfer origin rotation on uncached miss aborts stream & purges stale slices.
        let h2 = spawn_slice_harness(4, b"OLD0OLD1OLD2", r#""v1""#).await;
        h2.origin.set_behavior(OriginBehavior::Ranged {
            payload: Bytes::from_static(b"OLD0OLD1OLD2"),
            etag: Some(r#""v1""#.to_string()),
            last_modified: None,
            cache_control: Some("max-age=60".to_string()),
            cache_tag: None,
            rotate_after_slice0: Some((
                Bytes::from_static(b"NEW0NEW1NEW2"),
                r#""v2""#.to_string(),
            )),
        });
        let aborted = send_http(h2.proxy_addr, "GET", "/rot.bin", &[]).await;
        assert!(
            aborted.body.len() < 12,
            "expected aborted transfer, got {:?}",
            aborted.body
        );

        let clean = send_http(h2.proxy_addr, "GET", "/rot.bin", &[]).await;
        assert_eq!(200, clean.status);
        assert_eq!(b"NEW0NEW1NEW2", clean.body.as_slice());
    }

    #[tokio::test]
    async fn test_slice_fallbacks_and_linked_purge() {
        // 1. Non-Range 200 OK origin fallback (full 200 and client-ranged 206).
        let h = spawn_slice_harness(4, b"0123456789", r#""ok""#).await;
        h.origin.set_behavior(OriginBehavior::Force200 {
            payload: Bytes::from_static(b"0123456789"),
            etag: Some(r#""f200""#.to_string()),
        });
        let r200 = send_http(h.proxy_addr, "GET", "/plain", &[]).await;
        assert_eq!(200, r200.status);
        assert_eq!(b"0123456789", r200.body.as_slice());
        let r206 =
            send_http(h.proxy_addr, "GET", "/plain", &[("Range", "bytes=3-6")])
                .await;
        assert_eq!(206, r206.status);
        assert_eq!(b"3456", r206.body.as_slice());

        // 2. Unvalidated 206 (weak ETag without Last-Modified) falls back uncached cleanly.
        h.origin.set_behavior(OriginBehavior::Unvalidated206 {
            payload: Bytes::from_static(b"abcdefghij"),
            weak_etag: Some(r#"W/"weak""#.to_string()),
        });
        let r_unval =
            send_http(h.proxy_addr, "GET", "/unval", &[("Range", "bytes=0-3")])
                .await;
        assert_eq!(206, r_unval.status);
        assert_eq!(b"abcd", r_unval.body.as_slice());

        // 3. Zero-length origin (416 */0 on slice probe) falls back uncached to empty 200 OK.
        h.origin.set_behavior(OriginBehavior::Ranged {
            payload: Bytes::new(),
            etag: Some(r#""empty""#.to_string()),
            last_modified: None,
            cache_control: Some("max-age=60".to_string()),
            cache_tag: None,
            rotate_after_slice0: None,
        });
        let r_zero = send_http(h.proxy_addr, "GET", "/zero", &[]).await;
        assert_eq!(200, r_zero.status);
        assert!(r_zero.body.is_empty());

        // 4. Linked PURGE: exact, prefix, and Cache-Tag all invalidate cached slices.
        h.origin.set_behavior(OriginBehavior::Ranged {
            payload: Bytes::from_static(b"0123456789"),
            etag: Some(r#""tag-v1""#.to_string()),
            last_modified: None,
            cache_control: Some("max-age=60".to_string()),
            cache_tag: Some("media".to_string()),
            rotate_after_slice0: None,
        });
        assert_eq!(
            200,
            send_http(h.proxy_addr, "GET", "/dir/a.bin", &[])
                .await
                .status
        );
        assert_eq!(
            200,
            send_http(h.proxy_addr, "GET", "/dir/b.bin", &[])
                .await
                .status
        );
        h.origin.take_requests();

        assert_eq!(
            204,
            send_http(h.proxy_addr, "PURGE", "/dir/a.bin", &[])
                .await
                .status
        );
        assert_eq!(
            Some("miss"),
            send_http(h.proxy_addr, "GET", "/dir/a.bin", &[])
                .await
                .headers
                .get("x-cache-status")
                .map(String::as_str)
        );

        assert_eq!(
            204,
            send_http(h.proxy_addr, "PURGE", "/dir/*", &[]).await.status
        );
        assert_eq!(
            Some("miss"),
            send_http(h.proxy_addr, "GET", "/dir/b.bin", &[])
                .await
                .headers
                .get("x-cache-status")
                .map(String::as_str)
        );

        assert_eq!(
            204,
            send_http(h.proxy_addr, "PURGE", "/", &[("Cache-Tag", "media")],)
                .await
                .status
        );
        assert_eq!(
            Some("miss"),
            send_http(h.proxy_addr, "GET", "/dir/a.bin", &[])
                .await
                .headers
                .get("x-cache-status")
                .map(String::as_str)
        );
    }

    fn make_slice_cache_key(
        path: &str,
        slot: Option<SliceSlot>,
    ) -> pingora::cache::CacheKey {
        let ks = CacheResourceKeyspace::from_parts(
            Some("ns"),
            "slice.test",
            path,
            None,
            None,
            vec![],
            vec![],
        );
        match slot {
            Some(s) => ks.slice_key(s),
            None => ks.plain_representation_key("GET"),
        }
    }

    #[tokio::test]
    async fn test_slice_head_to_get_and_head_ranges() {
        let h = spawn_slice_harness(4, b"0123456789", r#""h2g-1""#).await;

        // Cold HEAD fetches slice 0 via GET (`force_get = true`) and returns
        // Content-Length: 10 with empty body (`send_http` reads until EOF, so
        // non-zero Content-Length on HEAD does not block).
        let r_head =
            send_http(h.proxy_addr, "HEAD", "/head-to-get.bin", &[]).await;
        assert_eq!(200, r_head.status);
        assert!(r_head.body.is_empty());
        assert_eq!(
            Some("10"),
            r_head.headers.get("content-length").map(String::as_str)
        );
        let reqs_after_head = h.origin.take_requests();
        assert_eq!(1, reqs_after_head.len());
        assert_eq!("GET", reqs_after_head[0].method);
        assert_eq!("bytes=0-3", reqs_after_head[0].headers["range"]);

        // Immediate plain GET must return full 10-byte body (slice 0 cached as GET).
        let r_get =
            send_http(h.proxy_addr, "GET", "/head-to-get.bin", &[]).await;
        assert_eq!(200, r_get.status);
        assert_eq!(b"0123456789", r_get.body.as_slice());
        assert_eq!(
            Some("10"),
            r_get.headers.get("content-length").map(String::as_str)
        );
        h.origin.take_requests();

        // GET with Range: bytes=0-3 serves cached slice 0 cleanly.
        let r_get_range = send_http(
            h.proxy_addr,
            "GET",
            "/head-to-get.bin",
            &[("Range", "bytes=0-3")],
        )
        .await;
        assert_eq!(206, r_get_range.status);
        assert_eq!(b"0123", r_get_range.body.as_slice());
        assert_eq!(
            Some("hit"),
            r_get_range
                .headers
                .get("x-cache-status")
                .map(String::as_str)
        );
        assert!(h.origin.take_requests().is_empty());

        // HEAD with satisfiable Range returns 206 with Content-Range & Content-Length: 5, empty body.
        let r_head_range = send_http(
            h.proxy_addr,
            "HEAD",
            "/head-to-get.bin",
            &[("Range", "bytes=2-6")],
        )
        .await;
        assert_eq!(206, r_head_range.status);
        assert!(r_head_range.body.is_empty());
        assert_eq!(
            Some("bytes 2-6/10"),
            r_head_range
                .headers
                .get("content-range")
                .map(String::as_str)
        );
        assert_eq!(
            Some("5"),
            r_head_range
                .headers
                .get("content-length")
                .map(String::as_str)
        );

        // Cold HEAD with Range: bytes=2-6 also returns 206 and leaves slice 0 usable for GET.
        let r_cold_head_range = send_http(
            h.proxy_addr,
            "HEAD",
            "/head-range-cold.bin",
            &[("Range", "bytes=2-6")],
        )
        .await;
        assert_eq!(206, r_cold_head_range.status);
        assert!(r_cold_head_range.body.is_empty());
        assert_eq!(
            Some("bytes 2-6/10"),
            r_cold_head_range
                .headers
                .get("content-range")
                .map(String::as_str)
        );
        assert_eq!(
            Some("5"),
            r_cold_head_range
                .headers
                .get("content-length")
                .map(String::as_str)
        );
        let r_cold_follow = send_http(
            h.proxy_addr,
            "GET",
            "/head-range-cold.bin",
            &[("Range", "bytes=0-3")],
        )
        .await;
        assert_eq!(206, r_cold_follow.status);
        assert_eq!(b"0123", r_cold_follow.body.as_slice());

        // HEAD with out-of-bounds Range returns 416 with Content-Range: bytes */10, Content-Length: 0, empty body.
        let r_head_416 = send_http(
            h.proxy_addr,
            "HEAD",
            "/head-to-get.bin",
            &[("Range", "bytes=20-30")],
        )
        .await;
        assert_eq!(416, r_head_416.status);
        assert!(r_head_416.body.is_empty());
        assert_eq!(
            Some("bytes */10"),
            r_head_416.headers.get("content-range").map(String::as_str)
        );
        assert_eq!(
            Some("0"),
            r_head_416.headers.get("content-length").map(String::as_str)
        );
    }

    #[tokio::test]
    async fn test_slice_if_range_weak_etag_and_http_date() {
        let h = spawn_slice_harness(4, b"0123456789", r#""etag-1""#).await;

        // Weak ETag in If-Range must be rejected per RFC 9110 §13.1.5 -> 200 full body.
        let r_weak = send_http(
            h.proxy_addr,
            "GET",
            "/ir.bin",
            &[("Range", "bytes=2-5"), ("If-Range", r#"W/"etag-1""#)],
        )
        .await;
        assert_eq!(200, r_weak.status);
        assert_eq!(b"0123456789", r_weak.body.as_slice());
        assert_eq!(
            Some("10"),
            r_weak.headers.get("content-length").map(String::as_str)
        );
        assert!(!r_weak.headers.contains_key("content-range"));

        // Matching HTTP-date Last-Modified -> 206 partial body.
        let r_date_ok = send_http(
            h.proxy_addr,
            "GET",
            "/ir.bin",
            &[
                ("Range", "bytes=2-5"),
                ("If-Range", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ],
        )
        .await;
        assert_eq!(206, r_date_ok.status);
        assert_eq!(b"2345", r_date_ok.body.as_slice());
        assert_eq!(
            Some("bytes 2-5/10"),
            r_date_ok.headers.get("content-range").map(String::as_str)
        );

        // Mismatched HTTP-date -> 200 full body.
        let r_date_miss = send_http(
            h.proxy_addr,
            "GET",
            "/ir.bin",
            &[
                ("Range", "bytes=2-5"),
                ("If-Range", "Thu, 22 Oct 2015 07:28:00 GMT"),
            ],
        )
        .await;
        assert_eq!(200, r_date_miss.status);
        assert_eq!(b"0123456789", r_date_miss.body.as_slice());
        assert!(!r_date_miss.headers.contains_key("content-range"));
    }

    #[tokio::test]
    async fn test_slice_malformed_ranges_unknown_unit_and_growth_reprobe() {
        let h = spawn_slice_harness(4, b"0123456789", r#""mal-1""#).await;
        h.origin
            .set_behavior(OriginBehavior::RangedWithContentType {
                payload: Bytes::from_static(b"0123456789"),
                etag: Some(r#""mal-1""#.to_string()),
                last_modified: Some(
                    "Wed, 21 Oct 2015 07:28:00 GMT".to_string(),
                ),
                content_type: "application/octet-stream".to_string(),
            });

        for bad_range in ["bytes=5-2", "bytes=-0", "bytes=abc"] {
            let r_416 = send_http(
                h.proxy_addr,
                "GET",
                "/malformed.bin",
                &[("Range", bad_range)],
            )
            .await;
            assert_eq!(416, r_416.status, "{bad_range}");
            assert!(r_416.body.is_empty(), "{bad_range}");
            assert_eq!(
                Some("bytes */10"),
                r_416.headers.get("content-range").map(String::as_str),
                "{bad_range}"
            );
            assert_eq!(
                Some("0"),
                r_416.headers.get("content-length").map(String::as_str),
                "{bad_range}"
            );
            assert!(!r_416.headers.contains_key("content-type"), "{bad_range}");
            assert!(
                !r_416.headers.contains_key("accept-ranges"),
                "{bad_range}"
            );
        }

        // Unknown range unit (`items=0-5`) is ignored -> 200 OK full body.
        let r_unknown_unit = send_http(
            h.proxy_addr,
            "GET",
            "/malformed.bin",
            &[("Range", "items=0-5")],
        )
        .await;
        assert_eq!(200, r_unknown_unit.status);
        assert_eq!(b"0123456789", r_unknown_unit.body.as_slice());
        assert_eq!(
            Some("application/octet-stream"),
            r_unknown_unit
                .headers
                .get("content-type")
                .map(String::as_str)
        );
        assert_eq!(
            Some("10"),
            r_unknown_unit
                .headers
                .get("content-length")
                .map(String::as_str)
        );

        // `initial_idx > 0` receives 416 with total_len covering requested offset:
        // re-probes slice 0 and returns 206.
        h.origin.take_requests();
        h.origin.set_behavior(OriginBehavior::GrowOnReprobe {
            initial_416_total: 10,
            trigger_range: "bytes=8-11".to_string(),
            next_payload: Bytes::from_static(b"0123456789"),
            next_etag: r#""grown-1""#.to_string(),
        });
        let r_grown = send_http(
            h.proxy_addr,
            "GET",
            "/grow.bin",
            &[("Range", "bytes=8-9")],
        )
        .await;
        assert_eq!(206, r_grown.status);
        assert_eq!(b"89", r_grown.body.as_slice());
        assert_eq!(
            Some("bytes 8-9/10"),
            r_grown.headers.get("content-range").map(String::as_str)
        );
        let reqs = h.origin.take_requests();
        assert_eq!(
            vec!["bytes=8-11", "bytes=0-3", "bytes=8-11"],
            reqs.iter()
                .map(|r| r.headers["range"].as_str())
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn test_slice_non_206_errors_and_compressed_206_fallback() {
        use pingora::cache::Storage;

        let h = spawn_slice_harness(4, b"0123456789", r#""ok""#).await;
        let span = pingora::cache::trace::Span::inactive().handle();

        // 1. Force200 is never cached into slice 0; conditionals, HEAD, and 416 work.
        h.origin.set_behavior(OriginBehavior::Force200 {
            payload: Bytes::from_static(b"0123456789"),
            etag: Some(r#""f200""#.to_string()),
        });
        let r1 = send_http(h.proxy_addr, "GET", "/plain200", &[]).await;
        assert_eq!(200, r1.status);
        assert_eq!(b"0123456789", r1.body.as_slice());
        assert_eq!(1, h.origin.take_requests().len());

        let r2 = send_http(h.proxy_addr, "GET", "/plain200", &[]).await;
        assert_eq!(200, r2.status);
        assert_eq!(b"0123456789", r2.body.as_slice());
        assert_eq!(1, h.origin.take_requests().len());

        let s0_plain = make_slice_cache_key(
            "/plain200",
            Some(SliceSlot::Segment { start: 0, end: 3 }),
        );
        assert!(
            h.http_cache
                .lookup(&s0_plain, &span)
                .await
                .unwrap()
                .is_none()
        );

        let r_304 = send_http(
            h.proxy_addr,
            "GET",
            "/plain200",
            &[("If-None-Match", r#""f200""#)],
        )
        .await;
        assert_eq!(304, r_304.status);
        assert!(r_304.body.is_empty());

        let r_head = send_http(h.proxy_addr, "HEAD", "/plain200", &[]).await;
        assert_eq!(200, r_head.status);
        assert!(r_head.body.is_empty());
        assert_eq!(
            Some("10"),
            r_head.headers.get("content-length").map(String::as_str)
        );

        let r_416 = send_http(
            h.proxy_addr,
            "GET",
            "/plain200",
            &[("Range", "bytes=20-30")],
        )
        .await;
        assert_eq!(416, r_416.status);
        assert!(r_416.body.is_empty());
        assert_eq!(
            Some("bytes */10"),
            r_416.headers.get("content-range").map(String::as_str)
        );
        h.origin.take_requests();

        // 2. Origin 404 and 500 with bodies forward status & body uncached.
        for (status, reason, path, body) in [
            (
                404_u16,
                "Not Found",
                "/err404",
                b"missing payload".as_slice(),
            ),
            (
                500_u16,
                "Internal Server Error",
                "/err500",
                b"upstream failed".as_slice(),
            ),
        ] {
            h.origin.set_behavior(OriginBehavior::FixedStatus {
                status,
                reason,
                body: Bytes::copy_from_slice(body),
            });
            for _ in 0..2 {
                let r = send_http(h.proxy_addr, "GET", path, &[]).await;
                assert_eq!(status, r.status);
                assert_eq!(body, r.body.as_slice());
                assert_eq!(1, h.origin.take_requests().len());
            }
        }

        // 3. Compressed 206 (`Content-Encoding: gzip`) triggers `FallbackUncached`
        // without caching or stitching compressed bytes.
        h.origin.set_behavior(OriginBehavior::Compressed206 {
            slice_body: Bytes::from_static(b"\x1f\x8b01"),
            range_body: Bytes::from_static(b"\x1f\x8bgzip"),
            full_body: Bytes::from_static(b"\x1f\x8bfullgzip"),
            etag: r#""gz-1""#.to_string(),
        });
        for _ in 0..2 {
            let r_gz_range = send_http(
                h.proxy_addr,
                "GET",
                "/gz.bin",
                &[("Range", "bytes=0-5"), ("Accept-Encoding", "gzip")],
            )
            .await;
            assert_eq!(206, r_gz_range.status);
            assert_eq!(
                Some("gzip"),
                r_gz_range
                    .headers
                    .get("content-encoding")
                    .map(String::as_str)
            );
            assert_eq!(b"\x1f\x8bgzip", r_gz_range.body.as_slice());
            assert!(!r_gz_range.headers.contains_key("x-cache-status"));
            let reqs = h.origin.take_requests();
            assert_eq!(
                vec!["bytes=0-3", "bytes=0-5"],
                reqs.iter()
                    .map(|r| r.headers["range"].as_str())
                    .collect::<Vec<_>>()
            );
        }
        let s0_gz = make_slice_cache_key(
            "/gz.bin",
            Some(SliceSlot::Segment { start: 0, end: 3 }),
        );
        assert!(h.http_cache.lookup(&s0_gz, &span).await.unwrap().is_none());

        let r_gz_full = send_http(
            h.proxy_addr,
            "GET",
            "/gz-full.bin",
            &[("Accept-Encoding", "gzip")],
        )
        .await;
        assert_eq!(200, r_gz_full.status);
        assert_eq!(
            Some("gzip"),
            r_gz_full
                .headers
                .get("content-encoding")
                .map(String::as_str)
        );
        assert_eq!(b"\x1f\x8bfullgzip", r_gz_full.body.as_slice());
        assert!(!r_gz_full.headers.contains_key("x-cache-status"));
        assert_eq!(2, h.origin.take_requests().len());
    }

    #[tokio::test]
    async fn test_slice_last_modified_and_total_len_rotation_no_etag() {
        // 1. Stale cached slice self-heals when validated solely by Last-Modified + total_len.
        let h1 = spawn_slice_harness(4, b"OLD0OLD1OLD2", r#""unused""#).await;
        h1.origin.set_behavior(OriginBehavior::Ranged {
            payload: Bytes::from_static(b"OLD0OLD1OLD2"),
            etag: None,
            last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".to_string()),
            cache_control: Some("max-age=60".to_string()),
            cache_tag: None,
            rotate_after_slice0: None,
        });
        let warm = send_http(h1.proxy_addr, "GET", "/lm-heal.bin", &[]).await;
        assert_eq!(200, warm.status);
        assert_eq!(b"OLD0OLD1OLD2", warm.body.as_slice());
        h1.origin.take_requests();

        h1.origin.set_behavior(OriginBehavior::Ranged {
            payload: Bytes::from_static(b"NEW0NEW1NEW2"),
            etag: None,
            last_modified: Some("Thu, 22 Oct 2015 07:28:00 GMT".to_string()),
            cache_control: Some("max-age=60".to_string()),
            cache_tag: None,
            rotate_after_slice0: None,
        });
        let s0_key = make_slice_cache_key(
            "/lm-heal.bin",
            Some(SliceSlot::Segment { start: 0, end: 3 }),
        );
        h1.http_cache
            .remove(&s0_key.combined(), s0_key.user_tag())
            .await
            .unwrap();

        let healed = send_http(h1.proxy_addr, "GET", "/lm-heal.bin", &[]).await;
        assert_eq!(200, healed.status);
        assert_eq!(b"NEW0NEW1NEW2", healed.body.as_slice());
        assert_eq!(3, h1.origin.take_requests().len());
        let cached = send_http(h1.proxy_addr, "GET", "/lm-heal.bin", &[]).await;
        assert_eq!(200, cached.status);
        assert_eq!(b"NEW0NEW1NEW2", cached.body.as_slice());
        assert_eq!(
            Some("hit"),
            cached.headers.get("x-cache-status").map(String::as_str)
        );
        assert!(h1.origin.take_requests().is_empty());

        // 2. Live mid-transfer Last-Modified rotation (no ETag) aborts & purges slice 0.
        let h2 = spawn_slice_harness(4, b"OLD0OLD1OLD2", r#""unused""#).await;
        h2.origin.set_behavior(OriginBehavior::RangedRotateLm {
            payload: Bytes::from_static(b"OLD0OLD1OLD2"),
            last_modified: "Wed, 21 Oct 2015 07:28:00 GMT".to_string(),
            cache_control: Some("max-age=60".to_string()),
            next_after_slice0: Some((
                Bytes::from_static(b"NEW0NEW1NEW2"),
                "Thu, 22 Oct 2015 07:28:00 GMT".to_string(),
            )),
        });
        let aborted_lm =
            send_http(h2.proxy_addr, "GET", "/lm-rot.bin", &[]).await;
        assert!(aborted_lm.body.len() < 12);
        let clean_lm =
            send_http(h2.proxy_addr, "GET", "/lm-rot.bin", &[]).await;
        assert_eq!(200, clean_lm.status);
        assert_eq!(b"NEW0NEW1NEW2", clean_lm.body.as_slice());

        // 3. Live mid-transfer total_len change with identical Last-Modified & no ETag aborts & purges.
        h2.origin.set_behavior(OriginBehavior::RangedRotateLm {
            payload: Bytes::from_static(b"OLD0OLD1OLD2"),
            last_modified: "Wed, 21 Oct 2015 07:28:00 GMT".to_string(),
            cache_control: Some("max-age=60".to_string()),
            next_after_slice0: Some((
                Bytes::from_static(b"OLD0OLD1OLD2NEW3"),
                "Wed, 21 Oct 2015 07:28:00 GMT".to_string(),
            )),
        });
        let aborted_len =
            send_http(h2.proxy_addr, "GET", "/len-rot.bin", &[]).await;
        assert!(aborted_len.body.len() < 12);
        let clean_len =
            send_http(h2.proxy_addr, "GET", "/len-rot.bin", &[]).await;
        assert_eq!(200, clean_len.status);
        assert_eq!(b"OLD0OLD1OLD2NEW3", clean_len.body.as_slice());
    }

    #[tokio::test]
    async fn test_slice_mid_slice_truncation_fails_cleanly_without_caching() {
        use pingora::cache::Storage;

        let h = spawn_slice_harness(4, b"0123456789", r#""trunc""#).await;
        h.origin.set_behavior(OriginBehavior::TruncateSlice0 {
            payload: Bytes::from_static(b"0123456789"),
            etag: r#""trunc""#.to_string(),
            send_bytes: 2,
        });

        let truncated = send_http(h.proxy_addr, "GET", "/trunc.bin", &[]).await;
        assert!(
            truncated.body.len() < 10,
            "expected truncated transfer, got {:?}",
            truncated.body
        );

        let span = pingora::cache::trace::Span::inactive().handle();
        let s0_key = make_slice_cache_key(
            "/trunc.bin",
            Some(SliceSlot::Segment { start: 0, end: 3 }),
        );
        assert!(h.http_cache.lookup(&s0_key, &span).await.unwrap().is_none());

        // Restoring complete origin responses succeeds cleanly without serving truncated bytes.
        h.origin.set_behavior(OriginBehavior::Ranged {
            payload: Bytes::from_static(b"0123456789"),
            etag: Some(r#""trunc""#.to_string()),
            last_modified: None,
            cache_control: Some("max-age=60".to_string()),
            cache_tag: None,
            rotate_after_slice0: None,
        });
        let recovered = send_http(h.proxy_addr, "GET", "/trunc.bin", &[]).await;
        assert_eq!(200, recovered.status);
        assert_eq!(b"0123456789", recovered.body.as_slice());
        assert_eq!(
            Some("miss"),
            recovered.headers.get("x-cache-status").map(String::as_str)
        );
    }

    #[derive(Clone)]
    struct FakeSliceEntry {
        header: ResponseHeader,
        meta: SliceResponseMeta,
        chunks: Vec<Bytes>,
    }

    struct FakeSliceStream {
        entry: FakeSliceEntry,
        cursor: usize,
        drained_counter: Arc<std::sync::atomic::AtomicUsize>,
        aborted_counter: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl SliceSubrequestStream for FakeSliceStream {
        fn response_header(&self) -> &ResponseHeader {
            &self.entry.header
        }

        fn meta(&self) -> SliceResponseMeta {
            self.entry.meta.clone()
        }

        async fn next_body_chunk(&mut self) -> pingora::Result<Option<Bytes>> {
            if self.cursor >= self.entry.chunks.len() {
                return Ok(None);
            }
            let chunk = self.entry.chunks[self.cursor].clone();
            self.cursor += 1;
            Ok(Some(chunk))
        }

        fn take_proxy_error(&mut self) -> Option<pingora::BError> {
            None
        }

        async fn finish_drained(self) {
            self.drained_counter
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        fn drain(self) {
            self.drained_counter
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        async fn abort(self) {
            self.aborted_counter
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    type FakeOpenedSlice = (u32, Option<(usize, usize)>, bool);

    struct FakeSliceRuntime {
        req: RequestHeader,
        slice_size: usize,
        script:
            HashMap<(u32, bool), std::collections::VecDeque<FakeSliceEntry>>,
        opened: Vec<FakeOpenedSlice>,
        evicted: Vec<SliceSlot>,
        purged_all: usize,
        sent_header: Option<(ResponseHeader, bool)>,
        downstream_body: Vec<u8>,
        finished_body: bool,
        keepalive_disabled: bool,
        fail_send_header: bool,
        fail_write: bool,
        drained_counter: Arc<std::sync::atomic::AtomicUsize>,
        aborted_counter: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl FakeSliceRuntime {
        fn new(req: RequestHeader, slice_size: usize) -> Self {
            Self {
                req,
                slice_size,
                script: HashMap::new(),
                opened: Vec::new(),
                evicted: Vec::new(),
                purged_all: 0,
                sent_header: None,
                downstream_body: Vec::new(),
                finished_body: false,
                keepalive_disabled: false,
                fail_send_header: false,
                fail_write: false,
                drained_counter: Arc::new(Default::default()),
                aborted_counter: Arc::new(Default::default()),
            }
        }

        fn with_status_slice(
            mut self,
            idx: u32,
            force_expired: bool,
            status: u16,
            body: &[u8],
        ) -> Self {
            let mut hdr = ResponseHeader::build(status, None).unwrap();
            hdr.insert_header(header::CONTENT_LENGTH, body.len().to_string())
                .unwrap();
            self.script
                .entry((idx, force_expired))
                .or_default()
                .push_back(FakeSliceEntry {
                    header: hdr,
                    meta: SliceResponseMeta {
                        slice_index: idx,
                        slice_start: u64::from(idx) * (self.slice_size as u64),
                        cache_phase: Some(CachePhase::Miss),
                        stale_cache_evictable: false,
                        ..Default::default()
                    },
                    chunks: if body.is_empty() {
                        Vec::new()
                    } else {
                        vec![Bytes::copy_from_slice(body)]
                    },
                });
            self
        }

        fn with_206_slice(
            mut self,
            idx: u32,
            force_expired: bool,
            total_len: u64,
            etag: &str,
            body: &[u8],
            phase: CachePhase,
        ) -> Self {
            let start = u64::from(idx) * (self.slice_size as u64);
            let end = start + (body.len() as u64) - 1;
            let mut hdr = ResponseHeader::build(206, None).unwrap();
            hdr.insert_header(
                header::CONTENT_RANGE,
                format!("bytes {start}-{end}/{total_len}"),
            )
            .unwrap();
            hdr.insert_header(header::CONTENT_LENGTH, body.len().to_string())
                .unwrap();
            hdr.insert_header(header::ETAG, etag).unwrap();
            let stale_evictable = matches!(
                phase,
                CachePhase::Hit | CachePhase::Stale | CachePhase::StaleUpdating
            );
            let mid = body.len() / 2;
            let chunks = if mid > 0 && mid < body.len() {
                vec![
                    Bytes::copy_from_slice(&body[..mid]),
                    Bytes::copy_from_slice(&body[mid..]),
                ]
            } else {
                vec![Bytes::copy_from_slice(body)]
            };
            self.script
                .entry((idx, force_expired))
                .or_default()
                .push_back(FakeSliceEntry {
                    header: hdr,
                    meta: SliceResponseMeta {
                        slice_index: idx,
                        slice_start: start,
                        cache_phase: Some(phase),
                        stale_cache_evictable: stale_evictable,
                        ..Default::default()
                    },
                    chunks,
                });
            self
        }

        fn with_416(
            mut self,
            idx: u32,
            total_len: u64,
            etag: Option<&str>,
        ) -> Self {
            let mut hdr = ResponseHeader::build(416, None).unwrap();
            hdr.insert_header(
                header::CONTENT_RANGE,
                format!("bytes */{total_len}"),
            )
            .unwrap();
            if let Some(tag) = etag {
                hdr.insert_header(header::ETAG, tag).unwrap();
            }
            self.script.entry((idx, false)).or_default().push_back(
                FakeSliceEntry {
                    header: hdr,
                    meta: SliceResponseMeta {
                        slice_index: idx,
                        slice_start: u64::from(idx) * (self.slice_size as u64),
                        cache_phase: Some(CachePhase::Bypass),
                        ..Default::default()
                    },
                    chunks: Vec::new(),
                },
            );
            self
        }
    }

    impl SliceRuntime for FakeSliceRuntime {
        type Sub = FakeSliceStream;

        fn req_header(&self) -> &RequestHeader {
            &self.req
        }

        fn slice_size(&self) -> usize {
            self.slice_size
        }

        async fn open_slice(
            &mut self,
            slice_index: u32,
            sub_range: Option<(usize, usize)>,
            force_expired: bool,
        ) -> pingora::Result<Self::Sub> {
            self.opened.push((slice_index, sub_range, force_expired));
            let mut entry = self
                .script
                .get_mut(&(slice_index, force_expired))
                .and_then(|q| q.pop_front())
                .ok_or_else(|| {
                    pingora::Error::explain(
                        pingora::ErrorType::ReadError,
                        "missing scripted fake slice",
                    )
                })?;
            if let Some((rs, re)) = sub_range {
                let mut combined = Vec::new();
                for c in &entry.chunks {
                    combined.extend_from_slice(c);
                }
                let actual_start = rs.min(combined.len());
                let actual_end = re.min(combined.len());
                entry.chunks = vec![Bytes::copy_from_slice(
                    &combined[actual_start..actual_end],
                )];
                entry.meta.sub_range_applied = true;
            }
            Ok(FakeSliceStream {
                entry,
                cursor: 0,
                drained_counter: self.drained_counter.clone(),
                aborted_counter: self.aborted_counter.clone(),
            })
        }

        async fn evict_slice_slot(&mut self, slot: SliceSlot) {
            self.evicted.push(slot);
        }

        async fn purge_all_slices(&mut self) {
            self.purged_all += 1;
        }

        fn record_upstream_from_meta(
            &self,
            _meta: &SliceResponseMeta,
            ctx: &mut Ctx,
        ) {
            ctx.upstream.address = "fake-upstream".into();
        }

        async fn send_downstream_header(
            &mut self,
            ctx: &mut Ctx,
            meta: &SliceResponseMeta,
            mut header: ResponseHeader,
            end_of_stream: bool,
        ) -> pingora::Result<()> {
            if self.fail_send_header {
                return Err(pingora::Error::new_down(
                    pingora::ErrorType::WriteError,
                ));
            }
            self.record_upstream_from_meta(meta, ctx);
            apply_slice_cache_headers(meta, &mut header, ctx);
            self.sent_header = Some((header, end_of_stream));
            Ok(())
        }

        async fn write_downstream_chunk(
            &mut self,
            _ctx: &mut Ctx,
            chunk: Bytes,
        ) -> pingora::Result<()> {
            if self.fail_write {
                return Err(pingora::Error::new_down(
                    pingora::ErrorType::WriteError,
                ));
            }
            self.downstream_body.extend_from_slice(&chunk);
            Ok(())
        }

        async fn finish_downstream_body(
            &mut self,
            _ctx: &mut Ctx,
        ) -> pingora::Result<()> {
            self.finished_body = true;
            Ok(())
        }

        fn disable_keepalive(&mut self) {
            self.keepalive_disabled = true;
        }
    }

    #[tokio::test]
    async fn test_fake_slice_runtime_stitches_and_trims_subrange() {
        let mut req = RequestHeader::build("GET", b"/asset.bin", None).unwrap();
        req.insert_header(header::HOST, "example.test").unwrap();
        req.insert_header(header::RANGE, "bytes=2-9").unwrap();
        let mut rt = FakeSliceRuntime::new(req, 4)
            .with_206_slice(0, false, 12, "\"v1\"", b"0123", CachePhase::Hit)
            .with_206_slice(1, false, 12, "\"v1\"", b"4567", CachePhase::Miss)
            .with_206_slice(2, false, 12, "\"v1\"", b"89AB", CachePhase::Hit);
        let mut ctx = Ctx::default();
        let action = execute_cache_slices(&mut rt, &mut ctx).await.unwrap();
        assert_eq!(SliceAction::Handled, action);
        assert_eq!(b"23456789", rt.downstream_body.as_slice());
        assert!(rt.finished_body);
        assert!(!rt.keepalive_disabled);
        let (hdr, eos) = rt.sent_header.unwrap();
        assert!(!eos);
        assert_eq!(StatusCode::PARTIAL_CONTENT, hdr.status);
        assert_eq!(
            Some("bytes 2-9/12"),
            hdr.headers
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
        );
        assert_eq!(
            Some("8"),
            hdr.headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
        );
        assert_eq!(
            vec![(0, None, false), (1, None, false), (2, Some((0, 2)), false),],
            rt.opened
        );
    }

    #[tokio::test]
    async fn test_fake_slice_runtime_heals_stale_and_purges_origin_change() {
        // 1. Stale cached slice 1 triggers `evict_slice_slot` + `force_expired` retry.
        let mut req = RequestHeader::build("GET", b"/heal.bin", None).unwrap();
        req.insert_header(header::HOST, "example.test").unwrap();
        let mut rt = FakeSliceRuntime::new(req.clone(), 4)
            .with_206_slice(0, false, 8, "\"new\"", b"NEW0", CachePhase::Miss)
            .with_206_slice(1, false, 8, "\"old\"", b"OLD1", CachePhase::Hit)
            .with_206_slice(1, true, 8, "\"new\"", b"NEW1", CachePhase::Miss);
        let mut ctx = Ctx::default();
        let action = execute_cache_slices(&mut rt, &mut ctx).await.unwrap();
        assert_eq!(SliceAction::Handled, action);
        assert_eq!(vec![SliceSlot::Segment { start: 4, end: 7 }], rt.evicted);
        assert_eq!(0, rt.purged_all);
        assert_eq!(b"NEW0NEW1", rt.downstream_body.as_slice());

        // 2. Persistent validator mismatch triggers `purge_all_slices` & disables keepalive.
        let mut rt_err = FakeSliceRuntime::new(req, 4)
            .with_206_slice(0, false, 8, "\"v1\"", b"AAA0", CachePhase::Miss)
            .with_206_slice(1, false, 8, "\"v2\"", b"BBB1", CachePhase::Miss);
        let err = execute_cache_slices(&mut rt_err, &mut Ctx::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("validator changed"));
        assert_eq!(1, rt_err.purged_all);
        assert!(rt_err.keepalive_disabled);
    }

    #[tokio::test]
    async fn test_fake_slice_runtime_416_short_circuit_and_reprobe() {
        // 1. Out-of-range initial probe answers 416 without touching slice 0.
        let mut req_416 = RequestHeader::build("GET", b"/r.bin", None).unwrap();
        req_416.insert_header(header::HOST, "example.test").unwrap();
        req_416.insert_header(header::RANGE, "bytes=12-15").unwrap();
        let mut rt_416 =
            FakeSliceRuntime::new(req_416, 4).with_416(3, 10, Some("\"v1\""));
        let action = execute_cache_slices(&mut rt_416, &mut Ctx::default())
            .await
            .unwrap();
        assert_eq!(SliceAction::Handled, action);
        assert_eq!(vec![(3, None, false)], rt_416.opened);
        let (hdr, eos) = rt_416.sent_header.unwrap();
        assert!(eos);
        assert_eq!(StatusCode::RANGE_NOT_SATISFIABLE, hdr.status);
        assert_eq!(
            Some("bytes */10"),
            hdr.headers
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
        );

        // 2. Origin grew so slice 2 returns `416 */12` while client asks
        // `bytes=8-11`; orchestrator re-probes slice 0 and completes slice 2.
        let mut req_reprobe =
            RequestHeader::build("GET", b"/r.bin", None).unwrap();
        req_reprobe
            .insert_header(header::HOST, "example.test")
            .unwrap();
        req_reprobe
            .insert_header(header::RANGE, "bytes=8-11")
            .unwrap();
        let mut rt_re = FakeSliceRuntime::new(req_reprobe, 4)
            .with_416(2, 12, None)
            .with_206_slice(0, false, 12, "\"v2\"", b"0123", CachePhase::Miss)
            .with_206_slice(2, false, 12, "\"v2\"", b"89AB", CachePhase::Miss);
        let a2 = execute_cache_slices(&mut rt_re, &mut Ctx::default())
            .await
            .unwrap();
        assert_eq!(SliceAction::Handled, a2);
        assert_eq!(b"89AB", rt_re.downstream_body.as_slice());
        assert_eq!(
            vec![(2, None, false), (0, None, false), (2, None, false)],
            rt_re.opened
        );
    }

    #[tokio::test]
    async fn test_slice_abort_paths_release_upstream_processing() {
        let h = spawn_slice_harness(4, b"0123456789", r#""p1""#).await;

        // 1. HEAD against 200 full-body with a 512 KiB payload must abort the
        //    upstream GET subrequest and drop processing back to 0 immediately.
        let large_body = Bytes::from(vec![b'X'; 512 * 1024]);
        h.origin.set_behavior(OriginBehavior::Force200 {
            payload: large_body,
            etag: Some(r#""big-200""#.to_string()),
        });
        let r_head_200 =
            send_http(h.proxy_addr, "HEAD", "/big-200.bin", &[]).await;
        assert_eq!(200, r_head_200.status);
        assert!(r_head_200.body.is_empty());
        assert_eq!(
            Some("524288"),
            r_head_200.headers.get("content-length").map(String::as_str)
        );
        assert_eq!(0, h.upstream.stats().processing);

        // 2. 200 full-body with invalid Range -> 416 abort path.
        let r_200_416 = send_http(
            h.proxy_addr,
            "GET",
            "/big-200.bin",
            &[("Range", "bytes=999999-1000000")],
        )
        .await;
        assert_eq!(416, r_200_416.status);
        assert_eq!(0, h.upstream.stats().processing);

        // 3. 200 full-body with If-None-Match -> 304 abort path.
        let r_200_304 = send_http(
            h.proxy_addr,
            "GET",
            "/big-200.bin",
            &[("If-None-Match", r#""big-200""#)],
        )
        .await;
        assert_eq!(304, r_200_304.status);
        assert_eq!(0, h.upstream.stats().processing);

        // 4. 200 full-body with multi-range -> RangeType::Multi abort + uncached fallback.
        h.origin.set_behavior(OriginBehavior::Force200 {
            payload: Bytes::from_static(b"0123456789"),
            etag: Some(r#""small-200""#.to_string()),
        });
        h.origin.take_requests();
        let r_multi = send_http(
            h.proxy_addr,
            "GET",
            "/small-200.bin",
            &[("Range", "bytes=0-1, 4-5")],
        )
        .await;
        assert_eq!(200, r_multi.status);
        assert_eq!(b"0123456789", r_multi.body.as_slice());
        assert_eq!(2, h.origin.take_requests().len());
        assert_eq!(0, h.upstream.stats().processing);

        // 5. HEAD and GET against 404 with non-empty body.
        h.origin.set_behavior(OriginBehavior::FixedStatus {
            status: 404,
            reason: "Not Found",
            body: Bytes::from_static(b"<html>not found payload</html>"),
        });
        let r_head_404 =
            send_http(h.proxy_addr, "HEAD", "/missing.html", &[]).await;
        assert_eq!(404, r_head_404.status);
        assert!(r_head_404.body.is_empty());
        assert_eq!(0, h.upstream.stats().processing);

        let r_get_404 =
            send_http(h.proxy_addr, "GET", "/missing.html", &[]).await;
        assert_eq!(404, r_get_404.status);
        assert_eq!(
            b"<html>not found payload</html>",
            r_get_404.body.as_slice()
        );
        assert_eq!(0, h.upstream.stats().processing);

        // 6. Ranged 206 origin returning 416 on out-of-bounds probe.
        h.origin.set_behavior(OriginBehavior::Ranged {
            payload: Bytes::from_static(b"0123456789"),
            etag: Some(r#""r416""#.to_string()),
            last_modified: None,
            cache_control: Some("max-age=60".to_string()),
            cache_tag: None,
            rotate_after_slice0: None,
        });
        let r_416 = send_http(
            h.proxy_addr,
            "GET",
            "/r416.bin",
            &[("Range", "bytes=50-60")],
        )
        .await;
        assert_eq!(416, r_416.status);
        assert_eq!(0, h.upstream.stats().processing);
    }

    #[tokio::test]
    async fn test_slice_credential_pool_injects_and_rotates_on_429() {
        use pingap_core::{UpstreamAttemptAction, UpstreamAttemptHook};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct MockAuthAndHidePlugin {
            calls: AtomicUsize,
        }
        #[async_trait]
        impl Plugin for MockAuthAndHidePlugin {
            fn step(&self) -> PluginStep {
                PluginStep::Request
            }
            async fn handle_request(
                &self,
                step: PluginStep,
                session: &mut Session,
                _ctx: &mut Ctx,
            ) -> pingora::Result<RequestPluginResult> {
                if step != PluginStep::Request {
                    return Ok(RequestPluginResult::Skipped);
                }
                self.calls.fetch_add(1, Ordering::Relaxed);
                let ok = session
                    .req_header()
                    .headers
                    .get("x-client-key")
                    .and_then(|v| v.to_str().ok())
                    == Some("client-secret");
                if !ok {
                    return Ok(RequestPluginResult::Respond(HttpResponse {
                        status: StatusCode::UNAUTHORIZED,
                        ..Default::default()
                    }));
                }
                session.req_header_mut().remove_header("x-client-key");
                Ok(RequestPluginResult::Continue)
            }
        }

        struct MockProxyUpstreamHeaderPlugin {
            calls: AtomicUsize,
        }
        #[async_trait]
        impl Plugin for MockProxyUpstreamHeaderPlugin {
            fn step(&self) -> PluginStep {
                PluginStep::ProxyUpstream
            }
            async fn handle_request(
                &self,
                step: PluginStep,
                session: &mut Session,
                _ctx: &mut Ctx,
            ) -> pingora::Result<RequestPluginResult> {
                if step != PluginStep::ProxyUpstream {
                    return Ok(RequestPluginResult::Skipped);
                }
                self.calls.fetch_add(1, Ordering::Relaxed);
                let _ = session
                    .req_header_mut()
                    .append_header("x-proxy-once", "v1");
                Ok(RequestPluginResult::Continue)
            }
        }

        struct PoolState {
            key1_cooled: AtomicBool,
        }
        struct MockCredHook {
            pool: Arc<PoolState>,
            current_key: Option<&'static str>,
        }
        impl UpstreamAttemptHook for MockCredHook {
            fn prepare_upstream_request(
                &mut self,
                _upstream_name: &str,
                upstream_request: &mut RequestHeader,
            ) -> pingora::Result<()> {
                let key = if !self.pool.key1_cooled.load(Ordering::Relaxed) {
                    "Bearer key-1"
                } else {
                    "Bearer key-2"
                };
                self.current_key = Some(key);
                let _ =
                    upstream_request.insert_header(header::AUTHORIZATION, key);
                Ok(())
            }
            fn on_upstream_status(
                &mut self,
                _upstream_name: &str,
                status: StatusCode,
            ) -> UpstreamAttemptAction {
                if status == StatusCode::TOO_MANY_REQUESTS
                    && self.current_key == Some("Bearer key-1")
                {
                    self.pool.key1_cooled.store(true, Ordering::Relaxed);
                    UpstreamAttemptAction::RetryWithFreshCredential
                } else {
                    UpstreamAttemptAction::None
                }
            }
        }
        struct MockCredPoolPlugin {
            step: PluginStep,
            pool: Arc<PoolState>,
        }
        #[async_trait]
        impl Plugin for MockCredPoolPlugin {
            fn step(&self) -> PluginStep {
                self.step
            }
            async fn handle_request(
                &self,
                step: PluginStep,
                _session: &mut Session,
                ctx: &mut Ctx,
            ) -> pingora::Result<RequestPluginResult> {
                if step != self.step {
                    return Ok(RequestPluginResult::Skipped);
                }
                ctx.push_upstream_attempt_hook(Box::new(MockCredHook {
                    pool: Arc::clone(&self.pool),
                    current_key: None,
                }));
                Ok(RequestPluginResult::Continue)
            }
        }

        async fn run_cred_test(
            h: Harness,
            auth: Arc<MockAuthAndHidePlugin>,
            proxy_hdr: Arc<MockProxyUpstreamHeaderPlugin>,
            step: PluginStep,
        ) {
            // Origin enforces Authorization and rate-limits `Bearer key-1` on slice 1 (`bytes=4-7`).
            h.origin.set_custom_override(Some(Box::new(|req| {
                let auth_hdr =
                    req.headers.get("authorization").map(String::as_str);
                let range = req.headers.get("range").map(String::as_str);
                match auth_hdr {
                    Some("Bearer key-1") if range == Some("bytes=4-7") => Some(
                        b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec(),
                    ),
                    Some("Bearer key-1") | Some("Bearer key-2") => None,
                    _ => Some(
                        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec(),
                    ),
                }
            })));

            let resp = send_http(
                h.proxy_addr,
                "GET",
                "/secured.bin",
                &[("x-client-key", "client-secret")],
            )
            .await;
            assert_eq!(200, resp.status, "step={step:?}");
            assert_eq!(b"0123456789", resp.body.as_slice(), "step={step:?}");
            assert_eq!(
                Some("miss"),
                resp.headers.get("x-cache-status").map(String::as_str)
            );
            assert_eq!(0, h.upstream.stats().processing);

            // Downstream Request auth & ProxyUpstream header plugins ran ONLY on main request.
            assert_eq!(1, auth.calls.load(Ordering::Relaxed));
            assert_eq!(1, proxy_hdr.calls.load(Ordering::Relaxed));

            let origin_reqs = h.origin.take_requests();
            assert_eq!(4, origin_reqs.len(), "{origin_reqs:?}");
            assert_eq!(
                Some("Bearer key-1"),
                origin_reqs[0]
                    .headers
                    .get("authorization")
                    .map(String::as_str)
            );
            assert_eq!(
                Some("Bearer key-1"),
                origin_reqs[1]
                    .headers
                    .get("authorization")
                    .map(String::as_str)
            );
            assert_eq!(
                Some("Bearer key-2"),
                origin_reqs[2]
                    .headers
                    .get("authorization")
                    .map(String::as_str)
            );
            assert_eq!(
                Some("Bearer key-2"),
                origin_reqs[3]
                    .headers
                    .get("authorization")
                    .map(String::as_str)
            );
            assert!(origin_reqs.iter().all(|r| {
                !r.headers.contains_key("x-client-key")
                    && r.headers.get("x-proxy-once").map(String::as_str)
                        == Some("v1")
            }));

            // Second GET is served 100% from cache with 0 origin calls.
            let resp_hit = send_http(
                h.proxy_addr,
                "GET",
                "/secured.bin",
                &[("x-client-key", "client-secret")],
            )
            .await;
            assert_eq!(200, resp_hit.status);
            assert_eq!(b"0123456789", resp_hit.body.as_slice());
            assert_eq!(
                Some("hit"),
                resp_hit.headers.get("x-cache-status").map(String::as_str)
            );
            assert!(h.origin.take_requests().is_empty());
        }

        for (step, populate_cfg) in [
            (PluginStep::Request, false),
            (PluginStep::ProxyUpstream, true),
        ] {
            let auth = Arc::new(MockAuthAndHidePlugin {
                calls: AtomicUsize::new(0),
            });
            let proxy_hdr = Arc::new(MockProxyUpstreamHeaderPlugin {
                calls: AtomicUsize::new(0),
            });
            let cred_pool = Arc::new(MockCredPoolPlugin {
                step,
                pool: Arc::new(PoolState {
                    key1_cooled: AtomicBool::new(false),
                }),
            });

            if populate_cfg {
                struct MockQuotaPlugin {
                    calls: AtomicUsize,
                }
                #[async_trait]
                impl Plugin for MockQuotaPlugin {
                    fn step(&self) -> PluginStep {
                        PluginStep::Request
                    }
                    async fn handle_request(
                        &self,
                        step: PluginStep,
                        _session: &mut Session,
                        ctx: &mut Ctx,
                    ) -> pingora::Result<RequestPluginResult>
                    {
                        if step != PluginStep::Request {
                            return Ok(RequestPluginResult::Skipped);
                        }
                        self.calls.fetch_add(1, Ordering::Relaxed);
                        struct NoopHook;
                        impl UpstreamAttemptHook for NoopHook {
                            fn prepare_upstream_request(
                                &mut self,
                                _upstream_name: &str,
                                _upstream_request: &mut RequestHeader,
                            ) -> pingora::Result<()>
                            {
                                Ok(())
                            }
                        }
                        ctx.push_upstream_attempt_hook(Box::new(NoopHook));
                        Ok(RequestPluginResult::Continue)
                    }
                }
                let quota = Arc::new(MockQuotaPlugin {
                    calls: AtomicUsize::new(0),
                });
                let h = spawn_slice_harness_with(
                    4,
                    b"0123456789",
                    r#""cp-v1""#,
                    vec![
                        ("auth", auth.clone()),
                        ("quota", quota.clone()),
                        ("reqHdr", proxy_hdr.clone()),
                        ("credPool", cred_pool),
                    ],
                    None,
                    None,
                    true,
                )
                .await;
                run_cred_test(h, auth, proxy_hdr, step).await;
                // Ran once per main client request (miss + hit), never on slice subrequests.
                assert_eq!(2, quota.calls.load(Ordering::Relaxed));
            } else {
                let h = spawn_slice_harness_with(
                    4,
                    b"0123456789",
                    r#""cp-v1""#,
                    vec![
                        ("auth", auth.clone()),
                        ("reqHdr", proxy_hdr.clone()),
                        ("credPool", cred_pool),
                    ],
                    None,
                    None,
                    false,
                )
                .await;
                run_cred_test(h, auth, proxy_hdr, step).await;
            }
        }
    }

    #[tokio::test]
    async fn test_slice_upstream_response_headers_strips_set_cookie_before_cache()
     {
        use pingap_core::ResponsePluginResult;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct MockRespHeadersPlugin {
            upstream_calls: AtomicUsize,
            downstream_calls: AtomicUsize,
        }
        #[async_trait]
        impl Plugin for MockRespHeadersPlugin {
            fn handle_upstream_response(
                &self,
                _session: &mut Session,
                _ctx: &mut Ctx,
                upstream_response: &mut ResponseHeader,
            ) -> pingora::Result<ResponsePluginResult> {
                self.upstream_calls.fetch_add(1, Ordering::Relaxed);
                upstream_response.remove_header(&header::SET_COOKIE);
                let _ =
                    upstream_response.insert_header("cache-tag", "media-slice");
                Ok(ResponsePluginResult::Modified)
            }
            async fn handle_response(
                &self,
                _session: &mut Session,
                _ctx: &mut Ctx,
                upstream_response: &mut ResponseHeader,
            ) -> pingora::Result<ResponsePluginResult> {
                self.downstream_calls.fetch_add(1, Ordering::Relaxed);
                let _ =
                    upstream_response.append_header("x-downstream-once", "1");
                Ok(ResponsePluginResult::Modified)
            }
        }

        let resp_hdrs = Arc::new(MockRespHeadersPlugin {
            upstream_calls: AtomicUsize::new(0),
            downstream_calls: AtomicUsize::new(0),
        });
        let h = spawn_slice_harness_with(
            4,
            b"0123456789",
            r#""rh-v1""#,
            vec![("respHeaders", resp_hdrs.clone())],
            None,
            None,
            false,
        )
        .await;

        // Origin includes `Set-Cookie` on every 206 slice; without upstream-mode
        // header stripping before `response_cache_filter`, nothing would cache.
        h.origin.set_custom_override(Some(Box::new(|req| {
            let range = req.headers.get("range").map(String::as_str);
            let mut raw = format_ranged_response(
                &Bytes::from_static(b"0123456789"),
                range,
                Some(r#""rh-v1""#),
                None,
                Some("max-age=60"),
                None,
                None,
                req.method == "HEAD",
            );
            let marker = b"\r\n\r\n";
            let pos = raw.windows(4).position(|w| w == marker).unwrap();
            let mut injected = raw[..pos].to_vec();
            injected.extend_from_slice(b"\r\nSet-Cookie: sid=secret");
            injected.extend_from_slice(&raw[pos..]);
            raw = injected;
            Some(raw)
        })));

        let r1 = send_http(h.proxy_addr, "GET", "/cookie.bin", &[]).await;
        assert_eq!(200, r1.status);
        assert_eq!(b"0123456789", r1.body.as_slice());
        assert_eq!(
            Some("miss"),
            r1.headers.get("x-cache-status").map(String::as_str)
        );
        assert!(!r1.headers.contains_key("set-cookie"));
        assert_eq!(
            Some("media-slice"),
            r1.headers.get("cache-tag").map(String::as_str)
        );
        assert_eq!(
            Some("1"),
            r1.headers.get("x-downstream-once").map(String::as_str)
        );
        assert_eq!(3, h.origin.take_requests().len());
        assert_eq!(3, resp_hdrs.upstream_calls.load(Ordering::Relaxed));
        assert_eq!(1, resp_hdrs.downstream_calls.load(Ordering::Relaxed));
        assert_eq!(0, h.upstream.stats().processing);

        // Second request must hit cached slices cleanly.
        let r2 = send_http(h.proxy_addr, "GET", "/cookie.bin", &[]).await;
        assert_eq!(200, r2.status);
        assert_eq!(b"0123456789", r2.body.as_slice());
        assert_eq!(
            Some("hit"),
            r2.headers.get("x-cache-status").map(String::as_str)
        );
        assert!(!r2.headers.contains_key("set-cookie"));
        assert_eq!(
            Some("media-slice"),
            r2.headers.get("cache-tag").map(String::as_str)
        );
        assert!(h.origin.take_requests().is_empty());
        assert_eq!(2, resp_hdrs.downstream_calls.load(Ordering::Relaxed));

        // Tag added by `UpstreamResponse` plugin also participates in tag purge.
        let r_purge = send_http(
            h.proxy_addr,
            "PURGE",
            "/",
            &[("Cache-Tag", "media-slice")],
        )
        .await;
        assert_eq!(204, r_purge.status);
        let r3 = send_http(h.proxy_addr, "GET", "/cookie.bin", &[]).await;
        assert_eq!(
            Some("miss"),
            r3.headers.get("x-cache-status").map(String::as_str)
        );
    }

    #[tokio::test]
    async fn test_slice_upstream_meta_and_timing_miss_vs_hit() {
        use pingap_core::ResponsePluginResult;

        #[derive(Clone, Debug, PartialEq, Eq)]
        struct Snapshot {
            upstream_name: String,
            upstream_addr: String,
            upstream_response: Option<i32>,
        }
        struct SnapshotPlugin {
            snapshots: Mutex<Vec<Snapshot>>,
        }
        #[async_trait]
        impl Plugin for SnapshotPlugin {
            async fn handle_response(
                &self,
                _session: &mut Session,
                ctx: &mut Ctx,
                _upstream_response: &mut ResponseHeader,
            ) -> pingora::Result<ResponsePluginResult> {
                self.snapshots.lock().push(Snapshot {
                    upstream_name: ctx.upstream.name.to_string(),
                    upstream_addr: ctx.upstream.address.to_string(),
                    upstream_response: ctx.timing.upstream_response,
                });
                Ok(ResponsePluginResult::Unchanged)
            }
        }

        let snap = Arc::new(SnapshotPlugin {
            snapshots: Mutex::new(Vec::new()),
        });
        let (log_tx, mut log_rx) =
            tokio::sync::mpsc::channel::<bytes::BytesMut>(8);
        let h = spawn_slice_harness_with(
            4,
            b"0123456789",
            r#""meta-v1""#,
            vec![("snap", snap.clone())],
            Some("{:upstream_name}|{:upstream_addr}|{:upstream_response_time}"),
            Some(log_tx),
            false,
        )
        .await;

        let expected_addr = h
            .upstream
            .stats()
            .backend_stats
            .keys()
            .next()
            .cloned()
            .unwrap_or_else(|| {
                // Fall back to resolved peer address from `MockOrigin` request if stats map is empty.
                String::new()
            });

        // 1. Multi-chunk cache miss sets `ctx.upstream.name`, `ctx.upstream.address`,
        //    and `ctx.timing.upstream_response` BEFORE body streaming finishes.
        let r_miss = send_http(h.proxy_addr, "GET", "/meta.bin", &[]).await;
        assert_eq!(200, r_miss.status);
        assert_eq!(b"0123456789", r_miss.body.as_slice());
        assert_eq!(3, h.origin.take_requests().len());

        let log_miss =
            tokio::time::timeout(Duration::from_secs(2), log_rx.recv())
                .await
                .unwrap()
                .unwrap();
        let log_miss_str = std::str::from_utf8(&log_miss).unwrap().to_string();
        let miss_parts: Vec<&str> = log_miss_str.split('|').collect();
        assert_eq!(3, miss_parts.len(), "{log_miss_str:?}");
        assert_eq!("origin", miss_parts[0]);
        assert!(!miss_parts[1].is_empty(), "{log_miss_str:?}");
        if !expected_addr.is_empty() {
            assert_eq!(expected_addr, miss_parts[1]);
        }
        assert!(miss_parts[2].parse::<u32>().is_ok(), "{log_miss_str:?}");

        // 2. 100% cache hit leaves `ctx.upstream.address` empty and `ctx.timing.upstream_response` `None`.
        let r_hit = send_http(h.proxy_addr, "GET", "/meta.bin", &[]).await;
        assert_eq!(200, r_hit.status);
        assert_eq!(b"0123456789", r_hit.body.as_slice());
        assert_eq!(
            Some("hit"),
            r_hit.headers.get("x-cache-status").map(String::as_str)
        );
        assert!(h.origin.take_requests().is_empty());

        let log_hit =
            tokio::time::timeout(Duration::from_secs(2), log_rx.recv())
                .await
                .unwrap()
                .unwrap();
        let log_hit_str = std::str::from_utf8(&log_hit).unwrap().to_string();
        let hit_parts: Vec<&str> = log_hit_str.split('|').collect();
        assert_eq!(3, hit_parts.len(), "{log_hit_str:?}");
        assert_eq!("", hit_parts[0], "{log_hit_str:?}");
        assert_eq!("", hit_parts[1], "{log_hit_str:?}");
        assert_eq!("", hit_parts[2], "{log_hit_str:?}");

        let snaps = snap.snapshots.lock().clone();
        assert_eq!(2, snaps.len());
        assert_eq!("origin", snaps[0].upstream_name);
        assert!(!snaps[0].upstream_addr.is_empty());
        assert!(snaps[0].upstream_response.is_some());

        assert_eq!("", snaps[1].upstream_name);
        assert_eq!("", snaps[1].upstream_addr);
        assert_eq!(None, snaps[1].upstream_response);

        // 3. Mixed partial hit (slice 0 cached, slices 1..2 miss) sets upstream name/addr/timing.
        let r_part = send_http(
            h.proxy_addr,
            "GET",
            "/mixed.bin",
            &[("Range", "bytes=0-3")],
        )
        .await;
        assert_eq!(206, r_part.status);
        let _ = log_rx.recv().await.unwrap();
        h.origin.take_requests();

        let r_mixed = send_http(h.proxy_addr, "GET", "/mixed.bin", &[]).await;
        assert_eq!(200, r_mixed.status);
        assert_eq!(b"0123456789", r_mixed.body.as_slice());
        assert_eq!(2, h.origin.take_requests().len());
        let log_mixed =
            tokio::time::timeout(Duration::from_secs(2), log_rx.recv())
                .await
                .unwrap()
                .unwrap();
        let log_mixed_str =
            std::str::from_utf8(&log_mixed).unwrap().to_string();
        let mixed_parts: Vec<&str> = log_mixed_str.split('|').collect();
        assert_eq!("origin", mixed_parts[0], "{log_mixed_str:?}");
        assert!(!mixed_parts[1].is_empty(), "{log_mixed_str:?}");
        assert!(mixed_parts[2].parse::<u32>().is_ok(), "{log_mixed_str:?}");
    }

    #[tokio::test]
    async fn test_fake_slice_runtime_preserves_cache_on_transient_5xx_and_429()
    {
        let mut req = RequestHeader::build("GET", b"/asset.bin", None).unwrap();
        req.insert_header(header::HOST, "example.test").unwrap();

        // 1. Transient 503 on slice 1 must NOT purge cached slices.
        let mut rt_503 = FakeSliceRuntime::new(req.clone(), 4)
            .with_206_slice(0, false, 8, "\"v1\"", b"AAA0", CachePhase::Miss)
            .with_status_slice(1, false, 503, b"unavailable");
        let err_503 = execute_cache_slices(&mut rt_503, &mut Ctx::default())
            .await
            .unwrap_err();
        assert!(err_503.to_string().contains("503"), "{err_503}");
        assert_eq!(0, rt_503.purged_all);
        assert!(rt_503.keepalive_disabled);

        // 2. Transient 429 on slice 1 after evicting stale slice 1 must NOT purge all slices.
        let mut rt_429 = FakeSliceRuntime::new(req.clone(), 4)
            .with_206_slice(0, false, 8, "\"v2\"", b"BBB0", CachePhase::Hit)
            .with_206_slice(1, false, 8, "\"v1\"", b"OLD1", CachePhase::Hit)
            .with_status_slice(1, true, 429, b"rate limited");
        let err_429 = execute_cache_slices(&mut rt_429, &mut Ctx::default())
            .await
            .unwrap_err();
        assert!(err_429.to_string().contains("429"), "{err_429}");
        assert_eq!(
            vec![SliceSlot::Segment { start: 4, end: 7 }],
            rt_429.evicted
        );
        assert_eq!(0, rt_429.purged_all);
        assert!(rt_429.keepalive_disabled);

        // 3. Genuine origin representation changes (200 OK or 416) DO purge slices.
        let mut rt_200 = FakeSliceRuntime::new(req.clone(), 4)
            .with_206_slice(0, false, 8, "\"v1\"", b"AAA0", CachePhase::Miss)
            .with_status_slice(1, false, 200, b"fullbody");
        let _ = execute_cache_slices(&mut rt_200, &mut Ctx::default())
            .await
            .unwrap_err();
        assert_eq!(1, rt_200.purged_all);

        let mut rt_416 = FakeSliceRuntime::new(req, 4)
            .with_206_slice(0, false, 8, "\"v1\"", b"AAA0", CachePhase::Miss)
            .with_416(1, 4, None);
        let _ = execute_cache_slices(&mut rt_416, &mut Ctx::default())
            .await
            .unwrap_err();
        assert_eq!(1, rt_416.purged_all);
    }

    #[tokio::test]
    async fn test_fake_slice_runtime_u32_overflow_rejected_before_header() {
        // 1. Both start and end beyond u32::MAX (slice_size = 1) must return 500
        //    BEFORE writing downstream headers.
        let mut req_beyond =
            RequestHeader::build("GET", b"/huge.bin", None).unwrap();
        req_beyond
            .insert_header(header::HOST, "example.test")
            .unwrap();
        req_beyond
            .insert_header(header::RANGE, "bytes=5000000000-5000000001")
            .unwrap();
        let total = 5_000_000_010u64;
        let mut rt_beyond = FakeSliceRuntime::new(req_beyond, 1)
            .with_206_slice(
                0,
                false,
                total,
                "\"huge\"",
                b"X",
                CachePhase::Miss,
            );
        let err = execute_cache_slices(&mut rt_beyond, &mut Ctx::default())
            .await
            .unwrap_err();
        assert_eq!(pingora::ErrorType::HTTPStatus(500), *err.etype());
        assert!(rt_beyond.sent_header.is_none());
        assert_eq!(
            1,
            rt_beyond
                .drained_counter
                .load(std::sync::atomic::Ordering::Relaxed)
        );

        // 2. Range 0..=u32::MAX must not overflow u32 `last_idx - first_idx + 1`.
        let mut req_wrap =
            RequestHeader::build("GET", b"/huge.bin", None).unwrap();
        req_wrap
            .insert_header(header::HOST, "example.test")
            .unwrap();
        req_wrap
            .insert_header(header::RANGE, format!("bytes=0-{}", u32::MAX))
            .unwrap();
        let mut rt_wrap = FakeSliceRuntime::new(req_wrap, 1).with_206_slice(
            0,
            false,
            total,
            "\"huge\"",
            b"X",
            CachePhase::Miss,
        );
        let err_wrap = execute_cache_slices(&mut rt_wrap, &mut Ctx::default())
            .await
            .unwrap_err();
        assert_eq!(pingora::ErrorType::HTTPStatus(500), *err_wrap.etype());
        assert!(rt_wrap.sent_header.is_none());

        // 3. Range beyond u32::MAX against a small file still answers 416.
        let mut req_416 =
            RequestHeader::build("GET", b"/small.bin", None).unwrap();
        req_416.insert_header(header::HOST, "example.test").unwrap();
        req_416
            .insert_header(header::RANGE, "bytes=5000000000-5000000001")
            .unwrap();
        let mut rt_416 = FakeSliceRuntime::new(req_416, 1).with_206_slice(
            0,
            false,
            10,
            "\"small\"",
            b"0",
            CachePhase::Miss,
        );
        let action = execute_cache_slices(&mut rt_416, &mut Ctx::default())
            .await
            .unwrap();
        assert_eq!(SliceAction::Handled, action);
        assert_eq!(
            Some(StatusCode::RANGE_NOT_SATISFIABLE),
            rt_416.sent_header.map(|(h, _)| h.status)
        );
    }

    #[tokio::test]
    async fn test_fake_slice_runtime_write_error_drains_and_disables_keepalive()
    {
        let mut req = RequestHeader::build("GET", b"/drop.bin", None).unwrap();
        req.insert_header(header::HOST, "example.test").unwrap();
        let mut rt = FakeSliceRuntime::new(req, 4)
            .with_206_slice(0, false, 8, "\"v1\"", b"0123", CachePhase::Miss)
            .with_206_slice(1, false, 8, "\"v1\"", b"4567", CachePhase::Miss);
        rt.fail_write = true;

        let err = execute_cache_slices(&mut rt, &mut Ctx::default())
            .await
            .unwrap_err();
        assert_eq!(&pingora::ErrorSource::Downstream, err.esource());
        assert!(rt.keepalive_disabled);
        assert_eq!(
            1,
            rt.drained_counter
                .load(std::sync::atomic::Ordering::Relaxed)
        );
    }

    #[tokio::test]
    async fn test_server_slice_runtime_maps_downstream_disconnect_to_499_and_subrequest_error()
     {
        // 1. Downstream write failure inside ServerSliceRuntime converts via
        //    `.into_down()` so `Server` classifies it as 499 instead of 500.
        let make_duplex_session = || async {
            let (mut client, server) = tokio::io::duplex(64 * 1024);
            client
                .write_all(
                    b"GET /asset.bin HTTP/1.1\r\nHost: example.test\r\n\r\n",
                )
                .await
                .unwrap();
            let mut session = Session::new_h1(Box::new(server));
            session.read_request().await.unwrap();
            (session, client)
        };

        let cache_dir = TempDir::new().unwrap();
        let http_cache =
            new_cache_backend(&cache_dir.path().to_string_lossy()).unwrap();
        let pingap_conf = PingapConfig::new(
            br#"
[upstreams.origin]
addrs = ["127.0.0.1:1"]
[locations.lo]
upstream = "origin"
path = "/"
[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#,
            false,
        )
        .unwrap();
        let location = Arc::new(
            Location::new("lo", &pingap_conf.locations["lo"]).unwrap(),
        );
        let confs = crate::server_conf::parse_from_conf(pingap_conf);
        let server = Arc::new(
            crate::Server::new(
                &confs[0],
                crate::AppContext {
                    logger: None,
                    config_manager: Arc::new(
                        new_file_config_manager(
                            &cache_dir
                                .path()
                                .join("cfg.toml")
                                .to_string_lossy(),
                        )
                        .unwrap(),
                    ),
                    server_locations_provider: Arc::new({
                        struct EmptyRoutes;
                        impl crate::ServerLocationsProvider for EmptyRoutes {
                            fn get(
                                &self,
                                _name: &str,
                            ) -> Option<Arc<crate::ServerLocationRoute>>
                            {
                                None
                            }
                        }
                        EmptyRoutes
                    }),
                    location_provider: Arc::new({
                        struct OneLoc(Arc<Location>);
                        impl LocationProvider for OneLoc {
                            fn get(
                                &self,
                                _name: &str,
                            ) -> Option<Arc<Location>>
                            {
                                Some(self.0.clone())
                            }
                            fn stats(&self) -> HashMap<String, LocationStats> {
                                HashMap::new()
                            }
                        }
                        OneLoc(location.clone())
                    }),
                    upstream_provider: Arc::new({
                        struct EmptyUp;
                        impl UpstreamProvider for EmptyUp {
                            fn get(
                                &self,
                                _name: &str,
                            ) -> Option<Arc<Upstream>>
                            {
                                None
                            }
                            fn list(&self) -> Vec<(String, Arc<Upstream>)> {
                                Vec::new()
                            }
                        }
                        EmptyUp
                    }),
                    plugin_provider: Arc::new({
                        struct EmptyPlugins;
                        impl PluginProvider for EmptyPlugins {
                            fn get(
                                &self,
                                _name: &str,
                            ) -> Option<Arc<dyn Plugin>>
                            {
                                None
                            }
                        }
                        EmptyPlugins
                    }),
                    certificate_provider: Arc::new({
                        struct EmptyCerts;
                        impl pingap_certificate::CertificateProvider
                            for EmptyCerts
                        {
                            fn get(
                                &self,
                                _sni: &str,
                            ) -> Option<Arc<TlsCertificate>>
                            {
                                None
                            }
                            fn list(&self) -> Arc<DynamicCertificates> {
                                Arc::new(AHashMap::new())
                            }
                            fn store(&self, _data: DynamicCertificates) {}
                        }
                        EmptyCerts
                    }),
                    listeners: crate::ListenerRegistry::new(),
                },
            )
            .unwrap(),
        );

        let mut ctx = Ctx::default();
        ctx.upstream.location_instance = Some(location);
        ctx.cache.get_or_insert_default().slice = Some(CacheSliceConfig {
            slice_size: 4,
            max_file_size: 1024,
            storage: http_cache,
            eviction: None,
            lock: None,
            lock_retries: None,
            lock_timeout: None,
        });

        let (mut s_hdr, client_hdr) = make_duplex_session().await;
        drop(client_hdr);
        let tpl_hdr =
            SliceRequestTemplate::from_main(s_hdr.req_header(), &ctx, None)
                .unwrap();
        let mut rt_hdr = ServerSliceRuntime {
            server: &server,
            session: &mut s_hdr,
            tpl: tpl_hdr,
            header_sent: false,
        };
        let hdr = ResponseHeader::build(200, None).unwrap();
        let err_hdr = rt_hdr
            .send_downstream_header(
                &mut ctx,
                &SliceResponseMeta::default(),
                hdr,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(&pingora::ErrorSource::Downstream, err_hdr.esource());

        let (mut s_chunk, client_chunk) = make_duplex_session().await;
        let tpl_chunk =
            SliceRequestTemplate::from_main(s_chunk.req_header(), &ctx, None)
                .unwrap();
        let mut rt_chunk = ServerSliceRuntime {
            server: &server,
            session: &mut s_chunk,
            tpl: tpl_chunk,
            header_sent: false,
        };
        let mut hdr_chunk = ResponseHeader::build(200, None).unwrap();
        hdr_chunk
            .insert_header(header::CONTENT_LENGTH, "8")
            .unwrap();
        rt_chunk
            .send_downstream_header(
                &mut ctx,
                &SliceResponseMeta::default(),
                hdr_chunk,
                false,
            )
            .await
            .unwrap();
        drop(client_chunk);
        let err_chunk = rt_chunk
            .write_downstream_chunk(&mut ctx, Bytes::from_static(b"data"))
            .await
            .unwrap_err();
        assert_eq!(&pingora::ErrorSource::Downstream, err_chunk.esource());

        let (mut s_fin, client_fin) = make_duplex_session().await;
        let tpl_fin =
            SliceRequestTemplate::from_main(s_fin.req_header(), &ctx, None)
                .unwrap();
        let mut rt_fin = ServerSliceRuntime {
            server: &server,
            session: &mut s_fin,
            tpl: tpl_fin,
            header_sent: false,
        };
        let mut hdr_fin = ResponseHeader::build(200, None).unwrap();
        hdr_fin
            .insert_header(header::TRANSFER_ENCODING, "chunked")
            .unwrap();
        rt_fin
            .send_downstream_header(
                &mut ctx,
                &SliceResponseMeta::default(),
                hdr_fin,
                false,
            )
            .await
            .unwrap();
        drop(client_fin);
        let err_fin =
            rt_fin.finish_downstream_body(&mut ctx).await.unwrap_err();
        assert_eq!(&pingora::ErrorSource::Downstream, err_fin.esource());

        // 2. End-to-end dead backend: subrequest short-circuits `fail_to_proxy`
        //    without emitting synthetic HTML as slice data, so client gets 502.
        let h = spawn_slice_harness(4, b"0123456789", r#""p1""#).await;
        h.origin_task.abort();
        let _ = h.upstream.run_health_check().await;
        let resp = send_http(h.proxy_addr, "GET", "/dead.bin", &[]).await;
        assert!(matches!(resp.status, 502 | 503), "status={}", resp.status);
    }

    #[tokio::test]
    async fn test_fake_slice_runtime_drains_subrequest_when_send_header_fails()
    {
        use std::sync::atomic::Ordering;

        // 1. `forward_non_206_response`: `send_downstream_header` failure drains `sub`.
        let mut req_200 =
            RequestHeader::build("GET", b"/200.bin", None).unwrap();
        req_200.insert_header(header::HOST, "example.test").unwrap();
        let mut rt_200 = FakeSliceRuntime::new(req_200, 4)
            .with_status_slice(0, false, 200, b"body");
        rt_200.fail_send_header = true;
        let err_200 = execute_cache_slices(&mut rt_200, &mut Ctx::default())
            .await
            .unwrap_err();
        assert_eq!(&pingora::ErrorSource::Downstream, err_200.esource());
        assert_eq!(1, rt_200.drained_counter.load(Ordering::Relaxed));
        assert_eq!(0, rt_200.aborted_counter.load(Ordering::Relaxed));

        // 2. `handle_validated_206_probe`: `send_downstream_header` failure drains `sub`.
        let mut req_206 =
            RequestHeader::build("GET", b"/206.bin", None).unwrap();
        req_206.insert_header(header::HOST, "example.test").unwrap();
        let mut rt_206 = FakeSliceRuntime::new(req_206, 4).with_206_slice(
            0,
            false,
            8,
            "\"v1\"",
            b"0123",
            CachePhase::Miss,
        );
        rt_206.fail_send_header = true;
        let err_206 = execute_cache_slices(&mut rt_206, &mut Ctx::default())
            .await
            .unwrap_err();
        assert_eq!(&pingora::ErrorSource::Downstream, err_206.esource());
        assert_eq!(1, rt_206.drained_counter.load(Ordering::Relaxed));
        assert_eq!(0, rt_206.aborted_counter.load(Ordering::Relaxed));
    }
}
