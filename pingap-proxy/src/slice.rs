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

use super::Server;
use http::{Method, StatusCode, header};
use pingap_core::{Ctx, SliceSlot};
use pingora::http::ResponseHeader;
use pingora::protocols::http::conditional_filter::{
    not_modified_filter, to_304,
};
use pingora::proxy::{RangeType, Session, range_header_filter};

mod range;
mod runtime;
mod subrequest;
#[cfg(test)]
mod tests;

pub(crate) use range::{
    ClientByteRange, ParsedContentRange, SliceValidator, if_range_matches,
};
use range::{
    build_416_header, build_candidate_200_header,
    build_downstream_slice_response_header, filter_single_range_chunk,
    has_conditional_headers, trim_slice_chunk, validate_slice_range,
};
use runtime::ServerSliceRuntime;
pub(crate) use runtime::{SliceRuntime, SliceSubrequestStream};
#[cfg(test)]
pub(crate) use subrequest::{SliceResponseMeta, SliceSubrequestSpec};
pub(crate) use subrequest::{
    apply_upstream_request_headers, finish_subrequest_logging,
    init_subrequest_context, record_attempt_hook_plugin_index,
    register_subrequest_attempt_hooks, slice_range_header_filter, slice_spec,
};

/// Result of invoking [`serve_cache_slices`] in `proxy_upstream_filter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SliceAction {
    /// Complete response has been sent downstream; caller should stop proxying.
    Handled,
    /// Caller should proceed with normal uncached proxying.
    FallbackUncached,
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
