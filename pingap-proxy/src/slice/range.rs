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

use bytes::Bytes;
use http::{StatusCode, header};
use pingora::http::{RequestHeader, ResponseHeader};
use std::ops::Range;

/// Maximum slice count stitched in a single request as a safeguard against
/// pathological misconfiguration (e.g. tiny `slice_size` on huge files).
pub(super) const MAX_SLICES_PER_REQUEST: u64 = 1_000_000;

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

    pub(super) fn initial_slice_index(self, slice_size: u64) -> u32 {
        match self {
            Self::FromTo(start, _) | Self::From(start) => {
                u32::try_from(start / slice_size).unwrap_or(0)
            },
            Self::None | Self::Suffix(_) | Self::Unsatisfiable => 0,
        }
    }
}

pub(super) fn validate_slice_range(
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

pub(super) fn has_conditional_headers(req: &RequestHeader) -> bool {
    req.headers.contains_key(header::IF_NONE_MATCH)
        || req.headers.contains_key(header::IF_MODIFIED_SINCE)
        || req.headers.contains_key(header::IF_MATCH)
        || req.headers.contains_key(header::IF_UNMODIFIED_SINCE)
}

pub(super) fn build_candidate_200_header(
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

pub(super) fn build_downstream_slice_response_header(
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

pub(super) fn build_416_header(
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

pub(super) fn trim_slice_chunk(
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

pub(super) fn filter_single_range_chunk(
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
