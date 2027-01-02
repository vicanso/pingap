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

use http::HeaderValue;

/// Whether an `If-None-Match` value names `etag`: `*`, or any listed tag
/// equal to it under the weak comparison (RFC 9110 §8.8.3.2), which
/// ignores a `W/` prefix on either side.
pub(super) fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    fn strip_weak(tag: &str) -> &str {
        let tag = tag.trim();
        tag.strip_prefix("W/").unwrap_or(tag)
    }
    let etag = strip_weak(etag);
    if_none_match.trim() == "*"
        || if_none_match
            .split(',')
            .any(|candidate| strip_weak(candidate) == etag)
}

/// Represents a parsed HTTP Range header
#[derive(Debug, Clone, Copy)]
pub(super) struct ByteRange {
    pub(super) start: u64,
    pub(super) end: u64,
}

impl ByteRange {
    /// Returns the length of bytes in this range (inclusive)
    pub(super) fn len(&self) -> u64 {
        self.end - self.start + 1
    }
}

/// What a `Range` header asks for, once checked against the file.
#[derive(Debug, Clone, Copy)]
pub(super) enum RangeRequest {
    /// A range of the file: answered with a 206.
    Satisfiable(ByteRange),
    /// A well formed range that lies outside the file: a 416.
    Unsatisfiable,
    /// Not a byte range at all - another unit, or one that does not
    /// parse. RFC 9110 14.2 has the header ignored then and the whole file
    /// sent; these used to be a 416 too.
    Ignored,
}

/// Parses HTTP Range header value
///
/// # Arguments
/// * `range_header` - Range header value (e.g., "bytes=0-499")
/// * `file_size` - Total size of the file
///
/// # Supported formats
/// - `bytes=start-end` (e.g., bytes=0-499)
/// - `bytes=start-` (e.g., bytes=500- means from 500 to end)
/// - `bytes=-suffix` (e.g., bytes=-500 means last 500 bytes)
pub(super) fn parse_range_header(
    range_header: &str,
    file_size: u64,
) -> RangeRequest {
    // Only support single range for now (not multipart/byteranges)
    let Some(range_spec) = range_header.trim().strip_prefix("bytes=") else {
        return RangeRequest::Ignored;
    };

    // Handle multiple ranges - for now just take the first one
    let range_spec = range_spec.split(',').next().unwrap_or_default().trim();

    if let Some(suffix_str) = range_spec.strip_prefix('-') {
        // The last `suffix` bytes, or the whole file when it has fewer:
        // RFC 9110 14.1.2. Asking for more than there is used to be a 416,
        // which is what a player gets that probes with `bytes=-65536`.
        let Ok(suffix) = suffix_str.parse::<u64>() else {
            return RangeRequest::Ignored;
        };
        let suffix = suffix.min(file_size);
        if suffix == 0 {
            return RangeRequest::Unsatisfiable;
        }
        return RangeRequest::Satisfiable(ByteRange {
            start: file_size - suffix,
            end: file_size - 1,
        });
    }
    // Normal range: bytes=start-end or bytes=start-
    let Some((first, last)) = range_spec.split_once('-') else {
        return RangeRequest::Ignored;
    };
    let Ok(start) = first.parse::<u64>() else {
        return RangeRequest::Ignored;
    };
    let last = if last.is_empty() {
        // Open-ended range: bytes=500-
        None
    } else {
        match last.parse::<u64>() {
            // `bytes=5-2` is not a range.
            Ok(last) if last >= start => Some(last),
            _ => return RangeRequest::Ignored,
        }
    };
    if start >= file_size {
        return RangeRequest::Unsatisfiable;
    }
    let end = last.map_or(file_size - 1, |last| last.min(file_size - 1));
    RangeRequest::Satisfiable(ByteRange { start, end })
}

/// Whether the `Range` of a request applies. With an `If-Range` it does
/// only while the client's copy is the current one, told by the entity tag
/// the file was sent with: a client resuming a download of a file that has
/// changed since gets the new file whole instead of a piece of it appended
/// to the old one. A date holds when it is the `Last-Modified` the file
/// was sent with, to the letter.
pub(super) fn if_range_holds(
    if_range: Option<&HeaderValue>,
    etag: Option<&str>,
    last_modified: Option<&str>,
) -> bool {
    let Some(if_range) = if_range else {
        return true;
    };
    [etag, last_modified]
        .into_iter()
        .flatten()
        .any(|validator| if_range.as_bytes() == validator.as_bytes())
}

const HTTP_DATE_FORMAT: &[time::format_description::BorrowedFormatItem<'_>] = time::macros::format_description!(
    "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
);

/// `secs` as the date of a `Last-Modified`.
pub(super) fn http_date(secs: u64) -> Option<String> {
    let secs = i64::try_from(secs).ok()?;
    time::OffsetDateTime::from_unix_timestamp(secs)
        .ok()?
        .format(HTTP_DATE_FORMAT)
        .ok()
}

/// The seconds since the epoch of the date in an `If-Modified-Since`.
pub(super) fn parse_http_date(value: &HeaderValue) -> Option<u64> {
    let text = value.to_str().ok()?.trim();
    let time = time::OffsetDateTime::parse(
        text,
        &time::format_description::well_known::Rfc2822,
    )
    .ok()?;
    u64::try_from(time.unix_timestamp()).ok()
}

#[cfg(test)]
mod tests {
    use super::{
        RangeRequest, etag_matches, http_date, if_range_holds, parse_http_date,
        parse_range_header,
    };
    use http::HeaderValue;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_etag_matches() {
        assert_eq!(true, etag_matches(r#"W/"1-2""#, r#"W/"1-2""#));
        assert_eq!(true, etag_matches(r#""1-2""#, r#"W/"1-2""#));
        assert_eq!(true, etag_matches(r#""0-0", W/"1-2""#, r#"W/"1-2""#));
        assert_eq!(true, etag_matches("*", r#"W/"1-2""#));
        assert_eq!(false, etag_matches(r#"W/"1-3""#, r#"W/"1-2""#));
        assert_eq!(false, etag_matches("", r#"W/"1-2""#));
    }

    #[test]
    fn test_parse_range_header() {
        let range =
            |value: &str, size: u64| match parse_range_header(value, size) {
                RangeRequest::Satisfiable(range) => {
                    Ok((range.start, range.end))
                },
                RangeRequest::Unsatisfiable => Err("unsatisfiable"),
                RangeRequest::Ignored => Err("ignored"),
            };
        // Test normal range
        assert_eq!(Ok((0, 499)), range("bytes=0-499", 1000));

        // Test open-ended range
        assert_eq!(Ok((500, 999)), range("bytes=500-", 1000));

        // Test suffix range (last N bytes)
        assert_eq!(Ok((500, 999)), range("bytes=-500", 1000));

        // Regression: a suffix longer than the file is the whole file, not
        // an unsatisfiable range.
        assert_eq!(Ok((0, 999)), range("bytes=-1500", 1000));
        assert_eq!(Err("unsatisfiable"), range("bytes=-0", 1000));
        assert_eq!(Err("unsatisfiable"), range("bytes=-500", 0));

        // Test range beyond file size
        assert_eq!(Ok((0, 999)), range("bytes=0-1999", 1000));

        // Test invalid start position
        assert_eq!(Err("unsatisfiable"), range("bytes=1000-", 1000));

        // Regression: what is not a byte range is ignored, and used to be
        // unsatisfiable like a range past the end.
        for value in [
            "invalid",
            "bytes=",
            "bytes=5-2",
            "items=0-1",
            "bytes=a-",
            "bytes=-x",
        ] {
            assert_eq!(Err("ignored"), range(value, 1000), "{value}");
        }

        // Test multipart range (only first part used)
        assert_eq!(Ok((0, 100)), range("bytes=0-100,200-300", 1000));
    }

    #[test]
    fn test_if_range_holds() {
        let etag = Some(r#"W/"5-64""#);
        let modified = Some("Wed, 21 Oct 2015 07:28:00 GMT");

        assert_eq!(true, if_range_holds(None, etag, modified));
        assert_eq!(
            true,
            if_range_holds(
                Some(&HeaderValue::from_static(r#"W/"5-64""#)),
                etag,
                modified
            )
        );
        assert_eq!(
            true,
            if_range_holds(
                Some(&HeaderValue::from_static(
                    "Wed, 21 Oct 2015 07:28:00 GMT"
                )),
                etag,
                modified
            )
        );
        assert_eq!(
            false,
            if_range_holds(
                Some(&HeaderValue::from_static(r#"W/"5-65""#)),
                etag,
                modified
            )
        );
        assert_eq!(
            false,
            if_range_holds(
                Some(&HeaderValue::from_static(
                    "Wed, 21 Oct 2015 07:28:00 GMT"
                )),
                None,
                None
            )
        );
    }

    #[test]
    fn test_http_date_roundtrip_and_invalid() {
        let formatted = http_date(1_700_000_000).unwrap();
        assert_eq!("Tue, 14 Nov 2023 22:13:20 GMT", formatted);
        assert_eq!(
            Some(1_700_000_000),
            parse_http_date(&HeaderValue::from_str(&formatted).unwrap())
        );
        assert_eq!(
            None,
            parse_http_date(&HeaderValue::from_static("not a date"))
        );
        assert_eq!(
            None,
            parse_http_date(&HeaderValue::from_static(
                "Thu, 01 Jan 1969 00:00:00 GMT"
            ))
        );
        assert_eq!(None, http_date(u64::MAX));
    }
}
