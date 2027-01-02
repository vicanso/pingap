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

//! Shared low-level buffer formatting, JSON/text escaping, template scanning,
//! and cached RFC 3339 timestamp primitives for HTTP and stream access logs.

use bytes::{BufMut, BytesMut};
use pingap_core::Identity;
use std::cell::Cell;
use std::sync::LazyLock;
use time::{OffsetDateTime, UtcOffset};

pub(crate) const EMPTY_FIELD: &[u8] = b"-";
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
const RFC3339_CACHE_CAP: usize = 40;

pub(crate) static DEFAULT_IDENTITY: LazyLock<Identity> =
    LazyLock::new(Identity::default);

/// Where a tag sits in a JSON format.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub enum JsonSlot {
    /// Text of the format itself.
    #[default]
    Literal,
    /// A placeholder inside a JSON string: its value is escaped into it.
    InString,
    /// A placeholder outside any string, standing for a whole JSON value:
    /// a number, a boolean, a quoted string, or `null` when missing.
    Value,
}

/// The JSON type a tag's value takes outside a string.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum JsonKind {
    String,
    Number,
    Bool,
}

/// Characters a placeholder name is made of: letters, digits and the
/// prefixes and separators of header, cookie, context and env tags.
#[inline]
pub(crate) fn is_tag_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(b, b'_' | b'-' | b'<' | b'>' | b'~' | b':' | b'$')
}

/// Follows JSON string boundaries through literal format text, so each
/// placeholder knows whether it sits inside a string.
#[derive(Default)]
pub(crate) struct JsonStringState {
    in_string: bool,
    escaped: bool,
}

impl JsonStringState {
    pub(crate) fn scan(&mut self, text: &str) {
        for b in text.bytes() {
            if self.escaped {
                self.escaped = false;
            } else if b == b'\\' && self.in_string {
                self.escaped = true;
            } else if b == b'"' {
                self.in_string = !self.in_string;
            }
        }
    }

    pub(crate) fn slot(&self) -> JsonSlot {
        if self.in_string {
            JsonSlot::InString
        } else {
            JsonSlot::Value
        }
    }
}

/// Splits a format string into literal text and `{tag}` placeholders. A
/// placeholder is `{`, one or more tag characters and `}`; a `{` that is
/// not followed by that is literal text, as is everything outside
/// placeholders. A well-formed placeholder that names no tag is dropped.
pub(crate) fn parse_template_tags<T>(
    value: &str,
    fill: impl Fn(&str) -> T,
    mut parse_placeholder: impl FnMut(&str, JsonSlot) -> Option<T>,
) -> Vec<T> {
    let mut tags = vec![];
    let bytes = value.as_bytes();
    let mut fill_start = 0;
    let mut pos = 0;
    let mut json = JsonStringState::default();
    while let Some(offset) = value[pos..].find('{') {
        let start = pos + offset;
        let name_len = bytes[start + 1..]
            .iter()
            .take_while(|b| is_tag_byte(**b))
            .count();
        let end = start + 1 + name_len + 1;
        if name_len == 0 || bytes.get(end - 1) != Some(&b'}') {
            pos = start + 1;
            continue;
        }
        if fill_start < start {
            let text = &value[fill_start..start];
            json.scan(text);
            tags.push(fill(text));
        }
        if let Some(tag) = parse_placeholder(&value[start..end], json.slot()) {
            tags.push(tag);
        }
        fill_start = end;
        pos = end;
    }
    if fill_start < value.len() {
        tags.push(fill(&value[fill_start..]));
    }
    tags
}

/// Appends `value` as exactly `width` decimal digits (zero padded).
#[inline]
pub(crate) fn put_digits(buf: &mut BytesMut, mut value: u32, width: usize) {
    let mut digits = [b'0'; 10];
    let mut i = digits.len();
    while i > digits.len() - width {
        i -= 1;
        digits[i] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    buf.put_slice(&digits[digits.len() - width..]);
}

/// RFC 3339 with millisecond precision - `2024-01-02T03:04:05.006+08:00`,
/// or `Z` for an offset of zero when `use_z` - appended without an
/// intermediate `String`.
#[cfg(test)]
pub(crate) fn put_rfc3339_millis(
    buf: &mut BytesMut,
    time: &OffsetDateTime,
    use_z: bool,
) {
    let _ = put_rfc3339_millis_pos(buf, time, use_z);
}

/// Like [`put_rfc3339_millis`], returning the byte offset in `buf` where the
/// 3 millisecond digits start so callers can patch milliseconds in place
/// within the same second.
pub(crate) fn put_rfc3339_millis_pos(
    buf: &mut BytesMut,
    time: &OffsetDateTime,
    use_z: bool,
) -> usize {
    let year = time.year();
    if (0..=9999).contains(&year) {
        put_digits(buf, year as u32, 4);
    } else {
        buf.put_slice(itoa::Buffer::new().format(year).as_bytes());
    }
    buf.put_u8(b'-');
    put_digits(buf, u32::from(u8::from(time.month())), 2);
    buf.put_u8(b'-');
    put_digits(buf, u32::from(time.day()), 2);
    buf.put_u8(b'T');
    put_digits(buf, u32::from(time.hour()), 2);
    buf.put_u8(b':');
    put_digits(buf, u32::from(time.minute()), 2);
    buf.put_u8(b':');
    put_digits(buf, u32::from(time.second()), 2);
    buf.put_u8(b'.');
    let ms_pos = buf.len();
    put_digits(buf, u32::from(time.millisecond()), 3);
    let offset = time.offset().whole_seconds();
    if offset == 0 && use_z {
        buf.put_u8(b'Z');
        return ms_pos;
    }
    buf.put_u8(if offset < 0 { b'-' } else { b'+' });
    let offset = offset.unsigned_abs();
    put_digits(buf, offset / 3600, 2);
    buf.put_u8(b':');
    put_digits(buf, (offset % 3600) / 60, 2);
    ms_pos
}

#[derive(Clone, Copy)]
pub(crate) struct CachedRfc3339 {
    sec: i64,
    millis: i64,
    len: u8,
    ms_pos: u8,
    bytes: [u8; RFC3339_CACHE_CAP],
}

impl CachedRfc3339 {
    pub(crate) const EMPTY: Self = Self {
        sec: i64::MIN,
        millis: i64::MIN,
        len: 0,
        ms_pos: 0,
        bytes: [0; RFC3339_CACHE_CAP],
    };
}

thread_local! {
    pub(crate) static LOCAL_RFC3339_CACHE: Cell<CachedRfc3339> =
        const { Cell::new(CachedRfc3339::EMPTY) };
    pub(crate) static UTC_RFC3339_CACHE: Cell<CachedRfc3339> =
        const { Cell::new(CachedRfc3339::EMPTY) };
}

#[inline]
pub(crate) fn put_cached_rfc3339(
    buf: &mut BytesMut,
    now_ms: i64,
    utc_mode: bool,
    slot: &Cell<CachedRfc3339>,
) -> bool {
    let mut cached = slot.get();
    if cached.len > 0 && cached.millis == now_ms {
        buf.put_slice(&cached.bytes[..usize::from(cached.len)]);
        return true;
    }
    let sec = now_ms.div_euclid(1_000);
    if cached.len > 0 && cached.sec == sec {
        let subsec_ms = now_ms.rem_euclid(1_000) as u32;
        let pos = usize::from(cached.ms_pos);
        cached.bytes[pos] = b'0' + (subsec_ms / 100) as u8;
        cached.bytes[pos + 1] = b'0' + ((subsec_ms / 10) % 10) as u8;
        cached.bytes[pos + 2] = b'0' + (subsec_ms % 10) as u8;
        cached.millis = now_ms;
        slot.set(cached);
        buf.put_slice(&cached.bytes[..usize::from(cached.len)]);
        return true;
    }
    let Ok(utc) = OffsetDateTime::from_unix_timestamp_nanos(
        i128::from(now_ms) * 1_000_000,
    ) else {
        return false;
    };
    let start = buf.len();
    let ms_pos_abs = if utc_mode {
        put_rfc3339_millis_pos(buf, &utc, true)
    } else {
        let offset = UtcOffset::local_offset_at(utc).unwrap_or(UtcOffset::UTC);
        put_rfc3339_millis_pos(buf, &utc.to_offset(offset), false)
    };
    let formatted = &buf[start..];
    if formatted.len() <= RFC3339_CACHE_CAP {
        let mut next = CachedRfc3339::EMPTY;
        next.sec = sec;
        next.millis = now_ms;
        next.len = formatted.len() as u8;
        next.ms_pos = (ms_pos_abs - start) as u8;
        next.bytes[..formatted.len()].copy_from_slice(formatted);
        slot.set(next);
    }
    true
}

#[inline]
pub(crate) fn put_local_rfc3339(buf: &mut BytesMut, now_ms: i64) -> bool {
    LOCAL_RFC3339_CACHE
        .with(|slot| put_cached_rfc3339(buf, now_ms, false, slot))
}

#[inline]
pub(crate) fn put_utc_rfc3339(buf: &mut BytesMut, now_ms: i64) -> bool {
    UTC_RFC3339_CACHE.with(|slot| put_cached_rfc3339(buf, now_ms, true, slot))
}

#[inline]
pub(crate) fn current_now_ms() -> i64 {
    (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}

/// Appends `value` and returns true, or returns false when it is empty.
#[inline]
pub(crate) fn put_value(buf: &mut BytesMut, value: &[u8]) -> bool {
    if value.is_empty() {
        return false;
    }
    buf.put_slice(value);
    true
}

/// `-?(0|[1-9][0-9]*)(\.[0-9]+)?`, the shape the numeric tags print.
/// Anything else, such as the `-` of a missing upstream status, is not a
/// number and becomes `null`.
pub(crate) fn is_json_number(value: &[u8]) -> bool {
    let digits = value.strip_prefix(b"-").unwrap_or(value);
    let (int, frac) = match digits.iter().position(|b| *b == b'.') {
        Some(dot) => (&digits[..dot], Some(&digits[dot + 1..])),
        None => (digits, None),
    };
    let all_digits =
        |part: &[u8]| !part.is_empty() && part.iter().all(u8::is_ascii_digit);
    all_digits(int)
        && (int.len() == 1 || int[0] != b'0')
        && frac.is_none_or(all_digits)
}

/// The bytes that must be escaped in JSON: control characters, quote, backslash.
const fn needs_escape(b: u8) -> bool {
    b < 0x20 || b == b'"' || b == b'\\'
}

/// Escapes `buf[start..]` for use inside a JSON string. Valid UTF-8 with
/// no quote, backslash or control character - nearly every value - is
/// left alone without copying; otherwise the value is rewritten, with
/// invalid UTF-8 replaced by U+FFFD, since a header can carry any byte.
pub(crate) fn escape_json(buf: &mut BytesMut, start: usize) {
    let value = &buf[start..];
    // One pass for plain ASCII, the common case; UTF-8 is only validated
    // when there is a byte above it.
    let Some(first) =
        value.iter().position(|b| needs_escape(*b) || !b.is_ascii())
    else {
        return;
    };
    let rest = &value[first..];
    if !rest.iter().any(|b| needs_escape(*b))
        && std::str::from_utf8(rest).is_ok()
    {
        return;
    }
    let raw = value.to_vec();
    buf.truncate(start);
    for chunk in raw.utf8_chunks() {
        let text = chunk.valid().as_bytes();
        let mut done = 0;
        for (i, b) in text.iter().enumerate() {
            let escaped: &[u8] = match b {
                b'"' => b"\\\"",
                b'\\' => b"\\\\",
                b'\n' => b"\\n",
                b'\r' => b"\\r",
                b'\t' => b"\\t",
                0..=0x1f => b"",
                _ => continue,
            };
            buf.put_slice(&text[done..i]);
            if escaped.is_empty() {
                buf.put_slice(b"\\u00");
                buf.put_u8(HEX_DIGITS[(b >> 4) as usize]);
                buf.put_u8(HEX_DIGITS[(b & 0x0f) as usize]);
            } else {
                buf.put_slice(escaped);
            }
            done = i + 1;
        }
        buf.put_slice(&text[done..]);
        if !chunk.invalid().is_empty() {
            buf.put_slice(b"\\ufffd");
        }
    }
}

/// The bytes a line of text cannot carry as they are. Without a branch, so
/// that the scan over a value can be done several bytes at a time.
const fn needs_text_escape(b: u8) -> bool {
    (b < 0x20) | (b == b'"') | (b == b'\\') | (b == 0x7f)
}

/// Escapes `buf[start..]` for a text format: `\"`, `\\`, and `\xXX` for a
/// control character.
///
/// A header value can hold a quote, and a format quotes its fields
/// (`"{referer}" "{user_agent}"`): a user agent of `" 200 "-` wrote fields
/// of its own choosing into its line. Nearly every value has nothing to
/// escape and costs the one scan.
#[inline(always)]
pub(crate) fn escape_text(buf: &mut BytesMut, start: usize) {
    // Every byte is looked at, with no early exit: there is nearly never
    // anything to find, and the loop without one is the faster.
    let found = buf[start..]
        .iter()
        .fold(false, |found, b| found | needs_text_escape(*b));
    if found {
        escape_text_bytes(buf, start);
    }
}

#[cold]
fn escape_text_bytes(buf: &mut BytesMut, start: usize) {
    let raw = buf.split_off(start);
    for b in raw.iter().copied() {
        match b {
            b'"' => buf.put_slice(b"\\\""),
            b'\\' => buf.put_slice(b"\\\\"),
            b if needs_text_escape(b) => {
                buf.put_slice(b"\\x");
                buf.put_u8(HEX_DIGITS[(b >> 4) as usize]);
                buf.put_u8(HEX_DIGITS[(b & 0x0f) as usize]);
            },
            b => buf.put_u8(b),
        }
    }
}

/// Appends `text` for its place in a JSON format: escaped inside a string,
/// a quoted string (or `null` when empty) as a value of its own.
pub(crate) fn put_json_text(buf: &mut BytesMut, slot: JsonSlot, text: &[u8]) {
    match slot {
        JsonSlot::Literal => buf.put_slice(text),
        JsonSlot::InString => {
            let start = buf.len();
            buf.put_slice(text);
            escape_json(buf, start);
        },
        JsonSlot::Value if text.is_empty() => buf.put_slice(b"null"),
        JsonSlot::Value => {
            buf.put_u8(b'"');
            let start = buf.len();
            buf.put_slice(text);
            escape_json(buf, start);
            buf.put_u8(b'"');
        },
    }
}

/// Appends one JSON field via `write`: inside a string a missing value is empty;
/// as a value of its own it is `null`, as is a numeric or boolean tag that
/// printed something other than a valid JSON literal of that kind.
#[inline(always)]
pub(crate) fn put_json_field(
    buf: &mut BytesMut,
    slot: JsonSlot,
    kind: JsonKind,
    write: impl FnOnce(&mut BytesMut) -> bool,
) {
    let start = buf.len();
    if slot != JsonSlot::Value {
        if write(buf) {
            escape_json(buf, start);
        }
        return;
    }
    match kind {
        JsonKind::String => {
            buf.put_u8(b'"');
            if write(buf) {
                escape_json(buf, start + 1);
                buf.put_u8(b'"');
            } else {
                buf.truncate(start);
                buf.put_slice(b"null");
            }
        },
        JsonKind::Bool => {
            let valid =
                write(buf) && matches!(&buf[start..], b"true" | b"false");
            if !valid {
                buf.truncate(start);
                buf.put_slice(b"null");
            }
        },
        JsonKind::Number => {
            let valid = write(buf) && is_json_number(&buf[start..]);
            if !valid {
                buf.truncate(start);
                buf.put_slice(b"null");
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_escape_json_control_chars_and_utf8() {
        for b in 0u8..=0x1f {
            let mut buf = BytesMut::from(&b"prefix:"[..]);
            buf.put_u8(b);
            escape_json(&mut buf, 7);
            let expected = match b {
                b'\n' => "prefix:\\n".to_string(),
                b'\r' => "prefix:\\r".to_string(),
                b'\t' => "prefix:\\t".to_string(),
                _ => format!("prefix:\\u{b:04x}"),
            };
            assert_eq!(
                expected,
                std::str::from_utf8(&buf).unwrap(),
                "byte {b:#04x}"
            );
        }

        let mut buf = BytesMut::from(&b"keep\"\\"[..]);
        buf.extend_from_slice(b"a\"b\\c\n\r\t\x00\x1f\x7f");
        escape_json(&mut buf, 6);
        assert_eq!(
            "keep\"\\a\\\"b\\\\c\\n\\r\\t\\u0000\\u001f\x7f",
            std::str::from_utf8(&buf).unwrap()
        );

        let mut utf8_buf = BytesMut::from("你好🚀".as_bytes());
        escape_json(&mut utf8_buf, 0);
        assert_eq!("你好🚀", std::str::from_utf8(&utf8_buf).unwrap());

        let mut invalid = BytesMut::from(&b"a\xffb\"c"[..]);
        escape_json(&mut invalid, 0);
        assert_eq!(r#"a\ufffdb\"c"#, std::str::from_utf8(&invalid).unwrap());
    }

    #[test]
    fn test_escape_text_control_chars_and_quotes() {
        for b in (0u8..=0x1f).chain(std::iter::once(0x7f)) {
            let mut buf = BytesMut::from(&b"\"keep:"[..]);
            buf.put_u8(b);
            escape_text(&mut buf, 6);
            assert_eq!(
                format!("\"keep:\\x{b:02x}"),
                std::str::from_utf8(&buf).unwrap(),
                "byte {b:#04x}"
            );
        }

        let mut buf = BytesMut::from(&b"\"a\"b\\c\n\t\x00\x7f"[..]);
        escape_text(&mut buf, 0);
        assert_eq!(
            r#"\"a\"b\\c\x0a\x09\x00\x7f"#,
            std::str::from_utf8(&buf).unwrap()
        );

        let mut clean = BytesMut::from("plain-text-123/ok".as_bytes());
        escape_text(&mut clean, 0);
        assert_eq!("plain-text-123/ok", std::str::from_utf8(&clean).unwrap());
    }

    #[test]
    fn test_put_json_text_and_put_json_field() {
        let mut buf = BytesMut::new();
        put_json_text(&mut buf, JsonSlot::Literal, b"raw\"");
        assert_eq!(b"raw\"", &buf[..]);

        buf.clear();
        put_json_text(&mut buf, JsonSlot::InString, b"a\"b\n");
        assert_eq!(br#"a\"b\n"#, &buf[..]);

        buf.clear();
        put_json_text(&mut buf, JsonSlot::Value, b"");
        assert_eq!(b"null", &buf[..]);

        buf.clear();
        put_json_text(&mut buf, JsonSlot::Value, b"a\tb");
        assert_eq!(br#""a\tb""#, &buf[..]);

        buf.clear();
        put_json_field(&mut buf, JsonSlot::Value, JsonKind::Number, |b| {
            put_value(b, b"-42.5")
        });
        assert_eq!(b"-42.5", &buf[..]);

        buf.clear();
        put_json_field(&mut buf, JsonSlot::Value, JsonKind::Number, |b| {
            put_value(b, b"-")
        });
        assert_eq!(b"null", &buf[..]);

        buf.clear();
        put_json_field(&mut buf, JsonSlot::Value, JsonKind::Bool, |b| {
            put_value(b, b"true")
        });
        assert_eq!(b"true", &buf[..]);

        buf.clear();
        put_json_field(&mut buf, JsonSlot::Value, JsonKind::Bool, |b| {
            put_value(b, b"yes")
        });
        assert_eq!(b"null", &buf[..]);

        buf.clear();
        put_json_field(&mut buf, JsonSlot::Value, JsonKind::String, |b| {
            put_value(b, b"")
        });
        assert_eq!(b"null", &buf[..]);

        buf.clear();
        put_json_field(&mut buf, JsonSlot::InString, JsonKind::String, |b| {
            put_value(b, b"a\"b")
        });
        assert_eq!(br#"a\"b"#, &buf[..]);
    }

    #[test]
    fn test_cached_rfc3339_second_rollover_and_edges() {
        let slot = Cell::new(CachedRfc3339::EMPTY);
        let samples = [
            (1_704_164_645_006_i64, "2024-01-02T03:04:05.006Z"),
            // exact same millisecond cache hit
            (1_704_164_645_006, "2024-01-02T03:04:05.006Z"),
            // same second, millisecond patch to 000 and 999
            (1_704_164_645_000, "2024-01-02T03:04:05.000Z"),
            (1_704_164_645_999, "2024-01-02T03:04:05.999Z"),
            // forward second rollover
            (1_704_164_646_000, "2024-01-02T03:04:06.000Z"),
            // intra-second patch on new second
            (1_704_164_646_120, "2024-01-02T03:04:06.120Z"),
            // backward second rollover and negative unix epochs
            (1_704_164_645_500, "2024-01-02T03:04:05.500Z"),
            (-1, "1969-12-31T23:59:59.999Z"),
            (-1_000, "1969-12-31T23:59:59.000Z"),
            (-1_500, "1969-12-31T23:59:58.500Z"),
            (0, "1970-01-01T00:00:00.000Z"),
        ];
        for (ms, expected) in samples {
            let mut buf = BytesMut::new();
            assert_eq!(true, put_cached_rfc3339(&mut buf, ms, true, &slot));
            assert_eq!(expected, std::str::from_utf8(&buf).unwrap(), "ms={ms}");
        }

        // Out-of-range unix timestamp returns false without panicking.
        let mut overflow_buf = BytesMut::new();
        assert_eq!(
            false,
            put_cached_rfc3339(&mut overflow_buf, i64::MAX, true, &slot)
        );
        assert_eq!(true, overflow_buf.is_empty());

        // Non-UTC offsets and `use_z = false`.
        let utc = OffsetDateTime::from_unix_timestamp_nanos(
            1_704_164_645_006_i128 * 1_000_000,
        )
        .unwrap();
        let mut no_z = BytesMut::new();
        put_rfc3339_millis(&mut no_z, &utc, false);
        assert_eq!(
            "2024-01-02T03:04:05.006+00:00",
            std::str::from_utf8(&no_z).unwrap()
        );
        let mut neg = BytesMut::new();
        let west = utc.to_offset(UtcOffset::from_hms(-5, -30, 0).unwrap());
        put_rfc3339_millis(&mut neg, &west, false);
        assert_eq!(
            "2024-01-01T21:34:05.006-05:30",
            std::str::from_utf8(&neg).unwrap()
        );
    }

    #[test]
    fn test_is_json_number_put_value_and_json_string_state() {
        for valid in [
            &b"0"[..],
            b"-0",
            b"1",
            b"42",
            b"-42",
            b"0.5",
            b"-0.125",
            b"123456.7890",
        ] {
            assert_eq!(
                true,
                is_json_number(valid),
                "{:?}",
                String::from_utf8_lossy(valid)
            );
        }
        for invalid in [
            &b""[..],
            b"-",
            b".",
            b"-.",
            b"01",
            b"-01",
            b"00",
            b"1.",
            b".5",
            b"1.2.3",
            b"+1",
            b"1e5",
            b"1a",
            b" 1",
        ] {
            assert_eq!(
                false,
                is_json_number(invalid),
                "{:?}",
                String::from_utf8_lossy(invalid)
            );
        }

        let mut buf = BytesMut::from(&b"head:"[..]);
        assert_eq!(false, put_value(&mut buf, b""));
        assert_eq!(b"head:", &buf[..]);
        assert_eq!(true, put_value(&mut buf, b"tail"));
        assert_eq!(b"head:tail", &buf[..]);

        let mut state = JsonStringState::default();
        assert_eq!(JsonSlot::Value, state.slot());
        // Outside string, backslash does not escape the opening quote.
        state.scan(r#"{\"k"#);
        assert_eq!(JsonSlot::InString, state.slot());
        // Escaped quote keeps state inside string.
        state.scan(r#"\"world"#);
        assert_eq!(JsonSlot::InString, state.slot());
        // Escaped backslash followed by quote closes the string.
        state.scan(r#"\\","#);
        assert_eq!(JsonSlot::Value, state.slot());
        // Subsequent string value opens again.
        state.scan(r#""v":"#);
        assert_eq!(JsonSlot::Value, state.slot());
        state.scan(r#"""#);
        assert_eq!(JsonSlot::InString, state.slot());

        assert_eq!(false, is_tag_byte(b' '));
        assert_eq!(false, is_tag_byte(b'}'));
        assert_eq!(true, is_tag_byte(b'>'));
        assert_eq!(true, is_tag_byte(b'$'));
    }
}
