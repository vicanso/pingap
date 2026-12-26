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

//! Pure cache keyspace addressing, variant expansion, and primary-key offset
//! parsing shared across cache indexing, runtime proxying, and admin tools.

use crate::ctx::{CacheKeyVariant, CacheQueryRule, Ctx};
use crate::http_header::{get_request_host, strip_port};
use ahash::AHashSet;
use pingora::cache::CacheKey;
use pingora::http::RequestHeader;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;

/// Hard ceiling on expanded variant prefix combinations per resource (`1024`).
pub const MAX_CACHE_VARIANT_COMBINATIONS: usize = 1024;

const SLICE_SLOT_PREFIX: &str = "slice=";
const SLICE_META_SLOT: &str = "slice=meta";

const KIND_INVALID: u8 = 0;
const KIND_REPRESENTATION: u8 = 1;
const KIND_SLICE_MANIFEST: u8 = 2;
const KIND_SLICE_SEGMENT: u8 = 3;

#[inline]
fn is_plain_cache_host_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'a'..=b'z'
            | b'0'..=b'9'
            | b'.'
            | b'-'
            | b'_'
            | b':'
            | b'['
            | b']'
    )
}

/// Writes the host part of a cache key.
///
/// In lower case: a host name is case-insensitive, and one spelling keeps
/// `Example.com` from caching beside `example.com`. Anything that is not a
/// host name character is written as `%XX`. A `Host` header is whatever the
/// client sent, and written as it came `a.com/static` followed by the path
/// `/app.js` made the key of `a.com` and `/static/app.js`: one request
/// could store its response under the key of another url.
pub fn push_cache_key_host(key: &mut String, host: &str) {
    for byte in host.bytes() {
        if is_plain_cache_host_byte(byte) {
            key.push(byte as char);
        } else if byte.is_ascii_uppercase() {
            key.push(byte.to_ascii_lowercase() as char);
        } else {
            let _ = write!(key, "%{byte:02X}");
        }
    }
}

/// Strips an optional `:port` from `raw_host` and normalizes it for cache keys.
///
/// Returns `Cow::Borrowed` without heap allocation when the portless host
/// already consists solely of allowed lowercase cache-host characters.
#[must_use]
pub fn normalize_cache_host(raw_host: &str) -> Cow<'_, str> {
    let portless = strip_port(raw_host);
    if portless.bytes().all(is_plain_cache_host_byte) {
        return Cow::Borrowed(portless);
    }
    let mut out = String::with_capacity(portless.len());
    push_cache_key_host(&mut out, portless);
    Cow::Owned(out)
}

fn push_escaped_slot_str(buf: &mut String, value: &str) {
    let bytes = value.as_bytes();
    let mut start = 0;
    for (idx, &byte) in bytes.iter().enumerate() {
        let replacement = match byte {
            b'%' => "%25",
            b':' => "%3A",
            _ => continue,
        };
        if idx > start {
            buf.push_str(&value[start..idx]);
        }
        buf.push_str(replacement);
        start = idx + 1;
    }
    if start < value.len() {
        buf.push_str(&value[start..]);
    }
}

/// The value of a header as one component of the cache key.
///
/// The components are joined with `:`, so `:` inside a value is written `%3A`
/// (and `%` as `%25`): `Origin: https://a.com` with nothing after it and
/// `Origin: https` followed by `//a.com:` were one key otherwise.
#[must_use]
pub fn cache_key_slot(value: &str) -> String {
    if !value.contains([':', '%']) {
        return value.to_string();
    }
    let mut out = String::with_capacity(value.len() + 4);
    push_escaped_slot_str(&mut out, value);
    out
}

fn header_key_slot(header: &RequestHeader, name: &str) -> String {
    let mut values = header.headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return String::new();
    };
    let mut value = String::from_utf8_lossy(first.as_bytes()).into_owned();
    for more in values {
        value.push_str(", ");
        value.push_str(&String::from_utf8_lossy(more.as_bytes()));
    }
    cache_key_slot(&value)
}

/// Extracts escaped cache-key header slots from `header` for configured
/// `key_headers`, returning an empty vector when unset or all values are empty.
#[must_use]
pub fn extract_header_key_slots(
    header: &RequestHeader,
    key_headers: Option<&[String]>,
) -> Vec<String> {
    let Some(names) = key_headers else {
        return Vec::new();
    };
    let mut slots: Vec<String> = names
        .iter()
        .map(|name| header_key_slot(header, name))
        .collect();
    if slots.iter().all(String::is_empty) {
        slots.clear();
    }
    slots
}

/// Extracts escaped cache-key header slots from an admin `headers` map (case-
/// insensitive lookup, falling back to `raw_host` when `"Host"` is configured).
#[must_use]
pub fn extract_map_header_key_slots(
    headers: Option<&BTreeMap<String, String>>,
    raw_host: Option<&str>,
    key_headers: Option<&[String]>,
) -> Vec<String> {
    let Some(names) = key_headers else {
        return Vec::new();
    };
    let mut slots = Vec::with_capacity(names.len());
    for name in names {
        let from_map = headers.and_then(|map| {
            map.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        });
        let raw_val = from_map
            .or_else(|| name.eq_ignore_ascii_case("host").then_some(raw_host?));
        slots.push(raw_val.map(cache_key_slot).unwrap_or_default());
    }
    if slots.iter().all(String::is_empty) {
        slots.clear();
    }
    slots
}

fn write_request_header_slots(
    buf: &mut String,
    header: &RequestHeader,
    names: &[String],
) {
    let checkpoint = buf.len();
    let mut any_nonempty = false;
    for name in names {
        let slot_start = buf.len();
        for (idx, val) in header.headers.get_all(name).iter().enumerate() {
            if idx > 0 {
                buf.push_str(", ");
            }
            let lossy = String::from_utf8_lossy(val.as_bytes());
            push_escaped_slot_str(buf, &lossy);
        }
        if buf.len() > slot_start {
            any_nonempty = true;
        }
        buf.push(':');
    }
    if !any_nonempty {
        buf.truncate(checkpoint);
    }
}

#[inline]
fn query_param_name(pair: &str) -> &str {
    pair.split('=').next().unwrap_or(pair)
}

impl CacheQueryRule {
    fn keeps_param(&self, name: &str) -> bool {
        match self {
            Self::Ignore(names) => !names.iter().any(|n| n == name),
            Self::Allow(names) => names.iter().any(|n| n == name),
        }
    }

    fn is_already_settled(&self, query: &str) -> bool {
        let mut prev_name: Option<&str> = None;
        for pair in query.split('&') {
            if pair.is_empty() {
                return false;
            }
            let name = query_param_name(pair);
            if !self.keeps_param(name) {
                return false;
            }
            if prev_name.is_some_and(|prev| prev > name) {
                return false;
            }
            prev_name = Some(name);
        }
        true
    }

    /// Settles `query` according to this rule, returning `Cow::Borrowed(query)`
    /// without allocating whenever `query` is empty or already filtered and
    /// sorted by parameter name.
    #[must_use]
    pub fn settle_cow<'a>(&self, query: &'a str) -> Cow<'a, str> {
        if query.is_empty() {
            return Cow::Borrowed("");
        }
        if self.is_already_settled(query) {
            return Cow::Borrowed(query);
        }
        let mut pairs: Vec<&str> = query
            .split('&')
            .filter(|pair| !pair.is_empty())
            .filter(|pair| self.keeps_param(query_param_name(pair)))
            .collect();
        pairs.sort_by(|a, b| query_param_name(a).cmp(query_param_name(b)));
        Cow::Owned(pairs.join("&"))
    }

    /// The query string a cache key is made of: the parameters the rule
    /// keeps, in the order of their names.
    ///
    /// `?b=2&a=1` and `?a=1&b=2` are the same page and were two entries,
    /// and a tracking parameter (`utm_source`, `fbclid`) made one entry
    /// per visitor. Parameters of the same name keep the order they came
    /// in, which is theirs to mean something. Names are compared as they
    /// are written, not decoded.
    #[must_use]
    pub fn key_query(&self, query: &str) -> String {
        self.settle_cow(query).into_owned()
    }
}

/// Canonical normalized `{normalized_host}{path}[?{settled_query}]` target
/// portion of a Pingap cache key (portless lowercased host with non-host bytes
/// `%XX`-escaped and query settled by [`CacheQueryRule`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CacheTargetUri(String);

impl CacheTargetUri {
    /// Builds a normalized target URI from a live [`RequestHeader`], preferring
    /// an already-settled `settled_query` when present and otherwise applying
    /// `query_rule`.
    #[must_use]
    pub fn from_request(
        header: &RequestHeader,
        settled_query: Option<&str>,
        query_rule: Option<&CacheQueryRule>,
    ) -> Self {
        let host = get_request_host(header).unwrap_or_default();
        let path = header.uri.path();
        let made_query;
        let query = match (settled_query, query_rule) {
            (Some(q), _) => (!q.is_empty()).then_some(q),
            (None, Some(rule)) => {
                made_query =
                    rule.settle_cow(header.uri.query().unwrap_or_default());
                (!made_query.is_empty()).then_some(made_query.as_ref())
            },
            (None, None) => header.uri.query(),
        };
        let mut buf = String::with_capacity(
            host.len() + path.len() + query.map_or(0, |q| q.len() + 1),
        );
        push_cache_key_host(&mut buf, host);
        buf.push_str(path);
        if let Some(q) = query {
            buf.push('?');
            buf.push_str(q);
        }
        Self(buf)
    }

    /// Builds a normalized target URI from explicit raw components without a
    /// `Ctx` or `RequestHeader`, stripping any `:port` on `raw_host`.
    #[must_use]
    pub fn from_parts(
        raw_host: &str,
        path: &str,
        raw_query: Option<&str>,
        query_rule: Option<&CacheQueryRule>,
    ) -> Self {
        let portless = strip_port(raw_host);
        let settled_owned;
        let query = match query_rule {
            Some(rule) => {
                settled_owned = rule.settle_cow(raw_query.unwrap_or_default());
                (!settled_owned.is_empty()).then_some(settled_owned.as_ref())
            },
            None => raw_query.filter(|q| !q.is_empty()),
        };
        let mut buf = String::with_capacity(
            portless.len() + path.len() + query.map_or(0, |q| q.len() + 1),
        );
        push_cache_key_host(&mut buf, portless);
        buf.push_str(path);
        if let Some(q) = query {
            buf.push('?');
            buf.push_str(q);
        }
        Self(buf)
    }

    /// Formats `{normalized_portless_host}{path_prefix}` for prefix purges.
    #[must_use]
    pub fn format_host_prefix(raw_host: &str, path_prefix: &str) -> String {
        let portless = strip_port(raw_host);
        let mut out = String::with_capacity(portless.len() + path_prefix.len());
        push_cache_key_host(&mut out, portless);
        out.push_str(path_prefix);
        out
    }

    /// Formats `{normalized_host}{path_prefix}` from a live [`RequestHeader`].
    #[must_use]
    pub fn from_request_prefix(
        header: &RequestHeader,
        path_prefix: &str,
    ) -> String {
        let host = get_request_host(header).unwrap_or_default();
        Self::format_host_prefix(host, path_prefix)
    }

    /// Returns the canonical `{normalized_host}{path}[?{settled_query}]` string.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Identifies a slot within a resource's plain-`GET`, variant-free `Cache Slice`
/// keyspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SliceSlot {
    /// Per-resource `slice=meta` manifest recording cached slice indices.
    Manifest,
    /// Aligned inclusive byte-range segment `slice={start}-{end}`.
    Segment {
        /// Inclusive start byte offset (`u64::from(slice_index) * slice_size`).
        start: u64,
        /// Inclusive end byte offset (`start + slice_size - 1`).
        end: u64,
    },
}

impl SliceSlot {
    /// Computes the aligned `Segment` slot for `(slice_size, slice_index)`,
    /// returning `None` if `slice_size == 0`.
    #[must_use]
    pub fn aligned_segment(slice_size: u64, slice_index: u32) -> Option<Self> {
        if slice_size == 0 {
            return None;
        }
        let start = u64::from(slice_index).saturating_mul(slice_size);
        let end = start.saturating_add(slice_size - 1);
        Some(Self::Segment { start, end })
    }

    /// Parses `"slice=meta"` or `"slice={start}-{end}"` (`start <= end`).
    #[must_use]
    pub fn parse_prefixed(segment: &str) -> Option<Self> {
        let token = segment.strip_prefix(SLICE_SLOT_PREFIX)?;
        if token == "meta" {
            return Some(Self::Manifest);
        }
        let (start_str, end_str) = token.split_once('-')?;
        if start_str.is_empty()
            || end_str.is_empty()
            || !start_str.bytes().all(|b| b.is_ascii_digit())
            || !end_str.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let start = start_str.parse::<u64>().ok()?;
        let end = end_str.parse::<u64>().ok()?;
        (start <= end).then_some(Self::Segment { start, end })
    }

    fn write_to(self, buf: &mut String) {
        match self {
            Self::Manifest => buf.push_str(SLICE_META_SLOT),
            Self::Segment { start, end } => {
                buf.push_str(SLICE_SLOT_PREFIX);
                let mut num = itoa::Buffer::new();
                buf.push_str(num.format(start));
                buf.push('-');
                buf.push_str(num.format(end));
            },
        }
    }

    fn max_encoded_len(self) -> usize {
        match self {
            Self::Manifest => SLICE_META_SLOT.len(),
            Self::Segment { .. } => SLICE_SLOT_PREFIX.len() + 42,
        }
    }
}

impl fmt::Display for SliceSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Manifest => f.write_str(SLICE_META_SLOT),
            Self::Segment { start, end } => {
                write!(f, "{SLICE_SLOT_PREFIX}{start}-{end}")
            },
        }
    }
}

/// Algebraic slot selector within a [`CacheResourceKeyspace`].
///
/// Separates method/variant representations from plain-`GET` `Cache Slice`
/// manifest/segment entries so invalid `HEAD` or compressed slice keys cannot
/// be constructed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheSlot<'a> {
    /// Whole-body representation addressed by `{prefix_keys:}{header_keys:}{method}:{target}`.
    /// `prefix_keys` carries the full custom + variant prefix list ahead of
    /// `header_keys` (such as expanded elements from [`VariantSpec::expand_prefixes`]).
    Representation {
        /// HTTP method token (e.g. `"GET"` or `"HEAD"`).
        method: &'a str,
        /// Ordered custom and negotiated variant prefix keys ahead of `header_keys`.
        prefix_keys: &'a [String],
    },
    /// Plain-`GET` `Cache Slice` slot: `{slice_slot}:{fixed_keys:}{header_keys:}GET:{target}`.
    Slice(SliceSlot),
}

/// Pure, storage-free keyspace descriptor for one logical HTTP resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheResourceKeyspace {
    namespace: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    fixed_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    header_keys: Vec<String>,
    target: CacheTargetUri,
}

impl CacheResourceKeyspace {
    /// Extracts the resource keyspace from a live [`Ctx`] and [`RequestHeader`],
    /// stripping negotiated [`CacheKeyVariant`] slices from `fixed_keys`.
    /// Returns `None` when `ctx.cache` is unset.
    #[must_use]
    pub fn from_ctx(ctx: &Ctx, header: &RequestHeader) -> Option<Self> {
        let cache_info = ctx.cache.as_deref()?;
        let namespace = cache_info.namespace.clone().unwrap_or_default();
        let fixed_keys = cache_info.plain_base_keys();
        let header_keys = extract_header_key_slots(
            header,
            cache_info.key_headers.as_deref().map(Vec::as_slice),
        );
        let target = CacheTargetUri::from_request(
            header,
            cache_info.key_query.as_deref(),
            cache_info.query_rule.as_deref(),
        );
        Some(Self {
            namespace,
            fixed_keys,
            header_keys,
            target,
        })
    }

    /// Constructs a resource keyspace directly from explicit normalized/raw parts.
    #[must_use]
    pub fn from_parts(
        namespace: Option<&str>,
        raw_host: &str,
        path: &str,
        raw_query: Option<&str>,
        query_rule: Option<&CacheQueryRule>,
        fixed_keys: Vec<String>,
        header_keys: Vec<String>,
    ) -> Self {
        Self {
            namespace: namespace.unwrap_or_default().to_string(),
            fixed_keys,
            header_keys,
            target: CacheTargetUri::from_parts(
                raw_host, path, raw_query, query_rule,
            ),
        }
    }

    /// Constructs a resource keyspace from Admin URL inputs (`path_and_query`
    /// plus optional request header map) without building a temporary `Ctx`.
    #[must_use]
    pub fn from_url_parts(
        namespace: Option<&str>,
        raw_host: &str,
        path_and_query: &str,
        query_rule: Option<&CacheQueryRule>,
        key_headers: Option<&[String]>,
        extra_headers: Option<&BTreeMap<String, String>>,
    ) -> Self {
        let (path, raw_query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };
        let header_keys = extract_map_header_key_slots(
            extra_headers,
            Some(strip_port(raw_host)),
            key_headers,
        );
        Self::from_parts(
            namespace,
            raw_host,
            path,
            raw_query,
            query_rule,
            Vec::new(),
            header_keys,
        )
    }

    /// Reconstructs a `CacheKey` directly from a discovered `slice=meta`
    /// index entry's `(namespace, base_rest)` for a target [`SliceSlot`].
    #[must_use]
    pub fn slice_key_from_base_rest(
        namespace: &str,
        base_rest: &str,
        slot: SliceSlot,
    ) -> CacheKey {
        let mut buf = String::with_capacity(
            namespace.len() + slot.max_encoded_len() + 1 + base_rest.len(),
        );
        buf.push_str(namespace);
        slot.write_to(&mut buf);
        buf.push(':');
        buf.push_str(base_rest);
        CacheKey::new(buf, namespace)
    }

    /// Cache namespace (empty string when unconfigured; carried in `user_tag`).
    #[inline]
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Non-variant fixed prefix keys preserved on plain and slice slots.
    #[inline]
    #[must_use]
    pub fn fixed_keys(&self) -> &[String] {
        &self.fixed_keys
    }

    /// Escaped request-header key components resolved from `headers` config.
    #[inline]
    #[must_use]
    pub fn header_keys(&self) -> &[String] {
        &self.header_keys
    }

    /// Canonical `{normalized_host}{path}[?{settled_query}]` target.
    #[inline]
    #[must_use]
    pub fn target(&self) -> &CacheTargetUri {
        &self.target
    }

    /// Materializes the Pingora [`CacheKey`] for `slot` with on-disk hash compatibility.
    #[must_use]
    pub fn key_for(&self, slot: CacheSlot<'_>) -> CacheKey {
        let (method, prefixes, slice_slot) = match slot {
            CacheSlot::Representation {
                method,
                prefix_keys,
            } => (method, prefix_keys, None),
            CacheSlot::Slice(s) => ("GET", self.fixed_keys.as_slice(), Some(s)),
        };
        let extra_len: usize = prefixes
            .iter()
            .chain(&self.header_keys)
            .map(|s| s.len() + 1)
            .sum();
        let slice_len = slice_slot.map_or(0, |s| s.max_encoded_len() + 1);
        let mut buf = String::with_capacity(
            self.namespace.len()
                + slice_len
                + extra_len
                + method.len()
                + 1
                + self.target.as_str().len(),
        );
        buf.push_str(&self.namespace);
        if let Some(s) = slice_slot {
            s.write_to(&mut buf);
            buf.push(':');
        }
        for key in prefixes.iter().chain(&self.header_keys) {
            buf.push_str(key);
            buf.push(':');
        }
        buf.push_str(method);
        buf.push(':');
        buf.push_str(self.target.as_str());
        CacheKey::new(buf, &self.namespace)
    }

    /// Shorthand for the plain identity representation key (`fixed_keys` + `method`).
    #[must_use]
    pub fn plain_representation_key(&self, method: &str) -> CacheKey {
        self.key_for(CacheSlot::Representation {
            method,
            prefix_keys: &self.fixed_keys,
        })
    }

    /// Shorthand for `self.key_for(CacheSlot::Slice(slot))`.
    #[must_use]
    pub fn slice_key(&self, slot: SliceSlot) -> CacheKey {
        self.key_for(CacheSlot::Slice(slot))
    }
}

/// Built-in content codings added to cache keys by upstream-mode `compression`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum CacheCoding {
    /// Zstandard (`"zstd"`).
    Zstd,
    /// Brotli (`"br"`).
    Br,
    /// Gzip (`"gzip"`).
    Gzip,
}

impl CacheCoding {
    /// All built-in codings in canonical priority order (`[Zstd, Br, Gzip]`).
    pub const ALL: [Self; 3] = [Self::Zstd, Self::Br, Self::Gzip];

    /// Collects enabled codings (`level > 0`) in canonical priority order.
    #[must_use]
    pub fn from_levels(
        zstd_level: u32,
        br_level: u32,
        gzip_level: u32,
    ) -> Vec<Self> {
        let mut codings = Vec::with_capacity(3);
        if zstd_level > 0 {
            codings.push(Self::Zstd);
        }
        if br_level > 0 {
            codings.push(Self::Br);
        }
        if gzip_level > 0 {
            codings.push(Self::Gzip);
        }
        codings
    }

    /// Returns the wire token placed in cache-key prefix lists.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Br => "br",
            Self::Gzip => "gzip",
        }
    }
}

/// Built-in output media formats added to cache keys by `image_optim`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum CacheImageFormat {
    /// `"image/avif"`.
    Avif,
    /// `"image/jpeg"`.
    Jpeg,
    /// `"image/png"`.
    Png,
    /// `"image/webp"`.
    Webp,
}

impl CacheImageFormat {
    /// All built-in output image formats in canonical sorted MIME order.
    pub const ALL: [Self; 4] = [Self::Avif, Self::Jpeg, Self::Png, Self::Webp];

    /// Parses `"avif" | "jpeg" | "png" | "webp"` (with or without `"image/"`).
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        let trimmed = token.trim();
        let name = trimmed.strip_prefix("image/").unwrap_or(trimmed);
        match name.to_ascii_lowercase().as_str() {
            "avif" => Some(Self::Avif),
            "jpeg" => Some(Self::Jpeg),
            "png" => Some(Self::Png),
            "webp" => Some(Self::Webp),
            _ => None,
        }
    }

    /// Parses, sorts in MIME order, and deduplicates format tokens.
    #[must_use]
    pub fn parse_list<'a>(
        tokens: impl IntoIterator<Item = &'a str>,
    ) -> Vec<Self> {
        let mut parsed: Vec<Self> =
            tokens.into_iter().filter_map(Self::parse).collect();
        parsed.sort();
        parsed.dedup();
        parsed
    }

    /// Returns the MIME wire token placed in cache-key prefix lists.
    #[must_use]
    pub const fn mime_str(self) -> &'static str {
        match self {
            Self::Avif => "image/avif",
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::Webp => "image/webp",
        }
    }
}

/// One content-negotiation variant dimension in a cache key prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "axis", content = "values", rename_all = "snake_case")]
pub enum VariantAxis {
    /// Identity `[]` plus `[coding.as_str()]` for each enabled coding.
    Coding(Vec<CacheCoding>),
    /// Sorted power-set selections (`[]` first) over enabled image formats.
    ImageFormats(Vec<CacheImageFormat>),
    /// Arbitrary plugin-provided alternative component vectors.
    Custom(Vec<Vec<String>>),
}

impl VariantAxis {
    /// Expands this axis into its ordered list of prefix component vectors
    /// (`[]` first for built-in axes).
    #[must_use]
    pub fn expand(&self) -> Vec<Vec<String>> {
        match self {
            Self::Coding(codings) => {
                let mut out = Vec::with_capacity(codings.len() + 1);
                out.push(Vec::new());
                for coding in codings {
                    out.push(vec![coding.as_str().to_string()]);
                }
                out
            },
            Self::ImageFormats(formats) => expand_image_format_subsets(formats),
            Self::Custom(alts) if alts.is_empty() => vec![Vec::new()],
            Self::Custom(alts) => alts.clone(),
        }
    }
}

fn expand_image_format_subsets(
    formats: &[CacheImageFormat],
) -> Vec<Vec<String>> {
    let mut sorted = formats.to_vec();
    sorted.sort();
    sorted.dedup();
    let total = 1usize << sorted.len();
    let mut out = Vec::with_capacity(total);
    for mask in 0..total {
        let mut selection = Vec::new();
        for (idx, fmt) in sorted.iter().enumerate() {
            if mask & (1 << idx) != 0 {
                selection.push(fmt.mime_str().to_string());
            }
        }
        out.push(selection);
    }
    out
}

/// One element inside an ordered variant prefix pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum PrefixSegmentSpec {
    /// Static custom component included in every representation and slice key.
    Fixed(String),
    /// Negotiated axis expanded into alternative representation keys.
    Axis(VariantAxis),
}

/// Declarative variant-expansion specification for resource lookup and purge.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "pipelines", rename_all = "snake_case")]
pub enum VariantSpec {
    /// Full builtin matrix across `CacheCoding::ALL` and sorted subsets of
    /// `CacheImageFormat::ALL` in both plugin execution orders (109 prefixes).
    #[default]
    BuiltinMatrix,
    /// Explicit ordered pipelines (`Fixed` + `Axis`) derived from a live
    /// [`Ctx`] or known location configuration(s).
    Pipelines(Vec<Vec<PrefixSegmentSpec>>),
}

fn append_ctx_fixed_segments(
    pipeline: &mut Vec<PrefixSegmentSpec>,
    fixed: &[String],
) {
    for item in fixed {
        pipeline.push(PrefixSegmentSpec::Fixed(item.clone()));
    }
}

fn pipeline_combination_count(pipeline: &[PrefixSegmentSpec]) -> Option<usize> {
    pipeline.iter().try_fold(1usize, |count, seg| match seg {
        PrefixSegmentSpec::Fixed(_) => Some(count),
        PrefixSegmentSpec::Axis(axis) => {
            let len = match axis {
                VariantAxis::Coding(c) => c.len() + 1,
                VariantAxis::ImageFormats(f) => {
                    1usize.checked_shl(f.len().min(30) as u32)?
                },
                VariantAxis::Custom(a) => a.len().max(1),
            };
            count.checked_mul(len)
        },
    })
}

fn expand_single_pipeline(pipeline: &[PrefixSegmentSpec]) -> Vec<Vec<String>> {
    let mut lists = vec![Vec::new()];
    for seg in pipeline {
        match seg {
            PrefixSegmentSpec::Fixed(key) => {
                for list in &mut lists {
                    list.push(key.clone());
                }
            },
            PrefixSegmentSpec::Axis(axis) => {
                let choices = axis.expand();
                let mut next = Vec::with_capacity(lists.len() * choices.len());
                for list in lists {
                    for choice in &choices {
                        let mut extended = list.clone();
                        extended.extend_from_slice(choice);
                        next.push(extended);
                    }
                }
                lists = next;
            },
        }
    }
    lists
}

impl VariantSpec {
    /// Builds a single-pipeline [`VariantSpec`] from ordered segments.
    #[must_use]
    pub fn pipeline(segments: Vec<PrefixSegmentSpec>) -> Self {
        Self::Pipelines(vec![segments])
    }

    /// Builds a [`VariantSpec`] covering the plain identity slot (`[]`) only.
    #[must_use]
    pub fn plain_only() -> Self {
        Self::Pipelines(vec![Vec::new()])
    }

    /// Captures the exact [`VariantSpec`] recorded on a live [`Ctx`], falling
    /// back to the active request's `keys` list when total combinations exceed
    /// [`MAX_CACHE_VARIANT_COMBINATIONS`].
    #[must_use]
    pub fn from_ctx(ctx: &Ctx) -> Self {
        let Some(cache_info) = ctx.cache.as_deref() else {
            return Self::plain_only();
        };
        let keys = cache_info.keys.as_deref().unwrap_or_default();
        let variants = cache_info.key_variants.as_deref().unwrap_or_default();
        let mut pipeline = Vec::new();
        let mut cursor = 0;
        for CacheKeyVariant {
            at,
            len,
            alternatives,
        } in variants
        {
            if let Some(fixed) = keys.get(cursor..*at) {
                append_ctx_fixed_segments(&mut pipeline, fixed);
            }
            pipeline.push(PrefixSegmentSpec::Axis(VariantAxis::Custom(
                (**alternatives).clone(),
            )));
            cursor = at.saturating_add(*len).min(keys.len());
        }
        if let Some(tail) = keys.get(cursor..) {
            append_ctx_fixed_segments(&mut pipeline, tail);
        }
        if pipeline_combination_count(&pipeline)
            .is_none_or(|n| n > MAX_CACHE_VARIANT_COMBINATIONS)
        {
            tracing::warn!(
                target: "pingap::core",
                variants = variants.len(),
                "too many cache key alternatives, only the key of this request is used"
            );
            let mut active = Vec::with_capacity(keys.len());
            append_ctx_fixed_segments(&mut active, keys);
            return Self::pipeline(active);
        }
        Self::pipeline(pipeline)
    }

    /// Expands all deduplicated prefix vectors described by this spec (preserving
    /// order and capping at [`MAX_CACHE_VARIANT_COMBINATIONS`]).
    #[must_use]
    pub fn expand_prefixes(&self) -> Vec<Vec<String>> {
        let coding_all = VariantAxis::Coding(CacheCoding::ALL.to_vec());
        let image_all =
            VariantAxis::ImageFormats(CacheImageFormat::ALL.to_vec());
        let builtin_pipelines;
        let pipelines: &[Vec<PrefixSegmentSpec>] = match self {
            Self::BuiltinMatrix => {
                builtin_pipelines = [
                    vec![
                        PrefixSegmentSpec::Axis(coding_all.clone()),
                        PrefixSegmentSpec::Axis(image_all.clone()),
                    ],
                    vec![
                        PrefixSegmentSpec::Axis(image_all),
                        PrefixSegmentSpec::Axis(coding_all),
                    ],
                ];
                &builtin_pipelines
            },
            Self::Pipelines(list) if list.is_empty() => {
                return vec![Vec::new()];
            },
            Self::Pipelines(list) => list,
        };
        let mut seen = AHashSet::new();
        let mut out = Vec::new();
        for pipeline in pipelines {
            if pipeline_combination_count(pipeline)
                .is_none_or(|n| n > MAX_CACHE_VARIANT_COMBINATIONS)
            {
                continue;
            }
            for item in expand_single_pipeline(pipeline) {
                if out.len() >= MAX_CACHE_VARIANT_COMBINATIONS {
                    return out;
                }
                if seen.insert(item.clone()) {
                    out.push(item);
                }
            }
        }
        if out.is_empty() {
            out.push(Vec::new());
        }
        out
    }
}

#[inline]
fn is_method_token(seg: &str) -> bool {
    matches!(
        seg,
        "GET"
            | "HEAD"
            | "POST"
            | "PUT"
            | "DELETE"
            | "OPTIONS"
            | "PATCH"
            | "CONNECT"
            | "TRACE"
            | "PURGE"
            | "PROPFIND"
            | "PROPPATCH"
            | "MKCOL"
            | "COPY"
            | "MOVE"
            | "LOCK"
            | "UNLOCK"
            | "REPORT"
            | "SEARCH"
            | "QUERY"
    )
}

#[inline]
fn is_valid_bracketed_ipv6(host: &str) -> bool {
    let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
    else {
        return false;
    };
    !inner.is_empty()
        && inner.contains(':')
        && !inner.contains(['[', ']', ' ', ',', ';'])
}

#[inline]
fn valid_target_host(tail: &str) -> Option<&str> {
    if tail.is_empty() {
        return None;
    }
    let (host, has_slash) = match tail.find(['/', '?']) {
        Some(idx) => (&tail[..idx], tail.as_bytes()[idx] == b'/'),
        None => (tail, false),
    };
    if host.is_empty() {
        return has_slash.then_some(host);
    }
    if host.starts_with('[') || host.ends_with(']') {
        return is_valid_bracketed_ipv6(host).then_some(host);
    }
    (!host.contains([':', '[', ']', ' ', ',', ';'])).then_some(host)
}

#[inline]
fn is_strong_target_host(host: &str) -> bool {
    host.contains('.')
        || host.starts_with('[')
        || host.eq_ignore_ascii_case("localhost")
}

#[inline]
fn parse_slice_prefix(rest: &str, rest_start: usize) -> (u8, usize, u32) {
    if rest.starts_with(SLICE_SLOT_PREFIX)
        && let Some((seg, _)) = rest.split_once(':')
        && let Some(slot) = SliceSlot::parse_prefixed(seg)
    {
        let base_start = rest_start + seg.len() + 1;
        let kind = match slot {
            SliceSlot::Manifest => KIND_SLICE_MANIFEST,
            SliceSlot::Segment { .. } => KIND_SLICE_SEGMENT,
        };
        return (kind, base_start, base_start as u32);
    }
    (KIND_REPRESENTATION, rest_start, 0)
}

fn find_method_offsets(primary: &str, scan_start: usize) -> Option<(u32, u32)> {
    let mut fallback: Option<(usize, u32, u32)> = None;
    let mut pos = scan_start;
    while let Some((seg, tail)) = primary[pos..].split_once(':') {
        let next_pos = pos + seg.len() + 1;
        if let Some(host) = is_method_token(seg)
            .then(|| valid_target_host(tail))
            .flatten()
        {
            let m_start = pos as u32;
            let m_end = (pos + seg.len()) as u32;
            if is_strong_target_host(host)
                && !fallback
                    .is_some_and(|(p, _, _)| primary[p..pos].contains('?'))
            {
                return Some((m_start, m_end));
            }
            fallback.get_or_insert((pos, m_start, m_end));
        }
        pos = next_pos;
    }
    fallback.map(|(_, m_start, m_end)| (m_start, m_end))
}

/// Pre-parsed byte offsets into a primary cache key string
/// (`"{namespace}{prefix_keys:}{METHOD}:{host}{path}[?{query}]"`).
///
/// Parsed once at metadata index insertion so prefix, exact-target, and slice
/// membership checks execute in `O(1)` slice comparisons without re-scanning.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrimaryKeyOffsets {
    method_start: u32,
    method_end: u32,
    target_start: u32,
    slice_base_rest_start: u32,
    kind: u8,
}

impl PrimaryKeyOffsets {
    /// Parses byte offsets of `primary` within `namespace`.
    #[must_use]
    pub fn parse(namespace: &str, primary: &str) -> Self {
        if primary.is_empty() || primary.len() > u32::MAX as usize {
            return Self::default();
        }
        let rest_start = if primary.starts_with(namespace) {
            namespace.len()
        } else {
            0
        };
        let (kind, scan_start, slice_base_rest_start) =
            parse_slice_prefix(&primary[rest_start..], rest_start);
        let Some((method_start, method_end)) =
            find_method_offsets(primary, scan_start)
        else {
            return Self::default();
        };
        Self {
            method_start,
            method_end,
            target_start: method_end + 1,
            slice_base_rest_start,
            kind,
        }
    }

    /// Returns `true` when `primary` parsed as a valid key structure.
    #[inline]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.kind != KIND_INVALID
    }

    /// Returns `true` when `primary` addresses a `slice=meta` or `slice={start}-{end}` entry.
    #[inline]
    #[must_use]
    pub const fn is_slice(self) -> bool {
        matches!(self.kind, KIND_SLICE_MANIFEST | KIND_SLICE_SEGMENT)
    }

    /// Returns `true` when `primary` addresses a `slice=meta` manifest entry.
    #[inline]
    #[must_use]
    pub const fn is_slice_manifest(self) -> bool {
        self.kind == KIND_SLICE_MANIFEST
    }

    /// Returns the `{METHOD}` slice in `O(1)`.
    #[inline]
    #[must_use]
    pub fn method(self, primary: &str) -> Option<&str> {
        if !self.is_valid() {
            return None;
        }
        primary.get(self.method_start as usize..self.method_end as usize)
    }

    /// Returns `{normalized_host}{path}[?{settled_query}]` in `O(1)`.
    #[inline]
    #[must_use]
    pub fn target(self, primary: &str) -> Option<&str> {
        if !self.is_valid() {
            return None;
        }
        primary.get(self.target_start as usize..)
    }

    /// Returns `{base_rest}` following `slice=meta:` or `slice={start}-{end}:` in `O(1)`.
    #[inline]
    #[must_use]
    pub fn slice_base_rest(self, primary: &str) -> Option<&str> {
        if !self.is_slice() {
            return None;
        }
        primary.get(self.slice_base_rest_start as usize..)
    }

    /// Returns whether this entry (representation or slice) matches `(target_ns, host_and_prefix)`.
    #[inline]
    #[must_use]
    pub fn matches_prefix(
        self,
        entry_ns: &str,
        primary: &str,
        target_ns: &str,
        host_and_prefix: &str,
    ) -> bool {
        entry_ns == target_ns
            && !host_and_prefix.is_empty()
            && self
                .target(primary)
                .is_some_and(|t| t.starts_with(host_and_prefix))
    }

    /// Returns whether this non-slice entry matches `(target_ns, method_filter, target)`.
    #[inline]
    #[must_use]
    pub fn matches_exact_representation(
        self,
        entry_ns: &str,
        primary: &str,
        target_ns: &str,
        method_filter: Option<&str>,
        target: &str,
    ) -> bool {
        if entry_ns != target_ns || target.is_empty() || self.is_slice() {
            return false;
        }
        method_filter.is_none_or(|m| self.method(primary) == Some(m))
            && self.target(primary) == Some(target)
    }

    /// Returns whether this entry is a `Cache Slice` manifest or segment of `base_primary`.
    #[inline]
    #[must_use]
    pub fn is_slice_of_base(
        self,
        entry_ns: &str,
        primary: &str,
        target_ns: &str,
        base_primary: &str,
    ) -> bool {
        if entry_ns != target_ns || base_primary.is_empty() {
            return false;
        }
        let Some(base_rest) = base_primary.strip_prefix(target_ns) else {
            return false;
        };
        self.slice_base_rest(primary) == Some(base_rest)
    }
}

/// Settles `CacheInfo::key_query` (when `ctx.cache.query_rule` is set) and builds
/// the request's [`CacheKey`] in a single buffer allocation without allocating
/// temporary header vectors on the hot path.
///
/// When `ctx.cache.slice_slot` is set, produces the plain-`GET` `Cache Slice` key
/// for that slot.
#[must_use]
pub fn settle_and_build_cache_key(
    ctx: &mut Ctx,
    method: &str,
    header: &RequestHeader,
) -> CacheKey {
    if let Some(cache) = ctx.cache.as_mut() {
        cache.settle_key_query(header);
    }
    build_request_cache_key(ctx, header, method)
}

/// Builds the active [`CacheKey`] for the current request (`CacheInfo::slice_slot`
/// selects a plain-`GET` `Cache Slice` key when present) using a single buffer
/// allocation and zero heap allocations for header slots or already-settled queries.
#[must_use]
pub fn build_request_cache_key(
    ctx: &Ctx,
    header: &RequestHeader,
    method: &str,
) -> CacheKey {
    let Some(cache_info) = &ctx.cache else {
        return CacheKey::new("", "");
    };
    let namespace = cache_info.namespace.as_deref().unwrap_or("");
    let effective_method = if cache_info.slice_slot.is_some() {
        "GET"
    } else {
        method
    };
    let host = get_request_host(header).unwrap_or_default();
    let path = header.uri.path();
    let made;
    let query = match (&cache_info.key_query, &cache_info.query_rule) {
        (Some(q), _) => (!q.is_empty()).then_some(q.as_str()),
        (None, Some(rule)) => {
            made = rule.settle_cow(header.uri.query().unwrap_or_default());
            (!made.is_empty()).then_some(made.as_ref())
        },
        (None, None) => header.uri.query(),
    };
    let keys_len: usize =
        cache_info.keys.iter().flatten().map(|s| s.len() + 1).sum();
    let header_est =
        cache_info.key_headers.as_ref().map_or(0, |h| h.len() * 16);
    let slice_len =
        cache_info.slice_slot.map_or(0, |s| s.max_encoded_len() + 1);
    let mut buf = String::with_capacity(
        namespace.len()
            + slice_len
            + keys_len
            + header_est
            + effective_method.len()
            + 1
            + host.len()
            + path.len()
            + query.map_or(0, |q| q.len() + 1),
    );
    buf.push_str(namespace);
    if let Some(slot) = cache_info.slice_slot {
        slot.write_to(&mut buf);
        buf.push(':');
    }
    for k in cache_info.keys.iter().flatten() {
        buf.push_str(k);
        buf.push(':');
    }
    if let Some(key_headers) = &cache_info.key_headers {
        write_request_header_slots(&mut buf, header, key_headers);
    }
    buf.push_str(effective_method);
    buf.push(':');
    push_cache_key_host(&mut buf, host);
    buf.push_str(path);
    if let Some(q) = query {
        buf.push('?');
        buf.push_str(q);
    }
    CacheKey::new(buf, namespace)
}

/// Generates the cache key of a request.
///
/// The primary is, in this order: the namespace, optional slice slot, custom
/// keys and header slots (each followed by `:`), the method, `:`, host in lower
/// case without port, then path and settled query. `user_tag` is the namespace.
#[must_use]
pub fn get_cache_key(
    ctx: &Ctx,
    method: &str,
    header: &RequestHeader,
) -> CacheKey {
    build_request_cache_key(ctx, header, method)
}

impl Ctx {
    /// Settles `CacheInfo::key_query` (when `query_rule` is set) and builds the
    /// active [`CacheKey`] for `header` in a single allocation.
    #[must_use]
    pub fn settle_and_build_cache_key(
        &mut self,
        method: &str,
        header: &RequestHeader,
    ) -> CacheKey {
        settle_and_build_cache_key(self, method, header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::CacheInfo;
    use pingora::cache::key::CacheHashKey;
    use pretty_assertions::assert_eq;
    use std::sync::Arc;

    fn legacy_key_query(rule: &CacheQueryRule, query: &str) -> String {
        fn name(pair: &str) -> &str {
            pair.split('=').next().unwrap_or(pair)
        }
        let mut pairs: Vec<&str> = query
            .split('&')
            .filter(|pair| !pair.is_empty())
            .filter(|pair| match rule {
                CacheQueryRule::Ignore(names) => {
                    !names.iter().any(|n| n == name(pair))
                },
                CacheQueryRule::Allow(names) => {
                    names.iter().any(|n| n == name(pair))
                },
            })
            .collect();
        pairs.sort_by(|a, b| name(a).cmp(name(b)));
        pairs.join("&")
    }

    #[test]
    fn test_normalize_host_and_target_uri_port_stripping() {
        assert_eq!(Cow::Borrowed("a.com"), normalize_cache_host("a.com"));
        assert_eq!(Cow::Borrowed("a.com"), normalize_cache_host("a.com:8443"));
        assert_eq!(Cow::Borrowed("[::1]"), normalize_cache_host("[::1]:8443"));
        assert_eq!(
            "example.com%2Fbad",
            normalize_cache_host("Example.COM/bad:8080").as_ref()
        );

        let target = CacheTargetUri::from_parts(
            "Example.COM:8443",
            "/assets/a.png",
            Some("b=2&utm=1&a=1"),
            Some(&CacheQueryRule::Ignore(vec!["utm".to_string()])),
        );
        assert_eq!("example.com/assets/a.png?a=1&b=2", target.as_str());
        assert_eq!(
            "[::1]/assets/",
            CacheTargetUri::format_host_prefix("[::1]:8080", "/assets/")
        );
    }

    #[test]
    fn test_settle_cow_zero_alloc_parity() {
        let ignore = CacheQueryRule::Ignore(vec!["utm_source".to_string()]);
        let allow =
            CacheQueryRule::Allow(vec!["a".to_string(), "b".to_string()]);

        assert!(matches!(ignore.settle_cow(""), Cow::Borrowed("")));
        assert!(matches!(
            ignore.settle_cow("a=1&a=2&b=3"),
            Cow::Borrowed("a=1&a=2&b=3")
        ));
        assert!(matches!(
            allow.settle_cow("a=1&b=2"),
            Cow::Borrowed("a=1&b=2")
        ));

        for query in [
            "",
            "&",
            "&&",
            "a=1&b=2",
            "b=2&a=1",
            "a=1&&b=2",
            "a=2&utm_source=x&a=1",
            "c=3&a=1&b=2",
            "utm_source=only",
        ] {
            for rule in [&ignore, &allow] {
                assert_eq!(
                    legacy_key_query(rule, query),
                    rule.settle_cow(query).as_ref(),
                    "query={query:?}, rule={rule:?}"
                );
            }
        }
    }

    #[test]
    fn test_slice_slot_and_keyspace_hash_parity() {
        assert_eq!("slice=meta", SliceSlot::Manifest.to_string());
        assert_eq!(
            Some(SliceSlot::Segment { start: 0, end: 99 }),
            SliceSlot::aligned_segment(100, 0)
        );
        assert_eq!(None, SliceSlot::aligned_segment(0, 0));
        assert_eq!(
            Some(SliceSlot::Manifest),
            SliceSlot::parse_prefixed("slice=meta")
        );
        assert_eq!(
            Some(SliceSlot::Segment {
                start: 100,
                end: 199
            }),
            SliceSlot::parse_prefixed("slice=100-199")
        );
        assert_eq!(None, SliceSlot::parse_prefixed("slice=200-100"));
        assert_eq!(None, SliceSlot::parse_prefixed("slice=bogus"));

        let mut req = RequestHeader::build("GET", b"/path?a=1", None).unwrap();
        req.insert_header("Host", "Example.COM:8443").unwrap();
        let ks = CacheResourceKeyspace::from_parts(
            Some("my-ns"),
            "Example.COM:8443",
            "/path",
            Some("a=1"),
            None,
            vec![],
            vec![],
        );
        let key = ks.plain_representation_key("GET");
        assert_eq!(
            Some("my-nsGET:example.com/path?a=1"),
            key.primary_key_str()
        );
        assert_eq!("8fe845e5498004cd81203be9074a8e68", key.primary());

        let slice_key = ks.slice_key(SliceSlot::Segment { start: 0, end: 99 });
        assert_eq!(
            Some("my-nsslice=0-99:GET:example.com/path?a=1"),
            slice_key.primary_key_str()
        );
        // Header slots streamed on live Ctx match `from_url_parts`.
        let mut req_h = RequestHeader::build("GET", b"/item", None).unwrap();
        req_h.insert_header("Host", "h.test").unwrap();
        req_h.insert_header("X-Key", "a:b%c").unwrap();
        let mut ctx = Ctx {
            cache: Some(Box::new(CacheInfo {
                namespace: Some("ns".to_string()),
                key_headers: Some(Arc::new(vec!["x-key".to_string()])),
                slice_slot: Some(SliceSlot::Segment { start: 10, end: 19 }),
                ..Default::default()
            })),
            ..Default::default()
        };
        let live_slice = settle_and_build_cache_key(&mut ctx, "HEAD", &req_h);
        let offline_ks = CacheResourceKeyspace::from_url_parts(
            Some("ns"),
            "h.test:443",
            "/item",
            None,
            Some(&["x-key".to_string()]),
            Some(&BTreeMap::from([(
                "X-Key".to_string(),
                "a:b%c".to_string(),
            )])),
        );
        assert_eq!(
            offline_ks
                .slice_key(SliceSlot::Segment { start: 10, end: 19 })
                .primary_key_str(),
            live_slice.primary_key_str()
        );
        assert_eq!(
            Some("nsslice=10-19:a%3Ab%25c:GET:h.test/item"),
            live_slice.primary_key_str()
        );
    }

    #[test]
    fn test_variant_spec_builtin_matrix_includes_png_and_jpeg() {
        let matrix = VariantSpec::BuiltinMatrix.expand_prefixes();
        // 16 image subsets x 4 codings in both orders deduplicated = 109.
        assert_eq!(109, matrix.len());
        assert!(matrix[0].is_empty());
        assert!(matrix.contains(&vec!["image/png".to_string()]));
        assert!(matrix.contains(&vec!["image/jpeg".to_string()]));
        assert!(matrix.contains(&vec![
            "br".to_string(),
            "image/jpeg".to_string(),
            "image/png".to_string(),
        ]));
        assert!(
            matrix
                .contains(&vec!["image/png".to_string(), "zstd".to_string(),])
        );

        let mut unique = AHashSet::new();
        for item in &matrix {
            assert!(unique.insert(item.clone()), "duplicate {item:?}");
        }
    }

    #[test]
    fn test_primary_key_offsets_and_matching() {
        let p_std = "nsGET:a.com/blog/post";
        let o_std = PrimaryKeyOffsets::parse("ns", p_std);
        assert_eq!(Some("GET"), o_std.method(p_std));
        assert_eq!(Some("a.com/blog/post"), o_std.target(p_std));
        assert!(!o_std.is_slice());
        assert!(o_std.matches_prefix("ns", p_std, "ns", "a.com/blog/"));

        let p_ipv6 = "nsUS:GET:[::1]/blog/post";
        let o_ipv6 = PrimaryKeyOffsets::parse("ns", p_ipv6);
        assert_eq!(Some("GET"), o_ipv6.method(p_ipv6));
        assert_eq!(Some("[::1]/blog/post"), o_ipv6.target(p_ipv6));
        assert!(o_ipv6.matches_prefix("ns", p_ipv6, "ns", "[::1]/blog/"));

        let p_adv = "nsGET:a.com/other?next=GET:a.com/blog/post";
        let o_adv = PrimaryKeyOffsets::parse("ns", p_adv);
        assert!(!o_adv.matches_prefix("ns", p_adv, "ns", "a.com/blog/"));

        let p_slice = "nsslice=meta:custom:GET:a.com/file.bin";
        let o_slice = PrimaryKeyOffsets::parse("ns", p_slice);
        assert!(o_slice.is_slice());
        assert!(o_slice.is_slice_manifest());
        assert_eq!(
            Some("custom:GET:a.com/file.bin"),
            o_slice.slice_base_rest(p_slice)
        );
        assert!(o_slice.is_slice_of_base(
            "ns",
            p_slice,
            "ns",
            "nscustom:GET:a.com/file.bin"
        ));
        assert!(!o_slice.matches_exact_representation(
            "ns",
            p_slice,
            "ns",
            None,
            "a.com/file.bin"
        ));

        let invalid = PrimaryKeyOffsets::parse("ns", "nsslice=meta");
        assert!(!invalid.is_valid());
        assert!(!invalid.is_slice());

        // Uppercase header/custom prefix before a `/` slot or unclosed `[`
        // must not hijack method/target parsing.
        let p_country = "nsUS:text/html:GET:shop.example.com/a";
        let o_country = PrimaryKeyOffsets::parse("ns", p_country);
        assert_eq!(Some("GET"), o_country.method(p_country));
        assert_eq!(Some("shop.example.com/a"), o_country.target(p_country));
        assert!(o_country.matches_prefix(
            "ns",
            p_country,
            "ns",
            "shop.example.com/"
        ));
        assert!(!o_country.matches_prefix("ns", p_country, "ns", "text/html"));

        let p_bracket = "nsMOBILE:[v1:GET:shop.example.com/a";
        let o_bracket = PrimaryKeyOffsets::parse("ns", p_bracket);
        assert_eq!(Some("GET"), o_bracket.method(p_bracket));
        assert_eq!(Some("shop.example.com/a"), o_bracket.target(p_bracket));

        // Header value matching an HTTP method followed by a `/` header slot
        // must resolve the later real method + host, while paths containing
        // `:GET:` after the host's `/` must keep the outer method + target.
        let p_method_hdr = "nsGET:text/html:OPTIONS:shop.example.com/api";
        let o_method_hdr = PrimaryKeyOffsets::parse("ns", p_method_hdr);
        assert_eq!(Some("OPTIONS"), o_method_hdr.method(p_method_hdr));
        assert_eq!(
            Some("shop.example.com/api"),
            o_method_hdr.target(p_method_hdr)
        );

        let p_wiki = "nsGET:shop.example.com/wiki/Category:GET:started/intro";
        let o_wiki = PrimaryKeyOffsets::parse("ns", p_wiki);
        assert_eq!(Some("GET"), o_wiki.method(p_wiki));
        assert_eq!(
            Some("shop.example.com/wiki/Category:GET:started/intro"),
            o_wiki.target(p_wiki)
        );

        let p_local_wiki = "nsGET:localhost/wiki/Category:GET:started/intro";
        let o_local_wiki = PrimaryKeyOffsets::parse("ns", p_local_wiki);
        assert_eq!(Some("GET"), o_local_wiki.method(p_local_wiki));
        assert_eq!(
            Some("localhost/wiki/Category:GET:started/intro"),
            o_local_wiki.target(p_local_wiki)
        );

        let p_backend_query = "nsGET:backend/other?next=GET:a.com/blog/post";
        let o_backend_query = PrimaryKeyOffsets::parse("ns", p_backend_query);
        assert_eq!(Some("GET"), o_backend_query.method(p_backend_query));
        assert_eq!(
            Some("backend/other?next=GET:a.com/blog/post"),
            o_backend_query.target(p_backend_query)
        );

        // Hostless, slashless, bracketed IPv6, malformed brackets, and WebDAV/QUERY methods.
        let p_hostless = "cluster-nsGET:/assets/app.js";
        let o_hostless = PrimaryKeyOffsets::parse("cluster-ns", p_hostless);
        assert_eq!(Some("GET"), o_hostless.method(p_hostless));
        assert_eq!(Some("/assets/app.js"), o_hostless.target(p_hostless));

        let p_no_slash = "nsGET:shop.example.com";
        let o_no_slash = PrimaryKeyOffsets::parse("ns", p_no_slash);
        assert_eq!(Some("GET"), o_no_slash.method(p_no_slash));
        assert_eq!(Some("shop.example.com"), o_no_slash.target(p_no_slash));

        let p_ipv6_no_slash = "nsGET:[::1]";
        let o_ipv6_no_slash = PrimaryKeyOffsets::parse("ns", p_ipv6_no_slash);
        assert_eq!(Some("GET"), o_ipv6_no_slash.method(p_ipv6_no_slash));
        assert_eq!(Some("[::1]"), o_ipv6_no_slash.target(p_ipv6_no_slash));

        assert!(!PrimaryKeyOffsets::parse("ns", "nsGET:[v1]/a").is_valid());
        assert!(
            !PrimaryKeyOffsets::parse("ns", "nsGET:[::1][::2]/a").is_valid()
        );
        assert!(!PrimaryKeyOffsets::parse("ns", "nsGET:").is_valid());
        assert!(!PrimaryKeyOffsets::parse("ns", "nsGET:?a=1").is_valid());
        assert!(!PrimaryKeyOffsets::parse("ns", "nsFOO:a.com/a").is_valid());

        for method in [
            "GET",
            "HEAD",
            "POST",
            "PUT",
            "DELETE",
            "OPTIONS",
            "PATCH",
            "CONNECT",
            "TRACE",
            "PURGE",
            "PROPFIND",
            "PROPPATCH",
            "MKCOL",
            "COPY",
            "MOVE",
            "LOCK",
            "UNLOCK",
            "REPORT",
            "SEARCH",
            "QUERY",
        ] {
            let key = format!("nsUS:{method}:a.com/x");
            let parsed = PrimaryKeyOffsets::parse("ns", &key);
            assert_eq!(Some(method), parsed.method(&key), "{method}");
            assert_eq!(Some("a.com/x"), parsed.target(&key), "{method}");
        }

        let p_slice_pfx = "nsslice=0-99:US:text/html:GET:shop.example.com/a";
        let o_slice_pfx = PrimaryKeyOffsets::parse("ns", p_slice_pfx);
        assert!(o_slice_pfx.is_slice());
        assert!(!o_slice_pfx.is_slice_manifest());
        assert_eq!(Some("GET"), o_slice_pfx.method(p_slice_pfx));
        assert_eq!(Some("shop.example.com/a"), o_slice_pfx.target(p_slice_pfx));
        assert_eq!(
            Some("US:text/html:GET:shop.example.com/a"),
            o_slice_pfx.slice_base_rest(p_slice_pfx)
        );
    }
}
