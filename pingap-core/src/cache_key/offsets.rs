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

use super::{SLICE_SLOT_PREFIX, SliceSlot};

const KIND_INVALID: u8 = 0;
const KIND_REPRESENTATION: u8 = 1;
const KIND_SLICE_MANIFEST: u8 = 2;
const KIND_SLICE_SEGMENT: u8 = 3;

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

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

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
