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

use pingora::cache::Storage;
use pingora::cache::eviction::EvictionManager;
use pingora::cache::lock::CacheKeyLock;
use pingora::http::RequestHeader;
use std::sync::Arc;
use std::time::Duration;

/// Components of the cache key that stand for something this request
/// said - the coding it accepts, the image formats it takes - and that
/// another request for the same url has others in the place of.
///
/// A `PURGE` is such another request: it names the url and says nothing of
/// codings or formats. What it has to remove is the entry under every one
/// of the alternatives, not only under its own.
#[derive(Clone, Debug)]
pub struct CacheKeyVariant {
    /// Where in `keys` its components start.
    pub at: usize,
    /// How many of them there are for this request, which may be none.
    pub len: usize,
    /// Every list of components that can stand here, the empty one
    /// included.
    pub alternatives: Arc<Vec<Vec<String>>>,
}

/// Which parameters of the query a cache key is made of.
#[derive(Debug, Clone, PartialEq)]
pub enum CacheQueryRule {
    /// All but these.
    Ignore(Vec<String>),
    /// These and no other.
    Allow(Vec<String>),
}

/// Bitflags controlling when stale cached responses may be served (Nginx
/// `proxy_cache_use_stale` semantics).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CacheUseStale(u16);

impl CacheUseStale {
    /// Serve stale response on upstream connection or read/write errors.
    pub const ERROR: Self = Self(1 << 0);
    /// Serve stale response when the upstream request times out.
    pub const TIMEOUT: Self = Self(1 << 1);
    /// Serve stale response while another request is revalidating the entry.
    pub const UPDATING: Self = Self(1 << 2);
    /// Serve stale response when the upstream answers `403 Forbidden`.
    pub const HTTP_403: Self = Self(1 << 3);
    /// Serve stale response when the upstream answers `404 Not Found`.
    pub const HTTP_404: Self = Self(1 << 4);
    /// Serve stale response when the upstream answers `429 Too Many Requests`.
    pub const HTTP_429: Self = Self(1 << 5);
    /// Serve stale response when the upstream answers `500 Internal Server Error`.
    pub const HTTP_500: Self = Self(1 << 6);
    /// Serve stale response when the upstream answers `502 Bad Gateway`.
    pub const HTTP_502: Self = Self(1 << 7);
    /// Serve stale response when the upstream answers `503 Service Unavailable`.
    pub const HTTP_503: Self = Self(1 << 8);
    /// Serve stale response when the upstream answers `504 Gateway Timeout`.
    pub const HTTP_504: Self = Self(1 << 9);

    fn parse_single_token(token: &str) -> Result<Self, String> {
        match token.to_ascii_lowercase().as_str() {
            "error" => Ok(Self::ERROR),
            "timeout" => Ok(Self::TIMEOUT),
            "updating" => Ok(Self::UPDATING),
            "http_403" | "403" => Ok(Self::HTTP_403),
            "http_404" | "404" => Ok(Self::HTTP_404),
            "http_429" | "429" => Ok(Self::HTTP_429),
            "http_500" | "500" => Ok(Self::HTTP_500),
            "http_502" | "502" => Ok(Self::HTTP_502),
            "http_503" | "503" => Ok(Self::HTTP_503),
            "http_504" | "504" => Ok(Self::HTTP_504),
            _ => Err(format!("invalid use_stale option: {token:?}")),
        }
    }

    /// Parses comma- or whitespace-separated `use_stale` tokens
    /// (case-insensitive), returning `Ok(None)` when no tokens are present.
    pub fn parse_tokens<'a, I>(tokens: I) -> Result<Option<Self>, String>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut flags = Self(0);
        for item in tokens {
            for token in item
                .split(|c: char| c == ',' || c.is_ascii_whitespace())
                .filter(|t| !t.is_empty())
            {
                flags.0 |= Self::parse_single_token(token)?.0;
            }
        }
        Ok((flags.0 != 0).then_some(flags))
    }

    /// Whether stale responses may be served while updating.
    #[inline]
    pub const fn allows_updating(self) -> bool {
        (self.0 & Self::UPDATING.0) != 0
    }

    /// Whether stale responses may be served on upstream errors.
    #[inline]
    pub const fn allows_error(self) -> bool {
        (self.0 & Self::ERROR.0) != 0
    }

    /// Whether stale responses may be served on upstream timeouts.
    #[inline]
    pub const fn allows_timeout(self) -> bool {
        (self.0 & Self::TIMEOUT.0) != 0
    }

    /// Whether stale responses may be served for upstream HTTP `status`.
    #[inline]
    pub const fn allows_status(self, status: u16) -> bool {
        let flag = match status {
            403 => Self::HTTP_403.0,
            404 => Self::HTTP_404.0,
            429 => Self::HTTP_429.0,
            500 => Self::HTTP_500.0,
            502 => Self::HTTP_502.0,
            503 => Self::HTTP_503.0,
            504 => Self::HTTP_504.0,
            _ => return false,
        };
        (self.0 & flag) != 0
    }

    /// Returns whether all flags in `other` are enabled in `self`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl std::ops::BitOr for CacheUseStale {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl std::ops::BitOrAssign for CacheUseStale {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Configuration captured from the `cache` plugin when byte-range slicing
/// (`slice_size`) is enabled for large responses.
#[derive(Clone)]
pub struct CacheSliceConfig {
    /// Fixed aligned byte-range segment size in bytes (always non-zero).
    pub slice_size: usize,
    /// Maximum cached entry size in bytes applied to each slice fetch.
    pub max_file_size: usize,
    /// Storage backend holding cached slice entries and persisted slice manifests.
    pub storage: &'static (dyn Storage + Sync),
    /// Optional eviction manager shared with the plugin's backend.
    pub eviction: Option<&'static (dyn EvictionManager + Sync)>,
    /// Optional cache lock shared across concurrent slice fetches.
    pub lock: Option<&'static (dyn CacheKeyLock + Send + Sync)>,
    /// Optional lock retry override configured on the `cache` plugin.
    pub lock_retries: Option<usize>,
    /// Optional lock wait timeout override configured on the `cache` plugin.
    pub lock_timeout: Option<Duration>,
}

impl std::fmt::Debug for CacheSliceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheSliceConfig")
            .field("slice_size", &self.slice_size)
            .field("max_file_size", &self.max_file_size)
            .field("has_eviction", &self.eviction.is_some())
            .field("has_lock", &self.lock.is_some())
            .field("lock_retries", &self.lock_retries)
            .field("lock_timeout", &self.lock_timeout)
            .finish()
    }
}

/// Observer notified of the terminal [`pingora::cache::CachePhase`] for an
/// HTTP request routed through a cache backend.
pub trait CachePhaseObserver: Send + Sync {
    /// Records the terminal cache phase observed for one request.
    fn on_cache_phase(&self, phase: pingora::cache::CachePhase);
}

/// All cache-related configuration and statistics for a request.
#[derive(Default)]
pub struct CacheInfo {
    /// The namespace for cache entries.
    pub namespace: Option<String>,
    /// The list of keys used to generate the final cache key.
    pub keys: Option<Vec<String>>,
    /// Which of `keys` are one alternative among several, see
    /// [`CacheKeyVariant`].
    pub key_variants: Option<Vec<CacheKeyVariant>>,
    /// Whether to respect Cache-Control headers.
    pub check_cache_control: bool,
    /// The maximum time-to-live for cache entries.
    pub max_ttl: Option<Duration>,
    /// Request headers the origin's `Vary` response header may turn into
    /// cache variants (lowercased); `None` honours every header it names.
    pub vary_headers: Option<Arc<Vec<String>>>,
    /// How long a response stays fresh when the origin names no lifetime,
    /// for the statuses that are kept by default, in place of one second.
    pub default_ttl: Option<Duration>,
    /// The same for single statuses, also ones that are not kept by
    /// default: `(status, lifetime)`. A lifetime of zero keeps a status
    /// out.
    pub status_ttl: Option<Arc<Vec<(u16, Duration)>>>,
    /// Which parameters of the query the cache key is made of, where
    /// the plugin has a rule for that.
    pub query_rule: Option<Arc<CacheQueryRule>>,
    /// The query the key of this request was made of by that rule, from
    /// the moment the key is made (`settle_key_query`): with the
    /// parameters the rule leaves out gone and the others in order.
    /// Empty for no query at all. The upstream is asked with it too, see
    /// `ask_with_key_query`.
    pub key_query: Option<String>,
    /// The request headers the key is made of as well (`headers` of the
    /// cache plugin), by name. Their values are read when the key is
    /// made, see `CacheInfo::header_key_components`.
    pub key_headers: Option<Arc<Vec<String>>>,
    /// The client asked for a copy that is checked with the origin
    /// (`Cache-Control: no-cache`), and the plugin lets clients do that:
    /// what is cached is revalidated before it is served.
    pub revalidate: bool,
    /// Maximum duration past expiry a stale response may be served on upstream
    /// error (`stale_if_error`).
    pub stale_if_error: Option<Duration>,
    /// Maximum duration past expiry a stale response may be served while
    /// revalidating in the background (`stale_while_revalidate`).
    pub stale_while_revalidate: Option<Duration>,
    /// Conditions under which stale cached responses may be served.
    pub use_stale: Option<CacheUseStale>,
    /// Whether the request has not reached `min_uses` yet, blocking storage.
    pub min_uses_blocked: bool,
    /// When set, the proxy fetches and stitches fixed-size aligned byte-range
    /// slices instead of caching a single whole-body entry.
    pub slice: Option<CacheSliceConfig>,
    /// Optional slice slot addressing an internal byte-range slice subrequest.
    pub slice_slot: Option<crate::SliceSlot>,
    /// The number of cache read operations performed.
    pub reading_count: Option<u32>,
    /// The number of cache write operations performed.
    pub writing_count: Option<u32>,
    /// Optional observer notified of the request's terminal cache phase.
    pub observer: Option<&'static dyn CachePhaseObserver>,
}

impl CacheInfo {
    /// Returns the custom `keys` list with any request-negotiated
    /// [`CacheKeyVariant`] slices removed, matching the plain identity slot
    /// (`[]` for each variant) while preserving fixed custom key components.
    pub fn plain_base_keys(&self) -> Vec<String> {
        let Some(keys) = self.keys.as_deref() else {
            return Vec::new();
        };
        let Some(variants) =
            self.key_variants.as_deref().filter(|v| !v.is_empty())
        else {
            return keys.to_vec();
        };
        let mut base = Vec::with_capacity(keys.len());
        let mut cursor = 0;
        for variant in variants {
            if let Some(fixed) = keys.get(cursor..variant.at) {
                base.extend_from_slice(fixed);
            }
            cursor = variant.at.saturating_add(variant.len).min(keys.len());
        }
        if let Some(rest) = keys.get(cursor..) {
            base.extend_from_slice(rest);
        }
        base
    }

    /// Makes the query the cache key is made of, from the request as it
    /// is now. Called when the key is made, which is after the request
    /// plugins have run: one that takes a parameter out of the query
    /// (`key_auth` with `hide_credentials`) has done so by then, also
    /// when it is listed after the cache. Taken when the cache plugin
    /// ran, the key query had the credential in it, and the upstream was
    /// then asked with what was meant to be hidden from it.
    pub fn settle_key_query(&mut self, header: &RequestHeader) {
        if let Some(rule) = &self.query_rule {
            self.key_query = Some(
                rule.settle_cow(header.uri.query().unwrap_or_default())
                    .into_owned(),
            );
        }
    }

    /// Gives `header`, the request that goes to the upstream, the query
    /// the cache key is made of, where that is not the request's own.
    ///
    /// The key says which parameters a response depends on; with the
    /// others sent on all the same it was the upstream that decided. A
    /// parameter spelled another way than the rule has it (`p%61ge=2`
    /// for `page`, `x=1;page=2`) was left out of the key and read by the
    /// upstream, and page 2 was stored as the page without a number, for
    /// everyone. Asked with the query of the key, the upstream can not
    /// tell two requests of one key apart.
    ///
    /// Only the request to the upstream is changed, not the client's:
    /// the access log and the plugins see what was asked for. `false`
    /// when the uri can not be made, and then the request must not be
    /// sent as it is.
    pub fn ask_with_key_query(&self, header: &mut RequestHeader) -> bool {
        let made;
        let query = match (&self.key_query, &self.query_rule) {
            (Some(query), _) => query.as_str(),
            // No key was made for this request, so nothing is stored
            // either: the rule is applied all the same, for an upstream
            // that sees one kind of query on this location.
            (None, Some(rule)) => {
                made = rule.key_query(header.uri.query().unwrap_or_default());
                made.as_str()
            },
            (None, None) => return true,
        };
        // `/a?` is `/a` in the key, and is sent as that.
        if header.uri.query() == (!query.is_empty()).then_some(query) {
            return true;
        }
        let path_and_query = if query.is_empty() {
            header.uri.path().to_string()
        } else {
            format!("{}?{query}", header.uri.path())
        };
        let mut parts = header.uri.clone().into_parts();
        let Ok(path_and_query) = path_and_query.parse() else {
            return false;
        };
        parts.path_and_query = Some(path_and_query);
        let Ok(uri) = http::Uri::from_parts(parts) else {
            return false;
        };
        header.set_uri(uri);
        true
    }
}

impl super::Ctx {
    /// Pushes a single cache key component to the context.
    #[inline]
    pub fn push_cache_key(&mut self, key: String) {
        let cache_info = self.cache.get_or_insert_default();
        cache_info
            .keys
            .get_or_insert_with(|| Vec::with_capacity(2))
            .push(key);
    }

    /// Extends the cache key components with a vector of keys.
    #[inline]
    pub fn extend_cache_keys(&mut self, keys: Vec<String>) {
        let cache_info = self.cache.get_or_insert_default();
        cache_info
            .keys
            .get_or_insert_with(|| Vec::with_capacity(keys.len() + 2))
            .extend(keys);
    }

    /// Adds `current` to the cache key as the one of `alternatives` this
    /// request stands for. It may be empty: the place is noted all the
    /// same, for the request that has to know what else could be there.
    #[inline]
    pub fn push_cache_key_variant(
        &mut self,
        current: Vec<String>,
        alternatives: Arc<Vec<Vec<String>>>,
    ) {
        let cache_info = self.cache.get_or_insert_default();
        let keys = cache_info
            .keys
            .get_or_insert_with(|| Vec::with_capacity(current.len() + 2));
        cache_info
            .key_variants
            .get_or_insert_default()
            .push(CacheKeyVariant {
                at: keys.len(),
                len: current.len(),
                alternatives,
            });
        keys.extend(current);
    }

    /// Every list of key components a request for this url can have: the
    /// one of this request, with each [`CacheKeyVariant`] in it replaced by
    /// each of its alternatives. The list of this request itself when it
    /// has no variants, or when there would be too many lists to go
    /// through.
    pub fn cache_key_alternatives(&self) -> Vec<Vec<String>> {
        crate::VariantSpec::from_ctx(self).expand_prefixes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::Ctx;
    use crate::get_cache_key;
    use http::Uri;
    use pretty_assertions::assert_eq;

    /// A `PURGE` names a url and no coding or image format: it has to
    /// find the key of every request that named one.
    #[test]
    fn test_ask_with_key_query() {
        let ask = |uri: &str, key_query: Option<&str>| {
            let mut header = RequestHeader::build("GET", b"/", None).unwrap();
            header.set_uri(uri.parse().unwrap());
            let info = CacheInfo {
                key_query: key_query.map(str::to_string),
                ..Default::default()
            };
            assert_eq!(true, info.ask_with_key_query(&mut header));
            header.uri.to_string()
        };
        // no rule for the query: the request is sent as it came
        assert_eq!("/a?b=2&a=1", ask("/a?b=2&a=1", None));
        // the query of the key, whatever else the client sent
        assert_eq!(
            "/a?a=1&b=2",
            ask("/a?b=2&utm_source=x&a=1", Some("a=1&b=2"))
        );
        // spellings the rule does not know do not reach the upstream
        assert_eq!("/list", ask("/list?p%61ge=2", Some("")));
        assert_eq!("/list", ask("/list?x=1;page=2", Some("")));
        assert_eq!(
            "/list?size=10",
            ask("/list?Page=2&size=10", Some("size=10"))
        );
        // nothing to change
        assert_eq!("/a?a=1", ask("/a?a=1", Some("a=1")));
        assert_eq!("/a", ask("/a", Some("")));
        // an empty query is no query, as in the key
        assert_eq!("/a", ask("/a?", Some("")));

        // The query is settled when the key is made, from the request as
        // it is by then; until then the rule is what is applied.
        let rule =
            Arc::new(CacheQueryRule::Ignore(vec!["utm_source".to_string()]));
        let mut info = CacheInfo {
            query_rule: Some(rule),
            ..Default::default()
        };
        let mut header = RequestHeader::build("GET", b"/", None).unwrap();
        header.set_uri("/a?b=2&utm_source=x&a=1".parse().unwrap());
        let mut upstream = header.clone();
        assert_eq!(true, info.ask_with_key_query(&mut upstream));
        assert_eq!("/a?a=1&b=2", upstream.uri.to_string());
        // a plugin after the cache took a parameter out
        header.set_uri("/a?utm_source=x&a=1".parse().unwrap());
        info.settle_key_query(&header);
        assert_eq!(Some("a=1".to_string()), info.key_query);
        let mut ctx = Ctx {
            cache: Some(Box::new(info)),
            ..Default::default()
        };
        assert_eq!(
            Some("GET:/a?a=1"),
            get_cache_key(&ctx, "GET", &header).primary_key_str()
        );
        // and a key that is made of another request goes by the rule
        if let Some(info) = ctx.cache.as_mut() {
            info.key_query = None;
        }
        header.set_uri("/a?z=9&utm_source=x&b=1".parse().unwrap());
        assert_eq!(
            Some("GET:/a?b=1&z=9"),
            get_cache_key(&ctx, "GET", &header).primary_key_str()
        );
        // the rest of the uri is kept (HTTP/2 carries the authority)
        assert_eq!(
            "https://example.com/a?a=1",
            ask("https://example.com/a?z=9&a=1", Some("a=1"))
        );
    }

    #[test]
    fn test_cache_key_alternatives() {
        let list = |items: &[&str]| {
            items
                .iter()
                .map(|item| item.to_string())
                .collect::<Vec<_>>()
        };
        let mut ctx = Ctx::default();
        assert_eq!(vec![list(&[])], ctx.cache_key_alternatives());

        ctx.push_cache_key("fixed".to_string());
        assert_eq!(vec![list(&["fixed"])], ctx.cache_key_alternatives());

        ctx.push_cache_key_variant(
            list(&["gzip"]),
            Arc::new(vec![list(&[]), list(&["gzip"]), list(&["br"])]),
        );
        ctx.push_cache_key("lang".to_string());
        // Nothing of this one in the key of this request.
        ctx.push_cache_key_variant(
            list(&[]),
            Arc::new(vec![list(&[]), list(&["avif", "webp"])]),
        );
        assert_eq!(
            Some(list(&["fixed", "gzip", "lang"])),
            ctx.cache.as_ref().unwrap().keys
        );
        assert_eq!(
            vec![
                list(&["fixed", "lang"]),
                list(&["fixed", "lang", "avif", "webp"]),
                list(&["fixed", "gzip", "lang"]),
                list(&["fixed", "gzip", "lang", "avif", "webp"]),
                list(&["fixed", "br", "lang"]),
                list(&["fixed", "br", "lang", "avif", "webp"]),
            ],
            ctx.cache_key_alternatives()
        );

        // Too many to go through: the key of the request itself.
        let many: Vec<_> =
            (0..40).map(|index| vec![index.to_string()]).collect();
        let mut ctx = Ctx::default();
        ctx.push_cache_key_variant(list(&["1"]), Arc::new(many.clone()));
        ctx.push_cache_key_variant(list(&["2"]), Arc::new(many));
        assert_eq!(vec![list(&["1", "2"])], ctx.cache_key_alternatives());
    }

    #[test]
    fn test_cache_info_plain_base_keys() {
        let list = |items: &[&str]| {
            items
                .iter()
                .map(|item| item.to_string())
                .collect::<Vec<_>>()
        };
        let mut ctx = Ctx::default();
        assert!(ctx.cache.is_none());

        ctx.push_cache_key("fixed".to_string());
        ctx.push_cache_key_variant(
            list(&["gzip"]),
            Arc::new(vec![list(&[]), list(&["gzip"]), list(&["br"])]),
        );
        ctx.push_cache_key("lang".to_string());
        ctx.push_cache_key_variant(
            list(&["avif"]),
            Arc::new(vec![list(&[]), list(&["avif"])]),
        );
        ctx.push_cache_key("tail".to_string());

        assert_eq!(
            list(&["fixed", "lang", "tail"]),
            ctx.cache.as_ref().unwrap().plain_base_keys()
        );
    }

    #[test]
    fn test_cache_key() {
        let mut ctx = Ctx::new();
        ctx.push_cache_key("key1".to_string());
        ctx.extend_cache_keys(vec!["key2".to_string(), "key3".to_string()]);
        assert_eq!(
            vec!["key1".to_string(), "key2".to_string(), "key3".to_string()],
            ctx.cache.unwrap().keys.unwrap()
        );

        let mut ctx = Ctx::new();
        ctx.cache.get_or_insert_default();
        let mut header = RequestHeader::build("GET", b"/", None).unwrap();
        header.set_uri(Uri::from_static("https://example.com/path"));
        let key = get_cache_key(&ctx, "GET", &header);
        assert_eq!(key.user_tag, "");
        assert_eq!(key.primary_key_str(), Some("GET:example.com/path"));
    }

    #[test]
    fn test_cache_use_stale_parse_and_checks() {
        assert_eq!(Ok(None), CacheUseStale::parse_tokens(std::iter::empty()));
        assert_eq!(Ok(None), CacheUseStale::parse_tokens(["", " , \t "]));

        let parsed = CacheUseStale::parse_tokens([
            "Error",
            "TIMEOUT",
            "updating, 403 http_404",
            "429",
            "HTTP_500",
            "502",
            "http_503",
            "504",
        ])
        .unwrap()
        .unwrap();

        assert!(parsed.allows_error());
        assert!(parsed.allows_timeout());
        assert!(parsed.allows_updating());
        for code in [403, 404, 429, 500, 502, 503, 504] {
            assert!(parsed.allows_status(code), "status {code} should match");
        }
        for code in [200, 301, 400, 401, 501, 505] {
            assert!(
                !parsed.allows_status(code),
                "status {code} should not match"
            );
        }

        let subset = CacheUseStale::parse_tokens(["error", "http_502"])
            .unwrap()
            .unwrap();
        assert!(subset.allows_error());
        assert!(!subset.allows_timeout());
        assert!(!subset.allows_updating());
        assert!(subset.allows_status(502));
        assert!(!subset.allows_status(503));
        assert!(
            subset.contains(CacheUseStale::ERROR | CacheUseStale::HTTP_502)
        );

        for bad in ["off", "http_400", "505", "error unknown"] {
            assert!(
                CacheUseStale::parse_tokens([bad]).is_err(),
                "{bad} must fail"
            );
        }

        let ctx = Ctx::default();
        assert!(!ctx.attempt().is_on_fallback());
        assert!(ctx.attempt().failed_addresses().is_empty());
        let cache = CacheInfo::default();
        assert_eq!(None, cache.stale_if_error);
        assert_eq!(None, cache.stale_while_revalidate);
        assert_eq!(None, cache.use_stale);
        assert!(!cache.min_uses_blocked);
    }
}
