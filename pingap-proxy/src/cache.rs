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

//! Cache-control interpretation and cache-timing response headers, split out
//! of the `Server` `ProxyHttp` implementation to keep `server.rs` focused.
//! These are free functions (they never touched `Server`'s state).

use http::StatusCode;
use pingap_core::{CacheInfo, CacheUseStale, Ctx};
use pingora::cache::cache_control::{
    CacheControl, DirectiveKey, DirectiveValue, InterpretCacheControl,
};
use pingora::cache::filters::{
    calculate_serve_stale_durations, resp_cacheable,
};
use pingora::cache::key::HashBinary;
use pingora::cache::{
    CacheMeta, CacheMetaDefaults, NoCacheReason, RespCacheable, VarianceBuilder,
};
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::proxy::Session;
use smallvec::SmallVec;
use std::borrow::Cow;
use std::time::{Duration, SystemTime};

#[cfg(feature = "tracing")]
use crate::tracing::update_otel_cache_attrs;

/// How long a response that names no lifetime of its own stays fresh: one
/// second, and only for the statuses RFC 9110 section 15.1 lists as
/// heuristically cacheable. Anything else - a 5xx, a 302, a 401 - is only
/// stored when the origin asks for it, so one client's error is not
/// replayed to the next.
pub(crate) fn default_fresh_duration(status: StatusCode) -> Option<Duration> {
    match status.as_u16() {
        200 | 203 | 204 | 206 | 300 | 301 | 308 | 404 | 405 | 410 | 414
        | 501 => Some(Duration::from_secs(1)),
        _ => None,
    }
}

/// Builds `CacheMetaDefaults` using `default_fresh_duration` and optional
/// fallback `stale-while-revalidate` / `stale-if-error` durations (matching
/// Pingora's defaults of `0` and `1` second when unset).
pub(crate) fn meta_defaults(
    stale_while_revalidate: Option<Duration>,
    stale_if_error: Option<Duration>,
) -> CacheMetaDefaults {
    let stale_while_revalidate_sec = stale_while_revalidate
        .map_or(0, |d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX));
    let stale_if_error_sec = stale_if_error
        .map_or(1, |d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX));
    CacheMetaDefaults::new(
        default_fresh_duration,
        stale_while_revalidate_sec,
        stale_if_error_sec,
    )
}

/// Returns whether a stale cached response may be served for `error` (or
/// while updating in the background when `error` is `None`) under `use_stale`.
pub(crate) fn error_matches_use_stale(
    use_stale: Option<CacheUseStale>,
    error: Option<&pingora::Error>,
    is_h2_writer: bool,
) -> bool {
    match error {
        None => !is_h2_writer && use_stale.is_none_or(|u| u.allows_updating()),
        Some(err) => {
            if err.esource() != &pingora::ErrorSource::Upstream {
                return false;
            }
            let Some(mask) = use_stale else {
                return true;
            };
            match err.etype() {
                pingora::ErrorType::HTTPStatus(code) => {
                    mask.allows_status(*code)
                },
                pingora::ErrorType::ConnectTimedout
                | pingora::ErrorType::ReadTimedout
                | pingora::ErrorType::WriteTimedout => mask.allows_timeout(),
                t if *t
                    == pingora::protocols::http::v2::client::PING_TIMEDOUT =>
                {
                    mask.allows_timeout()
                },
                _ => mask.allows_error(),
            }
        },
    }
}

/// Applies the cache-control policy to `c`, capping the freshness at `max_ttl`
/// and rejecting responses that must not be cached.
pub(crate) fn process_cache_control(
    c: &mut CacheControl,
    max_ttl: Option<Duration>,
) -> Result<(), NoCacheReason> {
    // no-cache, no-store, private
    if c.no_cache() || c.no_store() || c.private() {
        return Err(NoCacheReason::OriginNotCache);
    }

    // The lifetime a shared cache goes by: `s-maxage`, and `max-age` only
    // without it (RFC 9111 §5.2.2.10). An explicit zero means the response
    // must not be served without asking the origin, so it is not stored.
    // No lifetime at all is not zero: such a response, `public` alone for
    // instance, gets the default like one without `Cache-Control`.
    let fresh = c.fresh_duration();
    if fresh.is_some_and(|fresh| fresh.is_zero()) {
        return Err(NoCacheReason::OriginNotCache);
    }

    // set cache max ttl
    if let Some(d) = max_ttl
        && fresh.is_some_and(|fresh| fresh > d)
    {
        // 更新 s-maxage 的值
        let s_maxage_value =
            itoa::Buffer::new().format(d.as_secs()).as_bytes().to_vec();
        c.directives.insert(
            DirectiveKey::SMaxAge,
            Some(DirectiveValue(s_maxage_value)),
        );
    }

    Ok(())
}

/// Holds a response that is about to be stored to the rules its lifetime
/// went past when it came from `Expires`.
///
/// [`process_cache_control`] caps the lifetime `Cache-Control` names and
/// refuses one of zero. A response with `Expires` and no lifetime in
/// `Cache-Control` has neither applied to it by then: pingora reads the
/// header after that, so `Expires` a year ahead was kept for a year
/// whatever `max_ttl` said, and one in the past - `0` and `-1` are what
/// origins send to say "do not cache" - was stored on every request, an
/// entry that had expired before it was written.
pub(crate) fn limit_freshness(
    cacheable: RespCacheable,
    max_ttl: Option<Duration>,
) -> RespCacheable {
    let RespCacheable::Cacheable(mut meta) = cacheable else {
        return cacheable;
    };
    let now = SystemTime::now();
    if meta.fresh_until() <= now {
        return RespCacheable::Uncacheable(NoCacheReason::OriginNotCache);
    }
    if let Some(max_ttl) = max_ttl
        && let Some(latest) = now.checked_add(max_ttl)
    {
        // Only ever moves the expiry earlier.
        meta.expire_at(latest);
    }
    RespCacheable::Cacheable(meta)
}

/// Whether the origin says how long its response may be kept: a lifetime
/// in `Cache-Control`, or an `Expires`.
pub(crate) fn names_a_lifetime(
    cc: Option<&CacheControl>,
    resp: &ResponseHeader,
) -> bool {
    // By the directive being there, not by its value reading: `max-age=abc`
    // is the origin having said something, and not what the plugin gives
    // a response that says nothing.
    cc.is_some_and(|cc| {
        cc.directives.contains_key(&DirectiveKey::MaxAge)
            || cc.directives.contains_key(&DirectiveKey::SMaxAge)
    }) || resp.headers.contains_key(http::header::EXPIRES)
}

/// How long the `cache` plugin keeps a response of `status` that names no
/// lifetime: what `status_ttl` says of the status, else `default_ttl` for
/// the statuses `kept_by_default` knows, else what `kept_by_default`
/// says. `None`, or a lifetime of zero, is "not kept".
///
/// A `304` is the answer to a revalidation of what was stored as a `200`,
/// and renews it for as long as a `200` is kept.
pub(crate) fn own_lifetime(
    status: StatusCode,
    default_ttl: Option<Duration>,
    status_ttl: Option<&[(u16, Duration)]>,
    kept_by_default: fn(StatusCode) -> Option<Duration>,
) -> Option<Duration> {
    let status = if status == StatusCode::NOT_MODIFIED {
        StatusCode::OK
    } else {
        status
    };
    let listed = status_ttl.and_then(|list| {
        list.iter()
            .find(|(code, _)| *code == status.as_u16())
            .map(|(_, ttl)| *ttl)
    });
    listed
        .or_else(|| {
            kept_by_default(status).map(|ttl| default_ttl.unwrap_or(ttl))
        })
        .filter(|ttl| !ttl.is_zero())
}

/// Variant of [`own_lifetime`] for `Cache Slice` `206` responses: when
/// `status == 206` and `status_ttl` has no `206` entry, falls back to `200`'s
/// `status_ttl` override before `default_ttl` / `kept_by_default`.
pub(crate) fn slice_own_lifetime(
    status: StatusCode,
    default_ttl: Option<Duration>,
    status_ttl: Option<&[(u16, Duration)]>,
    kept_by_default: fn(StatusCode) -> Option<Duration>,
) -> Option<Duration> {
    if status == StatusCode::PARTIAL_CONTENT
        && let Some(list) = status_ttl
        && !list
            .iter()
            .any(|(code, _)| *code == StatusCode::PARTIAL_CONTENT.as_u16())
        && let Some((_, ttl)) = list
            .iter()
            .find(|(code, _)| *code == StatusCode::OK.as_u16())
    {
        return (!ttl.is_zero()).then_some(*ttl);
    }
    own_lifetime(status, default_ttl, status_ttl, kept_by_default)
}

/// The response as one to store for `ttl`, the way pingora's
/// `resp_cacheable` makes one of a response with a lifetime of its own.
pub(crate) fn cacheable_for(
    cc: Option<&CacheControl>,
    resp: &ResponseHeader,
    ttl: Option<Duration>,
    defaults: &CacheMetaDefaults,
) -> RespCacheable {
    let now = SystemTime::now();
    let Some(fresh_until) = ttl.and_then(|ttl| now.checked_add(ttl)) else {
        return RespCacheable::Uncacheable(NoCacheReason::OriginNotCache);
    };
    let (stale_while_revalidate, stale_if_error) =
        calculate_serve_stale_durations(cc, defaults);
    let mut header = resp.clone();
    if let Some(cc) = cc {
        cc.strip_private_headers(&mut header);
    }
    RespCacheable::Cacheable(CacheMeta::new(
        fresh_until,
        now,
        stale_while_revalidate,
        stale_if_error,
        header,
    ))
}

/// Whether an origin response's `Vary` names `*`, checked without building
/// the lowercased name list.
pub(crate) fn has_vary_star(headers: &http::HeaderMap) -> bool {
    headers
        .get_all(http::header::VARY)
        .iter()
        .flat_map(|value| value.as_bytes().split(|&b| b == b','))
        .any(|part| part.trim_ascii() == b"*")
}

/// Mode under which [`evaluate_response_cacheability`] judges an upstream response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResponseCacheMode {
    /// Standard whole-body HTTP response.
    FullResponse,
    /// Aligned `Cache Slice` subrequest expecting a valid identity-encoded `206`
    /// segment at `[expected_start .. expected_start + slice_size - 1]`.
    SliceSegment {
        expected_start: u64,
        slice_size: usize,
    },
}

fn check_uncacheable_gates(
    req_has_authorization: bool,
    resp: &ResponseHeader,
    cache_info: Option<&CacheInfo>,
    cc: Option<&CacheControl>,
) -> Option<NoCacheReason> {
    if cache_info.is_some_and(|c| c.min_uses_blocked) {
        return Some(NoCacheReason::Deferred);
    }
    // RFC 9111 §4.1: `Vary: *` never matches a later request.
    if has_vary_star(&resp.headers) {
        return Some(NoCacheReason::Custom("vary *"));
    }
    // Never share `Set-Cookie` responses unless upstream-mode headers stripped it.
    if resp.headers.contains_key(http::header::SET_COOKIE) {
        return Some(NoCacheReason::Custom("set-cookie"));
    }
    // RFC 9111 §3.5: authorized responses stay private unless marked shareable
    // BEFORE `max_ttl` injects a synthetic `s-maxage`.
    if req_has_authorization
        && !cc.is_some_and(|c| c.allow_caching_authorized_req())
    {
        return Some(NoCacheReason::Custom("authorization"));
    }
    None
}

/// Evaluates unified RFC 9111, `Cache` plugin TTL rules, and `Cache Slice` `206`
/// validator admission without requiring a `Session` or `Server`.
#[must_use]
pub(crate) fn evaluate_response_cacheability(
    mode: ResponseCacheMode,
    req_has_authorization: bool,
    resp: &ResponseHeader,
    cache_info: Option<&CacheInfo>,
) -> RespCacheable {
    if let ResponseCacheMode::SliceSegment {
        expected_start,
        slice_size,
    } = mode
        && crate::slice::SliceValidator::from_slice_response(
            resp,
            expected_start,
            slice_size,
        )
        .is_none()
    {
        return RespCacheable::Uncacheable(NoCacheReason::OriginNotCache);
    }

    let mut cc = CacheControl::from_resp_headers(resp);
    if let Some(reason) = check_uncacheable_gates(
        req_has_authorization,
        resp,
        cache_info,
        cc.as_ref(),
    ) {
        return RespCacheable::Uncacheable(reason);
    }

    let (
        check_cache_control,
        max_ttl,
        stale_while_revalidate,
        stale_if_error,
        default_ttl,
        status_ttl,
    ) = cache_info.map_or((false, None, None, None, None, None), |c| {
        (
            c.check_cache_control,
            c.max_ttl,
            c.stale_while_revalidate,
            c.stale_if_error,
            c.default_ttl,
            c.status_ttl.as_deref().map(Vec::as_slice),
        )
    });
    let defaults = meta_defaults(stale_while_revalidate, stale_if_error);

    if let Some(c) = &mut cc {
        if let Err(reason) = process_cache_control(c, max_ttl) {
            return RespCacheable::Uncacheable(reason);
        }
    } else if check_cache_control {
        return RespCacheable::Uncacheable(NoCacheReason::OriginNotCache);
    }

    if (default_ttl.is_some() || status_ttl.is_some())
        && !names_a_lifetime(cc.as_ref(), resp)
    {
        let ttl = match mode {
            ResponseCacheMode::FullResponse => own_lifetime(
                resp.status,
                default_ttl,
                status_ttl,
                default_fresh_duration,
            ),
            ResponseCacheMode::SliceSegment { .. } => slice_own_lifetime(
                resp.status,
                default_ttl,
                status_ttl,
                default_fresh_duration,
            ),
        };
        return limit_freshness(
            cacheable_for(cc.as_ref(), resp, ttl, &defaults),
            max_ttl,
        );
    }

    limit_freshness(
        resp_cacheable(cc.as_ref(), resp.clone(), false, &defaults),
        max_ttl,
    )
}

/// Adds the `x-cache-status` / `x-cache-lookup` / `x-cache-lock` headers (and,
/// under `tracing`, the matching OpenTelemetry attributes) from explicit values.
#[inline]
pub(crate) fn apply_cache_headers_from_values(
    cache_status: &str,
    lookup_duration: Option<Duration>,
    lock_duration: Option<Duration>,
    upstream_response: &mut ResponseHeader,
    ctx: &mut Ctx,
) {
    let _ = upstream_response.insert_header("x-cache-status", cache_status);

    process_cache_timing(
        lookup_duration,
        "x-cache-lookup",
        upstream_response,
        &mut ctx.timing.cache_lookup,
    );

    process_cache_timing(
        lock_duration,
        "x-cache-lock",
        upstream_response,
        &mut ctx.timing.cache_lock,
    );

    #[cfg(feature = "tracing")]
    update_otel_cache_attrs(ctx, cache_status, lookup_duration, lock_duration);
}

/// Adds the `x-cache-status` / `x-cache-lookup` / `x-cache-lock` headers (and,
/// under `tracing`, the matching OpenTelemetry attributes).
#[inline]
pub(crate) fn handle_cache_headers(
    session: &Session,
    upstream_response: &mut ResponseHeader,
    ctx: &mut Ctx,
) {
    apply_cache_headers_from_values(
        session.cache.phase().as_str(),
        session.cache.lookup_duration(),
        session.cache.lock_duration(),
        upstream_response,
        ctx,
    );
}

/// Writes a `<n>ms` timing header and records it on `ctx_field`.
#[inline]
pub(crate) fn process_cache_timing(
    duration_opt: Option<Duration>,
    header_name: &'static str,
    resp: &mut ResponseHeader,
    ctx_field: &mut Option<i32>,
) {
    if let Some(d) = duration_opt {
        let ms = d.as_millis() as i32;

        // use itoa + stack buffer to avoid heap allocation before HeaderValue
        let mut buffer = itoa::Buffer::new();
        let digits = buffer.format(ms).as_bytes();
        let mut value_buf = [0u8; 24];
        let total = digits.len() + 2;
        if let Some(dst) = value_buf.get_mut(..total) {
            dst[..digits.len()].copy_from_slice(digits);
            dst[digits.len()..].copy_from_slice(b"ms");
            if let Ok(value) = http::HeaderValue::from_bytes(dst) {
                let _ = resp.insert_header(header_name, value);
            }
        }
        *ctx_field = Some(ms);
    }
}

/// The trimmed, non-empty header names an origin response lists in `Vary`.
pub(crate) fn vary_header_names(
    headers: &http::HeaderMap,
) -> impl Iterator<Item = &str> + '_ {
    headers
        .get_all(http::header::VARY)
        .iter()
        .flat_map(|value| value.as_bytes().split(|&b| b == b','))
        .map(|part| part.trim_ascii())
        .filter(|part| !part.is_empty())
        .filter_map(|part| std::str::from_utf8(part).ok())
}

/// Builds pingora's variance key for `req` from the response's `Vary`
/// header: one entry per named request header (an absent header counts as
/// empty), restricted to `allowed` when the cache plugin configured a list.
/// `None` when nothing varies, which keeps the single-slot behaviour.
pub(crate) fn cache_variance(
    headers: &http::HeaderMap,
    req: &RequestHeader,
    allowed: Option<&[String]>,
) -> Option<HashBinary> {
    if !headers.contains_key(http::header::VARY) {
        return None;
    }
    let mut names: SmallVec<[Cow<'_, str>; 4]> = vary_header_names(headers)
        .filter(|name| {
            allowed.is_none_or(|allowed| {
                allowed.iter().any(|a| a.eq_ignore_ascii_case(name))
            })
        })
        .map(|name| {
            if name.bytes().any(|b| b.is_ascii_uppercase()) {
                Cow::Owned(name.to_ascii_lowercase())
            } else {
                Cow::Borrowed(name)
            }
        })
        .collect();
    if names.is_empty() {
        return None;
    }
    names.sort();
    names.dedup();
    let mut builder = VarianceBuilder::new();
    for name in names.iter() {
        let mut values = req.headers.get_all(name.as_ref()).iter();
        match values.next() {
            None => builder.add_value(name.as_ref(), &[][..]),
            Some(first) => match values.next() {
                None => builder.add_value(name.as_ref(), first.as_bytes()),
                Some(second) => {
                    let mut joined = Vec::with_capacity(
                        first.as_bytes().len() + 2 + second.as_bytes().len(),
                    );
                    joined.extend_from_slice(first.as_bytes());
                    joined.extend_from_slice(b", ");
                    joined.extend_from_slice(second.as_bytes());
                    for rest in values {
                        joined.extend_from_slice(b", ");
                        joined.extend_from_slice(rest.as_bytes());
                    }
                    builder.add_owned_value(name.as_ref(), joined);
                },
            },
        }
    }
    builder.finalize()
}

#[cfg(test)]
mod tests {
    use super::{
        cache_variance, limit_freshness, process_cache_control,
        vary_header_names,
    };
    use pingora::cache::cache_control::{CacheControl, InterpretCacheControl};
    use pingora::cache::filters::resp_cacheable;
    use pingora::cache::{CacheMetaDefaults, RespCacheable};
    use pingora::http::{RequestHeader, ResponseHeader};
    use pretty_assertions::assert_eq;
    use std::time::Duration;
    use std::time::SystemTime;

    fn cache_control(value: &str) -> CacheControl {
        let mut resp = ResponseHeader::build_no_case(200, None).unwrap();
        resp.append_header("Cache-Control", value).unwrap();
        CacheControl::from_resp_headers(&resp).unwrap()
    }

    /// The lifetime the plugin gives a response that names none.
    #[test]
    fn test_own_lifetime() {
        use super::{cacheable_for, names_a_lifetime, own_lifetime};
        use http::StatusCode;
        // The statuses that are kept without being told to, as the proxy
        // has them: one second each.
        fn kept(status: StatusCode) -> Option<Duration> {
            matches!(status.as_u16(), 200 | 301 | 404)
                .then_some(Duration::from_secs(1))
        }
        let status = |code: u16| StatusCode::from_u16(code).unwrap();
        let secs = Duration::from_secs;
        let listed = [(404, secs(10)), (302, secs(60)), (301, Duration::ZERO)];

        // `default_ttl` in place of the second, for the same statuses.
        assert_eq!(
            Some(secs(30)),
            own_lifetime(status(200), Some(secs(30)), None, kept)
        );
        assert_eq!(None, own_lifetime(status(500), Some(secs(30)), None, kept));
        assert_eq!(None, own_lifetime(status(302), Some(secs(30)), None, kept));
        // `status_ttl` for its status, also one that is not kept by
        // default; the others as before.
        assert_eq!(
            Some(secs(10)),
            own_lifetime(status(404), Some(secs(30)), Some(&listed), kept)
        );
        assert_eq!(
            Some(secs(60)),
            own_lifetime(status(302), None, Some(&listed), kept)
        );
        assert_eq!(
            Some(secs(1)),
            own_lifetime(status(200), None, Some(&listed), kept)
        );
        // Zero keeps a status out, in either option.
        assert_eq!(None, own_lifetime(status(301), None, Some(&listed), kept));
        assert_eq!(
            None,
            own_lifetime(status(200), Some(Duration::ZERO), None, kept)
        );
        // A `304` renews what was stored as a `200`.
        assert_eq!(
            Some(secs(30)),
            own_lifetime(status(304), Some(secs(30)), None, kept)
        );
        // `slice_own_lifetime` falls back to `200`'s `status_ttl` when `206` is unlisted.
        let slice_listed = [(200, secs(45)), (404, secs(5))];
        assert_eq!(
            Some(secs(45)),
            super::slice_own_lifetime(
                status(206),
                Some(secs(10)),
                Some(&slice_listed),
                kept
            )
        );
        let slice_explicit = [(200, secs(45)), (206, secs(12))];
        assert_eq!(
            Some(secs(12)),
            super::slice_own_lifetime(
                status(206),
                Some(secs(10)),
                Some(&slice_explicit),
                kept
            )
        );

        // Only for a response that names no lifetime itself.
        let response = |headers: &[(&'static str, &str)]| {
            let mut resp = ResponseHeader::build_no_case(200, None).unwrap();
            for (name, value) in headers {
                resp.append_header(*name, *value).unwrap();
            }
            let cc = CacheControl::from_resp_headers(&resp);
            (names_a_lifetime(cc.as_ref(), &resp), cc, resp)
        };
        assert_eq!(false, response(&[]).0);
        assert_eq!(false, response(&[("Cache-Control", "public")]).0);
        assert_eq!(true, response(&[("Cache-Control", "max-age=5")]).0);
        assert_eq!(true, response(&[("Cache-Control", "s-maxage=5")]).0);
        // Said, and not understood: still the origin's word.
        assert_eq!(true, response(&[("Cache-Control", "max-age=abc")]).0);
        assert_eq!(true, response(&[("Cache-Control", "max-age=-1")]).0);
        assert_eq!(
            true,
            response(&[("Expires", "Wed, 21 Oct 2015 07:28:00 GMT")]).0
        );

        // What is made of it: fresh for that long, and nothing at all
        // without a lifetime.
        const DEFAULTS: CacheMetaDefaults = CacheMetaDefaults::new(kept, 0, 1);
        let (_, cc, resp) = response(&[("Cache-Control", "public")]);
        let RespCacheable::Cacheable(meta) =
            cacheable_for(cc.as_ref(), &resp, Some(secs(30)), &DEFAULTS)
        else {
            panic!("a response with a lifetime should be cacheable");
        };
        let fresh = meta
            .fresh_until()
            .duration_since(SystemTime::now())
            .unwrap();
        assert_eq!(true, fresh > secs(28) && fresh <= secs(30), "{fresh:?}");
        assert_eq!(
            true,
            matches!(
                cacheable_for(cc.as_ref(), &resp, None, &DEFAULTS),
                RespCacheable::Uncacheable(_)
            )
        );
    }

    /// `s-maxage` is the lifetime for a shared cache and wins over
    /// `max-age`; only an explicit zero rules the response out.
    #[test]
    fn test_process_cache_control() {
        for (value, storable) in [
            ("max-age=60", true),
            ("s-maxage=600", true),
            ("public, s-maxage=600", true),
            ("max-age=0, s-maxage=600", true),
            // no lifetime: the default applies, as without the header
            ("public", true),
            ("must-revalidate", true),
            ("max-age=0", false),
            ("s-maxage=0, max-age=600", false),
            ("no-cache", false),
            ("no-store", false),
            ("private, max-age=60", false),
        ] {
            let mut c = cache_control(value);
            assert_eq!(
                storable,
                process_cache_control(&mut c, None).is_ok(),
                "{value}"
            );
        }
    }

    /// `max_ttl` shortens a longer lifetime and leaves the rest alone.
    #[test]
    fn test_process_cache_control_max_ttl() {
        let max_ttl = Some(Duration::from_secs(60));
        for (value, expected) in [
            ("max-age=3600", Some(60)),
            ("max-age=10, s-maxage=3600", Some(60)),
            ("max-age=30", Some(30)),
            ("s-maxage=30, max-age=3600", Some(30)),
            ("public", None),
        ] {
            let mut c = cache_control(value);
            process_cache_control(&mut c, max_ttl).unwrap();
            assert_eq!(
                expected.map(Duration::from_secs),
                c.fresh_duration(),
                "{value}"
            );
        }
    }

    /// What `response_cache_filter` does with a response that has `headers`
    /// and no `Cache-Control`.
    fn stored_for(
        headers: &[(&'static str, &str)],
        max_ttl: Option<Duration>,
    ) -> Option<Duration> {
        const DEFAULTS: CacheMetaDefaults =
            CacheMetaDefaults::new(|_| Some(Duration::from_secs(1)), 0, 1);
        let mut resp = ResponseHeader::build_no_case(200, None).unwrap();
        for (name, value) in headers {
            resp.append_header(*name, *value).unwrap();
        }
        let cacheable = resp_cacheable(None, resp, false, &DEFAULTS);
        match limit_freshness(cacheable, max_ttl) {
            RespCacheable::Cacheable(meta) => Some(
                meta.fresh_until()
                    .duration_since(SystemTime::now())
                    .unwrap_or_default(),
            ),
            RespCacheable::Uncacheable(_) => None,
        }
    }

    /// Regression: `max_ttl` held a lifetime from `Cache-Control` and let
    /// one from `Expires` through, and an `Expires` that is over was
    /// stored all the same, on every request.
    #[test]
    fn test_expires_is_held_to_the_cache_rules() {
        let hour = Duration::from_secs(3600);
        let far = [("Expires", "Wed, 21 Oct 2099 07:28:00 GMT")];
        // Without a cap it is what the origin says: decades.
        assert_eq!(true, stored_for(&far, None).unwrap() > 24 * hour);
        // With one it is the cap.
        let capped = stored_for(&far, Some(hour)).unwrap();
        assert_eq!(true, capped <= hour, "{capped:?}");
        assert_eq!(true, capped > hour - Duration::from_secs(5), "{capped:?}");

        // Over already, or not a date: not stored.
        for expires in ["Wed, 21 Oct 2015 07:28:00 GMT", "0", "-1", "soon"] {
            assert_eq!(
                None,
                stored_for(&[("Expires", expires)], Some(hour)),
                "{expires}"
            );
            assert_eq!(None, stored_for(&[("Expires", expires)], None));
        }

        // Nothing said: the default second, with or without a cap.
        let default = stored_for(&[], Some(hour)).unwrap();
        assert_eq!(true, default <= Duration::from_secs(1), "{default:?}");
        assert_eq!(true, stored_for(&[], None).is_some());
    }

    #[test]
    fn test_meta_defaults() {
        use super::meta_defaults;

        let defaults = meta_defaults(None, None);
        assert_eq!(0, defaults.serve_stale_while_revalidate_sec());
        assert_eq!(1, defaults.serve_stale_if_error_sec());
        assert_eq!(
            Some(Duration::from_secs(1)),
            defaults.fresh_sec(http::StatusCode::OK)
        );
        assert_eq!(
            None,
            defaults.fresh_sec(http::StatusCode::INTERNAL_SERVER_ERROR)
        );

        let configured = meta_defaults(
            Some(Duration::from_secs(30)),
            Some(Duration::from_secs(120)),
        );
        assert_eq!(30, configured.serve_stale_while_revalidate_sec());
        assert_eq!(120, configured.serve_stale_if_error_sec());

        let zeroed = meta_defaults(Some(Duration::ZERO), Some(Duration::ZERO));
        assert_eq!(0, zeroed.serve_stale_while_revalidate_sec());
        assert_eq!(0, zeroed.serve_stale_if_error_sec());

        let saturated = meta_defaults(
            Some(Duration::from_secs(u64::MAX)),
            Some(Duration::from_secs(u64::MAX)),
        );
        assert_eq!(u32::MAX, saturated.serve_stale_while_revalidate_sec());
        assert_eq!(u32::MAX, saturated.serve_stale_if_error_sec());

        let resp = ResponseHeader::build_no_case(200, None).unwrap();
        let RespCacheable::Cacheable(meta) =
            resp_cacheable(None, resp, false, &configured)
        else {
            panic!("200 without Cache-Control should be cacheable");
        };
        assert_eq!(30, meta.stale_while_revalidate_sec());
        assert_eq!(120, meta.stale_if_error_sec());

        let mut explicit_resp =
            ResponseHeader::build_no_case(200, None).unwrap();
        explicit_resp
            .append_header(
                "Cache-Control",
                "max-age=60, stale-while-revalidate=5, stale-if-error=10",
            )
            .unwrap();
        let cc = CacheControl::from_resp_headers(&explicit_resp);
        let RespCacheable::Cacheable(explicit_meta) =
            resp_cacheable(cc.as_ref(), explicit_resp, false, &configured)
        else {
            panic!("explicit Cache-Control should be cacheable");
        };
        assert_eq!(5, explicit_meta.stale_while_revalidate_sec());
        assert_eq!(10, explicit_meta.stale_if_error_sec());
    }

    #[test]
    fn test_error_matches_use_stale() {
        use super::error_matches_use_stale;
        use pingap_core::CacheUseStale;
        use pingora::{Error, ErrorSource, ErrorType};

        let upstream_status = |code: u16| {
            Error::create(
                ErrorType::HTTPStatus(code),
                ErrorSource::Upstream,
                None,
                None,
            )
        };

        // Updating (`error == None`): unset allows non-h2-writer; configured requires `updating`.
        assert!(error_matches_use_stale(None, None, false));
        assert!(!error_matches_use_stale(None, None, true));
        assert!(error_matches_use_stale(
            Some(CacheUseStale::UPDATING),
            None,
            false
        ));
        assert!(!error_matches_use_stale(
            Some(CacheUseStale::UPDATING),
            None,
            true
        ));
        assert!(!error_matches_use_stale(
            Some(CacheUseStale::ERROR | CacheUseStale::HTTP_503),
            None,
            false
        ));

        // Downstream/internal errors never serve stale.
        let down_err = Error::new_down(ErrorType::ConnectionClosed);
        assert!(!error_matches_use_stale(None, Some(&down_err), false));
        assert!(!error_matches_use_stale(
            Some(CacheUseStale::ERROR),
            Some(&down_err),
            false
        ));

        // Unset `use_stale`: any upstream error serves stale (backward compat).
        let connect_err = Error::new_up(ErrorType::ConnectRefused);
        let read_to = Error::new_up(ErrorType::ReadTimedout);
        let s503 = upstream_status(503);
        let s429 = upstream_status(429);
        assert!(error_matches_use_stale(None, Some(&connect_err), false));
        assert!(error_matches_use_stale(None, Some(&read_to), false));
        assert!(error_matches_use_stale(None, Some(&s503), false));

        // Configured `use_stale`: matches each category strictly.
        let mask = CacheUseStale::ERROR
            | CacheUseStale::TIMEOUT
            | CacheUseStale::HTTP_503
            | CacheUseStale::HTTP_429;
        assert!(error_matches_use_stale(
            Some(mask),
            Some(&connect_err),
            false
        ));
        assert!(error_matches_use_stale(
            Some(CacheUseStale::TIMEOUT),
            Some(&Error::new_up(ErrorType::ConnectTimedout)),
            false
        ));
        assert!(error_matches_use_stale(
            Some(CacheUseStale::TIMEOUT),
            Some(&Error::new_up(ErrorType::ReadTimedout)),
            false
        ));
        assert!(error_matches_use_stale(
            Some(CacheUseStale::TIMEOUT),
            Some(&Error::new_up(ErrorType::WriteTimedout)),
            false
        ));
        assert!(error_matches_use_stale(
            Some(CacheUseStale::TIMEOUT),
            Some(&Error::new_up(
                pingora::protocols::http::v2::client::PING_TIMEDOUT
            )),
            false
        ));
        assert!(!error_matches_use_stale(
            Some(CacheUseStale::ERROR),
            Some(&read_to),
            false
        ));
        assert!(!error_matches_use_stale(
            Some(CacheUseStale::TIMEOUT),
            Some(&connect_err),
            false
        ));
        assert!(error_matches_use_stale(Some(mask), Some(&s503), false));
        assert!(error_matches_use_stale(Some(mask), Some(&s429), false));
        assert!(!error_matches_use_stale(
            Some(mask),
            Some(&upstream_status(502)),
            false
        ));
        assert!(!error_matches_use_stale(
            Some(CacheUseStale::ERROR | CacheUseStale::TIMEOUT),
            Some(&s503),
            false
        ));
    }

    #[test]
    fn test_process_cache_timing_stack_format() {
        let mut resp = ResponseHeader::build_no_case(200, None).unwrap();
        let mut recorded = None;
        super::process_cache_timing(
            Some(Duration::from_millis(42)),
            "x-cache-lookup",
            &mut resp,
            &mut recorded,
        );
        assert_eq!(Some(42), recorded);
        assert_eq!(
            Some("42ms"),
            resp.headers
                .get("x-cache-lookup")
                .and_then(|v| v.to_str().ok())
        );

        let mut none_recorded = None;
        super::process_cache_timing(
            None,
            "x-cache-lock",
            &mut resp,
            &mut none_recorded,
        );
        assert_eq!(None, none_recorded);
        assert_eq!(true, resp.headers.get("x-cache-lock").is_none());
    }

    #[test]
    fn test_evaluate_response_cacheability_full_and_slice_without_server() {
        use super::{
            ResponseCacheMode, evaluate_response_cacheability, has_vary_star,
        };
        use pingap_core::CacheInfo;
        use std::sync::Arc;

        let make_resp = |status: u16, headers: &[(&str, &str)]| {
            let mut r = ResponseHeader::build_no_case(status, None).unwrap();
            for (k, v) in headers {
                r.append_header(k.to_string(), *v).unwrap();
            }
            r
        };

        assert!(has_vary_star(
            &make_resp(200, &[("Vary", "Accept-Encoding, *")]).headers
        ));
        assert!(!has_vary_star(
            &make_resp(200, &[("Vary", "Accept-Encoding")]).headers
        ));

        // Non-UTF-8 sibling bytes in `Vary` must not hide `*`.
        let mut vary_star_non_utf8 =
            ResponseHeader::build_no_case(200, None).unwrap();
        vary_star_non_utf8
            .append_header(
                http::header::VARY,
                http::HeaderValue::from_bytes(b"*, \xff").unwrap(),
            )
            .unwrap();
        assert!(has_vary_star(&vary_star_non_utf8.headers));
        assert!(
            !evaluate_response_cacheability(
                ResponseCacheMode::FullResponse,
                false,
                &vary_star_non_utf8,
                None,
            )
            .is_cacheable()
        );

        let mut vary_ae_non_utf8 =
            ResponseHeader::build_no_case(200, None).unwrap();
        vary_ae_non_utf8
            .append_header(
                http::header::VARY,
                http::HeaderValue::from_bytes(b"Accept-Encoding, \xff")
                    .unwrap(),
            )
            .unwrap();
        vary_ae_non_utf8
            .append_header("Cache-Control", "max-age=60")
            .unwrap();
        assert!(!has_vary_star(&vary_ae_non_utf8.headers));
        assert!(
            evaluate_response_cacheability(
                ResponseCacheMode::FullResponse,
                false,
                &vary_ae_non_utf8,
                None,
            )
            .is_cacheable()
        );

        // Authorized request with private max-age=3600 + max_ttl=60 stays uncacheable.
        let info_capped = CacheInfo {
            max_ttl: Some(Duration::from_secs(60)),
            ..Default::default()
        };
        let auth_resp = make_resp(200, &[("Cache-Control", "max-age=3600")]);
        assert!(
            !evaluate_response_cacheability(
                ResponseCacheMode::FullResponse,
                true,
                &auth_resp,
                Some(&info_capped),
            )
            .is_cacheable()
        );

        // Public overrides authorization restriction.
        let pub_resp =
            make_resp(200, &[("Cache-Control", "public, max-age=60")]);
        assert!(
            evaluate_response_cacheability(
                ResponseCacheMode::FullResponse,
                true,
                &pub_resp,
                Some(&info_capped),
            )
            .is_cacheable()
        );

        // Slice mode rejects invalid/compressed 206 and inherits status_ttl 200->206.
        let info_slice = CacheInfo {
            status_ttl: Some(Arc::new(vec![(200, Duration::from_secs(45))])),
            ..Default::default()
        };
        let compressed_206 = make_resp(
            206,
            &[
                ("Content-Range", "bytes 0-3/10"),
                ("Content-Encoding", "gzip"),
                ("ETag", "\"v1\""),
            ],
        );
        assert!(
            !evaluate_response_cacheability(
                ResponseCacheMode::SliceSegment {
                    expected_start: 0,
                    slice_size: 4,
                },
                false,
                &compressed_206,
                Some(&info_slice),
            )
            .is_cacheable()
        );

        let valid_206 = make_resp(
            206,
            &[
                ("Content-Range", "bytes 0-3/10"),
                ("Content-Length", "4"),
                ("ETag", "\"v1\""),
            ],
        );
        let res = evaluate_response_cacheability(
            ResponseCacheMode::SliceSegment {
                expected_start: 0,
                slice_size: 4,
            },
            false,
            &valid_206,
            Some(&info_slice),
        );
        let RespCacheable::Cacheable(meta) = res else {
            panic!("valid 206 slice should be cacheable via status_ttl 200");
        };
        let remaining = meta
            .fresh_until()
            .duration_since(SystemTime::now())
            .unwrap();
        assert!(
            remaining > Duration::from_secs(40)
                && remaining <= Duration::from_secs(45)
        );
    }

    #[test]
    fn test_cache_variance_multi_value_non_utf8_and_allowed_dedup() {
        let mut resp_headers = http::HeaderMap::new();
        resp_headers.append(
            http::header::VARY,
            http::HeaderValue::from_static("X-Tag"),
        );

        let mut req_multi =
            RequestHeader::build("GET", b"/items", None).unwrap();
        req_multi.append_header("x-tag", "alpha").unwrap();
        req_multi.append_header("x-tag", "beta").unwrap();
        req_multi.append_header("x-tag", "gamma").unwrap();

        let mut req_joined =
            RequestHeader::build("GET", b"/items", None).unwrap();
        req_joined
            .insert_header("x-tag", "alpha, beta, gamma")
            .unwrap();

        let mut req_two = RequestHeader::build("GET", b"/items", None).unwrap();
        req_two.append_header("x-tag", "alpha").unwrap();
        req_two.append_header("x-tag", "beta").unwrap();

        let mut req_single =
            RequestHeader::build("GET", b"/items", None).unwrap();
        req_single.insert_header("x-tag", "alpha").unwrap();

        let h_multi = cache_variance(&resp_headers, &req_multi, None);
        let h_joined = cache_variance(&resp_headers, &req_joined, None);
        let h_two = cache_variance(&resp_headers, &req_two, None);
        let h_single = cache_variance(&resp_headers, &req_single, None);
        assert!(h_multi.is_some());
        assert_eq!(h_multi, h_joined);
        assert_ne!(h_multi, h_two);
        assert_ne!(h_two, h_single);

        // Non-UTF-8 Vary tokens are skipped without panicking, while valid
        // tokens on the same Vary line still participate cleanly.
        let mut non_utf8_only = http::HeaderMap::new();
        non_utf8_only.insert(
            http::header::VARY,
            http::HeaderValue::from_bytes(b"\xff\xfe").unwrap(),
        );
        assert_eq!(
            Vec::<&str>::new(),
            vary_header_names(&non_utf8_only).collect::<Vec<_>>()
        );
        assert_eq!(None, cache_variance(&non_utf8_only, &req_single, None));

        let mut non_utf8_mixed = http::HeaderMap::new();
        non_utf8_mixed.insert(
            http::header::VARY,
            http::HeaderValue::from_bytes(b" , \xff , Accept-Encoding , ")
                .unwrap(),
        );
        let mut clean_vary = http::HeaderMap::new();
        clean_vary.insert(
            http::header::VARY,
            http::HeaderValue::from_static("accept-encoding"),
        );
        let mut req_ae = RequestHeader::build("GET", b"/items", None).unwrap();
        req_ae.insert_header("Accept-Encoding", "gzip").unwrap();
        assert_eq!(
            vec!["Accept-Encoding"],
            vary_header_names(&non_utf8_mixed).collect::<Vec<_>>()
        );
        assert_eq!(
            cache_variance(&clean_vary, &req_ae, None),
            cache_variance(&non_utf8_mixed, &req_ae, None)
        );

        // Case-normalized deduplication with `allowed` Some vs None.
        let mut dup_headers = http::HeaderMap::new();
        dup_headers.append(
            http::header::VARY,
            http::HeaderValue::from_static("Accept-Encoding, accept-encoding"),
        );
        dup_headers.append(
            http::header::VARY,
            http::HeaderValue::from_static("X-Extra, x-extra"),
        );
        let mut canon_both = http::HeaderMap::new();
        canon_both.insert(
            http::header::VARY,
            http::HeaderValue::from_static("accept-encoding, x-extra"),
        );

        let mut req_both =
            RequestHeader::build("GET", b"/items", None).unwrap();
        req_both.insert_header("accept-encoding", "br").unwrap();
        req_both.insert_header("x-extra", "1").unwrap();
        assert_eq!(
            cache_variance(&canon_both, &req_both, None),
            cache_variance(&dup_headers, &req_both, None)
        );

        let allowed_ae = vec!["ACCEPT-ENCODING".to_string()];
        let mut req_both_changed_extra =
            RequestHeader::build("GET", b"/items", None).unwrap();
        req_both_changed_extra
            .insert_header("accept-encoding", "br")
            .unwrap();
        req_both_changed_extra
            .insert_header("x-extra", "2")
            .unwrap();
        assert_eq!(
            cache_variance(&clean_vary, &req_ae, None).map(|_| cache_variance(
                &clean_vary,
                &req_both,
                None
            )),
            Some(cache_variance(&dup_headers, &req_both, Some(&allowed_ae)))
        );
        assert_eq!(
            cache_variance(&dup_headers, &req_both, Some(&allowed_ae)),
            cache_variance(
                &dup_headers,
                &req_both_changed_extra,
                Some(&allowed_ae)
            )
        );
        assert_ne!(
            cache_variance(&dup_headers, &req_both, None),
            cache_variance(&dup_headers, &req_both_changed_extra, None)
        );
        assert_eq!(
            None,
            cache_variance(&dup_headers, &req_both, Some(&["X-None".into()]))
        );
    }
}
