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

use http::{HeaderName, HeaderValue, header};
use pingora::http::RequestHeader;
use std::borrow::Cow;
use std::str::FromStr;

/// A convenient helper to get a header value as a `&str` from a `RequestHeader`.
pub fn get_req_header_value<'a>(
    req_header: &'a RequestHeader,
    key: &str,
) -> Option<&'a str> {
    // Get the header by its key.
    if let Some(value) = req_header.headers.get(key) {
        // Try to convert it to a string slice. Fails if the value is not valid UTF-8.
        if let Ok(value) = value.to_str() {
            return Some(value);
        }
    }
    None
}

/// Parses the "Cookie" header to find the value of a specific cookie.
pub fn get_cookie_value<'a>(
    req_header: &'a RequestHeader,
    cookie_name: &str,
) -> Option<&'a str> {
    let target = cookie_name.as_bytes();
    for header_val in req_header.headers.get_all(http::header::COOKIE).iter() {
        for item in header_val.as_bytes().split(|&b| b == b';') {
            let Some(eq_pos) = item.iter().position(|&b| b == b'=') else {
                continue;
            };
            let key = item[..eq_pos].trim_ascii();
            if key == target {
                let val = item[eq_pos + 1..].trim_ascii();
                return std::str::from_utf8(val).ok();
            }
        }
    }
    None
}

/// Gets the value of a specific query parameter from the request URI.
pub fn get_query_value<'a>(
    req_header: &'a RequestHeader,
    name: &str,
) -> Option<&'a str> {
    // Get the query string from the URI, exiting if it doesn't exist.
    req_header
        .uri
        .query()?
        // Split the query string into key-value pairs.
        .split('&')
        // `find_map` efficiently searches for the first pair where the key matches.
        .find_map(|item| {
            // Split the pair into key and value.
            let (k, v) = item.split_once('=')?;
            // If the key matches, return the value.
            if k == name { Some(v) } else { None }
        })
}

/// The value of a query parameter as the client meant it, with its
/// percent-encoding decoded. `+` stays a plus: that it stands for a space
/// is a rule of html forms, not of urls. A value that does not decode to
/// text is returned as it came.
pub fn decode_query_value(raw: &str) -> Cow<'_, str> {
    if !raw.contains('%') {
        return Cow::Borrowed(raw);
    }
    urlencoding::decode(raw).unwrap_or(Cow::Borrowed(raw))
}

/// Removes a specific query parameter from the request header's URI.
///
/// This function modifies the `req_header` in place.
pub fn remove_query_from_header(
    req_header: &mut RequestHeader,
    name: &str,
) -> Result<(), http::Error> {
    // If there is no query string, there is nothing to do.
    let Some(query_str) = req_header.uri.query() else {
        return Ok(());
    };

    // Pre-allocate a String with enough capacity to hold the new query string,
    // which is a performance optimization to avoid reallocations.
    let mut new_query = String::with_capacity(query_str.len());

    // Iterate over each key-value pair in the original query string.
    for item in query_str.split('&') {
        // Get the key part of the pair.
        let key = item.split('=').next().unwrap_or(item);

        // If the key is not the one we want to remove, keep the item.
        if key != name {
            // If the new query string is not empty, add a separator first.
            if !new_query.is_empty() {
                new_query.push('&');
            }
            // Append the original "key=value" slice, which is allocation-free.
            new_query.push_str(item);
        }
    }

    // The path as it was, with what is left of the query.
    let path = req_header.uri.path();
    let mut path_and_query =
        String::with_capacity(path.len() + 1 + new_query.len());
    path_and_query.push_str(path);
    if !new_query.is_empty() {
        path_and_query.push('?');
        path_and_query.push_str(&new_query);
    }

    set_path_and_query(req_header, &path_and_query)
}

/// Whether `path` has anything for `normalize_path` to do: a `%`, a path
/// parameter (`;`), a backslash, an empty segment (`//`), or a segment that
/// is `.` or `..`.
fn path_needs_normalizing(path: &[u8]) -> bool {
    let mut after_slash = false;
    for (index, byte) in path.iter().enumerate() {
        match byte {
            b'%' | b';' | b'\\' => return true,
            b'/' if after_slash => return true,
            b'.' if after_slash => {
                let rest = &path[index + 1..];
                let rest = rest.strip_prefix(b".").unwrap_or(rest);
                if rest.first().is_none_or(|next| *next == b'/') {
                    return true;
                }
            },
            _ => {},
        }
        after_slash = *byte == b'/';
    }
    false
}

/// The path of a request in the form it is matched by: percent-encoding
/// decoded, path parameters left out, a backslash taken for a slash, `.`
/// and `..` segments resolved, repeated slashes merged.
///
/// Which location a request belongs to is decided on this form, because it
/// is the form most upstreams go on to serve. Matching the path as it was
/// sent let `/%61dmin`, `//admin` and `/public/../admin` slip past a
/// location for `/admin`, and whatever plugins guard it, on their way to
/// an upstream that reads all three as `/admin`. Only the matching uses
/// it; the request is forwarded as it came.
///
/// Two of these are what some upstreams read and others do not. A servlet
/// container drops the `;name=value` of a segment before it looks at the
/// path, so to Tomcat `/public/..;/admin` and `/api;v=1/admin` are
/// `/admin` and `/api/admin`; IIS takes `\` for `/`. An upstream that does
/// neither has nothing at such a path, so reading it the way the others do
/// costs it nothing, and the ones that do are no longer reached past the
/// location that was meant to stand in front of them.
///
/// A path with nothing to change, which is nearly every path, is returned
/// as it is.
pub fn normalize_path(path: &str) -> Cow<'_, str> {
    match normalized_path_bytes(path) {
        None => Cow::Borrowed(path),
        Some(normalized) => {
            Cow::Owned(String::from_utf8_lossy(&normalized).into_owned())
        },
    }
}

/// [`normalize_path`] in a form that can be sent on: the same path, with
/// what a uri cannot carry as it is - a space, a `?` that was `%3F`, a
/// byte that is not ASCII - percent-encoded again.
///
/// This is the path a location's `rewrite` falls back on. The rule used
/// to be matched against the path as it was sent and nothing else, while
/// the location had been chosen by the normalized one: `/%75sers/x`
/// reached the location for `/users` and then slipped past its
/// `^/users/(.*)$ /acme/$1`, to arrive at the upstream as `/users/x`
/// without the prefix; `/users/../other` took the prefix and left it again
/// one segment later.
///
/// It is not the path to rewrite every request by: it says less than the
/// path that was sent. `%2F` has become a separator, `;jsessionid=...` is
/// gone, `//` is one slash. See `Location::rewrite` for when it is used.
///
/// A path with nothing to change is returned as it is, like there.
pub fn canonical_path(path: &str) -> Cow<'_, str> {
    let Some(normalized) = normalized_path_bytes(path) else {
        return Cow::Borrowed(path);
    };
    let mut encoded = String::with_capacity(normalized.len() + 8);
    for byte in normalized {
        // What a path may hold unencoded (RFC 3986 `pchar`, and the `/`
        // between segments).
        let plain = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'/' | b'-'
                    | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
            );
        if plain {
            encoded.push(byte as char);
        } else {
            encoded.push('%');
            encoded.push(char::from(b"0123456789ABCDEF"[(byte >> 4) as usize]));
            encoded.push(char::from(b"0123456789ABCDEF"[(byte & 15) as usize]));
        }
    }
    Cow::Owned(encoded)
}

/// Whether `path` has a `.` or `..` segment, read the way
/// [`normalize_path`] reads it: `%2e%2e`, `..;x`, and the ones that only
/// show once `%2F` or `\` is taken for a separator (`a%2F..%2Fb`).
///
/// A path without one cannot leave the directory it names under any of
/// those readings, since each of them finds its segments among the ones
/// found here. That is what makes such a path safe to rewrite as it was
/// sent.
pub fn has_dot_segments(path: &str) -> bool {
    normalized_path(path).is_some_and(|(_, dot_segments)| dot_segments)
}

/// The bytes of the normalized path, `None` when the path is in that form
/// already - which is nearly every path.
fn normalized_path_bytes(path: &str) -> Option<Vec<u8>> {
    normalized_path(path).map(|(bytes, _)| bytes)
}

/// [`normalized_path_bytes`], and whether a `.` or `..` segment was
/// resolved on the way.
fn normalized_path(path: &str) -> Option<(Vec<u8>, bool)> {
    let bytes = path.as_bytes();
    if !path.starts_with('/') || !path_needs_normalizing(bytes) {
        return None;
    }
    let hex = |byte: Option<&u8>| {
        byte.and_then(|byte| (*byte as char).to_digit(16))
            .map(|value| value as u8)
    };
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && let (Some(high), Some(low)) =
                (hex(bytes.get(index + 1)), hex(bytes.get(index + 2)))
        {
            decoded.push(high << 4 | low);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }

    let mut segments: Vec<&[u8]> = vec![];
    let mut dot_segments = false;
    // Whether the path ends in a directory, `/a/` as well as `/a/.`.
    let mut trailing_slash = false;
    for segment in decoded.split(|byte| matches!(byte, b'/' | b'\\')) {
        trailing_slash = true;
        // The name of the segment, without its parameters.
        let name = segment
            .split(|byte| *byte == b';')
            .next()
            .unwrap_or(segment);
        match name {
            b"" => {},
            b"." => dot_segments = true,
            b".." => {
                dot_segments = true;
                segments.pop();
            },
            _ => {
                segments.push(name);
                trailing_slash = false;
            },
        }
    }
    let mut normalized = Vec::with_capacity(decoded.len());
    for segment in segments.iter() {
        normalized.push(b'/');
        normalized.extend_from_slice(segment);
    }
    if trailing_slash || normalized.is_empty() {
        normalized.push(b'/');
    }
    Some((normalized, dot_segments))
}

/// Replaces the path and query of the request, and nothing else.
///
/// An HTTP/2 request carries its host in the uri (`:authority`) and usually
/// has no `Host` header. Setting a uri parsed from the path alone took the
/// host away with it: the upstream request went out without a `Host`, and
/// whatever asked for the request's host afterwards - the cache key, the
/// access log - found none.
pub fn set_path_and_query(
    req_header: &mut RequestHeader,
    path_and_query: &str,
) -> Result<(), http::Error> {
    if req_header.uri.authority().is_none() {
        req_header.set_uri(http::Uri::from_str(path_and_query)?);
        return Ok(());
    }
    let path_and_query = http::uri::PathAndQuery::from_str(path_and_query)?;
    let mut parts = req_header.uri.clone().into_parts();
    parts.path_and_query = Some(path_and_query);
    // Scheme and authority are those of a uri that was valid already. One
    // that has an authority and no scheme takes no path at all: that is an
    // error like any other, not a path that was set.
    req_header.set_uri(http::Uri::from_parts(parts)?);

    Ok(())
}

/// Takes `names` out of what the `Connection` header of a request
/// nominates, for the headers the proxy itself has put on the request.
///
/// A header named in `Connection` is one its sender calls hop-by-hop, and
/// it is removed from the request that goes to the upstream. For a header
/// of the client's own that is as it should be. For one a plugin set - the
/// address of the client, what the auth service said of it - it let the
/// client decide that the upstream does not get it: `Connection: X-User-Id`
/// was enough. Only `Host` and the `X-Forwarded-*` headers were safe from
/// that.
///
/// The rest of the header stays as it is: `keep-alive`, `upgrade` and what
/// else the client nominated.
pub fn protect_from_connection_header(
    req: &mut RequestHeader,
    names: &[HeaderName],
) {
    if names.is_empty() || !req.headers.contains_key(header::CONNECTION) {
        return;
    }
    let nominated = |token: &[u8]| {
        names
            .iter()
            .any(|name| name.as_str().as_bytes().eq_ignore_ascii_case(token))
    };
    let mut kept: Vec<&[u8]> = vec![];
    let mut removed = false;
    for value in req.headers.get_all(header::CONNECTION).iter() {
        for token in value.as_bytes().split(|&b| b == b',') {
            let token = token.trim_ascii();
            if token.is_empty() {
                continue;
            }
            if nominated(token) {
                removed = true;
            } else {
                kept.push(token);
            }
        }
    }
    if !removed {
        return;
    }
    let next = if kept.is_empty() {
        None
    } else {
        HeaderValue::from_bytes(&kept.join(b", ".as_slice())).ok()
    };
    req.remove_header(&header::CONNECTION);
    if let Some(next) = next {
        let _ = req.insert_header(header::CONNECTION, next);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_header::get_host;
    use crate::new_test_session;
    use pretty_assertions::assert_eq;

    /// Regression: a client could name a header the proxy set in its
    /// `Connection`, and the upstream never got it.
    #[test]
    fn test_protect_from_connection_header() {
        let protected = [
            HeaderName::from_static("x-real-ip"),
            HeaderName::from_static("x-user-id"),
        ];
        let after = |connection: &[&str]| {
            let mut req = RequestHeader::build("GET", b"/", None).unwrap();
            for value in connection {
                req.append_header(header::CONNECTION, *value).unwrap();
            }
            protect_from_connection_header(&mut req, &protected);
            req.headers
                .get_all(header::CONNECTION)
                .iter()
                .map(|value| value.to_str().unwrap().to_string())
                .collect::<Vec<_>>()
        };
        // Taken out, in whatever case and among whatever else.
        assert_eq!(Vec::<String>::new(), after(&["X-Real-IP"]));
        assert_eq!(vec!["keep-alive"], after(&["keep-alive, x-real-ip"]));
        assert_eq!(
            vec!["keep-alive, upgrade, X-Other"],
            after(&[" keep-alive ,X-USER-ID,upgrade", "x-real-ip, X-Other"])
        );
        // Nothing of ours in it: left exactly as it came.
        assert_eq!(
            vec!["keep-alive , Upgrade"],
            after(&["keep-alive , Upgrade"])
        );
        assert_eq!(vec!["close", "X-Other"], after(&["close", "X-Other"]));
        assert_eq!(Vec::<String>::new(), after(&[]));
        // A name that only begins like one of ours is another name.
        assert_eq!(vec!["x-real-ip-2"], after(&["x-real-ip-2"]));
    }

    #[test]
    fn test_protect_from_connection_header_non_utf8() {
        let protected = [
            HeaderName::from_static("x-real-ip"),
            HeaderName::from_static("x-user-id"),
        ];
        let after_bytes = |connection: &[&[u8]]| {
            let mut req = RequestHeader::build("GET", b"/", None).unwrap();
            for value in connection {
                req.append_header(
                    header::CONNECTION,
                    HeaderValue::from_bytes(value).unwrap(),
                )
                .unwrap();
            }
            protect_from_connection_header(&mut req, &protected);
            req.headers
                .get_all(header::CONNECTION)
                .iter()
                .map(|value| value.as_bytes().to_vec())
                .collect::<Vec<_>>()
        };

        // Non-UTF-8 sibling token must not abort protection of nominated headers.
        assert_eq!(vec![b"\xff".to_vec()], after_bytes(&[b"X-User-Id, \xff"]));
        // Separate Connection headers: nominated dropped, raw sibling kept.
        assert_eq!(
            vec![b"\xff".to_vec()],
            after_bytes(&[b"\xff", b"X-User-Id"])
        );
        assert_eq!(
            vec![b"keep-alive, \xff, upgrade".to_vec()],
            after_bytes(&[
                b"keep-alive",
                b"X-User-Id, \xff",
                b"x-real-ip, upgrade",
            ])
        );
        // Nothing nominated: original header bytes preserved unchanged.
        assert_eq!(
            vec![b"keep-alive, \xff".to_vec()],
            after_bytes(&[b"keep-alive, \xff"])
        );
    }

    #[test]
    fn test_remove_query_from_header() {
        let mut req =
            RequestHeader::build("GET", b"/?apikey=123", None).unwrap();
        remove_query_from_header(&mut req, "apikey").unwrap();
        assert_eq!("/", req.uri.to_string());

        let mut req =
            RequestHeader::build("GET", b"/?apikey=123&name=pingap", None)
                .unwrap();
        remove_query_from_header(&mut req, "apikey").unwrap();
        assert_eq!("/?name=pingap", req.uri.to_string());
    }

    #[tokio::test]
    async fn test_get_header_value() {
        let session =
            new_test_session(&["Host: pingap.io"], "/vicanso/pingap?size=1")
                .await;
        assert_eq!(
            get_req_header_value(session.req_header(), "Host"),
            Some("pingap.io")
        );
    }

    #[tokio::test]
    async fn test_get_cookie_value() {
        let session = new_test_session(
            &["Cookie: name=pingap"],
            "/vicanso/pingap?size=1",
        )
        .await;
        assert_eq!(
            get_cookie_value(session.req_header(), "name"),
            Some("pingap")
        );
    }

    #[tokio::test]
    async fn test_get_query_value() {
        let session = new_test_session(
            &["X-Forwarded-For:192.168.1.1"],
            "/vicanso/pingap?size=1",
        )
        .await;
        assert_eq!(get_query_value(session.req_header(), "size"), Some("1"));
    }

    /// Tests `get_cookie_value` with multiple cookies and edge cases.
    #[test]
    fn test_get_cookie_value_advanced() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("Cookie", "id=123; session=abc; theme=dark")
            .unwrap();

        assert_eq!(get_cookie_value(&req, "session"), Some("abc"));
        assert_eq!(get_cookie_value(&req, "id"), Some("123"));
        assert_eq!(get_cookie_value(&req, "theme"), Some("dark"));
        // Test for a non-existent cookie.
        assert_eq!(get_cookie_value(&req, "lang"), None);
        // Test for a cookie name that is a prefix of another.
        assert_eq!(get_cookie_value(&req, "the"), None);
    }

    #[test]
    fn test_get_cookie_value_multi_header_and_non_utf8() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.append_header(
            http::header::COOKIE,
            HeaderValue::from_bytes(b"bad=\xff; a=1").unwrap(),
        )
        .unwrap();
        req.append_header(
            http::header::COOKIE,
            HeaderValue::from_bytes(b"other=\xfe\xff").unwrap(),
        )
        .unwrap();
        req.append_header(http::header::COOKIE, "b=2; session = ok")
            .unwrap();

        assert_eq!(get_cookie_value(&req, "a"), Some("1"));
        assert_eq!(get_cookie_value(&req, "b"), Some("2"));
        assert_eq!(get_cookie_value(&req, "session"), Some("ok"));
        assert_eq!(get_cookie_value(&req, "bad"), None);
        assert_eq!(get_cookie_value(&req, "other"), None);
        assert_eq!(get_cookie_value(&req, "missing"), None);
    }

    /// The normalized path as it can be sent on: what `normalize_path`
    /// gives, with whatever a uri cannot carry encoded again.
    #[test]
    fn test_canonical_path() {
        // Nothing to change: the very same string.
        for path in ["/", "/users/x", "/a/b.c/d", "relative"] {
            assert_eq!(
                true,
                matches!(canonical_path(path), Cow::Borrowed(_)),
                "{path}"
            );
        }
        for (path, expected) in [
            ("/%75sers/x", "/users/x"),
            ("/users/../other", "/other"),
            ("//users/./x/", "/users/x/"),
            ("/users;v=1/x", "/users/x"),
            ("/a%20b", "/a%20b"),
            ("/a%3fb", "/a%3Fb"),
            ("/a%23b", "/a%23b"),
            ("/a%2fb", "/a/b"),
            ("/100%25", "/100%25"),
            // decoded once, not twice
            ("/%2561", "/%2561"),
            ("/caf%c3%a9", "/caf%C3%A9"), // spellchecker:disable-line
            // not text, and still the same bytes
            ("/%ff%00", "/%FF%00"),
        ] {
            assert_eq!(expected, canonical_path(path), "{path}");
        }
    }

    #[test]
    fn test_has_dot_segments() {
        for path in [
            "/a/../b",
            "/a/./b",
            "/a/..",
            "/a/%2e%2e/b",
            "/a/%2E./b",
            "/a/..;x=1/b",
            "/a%2F..%2Fb",
            "/a%5c..%5cb",
            "/a\\..\\b",
            "/a/.;/b",
        ] {
            assert_eq!(true, has_dot_segments(path), "{path}");
        }
        for path in [
            "/",
            "/a/b",
            "/a..b/c",
            "/a/..b/c..",
            "/a/.../b",
            "/a%2Fb",
            "/a;x=../b",
            "/a/b;jsessionid=1",
            "//a//b",
            "/%2e%2ea/b",
        ] {
            assert_eq!(false, has_dot_segments(path), "{path}");
        }
    }

    #[test]
    fn test_normalize_path() {
        // Nothing to do: the very same string comes back.
        for path in [
            "/",
            "/admin",
            "/admin/",
            "/a/b.c/d",
            "/.well-known/acme-challenge/token",
            "/.env",
            "/a/..b/c",
            "/a/b../c",
            "/a/...",
            "*",
            "",
        ] {
            assert_eq!(
                true,
                matches!(normalize_path(path), Cow::Borrowed(value) if value == path),
                "{path}"
            );
        }
        for (path, expected) in [
            // what a location for `/admin` used to miss
            ("/%61dmin", "/admin"),
            ("/%61dmin/users", "/admin/users"),
            ("//admin", "/admin"),
            ("/./admin", "/admin"),
            ("/public/../admin", "/admin"),
            ("/public/%2e%2e/admin", "/admin"),
            ("/public/%2E%2E%2Fadmin", "/admin"),
            ("/public/..%2fadmin/x", "/admin/x"),
            // above the root is the root
            ("/../../admin", "/admin"),
            ("/..", "/"),
            ("/.", "/"),
            ("//", "/"),
            // the end of the path keeps its shape
            ("/admin//", "/admin/"),
            ("/admin/.", "/admin/"),
            ("/admin/x/..", "/admin/"),
            ("/admin/x/../", "/admin/"),
            // decoded once, not until nothing is left to decode
            ("/%2561dmin", "/%61dmin"),
            // not an escape: left alone
            ("/100%", "/100%"),
            ("/a%zzb", "/a%zzb"),
            ("/a%4", "/a%4"),
            ("/%E6%96%87%E6%A1%A3/menu", "/文档/menu"),
            ("/a%20b", "/a b"),
            // Regression: a path parameter is no part of the name of its
            // segment. A servlet container reads these as the path on the
            // right, and a location for it was walked past.
            ("/public/..;/admin", "/admin"),
            ("/public/..;x=1/admin", "/admin"),
            ("/public/.;/admin", "/public/admin"),
            ("/public/%2e%2e%3b/admin", "/admin"),
            ("/api;v=1/admin", "/api/admin"),
            ("/admin;jsessionid=A1/users", "/admin/users"),
            ("/login;jsessionid=A1", "/login"),
            ("/a/;x/b", "/a/b"),
            ("/a/b;x/", "/a/b/"),
            ("/a/;x", "/a/"),
            // Regression: so is a backslash a separator to some.
            ("/public\\..\\admin", "/admin"),
            ("/public/..%5cadmin", "/admin"),
            ("/a\\b", "/a/b"),
            ("/a\\\\b\\", "/a/b/"),
        ] {
            assert_eq!(expected, normalize_path(path), "{path}");
        }
        // Bytes that are no text still give a path to match against.
        assert_eq!("/\u{fffd}/x", normalize_path("/%ff/x"));
    }

    /// Regression: an HTTP/2 request has its host in the uri. Replacing the
    /// path, or dropping a query parameter, used to drop the host too.
    #[test]
    fn test_path_and_query_changes_keep_the_authority() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.set_uri(http::Uri::from_static(
            "https://example.com/api/users?apikey=1&page=2",
        ));
        remove_query_from_header(&mut req, "apikey").unwrap();
        assert_eq!("https://example.com/api/users?page=2", req.uri.to_string());
        assert_eq!(Some("example.com"), get_host(&req));

        set_path_and_query(&mut req, "/users?page=2").unwrap();
        assert_eq!("https://example.com/users?page=2", req.uri.to_string());
        set_path_and_query(&mut req, "/").unwrap();
        assert_eq!("https://example.com/", req.uri.to_string());
        // Not a path: the uri is left as it is.
        assert_eq!(true, set_path_and_query(&mut req, "/a b").is_err());
        assert_eq!("https://example.com/", req.uri.to_string());

        // HTTP/1.1: the uri is the path and stays one.
        let mut req = RequestHeader::build("GET", b"/api?a=1", None).unwrap();
        set_path_and_query(&mut req, "/v2/api?a=1").unwrap();
        assert_eq!("/v2/api?a=1", req.uri.to_string());
    }

    #[test]
    fn test_remove_query_from_header_variants() {
        // Case 1: Remove the only query param.
        let mut req =
            RequestHeader::build("GET", b"/path?key=val", None).unwrap();
        remove_query_from_header(&mut req, "key").unwrap();
        assert_eq!(req.uri.to_string(), "/path");

        // Case 2: Remove the first of multiple params.
        let mut req =
            RequestHeader::build("GET", b"/path?key1=val1&key2=val2", None)
                .unwrap();
        remove_query_from_header(&mut req, "key1").unwrap();
        assert_eq!(req.uri.to_string(), "/path?key2=val2");

        // Case 3: Remove the last of multiple params.
        let mut req =
            RequestHeader::build("GET", b"/path?key1=val1&key2=val2", None)
                .unwrap();
        remove_query_from_header(&mut req, "key2").unwrap();
        assert_eq!(req.uri.to_string(), "/path?key1=val1");

        // Case 4: Remove a middle param.
        let mut req =
            RequestHeader::build("GET", b"/path?key1=v1&key2=v2&key3=v3", None)
                .unwrap();
        remove_query_from_header(&mut req, "key2").unwrap();
        assert_eq!(req.uri.to_string(), "/path?key1=v1&key3=v3");

        // Case 5: Param to remove is not present.
        let mut req =
            RequestHeader::build("GET", b"/path?key=val", None).unwrap();
        remove_query_from_header(&mut req, "nonexistent").unwrap();
        assert_eq!(req.uri.to_string(), "/path?key=val");

        // Case 6: No query string to begin with.
        let mut req = RequestHeader::build("GET", b"/path", None).unwrap();
        remove_query_from_header(&mut req, "key").unwrap();
        assert_eq!(req.uri.to_string(), "/path");
    }

    #[test]
    fn test_decode_query_value_percent_zz_and_plus() {
        // Without `%`, returns Cow::Borrowed and keeps `+` literal.
        let plus_only = decode_query_value("a+b");
        assert_eq!(true, matches!(plus_only, Cow::Borrowed("a+b")));

        // Valid percent-encoding decodes while leaving `+` intact.
        assert_eq!(
            "hello world+1/2",
            decode_query_value("hello%20world+1%2F2").as_ref()
        );

        // Malformed `%ZZ` / trailing `%` stay verbatim and `+` stays `+`;
        // non-UTF-8 sequences (`%FF%FE`) fall back to `Cow::Borrowed(raw)`.
        // spellchecker:off
        for raw in ["%ZZ", "a%ZZ+b", "100%", "a%2", "%FF%FE"] {
            assert_eq!(raw, decode_query_value(raw).as_ref(), "{raw}");
        }
        assert_eq!(
            true,
            matches!(decode_query_value("%FF%FE"), Cow::Borrowed("%FF%FE"))
        );
        // spellchecker:on
    }
}
