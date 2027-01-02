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

use super::super::regex::RegexCapture;
use super::{Error, RegexSnafu, Result};
use ahash::AHashMap;
use http::HeaderName;
use pingap_core::{normalize_path, strip_root_label};
use pingora::http::RequestHeader;
use snafu::ResultExt;
use std::borrow::Cow;

// PathSelector enum represents different ways to match request paths:
// - Regex: Uses regex pattern matching
// - Prefix: Matches if path starts with prefix
// - Equal: Matches exact path
// - Any: Matches all paths
#[derive(Debug)]
pub(super) enum PathSelector {
    Regex(RegexCapture),
    Prefix(String),
    Equal(String),
    Any,
}
impl PathSelector {
    /// Creates a new path selector based on the input path string.
    ///
    /// # Arguments
    /// * `path` - The path pattern string to parse
    ///
    /// # Returns
    /// * `Result<PathSelector>` - The parsed path selector or error
    ///
    /// # Path Format
    /// - Empty string: Matches all paths
    /// - Starting with "~": Regex pattern matching
    /// - Starting with "=": Exact path matching
    /// - Otherwise: Prefix path matching
    ///
    /// A request is matched by its normalized path (see
    /// `pingap_core::normalize_path`), so an exact or prefix path is kept in
    /// that form too: `/%E6%96%87%E6%A1%A3` in the config and in the request are the
    /// same path. A regex is taken as written and sees the normalized path.
    pub(super) fn new(path: &str) -> Result<Self> {
        let path = path.trim();
        if path.is_empty() {
            return Ok(PathSelector::Any);
        }

        if let Some(re_path) = path.strip_prefix('~') {
            let re = RegexCapture::new(re_path.trim()).context(RegexSnafu {
                value: re_path.trim(),
            })?;
            Ok(PathSelector::Regex(re))
        } else if let Some(eq_path) = path.strip_prefix('=') {
            Ok(PathSelector::Equal(
                normalize_path(eq_path.trim()).into_owned(),
            ))
        } else {
            Ok(PathSelector::Prefix(normalize_path(path).into_owned()))
        }
    }
    #[inline]
    pub(super) fn is_match(
        &self,
        path: &str,
    ) -> (bool, Option<AHashMap<String, String>>) {
        match self {
            // For exact path matching, compare path strings directly
            PathSelector::Equal(value) => (value == path, None),
            // For regex path matching, use regex is_match
            PathSelector::Regex(value) => value.captures(path),
            // For prefix path matching, check if path starts with prefix
            PathSelector::Prefix(value) => (path.starts_with(value), None),
            // Empty path selector matches everything
            PathSelector::Any => (true, None),
        }
    }
}

// HostSelector enum represents ways to match request hosts:
// - Regex: Uses regex pattern matching with capture groups
// - Equal: Matches exact hostname
// - Suffix: Matches one-or-more subdomains of a domain (`*.example.com`)
#[derive(Debug)]
pub(super) enum HostSelector {
    Regex(RegexCapture),
    Equal(String),
    /// Domain without the leading `*.` — e.g. `"example.com"` for `*.example.com`.
    /// Matches `a.example.com` but not the apex `example.com` (same as common
    /// TLS wildcard rules).
    Suffix(String),
}
impl HostSelector {
    /// Creates a new host selector based on the input host string.
    ///
    /// # Arguments
    /// * `host` - The host pattern string to parse
    ///
    /// # Returns
    /// * `Result<HostSelector>` - The parsed host selector or error
    ///
    /// # Host Format
    /// - Empty string: Matches empty host
    /// - Starting with "~": Regex pattern matching with capture groups
    /// - Starting with `*.`: Suffix / subdomain wildcard (`*.example.com`)
    /// - Otherwise: Exact hostname matching
    pub(super) fn new(host: &str) -> Result<Self> {
        let host = host.trim();
        if let Some(re_host) = host.strip_prefix('~') {
            let re = RegexCapture::new(re_host.trim()).context(RegexSnafu {
                value: re_host.trim(),
            })?;
            Ok(HostSelector::Regex(re))
        } else if let Some(domain) = host.strip_prefix("*.") {
            let domain = domain.trim();
            if domain.is_empty() || domain.contains('*') {
                return Err(Error::Invalid {
                    message: format!("invalid host wildcard pattern: {host}"),
                });
            }
            // The request host is compared without its root label (see
            // `strip_root_label`), so one written here must go as well.
            Ok(HostSelector::Suffix(
                strip_root_label(domain).to_ascii_lowercase(),
            ))
        } else {
            Ok(HostSelector::Equal(
                strip_root_label(host).to_ascii_lowercase(),
            ))
        }
    }
    /// Host matching is case-insensitive (the Host header may vary in
    /// case) and compares in place: the patterns are stored lowercased, so
    /// no lowercased copy of the request host is made per selector.
    #[inline]
    pub(super) fn is_match(
        &self,
        host: &str,
    ) -> (bool, Option<AHashMap<String, String>>) {
        match self {
            HostSelector::Equal(value) => {
                (value.eq_ignore_ascii_case(host), None)
            },
            HostSelector::Suffix(domain) => {
                (host_matches_suffix(host, domain), None)
            },
            HostSelector::Regex(value) => value.captures(host),
        }
    }
}

/// `*.example.com` style: `host` is a subdomain of `domain` (lowercase),
/// not the apex itself. Case-insensitive, byte-wise, so a host that is not
/// ASCII cannot be split inside a character.
#[inline]
pub(crate) fn host_matches_suffix(host: &str, domain: &str) -> bool {
    let host = host.as_bytes();
    let Some(dot) = host.len().checked_sub(domain.len() + 1) else {
        return false;
    };
    dot > 0
        && host[dot] == b'.'
        && host[dot + 1..].eq_ignore_ascii_case(domain.as_bytes())
}

/// Classification of a single host pattern for the routing index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostIndexEntry {
    /// Exact host string (already lowercased).
    Exact(String),
    /// Suffix domain without `*.` (already lowercased).
    Suffix(String),
    /// Regex host — cannot be hashed, scanned linearly.
    Regex,
    /// No host restriction — matches every request host.
    Any,
}

/// Parses `match_methods` tokens into deduplicated uppercase HTTP methods.
pub(super) fn parse_match_methods(
    list: Option<&[String]>,
) -> Result<Vec<http::Method>> {
    let Some(items) = list else {
        return Ok(Vec::new());
    };
    let mut methods = Vec::with_capacity(items.len());
    for item in items {
        let trimmed = item.trim();
        let valid_token = !trimmed.is_empty()
            && !trimmed
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b == b',');
        let method = if valid_token {
            http::Method::from_bytes(trimmed.to_ascii_uppercase().as_bytes())
                .ok()
        } else {
            None
        }
        .ok_or_else(|| Error::Invalid {
            message: format!("match_methods {item:?} is invalid HTTP method"),
        })?;
        if !methods.contains(&method) {
            methods.push(method);
        }
    }
    Ok(methods)
}

/// Parses `["name:value", "name", ...]` match conditions into `(name, value)`
/// pairs, where a missing value means a presence-only check.
pub(super) fn parse_match_conditions(
    list: Option<&[String]>,
) -> Vec<(String, Option<String>)> {
    list.map(|items| {
        items
            .iter()
            .filter_map(|item| {
                let item = item.trim();
                if item.is_empty() {
                    return None;
                }
                let cond = match item.split_once(':') {
                    Some((n, v)) => {
                        (n.trim().to_string(), Some(v.trim().to_string()))
                    },
                    None => (item.to_string(), None),
                };
                Some(cond)
            })
            .collect()
    })
    .unwrap_or_default()
}

/// Parses `match_headers` entries and pre-compiles each header name into a
/// validated [`HeaderName`].
pub(super) fn parse_header_conditions(
    list: Option<&[String]>,
) -> Result<Vec<(HeaderName, Option<String>)>> {
    let conditions = parse_match_conditions(list);
    conditions
        .into_iter()
        .map(|(name, expected)| {
            let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(
                |err| Error::Invalid {
                    message: format!(
                        "match_headers {name:?} is invalid header name: {err}"
                    ),
                },
            )?;
            Ok((header_name, expected))
        })
        .collect()
}

/// Returns true if `actual` satisfies `expected`: present with the exact value,
/// or merely present when no value is required.
#[inline]
pub(super) fn condition_met(
    actual: Option<&str>,
    expected: Option<&str>,
) -> bool {
    match actual {
        Some(a) => expected.is_none_or(|v| v == a),
        None => false,
    }
}

/// Evaluates one `match_headers` condition across all header lines for `name`.
#[inline]
pub(super) fn header_condition_met(
    req_header: &RequestHeader,
    name: &HeaderName,
    expected: Option<&str>,
) -> bool {
    match expected {
        Some(expected) => req_header
            .headers
            .get_all(name)
            .iter()
            .any(|value| value.to_str().is_ok_and(|s| s == expected)),
        None => req_header.headers.contains_key(name),
    }
}

/// Compares one query key or value against `expected` both raw and, when
/// percent-encoded, as decoded (`+` remains `+`).
#[inline]
fn query_part_matches(raw: &str, expected: &str) -> bool {
    raw == expected
        || matches!(
            pingap_core::decode_query_value(raw),
            Cow::Owned(decoded) if decoded == expected
        )
}

/// Evaluates one `match_query` condition across all query segments.
///
/// Valueless segments (`?debug`, `?a=1&debug`) are treated as key `"debug"`
/// with empty value `""`, satisfying existence predicates (`match_query =
/// ["debug"]`), and duplicate keys (`?tag=a&tag=b`) are checked across every
/// occurrence. Parameter names and values are compared both as sent and, when
/// percent-encoded, as decoded (`+` remains `+`).
#[inline]
pub(super) fn query_condition_met(
    query: Option<&str>,
    name: &str,
    expected: Option<&str>,
) -> bool {
    let Some(query) = query else {
        return false;
    };
    query.split('&').any(|segment| {
        if segment.is_empty() {
            return false;
        }
        let (key, value) = segment.split_once('=').unwrap_or((segment, ""));
        query_part_matches(key, name)
            && expected.is_none_or(|v| query_part_matches(value, v))
    })
}

#[cfg(test)]
mod tests {
    use super::super::Location;
    use super::*;
    use pingap_config::LocationConf;
    use pingap_core::normalize_path;
    use pingora::http::RequestHeader;
    use pingora::proxy::Session;
    use pretty_assertions::assert_eq;
    use tokio_test::io::Builder;

    #[test]
    fn test_new_path_selector() {
        let selector = PathSelector::new("").unwrap();
        assert_eq!(true, matches!(selector, PathSelector::Any));

        let selector = PathSelector::new("~/api").unwrap();
        assert_eq!(true, matches!(selector, PathSelector::Regex(_)));

        let selector = PathSelector::new("=/api").unwrap();
        assert_eq!(true, matches!(selector, PathSelector::Equal(_)));

        let selector = PathSelector::new("/api").unwrap();
        assert_eq!(true, matches!(selector, PathSelector::Prefix(_)));
    }

    /// Regression: a host is the same host with its root label written
    /// out. The request side drops it (`get_host`); one written in the
    /// configuration is dropped as well, or it would never match.
    #[test]
    fn test_host_is_matched_without_its_root_label() {
        let location = |host: &str| {
            Location::new(
                "lo",
                &LocationConf {
                    upstream: Some("charts".to_string()),
                    host: Some(host.to_string()),
                    ..Default::default()
                },
            )
            .unwrap()
        };
        // What `get_host` gives for `Host: admin.example.com.`
        let request_host = pingap_core::strip_root_label("admin.example.com.");
        for host in
            ["admin.example.com", "admin.example.com.", "*.example.com."]
        {
            assert_eq!(
                true,
                location(host).match_host_path(request_host, "/").0,
                "{host}"
            );
        }
        assert_eq!(
            false,
            location("other.example.com.")
                .match_host_path(request_host, "/")
                .0
        );
    }

    #[test]
    fn test_path_host_select_location() {
        let upstream_name = "charts";

        // no path, no host
        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some(upstream_name.to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(true, lo.match_host_path("pingap", "/api").0);
        assert_eq!(true, lo.match_host_path("", "").0);

        // host
        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some(upstream_name.to_string()),
                host: Some("test.com,pingap".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(true, lo.match_host_path("pingap", "/api").0);
        assert_eq!(true, lo.match_host_path("Pingap", "/api").0); // case-insensitive
        assert_eq!(true, lo.match_host_path("pingap", "").0);
        assert_eq!(false, lo.match_host_path("", "/api").0);

        // wildcard suffix host
        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some(upstream_name.to_string()),
                host: Some("*.example.com".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(true, lo.match_host_path("a.example.com", "/").0);
        assert_eq!(true, lo.match_host_path("api.example.com", "/").0);
        assert_eq!(true, lo.match_host_path("API.Example.COM", "/").0);
        assert_eq!(false, lo.match_host_path("example.com", "/").0);
        assert_eq!(false, lo.match_host_path("evil-example.com", "/").0);
        assert_eq!(false, lo.match_host_path(".example.com", "/").0);
        assert_eq!(false, lo.match_host_path("com", "/").0);
        // a non-ASCII host is compared byte-wise, never split in a char
        assert_eq!(false, lo.match_host_path("ü.example.co", "/").0);
        assert_eq!(true, lo.match_host_path("ü.example.com", "/").0);

        // regex
        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some(upstream_name.to_string()),
                path: Some("~/users".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(true, lo.match_host_path("", "/api/users").0);
        assert_eq!(true, lo.match_host_path("", "/users").0);
        assert_eq!(false, lo.match_host_path("", "/api").0);

        // regex ^/api
        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some(upstream_name.to_string()),
                path: Some("~^/api".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(true, lo.match_host_path("", "/api/users").0);
        assert_eq!(false, lo.match_host_path("", "/users").0);
        assert_eq!(true, lo.match_host_path("", "/api").0);

        // prefix
        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some(upstream_name.to_string()),
                path: Some("/api".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(true, lo.match_host_path("", "/api/users").0);
        assert_eq!(false, lo.match_host_path("", "/users").0);
        assert_eq!(true, lo.match_host_path("", "/api").0);

        // equal
        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some(upstream_name.to_string()),
                path: Some("=/api".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(false, lo.match_host_path("", "/api/users").0);
        assert_eq!(false, lo.match_host_path("", "/users").0);
        assert_eq!(true, lo.match_host_path("", "/api").0);
    }

    #[test]
    fn test_match_host_path_variables() {
        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some("charts".to_string()),
                host: Some("~(?<name>.+).npmtrend.com".to_string()),
                path: Some("~/(?<route>.+)/(.*)".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let (matched, variables) =
            lo.match_host_path("charts.npmtrend.com", "/users/123");
        assert_eq!(true, matched);
        let variables = variables.unwrap();
        assert_eq!("users", variables.get("route").unwrap());
        assert_eq!("charts", variables.get("name").unwrap());
    }

    /// A request is matched by its normalized path, and the paths of the
    /// config are kept in the same form.
    #[test]
    fn test_path_is_matched_in_normalized_form() {
        let new_location = |path: &str| {
            Location::new(
                "lo",
                &LocationConf {
                    upstream: Some("up".to_string()),
                    path: Some(path.to_string()),
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let matches = |lo: &Location, path: &str| {
            lo.match_host_path("", &normalize_path(path)).0
        };

        let lo = new_location("/admin");
        for path in ["/admin/x", "/%61dmin/x", "//admin", "/a/../admin"] {
            assert_eq!(true, matches(&lo, path), "{path}");
        }
        assert_eq!(false, matches(&lo, "/public"));

        // Written with an escape in the config: the same path.
        let lo = new_location("/%E6%96%87%E6%A1%A3/");
        assert_eq!(true, matches(&lo, "/%E6%96%87%E6%A1%A3/menu"));
        assert_eq!(true, matches(&lo, "/文档/menu"));
        let lo = new_location("=/a%20b");
        assert_eq!(true, matches(&lo, "/a%20b"));
        assert_eq!(false, matches(&lo, "/a%20b/c"));

        // A regex sees the normalized path.
        let lo = new_location("~^/admin/(?<id>\\d+)$");
        assert_eq!(true, matches(&lo, "/%61dmin/42"));
        assert_eq!(false, matches(&lo, "/admin/42/x"));
        assert_eq!(true, matches(&lo, "/admin;v=1/42;x"));

        // Regression: a path parameter or a backslash took a request past
        // the location of the path that a servlet container, or IIS, goes
        // on to serve.
        let lo = new_location("/api/admin");
        for path in [
            "/api;v=1/admin/users",
            "/public/..;/api/admin",
            "/api\\admin\\users",
            "/public/..%5capi/admin",
        ] {
            assert_eq!(true, matches(&lo, path), "{path}");
        }
        assert_eq!(false, matches(&lo, "/api;admin"));
        let lo = new_location("=/login");
        assert_eq!(true, matches(&lo, "/login;jsessionid=A1"));
        assert_eq!(false, matches(&lo, "/login;x/more"));
    }

    /// Regression: `match_query` compared the value of a parameter as it
    /// was sent, so a client that percent-encodes it did not match.
    #[test]
    fn test_match_query_takes_the_value_as_it_is_meant() {
        let location = |conditions: &[&str]| {
            Location::new(
                "lo",
                &LocationConf {
                    upstream: Some("charts".to_string()),
                    path: Some("/".to_string()),
                    match_query: Some(
                        conditions.iter().map(|c| c.to_string()).collect(),
                    ),
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let matches = |lo: &Location, uri: &str| {
            let req =
                RequestHeader::build("GET", uri.as_bytes(), None).unwrap();
            lo.match_conditions(&req)
        };
        let lo = location(&["v:a+b"]);
        assert_eq!(true, matches(&lo, "/?v=a+b"));
        assert_eq!(true, matches(&lo, "/?v=a%2Bb"));
        assert_eq!(true, matches(&lo, "/?x=1&v=a%2bb"));
        // A plus is a plus, and a space is not one.
        assert_eq!(false, matches(&lo, "/?v=a%20b"));
        assert_eq!(false, matches(&lo, "/?v=a%252Bb"));
        assert_eq!(false, matches(&lo, "/?v=a"));
        assert_eq!(false, matches(&lo, "/"));

        // spellchecker:off
        let lo = location(&["path:/a/b", "name:caf\u{e9}", "debug"]);
        assert_eq!(
            true,
            matches(&lo, "/?path=%2Fa%2Fb&name=caf%C3%A9&debug=%31")
        );
        assert_eq!(true, matches(&lo, "/?path=/a/b&name=caf%c3%a9&debug="));
        assert_eq!(
            false,
            matches(&lo, "/?path=%2Fa%2Fc&name=caf%C3%A9&debug=1")
        );
        // What does not decode to text is compared as it came.
        assert_eq!(false, matches(&lo, "/?path=/a/b&name=caf%E9&debug=1"));
        // spellchecker:on

        // A condition written the way the value is sent still holds.
        let lo = location(&["v:a%2Bb"]);
        assert_eq!(true, matches(&lo, "/?v=a%2Bb"));
        assert_eq!(false, matches(&lo, "/?v=a+b"));
    }

    #[test]
    fn test_match_conditions() {
        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some("charts".to_string()),
                path: Some("/".to_string()),
                match_headers: Some(vec![
                    "x-version:2".to_string(),
                    "x-canary".to_string(),
                ]),
                ..Default::default()
            },
        )
        .unwrap();

        // No matching headers -> no match.
        let req = RequestHeader::build("GET", b"/", None).unwrap();
        assert_eq!(false, lo.match_conditions(&req));

        // Only one condition satisfied -> no match.
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("x-version", "2").unwrap();
        assert_eq!(false, lo.match_conditions(&req));

        // Exact value + presence both satisfied -> match.
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("x-version", "2").unwrap();
        req.insert_header("x-canary", "anything").unwrap();
        assert_eq!(true, lo.match_conditions(&req));

        // Wrong value -> no match.
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("x-version", "3").unwrap();
        req.insert_header("x-canary", "y").unwrap();
        assert_eq!(false, lo.match_conditions(&req));

        // A location without conditions matches any request (zero overhead).
        let lo2 = Location::new(
            "lo2",
            &LocationConf {
                upstream: Some("charts".to_string()),
                path: Some("/".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let req = RequestHeader::build("GET", b"/", None).unwrap();
        assert_eq!(true, lo2.match_conditions(&req));

        // Query-param (exact) and cookie (presence) conditions.
        let lo3 = Location::new(
            "lo3",
            &LocationConf {
                upstream: Some("charts".to_string()),
                path: Some("/".to_string()),
                match_query: Some(vec!["ver:2".to_string()]),
                match_cookies: Some(vec!["session".to_string()]),
                ..Default::default()
            },
        )
        .unwrap();
        // Query value matches and the session cookie is present -> match.
        let mut req = RequestHeader::build("GET", b"/?ver=2", None).unwrap();
        req.insert_header("Cookie", "session=abc").unwrap();
        assert_eq!(true, lo3.match_conditions(&req));
        // Cookie missing -> no match.
        let req = RequestHeader::build("GET", b"/?ver=2", None).unwrap();
        assert_eq!(false, lo3.match_conditions(&req));
        // Wrong query value -> no match.
        let mut req = RequestHeader::build("GET", b"/?ver=3", None).unwrap();
        req.insert_header("Cookie", "session=abc").unwrap();
        assert_eq!(false, lo3.match_conditions(&req));
    }

    #[test]
    fn test_match_query_valueless_flag_and_duplicate_keys() {
        let location = |conditions: &[&str]| {
            Location::new(
                "lo",
                &LocationConf {
                    upstream: Some("charts".to_string()),
                    path: Some("/".to_string()),
                    match_query: Some(
                        conditions.iter().map(|c| c.to_string()).collect(),
                    ),
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let matches = |lo: &Location, uri: &str| {
            let req =
                RequestHeader::build("GET", uri.as_bytes(), None).unwrap();
            lo.match_conditions(&req)
        };

        // Valueless flags: `?debug` and `?a=1&debug` satisfy existence.
        let lo_flag = location(&["debug"]);
        assert_eq!(true, matches(&lo_flag, "/?debug"));
        assert_eq!(true, matches(&lo_flag, "/?a=1&debug"));
        assert_eq!(true, matches(&lo_flag, "/?debug&a=1"));
        assert_eq!(true, matches(&lo_flag, "/?debug="));
        assert_eq!(true, matches(&lo_flag, "/?debug=1"));
        assert_eq!(false, matches(&lo_flag, "/"));
        assert_eq!(false, matches(&lo_flag, "/?"));
        assert_eq!(false, matches(&lo_flag, "/?a=1&debug2=1"));

        // Exact-value predicate requires that value; valueless is `""`.
        let lo_val = location(&["debug:1"]);
        assert_eq!(false, matches(&lo_val, "/?debug"));
        assert_eq!(false, matches(&lo_val, "/?a=1&debug"));
        assert_eq!(true, matches(&lo_val, "/?debug=1"));

        let lo_empty = location(&["debug:"]);
        assert_eq!(true, matches(&lo_empty, "/?debug"));
        assert_eq!(true, matches(&lo_empty, "/?a=1&debug"));
        assert_eq!(true, matches(&lo_empty, "/?debug="));

        // Duplicate query keys evaluate every occurrence.
        let lo_dup_b = location(&["tag:b"]);
        assert_eq!(true, matches(&lo_dup_b, "/?tag=a&tag=b"));
        assert_eq!(true, matches(&lo_dup_b, "/?tag=a&tag=%62"));
        assert_eq!(false, matches(&lo_dup_b, "/?tag=a&tag=c"));

        let lo_dup_both = location(&["tag:a", "tag:b"]);
        assert_eq!(true, matches(&lo_dup_both, "/?tag=a&tag=b"));
        assert_eq!(false, matches(&lo_dup_both, "/?tag=a&tag=c"));
    }

    #[test]
    fn test_match_query_percent_decoded_keys() {
        let location = |conditions: &[&str]| {
            Location::new(
                "lo",
                &LocationConf {
                    upstream: Some("charts".to_string()),
                    path: Some("/".to_string()),
                    match_query: Some(
                        conditions.iter().map(|c| c.to_string()).collect(),
                    ),
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let matches = |lo: &Location, uri: &str| {
            let req =
                RequestHeader::build("GET", uri.as_bytes(), None).unwrap();
            lo.match_conditions(&req)
        };

        // spellchecker:off
        // Presence rules match percent-decoded ASCII keys (`/?%64ebug`,
        // `/?%64ebug=1`) without double-decoding `%2564`.
        let lo_presence = location(&["debug"]);
        assert_eq!(true, matches(&lo_presence, "/?%64ebug"));
        assert_eq!(true, matches(&lo_presence, "/?%64ebug=1"));
        assert_eq!(true, matches(&lo_presence, "/?a=1&%64ebug"));
        assert_eq!(false, matches(&lo_presence, "/?%2564ebug"));
        assert_eq!(false, matches(&lo_presence, "/?%ZZebug"));

        // Exact rules match both percent-encoded keys and values.
        let lo_exact = location(&["debug:1"]);
        assert_eq!(true, matches(&lo_exact, "/?%64ebug=1"));
        assert_eq!(true, matches(&lo_exact, "/?%64ebug=%31"));
        assert_eq!(false, matches(&lo_exact, "/?%64ebug"));
        assert_eq!(false, matches(&lo_exact, "/?%64ebug=2"));

        let lo_empty = location(&["debug:"]);
        assert_eq!(true, matches(&lo_empty, "/?%64ebug"));
        assert_eq!(true, matches(&lo_empty, "/?%64ebug="));
        assert_eq!(false, matches(&lo_empty, "/?%64ebug=1"));

        // Raw encoded rule key continues to match literally only.
        let lo_raw_key = location(&["%64ebug:1"]);
        assert_eq!(true, matches(&lo_raw_key, "/?%64ebug=1"));
        assert_eq!(false, matches(&lo_raw_key, "/?debug=1"));

        // Duplicate encoded keys evaluate every segment.
        let lo_dup = location(&["tag:b"]);
        assert_eq!(true, matches(&lo_dup, "/?%74ag=a&%74ag=%62"));
        assert_eq!(false, matches(&lo_dup, "/?%74ag=a&tag=c"));

        // UTF-8 percent-encoded parameter names across presence and exact rules.
        let lo_utf8_presence = location(&["caf\u{e9}"]);
        assert_eq!(true, matches(&lo_utf8_presence, "/?caf%C3%A9"));
        assert_eq!(true, matches(&lo_utf8_presence, "/?caf%c3%a9=1"));
        assert_eq!(false, matches(&lo_utf8_presence, "/?caf%E9"));

        let lo_utf8_exact = location(&["caf\u{e9}:a+b"]);
        assert_eq!(true, matches(&lo_utf8_exact, "/?caf%C3%A9=a%2Bb"));
        assert_eq!(true, matches(&lo_utf8_exact, "/?caf%c3%a9=a+b"));
        assert_eq!(false, matches(&lo_utf8_exact, "/?caf%C3%A9=a%20b"));
        assert_eq!(false, matches(&lo_utf8_exact, "/?caf%C3%A9"));

        let lo_cjk_presence = location(&["参数"]);
        assert_eq!(true, matches(&lo_cjk_presence, "/?%E5%8F%82%E6%95%B0"));
        assert_eq!(true, matches(&lo_cjk_presence, "/?%E5%8F%82%E6%95%B0=1"));

        let lo_cjk_exact = location(&["参数:值"]);
        assert_eq!(
            true,
            matches(&lo_cjk_exact, "/?%E5%8F%82%E6%95%B0=%E5%80%BC")
        );
        assert_eq!(false, matches(&lo_cjk_exact, "/?%E5%8F%82%E6%95%B0=other"));
        // spellchecker:on
    }

    #[tokio::test]
    async fn test_match_headers_multiline_and_invalid() {
        let lo_b = Location::new(
            "lo_b",
            &LocationConf {
                upstream: Some("charts".to_string()),
                path: Some("/".to_string()),
                match_headers: Some(vec!["X-Tag:b".to_string()]),
                ..Default::default()
            },
        )
        .unwrap();
        let lo_both = Location::new(
            "lo_both",
            &LocationConf {
                upstream: Some("charts".to_string()),
                path: Some("/".to_string()),
                match_headers: Some(vec![
                    "x-tag:a".to_string(),
                    "x-tag:b".to_string(),
                ]),
                ..Default::default()
            },
        )
        .unwrap();
        let lo_miss = Location::new(
            "lo_miss",
            &LocationConf {
                upstream: Some("charts".to_string()),
                path: Some("/".to_string()),
                match_headers: Some(vec!["x-tag:c".to_string()]),
                ..Default::default()
            },
        )
        .unwrap();

        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.append_header("x-tag", "a").unwrap();
        req.append_header("x-tag", "b").unwrap();
        assert_eq!(true, lo_b.match_conditions(&req));
        assert_eq!(true, lo_both.match_conditions(&req));
        assert_eq!(false, lo_miss.match_conditions(&req));

        // Also test multi-line headers parsed from a raw HTTP/1 wire request.
        let raw = concat!(
            "GET / HTTP/1.1\r\n",
            "Host: example.com\r\n",
            "X-Tag: a\r\n",
            "X-Tag: b\r\n\r\n",
        );
        let mock_io = Builder::new().read(raw.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        assert_eq!(true, lo_b.match_conditions(session.req_header()));
        assert_eq!(true, lo_both.match_conditions(session.req_header()));
        assert_eq!(false, lo_miss.match_conditions(session.req_header()));

        // Illegal header names in `match_headers` are rejected at
        // `Location::new`.
        for bad in ["bad header:1", "X-Env=prod", ":val", "x\nfoo:1"] {
            let err = Location::new(
                "bad_hdr",
                &LocationConf {
                    upstream: Some("charts".to_string()),
                    match_headers: Some(vec![bad.to_string()]),
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert_eq!(
                true,
                matches!(err, Error::Invalid { .. }),
                "{bad:?}: {err}"
            );
        }
    }

    #[test]
    fn test_match_methods_predicate() {
        let read_only = Location::new(
            "read_only",
            &LocationConf {
                upstream: Some("charts".to_string()),
                path: Some("/v1".to_string()),
                match_methods: Some(vec![
                    "get".to_string(),
                    "HEAD".to_string(),
                    "purge".to_string(),
                ]),
                ..Default::default()
            },
        )
        .unwrap();

        let get_req = RequestHeader::build("GET", b"/v1", None).unwrap();
        let head_req = RequestHeader::build("HEAD", b"/v1", None).unwrap();
        let purge_upper = RequestHeader::build("PURGE", b"/v1", None).unwrap();
        let purge_lower =
            RequestHeader::build(b"purge".as_slice(), b"/v1", None).unwrap();
        let post_req = RequestHeader::build("POST", b"/v1", None).unwrap();
        let delete_req = RequestHeader::build("DELETE", b"/v1", None).unwrap();

        assert!(read_only.match_conditions(&get_req));
        assert!(read_only.match_conditions(&head_req));
        assert!(read_only.match_conditions(&purge_upper));
        assert!(read_only.match_conditions(&purge_lower));
        assert!(!read_only.match_conditions(&post_req));
        assert!(!read_only.match_conditions(&delete_req));

        let combined = Location::new(
            "combined",
            &LocationConf {
                upstream: Some("charts".to_string()),
                path: Some("/v1".to_string()),
                match_methods: Some(vec!["GET".to_string()]),
                match_headers: Some(vec!["x-canary:yes".to_string()]),
                match_query: Some(vec!["v:2".to_string()]),
                match_cookies: Some(vec!["beta".to_string()]),
                ..Default::default()
            },
        )
        .unwrap();

        let mut ok_req = RequestHeader::build("GET", b"/v1?v=2", None).unwrap();
        ok_req.insert_header("x-canary", "yes").unwrap();
        ok_req.insert_header("cookie", "beta=1").unwrap();
        assert!(combined.match_conditions(&ok_req));

        let mut wrong_method =
            RequestHeader::build("POST", b"/v1?v=2", None).unwrap();
        wrong_method.insert_header("x-canary", "yes").unwrap();
        wrong_method.insert_header("cookie", "beta=1").unwrap();
        assert!(!combined.match_conditions(&wrong_method));

        for bad in ["", "GET,HEAD", "GET HEAD"] {
            let err = Location::new(
                "bad",
                &LocationConf {
                    match_methods: Some(vec![bad.to_string()]),
                    ..Default::default()
                },
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("match_methods"), "{bad:?}: {err}");
        }
    }
}
