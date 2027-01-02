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

use super::{Error, RegexSnafu, Result};
use ahash::AHashMap;
use pingap_config::parse_rewrite_rule;
use pingap_core::canonical_path;
use regex::Regex;
use snafu::ResultExt;

/// A compiled URL rewrite rule with values precomputed at construction so the
/// per-request path (see [`super::Location::rewrite`]) avoids re-deriving them.
#[derive(Debug)]
pub(super) struct RegexRewrite {
    /// Regex matched against the request path.
    pub(super) re: Regex,
    /// Replacement string (may contain `$name` / `${name}` capture or variable
    /// references).
    value: String,
    /// Pattern is `.*` and replacement has no `$`: the whole path is replaced,
    /// no matching needed.
    match_all: bool,
    /// Regex declares named capture groups worth extracting into `variables`.
    pub(super) has_named_captures: bool,
    /// The replacement holds a `$`, so variable/capture expansion is needed.
    has_variables: bool,
}

/// Whether two rewritten targets, `path` or `path?query`, are the same
/// path to an upstream however it reads one, with the same query.
pub(super) fn same_path(a: &str, b: &str) -> bool {
    let split = |target| match str::split_once(target, '?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    let ((path_a, query_a), (path_b, query_b)) = (split(a), split(b));
    query_a == query_b && canonical_path(path_a) == canonical_path(path_b)
}

impl RegexRewrite {
    /// Applies the rule to `path`: the new path, and the groups of the
    /// match it was made from. `None` when the rule does not match.
    ///
    /// One pass over the path and one pass over the replacement template: the
    /// leftmost match builds the new path (what `Regex::replace` does) and
    /// keeps its groups, while request `variables` are resolved before regex
    /// captures and written verbatim so `$1` / `$9` / `${name}` inside a
    /// variable value are never re-expanded.
    pub(super) fn apply<'h>(
        &self,
        path: &'h str,
        variables: Option<&AHashMap<String, String>>,
    ) -> Option<(String, Option<regex::Captures<'h>>)> {
        if self.match_all {
            return Some((self.value.clone(), None));
        }
        let found = self.re.captures(path)?;
        let whole = found.get(0)?;
        let mut new_path = String::with_capacity(path.len() + self.value.len());
        new_path.push_str(&path[..whole.start()]);
        if self.has_variables {
            expand_replacement(&self.value, &found, variables, &mut new_path);
        } else {
            new_path.push_str(&self.value);
        }
        new_path.push_str(&path[whole.end()..]);
        Some((new_path, Some(found)))
    }

    /// Parses `"<regex> <replacement>"`. A lone replacement holding an
    /// unescaped expansion (`"/v1$1"`, `"/${var}"`, `"/$$"`) rewrites the
    /// whole path via `"^(.*)$"`; a lone pattern (including regex `$`
    /// end-anchors such as `"/+$"` or `"\\.html$"`) rewrites its match to
    /// nothing. The pattern must compile: a rewrite that did not used to be
    /// silently dropped, leaving the location proxying the original path.
    pub(super) fn new(value: &str) -> Result<Self> {
        let (pattern, replacement) = parse_rewrite_rule(value)
            .map_err(|message| Error::Invalid { message })?;
        let re = Regex::new(pattern).context(RegexSnafu { value: pattern })?;
        Ok(Self {
            match_all: re.as_str() == ".*" && !replacement.contains('$'),
            has_named_captures: re.capture_names().flatten().next().is_some(),
            has_variables: replacement.contains('$'),
            re,
            value: replacement.to_string(),
        })
    }
}

/// Appends a single `${name}` / `$name` reference to `dst`, checking request
/// `variables` first (written verbatim) before falling back to numeric or named
/// regex `captures`.
fn append_replacement_var(
    name: &str,
    captures: &regex::Captures<'_>,
    variables: Option<&AHashMap<String, String>>,
    dst: &mut String,
) {
    if name.is_empty() {
        return;
    }
    if let Some(value) = variables
        .filter(|vars| !vars.is_empty())
        .and_then(|vars| vars.get(name))
    {
        dst.push_str(value);
        return;
    }
    if let Ok(index) = name.parse::<usize>() {
        if let Some(matched) = captures.get(index) {
            dst.push_str(matched.as_str());
        }
        return;
    }
    if let Some(matched) = captures.name(name) {
        dst.push_str(matched.as_str());
    }
}

/// Expands a rewrite replacement template in a single pass.
///
/// Handles `$$` (literal `$`), `${name}`, and `$name` (ASCII alphanumeric or
/// `_`). Request `variables` are resolved before regex `captures` and written
/// verbatim without re-scanning, preventing `$1`/`${name}` injection from
/// client-controlled variable values.
fn expand_replacement(
    template: &str,
    captures: &regex::Captures<'_>,
    variables: Option<&AHashMap<String, String>>,
    dst: &mut String,
) {
    let mut rest = template;
    while let Some(pos) = rest.find('$') {
        dst.push_str(&rest[..pos]);
        rest = &rest[pos..];
        let bytes = rest.as_bytes();
        match bytes.get(1) {
            Some(b'$') => {
                dst.push('$');
                rest = &rest[2..];
            },
            Some(b'{') => {
                if let Some(close) = rest[2..].find('}') {
                    let name = &rest[2..2 + close];
                    rest = &rest[2 + close + 1..];
                    append_replacement_var(name, captures, variables, dst);
                } else {
                    dst.push('$');
                    rest = &rest[1..];
                }
            },
            Some(_) => {
                let end = 1 + bytes[1..]
                    .iter()
                    .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
                    .count();
                if end == 1 {
                    dst.push('$');
                    rest = &rest[1..];
                } else {
                    let name = &rest[1..end];
                    rest = &rest[end..];
                    append_replacement_var(name, captures, variables, dst);
                }
            },
            None => {
                dst.push('$');
                rest = "";
            },
        }
    }
    dst.push_str(rest);
}

#[cfg(test)]
mod tests {
    use super::super::Location;
    use super::*;
    use pingap_config::LocationConf;
    use pingap_core::{LocationInstance, normalize_path};
    use pingora::http::RequestHeader;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_rewrite_path() {
        let upstream_name = "charts";

        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some(upstream_name.to_string()),
                rewrite: Some("^/users/(?<upstream>.*?)/(.*)$ /$2".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let mut req_header =
            RequestHeader::build("GET", b"/users/rest/me?abc=1", None).unwrap();
        let mut variables = None;
        let matched = lo.rewrite(&mut req_header, &mut variables).unwrap();
        assert_eq!(true, matched);
        assert_eq!(r#"Some({"upstream": "rest"})"#, format!("{:?}", variables));
        assert_eq!("/me?abc=1", req_header.uri.to_string());

        let mut req_header =
            RequestHeader::build("GET", b"/api/me?abc=1", None).unwrap();
        let mut variables = None;
        let matched = lo.rewrite(&mut req_header, &mut variables).unwrap();
        assert_eq!(false, matched);
        assert_eq!(None, variables);
        assert_eq!("/api/me?abc=1", req_header.uri.to_string());
    }

    /// Regression: a rewrite replaced the whole uri with the new path. An
    /// HTTP/2 request has its host there, so the host was gone afterwards:
    /// for the upstream, and for the cache key.
    /// Regression: the rule was matched against the path as it was sent,
    /// while the location had been chosen by the normalized one. An
    /// encoded or roundabout spelling reached the location and went past
    /// its rewrite: with a rule that puts a prefix in front, the upstream
    /// got the path without the prefix, or with a `..` that left it again.
    #[test]
    fn test_rewrite_works_on_the_path_the_location_matched() {
        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some("charts".to_string()),
                path: Some("/users".to_string()),
                rewrite: Some("^/users/(.*)$ /acme/$1".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let rewritten = |path: &str| {
            let mut header =
                RequestHeader::build("GET", path.as_bytes(), None).unwrap();
            // only what the location matches gets here
            assert_eq!(
                true,
                lo.match_host_path("", &normalize_path(header.uri.path())).0,
                "{path}"
            );
            lo.rewrite(&mut header, &mut None).unwrap();
            header.uri.to_string()
        };
        assert_eq!("/acme/x?a=1", rewritten("/users/x?a=1"));
        // Spelled another way, it is still under the prefix.
        assert_eq!("/acme/x", rewritten("/%75sers/x"));
        assert_eq!("/acme/x", rewritten("//users/./x"));
        assert_eq!("/acme/y", rewritten("/users/../users/y"));
        assert_eq!("/acme/y", rewritten("/users/a/%2e%2e/y"));
        assert_eq!("/acme/y", rewritten("/users;v=1/y"));
        assert_eq!("/acme/x", rewritten("/users%2Fx"));
        assert_eq!("/acme/x", rewritten("/\\users\\x"));
        // A `..` that only shows once `%2F` or `%5C` is read as a
        // separator, or once the parameters of a segment are dropped.
        assert_eq!("/acme/y", rewritten("/users/x%2F..%2Fy"));
        assert_eq!("/acme/y", rewritten("/users/x%5c..%5cy"));
        assert_eq!("/acme/y", rewritten("/users/x/..;a=1/y"));
        assert_eq!("/acme/secret", rewritten("/users/a%2Fb/../../secret"));
        // What has to stay encoded is encoded in what is sent on, and a
        // `?` that was part of the path is not the start of a query.
        assert_eq!("/acme/a%20b", rewritten("/users/a%20b"));
        assert_eq!("/acme/a%3fb?q=1", rewritten("/users/a%3fb?q=1"));
        assert_eq!("/acme/100%25", rewritten("/users/100%25"));
        assert_eq!("/acme/a%20b", rewritten("/%75sers/a%20b"));
        assert_eq!("/acme/a%3Fb?q=1", rewritten("/%75sers/a%3fb?q=1"));
    }

    /// Regression of the fix above: every request the rule matched was
    /// rewritten from the normalized path, which is the path with less in
    /// it. `group%2Fproject` reached the upstream as two segments, a
    /// `;jsessionid` was gone, `https://` in a path had one slash.
    /// A path that hides no `..` is rewritten as it was sent.
    #[test]
    fn test_rewrite_keeps_the_path_as_sent() {
        let location = |rewrite: &str| {
            Location::new(
                "lo",
                &LocationConf {
                    upstream: Some("charts".to_string()),
                    rewrite: Some(rewrite.to_string()),
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let rewritten = |lo: &Location, path: &str| {
            let mut header =
                RequestHeader::build("GET", path.as_bytes(), None).unwrap();
            lo.rewrite(&mut header, &mut None).unwrap();
            header.uri.to_string()
        };

        let strip = location("^/gitlab/(.*)$ /$1");
        for (path, expected) in [
            (
                "/gitlab/api/v4/projects/group%2Fproject",
                "/api/v4/projects/group%2Fproject",
            ),
            ("/gitlab/@scope%2fname", "/@scope%2fname"),
            (
                "/gitlab/login;jsessionid=ABC?next=1",
                "/login;jsessionid=ABC?next=1",
            ),
            ("/gitlab/report%3Bfinal.pdf", "/report%3Bfinal.pdf"),
            (
                "/gitlab/img/https://cdn.example/a.png",
                "/img/https://cdn.example/a.png",
            ),
            ("/gitlab/caf%c3%a9", "/caf%c3%a9"), // spellchecker:disable-line
            // Not when the prefix is spelled so that only the other
            // reading finds it, or when a `..` is in it.
            ("/%67itlab/group%2Fproject", "/group/project"),
            ("/gitlab/a/../group%2Fproject", "/group/project"),
        ] {
            assert_eq!(expected, rewritten(&strip, path), "{path}");
        }

        // A rule written for the spelling itself still finds it.
        let slashes = location("^/files/(.*)%2F(.*)$ /files/$1/$2");
        assert_eq!("/files/a/b", rewritten(&slashes, "/files/a%2Fb"));
        let session = location(";jsessionid=[^/?]*");
        assert_eq!(
            "/app/login?next=1",
            rewritten(&session, "/app/login;jsessionid=ABC?next=1")
        );

        // The two readings of the path give two results: the one of the
        // reading the location was chosen by is sent.
        let split = location("^/users/([^/]+)/(.*)$ /acme/$2?u=$1");
        assert_eq!("/acme/c?u=a", rewritten(&split, "/users/a/c"));
        assert_eq!("/acme/b/c?u=a", rewritten(&split, "/users/a%2Fb/c"));
    }

    /// Regression: a rule whose result is no path was logged, and the
    /// request sent on with the path it came with - past the rewrite.
    #[test]
    fn test_rewrite_that_gives_no_path_fails_the_request() {
        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some("charts".to_string()),
                rewrite: Some("^/bad/(.*)$ /a\u{7f}b/$1".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let mut header = RequestHeader::build("GET", b"/bad/x", None).unwrap();
        let err = lo.rewrite(&mut header, &mut None).unwrap_err();
        assert_eq!(
            true,
            matches!(err.etype(), pingora::ErrorType::HTTPStatus(500)),
            "{err}"
        );
        assert_eq!("/bad/x", header.uri.path());
        // The rule does not apply: nothing happens.
        let mut header = RequestHeader::build("GET", b"/good/x", None).unwrap();
        assert_eq!(false, lo.rewrite(&mut header, &mut None).unwrap());
    }

    #[test]
    fn test_rewrite_keeps_the_authority() {
        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some("up".to_string()),
                rewrite: Some("^/api/(.*) /$1".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let mut variables = None;

        let mut h2 = RequestHeader::build("GET", b"/", None).unwrap();
        h2.set_uri(http::Uri::from_static("https://a.test/api/me?abc=1"));
        assert_eq!(true, lo.rewrite(&mut h2, &mut variables).unwrap());
        assert_eq!("https://a.test/me?abc=1", h2.uri.to_string());

        let mut h1 =
            RequestHeader::build("GET", b"/api/me?abc=1", None).unwrap();
        assert_eq!(true, lo.rewrite(&mut h1, &mut variables).unwrap());
        assert_eq!("/me?abc=1", h1.uri.to_string());
    }

    /// Regression: a replacement with a query of its own got the request's
    /// query after a second `?`.
    #[test]
    fn test_rewrite_to_a_path_with_query() {
        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some("up".to_string()),
                rewrite: Some("^/old/(.*) /search?from=old&q=$1".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let rewritten = |path: &str| {
            let mut header =
                RequestHeader::build("GET", path.as_bytes(), None).unwrap();
            assert_eq!(
                true,
                lo.rewrite(&mut header, &mut None).unwrap(),
                "{path}"
            );
            header.uri.to_string()
        };
        assert_eq!("/search?from=old&q=a", rewritten("/old/a"));
        assert_eq!("/search?from=old&q=a&page=2", rewritten("/old/a?page=2"));
        assert_eq!("/search?from=old&q=a", rewritten("/old/a?"));
    }

    /// `$name` in the replacement takes the request variable of that name
    /// (a host capture, a plugin's); `$1` and regex groups are untouched.
    #[test]
    fn test_rewrite_with_variables() {
        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some("charts".to_string()),
                host: Some("~(?<tenant>.+)\\.example\\.com".to_string()),
                rewrite: Some("^/users/(.*)$ /$tenant/$1".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let (matched, mut variables) =
            lo.match_host_path("acme.example.com", "/users/me");
        assert_eq!(true, matched);
        let mut req_header =
            RequestHeader::build("GET", b"/users/me?x=1", None).unwrap();
        assert_eq!(true, lo.rewrite(&mut req_header, &mut variables).unwrap());
        assert_eq!("/acme/me?x=1", req_header.uri.to_string());

        // Without variables the `$tenant` is left to the regex, which knows
        // no such group and expands it to nothing.
        let mut req_header =
            RequestHeader::build("GET", b"/users/me", None).unwrap();
        assert_eq!(true, lo.rewrite(&mut req_header, &mut None).unwrap());
        assert_eq!("//me", req_header.uri.to_string());

        // A request that does not match the pattern is left alone.
        let mut req_header =
            RequestHeader::build("GET", b"/other?x=1", None).unwrap();
        let mut variables =
            Some(AHashMap::from([("tenant".to_string(), "acme".to_string())]));
        assert_eq!(false, lo.rewrite(&mut req_header, &mut variables).unwrap());
        assert_eq!("/other?x=1", req_header.uri.to_string());
    }

    #[test]
    fn test_expand_replacement_single_pass() {
        let re = Regex::new("^/users/(.*)$").unwrap();
        let captures = re.captures("/users/me").unwrap();
        let vars = AHashMap::from([
            ("tenant".to_string(), "acme".to_string()),
            ("v".to_string(), "2".to_string()),
            ("injected".to_string(), "$1/$9/${1}".to_string()),
        ]);
        let expand = |template: &str| {
            let mut out = String::new();
            expand_replacement(template, &captures, Some(&vars), &mut out);
            out
        };
        assert_eq!("/acme/me", expand("/$tenant/$1"));
        assert_eq!("/acme/me", expand("/${tenant}/${1}"));
        assert_eq!("/api/v2/2", expand("/api/v$v/$v"));
        // a name that is only a prefix of a longer identifier is not it
        assert_eq!("//", expand("/$tenants/"));
        assert_eq!("/me/$", expand("/$1/$$"));
        assert_eq!("/$tenant", expand("/$$tenant"));
        assert_eq!("/$acme", expand("/$$$tenant"));
        assert_eq!("acme", expand("$tenant"));
        assert_eq!("$", expand("$"));
        assert_eq!("$/foo", expand("$/foo"));
        assert_eq!("${unclosed/me", expand("${unclosed/$1"));
        // `$1`, `$9`, `${1}` inside a variable are written verbatim
        assert_eq!("/$1/$9/${1}/me", expand("/$injected/$1"));
        assert_eq!("/$1/$9/${1}/me", expand("/${injected}/$1"));
    }

    #[test]
    fn test_rewrite_prevents_capture_re_expansion() {
        // Variable captured from the request path containing `$1` / `$9`.
        let lo = Location::new(
            "lo_path_var",
            &LocationConf {
                upstream: Some("charts".to_string()),
                path: Some("~^/t/(?<tenant>[^/]+)/(.*)$".to_string()),
                rewrite: Some("^/t/[^/]+/(.*)$ /$tenant/$1".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        for (input, expected) in [
            ("/t/$1/secret", "/$1/secret"),
            ("/t/$9/secret", "/$9/secret"),
            ("/t/acme$1/secret", "/acme$1/secret"),
        ] {
            let (matched, mut variables) = lo.match_host_path("", input);
            assert_eq!(true, matched, "{input}");
            let mut req_header =
                RequestHeader::build("GET", input.as_bytes(), None).unwrap();
            assert_eq!(
                true,
                lo.rewrite(&mut req_header, &mut variables).unwrap(),
                "{input}"
            );
            assert_eq!(expected, req_header.uri.to_string(), "{input}");
        }

        // Variable captured from host or braced `${tenant}` template.
        let lo_host = Location::new(
            "lo_host_var",
            &LocationConf {
                upstream: Some("charts".to_string()),
                host: Some("~(?<tenant>[^.]+)\\.example\\.com".to_string()),
                rewrite: Some("^/users/(.*)$ /${tenant}/$1".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let (matched, mut variables) =
            lo_host.match_host_path("$1.example.com", "/users/secret");
        assert_eq!(true, matched);
        let mut req_header =
            RequestHeader::build("GET", b"/users/secret", None).unwrap();
        assert_eq!(
            true,
            lo_host.rewrite(&mut req_header, &mut variables).unwrap()
        );
        assert_eq!("/$1/secret", req_header.uri.to_string());

        // Variable holding `${1}` must never expand to capture group 1 either.
        let mut variables =
            Some(AHashMap::from([("tenant".to_string(), "${1}".to_string())]));
        let mut req_header =
            RequestHeader::build("GET", b"/users/secret", None).unwrap();
        assert_eq!(
            true,
            lo_host.rewrite(&mut req_header, &mut variables).unwrap()
        );
        assert_eq!("/${1}/secret", req_header.uri.to_string());
    }

    #[test]
    fn test_rewrite_shorthand_and_match_all_with_captures() {
        // Lone `$`-containing replacement uses `^(.*)$` and expands `$1`.
        let lo = Location::new(
            "lo_shorthand",
            &LocationConf {
                upstream: Some("charts".to_string()),
                rewrite: Some("/$1".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let mut req_header =
            RequestHeader::build("GET", b"/users/me?a=1", None).unwrap();
        assert_eq!(true, lo.rewrite(&mut req_header, &mut None).unwrap());
        assert_eq!("//users/me?a=1", req_header.uri.to_string());

        let lo_prefix = Location::new(
            "lo_prefix_shorthand",
            &LocationConf {
                upstream: Some("charts".to_string()),
                rewrite: Some("/v1$1".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let mut req_header =
            RequestHeader::build("GET", b"/users/me?a=1", None).unwrap();
        assert_eq!(
            true,
            lo_prefix.rewrite(&mut req_header, &mut None).unwrap()
        );
        assert_eq!("/v1/users/me?a=1", req_header.uri.to_string());

        // `.* /prefix$0` must not set `match_all` so `$0` expands against path.
        let lo_dotstar_cap = Location::new(
            "lo_dotstar_cap",
            &LocationConf {
                upstream: Some("charts".to_string()),
                rewrite: Some(".* /prefix$0".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let mut req_header =
            RequestHeader::build("GET", b"/users/me?a=1", None).unwrap();
        assert_eq!(
            true,
            lo_dotstar_cap.rewrite(&mut req_header, &mut None).unwrap()
        );
        assert_eq!("/prefix/users/me?a=1", req_header.uri.to_string());

        // Literal `.* /static` keeps `match_all = true`.
        let lo_static = Location::new(
            "lo_static",
            &LocationConf {
                upstream: Some("charts".to_string()),
                rewrite: Some(".* /static".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let mut req_header =
            RequestHeader::build("GET", b"/anything", None).unwrap();
        assert_eq!(
            true,
            lo_static.rewrite(&mut req_header, &mut None).unwrap()
        );
        assert_eq!("/static", req_header.uri.to_string());
    }

    #[test]
    fn test_rewrite_single_token_anchors_and_expansions() {
        let rewrite_with =
            |rule: &str, uri: &str, vars: Option<AHashMap<String, String>>| {
                use pingap_config::Validate;

                let conf = LocationConf {
                    upstream: Some("charts".to_string()),
                    rewrite: Some(rule.to_string()),
                    ..Default::default()
                };
                conf.validate().unwrap();
                let lo = Location::new("lo", &conf).unwrap();
                let mut req_header =
                    RequestHeader::build("GET", uri.as_bytes(), None).unwrap();
                let mut vars = vars;
                let changed = lo.rewrite(&mut req_header, &mut vars).unwrap();
                (changed, req_header.uri.to_string())
            };

        // End-anchors `$` in single-token rules compile as deletion regexes.
        assert_eq!(
            (true, "/foo".to_string()),
            rewrite_with("/+$", "/foo///", None)
        );
        assert_eq!(
            (false, "/foo///bar".to_string()),
            rewrite_with("/+$", "/foo///bar", None)
        );
        assert_eq!(
            (true, "/index".to_string()),
            rewrite_with("\\.html$", "/index.html", None)
        );
        assert_eq!(
            (false, "/index.html/sub".to_string()),
            rewrite_with("\\.html$", "/index.html/sub", None)
        );
        assert_eq!(
            (true, "/index".to_string()),
            rewrite_with("(?:\\.htm$|\\.html$)", "/index.htm", None)
        );
        assert_eq!(
            (true, "/index".to_string()),
            rewrite_with("(?:\\.htm$|\\.html$)", "/index.html", None)
        );
        assert_eq!(
            (false, "/index.html.bak".to_string()),
            rewrite_with("(?:\\.htm$|\\.html$)", "/index.html.bak", None)
        );

        // `^/old$` compiles as `(^/old$, "")`, not `("^(.*)$", "^/old$")`.
        let anchored = RegexRewrite::new("^/old$").unwrap();
        assert_eq!("^/old$", anchored.re.as_str());
        assert_eq!("", anchored.value);
        assert_eq!(
            Some("".to_string()),
            anchored.apply("/old", None).map(|(p, _)| p)
        );
        assert_eq!(None, anchored.apply("/old/sub", None).map(|(p, _)| p));
        assert_eq!(
            (false, "/old/sub".to_string()),
            rewrite_with("^/old$", "/old/sub", None)
        );

        // Escaped `\$1` is a literal regex match deleted by `(r"\$1", "")`,
        // while `\\$1` (escaped backslash) keeps `$1` as an expansion.
        use pingap_config::has_rewrite_expansion;
        assert_eq!(false, has_rewrite_expansion("\\$1"));
        assert_eq!(false, has_rewrite_expansion("\\\\$"));
        assert_eq!(true, has_rewrite_expansion("\\\\$1"));
        assert_eq!(true, has_rewrite_expansion("/$_var"));
        assert_eq!(
            (true, "/price//item".to_string()),
            rewrite_with("\\$1", "/price/$1/item", None)
        );

        // Unescaped expansions compile as `("^(.*)$", only)`.
        assert_eq!(
            (true, "/v1/users/me?a=1".to_string()),
            rewrite_with("/v1$1", "/users/me?a=1", None)
        );
        let vars =
            Some(AHashMap::from([("prefix".to_string(), "v2".to_string())]));
        assert_eq!(
            (true, "/v2?a=1".to_string()),
            rewrite_with("/${prefix}", "/users/me?a=1", vars.clone())
        );
        assert_eq!(
            (true, "/(v1/users/me?a=1".to_string()),
            rewrite_with("/(v1$1", "/users/me?a=1", None)
        );
        assert_eq!(
            (true, "/v2/v2/items?a=1".to_string()),
            rewrite_with(
                "^/api/(.*)\t/v2/${prefix}/$1",
                "/api/items?a=1",
                vars
            )
        );
        assert_eq!(
            (true, "/$literal?a=1".to_string()),
            rewrite_with("/$$literal", "/users/me?a=1", None)
        );
    }

    /// A rewrite that does not parse is an error, not a silently ignored
    /// rule.
    #[test]
    fn test_invalid_rewrite_is_rejected() {
        let build = |rewrite: &str| {
            Location::new(
                "lo",
                &LocationConf {
                    upstream: Some("charts".to_string()),
                    rewrite: Some(rewrite.to_string()),
                    ..Default::default()
                },
            )
            .err()
            .map(|e| e.to_string())
        };
        assert_eq!(
            Some("Regex value: ^/users/(, regex parse error:\n    ^/users/(\n            ^\nerror: unclosed group".to_string()),
            build("^/users/( /")
        );
        assert_eq!(
            Some("Invalid error rewrite \"^/a /b /c\" is invalid, expected \"<regex> <replacement>\"".to_string()),
            build("^/a /b /c")
        );
        // whitespace runs and a blank rule are fine
        assert_eq!(None, build("^/a   /b"));
        assert_eq!(None, build("  "));
    }

    /// A rule whose output equals the input is no rewrite: nothing is set
    /// and no captures are harvested, as before the single-pass version.
    #[test]
    fn test_rewrite_unchanged_path() {
        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some("charts".to_string()),
                rewrite: Some(
                    "^/(?<first>[a-z]+)/(.*)$ /$first/$2".to_string(),
                ),
                ..Default::default()
            },
        )
        .unwrap();
        let mut req_header =
            RequestHeader::build("GET", b"/users/me?x=1", None).unwrap();
        let mut variables = None;
        assert_eq!(false, lo.rewrite(&mut req_header, &mut variables).unwrap());
        assert_eq!(None, variables);
        assert_eq!("/users/me?x=1", req_header.uri.to_string());

        // `$$` is a literal dollar, `$0` the whole match.
        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some("charts".to_string()),
                rewrite: Some("^/old(/.*)$ /new$$$1".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let mut req_header =
            RequestHeader::build("GET", b"/old/a", None).unwrap();
        assert_eq!(true, lo.rewrite(&mut req_header, &mut None).unwrap());
        assert_eq!("/new$/a", req_header.uri.to_string());
    }

    #[test]
    fn test_rewrite_path_without_named_captures() {
        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some("charts".to_string()),
                rewrite: Some("^/old/(.*)$ /new/$1".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let mut req_header =
            RequestHeader::build("GET", b"/old/thing?x=1", None).unwrap();
        let mut variables = None;
        let matched = lo.rewrite(&mut req_header, &mut variables).unwrap();
        assert_eq!(true, matched);
        // No named groups -> the second regex pass is skipped, no variables.
        assert_eq!(None, variables);
        assert_eq!("/new/thing?x=1", req_header.uri.to_string());
    }
}
