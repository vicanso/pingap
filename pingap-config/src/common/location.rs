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

use super::{Error, Hashable, Result, Validate, serialize_byte_size};
use crate::reference::is_reference;
use bytesize::ByteSize;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use url::Url;

/// Reports whether a single-token `rewrite` string contains an unescaped `$`
/// replacement expansion (`$$`, `${...}`, `$var`, `$0`..`$9`, or `$_var`)
/// rather than a regex `$` end-anchor or escaped `\$` literal.
pub fn has_rewrite_expansion(s: &str) -> bool {
    let mut escaped = false;
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '$'
            && let Some(&next) = chars.peek()
            && (next == '$'
                || next == '{'
                || next.is_ascii_alphanumeric()
                || next == '_')
        {
            return true;
        }
    }
    false
}

/// Parses `"<regex> <replacement>"` into `(pattern, replacement)` using the
/// same rules at config validation and location build time.
///
/// A single token holding an unescaped `$` expansion (`"/v1$1"`,
/// `"/${var}"`, `"/$$"`) rewrites the whole path via `"^(.*)$"`; a single
/// pattern token deletes its match; whitespace separates pattern and
/// replacement; three or more whitespace-separated tokens are rejected.
pub fn parse_rewrite_rule(
    value: &str,
) -> std::result::Result<(&str, &str), String> {
    let mut parts = value.split_whitespace();
    let (pattern, replacement) = match (parts.next(), parts.next()) {
        (Some(only), None) if has_rewrite_expansion(only) => ("^(.*)$", only),
        (Some(pattern), replacement) => (pattern, replacement.unwrap_or("")),
        (None, _) => (".*", ""),
    };
    if parts.next().is_some() {
        return Err(format!(
            "rewrite {value:?} is invalid, expected \"<regex> <replacement>\""
        ));
    }
    Ok((pattern, replacement))
}

impl Validate for LocationConf {
    fn validate(&self) -> Result<()> {
        self.validate_with_upstream(None)?;

        Ok(())
    }
}

/// Configuration for a location/route that handles incoming requests
#[derive(Debug, Default, Deserialize, Clone, Serialize, Hash)]
pub struct LocationConf {
    /// Name of the upstream service to proxy requests to
    pub upstream: Option<String>,

    /// The upstream a request goes to when the upstream has no backend to
    /// give it, or one it could not connect to and no retry is left: see
    /// the proxy's `upstream_peer`.
    pub fallback_upstream: Option<String>,

    /// URL path pattern to match requests against
    /// Can start with:
    /// - "=" for exact match
    /// - "~" for regex match
    /// - No prefix for prefix match
    pub path: Option<String>,

    /// Host/domain name to match requests against
    pub host: Option<String>,

    /// Optional HTTP methods (e.g. `["GET", "HEAD"]`, case-insensitive) that
    /// this location matches; unmatched methods fall through to lower-priority
    /// locations.
    pub match_methods: Option<Vec<String>>,
    /// Optional request match conditions ("name:value" for an exact value, or
    /// "name" for presence) on headers / query params / cookies respectively.
    /// The location matches only when path/host match AND every listed
    /// condition holds.
    pub match_headers: Option<Vec<String>>,
    pub match_query: Option<Vec<String>>,
    pub match_cookies: Option<Vec<String>>,

    /// Headers to set on proxied requests (overwrites existing)
    pub proxy_set_headers: Option<Vec<String>>,

    /// Headers to add to proxied requests (appends to existing)
    pub proxy_add_headers: Option<Vec<String>>,

    /// URL rewrite rule in format "pattern replacement"
    pub rewrite: Option<String>,

    /// Manual weight for location matching priority
    /// Higher weight = higher priority
    pub weight: Option<u16>,

    /// List of plugins to apply to requests matching this location
    pub plugins: Option<Vec<String>>,

    /// Maximum allowed size of request body
    #[serde(default, serialize_with = "serialize_byte_size")]
    pub client_max_body_size: Option<ByteSize>,

    /// Maximum number of concurrent requests being processed
    pub max_processing: Option<i32>,

    /// List of included configuration files
    pub includes: Option<Vec<String>>,

    /// Whether to enable gRPC-Web protocol support
    pub grpc_web: Option<bool>,

    /// Whether to enable reverse proxy headers
    pub enable_reverse_proxy_headers: Option<bool>,

    /// Maximum number of retries for failed connections
    pub max_retries: Option<u8>,

    /// Maximum window for retries
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub max_retry_window: Option<Duration>,

    /// Comma-separated upstream HTTP status codes (400..=599) on which an
    /// idempotent request is retried before response headers are sent downstream.
    pub retry_status_codes: Option<String>,

    /// Whether buffered non-idempotent requests (such as `POST`) may be
    /// retried on `retry_status_codes` or pre-header `error_while_proxy`
    /// errors while Pingora's retry buffer has not been truncated. Defaults
    /// to `false` when unset.
    pub retry_non_idempotent: Option<bool>,

    /// Whether a request may fail over once to `fallback_upstream` after
    /// primary upstream retries are exhausted on `retry_status_codes` or a
    /// pre-header `error_while_proxy` error. Defaults to `false` when unset.
    pub fallback_on_status: Option<bool>,

    /// Timeout for establishing a connection to the upstream, for the
    /// requests of this location, in place of the upstream's own.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub connection_timeout: Option<Duration>,

    /// Timeout for each read from the upstream, for the requests of this
    /// location, in place of the upstream's own.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub read_timeout: Option<Duration>,

    /// Timeout for each write to the upstream, for the requests of this
    /// location, in place of the upstream's own.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub write_timeout: Option<Duration>,

    /// Optional description/notes about this location
    pub remark: Option<String>,

    /// Whether to display this location as an application card in the service
    /// portal (`/api/portal` and Web Admin home page)
    pub portal_show: Option<bool>,

    /// Display name for this location in the service portal
    pub portal_name: Option<String>,

    /// Short description for this location in the service portal
    pub portal_description: Option<String>,

    /// Icon identifier or URL for this location in the service portal
    pub portal_icon: Option<String>,

    /// Explicit destination URL (`http://`, `https://`, or relative `/...`)
    /// opened from the service portal card
    pub portal_url: Option<String>,
}

impl LocationConf {
    /// Validates all concrete fields on an unexpanded location entry whose
    /// `includes` fragments may supply `upstream` or shared settings.
    pub fn validate_with_includes(&self) -> Result<()> {
        self.validate_with_upstream(None)
    }

    /// Validates the location configuration:
    /// 1. Validates that headers are properly formatted as "name: value"
    /// 2. Validates header names and values are valid HTTP headers
    /// 3. Validates upstream exists if specified
    /// 4. Validates rewrite pattern is valid regex if specified
    pub(super) fn validate_with_upstream(
        &self,
        upstream_names: Option<&[String]>,
    ) -> Result<()> {
        // A timeout of nothing is every request timing out: of the three
        // a location may set in place of its upstream's.
        for (name, timeout) in [
            ("connection_timeout", self.connection_timeout),
            ("read_timeout", self.read_timeout),
            ("write_timeout", self.write_timeout),
        ] {
            if timeout.is_some_and(|timeout| timeout.is_zero()) {
                return Err(Error::Invalid {
                    message: format!("{name} must be greater than zero"),
                });
            }
        }
        // The same parse the proxy applies when it builds the location, so
        // what validates here is what loads there.
        let validate = |headers: &Option<Vec<String>>| -> Result<()> {
            for header in headers.iter().flatten() {
                if is_reference(header) {
                    continue;
                }
                match pingap_core::convert_header(header) {
                    Ok(Some(_)) => {},
                    Ok(None) => {
                        return Err(Error::Invalid {
                            message: format!("header {header} is invalid"),
                        });
                    },
                    Err(err) => {
                        return Err(Error::Invalid {
                            message: format!(
                                "header {header} is invalid: {err}"
                            ),
                        });
                    },
                }
            }
            Ok(())
        };

        // Validate upstream exists if specified
        if let Some(upstream_names) = upstream_names {
            for upstream in [&self.upstream, &self.fallback_upstream] {
                let upstream = upstream.clone().unwrap_or_default();
                if !upstream.is_empty()
                    && !upstream.starts_with("$")
                    && !upstream_names.contains(&upstream)
                {
                    return Err(Error::Invalid {
                        message: format!("upstream({upstream}) is not found"),
                    });
                }
            }
            // Without an upstream every request would go to the "fallback",
            // which is the upstream then, by another name. Only said of the
            // whole configuration, where what a location includes from a
            // storage is a part of it: an entry saved on its own may have
            // its upstream there.
            if let Some(fallback) = self.fallback_upstream.as_deref()
                && !fallback.is_empty()
                && self.upstream.as_deref().is_none_or(str::is_empty)
            {
                return Err(Error::Invalid {
                    message: format!(
                        "fallback_upstream({fallback}) needs an upstream"
                    ),
                });
            }
        }
        // A fallback that is the upstream itself is no other place to go.
        if let Some(fallback) = self.fallback_upstream.as_deref()
            && !fallback.is_empty()
            && self.upstream.as_deref() == Some(fallback)
        {
            return Err(Error::Invalid {
                message: format!(
                    "fallback_upstream({fallback}) is the upstream itself"
                ),
            });
        }

        // Validate headers
        validate(&self.proxy_add_headers)?;
        validate(&self.proxy_set_headers)?;

        // Validate rewrite rule syntax and regex pattern
        if let Some(value) = &self.rewrite
            && !is_reference(value.trim())
        {
            let (pattern, _) = parse_rewrite_rule(value)
                .map_err(|message| Error::Invalid { message })?;
            let _ =
                Regex::new(pattern).map_err(|e| Error::Regex { source: e })?;
        }

        self.validate_retry_status_codes()?;
        self.validate_match_methods()?;
        self.validate_portal_url()?;

        Ok(())
    }

    fn validate_portal_url(&self) -> Result<()> {
        let Some(raw) = self.portal_url.as_deref() else {
            return Ok(());
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() || is_reference(trimmed) {
            return Ok(());
        }
        if trimmed.starts_with('/') {
            let valid = !trimmed.starts_with("//")
                && !trimmed
                    .chars()
                    .any(|ch| ch.is_control() || ch.is_whitespace());
            if valid {
                return Ok(());
            }
            return Err(Error::Invalid {
                message: "portal_url relative path must start with a single / and contain no whitespace"
                    .to_string(),
            });
        }
        let valid_url = Url::parse(trimmed).is_ok_and(|url| {
            matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some_and(|host| !host.is_empty())
        });
        if !valid_url {
            return Err(Error::Invalid {
                message: "portal_url must be an http:// or https:// URL or a relative path starting with /"
                    .to_string(),
            });
        }
        Ok(())
    }

    fn validate_match_methods(&self) -> Result<()> {
        let Some(methods) = self.match_methods.as_deref() else {
            return Ok(());
        };
        for entry in methods {
            let trimmed = entry.trim();
            if is_reference(trimmed) {
                continue;
            }
            let valid = !trimmed.is_empty()
                && !trimmed
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b == b',')
                && http::Method::from_bytes(trimmed.as_bytes()).is_ok();
            if !valid {
                return Err(Error::Invalid {
                    message: format!(
                        "match_methods {entry:?} is invalid HTTP method"
                    ),
                });
            }
        }
        Ok(())
    }

    fn validate_retry_status_codes(&self) -> Result<()> {
        let Some(codes) = self.retry_status_codes.as_deref() else {
            return Ok(());
        };
        if is_reference(codes.trim()) {
            return Ok(());
        }
        let mut count = 0usize;
        for token in codes.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            count += 1;
            let valid = token
                .parse::<u16>()
                .ok()
                .is_some_and(|code| (400..=599).contains(&code));
            if !valid {
                return Err(Error::Invalid {
                    message: format!(
                        "retry_status_codes {token:?} is invalid, expected HTTP status codes in 400..=599"
                    ),
                });
            }
        }
        if count == 0 {
            return Err(Error::Invalid {
                message: "retry_status_codes must not be empty".to_string(),
            });
        }
        Ok(())
    }

    /// Calculates the matching priority weight for this location
    /// Higher weight = higher priority
    /// Weight is based on:
    /// - Path match type (exact=1024, prefix=512, regex=256)
    /// - Path length (up to 64)
    /// - Host presence (+128)
    ///
    /// Returns either the manual weight if set, or calculated weight
    pub fn get_weight(&self) -> u16 {
        // Return manual weight if set
        if let Some(weight) = self.weight {
            return weight;
        }

        let mut weight: u16 = 0;
        let path = self.path.as_deref().unwrap_or_default();

        // Add weight based on path match type and length
        if path.len() > 1 {
            if path.starts_with('=') {
                weight += 1024; // Exact match
            } else if path.starts_with('~') {
                weight += 256; // Regex match
            } else {
                weight += 512; // Prefix match
            }
            weight += path.len().min(64) as u16;
        };
        // Add weight if host is specified
        if let Some(host) = &self.host {
            let exist_regex = host.split(',').any(|item| item.starts_with("~"));
            // exact host weight is 128
            // regexp host weight is host length
            if !exist_regex && !host.is_empty() {
                weight += 128;
            } else {
                weight += host.len() as u16;
            }
        }

        weight
    }

    /// Returns the number of active route-predicate dimensions (`0..=4`) across
    /// `match_methods`, `match_headers`, `match_query`, and `match_cookies`.
    pub fn predicate_count(&self) -> u8 {
        let has_items = |opt: Option<&[String]>| {
            opt.is_some_and(|items| {
                items.iter().any(|item| !item.trim().is_empty())
            })
        };
        u8::from(has_items(self.match_methods.as_deref()))
            + u8::from(has_items(self.match_headers.as_deref()))
            + u8::from(has_items(self.match_query.as_deref()))
            + u8::from(has_items(self.match_cookies.as_deref()))
    }

    /// Returns the `(weight, predicate_count)` priority key used when ordering
    /// a server's locations (higher sorts first).
    pub fn priority_key(&self) -> (u16, u8) {
        (self.get_weight(), self.predicate_count())
    }
}

impl Hashable for LocationConf {}

#[cfg(test)]
mod tests {
    use super::{LocationConf, Validate};
    use pretty_assertions::assert_eq;
    use std::time::Duration;

    #[test]
    fn test_location_conf() {
        let mut conf = LocationConf::default();
        let upstream_names = vec!["upstream1".to_string()];

        conf.upstream = Some("upstream2".to_string());
        let result = conf.validate_with_upstream(Some(&upstream_names));
        assert_eq!(true, result.is_err());
        assert_eq!(
            "Invalid error upstream(upstream2) is not found",
            result.expect_err("").to_string()
        );

        // The fallback is an upstream there is, and another one.
        let upstream_names = vec!["upstream1".to_string(), "spare".to_string()];
        conf.upstream = Some("upstream1".to_string());
        conf.fallback_upstream = Some("missing".to_string());
        assert_eq!(
            "Invalid error upstream(missing) is not found",
            conf.validate_with_upstream(Some(&upstream_names))
                .expect_err("")
                .to_string()
        );
        conf.fallback_upstream = Some("upstream1".to_string());
        assert_eq!(
            "Invalid error fallback_upstream(upstream1) is the upstream itself",
            conf.validate_with_upstream(Some(&upstream_names))
                .expect_err("")
                .to_string()
        );
        conf.fallback_upstream = Some("spare".to_string());
        assert_eq!(
            true,
            conf.validate_with_upstream(Some(&upstream_names)).is_ok()
        );
        conf.upstream = None;
        assert_eq!(
            "Invalid error fallback_upstream(spare) needs an upstream",
            conf.validate_with_upstream(Some(&upstream_names))
                .expect_err("")
                .to_string()
        );
        // An entry saved on its own, whose upstream may come with what it
        // includes, is not refused for it.
        assert_eq!(true, conf.validate_with_upstream(None).is_ok());
        conf.fallback_upstream = None;

        conf.upstream = Some("upstream1".to_string());
        conf.proxy_set_headers = Some(vec!["X-Request-Id".to_string()]);
        let result = conf.validate_with_upstream(Some(&upstream_names));
        assert_eq!(true, result.is_err());
        assert_eq!(
            "Invalid error header X-Request-Id is invalid",
            result.expect_err("").to_string()
        );

        conf.proxy_set_headers = Some(vec!["请求:响应".to_string()]);
        let result = conf.validate_with_upstream(Some(&upstream_names));
        assert_eq!(true, result.is_err());
        assert_eq!(
            "Invalid error header 请求:响应 is invalid: invalid header name: 请求 - invalid HTTP header name",
            result.expect_err("").to_string()
        );

        conf.proxy_set_headers = Some(vec!["X-Request-Id: abcd".to_string()]);
        let result = conf.validate_with_upstream(Some(&upstream_names));
        assert_eq!(true, result.is_ok());

        conf.rewrite = Some(r"foo(bar".to_string());
        let result = conf.validate_with_upstream(Some(&upstream_names));
        assert_eq!(true, result.is_err());
        assert_eq!(
            true,
            result
                .expect_err("")
                .to_string()
                .starts_with("Regex error regex parse error")
        );

        conf.rewrite = Some(r"^/api /".to_string());
        let result = conf.validate_with_upstream(Some(&upstream_names));
        assert_eq!(true, result.is_ok());

        for valid_rewrite in [
            "/t/${subd}",
            "/(v1$1",
            "/$$literal(1",
            "/$_var",
            "/+$",
            r"\.html$",
            "^/old$",
            r"\$1",
            "^/api/(.*)\t/v2/${subd}/$1",
            "^/a   /b",
            "  $ENV:PINGAP_REWRITE  ",
        ] {
            conf.rewrite = Some(valid_rewrite.to_string());
            assert_eq!(
                true,
                conf.validate_with_upstream(Some(&upstream_names)).is_ok(),
                "expected valid rewrite {valid_rewrite:?}"
            );
        }

        for invalid_regex_rewrite in ["foo(bar", "/t/{subd}", "^/api/( /v2/$1"]
        {
            conf.rewrite = Some(invalid_regex_rewrite.to_string());
            let err = conf
                .validate_with_upstream(Some(&upstream_names))
                .expect_err(invalid_regex_rewrite)
                .to_string();
            assert_eq!(
                true,
                err.starts_with("Regex error regex parse error"),
                "{invalid_regex_rewrite:?}: {err}"
            );
        }

        conf.rewrite = Some("^/a /b /c".to_string());
        assert_eq!(
            "Invalid error rewrite \"^/a /b /c\" is invalid, expected \"<regex> <replacement>\"",
            conf.validate_with_upstream(Some(&upstream_names))
                .expect_err("three-token rewrite")
                .to_string()
        );

        // The timeouts of a location, as they are written.
        let conf: LocationConf = toml::from_str(
            r#"
upstream = "upstream1"
connection_timeout = "2s"
read_timeout = "5m"
write_timeout = "1m"
"#,
        )
        .unwrap();
        assert_eq!(Some(Duration::from_secs(2)), conf.connection_timeout);
        assert_eq!(Some(Duration::from_secs(300)), conf.read_timeout);
        assert_eq!(Some(Duration::from_secs(60)), conf.write_timeout);
        assert_eq!(None, LocationConf::default().read_timeout);
        assert_eq!(
            true,
            conf.validate_with_upstream(Some(&upstream_names)).is_ok()
        );
        // Zero is not a timeout.
        for name in ["connection_timeout", "read_timeout", "write_timeout"] {
            let conf: LocationConf = toml::from_str(&format!(
                "upstream = \"upstream1\"\n{name} = \"0s\"\n"
            ))
            .unwrap();
            assert_eq!(
                format!("Invalid error {name} must be greater than zero"),
                conf.validate_with_upstream(Some(&upstream_names))
                    .expect_err("")
                    .to_string()
            );
        }

        // retry_status_codes: defaults to None, accepts 400..=599, rejects invalid/empty.
        assert_eq!(None, LocationConf::default().retry_status_codes);
        for ok_codes in ["502,503,504,429", " 400 , 599 ", "502, , 503"] {
            let loc: LocationConf = toml::from_str(&format!(
                "upstream = \"upstream1\"\nretry_status_codes = \"{ok_codes}\"\n"
            ))
            .unwrap();
            assert_eq!(
                true,
                loc.validate_with_upstream(Some(&upstream_names)).is_ok(),
                "{ok_codes}"
            );
        }
        for bad_codes in ["", "   ", ",,,", "200", "399", "600", "502,abc"] {
            let loc: LocationConf = toml::from_str(&format!(
                "upstream = \"upstream1\"\nretry_status_codes = \"{bad_codes}\"\n"
            ))
            .unwrap();
            let err = loc
                .validate_with_upstream(Some(&upstream_names))
                .expect_err(bad_codes)
                .to_string();
            assert!(err.contains("retry_status_codes"), "{bad_codes}: {err}");
        }
    }

    #[test]
    fn test_location_get_wegiht() {
        let mut conf = LocationConf {
            weight: Some(2048),
            ..Default::default()
        };

        assert_eq!(2048, conf.get_weight());

        conf.weight = None;
        conf.path = Some("=/api".to_string());
        assert_eq!(1029, conf.get_weight());

        conf.path = Some("~/api".to_string());
        assert_eq!(261, conf.get_weight());

        conf.path = Some("/api".to_string());
        assert_eq!(516, conf.get_weight());

        conf.path = None;
        conf.host = Some("github.com".to_string());
        assert_eq!(128, conf.get_weight());

        conf.host = Some("~github.com".to_string());
        assert_eq!(11, conf.get_weight());

        conf.host = Some("".to_string());
        assert_eq!(0, conf.get_weight());
    }

    #[test]
    fn test_location_match_methods_validation_and_priority_key() {
        let upstream_names = vec!["upstream1".to_string()];
        for ok in [
            vec![],
            vec!["GET".to_string(), "head".to_string(), "PURGE".to_string()],
        ] {
            let conf = LocationConf {
                upstream: Some("upstream1".to_string()),
                match_methods: Some(ok.clone()),
                ..Default::default()
            };
            assert!(
                conf.validate_with_upstream(Some(&upstream_names)).is_ok(),
                "{ok:?}"
            );
        }

        for bad in ["", "   ", "GET,POST", "GET POST", "G:T"] {
            let conf = LocationConf {
                upstream: Some("upstream1".to_string()),
                match_methods: Some(vec![bad.to_string()]),
                ..Default::default()
            };
            let err = conf
                .validate_with_upstream(Some(&upstream_names))
                .expect_err(bad)
                .to_string();
            assert!(err.contains("match_methods"), "{bad}: {err}");
        }

        let base = LocationConf {
            path: Some("/v1/items".to_string()),
            ..Default::default()
        };
        assert_eq!(0, base.predicate_count());
        assert_eq!((521, 0), base.priority_key());

        let with_methods = LocationConf {
            match_methods: Some(vec!["GET".to_string(), "HEAD".to_string()]),
            ..base.clone()
        };
        assert_eq!(1, with_methods.predicate_count());
        assert_eq!((521, 1), with_methods.priority_key());

        let with_all = LocationConf {
            match_headers: Some(vec!["x-canary:1".to_string()]),
            match_query: Some(vec!["v:2".to_string()]),
            match_cookies: Some(vec!["beta".to_string()]),
            ..with_methods
        };
        assert_eq!(4, with_all.predicate_count());
        assert_eq!((521, 4), with_all.priority_key());
    }

    #[test]
    fn test_location_portal_validation() {
        for url in [
            "http://127.0.0.1:8080/ui",
            "https://grafana.home.arpa/dashboards",
            "/",
            "/grafana?orgId=1",
            "$ENV:PORTAL_URL",
            "$FILE:/run/secrets/portal_url",
            "   ",
        ] {
            let conf = LocationConf {
                upstream: Some("u1".to_string()),
                portal_show: Some(true),
                portal_name: Some("Grafana".to_string()),
                portal_description: Some("Metrics dashboard".to_string()),
                portal_icon: Some("activity".to_string()),
                portal_url: Some(url.to_string()),
                ..Default::default()
            };
            assert_eq!(
                Ok(()),
                conf.validate().map_err(|e| e.to_string()),
                "{url}"
            );
        }

        for bad_url in [
            "javascript:alert(1)",
            "ftp://files.local/share",
            "//evil.example.com/phish",
            "http://",
            "https://",
            "app.local/ui",
            "/has space",
        ] {
            let conf = LocationConf {
                upstream: Some("u1".to_string()),
                portal_url: Some(bad_url.to_string()),
                ..Default::default()
            };
            let err = conf.validate().unwrap_err().to_string();
            assert!(err.contains("portal_url"), "{bad_url}: {err}");
        }
    }
}
