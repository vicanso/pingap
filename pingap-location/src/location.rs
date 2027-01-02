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

use ahash::AHashMap;
use arc_swap::ArcSwapOption;
use http::HeaderName;
use http::HeaderValue;
use pingap_config::{Hashable, LocationConf};
use pingap_core::new_internal_error;
use pingap_core::{
    HttpHeader, canonical_path, convert_headers, has_dot_segments,
    resolve_static_header_value, set_path_and_query,
};
use pingap_core::{
    LocationInstance, MissingPlugin, NamedPlugin, PluginChainFlags,
    PluginProvider,
};
use pingora::http::RequestHeader;
use pingora::upstreams::peer::PeerOptions;
use snafu::Snafu;
use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::time::Duration;
use tracing::{debug, error};

mod rewrite;
mod selectors;

pub use selectors::HostIndexEntry;
pub(crate) use selectors::host_matches_suffix;

use rewrite::{RegexRewrite, same_path};
use selectors::{
    HostSelector, PathSelector, condition_met, header_condition_met,
    parse_header_conditions, parse_match_conditions, parse_match_methods,
    query_condition_met,
};

const LOG_TARGET: &str = "pingap::location";

pub type Locations = AHashMap<String, Arc<Location>>;

// Error enum for various location-related errors
#[derive(Debug, Snafu)]
pub enum Error {
    #[snafu(display("Invalid error {message}"))]
    Invalid { message: String },
    #[snafu(display("Regex value: {value}, {source}"))]
    Regex { value: String, source: regex::Error },
    #[snafu(display("Too Many Requests, max:{max}"))]
    TooManyRequest { max: i32 },
    #[snafu(display("Request Entity Too Large, max:{max}"))]
    BodyTooLarge { max: usize },
}
type Result<T, E = Error> = std::result::Result<T, E>;

/// Request counters for one [`Location`], isolated onto their own cache line
/// so per-request atomic increments/decrements do not false-share with
/// read-only routing and config fields.
#[repr(align(128))]
#[derive(Debug, Default)]
struct LocationCounters {
    /// Total number of requests accepted by this location
    /// Used for metrics and monitoring
    accepted: AtomicU64,
    /// Number of requests currently being processed
    /// Used for concurrency control
    processing: AtomicI32,
}

pub struct LocationStats {
    pub processing: i32,
    pub accepted: u64,
}

// proxy_set_header X-Real-IP $remote_addr;
// proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
// proxy_set_header X-Forwarded-Proto $scheme;
// proxy_set_header X-Forwarded-Host $host;
// proxy_set_header X-Forwarded-Port $server_port;
//
// As nginx has them, and by the same variables: each is what this
// connection has. Behind a proxy that is trusted, the address, scheme and
// port of the client are in `$client_ip`, `$forwarded_proto` and
// `$forwarded_port`, for a location to set with `proxy_set_headers` - as
// they are set by hand in an nginx behind a load balancer.
static DEFAULT_PROXY_SET_HEADERS: [HttpHeader; 5] = [
    (
        HeaderName::from_static("x-real-ip"),
        HeaderValue::from_static("$remote_addr"),
    ),
    (
        HeaderName::from_static("x-forwarded-for"),
        HeaderValue::from_static("$proxy_add_x_forwarded_for"),
    ),
    (
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static("$scheme"),
    ),
    (
        HeaderName::from_static("x-forwarded-host"),
        HeaderValue::from_static("$host"),
    ),
    (
        HeaderName::from_static("x-forwarded-port"),
        HeaderValue::from_static("$server_port"),
    ),
];

/// The plugin instances a location's names resolved to, stamped with the
/// provider version they came from.
struct ResolvedPlugins {
    version: u64,
    plugins: Arc<[NamedPlugin]>,
    flags: PluginChainFlags,
}

/// Resolved plugins paired with their precomputed capability flags.
#[derive(Clone)]
pub struct ResolvedPluginChain {
    /// Ordered plugin instances resolved for the location.
    pub plugins: Arc<[NamedPlugin]>,
    /// Precomputed step and response-hook capability flags.
    pub flags: PluginChainFlags,
}

impl std::fmt::Debug for ResolvedPluginChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> =
            self.plugins.iter().map(|(name, _)| name.as_ref()).collect();
        f.debug_struct("ResolvedPluginChain")
            .field("plugins", &names)
            .field("flags", &self.flags)
            .finish()
    }
}

impl std::fmt::Debug for ResolvedPlugins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> =
            self.plugins.iter().map(|(name, _)| name.as_ref()).collect();
        f.debug_struct("ResolvedPlugins")
            .field("version", &self.version)
            .field("plugins", &names)
            .field("flags", &self.flags)
            .finish()
    }
}

/// Location represents a routing configuration for handling HTTP requests.
/// It defines rules for matching requests based on paths and hosts, and specifies
/// how these requests should be processed and proxied.
#[derive(Debug)]
pub struct Location {
    /// Unique identifier for this location configuration
    pub name: Arc<str>,

    /// Hash key used for configuration versioning and change detection
    pub key: String,

    /// Target upstream server where requests will be proxied to
    upstream: String,

    /// Where a request goes that the upstream cannot take: see
    /// [`LocationInstance::fallback_upstream`].
    fallback_upstream: String,

    /// Compiled path matching rules (regex, prefix, exact or any)
    path_selector: PathSelector,

    /// List of host patterns to match against request Host header
    /// Empty list means match all hosts
    hosts: Vec<HostSelector>,

    /// Optional HTTP-method match predicate (empty matches all methods).
    method_conditions: Vec<http::Method>,

    /// Optional request-header match conditions. A location matches only when
    /// every condition holds: a `(name, Some(value))` requires that exact
    /// header value, a `(name, None)` requires the header to be present. Empty
    /// (the common case) always matches, so non-conditional locations pay
    /// nothing. Covers headers, query params and cookies.
    header_conditions: Vec<(HeaderName, Option<String>)>,
    query_conditions: Vec<(String, Option<String>)>,
    cookie_conditions: Vec<(String, Option<String>)>,

    /// Optional URL rewriting rule consisting of:
    /// - regex pattern to match against request path
    /// - replacement string with optional capture group references
    reg_rewrite: Option<RegexRewrite>,

    /// Headers to set or append on proxied requests
    pub headers: Option<Vec<(HeaderName, HeaderValue, bool)>>,

    /// Additional headers to append to proxied requests
    /// These are added without removing existing headers
    // pub proxy_add_headers: Option<Vec<HttpHeader>>,

    /// Headers to set on proxied requests
    /// These override any existing headers with the same name
    // pub proxy_set_headers: Option<Vec<HttpHeader>>,

    /// Ordered list of plugin names to execute during request/response processing
    pub plugins: Option<Vec<Arc<str>>>,

    /// `plugins` resolved to instances, kept until the plugin provider
    /// reports a new version. Requests share the list instead of looking
    /// every name up again.
    resolved_plugins: ArcSwapOption<ResolvedPlugins>,

    /// Isolated request counters for this location
    counters: LocationCounters,

    /// Maximum number of concurrent requests allowed
    /// Zero means unlimited
    max_processing: i32,

    /// Whether to enable gRPC-Web protocol support
    /// When true, handles gRPC-Web requests and converts them to regular gRPC
    grpc_web: bool,

    /// Maximum allowed size of client request body in bytes
    /// Zero means unlimited. Requests exceeding this limit receive 413 error
    client_max_body_size: usize,

    /// Whether to automatically add standard reverse proxy headers like:
    /// X-Forwarded-For, X-Real-IP, X-Forwarded-Proto, etc.
    // pub enable_reverse_proxy_headers: bool,

    /// Maximum window for retries
    pub max_retries: Option<u8>,

    /// Maximum window for retries
    pub max_retry_window: Option<Duration>,

    /// Deduplicated upstream HTTP status codes (400..=599) eligible for retry
    /// on idempotent requests before response headers are sent downstream.
    retry_status_codes: Box<[u16]>,

    /// Whether buffered non-idempotent requests may be retried before response
    /// headers are written downstream when Pingora's retry buffer stays intact.
    retry_non_idempotent: bool,

    /// Whether exhausted primary retries or pre-header upstream errors may
    /// fail over once to `fallback_upstream`.
    fallback_on_status: bool,

    /// What the requests of this location wait for the upstream, where it
    /// is not what the upstream says for everyone: see
    /// [`Location::apply_timeouts`].
    connection_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
}

/// Formats a vector of header strings into internal HttpHeader representation.
///
/// # Arguments
/// * `values` - Optional vector of header strings in "Name: Value" format
///
/// # Returns
/// * `Result<Option<Vec<HttpHeader>>>` - Parsed headers or None if input was None
fn format_headers(
    values: Option<&[String]>,
) -> Result<Option<Vec<HttpHeader>>> {
    if let Some(header_values) = values {
        let arr =
            convert_headers(header_values).map_err(|err| Error::Invalid {
                message: err.to_string(),
            })?;
        Ok(Some(arr))
    } else {
        Ok(None)
    }
}

/// Parses a comma-separated list of HTTP error status codes (`400..=599`) into
/// a deduplicated slice preserving first-seen order.
fn parse_retry_status_codes(value: Option<&str>) -> Result<Box<[u16]>> {
    let Some(raw) = value else {
        return Ok(Box::new([]));
    };
    let mut codes = Vec::new();
    for token in raw.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let code = token
            .parse::<u16>()
            .ok()
            .filter(|&c| {
                (400..=599).contains(&c)
                    && http::StatusCode::from_u16(c).is_ok()
            })
            .ok_or_else(|| Error::Invalid {
                message: format!(
                    "retry_status_codes {token:?} is invalid, expected HTTP status codes in 400..=599"
                ),
            })?;
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    if codes.is_empty() {
        return Err(Error::Invalid {
            message: "retry_status_codes must not be empty".to_string(),
        });
    }
    Ok(codes.into_boxed_slice())
}

/// Get the content length from http request header.
fn get_content_length(header: &RequestHeader) -> Option<usize> {
    if let Some(content_length) =
        header.headers.get(http::header::CONTENT_LENGTH)
        && let Ok(size) =
            content_length.to_str().unwrap_or_default().parse::<usize>()
    {
        return Some(size);
    }
    None
}

impl Location {
    /// Puts the timeouts of this location in place of the upstream's, on
    /// the peer of one of its requests.
    ///
    /// The timeouts were the upstream's alone, so an upload path, a long
    /// poll and an ordinary endpoint on one upstream all waited the same.
    /// What a location does not set stays as the upstream has it. A
    /// connection timeout longer than the upstream's limit on connect and
    /// handshake together takes that limit up with it, or it would not be
    /// the time that counts.
    pub fn apply_timeouts(&self, options: &mut PeerOptions) {
        if let Some(timeout) = self.connection_timeout {
            options.connection_timeout = Some(timeout);
            options.total_connection_timeout = options
                .total_connection_timeout
                .map(|total| total.max(timeout));
        }
        if let Some(timeout) = self.read_timeout {
            options.read_timeout = Some(timeout);
        }
        if let Some(timeout) = self.write_timeout {
            options.write_timeout = Some(timeout);
        }
    }
    /// Creates a new Location from configuration
    /// Validates and compiles path/host patterns and other settings
    pub fn new(name: &str, conf: &LocationConf) -> Result<Location> {
        if name.is_empty() {
            return Err(Error::Invalid {
                message: "Name is required".to_string(),
            });
        }
        let key = conf.hash_key();
        let upstream = conf.upstream.clone().unwrap_or_default();
        // rewrite: "^/users/(.*)$ /api/users/$1"
        let reg_rewrite = conf
            .rewrite
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(RegexRewrite::new)
            .transpose()?;

        let hosts = conf
            .host
            .as_deref()
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(HostSelector::new)
            .collect::<Result<Vec<_>>>()?;

        // Parse optional HTTP method predicate and match conditions ("name:value"
        // for an exact value, or "name" for presence) on headers, query params,
        // and cookies.
        let method_conditions =
            parse_match_methods(conf.match_methods.as_deref())?;
        let header_conditions =
            parse_header_conditions(conf.match_headers.as_deref())?;
        let query_conditions =
            parse_match_conditions(conf.match_query.as_deref());
        let cookie_conditions =
            parse_match_conditions(conf.match_cookies.as_deref());

        let mut headers: Vec<(HeaderName, HeaderValue, bool)> = vec![];
        if conf.enable_reverse_proxy_headers.unwrap_or_default() {
            for (name, value) in DEFAULT_PROXY_SET_HEADERS.iter() {
                headers.push((name.clone(), value.clone(), false));
            }
        }
        // `$hostname` and `$ENV_VAR` values are fixed for the life of the
        // process: resolve them here so the request path only sees the
        // variables that really change per request.
        if let Some(proxy_set_headers) =
            format_headers(conf.proxy_set_headers.as_deref())?
        {
            for (name, value) in proxy_set_headers {
                headers.push((name, resolve_static_header_value(value), false));
            }
        }
        if let Some(proxy_add_headers) =
            format_headers(conf.proxy_add_headers.as_deref())?
        {
            for (name, value) in proxy_add_headers {
                headers.push((name, resolve_static_header_value(value), true));
            }
        }

        let retry_status_codes =
            parse_retry_status_codes(conf.retry_status_codes.as_deref())?;

        let location = Location {
            name: name.into(),
            key,
            path_selector: PathSelector::new(
                conf.path.as_deref().unwrap_or_default(),
            )?,
            hosts,
            method_conditions,
            header_conditions,
            query_conditions,
            cookie_conditions,
            upstream,
            fallback_upstream: conf
                .fallback_upstream
                .clone()
                .unwrap_or_default(),
            reg_rewrite,
            plugins: conf.plugins.as_ref().map(|list| {
                list.iter().map(|name| Arc::from(name.as_str())).collect()
            }),
            resolved_plugins: ArcSwapOption::const_empty(),
            counters: LocationCounters::default(),
            max_processing: conf.max_processing.unwrap_or_default(),
            grpc_web: conf.grpc_web.unwrap_or_default(),
            headers: if headers.is_empty() {
                None
            } else {
                Some(headers)
            },
            // proxy_add_headers: format_headers(&conf.proxy_add_headers)?,
            // proxy_set_headers: format_headers(&conf.proxy_set_headers)?,
            client_max_body_size: conf
                .client_max_body_size
                .unwrap_or_default()
                .as_u64() as usize,
            // enable_reverse_proxy_headers: conf
            //     .enable_reverse_proxy_headers
            //     .unwrap_or_default(),
            max_retries: conf.max_retries,
            max_retry_window: conf.max_retry_window,
            retry_status_codes,
            retry_non_idempotent: conf.retry_non_idempotent.unwrap_or_default(),
            fallback_on_status: conf.fallback_on_status.unwrap_or_default(),
            connection_timeout: conf.connection_timeout,
            read_timeout: conf.read_timeout,
            write_timeout: conf.write_timeout,
        };
        debug!(
            target: LOG_TARGET,
            location = format!("{location:?}"),
            "create a new location"
        );

        Ok(location)
    }

    /// Returns whether gRPC-Web protocol support is enabled for this location
    fn resolve_plugins(
        &self,
        provider: &dyn PluginProvider,
    ) -> Option<ResolvedPluginChain> {
        let names = self.plugins.as_ref()?;
        let version = provider.version();
        if let Some(resolved) = self.resolved_plugins.load().as_ref()
            && resolved.version == version
        {
            if resolved.plugins.is_empty() {
                return None;
            }
            return Some(ResolvedPluginChain {
                plugins: resolved.plugins.clone(),
                flags: resolved.flags,
            });
        }
        let plugins: Arc<[NamedPlugin]> = names
            .iter()
            .map(|name| {
                let plugin = provider.get(name).unwrap_or_else(|| {
                    // Once per plugin reload, not once per request.
                    error!(
                        target: LOG_TARGET,
                        location = self.name.as_ref(),
                        plugin = name.as_ref(),
                        "plugin is not available, requests of the location are rejected"
                    );
                    Arc::new(MissingPlugin::new(name.clone()))
                });
                (name.clone(), plugin)
            })
            .collect();
        let flags = PluginChainFlags::from_plugins(&plugins);
        self.resolved_plugins.store(Some(Arc::new(ResolvedPlugins {
            version,
            plugins: plugins.clone(),
            flags,
        })));
        (!plugins.is_empty()).then_some(ResolvedPluginChain { plugins, flags })
    }

    /// Clears the cached resolved plugin list so idle locations release strong
    /// references to replaced plugin instances immediately on reload.
    #[inline]
    pub fn clear_resolved_plugins(&self) {
        self.resolved_plugins.store(None);
    }

    /// The location's plugins paired with their precomputed capability flags.
    #[inline]
    pub fn plugin_chain_for(
        &self,
        provider: &dyn PluginProvider,
    ) -> Option<ResolvedPluginChain> {
        self.resolve_plugins(provider)
    }

    /// The location's plugins, resolved through `provider`. The list is
    /// built on the first request after the location or the plugins were
    /// loaded and shared by every request after that, so the per-request
    /// cost is one atomic load and one reference count. `None` when the
    /// location names no plugins.
    ///
    /// A name the provider does not have resolves to [`MissingPlugin`], so
    /// the location answers 500 instead of serving without that plugin.
    #[inline]
    pub fn plugins_for(
        &self,
        provider: &dyn PluginProvider,
    ) -> Option<Arc<[NamedPlugin]>> {
        self.resolve_plugins(provider).map(|chain| chain.plugins)
    }

    /// When enabled, the proxy will handle gRPC-Web requests and convert them to regular gRPC
    #[inline]
    pub fn support_grpc_web(&self) -> bool {
        self.grpc_web
    }

    /// Returns the deduplicated HTTP status codes (`400..=599`) configured for
    /// retrying idempotent requests on this location.
    #[inline]
    pub fn retry_status_codes(&self) -> &[u16] {
        &self.retry_status_codes
    }

    /// Returns whether an upstream response status code is eligible for retry
    /// on this location.
    #[inline]
    pub fn should_retry_status(&self, status: u16) -> bool {
        self.retry_status_codes.contains(&status)
    }

    /// Validates that the request's Content-Length header does not exceed the configured maximum
    ///
    /// # Arguments
    /// * `header` - The HTTP request header to validate
    ///
    /// # Returns
    /// * `Result<()>` - Ok if validation passes, Error::BodyTooLarge if content length exceeds limit
    ///
    /// # Notes
    /// - Returns Ok if client_max_body_size is 0 (unlimited)
    /// - Uses get_content_length() helper to parse the Content-Length header
    #[inline]
    pub fn validate_content_length(
        &self,
        header: &RequestHeader,
    ) -> Result<()> {
        if self.client_max_body_size == 0 {
            return Ok(());
        }
        if get_content_length(header).unwrap_or_default()
            > self.client_max_body_size
        {
            return Err(Error::BodyTooLarge {
                max: self.client_max_body_size,
            });
        }

        Ok(())
    }

    /// Host patterns of this location classified for [`crate::LocationHostIndex`].
    ///
    /// A multi-host location contributes one entry per pattern so it appears in
    /// every relevant bucket. Empty host list → a single [`HostIndexEntry::Any`].
    pub fn host_index_entries(&self) -> Vec<HostIndexEntry> {
        if self.hosts.is_empty() {
            return vec![HostIndexEntry::Any];
        }
        self.hosts
            .iter()
            .map(|selector| match selector {
                HostSelector::Equal(value) => {
                    HostIndexEntry::Exact(value.clone())
                },
                HostSelector::Suffix(domain) => {
                    HostIndexEntry::Suffix(domain.clone())
                },
                HostSelector::Regex(_) => HostIndexEntry::Regex,
            })
            .collect()
    }

    /// Checks if a request matches this location's path and host rules
    /// Returns a tuple containing:
    /// - bool: Whether the request matched both path and host rules
    /// - Option<Vec<(String, String)>>: Any captured variables from regex host matching
    #[inline]
    pub fn match_host_path(
        &self,
        host: &str,
        path: &str,
    ) -> (bool, Option<AHashMap<String, String>>) {
        // Path first: it is the cheaper check and the usual reason not to
        // match.
        let (matched, mut capture_values) = self.path_selector.is_match(path);
        if !matched {
            return (false, None);
        }

        // If no host patterns configured, path match is sufficient
        if self.hosts.is_empty() {
            return (true, capture_values);
        }

        let matched = self.hosts.iter().any(|host_selector| {
            let (matched, captures) = host_selector.is_match(host);
            if let Some(captures) = captures {
                if let Some(values) = capture_values.as_mut() {
                    values.extend(captures);
                } else {
                    capture_values = Some(captures);
                }
            }
            matched
        });

        (matched, capture_values)
    }

    /// Returns true when `method` satisfies `method_conditions` (or when none
    /// are configured).
    #[inline]
    fn match_method(&self, method: &http::Method) -> bool {
        self.method_conditions.is_empty()
            || self.method_conditions.iter().any(|expected| {
                expected == method
                    || expected.as_str().eq_ignore_ascii_case(method.as_str())
            })
    }

    /// Returns true when the request satisfies this location's optional
    /// method / header / query / cookie match conditions. With none configured
    /// this is a cheap `true`, so non-conditional locations pay nothing.
    #[inline]
    pub fn match_conditions(&self, req_header: &RequestHeader) -> bool {
        self.match_method(&req_header.method)
            && self.header_conditions.iter().all(|(name, expected)| {
                header_condition_met(req_header, name, expected.as_deref())
            })
            && self.query_conditions.iter().all(|(name, expected)| {
                query_condition_met(
                    req_header.uri.query(),
                    name,
                    expected.as_deref(),
                )
            })
            && self.cookie_conditions.iter().all(|(name, expected)| {
                condition_met(
                    pingap_core::get_cookie_value(req_header, name),
                    expected.as_deref(),
                )
            })
    }

    pub fn stats(&self) -> LocationStats {
        LocationStats {
            processing: self.counters.processing.load(Ordering::Relaxed),
            accepted: self.counters.accepted.load(Ordering::Relaxed),
        }
    }
}

impl LocationInstance for Location {
    fn name(&self) -> &str {
        self.name.as_ref()
    }
    fn has_rewrite(&self) -> bool {
        self.reg_rewrite.is_some()
    }
    fn headers(&self) -> Option<&Vec<(HeaderName, HeaderValue, bool)>> {
        self.headers.as_ref()
    }
    fn client_body_size_limit(&self) -> usize {
        self.client_max_body_size
    }
    fn apply_timeouts(&self, options: &mut PeerOptions) {
        Location::apply_timeouts(self, options);
    }
    fn upstream(&self) -> &str {
        self.upstream.as_ref()
    }
    fn fallback_upstream(&self) -> &str {
        &self.fallback_upstream
    }
    fn should_retry_status(&self, status: u16) -> bool {
        Location::should_retry_status(self, status)
    }
    fn retry_non_idempotent(&self) -> bool {
        self.retry_non_idempotent
    }
    fn fallback_on_status(&self) -> bool {
        self.fallback_on_status
    }
    fn on_response(&self) {
        self.counters.processing.fetch_sub(1, Ordering::Relaxed);
    }
    /// Increments the processing and accepted request counters for this location.
    ///
    /// This method is called when a new request starts being processed by this location.
    /// It performs two atomic operations:
    /// 1. Increments the total accepted requests counter
    /// 2. Increments the currently processing requests counter
    ///
    /// # Returns
    /// * `Result<(u64, i32)>` - A tuple containing:
    ///   - The new total number of accepted requests (u64)
    ///   - The new number of currently processing requests (i32)
    ///
    /// # Errors
    /// Returns `Error::TooManyRequest` if the number of currently processing requests
    /// would exceed the configured `max_processing` limit (when non-zero).
    fn on_request(&self) -> pingora::Result<(u64, i32)> {
        let accepted =
            self.counters.accepted.fetch_add(1, Ordering::Relaxed) + 1;
        let processing =
            self.counters.processing.fetch_add(1, Ordering::Relaxed) + 1;
        if self.max_processing != 0 && processing > self.max_processing {
            let err = Error::TooManyRequest {
                max: self.max_processing,
            };
            return Err(new_internal_error(429, err));
        }
        Ok((accepted, processing))
    }
    /// Applies URL rewriting rules if configured for this location.
    ///
    /// This method performs path rewriting based on regex patterns and replacement rules.
    /// It supports variable interpolation from captured values in the host matching.
    ///
    /// # Arguments
    /// * `header` - Mutable reference to the request header containing the URI to rewrite
    /// * `variables` - Optional map of variables captured from host matching that can be interpolated
    ///   into the replacement value
    ///
    /// # Returns
    /// * `bool` - Returns true if the path was rewritten, false if no rewriting was performed
    ///
    /// # Examples
    /// ```
    /// // Configuration example:
    /// // rewrite: "^/users/(.*)$ /api/users/$1"
    /// // This would rewrite "/users/123" to "/api/users/123"
    /// ```
    ///
    /// # Notes
    /// - Preserves query parameters when rewriting the path
    /// - Logs debug information about path rewrites
    /// - Logs errors if the new path cannot be parsed as a valid URI
    #[inline]
    fn rewrite(
        &self,
        header: &mut RequestHeader,
        variables: &mut Option<AHashMap<String, String>>,
    ) -> pingora::Result<bool> {
        let Some(rewrite) = &self.reg_rewrite else {
            return Ok(false);
        };
        let vars = variables.as_ref();
        let apply = |path| rewrite.apply(path, vars);

        // The location was chosen by the path as an upstream may read it
        // (`normalize_path`), and the rule has to hold for that reading
        // too: matched against the path as it was sent and nothing else,
        // `/%75sers/x` slipped past `^/users/(.*)$ /acme/$1` to arrive as
        // `/users/x`, and `/users/../other` took the prefix only to leave
        // it one segment later.
        //
        // For nearly every request the two are the same path. Where they
        // are not, the path as sent is still the one to rewrite when it can
        // be: the other reading has lost what it took for syntax, the
        // `%2F` in `group%2Fproject`, `;jsessionid=...`, a second slash.
        // It can be when it has no `.` or `..` segment under any reading,
        // so that it stays below whatever the rule puts in front of it,
        // and when both readings of the result name the same path.
        let sent = header.uri.path();
        let read = canonical_path(sent);
        let (mut new_path, captures) = match &read {
            Cow::Borrowed(_) => match apply(sent) {
                Some(result) => result,
                // no match: nothing to rewrite, and nothing was allocated
                None => return Ok(false),
            },
            Cow::Owned(read) => {
                let as_sent = if has_dot_segments(sent) {
                    None
                } else {
                    apply(sent)
                };
                match (as_sent, apply(read)) {
                    (Some(as_sent), Some(as_read)) => {
                        if same_path(&as_sent.0, &as_read.0) {
                            as_sent
                        } else {
                            as_read
                        }
                    },
                    // A rule written for the spelling itself, `%2F` or a
                    // path parameter.
                    (Some(as_sent), None) => as_sent,
                    (None, Some(as_read)) => as_read,
                    (None, None) => return Ok(false),
                }
            },
        };
        if new_path == sent {
            return Ok(false);
        }

        if rewrite.has_named_captures
            && let Some(captures) = &captures
        {
            for name in rewrite.re.capture_names().flatten() {
                if let Some(match_value) = captures.name(name) {
                    let values = variables.get_or_insert_with(AHashMap::new);
                    values.insert(
                        name.to_string(),
                        match_value.as_str().to_string(),
                    );
                }
            }
        }

        // preserve query parameters, appended in place. A replacement can
        // bring a query of its own (`/search?from=old`): the request's is
        // then added to it with `&`. It used to get a second `?`, which
        // made the request's first parameter part of the last value.
        if let Some(query) = header.uri.query() {
            let has_query = new_path.contains('?');
            if !has_query || !query.is_empty() {
                new_path.reserve(query.len() + 1);
                new_path.push(if has_query { '&' } else { '?' });
                new_path.push_str(query);
            }
        }
        debug!(target: LOG_TARGET, new_path, "rewrite path");

        // set new uri, the host of an HTTP/2 request stays in it. A rule
        // that gives something that is no path fails the request: it used
        // to be logged and the request sent on with the path it came with,
        // past the rewrite that was to put it where it belongs.
        set_path_and_query(header, &new_path).map_err(|e| {
            error!(target: LOG_TARGET, error = %e, location = self.name.as_ref(), "new path parse fail");
            new_internal_error(500, "rewrite gives an invalid path")
        })?;

        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytesize::ByteSize;
    use pingap_config::LocationConf;
    use pingora::http::RequestHeader;
    use pingora::proxy::Session;
    use pretty_assertions::assert_eq;
    use tokio_test::io::Builder;

    #[test]
    fn test_format_headers() {
        let headers = format_headers(Some(&[
            "Content-Type: application/json".to_string()
        ]))
        .unwrap();
        assert_eq!(
            r###"Some([("content-type", "application/json")])"###,
            format!("{headers:?}")
        );
    }

    #[test]
    fn test_location_timeouts_take_the_place_of_the_upstreams() {
        use pingora::upstreams::peer::PeerOptions;
        let of_upstream = || {
            let mut options = PeerOptions::new();
            options.connection_timeout = Some(Duration::from_secs(3));
            options.total_connection_timeout = Some(Duration::from_secs(10));
            options.read_timeout = Some(Duration::from_secs(30));
            options.write_timeout = None;
            options
        };
        let timeouts = |options: &PeerOptions| {
            (
                options.connection_timeout.map(|value| value.as_secs()),
                options
                    .total_connection_timeout
                    .map(|value| value.as_secs()),
                options.read_timeout.map(|value| value.as_secs()),
                options.write_timeout.map(|value| value.as_secs()),
            )
        };
        let apply = |conf: LocationConf| {
            let location = Location::new("lo", &conf).unwrap();
            let mut options = of_upstream();
            location.apply_timeouts(&mut options);
            timeouts(&options)
        };
        let upstream = Some("charts".to_string());

        // Nothing set: the upstream's, as they were.
        assert_eq!(
            (Some(3), Some(10), Some(30), None),
            apply(LocationConf {
                upstream: upstream.clone(),
                ..Default::default()
            })
        );
        // Each on its own, also where the upstream has none.
        assert_eq!(
            (Some(3), Some(10), Some(300), Some(20)),
            apply(LocationConf {
                upstream: upstream.clone(),
                read_timeout: Some(Duration::from_secs(300)),
                write_timeout: Some(Duration::from_secs(20)),
                ..Default::default()
            })
        );
        // A connect shorter than the upstream's leaves its total alone,
        // a longer one takes it along.
        assert_eq!(
            (Some(1), Some(10), Some(30), None),
            apply(LocationConf {
                upstream: upstream.clone(),
                connection_timeout: Some(Duration::from_secs(1)),
                ..Default::default()
            })
        );
        assert_eq!(
            (Some(60), Some(60), Some(30), None),
            apply(LocationConf {
                upstream: upstream.clone(),
                connection_timeout: Some(Duration::from_secs(60)),
                ..Default::default()
            })
        );
    }

    /// The resolved plugin list is shared until the provider reports a new
    /// version, then rebuilt.
    #[test]
    fn test_plugins_for_follows_provider_version() {
        use pingap_core::Plugin;
        use std::sync::atomic::AtomicBool;

        struct NoopPlugin;
        impl Plugin for NoopPlugin {}

        struct Provider {
            version: AtomicU64,
            present: AtomicBool,
        }
        impl PluginProvider for Provider {
            fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
                self.present
                    .load(Ordering::Relaxed)
                    .then(|| Arc::new(NoopPlugin) as Arc<dyn Plugin>)
            }
            fn version(&self) -> u64 {
                self.version.load(Ordering::Relaxed)
            }
        }

        let lo = Location::new(
            "lo",
            &LocationConf {
                upstream: Some("up".to_string()),
                plugins: Some(vec!["a".to_string(), "b".to_string()]),
                ..Default::default()
            },
        )
        .unwrap();
        let provider = Provider {
            version: AtomicU64::new(1),
            present: AtomicBool::new(true),
        };
        let first = lo.plugins_for(&provider).expect("resolved");
        assert_eq!(2, first.len());
        assert_eq!("a", first[0].0.as_ref());

        // Same version: the very same list is handed out again.
        let again = lo.plugins_for(&provider).expect("cached");
        assert_eq!(true, Arc::ptr_eq(&first, &again));

        // The provider changed without saying so: the cache is trusted.
        provider.present.store(false, Ordering::Relaxed);
        assert_eq!(true, lo.plugins_for(&provider).is_some());

        // A new version rebuilds the list. Nothing resolves now, and the
        // names are not dropped: each one is held by a placeholder that
        // fails the request, so the location is never served without them.
        provider.version.store(2, Ordering::Relaxed);
        let missing = lo.plugins_for(&provider).expect("placeholders");
        assert_eq!(2, missing.len());
        assert_eq!("a", missing[0].0.as_ref());
        assert_eq!(false, Arc::ptr_eq(&first, &missing));

        // No plugin names at all: nothing to resolve, nothing cached.
        let bare = Location::new(
            "bare",
            &LocationConf {
                upstream: Some("up".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(true, bare.plugins_for(&provider).is_none());
    }

    #[test]
    fn test_plugin_chain_for_flags_and_clear_resolved_plugins() {
        use pingap_core::{Plugin, PluginStep};

        struct CustomPlugin {
            step: PluginStep,
            upstream_body: bool,
            resp_body: bool,
            plugin_resp: bool,
        }
        impl Plugin for CustomPlugin {
            fn step(&self) -> PluginStep {
                self.step
            }
            fn handles_upstream_response_body(&self) -> bool {
                self.upstream_body
            }
            fn handles_response_body(&self) -> bool {
                self.resp_body
            }
            fn handles_plugin_response(&self) -> bool {
                self.plugin_resp
            }
        }

        struct MapProvider {
            version: AtomicU64,
            plugins: AHashMap<String, Arc<dyn Plugin>>,
        }
        impl PluginProvider for MapProvider {
            fn get(&self, name: &str) -> Option<Arc<dyn Plugin>> {
                self.plugins.get(name).cloned()
            }
            fn version(&self) -> u64 {
                self.version.load(Ordering::Relaxed)
            }
        }

        let plugin_arc: Arc<dyn Plugin> = Arc::new(CustomPlugin {
            step: PluginStep::ProxyUpstream,
            upstream_body: true,
            resp_body: false,
            plugin_resp: true,
        });
        let weak = Arc::downgrade(&plugin_arc);

        let mut map = AHashMap::new();
        map.insert("custom".to_string(), plugin_arc);
        let mut provider = MapProvider {
            version: AtomicU64::new(1),
            plugins: map,
        };

        let lo = Location::new(
            "lo-chain",
            &LocationConf {
                upstream: Some("up".to_string()),
                plugins: Some(vec!["custom".to_string()]),
                ..Default::default()
            },
        )
        .unwrap();

        let chain = lo.plugin_chain_for(&provider).expect("chain");
        assert_eq!(1, chain.plugins.len());
        assert_eq!(false, chain.flags.supports_step(PluginStep::EarlyRequest));
        assert_eq!(false, chain.flags.supports_step(PluginStep::Request));
        assert_eq!(true, chain.flags.supports_step(PluginStep::ProxyUpstream));
        assert_eq!(true, chain.flags.has_upstream_response_body);
        assert_eq!(false, chain.flags.has_response_body);
        assert_eq!(true, chain.flags.has_plugin_response);

        // Even while the location itself stays idle, clearing its resolved
        // cache releases its reference once the provider replaces the plugin.
        drop(chain);
        provider.plugins.clear();
        assert_eq!(1, weak.strong_count());
        lo.clear_resolved_plugins();
        assert_eq!(0, weak.strong_count());
    }

    #[tokio::test]
    async fn test_get_content_length() {
        let headers = ["Content-Length: 123"].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        assert_eq!(get_content_length(session.req_header()), Some(123));
    }

    #[test]
    fn test_validate_content_length() {
        let lo = Location::new(
            "lo",
            &LocationConf {
                client_max_body_size: Some(ByteSize(10)),
                ..Default::default()
            },
        )
        .unwrap();
        let mut req_header =
            RequestHeader::build("GET", b"/users/me?abc=1", None).unwrap();
        assert_eq!(true, lo.validate_content_length(&req_header).is_ok());

        req_header
            .append_header(
                http::header::CONTENT_LENGTH,
                http::HeaderValue::from_str("20").unwrap(),
            )
            .unwrap();
        assert_eq!(
            "Request Entity Too Large, max:10",
            lo.validate_content_length(&req_header)
                .err()
                .unwrap()
                .to_string()
        );
    }

    #[test]
    fn test_location_counters_cache_line_alignment() {
        assert!(std::mem::align_of::<LocationCounters>() >= 128);
        assert!(std::mem::size_of::<LocationCounters>() >= 128);

        let lo = Location::new("lo", &LocationConf::default()).unwrap();
        assert_eq!((1, 1), lo.on_request().unwrap());
        assert_eq!((2, 2), lo.on_request().unwrap());
        lo.on_response();
        let stats = lo.stats();
        assert_eq!(2, stats.accepted);
        assert_eq!(1, stats.processing);
    }

    #[test]
    fn test_max_processing_concurrency_limit() {
        let lo = Location::new(
            "lo-limit",
            &LocationConf {
                max_processing: Some(2),
                ..Default::default()
            },
        )
        .unwrap();

        // Up to max_processing concurrent requests succeed.
        assert_eq!((1, 1), lo.on_request().unwrap());
        assert_eq!((2, 2), lo.on_request().unwrap());
        assert_eq!(2, lo.stats().processing);

        // Exceeding the cap rejects with HTTP 429 (TooManyRequest); the caller's
        // logging step invokes `on_response` to balance the counter.
        let err = lo.on_request().unwrap_err();
        assert_eq!(
            true,
            matches!(err.etype(), pingora::ErrorType::HTTPStatus(429)),
            "{err}"
        );
        assert_eq!(true, err.to_string().contains("Too Many Requests, max:2"));
        assert_eq!(3, lo.stats().processing);
        lo.on_response();
        assert_eq!(2, lo.stats().processing);

        // Completing one in-flight request frees a slot so a subsequent request
        // succeeds again.
        lo.on_response();
        assert_eq!(1, lo.stats().processing);
        assert_eq!((4, 2), lo.on_request().unwrap());

        lo.on_response();
        lo.on_response();
        let stats = lo.stats();
        assert_eq!(0, stats.processing);
        assert_eq!(4, stats.accepted);

        // Zero means unlimited concurrency.
        let unlimited = Location::new(
            "lo-unlimited",
            &LocationConf {
                max_processing: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        for i in 1..=5 {
            assert_eq!((i as u64, i), unlimited.on_request().unwrap());
        }
        for _ in 0..5 {
            unlimited.on_response();
        }
        assert_eq!(0, unlimited.stats().processing);
    }

    #[test]
    fn test_retry_status_codes() {
        let default_lo = Location::new("lo", &LocationConf::default()).unwrap();
        assert!(default_lo.retry_status_codes().is_empty());
        assert!(!default_lo.should_retry_status(502));
        assert_eq!(false, default_lo.retry_non_idempotent());
        assert_eq!(false, default_lo.fallback_on_status());

        let configured = Location::new(
            "lo",
            &LocationConf {
                retry_status_codes: Some(
                    " 502 , 503, 502, 504 , 429 ".to_string(),
                ),
                retry_non_idempotent: Some(true),
                fallback_on_status: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(true, configured.retry_non_idempotent());
        assert_eq!(true, configured.fallback_on_status());
        assert_eq!(&[502, 503, 504, 429], configured.retry_status_codes());
        assert!(configured.should_retry_status(502));
        assert!(configured.should_retry_status(503));
        assert!(configured.should_retry_status(504));
        assert!(configured.should_retry_status(429));
        assert!(!configured.should_retry_status(500));
        assert!(!configured.should_retry_status(200));

        for bad in ["", " , ", "200", "399", "600", "502,abc"] {
            let err = Location::new(
                "lo",
                &LocationConf {
                    retry_status_codes: Some(bad.to_string()),
                    ..Default::default()
                },
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("retry_status_codes"), "{bad:?}: {err}");
        }
    }
}
