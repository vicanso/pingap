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

mod min_uses;
mod purge;
#[cfg(test)]
mod tests;

use super::{
    Error, get_bool_conf, get_hash_key, get_int_conf, get_str_conf,
    get_str_slice_conf,
};
use async_trait::async_trait;
use bytesize::ByteSize;
use fancy_regex::Regex;
use http::HeaderName;
use http::Method;
use http::header::{CACHE_CONTROL, PRAGMA};
use min_uses::MinUsesTracker;
use pingap_cache::{HttpCache, new_cache_backend};
use pingap_config::{PluginCategory, PluginConf};
use pingap_core::{
    CacheInfo, CacheQueryRule, CacheSliceConfig, CacheUseStale, Ctx, Plugin,
    PluginStep, RequestPluginResult, get_request_host, normalize_cache_host,
    normalize_path,
};
use pingap_util::{IpRules, parse_duration};
use pingora::cache::CacheOptionOverrides;
use pingora::cache::eviction::EvictionManager;
use pingora::cache::eviction::lru::Manager;
use pingora::cache::lock::{CacheKeyLock, CacheLock};
use pingora::cache::predictor::{CacheablePredictor, Predictor};
use pingora::http::RequestHeader;
use pingora::proxy::Session;
use std::borrow::Cow;
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::LazyLock;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::time::Duration;
use tracing::{debug, error};

type Result<T> = std::result::Result<T, Error>;

// Singleton instances using OnceCell for thread-safe lazy initialization
// Predictor: Determines if a response should be cached based on patterns/rules
static PREDICTOR: OnceLock<Predictor<32>> = OnceLock::new();
// EvictionManager: Handles removing entries when cache is full using LRU strategy.
// `session.cache.enable` wants a `&'static` eviction manager, so one is leaked
// per distinct `max_size` and reused from then on — allowing hot reloads that
// resize `max_size` to take effect without leaking on repeated reloads.
static EVICTION_MANAGERS: LazyLock<Mutex<HashMap<u64, &'static Manager<16>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
// CacheLock: Prevents multiple requests from generating the same cache entry
// simultaneously. `session.cache.enable` wants a `&'static` lock, so one is
// leaked per distinct duration and reused from then on — bounded by the number
// of distinct `lock` values in the configuration, not by the number of plugin
// instances, so a hot reload does not leak.
static CACHE_LOCKS: LazyLock<
    Mutex<HashMap<Duration, &'static (dyn CacheKeyLock + Send + Sync)>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));

pub struct Cache {
    // Determines when this plugin runs in the request/response lifecycle
    plugin_step: PluginStep,
    // Optional LRU-based memory management for cache entries
    // Static lifetime ensures the eviction manager lives for the program duration
    eviction: Option<&'static (dyn EvictionManager + Sync)>,
    // Optional predictor to determine if responses should be cached
    // Uses patterns and rules to make intelligent caching decisions
    predictor: Option<&'static (dyn CacheablePredictor + Sync)>,
    // Optional lock mechanism to prevent cache stampede
    // (multiple identical requests generating the same cache entry)
    lock: Option<&'static (dyn CacheKeyLock + Send + Sync)>,
    // How many times a request waiting on the cache lock re-checks the
    // cache before giving up; None keeps pingora's default of 2
    lock_retries: Option<usize>,
    // Maximum duration a waiting reader waits for a cache lock before giving up.
    lock_timeout: Option<Duration>,
    // Backend storage implementation for the HTTP cache
    http_cache: &'static HttpCache,
    // Maximum size in bytes for individual cached files
    max_file_size: usize,
    // Optional maximum time a cache entry can live
    // Overrides Cache-Control headers if set
    max_ttl: Option<Duration>,
    /// Maximum duration past expiry a stale response may be served on upstream error.
    stale_if_error: Option<Duration>,
    /// Maximum duration past expiry a stale response may be served while revalidating.
    stale_while_revalidate: Option<Duration>,
    /// Conditions under which stale cached responses may be served.
    use_stale: Option<CacheUseStale>,
    /// Minimum request count before storing responses into cache.
    min_uses: Option<u16>,
    /// Per-key request counter used when `min_uses` is enabled.
    min_uses_tracker: Option<MinUsesTracker>,
    // Optional namespace for cache isolation
    // Useful for multi-tenant systems or separating different types of cached content
    namespace: Option<String>,
    // Optional list of headers to include when generating cache keys
    // Allows for variant caching (e.g., different versions based on Accept-Encoding)
    headers: Option<Arc<Vec<String>>>,
    // Optional allow list for the origin's `Vary` header: only these request
    // headers may create cache variants. None honours everything it names.
    vary_headers: Option<Arc<Vec<String>>>,
    // Whether to check the cache-control header, if not exist the response will not be cached.
    check_cache_control: bool,
    // IP-based access control for cache purge operations
    purge_ip_rules: IpRules,
    // Optional regex pattern to skip caching for certain requests
    skip: Option<Regex>,
    /// How long a response stays fresh when the origin names no lifetime,
    /// in place of one second.
    default_ttl: Option<Duration>,
    /// The same for single statuses.
    status_ttl: Option<Arc<Vec<(u16, Duration)>>>,
    /// A request with one of these headers is neither answered from the
    /// cache nor stored.
    bypass_headers: Vec<HeaderName>,
    /// The same for a request with one of these cookies.
    bypass_cookies: Vec<String>,
    /// Which parameters of the query are a part of the cache key.
    query_rule: Option<Arc<CacheQueryRule>>,
    /// Whether a client may ask for what is cached to be checked with
    /// the origin first.
    respect_client_no_cache: bool,
    /// Broadcast successful `PURGE` operations to peer instances when an
    /// event bus (such as etcd) is configured. Defaults to `true`.
    cluster_purge: bool,
    /// Bypass cache when a request carries a `Range` header.
    bypass_range: bool,
    /// Fixed aligned slice size in bytes when byte-range slice caching is enabled.
    slice_size: Option<usize>,
    // Unique identifier for this cache configuration
    hash_value: String,
}

/// Whether the request carries a cookie of one of `names`.
///
/// Read from the bytes of the header. Through `to_str`, a `Cookie` header
/// with one byte that is not ASCII in it - a name in UTF-8, which
/// browsers send as it is - had no cookies at all, and the page of
/// whoever is logged in came from the cache, or went into it.
fn has_cookie(header: &pingora::http::RequestHeader, names: &[String]) -> bool {
    if names.is_empty() {
        return false;
    }
    header
        .headers
        .get_all(http::header::COOKIE)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b';'))
        .any(|pair| {
            let name = pair
                .split(|byte| *byte == b'=')
                .next()
                .unwrap_or(pair)
                .trim_ascii();
            names.iter().any(|wanted| wanted.as_bytes() == name)
        })
}

/// Whether the client asks for a copy that is not older than the origin's:
/// `Cache-Control: no-cache` or `max-age=0`, what a reload sends, or the
/// `Pragma: no-cache` of HTTP/1.0.
fn wants_fresh(header: &pingora::http::RequestHeader) -> bool {
    let named = |name: &HeaderName, wanted: &[&str]| {
        header
            .headers
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|directive| {
                let directive = directive.trim();
                wanted
                    .iter()
                    .any(|wanted| directive.eq_ignore_ascii_case(wanted))
            })
    };
    named(&CACHE_CONTROL, &["no-cache", "max-age=0"])
        || named(&PRAGMA, &["no-cache"])
}

/// Helper function to initialize or retrieve the eviction manager singleton.
/// This manager handles the LRU (Least Recently Used) cache eviction strategy.
///
/// # Returns
/// Returns a static reference to the Manager instance that handles cache eviction.
///
/// # Implementation Details
/// - Uses the configured cache size from current config if available
/// - Falls back to MAX_MEMORY_SIZE (100MB) if not configured
/// - Ensures only one instance is created using OnceCell
///
/// In a dry run (`pingap_cache::dry_run`) nothing is created: the manager
/// is sized by whoever asks first, for good, and that must not be a
/// configuration that is only being checked.
fn get_eviction_manager(cache_max_size: u64) -> Option<&'static Manager<16>> {
    let mut managers = EVICTION_MANAGERS.lock().ok()?;
    if let Some(manager) = managers.get(&cache_max_size) {
        return Some(*manager);
    }
    // An eviction manager is kept for the life of the process; one is not
    // made for a configuration that is only being checked.
    if pingap_cache::is_dry_run() {
        return None;
    }
    let manager: &'static Manager<16> = Box::leak(Box::new(
        Manager::<16>::with_capacity(cache_max_size as usize, 128),
    ));
    managers.insert(cache_max_size, manager);
    Some(manager)
}

/// Returns the cache lock for `lock`, creating it on first use.
/// Cache locks prevent cache stampede by ensuring only one request generates a
/// cache entry.
///
/// # Arguments
/// * `lock` - The desired lock duration
///
/// # Returns
/// * `Some(&CacheLock)` - For any non-zero duration
/// * `None` - For a zero duration, which disables locking
fn get_cache_lock(
    lock: Duration,
) -> Option<&'static (dyn CacheKeyLock + Send + Sync)> {
    if lock.is_zero() {
        return None;
    }
    let mut locks = CACHE_LOCKS.lock().ok()?;
    if let Some(cache_lock) = locks.get(&lock) {
        return Some(*cache_lock);
    }
    // A lock is kept for the life of the process; one is not made for a
    // configuration that is only being checked.
    if pingap_cache::is_dry_run() {
        return None;
    }
    let cache_lock: &'static (dyn CacheKeyLock + Send + Sync) =
        Box::leak(CacheLock::new_boxed(lock));
    locks.insert(lock, cache_lock);
    Some(cache_lock)
}

/// Helper function to initialize or retrieve the predictor singleton.
/// The predictor determines whether responses should be cached based on configured rules.
///
/// # Returns
/// Returns a static reference to a CacheablePredictor implementation.
///
/// # Implementation Details
/// - Creates a new Predictor with capacity of 128 entries
/// - No additional predictor configuration (None parameter)
/// - Ensures only one instance is created using OnceCell
fn get_predictor() -> &'static (dyn CacheablePredictor + Sync) {
    PREDICTOR.get_or_init(|| Predictor::new(128, None))
}

fn invalid_cache_conf(message: impl Into<String>) -> Error {
    Error::Invalid {
        category: PluginCategory::Cache.to_string(),
        message: message.into(),
    }
}

fn parse_optional_duration(
    value: &PluginConf,
    key: &str,
) -> Result<Option<Duration>> {
    let raw = get_str_conf(value, key);
    if raw.is_empty() {
        return Ok(None);
    }
    parse_duration(&raw)
        .map(Some)
        .map_err(|e| invalid_cache_conf(format!("{key}: {e}")))
}

fn parse_positive_duration(
    value: &PluginConf,
    key: &str,
) -> Result<Option<Duration>> {
    let Some(duration) = parse_optional_duration(value, key)? else {
        return Ok(None);
    };
    if duration.is_zero() {
        return Err(invalid_cache_conf(format!(
            "{key} must be greater than zero"
        )));
    }
    Ok(Some(duration))
}

fn parse_min_uses(value: &PluginConf) -> Result<Option<u16>> {
    if value.get("min_uses").is_none() {
        return Ok(None);
    }
    let raw = get_int_conf(value, "min_uses");
    let min_uses = u16::try_from(raw)
        .ok()
        .filter(|n| (1..=1000).contains(n))
        .ok_or_else(|| {
        invalid_cache_conf("min_uses must be an integer between 1 and 1000")
    })?;
    Ok(Some(min_uses))
}

fn parse_slice_and_max_file_size(
    value: &PluginConf,
    bypass_range: bool,
) -> Result<(Option<usize>, usize)> {
    let slice_size_raw = get_str_conf(value, "slice_size");
    let slice_size = if !slice_size_raw.is_empty() {
        let parsed = ByteSize::from_str(&slice_size_raw)
            .map_err(|e| invalid_cache_conf(format!("slice_size: {e}")))?;
        let bytes = usize::try_from(parsed.as_u64())
            .ok()
            .filter(|&b| b > 0)
            .ok_or_else(|| {
                invalid_cache_conf("slice_size must be greater than 0")
            })?;
        Some(bytes)
    } else {
        None
    };

    if bypass_range && slice_size.is_some() {
        return Err(invalid_cache_conf(
            "bypass_range and slice_size can not both be set",
        ));
    }

    let max_file_size_raw = get_str_conf(value, "max_file_size");
    let max_file_size = if !max_file_size_raw.is_empty() {
        let parsed = ByteSize::from_str(&max_file_size_raw).map_err(|e| {
            Error::Invalid {
                category: PluginCategory::Cache.to_string(),
                message: e.to_string(),
            }
        })?;
        usize::try_from(parsed.as_u64()).unwrap_or(usize::MAX)
    } else {
        let default_mb = ByteSize::mb(1).as_u64() as usize;
        slice_size.map_or(default_mb, |ss| ss.max(default_mb))
    };

    if max_file_size > 0
        && slice_size.is_some_and(|slice| slice > max_file_size)
    {
        return Err(invalid_cache_conf(
            "slice_size can not exceed max_file_size",
        ));
    }

    Ok((slice_size, max_file_size))
}

fn is_multipart_byte_range(req_header: &RequestHeader) -> bool {
    let Some(range) = req_header.headers.get(http::header::RANGE) else {
        return false;
    };
    let trimmed = range.as_bytes().trim_ascii();
    trimmed.len() >= 6
        && trimmed[..6].eq_ignore_ascii_case(b"bytes=")
        && trimmed[6..].contains(&b',')
}

impl TryFrom<&PluginConf> for Cache {
    type Error = Error;

    /// Attempts to create a Cache instance from plugin configuration.
    ///
    /// # Arguments
    /// * `value` - Plugin configuration to convert
    ///
    /// # Returns
    /// * `Result<Self>` - Configured Cache instance or conversion error
    ///
    /// # Configuration Options
    /// - eviction: Enables LRU cache eviction
    /// - lock: Cache lock duration (1-3s)
    /// - max_ttl: Maximum cache entry lifetime
    /// - max_file_size: Maximum cached file size
    /// - namespace: Cache isolation namespace
    /// - headers: Headers to include in cache key
    /// - predictor: Enables cache prediction
    /// - purge_ip_list: IPs allowed to purge cache
    /// - skip: Regex pattern for requests to skip
    ///
    /// # Validation
    /// - Ensures plugin step is Request
    /// - Validates duration formats
    /// - Creates cache directories if needed
    /// - Compiles skip regex if provided
    fn try_from(value: &PluginConf) -> Result<Self> {
        let hash_value = get_hash_key(value);
        let directory = get_str_conf(value, "directory");
        // By their value, not their presence: `eviction = false`, which is
        // what the admin form saves for "No", switched it on.
        let eviction = get_bool_conf(value, "eviction");
        let predictor = get_bool_conf(value, "predictor");
        let check_cache_control = get_bool_conf(value, "check_cache_control");

        let lock = get_str_conf(value, "lock");
        let lock = if !lock.is_empty() {
            parse_duration(&lock)
                .map_err(|e| invalid_cache_conf(e.to_string()))?
        } else {
            Duration::from_secs(1)
        };
        let lock_age = parse_positive_duration(value, "lock_age")?;
        let lock_timeout = parse_positive_duration(value, "lock_timeout")?;

        let lock_retries = if value.get("lock_retries").is_some() {
            let retries = usize::try_from(get_int_conf(value, "lock_retries"))
                .map_err(|_| {
                    invalid_cache_conf(
                        "lock_retries should be a non-negative integer",
                    )
                })?;
            Some(retries)
        } else {
            None
        };

        let max_ttl = get_str_conf(value, "max_ttl");
        let max_ttl = if !max_ttl.is_empty() {
            Some(
                parse_duration(&max_ttl)
                    .map_err(|e| invalid_cache_conf(e.to_string()))?,
            )
        } else {
            None
        };
        let stale_if_error = parse_optional_duration(value, "stale_if_error")?;
        let stale_while_revalidate =
            parse_optional_duration(value, "stale_while_revalidate")?;
        let use_stale_tokens = get_str_slice_conf(value, "use_stale");
        let use_stale = CacheUseStale::parse_tokens(
            use_stale_tokens.iter().map(String::as_str),
        )
        .map_err(invalid_cache_conf)?;
        let min_uses = parse_min_uses(value)?;
        let bypass_range = get_bool_conf(value, "bypass_range");
        let (slice_size, max_file_size) =
            parse_slice_and_max_file_size(value, bypass_range)?;
        let namespace = get_str_conf(value, "namespace");
        let namespace = if namespace.is_empty() {
            None
        } else {
            Some(namespace)
        };
        let headers = get_str_slice_conf(value, "headers");
        let headers = if headers.is_empty() {
            None
        } else {
            Some(Arc::new(headers))
        };
        let vary_headers = get_str_slice_conf(value, "vary_headers");
        let vary_headers = if vary_headers.is_empty() {
            None
        } else {
            Some(Arc::new(
                vary_headers
                    .iter()
                    .map(|name| name.trim().to_ascii_lowercase())
                    .collect(),
            ))
        };

        let purge_ip_rules =
            IpRules::try_new(&get_str_slice_conf(value, "purge_ip_list"))
                .map_err(|e| Error::Invalid {
                    category: PluginCategory::Cache.to_string(),
                    message: e.to_string(),
                })?;

        let invalid = |message: String| Error::Invalid {
            category: PluginCategory::Cache.to_string(),
            message,
        };
        let default_ttl = get_str_conf(value, "default_ttl");
        let default_ttl = if default_ttl.is_empty() {
            None
        } else {
            Some(
                parse_duration(&default_ttl)
                    .map_err(|e| invalid(format!("default_ttl: {e}")))?,
            )
        };
        let mut status_ttl: Vec<(u16, Duration)> = vec![];
        for item in get_str_slice_conf(value, "status_ttl").iter() {
            let entry = item
                .split_once(':')
                .and_then(|(status, ttl)| {
                    let status = status.trim().parse::<u16>().ok()?;
                    let ttl = parse_duration(ttl.trim()).ok()?;
                    (100..=599).contains(&status).then_some((status, ttl))
                })
                .ok_or_else(|| {
                    invalid(format!(
                        "status_ttl: {item:?} should be status:duration, like 404:10s"
                    ))
                })?;
            // The answer to a revalidation, which renews what was stored
            // as a 200 for as long as a 200 is kept: a lifetime given to
            // it here was never read.
            if entry.0 == 304 {
                return Err(invalid(
                    "status_ttl: 304 renews a stored 200 and has no lifetime of its own, set the one of 200"
                        .to_string(),
                ));
            }
            if status_ttl.iter().any(|(status, _)| *status == entry.0) {
                return Err(invalid(format!(
                    "status_ttl: {} is there twice",
                    entry.0
                )));
            }
            status_ttl.push(entry);
        }
        let bypass_headers = get_str_slice_conf(value, "bypass_headers")
            .iter()
            .map(|name| {
                HeaderName::from_bytes(name.trim().as_bytes()).map_err(|_| {
                    invalid(format!(
                        "bypass_headers: {name:?} is not a header name"
                    ))
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let names = |key: &str| -> Result<Vec<String>> {
            get_str_slice_conf(value, key)
                .into_iter()
                .map(|name| {
                    let name = name.trim().to_string();
                    if name.is_empty() {
                        return Err(invalid(format!(
                            "{key}: an entry is empty"
                        )));
                    }
                    Ok(name)
                })
                .collect()
        };
        let bypass_cookies = names("bypass_cookies")?;
        let query_rule = match (names("ignore_query")?, names("query_allow")?) {
            (ignore, allow) if !ignore.is_empty() && !allow.is_empty() => {
                return Err(invalid(
                    "ignore_query and query_allow can not both be set"
                        .to_string(),
                ));
            },
            (ignore, _) if !ignore.is_empty() => {
                Some(Arc::new(CacheQueryRule::Ignore(ignore)))
            },
            (_, allow) if !allow.is_empty() => {
                Some(Arc::new(CacheQueryRule::Allow(allow)))
            },
            _ => None,
        };

        let skip_value = get_str_conf(value, "skip");
        let skip = if skip_value.is_empty() {
            None
        } else {
            Some(Regex::new(&skip_value).map_err(|e| Error::Regex {
                category: "cache".to_string(),
                source: Box::new(e),
            })?)
        };

        // The backend comes last, once everything else of the
        // configuration has been read and found good. Making it is what
        // reaches outside this plugin: a directory is created, and the
        // backend of a directory whose parameters changed is replaced.
        // Done first, a configuration refused for another of its settings
        // had already taken the backend away from the plugin it was to
        // replace, which then went on serving with a retired one.
        if let Some(err) = crate::wrong_types_error("cache") {
            return Err(err);
        }
        let cache = new_cache_backend(directory.as_str()).map_err(|e| {
            Error::Invalid {
                category: "cache".to_string(),
                message: e.to_string(),
            }
        })?;
        let eviction = if !eviction {
            None
        } else if cache.max_size > 0 {
            get_eviction_manager(cache.max_size).map(|eviction| {
                eviction as &'static (dyn EvictionManager + Sync)
            })
        } else {
            // Eviction needs a bounded backend to evict against. The file
            // backend does not report a size, so say so instead of leaving
            // the operator believing the cache is capped.
            error!(
                directory,
                "eviction is only supported by the memory cache backend, ignoring it"
            );
            None
        };
        if let Some(namespace) = &namespace
            && let Some(directory) = &cache.directory
            && !pingap_cache::is_dry_run()
        {
            let path = format!("{directory}/{namespace}");
            if let Err(e) = std::fs::create_dir_all(&path) {
                error!(
                    error = e.to_string(),
                    path, "create directory of cache fail"
                );
            }
        }

        let params = Self {
            hash_value,
            http_cache: cache,
            plugin_step: PluginStep::Request,
            eviction,
            predictor: predictor.then(get_predictor),
            lock: get_cache_lock(lock_age.unwrap_or(lock)),
            lock_retries,
            lock_timeout,
            max_ttl,
            stale_if_error,
            stale_while_revalidate,
            use_stale,
            min_uses,
            min_uses_tracker: min_uses.map(|_| MinUsesTracker::default()),
            max_file_size,
            namespace,
            headers,
            vary_headers,
            purge_ip_rules,
            check_cache_control,
            skip,
            default_ttl,
            status_ttl: (!status_ttl.is_empty()).then(|| Arc::new(status_ttl)),
            bypass_headers,
            bypass_cookies,
            query_rule,
            respect_client_no_cache: get_bool_conf(
                value,
                "respect_client_no_cache",
            ),
            cluster_purge: if value.contains_key("cluster_purge") {
                get_bool_conf(value, "cluster_purge")
            } else {
                true
            },
            bypass_range,
            slice_size,
        };
        Ok(params)
    }
}

impl Cache {
    /// Creates a new Cache instance from the provided plugin configuration.
    ///
    /// # Arguments
    /// * `params` - Plugin configuration parameters
    ///
    /// # Returns
    /// * `Result<Self>` - New Cache instance or error if configuration is invalid
    ///
    /// # Logging
    /// Logs debug information about the cache plugin creation
    /// Per-request overrides for pingora's cache lock (`max_lock_retries` and
    /// `wait_timeout`). Returns `None` when neither is configured so pingora
    /// keeps its defaults.
    fn cache_option_overrides(&self) -> Option<CacheOptionOverrides> {
        if self.lock_retries.is_none() && self.lock_timeout.is_none() {
            return None;
        }
        let mut overrides = CacheOptionOverrides::default();
        overrides.max_lock_retries = self.lock_retries;
        overrides.wait_timeout = self.lock_timeout;
        Some(overrides)
    }

    fn apply_cache_info_options(
        &self,
        req_header: &RequestHeader,
        cache_info: &mut CacheInfo,
        revalidate: bool,
    ) {
        cache_info.max_ttl = self.max_ttl;
        cache_info.check_cache_control = self.check_cache_control;
        cache_info.vary_headers = self.vary_headers.clone();
        cache_info.default_ttl = self.default_ttl;
        cache_info.status_ttl = self.status_ttl.clone();
        cache_info.revalidate = revalidate;
        cache_info.stale_if_error = self.stale_if_error;
        cache_info.stale_while_revalidate = self.stale_while_revalidate;
        cache_info.use_stale = self.use_stale;
        if let (Some(min_uses), Some(tracker)) =
            (self.min_uses, &self.min_uses_tracker)
        {
            let host = normalize_cache_host(
                get_request_host(req_header).unwrap_or_default(),
            );
            let raw_query = req_header.uri.query().unwrap_or_default();
            let settled_query = match &self.query_rule {
                Some(rule) => rule.settle_cow(raw_query),
                None => Cow::Borrowed(raw_query),
            };
            let count = tracker.increment(
                self.namespace.as_deref().unwrap_or(""),
                &host,
                req_header.uri.path(),
                &settled_query,
            );
            cache_info.min_uses_blocked = count < u32::from(min_uses);
        }
    }

    pub fn new(params: &PluginConf) -> Result<Self> {
        debug!(
            params = pingap_config::masked_toml(params),
            "new http cache plugin"
        );
        Self::try_from(params)
    }
}

/// Whether `skip` takes the request out of the cache: by its path and
/// query as they were sent, or as the path is read.
///
/// The location a request goes to is chosen by the path with its dot
/// segments, doubled slashes and percent-encoding resolved
/// (`normalize_path`), and that is the path most upstreams answer for.
/// `skip` saw the path as it was sent and nothing else: with
/// `skip = "^/api/"`, written to keep what `/api/` answers out of the
/// cache, `//api/me`, `/./api/me` and `/%61pi/me` were all kept there.
///
/// A match of either takes it out. Skipping is the side that keeps
/// nothing, and a pattern written for the path as it is sent goes on
/// matching what it matched.
fn is_skipped(skip: &Regex, uri: &http::Uri) -> bool {
    let Some(sent) = uri.path_and_query() else {
        return false;
    };
    if skip.is_match(sent.as_str()).unwrap_or_default() {
        return true;
    }
    // Nearly every path is read as it is sent.
    let Cow::Owned(path) = normalize_path(uri.path()) else {
        return false;
    };
    let read = match uri.query() {
        Some(query) => format!("{path}?{query}"),
        None => path,
    };
    skip.is_match(&read).unwrap_or_default()
}

#[async_trait]
impl Plugin for Cache {
    /// Returns the unique hash key for this cache configuration.
    /// Used to identify different cache configurations in the system.
    #[inline]
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_value)
    }

    /// Handles incoming HTTP requests for caching operations.
    ///
    /// # Arguments
    /// * `step` - Current plugin execution step
    /// * `session` - HTTP session containing request/response data
    /// * `ctx` - Ctx context for sharing data between plugins
    ///
    /// # Returns
    /// * `Ok(Some(HttpResponse))` - For immediate responses (e.g., PURGE operations)
    /// * `Ok(None)` - To continue normal request processing
    ///
    /// # Processing Steps
    /// 1. Validates plugin step and HTTP method
    /// 2. Checks skip patterns
    /// 3. Builds cache key from URI and headers
    /// 4. Handles PURGE requests with access control
    /// 5. Configures cache settings for the session
    /// 6. Enables caching with configured components
    /// 7. Sets up size limits and tracking
    #[inline]
    async fn handle_request(
        &self,
        step: PluginStep,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        // Only process if we're in the correct plugin step
        if step != self.plugin_step {
            return Ok(RequestPluginResult::Skipped);
        }

        // Cache operations only support GET/HEAD for retrieval and PURGE for invalidation
        let req_header = session.req_header();
        let method = &req_header.method;
        let is_purge = method.as_str() == "PURGE";
        if !is_purge && method != Method::GET && method != Method::HEAD {
            return Ok(RequestPluginResult::Skipped);
        }

        // Check if request matches skip pattern (if configured)
        if let Some(skip) = &self.skip
            && is_skipped(skip, &req_header.uri)
        {
            if !is_purge {
                self.http_cache
                    .record_phase(pingora::cache::CachePhase::Bypass);
            }
            return Ok(RequestPluginResult::Skipped);
        }

        // A request that asks for another protocol on its connection (a
        // WebSocket handshake) is for the upstream to answer. The key is
        // the method and the url, which a plain `GET` of the same path
        // has too: with the answer to that one kept - a `404`, a page
        // that says to come back with a handshake - every handshake was
        // answered with it for as long as it stayed, and whoever could
        // send the plain request could keep it there.
        if !is_purge && req_header.headers.contains_key(http::header::UPGRADE) {
            self.http_cache
                .record_phase(pingora::cache::CachePhase::Bypass);
            return Ok(RequestPluginResult::Skipped);
        }

        // A request that carries one of these is somebody's own: a
        // session cookie, a preview header. It is not answered with what
        // is cached and what it gets is not kept. A purge is about the
        // url, whoever sends it.
        if !is_purge
            && (self
                .bypass_headers
                .iter()
                .any(|name| req_header.headers.contains_key(name))
                || has_cookie(req_header, &self.bypass_cookies))
        {
            self.http_cache
                .record_phase(pingora::cache::CachePhase::Bypass);
            return Ok(RequestPluginResult::Skipped);
        }

        // Bypass range requests when `bypass_range` is enabled, or when
        // `slice_size` receives a multi-part range (which stitches multiple
        // discontiguous ranges rather than a single contiguous stream).
        if !is_purge
            && ((self.bypass_range
                && req_header.headers.contains_key(http::header::RANGE))
                || (self.slice_size.is_some()
                    && is_multipart_byte_range(req_header)))
        {
            self.http_cache
                .record_phase(pingora::cache::CachePhase::Bypass);
            return Ok(RequestPluginResult::Skipped);
        }

        {
            // The rule the key takes its query by, in place of the query
            // as it came; a purge names the url the same way. The proxy
            // settles the query when it makes the key, once every request
            // plugin has run, and asks the upstream with the same
            // (`CacheInfo::settle_key_query`, `ask_with_key_query`). The
            // request itself stays as the client sent it, for the access
            // log and the plugins after this one.
            let cache_info = ctx.cache.get_or_insert_default();
            cache_info.namespace = self.namespace.clone();
            cache_info.query_rule = self.query_rule.clone();
            // The headers the key is made of: one component for each,
            // kept for a header the request does not have (with the
            // empty ones left out, `X-A: 1` alone and `X-B: 1` alone gave
            // the same key), and none for a request with none of them.
            // What they hold is read when the key is made, like the
            // query: a plugin after this one has set its header by then,
            // see `extract_header_key_slots`.
            cache_info.key_headers.clone_from(&self.headers);
            if !is_purge {
                cache_info.observer = Some(self.http_cache);
            }
        }

        // Handle PURGE requests with IP-based access control
        if is_purge {
            return Ok(RequestPluginResult::Respond(
                self.handle_purge_request(session, ctx).await?,
            ));
        }

        // Configure cache settings for this request
        let revalidate =
            self.respect_client_no_cache && wants_fresh(session.req_header());
        let req_header = session.req_header();
        let has_range = req_header.headers.contains_key(http::header::RANGE);
        if let Some(cache_info) = &mut ctx.cache {
            self.apply_cache_info_options(req_header, cache_info, revalidate);
            if let Some(slice_size) = self.slice_size {
                cache_info.slice = Some(CacheSliceConfig {
                    slice_size,
                    max_file_size: self.max_file_size,
                    storage: self.http_cache,
                    eviction: self.eviction,
                    lock: self.lock,
                    lock_retries: self.lock_retries,
                    lock_timeout: self.lock_timeout,
                });
            }
        }

        if self.slice_size.is_some() {
            if has_range {
                ctx.keep_response_body_plain(None);
            }
            if let Some(stats) = self.http_cache.stats()
                && let Some(cache_info) = ctx.cache.as_mut()
            {
                cache_info.reading_count = Some(stats.reading);
                cache_info.writing_count = Some(stats.writing);
            }
            return Ok(RequestPluginResult::Continue);
        }

        // Enable caching for this session with configured components
        session.cache.enable(
            self.http_cache,
            self.eviction,
            self.predictor,
            self.lock,
            self.cache_option_overrides(),
        );

        // Set maximum cached file size if configured
        if self.max_file_size > 0 {
            session.cache.set_max_file_size_bytes(self.max_file_size);
        }

        // Track cache statistics if available
        if let Some(stats) = self.http_cache.stats()
            && let Some(cache_info) = ctx.cache.as_mut()
        {
            cache_info.reading_count = Some(stats.reading);
            cache_info.writing_count = Some(stats.writing);
        }

        Ok(RequestPluginResult::Continue)
    }
}

register_plugin!("cache", Cache);
