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

use super::{
    Error, get_bool_conf, get_hash_key, get_int_conf, get_str_conf,
    get_str_slice_conf,
};
use ahash::{AHashMap, RandomState};
use async_trait::async_trait;
use bytes::Bytes;
use bytesize::ByteSize;
use fancy_regex::Regex;
use http::header::{CACHE_CONTROL, PRAGMA};
use http::{HeaderName, HeaderValue, Method, StatusCode};
use pingap_cache::{
    CachePurgeEvent, HttpCache, ResourcePurgeSpec, broadcast_purge,
    new_cache_backend, parse_cache_tag_headers,
};
use pingap_config::{PluginCategory, PluginConf};
use pingap_core::{
    CacheInfo, CacheQueryRule, CacheResourceKeyspace, CacheSliceConfig,
    CacheTargetUri, CacheUseStale, Ctx, HttpResponse, Plugin, PluginStep,
    RequestPluginResult, VariantSpec, ensure_verified_client_ip,
    get_request_host, normalize_cache_host, normalize_path,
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
use std::hash::{BuildHasher, Hasher};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::LazyLock;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::time::Duration;
use tracing::{debug, error};

type Result<T> = std::result::Result<T, Error>;

const MIN_USES_SHARDS: usize = 16;
const MIN_USES_SHARD_CAP: usize = 4096;

static HEADER_CACHE_TAG: HeaderName = HeaderName::from_static("cache-tag");
static HEADER_X_CACHE_TAG: HeaderName = HeaderName::from_static("x-cache-tag");
static HEADER_X_PURGED_COUNT: HeaderName =
    HeaderName::from_static("x-purged-count");

#[derive(Clone, Copy)]
struct MinUsesEntry {
    count: u32,
    seq: u64,
}

#[derive(Default)]
struct MinUsesShardInner {
    entries: AHashMap<u64, MinUsesEntry>,
    next_seq: u64,
}

impl MinUsesShardInner {
    fn evict_oldest_half(&mut self, max_per_shard: usize) {
        let evict_count = (max_per_shard / 2).max(1);
        if self.entries.len() < evict_count {
            return;
        }
        let mut seqs: Vec<u64> =
            self.entries.values().map(|entry| entry.seq).collect();
        if seqs.len() < evict_count {
            return;
        }
        let (_, pivot, _) = seqs.select_nth_unstable(evict_count - 1);
        let cutoff = *pivot;
        self.entries.retain(|_, entry| entry.seq > cutoff);
    }

    fn record(&mut self, key: u64, max_per_shard: usize) -> u32 {
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.count = entry.count.saturating_add(1);
            entry.seq = seq;
            return entry.count;
        }
        if self.entries.len() >= max_per_shard {
            self.evict_oldest_half(max_per_shard);
        }
        self.entries.insert(key, MinUsesEntry { count: 1, seq });
        1
    }
}

#[repr(align(128))]
#[derive(Default)]
struct MinUsesShard {
    inner: parking_lot::Mutex<MinUsesShardInner>,
}

struct MinUsesTracker {
    shards: [MinUsesShard; MIN_USES_SHARDS],
    hasher: RandomState,
    max_per_shard: usize,
}

impl Default for MinUsesTracker {
    fn default() -> Self {
        Self::with_shard_cap(MIN_USES_SHARD_CAP)
    }
}

impl MinUsesTracker {
    fn with_shard_cap(max_per_shard: usize) -> Self {
        Self {
            shards: std::array::from_fn(|_| MinUsesShard::default()),
            hasher: RandomState::new(),
            max_per_shard: max_per_shard.max(1),
        }
    }

    fn hash_key(
        &self,
        namespace: &str,
        host: &str,
        path: &str,
        settled_query: &str,
    ) -> u64 {
        let mut h = self.hasher.build_hasher();
        for part in [namespace, host, path, settled_query] {
            h.write_usize(part.len());
            h.write(part.as_bytes());
        }
        h.finish()
    }

    fn increment(
        &self,
        namespace: &str,
        host: &str,
        path: &str,
        settled_query: &str,
    ) -> u32 {
        let key = self.hash_key(namespace, host, path, settled_query);
        let shard = &self.shards[(key as usize) % MIN_USES_SHARDS];
        shard.inner.lock().record(key, self.max_per_shard)
    }
}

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

fn purge_count_response(count: usize) -> HttpResponse {
    let mut resp = HttpResponse::no_content();
    resp.headers
        .get_or_insert_with(Vec::new)
        .push((HEADER_X_PURGED_COUNT.clone(), HeaderValue::from(count)));
    resp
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

    async fn handle_tag_purge(
        &self,
        tags: &[String],
    ) -> pingora::Result<HttpResponse> {
        let ns = self.namespace.as_deref().unwrap_or("");
        let purged = self.http_cache.purge_by_tags(Some(ns), tags).await?;
        let count = purged.len();
        if self.cluster_purge && !tags.is_empty() {
            broadcast_purge(CachePurgeEvent::tags(
                self.http_cache.directory.clone(),
                Some(ns.to_string()),
                tags.to_vec(),
            ));
        }
        Ok(purge_count_response(count))
    }

    async fn handle_namespace_purge(&self) -> pingora::Result<HttpResponse> {
        let Some(namespace) = &self.namespace else {
            return Ok(HttpResponse {
                status: StatusCode::NOT_IMPLEMENTED,
                body: Bytes::from_static(
                    b"namespace purge requires the namespace option",
                ),
                ..Default::default()
            });
        };
        let result = self.http_cache.purge_namespace(namespace).await?;
        let Some(stats) = result else {
            return Ok(HttpResponse {
                status: StatusCode::NOT_IMPLEMENTED,
                body: Bytes::from_static(
                    b"namespace purge is not supported by the memory cache backend",
                ),
                ..Default::default()
            });
        };
        if self.cluster_purge {
            broadcast_purge(CachePurgeEvent::namespace(
                self.http_cache.directory.clone(),
                namespace.clone(),
            ));
        }
        Ok(HttpResponse::text(format!(
            "purged: {}, fail: {}",
            stats.success, stats.fail
        )))
    }

    async fn handle_prefix_purge(
        &self,
        req_header: &RequestHeader,
        path: &str,
    ) -> pingora::Result<HttpResponse> {
        let prefix = &path[..path.len() - 1];
        let host_and_prefix =
            CacheTargetUri::from_request_prefix(req_header, prefix);
        let ns = self.namespace.as_deref().unwrap_or("");
        let purged = self
            .http_cache
            .purge_by_prefix(ns, &host_and_prefix)
            .await?;
        let count = purged.len();
        if self.cluster_purge {
            broadcast_purge(CachePurgeEvent::prefix(
                self.http_cache.directory.clone(),
                ns.to_string(),
                host_and_prefix,
            ));
        }
        Ok(purge_count_response(count))
    }

    async fn handle_exact_purge(
        &self,
        session: &Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<HttpResponse> {
        // Cached GET/HEAD representations, negotiated coding/format variants,
        // `slice=meta`, and all worker-local `Cache Slice` segments belong to
        // one `Cache Keyspace`; let `HttpCache::purge_resource` and cluster
        // peers cascade-invalidate all of them within the request's scope.
        if let Some(cache) = ctx.cache.as_mut() {
            cache.settle_key_query(session.req_header());
        }
        let Some(keyspace) =
            CacheResourceKeyspace::from_ctx(ctx, session.req_header())
        else {
            return Ok(HttpResponse::no_content());
        };
        let spec =
            ResourcePurgeSpec::scoped(keyspace, VariantSpec::from_ctx(ctx));
        self.http_cache.purge_resource(&spec).await?;
        if self.cluster_purge {
            broadcast_purge(CachePurgeEvent::resource(
                self.http_cache.directory.clone(),
                spec,
            ));
        }
        Ok(HttpResponse::no_content())
    }

    async fn handle_purge_request(
        &self,
        session: &Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<HttpResponse> {
        // Not the plain client ip: without trusted proxies that is
        // whatever `X-Forwarded-For` says.
        let ip = ensure_verified_client_ip(session, ctx);
        let found = match self.purge_ip_rules.is_match(ip) {
            Ok(matched) => matched,
            Err(e) => return Ok(HttpResponse::bad_request(e.to_string())),
        };
        if !found {
            return Ok(HttpResponse {
                status: StatusCode::FORBIDDEN,
                body: Bytes::from_static(b"Forbidden, ip is not allowed"),
                ..Default::default()
            });
        }

        let req_header = session.req_header();
        let has_tag_header = req_header.headers.contains_key(&HEADER_CACHE_TAG)
            || req_header.headers.contains_key(&HEADER_X_CACHE_TAG);
        if has_tag_header {
            let tags = parse_cache_tag_headers(
                req_header.headers.get_all(&HEADER_CACHE_TAG).iter().chain(
                    req_header.headers.get_all(&HEADER_X_CACHE_TAG).iter(),
                ),
            );
            return self.handle_tag_purge(&tags).await;
        }

        let path = req_header.uri.path();
        if path == "/*" {
            return self.handle_namespace_purge().await;
        }
        if path.len() > 2 && path.ends_with('*') {
            return self.handle_prefix_purge(req_header, path).await;
        }
        self.handle_exact_purge(session, ctx).await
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

static METHOD_PURGE: LazyLock<Method> = LazyLock::new(|| {
    Method::from_bytes(b"PURGE").expect("Failed to create PURGE method")
});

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
        let is_purge = method == *METHOD_PURGE;
        if ![&Method::GET, &Method::HEAD, &*METHOD_PURGE].contains(&method) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_config::PluginConf;
    use pingap_core::{Ctx, PluginStep, SliceSlot, get_cache_key};
    use pingora::cache::Storage;
    use pingora::cache::key::CacheHashKey;
    use pingora::http::RequestHeader;
    use pingora::proxy::Session;
    use pretty_assertions::assert_eq;
    use tokio_test::io::Builder;

    #[test]
    fn test_cache_params() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.blocking_read();
        let params = Cache::try_from(
            &toml::from_str::<PluginConf>(
                r###"
eviction = true
headers = ["Accept-Encoding"]
lock = "2s"
lock_retries = 5
max_file_size = "100kb"
predictor = true
max_ttl = "1m"
vary_headers = ["Accept-Encoding", " accept "]
"###,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            Some(vec!["accept-encoding".to_string(), "accept".to_string()]),
            params.vary_headers.as_deref().cloned()
        );
        assert_eq!(Some(5), params.lock_retries);
        assert_eq!(
            Some(5),
            params.cache_option_overrides().unwrap().max_lock_retries
        );
        assert_eq!(true, params.eviction.is_some());
        assert_eq!(
            r#"Some(["Accept-Encoding"])"#,
            format!("{:?}", params.headers)
        );
        assert_eq!(true, params.lock.is_some());
        assert_eq!(100 * 1000, params.max_file_size);
        assert_eq!(60, params.max_ttl.unwrap().as_secs());
        assert_eq!(true, params.predictor.is_some());

        // Unset leaves pingora's defaults alone; negatives are rejected.
        let params = Cache::try_from(
            &toml::from_str::<PluginConf>(r###"lock = "1s""###).unwrap(),
        )
        .unwrap();
        assert_eq!(None, params.lock_retries);
        assert_eq!(true, params.cache_option_overrides().is_none());
        let err = Cache::try_from(
            &toml::from_str::<PluginConf>("lock_retries = -1").unwrap(),
        )
        .err()
        .unwrap()
        .to_string();
        assert_eq!(true, err.contains("lock_retries"), "{err}");
    }

    /// Regression: `eviction` and `predictor` were on whenever the key was
    /// there, so `false` - what the admin form saves for "No" - enabled
    /// them.
    #[test]
    fn test_cache_flags_are_read_by_their_value() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.blocking_read();
        let cache = |conf: &str| {
            Cache::try_from(&toml::from_str::<PluginConf>(conf).unwrap())
                .unwrap()
        };
        let off = cache("eviction = false\npredictor = false");
        assert_eq!(true, off.eviction.is_none());
        assert_eq!(true, off.predictor.is_none());
        let unset = cache("");
        assert_eq!(true, unset.eviction.is_none());
        assert_eq!(true, unset.predictor.is_none());
        let on = cache("eviction = true\npredictor = true");
        assert_eq!(true, on.eviction.is_some());
        assert_eq!(true, on.predictor.is_some());
    }

    /// Regression: the values of the configured headers went into the key
    /// without their place, the empty ones left out, so `X-A: 1` alone and
    /// `X-B: 1` alone shared an entry.
    #[tokio::test]
    async fn test_cache_key_keeps_a_slot_per_header() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
        let cache = Cache::try_from(
            &toml::from_str::<PluginConf>("headers = [\"X-A\", \"X-B\"]")
                .unwrap(),
        )
        .unwrap();
        // What the key has in front of the method and the url, for a
        // request with `headers`, to which a plugin after the cache then
        // does `later`.
        let key_with =
            async |headers: &str, later: &dyn Fn(&mut RequestHeader)| {
                let input = format!("GET /a HTTP/1.1\r\n{headers}\r\n");
                let mock_io = Builder::new().read(input.as_bytes()).build();
                let mut session = Session::new_h1(Box::new(mock_io));
                session.read_request().await.unwrap();
                let mut ctx = Ctx::default();
                cache
                    .handle_request(PluginStep::Request, &mut session, &mut ctx)
                    .await
                    .unwrap();
                later(session.req_header_mut());
                let key = get_cache_key(&ctx, "GET", session.req_header());
                key.primary_key_str()
                    .unwrap_or_default()
                    .strip_suffix("GET:/a")
                    .unwrap()
                    .to_string()
            };
        let key_of = async |headers: &str| key_with(headers, &|_| {}).await;
        assert_eq!("1::", key_of("X-A: 1\r\n").await);
        assert_eq!(":1:", key_of("X-B: 1\r\n").await);
        assert_eq!("1:2:", key_of("X-A: 1\r\nX-B: 2\r\n").await);
        // None of them: nothing is added, as before.
        assert_eq!("", key_of("").await);
        // A `:` in a value cannot move the border between two of them.
        let split = key_of("X-A: https://a.com\r\n").await;
        let shifted = key_of("X-A: https\r\nX-B: //a.com:\r\n").await;
        assert_eq!("https%3A//a.com::", split);
        assert_eq!("https://a.com%3A:", shifted);
        assert_eq!("50%25::", key_of("X-A: 50%\r\n").await);

        // Regression: the headers were read when the cache plugin ran. One
        // that a plugin listed after it sets - `jwt` passing a claim on -
        // was not in the key, and the page of one user was the next
        // one's. They are read when the key is made.
        let set = |value: &'static str| {
            move |header: &mut RequestHeader| {
                header.insert_header("X-A", value).unwrap();
            }
        };
        let alice = key_with("", &set("alice")).await;
        let bob = key_with("", &set("bob")).await;
        assert_eq!("alice::", alice);
        assert_ne!(alice, bob);
        // What the client itself sent under the name does not stand in
        // for what the plugin put there: the key is of what the upstream
        // is asked with.
        assert_eq!("alice::", key_with("X-A: bob\r\n", &set("alice")).await);
        // And a purge that names the variant by sending the header finds
        // the entry such a request made.
        assert_eq!(alice, key_of("X-A: alice\r\n").await);
        // Every line of a header, as the upstream gets them.
        let append = |header: &mut RequestHeader| {
            header.append_header("X-A", "more").unwrap();
        };
        assert_eq!("one, more::", key_with("X-A: one\r\n", &append).await);
        assert_eq!("one, two::", key_of("X-A: one\r\nX-A: two\r\n").await);
    }

    /// A request that asks for another protocol on its connection is not
    /// answered from the cache and what it gets is not kept. Regression:
    /// the key of a WebSocket handshake is the one of a plain `GET` of
    /// its path, and with the answer to that one kept every handshake
    /// got it.
    #[tokio::test]
    async fn test_cache_leaves_upgrade_requests() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
        let cache = Cache::try_from(&toml::from_str::<PluginConf>("").unwrap())
            .unwrap();
        for (headers, cached) in [
            ("", true),
            ("Connection: Upgrade\r\nUpgrade: websocket\r\n", false),
        ] {
            let input = format!("GET /cable HTTP/1.1\r\n{headers}\r\n");
            let mock_io = Builder::new().read(input.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            cache
                .handle_request(PluginStep::Request, &mut session, &mut ctx)
                .await
                .unwrap();
            assert_eq!(cached, session.cache.enabled(), "{headers}");
        }
    }

    #[test]
    fn test_key_query() {
        let ignore = CacheQueryRule::Ignore(vec![
            "utm_source".to_string(),
            "fbclid".to_string(),
        ]);
        // In the order of the names, whatever order they came in.
        assert_eq!("a=1&b=2", ignore.key_query("b=2&a=1"));
        assert_eq!("a=1&b=2", ignore.key_query("a=1&b=2"));
        // What is ignored is gone, wherever it stands.
        assert_eq!(
            "a=1&b=2",
            ignore.key_query("utm_source=x&b=2&fbclid=y&a=1")
        );
        assert_eq!("", ignore.key_query("utm_source=x"));
        assert_eq!("", ignore.key_query(""));
        // The same name twice keeps its order: it may mean something.
        assert_eq!("a=1&id=2&id=1", ignore.key_query("id=2&id=1&a=1"));
        // A name is the whole name, and a parameter may have no value.
        assert_eq!(
            "debug&utm_source2=x",
            ignore.key_query("utm_source2=x&&debug")
        );

        let allow =
            CacheQueryRule::Allow(vec!["page".to_string(), "size".to_string()]);
        assert_eq!("page=2&size=10", allow.key_query("size=10&x=1&page=2"));
        assert_eq!("", allow.key_query("x=1&y=2"));
    }

    #[test]
    fn test_cache_control_params() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.blocking_read();
        let new = |conf: &str| {
            Cache::try_from(&toml::from_str::<PluginConf>(conf).unwrap())
        };
        let cache = new(
            "default_ttl = \"30s\"\nstatus_ttl = [\"404:10s\", \" 301 : 1h \", \"500:0s\"]\nbypass_headers = [\"X-Preview\"]\nbypass_cookies = [\"session\"]\nignore_query = [\"utm_source\"]\nrespect_client_no_cache = true",
        )
        .unwrap();
        assert_eq!(Some(Duration::from_secs(30)), cache.default_ttl);
        assert_eq!(
            Some(Arc::new(vec![
                (404, Duration::from_secs(10)),
                (301, Duration::from_secs(3600)),
                (500, Duration::ZERO),
            ])),
            cache.status_ttl
        );
        assert_eq!(vec!["x-preview"], cache.bypass_headers);
        assert_eq!(vec!["session"], cache.bypass_cookies);
        assert_eq!(
            Some(Arc::new(CacheQueryRule::Ignore(vec![
                "utm_source".to_string()
            ]))),
            cache.query_rule
        );
        assert_eq!(true, cache.respect_client_no_cache);
        // None of it unless it is asked for.
        let plain = new("").unwrap();
        assert_eq!(None, plain.default_ttl);
        assert_eq!(None, plain.status_ttl);
        assert_eq!(None, plain.query_rule);
        assert_eq!(false, plain.respect_client_no_cache);

        let error = |conf: &str| new(conf).err().unwrap().to_string();
        let prefix = "Plugin cache invalid, message: ";
        for (conf, message) in [
            (
                "status_ttl = [\"404\"]",
                r#"status_ttl: "404" should be status:duration, like 404:10s"#,
            ),
            (
                "status_ttl = [\"abc:10s\"]",
                r#"status_ttl: "abc:10s" should be status:duration, like 404:10s"#,
            ),
            (
                "status_ttl = [\"99:10s\"]",
                r#"status_ttl: "99:10s" should be status:duration, like 404:10s"#,
            ),
            (
                "status_ttl = [\"404:soon\"]",
                r#"status_ttl: "404:soon" should be status:duration, like 404:10s"#,
            ),
            (
                "status_ttl = [\"404:1s\", \"404:2s\"]",
                "status_ttl: 404 is there twice",
            ),
            (
                "status_ttl = [\"304:1m\"]",
                "status_ttl: 304 renews a stored 200 and has no lifetime of its own, set the one of 200",
            ),
            (
                "bypass_headers = [\"X Preview\"]",
                r#"bypass_headers: "X Preview" is not a header name"#,
            ),
            (
                "bypass_cookies = [\" \"]",
                "bypass_cookies: an entry is empty",
            ),
            (
                "ignore_query = [\"a\"]\nquery_allow = [\"b\"]",
                "ignore_query and query_allow can not both be set",
            ),
        ] {
            assert_eq!(format!("{prefix}{message}"), error(conf), "{conf}");
        }
        assert_eq!(
            true,
            error("default_ttl = \"soon\"")
                .starts_with(&format!("{prefix}default_ttl: "))
        );
    }

    /// Regression: the query of the key was taken when the cache plugin
    /// ran, and the upstream asked with it. A `key_auth` listed after the
    /// cache takes its credential out of the query (`hide_credentials`)
    /// - and the upstream got it all the same, and each holder of a key
    /// an entry of their own.
    #[tokio::test]
    async fn test_key_query_is_of_the_request_the_plugins_leave() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
        let cache = Cache::try_from(
            &toml::from_str::<PluginConf>("ignore_query = [\"utm_source\"]")
                .unwrap(),
        )
        .unwrap();
        let auth = crate::key_auth::KeyAuth::new(
            &toml::from_str::<PluginConf>(
                "query = \"apikey\"\nkeys = [\"S\"]\nhide_credentials = true",
            )
            .unwrap(),
        )
        .unwrap();
        let mock_io = Builder::new()
            .read(b"GET /x?apikey=S&utm_source=mail&a=1 HTTP/1.1\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        for plugin in [&cache as &dyn Plugin, &auth] {
            let result = plugin
                .handle_request(PluginStep::Request, &mut session, &mut ctx)
                .await
                .unwrap();
            assert_eq!(true, result == RequestPluginResult::Continue);
        }
        // What the proxy does from here: the key, then the upstream.
        let info = ctx.cache.as_mut().unwrap();
        info.settle_key_query(session.req_header());
        let mut upstream_request = session.req_header().clone();
        assert_eq!(true, info.ask_with_key_query(&mut upstream_request));
        assert_eq!("/x?a=1", upstream_request.uri.to_string());
        let key = pingap_core::get_cache_key(&ctx, "GET", session.req_header());
        assert_eq!(Some("GET:/x?a=1"), key.primary_key_str());
    }

    /// What the plugin tells the proxy about a request: whether the cache
    /// is asked at all, what the key is made of, and whether the client
    /// gets its copy checked.
    #[tokio::test]
    async fn test_cache_control_of_a_request() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
        let cache = Cache::try_from(
            &toml::from_str::<PluginConf>(
                "bypass_headers = [\"X-Preview\"]\nbypass_cookies = [\"session\"]\nignore_query = [\"utm_source\"]\nrespect_client_no_cache = true\ndefault_ttl = \"30s\"",
            )
            .unwrap(),
        )
        .unwrap();
        let handle = async |cache: &Cache, target: &str, headers: &str| {
            let input = format!("GET {target} HTTP/1.1\r\n{headers}\r\n");
            let mock_io = Builder::new().read(input.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            let result = cache
                .handle_request(PluginStep::Request, &mut session, &mut ctx)
                .await
                .unwrap();
            // As the proxy does when it makes the key.
            if let Some(info) = ctx.cache.as_mut() {
                info.settle_key_query(session.req_header());
            }
            let key =
                pingap_core::get_cache_key(&ctx, "GET", session.req_header());
            // What the upstream is asked with, which the proxy makes of
            // the request once it goes there, and the request itself.
            let mut upstream_request = session.req_header().clone();
            if let Some(info) = &ctx.cache {
                assert_eq!(
                    true,
                    info.ask_with_key_query(&mut upstream_request)
                );
            }
            let sent = upstream_request.uri.to_string();
            let asked = session.req_header().uri.to_string();
            (
                result == RequestPluginResult::Continue
                    && session.cache.enabled(),
                key.primary_key_str().unwrap_or_default().to_string(),
                ctx.cache.unwrap_or_default(),
                (sent, asked),
            )
        };

        // The key has the parameters in order and none that is ignored,
        // and the upstream is asked with the same.
        let (cached, key, info, (sent, asked)) =
            handle(&cache, "/list?b=2&utm_source=mail&a=1", "").await;
        assert_eq!(true, cached);
        assert_eq!("GET:/list?a=1&b=2", key);
        assert_eq!("/list?a=1&b=2", sent);
        // The request is left as the client sent it: that is what the
        // access log and the plugins after this one see.
        assert_eq!("/list?b=2&utm_source=mail&a=1", asked);
        assert_eq!(Some(Duration::from_secs(30)), info.default_ttl);
        assert_eq!(false, info.revalidate);
        let (_, same, _, (sent, asked)) =
            handle(&cache, "/list?a=1&b=2", "").await;
        assert_eq!(key, same);
        // As it came: nothing to put in its place.
        assert_eq!(("/list?a=1&b=2", "/list?a=1&b=2"), (&*sent, &*asked));
        // Nothing left of the query is no query.
        let (_, bare, _, (sent, _)) =
            handle(&cache, "/list?utm_source=mail", "").await;
        assert_eq!("GET:/list", bare);
        assert_eq!("/list", sent);

        // Regression: the key was made of the parameters the rule names
        // and the upstream was asked with all of them. Spelled so that
        // the rule does not know it and the upstream does, a parameter
        // was out of the key and in the response: page 2, stored as the
        // page without a number.
        let allow = Cache::try_from(
            &toml::from_str::<PluginConf>("query_allow = [\"page\"]").unwrap(),
        )
        .unwrap();
        for target in [
            "/list?p%61ge=2",
            "/list?Page=2",
            "/list?x=1;page=2",
            "/list?x=1&p%61ge=2",
        ] {
            let (_, key, _, (sent, _)) = handle(&allow, target, "").await;
            assert_eq!(
                ("GET:/list", "/list"),
                (key.as_str(), sent.as_str()),
                "{target}"
            );
        }
        let (_, key, _, (sent, _)) =
            handle(&allow, "/list?x=1&page=2", "").await;
        assert_eq!(
            ("GET:/list?page=2", "/list?page=2"),
            (key.as_str(), sent.as_str())
        );
        // The same with a list of what is left out: what hides behind
        // the name of a parameter that is ignored goes with it.
        let (_, key, _, (sent, _)) =
            handle(&cache, "/list?utm_source=x;page=2&a=1", "").await;
        assert_eq!(
            ("GET:/list?a=1", "/list?a=1"),
            (key.as_str(), sent.as_str())
        );

        // Somebody's own request: the cache is not asked. Also with a
        // cookie next to it that is not ASCII, which browsers send as it
        // is and which used to hide every cookie of the header.
        for headers in [
            "X-Preview: 1\r\n",
            "Cookie: theme=dark; session=abc\r\n",
            "Cookie: session=abc\r\n",
            "Cookie: name=张三; session=abc\r\n",
            "Cookie: theme=dark\r\nCookie: session=abc\r\n",
        ] {
            let (cached, ..) = handle(&cache, "/list", headers).await;
            assert_eq!(false, cached, "{headers}");
        }
        // Another cookie is not, nor one that only starts or ends the
        // same.
        for headers in [
            "Cookie: theme=dark\r\n",
            "Cookie: session2=abc; my_session=abc\r\n",
            "Cookie: name=session\r\n",
        ] {
            let (cached, ..) = handle(&cache, "/list", headers).await;
            assert_eq!(true, cached, "{headers}");
        }

        // A reload asks for a checked copy, and gets one where the plugin
        // says clients may.
        for headers in [
            "Cache-Control: no-cache\r\n",
            "Cache-Control: max-age=0\r\n",
            "Cache-Control: no-store, No-Cache\r\n",
            "Pragma: no-cache\r\n",
        ] {
            let (cached, _, info, _) = handle(&cache, "/list", headers).await;
            assert_eq!(true, cached, "{headers}");
            assert_eq!(true, info.revalidate, "{headers}");
        }
        let (_, _, info, _) =
            handle(&cache, "/list", "Cache-Control: max-age=60\r\n").await;
        assert_eq!(false, info.revalidate);

        // Without the options the key is the query as it came, and a
        // client's `no-cache` is not gone by.
        let plain = Cache::try_from(&toml::from_str::<PluginConf>("").unwrap())
            .unwrap();
        let (cached, key, info, (sent, asked)) = handle(
            &plain,
            "/list?b=2&a=1",
            "Cache-Control: no-cache\r\nCookie: session=abc\r\n",
        )
        .await;
        assert_eq!(true, cached);
        assert_eq!("GET:/list?b=2&a=1", key);
        assert_eq!(("/list?b=2&a=1", "/list?b=2&a=1"), (&*sent, &*asked));
        assert_eq!(false, info.revalidate);
        assert_eq!(None, info.key_query);
    }

    /// The backend is made once the rest of the configuration is known to
    /// be good. Made first, a configuration that was then refused had
    /// created its directory already - and, on a reload, replaced the
    /// backend of the plugin that stayed in use.
    #[test]
    fn test_cache_backend_is_made_last() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("cache");
        let build = |extra: &str| {
            crate::build_plugin("cache", || {
                Cache::try_from(
                    &toml::from_str::<PluginConf>(&format!(
                        "directory = \"{}\"\n{extra}",
                        dir.display()
                    ))
                    .unwrap(),
                )
            })
        };
        for extra in [
            "max_ttl = \"oops\"",
            "skip = \"(\"",
            "purge_ip_list = [\"nope\"]",
            // of the wrong type, which is only reported after the build
            "eviction = \"yes\"",
            "check_cache_control = \"yes\"",
        ] {
            assert_eq!(true, build(extra).is_err(), "{extra}");
            assert_eq!(false, dir.exists(), "{extra}");
        }
        assert_eq!(true, build("").is_ok());
        assert_eq!(true, dir.exists());
    }

    /// Regression: only 1, 2 and 3 second locks used to be honoured, every
    /// other value silently disabled locking altogether.
    #[test]
    fn test_cache_lock_any_duration() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.blocking_read();
        let lock_of = |lock: &str| {
            Cache::try_from(
                &toml::from_str::<PluginConf>(&format!(
                    r###"lock = "{lock}""###
                ))
                .unwrap(),
            )
            .unwrap()
            .lock
            .is_some()
        };

        for lock in ["1s", "2s", "3s", "5s", "30s", "500ms", "1m"] {
            assert_eq!(true, lock_of(lock), "lock({lock}) was disabled");
        }
        // Zero explicitly means "no lock".
        assert_eq!(false, lock_of("0s"));
    }
    #[tokio::test]
    async fn test_cache() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
        let cache = Cache::try_from(
            &toml::from_str::<PluginConf>(
                r###"
namespace = "pingap"
eviction = true
headers = ["Accept-Encoding"]
purge_ip_list = ["127.0.0.1"]
lock = "2s"
max_file_size = "100kb"
predictor = true
max_ttl = "1m"
"###,
            )
            .unwrap(),
        )
        .unwrap();

        let headers = ["Accept-Encoding: gzip"].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        cache
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!(
            "pingap",
            ctx.cache.as_ref().unwrap().namespace.as_ref().unwrap()
        );
        assert_eq!(
            Some("pingapgzip:GET:/vicanso/pingap?size=1"),
            get_cache_key(&ctx, "GET", session.req_header()).primary_key_str()
        );
        assert_eq!(true, session.cache.enabled());
        assert_eq!(100 * 1000, cache.max_file_size);
    }

    /// Regression: `skip` was matched against the path as it was sent,
    /// while the location - and the upstream - go by the path as it is
    /// read. Whatever `skip = "^/api/"` was to keep out of the cache got
    /// in with a second slash in front of it.
    #[tokio::test]
    async fn test_skip_goes_by_the_path_as_it_is_read_too() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
        let cache = Cache::try_from(
            &toml::from_str::<PluginConf>(
                "skip = \"^/api/|[?&]preview=\"\nmax_ttl = \"1m\"\n",
            )
            .unwrap(),
        )
        .unwrap();
        let skipped = async |path: &str| {
            let input_header = format!("GET {path} HTTP/1.1\r\n\r\n");
            let mock_io = Builder::new().read(input_header.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let result = cache
                .handle_request(
                    PluginStep::Request,
                    &mut session,
                    &mut Ctx::default(),
                )
                .await
                .unwrap();
            assert_eq!(
                matches!(result, RequestPluginResult::Skipped),
                !session.cache.enabled(),
                "{path}"
            );
            !session.cache.enabled()
        };
        for path in [
            "/api/me",
            "//api/me",
            "/./api/me",
            "/x/../api/me",
            "/%61pi/me",
            "/api//me?a=1",
            // The query is a part of what is matched, as it is sent.
            "/page?preview=1",
            "//page?a=1&preview=1",
        ] {
            assert_eq!(true, skipped(path).await, "{path}");
        }
        for path in ["/page", "//page", "/apis/me", "/x/api/me", "/page?a=1"] {
            assert_eq!(false, skipped(path).await, "{path}");
        }

        // What a pattern matches of the path as it is sent, it still does.
        let pattern = Regex::new("^//internal/|%2e").unwrap();
        for (path, expected) in [
            ("//internal/x", true),
            ("/internal/x", false),
            ("/a/%2e%2e/b", true),
            ("/b", false),
        ] {
            let uri: http::Uri = path.parse().unwrap();
            assert_eq!(expected, is_skipped(&pattern, &uri), "{path}");
        }
    }

    async fn purge(cache: &Cache, path: &str) -> HttpResponse {
        let input_header = format!("PURGE {path} HTTP/1.1\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        // The mock io has no peer address; the proxy records it here when
        // the request comes in.
        ctx.conn.remote_addr = Some("127.0.0.1".into());
        let result = cache
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        let RequestPluginResult::Respond(resp) = result else {
            panic!("purge must respond, got a pass-through");
        };
        resp
    }

    /// Regression: a purge removed the entry under its own key. With a
    /// plugin that makes the coding a part of the key that is the entry of
    /// a request that accepts none, and the compressed ones stayed.
    #[tokio::test]
    async fn test_purge_removes_every_key_variant() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
        let cache = Cache::try_from(
            &toml::from_str::<PluginConf>(
                r###"
namespace = "purge-variants"
purge_ip_list = ["127.0.0.1"]
"###,
            )
            .unwrap(),
        )
        .unwrap();
        let alternatives = Arc::new(vec![
            vec![],
            vec!["zstd".to_string()],
            vec!["gzip".to_string()],
        ]);
        // What the compression plugin leaves in the context of a request
        // that takes `coding`.
        let request = async |method: &str, coding: Option<&str>| {
            let input = format!("{method} /x HTTP/1.1\r\nHost: a.test\r\n\r\n");
            let mock_io = Builder::new().read(input.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            ctx.conn.remote_addr = Some("127.0.0.1".into());
            ctx.push_cache_key_variant(
                coding
                    .map(|coding| coding.to_string())
                    .into_iter()
                    .collect(),
                alternatives.clone(),
            );
            (session, ctx)
        };
        let obj = pingap_cache::CacheObject {
            meta: (Bytes::from_static(b"m"), Bytes::from_static(b"h")),
            body: Bytes::from_static(b"body"),
        };
        let key_of = async |method: &str, coding: Option<&str>| {
            let (session, mut ctx) = request("GET", coding).await;
            ctx.cache.as_mut().unwrap().namespace =
                Some("purge-variants".to_string());
            get_cache_key(&ctx, method, session.req_header())
        };
        let stored = async |method: &str, coding: Option<&str>| {
            let key = key_of(method, coding).await;
            cache
                .http_cache
                .cache
                .get(&key.combined(), key.user_tag().as_bytes())
                .await
                .unwrap()
                .is_some()
        };
        let entries = [
            ("GET", None),
            ("GET", Some("gzip")),
            ("HEAD", Some("gzip")),
            ("GET", Some("zstd")),
        ];
        for (method, coding) in entries {
            let key = key_of(method, coding).await;
            cache
                .http_cache
                .cache
                .put(&key.combined(), key.user_tag().as_bytes(), obj.clone())
                .await
                .unwrap();
            assert_eq!(true, stored(method, coding).await);
        }

        // A purge that names no coding, as `curl -X PURGE` sends it.
        let (mut session, mut ctx) = request("PURGE", None).await;
        let result = cache
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        let RequestPluginResult::Respond(resp) = result else {
            panic!("purge must respond");
        };
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        for (method, coding) in entries {
            assert_eq!(
                false,
                stored(method, coding).await,
                "{method} {coding:?} is still there"
            );
        }
    }

    #[tokio::test]
    async fn test_purge_namespace_memory_backend_unsupported() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
        // No directory -> memory backend, which cannot enumerate entries.
        let cache = Cache::try_from(
            &toml::from_str::<PluginConf>(
                r###"
namespace = "purge-mem"
purge_ip_list = ["127.0.0.1"]
"###,
            )
            .unwrap(),
        )
        .unwrap();
        let resp = purge(&cache, "/*").await;
        assert_eq!(StatusCode::NOT_IMPLEMENTED, resp.status);
    }

    #[tokio::test]
    async fn test_purge_namespace_file_backend() {
        // Keys of the shape pingora gives: a namespace purge only takes
        // files named like them for the cache's own.
        const PURGE_KEY: &str = "00000000000000000000000000000001";
        const OTHER_KEY: &str = "00000000000000000000000000000002";
        let dir = tempfile::TempDir::new().unwrap();
        let cache = Cache::try_from(
            &toml::from_str::<PluginConf>(&format!(
                r###"
directory = "{}"
namespace = "purge-ns"
purge_ip_list = ["127.0.0.1"]
"###,
                dir.path().to_string_lossy()
            ))
            .unwrap(),
        )
        .unwrap();

        // Seed one object in the plugin's namespace and one outside it.
        let obj = pingap_cache::CacheObject {
            meta: (Bytes::from_static(b"meta0"), Bytes::from_static(b"meta1")),
            body: Bytes::from_static(b"cached body"),
        };
        cache
            .http_cache
            .cache
            .put(PURGE_KEY, b"purge-ns", obj.clone())
            .await
            .unwrap();
        cache
            .http_cache
            .cache
            .put(OTHER_KEY, b"other-ns", obj)
            .await
            .unwrap();

        let resp = purge(&cache, "/*").await;
        assert_eq!(StatusCode::OK, resp.status);
        assert_eq!(
            "purged: 1, fail: 0",
            std::str::from_utf8(&resp.body).unwrap()
        );

        // The namespace is empty, the other one is untouched.
        let purged = cache
            .http_cache
            .cache
            .get(PURGE_KEY, b"purge-ns")
            .await
            .unwrap();
        assert_eq!(true, purged.is_none());
        let kept = cache
            .http_cache
            .cache
            .get(OTHER_KEY, b"other-ns")
            .await
            .unwrap();
        assert_eq!(true, kept.is_some());

        // An exact purge responds 204 whether or not the entry existed.
        let resp = purge(&cache, "/vicanso/pingap").await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
    }

    /// Regression: without trusted proxies the address of a `PURGE` is the
    /// peer's. It used to be the client ip, which is then the first entry
    /// of `X-Forwarded-For`: sending the header was enough to purge.
    #[tokio::test]
    async fn test_purge_ignores_forged_forwarded_for() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
        let cache = Cache::try_from(
            &toml::from_str::<PluginConf>(
                r###"
namespace = "purge-forged"
purge_ip_list = ["127.0.0.1"]
"###,
            )
            .unwrap(),
        )
        .unwrap();
        let status = async |remote_addr: &str, headers: &str| {
            let input_header =
                format!("PURGE /vicanso/pingap HTTP/1.1\r\n{headers}\r\n");
            let mock_io = Builder::new().read(input_header.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            ctx.conn.remote_addr = Some(remote_addr.into());
            let result = cache
                .handle_request(PluginStep::Request, &mut session, &mut ctx)
                .await
                .unwrap();
            let RequestPluginResult::Respond(resp) = result else {
                panic!("purge must respond, got a pass-through");
            };
            resp.status
        };
        let forged = "X-Forwarded-For: 127.0.0.1\r\nX-Real-IP: 127.0.0.1\r\n";
        assert_eq!(StatusCode::FORBIDDEN, status("9.9.9.9", forged).await);
        assert_eq!(StatusCode::FORBIDDEN, status("9.9.9.9", "").await);
        // From the allowed address, with or without the headers.
        assert_eq!(StatusCode::NO_CONTENT, status("127.0.0.1", "").await);
        assert_eq!(
            StatusCode::NO_CONTENT,
            status("127.0.0.1", "X-Forwarded-For: 9.9.9.9\r\n").await
        );
    }

    #[tokio::test]
    async fn test_purge_forbidden_ip() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
        let cache = Cache::try_from(
            &toml::from_str::<PluginConf>(
                r###"
namespace = "purge-deny"
purge_ip_list = ["192.168.1.1"]
"###,
            )
            .unwrap(),
        )
        .unwrap();
        let resp = purge(&cache, "/*").await;
        assert_eq!(StatusCode::FORBIDDEN, resp.status);
    }

    static BROADCASTER_TEST_LOCK: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());
    static MEMORY_BACKEND_TEST_LOCK: tokio::sync::RwLock<()> =
        tokio::sync::RwLock::const_new(());

    #[tokio::test]
    async fn test_purge_cluster_broadcast() {
        use pingap_cache::{
            CachePurgeAction, CachePurgeBroadcaster, set_purge_broadcaster,
        };

        let _lock = BROADCASTER_TEST_LOCK.lock().await;
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                set_purge_broadcaster(None);
            }
        }
        let _reset = Reset;

        struct Recorder {
            directory: Option<String>,
            events: std::sync::Mutex<Vec<CachePurgeEvent>>,
        }
        impl CachePurgeBroadcaster for Recorder {
            fn broadcast(&self, event: CachePurgeEvent) {
                if event.directory != self.directory {
                    return;
                }
                if let Ok(mut guard) = self.events.lock() {
                    guard.push(event);
                }
            }
        }

        let dir = tempfile::TempDir::new().unwrap();
        let file_conf = format!(
            r###"
directory = "{}"
namespace = "cluster-ns"
purge_ip_list = ["127.0.0.1"]
"###,
            dir.path().to_string_lossy()
        );
        let cache =
            Cache::try_from(&toml::from_str::<PluginConf>(&file_conf).unwrap())
                .unwrap();
        assert_eq!(true, cache.cluster_purge);
        assert_eq!(true, cache.http_cache.directory.is_some());

        let recorder = Arc::new(Recorder {
            directory: cache.http_cache.directory.clone(),
            events: std::sync::Mutex::new(Vec::new()),
        });
        set_purge_broadcaster(Some(recorder.clone()));

        // Single URL purge broadcasts GET + HEAD variants and the file directory.
        let resp = purge(&cache, "/assets/app.js").await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);

        // Namespace purge broadcasts Namespace action.
        let resp = purge(&cache, "/*").await;
        assert_eq!(StatusCode::OK, resp.status);

        // Explicitly disabling cluster_purge suppresses broadcasts.
        let local_only = Cache::try_from(
            &toml::from_str::<PluginConf>(&format!(
                "{file_conf}\ncluster_purge = false\n"
            ))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(false, local_only.cluster_purge);
        let resp = purge(&local_only, "/assets/local.js").await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        let resp = purge(&local_only, "/*").await;
        assert_eq!(StatusCode::OK, resp.status);

        let events = recorder.events.lock().unwrap();
        assert_eq!(2, events.len());
        assert_eq!(cache.http_cache.directory, events[0].directory);
        match &events[0].action {
            CachePurgeAction::Resource { spec } => {
                assert_eq!("cluster-ns", spec.keyspace.namespace());
                assert_eq!("/assets/app.js", spec.keyspace.target().as_str());
            },
            other => panic!("expected Resource, got {other:?}"),
        }
        assert_eq!(
            CachePurgeAction::Namespace {
                namespace: "cluster-ns".to_string()
            },
            events[1].action
        );
    }

    async fn purge_with_headers(
        cache: &Cache,
        path: &str,
        headers: &str,
    ) -> HttpResponse {
        let input_header = format!("PURGE {path} HTTP/1.1\r\n{headers}\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.conn.remote_addr = Some("127.0.0.1".into());
        let result = cache
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        let RequestPluginResult::Respond(resp) = result else {
            panic!("purge must respond");
        };
        resp
    }

    fn header_value(resp: &HttpResponse, name: &str) -> Option<String> {
        resp.headers.as_ref().and_then(|list| {
            list.iter()
                .find(|(k, _)| k.as_str() == name)
                .and_then(|(_, v)| v.to_str().ok())
                .map(str::to_string)
        })
    }

    #[tokio::test]
    async fn test_cache_new_stale_lock_and_min_uses_options() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("no-create");
        for bad in [
            "lock_age = \"0s\"",
            "lock_timeout = \"0s\"",
            "stale_if_error = \"soon\"",
            "stale_while_revalidate = \"soon\"",
            "use_stale = [\"error\", \"bogus\"]",
            "min_uses = 0",
            "min_uses = -1",
            "min_uses = 1001",
            "min_uses = \"2\"",
        ] {
            let err = Cache::try_from(
                &toml::from_str::<PluginConf>(&format!(
                    "directory = \"{}\"\n{bad}",
                    dir.display()
                ))
                .unwrap(),
            );
            assert!(err.is_err(), "{bad} should fail");
            assert!(!dir.exists(), "{bad} should fail before directory init");
        }

        // Unset keeps all defaults intact.
        let defaults =
            Cache::try_from(&toml::from_str::<PluginConf>("").unwrap())
                .unwrap();
        assert!(defaults.cache_option_overrides().is_none());
        assert!(defaults.stale_if_error.is_none());
        assert!(defaults.stale_while_revalidate.is_none());
        assert!(defaults.use_stale.is_none());
        assert!(defaults.min_uses.is_none());

        // lock = "0s" with lock_age unset disables lock; lock_age overrides lock.
        let no_lock = Cache::try_from(
            &toml::from_str::<PluginConf>("lock = \"0s\"").unwrap(),
        )
        .unwrap();
        assert!(no_lock.lock.is_none());

        let configured = Cache::try_from(
            &toml::from_str::<PluginConf>(
                r###"
lock = "0s"
lock_age = "5s"
lock_timeout = "2s"
stale_if_error = "1m"
stale_while_revalidate = "30s"
use_stale = ["error", "timeout", "updating", "http_502", "503"]
min_uses = 1
"###,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(configured.lock.is_some());
        let overrides = configured.cache_option_overrides().unwrap();
        assert_eq!(Some(Duration::from_secs(2)), overrides.wait_timeout);
        assert_eq!(None, overrides.max_lock_retries);
        assert_eq!(Some(Duration::from_secs(60)), configured.stale_if_error);
        assert_eq!(
            Some(Duration::from_secs(30)),
            configured.stale_while_revalidate
        );
        let expected_stale = CacheUseStale::ERROR
            | CacheUseStale::TIMEOUT
            | CacheUseStale::UPDATING
            | CacheUseStale::HTTP_502
            | CacheUseStale::HTTP_503;
        assert_eq!(Some(expected_stale), configured.use_stale);
        assert_eq!(Some(1), configured.min_uses);

        // Single-string use_stale also works, and handle_request populates Ctx.
        let str_stale = Cache::try_from(
            &toml::from_str::<PluginConf>(
                "use_stale = \"error, 404\"\nstale_if_error = \"15s\"\nstale_while_revalidate = \"5s\"",
            )
            .unwrap(),
        )
        .unwrap();
        let mock_io = Builder::new().read(b"GET /x HTTP/1.1\r\n\r\n").build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        str_stale
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        let info = ctx.cache.unwrap();
        assert_eq!(Some(Duration::from_secs(15)), info.stale_if_error);
        assert_eq!(Some(Duration::from_secs(5)), info.stale_while_revalidate);
        assert_eq!(
            Some(CacheUseStale::ERROR | CacheUseStale::HTTP_404),
            info.use_stale
        );
        assert!(!info.min_uses_blocked);
    }

    #[tokio::test]
    async fn test_min_uses_tracker_and_query_settlement() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
        let tracker = MinUsesTracker::with_shard_cap(4);
        let shard0_keys: Vec<String> = (0..1000)
            .map(|i| format!("/p/{i:04}"))
            .filter(|p| {
                (tracker.hash_key("ns", "a.com", p, "") as usize)
                    .is_multiple_of(MIN_USES_SHARDS)
            })
            .take(5)
            .collect();
        assert_eq!(5, shard0_keys.len());
        for p in &shard0_keys {
            assert_eq!(1, tracker.increment("ns", "a.com", p, ""));
        }
        // Oldest 2 evicted when 5th inserted into cap-4 shard; newer entries retain counts.
        assert_eq!(1, tracker.increment("ns", "a.com", &shard0_keys[0], ""));
        assert_eq!(2, tracker.increment("ns", "a.com", &shard0_keys[4], ""));

        let cache = Cache::try_from(
            &toml::from_str::<PluginConf>(
                r###"
namespace = "min-uses-ns"
ignore_query = ["utm_source"]
min_uses = 3
purge_ip_list = ["127.0.0.1"]
"###,
            )
            .unwrap(),
        )
        .unwrap();

        let hit = async |target: &str, host: &str| {
            let input =
                format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let mock_io = Builder::new().read(input.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            cache
                .handle_request(PluginStep::Request, &mut session, &mut ctx)
                .await
                .unwrap();
            ctx.cache.unwrap().min_uses_blocked
        };

        // Host case/port and ignored query parameters normalize into one counter.
        assert_eq!(
            true,
            hit("/item?a=1&utm_source=x", "Example.COM:8080").await
        );
        assert_eq!(true, hit("/item?utm_source=y&a=1", "example.com").await);
        assert_eq!(false, hit("/item?a=1", "example.com").await);
        assert_eq!(false, hit("/item?a=1", "example.com").await);

        // Different path starts its own counter at 1 (< 3).
        assert_eq!(true, hit("/other?a=1", "example.com").await);

        // PURGE does not increment MinUsesTracker.
        let resp =
            purge_with_headers(&cache, "/new-item", "Host: example.com\r\n")
                .await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        assert_eq!(true, hit("/new-item", "example.com").await);
    }

    #[tokio::test]
    async fn test_purge_prefix_and_cache_tag_with_cluster_broadcast() {
        use pingap_cache::{
            CachePurgeAction, CachePurgeBroadcaster, set_purge_broadcaster,
        };
        use pingora::cache::{CacheKey, CacheMeta, Storage};
        use std::time::SystemTime;

        let _lock = BROADCASTER_TEST_LOCK.lock().await;
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                set_purge_broadcaster(None);
            }
        }
        let _reset = Reset;

        struct Recorder {
            directory: Option<String>,
            events: std::sync::Mutex<Vec<CachePurgeEvent>>,
        }
        impl CachePurgeBroadcaster for Recorder {
            fn broadcast(&self, event: CachePurgeEvent) {
                if event.directory != self.directory {
                    return;
                }
                if let Ok(mut guard) = self.events.lock() {
                    guard.push(event);
                }
            }
        }

        let dir = tempfile::TempDir::new().unwrap();
        let conf = format!(
            r###"
directory = "{}"
namespace = "p-ns"
purge_ip_list = ["127.0.0.1"]
"###,
            dir.path().to_string_lossy()
        );
        let cache =
            Cache::try_from(&toml::from_str::<PluginConf>(&conf).unwrap())
                .unwrap();

        let recorder = Arc::new(Recorder {
            directory: cache.http_cache.directory.clone(),
            events: std::sync::Mutex::new(Vec::new()),
        });
        set_purge_broadcaster(Some(recorder.clone()));

        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();
        let seed_miss = async |primary: &str, ns: &str, tag: Option<&str>| {
            let key = CacheKey::new(primary, ns);
            let mut resp =
                pingora::http::ResponseHeader::build(200, None).unwrap();
            if let Some(tag) = tag {
                resp.insert_header("cache-tag", tag).unwrap();
            }
            let meta =
                CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
            let mut miss = cache
                .http_cache
                .get_miss_handler(&key, &meta, &span)
                .await
                .unwrap();
            miss.write_body(Bytes::from_static(b"cached-body"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
            key
        };

        let k_blog_1 =
            seed_miss("p-nsGET:a.com/blog/1", "p-ns", Some("news, home")).await;
        let k_blog_gz =
            seed_miss("p-nsgzip:GET:a.com/blog/2", "p-ns", Some("news")).await;
        let k_sub_host =
            seed_miss("p-nsGET:sub.a.com/blog/1", "p-ns", Some("news")).await;
        let k_other_host =
            seed_miss("p-nsGET:b.com/blog/1", "p-ns", Some("other-tag")).await;
        let k_static =
            seed_miss("p-nsGET:a.com/static/app.js", "p-ns", Some("assets"))
                .await;

        // Cold pre-restart file on disk (written directly to FileCache, absent from meta_index).
        let k_cold = CacheKey::new("p-nsGET:a.com/cold/item", "p-ns");
        let mut cold_resp =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        cold_resp.insert_header("cache-tag", "cold-tag").unwrap();
        let cold_meta =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, cold_resp);
        let (cm0, cm1) = cold_meta.serialize().unwrap();
        cache
            .http_cache
            .cache
            .put(
                &k_cold.combined(),
                b"p-ns",
                pingap_cache::CacheObject {
                    meta: (Bytes::from(cm0), Bytes::from(cm1)),
                    body: Bytes::from(vec![9u8; 80_000]),
                },
            )
            .await
            .unwrap();

        // 1. Prefix purge isolates hosts.
        let resp =
            purge_with_headers(&cache, "/blog/*", "Host: A.COM:8443\r\n").await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        assert_eq!(
            Some("2".to_string()),
            header_value(&resp, "x-purged-count")
        );
        assert!(
            cache
                .http_cache
                .lookup(&k_blog_1, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            cache
                .http_cache
                .lookup(&k_blog_gz, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            cache
                .http_cache
                .lookup(&k_sub_host, &span)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            cache
                .http_cache
                .lookup(&k_other_host, &span)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            cache
                .http_cache
                .lookup(&k_static, &span)
                .await
                .unwrap()
                .is_some()
        );

        // 2. Empty Cache-Tag header does NOT fall through to `PURGE /*`.
        let resp = purge_with_headers(&cache, "/*", "Cache-Tag:  , \r\n").await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        assert_eq!(
            Some("0".to_string()),
            header_value(&resp, "x-purged-count")
        );
        assert!(
            cache
                .http_cache
                .lookup(&k_static, &span)
                .await
                .unwrap()
                .is_some()
        );

        // 3. Cache-Tag & X-Cache-Tag purge both indexed and cold disk entries.
        let resp = purge_with_headers(
            &cache,
            "/",
            "Cache-Tag: assets\r\nX-Cache-Tag: cold-tag\r\n",
        )
        .await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        assert_eq!(
            Some("2".to_string()),
            header_value(&resp, "x-purged-count")
        );
        assert!(
            cache
                .http_cache
                .lookup(&k_static, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            cache
                .http_cache
                .cache
                .get(&k_cold.combined(), b"p-ns")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            cache
                .http_cache
                .lookup(&k_sub_host, &span)
                .await
                .unwrap()
                .is_some()
        );

        // 4. `PURGE /*` without tag header remains a full namespace purge.
        let resp = purge(&cache, "/*").await;
        assert_eq!(StatusCode::OK, resp.status);
        assert!(
            cache
                .http_cache
                .lookup(&k_sub_host, &span)
                .await
                .unwrap()
                .is_none()
        );

        let events = recorder.events.lock().unwrap();
        assert_eq!(3, events.len());
        assert_eq!(
            CachePurgeAction::Prefix {
                namespace: "p-ns".to_string(),
                host_and_prefix: "a.com/blog/".to_string(),
            },
            events[0].action
        );
        assert_eq!(
            CachePurgeAction::Tags {
                namespace: Some("p-ns".to_string()),
                tags: vec!["assets".to_string(), "cold-tag".to_string()],
            },
            events[1].action
        );
        assert_eq!(
            CachePurgeAction::Namespace {
                namespace: "p-ns".to_string()
            },
            events[2].action
        );
    }

    #[tokio::test]
    async fn test_purge_prefix_and_tag_broadcast_with_zero_local_hits() {
        use pingap_cache::{
            CachePurgeAction, CachePurgeBroadcaster, apply_purge_event,
            set_purge_broadcaster,
        };
        use pingora::cache::{CacheKey, CacheMeta, Storage};
        use std::time::SystemTime;

        let _lock = BROADCASTER_TEST_LOCK.lock().await;
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                set_purge_broadcaster(None);
            }
        }
        let _reset = Reset;

        struct Recorder {
            directory: Option<String>,
            events: std::sync::Mutex<Vec<CachePurgeEvent>>,
        }
        impl CachePurgeBroadcaster for Recorder {
            fn broadcast(&self, event: CachePurgeEvent) {
                if event.directory != self.directory {
                    return;
                }
                if let Ok(mut guard) = self.events.lock() {
                    guard.push(event);
                }
            }
        }

        let dir_a = tempfile::TempDir::new().unwrap();
        let dir_b = tempfile::TempDir::new().unwrap();
        let conf_a = format!(
            "directory = \"{}\"\nnamespace = \"zero-ns\"\npurge_ip_list = [\"127.0.0.1\"]",
            dir_a.path().to_string_lossy()
        );
        let conf_b = format!(
            "directory = \"{}\"\nnamespace = \"zero-ns\"\npurge_ip_list = [\"127.0.0.1\"]",
            dir_b.path().to_string_lossy()
        );
        let node_a =
            Cache::try_from(&toml::from_str::<PluginConf>(&conf_a).unwrap())
                .unwrap();
        let node_b =
            Cache::try_from(&toml::from_str::<PluginConf>(&conf_b).unwrap())
                .unwrap();

        let recorder = Arc::new(Recorder {
            directory: node_a.http_cache.directory.clone(),
            events: std::sync::Mutex::new(Vec::new()),
        });
        set_purge_broadcaster(Some(recorder.clone()));

        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();
        let seed_b = async |primary: &str, tag: &str| {
            let key = CacheKey::new(primary, "zero-ns");
            let mut resp =
                pingora::http::ResponseHeader::build(200, None).unwrap();
            resp.insert_header("cache-tag", tag).unwrap();
            let meta =
                CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
            let mut miss = node_b
                .http_cache
                .get_miss_handler(&key, &meta, &span)
                .await
                .unwrap();
            miss.write_body(Bytes::from_static(b"peer-body"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
            key
        };
        let b_prefix = seed_b("zero-nsGET:a.com/only-peer/1", "keep").await;
        let b_tag = seed_b("zero-nsGET:a.com/other/2", "peer-tag").await;

        // Node A holds 0 entries, yet both prefix and tag PURGE broadcast events.
        let p_resp =
            purge_with_headers(&node_a, "/only-peer/*", "Host: a.com\r\n")
                .await;
        assert_eq!(StatusCode::NO_CONTENT, p_resp.status);
        assert_eq!(
            Some("0".to_string()),
            header_value(&p_resp, "x-purged-count")
        );

        let t_resp =
            purge_with_headers(&node_a, "/", "Cache-Tag: peer-tag\r\n").await;
        assert_eq!(StatusCode::NO_CONTENT, t_resp.status);
        assert_eq!(
            Some("0".to_string()),
            header_value(&t_resp, "x-purged-count")
        );

        // cluster_purge = false suppresses broadcasts even when local matches = 0.
        let local_only = Cache::try_from(
            &toml::from_str::<PluginConf>(&format!(
                "{conf_a}\ncluster_purge = false\n"
            ))
            .unwrap(),
        )
        .unwrap();
        let _ =
            purge_with_headers(&local_only, "/only-peer/*", "Host: a.com\r\n")
                .await;
        let _ = purge_with_headers(&local_only, "/", "Cache-Tag: peer-tag\r\n")
            .await;

        let events = {
            let guard = recorder.events.lock().unwrap();
            assert_eq!(2, guard.len());
            guard.clone()
        };
        assert_eq!(
            CachePurgeAction::Prefix {
                namespace: "zero-ns".to_string(),
                host_and_prefix: "a.com/only-peer/".to_string(),
            },
            events[0].action
        );
        assert_eq!(
            CachePurgeAction::Tags {
                namespace: Some("zero-ns".to_string()),
                tags: vec!["peer-tag".to_string()],
            },
            events[1].action
        );

        for mut ev in events {
            ev.directory = node_b.http_cache.directory.clone();
            assert_eq!(1, apply_purge_event(&ev).await.unwrap());
        }
        assert!(
            node_b
                .http_cache
                .lookup(&b_prefix, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            node_b
                .http_cache
                .lookup(&b_tag, &span)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_eviction_managers_hot_reload_resize_and_dry_run_isolation() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.write().await;
        let size_a = 1_114_112u64;
        let size_b = 2_228_224u64;
        let size_dry = 3_342_336u64;

        let build = |max_size: u64, lock_secs: u64| {
            let conf = format!(
                r###"
directory = "memory://?max_size={max_size}b"
eviction = true
lock = "{lock_secs}s"
"###
            );
            Cache::try_from(&toml::from_str::<PluginConf>(&conf).unwrap())
                .unwrap()
        };

        // 1. `dry_run` before any resize does not allocate an EvictionManager or
        // CacheLock for unseen sizes/durations.
        assert_eq!(
            true,
            pingap_cache::dry_run(|| get_eviction_manager(size_dry)).is_none()
        );
        let dry_before = pingap_cache::dry_run(|| build(size_dry, 17));
        assert_ne!(size_dry, dry_before.http_cache.max_size);
        assert_eq!(
            false,
            EVICTION_MANAGERS.lock().unwrap().contains_key(&size_dry)
        );
        assert_eq!(
            false,
            CACHE_LOCKS
                .lock()
                .unwrap()
                .contains_key(&Duration::from_secs(17))
        );

        // 2. Real build A allocates a Manager for size_a.
        let cache_a = build(size_a, 1);
        assert_eq!(size_a, cache_a.http_cache.max_size);
        let mgr_a = *EVICTION_MANAGERS
            .lock()
            .unwrap()
            .get(&size_a)
            .expect("size_a manager should be registered");
        let ptr_a = cache_a.eviction.unwrap() as *const _ as *const ();
        assert_eq!(mgr_a as *const _ as *const (), ptr_a);

        // 3. Hot-reload resize A -> B creates a distinct Manager for size_b and
        // reuses it on repeated reloads of size_b.
        let cache_b = build(size_b, 1);
        assert_eq!(size_b, cache_b.http_cache.max_size);
        let mgr_b = *EVICTION_MANAGERS
            .lock()
            .unwrap()
            .get(&size_b)
            .expect("size_b manager should be registered");
        let ptr_b = cache_b.eviction.unwrap() as *const _ as *const ();
        assert_eq!(mgr_b as *const _ as *const (), ptr_b);
        assert_eq!(false, std::ptr::eq(ptr_a, ptr_b));

        let cache_b_again = build(size_b, 1);
        let ptr_b_again =
            cache_b_again.eviction.unwrap() as *const _ as *const ();
        assert_eq!(true, std::ptr::eq(ptr_b, ptr_b_again));

        // 4. `dry_run` after A -> B still returns existing `mgr_b` for `size_b`,
        // never mutates `MEMORY_BACKEND` to `size_dry`, and never inserts
        // `size_dry` into `EVICTION_MANAGERS` or `19s` into `CACHE_LOCKS`.
        let dry_existing =
            pingap_cache::dry_run(|| get_eviction_manager(size_b));
        assert_eq!(
            Some(ptr_b),
            dry_existing.map(|m| m as *const _ as *const ())
        );
        let dry_after = pingap_cache::dry_run(|| build(size_dry, 19));
        assert_eq!(size_b, dry_after.http_cache.max_size);
        assert_eq!(
            false,
            EVICTION_MANAGERS.lock().unwrap().contains_key(&size_dry)
        );
        assert_eq!(
            false,
            CACHE_LOCKS
                .lock()
                .unwrap()
                .contains_key(&Duration::from_secs(19))
        );

        // Restore default memory backend so sibling tests see an active store.
        let _ = Cache::try_from(&toml::from_str::<PluginConf>("").unwrap());
    }

    #[tokio::test]
    async fn test_bypass_range_and_slice_size_options_and_purge() {
        use pingap_cache::{
            CachePurgeAction, CachePurgeBroadcaster, CachePurgeEvent,
            apply_purge_event, set_purge_broadcaster,
        };
        use pingora::cache::CacheMeta;
        use std::time::SystemTime;

        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
        let parse = |conf: &str| {
            Cache::try_from(&toml::from_str::<PluginConf>(conf).unwrap())
        };

        // 1. Validation rules.
        assert_eq!(false, parse("").unwrap().bypass_range);
        assert_eq!(None, parse("").unwrap().slice_size);
        for (conf, substr) in [
            ("slice_size = \"0\"", "greater than 0"),
            ("slice_size = \"oops\"", "slice_size:"),
            (
                "bypass_range = true\nslice_size = \"64kb\"",
                "can not both be set",
            ),
            (
                "slice_size = \"2mb\"\nmax_file_size = \"1mb\"",
                "can not exceed max_file_size",
            ),
        ] {
            let err = parse(conf).err().unwrap().to_string();
            assert!(err.contains(substr), "conf={conf} err={err}");
        }

        // Unset max_file_size defaults up to slice_size (including 1mib > 1mb).
        let mib = parse("slice_size = \"1mib\"").unwrap();
        assert_eq!(Some(1024 * 1024), mib.slice_size);
        assert_eq!(1024 * 1024, mib.max_file_size);
        let unlimited =
            parse("slice_size = \"2mb\"\nmax_file_size = \"0b\"").unwrap();
        assert_eq!(Some(2 * 1000 * 1000), unlimited.slice_size);
        assert_eq!(0, unlimited.max_file_size);

        // 2. bypass_range skips Range GET/HEAD while caching plain GET and allowing PURGE.
        let bypass =
            parse("bypass_range = true\npurge_ip_list = [\"127.0.0.1\"]")
                .unwrap();
        let run_req = async |plugin: &Cache, raw: &str| {
            let mock_io = Builder::new().read(raw.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            let res = plugin
                .handle_request(PluginStep::Request, &mut session, &mut ctx)
                .await
                .unwrap();
            (res, session.cache.enabled(), ctx)
        };
        let (res, enabled, _) = run_req(
            &bypass,
            "GET /f HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-9\r\n\r\n",
        )
        .await;
        assert!(matches!(res, RequestPluginResult::Skipped));
        assert!(!enabled);
        let (res, enabled, _) =
            run_req(&bypass, "GET /f HTTP/1.1\r\nHost: a.com\r\n\r\n").await;
        assert!(matches!(res, RequestPluginResult::Continue));
        assert!(enabled);
        let (res, _, _) = run_req(
            &bypass,
            "PURGE /f HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-9\r\n\r\n",
        )
        .await;
        assert!(matches!(res, RequestPluginResult::Respond(_)));

        // 3. slice_size enables CacheSliceConfig (leaving Pingora cache off on main session)
        // and passes multi-part ranges straight through.
        let sliced =
            parse("slice_size = \"64kb\"\nnamespace = \"s-ns\"\npurge_ip_list = [\"127.0.0.1\"]")
                .unwrap();
        let (res, enabled, _) = run_req(
            &sliced,
            "GET /big HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-10,20-30\r\n\r\n",
        )
        .await;
        assert!(matches!(res, RequestPluginResult::Skipped));
        assert!(!enabled);

        let (res, enabled, ctx) = run_req(
            &sliced,
            "GET /big HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-10\r\n\r\n",
        )
        .await;
        assert!(matches!(res, RequestPluginResult::Continue));
        assert!(!enabled);
        assert_eq!(
            Some(64_000),
            ctx.cache
                .as_ref()
                .and_then(|c| c.slice.as_ref())
                .map(|s| s.slice_size)
        );
        assert!(ctx.response_body_stays_plain(|_| false));

        // 4. Linked exact PURGE clears sibling slices + manifest and broadcasts cluster_purge.
        let _lock = BROADCASTER_TEST_LOCK.lock().await;
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                set_purge_broadcaster(None);
            }
        }
        let _reset = Reset;
        struct Recorder {
            directory: Option<String>,
            events: std::sync::Mutex<Vec<CachePurgeEvent>>,
        }
        impl CachePurgeBroadcaster for Recorder {
            fn broadcast(&self, event: CachePurgeEvent) {
                if event.directory == self.directory
                    && let Ok(mut guard) = self.events.lock()
                {
                    guard.push(event);
                }
            }
        }
        let dir = tempfile::TempDir::new().unwrap();
        let file_sliced = parse(&format!(
            "directory = \"{}\"\nnamespace = \"s-ns\"\nslice_size = \"100b\"\npurge_ip_list = [\"127.0.0.1\"]",
            dir.path().to_string_lossy()
        ))
        .unwrap();
        let recorder = Arc::new(Recorder {
            directory: file_sliced.http_cache.directory.clone(),
            events: std::sync::Mutex::new(Vec::new()),
        });
        set_purge_broadcaster(Some(recorder.clone()));

        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();
        let ks = CacheResourceKeyspace::from_parts(
            Some("s-ns"),
            "a.com",
            "/big.bin",
            None,
            None,
            vec![],
            vec![],
        );
        let seed = async |cache: &Cache, idx: u32| {
            let slot = SliceSlot::aligned_segment(100, idx).unwrap();
            let key = ks.slice_key(slot);
            let meta = CacheMeta::new(
                now + Duration::from_secs(60),
                now,
                0,
                0,
                pingora::http::ResponseHeader::build(206, None).unwrap(),
            );
            let mut miss = cache
                .http_cache
                .get_miss_handler(&key, &meta, &span)
                .await
                .unwrap();
            miss.write_body(Bytes::from_static(b"slice"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
            cache
                .http_cache
                .record_slice_cached(&ks, 100, idx)
                .await
                .unwrap();
            key
        };
        let k0 = seed(&file_sliced, 0).await;
        let k1 = seed(&file_sliced, 1).await;

        let peer_dir = tempfile::TempDir::new().unwrap();
        let peer_sliced = parse(&format!(
            "directory = \"{}\"\nnamespace = \"s-ns\"\nslice_size = \"100b\"",
            peer_dir.path().to_string_lossy()
        ))
        .unwrap();
        let k2_peer = seed(&peer_sliced, 2).await;

        let resp =
            purge_with_headers(&file_sliced, "/big.bin", "Host: a.com\r\n")
                .await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        assert!(
            file_sliced
                .http_cache
                .lookup(&k0, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            file_sliced
                .http_cache
                .lookup(&k1, &span)
                .await
                .unwrap()
                .is_none()
        );

        let peer_event = {
            let events = recorder.events.lock().unwrap();
            assert_eq!(1, events.len());
            assert!(matches!(
                &events[0].action,
                CachePurgeAction::Resource { .. }
            ));
            let mut ev = events[0].clone();
            ev.directory = peer_sliced.http_cache.directory.clone();
            ev
        };
        assert_eq!(2, apply_purge_event(&peer_event).await.unwrap());
        assert!(
            peer_sliced
                .http_cache
                .lookup(&k2_peer, &span)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_slice_prefix_tag_and_cold_disk_purges() {
        use pingap_cache::{
            CachePurgeAction, CachePurgeBroadcaster, CachePurgeEvent,
            set_purge_broadcaster,
        };
        use pingora::cache::{CacheMeta, Storage};
        use std::time::SystemTime;

        let _lock = BROADCASTER_TEST_LOCK.lock().await;
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                set_purge_broadcaster(None);
            }
        }
        let _reset = Reset;

        struct Recorder {
            directory: Option<String>,
            events: std::sync::Mutex<Vec<CachePurgeEvent>>,
        }
        impl CachePurgeBroadcaster for Recorder {
            fn broadcast(&self, event: CachePurgeEvent) {
                if event.directory == self.directory
                    && let Ok(mut guard) = self.events.lock()
                {
                    guard.push(event);
                }
            }
        }

        let parse = |conf: &str| {
            Cache::try_from(&toml::from_str::<PluginConf>(conf).unwrap())
                .unwrap()
        };
        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();

        let seed_slice = async |cache: &Cache,
                                ns: &str,
                                host: &str,
                                path: &str,
                                idx: u32,
                                tag: Option<&str>| {
            let ks = CacheResourceKeyspace::from_parts(
                Some(ns),
                host,
                path,
                None,
                None,
                vec![],
                vec![],
            );
            let slot = SliceSlot::aligned_segment(100, idx).unwrap();
            let key = ks.slice_key(slot);
            let mut resp =
                pingora::http::ResponseHeader::build(206, None).unwrap();
            if let Some(tag) = tag {
                resp.insert_header("cache-tag", tag).unwrap();
            }
            let meta =
                CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
            let mut miss = cache
                .http_cache
                .get_miss_handler(&key, &meta, &span)
                .await
                .unwrap();
            miss.write_body(Bytes::from_static(b"slice-data"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
            cache
                .http_cache
                .record_slice_cached(&ks, 100, idx)
                .await
                .unwrap();
            let manifest_key = ks.slice_key(SliceSlot::Manifest).combined();
            (key, manifest_key)
        };

        // 1. Prefix `PURGE /dir/*` removes both `slice=<start>-<end>` and `slice=meta`
        // manifests for matching host/prefix, sets `X-Purged-Count`, and emits `Prefix`.
        let dir_prefix = tempfile::TempDir::new().unwrap();
        let prefix_cache = parse(&format!(
            "directory = \"{}\"\nnamespace = \"sp-ns\"\nslice_size = \"100b\"\npurge_ip_list = [\"127.0.0.1\"]",
            dir_prefix.path().to_string_lossy()
        ));
        let recorder = Arc::new(Recorder {
            directory: prefix_cache.http_cache.directory.clone(),
            events: std::sync::Mutex::new(Vec::new()),
        });
        set_purge_broadcaster(Some(recorder.clone()));

        let (k_a0, m_a) =
            seed_slice(&prefix_cache, "sp-ns", "a.com", "/dir/a.bin", 0, None)
                .await;
        let (k_a1, _) =
            seed_slice(&prefix_cache, "sp-ns", "a.com", "/dir/a.bin", 1, None)
                .await;
        let (k_b0, m_b) =
            seed_slice(&prefix_cache, "sp-ns", "a.com", "/dir/b.bin", 0, None)
                .await;
        let (k_other_host, m_other_host) =
            seed_slice(&prefix_cache, "sp-ns", "b.com", "/dir/c.bin", 0, None)
                .await;
        let (k_other_dir, m_other_dir) = seed_slice(
            &prefix_cache,
            "sp-ns",
            "a.com",
            "/other/d.bin",
            0,
            None,
        )
        .await;

        let resp =
            purge_with_headers(&prefix_cache, "/dir/*", "Host: a.com\r\n")
                .await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        assert_eq!(
            Some("5".to_string()),
            header_value(&resp, "x-purged-count")
        );
        for key in [&k_a0, &k_a1, &k_b0] {
            assert!(
                prefix_cache
                    .http_cache
                    .lookup(key, &span)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        for manifest_key in [&m_a, &m_b] {
            assert!(
                prefix_cache
                    .http_cache
                    .cache
                    .get(manifest_key, b"sp-ns")
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            prefix_cache
                .http_cache
                .lookup(&k_other_host, &span)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            prefix_cache
                .http_cache
                .cache
                .get(&m_other_host, b"sp-ns")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            prefix_cache
                .http_cache
                .lookup(&k_other_dir, &span)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            prefix_cache
                .http_cache
                .cache
                .get(&m_other_dir, b"sp-ns")
                .await
                .unwrap()
                .is_some()
        );
        {
            let events = recorder.events.lock().unwrap();
            assert_eq!(1, events.len());
            assert_eq!(
                CachePurgeAction::Prefix {
                    namespace: "sp-ns".to_string(),
                    host_and_prefix: "a.com/dir/".to_string(),
                },
                events[0].action
            );
        }
        set_purge_broadcaster(None);

        // 2. `Cache-Tag` / `X-Cache-Tag` PURGE removes tagged slice entries on both
        // warm memory index and cold-disk restart (fresh `Cache` on same directory).
        let dir_tags = tempfile::TempDir::new().unwrap();
        let warm_tag_cache = parse(&format!(
            "directory = \"{}?inactive=1h\"\nnamespace = \"st-ns\"\nslice_size = \"100b\"\npurge_ip_list = [\"127.0.0.1\"]",
            dir_tags.path().to_string_lossy()
        ));
        let (kw0, m_warm) = seed_slice(
            &warm_tag_cache,
            "st-ns",
            "a.com",
            "/warm.bin",
            0,
            Some("warm-tag, shared"),
        )
        .await;
        let (kw1, _) = seed_slice(
            &warm_tag_cache,
            "st-ns",
            "a.com",
            "/warm.bin",
            1,
            Some("warm-tag, shared"),
        )
        .await;
        let (kc_a0, m_cold_a) = seed_slice(
            &warm_tag_cache,
            "st-ns",
            "a.com",
            "/cold-a.bin",
            0,
            Some("cold-tag"),
        )
        .await;
        let (kc_a1, _) = seed_slice(
            &warm_tag_cache,
            "st-ns",
            "a.com",
            "/cold-a.bin",
            1,
            Some("cold-tag"),
        )
        .await;
        let (kc_b0, m_cold_b) = seed_slice(
            &warm_tag_cache,
            "st-ns",
            "a.com",
            "/cold-b.bin",
            0,
            Some("x-cold"),
        )
        .await;
        let (kc_b1, _) = seed_slice(
            &warm_tag_cache,
            "st-ns",
            "a.com",
            "/cold-b.bin",
            1,
            Some("x-cold"),
        )
        .await;
        let (k_keep, m_keep) = seed_slice(
            &warm_tag_cache,
            "st-ns",
            "a.com",
            "/keep.bin",
            0,
            Some("keep-tag"),
        )
        .await;

        let resp =
            purge_with_headers(&warm_tag_cache, "/", "Cache-Tag: warm-tag\r\n")
                .await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        assert_eq!(
            Some("3".to_string()),
            header_value(&resp, "x-purged-count")
        );
        assert!(
            warm_tag_cache
                .http_cache
                .lookup(&kw0, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            warm_tag_cache
                .http_cache
                .lookup(&kw1, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            warm_tag_cache
                .http_cache
                .cache
                .get(&m_warm, b"st-ns")
                .await
                .unwrap()
                .is_none()
        );

        // Fresh Cache instance on same directory (`inactive=2h` creates new HttpCache with empty meta_index).
        let cold_tag_cache = parse(&format!(
            "directory = \"{}?inactive=2h\"\nnamespace = \"st-ns\"\nslice_size = \"100b\"\npurge_ip_list = [\"127.0.0.1\"]",
            dir_tags.path().to_string_lossy()
        ));
        assert!(!std::ptr::eq(
            warm_tag_cache.http_cache,
            cold_tag_cache.http_cache
        ));
        assert!(
            cold_tag_cache
                .http_cache
                .cache
                .get(&kc_a0.combined(), b"st-ns")
                .await
                .unwrap()
                .is_some()
        );

        let resp = purge_with_headers(
            &cold_tag_cache,
            "/",
            "Cache-Tag: cold-tag\r\nX-Cache-Tag: x-cold\r\n",
        )
        .await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        assert_eq!(
            Some("6".to_string()),
            header_value(&resp, "x-purged-count")
        );
        for key in [&kc_a0, &kc_a1, &kc_b0, &kc_b1] {
            assert!(
                cold_tag_cache
                    .http_cache
                    .cache
                    .get(&key.combined(), b"st-ns")
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        for manifest_key in [&m_cold_a, &m_cold_b] {
            assert!(
                cold_tag_cache
                    .http_cache
                    .cache
                    .get(manifest_key, b"st-ns")
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            cold_tag_cache
                .http_cache
                .cache
                .get(&k_keep.combined(), b"st-ns")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            cold_tag_cache
                .http_cache
                .cache
                .get(&m_keep, b"st-ns")
                .await
                .unwrap()
                .is_some()
        );

        // 3. Exact `PURGE /big.bin` on a fresh Cache instance after cold-disk restart
        // removes all slices via persisted `slice=meta`.
        let dir_exact = tempfile::TempDir::new().unwrap();
        let warm_exact_cache = parse(&format!(
            "directory = \"{}?inactive=1h\"\nnamespace = \"se-ns\"\nslice_size = \"100b\"\npurge_ip_list = [\"127.0.0.1\"]",
            dir_exact.path().to_string_lossy()
        ));
        let (ke0, m_big) = seed_slice(
            &warm_exact_cache,
            "se-ns",
            "a.com",
            "/big.bin",
            0,
            None,
        )
        .await;
        let (ke1, _) = seed_slice(
            &warm_exact_cache,
            "se-ns",
            "a.com",
            "/big.bin",
            1,
            None,
        )
        .await;
        let (ke2, _) = seed_slice(
            &warm_exact_cache,
            "se-ns",
            "a.com",
            "/big.bin",
            2,
            None,
        )
        .await;
        let (k_other, m_other) = seed_slice(
            &warm_exact_cache,
            "se-ns",
            "a.com",
            "/other.bin",
            0,
            None,
        )
        .await;

        let cold_exact_cache = parse(&format!(
            "directory = \"{}?inactive=2h\"\nnamespace = \"se-ns\"\nslice_size = \"100b\"\npurge_ip_list = [\"127.0.0.1\"]",
            dir_exact.path().to_string_lossy()
        ));
        assert!(!std::ptr::eq(
            warm_exact_cache.http_cache,
            cold_exact_cache.http_cache
        ));
        assert!(
            cold_exact_cache
                .http_cache
                .cache
                .get(&m_big, b"se-ns")
                .await
                .unwrap()
                .is_some()
        );

        let resp = purge_with_headers(
            &cold_exact_cache,
            "/big.bin",
            "Host: a.com\r\n",
        )
        .await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        for key in [&ke0, &ke1, &ke2] {
            assert!(
                cold_exact_cache
                    .http_cache
                    .cache
                    .get(&key.combined(), b"se-ns")
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            cold_exact_cache
                .http_cache
                .cache
                .get(&m_big, b"se-ns")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            cold_exact_cache
                .http_cache
                .cache
                .get(&k_other.combined(), b"se-ns")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            cold_exact_cache
                .http_cache
                .cache
                .get(&m_other, b"se-ns")
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn test_bypass_range_method_and_range_matrix() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
        let bypass = Cache::try_from(
            &toml::from_str::<PluginConf>(
                "bypass_range = true\npurge_ip_list = [\"127.0.0.1\"]",
            )
            .unwrap(),
        )
        .unwrap();

        for (raw, expect_continue, expect_cached) in [
            ("GET /f HTTP/1.1\r\nHost: a.com\r\n\r\n", true, true),
            (
                "GET /f HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-9\r\n\r\n",
                false,
                false,
            ),
            ("HEAD /f HTTP/1.1\r\nHost: a.com\r\n\r\n", true, true),
            (
                "HEAD /f HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-9\r\n\r\n",
                false,
                false,
            ),
            ("POST /f HTTP/1.1\r\nHost: a.com\r\n\r\n", false, false),
            (
                "POST /f HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-9\r\n\r\n",
                false,
                false,
            ),
            ("PUT /f HTTP/1.1\r\nHost: a.com\r\n\r\n", false, false),
            (
                "PUT /f HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-9\r\n\r\n",
                false,
                false,
            ),
        ] {
            let mock_io = Builder::new().read(raw.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            let res = bypass
                .handle_request(PluginStep::Request, &mut session, &mut ctx)
                .await
                .unwrap();
            assert_eq!(
                expect_continue,
                matches!(res, RequestPluginResult::Continue),
                "{raw}"
            );
            assert_eq!(
                !expect_continue,
                matches!(res, RequestPluginResult::Skipped),
                "{raw}"
            );
            assert_eq!(expect_cached, session.cache.enabled(), "{raw}");
        }

        let purge_resp = purge_with_headers(
            &bypass,
            "/f",
            "Host: a.com\r\nRange: bytes=0-9\r\n",
        )
        .await;
        assert_eq!(StatusCode::NO_CONTENT, purge_resp.status);
    }
}
