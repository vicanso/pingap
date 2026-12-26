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

//! Canonical static field schemas for Pingap plugins.
//!
//! All 41 first-party plugin schemas live here so `pingap-config` can
//! disambiguate KDL lists vs scalars, validate unknown keys under `--strict`
//! (even in `--cp` mode or minimal-feature builds), and expose typed plugin
//! schemas to Admin MCP without introducing upward crate dependencies.

use crate::{Error, Result, is_secret_key};
use pingap_core::PluginStep;
use std::collections::HashMap;
use std::sync::{LazyLock, RwLock};

/// Expected configuration value shape for a plugin field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginFieldType {
    /// UTF-8 string value (regex, URL, mode name, etc.).
    Str,
    /// Boolean flag (`true` / `false`).
    Bool,
    /// Integer value.
    Int,
    /// Floating-point value.
    Float,
    /// Human-readable duration string (e.g., `"10s"`).
    Duration,
    /// Byte size string or non-negative byte count (e.g., `"64KiB"`).
    ByteSize,
    /// Homogeneous list of string/integer entries (`Vec<String>`).
    StringList,
    /// Homogeneous array of inline tables with known nested fields.
    TableList(&'static [PluginFieldSpec]),
}

impl PluginFieldType {
    /// Returns whether this field represents an array/list in KDL/TOML.
    #[must_use]
    pub const fn is_list(self) -> bool {
        matches!(self, Self::StringList | Self::TableList(_))
    }

    /// Returns a compact snake_case label describing this field's type.
    #[must_use]
    pub const fn type_name(self) -> &'static str {
        match self {
            Self::Str => "string",
            Self::Bool => "bool",
            Self::Int => "int",
            Self::Float => "float",
            Self::Duration => "duration",
            Self::ByteSize => "byte_size",
            Self::StringList => "string_list",
            Self::TableList(_) => "table_list",
        }
    }

    /// Returns nested table field descriptors when [`Self::TableList`].
    #[must_use]
    pub const fn table_fields(self) -> Option<&'static [PluginFieldSpec]> {
        match self {
            Self::TableList(fields) => Some(fields),
            _ => None,
        }
    }
}

/// Static schema descriptor for a single plugin configuration field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginFieldSpec {
    pub name: &'static str,
    pub field_type: PluginFieldType,
}

impl PluginFieldSpec {
    /// Constructs a field specification at compile time.
    #[must_use]
    pub const fn new(name: &'static str, field_type: PluginFieldType) -> Self {
        Self { name, field_type }
    }

    /// Returns whether values under this key are treated as secrets by
    /// credential masking and redacted error diagnostics.
    #[must_use]
    pub fn is_secret(&self) -> bool {
        is_secret_key(self.name)
    }
}

const fn f(name: &'static str, field_type: PluginFieldType) -> PluginFieldSpec {
    PluginFieldSpec::new(name, field_type)
}

/// Envelope fields accepted on every plugin section (`[plugins.<name>]`).
///
/// Note: `[plugins.*]` does NOT expand storage `includes` during config
/// conversion, so `"includes"` is intentionally absent here.
pub const COMMON_PLUGIN_FIELDS: &[PluginFieldSpec] = &[
    f("category", PluginFieldType::Str),
    f("step", PluginFieldType::Str),
    f("remark", PluginFieldType::Str),
];

/// Canonical schema for one plugin category.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PluginSchema {
    pub category: &'static str,
    pub default_step: PluginStep,
    pub allowed_steps: &'static [PluginStep],
    /// Cargo feature required by this plugin, if optional (`"geo"`,
    /// `"imageoptim"`). `None` means compiled into default builds.
    pub feature: Option<&'static str>,
    pub fields: &'static [PluginFieldSpec],
}

impl PluginSchema {
    /// Iterates [`COMMON_PLUGIN_FIELDS`] followed by category-specific fields.
    pub fn all_fields(&self) -> impl Iterator<Item = &'static PluginFieldSpec> {
        COMMON_PLUGIN_FIELDS.iter().chain(self.fields.iter())
    }

    /// Looks up `name` across both common envelope fields and category fields.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&'static PluginFieldSpec> {
        self.all_fields().find(|field| field.name == name)
    }

    /// Returns whether `name` is a list field (`StringList` or `TableList`).
    #[must_use]
    pub fn is_list_field(&self, name: &str) -> bool {
        self.field(name)
            .is_some_and(|field| field.field_type.is_list())
    }

    /// Returns sorted field names accepted by this plugin category.
    #[must_use]
    pub fn known_keys(&self) -> Vec<String> {
        let mut keys: Vec<String> = self
            .all_fields()
            .map(|field| field.name.to_string())
            .collect();
        keys.sort();
        keys.dedup();
        keys
    }
}

const STEP_REQ: &[PluginStep] = &[PluginStep::Request];
const STEP_EARLY: &[PluginStep] = &[PluginStep::EarlyRequest];
const STEP_REQ_OR_PROXY: &[PluginStep] =
    &[PluginStep::Request, PluginStep::ProxyUpstream];
const STEP_REQ_OR_EARLY: &[PluginStep] =
    &[PluginStep::Request, PluginStep::EarlyRequest];
const STEP_RESP_OR_UP: &[PluginStep] =
    &[PluginStep::Response, PluginStep::UpstreamResponse];
const STEP_RESP: &[PluginStep] = &[PluginStep::Response];

const COMBINED_AUTH_AUTHORIZATION_FIELDS: &[PluginFieldSpec] = &[
    f("app_id", PluginFieldType::Str),
    f("secret", PluginFieldType::Str),
    f("deviation", PluginFieldType::Int),
    f("ip_list", PluginFieldType::StringList),
];

/// Compile-time table of all 41 first-party Pingap plugins, sorted
/// lexicographically by `category`.
pub const BUILTIN_PLUGIN_SCHEMAS: &[PluginSchema; 41] = &[
    PluginSchema {
        category: "accept_encoding",
        default_step: PluginStep::EarlyRequest,
        allowed_steps: STEP_EARLY,
        feature: None,
        fields: &[
            f("encodings", PluginFieldType::StringList),
            f("only_one_encoding", PluginFieldType::Bool),
        ],
    },
    PluginSchema {
        category: "admin",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("path", PluginFieldType::Str),
            f("max_age", PluginFieldType::Duration),
            f("ip_fail_limit", PluginFieldType::Int),
            f("enable_mcp", PluginFieldType::Bool),
            f("totp_secret", PluginFieldType::Str),
            f("authorizations", PluginFieldType::StringList),
            f("readonly_authorizations", PluginFieldType::StringList),
            f("tokens", PluginFieldType::StringList),
            f("readonly_tokens", PluginFieldType::StringList),
        ],
    },
    PluginSchema {
        category: "auto_ban",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ_OR_EARLY,
        feature: None,
        fields: &[
            f("ban_duration", PluginFieldType::Duration),
            f("window", PluginFieldType::Duration),
            f("max_errors", PluginFieldType::Int),
            f("error_statuses", PluginFieldType::Str),
            f("block_paths", PluginFieldType::StringList),
            f("block_path_threshold", PluginFieldType::Int),
            f("whitelist", PluginFieldType::StringList),
            f("status", PluginFieldType::Int),
            f("message", PluginFieldType::Str),
            f("dry_run", PluginFieldType::Bool),
        ],
    },
    PluginSchema {
        category: "bandwidth_limit",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("rate", PluginFieldType::ByteSize),
            f("after", PluginFieldType::ByteSize),
            f("path", PluginFieldType::Str),
        ],
    },
    PluginSchema {
        category: "basic_auth",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("authorizations", PluginFieldType::StringList),
            f("htpasswd", PluginFieldType::StringList),
            f("realm", PluginFieldType::Str),
            f("delay", PluginFieldType::Duration),
            f("hide_credentials", PluginFieldType::Bool),
            f("ip_fail_limit", PluginFieldType::Int),
            f("ip_fail_window", PluginFieldType::Duration),
        ],
    },
    PluginSchema {
        category: "cache",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("directory", PluginFieldType::Str),
            f("eviction", PluginFieldType::Bool),
            f("predictor", PluginFieldType::Bool),
            f("check_cache_control", PluginFieldType::Bool),
            f("lock", PluginFieldType::Duration),
            f("lock_age", PluginFieldType::Duration),
            f("lock_timeout", PluginFieldType::Duration),
            f("lock_retries", PluginFieldType::Int),
            f("max_ttl", PluginFieldType::Duration),
            f("stale_if_error", PluginFieldType::Duration),
            f("stale_while_revalidate", PluginFieldType::Duration),
            f("use_stale", PluginFieldType::StringList),
            f("min_uses", PluginFieldType::Int),
            f("bypass_range", PluginFieldType::Bool),
            f("slice_size", PluginFieldType::ByteSize),
            f("max_file_size", PluginFieldType::ByteSize),
            f("namespace", PluginFieldType::Str),
            f("headers", PluginFieldType::StringList),
            f("vary_headers", PluginFieldType::StringList),
            f("purge_ip_list", PluginFieldType::StringList),
            f("default_ttl", PluginFieldType::Duration),
            f("status_ttl", PluginFieldType::StringList),
            f("bypass_headers", PluginFieldType::StringList),
            f("bypass_cookies", PluginFieldType::StringList),
            f("ignore_query", PluginFieldType::StringList),
            f("query_allow", PluginFieldType::StringList),
            f("skip", PluginFieldType::Str),
            f("respect_client_no_cache", PluginFieldType::Bool),
            f("cluster_purge", PluginFieldType::Bool),
        ],
    },
    PluginSchema {
        category: "combined_auth",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[f(
            "authorizations",
            PluginFieldType::TableList(COMBINED_AUTH_AUTHORIZATION_FIELDS),
        )],
    },
    PluginSchema {
        category: "compression",
        default_step: PluginStep::EarlyRequest,
        allowed_steps: STEP_EARLY,
        feature: None,
        fields: &[
            f("gzip_level", PluginFieldType::Int),
            f("br_level", PluginFieldType::Int),
            f("zstd_level", PluginFieldType::Int),
            f("min_length", PluginFieldType::Int),
            f("decompression", PluginFieldType::Bool),
            f("mode", PluginFieldType::Str),
            f("types", PluginFieldType::StringList),
            f("skip", PluginFieldType::Str),
        ],
    },
    PluginSchema {
        category: "cors",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("path", PluginFieldType::Str),
            f("allow_origin", PluginFieldType::Str),
            f("allow_origins", PluginFieldType::StringList),
            f("allow_methods", PluginFieldType::Str),
            f("allow_headers", PluginFieldType::Str),
            f("allow_credentials", PluginFieldType::Bool),
            f("max_age", PluginFieldType::Duration),
            f("expose_headers", PluginFieldType::Str),
        ],
    },
    PluginSchema {
        category: "credential_pool",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ_OR_PROXY,
        feature: None,
        fields: &[
            f("mode", PluginFieldType::Str),
            f("target", PluginFieldType::Str),
            f("header", PluginFieldType::Str),
            f("prefix", PluginFieldType::Str),
            f("query_param", PluginFieldType::Str),
            f("cooldown", PluginFieldType::Duration),
            f("cooldown_status_codes", PluginFieldType::StringList),
            f("credentials", PluginFieldType::StringList),
            f("upstreams", PluginFieldType::StringList),
        ],
    },
    PluginSchema {
        category: "csrf",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("token_path", PluginFieldType::Str),
            f("name", PluginFieldType::Str),
            f("key", PluginFieldType::Str),
            f("ttl", PluginFieldType::Duration),
        ],
    },
    PluginSchema {
        category: "directory",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ_OR_PROXY,
        feature: None,
        fields: &[
            f("path", PluginFieldType::Str),
            f("index", PluginFieldType::Str),
            f("chunk_size", PluginFieldType::ByteSize),
            f("autoindex", PluginFieldType::Bool),
            f("max_age", PluginFieldType::Duration),
            f("private", PluginFieldType::Bool),
            f("charset", PluginFieldType::Str),
            f("download", PluginFieldType::Bool),
            f("follow_symlinks", PluginFieldType::Bool),
            f("hidden", PluginFieldType::Bool),
            f("fallback", PluginFieldType::Str),
            f("precompressed", PluginFieldType::StringList),
            f("headers", PluginFieldType::StringList),
        ],
    },
    PluginSchema {
        category: "error_page",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("pages", PluginFieldType::StringList),
            f("json", PluginFieldType::Bool),
            f("intercept", PluginFieldType::Bool),
        ],
    },
    PluginSchema {
        category: "forward_auth",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("auth_url", PluginFieldType::Str),
            f("timeout", PluginFieldType::Duration),
            f("request_headers", PluginFieldType::StringList),
            f("add_headers", PluginFieldType::StringList),
        ],
    },
    PluginSchema {
        category: "geo_restriction",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: Some("geo"),
        fields: &[
            f("type", PluginFieldType::Str),
            f("country_codes", PluginFieldType::StringList),
            f("message", PluginFieldType::Str),
            f("database", PluginFieldType::Str),
            f("database_refresh", PluginFieldType::Duration),
            f("header", PluginFieldType::Str),
            f("dry_run", PluginFieldType::Bool),
        ],
    },
    PluginSchema {
        category: "health",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("path", PluginFieldType::Str),
            f("min_healthy", PluginFieldType::Int),
            f("upstreams", PluginFieldType::StringList),
        ],
    },
    PluginSchema {
        category: "hmac_auth",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("keys", PluginFieldType::StringList),
            f("signed_headers", PluginFieldType::StringList),
            f("clock_skew", PluginFieldType::Duration),
            f("validate_body", PluginFieldType::Bool),
            f("hide_credentials", PluginFieldType::Bool),
        ],
    },
    PluginSchema {
        category: "image_optim",
        default_step: PluginStep::EarlyRequest,
        allowed_steps: STEP_EARLY,
        feature: Some("imageoptim"),
        fields: &[
            f("output_types", PluginFieldType::Str),
            f("png_quality", PluginFieldType::Int),
            f("jpeg_quality", PluginFieldType::Int),
            f("webp_quality", PluginFieldType::Int),
            f("avif_quality", PluginFieldType::Int),
            f("avif_speed", PluginFieldType::Int),
            f("max_concurrent", PluginFieldType::Int),
        ],
    },
    PluginSchema {
        category: "ip_restriction",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("type", PluginFieldType::Str),
            f("ip_list", PluginFieldType::StringList),
            f("message", PluginFieldType::Str),
            f("dry_run", PluginFieldType::Bool),
        ],
    },
    PluginSchema {
        category: "ja4_restriction",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("type", PluginFieldType::Str),
            f("ja4_list", PluginFieldType::StringList),
            f("message", PluginFieldType::Str),
            f("dry_run", PluginFieldType::Bool),
        ],
    },
    PluginSchema {
        category: "jwt",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("header", PluginFieldType::Str),
            f("query", PluginFieldType::Str),
            f("cookie", PluginFieldType::Str),
            f("auth_path", PluginFieldType::Str),
            f("delay", PluginFieldType::Duration),
            f("algorithm", PluginFieldType::Str),
            f("secret", PluginFieldType::Str),
            f("public_key", PluginFieldType::Str),
            f("jwks_url", PluginFieldType::Str),
            f("jwks_ttl", PluginFieldType::Duration),
            f("require_exp", PluginFieldType::Bool),
            f("leeway", PluginFieldType::Duration),
            f("issuers", PluginFieldType::StringList),
            f("audiences", PluginFieldType::StringList),
            f("required_claims", PluginFieldType::StringList),
            f("claims_to_headers", PluginFieldType::StringList),
        ],
    },
    PluginSchema {
        category: "key_auth",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("query", PluginFieldType::Str),
            f("header", PluginFieldType::Str),
            f("delay", PluginFieldType::Duration),
            f("hide_credentials", PluginFieldType::Bool),
            f("keys", PluginFieldType::StringList),
        ],
    },
    PluginSchema {
        category: "limit",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ_OR_PROXY,
        feature: None,
        fields: &[
            f("type", PluginFieldType::Str),
            f("mode", PluginFieldType::Str),
            f("tag", PluginFieldType::Str),
            f("key", PluginFieldType::Str),
            f("max", PluginFieldType::Int),
            f("max_keys", PluginFieldType::Int),
            f("interval", PluginFieldType::Duration),
            f("cluster_sync", PluginFieldType::Bool),
            f("sync_interval", PluginFieldType::Duration),
            f("headers", PluginFieldType::Bool),
            f("status", PluginFieldType::Int),
            f("message", PluginFieldType::Str),
            f("missing_key", PluginFieldType::Str),
            f("dry_run", PluginFieldType::Bool),
        ],
    },
    PluginSchema {
        category: "llm_router",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ_OR_PROXY,
        feature: None,
        fields: &[
            f("model_header", PluginFieldType::Str),
            f("path_model", PluginFieldType::Bool),
            f("default_upstream", PluginFieldType::Str),
            f("max_body_bytes", PluginFieldType::Int),
            f("rules", PluginFieldType::StringList),
            f("fallback_models", PluginFieldType::StringList),
        ],
    },
    PluginSchema {
        category: "maintenance",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("enabled", PluginFieldType::Bool),
            f("status", PluginFieldType::Int),
            f("retry_after", PluginFieldType::Str),
            f("html", PluginFieldType::Str),
            f("message", PluginFieldType::Str),
            f("allow_ip_list", PluginFieldType::StringList),
            f("allow_header", PluginFieldType::Str),
        ],
    },
    PluginSchema {
        category: "mirror",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ_OR_PROXY,
        feature: None,
        fields: &[
            f("target", PluginFieldType::Str),
            f("host", PluginFieldType::Str),
            f("percentage", PluginFieldType::Int),
            f("methods", PluginFieldType::StringList),
            f("max_body_size", PluginFieldType::ByteSize),
            f("timeout", PluginFieldType::Duration),
            f("max_inflight", PluginFieldType::Int),
            f("compare", PluginFieldType::Bool),
        ],
    },
    PluginSchema {
        category: "mock",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ_OR_PROXY,
        feature: None,
        fields: &[
            f("path", PluginFieldType::Str),
            f("status", PluginFieldType::Int),
            f("headers", PluginFieldType::StringList),
            f("data", PluginFieldType::Str),
            f("delay", PluginFieldType::Duration),
            f("percentage", PluginFieldType::Int),
            f("delay_only", PluginFieldType::Bool),
        ],
    },
    PluginSchema {
        category: "oidc",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("issuer", PluginFieldType::Str),
            f("client_id", PluginFieldType::Str),
            f("client_secret", PluginFieldType::Str),
            f("cookie_secret", PluginFieldType::Str),
            f("cookie_name", PluginFieldType::Str),
            f("redirect_path", PluginFieldType::Str),
            f("redirect_url", PluginFieldType::Str),
            f("logout_path", PluginFieldType::Str),
            f("session_ttl", PluginFieldType::Duration),
            f("scopes", PluginFieldType::StringList),
            f("claims_to_headers", PluginFieldType::StringList),
        ],
    },
    PluginSchema {
        category: "ping",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[f("path", PluginFieldType::Str)],
    },
    PluginSchema {
        category: "redirect",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("prefix", PluginFieldType::Str),
            f("status", PluginFieldType::Int),
            f("rules", PluginFieldType::StringList),
            f("host", PluginFieldType::Str),
            f("http_to_https", PluginFieldType::Bool),
        ],
    },
    PluginSchema {
        category: "referer_restriction",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("type", PluginFieldType::Str),
            f("referer_list", PluginFieldType::StringList),
            f("message", PluginFieldType::Str),
            f("dry_run", PluginFieldType::Bool),
        ],
    },
    PluginSchema {
        category: "request_headers",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ_OR_PROXY,
        feature: None,
        fields: &[
            f("add_headers", PluginFieldType::StringList),
            f("set_headers", PluginFieldType::StringList),
            f("set_headers_not_exists", PluginFieldType::StringList),
            f("remove_headers", PluginFieldType::StringList),
            f("rename_headers", PluginFieldType::StringList),
        ],
    },
    PluginSchema {
        category: "request_id",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ_OR_PROXY,
        feature: None,
        fields: &[
            f("algorithm", PluginFieldType::Str),
            f("size", PluginFieldType::Int),
            f("header_name", PluginFieldType::Str),
        ],
    },
    PluginSchema {
        category: "response_headers",
        default_step: PluginStep::Response,
        allowed_steps: STEP_RESP,
        feature: None,
        fields: &[
            f("add_headers", PluginFieldType::StringList),
            f("set_headers", PluginFieldType::StringList),
            f("set_headers_not_exists", PluginFieldType::StringList),
            f("remove_headers", PluginFieldType::StringList),
            f("rename_headers", PluginFieldType::StringList),
            f("mode", PluginFieldType::Str),
            f("preset", PluginFieldType::Str),
            f("always", PluginFieldType::Bool),
        ],
    },
    PluginSchema {
        category: "stats",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ_OR_PROXY,
        feature: None,
        fields: &[f("path", PluginFieldType::Str)],
    },
    PluginSchema {
        category: "status_page",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("path", PluginFieldType::Str),
            f("refresh_interval", PluginFieldType::Duration),
            f("title", PluginFieldType::Str),
            f("description", PluginFieldType::Str),
            f("show_health", PluginFieldType::Bool),
            f("show_availability", PluginFieldType::Bool),
        ],
    },
    PluginSchema {
        category: "sub_filter",
        default_step: PluginStep::Response,
        allowed_steps: STEP_RESP_OR_UP,
        feature: None,
        fields: &[
            f("path", PluginFieldType::Str),
            f("status_codes", PluginFieldType::Str),
            f("filters", PluginFieldType::StringList),
            f("types", PluginFieldType::StringList),
            f("max_size", PluginFieldType::ByteSize),
            f("max_buffer_size", PluginFieldType::ByteSize),
        ],
    },
    PluginSchema {
        category: "token_quota",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ_OR_PROXY,
        feature: None,
        fields: &[
            f("tag", PluginFieldType::Str),
            f("key", PluginFieldType::Str),
            f("max", PluginFieldType::Int),
            f("interval", PluginFieldType::Duration),
            f("max_keys", PluginFieldType::Int),
            f("cluster_sync", PluginFieldType::Bool),
            f("sync_interval", PluginFieldType::Duration),
            f("headers", PluginFieldType::Bool),
            f("status", PluginFieldType::Int),
            f("message", PluginFieldType::Str),
            f("missing_key", PluginFieldType::Str),
            f("dry_run", PluginFieldType::Bool),
            f("ensure_stream_usage", PluginFieldType::Bool),
            f("fallback_chars_per_token", PluginFieldType::Int),
            f("prompt_weight", PluginFieldType::Float),
            f("completion_weight", PluginFieldType::Float),
        ],
    },
    PluginSchema {
        category: "traffic_splitting",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("upstream", PluginFieldType::Str),
            f("weight", PluginFieldType::Int),
            f("stickiness", PluginFieldType::Bool),
            f("sticky_cookie", PluginFieldType::Str),
            f("sticky_header", PluginFieldType::Str),
            f("matcher", PluginFieldType::Str),
        ],
    },
    PluginSchema {
        category: "ua_restriction",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("type", PluginFieldType::Str),
            f("ua_list", PluginFieldType::StringList),
            f("message", PluginFieldType::Str),
            f("dry_run", PluginFieldType::Bool),
        ],
    },
    PluginSchema {
        category: "uri_block",
        default_step: PluginStep::Request,
        allowed_steps: STEP_REQ,
        feature: None,
        fields: &[
            f("presets", PluginFieldType::StringList),
            f("paths", PluginFieldType::StringList),
            f("queries", PluginFieldType::StringList),
            f("methods", PluginFieldType::StringList),
            f("headers", PluginFieldType::StringList),
            f("max_body_bytes", PluginFieldType::ByteSize),
            f("status", PluginFieldType::Int),
            f("message", PluginFieldType::Str),
            f("dry_run", PluginFieldType::Bool),
        ],
    },
];

static CUSTOM_PLUGIN_SCHEMAS: LazyLock<RwLock<HashMap<String, PluginSchema>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

/// Looks up one of the 41 built-in/first-party plugin schemas by `category`.
#[must_use]
pub fn builtin_plugin_schema(category: &str) -> Option<&'static PluginSchema> {
    let idx = BUILTIN_PLUGIN_SCHEMAS
        .binary_search_by_key(&category, |schema| schema.category)
        .ok()?;
    Some(&BUILTIN_PLUGIN_SCHEMAS[idx])
}

/// Resolves a schema across first-party built-in plugins and any custom
/// schemas registered via [`register_custom_plugin_schema`].
#[must_use]
pub fn plugin_schema(category: &str) -> Option<PluginSchema> {
    if let Some(builtin) = builtin_plugin_schema(category) {
        return Some(*builtin);
    }
    let guard = CUSTOM_PLUGIN_SCHEMAS.read().ok()?;
    guard.get(category).copied()
}

/// Returns all known plugin schemas (41 first-party + custom), sorted by
/// `category`.
#[must_use]
pub fn all_plugin_schemas() -> Vec<PluginSchema> {
    let mut schemas = BUILTIN_PLUGIN_SCHEMAS.to_vec();
    if let Ok(guard) = CUSTOM_PLUGIN_SCHEMAS.read() {
        schemas.extend(guard.values().copied());
    }
    schemas.sort_unstable_by_key(|schema| schema.category);
    schemas
}

/// Registers an optional schema for a 3rd-party custom plugin category so KDL
/// list conversion, `--strict` `unknown_keys`, and Admin MCP recognize its fields.
///
/// Fails if `schema.category` is empty, shadows any built-in category, or is
/// already registered as a custom schema.
pub fn register_custom_plugin_schema(schema: PluginSchema) -> Result<()> {
    if schema.category.is_empty() {
        return Err(Error::Invalid {
            message: "custom plugin schema category is empty".to_string(),
        });
    }
    if builtin_plugin_schema(schema.category).is_some() {
        return Err(Error::Invalid {
            message: format!(
                "plugin schema category {:?} is reserved for a built-in plugin",
                schema.category
            ),
        });
    }
    let mut guard =
        CUSTOM_PLUGIN_SCHEMAS.write().map_err(|_| Error::Invalid {
            message: "custom plugin schema registry lock poisoned".to_string(),
        })?;
    if guard.contains_key(schema.category) {
        return Err(Error::Invalid {
            message: format!(
                "custom plugin schema {:?} is already registered",
                schema.category
            ),
        });
    }
    guard.insert(schema.category.to_string(), schema);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use std::collections::HashSet;

    #[test]
    fn test_builtin_plugin_schemas_sorted_and_unique() {
        assert_eq!(41, BUILTIN_PLUGIN_SCHEMAS.len());
        let mut prev = "";
        for schema in BUILTIN_PLUGIN_SCHEMAS {
            assert!(
                schema.category > prev,
                "BUILTIN_PLUGIN_SCHEMAS must be strictly sorted by category: {prev} before {}",
                schema.category
            );
            prev = schema.category;

            let mut seen = HashSet::new();
            for common in COMMON_PLUGIN_FIELDS {
                seen.insert(common.name);
            }
            for field in schema.fields {
                assert_eq!(
                    true,
                    seen.insert(field.name),
                    "duplicate field {} on {}",
                    field.name,
                    schema.category
                );
            }
            assert_eq!(
                Some(schema),
                builtin_plugin_schema(schema.category),
                "binary search failed for {}",
                schema.category
            );
        }
    }

    #[test]
    fn test_list_disambiguation_across_categories() {
        let mock = plugin_schema("mock").unwrap();
        assert_eq!(true, mock.is_list_field("headers"));

        let quota = plugin_schema("token_quota").unwrap();
        assert_eq!(false, quota.is_list_field("headers"));

        let combined = plugin_schema("combined_auth").unwrap();
        assert_eq!(true, combined.is_list_field("authorizations"));
        let subfields = combined
            .field("authorizations")
            .unwrap()
            .field_type
            .table_fields()
            .unwrap();
        assert_eq!(
            true,
            subfields
                .iter()
                .find(|s| s.name == "ip_list")
                .unwrap()
                .field_type
                .is_list()
        );
    }

    #[test]
    fn test_register_custom_plugin_schema_guards_and_lookup() {
        let bad_empty = PluginSchema {
            category: "",
            default_step: PluginStep::Request,
            allowed_steps: STEP_REQ,
            feature: None,
            fields: &[],
        };
        assert_eq!(true, register_custom_plugin_schema(bad_empty).is_err());

        let bad_builtin = PluginSchema {
            category: "mock",
            default_step: PluginStep::Request,
            allowed_steps: STEP_REQ,
            feature: None,
            fields: &[],
        };
        assert_eq!(true, register_custom_plugin_schema(bad_builtin).is_err());

        const CUSTOM_FIELDS: &[PluginFieldSpec] =
            &[PluginFieldSpec::new("banner", PluginFieldType::Str)];
        let custom = PluginSchema {
            category: "test_custom_schema_entry",
            default_step: PluginStep::Request,
            allowed_steps: STEP_REQ,
            feature: None,
            fields: CUSTOM_FIELDS,
        };
        register_custom_plugin_schema(custom).unwrap();
        assert_eq!(Some(custom), plugin_schema("test_custom_schema_entry"));
        assert_eq!(true, register_custom_plugin_schema(custom).is_err());
    }
}
