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

use super::{Error, Result};
use bytesize::ByteSize;
use serde::{Deserialize, Serialize, Serializer};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::str::FromStr;
use std::time::Duration;
use strum::EnumString;
use toml::{Value, map::Map};

mod basic;
mod certificate;
mod document;
mod location;
mod server;
mod stream;
mod upstream;

pub use basic::BasicConf;
pub use certificate::{
    CertificateConf, DNS_PROVIDER_MANUAL, DnsProvider, acme_contacts,
    decode_eab_hmac, listener_tls_files_hash, normalize_dns_provider,
};
pub use document::PingapConfig;
pub(crate) use document::{
    convert_pingap_config, convert_running_config, convert_toml_config,
    expand_includes,
};
pub use location::{LocationConf, has_rewrite_expansion, parse_rewrite_rule};
pub use server::ServerConf;
pub use stream::StreamConf;
pub use upstream::{H1_UPGRADE_POLICIES, UpstreamConf};

pub const CATEGORY_BASIC: &str = "basic";
pub const CATEGORY_SERVER: &str = "server";
pub const CATEGORY_STREAM: &str = "stream";
pub const CATEGORY_LOCATION: &str = "location";
pub const CATEGORY_UPSTREAM: &str = "upstream";
pub const CATEGORY_PLUGIN: &str = "plugin";
pub const CATEGORY_CERTIFICATE: &str = "certificate";
pub const CATEGORY_STORAGE: &str = "storage";

/// Largest HTTP/2 flow-control window the protocol allows (RFC 9113 §6.9.2).
pub(super) const H2_MAX_WINDOW_SIZE: u64 = (1 << 31) - 1;

pub trait Validate {
    fn validate(&self) -> Result<()>;
}

#[derive(PartialEq, Debug, Default, Clone, EnumString, strum::Display)]
#[strum(serialize_all = "snake_case")]
pub enum PluginCategory {
    /// Statistics and metrics collection
    #[default]
    Stats,
    /// Rate limiting and throttling
    Limit,
    /// Response compression (gzip, deflate, etc)
    Compression,
    /// Administrative interface and controls
    Admin,
    /// Static file serving and directory listing
    Directory,
    /// Mock/stub responses for testing
    Mock,
    /// Request ID generation and tracking
    RequestId,
    /// IP-based access control
    IpRestriction,
    /// API key authentication
    KeyAuth,
    /// HTTP Basic authentication
    BasicAuth,
    /// Combined authentication methods
    CombinedAuth,
    /// JSON Web Token (JWT) authentication
    Jwt,
    /// Response caching
    Cache,
    /// URL redirection rules
    Redirect,
    /// Health check endpoint
    Ping,
    /// Custom response header manipulation
    ResponseHeaders,
    /// Substring filter
    SubFilter,
    /// Referer-based access control
    RefererRestriction,
    /// User-Agent based access control
    UaRestriction,
    /// Cross-Site Request Forgery protection
    Csrf,
    /// Cross-Origin Resource Sharing
    Cors,
    /// Accept-Encoding header processing
    AcceptEncoding,
    /// Traffic splitting
    TrafficSplitting,
    /// AI/LLM token quota enforcement and telemetry
    TokenQuota,
    /// Weighted upstream API credential pool with cooldown and retry
    CredentialPool,
    /// Request-based LLM model routing and virtual model alias rewriting
    LlmRouter,
    /// Automatic temporary IP banning on scanner paths and error thresholds
    AutoBan,
    /// Public site health and availability status page
    StatusPage,
}
impl Serialize for PluginCategory {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.to_string().as_ref())
    }
}

impl<'de> Deserialize<'de> for PluginCategory {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value: String = serde::Deserialize::deserialize(deserializer)?;
        PluginCategory::from_str(&value).map_err(|_| {
            serde::de::Error::custom(format!(
                "invalid plugin category: {value}"
            ))
        })
    }
}

#[derive(Debug, Default, Deserialize, Clone, Serialize)]
pub struct StorageConf {
    pub category: String,
    pub value: String,
    pub secret: Option<String>,
    pub remark: Option<String>,
    /// Unix timestamp (seconds) of when the entry was written. Optional so
    /// entries from before the field existed still deserialize; short-lived
    /// entries (ACME http-01 tokens) rely on it for age based cleanup.
    pub created_at: Option<u64>,
}

impl Validate for StorageConf {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

pub trait Hashable: Hash {
    fn hash_key(&self) -> String {
        let mut hasher = DefaultHasher::new();
        self.hash(&mut hasher);
        format!("{:x}", hasher.finish())
    }
}

pub type PluginConf = Map<String, Value>;

impl Validate for PluginConf {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

/// The keepalive timings go to the kernel in whole seconds, and it refuses
/// a zero for any of the three (`EINVAL`). An idle time or interval under
/// one second, or a probe count of zero, passed the config check and then
/// failed every connection the option was applied to.
pub(super) fn validate_tcp_keepalive(
    idle: Option<Duration>,
    interval: Option<Duration>,
    probe_count: Option<usize>,
) -> Result<()> {
    for (name, value) in [("tcp idle", idle), ("tcp interval", interval)] {
        if value.is_some_and(|value| value < Duration::from_secs(1)) {
            return Err(Error::Invalid {
                message: format!("{name} should be at least 1s"),
            });
        }
    }
    if probe_count == Some(0) {
        return Err(Error::Invalid {
            message: "tcp probe count should be greater than 0".to_string(),
        });
    }
    Ok(())
}

/// A size as text that reads back to the same number of bytes.
///
/// The size type writes itself rounded to one decimal of the nearest binary
/// unit, so `10MB` was saved as `9.5 MiB`, which is 38528 bytes less: a
/// size changed the first time its entry was saved through the admin.
///
/// The largest unit that divides the size is used (`10 MB`, `64 KiB`), and
/// kilobytes with up to three decimals for the sizes that have none.
fn format_byte_size(size: ByteSize) -> String {
    const UNITS: [(u64, &str); 6] = [
        (1 << 30, "GiB"),
        (1_000_000_000, "GB"),
        (1 << 20, "MiB"),
        (1_000_000, "MB"),
        (1 << 10, "KiB"),
        (1_000, "KB"),
    ];
    let bytes = size.as_u64();
    if bytes == 0 {
        return "0 KB".to_string();
    }
    for (unit, name) in UNITS {
        if bytes.is_multiple_of(unit) {
            return format!("{} {name}", bytes / unit);
        }
    }
    let decimals = format!("{:03}", bytes % 1000);
    let text =
        format!("{}.{} KB", bytes / 1000, decimals.trim_end_matches('0'));
    // The parser goes through a float; fall back to plain bytes should
    // that ever land on another number.
    if text.parse::<ByteSize>().is_ok_and(|parsed| parsed == size) {
        text
    } else {
        bytes.to_string()
    }
}

// `serialize_with` hands the field over by reference: `&Option<ByteSize>`.
#[allow(clippy::ref_option)]
pub(super) fn serialize_byte_size<S: serde::Serializer>(
    value: &Option<ByteSize>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    match value {
        Some(size) => serializer.serialize_some(&format_byte_size(*size)),
        None => serializer.serialize_none(),
    }
}

#[cfg(test)]
mod tests {
    use super::{LocationConf, PluginCategory};
    use bytesize::ByteSize;
    use pingap_core::PluginStep;
    use pretty_assertions::assert_eq;
    use serde::{Deserialize, Serialize};
    use std::str::FromStr;

    #[test]
    fn test_plugin_step() {
        let step = PluginStep::from_str("early_request").unwrap();
        assert_eq!(step, PluginStep::EarlyRequest);

        assert_eq!("early_request", step.to_string());
    }

    #[test]
    fn test_plugin_category_serde() {
        #[derive(Deserialize, Serialize)]
        struct TmpPluginCategory {
            category: PluginCategory,
        }
        for (category, expected) in [
            (PluginCategory::RequestId, "request_id"),
            (PluginCategory::TokenQuota, "token_quota"),
            (PluginCategory::CredentialPool, "credential_pool"),
            (PluginCategory::LlmRouter, "llm_router"),
            (PluginCategory::AutoBan, "auto_ban"),
            (PluginCategory::StatusPage, "status_page"),
        ] {
            let tmp = TmpPluginCategory {
                category: category.clone(),
            };
            let data = serde_json::to_string(&tmp).unwrap();
            assert_eq!(format!(r#"{{"category":"{expected}"}}"#), data);

            let parsed: TmpPluginCategory =
                serde_json::from_str(&data).unwrap();
            assert_eq!(category, parsed.category);
            assert_eq!(expected, category.to_string());
            assert_eq!(category, PluginCategory::from_str(expected).unwrap());
        }
    }

    /// Regression: a size was written rounded to one decimal of a binary
    /// unit, so the first save of an entry changed it.
    #[test]
    fn test_byte_size_is_saved_exactly() {
        for (text, bytes) in [
            ("10 MB", 10_000_000),
            ("1 MB", 1_000_000),
            ("100 KB", 100_000),
            ("1 MiB", 1 << 20),
            ("64 KiB", 64 << 10),
            ("2 GiB", 2 << 30),
            ("3 GB", 3_000_000_000),
            ("1000 KiB", 1_024_000),
            ("1.5 KB", 1_500),
            ("1.234 KB", 1_234),
            ("0.001 KB", 1),
            ("12345.678 KB", 12_345_678),
            ("0 KB", 0),
        ] {
            let size = ByteSize(bytes);
            assert_eq!(text, super::format_byte_size(size), "{bytes}");
            assert_eq!(size, text.parse::<ByteSize>().unwrap(), "{text}");
        }

        // Through a config entry and back, as the admin saves one.
        let conf: LocationConf =
            toml::from_str("client_max_body_size = \"10MB\"").unwrap();
        let saved = toml::to_string(&conf).unwrap();
        assert_eq!(
            true,
            saved.contains("client_max_body_size = \"10 MB\""),
            "{saved}"
        );
        let restored: LocationConf = toml::from_str(&saved).unwrap();
        assert_eq!(Some(ByteSize(10_000_000)), restored.client_max_body_size);
        // What an earlier version wrote still loads.
        let conf: LocationConf =
            toml::from_str("client_max_body_size = \"9.5 MiB\"").unwrap();
        assert_eq!(Some(ByteSize(9_961_472)), conf.client_max_body_size);
        // Unset stays unset.
        assert_eq!(
            false,
            toml::to_string(&LocationConf::default())
                .unwrap()
                .contains("client_max_body_size")
        );
    }
}
