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

use crate::{
    BasicConf, Category, CertificateConf, Error, LocationConf, PingapConfig,
    PluginConf, Result, ServerConf, StorageConf, StreamConf, UpstreamConf,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fmt;

/// Details returned when an optimistic-concurrency precondition fails.
#[derive(Debug, Clone, PartialEq)]
pub struct ConflictDetail {
    pub category: Category,
    pub name: String,
    pub expected_digest: String,
    pub current_digest: Option<String>,
    pub current_value: Option<toml::Value>,
}

impl fmt::Display for ConflictDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let target = if self.category == Category::Basic || self.name.is_empty()
        {
            self.category.to_string()
        } else {
            format!("{}({})", self.category, self.name)
        };
        match &self.current_digest {
            Some(current) => write!(
                f,
                "{target}: entry digest mismatch (expected {}, current {current})",
                self.expected_digest
            ),
            None => write!(
                f,
                "{target}: entry does not exist (expected {})",
                self.expected_digest
            ),
        }
    }
}

/// Precondition checked before mutating a single configuration entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryCondition {
    /// Matches if the current entry digest equals any candidate tag.
    Match(Vec<String>),
    /// Matches if the entry currently exists (`If-Match: *`).
    AnyExisting,
    /// Matches if the entry does not currently exist (`If-None-Match: *`).
    Absent,
}

fn strip_etag_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_weak = trimmed
        .strip_prefix("W/")
        .or_else(|| trimmed.strip_prefix("w/"))
        .unwrap_or(trimmed)
        .trim();
    let inner = if without_weak.starts_with('"') || without_weak.ends_with('"')
    {
        without_weak.strip_prefix('"')?.strip_suffix('"')?
    } else {
        without_weak
    };
    let normalized = inner.trim();
    if normalized.is_empty() || normalized.contains('"') {
        return None;
    }
    Some(normalized.to_ascii_lowercase())
}

impl EntryCondition {
    /// Parses an HTTP `If-Match` header value (weak/strong ETag(s) or `*`).
    pub fn parse_if_match(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed == "*" {
            return Ok(Self::AnyExisting);
        }
        let mut tags = Vec::new();
        for part in trimmed.split(',') {
            let Some(tag) = strip_etag_token(part) else {
                return Err(Error::Invalid {
                    message: format!("invalid If-Match header: {raw}"),
                });
            };
            tags.push(tag);
        }
        if tags.is_empty() {
            return Err(Error::Invalid {
                message: "empty If-Match header".to_string(),
            });
        }
        Ok(Self::Match(tags))
    }

    /// Parses an HTTP `If-None-Match` header value (`*` only).
    pub fn parse_if_none_match(raw: &str) -> Result<Self> {
        if raw.trim() == "*" {
            return Ok(Self::Absent);
        }
        Err(Error::Invalid {
            message: "If-None-Match on config mutation only supports *"
                .to_string(),
        })
    }

    /// Parses MCP's `expected_digest` parameter: `""` means create-only (absent),
    /// `"*"` means update-only (any existing), otherwise an entry digest/ETag.
    pub fn from_expected_digest(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self::Absent);
        }
        if trimmed == "*" {
            return Ok(Self::AnyExisting);
        }
        let Some(tag) = strip_etag_token(trimmed) else {
            return Err(Error::Invalid {
                message: format!("invalid expected_digest: {raw}"),
            });
        };
        Ok(Self::Match(vec![tag]))
    }

    /// Human-readable representation of the expected digest/condition.
    pub fn expected_label(&self) -> String {
        match self {
            Self::Absent => String::new(),
            Self::AnyExisting => "*".to_string(),
            Self::Match(tags) => tags.join(","),
        }
    }

    /// Evaluates the precondition against the entry's stored digest and presence.
    pub fn matches(
        &self,
        category: &Category,
        current_digest: Option<&str>,
        raw_present: bool,
    ) -> bool {
        match self {
            Self::Match(tags) => current_digest.is_some_and(|current| {
                tags.iter().any(|tag| tag.eq_ignore_ascii_case(current))
            }),
            Self::AnyExisting => {
                if *category == Category::Basic {
                    raw_present
                } else {
                    current_digest.is_some()
                }
            },
            Self::Absent => {
                if *category == Category::Basic {
                    !raw_present
                } else {
                    current_digest.is_none()
                }
            },
        }
    }
}

/// Computes the canonical lowercase hex SHA-256 digest of any serializable
/// configuration entry using pretty TOML representation.
pub fn entry_digest_serializable<T: Serialize + ?Sized>(entry: &T) -> String {
    let canonical = toml::Value::try_from(entry)
        .ok()
        .and_then(|val| toml::to_string_pretty(&val).ok())
        .unwrap_or_default();
    let digest = Sha256::digest(canonical.as_bytes());
    hex::encode(digest)
}

fn typed_entry_digest<T: DeserializeOwned + Serialize>(
    value: &toml::Value,
) -> String {
    match value.clone().try_into::<T>() {
        Ok(typed) => entry_digest_serializable(&typed),
        Err(_) => entry_digest_serializable(value),
    }
}

/// Computes an entry's canonical digest from its stored `toml::Value` if present,
/// routing through the typed struct so digests stay identical to `PingapConfig`.
pub fn entry_digest_from_toml(
    category: &Category,
    value: Option<&toml::Value>,
) -> Option<String> {
    let Some(value) = value else {
        return (*category == Category::Basic)
            .then(|| entry_digest_serializable(&BasicConf::default()));
    };
    let digest = match category {
        Category::Basic => typed_entry_digest::<BasicConf>(value),
        Category::Server => typed_entry_digest::<ServerConf>(value),
        Category::Stream => typed_entry_digest::<StreamConf>(value),
        Category::Location => typed_entry_digest::<LocationConf>(value),
        Category::Upstream => typed_entry_digest::<UpstreamConf>(value),
        Category::Plugin => typed_entry_digest::<PluginConf>(value),
        Category::Certificate => typed_entry_digest::<CertificateConf>(value),
        Category::Storage => typed_entry_digest::<StorageConf>(value),
    };
    Some(digest)
}

fn typed_entry_json<T: DeserializeOwned + Serialize>(
    value: &toml::Value,
) -> Option<serde_json::Value> {
    match value.clone().try_into::<T>() {
        Ok(typed) => serde_json::to_value(&typed).ok(),
        Err(_) => serde_json::to_value(value).ok(),
    }
}

/// Converts a stored entry's `toml::Value` into normalized JSON matching the
/// Admin API schema for conflict payloads.
pub fn normalize_entry_json(
    category: &Category,
    value: Option<&toml::Value>,
) -> Option<serde_json::Value> {
    let Some(value) = value else {
        return (*category == Category::Basic)
            .then(|| serde_json::to_value(BasicConf::default()).ok())
            .flatten();
    };
    match category {
        Category::Basic => typed_entry_json::<BasicConf>(value),
        Category::Server => typed_entry_json::<ServerConf>(value),
        Category::Stream => typed_entry_json::<StreamConf>(value),
        Category::Location => typed_entry_json::<LocationConf>(value),
        Category::Upstream => typed_entry_json::<UpstreamConf>(value),
        Category::Plugin => typed_entry_json::<PluginConf>(value),
        Category::Certificate => typed_entry_json::<CertificateConf>(value),
        Category::Storage => typed_entry_json::<StorageConf>(value),
    }
}

fn digest_map<T: Serialize>(
    map: &HashMap<String, T>,
) -> BTreeMap<String, String> {
    map.iter()
        .map(|(name, item)| (name.clone(), entry_digest_serializable(item)))
        .collect()
}

/// Per-entry content digests returned alongside configuration listings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDigests {
    pub basic: String,
    pub servers: BTreeMap<String, String>,
    pub streams: BTreeMap<String, String>,
    pub locations: BTreeMap<String, String>,
    pub upstreams: BTreeMap<String, String>,
    pub plugins: BTreeMap<String, String>,
    pub certificates: BTreeMap<String, String>,
    pub storages: BTreeMap<String, String>,
}

impl ConfigDigests {
    /// Computes canonical per-entry digests from a materialized configuration
    /// (typically with secrets already masked when serving read-only users).
    pub fn from_pingap_config(config: &PingapConfig) -> Self {
        Self {
            basic: entry_digest_serializable(&config.basic),
            servers: digest_map(&config.servers),
            streams: digest_map(&config.streams),
            locations: digest_map(&config.locations),
            upstreams: digest_map(&config.upstreams),
            plugins: digest_map(&config.plugins),
            certificates: digest_map(&config.certificates),
            storages: digest_map(&config.storages),
        }
    }

    /// Looks up the digest for a given category and item name.
    pub fn get(&self, category: &Category, name: &str) -> Option<&str> {
        let map = match category {
            Category::Basic => return Some(self.basic.as_str()),
            Category::Server => &self.servers,
            Category::Stream => &self.streams,
            Category::Location => &self.locations,
            Category::Upstream => &self.upstreams,
            Category::Plugin => &self.plugins,
            Category::Certificate => &self.certificates,
            Category::Storage => &self.storages,
        };
        map.get(name).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PingapTomlConfig;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_entry_digest_canonical_and_isolated() {
        let doc_a = PingapTomlConfig::from_toml(
            r#"
[upstreams.api]
# comment
addrs = ["127.0.0.1:8080"]
read_timeout = "10s"

[locations.blog]
upstream = "api"
path = "/blog"
"#,
        )
        .unwrap();
        let doc_b = PingapTomlConfig::from_toml(
            r#"
[upstreams.api]
read_timeout = "10s"
addrs = ["127.0.0.1:8080"]

[locations.blog]
path = "/blog"
upstream = "api"
weight = 100
"#,
        )
        .unwrap();

        let cfg_a = doc_a.to_pingap_config(false).unwrap();
        let digests_a = ConfigDigests::from_pingap_config(&cfg_a);

        // Key order, comments, and whitespace do not change upstream api digest.
        assert_eq!(
            digests_a
                .get(&Category::Upstream, "api")
                .map(str::to_string),
            entry_digest_from_toml(
                &Category::Upstream,
                doc_b.get(&Category::Upstream, "api"),
            )
        );
        // Updating location blog leaves upstream api digest untouched.
        assert_ne!(
            entry_digest_from_toml(
                &Category::Location,
                doc_a.get(&Category::Location, "blog"),
            ),
            entry_digest_from_toml(
                &Category::Location,
                doc_b.get(&Category::Location, "blog"),
            )
        );
        assert_eq!(64, digests_a.basic.len());
    }

    #[test]
    fn test_entry_condition_parsing_and_matching() {
        assert_eq!(
            EntryCondition::AnyExisting,
            EntryCondition::parse_if_match(" * ").unwrap()
        );
        assert_eq!(
            EntryCondition::Match(vec!["abc123".to_string()]),
            EntryCondition::parse_if_match(r#"W/"ABC123""#).unwrap()
        );
        assert_eq!(
            EntryCondition::Match(vec!["aaa".to_string(), "bbb".to_string(),]),
            EntryCondition::parse_if_match(r#""aaa", W/"BBB""#).unwrap()
        );
        assert_eq!(
            true,
            EntryCondition::parse_if_match(r#""unclosed"#).is_err()
        );
        assert_eq!(true, EntryCondition::parse_if_match("").is_err());

        assert_eq!(
            EntryCondition::Absent,
            EntryCondition::parse_if_none_match("*").unwrap()
        );
        assert_eq!(
            true,
            EntryCondition::parse_if_none_match("\"abc\"").is_err()
        );

        assert_eq!(
            EntryCondition::Absent,
            EntryCondition::from_expected_digest("").unwrap()
        );
        assert_eq!(
            EntryCondition::AnyExisting,
            EntryCondition::from_expected_digest("*").unwrap()
        );
        assert_eq!(
            EntryCondition::Match(vec!["deadbeef".to_string()]),
            EntryCondition::from_expected_digest(r#""DEADBEEF""#).unwrap()
        );

        let absent = EntryCondition::Absent;
        assert_eq!(false, absent.matches(&Category::Basic, Some("d"), true));
        assert_eq!(true, absent.matches(&Category::Basic, Some("d"), false));
        assert_eq!(true, absent.matches(&Category::Location, None, false));
        assert_eq!(false, absent.matches(&Category::Location, Some("d"), true));

        let cond = EntryCondition::Match(vec!["abc".to_string()]);
        assert_eq!(true, cond.matches(&Category::Location, Some("ABC"), true));
        assert_eq!(false, cond.matches(&Category::Location, Some("def"), true));
        assert_eq!(false, cond.matches(&Category::Location, None, false));
    }

    #[test]
    fn test_conflict_detail_expected_label_and_categories() {
        let basic_absent = ConflictDetail {
            category: Category::Basic,
            name: String::new(),
            expected_digest: "abc".to_string(),
            current_digest: None,
            current_value: None,
        };
        assert_eq!(
            "basic: entry does not exist (expected abc)",
            basic_absent.to_string()
        );
        let named_mismatch = ConflictDetail {
            category: Category::Server,
            name: "http".to_string(),
            expected_digest: "abc".to_string(),
            current_digest: Some("def".to_string()),
            current_value: None,
        };
        assert_eq!(
            "server(http): entry digest mismatch (expected abc, current def)",
            named_mismatch.to_string()
        );

        assert_eq!("", EntryCondition::Absent.expected_label());
        assert_eq!("*", EntryCondition::AnyExisting.expected_label());
        assert_eq!(
            "a,b",
            EntryCondition::Match(vec!["a".to_string(), "b".to_string()])
                .expected_label()
        );
        assert_eq!(
            true,
            EntryCondition::from_expected_digest("\"unclosed").is_err()
        );
        assert_eq!(
            true,
            EntryCondition::AnyExisting.matches(&Category::Basic, None, true)
        );
        assert_eq!(
            false,
            EntryCondition::AnyExisting.matches(
                &Category::Basic,
                Some("d"),
                false
            )
        );
        assert_eq!(
            true,
            EntryCondition::AnyExisting.matches(
                &Category::Upstream,
                Some("d"),
                false
            )
        );
        assert_eq!(
            false,
            EntryCondition::AnyExisting.matches(
                &Category::Upstream,
                None,
                true
            )
        );

        // None handling & raw fallback for untyped values
        assert_eq!(
            true,
            entry_digest_from_toml(&Category::Basic, None).is_some()
        );
        assert_eq!(None, entry_digest_from_toml(&Category::Server, None));
        assert_eq!(
            true,
            normalize_entry_json(&Category::Basic, None).is_some()
        );
        assert_eq!(None, normalize_entry_json(&Category::Server, None));

        let invalid_srv = toml::Value::String("not-a-table".to_string());
        assert_eq!(
            Some(entry_digest_serializable(&invalid_srv)),
            entry_digest_from_toml(&Category::Server, Some(&invalid_srv))
        );
        assert_eq!(
            Some(serde_json::json!("not-a-table")),
            normalize_entry_json(&Category::Server, Some(&invalid_srv))
        );

        // Exercise all 8 categories for entry_digest_from_toml, normalize_entry_json & ConfigDigests::get
        let doc = PingapTomlConfig::from_toml(
            r#"
[basic]
name = "gw"
[servers.srv1]
addr = "0.0.0.0:80"
[streams.st1]
addr = "0.0.0.0:90"
[locations.loc1]
path = "/"
[upstreams.up1]
addrs = ["127.0.0.1:8080"]
[plugins.pl1]
category = "stats"
[certificates.cert1]
domains = "example.com"
[storages.sto1]
category = "secret"
value = "val"
"#,
        )
        .unwrap();
        let cfg = doc.to_pingap_config(false).unwrap();
        let digests = ConfigDigests::from_pingap_config(&cfg);
        for (cat, name) in [
            (Category::Basic, ""),
            (Category::Server, "srv1"),
            (Category::Stream, "st1"),
            (Category::Location, "loc1"),
            (Category::Upstream, "up1"),
            (Category::Plugin, "pl1"),
            (Category::Certificate, "cert1"),
            (Category::Storage, "sto1"),
        ] {
            let val = doc.get(&cat, name);
            assert_eq!(
                digests.get(&cat, name).map(str::to_string),
                entry_digest_from_toml(&cat, val),
                "category {cat:?}"
            );
            assert_eq!(true, normalize_entry_json(&cat, val).is_some());
        }
        assert_eq!(None, digests.get(&Category::Stream, "missing"));
    }
}
