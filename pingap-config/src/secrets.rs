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

//! Keeps credentials out of what is printed about a configuration.
//!
//! The difference between two configurations is written to the log and sent
//! to the webhook on every reload, and a plugin logs its settings at debug
//! level. Both used to carry the values as they are: a changed `secret` of
//! a `jwt` plugin, the `authorizations` of `basic_auth`, the key in the url
//! of a webhook, old and new.
//!
//! A value that is a credential is replaced by a checksum of itself, so
//! that a change of it still shows as a change.

mod mask;
mod unmask;

pub use mask::{
    mask_category_toml_value, mask_pingap_config,
    mask_pingap_config_with_entry_referenced,
    mask_pingap_config_with_referenced, mask_secrets, mask_snapshot_toml,
    mask_snapshot_toml_with_entry_referenced,
    mask_snapshot_toml_with_referenced, mask_uri_query_secrets, masked_toml,
};
pub(crate) use mask::{masked_entry_for_category, masked_fragment};
pub use unmask::{
    unmask_and_verify_document_secrets, unmask_and_verify_entry_secrets,
};

pub(super) fn masked(value: &str) -> String {
    format!("crc32:{:X}", crc32fast::hash(value.as_bytes()))
}

/// Whether the value under `key` is a credential by the name of the key.
pub fn is_secret_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    ["secret", "password", "passwd", "token"]
        .iter()
        .any(|part| key.contains(part))
        || matches!(
            key.as_str(),
            "key"
                | "keys"
                | "authorization"
                | "authorizations"
                | "readonly_authorizations"
                | "private_key"
                | "tls_key"
                | "client_key"
                | "credentials"
                | "acme_eab_hmac"
                | "auto_backup_passphrase"
                // `Authorization: Bearer ...` for the receiver.
                | "webhook_headers"
                // As long as `tls_cert`, and as little worth reading.
                | "client_cert"
                // Not a secret, but as long as one: its checksum says as
                // much about a change as the text does.
                | "tls_cert"
        )
}

/// How much of a url under `key` is taken for a credential.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum UrlSecret {
    /// The user and password in front of the host.
    UserInfo,
    /// The query as well: an access token, a signature.
    Query,
    /// Everything after the host: a webhook has its key in the path as
    /// often as in the query.
    Path,
}

#[derive(Clone, Copy)]
pub(super) struct ParsedUrl<'a> {
    pub(super) scheme: &'a str,
    pub(super) user_info: Option<&'a str>,
    pub(super) host: &'a str,
    pub(super) tail: &'a str,
    pub(super) path: &'a str,
    pub(super) query: Option<&'a str>,
    pub(super) frag: Option<&'a str>,
    pub(super) weight_suffix: Option<&'a str>,
}

pub(super) fn parse_url_parts(value: &str) -> Option<ParsedUrl<'_>> {
    let (url_str, weight_suffix) = split_url_and_weight(value);
    let (scheme, rest) = url_str.split_once("://")?;
    let is_scheme = !scheme.is_empty()
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'));
    if !is_scheme {
        return None;
    }
    let (authority, tail) =
        rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let (user_info, host) = match authority.rsplit_once('@') {
        Some((user_info, host)) => (Some(user_info), host),
        None => (None, authority),
    };
    let (tail_no_frag, frag) = match tail.split_once('#') {
        Some((head, f)) => (head, Some(f)),
        None => (tail, None),
    };
    let (path, query) = match tail_no_frag.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (tail_no_frag, None),
    };
    Some(ParsedUrl {
        scheme,
        user_info,
        host,
        tail,
        path,
        query,
        frag,
        weight_suffix,
    })
}

pub(super) fn url_secret(key: &str) -> UrlSecret {
    let key = key.to_ascii_lowercase();
    if matches!(key.as_str(), "webhook" | "sentry" | "pyroscope") {
        UrlSecret::Path
    } else if key.ends_with("_url")
        || matches!(key.as_str(), "otlp_exporter" | "prometheus_metrics")
    {
        UrlSecret::Query
    } else {
        UrlSecret::UserInfo
    }
}

fn split_url_and_weight(value: &str) -> (&str, Option<&str>) {
    let Some(idx) = value.rfind(|c: char| c.is_ascii_whitespace()) else {
        return (value, None);
    };
    let tail = value[idx + 1..].trim();
    if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
        let url_len = value[..idx].trim_end().len();
        if url_len > 0 {
            return (&value[..url_len], Some(&value[url_len..]));
        }
    }
    (value, None)
}

pub(super) fn mask_secret_query_params(query: &str) -> (String, bool) {
    let mut changed = false;
    let mut out = String::with_capacity(query.len());
    for (idx, part) in query.split('&').enumerate() {
        if idx > 0 {
            out.push('&');
        }
        if let Some((k, v)) = part.split_once('=') {
            let lower = k.trim().to_ascii_lowercase();
            let is_secret = matches!(
                lower.as_str(),
                "token"
                    | "access_token"
                    | "api_key"
                    | "apikey"
                    | "secret"
                    | "password"
                    | "key"
            );
            if is_secret && !v.is_empty() {
                out.push_str(k);
                out.push('=');
                out.push_str(&masked(v));
                changed = true;
                continue;
            }
        }
        out.push_str(part);
    }
    (out, changed)
}

pub(super) fn is_secret_header_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "cookie" | "set-cookie")
        || [
            "auth",
            "token",
            "secret",
            "password",
            "key",
            "signature",
            "credential",
        ]
        .iter()
        .any(|part| lower.contains(part))
}

pub(super) fn is_secret_query_param(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "token"
            | "access_token"
            | "api_key"
            | "apikey"
            | "secret"
            | "password"
            | "key"
    )
}

/// Recursively strips `null` object properties from a JSON value prior to
/// typed TOML serialization.
pub fn strip_json_nulls(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let filtered = map
                .into_iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k, strip_json_nulls(v)))
                .collect();
            serde_json::Value::Object(filtered)
        },
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items.into_iter().map(strip_json_nulls).collect(),
        ),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_strip_json_nulls() {
        let raw_json = serde_json::json!({
            "category": "jwt",
            "secret": "crc32:placeholder",
            "remark": null,
            "nested": {
                "keep": 1,
                "drop": null
            },
            "arr": [null, { "a": 1, "b": null }]
        });
        let stripped = strip_json_nulls(raw_json);
        assert!(stripped.get("remark").is_none());
        assert!(stripped["nested"].get("drop").is_none());
        assert_eq!(1, stripped["nested"]["keep"]);
        assert_eq!(2, stripped["arr"].as_array().unwrap().len());
        assert!(stripped["arr"][1].get("b").is_none());
    }
}
