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

use crate::reference::is_non_secret_structural_or_enum_key;
use crate::{Category, PingapConfig};
use std::collections::{HashMap, HashSet};
use toml::{Table, Value};

fn masked(value: &str) -> String {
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
enum UrlSecret {
    /// The user and password in front of the host.
    UserInfo,
    /// The query as well: an access token, a signature.
    Query,
    /// Everything after the host: a webhook has its key in the path as
    /// often as in the query.
    Path,
}

#[derive(Clone, Copy)]
struct ParsedUrl<'a> {
    scheme: &'a str,
    user_info: Option<&'a str>,
    host: &'a str,
    tail: &'a str,
    path: &'a str,
    query: Option<&'a str>,
    frag: Option<&'a str>,
    weight_suffix: Option<&'a str>,
}

fn parse_url_parts(value: &str) -> Option<ParsedUrl<'_>> {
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

fn url_secret(key: &str) -> UrlSecret {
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

fn mask_secret_query_params(query: &str) -> (String, bool) {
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

/// `value` with the credentials of a url taken out, or `None` when it is
/// not a url or has none.
fn mask_url(value: &str, secret: UrlSecret) -> Option<String> {
    let parsed = parse_url_parts(value)?;
    let hide_path = secret == UrlSecret::Path
        && (parsed.path.len() > 1 || parsed.query.is_some());
    let hide_query = secret == UrlSecret::Query && parsed.query.is_some();
    let masked_query = if secret == UrlSecret::UserInfo {
        parsed.query.and_then(|q| {
            let (masked_q, changed) = mask_secret_query_params(q);
            changed.then_some(masked_q)
        })
    } else {
        None
    };
    if parsed.user_info.is_none()
        && !hide_path
        && !hide_query
        && masked_query.is_none()
    {
        return None;
    }
    let mut url = format!("{}://", parsed.scheme);
    if let Some(user_info) = parsed.user_info {
        url.push_str(&masked(user_info));
        url.push('@');
    }
    url.push_str(parsed.host);
    if hide_path {
        url.push('/');
        url.push_str(&masked(parsed.tail));
    } else {
        url.push_str(parsed.path);
        match parsed.query {
            Some(_) if hide_query => {
                url.push('?');
                url.push_str(&masked(parsed.query.unwrap_or_default()));
            },
            Some(_) if masked_query.is_some() => {
                url.push('?');
                url.push_str(masked_query.as_deref().unwrap_or_default());
            },
            Some(query) => {
                url.push('?');
                url.push_str(query);
            },
            None => {},
        }
        if let Some(frag) = parsed.frag {
            url.push('#');
            url.push_str(frag);
        }
    }
    if let Some(suffix) = parsed.weight_suffix {
        url.push_str(suffix);
    }
    Some(url)
}

fn is_secret_header_name(name: &str) -> bool {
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

/// `Name: value` with the value taken out when the header is one that
/// carries a credential.
fn mask_header(header: &str) -> String {
    let Some((name, value)) = header.split_once(':') else {
        return header.to_string();
    };
    if !is_secret_header_name(name) {
        return header.to_string();
    }
    format!("{name}:{}", masked(value.trim()))
}

/// A value that is a credential as a whole. A table inside it is gone
/// through key by key, like any other: the entries of a `combined_auth`
/// keep their `app_id` and lose their `secret`.
fn mask_whole(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(masked(text)),
        Value::Array(items) => {
            Value::Array(items.iter().map(mask_whole).collect())
        },
        Value::Table(table) => Value::Table(mask_secrets(table)),
        other => Value::String(masked(&other.to_string())),
    }
}

fn mask_value(key: &str, value: &Value, is_limit: bool) -> Value {
    // The `key` of a `limit` or `token_quota` plugin is the name of the
    // header, cookie or query parameter it counts by.
    let secret = is_secret_key(key) && !(is_limit && key == "key");
    match value {
        Value::Table(table) => Value::Table(mask_secrets(table)),
        _ if secret => mask_whole(value),
        // `Name: value` of a `maintenance` plugin: the value is what
        // lets a request through, whatever the header is called.
        Value::String(text) if key == "allow_header" => {
            Value::String(match text.split_once(':') {
                Some((name, value)) => {
                    format!("{name}:{}", masked(value.trim()))
                },
                None => masked(text),
            })
        },
        Value::String(text) => mask_url(text, url_secret(key))
            .map_or_else(|| value.clone(), Value::String),
        Value::Array(items) => {
            let headers = key.to_ascii_lowercase().contains("headers");
            Value::Array(
                items
                    .iter()
                    .map(|item| match item {
                        Value::String(text) if headers => {
                            Value::String(mask_header(text))
                        },
                        other => mask_value(key, other, is_limit),
                    })
                    .collect(),
            )
        },
        other => other.clone(),
    }
}

/// `table` - an entry of the configuration, the settings of a plugin - with
/// its credentials replaced by their checksums.
pub fn mask_secrets(table: &Table) -> Table {
    let is_limit = matches!(
        table.get("category").and_then(Value::as_str),
        Some("limit" | "token_quota")
    );
    table
        .iter()
        .map(|(key, value)| (key.clone(), mask_value(key, value, is_limit)))
        .collect()
}

/// Masks sensitive query parameter values (such as `token`, `api_key`,
/// `secret`, `password`, `key`) inside a request URI while preserving the
/// path, fragment, and non-secret parameters.
pub fn mask_uri_query_secrets(uri: &str) -> String {
    let Some((path, rest)) = uri.split_once('?') else {
        return uri.to_string();
    };
    let (query, fragment) = match rest.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (rest, None),
    };
    let (masked_query, changed) = mask_secret_query_params(query);
    if !changed {
        return uri.to_string();
    }
    match fragment {
        Some(frag) => format!("{path}?{masked_query}#{frag}"),
        None => format!("{path}?{masked_query}"),
    }
}

fn mask_referenced_for_category(
    category: Option<&Category>,
    value: &mut Value,
    referenced: &HashSet<String>,
    skip: bool,
) {
    match value {
        Value::String(text) => {
            if !skip && referenced.contains(text.as_str()) {
                *text = masked(text);
            }
        },
        Value::Array(items) => {
            for item in items.iter_mut() {
                mask_referenced_for_category(category, item, referenced, skip);
            }
        },
        Value::Table(table) => {
            for (key, item) in table.iter_mut() {
                let child_skip =
                    skip || is_non_secret_structural_or_enum_key(category, key);
                mask_referenced_for_category(
                    category, item, referenced, child_skip,
                );
            }
        },
        _ => {},
    }
}

/// The entry `data` as toml, with its credentials taken out: what is one
/// by the name of its key, and what was read from the environment or from
/// a file (`referenced`, see [`crate::PingapConfig::referenced`]) whatever
/// its key is.
pub(crate) fn masked_entry_for_category<T: serde::Serialize>(
    category: Option<&Category>,
    data: &T,
    referenced: &HashSet<String>,
) -> String {
    match Value::try_from(data) {
        Ok(mut value @ Value::Table(_)) => {
            // First, on the values as they are: a url that came from a
            // reference is hidden whole, not only the part of it that a
            // url is known to keep a credential in.
            if !referenced.is_empty() {
                mask_referenced_for_category(
                    category, &mut value, referenced, false,
                );
            }
            let Value::Table(table) = value else {
                return String::new();
            };
            toml::to_string_pretty(&mask_secrets(&table)).unwrap_or_default()
        },
        _ => String::new(),
    }
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn masked_entry<T: serde::Serialize>(
    data: &T,
    referenced: &HashSet<String>,
) -> String {
    masked_entry_for_category(None, data, referenced)
}

/// The value of a storage entry: a fragment of configuration is gone
/// through like an entry, anything else is a secret as a whole.
pub(crate) fn masked_fragment(value: &str) -> String {
    match toml::from_str::<Table>(value) {
        Ok(table) if !table.is_empty() => {
            toml::to_string(&mask_secrets(&table)).unwrap_or_default()
        },
        _ if value.is_empty() => String::new(),
        _ => masked(value),
    }
}

/// The settings of a plugin as toml, for a log line.
pub fn masked_toml(table: &Table) -> String {
    mask_secrets(table).to_string()
}

fn mask_storage_value(raw: &str, referenced: &HashSet<String>) -> String {
    if raw.is_empty() {
        return String::new();
    }
    if !referenced.is_empty() && referenced.contains(raw) {
        return masked(raw);
    }
    match toml::from_str::<Table>(raw) {
        Ok(mut table) if !table.is_empty() => {
            if !referenced.is_empty() {
                let mut val = Value::Table(table);
                mask_referenced_for_category(None, &mut val, referenced, false);
                let Value::Table(t) = val else {
                    return String::new();
                };
                table = t;
            }
            toml::to_string(&mask_secrets(&table)).unwrap_or_default()
        },
        _ => masked(raw),
    }
}

fn mask_storage_table(table: &mut Table, referenced: &HashSet<String>) {
    if let Some(Value::String(raw)) = table.get_mut("value") {
        *raw = mask_storage_value(raw, referenced);
    }
    for (_, value) in table.iter_mut() {
        if let Value::Table(entry) = value {
            mask_storage_table(entry, referenced);
        }
    }
}

fn snapshot_section_category(section: &str) -> Option<Category> {
    match section {
        "basic" => Some(Category::Basic),
        "upstreams" => Some(Category::Upstream),
        "locations" => Some(Category::Location),
        "servers" => Some(Category::Server),
        "streams" => Some(Category::Stream),
        "plugins" => Some(Category::Plugin),
        "certificates" => Some(Category::Certificate),
        "storages" => Some(Category::Storage),
        _ => None,
    }
}

fn unscoped_from(
    referenced: &HashSet<String>,
    referenced_entries: &HashMap<(Category, String), HashSet<String>>,
) -> HashSet<String> {
    if referenced.is_empty() {
        return HashSet::new();
    }
    if referenced_entries.is_empty() {
        return referenced.clone();
    }
    let scoped: HashSet<&str> = referenced_entries
        .values()
        .flat_map(|set| set.iter().map(String::as_str))
        .collect();
    referenced
        .iter()
        .filter(|item| !scoped.contains(item.as_str()))
        .cloned()
        .collect()
}

fn entry_referenced_set(
    category: &Category,
    name: &str,
    unscoped: &HashSet<String>,
    conf_entries: &HashMap<(Category, String), HashSet<String>>,
    ext_entries: &HashMap<(Category, String), HashSet<String>>,
) -> HashSet<String> {
    let key = (
        category.clone(),
        if *category == Category::Basic {
            String::new()
        } else {
            name.to_string()
        },
    );
    let mut out = unscoped.clone();
    if let Some(items) = conf_entries.get(&key) {
        out.extend(items.iter().cloned());
    }
    if let Some(items) = ext_entries.get(&key) {
        out.extend(items.iter().cloned());
    }
    out
}

fn mask_section_entries(
    category: Category,
    value: &Value,
    unscoped: &HashSet<String>,
    referenced_entries: &HashMap<(Category, String), HashSet<String>>,
) -> Value {
    let empty_entries = HashMap::new();
    let Value::Table(entries) = value else {
        if category == Category::Storage
            && let Value::String(raw) = value
        {
            return Value::String(mask_storage_value(raw, unscoped));
        }
        let mut cloned = value.clone();
        if !unscoped.is_empty() {
            mask_referenced_for_category(
                Some(&category),
                &mut cloned,
                unscoped,
                false,
            );
        }
        return mask_value("", &cloned, false);
    };
    let masked = entries
        .iter()
        .map(|(name, entry)| {
            let entry_ref = entry_referenced_set(
                &category,
                name,
                unscoped,
                &empty_entries,
                referenced_entries,
            );
            let masked_entry = if entry.is_table() {
                mask_category_toml_value(category.clone(), entry, &entry_ref)
            } else if category == Category::Storage && name == "value" {
                match entry {
                    Value::String(raw) => {
                        Value::String(mask_storage_value(raw, &entry_ref))
                    },
                    other => mask_value(name, other, false),
                }
            } else {
                let mut cloned = entry.clone();
                if !entry_ref.is_empty() {
                    mask_referenced_for_category(
                        Some(&category),
                        &mut cloned,
                        &entry_ref,
                        false,
                    );
                }
                mask_value(name, &cloned, false)
            };
            (name.clone(), masked_entry)
        })
        .collect();
    Value::Table(masked)
}

fn mask_snapshot_table(
    table: &Table,
    unscoped: &HashSet<String>,
    referenced_entries: &HashMap<(Category, String), HashSet<String>>,
) -> Table {
    let empty_entries = HashMap::new();
    table
        .iter()
        .map(|(section, value)| {
            let masked = match snapshot_section_category(section) {
                Some(Category::Basic) => {
                    let basic_ref = entry_referenced_set(
                        &Category::Basic,
                        "",
                        unscoped,
                        &empty_entries,
                        referenced_entries,
                    );
                    mask_category_toml_value(Category::Basic, value, &basic_ref)
                },
                Some(category) => mask_section_entries(
                    category,
                    value,
                    unscoped,
                    referenced_entries,
                ),
                None => {
                    let mut cloned = value.clone();
                    if !unscoped.is_empty() {
                        mask_referenced_for_category(
                            None,
                            &mut cloned,
                            unscoped,
                            false,
                        );
                    }
                    mask_value(section, &cloned, false)
                },
            };
            (section.clone(), masked)
        })
        .collect()
}

/// Returns `value` with credentials masked for read-only viewing according to
/// `category`: keys matching [`is_secret_key`], PEM keys/certs, URL
/// credentials/paths/queries, auth headers, storage secret fragments, and
/// values resolved from `$ENV:` or `$FILE:` references (`referenced`).
pub fn mask_category_toml_value(
    category: Category,
    value: &Value,
    referenced: &HashSet<String>,
) -> Value {
    let mut cloned = value.clone();
    if let Value::Table(ref mut table) = cloned {
        if category == Category::Storage {
            mask_storage_table(table, referenced);
        }
        if !referenced.is_empty() {
            mask_referenced_for_category(
                Some(&category),
                &mut cloned,
                referenced,
                false,
            );
        }
        let Value::Table(table) = cloned else {
            return value.clone();
        };
        return Value::Table(mask_secrets(&table));
    }
    if !referenced.is_empty() {
        mask_referenced_for_category(
            Some(&category),
            &mut cloned,
            referenced,
            false,
        );
    }
    cloned
}

fn mask_typed_entry<T>(
    category: Category,
    entry: &T,
    referenced: &HashSet<String>,
) -> T
where
    T: serde::Serialize + serde::de::DeserializeOwned + Default,
{
    let Ok(value) = Value::try_from(entry) else {
        return T::default();
    };
    let masked = mask_category_toml_value(category.clone(), &value, referenced);
    if let Ok(parsed) = masked.try_into::<T>() {
        return parsed;
    }
    // Never fall back to the unmasked entry if a resolved reference value
    // happened to collide with a non-string typed field; mask by key/format
    // alone instead.
    let empty = HashSet::new();
    mask_category_toml_value(category, &value, &empty)
        .try_into::<T>()
        .unwrap_or_default()
}

fn mask_typed_map<T>(
    category: Category,
    entries: &HashMap<String, T>,
    unscoped: &HashSet<String>,
    conf_entries: &HashMap<(Category, String), HashSet<String>>,
    ext_entries: &HashMap<(Category, String), HashSet<String>>,
) -> HashMap<String, T>
where
    T: serde::Serialize + serde::de::DeserializeOwned + Default,
{
    entries
        .iter()
        .map(|(name, entry)| {
            let entry_ref = entry_referenced_set(
                &category,
                name,
                unscoped,
                conf_entries,
                ext_entries,
            );
            (
                name.clone(),
                mask_typed_entry(category.clone(), entry, &entry_ref),
            )
        })
        .collect()
}

/// Masks secrets in a full-config snapshot TOML document for read-only display,
/// falling back to table-level masking without expanding `includes`.
pub fn mask_snapshot_toml(raw_toml: &str) -> String {
    mask_snapshot_toml_with_referenced(raw_toml, &HashSet::new())
}

/// Masks secrets in a full-config snapshot TOML document for read-only display,
/// masking both credential keys/URLs and any resolved `$ENV:`/`$FILE:` values
/// in `referenced` without expanding `includes`.
pub fn mask_snapshot_toml_with_referenced(
    raw_toml: &str,
    referenced: &HashSet<String>,
) -> String {
    mask_snapshot_toml_with_entry_referenced(
        raw_toml,
        referenced,
        &HashMap::new(),
    )
}

/// Masks secrets in a full-config snapshot TOML document for read-only display,
/// applying per-entry `referenced_entries` (falling back to any unscoped
/// entries in `referenced` when absent) without expanding `includes`.
pub fn mask_snapshot_toml_with_entry_referenced(
    raw_toml: &str,
    referenced: &HashSet<String>,
    referenced_entries: &HashMap<(Category, String), HashSet<String>>,
) -> String {
    if let Ok(parsed) = crate::PingapTomlConfig::from_toml(raw_toml)
        && let Ok(conf) = parsed.to_pingap_config(false)
    {
        let masked = mask_pingap_config_with_entry_referenced(
            &conf,
            referenced,
            referenced_entries,
        );
        if let Ok(raw) = toml::to_string_pretty(&masked) {
            return pingap_util::toml_omit_empty_value(&raw).unwrap_or(raw);
        }
    }
    let Ok(table) = toml::from_str::<Table>(raw_toml) else {
        return String::new();
    };
    let unscoped = unscoped_from(referenced, referenced_entries);
    let masked = mask_snapshot_table(&table, &unscoped, referenced_entries);
    toml::to_string_pretty(&masked).unwrap_or_else(|_| masked.to_string())
}

/// Returns a copy of `conf` with every secret, PEM key/cert, URL credential,
/// auth header, storage secret fragment, and `$ENV`/`$FILE` `referenced`
/// value replaced by its `crc32:` checksum.
pub fn mask_pingap_config(conf: &PingapConfig) -> PingapConfig {
    mask_pingap_config_with_referenced(conf, &HashSet::new())
}

/// Returns a copy of `conf` with every secret, PEM key/cert, URL credential,
/// auth header, storage secret fragment, and any `$ENV`/`$FILE` value in
/// `conf.referenced` or `referenced` replaced by its `crc32:` checksum.
pub fn mask_pingap_config_with_referenced(
    conf: &PingapConfig,
    referenced: &HashSet<String>,
) -> PingapConfig {
    mask_pingap_config_with_entry_referenced(conf, referenced, &HashMap::new())
}

/// Returns a copy of `conf` with every secret, PEM key/cert, URL credential,
/// auth header, storage secret fragment, and per-entry `$ENV:`/`$FILE:`
/// values (`conf.referenced_entries` / `referenced_entries`, plus any unscoped
/// fallback in `conf.referenced` / `referenced`) replaced by their `crc32:`
/// checksums.
pub fn mask_pingap_config_with_entry_referenced(
    conf: &PingapConfig,
    referenced: &HashSet<String>,
    referenced_entries: &HashMap<(Category, String), HashSet<String>>,
) -> PingapConfig {
    let mut unscoped =
        unscoped_from(&conf.referenced, &conf.referenced_entries);
    unscoped.extend(unscoped_from(referenced, referenced_entries));

    let plugins = conf
        .plugins
        .iter()
        .map(|(name, plugin)| {
            let entry_ref = entry_referenced_set(
                &Category::Plugin,
                name,
                &unscoped,
                &conf.referenced_entries,
                referenced_entries,
            );
            let masked = mask_category_toml_value(
                Category::Plugin,
                &Value::Table(plugin.clone()),
                &entry_ref,
            );
            let table = match masked {
                Value::Table(table) => table,
                _ => Table::new(),
            };
            (name.clone(), table)
        })
        .collect();
    let basic_ref = entry_referenced_set(
        &Category::Basic,
        "",
        &unscoped,
        &conf.referenced_entries,
        referenced_entries,
    );

    PingapConfig {
        basic: mask_typed_entry(Category::Basic, &conf.basic, &basic_ref),
        upstreams: mask_typed_map(
            Category::Upstream,
            &conf.upstreams,
            &unscoped,
            &conf.referenced_entries,
            referenced_entries,
        ),
        locations: mask_typed_map(
            Category::Location,
            &conf.locations,
            &unscoped,
            &conf.referenced_entries,
            referenced_entries,
        ),
        servers: mask_typed_map(
            Category::Server,
            &conf.servers,
            &unscoped,
            &conf.referenced_entries,
            referenced_entries,
        ),
        streams: mask_typed_map(
            Category::Stream,
            &conf.streams,
            &unscoped,
            &conf.referenced_entries,
            referenced_entries,
        ),
        plugins,
        certificates: mask_typed_map(
            Category::Certificate,
            &conf.certificates,
            &unscoped,
            &conf.referenced_entries,
            referenced_entries,
        ),
        storages: mask_typed_map(
            Category::Storage,
            &conf.storages,
            &unscoped,
            &conf.referenced_entries,
            referenced_entries,
        ),
        referenced: HashSet::new(),
        referenced_entries: HashMap::new(),
    }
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

fn contains_crc32_token(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 6 < bytes.len() {
        let boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if boundary && bytes[i..i + 6].eq_ignore_ascii_case(b"crc32:") {
            let hex_start = i + 6;
            let mut j = hex_start;
            while j < bytes.len()
                && bytes[j].is_ascii_hexdigit()
                && j - hex_start < 9
            {
                j += 1;
            }
            let hex_len = j - hex_start;
            let ends_cleanly =
                j == bytes.len() || !bytes[j].is_ascii_alphanumeric();
            if (1..=8).contains(&hex_len) && ends_cleanly {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_secret_query_param(key: &str) -> bool {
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

fn is_masked_crc32_match(cand: &str, stored: &str, masked_val: &str) -> bool {
    contains_crc32_token(cand)
        && cand != stored
        && masked_val != stored
        && (cand == masked_val
            || (cand.starts_with("crc32:")
                && cand.eq_ignore_ascii_case(masked_val)))
}

fn find_matching_table_index(
    candidate: &Value,
    stored_arr: &[Value],
    fallback_idx: usize,
) -> Option<usize> {
    if let Some(tbl) = candidate.as_table() {
        for key in ["app_id", "name"] {
            if let Some(val) = tbl.get(key).and_then(Value::as_str)
                && let Some(pos) = stored_arr.iter().position(|item| {
                    item.get(key).and_then(Value::as_str) == Some(val)
                })
            {
                return Some(pos);
            }
        }
    }
    (fallback_idx < stored_arr.len()).then_some(fallback_idx)
}

fn unmask_url_query_params(cand_q: &str, stored_q: &str) -> Option<String> {
    let stored_params: Vec<(&str, &str)> = stored_q
        .split('&')
        .filter_map(|part| part.split_once('='))
        .collect();
    let mut changed = false;
    let mut out = String::with_capacity(cand_q.len());
    for (idx, part) in cand_q.split('&').enumerate() {
        if idx > 0 {
            out.push('&');
        }
        if let Some((k, v)) = part.split_once('=')
            && is_secret_query_param(k)
            && let Some((_, sv)) = stored_params.iter().find(|(sk, _)| *sk == k)
            && v.eq_ignore_ascii_case(&masked(sv))
            && v != *sv
        {
            out.push_str(k);
            out.push('=');
            out.push_str(sv);
            changed = true;
            continue;
        }
        out.push_str(part);
    }
    changed.then_some(out)
}

fn unmask_url_string(key: &str, cand: &str, stored: &str) -> Option<String> {
    if !contains_crc32_token(cand) {
        return None;
    }
    let c = parse_url_parts(cand)?;
    let s = parse_url_parts(stored)?;
    let secret = url_secret(key);
    let mut changed = false;

    let user_info = match (c.user_info, s.user_info) {
        (Some(cu), Some(su))
            if cu.eq_ignore_ascii_case(&masked(su)) && cu != su =>
        {
            changed = true;
            Some(su)
        },
        _ => c.user_info,
    };

    if secret == UrlSecret::Path
        && (s.path.len() > 1 || s.query.is_some())
        && c.query.is_none()
        && c.frag.is_none()
        && c.path
            .strip_prefix('/')
            .is_some_and(|p| p.eq_ignore_ascii_case(&masked(s.tail)))
        && c.path != s.tail
    {
        let mut out = format!("{}://", c.scheme);
        if let Some(ui) = user_info {
            out.push_str(ui);
            out.push('@');
        }
        out.push_str(c.host);
        out.push_str(s.tail);
        if let Some(suffix) = c.weight_suffix {
            out.push_str(suffix);
        }
        return Some(out);
    }

    let restored_query = match (c.query, s.query) {
        (Some(cq), Some(sq))
            if secret == UrlSecret::Query
                && cq.eq_ignore_ascii_case(&masked(sq))
                && cq != sq =>
        {
            changed = true;
            Some(sq.to_string())
        },
        (Some(cq), Some(sq)) if secret == UrlSecret::UserInfo => {
            if let Some(updated) = unmask_url_query_params(cq, sq) {
                changed = true;
                Some(updated)
            } else {
                Some(cq.to_string())
            }
        },
        (Some(cq), _) => Some(cq.to_string()),
        (None, _) => None,
    };

    if !changed {
        return None;
    }
    let mut out = format!("{}://", c.scheme);
    if let Some(ui) = user_info {
        out.push_str(ui);
        out.push('@');
    }
    out.push_str(c.host);
    out.push_str(c.path);
    if let Some(q) = restored_query {
        out.push('?');
        out.push_str(&q);
    }
    if let Some(f) = c.frag {
        out.push('#');
        out.push_str(f);
    }
    if let Some(suffix) = c.weight_suffix {
        out.push_str(suffix);
    }
    Some(out)
}

fn unmask_header_against_slice(
    cand: &str,
    stored_arr: &[Value],
) -> Option<String> {
    let (cand_name, cand_val) = cand.split_once(':')?;
    if !is_secret_header_name(cand_name) {
        return None;
    }
    let cand_val_trim = cand_val.trim();
    if !contains_crc32_token(cand_val_trim) {
        return None;
    }
    stored_arr.iter().find_map(|item| {
        let st = item.as_str()?;
        let (st_name, st_val) = st.split_once(':')?;
        let matches = st_name.trim().eq_ignore_ascii_case(cand_name.trim())
            && cand_val_trim.eq_ignore_ascii_case(&masked(st_val.trim()));
        matches.then(|| format!("{cand_name}:{st_val}"))
    })
}

fn unmask_allow_header(
    cand: &str,
    stored: &str,
    masked_val: &str,
) -> Option<String> {
    if is_masked_crc32_match(cand, stored, masked_val) {
        return Some(stored.to_string());
    }
    let (cand_name, cand_val) = cand.split_once(':')?;
    let (st_name, st_val) = stored.split_once(':')?;
    let cand_trim = cand_val.trim();
    let matches = st_name.trim().eq_ignore_ascii_case(cand_name.trim())
        && contains_crc32_token(cand_trim)
        && cand_trim.eq_ignore_ascii_case(&masked(st_val.trim()));
    matches.then(|| format!("{cand_name}:{st_val}"))
}

fn unmask_storage_value_field(cand_s: &mut String, st_s: &str, mk_s: &str) {
    if is_masked_crc32_match(cand_s, st_s, mk_s) {
        *cand_s = st_s.to_string();
        return;
    }
    if !contains_crc32_token(cand_s) {
        return;
    }
    let (Ok(cand_sub), Ok(st_sub)) = (
        toml::from_str::<Table>(cand_s),
        toml::from_str::<Table>(st_s),
    ) else {
        return;
    };
    let mk_sub = Value::Table(mask_secrets(&st_sub));
    let mut cand_sub_val = Value::Table(cand_sub.clone());
    unmask_toml_value(
        &Category::Plugin,
        &Value::Table(st_sub),
        &mk_sub,
        &mut cand_sub_val,
        "",
    );
    if let Value::Table(updated) = cand_sub_val
        && updated != cand_sub
        && let Ok(serialized) = toml::to_string(&updated)
    {
        *cand_s = serialized;
    }
}

fn unmask_string_value(key: &str, cand_s: &mut String, st_s: &str, mk_s: &str) {
    if is_masked_crc32_match(cand_s, st_s, mk_s) {
        *cand_s = st_s.to_string();
        return;
    }
    if key == "allow_header" {
        if let Some(restored) = unmask_allow_header(cand_s, st_s, mk_s) {
            *cand_s = restored;
        }
        return;
    }
    if let Some(restored) = unmask_url_string(key, cand_s, st_s) {
        *cand_s = restored;
    }
}

fn unmask_array_string_item(
    key: &str,
    idx: usize,
    cand_s: &mut String,
    st_arr: &[Value],
    mk_arr: &[Value],
) {
    if !contains_crc32_token(cand_s) {
        return;
    }
    if let (Some(Value::String(st_s)), Some(Value::String(mk_s))) =
        (st_arr.get(idx), mk_arr.get(idx))
    {
        if is_masked_crc32_match(cand_s, st_s, mk_s) {
            *cand_s = st_s.clone();
            return;
        }
        if let Some(restored) = unmask_url_string(key, cand_s, st_s) {
            *cand_s = restored;
            return;
        }
    }
    if key.to_ascii_lowercase().contains("headers")
        && let Some(restored) = unmask_header_against_slice(cand_s, st_arr)
    {
        *cand_s = restored;
        return;
    }
    for (st, mk) in st_arr.iter().zip(mk_arr.iter()) {
        let (Value::String(st_s), Value::String(mk_s)) = (st, mk) else {
            continue;
        };
        if is_masked_crc32_match(cand_s, st_s, mk_s) {
            *cand_s = st_s.clone();
            return;
        }
        if let Some(restored) = unmask_url_string(key, cand_s, st_s) {
            *cand_s = restored;
            return;
        }
    }
}

fn unmask_toml_array(
    category: &Category,
    key: &str,
    st_arr: &[Value],
    mk_arr: &[Value],
    cand_arr: &mut [Value],
) {
    for (idx, cand_item) in cand_arr.iter_mut().enumerate() {
        if let Value::String(cand_s) = cand_item {
            unmask_array_string_item(key, idx, cand_s, st_arr, mk_arr);
        } else if cand_item.is_table() {
            let matched_idx = find_matching_table_index(cand_item, st_arr, idx);
            if let (Some(st_item), Some(mk_item)) = (
                matched_idx.and_then(|i| st_arr.get(i)),
                matched_idx.and_then(|i| mk_arr.get(i)),
            ) {
                unmask_toml_value(category, st_item, mk_item, cand_item, key);
            }
        }
    }
}

fn unmask_toml_value(
    category: &Category,
    stored: &Value,
    masked_val: &Value,
    candidate: &mut Value,
    parent_key: &str,
) {
    match (candidate, stored, masked_val) {
        (
            Value::Table(cand_tbl),
            Value::Table(st_tbl),
            Value::Table(mk_tbl),
        ) => {
            for (key, cand_val) in cand_tbl.iter_mut() {
                let (Some(st_val), Some(mk_val)) =
                    (st_tbl.get(key), mk_tbl.get(key))
                else {
                    continue;
                };
                if *category == Category::Storage
                    && key == "value"
                    && let (
                        Value::String(cand_s),
                        Value::String(st_s),
                        Value::String(mk_s),
                    ) = (&mut *cand_val, st_val, mk_val)
                {
                    unmask_storage_value_field(cand_s, st_s, mk_s);
                    continue;
                }
                unmask_toml_value(category, st_val, mk_val, cand_val, key);
            }
        },
        (
            Value::Array(cand_arr),
            Value::Array(st_arr),
            Value::Array(mk_arr),
        ) => unmask_toml_array(category, parent_key, st_arr, mk_arr, cand_arr),
        (Value::String(cand_s), Value::String(st_s), Value::String(mk_s)) => {
            unmask_string_value(parent_key, cand_s, st_s, mk_s);
        },
        _ => {},
    }
}

fn field_target_path(
    category: &Category,
    entry_name: &str,
    field_path: &str,
) -> String {
    if *category == Category::Basic || entry_name.is_empty() {
        format!("{}.{field_path}", crate::format_category(category))
    } else {
        format!(
            "{}.{entry_name}.{field_path}",
            crate::format_category(category)
        )
    }
}

fn unmatched_error(
    category: &Category,
    entry_name: &str,
    field_path: &str,
) -> crate::Error {
    crate::Error::Invalid {
        message: format!(
            "unmatched credential checksum placeholder in {}: submit the plaintext value or keep the unchanged masked token",
            field_target_path(category, entry_name, field_path)
        ),
    }
}

fn string_matches_stored_leaf(cand: &str, stored: Option<&Value>) -> bool {
    match stored {
        Some(Value::String(s)) => s == cand,
        Some(Value::Array(items)) => {
            items.iter().any(|item| item.as_str() == Some(cand))
        },
        _ => false,
    }
}

fn verify_secret_leaf(
    category: &Category,
    entry_name: &str,
    field_path: &str,
    cand: &Value,
    stored: Option<&Value>,
) -> crate::Result<()> {
    match cand {
        Value::String(s) => {
            if contains_crc32_token(s) && !string_matches_stored_leaf(s, stored)
            {
                return Err(unmatched_error(category, entry_name, field_path));
            }
            Ok(())
        },
        Value::Array(items) => {
            let st_arr = stored.and_then(Value::as_array);
            for (idx, item) in items.iter().enumerate() {
                let item_path = format!("{field_path}[{idx}]");
                if item.is_table() {
                    let st_item = st_arr.and_then(|arr| {
                        find_matching_table_index(item, arr, idx)
                            .and_then(|i| arr.get(i))
                    });
                    verify_toml_value(
                        category, entry_name, &item_path, item, st_item,
                    )?;
                } else {
                    verify_secret_leaf(
                        category, entry_name, &item_path, item, stored,
                    )?;
                }
            }
            Ok(())
        },
        Value::Table(_) => {
            verify_toml_value(category, entry_name, field_path, cand, stored)
        },
        _ => Ok(()),
    }
}

fn url_segment_is_unmatched(
    key: &str,
    cand: &str,
    stored: Option<&str>,
) -> bool {
    if !contains_crc32_token(cand) {
        return false;
    }
    let Some(c) = parse_url_parts(cand) else {
        return false;
    };
    let s = stored.and_then(parse_url_parts);
    if let Some(cu) = c.user_info
        && contains_crc32_token(cu)
        && s.and_then(|p| p.user_info) != Some(cu)
    {
        return true;
    }
    match url_secret(key) {
        UrlSecret::Path => {
            (c.path.len() > 1 || c.query.is_some())
                && contains_crc32_token(c.tail)
                && s.map(|p| p.tail) != Some(c.tail)
        },
        UrlSecret::Query => c.query.is_some_and(|cq| {
            contains_crc32_token(cq) && s.and_then(|p| p.query) != Some(cq)
        }),
        UrlSecret::UserInfo => c.query.is_some_and(|cq| {
            cq.split('&').any(|part| {
                part.split_once('=').is_some_and(|(k, v)| {
                    is_secret_query_param(k)
                        && contains_crc32_token(v)
                        && !s.and_then(|p| p.query).is_some_and(|sq| {
                            sq.split('&')
                                .filter_map(|p| p.split_once('='))
                                .any(|(sk, sv)| sk == k && sv == v)
                        })
                })
            })
        }),
    }
}

fn verify_allow_header_field(
    category: &Category,
    entry_name: &str,
    field_path: &str,
    cand_s: &str,
    stored: Option<&Value>,
) -> crate::Result<()> {
    let cand_secret = cand_s.split_once(':').map_or(cand_s, |(_, v)| v.trim());
    let st_secret = stored
        .and_then(Value::as_str)
        .map(|s| s.split_once(':').map_or(s, |(_, v)| v.trim()));
    if contains_crc32_token(cand_secret) && st_secret != Some(cand_secret) {
        return Err(unmatched_error(category, entry_name, field_path));
    }
    Ok(())
}

fn verify_headers_array(
    category: &Category,
    entry_name: &str,
    field_path: &str,
    cand_arr: &[Value],
    stored: Option<&Value>,
) -> crate::Result<()> {
    let st_arr = stored.and_then(Value::as_array);
    for (idx, item) in cand_arr.iter().enumerate() {
        let Some(s) = item.as_str() else {
            continue;
        };
        let Some((hdr_name, hdr_val)) = s.split_once(':') else {
            continue;
        };
        let trimmed = hdr_val.trim();
        if is_secret_header_name(hdr_name) && contains_crc32_token(trimmed) {
            let exact_match = st_arr
                .is_some_and(|arr| arr.iter().any(|st| st.as_str() == Some(s)));
            if !exact_match {
                return Err(unmatched_error(
                    category,
                    entry_name,
                    &format!("{field_path}[{idx}]"),
                ));
            }
        }
    }
    Ok(())
}

fn verify_storage_value_field(
    entry_name: &str,
    field_path: &str,
    cand_s: &str,
    stored: Option<&Value>,
) -> crate::Result<()> {
    if cand_s.is_empty() {
        return Ok(());
    }
    let st_s = stored.and_then(Value::as_str);
    if let Ok(sub_tbl) = toml::from_str::<Table>(cand_s)
        && !sub_tbl.is_empty()
    {
        let st_sub = st_s
            .and_then(|raw| toml::from_str::<Table>(raw).ok())
            .map(Value::Table);
        return verify_toml_value(
            &Category::Storage,
            entry_name,
            field_path,
            &Value::Table(sub_tbl),
            st_sub.as_ref(),
        );
    }
    if contains_crc32_token(cand_s) && st_s != Some(cand_s) {
        return Err(unmatched_error(
            &Category::Storage,
            entry_name,
            field_path,
        ));
    }
    Ok(())
}

fn verify_url_or_array_field(
    category: &Category,
    entry_name: &str,
    key: &str,
    field_path: &str,
    cand: &Value,
    stored: Option<&Value>,
) -> crate::Result<()> {
    match cand {
        Value::String(s) => {
            if url_segment_is_unmatched(key, s, stored.and_then(Value::as_str))
            {
                return Err(unmatched_error(category, entry_name, field_path));
            }
            Ok(())
        },
        Value::Array(items) => {
            let st_arr = stored.and_then(Value::as_array);
            for (idx, item) in items.iter().enumerate() {
                let item_path = format!("{field_path}[{idx}]");
                match item {
                    Value::String(s) => {
                        let ok = !url_segment_is_unmatched(key, s, None)
                            || st_arr.is_some_and(|arr| {
                                arr.iter().any(|st| {
                                    st.as_str().is_some_and(|st_s| {
                                        !url_segment_is_unmatched(
                                            key,
                                            s,
                                            Some(st_s),
                                        )
                                    })
                                })
                            });
                        if !ok {
                            return Err(unmatched_error(
                                category, entry_name, &item_path,
                            ));
                        }
                    },
                    Value::Table(_) => {
                        let st_item = st_arr.and_then(|arr| {
                            find_matching_table_index(item, arr, idx)
                                .and_then(|i| arr.get(i))
                        });
                        verify_toml_value(
                            category, entry_name, &item_path, item, st_item,
                        )?;
                    },
                    _ => {},
                }
            }
            Ok(())
        },
        Value::Table(_) => {
            verify_toml_value(category, entry_name, field_path, cand, stored)
        },
        _ => Ok(()),
    }
}

fn verify_toml_value(
    category: &Category,
    entry_name: &str,
    prefix: &str,
    candidate: &Value,
    stored: Option<&Value>,
) -> crate::Result<()> {
    let Some(cand_tbl) = candidate.as_table() else {
        return Ok(());
    };
    let st_tbl = stored.and_then(Value::as_table);
    let is_limit = matches!(
        cand_tbl.get("category").and_then(Value::as_str),
        Some("limit" | "token_quota")
    );
    for (key, cand_val) in cand_tbl {
        let field_path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        let st_val = st_tbl.and_then(|t| t.get(key));
        if *category == Category::Storage
            && key == "value"
            && let Value::String(cand_s) = cand_val
        {
            verify_storage_value_field(
                entry_name,
                &field_path,
                cand_s,
                st_val,
            )?;
            continue;
        }
        if is_secret_key(key) && !(is_limit && key == "key") {
            verify_secret_leaf(
                category,
                entry_name,
                &field_path,
                cand_val,
                st_val,
            )?;
            continue;
        }
        if key == "allow_header"
            && let Value::String(cand_s) = cand_val
        {
            verify_allow_header_field(
                category,
                entry_name,
                &field_path,
                cand_s,
                st_val,
            )?;
            continue;
        }
        if key.to_ascii_lowercase().contains("headers")
            && let Value::Array(cand_arr) = cand_val
        {
            verify_headers_array(
                category,
                entry_name,
                &field_path,
                cand_arr,
                st_val,
            )?;
            continue;
        }
        verify_url_or_array_field(
            category,
            entry_name,
            key,
            &field_path,
            cand_val,
            st_val,
        )?;
    }
    Ok(())
}

/// Restores unchanged `crc32:` Credential Checksum tokens in `candidate` from
/// `stored_entry` and rejects any remaining unmatched `crc32:<1..8 hex>` token
/// in a sensitive field, URL secret segment, or embedded storage TOML fragment.
pub fn unmask_and_verify_entry_secrets(
    category: &Category,
    name: &str,
    stored_entry: Option<&Value>,
    candidate: &mut Value,
) -> crate::Result<()> {
    if let Some(stored_val) = stored_entry {
        let masked_val = mask_category_toml_value(
            category.clone(),
            stored_val,
            &HashSet::new(),
        );
        unmask_toml_value(category, stored_val, &masked_val, candidate, "");
    }
    verify_toml_value(category, name, "", candidate, stored_entry)
}

/// Applies [`unmask_and_verify_entry_secrets`] across every configuration
/// category and entry of `candidate`.
pub fn unmask_and_verify_document_secrets(
    stored: &crate::PingapTomlConfig,
    candidate: &mut crate::PingapTomlConfig,
) -> crate::Result<()> {
    if let Some(ref mut basic) = candidate.basic {
        unmask_and_verify_entry_secrets(
            &Category::Basic,
            "",
            stored.basic.as_ref(),
            basic,
        )?;
    }
    for (category, stored_sec, cand_sec) in [
        (Category::Server, &stored.servers, &mut candidate.servers),
        (Category::Stream, &stored.streams, &mut candidate.streams),
        (
            Category::Location,
            &stored.locations,
            &mut candidate.locations,
        ),
        (
            Category::Upstream,
            &stored.upstreams,
            &mut candidate.upstreams,
        ),
        (Category::Plugin, &stored.plugins, &mut candidate.plugins),
        (
            Category::Certificate,
            &stored.certificates,
            &mut candidate.certificates,
        ),
        (Category::Storage, &stored.storages, &mut candidate.storages),
    ] {
        let Some(map) = cand_sec.as_mut() else {
            continue;
        };
        for (entry_name, entry_val) in map.iter_mut() {
            let st_entry = stored_sec.as_ref().and_then(|m| m.get(entry_name));
            unmask_and_verify_entry_secrets(
                &category, entry_name, st_entry, entry_val,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    fn mask(data: &str) -> String {
        mask_secrets(&toml::from_str::<Table>(data).unwrap()).to_string()
    }

    #[test]
    fn test_mask_secrets_by_key() {
        let text = mask(
            r#"
category = "jwt"
secret = "abcd"
header = "Authorization"
admin_password = "p"
keys = ["k1", "k2"]
tls_key = "pem"
max = 10
"#,
        );
        for secret in ["abcd", "\"p\"", "k1", "k2", "pem"] {
            assert_eq!(false, text.contains(secret), "{secret}: {text}");
        }
        assert_eq!(true, text.contains(r#"header = "Authorization""#));
        assert_eq!(true, text.contains("max = 10"));
        // Two secrets, two checksums: a change still shows.
        assert_ne!(mask("secret = \"a\""), mask("secret = \"b\""));
        assert_eq!(mask("secret = \"a\""), mask("secret = \"a\""));

        // The header that lets a request past a maintenance notice: its
        // name stays, its value does not.
        let text = mask(
            "category = \"maintenance\"\nallow_header = \"X-Maintenance-Pass: s3cret\"",
        );
        assert_eq!(false, text.contains("s3cret"), "{text}");
        assert_eq!(true, text.contains("X-Maintenance-Pass:crc32:"), "{text}");

        // The entries of a combined_auth keep what is not a secret.
        let text = mask(
            r#"
[[authorizations]]
app_id = "pingap"
secret = "abcd"
ip_list = ["127.0.0.1"]
"#,
        );
        assert_eq!(true, text.contains("pingap"), "{text}");
        assert_eq!(true, text.contains("127.0.0.1"), "{text}");
        assert_eq!(false, text.contains("abcd"), "{text}");

        // What a limit counts by is a name.
        let text = mask("category = \"limit\"\nkey = \"X-Client\"");
        assert_eq!(true, text.contains("X-Client"), "{text}");
        let text = mask("category = \"csrf\"\nkey = \"abcd\"");
        assert_eq!(false, text.contains("abcd"), "{text}");
    }

    /// What a webhook is given to authenticate with is not shown: its
    /// secret, and its headers, which are a token as often as not.
    #[test]
    fn test_mask_webhook_credentials() {
        let table: Table = toml::from_str(
            "webhook_secret = \"SECabcdef\"\nwebhook_headers = [\"Authorization: Bearer t0ken-1234\"]\nwebhook_template = \"{{title}}: {{message}}\"\nwebhook_min_level = \"warn\"",
        )
        .unwrap();
        let text = toml::to_string(&mask_secrets(&table)).unwrap();
        assert_eq!(false, text.contains("SECabcdef"), "{text}");
        assert_eq!(false, text.contains("t0ken-1234"), "{text}");
        // the rest of it is as it was written
        assert_eq!(true, text.contains("{{title}}: {{message}}"), "{text}");
        assert_eq!(true, text.contains("warn"), "{text}");
    }

    #[test]
    fn test_mask_urls_and_headers() {
        let url = |key: &str, value: &str| {
            let table: Table =
                [(key.to_string(), Value::String(value.to_string()))]
                    .into_iter()
                    .collect();
            mask_secrets(&table)[key].as_str().unwrap().to_string()
        };
        // User and password, wherever the url is, including udp:// health checks.
        let masked = url("health_check", "http://admin:pwd@a.test/ping?b=1");
        assert_eq!(false, masked.contains("pwd"), "{masked}");
        assert_eq!(true, masked.ends_with("@a.test/ping?b=1"), "{masked}");
        let udp_masked = url(
            "health_check",
            "udp://udp_user:udp_pass@127.0.0.1:5353?send=PING&expect=PONG",
        );
        assert_eq!(false, udp_masked.contains("udp_pass"), "{udp_masked}");
        assert_eq!(
            true,
            udp_masked.starts_with("udp://crc32:")
                && udp_masked
                    .ends_with("@127.0.0.1:5353?send=PING&expect=PONG"),
            "{udp_masked}"
        );
        assert_eq!(
            "http://a.test/ping?connection_timeout=3s",
            url("health_check", "http://a.test/ping?connection_timeout=3s")
        );
        // The query of what is called a url (including otlp_exporter).
        let masked = url("auth_url", "https://a.test/check?token=abcd");
        assert_eq!(false, masked.contains("abcd"), "{masked}");
        assert_eq!(true, masked.starts_with("https://a.test/check?crc32:"));
        let otlp_masked = url(
            "otlp_exporter",
            "http://otel_user:otel_pass@otel.test:4317/v1/traces?token=otel_tok",
        );
        assert_eq!(false, otlp_masked.contains("otel_pass"), "{otlp_masked}");
        assert_eq!(false, otlp_masked.contains("otel_tok"), "{otlp_masked}");
        assert_eq!(
            true,
            otlp_masked.starts_with("http://crc32:")
                && otlp_masked.contains("@otel.test:4317/v1/traces?crc32:"),
            "{otlp_masked}"
        );
        // A webhook has its key in the path or in the query.
        for value in [
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abcd",
            "https://hooks.slack.com/services/T0/B0/abcd",
        ] {
            let masked = url("webhook", value);
            assert_eq!(false, masked.contains("abcd"), "{masked}");
            assert_eq!(true, masked.contains(".com/crc32:"), "{masked}");
        }
        assert_eq!("https://a.test/", url("webhook", "https://a.test/"));
        // Not a url.
        assert_eq!("/api?x=1", url("auth_url", "/api?x=1"));
        assert_eq!("a@b", url("webhook", "a@b"));

        let text = mask(
            r#"proxy_set_headers = ["Authorization: Bearer abcd", "X-Api-Key:abcd", "X-Access-Key: abcd", "X-Signature: abcd", "X-Forwarded-Proto: https", "broken"]"#,
        );
        assert_eq!(false, text.contains("abcd"), "{text}");
        assert_eq!(true, text.contains("Authorization:crc32:"), "{text}");
        assert_eq!(true, text.contains("X-Forwarded-Proto: https"), "{text}");
        assert_eq!(true, text.contains("broken"), "{text}");
    }

    #[test]
    fn test_masked_fragment() {
        let text =
            masked_fragment("read_timeout = \"7s\"\nsecret = \"abcd\"\n");
        assert_eq!(true, text.contains("read_timeout = \"7s\""), "{text}");
        assert_eq!(false, text.contains("abcd"), "{text}");
        // Not a fragment: a secret as a whole.
        let text = masked_fragment("PLpKJqvfkjTcYTDpauJf+2JnEayP+bm+0Oe60Jk=");
        assert_eq!(true, text.starts_with("crc32:"), "{text}");
        assert_eq!("", masked_fragment(""));
    }

    #[test]
    fn test_mask_pingap_config_and_category_toml_value() {
        let mut conf = crate::convert_pingap_config(
            br#"
[basic]
name = "pingap"
webhook = "https://hook.test/send?key=hook-secret"
webhook_secret = "wh-sec-123"
webhook_headers = ["Authorization: Bearer hdr-sec-456", "X-Env: prod"]

[upstreams.api]
addrs = ["127.0.0.1:5000"]
health_check = "http://user:up-pass@127.0.0.1:5000/ping"
client_cert = "-----BEGIN CERTIFICATE-----\nCERTDATA\n-----END CERTIFICATE-----"
client_key = "-----BEGIN PRIVATE KEY-----\nKEYDATA\n-----END PRIVATE KEY-----"

[locations.app]
upstream = "api"
proxy_set_headers = ["Authorization: Bearer loc-token", "X-App: demo"]

[servers.web]
addr = "0.0.0.0:8080"
prometheus_metrics = "http://user:prom-pass@prom.test/metrics?token=q-tok"

[plugins.auth]
category = "jwt"
secret = "jwt-secret-xyz"
header = "Authorization"

[certificates.site]
domains = "example.com"
tls_cert = "-----BEGIN CERTIFICATE-----\nSITECERT\n-----END CERTIFICATE-----"
tls_key = "-----BEGIN PRIVATE KEY-----\nSITEKEY\n-----END PRIVATE KEY-----"
acme_eab_hmac = "eab-secret"

[storages.frag]
category = "config"
value = "read_timeout = \"7s\"\nsecret = \"frag-secret\"\n"
secret = "storage-aes-secret"

[storages.raw_sec]
category = "secret"
value = "raw-secret-token"
"#,
            false,
        )
        .unwrap();
        conf.referenced.insert("resolved-env-secret".to_string());
        conf.basic.error_template = Some("resolved-env-secret".to_string());

        let masked = mask_pingap_config(&conf);
        let serialized = toml::to_string_pretty(&masked).unwrap();
        for secret in [
            "hook-secret",
            "wh-sec-123",
            "hdr-sec-456",
            "up-pass",
            "CERTDATA",
            "KEYDATA",
            "loc-token",
            "prom-pass",
            "q-tok",
            "jwt-secret-xyz",
            "SITECERT",
            "SITEKEY",
            "eab-secret",
            "frag-secret",
            "storage-aes-secret",
            "raw-secret-token",
            "resolved-env-secret",
        ] {
            assert_eq!(
                false,
                serialized.contains(secret),
                "{secret}: {serialized}"
            );
        }
        assert_eq!(true, serialized.contains("crc32:"), "{serialized}");
        assert_eq!(false, serialized.contains("X-Env: prod"), "{serialized}");
        assert_eq!(true, serialized.contains("X-App: demo"), "{serialized}");
        assert_eq!(true, serialized.contains("read_timeout"), "{serialized}");
        assert_eq!(
            true,
            masked
                .basic
                .error_template
                .as_deref()
                .is_some_and(|v| v.starts_with("crc32:"))
        );
        assert_eq!(
            true,
            masked.storages["raw_sec"].value.starts_with("crc32:")
        );
        assert_eq!(
            false,
            masked.storages["frag"].value.contains("frag-secret")
        );
        assert_eq!(
            true,
            masked.storages["frag"].value.contains("read_timeout")
        );

        let referenced = HashSet::from(["custom-ref-val".to_string()]);
        let storage_entry: Value = toml::from_str(
            "category = \"config\"\nvalue = \"secret = \\\"inner\\\"\\nremark = \\\"custom-ref-val\\\"\"\nsecret = \"aes-key\"",
        )
        .unwrap();
        let masked_storage = mask_category_toml_value(
            Category::Storage,
            &storage_entry,
            &referenced,
        );
        let s = masked_storage.to_string();
        assert_eq!(false, s.contains("inner"), "{s}");
        assert_eq!(false, s.contains("custom-ref-val"), "{s}");
        assert_eq!(false, s.contains("aes-key"), "{s}");
        assert_eq!(true, s.contains("crc32:"), "{s}");

        let plugin_entry: Value = toml::from_str(
            "category = \"key_auth\"\nkeys = [\"k1\", \"custom-ref-val\"]\nheader = \"X-Key\"",
        )
        .unwrap();
        let masked_plugin = mask_category_toml_value(
            Category::Plugin,
            &plugin_entry,
            &referenced,
        );
        let p = masked_plugin.to_string();
        assert_eq!(false, p.contains("\"k1\""), "{p}");
        assert_eq!(false, p.contains("custom-ref-val"), "{p}");
        assert_eq!(true, p.contains("X-Key"), "{p}");
        assert_eq!(true, p.contains("crc32:"), "{p}");

        let pool_entry: Value = toml::from_str(
            "category = \"credential_pool\"\ncredentials = [\"sk-live-secret 3\", \"sk-backup 1\"]\nheader = \"Authorization\"",
        )
        .unwrap();
        let masked_pool = mask_category_toml_value(
            Category::Plugin,
            &pool_entry,
            &referenced,
        );
        let pool_str = masked_pool.to_string();
        assert_eq!(false, pool_str.contains("sk-live-secret"), "{pool_str}");
        assert_eq!(false, pool_str.contains("sk-backup"), "{pool_str}");
        assert_eq!(true, pool_str.contains("crc32:"), "{pool_str}");

        let quota_entry: Value = toml::from_str(
            "category = \"token_quota\"\ntag = \"header\"\nkey = \"X-Api-Key\"\nmax = 1000\nsecret = \"nope\"",
        )
        .unwrap();
        let masked_quota = mask_category_toml_value(
            Category::Plugin,
            &quota_entry,
            &referenced,
        );
        let quota_str = masked_quota.to_string();
        assert_eq!(true, quota_str.contains("X-Api-Key"), "{quota_str}");
        assert_eq!(false, quota_str.contains("nope"), "{quota_str}");
    }

    #[test]
    fn test_mask_pingap_config_and_diff_v017_secrets() {
        use std::io::Write;

        let write_temp = |content: &str| {
            let mut file = tempfile::NamedTempFile::new().unwrap();
            file.write_all(content.as_bytes()).unwrap();
            let reference = format!("$FILE:{}", file.path().to_string_lossy());
            (file, reference)
        };

        let build_running = |secret: &str,
                             cred_secret: &str,
                             stream_log: &str,
                             stream_ca: &str,
                             sni_secret: &str| {
            let (_cred_f, cred_ref) = write_temp(cred_secret);
            let (_log_f, log_ref) = write_temp(stream_log);
            let (_ca_f, ca_ref) = write_temp(stream_ca);
            let (_sni_f, sni_ref) = write_temp(sni_secret);
            crate::PingapTomlConfig::from_toml(&format!(
                r#"
[upstreams.dns]
addrs = ["127.0.0.1:5353"]
health_check = "udp://udp_user:{secret}@127.0.0.1:5353?send=PING&expect=PONG"
sni = "{sni_ref}"

[servers.web]
addr = "0.0.0.0:8080"
otlp_exporter = "http://otel_user:{secret}@otel.test:4317/v1/traces?token=q_{secret}&timeout=10s"

[streams.dns_udp]
addr = "0.0.0.0:5353"
protocol = "udp"
udp_responses = 1
upstream = "dns"
access_log = "{log_ref}"
remark = "public-udp-remark"

[streams.tls_gw]
addr = "0.0.0.0:9443"
upstream = "dns"
global_certificates = true
tls_client_ca = "{ca_ref}"
tls_client_auth = "require"

[plugins.pool]
category = "credential_pool"
credentials = ["sk-inline-{secret} 3", "{cred_ref} 2"]
header = "Authorization"
cooldown_status_codes = ["429", "503"]
"#
            ))
            .unwrap()
            .to_running_config(crate::MissingReference::Refuse)
            .unwrap()
        };

        let before = build_running(
            "old-secret-val",
            "sk-file-old",
            "/var/log/stream-secret-a.log {stream} {upstream} {result}",
            "stream-ca-v1",
            "internal-sni-old.test",
        );
        let after = build_running(
            "new-secret-val",
            "sk-file-new",
            "/var/log/stream-secret-b.log {stream} {upstream} {result}",
            "stream-ca-v2",
            "internal-sni-new.test",
        );

        let masked = mask_pingap_config(&before);
        let serialized = toml::to_string_pretty(&masked).unwrap();
        for hidden in [
            "old-secret-val",
            "udp_user",
            "otel_user",
            "sk-file-old",
            "stream-secret-a",
            "stream-ca-v1",
            "internal-sni-old.test",
        ] {
            assert_eq!(
                false,
                serialized.contains(hidden),
                "{hidden}: {serialized}"
            );
        }
        assert_eq!(
            Some("public-udp-remark"),
            masked.streams["dns_udp"].remark.as_deref()
        );
        assert_eq!(Some(1), masked.streams["dns_udp"].udp_responses);
        assert_eq!(
            true,
            masked.streams["dns_udp"]
                .access_log
                .as_deref()
                .is_some_and(|v| v.starts_with("crc32:"))
        );
        assert_eq!(
            true,
            masked.streams["tls_gw"]
                .tls_client_ca
                .as_deref()
                .is_some_and(|v| v.starts_with("crc32:"))
        );
        assert_eq!(
            true,
            masked.upstreams["dns"]
                .health_check
                .as_deref()
                .is_some_and(|v| {
                    v.starts_with("udp://crc32:")
                        && v.ends_with("@127.0.0.1:5353?send=PING&expect=PONG")
                })
        );
        assert_eq!(
            true,
            masked.servers["web"]
                .otlp_exporter
                .as_deref()
                .is_some_and(|v| {
                    v.starts_with("http://crc32:")
                        && v.contains("@otel.test:4317/v1/traces?crc32:")
                })
        );

        // Identical config produces empty diff.
        let (same_cats, same_detail) = before.diff(&before.clone());
        assert_eq!(true, same_cats.is_empty());
        assert_eq!(true, same_detail.is_empty());

        let (mut categories, detail) = before.diff(&after);
        categories.sort();
        assert_eq!(vec!["plugin", "server", "stream", "upstream"], categories);
        let diff_text = detail.join("\n");
        for section in [
            "[MODIFIED] plugin:pool",
            "[MODIFIED] server:web",
            "[MODIFIED] stream:dns_udp",
            "[MODIFIED] stream:tls_gw",
            "[MODIFIED] upstream:dns",
        ] {
            assert_eq!(
                true,
                diff_text.contains(section),
                "{section}: {diff_text}"
            );
        }
        assert_eq!(true, diff_text.contains("crc32:"), "{diff_text}");
        for hidden in [
            "old-secret-val",
            "new-secret-val",
            "udp_user",
            "otel_user",
            "sk-inline",
            "sk-file-old",
            "sk-file-new",
            "stream-secret-a",
            "stream-secret-b",
            "stream-ca-v1",
            "stream-ca-v2",
            "internal-sni-old.test",
            "internal-sni-new.test",
        ] {
            assert_eq!(
                false,
                diff_text.contains(hidden),
                "{hidden} leaked in diff:\n{diff_text}"
            );
        }
        assert_ne!(before.hash().unwrap(), after.hash().unwrap());
    }

    #[test]
    fn test_mask_consul_discovery_token_query_and_weight() {
        let cfg = crate::PingapTomlConfig::from_toml(
            r#"
[upstreams.consul_up]
discovery = "consul"
addrs = [
    "http://127.0.0.1:8500/v1/health/service/api?passing=true&token=consul-secret-a",
    "https://127.0.0.1:8500/my-svc?token=consul-secret-b&dc=dc1 3",
]
"#,
        )
        .unwrap()
        .to_running_config(crate::MissingReference::Refuse)
        .unwrap();

        let masked_cfg = mask_pingap_config(&cfg);
        let addrs = &masked_cfg.upstreams["consul_up"].addrs;
        assert_eq!(2, addrs.len());
        assert_eq!(
            false,
            addrs[0].contains("consul-secret-a"),
            "{:?}",
            addrs[0]
        );
        assert_eq!(
            true,
            addrs[0].contains("passing=true&token=crc32:"),
            "{:?}",
            addrs[0]
        );
        assert_eq!(
            false,
            addrs[1].contains("consul-secret-b"),
            "{:?}",
            addrs[1]
        );
        assert_eq!(
            true,
            addrs[1].contains("token=crc32:")
                && addrs[1].ends_with("&dc=dc1 3"),
            "{:?}",
            addrs[1]
        );

        let cfg2 = crate::PingapTomlConfig::from_toml(
            r#"
[upstreams.consul_up]
discovery = "consul"
addrs = [
    "http://127.0.0.1:8500/v1/health/service/api?passing=true&token=consul-secret-c",
    "https://127.0.0.1:8500/my-svc?token=consul-secret-b&dc=dc1 3",
]
"#,
        )
        .unwrap()
        .to_running_config(crate::MissingReference::Refuse)
        .unwrap();
        let (_, diff_lines) = cfg.diff(&cfg2);
        let diff_text = diff_lines.join("\n");
        assert_eq!(false, diff_text.contains("consul-secret-a"), "{diff_text}");
        assert_eq!(false, diff_text.contains("consul-secret-c"), "{diff_text}");
        assert_eq!(true, diff_text.contains("crc32:"), "{diff_text}");
    }

    #[test]
    fn test_mask_uri_query_secrets() {
        assert_eq!("/api/items", mask_uri_query_secrets("/api/items"));
        assert_eq!(
            "/api/items?page=1&sort=asc",
            mask_uri_query_secrets("/api/items?page=1&sort=asc")
        );
        let masked_uri = mask_uri_query_secrets(
            "/api/items?page=1&token=super-secret&api_key=key123#frag",
        );
        assert_eq!(false, masked_uri.contains("super-secret"), "{masked_uri}");
        assert_eq!(false, masked_uri.contains("key123"), "{masked_uri}");
        assert_eq!(
            true,
            masked_uri.starts_with("/api/items?page=1&token=crc32:")
                && masked_uri.contains("&api_key=crc32:")
                && masked_uri.ends_with("#frag"),
            "{masked_uri}"
        );
    }

    #[test]
    fn test_mask_auto_backup_passphrase() {
        assert_eq!(true, is_secret_key("auto_backup_passphrase"));
        let basic_entry: Value = toml::from_str(
            "auto_backup_interval = \"24h\"\nauto_backup_dir = \"/tmp/bk\"\nauto_backup_max_count = 7\nauto_backup_passphrase = \"super-backup-secret\"",
        )
        .unwrap();
        let masked_basic = mask_category_toml_value(
            Category::Basic,
            &basic_entry,
            &HashSet::new(),
        );
        let serialized = masked_basic.to_string();
        assert_eq!(
            false,
            serialized.contains("super-backup-secret"),
            "{serialized}"
        );
        assert_eq!(true, serialized.contains("crc32:"), "{serialized}");

        let cfg = crate::PingapTomlConfig::from_toml(
            r#"
[basic]
auto_backup_interval = "24h"
auto_backup_dir = "/tmp/bk"
auto_backup_max_count = 7
auto_backup_passphrase = "super-backup-secret"
"#,
        )
        .unwrap()
        .to_running_config(crate::MissingReference::Refuse)
        .unwrap();
        let masked_cfg = mask_pingap_config(&cfg);
        assert_eq!(
            Some("/tmp/bk"),
            masked_cfg.basic.auto_backup_dir.as_deref()
        );
        assert_eq!(
            false,
            masked_cfg
                .basic
                .auto_backup_passphrase
                .as_deref()
                .unwrap_or_default()
                .contains("super-backup-secret")
        );
        assert_eq!(
            true,
            masked_cfg
                .basic
                .auto_backup_passphrase
                .as_deref()
                .is_some_and(|v| v.starts_with("crc32:"))
        );
    }

    #[test]
    fn test_strip_json_nulls_and_unmask_verify_entry_secrets() {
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

        let stored: Value = toml::from_str(
            r#"
category = "jwt"
secret = "my-super-secret"
"#,
        )
        .unwrap();
        let masked_secret = mask_category_toml_value(
            Category::Plugin,
            &stored,
            &HashSet::new(),
        )["secret"]
            .as_str()
            .unwrap()
            .to_string();

        // Matching masked secret unmasks cleanly.
        let mut cand_ok: Value = toml::from_str(&format!(
            "category = \"jwt\"\nsecret = \"{masked_secret}\"\n"
        ))
        .unwrap();
        unmask_and_verify_entry_secrets(
            &Category::Plugin,
            "auth",
            Some(&stored),
            &mut cand_ok,
        )
        .unwrap();
        assert_eq!("my-super-secret", cand_ok["secret"].as_str().unwrap());

        // Unmatched crc32:<hex> in secret field fails naming entry & field.
        let mut cand_bad: Value =
            toml::from_str("category = \"jwt\"\nsecret = \"crc32:DEADBEEF\"\n")
                .unwrap();
        let err = unmask_and_verify_entry_secrets(
            &Category::Plugin,
            "auth",
            Some(&stored),
            &mut cand_bad,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("plugins.auth.secret"), "{err}");

        // Brand-new entry with pasted crc32:<hex> fails even without stored entry.
        let mut new_bad: Value = toml::from_str(
            "addrs = [\"127.0.0.1:80\"]\nhealth_check = \"http://user:crc32:1234ABCD@127.0.0.1:80/ping\"\n",
        )
        .unwrap();
        let err = unmask_and_verify_entry_secrets(
            &Category::Upstream,
            "api",
            None,
            &mut new_bad,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("upstreams.api.health_check"), "{err}");

        // Partial URL edit preserves unchanged masked userinfo while rejecting non-secret mock data is fine.
        let st_up: Value = toml::from_str(
            "addrs = [\"http://127.0.0.1:8500/svc?token=tok-1&dc=dc1 2\"]\n",
        )
        .unwrap();
        let tok_mask = masked("tok-1");
        let mut cand_up: Value = toml::from_str(&format!(
            "addrs = [\"http://127.0.0.1:8500/svc?token={tok_mask}&dc=dc2 5\"]\n"
        ))
        .unwrap();
        unmask_and_verify_entry_secrets(
            &Category::Upstream,
            "consul",
            Some(&st_up),
            &mut cand_up,
        )
        .unwrap();
        assert_eq!(
            "http://127.0.0.1:8500/svc?token=tok-1&dc=dc2 5",
            cand_up["addrs"][0].as_str().unwrap()
        );

        // Non-secret field (mock data) containing crc32:<hex> is accepted.
        let mut mock_ok: Value =
            toml::from_str("category = \"mock\"\ndata = \"crc32:DEADBEEF\"\n")
                .unwrap();
        unmask_and_verify_entry_secrets(
            &Category::Plugin,
            "m",
            None,
            &mut mock_ok,
        )
        .unwrap();

        // Literally stored crc32:<hex> secret remains valid.
        let literal_stored: Value =
            toml::from_str("category = \"jwt\"\nsecret = \"crc32:CAFEBABE\"\n")
                .unwrap();
        let mut literal_cand = literal_stored.clone();
        unmask_and_verify_entry_secrets(
            &Category::Plugin,
            "lit",
            Some(&literal_stored),
            &mut literal_cand,
        )
        .unwrap();
    }

    #[test]
    fn test_unmask_and_verify_document_storage_and_arrays() {
        let stored = crate::PingapTomlConfig::from_toml(
            r#"
[basic]
webhook = "https://hooks.slack.com/services/T0/B0/sec-path"
webhook_secret = "wh-sec"

[plugins.combined]
category = "combined_auth"
[[plugins.combined.authorizations]]
app_id = "app1"
secret = "s1"

[storages.frag]
category = "config"
value = "secret = \"inner-sec\"\nread_timeout = \"5s\"\n"
secret = "aes-key"
"#,
        )
        .unwrap();

        let masked_doc =
            mask_pingap_config(&stored.to_pingap_config(false).unwrap());
        let mut candidate =
            crate::PingapTomlConfig::from_pingap_config(&masked_doc).unwrap();
        unmask_and_verify_document_secrets(&stored, &mut candidate).unwrap();
        assert_eq!(
            "https://hooks.slack.com/services/T0/B0/sec-path",
            candidate.basic.as_ref().unwrap()["webhook"]
                .as_str()
                .unwrap()
        );
        assert_eq!(
            "s1",
            candidate.plugins.as_ref().unwrap()["combined"]["authorizations"]
                [0]["secret"]
                .as_str()
                .unwrap()
        );
        assert!(
            candidate.storages.as_ref().unwrap()["frag"]["value"]
                .as_str()
                .unwrap()
                .contains("inner-sec")
        );

        // Unmatched token inside embedded storage TOML fails naming storages.frag.value.secret
        let mut bad_doc = stored.clone();
        bad_doc.storages.as_mut().unwrap().insert(
            "frag".to_string(),
            toml::from_str(
                "category = \"config\"\nvalue = \"secret = \\\"crc32:BADBAD00\\\"\"\n",
            )
            .unwrap(),
        );
        let err = unmask_and_verify_document_secrets(&stored, &mut bad_doc)
            .unwrap_err()
            .to_string();
        assert!(err.contains("storages.frag.value.secret"), "{err}");
    }

    #[test]
    fn test_mask_snapshot_toml_masks_storages_on_fallback() {
        let broken_snapshot = r#"
[basic]
webhook_secret = "wh-fallback-secret"

[upstreams.broken]
addrs = 1

[plugins.jwt_auth]
category = "jwt"
secret = "jwt-fallback-secret"

[storages.raw_sec]
category = "secret"
value = "raw-secret-token"

[storages.frag]
category = "config"
value = '''
read_timeout = "7s"
secret = "frag-secret"
'''
secret = "storage-aes-secret"
"#;
        assert_eq!(
            true,
            crate::PingapTomlConfig::from_toml(broken_snapshot)
                .unwrap()
                .to_pingap_config(true)
                .is_err()
        );
        let masked = mask_snapshot_toml(broken_snapshot);
        assert_eq!(false, masked.is_empty());
        for leaked in [
            "wh-fallback-secret",
            "jwt-fallback-secret",
            "raw-secret-token",
            "frag-secret",
            "storage-aes-secret",
        ] {
            assert_eq!(
                false,
                masked.contains(leaked),
                "{leaked} leaked in:\n{masked}"
            );
        }
        let table: Table = toml::from_str(&masked).unwrap();
        let raw_val = table["storages"]["raw_sec"]["value"].as_str().unwrap();
        assert_eq!(true, raw_val.starts_with("crc32:"), "{raw_val}");
        let frag_val = table["storages"]["frag"]["value"].as_str().unwrap();
        assert_eq!(true, frag_val.contains("read_timeout"), "{frag_val}");
        assert_eq!(true, frag_val.contains("crc32:"), "{frag_val}");
        assert_eq!(false, frag_val.contains("frag-secret"), "{frag_val}");
    }

    #[test]
    fn test_mask_with_referenced_and_no_includes_expansion() {
        let with_inc = r#"
[basic]
error_template = "resolved-env-val"

[storages.pool]
category = "config"
value = 'addrs = ["127.0.0.1:9001"]'

[upstreams.u_inc]
includes = ["pool"]
sni = "resolved-env-val"

[streams.st_inc]
addr = "127.0.0.1:5300"
remark = "resolved-env-val"
"#;
        let referenced = HashSet::from(["resolved-env-val".to_string()]);
        let unexpanded = crate::PingapTomlConfig::from_toml(with_inc)
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        let masked_cfg =
            mask_pingap_config_with_referenced(&unexpanded, &referenced);
        assert_eq!(
            true,
            masked_cfg
                .basic
                .error_template
                .as_deref()
                .is_some_and(|v| v.starts_with("crc32:"))
        );
        assert_eq!(
            true,
            masked_cfg.upstreams["u_inc"]
                .sni
                .as_deref()
                .is_some_and(|v| v.starts_with("crc32:"))
        );
        assert_eq!(
            true,
            masked_cfg.streams["st_inc"]
                .remark
                .as_deref()
                .is_some_and(|v| v.starts_with("crc32:"))
        );

        let snap_masked =
            mask_snapshot_toml_with_referenced(with_inc, &referenced);
        assert_eq!(false, snap_masked.contains("resolved-env-val"));
        assert_eq!(true, snap_masked.contains(r#"includes = ["pool"]"#));
        assert_eq!(true, snap_masked.contains("crc32:"));

        // Fallback path (unrelated invalid section) also masks `referenced`.
        let broken =
            format!("{with_inc}\n[locations.bad]\nweight = \"oops\"\n");
        let broken_masked =
            mask_snapshot_toml_with_referenced(&broken, &referenced);
        assert_eq!(false, broken_masked.contains("resolved-env-val"));
        assert_eq!(true, broken_masked.contains("crc32:"));
    }
}
