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
    UrlSecret, is_secret_header_name, is_secret_key, mask_secret_query_params,
    masked, parse_url_parts, url_secret,
};
use crate::reference::is_non_secret_structural_or_enum_key;
use crate::{Category, PingapConfig};
use std::collections::{HashMap, HashSet};
use toml::{Table, Value};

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
