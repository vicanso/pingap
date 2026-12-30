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

//! Values that are not in the configuration itself: `$ENV:NAME` is read
//! from the environment and `$FILE:/path` from a file.
//!
//! A container gets its credentials through the environment or as mounted
//! files, and without this they had to be written into the configuration
//! as they are. A reference is the whole of a string value, wherever in an
//! entry that string is; it is replaced in the configuration a process
//! runs with ([`crate::PingapTomlConfig::to_running_config`]) and nowhere
//! else: what the admin shows and saves, what `--sync` copies and what
//! `--to-hcl` prints is the reference as it is written.

use crate::Category;
use std::collections::HashSet;
use std::io::Read;
use std::path::Path;
use toml::Value;

const ENV_PREFIX: &str = "$ENV:";
/// What a reference to a file starts with.
pub const FILE_PREFIX: &str = "$FILE:";

/// The most a referenced file may hold. A certificate chain is a few
/// kilobytes; anything near this is a path that was not meant.
const MAX_FILE_SIZE: u64 = 1024 * 1024;

/// What to do with a reference that names nothing on this machine: a
/// variable that is not set, a file that is not there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingReference {
    /// It is an error. For a configuration that is to run here: taken as
    /// the text it is, `secret = "$ENV:JWT_SECRET"` is a secret anyone can
    /// read in the documentation.
    Refuse,
    /// It stays as it is written. For a control panel node, which stores
    /// a configuration that other machines run with their environment.
    Keep,
}

/// Whether `value` is written as a reference.
pub fn is_reference(value: &str) -> bool {
    value.starts_with(ENV_PREFIX) || value.starts_with(FILE_PREFIX)
}

/// What a reference names.
enum Lookup {
    Found(String),
    /// Nothing on this machine, with what to say about it.
    Missing(String),
}

fn read_env(name: &str) -> Result<Lookup, String> {
    let mut chars = name.chars();
    let valid = chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    // Not left as text: a name with a slip in it would make the reference
    // itself the value.
    if !valid {
        return Err(format!(
            "{ENV_PREFIX}{name} does not name an environment variable"
        ));
    }
    Ok(match std::env::var(name) {
        // Set to nothing is what an environment gets from
        // `NAME: ${NAME}` of a compose file when the host has no such
        // variable. Taken as the value, a credential that is empty is
        // one that some of what checks credentials accepts.
        Ok(value) if value.is_empty() => {
            Lookup::Missing(format!("environment variable {name} is empty"))
        },
        Ok(value) => Lookup::Found(value),
        Err(std::env::VarError::NotPresent) => {
            Lookup::Missing(format!("environment variable {name} is not set"))
        },
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!("environment variable {name} is not utf-8"));
        },
    })
}

fn read_file(path: &str) -> Result<Lookup, String> {
    let resolved = if path == "~" || path.starts_with("~/") {
        pingap_util::resolve_path(path)
    } else {
        path.to_string()
    };
    // A daemon runs in `/`, and a path relative to where the process was
    // started names another file once it has moved there.
    if !Path::new(&resolved).is_absolute() {
        return Err(format!("{FILE_PREFIX}{path} has to be an absolute path"));
    }
    let missing = |e: std::io::Error| {
        Ok(Lookup::Missing(format!("file {path} can not be read: {e}")))
    };
    let meta = match std::fs::metadata(&resolved) {
        Ok(meta) => meta,
        Err(e) => return missing(e),
    };
    // A pipe or a device has no end to read up to.
    if !meta.is_file() {
        return Err(format!("file {path} is not a regular file"));
    }
    let too_large =
        || format!("file {path} is larger than {} kb", MAX_FILE_SIZE / 1024);
    if meta.len() > MAX_FILE_SIZE {
        return Err(too_large());
    }
    let file = match std::fs::File::open(&resolved) {
        Ok(file) => file,
        Err(e) => return missing(e),
    };
    // Bounded on its own: the file may have grown since it was looked at.
    let mut data = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_FILE_SIZE + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("file {path} can not be read: {e}"))?;
    if data.len() as u64 > MAX_FILE_SIZE {
        return Err(too_large());
    }
    let text = String::from_utf8(data)
        .map_err(|_| format!("file {path} is not utf-8 text"))?;
    // The line end an editor or `echo` leaves is not a part of the value,
    // as in the `$(< file)` of a shell.
    let text = text.trim_end_matches(['\r', '\n']);
    // As for a variable that is set to nothing.
    if text.is_empty() {
        return Ok(Lookup::Missing(format!("file {path} is empty")));
    }
    Ok(Lookup::Found(text.to_string()))
}

/// What `value` names when it is a reference, `None` when it is not one.
fn lookup(value: &str) -> Option<Result<Lookup, String>> {
    if let Some(name) = value.strip_prefix(ENV_PREFIX) {
        return Some(read_env(name));
    }
    value.strip_prefix(FILE_PREFIX).map(read_file)
}

/// The variable a label takes its value from: `CLUSTER` for
/// `cluster:$ENV:CLUSTER`.
///
/// A reference is the whole of a value everywhere else, and a label is a
/// key and a value in one string. Its value is where a deployment differs
/// from the next one that runs the same configuration - several clusters
/// on one etcd - so the value alone may come from the environment. Not
/// from a file: what a label says is no secret, and a file that changes
/// is looked for by the whole value.
fn label_variable(item: &str) -> Option<(&str, &str)> {
    // A reference as a whole is one of the kind every value can be, and
    // is read once: what it names is not looked through for another.
    if is_reference(item) {
        return None;
    }
    let (key, value) = item.split_once(':')?;
    let name = value.trim().strip_prefix(ENV_PREFIX)?;
    Some((key, name))
}

/// The label `item` as it can be checked without its environment: as it
/// is, with something in the place of a value that is still a reference
/// (its key is there to be looked at all the same), or `None` for one
/// that is a reference as a whole. That is how a machine that only
/// stores the configuration has it.
pub(crate) fn label_to_check(item: &str) -> Option<String> {
    if is_reference(item) {
        return None;
    }
    Some(match label_variable(item) {
        Some((key, _)) => format!("{key}:-"),
        None => item.to_string(),
    })
}

fn labels_of(entry: &Value) -> Option<&Vec<Value>> {
    entry.get(LABELS_KEY)?.as_array()
}

const LABELS_KEY: &str = "labels";

/// Whether a label of the basic settings `entry` takes its value from a
/// variable.
pub(crate) fn labels_have_variable(entry: &Value) -> bool {
    labels_of(entry).is_some_and(|items| {
        items
            .iter()
            .filter_map(Value::as_str)
            .any(|item| label_variable(item).is_some())
    })
}

/// Puts what the variables name into the labels of the basic settings
/// `entry` that are written as `key:$ENV:NAME`. What a label says is
/// printed as it is, so it is not counted among what the references
/// stood for.
pub(crate) fn resolve_label_values(
    entry: &mut Value,
    missing: MissingReference,
) -> Result<(), String> {
    let Some(items) = entry.get_mut(LABELS_KEY).and_then(Value::as_array_mut)
    else {
        return Ok(());
    };
    for (index, item) in items.iter_mut().enumerate() {
        let Value::String(text) = item else {
            continue;
        };
        let Some((key, name)) = label_variable(text) else {
            continue;
        };
        let located =
            |message: String| format!("{LABELS_KEY}[{index}]: {message}");
        match read_env(name).map_err(located)? {
            Lookup::Found(value) => *text = format!("{key}:{value}"),
            Lookup::Missing(message) => {
                if missing == MissingReference::Refuse {
                    return Err(located(message));
                }
            },
        }
    }
    Ok(())
}

/// Whether any value of `entry` is written as a reference.
pub fn entry_has_reference<T: serde::Serialize>(entry: &T) -> bool {
    Value::try_from(entry).is_ok_and(|value| has_reference(&value))
}

/// Whether any string of `value` is written as a reference.
pub(crate) fn has_reference(value: &Value) -> bool {
    match value {
        Value::String(text) => is_reference(text),
        Value::Array(items) => items.iter().any(has_reference),
        Value::Table(table) => table.values().any(has_reference),
        _ => false,
    }
}

fn split_weighted_credential_ref(text: &str) -> (&str, Option<&str>) {
    let trimmed = text.trim();
    if is_reference(trimmed)
        && let Some((head, tail)) =
            trimmed.rsplit_once(|c: char| c.is_ascii_whitespace())
    {
        let head = head.trim_end();
        let tail = tail.trim();
        if !tail.is_empty()
            && tail.bytes().all(|b| b.is_ascii_digit())
            && is_reference(head)
        {
            return (head, Some(tail));
        }
    }
    (text, None)
}

fn is_credential_pool_table(table: &toml::map::Map<String, Value>) -> bool {
    table.get("category").and_then(Value::as_str) == Some("credential_pool")
}

/// Adds the path of every `$FILE:` reference in `value` to `paths`.
fn collect_files(value: &Value, paths: &mut Vec<String>) {
    collect_files_in(value, paths, false);
}

fn collect_files_in(value: &Value, paths: &mut Vec<String>, weighted: bool) {
    match value {
        Value::String(text) => {
            let (target, _) = if weighted {
                split_weighted_credential_ref(text)
            } else {
                (text.as_str(), None)
            };
            if let Some(path) = target.strip_prefix(FILE_PREFIX) {
                paths.push(path.to_string());
            }
        },
        Value::Array(items) => {
            for item in items {
                collect_files_in(item, paths, weighted);
            }
        },
        Value::Table(table) => {
            let pool_table = is_credential_pool_table(table);
            for (key, item) in table {
                collect_files_in(
                    item,
                    paths,
                    pool_table && key == "credentials",
                );
            }
        },
        _ => {},
    }
}

/// A hash of what the files that `values` refer to hold now, `0` when
/// they refer to none.
///
/// The document a reload looks at does not change when one of these files
/// does (a secret that is rotated in place, a certificate that is
/// renewed), so the reload goes by this as well. A file that can not be
/// read is a state like any other: the hash changes when it appears.
pub(crate) fn files_hash<'a>(values: impl Iterator<Item = &'a Value>) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut paths = vec![];
    for value in values {
        collect_files(value, &mut paths);
    }
    if paths.is_empty() {
        return 0;
    }
    paths.sort();
    paths.dedup();
    let mut hasher = DefaultHasher::new();
    for path in paths {
        path.hash(&mut hasher);
        match read_file(&path) {
            Ok(Lookup::Found(content)) => (0u8, content).hash(&mut hasher),
            Ok(Lookup::Missing(_)) => 1u8.hash(&mut hasher),
            Err(message) => (2u8, message).hash(&mut hasher),
        }
    }
    // Never the `0` of a document without such references.
    hasher.finish().max(1)
}

/// Returns `true` for fixed enum, mode, or entity-link keys whose resolved
/// `$ENV:` / `$FILE:` text must neither be recorded into `referenced` nor
/// replaced by `crc32:` during masking.
pub fn is_non_secret_structural_or_enum_key(
    category: Option<&Category>,
    key: &str,
) -> bool {
    if matches!(key, "includes" | "category" | "step") {
        return true;
    }
    match category {
        Some(Category::Basic) => matches!(
            key,
            "log_level"
                | "log_compress_algorithm"
                | "webhook_type"
                | "webhook_min_level"
                | "docker_labels_server"
                | "docker_labels_tls_server"
                | "labels"
        ),
        Some(Category::Upstream) => matches!(
            key,
            "discovery" | "algo" | "alpn" | "send_proxy_protocol" | "ip_family"
        ),
        Some(Category::Location) => matches!(
            key,
            "upstream" | "fallback_upstream" | "plugins" | "match_methods"
        ),
        Some(Category::Server) => matches!(
            key,
            "locations"
                | "tls_min_version"
                | "tls_max_version"
                | "tls_cipher_list"
                | "tls_ciphersuites"
                | "tls_client_auth"
                | "acme"
                | "acme_key_type"
                | "h1_upgrade"
        ),
        Some(Category::Stream) => matches!(
            key,
            "protocol"
                | "upstream"
                | "fallback_upstream"
                | "send_proxy_protocol"
                | "sni_routes"
        ),
        Some(Category::Certificate) => {
            matches!(key, "acme" | "acme_key_type" | "dns_provider")
        },
        _ => false,
    }
}

struct Resolver<'a> {
    missing: MissingReference,
    category: Option<&'a Category>,
    /// What the references stood for, see [`resolve_entry`].
    resolved: &'a mut HashSet<String>,
    /// Where in the entry the walk is, for the error: `rules[1].secret`.
    path: String,
    weighted_credentials: bool,
    skip_record: bool,
}

impl Resolver<'_> {
    fn walk(&mut self, value: &mut Value) -> Result<(), String> {
        match value {
            Value::String(text) => {
                let (target, weight) = if self.weighted_credentials {
                    split_weighted_credential_ref(text)
                } else {
                    (text.as_str(), None)
                };
                let Some(found) = lookup(target) else {
                    return Ok(());
                };
                let found = found.map_err(|message| self.located(&message))?;
                match found {
                    Lookup::Found(content) => {
                        if !self.skip_record {
                            self.resolved.insert(content.clone());
                        }
                        if let Some(weight) = weight {
                            let combined = format!("{content} {weight}");
                            if !self.skip_record {
                                self.resolved.insert(combined.clone());
                            }
                            *text = combined;
                        } else {
                            *text = content;
                        }
                    },
                    Lookup::Missing(message) => {
                        if self.missing == MissingReference::Refuse {
                            return Err(self.located(&message));
                        }
                    },
                }
            },
            Value::Array(items) => {
                let len = self.path.len();
                for (index, item) in items.iter_mut().enumerate() {
                    self.path.push_str(&format!("[{index}]"));
                    self.walk(item)?;
                    self.path.truncate(len);
                }
            },
            Value::Table(table) => {
                let len = self.path.len();
                let pool_table = is_credential_pool_table(table);
                for (key, item) in table.iter_mut() {
                    if len > 0 {
                        self.path.push('.');
                    }
                    self.path.push_str(key);
                    let prev_weighted = self.weighted_credentials;
                    let prev_skip = self.skip_record;
                    self.weighted_credentials =
                        pool_table && key == "credentials";
                    self.skip_record = prev_skip
                        || is_non_secret_structural_or_enum_key(
                            self.category,
                            key,
                        );
                    let res = self.walk(item);
                    self.weighted_credentials = prev_weighted;
                    self.skip_record = prev_skip;
                    res?;
                    self.path.truncate(len);
                }
            },
            _ => {},
        }
        Ok(())
    }
    fn located(&self, message: &str) -> String {
        format!("{}: {message}", self.path)
    }
}

/// Replaces each string of `entry` that is a reference by what it names,
/// recording resolved non-structural/non-enum values for `category` into
/// `resolved`.
pub(crate) fn resolve_entry_for_category(
    category: Option<&Category>,
    entry: &mut Value,
    missing: MissingReference,
    resolved: &mut HashSet<String>,
) -> Result<(), String> {
    Resolver {
        missing,
        category,
        resolved,
        path: String::new(),
        weighted_credentials: false,
        skip_record: false,
    }
    .walk(entry)
}

/// Replaces each string of `entry` that is a reference by what it names.
///
/// What they stood for is added to `resolved`, so that it can be kept out
/// of what is printed about the configuration: a value that was put into
/// the environment or a file to keep it out of the configuration does not
/// belong in the difference a reload writes to the log either, whatever
/// its key is called.
///
/// The error says where in the entry the reference is, and never what
/// another reference stood for.
#[cfg(test)]
pub(crate) fn resolve_entry(
    entry: &mut Value,
    missing: MissingReference,
    resolved: &mut HashSet<String>,
) -> Result<(), String> {
    resolve_entry_for_category(None, entry, missing, resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PingapTomlConfig;
    use pretty_assertions::assert_eq;
    use std::io::Write;

    fn resolve(
        data: &str,
        missing: MissingReference,
    ) -> Result<(toml::Table, HashSet<String>), String> {
        let mut value = Value::Table(toml::from_str(data).unwrap());
        let mut resolved = HashSet::new();
        resolve_entry(&mut value, missing, &mut resolved)?;
        let Value::Table(table) = value else {
            unreachable!("a table stays one");
        };
        Ok((table, resolved))
    }

    #[test]
    fn test_is_reference() {
        assert_eq!(true, is_reference("$ENV:HOME"));
        assert_eq!(true, is_reference("$FILE:/etc/hosts"));
        // The whole of the value, from its first character.
        assert_eq!(false, is_reference("https://a.com?token=$ENV:TOKEN"));
        assert_eq!(false, is_reference(" $ENV:HOME"));
        assert_eq!(false, is_reference("$env:HOME"));
        assert_eq!(false, is_reference("$HOME"));
        assert_eq!(false, is_reference(""));

        let entry = |data: &str| Value::Table(toml::from_str(data).unwrap());
        assert_eq!(false, has_reference(&entry("a = \"b\"\nc = 1")));
        assert_eq!(true, has_reference(&entry("a = [\"b\", \"$ENV:C\"]")));
        assert_eq!(true, has_reference(&entry("[a.b]\nc = \"$FILE:/d\"")));
    }

    /// The value of a label may come from the environment, where the
    /// whole of any other value has to.
    #[test]
    fn test_resolve_label_values() {
        let path = std::env::var("PATH").unwrap();
        let entry = |data: &str| Value::Table(toml::from_str(data).unwrap());
        let labels = |value: &Value| -> Vec<String> {
            value["labels"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| item.as_str().unwrap().to_string())
                .collect()
        };

        let check = |item: &str| label_to_check(item);
        // The key of a label whose value is yet to be read is checked.
        assert_eq!(Some("cluster:-".to_string()), check("cluster:$ENV:C"));
        assert_eq!(
            Some("my cluster:-".to_string()),
            check("my cluster: $ENV:C")
        );
        // One that is a reference as a whole has nothing to look at.
        assert_eq!(None, check("$ENV:CLUSTER_LABEL"));
        assert_eq!(None, check("$FILE:/etc/label"));
        assert_eq!(
            Some("cluster:sh-prod".to_string()),
            check("cluster:sh-prod")
        );
        // A file is read for the whole of a value, not for a label's: it
        // stays what it is, and is refused as a value.
        assert_eq!(
            Some("cluster:$FILE:/etc/c".to_string()),
            check("cluster:$FILE:/etc/c")
        );
        // A reference as a whole is read once, whatever it looks like.
        assert_eq!(None, label_variable("$ENV:$ENV:X"));
        assert_eq!(None, label_variable("$FILE:$ENV:X"));

        let mut value = entry(
            "labels = [\"path:$ENV:PATH\", \"env:prod\", \"zone: $ENV:PATH\"]\nother = [\"path:$ENV:PATH\"]",
        );
        assert_eq!(true, labels_have_variable(&value));
        resolve_label_values(&mut value, MissingReference::Refuse).unwrap();
        assert_eq!(
            vec![
                format!("path:{path}"),
                "env:prod".to_string(),
                format!("zone:{path}")
            ],
            labels(&value)
        );
        // Of the labels alone.
        assert_eq!(Some("path:$ENV:PATH"), value["other"][0].as_str());

        // A variable that is not there: an error that says where, or the
        // label as it is written for a machine that only stores it.
        let missing =
            "labels = [\"a:b\", \"cluster:$ENV:PINGAP_TEST_NO_SUCH_VARIABLE\"]";
        let mut value = entry(missing);
        assert_eq!(
            Err("labels[1]: environment variable PINGAP_TEST_NO_SUCH_VARIABLE is not set".to_string()),
            resolve_label_values(&mut value, MissingReference::Refuse)
        );
        let mut value = entry(missing);
        resolve_label_values(&mut value, MissingReference::Keep).unwrap();
        assert_eq!(
            "cluster:$ENV:PINGAP_TEST_NO_SUCH_VARIABLE",
            labels(&value)[1]
        );
        // What is no name of a variable is not taken for the value.
        let mut value = entry("labels = [\"cluster:$ENV:a-b\"]");
        assert_eq!(
            true,
            resolve_label_values(&mut value, MissingReference::Keep).is_err()
        );

        assert_eq!(false, labels_have_variable(&entry("labels = [\"a:b\"]")));
        assert_eq!(false, labels_have_variable(&entry("name = \"a:$ENV:B\"")));
    }

    /// A configuration that several deployments run: the name and the
    /// value of a label are what each takes from its environment.
    #[test]
    fn test_labels_of_a_running_config() {
        // A variable that is set wherever the tests run, and short.
        let home = std::env::var("HOME").unwrap();
        let document = PingapTomlConfig::from_toml(
            r#"
[basic]
name = "$ENV:HOME"
labels = ["home:$ENV:HOME", "env:prod"]
"#,
        )
        .unwrap();
        let config = document
            .to_running_config(MissingReference::Refuse)
            .unwrap();
        assert_eq!(Some(home.clone()), config.basic.name);
        assert_eq!(
            Some(vec![format!("home:{home}"), "env:prod".to_string()]),
            config.basic.labels
        );
        config.validate().unwrap();
        // What a label says is no secret: it is printed as it is, where
        // the name, a value that was a reference as a whole, is not.
        assert_eq!(false, config.referenced.contains(&format!("home:{home}")));
        assert_eq!(true, config.referenced.contains(&home));
        // As it is written, for what the admin shows and stores.
        let stored = document.to_pingap_config(false).unwrap();
        assert_eq!(
            Some("home:$ENV:HOME".to_string()),
            stored.basic.labels.unwrap_or_default().first().cloned()
        );

        // A variable that is not there is an error that says where.
        let missing = PingapTomlConfig::from_toml(
            "[basic]\nlabels = [\"cluster:$ENV:PINGAP_TEST_NO_SUCH_VARIABLE\"]\n",
        )
        .unwrap();
        let error = missing
            .to_running_config(MissingReference::Refuse)
            .unwrap_err()
            .to_string();
        assert_eq!(
            true,
            error.contains("basic: labels[0]: environment variable PINGAP_TEST_NO_SUCH_VARIABLE is not set"),
            "{error}"
        );
        // A machine that only stores it keeps it, and takes it as valid.
        let kept = missing.to_running_config(MissingReference::Keep).unwrap();
        kept.validate().unwrap();
    }

    #[test]
    fn test_resolve_entry() {
        // The one variable every environment has.
        let path = std::env::var("PATH").unwrap();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"s3cret line\nsecond line\r\n\n").unwrap();
        let file_path = file.path().to_string_lossy().to_string();

        let (value, resolved) = resolve(
            &format!(
                r#"
plain = "$PATH"
whole = "$ENV:PATH"
inside = "a $ENV:PATH"
number = 1
list = ["a", "$ENV:PATH", "$FILE:{file_path}"]

[nested]
key = "$FILE:{file_path}"
"#
            ),
            MissingReference::Refuse,
        )
        .unwrap();
        assert_eq!(Some("$PATH"), value["plain"].as_str());
        assert_eq!(Some(path.as_str()), value["whole"].as_str());
        // Only the whole of a value is a reference.
        assert_eq!(Some("a $ENV:PATH"), value["inside"].as_str());
        assert_eq!(Some(1), value["number"].as_integer());
        assert_eq!(Some(path.as_str()), value["list"][1].as_str());
        // The line ends at its end are not a part of the value, the ones
        // inside it are.
        let content = "s3cret line\nsecond line";
        assert_eq!(Some(content), value["list"][2].as_str());
        assert_eq!(Some(content), value["nested"]["key"].as_str());
        assert_eq!(
            HashSet::from([path.clone(), content.to_string()]),
            resolved
        );
    }

    #[test]
    fn test_resolve_entry_errors() {
        let error =
            |data: &str| resolve(data, MissingReference::Refuse).unwrap_err();
        // Named by where it is in the entry.
        assert_eq!(
            "secret: environment variable PINGAP_NOT_SET_FOR_SURE is not set",
            error("secret = \"$ENV:PINGAP_NOT_SET_FOR_SURE\"")
        );
        assert_eq!(
            "keys[1]: environment variable PINGAP_NOT_SET_FOR_SURE is not set",
            error("keys = [\"a\", \"$ENV:PINGAP_NOT_SET_FOR_SURE\"]")
        );
        assert_eq!(
            "rules[0].auth.secret: environment variable PINGAP_NOT_SET_FOR_SURE is not set",
            error(
                "[[rules]]\n[rules.auth]\nsecret = \"$ENV:PINGAP_NOT_SET_FOR_SURE\""
            )
        );
        let message = error("tls_key = \"$FILE:/pingap/not/there.pem\"");
        assert_eq!(
            true,
            message.starts_with(
                "tls_key: file /pingap/not/there.pem can not be read: "
            ),
            "{message}"
        );

        // What is no reference at all is an error whatever is to be done
        // with a missing one: nothing about it depends on the machine.
        for missing in [MissingReference::Refuse, MissingReference::Keep] {
            for (data, expected) in [
                (
                    "a = \"$ENV:MY-SECRET\"",
                    "a: $ENV:MY-SECRET does not name an environment variable",
                ),
                (
                    "a = \"$ENV:\"",
                    "a: $ENV: does not name an environment variable",
                ),
                (
                    "a = \"$ENV:1ST\"",
                    "a: $ENV:1ST does not name an environment variable",
                ),
                (
                    "a = \"$FILE:conf/key.pem\"",
                    "a: $FILE:conf/key.pem has to be an absolute path",
                ),
                ("a = \"$FILE:\"", "a: $FILE: has to be an absolute path"),
                ("a = \"$FILE:/\"", "a: file / is not a regular file"),
            ] {
                assert_eq!(
                    expected,
                    resolve(data, missing).unwrap_err(),
                    "{data}"
                );
            }
        }

        // Nothing in it is no value: an empty credential is not one to
        // go on with.
        let mut empty = tempfile::NamedTempFile::new().unwrap();
        empty.write_all(b"\n").unwrap();
        let message = error(&format!(
            "secret = \"$FILE:{}\"",
            empty.path().to_string_lossy()
        ));
        assert_eq!(true, message.starts_with("secret: file "), "{message}");
        assert_eq!(true, message.ends_with(" is empty"), "{message}");

        // Too much for a value.
        let mut large = tempfile::NamedTempFile::new().unwrap();
        large
            .write_all(&vec![b'a'; MAX_FILE_SIZE as usize + 1])
            .unwrap();
        let message =
            error(&format!("a = \"$FILE:{}\"", large.path().to_string_lossy()));
        assert_eq!(true, message.ends_with("is larger than 1024 kb"));
        let mut binary = tempfile::NamedTempFile::new().unwrap();
        binary.write_all(&[0xff, 0xfe, 0x00]).unwrap();
        let message = error(&format!(
            "a = \"$FILE:{}\"",
            binary.path().to_string_lossy()
        ));
        assert_eq!(true, message.ends_with("is not utf-8 text"));
    }

    /// A node that only stores the configuration keeps what it can not
    /// look up, and still replaces what it can.
    #[test]
    fn test_resolve_entry_keeps_what_is_missing() {
        let path = std::env::var("PATH").unwrap();
        let (value, resolved) = resolve(
            "a = \"$ENV:PINGAP_NOT_SET_FOR_SURE\"\nb = \"$FILE:/pingap/not/there\"\nc = \"$ENV:PATH\"",
            MissingReference::Keep,
        )
        .unwrap();
        assert_eq!(Some("$ENV:PINGAP_NOT_SET_FOR_SURE"), value["a"].as_str());
        assert_eq!(Some("$FILE:/pingap/not/there"), value["b"].as_str());
        assert_eq!(Some(path.as_str()), value["c"].as_str());
        assert_eq!(HashSet::from([path]), resolved);
    }

    /// A file holding `content`, and the reference to it.
    fn file_reference(content: &str) -> (tempfile::NamedTempFile, String) {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(content.as_bytes()).unwrap();
        let reference = format!("$FILE:{}", file.path().to_string_lossy());
        (file, reference)
    }

    /// The configuration to run with has every reference replaced, in
    /// each kind of entry and in what an entry includes; the one that is
    /// shown and stored has none replaced.
    #[test]
    fn test_running_config_replaces_references() {
        let (_addr_file, addr) = file_reference("127.0.0.1:5001\n");
        let (_secret_file, secret) = file_reference("s3cret-value");
        let (_hook_file, hook) = file_reference("https://hook.test/a/key");
        let (_host_file, host) = file_reference("api.test");
        let (_listen_file, listen) = file_reference("127.0.0.1:6188");
        let (_domain_file, domain) = file_reference("pingap.test");
        let document = PingapTomlConfig::from_toml(&format!(
            r#"
[basic]
webhook = "{hook}"

[upstreams.api]
addrs = ["{addr}", "127.0.0.1:5002"]
includes = ["shared"]

[locations.api]
upstream = "api"
host = "{host}"

[servers.web]
addr = "{listen}"
locations = ["api"]

[plugins.auth]
category = "key_auth"
header = "X-Api-Key"
keys = ["{secret}"]

[certificates.site]
domains = "{domain}"

[storages.shared]
category = "config"
value = 'sni = "{host}"'
"#
        ))
        .unwrap();

        let running = document
            .to_running_config(MissingReference::Refuse)
            .unwrap();
        assert_eq!(
            Some("https://hook.test/a/key".to_string()),
            running.basic.webhook
        );
        assert_eq!(
            vec!["127.0.0.1:5001".to_string(), "127.0.0.1:5002".to_string()],
            running.upstreams["api"].addrs
        );
        // What came in through an include is replaced where it ends up.
        assert_eq!(Some("api.test".to_string()), running.upstreams["api"].sni);
        assert_eq!(Some("api.test".to_string()), running.locations["api"].host);
        assert_eq!("127.0.0.1:6188", running.servers["web"].addr);
        assert_eq!(
            Some("s3cret-value"),
            running.plugins["auth"]["keys"][0].as_str()
        );
        assert_eq!(
            Some("pingap.test".to_string()),
            running.certificates["site"].domains
        );
        // The storage itself is as it is written.
        assert_eq!(
            format!("sni = \"{host}\""),
            running.storages["shared"].value
        );
        assert_eq!(
            HashSet::from(
                [
                    "https://hook.test/a/key",
                    "127.0.0.1:5001",
                    "api.test",
                    "127.0.0.1:6188",
                    "s3cret-value",
                    "pingap.test"
                ]
                .map(str::to_string)
            ),
            running.referenced
        );
        // And it is a configuration that passes.
        running.validate().unwrap();

        // As written, with the includes replaced or not: the admin shows
        // and stores this, `--sync` and `--to-hcl` copy it.
        for replace_include in [true, false] {
            let written = document.to_pingap_config(replace_include).unwrap();
            assert_eq!(Some(hook.clone()), written.basic.webhook);
            assert_eq!(addr, written.upstreams["api"].addrs[0]);
            assert_eq!(Some(host.clone()), written.locations["api"].host);
            assert_eq!(listen, written.servers["web"].addr);
            assert_eq!(
                Some(secret.as_str()),
                written.plugins["auth"]["keys"][0].as_str()
            );
            assert_eq!(true, written.referenced.is_empty());
        }
        assert_eq!(
            Some(host),
            document.to_pingap_config(true).unwrap().upstreams["api"].sni
        );
    }

    /// What a reference stood for is not in the difference of two
    /// configurations, under whatever key it is, and a change of it still
    /// shows as one.
    #[test]
    fn test_referenced_values_stay_out_of_the_diff() {
        let config = |addr: &str, data: &str| {
            let (_addr_file, addr) = file_reference(addr);
            let (_data_file, data) = file_reference(data);
            PingapTomlConfig::from_toml(&format!(
                r#"
[upstreams.api]
addrs = ["{addr}"]

[plugins.page]
category = "mock"
data = "{data}"
"#
            ))
            .unwrap()
            .to_running_config(MissingReference::Refuse)
            .unwrap()
        };
        let before = config("10.1.1.1:5001", "first-private-text");
        let after = config("10.1.1.2:5001", "second-private-text");
        assert_eq!("10.1.1.1:5001", before.upstreams["api"].addrs[0]);

        let (mut categories, lines) = before.diff(&after);
        categories.sort();
        assert_eq!(vec!["plugin", "upstream"], categories);
        let text = lines.join("\n");
        for hidden in [
            "10.1.1.1",
            "10.1.1.2",
            "first-private-text",
            "second-private-text",
        ] {
            assert_eq!(false, text.contains(hidden), "{hidden} in {text}");
        }
        assert_eq!(true, text.contains("[MODIFIED] upstream:api"), "{text}");
        assert_eq!(true, text.contains("crc32:"), "{text}");
        // The same values again are no difference, and the hash follows.
        let same = config("10.1.1.1:5001", "first-private-text");
        assert_eq!(true, before.diff(&same).1.is_empty());
        assert_eq!(before.hash().unwrap(), same.hash().unwrap());
        assert_eq!(false, before.hash().unwrap() == after.hash().unwrap());
    }

    /// Regression: a reload makes the running configuration out of the
    /// one before and the entries of the new one. With the set of the old
    /// one kept, what the new references stood for was in the next
    /// difference as it is.
    #[test]
    fn test_referenced_values_follow_a_reload() {
        let config = |data: &str, addr: &str| {
            let (_data_file, data) = file_reference(data);
            let (_addr_file, addr) = file_reference(addr);
            PingapTomlConfig::from_toml(&format!(
                r#"
[upstreams.api]
addrs = ["{addr}"]

[plugins.page]
category = "mock"
data = "{data}"
"#
            ))
            .unwrap()
            .to_running_config(MissingReference::Refuse)
            .unwrap()
        };
        let first = config("first-private-text", "10.1.1.1:5001");
        let second = config("second-private-text", "10.1.1.1:5001");
        let third = config("third-private-text", "10.1.1.1:5001");

        // What a hot reload does with the plugins of `second`.
        let mut running = first.clone();
        running.referenced.extend(second.referenced.iter().cloned());
        running.plugins = second.plugins.clone();
        running.prune_referenced();
        // The value that is gone is gone from the set, the ones that are
        // there are in it.
        assert_eq!(
            HashSet::from(
                ["second-private-text", "10.1.1.1:5001"].map(str::to_string)
            ),
            running.referenced
        );
        let text = running.diff(&third).1.join("\n");
        assert_eq!(true, text.contains("[MODIFIED] plugin:page"), "{text}");
        for hidden in ["second-private-text", "third-private-text"] {
            assert_eq!(false, text.contains(hidden), "{hidden} in {text}");
        }

        // Without the set of the new configuration it is in there.
        let mut stale = first.clone();
        stale.plugins = second.plugins.clone();
        let text = stale.diff(&third).1.join("\n");
        assert_eq!(true, text.contains("second-private-text"), "{text}");
    }

    /// A node that stores a configuration for others keeps the
    /// references it can not look up, and does not judge the form of an
    /// entry by them: the address of a server written as a reference was
    /// refused as no address, on the node the variable is not meant for.
    #[test]
    fn test_kept_references_are_not_validated() {
        let document = PingapTomlConfig::from_toml(
            r#"
[upstreams.api]
addrs = ["$ENV:PINGAP_NOT_SET_FOR_SURE"]
discovery = "static"

[locations.api]
upstream = "api"

[servers.web]
addr = "$ENV:PINGAP_NOT_SET_FOR_SURE"
locations = ["api"]

[certificates.site]
tls_cert = "$FILE:/pingap/not/there.pem"
tls_key = "$FILE:/pingap/not/there.key"
"#,
        )
        .unwrap();
        let kept = document.to_running_config(MissingReference::Keep).unwrap();
        assert_eq!("$ENV:PINGAP_NOT_SET_FOR_SURE", kept.servers["web"].addr);
        kept.validate().unwrap();
        // What the other entries say of each other is still checked.
        let mut lost = kept.clone();
        lost.locations.get_mut("api").unwrap().upstream =
            Some("gone".to_string());
        assert_eq!(true, lost.validate().is_err());
        // Where it is to run, the same document does not get this far.
        assert_eq!(
            true,
            document
                .to_running_config(MissingReference::Refuse)
                .is_err()
        );
    }

    #[test]
    fn test_running_config_reference_errors() {
        let error = |data: &str, missing: MissingReference| {
            PingapTomlConfig::from_toml(data)
                .unwrap()
                .to_running_config(missing)
                .unwrap_err()
                .to_string()
        };
        // Which entry, and which of its keys.
        assert_eq!(
            "Invalid error plugin(auth): keys[1]: environment variable PINGAP_NOT_SET_FOR_SURE is not set",
            error(
                "[plugins.auth]\ncategory = \"key_auth\"\nkeys = [\"a\", \"$ENV:PINGAP_NOT_SET_FOR_SURE\"]",
                MissingReference::Refuse
            )
        );
        assert_eq!(
            "Invalid error basic: webhook: environment variable PINGAP_NOT_SET_FOR_SURE is not set",
            error(
                "[basic]\nwebhook = \"$ENV:PINGAP_NOT_SET_FOR_SURE\"",
                MissingReference::Refuse
            )
        );

        // A duration is not text: the entry has to read as it is written,
        // which is how the admin shows it. Said of the reference, and
        // without what it stands for.
        let (_file, reference) = file_reference("private-10s");
        for (prefix, data) in [
            (
                "Invalid error upstream(api): ",
                format!(
                    "[upstreams.api]\naddrs = [\"127.0.0.1:5001\"]\nread_timeout = \"{reference}\""
                ),
            ),
            (
                "Invalid error upstream(api): ",
                format!(
                    "[upstreams.api]\naddrs = [\"127.0.0.1:5001\"]\nbackend_slow_threshold = \"{reference}\""
                ),
            ),
            (
                "Invalid error upstream(api): ",
                format!(
                    "[upstreams.api]\naddrs = [\"127.0.0.1:5001\"]\nh2_ping_interval = \"{reference}\""
                ),
            ),
            (
                "Invalid error stream(dns): ",
                format!(
                    "[streams.dns]\naddr = \"127.0.0.1:5353\"\nprotocol = \"udp\"\nupstream = \"api\"\nudp_responses = \"{reference}\""
                ),
            ),
        ] {
            for missing in [MissingReference::Refuse, MissingReference::Keep] {
                let message = error(&data, missing);
                assert_eq!(true, message.starts_with(prefix), "{message}");
                assert_eq!(
                    true,
                    message.ends_with(
                        "(a $ENV: or $FILE: reference is only read where the value is text)"
                    ),
                    "{message}"
                );
                assert_eq!(false, message.contains("private-10s"), "{message}");
            }
        }

        // A node that only stores the configuration keeps what it can not
        // look up.
        let kept = PingapTomlConfig::from_toml(
            "[plugins.auth]\ncategory = \"key_auth\"\nkeys = [\"$ENV:PINGAP_NOT_SET_FOR_SURE\"]",
        )
        .unwrap()
        .to_running_config(MissingReference::Keep)
        .unwrap();
        assert_eq!(
            Some("$ENV:PINGAP_NOT_SET_FOR_SURE"),
            kept.plugins["auth"]["keys"][0].as_str()
        );
        assert_eq!(true, kept.referenced.is_empty());
    }

    /// The files a document refers to are a part of its state: their
    /// hash moves when one of them changes, appears or goes.
    #[test]
    fn test_referenced_files_hash() {
        let (mut file, reference) = file_reference("first");
        let document = |data: &str| PingapTomlConfig::from_toml(data).unwrap();
        // No file is referred to.
        assert_eq!(
            0,
            document(
                "[upstreams.api]\naddrs = [\"$ENV:PATH\", \"127.0.0.1:1\"]"
            )
            .referenced_files_hash()
        );
        assert_eq!(0, document("").referenced_files_hash());

        let plugin = document(&format!(
            "[plugins.auth]\ncategory = \"key_auth\"\nkeys = [\"{reference}\"]"
        ));
        let first = plugin.referenced_files_hash();
        assert_eq!(false, first == 0);
        assert_eq!(first, plugin.referenced_files_hash());
        file.write_all(b" and more").unwrap();
        file.flush().unwrap();
        let second = plugin.referenced_files_hash();
        assert_eq!(false, first == second);

        // In what a storage holds for the entries that include it.
        let fragment = document(&format!(
            "[storages.shared]\ncategory = \"config\"\nvalue = 'sni = \"{reference}\"'"
        ));
        assert_eq!(false, fragment.referenced_files_hash() == 0);
        // In `basic`, and for a file that is not there: its appearing is
        // a change.
        let path = file.path().with_extension("later");
        let basic = document(&format!(
            "[basic]\nwebhook = \"$FILE:{}\"",
            path.to_string_lossy()
        ));
        let missing = basic.referenced_files_hash();
        assert_eq!(false, missing == 0);
        std::fs::write(&path, "https://hook.test").unwrap();
        let there = basic.referenced_files_hash();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(false, missing == there);
        assert_eq!(missing, basic.referenced_files_hash());
    }

    /// What a reference gives is the value: it is not looked at again.
    #[test]
    fn test_resolved_value_is_not_resolved_again() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"$ENV:PATH").unwrap();
        let (value, _) = resolve(
            &format!("a = \"$FILE:{}\"", file.path().to_string_lossy()),
            MissingReference::Refuse,
        )
        .unwrap();
        assert_eq!(Some("$ENV:PATH"), value["a"].as_str());
    }

    #[test]
    fn test_weighted_credential_pool_references() {
        let path_env = std::env::var("PATH").unwrap();
        let (mut cred_file, cred_ref) = file_reference("sk-live-secret");

        let toml_input = format!(
            r#"
[plugins.pool]
category = "credential_pool"
credentials = ["$ENV:PATH 3", "{cred_ref} 2"]
"#
        );
        let document = PingapTomlConfig::from_toml(&toml_input).unwrap();
        let hash_before = document.referenced_files_hash();
        assert_ne!(0, hash_before);

        let running = document
            .to_running_config(MissingReference::Refuse)
            .unwrap();
        let expected_env_cred = format!("{path_env} 3");
        assert_eq!(
            Some(expected_env_cred.as_str()),
            running.plugins["pool"]["credentials"][0].as_str()
        );
        assert_eq!(
            Some("sk-live-secret 2"),
            running.plugins["pool"]["credentials"][1].as_str()
        );
        assert_eq!(
            HashSet::from([
                path_env,
                expected_env_cred,
                "sk-live-secret".to_string(),
                "sk-live-secret 2".to_string(),
            ]),
            running.referenced
        );

        // `to_pingap_config` keeps the raw `$ENV:` / `$FILE:` syntax untouched.
        for replace_include in [true, false] {
            let written = document.to_pingap_config(replace_include).unwrap();
            assert_eq!(
                Some("$ENV:PATH 3"),
                written.plugins["pool"]["credentials"][0].as_str()
            );
            assert_eq!(
                Some(format!("{cred_ref} 2").as_str()),
                written.plugins["pool"]["credentials"][1].as_str()
            );
            assert_eq!(true, written.referenced.is_empty());
        }

        // Missing reference with weight: refused under Refuse, preserved under Keep.
        let missing_doc = PingapTomlConfig::from_toml(&format!(
            r#"
[plugins.pool]
category = "credential_pool"
credentials = ["$ENV:PINGAP_NOT_SET_FOR_SURE 3", "{cred_ref} 2"]
"#
        ))
        .unwrap();
        let err = missing_doc
            .to_running_config(MissingReference::Refuse)
            .unwrap_err()
            .to_string();
        assert_eq!(
            "Invalid error plugin(pool): credentials[0]: environment variable PINGAP_NOT_SET_FOR_SURE is not set",
            err
        );
        let kept = missing_doc
            .to_running_config(MissingReference::Keep)
            .unwrap();
        assert_eq!(
            Some("$ENV:PINGAP_NOT_SET_FOR_SURE 3"),
            kept.plugins["pool"]["credentials"][0].as_str()
        );
        assert_eq!(
            Some("sk-live-secret 2"),
            kept.plugins["pool"]["credentials"][1].as_str()
        );
        assert_eq!(
            HashSet::from([
                "sk-live-secret".to_string(),
                "sk-live-secret 2".to_string(),
            ]),
            kept.referenced
        );

        // Changing the referenced credential file updates `referenced_files_hash()`.
        cred_file.write_all(b"-rotated").unwrap();
        cred_file.flush().unwrap();
        let hash_after = document.referenced_files_hash();
        assert_ne!(hash_before, hash_after);
    }

    #[test]
    fn test_stream_references_keep_and_refuse() {
        let missing_doc = PingapTomlConfig::from_toml(
            r#"
[upstreams.udp_up]
addrs = ["127.0.0.1:5353"]
send_proxy_protocol = "$ENV:PINGAP_NOT_SET_UP_PP"

[streams.ref_stream]
addr = "$ENV:PINGAP_NOT_SET_ADDR"
protocol = "$ENV:PINGAP_NOT_SET_PROTO"
send_proxy_protocol = "$ENV:PINGAP_NOT_SET_PP"
upstream = "udp_up"

[streams.concrete_udp]
addr = "127.0.0.1:5353"
protocol = "udp"
upstream = "udp_up"
"#,
        )
        .unwrap();

        let kept = missing_doc
            .to_running_config(MissingReference::Keep)
            .unwrap();
        assert_eq!("$ENV:PINGAP_NOT_SET_ADDR", kept.streams["ref_stream"].addr);
        assert_eq!(
            Some("$ENV:PINGAP_NOT_SET_PROTO".to_string()),
            kept.streams["ref_stream"].protocol
        );
        assert_eq!(
            Some("$ENV:PINGAP_NOT_SET_PP".to_string()),
            kept.streams["ref_stream"].send_proxy_protocol
        );
        assert_eq!(
            Some("$ENV:PINGAP_NOT_SET_UP_PP".to_string()),
            kept.upstreams["udp_up"].send_proxy_protocol
        );
        // Must validate with kept `$ENV:` references on stream & upstream.
        kept.validate().unwrap();

        // Direct `StreamConf::validate` also allows `$ENV:` in `protocol` / `send_proxy_protocol`.
        let stream_only = crate::StreamConf {
            addr: "127.0.0.1:5359".to_string(),
            protocol: Some("$ENV:PINGAP_NOT_SET_PROTO".to_string()),
            send_proxy_protocol: Some("$ENV:PINGAP_NOT_SET_PP".to_string()),
            upstream: Some("udp_up".to_string()),
            ..Default::default()
        };
        crate::Validate::validate(&stream_only).unwrap();

        // Under Refuse, missing references fail before validation.
        assert_eq!(
            true,
            missing_doc
                .to_running_config(MissingReference::Refuse)
                .is_err()
        );

        // Resolving concrete `$FILE:` references on `[streams.*]` succeeds and validates.
        let (_addr_file, addr_ref) = file_reference("127.0.0.1:5354");
        let (_proto_file, proto_ref) = file_reference("udp");
        let (_pp_file, pp_ref) = file_reference("v2");
        let resolved_doc = PingapTomlConfig::from_toml(&format!(
            r#"
[upstreams.udp_up]
addrs = ["127.0.0.1:5353"]
send_proxy_protocol = "{pp_ref}"

[streams.udp_gw]
addr = "{addr_ref}"
protocol = "{proto_ref}"
send_proxy_protocol = "{pp_ref}"
upstream = "udp_up"
"#
        ))
        .unwrap();
        let running = resolved_doc
            .to_running_config(MissingReference::Refuse)
            .unwrap();
        running.validate().unwrap();
        assert_eq!("127.0.0.1:5354", running.streams["udp_gw"].addr);
        assert_eq!(true, running.streams["udp_gw"].is_udp());
        assert_eq!(
            Some("v2".to_string()),
            running.streams["udp_gw"].send_proxy_protocol
        );
        assert_eq!(
            HashSet::from(["127.0.0.1:5354".to_string()]),
            running.referenced
        );
        assert_eq!(
            Some(&HashSet::from(["127.0.0.1:5354".to_string()])),
            running
                .referenced_entries
                .get(&(Category::Stream, "udp_gw".to_string()))
        );
        assert_eq!(
            None,
            running
                .referenced_entries
                .get(&(Category::Upstream, "udp_up".to_string()))
        );
    }

    #[test]
    fn test_certificate_client_auth_file_references() {
        // spellchecker:off
        let ca_pem = "-----BEGIN CERTIFICATE-----\nMIIEljCCAv6gAwIBAgIQeYUdeFj3gpzhQes3aGaMZTANBgkqhkiG9w0BAQsFADCB\npTEeMBwGA1UEChMVbWtjZXJ0IGRldmVsb3BtZW50IENBMT0wOwYDVQQLDDR4aWVz\naHV6aG91QHhpZXNodXpob3VzLU1hY0Jvb2stQWlyLmxvY2FsICjosKLmoJHmtLIp\nMUQwQgYDVQQDDDtta2NlcnQgeGllc2h1emhvdUB4aWVzaHV6aG91cy1NYWNCb29r\nLUFpci5sb2NhbCAo6LCi5qCR5rSyKTAeFw0yMzA5MjQxMzA1MjdaFw0yNTEyMjQx\nMzA1MjdaMGgxJzAlBgNVBAoTHm1rY2VydCBkZXZlbG9wbWVudCBjZXJ0aWZpY2F0\nZTE9MDsGA1UECww0eGllc2h1emhvdUB4aWVzaHV6aG91cy1NYWNCb29rLUFpci5s\nb2NhbCAo6LCi5qCR5rSyKTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\nALuJ8lYEj9uf4iE9hguASq7re87Np+zJc2x/eqr1cR/SgXRStBsjxqI7i3xwMRqX\nAuhAnM6ktlGuqidl7D9y6AN/UchqgX8AetslRJTpCcEDfL/q24zy0MqOS0FlYEgh\ns4PIjWsSNoglBDeaIdUpN9cM/64IkAAtHndNt2p2vPfjrPeixLjese096SKEnZM/\nxBdWF491hx06IyzjtWKqLm9OUmYZB9d/gDGnDsKpqClw8m95opKD4TBHAoE//WvI\nm1mZnjNTNR27vVbmnc57d2Lx2Ib2eqJG5zMsP2hPBoqS8CKEwMRFLHAcclNkI67U\nkcSEGaWgr15QGHJPN/FtjDsCAwEAAaN+MHwwDgYDVR0PAQH/BAQDAgWgMBMGA1Ud\nJQQMMAoGCCsGAQUFBwMBMB8GA1UdIwQYMBaAFJo0y9bYUM/OuenDjsJ1RyHJfL3n\nMDQGA1UdEQQtMCuCBm1lLmRldoIJbG9jYWxob3N0hwR/AAABhxAAAAAAAAAAAAAA\nAAAAAAABMA0GCSqGSIb3DQEBCwUAA4IBgQAlQbow3+4UyQx+E+J0RwmHBltU6i+K\nsoFfza6FWRfAbTyv+4KEWl2mx51IfHhJHYZvsZqPqGWxm5UvBecskegDExFMNFVm\nO5QixydQzHHY2krmBwmDZ6Ao88oW/qw4xmMUhzKAZbsqeQyE/uiUdyI4pfDcduLB\nrol31g9OFsgwZrZr0d1ZiezeYEhemnSlh9xRZW3veKx9axgFttzCMmWdpGTCvnav\nZVc3rB+KBMjdCwsS37zmrNm9syCjW1O5a1qphwuMpqSnDHBgKWNpbsgqyZM0oyOc\n9Bkja+BV5wFO+4zH5WtestcrNMeoQ83a5lI0m42u/bUEJ/T/5BQBSFidNuvS7Ylw\nIZpXa00xvlnm1BOHOfRI4Ehlfa5jmfcdnrGkQLGjiyygQtKcc7rOXGK+mSeyxwhs\nsIARwslSQd4q0dbYTPKvvUHxTYiCv78vQBAsE15T2GGS80pAFDBW9vOf3upANvOf\nEHjKf0Dweb4ppL4ddgeAKU5V0qn76K2fFaE=\n-----END CERTIFICATE-----";
        let crl_pem = "-----BEGIN X509 CRL-----\nMIIBpzCBkAIBATAKBggqhkjOPQQDAjAZMRcwFQYDVQQDDA5waW5nYXAgdGVzdCBj\nYhcNMjYxMDA3MDk0MzQyWhcNMzYxMDA0MDk0MzQyWjAiMCACAQEXDTI2MTAwNzA5\nNDM0MlowDDAKBgNVHRUEAwoBBKAOMAwGA1UdFAQFAgMBAAEwCgYIKoZIzj0EAwID\nSAAwRQIgG2y7nW6kA6b1E2s6a3c5m5j8h3p9y2d4e6f8g0h2i4kCIQD1k3n5p7r9\nt1v3x5z7b9d1f3h5j7l9n1p3r5t7v9x1zQ==\n-----END X509 CRL-----";
        // spellchecker:on

        let (_ca_file, ca_ref) = file_reference(ca_pem);
        let (mut crl_file, crl_ref) = file_reference(crl_pem);
        let doc = PingapTomlConfig::from_toml(&format!(
            r#"
[certificates.site]
domains = "mtls.example.com"
tls_client_ca = "{ca_ref}"
tls_client_crl = "{crl_ref}"
tls_client_auth = "require"
"#
        ))
        .unwrap();

        let hash_before = doc.referenced_files_hash();
        assert_ne!(0, hash_before);

        let running = doc.to_running_config(MissingReference::Refuse).unwrap();
        running.validate().unwrap();
        assert_eq!(
            Some(ca_pem),
            running.certificates["site"].tls_client_ca.as_deref()
        );
        assert_eq!(
            Some(crl_pem),
            running.certificates["site"].tls_client_crl.as_deref()
        );
        assert_eq!(true, running.referenced.contains(ca_pem));
        assert_eq!(true, running.referenced.contains(crl_pem));

        let stored = doc.to_pingap_config(false).unwrap();
        assert_eq!(
            Some(ca_ref.as_str()),
            stored.certificates["site"].tls_client_ca.as_deref()
        );
        assert_eq!(
            Some(crl_ref.as_str()),
            stored.certificates["site"].tls_client_crl.as_deref()
        );

        crl_file.write_all(b"\n# rotated").unwrap();
        crl_file.flush().unwrap();
        assert_ne!(hash_before, doc.referenced_files_hash());

        let missing_doc = PingapTomlConfig::from_toml(
            r#"
[certificates.site]
domains = "mtls.example.com"
tls_client_ca = "$FILE:/pingap/not/there-ca.pem"
tls_client_crl = "$FILE:/pingap/not/there-crl.pem"
tls_client_auth = "require"
"#,
        )
        .unwrap();
        let kept = missing_doc
            .to_running_config(MissingReference::Keep)
            .unwrap();
        kept.validate().unwrap();
        assert_eq!(
            true,
            missing_doc
                .to_running_config(MissingReference::Refuse)
                .is_err()
        );
    }

    #[test]
    fn test_is_non_secret_structural_or_enum_key_and_scoped_masking() {
        assert_eq!(
            true,
            is_non_secret_structural_or_enum_key(None, "includes")
                && is_non_secret_structural_or_enum_key(None, "category")
                && is_non_secret_structural_or_enum_key(None, "step")
        );
        assert_eq!(
            true,
            is_non_secret_structural_or_enum_key(
                Some(&Category::Basic),
                "webhook_min_level"
            ) && is_non_secret_structural_or_enum_key(
                Some(&Category::Upstream),
                "discovery"
            ) && is_non_secret_structural_or_enum_key(
                Some(&Category::Location),
                "upstream"
            ) && is_non_secret_structural_or_enum_key(
                Some(&Category::Server),
                "tls_min_version"
            ) && is_non_secret_structural_or_enum_key(
                Some(&Category::Stream),
                "sni_routes"
            ) && is_non_secret_structural_or_enum_key(
                Some(&Category::Certificate),
                "dns_provider"
            )
        );
        assert_eq!(
            false,
            is_non_secret_structural_or_enum_key(
                Some(&Category::Basic),
                "name"
            ) || is_non_secret_structural_or_enum_key(
                Some(&Category::Upstream),
                "sni"
            ) || is_non_secret_structural_or_enum_key(
                Some(&Category::Location),
                "host"
            )
        );

        let (_name_f, name_ref) = file_reference("api");
        let (_lvl_f, lvl_ref) = file_reference("info");
        let (_disc_f, disc_ref) = file_reference("dns");
        let (_proto_f, proto_ref) = file_reference("udp");
        let (_sni_f, sni_ref) = file_reference("internal-sni.secret");
        let (_key_f, key_ref) = file_reference("key-secret-xyz");

        let build = |sni_r: &str| {
            PingapTomlConfig::from_toml(&format!(
                r#"
[basic]
name = "{name_ref}"
webhook_min_level = "{lvl_ref}"

[upstreams.api]
addrs = ["localhost:9001"]
discovery = "{disc_ref}"
sni = "{sni_r}"

[locations.api]
upstream = "api"
host = "dns"
remark = "info udp api"

[streams.gw]
addr = "127.0.0.1:15353"
protocol = "{proto_ref}"
upstream = "api"

[plugins.auth]
category = "key_auth"
header = "X-Api-Key"
keys = ["{key_ref}"]
"#
            ))
            .unwrap()
            .to_running_config(MissingReference::Refuse)
            .unwrap()
        };

        let mut running = build(&sni_ref);
        assert_eq!(
            HashSet::from([
                "api".to_string(),
                "internal-sni.secret".to_string(),
                "key-secret-xyz".to_string(),
            ]),
            running.referenced
        );
        assert_eq!(
            Some(&HashSet::from(["api".to_string()])),
            running
                .referenced_entries
                .get(&(Category::Basic, String::new()))
        );
        assert_eq!(
            Some(&HashSet::from(["internal-sni.secret".to_string()])),
            running
                .referenced_entries
                .get(&(Category::Upstream, "api".to_string()))
        );
        assert_eq!(
            Some(&HashSet::from(["key-secret-xyz".to_string()])),
            running
                .referenced_entries
                .get(&(Category::Plugin, "auth".to_string()))
        );

        let masked = crate::mask_pingap_config(&running);
        assert_eq!(
            true,
            masked
                .basic
                .name
                .as_deref()
                .is_some_and(|v| v.starts_with("crc32:"))
        );
        assert_eq!(Some("info"), masked.basic.webhook_min_level.as_deref());
        assert_eq!(Some("dns"), masked.upstreams["api"].discovery.as_deref());
        assert_eq!(
            true,
            masked.upstreams["api"]
                .sni
                .as_deref()
                .is_some_and(|v| v.starts_with("crc32:"))
        );
        assert_eq!(Some("api"), masked.locations["api"].upstream.as_deref());
        assert_eq!(Some("dns"), masked.locations["api"].host.as_deref());
        assert_eq!(
            Some("info udp api"),
            masked.locations["api"].remark.as_deref()
        );
        assert_eq!(Some("udp"), masked.streams["gw"].protocol.as_deref());

        let (_sni2_f, sni2_ref) = file_reference("internal-sni-2.secret");
        let other = build(&sni2_ref);
        let diff_text = running.diff(&other).1.join("\n");
        assert_eq!(false, diff_text.contains("internal-sni.secret"));
        assert_eq!(false, diff_text.contains("internal-sni-2.secret"));
        assert_eq!(false, diff_text.contains("[MODIFIED] location:api"));

        // Changing basic.name to literal "gw" prunes "api" completely without
        // leaking it into unscoped masking of locations.api.
        running.basic.name = Some("gw".to_string());
        running.prune_referenced();
        assert_eq!(false, running.referenced.contains("api"));
        assert_eq!(
            None,
            running
                .referenced_entries
                .get(&(Category::Basic, String::new()))
        );
        let after_prune = crate::mask_pingap_config(&running);
        assert_eq!(
            Some("info udp api"),
            after_prune.locations["api"].remark.as_deref()
        );
    }
}
