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

use super::{PingapTomlConfig, Result};
use crate::storage::ConfigSnapshot;
use crate::{
    Category, ConflictDetail, EntryCondition, Error, entry_digest_from_toml,
};
use toml::{Value, map::Map};

/// A look at a change before it is stored: the configuration the storage
/// holds, and the one it would hold with the change. An error refuses the
/// change, and is what the caller of [`ConfigManager::update_checked`]
/// gets.
///
/// A plain function, so that it can be handed to the blocking pool: a
/// check that builds what the configuration describes resolves names and
/// reads files, which is not work for the thread that serves requests.
pub type ChangeCheck = fn(&PingapTomlConfig, &PingapTomlConfig) -> Result<()>;

pub(super) fn entry_conflict_error(
    stored: &PingapTomlConfig,
    category: &Category,
    name: &str,
    condition: &EntryCondition,
) -> Error {
    let raw = stored.get(category, name);
    Error::Conflict {
        detail: Box::new(ConflictDetail {
            category: category.clone(),
            name: name.to_string(),
            expected_digest: condition.expected_label(),
            current_digest: entry_digest_from_toml(category, raw),
            current_value: raw.cloned(),
        }),
    }
}

/// Verifies an entry-level optimistic-concurrency precondition against a loaded
/// TOML document, returning [`Error::Conflict`] with current entry state when
/// unmet.
pub fn check_entry_condition(
    stored: &PingapTomlConfig,
    category: &Category,
    name: &str,
    condition: &EntryCondition,
) -> Result<()> {
    let raw = stored.get(category, name);
    let current_digest = entry_digest_from_toml(category, raw);
    if !condition.matches(category, current_digest.as_deref(), raw.is_some()) {
        return Err(Error::Conflict {
            detail: Box::new(ConflictDetail {
                category: category.clone(),
                name: name.to_string(),
                expected_digest: condition.expected_label(),
                current_digest,
                current_value: raw.cloned(),
            }),
        });
    }
    Ok(())
}

pub fn check_removable_in_doc(
    stored: &PingapTomlConfig,
    category: &Category,
    name: &str,
) -> Result<()> {
    if *category == Category::Storage
        && let Some((kind, by)) = stored.including(name)
    {
        return Err(Error::Invalid {
            message: format!("storage({name}) is in used by {kind}({by})"),
        });
    }
    let category = category.to_string();
    for replace_include in [true, false] {
        if let Ok(config) = stored.to_pingap_config(replace_include) {
            config.check_removable(&category, name)?;
        }
    }
    Ok(())
}

/// Runs `check` on the blocking pool and gives `candidate` back with its
/// answer. A check that panics refuses the change.
pub(super) async fn run_check(
    check: ChangeCheck,
    stored: PingapTomlConfig,
    candidate: PingapTomlConfig,
) -> Result<PingapTomlConfig> {
    tokio::task::spawn_blocking(move || {
        check(&stored, &candidate).map(|_| candidate)
    })
    .await
    .map_err(|e| Error::Invalid {
        message: format!("check of the config change failed: {e}"),
    })?
}

/// Identifies a single stored configuration item (or `[basic]` when `name` is empty).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryKey {
    pub category: Category,
    pub name: String,
}

/// Structural diff between a stored configuration document and a candidate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigDelta {
    pub added: Vec<EntryKey>,
    pub updated: Vec<EntryKey>,
    pub removed: Vec<EntryKey>,
    pub unchanged_count: usize,
    pub basic_changed: bool,
}

impl ConfigDelta {
    /// Returns `true` when zero entries were added, updated, or removed.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.updated.is_empty()
            && self.removed.is_empty()
    }
}

/// Metadata describing an automatic or manual snapshot captured on commit.
#[derive(Debug, Clone, Copy)]
pub struct SnapshotSpec<'a> {
    pub source: &'a str,
    pub remark: &'a str,
    pub dedup_auto: bool,
}

/// Options controlling a [`ConfigWriteTx::commit`] execution.
pub struct CommitOptions<'a> {
    pub conditions: &'a [(Category, String, EntryCondition)],
    pub pre_snapshot: Option<SnapshotSpec<'a>>,
    pub full_replacement: bool,
}

/// Result returned after committing a [`ConfigWriteTx`].
#[derive(Debug, Clone)]
pub struct CommitReceipt {
    pub changed: bool,
    pub basic_changed: bool,
    pub delta: ConfigDelta,
    pub snapshot: Option<ConfigSnapshot>,
}

pub(super) const SECTION_CATEGORIES: [Category; 7] = [
    Category::Server,
    Category::Stream,
    Category::Location,
    Category::Upstream,
    Category::Plugin,
    Category::Certificate,
    Category::Storage,
];

pub(super) fn section_map<'a>(
    doc: &'a PingapTomlConfig,
    category: &Category,
) -> Option<&'a Map<String, Value>> {
    match category {
        Category::Basic => None,
        Category::Server => doc.servers.as_ref(),
        Category::Stream => doc.streams.as_ref(),
        Category::Location => doc.locations.as_ref(),
        Category::Upstream => doc.upstreams.as_ref(),
        Category::Plugin => doc.plugins.as_ref(),
        Category::Certificate => doc.certificates.as_ref(),
        Category::Storage => doc.storages.as_ref(),
    }
}

fn diff_section(
    category: &Category,
    stored: Option<&Map<String, Value>>,
    candidate: Option<&Map<String, Value>>,
    delta: &mut ConfigDelta,
) {
    if let Some(cand_map) = candidate {
        for (name, cand_val) in cand_map {
            match stored.and_then(|m| m.get(name)) {
                None => delta.added.push(EntryKey {
                    category: category.clone(),
                    name: name.clone(),
                }),
                Some(st_val) if st_val != cand_val => {
                    delta.updated.push(EntryKey {
                        category: category.clone(),
                        name: name.clone(),
                    });
                },
                Some(_) => delta.unchanged_count += 1,
            }
        }
    }
    if let Some(st_map) = stored {
        for name in st_map.keys() {
            let kept = candidate.is_some_and(|m| m.contains_key(name));
            if !kept {
                delta.removed.push(EntryKey {
                    category: category.clone(),
                    name: name.clone(),
                });
            }
        }
    }
}

/// Computes an item-level structural delta between `stored` and `candidate`.
pub fn compute_toml_delta(
    stored: &PingapTomlConfig,
    candidate: &PingapTomlConfig,
) -> ConfigDelta {
    let mut delta = ConfigDelta::default();
    match (&stored.basic, &candidate.basic) {
        (None, Some(_)) => {
            delta.basic_changed = true;
            delta.added.push(EntryKey {
                category: Category::Basic,
                name: String::new(),
            });
        },
        (Some(a), Some(b)) if a != b => {
            delta.basic_changed = true;
            delta.updated.push(EntryKey {
                category: Category::Basic,
                name: String::new(),
            });
        },
        (Some(_), None) => {
            delta.basic_changed = true;
            delta.removed.push(EntryKey {
                category: Category::Basic,
                name: String::new(),
            });
        },
        (Some(_), Some(_)) => delta.unchanged_count += 1,
        (None, None) => {},
    }
    for cat in SECTION_CATEGORIES {
        diff_section(
            &cat,
            section_map(stored, &cat),
            section_map(candidate, &cat),
            &mut delta,
        );
    }
    delta
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    fn panicking_check(
        _stored: &PingapTomlConfig,
        _candidate: &PingapTomlConfig,
    ) -> Result<()> {
        panic!("boom in config check");
    }

    fn ok_check(
        _stored: &PingapTomlConfig,
        _candidate: &PingapTomlConfig,
    ) -> Result<()> {
        Ok(())
    }

    #[tokio::test]
    async fn test_run_check_panic_safety_does_not_poison() {
        let stored = PingapTomlConfig::from_toml(
            r#"
[basic]
name = "before"
"#,
        )
        .unwrap();
        let candidate = PingapTomlConfig::from_toml(
            r#"
[basic]
name = "after"
"#,
        )
        .unwrap();

        let err = run_check(panicking_check, stored.clone(), candidate.clone())
            .await
            .unwrap_err();
        match err {
            Error::Invalid { message } => {
                assert_eq!(
                    true,
                    message.contains("check of the config change failed")
                );
            },
            other => panic!("expected Error::Invalid, got {other:?}"),
        }

        // Subsequent checks and manager mutations must remain usable with no
        // mutex or runtime poisoning.
        let passed = run_check(ok_check, stored, candidate).await.unwrap();
        assert_eq!(
            Some("after"),
            passed
                .basic
                .as_ref()
                .and_then(|b| b.get("name"))
                .and_then(|v| v.as_str())
        );

        let mgr = super::super::new_memory_config_manager(
            "[basic]\nname = \"init\"\n",
            None,
        );
        let update_val: toml::Value =
            toml::from_str("name = \"panicked\"").unwrap();
        let update_err = mgr
            .update_checked(
                Category::Basic,
                "",
                &update_val,
                Some(panicking_check),
            )
            .await
            .unwrap_err();
        assert_eq!(
            true,
            update_err
                .to_string()
                .contains("check of the config change failed")
        );

        let next_val: toml::Value =
            toml::from_str("name = \"healthy-again\"").unwrap();
        mgr.update_checked(Category::Basic, "", &next_val, Some(ok_check))
            .await
            .unwrap();
        let loaded = mgr.load_all().await.unwrap();
        assert_eq!(
            Some("healthy-again"),
            loaded
                .basic
                .as_ref()
                .and_then(|b| b.get("name"))
                .and_then(|v| v.as_str())
        );
    }
}
