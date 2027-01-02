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

use super::Result;
use crate::PingapConfig;
use crate::common::convert_running_config;
use crate::convert_toml_config;
use crate::reference::MissingReference;
use crate::{Category, Error};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use toml::{Value, map::Map};

pub fn format_category(category: &Category) -> &str {
    match category {
        Category::Basic => "basic",
        Category::Server => "servers",
        Category::Stream => "streams",
        Category::Location => "locations",
        Category::Upstream => "upstreams",
        Category::Plugin => "plugins",
        Category::Certificate => "certificates",
        Category::Storage => "storages",
    }
}

pub(super) fn to_string_pretty<T>(value: &T) -> Result<String>
where
    T: serde::ser::Serialize + ?Sized,
{
    toml::to_string_pretty(value).map_err(|e| Error::Ser { source: e })
}

/// Serializes `value` as the one table `key` of a document, by reference:
/// `[key]` / `[key.name]` sections without first cloning the value into a
/// `toml::Value` wrapper.
fn wrap_toml<T>(key: &str, value: &T) -> Result<String>
where
    T: serde::ser::Serialize + ?Sized,
{
    to_string_pretty(&BTreeMap::from([(key, value)]))
}

#[derive(Deserialize, Debug, Serialize, Clone, Default)]
pub struct PingapTomlConfig {
    pub basic: Option<Value>,
    pub servers: Option<Map<String, Value>>,
    pub streams: Option<Map<String, Value>>,
    pub upstreams: Option<Map<String, Value>>,
    pub locations: Option<Map<String, Value>>,
    pub plugins: Option<Map<String, Value>>,
    pub certificates: Option<Map<String, Value>>,
    pub storages: Option<Map<String, Value>>,
    /// What the document has at its top level besides the sections above.
    /// Kept so that it can be reported ([`PingapTomlConfig::unknown_keys`]);
    /// it is not written back.
    #[serde(flatten, skip_serializing)]
    pub unknown: Map<String, Value>,
}

/// The document holding just `value` as `[category]` (basic) or
/// `[category.name]` (everything else).
pub(super) fn format_item_toml_config(
    value: &Value,
    category: &Category,
    name: &str,
) -> Result<String> {
    let key = format_category(category);
    if name.is_empty() {
        return wrap_toml(key, value);
    }
    wrap_toml(key, &BTreeMap::from([(name, value)]))
}

impl PingapTomlConfig {
    /// Parses a whole configuration document.
    pub fn from_toml(data: &str) -> Result<Self> {
        toml::from_str(data).map_err(|e| Error::De { source: e })
    }
    /// The loose form of a resolved configuration: what `--sync` writes to
    /// another storage and what a validation round trip reads back. Goes
    /// through `toml::Value`, not through text.
    pub fn from_pingap_config(config: &PingapConfig) -> Result<Self> {
        Value::try_from(config)
            .map_err(|e| Error::Ser { source: e })?
            .try_into()
            .map_err(|e| Error::De { source: e })
    }
    pub fn to_toml(&self) -> Result<String> {
        to_string_pretty(self)
    }
    /// The configuration as it is written, its includes replaced by what
    /// they name or left in place. A `$ENV:` or `$FILE:` reference stays
    /// the text it is: this is what the admin shows and stores, and what
    /// is printed or copied elsewhere.
    pub fn to_pingap_config(
        &self,
        replace_include: bool,
    ) -> Result<PingapConfig> {
        convert_toml_config(self, replace_include)
    }
    /// The configuration to run with: includes replaced, and then every
    /// value written `$ENV:NAME` or `$FILE:/path` replaced by what it
    /// names. `missing` says what a reference that names nothing here is:
    /// an error where the configuration is to run, left as it is on a
    /// node that only stores it.
    ///
    /// Reads files; not for a thread that serves requests.
    pub fn to_running_config(
        &self,
        missing: MissingReference,
    ) -> Result<PingapConfig> {
        convert_running_config(self, missing)
    }
    /// A hash of what the files named by the `$FILE:` references of this
    /// document hold now, `0` when it names none. The document itself
    /// stays the same when such a file changes, so whoever goes by the
    /// document to tell whether there is something to reload looks at this
    /// too.
    ///
    /// Reads those files; not for a thread that serves requests.
    pub fn referenced_files_hash(&self) -> u64 {
        // What a storage holds is a fragment that ends up in the entries
        // including it, its references with it.
        let fragments: Vec<Value> = self
            .storages
            .iter()
            .flatten()
            .filter_map(|(_, storage)| storage.get("value")?.as_str())
            .filter_map(|value| toml::from_str::<Value>(value).ok())
            .collect();
        let sections = [
            &self.servers,
            &self.streams,
            &self.upstreams,
            &self.locations,
            &self.plugins,
            &self.certificates,
        ];
        crate::reference::files_hash(
            self.basic
                .iter()
                .chain(sections.into_iter().flatten().flat_map(Map::values))
                .chain(fragments.iter()),
        )
    }

    /// The entries this document has, as `category.name` (`basic` for
    /// the basic settings): all of them, the ones of `category`, or the
    /// one entry `name` of it.
    pub(super) fn entry_names(
        &self,
        category: Option<&Category>,
        name: Option<&str>,
    ) -> Vec<String> {
        let wanted = |of: &Category| category.is_none_or(|c| c == of);
        let mut names = vec![];
        if wanted(&Category::Basic) && self.basic.is_some() {
            names.push(format_category(&Category::Basic).to_string());
        }
        for (of, entries) in [
            (Category::Server, &self.servers),
            (Category::Stream, &self.streams),
            (Category::Location, &self.locations),
            (Category::Upstream, &self.upstreams),
            (Category::Plugin, &self.plugins),
            (Category::Certificate, &self.certificates),
            (Category::Storage, &self.storages),
        ] {
            if !wanted(&of) {
                continue;
            }
            let section = format_category(&of);
            for entry in entries.iter().flat_map(|entries| entries.keys()) {
                if name.is_none_or(|name| name == entry) {
                    names.push(format!("{section}.{entry}"));
                }
            }
        }
        names
    }

    pub fn get_toml(&self, category: &Category, name: &str) -> Result<String> {
        match self.get(category, name) {
            Some(value) => format_item_toml_config(value, category, name),
            None => Ok(String::new()),
        }
    }
    pub fn get_category_toml(&self, category: &Category) -> Result<String> {
        let key = format_category(category);
        fn wrap<T: Serialize>(key: &str, value: Option<&T>) -> Result<String> {
            match value {
                Some(value) => wrap_toml(key, value),
                None => Ok(String::new()),
            }
        }
        match category {
            Category::Basic => wrap(key, self.basic.as_ref()),
            Category::Server => wrap(key, self.servers.as_ref()),
            Category::Stream => wrap(key, self.streams.as_ref()),
            Category::Location => wrap(key, self.locations.as_ref()),
            Category::Upstream => wrap(key, self.upstreams.as_ref()),
            Category::Plugin => wrap(key, self.plugins.as_ref()),
            Category::Certificate => wrap(key, self.certificates.as_ref()),
            Category::Storage => wrap(key, self.storages.as_ref()),
        }
    }
    pub fn update(&mut self, category: &Category, name: &str, value: Value) {
        let name = name.to_string();
        match category {
            Category::Basic => {
                self.basic = Some(value);
            },
            Category::Server => {
                self.servers.get_or_insert_default().insert(name, value);
            },
            Category::Stream => {
                self.streams.get_or_insert_default().insert(name, value);
            },
            Category::Location => {
                self.locations.get_or_insert_default().insert(name, value);
            },
            Category::Upstream => {
                self.upstreams.get_or_insert_default().insert(name, value);
            },
            Category::Plugin => {
                self.plugins.get_or_insert_default().insert(name, value);
            },
            Category::Certificate => {
                self.certificates
                    .get_or_insert_default()
                    .insert(name, value);
            },
            Category::Storage => {
                self.storages.get_or_insert_default().insert(name, value);
            },
        };
    }
    /// The entry that names the storage `name` in its `includes`, as its
    /// kind and its own name.
    pub fn including(&self, name: &str) -> Option<(&'static str, &str)> {
        [
            ("upstream", &self.upstreams),
            ("location", &self.locations),
            ("server", &self.servers),
            ("stream", &self.streams),
        ]
        .into_iter()
        .find_map(|(kind, section)| {
            let (by, _) = section.iter().flatten().find(|(_, entry)| {
                entry
                    .get("includes")
                    .and_then(|list| list.as_array())
                    .is_some_and(|list| {
                        list.iter().any(|item| item.as_str() == Some(name))
                    })
            })?;
            Some((kind, by.as_str()))
        })
    }
    pub fn get(&self, category: &Category, name: &str) -> Option<&Value> {
        let section = match category {
            Category::Basic => return self.basic.as_ref(),
            Category::Server => &self.servers,
            Category::Stream => &self.streams,
            Category::Location => &self.locations,
            Category::Upstream => &self.upstreams,
            Category::Plugin => &self.plugins,
            Category::Certificate => &self.certificates,
            Category::Storage => &self.storages,
        };
        section.as_ref()?.get(name)
    }

    pub fn is_empty(&self) -> bool {
        self.basic.is_none()
            && self.servers.as_ref().is_none_or(Map::is_empty)
            && self.streams.as_ref().is_none_or(Map::is_empty)
            && self.upstreams.as_ref().is_none_or(Map::is_empty)
            && self.locations.as_ref().is_none_or(Map::is_empty)
            && self.plugins.as_ref().is_none_or(Map::is_empty)
            && self.certificates.as_ref().is_none_or(Map::is_empty)
            && self.storages.as_ref().is_none_or(Map::is_empty)
    }
    pub fn delete(&mut self, category: &Category, name: &str) {
        match category {
            Category::Basic => self.basic = None,
            Category::Server => {
                self.servers.get_or_insert_default().remove(name);
            },
            Category::Stream => {
                self.streams.get_or_insert_default().remove(name);
            },
            Category::Location => {
                self.locations.get_or_insert_default().remove(name);
            },
            Category::Upstream => {
                self.upstreams.get_or_insert_default().remove(name);
            },
            Category::Plugin => {
                self.plugins.get_or_insert_default().remove(name);
            },
            Category::Certificate => {
                self.certificates.get_or_insert_default().remove(name);
            },
            Category::Storage => {
                self.storages.get_or_insert_default().remove(name);
            },
        };
    }
}
