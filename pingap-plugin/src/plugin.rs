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

use super::{Error, get_str_conf};
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use pingap_config::PluginConf;
use pingap_core::Plugin;
use std::cell::RefCell;
use std::sync::Arc;
use std::sync::LazyLock;

thread_local! {
    static CURRENT_PLUGIN_NAME: RefCell<Option<String>> =
        const { RefCell::new(None) };
}

pub(crate) fn current_plugin_name() -> Option<String> {
    CURRENT_PLUGIN_NAME.with_borrow(Clone::clone)
}

type Result<T, E = Error> = std::result::Result<T, E>;

type NewPlugin = dyn Fn(&PluginConf) -> Result<Arc<dyn Plugin>> + Send + Sync;

/// Plugin factory for managing plugin creation and registration
pub struct PluginFactory {
    plugins: DashMap<String, Arc<NewPlugin>>,
}

impl PluginFactory {
    pub fn new() -> Self {
        Self {
            plugins: DashMap::new(),
        }
    }

    pub fn supported_plugins(&self) -> Vec<String> {
        let mut plugins = self
            .plugins
            .iter()
            .map(|item| item.key().clone())
            .collect::<Vec<String>>();
        plugins.sort();
        plugins
    }

    /// Register a new plugin creator function.
    ///
    /// A category that is empty, or already in the factory, is an error and
    /// the creator already there is left as it is. Register before the first
    /// [`Self::create`] of that category.
    pub fn register<F>(&self, category: &str, creator: F) -> Result<()>
    where
        F: Fn(&PluginConf) -> Result<Arc<dyn Plugin>> + Send + Sync + 'static,
    {
        if category.is_empty() {
            return Err(Error::Invalid {
                category: "unknown".to_string(),
                message: "category is empty".to_string(),
            });
        }
        // `entry` holds the shard, so two registrations of one new name
        // cannot both pass and the second insert over the first.
        match self.plugins.entry(category.to_string()) {
            Entry::Occupied(_) => Err(Error::Invalid {
                category: category.to_string(),
                message: "category is already registered".to_string(),
            }),
            Entry::Vacant(slot) => {
                slot.insert(Arc::new(creator));
                Ok(())
            },
        }
    }

    /// Create a new plugin instance by name
    pub fn create(&self, conf: &PluginConf) -> Result<Arc<dyn Plugin>> {
        let category = get_str_conf(conf, "category");
        if category.is_empty() {
            return Err(Error::NotFound {
                category: "unknown".to_string(),
            });
        }

        let creator = self
            .plugins
            .get(&category)
            .map(|creator| creator.value().clone())
            .ok_or(Error::NotFound {
                category: category.to_string(),
            })?;
        crate::build_plugin(&category, || creator(conf))
    }

    /// Creates a configured plugin instance while associating `name` with the
    /// active construction scope (used for stable cluster quota bucket IDs).
    pub fn create_named(
        &self,
        name: &str,
        conf: &PluginConf,
    ) -> Result<Arc<dyn Plugin>> {
        struct Restore(Option<String>);
        impl Drop for Restore {
            fn drop(&mut self) {
                CURRENT_PLUGIN_NAME.set(self.0.take());
            }
        }
        let _restore =
            Restore(CURRENT_PLUGIN_NAME.replace(Some(name.to_string())));
        self.create(conf)
    }
}

impl Default for PluginFactory {
    fn default() -> Self {
        Self::new()
    }
}

static PLUGIN_FACTORY: LazyLock<PluginFactory> = LazyLock::new(|| {
    let factory = PluginFactory::new();
    crate::register_builtin_plugins(&factory);
    factory
});

/// The factory the plugins are created by, with every plugin of this crate
/// in it from the first time it is asked for. Plugins from elsewhere
/// (`image_optim`, the ones of the `pingap` binary) are added by who has
/// them, before the factory is asked to create one.
pub fn get_plugin_factory() -> &'static PluginFactory {
    &PLUGIN_FACTORY
}

#[cfg(test)]
mod tests {
    use super::PluginFactory;
    use super::{Error, Result};
    use pingap_config::PluginConf;
    use pingap_core::Plugin;
    use pretty_assertions::assert_eq;
    use std::sync::Arc;

    fn failing(
        message: &'static str,
    ) -> impl Fn(&PluginConf) -> Result<Arc<dyn Plugin>> + Send + Sync {
        move |_conf| {
            Err(Error::Invalid {
                category: "probe".to_string(),
                message: message.to_string(),
            })
        }
    }

    /// A second registration does not replace the creator. The factory
    /// here is a new one: the process-wide factory is what the other tests
    /// list, and an extra name there would change that list.
    #[test]
    fn test_register_refuses_an_empty_or_taken_category() {
        let factory = PluginFactory::new();
        match factory.register("", failing("empty")) {
            Ok(()) => panic!("an empty category is not a plugin"),
            Err(err) => assert_eq!(
                "Plugin unknown invalid, message: category is empty",
                err.to_string()
            ),
        }
        match factory.register("probe", failing("first")) {
            Ok(()) => {},
            Err(err) => panic!("a new category registers: {err}"),
        }
        match factory.register("probe", failing("second")) {
            Ok(()) => panic!("a category is registered once"),
            Err(err) => assert_eq!(
                "Plugin probe invalid, message: category is already registered",
                err.to_string()
            ),
        }
        let mut conf = PluginConf::new();
        conf.insert(
            "category".to_string(),
            toml::Value::String("probe".to_string()),
        );
        match factory.create(&conf) {
            Ok(_) => panic!("the first creator fails on purpose"),
            Err(err) => assert_eq!(
                "Plugin probe invalid, message: first",
                err.to_string()
            ),
        }
        match factory.create_named("my_probe", &conf) {
            Ok(_) => panic!("named create delegates cleanly"),
            Err(err) => assert_eq!(
                "Plugin probe invalid, message: first",
                err.to_string()
            ),
        }
        assert_eq!(None, super::current_plugin_name());
    }

    #[test]
    fn test_factory_default_supported_sorted_and_missing_errors() {
        let factory = PluginFactory::default();
        assert_eq!(Vec::<String>::new(), factory.supported_plugins());

        factory.register("z_plugin", failing("z")).unwrap();
        factory.register("a_plugin", failing("a")).unwrap();
        assert_eq!(
            vec!["a_plugin".to_string(), "z_plugin".to_string()],
            factory.supported_plugins()
        );

        let missing_category = PluginConf::new();
        assert_eq!(
            "Plugin unknown not found",
            factory.create(&missing_category).err().unwrap().to_string()
        );

        let mut unknown_category = PluginConf::new();
        unknown_category.insert(
            "category".to_string(),
            toml::Value::String("does_not_exist".to_string()),
        );
        assert_eq!(
            "Plugin does_not_exist not found",
            factory.create(&unknown_category).err().unwrap().to_string()
        );
    }
}
