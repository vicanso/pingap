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

use super::Error;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use pingap_config::PluginConf;
use pingap_core::{
    ClusterQuotaRegistry, CredentialPoolMetricsSource, ExactRate, Plugin,
    StagedClusterQuota, StagedCredentialPoolMetrics,
};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Duration;

type Result<T, E = Error> = std::result::Result<T, E>;

type NewPlugin = dyn Fn(&PluginConf) -> Result<Arc<dyn Plugin>> + Send + Sync;
type NewPluginWithCtx = dyn Fn(&PluginConf, &PluginBuildCtx) -> Result<Arc<dyn Plugin>>
    + Send
    + Sync;

#[derive(Clone)]
enum PluginCreator {
    Stateless(Arc<NewPlugin>),
    Contextual(Arc<NewPluginWithCtx>),
}

/// Uncommitted registration side effects collected while constructing one or more
/// plugins under a live [`PluginBuildCtx`].
///
/// Dropping this value without calling [`Self::commit`] discards all queued
/// `Cluster Quota Sync` and `Credential Pool` registrations cleanly.
#[must_use = "staged plugin side effects are discarded unless committed"]
#[derive(Default)]
pub struct PluginEffects {
    quotas: Vec<StagedClusterQuota>,
    credential_pool_metrics: Vec<StagedCredentialPoolMetrics>,
}

impl PluginEffects {
    /// Returns whether no side effects are queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.quotas.is_empty() && self.credential_pool_metrics.is_empty()
    }

    /// Merges another plugin's uncommitted effects into this batch.
    pub fn merge(&mut self, other: Self) {
        self.quotas.extend(other.quotas);
        self.credential_pool_metrics
            .extend(other.credential_pool_metrics);
    }

    /// Atomically publishes all queued `Cluster Quota Sync` buckets and
    /// `Credential Pool` metrics registrations.
    pub fn commit(self) {
        for quota in self.quotas {
            quota.commit();
        }
        for metrics in self.credential_pool_metrics {
            metrics.commit();
        }
    }
}

/// Validated plugin instance paired with its uncommitted side effects.
#[must_use = "call .commit() to activate staged plugin side effects"]
pub struct StagedPlugin {
    plugin: Arc<dyn Plugin>,
    effects: PluginEffects,
}

impl StagedPlugin {
    /// Returns a reference to the built plugin instance.
    #[must_use]
    pub fn plugin(&self) -> &Arc<dyn Plugin> {
        &self.plugin
    }

    /// Unpacks the built plugin and its staged side-effect batch so multi-plugin
    /// reloads can commit all effects together under lock.
    pub fn into_parts(self) -> (Arc<dyn Plugin>, PluginEffects) {
        (self.plugin, self.effects)
    }

    /// Drops staged side effects without publishing them and returns the built
    /// plugin instance (used for `--test` and pre-flight dry runs).
    #[must_use]
    pub fn discard_effects(self) -> Arc<dyn Plugin> {
        drop(self.effects);
        self.plugin
    }

    /// Commits staged side effects and returns the ready plugin instance.
    pub fn commit(self) -> Arc<dyn Plugin> {
        self.effects.commit();
        self.plugin
    }
}

/// Explicit construction context passed to stateful plugins (`limit`,
/// `token_quota`, `credential_pool`) and `ProxyRuntime`.
pub struct PluginBuildCtx {
    plugin_name: Option<Arc<str>>,
    dry_run: bool,
    cluster_quota_registry: Arc<ClusterQuotaRegistry>,
    effects: Mutex<PluginEffects>,
}

impl Default for PluginBuildCtx {
    fn default() -> Self {
        Self::standalone()
    }
}

impl PluginBuildCtx {
    /// Standalone context reading `pingap_cache::is_dry_run()` and targeting
    /// [`pingap_core::global_cluster_quota_registry`].
    #[must_use]
    pub fn standalone() -> Self {
        Self {
            plugin_name: None,
            dry_run: pingap_cache::is_dry_run(),
            cluster_quota_registry: pingap_core::global_cluster_quota_registry(
            ),
            effects: Mutex::new(PluginEffects::default()),
        }
    }

    /// Live runtime context bound to an explicit `ProxyRuntime` quota registry.
    #[must_use]
    pub fn live(
        plugin_name: impl Into<Arc<str>>,
        cluster_quota_registry: Arc<ClusterQuotaRegistry>,
    ) -> Self {
        Self {
            plugin_name: Some(plugin_name.into()),
            dry_run: false,
            cluster_quota_registry,
            effects: Mutex::new(PluginEffects::default()),
        }
    }

    /// Side-effect-free validation context (`--test`, pre-flight reload checks).
    #[must_use]
    pub fn dry_run(
        plugin_name: impl Into<Arc<str>>,
        cluster_quota_registry: Arc<ClusterQuotaRegistry>,
    ) -> Self {
        Self {
            plugin_name: Some(plugin_name.into()),
            dry_run: true,
            cluster_quota_registry,
            effects: Mutex::new(PluginEffects::default()),
        }
    }

    /// Sets the configured plugin name on this build context.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<Arc<str>>) -> Self {
        self.plugin_name = Some(name.into());
        self
    }

    /// Overrides whether this build runs without persisting side effects.
    #[must_use]
    pub fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }

    /// Binds an explicit [`ClusterQuotaRegistry`] instance to this build.
    #[must_use]
    pub fn with_cluster_quota_registry(
        mut self,
        registry: Arc<ClusterQuotaRegistry>,
    ) -> Self {
        self.cluster_quota_registry = registry;
        self
    }

    /// Configured plugin instance name, when built via a named entry.
    #[must_use]
    pub fn plugin_name(&self) -> Option<&str> {
        self.plugin_name.as_deref()
    }

    /// Whether side effects are suppressed for this build.
    #[must_use]
    pub fn is_dry_run(&self) -> bool {
        self.dry_run
    }

    /// Returns the target [`ClusterQuotaRegistry`] associated with this context.
    #[must_use]
    pub fn cluster_quota_registry(&self) -> &Arc<ClusterQuotaRegistry> {
        &self.cluster_quota_registry
    }

    /// Returns `<name>` when named, or `<category>:<hash_value>` when unnamed.
    #[must_use]
    pub fn instance_id(&self, category: &str, hash_value: &str) -> String {
        self.plugin_name()
            .map_or_else(|| format!("{category}:{hash_value}"), str::to_string)
    }

    /// Returns `<category>:<name>` when named, or `<category>:<hash_value>` when unnamed.
    #[must_use]
    pub fn quota_bucket_id(&self, category: &str, hash_value: &str) -> String {
        self.plugin_name().map_or_else(
            || format!("{category}:{hash_value}"),
            |name| format!("{category}:{name}"),
        )
    }

    /// Builds or reuses a clustered [`ExactRate`] tracker, queuing any live
    /// registry attachment / `sync_interval` mutation until commit.
    #[must_use]
    pub fn stage_cluster_exact_rate(
        &self,
        category: &str,
        hash_value: &str,
        max_keys: usize,
        interval: Duration,
        enabled: bool,
        sync_interval: Duration,
    ) -> Arc<ExactRate> {
        if !enabled {
            return Arc::new(ExactRate::new(max_keys, interval));
        }
        let bucket = self.quota_bucket_id(category, hash_value);
        if self.dry_run {
            return Arc::new(ExactRate::new_clustered(
                max_keys, interval, bucket,
            ));
        }
        let (rate, staged) = self.cluster_quota_registry.stage(
            bucket,
            sync_interval,
            max_keys,
            interval,
        );
        self.effects
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .quotas
            .push(staged);
        rate
    }

    /// Queues `Credential Pool` health metrics registration unless `dry_run`.
    pub fn stage_credential_pool_metrics(
        &self,
        pool_id: impl Into<String>,
        source: Weak<dyn CredentialPoolMetricsSource>,
    ) {
        if self.dry_run {
            return;
        }
        let staged =
            pingap_core::stage_credential_pool_metrics(pool_id, source);
        self.effects
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .credential_pool_metrics
            .push(staged);
    }

    /// Extracts all queued side effects accumulated during plugin construction.
    pub fn into_effects(self) -> PluginEffects {
        self.effects.into_inner().unwrap_or_else(|e| e.into_inner())
    }
}

/// Plugin factory for managing plugin creation and registration
pub struct PluginFactory {
    plugins: DashMap<String, PluginCreator>,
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

    fn insert_creator(
        &self,
        category: &str,
        creator: PluginCreator,
    ) -> Result<()> {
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
                slot.insert(creator);
                Ok(())
            },
        }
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
        self.insert_creator(
            category,
            PluginCreator::Stateless(Arc::new(creator)),
        )
    }

    /// Register a new contextual plugin creator function receiving an explicit
    /// [`PluginBuildCtx`].
    pub fn register_with_ctx<F>(&self, category: &str, creator: F) -> Result<()>
    where
        F: Fn(&PluginConf, &PluginBuildCtx) -> Result<Arc<dyn Plugin>>
            + Send
            + Sync
            + 'static,
    {
        self.insert_creator(
            category,
            PluginCreator::Contextual(Arc::new(creator)),
        )
    }

    /// Builds one configured plugin under `ctx` without committing any staged
    /// side effects yet.
    ///
    /// Constructor errors or `WRONG_TYPES` mismatches fail before returning
    /// `Ok(StagedPlugin)`, dropping staged effects uncommitted.
    pub fn build_staged(
        &self,
        conf: &PluginConf,
        ctx: PluginBuildCtx,
    ) -> Result<StagedPlugin> {
        let category = conf
            .get("category")
            .and_then(toml::Value::as_str)
            .unwrap_or_default()
            .to_string();
        if category.is_empty() {
            return Err(Error::NotFound {
                category: "unknown".to_string(),
            });
        }

        let creator = self
            .plugins
            .get(&category)
            .map(|creator| creator.value().clone())
            .ok_or_else(|| Error::NotFound {
                category: category.clone(),
            })?;

        let run_build = || {
            crate::build_plugin(&category, || match &creator {
                PluginCreator::Stateless(f) => f(conf),
                PluginCreator::Contextual(f) => f(conf, &ctx),
            })
        };
        let plugin = if ctx.is_dry_run() {
            pingap_cache::dry_run(run_build)?
        } else {
            run_build()?
        };
        let effects = if ctx.is_dry_run() {
            PluginEffects::default()
        } else {
            ctx.into_effects()
        };
        Ok(StagedPlugin { plugin, effects })
    }

    /// Builds a plugin with an explicit [`PluginBuildCtx`] and commits any staged
    /// side effects on success.
    pub fn create_with_ctx(
        &self,
        conf: &PluginConf,
        ctx: PluginBuildCtx,
    ) -> Result<Arc<dyn Plugin>> {
        self.build_staged(conf, ctx).map(StagedPlugin::commit)
    }

    /// Create a new plugin instance by name
    pub fn create(&self, conf: &PluginConf) -> Result<Arc<dyn Plugin>> {
        self.create_with_ctx(conf, PluginBuildCtx::standalone())
    }

    /// Creates a configured plugin instance while associating `name` with the
    /// active construction scope (used for stable cluster quota bucket IDs).
    pub fn create_named(
        &self,
        name: &str,
        conf: &PluginConf,
    ) -> Result<Arc<dyn Plugin>> {
        self.create_with_ctx(conf, PluginBuildCtx::standalone().with_name(name))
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
    use super::{Error, PluginBuildCtx, Result};
    use pingap_config::PluginConf;
    use pingap_core::{ClusterQuotaRegistry, Plugin};
    use pretty_assertions::assert_eq;
    use std::sync::Arc;
    use std::time::Duration;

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

    #[test]
    fn test_staged_build_rolls_back_side_effects_on_wrong_types() {
        struct ProbePlugin {
            key: String,
            _rate: Arc<pingap_core::ExactRate>,
        }
        impl Plugin for ProbePlugin {
            fn config_key(&self) -> std::borrow::Cow<'_, str> {
                std::borrow::Cow::Borrowed(&self.key)
            }
        }

        let factory = PluginFactory::new();
        factory
            .register_with_ctx("stateful_probe", |conf, ctx| {
                let rate = ctx.stage_cluster_exact_rate(
                    "stateful_probe",
                    "hash",
                    100,
                    Duration::from_secs(60),
                    true,
                    Duration::from_millis(50),
                );
                let _flag = crate::get_bool_conf(conf, "enabled");
                Ok(Arc::new(ProbePlugin {
                    key: "k".to_string(),
                    _rate: rate,
                }))
            })
            .unwrap();

        let reg = Arc::new(ClusterQuotaRegistry::new());
        let bad_conf: PluginConf =
            toml::from_str("category = \"stateful_probe\"\nenabled = \"yes\"")
                .unwrap();
        let err = factory
            .build_staged(
                &bad_conf,
                PluginBuildCtx::live("probe_one", reg.clone()),
            )
            .err()
            .unwrap();
        assert_eq!(
            true,
            err.to_string().contains("enabled must be true or false")
        );
        assert_eq!(0, reg.active_buckets());

        let good_conf: PluginConf =
            toml::from_str("category = \"stateful_probe\"\nenabled = true")
                .unwrap();
        let staged = factory
            .build_staged(
                &good_conf,
                PluginBuildCtx::live("probe_one", reg.clone()),
            )
            .unwrap();
        assert_eq!(0, reg.active_buckets());
        let plugin = staged.commit();
        assert_eq!(1, reg.active_buckets());
        drop(plugin);
        assert_eq!(0, reg.active_buckets());
    }
}
