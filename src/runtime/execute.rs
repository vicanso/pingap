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

mod commit;
mod sync_poll;

use super::effects::{ProcessReloadEffects, ReloadEffects};
use super::plan::{
    HotReloadPlan, RuntimeCapabilities, effective_upstreams_for_config,
    same_serde_value, to_proxy_server_conf,
};
use super::stores::{
    CertificateStore, LocationStore, PluginStore, PreparedPlugins,
    PreparedStreams, ServerLocationsStore, StreamStore, UpstreamStore,
};
use arc_swap::ArcSwap;
use bytes::BytesMut;
use parking_lot::{Mutex, RwLock};
use pingap_certificate::{CertificateProvider, validate_tls_config};
use pingap_config::{
    ConfigManager, PingapConfig, UpstreamConf, new_memory_config_manager,
};
use pingap_core::PluginProvider;
use pingap_discovery::DockerLabelRoute;
use pingap_location::{LocationProvider, Locations};
use pingap_logger::LoggerReloadHandle;
use pingap_proxy::{
    AppContext, ListenerRegistry, PreparedServerRuntime, ServerLocations,
    ServerLocationsProvider, StreamContext,
};
use pingap_upstream::UpstreamProvider;
use pingora::server::configuration::ServerConf as PingoraServerConf;
use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Weak};
use sync_poll::ReloadLoopState;
use tokio::sync::mpsc::Sender;
#[cfg(test)]
use tracing::warn;

pub(super) static LOG_TARGET: &str = "main::runtime";
const MAX_PREPARE_COMMIT_RETRIES: usize = 3;

static PROCESS_DEFAULT_RUNTIME: RwLock<Weak<ProxyRuntime>> =
    RwLock::new(Weak::new());

thread_local! {
    static PLUGIN_BUILD_SCOPE: RefCell<Option<Weak<ProxyRuntime>>> =
        const { RefCell::new(None) };
}

struct PluginScopeGuard {
    previous: Option<Weak<ProxyRuntime>>,
}

impl Drop for PluginScopeGuard {
    fn drop(&mut self) {
        let prev = self.previous.take();
        PLUGIN_BUILD_SCOPE.with(|slot| {
            *slot.borrow_mut() = prev;
        });
    }
}

/// Reload strategy requested by callers of [`ProxyRuntime::sync_storage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReloadMode {
    /// Apply hot-reloadable changes only; report restart-only deltas via
    /// warning/webhook when `only_hot_reload` is enabled.
    HotReloadOnly,
    /// Apply hot-reloadable changes and trigger a graceful restart if non-hot
    /// differences remain and `only_hot_reload` is false.
    AutoRestart,
}

/// Outcome returned by [`ProxyRuntime::sync_storage`] and
/// [`ProxyRuntime::apply_docker_routes`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReloadOutcome {
    pub applied_diff: bool,
    pub applied_whole: bool,
    pub restart_requested: bool,
    pub left_for_restart: Vec<String>,
}

/// Summary of a periodic file-backed TLS/cert/upstream poll.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsFilesReloadReport {
    pub updated_certificates: Vec<String>,
    pub updated_servers: Vec<String>,
    pub updated_streams: Vec<String>,
    pub updated_upstreams: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Default)]
struct DockerOverlayState {
    static_base_config: Option<Arc<PingapConfig>>,
    routes: Vec<DockerLabelRoute>,
    base_version: u64,
    routes_version: u64,
}

#[derive(Clone, Copy)]
enum ReloadSource<'a> {
    Explicit(&'a PingapConfig),
    StaticWithDockerOverlay(&'a PingapConfig),
    DockerRoutesOverlay,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DockerOverlayToken {
    base_version: u64,
    routes_version: u64,
}

/// Owned runtime state container for one proxy instance: config manager, live
/// provider stores, listener registries, capabilities, and reload execution.
pub struct ProxyRuntime {
    config_manager: Arc<ConfigManager>,
    upstreams: Arc<UpstreamStore>,
    certificates: Arc<CertificateStore>,
    locations: Arc<LocationStore>,
    server_locations: Arc<ServerLocationsStore>,
    streams: Arc<StreamStore>,
    plugins: Arc<PluginStore>,
    listeners: ListenerRegistry,
    admin_addr: RwLock<Option<String>>,
    capabilities: RwLock<RuntimeCapabilities>,
    only_hot_reload: AtomicBool,
    // 0 = inherit crate::validate::strict_mode(), 1 = false, 2 = true (tests).
    strict_override: AtomicU8,
    effects: Arc<dyn ReloadEffects>,
    reload_state: Mutex<ReloadLoopState>,
    docker_state: Mutex<DockerOverlayState>,
}

struct PreparedSyncArtifacts {
    plugins: Option<PreparedPlugins>,
    locations: Option<(Locations, Vec<String>)>,
    server_locations: Option<(ServerLocations, Vec<String>)>,
    server_runtimes: Vec<PreparedServerRuntime>,
    streams: Option<PreparedStreams>,
}

pub(super) struct PreparedReload {
    snapshot: Arc<PingapConfig>,
    docker_token: Option<DockerOverlayToken>,
    effective_upstreams: std::collections::HashMap<String, UpstreamConf>,
    upstreams: Option<pingap_upstream::PreparedUpstreams>,
    plugins: Option<PreparedPlugins>,
    locations: Option<(Locations, Vec<String>)>,
    server_locations: Option<(ServerLocations, Vec<String>)>,
    server_runtimes: Vec<PreparedServerRuntime>,
    streams: Option<PreparedStreams>,
}

impl ProxyRuntime {
    /// Creates an isolated runtime backed by `config_manager` and production
    /// [`ProcessReloadEffects`].
    #[must_use]
    pub fn new(
        config_manager: Arc<ConfigManager>,
        logger: Option<(LoggerReloadHandle, Arc<ArcSwap<String>>)>,
        admin_addr: Option<String>,
        only_hot_reload: bool,
    ) -> Arc<Self> {
        Self::with_effects(
            config_manager,
            Arc::new(ProcessReloadEffects::new(logger)),
            admin_addr,
            only_hot_reload,
        )
    }

    /// Creates an isolated runtime backed by custom [`ReloadEffects`].
    #[must_use]
    pub(crate) fn with_effects(
        config_manager: Arc<ConfigManager>,
        effects: Arc<dyn ReloadEffects>,
        admin_addr: Option<String>,
        only_hot_reload: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            config_manager,
            upstreams: Arc::new(UpstreamStore::new()),
            certificates: Arc::new(CertificateStore::new()),
            locations: Arc::new(LocationStore::new()),
            server_locations: Arc::new(ServerLocationsStore::new()),
            streams: Arc::new(StreamStore::new()),
            plugins: Arc::new(PluginStore::new()),
            listeners: ListenerRegistry::new(),
            admin_addr: RwLock::new(admin_addr),
            capabilities: RwLock::new(RuntimeCapabilities::default()),
            only_hot_reload: AtomicBool::new(only_hot_reload),
            strict_override: AtomicU8::new(0),
            effects,
            reload_state: Mutex::new(ReloadLoopState::default()),
            docker_state: Mutex::new(DockerOverlayState::default()),
        })
    }

    /// Creates a throwaway in-memory runtime suitable for CLI `--test` or
    /// standalone validation without mutating process-wide defaults.
    #[must_use]
    pub fn ephemeral() -> Arc<Self> {
        let manager = Arc::new(new_memory_config_manager("", None));
        Self::new(manager, None, None, false)
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn new_for_test(
        config_manager: Arc<ConfigManager>,
    ) -> (
        Arc<Self>,
        Arc<super::effects::test_recorder::RecordedReloadEffects>,
    ) {
        let effects = Arc::new(
            super::effects::test_recorder::RecordedReloadEffects::new(),
        );
        let rt =
            Self::with_effects(config_manager, effects.clone(), None, false);
        (rt, effects)
    }

    /// Registers `runtime` as the weak process-default fallback used by binary
    /// plugins resolved via `PluginFactory`.
    pub fn install_process_default(runtime: &Arc<Self>) {
        *PROCESS_DEFAULT_RUNTIME.write() = Arc::downgrade(runtime);
    }

    /// Returns the process-default runtime if still alive.
    #[must_use]
    pub fn try_process_default() -> Option<Arc<Self>> {
        PROCESS_DEFAULT_RUNTIME.read().upgrade()
    }

    /// Resolves the active runtime during plugin construction: thread-local
    /// build scope first, then process-default fallback.
    #[must_use]
    pub fn resolve_for_plugin() -> Option<Arc<Self>> {
        let scoped = PLUGIN_BUILD_SCOPE
            .with(|slot| slot.borrow().as_ref().and_then(Weak::upgrade));
        scoped.or_else(Self::try_process_default)
    }

    /// Runs `f` with `self` bound in the thread-local plugin build scope,
    /// restoring any outer scope automatically when finished or unwinding.
    pub fn with_plugin_scope<T>(self: &Arc<Self>, f: impl FnOnce() -> T) -> T {
        let previous = PLUGIN_BUILD_SCOPE
            .with(|slot| slot.borrow_mut().replace(Arc::downgrade(self)));
        let _guard = PluginScopeGuard { previous };
        f()
    }

    /// Runs `f` inside `self`'s plugin build scope only when no outer scope is
    /// already active on the current thread.
    pub fn with_plugin_scope_if_unset<T>(
        self: &Arc<Self>,
        f: impl FnOnce() -> T,
    ) -> T {
        let has_scope = PLUGIN_BUILD_SCOPE.with(|slot| slot.borrow().is_some());
        if has_scope {
            f()
        } else {
            self.with_plugin_scope(f)
        }
    }

    #[must_use]
    pub fn config_manager(&self) -> &Arc<ConfigManager> {
        &self.config_manager
    }

    #[must_use]
    pub fn upstream_provider(&self) -> Arc<dyn UpstreamProvider> {
        self.upstreams.clone()
    }

    #[must_use]
    pub fn upstream_store(&self) -> &Arc<UpstreamStore> {
        &self.upstreams
    }

    #[must_use]
    pub fn certificate_provider(&self) -> Arc<dyn CertificateProvider> {
        self.certificates.clone()
    }

    #[must_use]
    pub fn certificate_store(&self) -> &Arc<CertificateStore> {
        &self.certificates
    }

    #[must_use]
    pub fn location_provider(&self) -> Arc<dyn LocationProvider> {
        self.locations.clone()
    }

    #[must_use]
    pub fn location_store(&self) -> &Arc<LocationStore> {
        &self.locations
    }

    #[must_use]
    pub fn server_locations_provider(
        &self,
    ) -> Arc<dyn ServerLocationsProvider> {
        self.server_locations.clone()
    }

    #[must_use]
    pub fn server_locations_store(&self) -> &Arc<ServerLocationsStore> {
        &self.server_locations
    }

    #[must_use]
    pub fn stream_store(&self) -> &Arc<StreamStore> {
        &self.streams
    }

    #[must_use]
    pub fn plugin_provider(&self) -> Arc<dyn PluginProvider> {
        self.plugins.clone()
    }

    #[must_use]
    pub fn plugin_store(&self) -> &Arc<PluginStore> {
        &self.plugins
    }

    #[must_use]
    pub fn cluster_quota_registry(
        &self,
    ) -> &Arc<pingap_core::ClusterQuotaRegistry> {
        self.plugins.quota_registry()
    }

    #[must_use]
    pub fn listeners(&self) -> &ListenerRegistry {
        &self.listeners
    }

    #[must_use]
    pub fn capabilities(&self) -> RuntimeCapabilities {
        *self.capabilities.read()
    }

    pub fn set_acme_capabilities(
        &self,
        acme_orders: bool,
        http_challenge_listener: bool,
    ) {
        let mut caps = self.capabilities.write();
        caps.acme_orders = acme_orders;
        caps.http_challenge_listener = http_challenge_listener;
    }

    pub fn set_docker_labels_reloadable(&self, reloadable: bool) {
        self.capabilities.write().docker_labels_reloadable = reloadable;
    }

    #[must_use]
    pub fn only_hot_reload(&self) -> bool {
        self.only_hot_reload.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn admin_addr(&self) -> Option<String> {
        self.admin_addr.read().clone()
    }

    #[must_use]
    pub fn app_context(&self, logger: Option<Sender<BytesMut>>) -> AppContext {
        AppContext {
            logger,
            config_manager: self.config_manager.clone(),
            server_locations_provider: self.server_locations.clone(),
            location_provider: self.locations.clone(),
            upstream_provider: self.upstreams.clone(),
            plugin_provider: self.plugins.clone(),
            certificate_provider: self.certificates.clone(),
            listeners: self.listeners.clone(),
        }
    }

    #[must_use]
    pub fn stream_context(
        &self,
        server_conf: Arc<PingoraServerConf>,
        logger: Option<Sender<BytesMut>>,
    ) -> StreamContext {
        StreamContext {
            stream_provider: self.streams.clone(),
            upstream_provider: self.upstreams.clone(),
            certificate_provider: self.certificates.clone(),
            server_conf,
            logger,
            listeners: self.listeners.clone(),
        }
    }

    /// Initializes plugins, upstreams, locations, routes, streams, and
    /// certificates from an already-validated startup `config`, storing
    /// `config` as the running baseline.
    ///
    /// Returns any non-fatal plugin initialization errors so callers with an
    /// active admin node can report them while keeping the process alive.
    #[cfg(test)]
    pub(crate) fn initialize_from_config(
        self: &Arc<Self>,
        config: &PingapConfig,
        include_certs: bool,
    ) -> Result<String, String> {
        self.config_manager.set_current_config(config.clone());
        self.effects
            .apply_trusted_proxies(config.basic.trusted_proxies.as_deref());
        let sender = self.effects.webhook_sender();
        let effective_ups = effective_upstreams_for_config(config);
        self.upstreams
            .try_init(&effective_ups, sender)
            .map_err(|e| e.to_string())?;
        self.locations
            .try_init(&config.locations)
            .map_err(|e| e.to_string())?;

        let (_, plugin_err) = self.with_plugin_scope(|| {
            self.plugins.try_init(
                &config.plugins,
                self.admin_addr().as_deref(),
                &self.locations,
            )
        });

        self.server_locations.try_init(
            &config.servers,
            &config.locations,
            &self.locations,
        );
        self.streams
            .try_init(&config.streams, &self.listeners)
            .map_err(|e| e.to_string())?;
        if include_certs {
            let report = self
                .certificates
                .try_update_except(&config.certificates, |_| false);
            if !report.error_messages.is_empty() {
                warn!(
                    target: LOG_TARGET,
                    error = report.error_messages,
                    "startup certificates had errors"
                );
            }
        }
        Ok(plugin_err)
    }

    /// Records the clean static configuration for subsequent Docker label
    /// overlays without writing discovered routes to storage.
    pub fn set_static_base_config(&self, config: &PingapConfig) {
        let mut state = self.docker_state.lock();
        state.static_base_config = Some(Arc::new(config.clone()));
        state.base_version = state.base_version.wrapping_add(1);
    }

    /// Overlays active Docker routes onto `base` when Docker labels are
    /// enabled; returns `base` cloned otherwise.
    #[cfg(test)]
    #[must_use]
    pub fn overlay_docker_routes(&self, base: &PingapConfig) -> PingapConfig {
        let state = self.docker_state.lock();
        merge_docker_if_enabled(base, &state.routes)
    }

    fn overlay_with_token(
        &self,
        base: &PingapConfig,
    ) -> (PingapConfig, DockerOverlayToken) {
        let state = self.docker_state.lock();
        let merged = merge_docker_if_enabled(base, &state.routes);
        let token = DockerOverlayToken {
            base_version: state.base_version,
            routes_version: state.routes_version,
        };
        (merged, token)
    }

    fn current_docker_overlay(
        &self,
    ) -> Option<(PingapConfig, DockerOverlayToken)> {
        let state = self.docker_state.lock();
        let base = state.static_base_config.as_ref()?;
        let merged = merge_docker_if_enabled(base, &state.routes);
        let token = DockerOverlayToken {
            base_version: state.base_version,
            routes_version: state.routes_version,
        };
        Some((merged, token))
    }

    fn docker_token_matches(
        &self,
        expected: Option<DockerOverlayToken>,
    ) -> bool {
        let Some(expected) = expected else {
            return true;
        };
        let state = self.docker_state.lock();
        state.base_version == expected.base_version
            && state.routes_version == expected.routes_version
    }

    #[cfg(test)]
    pub(crate) fn set_docker_routes_for_test(
        &self,
        routes: Vec<DockerLabelRoute>,
    ) {
        let mut state = self.docker_state.lock();
        state.routes = routes;
        state.routes_version = state.routes_version.wrapping_add(1);
    }

    #[cfg(test)]
    pub(crate) fn static_base_config_for_test(
        &self,
    ) -> Option<Arc<PingapConfig>> {
        self.docker_state.lock().static_base_config.clone()
    }

    #[cfg(test)]
    pub(crate) fn set_strict_for_test(&self, strict: Option<bool>) {
        let val = match strict {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        };
        self.strict_override.store(val, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn expire_failed_doc_for_test(&self) {
        self.expire_failed_doc_state();
    }

    fn strict_override(&self) -> Option<bool> {
        match self.strict_override.load(Ordering::Relaxed) {
            1 => Some(false),
            2 => Some(true),
            _ => None,
        }
    }

    /// Updates discovered Docker container routes and applies the projected
    /// overlay onto the recorded static baseline.
    pub async fn apply_docker_routes(
        self: &Arc<Self>,
        routes: Vec<DockerLabelRoute>,
    ) -> Result<ReloadOutcome, String> {
        let has_base = {
            let mut state = self.docker_state.lock();
            state.routes = routes;
            state.routes_version = state.routes_version.wrapping_add(1);
            state.static_base_config.is_some()
        };
        if !has_base {
            return Ok(ReloadOutcome::default());
        }
        self.execute_reload(
            ReloadSource::DockerRoutesOverlay,
            ReloadMode::HotReloadOnly,
        )
        .await
    }

    /// Applies `wanted` to this runtime via two-tier off-lock preparation and
    /// lock-held commit.
    #[cfg(test)]
    pub async fn apply_config(
        self: &Arc<Self>,
        wanted: &PingapConfig,
        mode: ReloadMode,
    ) -> Result<ReloadOutcome, String> {
        self.execute_reload(ReloadSource::Explicit(wanted), mode)
            .await
    }

    fn resolve_reload_target(
        &self,
        source: ReloadSource<'_>,
    ) -> Option<(PingapConfig, Option<DockerOverlayToken>)> {
        match source {
            ReloadSource::Explicit(wanted) => Some((wanted.clone(), None)),
            ReloadSource::StaticWithDockerOverlay(static_config) => {
                let (merged, token) = self.overlay_with_token(static_config);
                Some((merged, Some(token)))
            },
            ReloadSource::DockerRoutesOverlay => self
                .current_docker_overlay()
                .map(|(merged, token)| (merged, Some(token))),
        }
    }

    async fn execute_reload(
        self: &Arc<Self>,
        source: ReloadSource<'_>,
        mode: ReloadMode,
    ) -> Result<ReloadOutcome, String> {
        let mut last_validated_token: Option<DockerOverlayToken> = None;
        let static_base = match source {
            ReloadSource::StaticWithDockerOverlay(cfg) => Some(cfg),
            _ => None,
        };

        for attempt in 0..MAX_PREPARE_COMMIT_RETRIES {
            let Some((wanted, token)) = self.resolve_reload_target(source)
            else {
                return Ok(ReloadOutcome::default());
            };
            if attempt == 0 || token != last_validated_token {
                self.validate_wanted_config(&wanted).await?;
                last_validated_token = token;
            }
            let prepared = self.prepare_reload(&wanted, token).await?;
            let Some(outcome) = self
                .try_commit_prepared(prepared, &wanted, mode, static_base)
                .await?
            else {
                continue;
            };
            if outcome.restart_requested {
                self.effects.request_restart().await?;
            }
            return Ok(outcome);
        }

        Err("concurrent configuration changes prevented reload commit"
            .to_string())
    }

    async fn validate_wanted_config(
        &self,
        wanted: &PingapConfig,
    ) -> Result<(), String> {
        let checked = wanted.clone();
        let effects = self.effects.clone();
        let has_admin = self.admin_addr().is_some();
        tokio::task::spawn_blocking(move || {
            checked.validate().map_err(|e| e.to_string())?;
            validate_tls_config(&checked).map_err(|e| e.to_string())?;
            crate::plugin::validate_plugin_references_with_admin(
                &checked, has_admin,
            )
            .map_err(|e| e.to_string())?;
            for (name, server) in &checked.servers {
                effects.validate_server_observability(name, server)?;
            }
            Ok::<_, String>(())
        })
        .await
        .map_err(|e| e.to_string())??;
        Ok(())
    }

    async fn prepare_reload(
        self: &Arc<Self>,
        wanted: &PingapConfig,
        docker_token: Option<DockerOverlayToken>,
    ) -> Result<PreparedReload, String> {
        let snapshot = self.config_manager.get_current_config();
        let plan = HotReloadPlan::build(&snapshot, wanted, self.capabilities());
        let effective_upstreams =
            effective_upstreams_for_config(&plan.projected);

        if plan.reload_identity {
            pingap_core::parse_labels(
                plan.projected.basic.labels.as_deref().unwrap_or_default(),
            )?;
        }

        let upstreams = if plan.reload_upstreams {
            Some(
                self.upstreams
                    .prepare(
                        &effective_upstreams,
                        self.effects.webhook_sender(),
                    )
                    .await
                    .map_err(|e| e.to_string())?,
            )
        } else {
            None
        };

        let rt = self.clone();
        let plan_for_sync = plan.clone();
        let artifacts = tokio::task::spawn_blocking(move || {
            rt.prepare_sync_artifacts(&plan_for_sync)
        })
        .await
        .map_err(|e| e.to_string())??;

        Ok(PreparedReload {
            snapshot,
            docker_token,
            effective_upstreams,
            upstreams,
            plugins: artifacts.plugins,
            locations: artifacts.locations,
            server_locations: artifacts.server_locations,
            server_runtimes: artifacts.server_runtimes,
            streams: artifacts.streams,
        })
    }

    fn prepare_sync_artifacts(
        self: &Arc<Self>,
        plan: &HotReloadPlan,
    ) -> Result<PreparedSyncArtifacts, String> {
        let locations = if plan.reload_locations {
            Some(
                self.locations
                    .prepare(&plan.projected.locations)
                    .map_err(|e| e.to_string())?,
            )
        } else {
            None
        };

        let server_locations =
            if plan.reload_locations || plan.reload_server_locations {
                let prepared_map = locations.as_ref().map(|(map, _)| map);
                Some(self.server_locations.prepare(
                    &plan.projected.servers,
                    &plan.projected.locations,
                    prepared_map,
                    &self.locations,
                ))
            } else {
                None
            };

        let mut server_runtimes =
            Vec::with_capacity(plan.changed_runtime_servers.len());
        for name in &plan.changed_runtime_servers {
            let Some(server) = plan.projected.servers.get(name) else {
                continue;
            };
            let Some(proxy_conf) = to_proxy_server_conf(
                name,
                server,
                plan.projected.basic.error_template.as_deref(),
            ) else {
                continue;
            };
            let prepared = PreparedServerRuntime::try_from_conf(&proxy_conf)
                .map_err(|e| e.to_string())?
                .with_name(name);
            server_runtimes.push(prepared);
        }

        let streams = if plan.reload_streams {
            Some(
                self.streams
                    .prepare(&plan.projected.streams)
                    .map_err(|e| e.to_string())?,
            )
        } else {
            None
        };

        let plugins = if plan.reload_plugins {
            let admin_addr = self.admin_addr();
            let prepared = self.with_plugin_scope(|| {
                self.plugins.prepare_strict(
                    &plan.projected.plugins,
                    admin_addr.as_deref(),
                )
            })?;
            Some(prepared)
        } else {
            None
        };

        Ok(PreparedSyncArtifacts {
            plugins,
            locations,
            server_locations,
            server_runtimes,
            streams,
        })
    }

    async fn try_commit_prepared(
        self: &Arc<Self>,
        prepared: PreparedReload,
        wanted: &PingapConfig,
        mode: ReloadMode,
        static_base: Option<&PingapConfig>,
    ) -> Result<Option<ReloadOutcome>, String> {
        let lock_guard = self.config_manager.lock_current_config().await;
        let current = self.config_manager.get_current_config();

        if !non_cert_state_matches(&prepared.snapshot, &current)
            || !self.docker_token_matches(prepared.docker_token)
        {
            return Ok(None);
        }

        let mut plan =
            HotReloadPlan::build(&current, wanted, self.capabilities());
        let (_, original_diff) = current.diff(&plan.projected);
        if original_diff.is_empty() && !plan.certificates.changed {
            self.initialize_static_base_if_absent(static_base, &plan);
            self.record_left_certs(&[]);
            self.record_restart_needed(&[]);
            if mode == ReloadMode::HotReloadOnly || self.only_hot_reload() {
                if self.only_hot_reload() {
                    self.report_left_for_restart(&plan.left_for_restart).await;
                }
                return Ok(Some(ReloadOutcome {
                    applied_diff: false,
                    applied_whole: true,
                    restart_requested: false,
                    left_for_restart: plan.left_for_restart,
                }));
            }
            let restart = !plan.left_for_restart.is_empty();
            return Ok(Some(ReloadOutcome {
                applied_diff: false,
                applied_whole: true,
                restart_requested: restart,
                left_for_restart: plan.left_for_restart,
            }));
        }

        let outcome = self
            .commit_under_lock(
                lock_guard,
                &current,
                &mut plan,
                prepared,
                mode,
                static_base,
            )
            .await;
        Ok(Some(outcome))
    }

    fn initialize_static_base_if_absent(
        &self,
        static_base: Option<&PingapConfig>,
        plan: &HotReloadPlan,
    ) {
        let Some(base) = static_base else {
            return;
        };
        if self.docker_state.lock().static_base_config.is_some() {
            return;
        }
        let mut initialized = base.clone();
        initialized.basic.docker_labels_enabled =
            plan.projected.basic.docker_labels_enabled;
        self.set_static_base_config(&initialized);
    }
}

fn merge_docker_if_enabled(
    base: &PingapConfig,
    routes: &[DockerLabelRoute],
) -> PingapConfig {
    if base.basic.docker_labels_enabled.unwrap_or_default() {
        crate::process::merge_docker_routes(base, routes)
    } else {
        base.clone()
    }
}

fn non_cert_state_matches(a: &PingapConfig, b: &PingapConfig) -> bool {
    same_serde_value(&a.basic, &b.basic)
        && same_serde_value(&a.upstreams, &b.upstreams)
        && same_serde_value(&a.locations, &b.locations)
        && a.plugins == b.plugins
        && same_serde_value(&a.servers, &b.servers)
        && a.streams == b.streams
        && same_serde_value(&a.storages, &b.storages)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_plugin_scope_guard_nesting_and_panic_unwind_restoration() {
        let rt1 = ProxyRuntime::ephemeral();
        let rt2 = ProxyRuntime::ephemeral();

        // Keep `rt1` / `rt2` as strong owners while inspecting `resolve_for_plugin`.
        let same_rt = |expected: &Arc<ProxyRuntime>| {
            ProxyRuntime::resolve_for_plugin()
                .is_some_and(|resolved| Arc::ptr_eq(&resolved, expected))
        };

        assert_eq!(
            true,
            PLUGIN_BUILD_SCOPE.with(|slot| slot.borrow().is_none())
        );

        rt1.with_plugin_scope(|| {
            assert_eq!(true, same_rt(&rt1));

            // `with_plugin_scope_if_unset` preserves an existing outer scope.
            rt2.with_plugin_scope_if_unset(|| {
                assert_eq!(true, same_rt(&rt1));
            });
            assert_eq!(true, same_rt(&rt1));

            // Nested `with_plugin_scope` switches to `rt2` and restores `rt1`.
            rt2.with_plugin_scope(|| {
                assert_eq!(true, same_rt(&rt2));
            });
            assert_eq!(true, same_rt(&rt1));

            // Panic inside an inner scope unwinds and still restores `rt1`.
            let panicked =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    rt2.with_plugin_scope(|| {
                        assert_eq!(true, same_rt(&rt2));
                        panic!("simulated plugin builder panic");
                    });
                }));
            assert_eq!(true, panicked.is_err());
            assert_eq!(true, same_rt(&rt1));
        });

        assert_eq!(
            true,
            PLUGIN_BUILD_SCOPE.with(|slot| slot.borrow().is_none())
        );
    }
}
