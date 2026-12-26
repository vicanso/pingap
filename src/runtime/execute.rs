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

use super::effects::{ProcessReloadEffects, ReloadEffects};
use super::plan::{
    HotReloadPlan, RuntimeCapabilities, effective_upstreams_for_config,
    restore_server_runtime_fields, same_serde_value, to_proxy_server_conf,
};
use super::stores::{
    CertificateStore, LocationStore, PluginStore, PreparedPlugins,
    PreparedStreams, ServerLocationsStore, StreamStore, UpstreamStore,
};
use arc_swap::ArcSwap;
use bytes::BytesMut;
use parking_lot::{Mutex, RwLock};
use pingap_certificate::{
    CertificateProvider, validate_certificates_tls_for_backend,
    validate_dual_certificate_client_auth, validate_servers_tls_for_backend,
    validate_streams_tls_for_backend,
};
use pingap_config::{
    ConfigManager, PingapConfig, UpstreamConf, new_memory_config_manager,
};
use pingap_core::{NotificationData, NotificationLevel, PluginProvider};
use pingap_discovery::DockerLabelRoute;
use pingap_location::{LocationProvider, Locations};
use pingap_logger::LoggerReloadHandle;
use pingap_proxy::{
    AppContext, ListenerRegistry, PreparedServerRuntime, ServerLocations,
    ServerLocationsProvider, StreamContext,
};
use pingap_upstream::{UpstreamProvider, Upstreams};
use pingora::server::configuration::ServerConf as PingoraServerConf;
use std::cell::RefCell;
use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::Sender;
use tracing::{error, warn};

static LOG_TARGET: &str = "main::runtime";
const RETRY_FAILED_AFTER: Duration = Duration::from_secs(60);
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

/// Reload strategy requested by callers of [`ProxyRuntime::apply_config`] and
/// [`ProxyRuntime::sync_storage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReloadMode {
    /// Apply hot-reloadable changes only; report restart-only deltas via
    /// warning/webhook when `only_hot_reload` is enabled.
    HotReloadOnly,
    /// Apply hot-reloadable changes and trigger a graceful restart if non-hot
    /// differences remain and `only_hot_reload` is false.
    AutoRestart,
}

/// Outcome returned by [`ProxyRuntime::apply_config`].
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
struct ReloadLoopState {
    last_seen: Option<LastSeen>,
    last_failed: Option<LastFailed>,
    load_failing: bool,
    last_left_certs: Vec<String>,
    last_restart_reported: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LastSeen {
    hash: u64,
    restart_eligible: bool,
}

#[derive(Debug)]
struct LastFailed {
    hash: u64,
    at: Instant,
    message: String,
}

#[derive(Default)]
struct DockerOverlayState {
    static_base_config: Option<Arc<PingapConfig>>,
    routes: Vec<DockerLabelRoute>,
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

struct PreparedReload {
    snapshot: Arc<PingapConfig>,
    effective_upstreams: std::collections::HashMap<String, UpstreamConf>,
    upstreams: Option<(Upstreams, Vec<String>)>,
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
        self.docker_state.lock().static_base_config =
            Some(Arc::new(config.clone()));
    }

    /// Overlays active Docker routes onto `base` when Docker labels are
    /// enabled; returns `base` cloned otherwise.
    #[must_use]
    pub fn overlay_docker_routes(&self, base: &PingapConfig) -> PingapConfig {
        let state = self.docker_state.lock();
        if base.basic.docker_labels_enabled.unwrap_or_default() {
            crate::process::merge_docker_routes(base, &state.routes)
        } else {
            base.clone()
        }
    }

    #[cfg(test)]
    pub(crate) fn set_docker_routes_for_test(
        &self,
        routes: Vec<DockerLabelRoute>,
    ) {
        self.docker_state.lock().routes = routes;
    }

    /// Updates discovered Docker container routes and applies the projected
    /// overlay onto the recorded static baseline.
    pub async fn apply_docker_routes(
        self: &Arc<Self>,
        routes: Vec<DockerLabelRoute>,
    ) -> Result<ReloadOutcome, String> {
        let merged = {
            let mut state = self.docker_state.lock();
            state.routes = routes;
            let Some(base) = state.static_base_config.as_ref() else {
                return Ok(ReloadOutcome::default());
            };
            if base.basic.docker_labels_enabled.unwrap_or_default() {
                crate::process::merge_docker_routes(base, &state.routes)
            } else {
                base.as_ref().clone()
            }
        };
        self.apply_config(&merged, ReloadMode::HotReloadOnly).await
    }

    /// Applies `wanted` to this runtime via two-tier off-lock preparation and
    /// lock-held commit.
    pub async fn apply_config(
        self: &Arc<Self>,
        wanted: &PingapConfig,
        mode: ReloadMode,
    ) -> Result<ReloadOutcome, String> {
        self.validate_wanted_config(wanted).await?;

        for _ in 0..MAX_PREPARE_COMMIT_RETRIES {
            let prepared = self.prepare_reload(wanted).await?;
            let Some(outcome) =
                self.try_commit_prepared(prepared, wanted, mode).await?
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

    /// Polls configured storage, deduplicates unchanged/recently-failed raw
    /// documents, applies Docker route overlays when active, and triggers
    /// [`Self::apply_config`].
    pub async fn sync_storage(
        self: &Arc<Self>,
        mode: ReloadMode,
    ) -> Result<ReloadOutcome, String> {
        let document = match self.config_manager.load_all().await {
            Ok(doc) => {
                self.mark_load_succeeded();
                doc
            },
            Err(err) => {
                let msg = err.to_string();
                if self.load_failure_is_news() {
                    error!(target: LOG_TARGET, error = msg, "load config fail");
                    self.effects
                        .notify(NotificationData {
                            category: "reload_config_fail".to_string(),
                            level: NotificationLevel::Error,
                            message: msg.clone(),
                            ..Default::default()
                        })
                        .await;
                }
                return Err(msg);
            },
        };

        let raw_hash = document_hash(&document);
        let restart_eligible =
            mode == ReloadMode::AutoRestart && !self.only_hot_reload();
        if self.should_skip_poll(raw_hash, restart_eligible) {
            return Ok(ReloadOutcome::default());
        }

        let static_config = match tokio::task::spawn_blocking(move || {
            document.to_running_config(pingap_config::MissingReference::Refuse)
        })
        .await
        .map_err(|e| e.to_string())
        .and_then(|res| res.map_err(|e| e.to_string()))
        {
            Ok(cfg) => cfg,
            Err(msg) => {
                if self.record_failed_doc(raw_hash, &msg) {
                    error!(target: LOG_TARGET, error = msg, "parse config fail");
                    self.effects.record_config_reload(false);
                    self.effects
                        .notify(NotificationData {
                            category: "reload_config_fail".to_string(),
                            level: NotificationLevel::Error,
                            message: msg.clone(),
                            ..Default::default()
                        })
                        .await;
                }
                return Err(msg);
            },
        };

        let effective = if self.capabilities().docker_labels_reloadable {
            self.set_static_base_config(&static_config);
            self.overlay_docker_routes(&static_config)
        } else {
            static_config.clone()
        };

        match self.apply_config(&effective, mode).await {
            Ok(outcome) => {
                self.record_seen_success(
                    raw_hash,
                    restart_eligible && !outcome.restart_requested,
                );
                Ok(outcome)
            },
            Err(err) => {
                if self.record_failed_doc(raw_hash, &err) {
                    error!(target: LOG_TARGET, error = err, "apply config fail");
                    self.effects.record_config_reload(false);
                    self.effects
                        .notify(NotificationData {
                            category: "reload_config_fail".to_string(),
                            level: NotificationLevel::Error,
                            message: err.clone(),
                            ..Default::default()
                        })
                        .await;
                }
                Err(err)
            },
        }
    }

    /// Checks on-disk TLS certificate files, listener client-CA/CRL files, and
    /// upstream TLS files for changes and notifies on updates or errors.
    pub async fn poll_tls_files(&self) -> TlsFilesReloadReport {
        let mut report = TlsFilesReloadReport::default();
        let (cert_updated, cert_errors, listener_poll, effective_ups) = {
            let _guard = self.config_manager.lock_current_config().await;
            let current = self.config_manager.get_current_config();
            let (cu, ce) = self
                .certificates
                .try_reload_certificate_files(&current.certificates);
            let listener_poll = self
                .listeners
                .poll_tls_files(&current.servers, &current.streams);
            let ups = effective_upstreams_for_config(&current);
            (cu, ce, listener_poll, ups)
        };
        let (up_updated, up_errors) = self
            .upstreams
            .try_reload_tls_files(&effective_ups, self.effects.webhook_sender())
            .await;

        report.updated_certificates = cert_updated;
        report.updated_servers = listener_poll.updated_servers;
        report.updated_streams = listener_poll.updated_streams;
        report.updated_upstreams = up_updated;
        if !cert_errors.is_empty() {
            report.errors.push(cert_errors);
        }
        report.errors.extend(listener_poll.errors);
        report.errors.extend(up_errors);

        self.notify_tls_file_report(&report).await;
        report
    }

    async fn notify_tls_file_report(&self, report: &TlsFilesReloadReport) {
        if !report.updated_certificates.is_empty() {
            self.effects
                .notify(NotificationData {
                    category: "reload_config".to_string(),
                    level: NotificationLevel::Info,
                    message: format_reload_message(
                        "Certificate",
                        &report.updated_certificates,
                    ),
                    ..Default::default()
                })
                .await;
        }
        if !report.updated_upstreams.is_empty() {
            self.effects
                .notify(NotificationData {
                    category: "reload_config".to_string(),
                    level: NotificationLevel::Info,
                    message: format_reload_message(
                        "Upstream",
                        &report.updated_upstreams,
                    ),
                    ..Default::default()
                })
                .await;
        }
        for error in &report.errors {
            self.effects
                .notify(NotificationData {
                    category: "reload_config_fail".to_string(),
                    level: NotificationLevel::Error,
                    message: error.clone(),
                    ..Default::default()
                })
                .await;
        }
    }

    async fn validate_wanted_config(
        &self,
        wanted: &PingapConfig,
    ) -> Result<(), String> {
        let checked = wanted.clone();
        let effects = self.effects.clone();
        tokio::task::spawn_blocking(move || {
            checked.validate().map_err(|e| e.to_string())?;
            validate_servers_tls_for_backend(&checked.servers)
                .map_err(|e| e.to_string())?;
            validate_streams_tls_for_backend(&checked.streams)
                .map_err(|e| e.to_string())?;
            validate_certificates_tls_for_backend(&checked.certificates)
                .map_err(|e| e.to_string())?;
            validate_dual_certificate_client_auth(&checked.certificates)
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
            let prepared = self
                .upstreams
                .prepare(&effective_upstreams, self.effects.webhook_sender())
                .await
                .map_err(|e| e.to_string())?;
            Some(prepared.activate().await)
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
        let plugins = if plan.reload_plugins {
            let admin_addr = self.admin_addr();
            let prepared = self.with_plugin_scope(|| {
                pingap_cache::dry_run(|| {
                    self.plugins.prepare_strict(
                        &plan.projected.plugins,
                        admin_addr.as_deref(),
                    )
                })
            })?;
            Some(prepared)
        } else {
            None
        };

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
    ) -> Result<Option<ReloadOutcome>, String> {
        let lock_guard = self.config_manager.lock_current_config().await;
        let current = self.config_manager.get_current_config();

        if !non_cert_state_matches(&prepared.snapshot, &current) {
            return Ok(None);
        }

        let mut plan =
            HotReloadPlan::build(&current, wanted, self.capabilities());
        let (_, original_diff) = current.diff(&plan.projected);
        if original_diff.is_empty() && !plan.certificates.changed {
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
            .commit_under_lock(lock_guard, &current, &mut plan, prepared, mode)
            .await;
        Ok(Some(outcome))
    }

    async fn commit_under_lock(
        self: &Arc<Self>,
        lock_guard: tokio::sync::MutexGuard<'_, ()>,
        current: &PingapConfig,
        plan: &mut HotReloadPlan,
        prepared: PreparedReload,
        mode: ReloadMode,
    ) -> ReloadOutcome {
        let mut running_config = plan.projected.clone();
        let mut fail_messages = Vec::new();
        let mut handed_to_acme = plan.certificates.handed.clone();

        if plan.reload_identity
            && let Err(err) = self.effects.apply_identity(
                running_config.basic.name.as_deref(),
                running_config.basic.labels.as_deref(),
            )
        {
            fail_messages.push(format!("identity reload fail: {err}"));
            running_config.basic.name.clone_from(&current.basic.name);
            running_config
                .basic
                .labels
                .clone_from(&current.basic.labels);
        }

        let mut wb_baseline = current.basic.clone();
        if self
            .effects
            .reload_webhook(&mut wb_baseline, &plan.projected.basic)
        {
            self.effects
                .notify(NotificationData {
                    category: "reload_config".to_string(),
                    level: NotificationLevel::Info,
                    message: "Webhook is modified".to_string(),
                    ..Default::default()
                })
                .await;
        }

        if plan.reload_log_level
            && let Err(err) = self
                .effects
                .reload_log_level(running_config.basic.log_level.as_deref())
        {
            fail_messages.push(format!("log level reload fail: {err}"));
            running_config
                .basic
                .log_level
                .clone_from(&current.basic.log_level);
        }

        self.commit_store_deltas(
            current,
            plan,
            prepared,
            &mut running_config,
            &mut handed_to_acme,
            &mut fail_messages,
        )
        .await;

        let failed_any = !fail_messages.is_empty();
        running_config.prune_referenced();

        let (_, original_diff) = current.diff(&plan.projected);
        let applied_diff = !original_diff.is_empty();
        let restart_requested = mode == ReloadMode::AutoRestart
            && !self.only_hot_reload()
            && !plan.left_for_restart.is_empty();

        if !plan.certificates.unanswered_http.is_empty()
            && self.record_left_certs(&plan.certificates.unanswered_http)
        {
            warn!(
                target: LOG_TARGET,
                certificates = plan.certificates.unanswered_http.join(","),
                "acme http-01 challenge requires a listener on port 80; restart to apply"
            );
        } else if plan.certificates.unanswered_http.is_empty() {
            self.record_left_certs(&[]);
        }

        if applied_diff {
            let trusted = running_config.basic.trusted_proxies.as_deref();
            self.effects.apply_trusted_proxies(trusted);
            self.effects.apply_process_timeouts(
                running_config.basic.shutdown_drain_delay,
                running_config.basic.restart_ready_timeout,
            );
            self.effects.apply_traffic_config(&running_config.basic);
            self.config_manager.set_current_config(running_config);
            self.effects.hand_over_acme(&handed_to_acme);
            let applied_whole = !failed_any;
            if !restart_requested || !applied_whole {
                self.effects.record_config_reload(applied_whole);
            }
            self.effects
                .notify(NotificationData {
                    category: "diff_config".to_string(),
                    message: original_diff.join("\n").trim().to_string(),
                    ..Default::default()
                })
                .await;
            if !fail_messages.is_empty() {
                self.effects
                    .notify(NotificationData {
                        category: "reload_config_fail".to_string(),
                        level: NotificationLevel::Error,
                        message: fail_messages.join(";"),
                        ..Default::default()
                    })
                    .await;
            }
        } else if !fail_messages.is_empty() {
            self.effects.record_config_reload(false);
            self.effects
                .notify(NotificationData {
                    category: "reload_config_fail".to_string(),
                    level: NotificationLevel::Error,
                    message: fail_messages.join(";"),
                    ..Default::default()
                })
                .await;
        }

        drop(lock_guard);

        if self.only_hot_reload() {
            self.report_left_for_restart(&plan.left_for_restart).await;
        }

        ReloadOutcome {
            applied_diff,
            applied_whole: !failed_any,
            restart_requested,
            left_for_restart: plan.left_for_restart.clone(),
        }
    }

    async fn commit_store_deltas(
        &self,
        current: &PingapConfig,
        plan: &HotReloadPlan,
        prepared: PreparedReload,
        running_config: &mut PingapConfig,
        handed_to_acme: &mut Vec<String>,
        fail_messages: &mut Vec<String>,
    ) {
        if let Some((upstreams, updated_ups)) = prepared.upstreams {
            self.upstreams.commit_activated(upstreams, &updated_ups);
            if !updated_ups.is_empty() {
                self.notify_category("Upstream", &updated_ups).await;
            }
        }
        if let Some(prepared_plugins) = prepared.plugins {
            let (updated_plugins, _) = self
                .plugins
                .commit_prepared(prepared_plugins, &self.locations);
            if !updated_plugins.is_empty() {
                self.notify_category("Plugin", &updated_plugins).await;
            }
        }
        if let Some((next_locations, updated_locs)) = prepared.locations {
            self.locations.commit(next_locations);
            if !updated_locs.is_empty() {
                self.notify_category("Location", &updated_locs).await;
            }
        }
        if plan.reload_plugins {
            self.plugins
                .remove_unconfigured(&plan.projected.plugins, &self.locations);
        }

        self.commit_certificates(
            current,
            plan,
            running_config,
            handed_to_acme,
            fail_messages,
        )
        .await;

        if let Some((routes, updated_srv_locs)) = prepared.server_locations {
            self.server_locations.commit(routes);
            if plan.reload_server_locations && !updated_srv_locs.is_empty() {
                self.notify_category("Server Location", &updated_srv_locs)
                    .await;
            }
        }

        self.commit_server_runtimes(
            current,
            prepared.server_runtimes,
            running_config,
            fail_messages,
        )
        .await;

        let stream_failed = self
            .commit_streams(
                current,
                prepared.streams,
                running_config,
                fail_messages,
            )
            .await;

        if !stream_failed {
            self.upstreams
                .remove_unconfigured(&prepared.effective_upstreams);
        }
    }

    async fn commit_certificates(
        &self,
        current: &PingapConfig,
        plan: &HotReloadPlan,
        running_config: &mut PingapConfig,
        handed_to_acme: &mut Vec<String>,
        fail_messages: &mut Vec<String>,
    ) {
        if !plan.certificates.changed {
            return;
        }
        let report = self
            .certificates
            .try_update_except(&plan.projected.certificates, |name| {
                plan.certificates.kept.contains(name)
            });
        if !report.failed_names.is_empty() {
            handed_to_acme.retain(|n| !report.failed_names.contains(n));
            for name in &report.failed_names {
                match current.certificates.get(name) {
                    Some(prev) => {
                        running_config
                            .certificates
                            .insert(name.clone(), prev.clone());
                    },
                    None => {
                        running_config.certificates.remove(name);
                    },
                }
            }
            fail_messages.push(report.error_messages.clone());
            self.effects
                .notify(NotificationData {
                    category: "parse_certificate_fail".to_string(),
                    level: NotificationLevel::Error,
                    message: report.error_messages.clone(),
                    ..Default::default()
                })
                .await;
        }
        let live_handed: Vec<String> = plan
            .certificates
            .handed
            .iter()
            .filter(|n| !report.failed_names.contains(n.as_str()))
            .cloned()
            .collect();
        if !live_handed.is_empty() {
            self.effects
                .notify(NotificationData {
                    category: "reload_config".to_string(),
                    level: NotificationLevel::Info,
                    message: format!(
                        "Certificate({}) of acme is modified",
                        live_handed.join(",")
                    ),
                    ..Default::default()
                })
                .await;
        }
        let updated_other: Vec<String> = report
            .updated
            .into_iter()
            .filter(|n| !plan.certificates.handed.contains(n))
            .collect();
        if !updated_other.is_empty()
            || (report.failed_names.is_empty()
                && plan.certificates.changed_other)
        {
            self.notify_category("Certificate", &updated_other).await;
        }
    }

    async fn commit_server_runtimes(
        &self,
        current: &PingapConfig,
        prepared_runtimes: Vec<PreparedServerRuntime>,
        running_config: &mut PingapConfig,
        fail_messages: &mut Vec<String>,
    ) {
        if prepared_runtimes.is_empty() {
            return;
        }
        let mut reloaded = Vec::new();
        let mut failed_servers = HashSet::new();
        for prepared_srv in prepared_runtimes {
            let name = prepared_srv.name().to_string();
            let res = self
                .listeners
                .commit_server_runtime(prepared_srv, |srv, otel| {
                    self.effects.reload_server_tracer(srv, otel)
                });
            match res {
                Ok(true) => reloaded.push(name),
                Ok(false) => {},
                Err(err) => {
                    fail_messages
                        .push(format!("server({name}) reload fail: {err}"));
                    failed_servers.insert(name);
                },
            }
        }
        if !failed_servers.is_empty() {
            running_config
                .basic
                .error_template
                .clone_from(&current.basic.error_template);
            for name in &failed_servers {
                if let (Some(running), Some(prev)) = (
                    running_config.servers.get_mut(name),
                    current.servers.get(name),
                ) {
                    restore_server_runtime_fields(running, prev);
                }
            }
        }
        if !reloaded.is_empty() {
            reloaded.sort();
            self.notify_category("Server", &reloaded).await;
        }
    }

    async fn commit_streams(
        &self,
        current: &PingapConfig,
        prepared_streams: Option<PreparedStreams>,
        running_config: &mut PingapConfig,
        fail_messages: &mut Vec<String>,
    ) -> bool {
        let Some(prepared) = prepared_streams else {
            return false;
        };
        let report = self.streams.commit(prepared, &self.listeners);
        for name in &report.failed_names {
            match current.streams.get(name) {
                Some(prev) => {
                    running_config.streams.insert(name.clone(), prev.clone());
                },
                None => {
                    running_config.streams.remove(name);
                },
            }
        }
        let active: Vec<&str> =
            running_config.streams.keys().map(String::as_str).collect();
        self.effects.forget_removed_streams(&active);
        if !report.updated.is_empty() {
            self.notify_category("Stream", &report.updated).await;
        }
        if report.error_messages.is_empty() {
            return false;
        }
        fail_messages.extend(report.error_messages);
        true
    }

    async fn notify_category(&self, label: &str, list: &[String]) {
        self.effects
            .notify(NotificationData {
                category: "reload_config".to_string(),
                level: NotificationLevel::Info,
                message: format_reload_message(label, list),
                ..Default::default()
            })
            .await;
    }

    async fn report_left_for_restart(&self, left: &[String]) {
        let mut sorted = left.to_vec();
        sorted.sort();
        if !self.record_restart_needed(&sorted) {
            return;
        }
        let changes = left.join("\n").trim().to_string();
        warn!(
            target: LOG_TARGET,
            changes,
            "a change of the configuration takes a restart to apply, and this process only reloads"
        );
        self.effects
            .notify(NotificationData {
                category: "reload_config_fail".to_string(),
                level: NotificationLevel::Warn,
                message: format!("Restart to apply these changes:\n{changes}"),
                ..Default::default()
            })
            .await;
    }

    fn record_left_certs(&self, now: &[String]) -> bool {
        let mut state = self.reload_state.lock();
        if state.last_left_certs.as_slice() == now {
            return false;
        }
        state.last_left_certs = now.to_vec();
        !now.is_empty()
    }

    fn record_restart_needed(&self, now: &[String]) -> bool {
        let mut state = self.reload_state.lock();
        if state.last_restart_reported.as_slice() == now {
            return false;
        }
        state.last_restart_reported = now.to_vec();
        !now.is_empty()
    }

    fn load_failure_is_news(&self) -> bool {
        let mut state = self.reload_state.lock();
        let was_failing = state.load_failing;
        state.load_failing = true;
        !was_failing
    }

    fn mark_load_succeeded(&self) {
        self.reload_state.lock().load_failing = false;
    }

    fn should_skip_poll(&self, hash: u64, restart_eligible: bool) -> bool {
        let state = self.reload_state.lock();
        let unchanged = state.last_seen.is_some_and(|seen| {
            seen.hash == hash && (seen.restart_eligible || !restart_eligible)
        });
        let recent_fail = state.last_failed.as_ref().is_some_and(|failed| {
            failed.hash == hash && failed.at.elapsed() < RETRY_FAILED_AFTER
        });
        unchanged || recent_fail
    }

    fn record_seen_success(&self, hash: u64, restart_eligible: bool) {
        let mut state = self.reload_state.lock();
        state.last_failed = None;
        state.last_seen = Some(LastSeen {
            hash,
            restart_eligible,
        });
    }

    fn record_failed_doc(&self, hash: u64, message: &str) -> bool {
        let mut state = self.reload_state.lock();
        let news = state.last_failed.as_ref().is_none_or(|prev| {
            prev.hash != hash
                || prev.message != message
                || prev.at.elapsed() >= RETRY_FAILED_AFTER
        });
        state.last_failed = Some(LastFailed {
            hash,
            at: Instant::now(),
            message: message.to_string(),
        });
        news
    }
}

fn document_hash(document: &pingap_config::PingapTomlConfig) -> u64 {
    let mut hasher = DefaultHasher::new();
    document.to_toml().unwrap_or_default().hash(&mut hasher);
    document.referenced_files_hash().hash(&mut hasher);
    hasher.finish()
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

fn format_reload_message(name: &str, list: &[String]) -> String {
    if list.is_empty() {
        return format!("{name} is removed");
    }
    if list.len() > 1 {
        return format!("{name}s({}) are modified", list.join(","));
    }
    format!("{name}({}) is modified", list.join(","))
}
