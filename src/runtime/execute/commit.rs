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

use super::super::plan::{HotReloadPlan, restore_server_runtime_fields};
use super::{
    LOG_TARGET, PreparedReload, ProxyRuntime, ReloadMode, ReloadOutcome,
};
use pingap_config::PingapConfig;
use pingap_core::{NotificationData, NotificationLevel};
use pingap_proxy::PreparedServerRuntime;
use std::collections::HashSet;
use std::sync::Arc;
use tracing::{error, info, warn};

#[derive(Default)]
struct Tier2Rollback {
    identity: bool,
    log_level: bool,
    certificates: HashSet<String>,
    servers: HashSet<String>,
    streams: HashSet<String>,
}

impl ProxyRuntime {
    pub(super) async fn commit_under_lock(
        self: &Arc<Self>,
        lock_guard: tokio::sync::MutexGuard<'_, ()>,
        current: &PingapConfig,
        plan: &mut HotReloadPlan,
        prepared: PreparedReload,
        mode: ReloadMode,
        static_base: Option<&PingapConfig>,
    ) -> ReloadOutcome {
        let mut running_config = plan.projected.clone();
        let mut fail_messages = Vec::new();
        let mut handed_to_acme = plan.certificates.handed.clone();
        let mut rollback = Tier2Rollback::default();

        self.apply_identity_delta(
            current,
            plan,
            &mut running_config,
            &mut fail_messages,
            &mut rollback,
        );

        let mut wb_baseline = current.basic.clone();
        if self
            .effects
            .reload_webhook(&mut wb_baseline, &plan.projected.basic)
        {
            info!(target: LOG_TARGET, "reload webhook success");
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
            rollback.log_level = true;
        }

        warn_cold_start_upgrade_sock(current, &running_config);

        self.commit_store_deltas(
            current,
            plan,
            prepared,
            &mut running_config,
            &mut handed_to_acme,
            &mut fail_messages,
            &mut rollback,
        )
        .await;

        let failed_any = !fail_messages.is_empty();
        running_config.prune_referenced();

        let (_, committed_diff) = current.diff(&running_config);
        let applied_diff = !committed_diff.is_empty();
        let restart_requested = mode == ReloadMode::AutoRestart
            && !self.only_hot_reload()
            && !plan.left_for_restart.is_empty();

        self.sync_unanswered_http_certs(plan);

        if applied_diff {
            self.apply_committed_runtime_effects(
                running_config,
                &handed_to_acme,
                failed_any,
                restart_requested,
                &committed_diff,
                &fail_messages,
            )
            .await;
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

        if let Some(base) = static_base
            && (!failed_any || applied_diff)
        {
            self.commit_static_base(base, current, plan, &rollback);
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

    fn apply_identity_delta(
        &self,
        current: &PingapConfig,
        plan: &HotReloadPlan,
        running_config: &mut PingapConfig,
        fail_messages: &mut Vec<String>,
        rollback: &mut Tier2Rollback,
    ) {
        if !plan.reload_identity {
            return;
        }
        match self.effects.apply_identity(
            running_config.basic.name.as_deref(),
            running_config.basic.labels.as_deref(),
        ) {
            Ok(()) => info!(target: LOG_TARGET, "reload identity success"),
            Err(err) => {
                error!(target: LOG_TARGET, error = err, "reload identity fail");
                fail_messages.push(format!("identity reload fail: {err}"));
                running_config.basic.name.clone_from(&current.basic.name);
                running_config
                    .basic
                    .labels
                    .clone_from(&current.basic.labels);
                rollback.identity = true;
            },
        }
    }

    fn sync_unanswered_http_certs(&self, plan: &HotReloadPlan) {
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
    }

    async fn apply_committed_runtime_effects(
        &self,
        running_config: PingapConfig,
        handed_to_acme: &[String],
        failed_any: bool,
        restart_requested: bool,
        committed_diff: &[String],
        fail_messages: &[String],
    ) {
        let trusted = running_config.basic.trusted_proxies.as_deref();
        self.effects.apply_trusted_proxies(trusted);
        self.effects.apply_process_timeouts(
            running_config.basic.shutdown_drain_delay,
            running_config.basic.restart_ready_timeout,
        );
        self.effects.apply_traffic_config(&running_config.basic);
        self.config_manager.set_current_config(running_config);
        self.effects.hand_over_acme(handed_to_acme);
        let applied_whole = !failed_any;
        if !restart_requested || !applied_whole {
            self.effects.record_config_reload(applied_whole);
        }
        self.effects
            .notify(NotificationData {
                category: "diff_config".to_string(),
                message: committed_diff.join("\n").trim().to_string(),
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
    }

    fn commit_static_base(
        &self,
        base: &PingapConfig,
        current: &PingapConfig,
        plan: &HotReloadPlan,
        rollback: &Tier2Rollback,
    ) {
        let prev_base = self.docker_state.lock().static_base_config.clone();
        let prev = prev_base.as_deref().unwrap_or(current);
        let mut next = base.clone();
        next.basic.docker_labels_enabled =
            plan.projected.basic.docker_labels_enabled;
        if rollback.identity {
            next.basic.name.clone_from(&prev.basic.name);
            next.basic.labels.clone_from(&prev.basic.labels);
        }
        if rollback.log_level {
            next.basic.log_level.clone_from(&prev.basic.log_level);
        }
        restore_failed_map_entries(
            &mut next.certificates,
            &prev.certificates,
            &rollback.certificates,
        );
        if !rollback.servers.is_empty() {
            next.basic
                .error_template
                .clone_from(&prev.basic.error_template);
            for name in &rollback.servers {
                if let (Some(target), Some(source)) =
                    (next.servers.get_mut(name), prev.servers.get(name))
                {
                    restore_server_runtime_fields(target, source);
                }
            }
        }
        restore_failed_map_entries(
            &mut next.streams,
            &prev.streams,
            &rollback.streams,
        );
        self.set_static_base_config(&next);
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_store_deltas(
        &self,
        current: &PingapConfig,
        plan: &HotReloadPlan,
        mut prepared: PreparedReload,
        running_config: &mut PingapConfig,
        handed_to_acme: &mut Vec<String>,
        fail_messages: &mut Vec<String>,
        rollback: &mut Tier2Rollback,
    ) {
        if let Some(prepared_upstreams) = prepared.upstreams.take() {
            let (upstreams, updated_ups) = prepared_upstreams.activate().await;
            self.upstreams.commit_activated(upstreams, &updated_ups);
            info!(target: LOG_TARGET, "reload upstream success");
            self.notify_category("Upstream", &updated_ups).await;
        }

        // Commit locations and server route tables synchronously back-to-back
        // before dropping unconfigured plugins so live requests never see an
        // old `Arc<Location>` in `ServerLocationsStore` pointing at a removed
        // plugin.
        let (updated_plugins, updated_locs, updated_srv_locs) =
            self.commit_routing_and_plugin_stores(plan, &mut prepared);
        self.notify_routing_and_plugin_updates(
            plan,
            &updated_plugins,
            &updated_locs,
            &updated_srv_locs,
        )
        .await;

        self.commit_certificates(
            current,
            plan,
            running_config,
            handed_to_acme,
            fail_messages,
            &mut rollback.certificates,
        )
        .await;

        self.commit_server_runtimes(
            current,
            prepared.server_runtimes,
            running_config,
            fail_messages,
            &mut rollback.servers,
        )
        .await;

        let stream_failed = self
            .commit_streams(
                current,
                prepared.streams,
                running_config,
                fail_messages,
                &mut rollback.streams,
            )
            .await;

        if !stream_failed {
            self.upstreams
                .remove_unconfigured(&prepared.effective_upstreams);
        }
    }

    fn commit_routing_and_plugin_stores(
        &self,
        plan: &HotReloadPlan,
        prepared: &mut PreparedReload,
    ) -> (Vec<String>, Vec<String>, Vec<String>) {
        let updated_plugins = prepared
            .plugins
            .take()
            .map(|prepared_plugins| {
                self.plugins
                    .commit_prepared(prepared_plugins, &self.locations)
                    .0
            })
            .unwrap_or_default();
        let updated_locs = prepared
            .locations
            .take()
            .map(|(next_locations, updated_locs)| {
                self.locations.commit(next_locations);
                updated_locs
            })
            .unwrap_or_default();
        let updated_srv_locs = prepared
            .server_locations
            .take()
            .map(|(routes, updated_srv_locs)| {
                self.server_locations.commit(routes);
                updated_srv_locs
            })
            .unwrap_or_default();
        if plan.reload_plugins {
            self.plugins
                .remove_unconfigured(&plan.projected.plugins, &self.locations);
        }
        (updated_plugins, updated_locs, updated_srv_locs)
    }

    async fn notify_routing_and_plugin_updates(
        &self,
        plan: &HotReloadPlan,
        updated_plugins: &[String],
        updated_locs: &[String],
        updated_srv_locs: &[String],
    ) {
        if plan.reload_plugins {
            info!(target: LOG_TARGET, "reload plugin success");
        }
        if !updated_plugins.is_empty() {
            self.notify_category("Plugin", updated_plugins).await;
        }
        if plan.reload_locations {
            info!(target: LOG_TARGET, "reload location success");
            self.notify_category("Location", updated_locs).await;
        }
        if plan.reload_locations || plan.reload_server_locations {
            info!(target: LOG_TARGET, "reload server location success");
        }
        if plan.reload_server_locations {
            self.notify_category("Server Location", updated_srv_locs)
                .await;
        }
    }

    async fn commit_certificates(
        &self,
        current: &PingapConfig,
        plan: &HotReloadPlan,
        running_config: &mut PingapConfig,
        handed_to_acme: &mut Vec<String>,
        fail_messages: &mut Vec<String>,
        failed_certs: &mut HashSet<String>,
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
            restore_failed_map_entries(
                &mut running_config.certificates,
                &current.certificates,
                &report.failed_names,
            );
            failed_certs.extend(report.failed_names.iter().cloned());
            fail_messages.push(report.error_messages.clone());
            error!(
                target: LOG_TARGET,
                error = report.error_messages,
                "parse certificate fail"
            );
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
            let names = live_handed.join(",");
            info!(
                target: LOG_TARGET,
                certificates = names,
                "reload certificate of acme success"
            );
            self.effects
                .notify(NotificationData {
                    category: "reload_config".to_string(),
                    level: NotificationLevel::Info,
                    message: format!(
                        "Certificate({names}) of acme is modified"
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
            info!(target: LOG_TARGET, "reload certificate success");
            self.notify_category("Certificate", &updated_other).await;
        }
    }

    async fn commit_server_runtimes(
        &self,
        current: &PingapConfig,
        prepared_runtimes: Vec<PreparedServerRuntime>,
        running_config: &mut PingapConfig,
        fail_messages: &mut Vec<String>,
        failed_servers: &mut HashSet<String>,
    ) {
        if prepared_runtimes.is_empty() {
            return;
        }
        let mut reloaded = Vec::new();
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
                    let error = err.to_string();
                    error!(
                        target: LOG_TARGET,
                        name,
                        error,
                        "reload server runtime fail"
                    );
                    fail_messages
                        .push(format!("server({name}) reload fail: {error}"));
                    failed_servers.insert(name);
                },
            }
        }
        restore_failed_server_runtimes(current, running_config, failed_servers);
        if !reloaded.is_empty() {
            reloaded.sort();
            info!(
                target: LOG_TARGET,
                servers = reloaded.join(","),
                "reload server runtime success"
            );
            self.notify_category("Server", &reloaded).await;
        }
    }

    async fn commit_streams(
        &self,
        current: &PingapConfig,
        prepared_streams: Option<super::super::stores::PreparedStreams>,
        running_config: &mut PingapConfig,
        fail_messages: &mut Vec<String>,
        failed_streams: &mut HashSet<String>,
    ) -> bool {
        let Some(prepared) = prepared_streams else {
            return false;
        };
        let report = self.streams.commit(prepared, &self.listeners);
        restore_failed_map_entries(
            &mut running_config.streams,
            &current.streams,
            &report.failed_names,
        );
        failed_streams.extend(report.failed_names.iter().cloned());
        let active: Vec<&str> =
            running_config.streams.keys().map(String::as_str).collect();
        self.effects.forget_removed_streams(&active);
        if !report.updated.is_empty() {
            self.notify_category("Stream", &report.updated).await;
        }
        if report.error_messages.is_empty() {
            info!(target: LOG_TARGET, "reload stream success");
            return false;
        }
        let err = report.error_messages.join(";");
        error!(target: LOG_TARGET, error = err, "reload stream fail");
        fail_messages.extend(report.error_messages);
        true
    }

    pub(super) async fn report_left_for_restart(&self, left: &[String]) {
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
}

fn restore_failed_server_runtimes(
    current: &PingapConfig,
    running_config: &mut PingapConfig,
    failed_servers: &HashSet<String>,
) {
    if failed_servers.is_empty() {
        return;
    }
    running_config
        .basic
        .error_template
        .clone_from(&current.basic.error_template);
    for name in failed_servers {
        if let (Some(running), Some(prev)) = (
            running_config.servers.get_mut(name),
            current.servers.get(name),
        ) {
            restore_server_runtime_fields(running, prev);
        }
    }
}

fn restore_failed_map_entries<V: Clone>(
    target: &mut std::collections::HashMap<String, V>,
    source: &std::collections::HashMap<String, V>,
    failed_names: &HashSet<String>,
) {
    for name in failed_names {
        match source.get(name) {
            Some(prev) => {
                target.insert(name.clone(), prev.clone());
            },
            None => {
                target.remove(name);
            },
        }
    }
}

fn warn_cold_start_upgrade_sock(
    current: &PingapConfig,
    running: &PingapConfig,
) {
    if current.basic.upgrade_sock != running.basic.upgrade_sock {
        warn!(
            target: LOG_TARGET,
            configured = ?running.basic.upgrade_sock,
            "basic.upgrade_sock only takes effect on a cold start; stop and start pingap to apply the new socket"
        );
    }
}
