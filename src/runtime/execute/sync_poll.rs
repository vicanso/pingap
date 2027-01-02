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

use super::super::plan::effective_upstreams_for_config;
use super::{
    LOG_TARGET, ProxyRuntime, ReloadMode, ReloadOutcome, ReloadSource,
    TlsFilesReloadReport,
};
use pingap_config::PingapConfig;
use pingap_core::{NotificationData, NotificationLevel};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{error, info};

pub(super) const RETRY_FAILED_AFTER: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct ReloadLoopState {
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

impl ProxyRuntime {
    /// Polls configured storage, deduplicates unchanged/recently-failed raw
    /// documents, applies Docker route overlays when active, and commits the
    /// hot reload.
    pub async fn sync_storage(
        self: &Arc<Self>,
        mode: ReloadMode,
    ) -> Result<ReloadOutcome, String> {
        let document = self.load_storage_document().await?;
        let raw_hash = document_hash(&document);
        let restart_eligible =
            mode == ReloadMode::AutoRestart && !self.only_hot_reload();
        if self.should_skip_poll(raw_hash, restart_eligible) {
            return Ok(ReloadOutcome::default());
        }

        let static_config =
            self.parse_and_check_document(document, raw_hash).await?;

        let source = if self.capabilities().docker_labels_reloadable {
            ReloadSource::StaticWithDockerOverlay(&static_config)
        } else {
            ReloadSource::Explicit(&static_config)
        };

        match self.execute_reload(source, mode).await {
            Ok(outcome) => {
                if outcome.applied_whole {
                    self.record_seen_success(
                        raw_hash,
                        restart_eligible && !outcome.restart_requested,
                    );
                } else {
                    let _ = self
                        .record_failed_doc(raw_hash, "partial reload rollback");
                }
                Ok(outcome)
            },
            Err(err) => {
                self.handle_sync_storage_error(
                    raw_hash,
                    "apply config fail",
                    &err,
                )
                .await;
                Err(err)
            },
        }
    }

    async fn load_storage_document(
        &self,
    ) -> Result<pingap_config::PingapTomlConfig, String> {
        match self.config_manager.load_all().await {
            Ok(doc) => {
                self.mark_load_succeeded();
                Ok(doc)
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
                Err(msg)
            },
        }
    }

    async fn parse_and_check_document(
        &self,
        document: pingap_config::PingapTomlConfig,
        raw_hash: u64,
    ) -> Result<PingapConfig, String> {
        let strict = self.strict_override();
        let static_config = match tokio::task::spawn_blocking(move || {
            check_document_unknown_keys(&document, strict)?;
            document
                .to_running_config(pingap_config::MissingReference::Refuse)
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())
        .and_then(|res| res)
        {
            Ok(cfg) => cfg,
            Err(msg) => {
                self.handle_sync_storage_error(
                    raw_hash,
                    "parse config fail",
                    &msg,
                )
                .await;
                return Err(msg);
            },
        };

        if let Err(msg) = check_config_build_keys(&static_config, strict) {
            self.handle_sync_storage_error(
                raw_hash,
                "validate config fail",
                &msg,
            )
            .await;
            return Err(msg);
        }

        let running_snapshot = self.config_manager.get_current_config();
        crate::validate::check_settings_without_effect(
            &static_config,
            &running_snapshot,
            !crate::validate::is_control_panel()
                && self.config_manager.support_events(),
        );
        Ok(static_config)
    }

    async fn handle_sync_storage_error(
        &self,
        raw_hash: u64,
        context: &str,
        err: &str,
    ) {
        if self.record_failed_doc(raw_hash, err) {
            error!(target: LOG_TARGET, error = err, "{context}");
            self.effects.record_config_reload(false);
            self.effects
                .notify(NotificationData {
                    category: "reload_config_fail".to_string(),
                    level: NotificationLevel::Error,
                    message: err.to_string(),
                    ..Default::default()
                })
                .await;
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
        log_tls_file_errors(&cert_errors, &listener_poll.errors, &up_errors);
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
            info!(
                target: LOG_TARGET,
                certificates = report.updated_certificates.join(","),
                "reload certificate success"
            );
            self.notify_category("Certificate", &report.updated_certificates)
                .await;
        }
        if !report.updated_servers.is_empty() {
            info!(
                target: LOG_TARGET,
                servers = report.updated_servers.join(","),
                "reload server TLS client auth files success"
            );
            self.notify_category("Server", &report.updated_servers)
                .await;
        }
        if !report.updated_streams.is_empty() {
            info!(
                target: LOG_TARGET,
                streams = report.updated_streams.join(","),
                "reload stream TLS client auth files success"
            );
            self.notify_category("Stream", &report.updated_streams)
                .await;
        }
        if !report.updated_upstreams.is_empty() {
            info!(
                target: LOG_TARGET,
                upstreams = report.updated_upstreams.join(","),
                "reload upstream TLS files success"
            );
            self.notify_category("Upstream", &report.updated_upstreams)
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

    pub(super) async fn notify_category(&self, label: &str, list: &[String]) {
        self.effects
            .notify(NotificationData {
                category: "reload_config".to_string(),
                level: NotificationLevel::Info,
                message: format_reload_message(label, list),
                ..Default::default()
            })
            .await;
    }

    pub(super) fn record_left_certs(&self, now: &[String]) -> bool {
        let mut state = self.reload_state.lock();
        if state.last_left_certs.as_slice() == now {
            return false;
        }
        state.last_left_certs = now.to_vec();
        !now.is_empty()
    }

    pub(super) fn record_restart_needed(&self, now: &[String]) -> bool {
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
        state.last_seen = None;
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

    #[cfg(test)]
    pub(super) fn expire_failed_doc_state(&self) {
        let mut state = self.reload_state.lock();
        if let Some(failed) = &mut state.last_failed {
            failed.at -= RETRY_FAILED_AFTER + Duration::from_secs(1);
        }
    }
}

fn check_document_unknown_keys(
    document: &pingap_config::PingapTomlConfig,
    strict: Option<bool>,
) -> Result<(), String> {
    let res = match strict {
        Some(s) => crate::validate::check_unknown_keys_with_strict(document, s),
        None => crate::validate::check_unknown_keys(document),
    };
    res.map_err(|e| e.to_string())
}

fn check_config_build_keys(
    config: &PingapConfig,
    strict: Option<bool>,
) -> Result<(), String> {
    let res = match strict {
        Some(s) => crate::validate::check_build_keys_with_strict(config, s),
        None => crate::validate::check_build_keys(config),
    };
    res.map_err(|e| e.to_string())
}

fn document_hash(document: &pingap_config::PingapTomlConfig) -> u64 {
    let mut hasher = DefaultHasher::new();
    document.to_toml().unwrap_or_default().hash(&mut hasher);
    document.referenced_files_hash().hash(&mut hasher);
    hasher.finish()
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

fn log_tls_file_errors(
    cert_errors: &str,
    listener_errors: &[String],
    up_errors: &[String],
) {
    if !cert_errors.is_empty() {
        error!(target: LOG_TARGET, error = cert_errors, "parse certificate fail");
    }
    if !listener_errors.is_empty() {
        error!(
            target: LOG_TARGET,
            error = listener_errors.join(";"),
            "reload listener TLS client auth fail"
        );
    }
    if !up_errors.is_empty() {
        error!(
            target: LOG_TARGET,
            error = up_errors.join(";"),
            "reload upstream TLS files fail"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_config::new_memory_config_manager;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_reload_loop_state_record_failed_doc_expiry_and_distinct_error() {
        let manager = Arc::new(new_memory_config_manager("", None));
        let (rt, _) = ProxyRuntime::new_for_test(manager);

        // First failure on `hash = 10` is reported as news.
        assert_eq!(true, rt.record_failed_doc(10, "err A"));
        assert_eq!(true, rt.should_skip_poll(10, false));
        assert_eq!(true, rt.should_skip_poll(10, true));

        // Immediate repeat with the same error is suppressed.
        assert_eq!(false, rt.record_failed_doc(10, "err A"));

        // Distinct error on the same hash re-notifies immediately.
        assert_eq!(true, rt.record_failed_doc(10, "err B"));

        // Expiring past `RETRY_FAILED_AFTER` (60s) allows retry and re-notifies
        // even for the same hash and error message.
        rt.expire_failed_doc_state();
        assert_eq!(false, rt.should_skip_poll(10, false));
        assert_eq!(true, rt.record_failed_doc(10, "err B"));
        assert_eq!(true, rt.should_skip_poll(10, false));

        // Different hash notifies immediately as well.
        assert_eq!(true, rt.record_failed_doc(11, "err B"));
    }

    #[test]
    fn test_reload_loop_state_load_failure_and_should_skip_poll() {
        let manager = Arc::new(new_memory_config_manager("", None));
        let (rt, _) = ProxyRuntime::new_for_test(manager);

        assert_eq!(true, rt.load_failure_is_news());
        assert_eq!(false, rt.load_failure_is_news());
        rt.mark_load_succeeded();
        assert_eq!(true, rt.load_failure_is_news());

        rt.record_seen_success(42, false);
        assert_eq!(true, rt.should_skip_poll(42, false));
        // Mode upgrade from `HotReloadOnly` to `AutoRestart` bypasses skip.
        assert_eq!(false, rt.should_skip_poll(42, true));

        rt.record_seen_success(42, true);
        assert_eq!(true, rt.should_skip_poll(42, false));
        assert_eq!(true, rt.should_skip_poll(42, true));
    }
}
