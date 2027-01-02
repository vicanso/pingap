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

use arc_swap::ArcSwap;
use pingap_config::{BasicConf, ServerConf as PingapServerConf};
use pingap_core::{NotificationData, NotificationSender};
use pingap_logger::{LoggerReloadHandle, reload_log_filter};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info};

static LOG_TARGET: &str = "main::runtime_effects";

/// Private seam isolating process-global side effects triggered by config
/// reload commits from the in-memory state machine and isolated unit tests.
pub(crate) trait ReloadEffects: Send + Sync {
    fn apply_identity(
        &self,
        name: Option<&str>,
        labels: Option<&[String]>,
    ) -> Result<(), String>;

    fn reload_webhook(&self, current: &mut BasicConf, next: &BasicConf)
    -> bool;

    fn webhook_sender(&self) -> Option<Arc<NotificationSender>>;

    fn apply_trusted_proxies(&self, proxies: Option<&[String]>);

    fn apply_process_timeouts(
        &self,
        shutdown_drain_delay: Option<Duration>,
        restart_ready_timeout: Option<Duration>,
    );

    fn apply_traffic_config(&self, basic: &BasicConf);

    fn reload_log_level(&self, level: Option<&str>) -> Result<bool, String>;

    fn validate_server_observability(
        &self,
        name: &str,
        conf: &PingapServerConf,
    ) -> Result<(), String>;

    fn reload_server_tracer(
        &self,
        name: &str,
        endpoint: Option<&str>,
    ) -> Result<(), String>;

    fn forget_removed_streams(&self, active_names: &[&str]);

    fn hand_over_acme(&self, handed: &[String]);

    fn record_config_reload(&self, success: bool);

    fn notify<'a>(
        &'a self,
        data: NotificationData,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

    fn request_restart<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
}

/// Production [`ReloadEffects`] adapter delegating to process-wide subsystems
/// (identity, OTel, webhook, trusted proxies, traffic persistence, ACME,
/// logger reload handle, and graceful daemon restart).
#[derive(Clone, Default)]
pub(crate) struct ProcessReloadEffects {
    logger: Option<(LoggerReloadHandle, Arc<ArcSwap<String>>)>,
}

impl ProcessReloadEffects {
    #[must_use]
    pub(crate) fn new(
        logger: Option<(LoggerReloadHandle, Arc<ArcSwap<String>>)>,
    ) -> Self {
        Self { logger }
    }
}

impl ReloadEffects for ProcessReloadEffects {
    fn apply_identity(
        &self,
        name: Option<&str>,
        labels: Option<&[String]>,
    ) -> Result<(), String> {
        let parsed_labels =
            pingap_core::parse_labels(labels.unwrap_or_default())?;
        let identity = pingap_core::Identity::new(name, parsed_labels);
        #[cfg(feature = "tracing")]
        pingap_otel::reload_resource_attributes(
            crate::app::trace_attributes_from_identity(&identity),
        )?;
        pingap_core::set_identity(identity);
        Ok(())
    }

    fn reload_webhook(
        &self,
        current: &mut BasicConf,
        next: &BasicConf,
    ) -> bool {
        crate::webhook::reload_webhook_notification_sender(current, next)
    }

    fn webhook_sender(&self) -> Option<Arc<NotificationSender>> {
        crate::webhook::get_webhook_sender()
    }

    fn apply_trusted_proxies(&self, proxies: Option<&[String]>) {
        let owned = proxies.map(|slice| slice.to_vec());
        pingap_core::set_trusted_proxies(&owned);
    }

    fn apply_process_timeouts(
        &self,
        shutdown_drain_delay: Option<Duration>,
        restart_ready_timeout: Option<Duration>,
    ) {
        crate::process::set_shutdown_drain_delay(shutdown_drain_delay);
        crate::process::set_restart_ready_timeout(restart_ready_timeout);
    }

    fn apply_traffic_config(&self, basic: &BasicConf) {
        crate::process::apply_traffic_basic_conf(basic);
    }

    fn reload_log_level(&self, level: Option<&str>) -> Result<bool, String> {
        let Some((handle, current)) = &self.logger else {
            return Ok(false);
        };
        let next = level.unwrap_or_default().to_string();
        let prev = current.load();
        if next == **prev {
            return Ok(false);
        }
        info!(
            target: LOG_TARGET,
            current_level = prev.as_str(),
            new_level = next.as_str(),
            "reload log level"
        );
        reload_log_filter(handle, &next).map_err(|e| {
            error!(target: LOG_TARGET, error = %e, "reload log level fail");
            e.to_string()
        })?;
        current.store(Arc::new(next));
        Ok(true)
    }

    fn validate_server_observability(
        &self,
        name: &str,
        conf: &PingapServerConf,
    ) -> Result<(), String> {
        #[cfg(feature = "tracing")]
        {
            if let Some(otlp) = conf
                .otlp_exporter
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                pingap_otel::validate_endpoint(otlp).map_err(|e| {
                    format!("server \"{name}\" is invalid: {e}")
                })?;
            }
            if let Some(prom) = conf
                .prometheus_metrics
                .as_deref()
                .map(str::trim)
                .filter(|v| pingap_proxy::is_prometheus_push_metrics(Some(v)))
            {
                pingap_performance::parse_push_metrics_target(prom).map_err(
                    |e| format!("server \"{name}\" is invalid: {e}"),
                )?;
            }
        }
        #[cfg(not(feature = "tracing"))]
        let _ = (name, conf);
        Ok(())
    }

    fn reload_server_tracer(
        &self,
        name: &str,
        endpoint: Option<&str>,
    ) -> Result<(), String> {
        #[cfg(feature = "tracing")]
        {
            pingap_otel::reload_server_tracer(name, endpoint).map(|_| ())
        }
        #[cfg(not(feature = "tracing"))]
        {
            let _ = (name, endpoint);
            Ok(())
        }
    }

    fn forget_removed_streams(&self, active_names: &[&str]) {
        pingap_performance::forget_removed_streams(active_names);
    }

    fn hand_over_acme(&self, handed: &[String]) {
        pingap_acme::hand_over(handed);
    }

    fn record_config_reload(&self, success: bool) {
        pingap_performance::record_config_reload(success);
    }

    fn notify<'a>(
        &'a self,
        data: NotificationData,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            crate::webhook::send_notification(data).await;
        })
    }

    fn request_restart<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            crate::process::restart().await;
            Ok(())
        })
    }
}

#[cfg(test)]
pub(crate) mod test_recorder {
    use super::*;
    use parking_lot::Mutex;
    use pingap_core::Identity;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// In-memory [`ReloadEffects`] double recording every committed effect
    /// without mutating process-wide globals.
    #[derive(Default)]
    pub(crate) struct RecordedReloadEffects {
        pub(crate) identities: Mutex<Vec<Identity>>,
        pub(crate) trusted_proxies: Mutex<Vec<Option<Vec<String>>>>,
        pub(crate) drain_delays: Mutex<Vec<Option<Duration>>>,
        pub(crate) restart_ready_timeouts: Mutex<Vec<Option<Duration>>>,
        pub(crate) traffic_configs: Mutex<Vec<(Option<bool>, Option<String>)>>,
        pub(crate) log_levels: Mutex<Vec<String>>,
        pub(crate) server_tracers: Mutex<HashMap<String, Option<String>>>,
        pub(crate) acme_handed: Mutex<Vec<Vec<String>>>,
        pub(crate) reload_metrics: Mutex<Vec<bool>>,
        pub(crate) notifications: Mutex<Vec<NotificationData>>,
        pub(crate) forgotten_stream_snapshots: Mutex<Vec<Vec<String>>>,
        pub(crate) restart_requests: AtomicUsize,
        pub(crate) fail_tracer_reload: AtomicBool,
        pub(crate) fail_log_level: AtomicBool,
        pub(crate) before_commit_hook:
            Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    }

    impl RecordedReloadEffects {
        #[must_use]
        pub(crate) fn new() -> Self {
            Self::default()
        }
    }

    impl ReloadEffects for RecordedReloadEffects {
        fn apply_identity(
            &self,
            name: Option<&str>,
            labels: Option<&[String]>,
        ) -> Result<(), String> {
            let parsed = pingap_core::parse_labels(labels.unwrap_or_default())?;
            let id = Identity::new(name, parsed);
            self.identities.lock().push(id);
            Ok(())
        }

        fn reload_webhook(
            &self,
            current: &mut BasicConf,
            next: &BasicConf,
        ) -> bool {
            let unchanged =
                !super::super::plan::webhook_basic_changed(current, next);
            if !unchanged {
                current.webhook.clone_from(&next.webhook);
                current.webhook_type.clone_from(&next.webhook_type);
                current
                    .webhook_notifications
                    .clone_from(&next.webhook_notifications);
                current.webhook_batch_window = next.webhook_batch_window;
                current.webhook_batch_max_events =
                    next.webhook_batch_max_events;
                current
                    .webhook_min_level
                    .clone_from(&next.webhook_min_level);
                current.webhook_headers.clone_from(&next.webhook_headers);
                current.webhook_secret.clone_from(&next.webhook_secret);
                current.webhook_template.clone_from(&next.webhook_template);
                current.webhook_retries = next.webhook_retries;
            }
            !unchanged
        }

        fn webhook_sender(&self) -> Option<Arc<NotificationSender>> {
            if let Some(hook) = self.before_commit_hook.lock().take() {
                hook();
            }
            None
        }

        fn apply_trusted_proxies(&self, proxies: Option<&[String]>) {
            self.trusted_proxies
                .lock()
                .push(proxies.map(|p| p.to_vec()));
        }

        fn apply_process_timeouts(
            &self,
            shutdown_drain_delay: Option<Duration>,
            restart_ready_timeout: Option<Duration>,
        ) {
            self.drain_delays.lock().push(shutdown_drain_delay);
            self.restart_ready_timeouts
                .lock()
                .push(restart_ready_timeout);
        }

        fn apply_traffic_config(&self, basic: &BasicConf) {
            self.traffic_configs
                .lock()
                .push((basic.traffic_enabled, basic.traffic_file.clone()));
        }

        fn reload_log_level(
            &self,
            level: Option<&str>,
        ) -> Result<bool, String> {
            if self.fail_log_level.load(Ordering::Relaxed) {
                return Err("injected log level reload error".to_string());
            }
            let next = level.unwrap_or_default().to_string();
            let mut levels = self.log_levels.lock();
            if levels.last() == Some(&next) {
                return Ok(false);
            }
            levels.push(next);
            Ok(true)
        }

        fn validate_server_observability(
            &self,
            name: &str,
            conf: &PingapServerConf,
        ) -> Result<(), String> {
            ProcessReloadEffects::default()
                .validate_server_observability(name, conf)
        }

        fn reload_server_tracer(
            &self,
            name: &str,
            endpoint: Option<&str>,
        ) -> Result<(), String> {
            if self.fail_tracer_reload.load(Ordering::Relaxed) {
                return Err(format!("injected tracer reload error for {name}"));
            }
            self.server_tracers.lock().insert(
                name.to_string(),
                endpoint
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            );
            Ok(())
        }

        fn forget_removed_streams(&self, active_names: &[&str]) {
            self.forgotten_stream_snapshots
                .lock()
                .push(active_names.iter().map(|s| (*s).to_string()).collect());
        }

        fn hand_over_acme(&self, handed: &[String]) {
            if !handed.is_empty() {
                self.acme_handed.lock().push(handed.to_vec());
            }
        }

        fn record_config_reload(&self, success: bool) {
            self.reload_metrics.lock().push(success);
        }

        fn notify<'a>(
            &'a self,
            data: NotificationData,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
            self.notifications.lock().push(data);
            Box::pin(async {})
        }

        fn request_restart<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>
        {
            self.restart_requests.fetch_add(1, Ordering::Relaxed);
            Box::pin(async { Ok(()) })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use std::net::IpAddr;

    #[test]
    fn test_process_reload_effects_apply_identity_rejects_invalid_and_updates_valid()
     {
        static IDENTITY_TEST_LOCK: parking_lot::Mutex<()> =
            parking_lot::Mutex::new(());
        struct IdentityReset;
        impl Drop for IdentityReset {
            fn drop(&mut self) {
                pingap_core::set_identity(pingap_core::Identity::default());
            }
        }

        let _lock = IDENTITY_TEST_LOCK.lock();
        let _reset = IdentityReset;
        pingap_core::set_identity(pingap_core::Identity::default());

        let effects = ProcessReloadEffects::default();

        // Invalid labels are rejected before updating global identity.
        for bad_label in ["missing-colon", "bad.key:val", "env:$FILE:/secret"] {
            let err = effects
                .apply_identity(
                    Some("should-not-apply"),
                    Some(&[bad_label.to_string()]),
                )
                .unwrap_err();
            assert_eq!(true, err.contains("labels:"), "{bad_label}: {err}");
            assert_eq!("pingap", pingap_core::get_identity().name);
        }

        effects
            .apply_identity(
                Some("edge-effects"),
                Some(&["env:staging".to_string()]),
            )
            .unwrap();
        let current = pingap_core::get_identity();
        assert_eq!("edge-effects", current.name);
        assert_eq!(Some("staging"), current.label("env"));
    }

    #[test]
    fn test_process_reload_effects_reload_log_level_noop_and_reload() {
        let none_effects = ProcessReloadEffects::new(None);
        assert_eq!(Ok(false), none_effects.reload_log_level(Some("debug")));

        let (layer, handle): (
            tracing_subscriber::reload::Layer<_, tracing_subscriber::Registry>,
            LoggerReloadHandle,
        ) = tracing_subscriber::reload::Layer::new(
            pingap_logger::new_env_filter("info"),
        );
        let current = Arc::new(ArcSwap::from_pointee("info".to_string()));
        let effects =
            ProcessReloadEffects::new(Some((handle, current.clone())));

        // Identical level is a no-op.
        assert_eq!(Ok(false), effects.reload_log_level(Some("info")));
        assert_eq!("info", current.load().as_str());

        // Distinct level reloads the filter and updates the tracked level.
        assert_eq!(Ok(true), effects.reload_log_level(Some("debug")));
        assert_eq!("debug", current.load().as_str());

        // Dropping the backing layer causes filter modification to fail without
        // mutating `current`.
        drop(layer);
        let err = effects.reload_log_level(Some("warn")).unwrap_err();
        assert_eq!(false, err.is_empty());
        assert_eq!("debug", current.load().as_str());
    }

    #[tokio::test]
    async fn test_process_reload_effects_trusted_proxies_and_process_timeouts()
    {
        struct ResetGuard;
        impl Drop for ResetGuard {
            fn drop(&mut self) {
                pingap_core::set_trusted_proxies(&None);
                crate::process::set_shutdown_drain_delay(None);
                crate::process::set_restart_ready_timeout(None);
            }
        }

        let _proxy_lock =
            crate::validate::TRUSTED_PROXIES_TEST_LOCK.lock().await;
        let _proc_lock = crate::process::SHUTDOWN_STATE_TEST_LOCK.lock().await;
        let _reset = ResetGuard;

        let effects = ProcessReloadEffects::default();
        let ip: IpAddr = "10.99.1.2".parse().unwrap();
        effects.apply_trusted_proxies(Some(&["10.99.0.0/16".to_string()]));
        assert_eq!(true, pingap_core::has_trusted_proxies());
        assert_eq!(true, pingap_core::is_trusted_proxy(ip));

        effects.apply_trusted_proxies(None);
        assert_eq!(false, pingap_core::has_trusted_proxies());

        effects.apply_process_timeouts(
            Some(Duration::from_secs(7)),
            Some(Duration::from_secs(19)),
        );
        assert_eq!(
            Duration::from_secs(7),
            crate::process::shutdown_drain_delay()
        );
        assert_eq!(
            Duration::from_secs(19),
            crate::process::restart_ready_timeout()
        );
    }
}
