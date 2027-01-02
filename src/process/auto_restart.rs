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

use crate::runtime::{ProxyRuntime, ReloadMode};
use async_trait::async_trait;
use pingap_config::Observer;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio::time::interval;
use tracing::{error, info};

static LOG_TARGET: &str = "main::auto_restart";
static AUTO_RESTART_NAME: &str = "auto_restart";
static OBSERVER_NAME: &str = "configObserver";

const MIN_DELAY: u32 = 500;
const MAX_DELAY: u32 = 60 * 1000;
/// How long a watch has to hold before error backoff resets to [`MIN_DELAY`].
const WATCH_HELD: Duration = Duration::from_secs(60);

/// Computes `(tick_period, restart_unit)` from the configured check interval
/// (or `fallback` when unset). `tick_period` is clamped to `[100ms, 10s]` so
/// hot-reload checks run at least every 10s while full restarts offer on
/// `restart_unit` multiples.
pub(crate) fn compute_poll_schedule(
    configured: Option<Duration>,
    fallback: Duration,
) -> (Duration, u32) {
    let interval = configured
        .unwrap_or(fallback)
        .max(Duration::from_millis(100));
    let unit = Duration::from_secs(10);
    let restart_unit = if interval > unit {
        u32::try_from((interval.as_secs() / unit.as_secs()).max(1))
            .unwrap_or(u32::MAX)
    } else {
        1
    };
    (interval.min(unit), restart_unit)
}

fn build_delayed_interval(period_duration: Duration) -> tokio::time::Interval {
    let mut period = tokio::time::interval_at(
        tokio::time::Instant::now() + period_duration,
        period_duration,
    );
    period.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    period
}

/// Periodic storage & file-backed TLS reload driver attached to a
/// [`ProxyRuntime`].
pub struct AutoRestartService {
    fallback_interval: Duration,
    running_hot_reload: AtomicBool,
    runtime: Arc<ProxyRuntime>,
}

/// Creates an [`AutoRestartService`] polling storage and TLS files for
/// `runtime`.
#[must_use]
pub fn new_auto_restart_service(
    runtime: Arc<ProxyRuntime>,
    interval: Duration,
) -> AutoRestartService {
    AutoRestartService {
        fallback_interval: interval,
        running_hot_reload: AtomicBool::new(false),
        runtime,
    }
}

impl AutoRestartService {
    fn current_schedule(&self) -> (Duration, u32) {
        let configured = self
            .runtime
            .config_manager()
            .get_current_config()
            .basic
            .auto_restart_check_interval;
        compute_poll_schedule(configured, self.fallback_interval)
    }

    fn sync_schedule(
        &self,
        current_tick_period: &mut Duration,
        restart_unit: &mut u32,
        period: &mut tokio::time::Interval,
    ) {
        let (next_tick_period, next_restart_unit) = self.current_schedule();
        *restart_unit = next_restart_unit;
        if next_tick_period != *current_tick_period {
            *current_tick_period = next_tick_period;
            *period = build_delayed_interval(next_tick_period);
        }
    }

    async fn run_tick(&self, count: u32, restart_unit: u32) {
        let hot_reload_only = self.runtime.only_hot_reload()
            || count == 0
            || !count.is_multiple_of(restart_unit);
        self.running_hot_reload
            .store(hot_reload_only, Ordering::Relaxed);
        let mode = if hot_reload_only {
            ReloadMode::HotReloadOnly
        } else {
            ReloadMode::AutoRestart
        };
        let _ = self.runtime.poll_tls_files().await;
        let _ = self.runtime.sync_storage(mode).await;
    }
}

#[async_trait]
impl BackgroundService for AutoRestartService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let (mut current_tick_period, mut restart_unit) =
            self.current_schedule();
        info!(
            target: LOG_TARGET,
            name = AUTO_RESTART_NAME,
            interval = pingap_util::format_duration(current_tick_period)
                .to_string(),
            "background service is running",
        );
        if *shutdown.borrow() {
            return;
        }
        let mut period = build_delayed_interval(current_tick_period);
        let mut count: u32 = 0;

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    info!(
                        target: LOG_TARGET,
                        name = AUTO_RESTART_NAME,
                        "background service is shutting down"
                    );
                    break;
                }
                _ = period.tick() => {
                    self.run_tick(count, restart_unit).await;
                    count = count.wrapping_add(1);
                    self.sync_schedule(
                        &mut current_tick_period,
                        &mut restart_unit,
                        &mut period,
                    );
                }
            }
        }
    }
}

/// Real-time watch-stream driver + periodic fallback poller for
/// observer-capable config backends (`etcd://`).
pub struct ConfigObserverService {
    runtime: Arc<ProxyRuntime>,
    interval: Duration,
    delay: AtomicU32,
}

/// Creates a [`ConfigObserverService`] bound to `runtime`.
#[must_use]
pub fn new_observer_service(
    runtime: Arc<ProxyRuntime>,
    interval: Duration,
) -> ConfigObserverService {
    ConfigObserverService {
        runtime,
        interval,
        delay: AtomicU32::new(MIN_DELAY),
    }
}

enum WatchEvent {
    Started,
    Changed,
    Idle,
}

impl ConfigObserverService {
    async fn next_change(
        &self,
        observer: Option<Observer>,
    ) -> (Option<Observer>, Result<WatchEvent, pingap_config::Error>) {
        let Some(mut current) = observer else {
            return match self.runtime.config_manager().observe().await {
                Ok(obs) => (Some(obs), Ok(WatchEvent::Started)),
                Err(e) => (None, Err(e)),
            };
        };
        match current.watch().await {
            Ok(true) => (Some(current), Ok(WatchEvent::Changed)),
            Ok(false) => (Some(current), Ok(WatchEvent::Idle)),
            Err(e) => (None, Err(e)),
        }
    }

    fn effective_interval(&self) -> Duration {
        self.runtime
            .config_manager()
            .get_current_config()
            .basic
            .auto_restart_check_interval
            .unwrap_or(self.interval)
            .max(Duration::from_millis(100))
    }

    fn maybe_reset_period(
        &self,
        current_interval: &mut Duration,
        period: &mut tokio::time::Interval,
    ) {
        let effective = self.effective_interval();
        if effective != *current_interval {
            *current_interval = effective;
            *period = build_delayed_interval(effective);
        }
    }

    async fn run_poll_and_sync(
        &self,
        mode: ReloadMode,
        current_interval: &mut Duration,
        period: &mut tokio::time::Interval,
    ) {
        let _ = self.runtime.poll_tls_files().await;
        let _ = self.runtime.sync_storage(mode).await;
        self.maybe_reset_period(current_interval, period);
    }

    async fn handle_watch_result(
        &self,
        result: Result<WatchEvent, pingap_config::Error>,
        watching_since: &mut Option<Instant>,
        shutdown: &mut ShutdownWatch,
        current_interval: &mut Duration,
        period: &mut tokio::time::Interval,
    ) -> bool {
        let mut delay = self.delay.load(Ordering::Relaxed);
        match result {
            Ok(event) => {
                match event {
                    WatchEvent::Started => {
                        *watching_since = Some(Instant::now());
                    },
                    WatchEvent::Changed => {
                        if delay > MIN_DELAY {
                            self.delay.store(MIN_DELAY, Ordering::Relaxed);
                        }
                    },
                    WatchEvent::Idle => {},
                }
                if !matches!(event, WatchEvent::Idle) {
                    self.run_poll_and_sync(
                        ReloadMode::HotReloadOnly,
                        current_interval,
                        period,
                    )
                    .await;
                }
                false
            },
            Err(e) => {
                error!(
                    target: LOG_TARGET,
                    error = %e,
                    "observe updated fail"
                );
                let held = watching_since
                    .take()
                    .is_some_and(|since| since.elapsed() >= WATCH_HELD);
                if held {
                    delay = MIN_DELAY;
                }
                if wait_backoff_or_shutdown(delay, shutdown).await {
                    return true;
                }
                self.delay
                    .store((delay * 2).min(MAX_DELAY), Ordering::Relaxed);
                false
            },
        }
    }
}

async fn wait_backoff_or_shutdown(
    delay_ms: u32,
    shutdown: &mut ShutdownWatch,
) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    tokio::select! {
        _ = shutdown.changed() => true,
        _ = tokio::time::sleep(Duration::from_millis(u64::from(delay_ms))) => false,
    }
}

#[async_trait]
impl BackgroundService for ConfigObserverService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        if !self.runtime.config_manager().support_observer() {
            return;
        }
        let mut current_interval = self.effective_interval();
        let period_human = pingap_util::format_duration(current_interval);

        info!(
            target: LOG_TARGET,
            name = OBSERVER_NAME,
            interval = period_human.to_string(),
            "background service is running",
        );
        let mut period = interval(current_interval);
        let mut watching_since: Option<Instant> = None;
        let next = self.next_change(None);
        tokio::pin!(next);

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    break;
                }
                _ = period.tick() => {
                    let mode = if self.runtime.only_hot_reload() {
                        ReloadMode::HotReloadOnly
                    } else {
                        ReloadMode::AutoRestart
                    };
                    self.run_poll_and_sync(
                        mode,
                        &mut current_interval,
                        &mut period,
                    )
                    .await;
                }
                (observer, result) = &mut next => {
                    if self
                        .handle_watch_result(
                            result,
                            &mut watching_since,
                            &mut shutdown,
                            &mut current_interval,
                            &mut period,
                        )
                        .await
                    {
                        break;
                    }
                    next.set(self.next_change(observer));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_config::MissingReference;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_compute_poll_schedule() {
        assert_eq!(
            (Duration::from_secs(10), 1),
            compute_poll_schedule(None, Duration::from_secs(10))
        );
        assert_eq!(
            (Duration::from_secs(2), 1),
            compute_poll_schedule(
                Some(Duration::from_secs(2)),
                Duration::from_secs(10)
            )
        );
        assert_eq!(
            (Duration::from_millis(100), 1),
            compute_poll_schedule(
                Some(Duration::from_millis(10)),
                Duration::from_secs(10)
            )
        );
        assert_eq!(
            (Duration::from_secs(10), 6),
            compute_poll_schedule(
                Some(Duration::from_secs(60)),
                Duration::from_secs(10)
            )
        );
    }

    #[tokio::test]
    async fn test_config_observer_service_aborts_error_backoff_on_shutdown() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let manager = Arc::new(
            pingap_config::new_etcd_config_manager(&format!(
                "etcd://127.0.0.1:{port}/pingap?connect_timeout=100ms&timeout=100ms"
            ))
            .unwrap(),
        );
        assert_eq!(true, manager.support_observer());

        let rt = ProxyRuntime::new(manager, None, None, true);
        let service = new_observer_service(rt, Duration::from_secs(60));
        service.delay.store(MAX_DELAY, Ordering::Relaxed);

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move {
            service.start(shutdown_rx).await;
        });

        tokio::time::sleep(Duration::from_millis(80)).await;
        let stop_started = Instant::now();
        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect(
                "ConfigObserverService must abort error backoff immediately on shutdown",
            )
            .unwrap();
        assert_eq!(true, stop_started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn test_auto_restart_service_reloads_interval_live() {
        let dir = tempfile::tempdir().unwrap();
        let conf_path = dir.path().join("pingap.toml");
        std::fs::write(
            &conf_path,
            "[basic]\nlog_level = \"error\"\nerror_template = \"v1\"\n",
        )
        .unwrap();

        let manager = Arc::new(
            pingap_config::new_file_config_manager(
                &conf_path.to_string_lossy(),
            )
            .unwrap(),
        );
        let initial = manager
            .load_all()
            .await
            .unwrap()
            .to_running_config(MissingReference::Refuse)
            .unwrap();
        manager.set_current_config(initial);

        std::fs::write(
            &conf_path,
            "[basic]\nlog_level = \"error\"\nerror_template = \"v2\"\nauto_restart_check_interval = \"1s\"\n",
        )
        .unwrap();

        let rt = ProxyRuntime::new(manager.clone(), None, None, true);
        let service = new_auto_restart_service(rt, Duration::from_millis(100));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move {
            service.start(shutdown_rx).await;
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if manager
                .get_current_config()
                .basic
                .auto_restart_check_interval
                == Some(Duration::from_secs(1))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            Some(Duration::from_secs(1)),
            manager
                .get_current_config()
                .basic
                .auto_restart_check_interval
        );
        assert_eq!(
            Some("v2".to_string()),
            manager.get_current_config().basic.error_template
        );

        std::fs::write(
            &conf_path,
            "[basic]\nlog_level = \"error\"\nerror_template = \"v3\"\nauto_restart_check_interval = \"1s\"\n",
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(
            Some("v2".to_string()),
            manager.get_current_config().basic.error_template
        );

        let v3_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < v3_deadline {
            if manager.get_current_config().basic.error_template
                == Some("v3".to_string())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            Some("v3".to_string()),
            manager.get_current_config().basic.error_template
        );

        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("AutoRestartService must exit promptly on shutdown")
            .unwrap();
    }

    #[tokio::test]
    async fn test_auto_restart_service_run_tick_modes() {
        let dir = tempfile::tempdir().unwrap();
        let conf_path = dir.path().join("pingap.toml");
        let base_toml = "[basic]\nthreads = 2\nlog_level = \"error\"\n";
        std::fs::write(&conf_path, base_toml).unwrap();

        let manager = Arc::new(
            pingap_config::new_file_config_manager(
                &conf_path.to_string_lossy(),
            )
            .unwrap(),
        );
        let initial = manager
            .load_all()
            .await
            .unwrap()
            .to_running_config(MissingReference::Refuse)
            .unwrap();
        manager.set_current_config(initial);

        // Write a restart-only change (`threads`) so `AutoRestart` triggers
        // `request_restart` while `HotReloadOnly` leaves it pending.
        std::fs::write(
            &conf_path,
            "[basic]\nthreads = 4\nlog_level = \"error\"\n",
        )
        .unwrap();

        let (rt, effects) = ProxyRuntime::new_for_test(manager.clone());
        let service = new_auto_restart_service(rt, Duration::from_secs(10));

        // Tick 0 always stays in `HotReloadOnly`.
        service.run_tick(0, 2).await;
        assert_eq!(true, service.running_hot_reload.load(Ordering::Relaxed));
        assert_eq!(0, effects.restart_requests.load(Ordering::Relaxed));

        // Tick 1 is not a multiple of `restart_unit = 2`: stays `HotReloadOnly`.
        service.run_tick(1, 2).await;
        assert_eq!(true, service.running_hot_reload.load(Ordering::Relaxed));
        assert_eq!(0, effects.restart_requests.load(Ordering::Relaxed));

        // Tick 2 is a multiple of `restart_unit = 2`: upgrades to `AutoRestart`.
        service.run_tick(2, 2).await;
        assert_eq!(false, service.running_hot_reload.load(Ordering::Relaxed));
        assert_eq!(1, effects.restart_requests.load(Ordering::Relaxed));

        // When `only_hot_reload` is true on the runtime, `restart_unit` multiples
        // still stay in `HotReloadOnly`.
        let manager_hot = Arc::new(
            pingap_config::new_file_config_manager(
                &conf_path.to_string_lossy(),
            )
            .unwrap(),
        );
        manager_hot.set_current_config(
            pingap_config::PingapTomlConfig::from_toml(base_toml)
                .unwrap()
                .to_running_config(MissingReference::Refuse)
                .unwrap(),
        );
        let rt_hot = ProxyRuntime::new(manager_hot, None, None, true);
        let service_hot =
            new_auto_restart_service(rt_hot, Duration::from_secs(10));
        service_hot.run_tick(2, 2).await;
        assert_eq!(
            true,
            service_hot.running_hot_reload.load(Ordering::Relaxed)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_config_observer_service_handle_watch_result_backoff() {
        let dir = tempfile::tempdir().unwrap();
        let conf_path = dir.path().join("pingap.toml");
        std::fs::write(&conf_path, "[basic]\nlog_level = \"error\"\n").unwrap();
        let manager = Arc::new(
            pingap_config::new_file_config_manager(
                &conf_path.to_string_lossy(),
            )
            .unwrap(),
        );
        let (rt, _) = ProxyRuntime::new_for_test(manager);
        let service = new_observer_service(rt, Duration::from_secs(30));

        let (_shutdown_tx, mut shutdown_rx) =
            tokio::sync::watch::channel(false);
        let mut current_interval = Duration::from_secs(30);
        let mut period = build_delayed_interval(current_interval);
        let mut watching_since: Option<Instant> = None;

        // `WatchEvent::Started` records `watching_since` and runs initial sync.
        let stop = service
            .handle_watch_result(
                Ok(WatchEvent::Started),
                &mut watching_since,
                &mut shutdown_rx,
                &mut current_interval,
                &mut period,
            )
            .await;
        assert_eq!(false, stop);
        assert_eq!(true, watching_since.is_some());

        // `WatchEvent::Changed` resets elevated backoff delay to `MIN_DELAY`.
        service.delay.store(4_000, Ordering::Relaxed);
        let stop = service
            .handle_watch_result(
                Ok(WatchEvent::Changed),
                &mut watching_since,
                &mut shutdown_rx,
                &mut current_interval,
                &mut period,
            )
            .await;
        assert_eq!(false, stop);
        assert_eq!(MIN_DELAY, service.delay.load(Ordering::Relaxed));

        // When watch held >= WATCH_HELD before erroring, delay resets to
        // `MIN_DELAY` before waiting and then doubles to `MIN_DELAY * 2`.
        service.delay.store(8_000, Ordering::Relaxed);
        watching_since =
            Some(Instant::now() - WATCH_HELD - Duration::from_secs(1));
        let stop = service
            .handle_watch_result(
                Err(pingap_config::Error::Invalid {
                    message: "watch dropped after long hold".to_string(),
                }),
                &mut watching_since,
                &mut shutdown_rx,
                &mut current_interval,
                &mut period,
            )
            .await;
        assert_eq!(false, stop);
        assert_eq!(None, watching_since);
        assert_eq!(MIN_DELAY * 2, service.delay.load(Ordering::Relaxed));

        // When watch failed before `WATCH_HELD`, delay doubles without reset.
        service.delay.store(4_000, Ordering::Relaxed);
        watching_since = Some(Instant::now());
        let stop = service
            .handle_watch_result(
                Err(pingap_config::Error::Invalid {
                    message: "quick disconnect".to_string(),
                }),
                &mut watching_since,
                &mut shutdown_rx,
                &mut current_interval,
                &mut period,
            )
            .await;
        assert_eq!(false, stop);
        assert_eq!(None, watching_since);
        assert_eq!(8_000, service.delay.load(Ordering::Relaxed));
    }
}
