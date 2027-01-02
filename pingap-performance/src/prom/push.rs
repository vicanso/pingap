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

use super::Prometheus;
use crate::{Error, LOG_TARGET, Result};
use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use pingap_core::Error as ServiceError;
use pingap_core::{BackgroundTask, get_hostname};
use pingap_util::{format_duration, parse_duration};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use prometheus::{Encoder, ProtobufEncoder};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::Notify;
use tracing::{error, warn};
use url::Url;

/// Tag used to dynamically replace with actual hostname in prometheus push URLs.
/// This allows for dynamic host identification in distributed deployments.
pub(super) static HOST_NAME_TAG: &str = "$HOSTNAME";

/// Parsed push-mode Prometheus gateway target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushMetricsTarget {
    /// Push gateway URL with credentials stripped and `{{HOSTNAME}}` resolved.
    pub url: String,
    /// Optional HTTP Basic auth username.
    pub username: String,
    /// Optional HTTP Basic auth password.
    pub password: Option<String>,
    /// Push cadence configured by `?interval=...`, defaulting to 60s.
    pub interval: Duration,
}

/// Validates and parses a push-mode `prometheus_metrics` URL string.
pub fn parse_push_metrics_target(raw: &str) -> Result<PushMetricsTarget> {
    let mut info =
        Url::parse(raw.trim()).map_err(|e| Error::Url { source: e })?;
    if !matches!(info.scheme(), "http" | "https") {
        return Err(Error::Prometheus {
            message: format!(
                "unsupported prometheus push scheme: {}",
                info.scheme()
            ),
        });
    }

    let username = info.username().to_string();
    let password = info.password().map(|value| value.to_string());
    let _ = info.set_username("");
    let _ = info.set_password(None);
    let mut interval = Duration::from_secs(60);
    for (key, value) in info.query_pairs() {
        if key == "interval"
            && let Ok(v) = parse_duration(&value)
        {
            interval = v;
        }
    }
    let mut url = info.to_string();
    if url.contains(HOST_NAME_TAG) {
        url = url.replace(HOST_NAME_TAG, get_hostname());
    }

    Ok(PushMetricsTarget {
        url,
        username,
        password,
        interval,
    })
}

/// Shared handle updating push-mode Prometheus delivery for a server.
#[derive(Clone, Default)]
pub struct PrometheusPushHandle {
    target: Arc<ArcSwapOption<PushMetricsTarget>>,
    notify: Arc<Notify>,
    pub(super) version: Arc<AtomicU64>,
}

impl PrometheusPushHandle {
    /// Creates a handle initialized with `initial`.
    pub fn new(initial: Option<PushMetricsTarget>) -> Self {
        Self {
            target: Arc::new(ArcSwapOption::new(initial.map(Arc::new))),
            notify: Arc::new(Notify::new()),
            version: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Replaces the active push target and wakes the push background service if changed.
    pub fn update(&self, next: Option<PushMetricsTarget>) {
        let prev = self.target.load_full();
        if prev.as_deref() == next.as_ref() {
            return;
        }
        self.target.store(next.map(Arc::new));
        self.version.fetch_add(1, Ordering::Release);
        self.notify.notify_one();
    }
}

/// Per-server background service that sleeps dormantly when push metrics are
/// disabled and pushes on schedule whenever [`PrometheusPushHandle`] holds a
/// [`PushMetricsTarget`].
pub struct PrometheusPushService {
    name: String,
    prometheus: Arc<OnceLock<Arc<Prometheus>>>,
    handle: PrometheusPushHandle,
    client: reqwest::Client,
}

impl PrometheusPushService {
    /// Creates a dynamic push service reading targets from `handle`.
    pub fn new(
        name: impl Into<String>,
        prometheus: Arc<OnceLock<Arc<Prometheus>>>,
        handle: PrometheusPushHandle,
    ) -> Self {
        Self {
            name: name.into(),
            prometheus,
            handle,
            client: reqwest::Client::new(),
        }
    }

    async fn wait_for_change(&self, shutdown: &mut ShutdownWatch) -> bool {
        tokio::select! {
            _ = shutdown.changed() => false,
            _ = self.handle.notify.notified() => true,
        }
    }

    async fn wait_interval_or_change(
        &self,
        shutdown: &mut ShutdownWatch,
        interval: Duration,
    ) -> bool {
        tokio::select! {
            _ = shutdown.changed() => false,
            _ = self.handle.notify.notified() => true,
            _ = tokio::time::sleep(interval) => true,
        }
    }
}

#[async_trait]
impl BackgroundService for PrometheusPushService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        loop {
            if *shutdown.borrow() {
                break;
            }
            let version = self.handle.version.load(Ordering::Acquire);
            let Some(target) = self.handle.target.load_full() else {
                if self.handle.version.load(Ordering::Acquire) != version {
                    continue;
                }
                if !self.wait_for_change(&mut shutdown).await {
                    break;
                }
                continue;
            };
            let Some(p) = self.prometheus.get() else {
                if !self.wait_for_change(&mut shutdown).await {
                    break;
                }
                continue;
            };
            push_metrics_once(&self.name, &target, p, &self.client).await;
            if self.handle.version.load(Ordering::Acquire) != version {
                continue;
            }
            let interval = target.interval.max(Duration::from_millis(10));
            if !self.wait_interval_or_change(&mut shutdown, interval).await {
                break;
            }
        }
    }
}

/// Configuration for Prometheus push gateway integration
#[derive(Clone)]
struct PrometheusPushParams {
    /// Service identifier
    name: String,
    /// Parsed push target
    target: PushMetricsTarget,
    /// Reference to metrics collector
    p: Arc<Prometheus>,
    /// Reused across pushes so the connection to the gateway is kept.
    client: reqwest::Client,
}

async fn push_metrics_once(
    name: &str,
    target: &PushMetricsTarget,
    p: &Prometheus,
    client: &reqwest::Client,
) {
    let encoder = ProtobufEncoder::new();
    let mut buf = Vec::new();
    if let Err(e) = encoder.encode(&p.gather(), &mut buf) {
        error!(
            target: LOG_TARGET,
            name,
            error = %e,
            "encode prometheus metrics fail"
        );
        return;
    }
    let mut builder = client
        .post(&target.url)
        .header(http::header::CONTENT_TYPE, encoder.format_type())
        .body(buf);

    if !target.username.is_empty() {
        builder = builder.basic_auth(&target.username, target.password.clone());
    }

    match builder.timeout(Duration::from_secs(60)).send().await {
        Ok(res) => {
            if res.status().as_u16() >= 400 {
                error!(
                    target: LOG_TARGET,
                    name,
                    status = res.status().to_string(),
                    "push prometheus fail"
                );
            }
        },
        Err(e) => {
            // Without the url, which may carry a token in its query.
            error!(
                target: LOG_TARGET,
                name,
                error = %e.without_url(),
                "push prometheus fail"
            );
        },
    }
}

/// Pushes metrics to Prometheus pushgateway
///
/// # Arguments
/// * `count` - Current iteration count
/// * `offset` - Push frequency control
/// * `params` - Push configuration parameters
///
/// # Returns
/// * `Ok(true)` if push was attempted
/// * `Ok(false)` if skipped due to offset
/// * `Err` if push failed
async fn do_push(
    count: u32,
    offset: u32,
    params: &PrometheusPushParams,
) -> Result<bool, ServiceError> {
    if !count.is_multiple_of(offset) {
        return Ok(false);
    }
    push_metrics_once(&params.name, &params.target, &params.p, &params.client)
        .await;
    Ok(true)
}

struct PrometheusPushTask {
    offset: u32,
    params: PrometheusPushParams,
}

#[async_trait]
impl BackgroundTask for PrometheusPushTask {
    async fn execute(&self, count: u32) -> Result<bool, ServiceError> {
        do_push(count, self.offset, &self.params).await?;
        Ok(true)
    }
}

/// Create a new prometheus push service
pub fn new_prometheus_push_service(
    name: &str,
    url: &str,
    p: Arc<Prometheus>,
) -> Result<Box<dyn BackgroundTask>> {
    let target = parse_push_metrics_target(url)?;
    let interval = target.interval;
    let params = PrometheusPushParams {
        name: name.to_string(),
        target,
        p,
        client: reqwest::Client::new(),
    };
    // The push runs as a task of the shared background service, which ticks
    // once a minute, so the interval can only be a whole number of minutes.
    let offset = ((interval.as_secs() / 60) as u32).max(1);
    let effective = Duration::from_secs(offset as u64 * 60);
    if effective != interval {
        warn!(
            target: LOG_TARGET,
            name,
            requested = format_duration(interval).to_string(),
            effective = format_duration(effective).to_string(),
            "prometheus push interval is rounded to whole minutes"
        );
    }

    let task = Box::new(PrometheusPushTask { offset, params });
    Ok(task)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_parse_push_metrics_target_scheme_and_url_errors() {
        for bad_url in [
            "",
            "   ",
            "/metrics",
            "pushgateway.internal/metrics/job/pingap",
            "http://",
        ] {
            let err = parse_push_metrics_target(bad_url).unwrap_err();
            assert_eq!(
                true,
                matches!(err, Error::Url { .. }),
                "expected URL parse error for {bad_url:?}, got {err:?}"
            );
        }

        // `host:port/path` without a scheme parses as an arbitrary scheme in
        // `url::Url`, so the scheme allow-list rejects it alongside `ftp://`.
        for bad_scheme in [
            "pushgateway.internal:9091/metrics/job/pingap",
            "ftp://prom.test/metrics",
            "ws://prom.test/metrics",
            "file:///tmp/metrics",
        ] {
            let err = parse_push_metrics_target(bad_scheme).unwrap_err();
            assert_eq!(
                true,
                matches!(err, Error::Prometheus { .. }),
                "expected unsupported scheme error for {bad_scheme:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn test_parse_push_metrics_target_credentials_extraction() {
        // Basic auth with username and password strips credentials from URL.
        let basic = parse_push_metrics_target(
            "http://alice:s3cr3t@prom.test:9091/metrics/job/api",
        )
        .unwrap();
        assert_eq!("http://prom.test:9091/metrics/job/api", basic.url);
        assert_eq!("alice", basic.username);
        assert_eq!(Some("s3cr3t".to_string()), basic.password);
        assert_eq!(Duration::from_secs(60), basic.interval);

        // Username-only basic auth sets password=None and strips username.
        let user_only =
            parse_push_metrics_target("https://alice@prom.test/metrics")
                .unwrap();
        assert_eq!("https://prom.test/metrics", user_only.url);
        assert_eq!("alice", user_only.username);
        assert_eq!(None, user_only.password);

        // Password-only credentials (e.g. token in password slot) keep empty username.
        let token_pass = parse_push_metrics_target(
            "https://:bearer-tok-123@prom.test/metrics",
        )
        .unwrap();
        assert_eq!("https://prom.test/metrics", token_pass.url);
        assert_eq!("", token_pass.username);
        assert_eq!(Some("bearer-tok-123".to_string()), token_pass.password);

        // Bearer/API token passed via query parameter stays in the push URL.
        let query_token = parse_push_metrics_target(
            "https://prom.test/metrics?token=bearer_abc123&interval=45s",
        )
        .unwrap();
        assert_eq!(
            "https://prom.test/metrics?token=bearer_abc123&interval=45s",
            query_token.url
        );
        assert_eq!("", query_token.username);
        assert_eq!(None, query_token.password);
        assert_eq!(Duration::from_secs(45), query_token.interval);
    }

    #[test]
    fn test_parse_push_metrics_target_interval_edge_cases() {
        let default_target =
            parse_push_metrics_target("http://prom.test/metrics").unwrap();
        assert_eq!(Duration::from_secs(60), default_target.interval);

        let millis = parse_push_metrics_target(
            "http://prom.test/metrics?interval=500ms",
        )
        .unwrap();
        assert_eq!(Duration::from_millis(500), millis.interval);

        let minutes =
            parse_push_metrics_target("http://prom.test/metrics?interval=2m")
                .unwrap();
        assert_eq!(Duration::from_secs(120), minutes.interval);

        // Invalid or empty interval falls back to default 60s.
        for raw in [
            "http://prom.test/metrics?interval=not-a-duration",
            "http://prom.test/metrics?interval=",
            "http://prom.test/metrics?interval=10x",
        ] {
            let target = parse_push_metrics_target(raw).unwrap();
            assert_eq!(
                Duration::from_secs(60),
                target.interval,
                "expected 60s default for {raw}"
            );
        }

        // Multiple interval params: invalid second value leaves the valid first intact.
        let mixed = parse_push_metrics_target(
            "http://prom.test/metrics?interval=15s&interval=invalid",
        )
        .unwrap();
        assert_eq!(Duration::from_secs(15), mixed.interval);

        let overridden = parse_push_metrics_target(
            "http://prom.test/metrics?interval=15s&interval=30s",
        )
        .unwrap();
        assert_eq!(Duration::from_secs(30), overridden.interval);
    }
}
