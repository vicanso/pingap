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

use super::routing::MODULE_GRPC_WEB;
use super::{ActiveAccessLogger, Error, Result, ServerConf};
use crate::ErrorTemplate;
use arc_swap::ArcSwap;
use pingap_certificate::{ListenerClientAuth, PreparedClientAuth};
use pingap_logger::{
    AccessLogFilter, Parser, check_access_log_target,
    parse_access_log_directive,
};
#[cfg(feature = "tracing")]
use pingap_performance::{
    Prometheus, PrometheusPushHandle, PushMetricsTarget, new_prometheus,
    parse_push_metrics_target,
};
use pingap_util::IpRules;
use std::net::IpAddr;
use std::sync::Arc;
#[cfg(feature = "tracing")]
use std::sync::OnceLock;
use std::time::Duration;

/// Hot-reloadable per-server runtime fields swapped atomically via [`ArcSwap`].
#[derive(Debug)]
pub(crate) struct ServerRuntime {
    /// Optional parser for customizing access log format and output
    pub log_parser: Option<Parser>,
    /// Which requests get a line in the access log; every one of them
    /// when there is none.
    pub log_filter: Option<AccessLogFilter>,
    /// The access log names no destination: its lines are events of the
    /// application log, handed to a task that writes them there.
    pub access_log_to_application: bool,
    /// HTML/JSON template used for rendering error responses, parsed once
    pub error_template: ErrorTemplate,
    /// Answer 421 Misdirected Request when a TLS request's Host would
    /// select a different certificate than the connection's SNI did.
    pub strict_sni: bool,
    /// Whether to enable server-timing header
    pub enable_server_timing: bool,
    /// Downstream read timeout
    pub downstream_read_timeout: Option<Duration>,
    /// Downstream write timeout
    pub downstream_write_timeout: Option<Duration>,
    /// Serve HTTP/1.1 pipelined requests sequentially on a keep-alive connection
    pub h1_pipelining: bool,
    /// Client IPs or CIDR ranges allowed before TLS/HTTP handling
    pub allow_ips: Option<IpRules>,
    /// Client IPs or CIDR ranges denied before TLS/HTTP handling
    pub deny_ips: Option<IpRules>,
    /// Minimum downstream send rate in bytes per second
    pub min_send_rate: Option<usize>,
    /// Maximum total time spent draining a downstream response
    pub total_drain_timeout: Option<Duration>,
    /// Maximum number of HTTP/1.x requests per downstream keep-alive connection
    pub keepalive_request_limit: Option<u32>,
    /// Whether JA4 TLS ClientHello fingerprinting is active on this server
    pub enabled_ja4: bool,
    /// Whether the `grpc-web` downstream bridge module is enabled
    pub enabled_grpc_web: bool,
    /// Pull-mode Prometheus scrape path when metrics are active without push mode
    #[cfg(feature = "tracing")]
    pub prometheus_pull_path: Option<String>,
    /// Push-mode Prometheus gateway target when URL metrics delivery is active
    #[cfg(feature = "tracing")]
    pub prometheus_push_target: Option<PushMetricsTarget>,
    /// Whether OpenTelemetry request tracing is active on this server
    #[cfg(feature = "tracing")]
    pub enabled_otel: bool,
}

#[cfg(feature = "tracing")]
fn parse_server_prometheus_metrics(
    raw: Option<&str>,
) -> Result<(Option<String>, Option<PushMetricsTarget>)> {
    let Some(trimmed) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok((None, None));
    };
    if is_prometheus_push_metrics(Some(trimmed)) {
        let target =
            parse_push_metrics_target(trimmed).map_err(|e| Error::Common {
                category: "prometheus".to_string(),
                message: e.to_string(),
            })?;
        return Ok((None, Some(target)));
    }
    Ok((Some(trimmed.to_string()), None))
}

fn parse_server_ip_rules(
    server_name: &str,
    label: &str,
    list: Option<&Vec<String>>,
) -> Result<Option<IpRules>> {
    let Some(list) = list.filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    IpRules::try_new(list).map(Some).map_err(|e| Error::Common {
        category: label.to_string(),
        message: format!("server({server_name}) {label}: {e}"),
    })
}

impl ServerRuntime {
    /// Returns whether `ip` is allowed by this server's deny/allow IP lists.
    #[inline]
    pub fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        if let Some(deny) = &self.deny_ips
            && deny.is_match_addr(&ip)
        {
            return false;
        }
        if let Some(allow) = &self.allow_ips {
            return allow.is_match_addr(&ip);
        }
        true
    }

    /// Validates and builds a [`ServerRuntime`] snapshot from `conf`.
    pub fn try_from_conf(conf: &ServerConf) -> Result<Self> {
        let (access_log, access_log_path) =
            parse_access_log_directive(conf.access_log.as_ref());
        let log_parser =
            access_log.map(|access_log| Parser::from(access_log.as_str()));
        // The conditions are parameters of where the log goes to; one
        // that goes to the application log has no place to carry them.
        let log_filter = match &access_log_path {
            Some(target) => {
                let invalid = |message: String| Error::Common {
                    category: "access_log".to_string(),
                    message,
                };
                // The other parameters of the destination are read by
                // the task that writes the log, which a check of the
                // configuration does not start.
                check_access_log_target(target)
                    .map_err(|e| invalid(e.to_string()))?;
                AccessLogFilter::new(target)
                    .map_err(|e| invalid(e.to_string()))?
            },
            None => None,
        };
        #[cfg(feature = "tracing")]
        let enabled_otel = if let Some(otlp_exporter) = conf
            .otlp_exporter
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            pingap_otel::validate_endpoint(otlp_exporter).map_err(
                |message| Error::Common {
                    category: "otel".to_string(),
                    message,
                },
            )?;
            true
        } else {
            false
        };
        #[cfg(feature = "tracing")]
        let (prometheus_pull_path, prometheus_push_target) =
            parse_server_prometheus_metrics(
                conf.prometheus_metrics.as_deref(),
            )?;
        Ok(Self {
            log_parser,
            log_filter,
            access_log_to_application: access_log_path.is_none(),
            error_template: ErrorTemplate::new(&conf.error_template),
            strict_sni: conf.strict_sni,
            enable_server_timing: conf.enable_server_timing,
            downstream_read_timeout: conf.downstream_read_timeout,
            downstream_write_timeout: conf.downstream_write_timeout,
            h1_pipelining: conf.h1_pipelining,
            allow_ips: parse_server_ip_rules(
                &conf.name,
                "allow_ips",
                conf.allow_ips.as_ref(),
            )?,
            deny_ips: parse_server_ip_rules(
                &conf.name,
                "deny_ips",
                conf.deny_ips.as_ref(),
            )?,
            min_send_rate: conf.min_send_rate,
            total_drain_timeout: conf.total_drain_timeout,
            keepalive_request_limit: conf.keepalive_request_limit,
            enabled_ja4: conf.ja4,
            enabled_grpc_web: conf
                .modules
                .iter()
                .flatten()
                .any(|item| item == MODULE_GRPC_WEB),
            #[cfg(feature = "tracing")]
            prometheus_pull_path,
            #[cfg(feature = "tracing")]
            prometheus_push_target,
            #[cfg(feature = "tracing")]
            enabled_otel,
        })
    }
}

/// Returns whether `metrics` configures push-mode Prometheus delivery
/// (a URL containing `"://"` rather than a pull-mode HTTP path).
pub fn is_prometheus_push_metrics(metrics: Option<&str>) -> bool {
    metrics.map(str::trim).is_some_and(|v| v.contains("://"))
}

/// Returns whether changing `old` to `new` on `server.prometheus_metrics`
/// can hot-reload in place without restarting the process.
///
/// Both pull paths and push URLs hot-reload in place across any transition.
pub fn can_hot_reload_server_prometheus_metrics(
    _old: Option<&String>,
    _new: Option<&String>,
) -> bool {
    true
}

#[derive(Clone)]
pub(crate) struct ServerReloadEntry {
    pub(crate) runtime: Arc<ArcSwap<ServerRuntime>>,
    pub(crate) access_logger: Arc<ArcSwap<ActiveAccessLogger>>,
    pub(crate) global_certificates: bool,
    pub(crate) tls: ListenerClientAuth,
    #[cfg(feature = "tracing")]
    pub(crate) prometheus: Arc<OnceLock<Arc<Prometheus>>>,
    #[cfg(feature = "tracing")]
    pub(crate) prometheus_push: PrometheusPushHandle,
}

/// Precompiled HTTP server runtime rules and listener `Client Auth Policy`
/// ready to commit atomically onto a registered listener.
///
/// Built without touching live sinks, OTel providers, or Prometheus handles so
/// pre-flight validation fails cleanly before side effects run.
pub struct PreparedServerRuntime {
    name: String,
    runtime: Arc<ServerRuntime>,
    client_auth: Option<PreparedClientAuth>,
    access_log: Option<String>,
    #[cfg(feature = "tracing")]
    otlp_exporter: Option<String>,
}

impl PreparedServerRuntime {
    /// Validates runtime parameters and compiles any listener `Client Auth Policy`
    /// without opening files or mutating OTel/Prometheus state.
    pub fn try_from_conf(conf: &ServerConf) -> Result<Self> {
        let runtime = Arc::new(ServerRuntime::try_from_conf(conf)?);
        let client_auth =
            conf.client_auth_conf()
                .prepare()
                .map_err(|e| Error::Common {
                    category: "tls".to_string(),
                    message: e.to_string(),
                })?;
        Ok(Self {
            name: conf.name.clone(),
            runtime,
            client_auth,
            access_log: conf.access_log.clone(),
            #[cfg(feature = "tracing")]
            otlp_exporter: conf.otlp_exporter.clone(),
        })
    }

    /// Overrides the target listener name for commit lookup.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Returns the HTTP server name targeted by this prepared update.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Returns whether changing `old_access_log` to `new_access_log` on server
/// `name` can be hot-reloaded in place without restarting the process.
pub fn can_hot_reload_server_access_log(
    _name: &str,
    _old_access_log: Option<&String>,
    _new_access_log: Option<&String>,
) -> bool {
    true
}

pub(crate) fn commit_server_entry<F>(
    entry: &ServerReloadEntry,
    prepared: PreparedServerRuntime,
    reload_tracer: F,
) -> Result<()>
where
    F: FnOnce(&str, Option<&str>) -> std::result::Result<(), String>,
{
    let prepared_logger = crate::prepare_access_logger_reload(
        &entry.access_logger.load(),
        prepared.access_log.as_ref(),
    )
    .map_err(|message| Error::Common {
        category: "access_log".to_string(),
        message,
    })?;
    #[cfg(feature = "tracing")]
    if (prepared.runtime.prometheus_pull_path.is_some()
        || prepared.runtime.prometheus_push_target.is_some())
        && entry.prometheus.get().is_none()
    {
        let p = new_prometheus(&prepared.name).map_err(|e| Error::Common {
            category: "prometheus".to_string(),
            message: e.to_string(),
        })?;
        let _ = entry.prometheus.set(Arc::new(p));
    }
    #[cfg(feature = "tracing")]
    reload_tracer(&prepared.name, prepared.otlp_exporter.as_deref()).map_err(
        |message| Error::Common {
            category: "otel".to_string(),
            message,
        },
    )?;
    #[cfg(not(feature = "tracing"))]
    let _ = reload_tracer;
    prepared_logger.apply(&entry.access_logger);
    #[cfg(feature = "tracing")]
    let next_push = prepared.runtime.prometheus_push_target.clone();
    entry.runtime.store(prepared.runtime);
    #[cfg(feature = "tracing")]
    entry.prometheus_push.update(next_push);
    if let Some(client_auth) = prepared.client_auth
        && entry.global_certificates
    {
        entry.tls.apply(client_auth);
    }
    Ok(())
}
