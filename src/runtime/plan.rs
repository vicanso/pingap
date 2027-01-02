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

use ahash::AHashSet;
use pingap_config::{
    BasicConf, CertificateConf, PingapConfig, ServerConf as PingapServerConf,
    StreamConf, UpstreamConf,
};
use std::collections::{BTreeSet, HashMap, HashSet};

/// Process/runtime capabilities that determine which config deltas can be
/// applied in-place without spawning a replacement daemon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeCapabilities {
    /// Whether this instance runs the ACME service (`false` when
    /// `PINGAP_DISABLE_ACME` is active).
    pub acme_orders: bool,
    /// Whether this instance has an active HTTP-01 challenge listener on
    /// port 80.
    pub http_challenge_listener: bool,
    /// Whether `DockerLabelService` was started at boot and can toggle
    /// `docker_labels_enabled = true` in-place.
    pub docker_labels_reloadable: bool,
}

impl Default for RuntimeCapabilities {
    fn default() -> Self {
        Self {
            acme_orders: true,
            http_challenge_listener: false,
            docker_labels_reloadable: false,
        }
    }
}

/// Returns a cloned upstream map where upstreams used exclusively by UDP
/// streams and lacking an explicit `health_check` default to `"none"`,
/// avoiding spurious TCP connect checks against UDP-only backends.
#[must_use]
pub fn effective_upstreams_for_config(
    config: &PingapConfig,
) -> HashMap<String, UpstreamConf> {
    let mut non_udp_refs = AHashSet::new();
    collect_location_upstream_refs(config, &mut non_udp_refs);
    let mut udp_refs = AHashSet::new();
    collect_stream_upstream_refs(config, &mut non_udp_refs, &mut udp_refs);

    let mut upstreams = config.upstreams.clone();
    for (name, up) in &mut upstreams {
        let is_udp_only = udp_refs.contains(name.as_str())
            && !non_udp_refs.contains(name.as_str());
        if is_udp_only
            && up
                .health_check
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
        {
            up.health_check = Some("none".to_string());
        }
    }
    upstreams
}

fn collect_location_upstream_refs<'a>(
    config: &'a PingapConfig,
    non_udp_refs: &mut AHashSet<&'a str>,
) {
    for loc in config.locations.values() {
        for up in [loc.upstream.as_deref(), loc.fallback_upstream.as_deref()]
            .into_iter()
            .flatten()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            non_udp_refs.insert(up);
        }
    }
}

fn collect_stream_upstream_refs<'a>(
    config: &'a PingapConfig,
    non_udp_refs: &mut AHashSet<&'a str>,
    udp_refs: &mut AHashSet<&'a str>,
) {
    for stream in config.streams.values() {
        let targets = if stream.is_udp() {
            &mut *udp_refs
        } else {
            &mut *non_udp_refs
        };
        for up in [
            stream.upstream.as_deref(),
            stream.fallback_upstream.as_deref(),
        ]
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        {
            targets.insert(up);
        }
        if !stream.is_udp()
            && let Some(routes) = &stream.sni_routes
        {
            for upstream in routes.values() {
                let trimmed = upstream.trim();
                if !trimmed.is_empty() {
                    targets.insert(trimmed);
                }
            }
        }
    }
}

/// Partitioned certificate projection produced by [`merge_certificates`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertificateChangePlan {
    /// Merged certificate map after preserving ACME-owned entries.
    pub merged: HashMap<String, CertificateConf>,
    /// Whether any certificate entry outside `kept` needs store refresh.
    pub changed: bool,
    /// Whether any non-ACME (or non-handed) certificate entry changed.
    pub changed_other: bool,
    /// ACME certificate names whose settings stayed identical and remain owned
    /// by the running store / ACME renewal service.
    pub kept: HashSet<String>,
    /// ACME certificate names whose settings changed and must be handed to the
    /// ACME service once committed.
    pub handed: Vec<String>,
    /// HTTP-01 ACME certificate names that cannot apply without a port 80
    /// challenge listener.
    pub unanswered_http: Vec<String>,
}

fn cert_settings_only(
    conf: Option<&CertificateConf>,
) -> Option<CertificateConf> {
    conf.map(|conf| CertificateConf {
        tls_cert: None,
        tls_key: None,
        remark: None,
        ..conf.clone()
    })
}

/// Splits a change of the certificates into what a hot reload does with each
/// entry.
#[must_use]
pub fn merge_certificates(
    current: &HashMap<String, CertificateConf>,
    new: &HashMap<String, CertificateConf>,
    capabilities: RuntimeCapabilities,
) -> CertificateChangePlan {
    let mut plan = CertificateChangePlan {
        merged: HashMap::with_capacity(new.len()),
        ..Default::default()
    };
    let names: BTreeSet<&String> = current.keys().chain(new.keys()).collect();
    for name in names {
        merge_single_certificate(
            name,
            current.get(name),
            new.get(name),
            capabilities,
            &mut plan,
        );
    }
    plan
}

fn merge_single_certificate(
    name: &str,
    before: Option<&CertificateConf>,
    after: Option<&CertificateConf>,
    capabilities: RuntimeCapabilities,
    plan: &mut CertificateChangePlan,
) {
    let of_acme = after.filter(|conf| conf.is_acme());
    let same_settings = cert_settings_only(before) == cert_settings_only(after);
    let unanswered = of_acme.is_some_and(|conf| {
        conf.is_acme_http_challenge() && !capabilities.http_challenge_listener
    });
    if unanswered && !same_settings {
        plan.unanswered_http.push(name.to_string());
        if let Some(running) = before {
            if capabilities.acme_orders && running.is_acme() {
                plan.kept.insert(name.to_string());
            }
            plan.merged.insert(name.to_string(), running.clone());
        }
        return;
    }

    let Some(conf) = of_acme.filter(|_| capabilities.acme_orders) else {
        let changed = before != after;
        plan.changed |= changed;
        plan.changed_other |= changed;
        if let Some(conf) = after {
            plan.merged.insert(name.to_string(), conf.clone());
        }
        return;
    };

    if same_settings {
        if let Some(running) = before {
            plan.kept.insert(name.to_string());
            let mut merged = running.clone();
            if let Some(after_conf) = after {
                merged.remark.clone_from(&after_conf.remark);
            }
            plan.merged.insert(name.to_string(), merged);
        }
        return;
    }

    plan.changed = true;
    plan.handed.push(name.to_string());
    let merged = match before.filter(|running| running.is_acme()) {
        Some(running) => CertificateConf {
            tls_cert: running.tls_cert.clone(),
            tls_key: running.tls_key.clone(),
            ..conf.clone()
        },
        None => conf.clone(),
    };
    plan.merged.insert(name.to_string(), merged);
}

/// Copies the `basic` fields eligible for live hot reload without executing
/// side effects.
pub fn copy_hot_reload_basic(
    target: &mut BasicConf,
    source: &BasicConf,
    capabilities: RuntimeCapabilities,
) {
    copy_hot_reload_webhook_basic(target, source);
    target.name.clone_from(&source.name);
    target.labels.clone_from(&source.labels);
    target.log_level.clone_from(&source.log_level);
    target.trusted_proxies.clone_from(&source.trusted_proxies);
    target.shutdown_drain_delay = source.shutdown_drain_delay;
    target.restart_ready_timeout = source.restart_ready_timeout;
    target.auto_restart_check_interval = source.auto_restart_check_interval;
    target.error_template.clone_from(&source.error_template);
    target.upgrade_sock.clone_from(&source.upgrade_sock);
    target.traffic_enabled = source.traffic_enabled;
    target.traffic_file.clone_from(&source.traffic_file);
    copy_hot_reload_auto_backup_basic(target, source);
    copy_hot_reload_docker_labels_basic(target, source, capabilities);
    copy_hot_reload_log_compress_basic(target, source);
}

fn copy_hot_reload_webhook_basic(target: &mut BasicConf, source: &BasicConf) {
    target.webhook.clone_from(&source.webhook);
    target.webhook_type.clone_from(&source.webhook_type);
    target
        .webhook_notifications
        .clone_from(&source.webhook_notifications);
    target.webhook_batch_window = source.webhook_batch_window;
    target.webhook_batch_max_events = source.webhook_batch_max_events;
    target
        .webhook_min_level
        .clone_from(&source.webhook_min_level);
    target.webhook_headers.clone_from(&source.webhook_headers);
    target.webhook_secret.clone_from(&source.webhook_secret);
    target.webhook_template.clone_from(&source.webhook_template);
    target.webhook_retries = source.webhook_retries;
}

fn copy_hot_reload_auto_backup_basic(
    target: &mut BasicConf,
    source: &BasicConf,
) {
    target.auto_backup_interval = source.auto_backup_interval;
    target.auto_backup_dir.clone_from(&source.auto_backup_dir);
    target.auto_backup_max_count = source.auto_backup_max_count;
    target
        .auto_backup_passphrase
        .clone_from(&source.auto_backup_passphrase);
}

fn copy_hot_reload_log_compress_basic(
    target: &mut BasicConf,
    source: &BasicConf,
) {
    target
        .log_compress_algorithm
        .clone_from(&source.log_compress_algorithm);
    target.log_compress_level = source.log_compress_level;
    target.log_compress_days_ago = source.log_compress_days_ago;
    target.log_compress_time_point_hour = source.log_compress_time_point_hour;
}

fn copy_hot_reload_docker_labels_basic(
    target: &mut BasicConf,
    source: &BasicConf,
    capabilities: RuntimeCapabilities,
) {
    target
        .docker_labels_server
        .clone_from(&source.docker_labels_server);
    target
        .docker_labels_tls_server
        .clone_from(&source.docker_labels_tls_server);
    if !source.docker_labels_enabled.unwrap_or_default()
        || capabilities.docker_labels_reloadable
    {
        target.docker_labels_enabled = source.docker_labels_enabled;
    }
}

#[cfg(test)]
pub(crate) fn webhook_basic_changed(a: &BasicConf, b: &BasicConf) -> bool {
    a.webhook != b.webhook
        || a.webhook_type != b.webhook_type
        || a.webhook_notifications != b.webhook_notifications
        || a.webhook_batch_window != b.webhook_batch_window
        || a.webhook_batch_max_events != b.webhook_batch_max_events
        || a.webhook_min_level != b.webhook_min_level
        || a.webhook_headers != b.webhook_headers
        || a.webhook_secret != b.webhook_secret
        || a.webhook_template != b.webhook_template
        || a.webhook_retries != b.webhook_retries
}

/// Copies the hot-reloadable fields of stream `source` onto `target` when
/// their transport protocols match and the updated stream validates cleanly.
pub fn merge_stream_runtime_fields(
    target: &mut StreamConf,
    source: &StreamConf,
) -> bool {
    if target.is_udp() != source.is_udp() {
        return false;
    }
    let old = target.clone();
    let mut candidate = target.clone();
    candidate.upstream.clone_from(&source.upstream);
    candidate
        .fallback_upstream
        .clone_from(&source.fallback_upstream);
    candidate.sni_routes.clone_from(&source.sni_routes);
    candidate.proxy_protocol = source.proxy_protocol;
    candidate
        .send_proxy_protocol
        .clone_from(&source.send_proxy_protocol);
    candidate.access_log.clone_from(&source.access_log);
    candidate.connect_timeout = source.connect_timeout;
    candidate.idle_timeout = source.idle_timeout;
    candidate.sni_read_timeout = source.sni_read_timeout;
    candidate.max_connections = source.max_connections;
    candidate.udp_responses = source.udp_responses;
    candidate.allow_ips.clone_from(&source.allow_ips);
    candidate.deny_ips.clone_from(&source.deny_ips);
    if candidate.global_certificates == Some(true)
        && source.global_certificates == Some(true)
    {
        candidate.tls_client_ca.clone_from(&source.tls_client_ca);
        candidate
            .tls_client_auth
            .clone_from(&source.tls_client_auth);
        candidate.tls_client_crl.clone_from(&source.tls_client_crl);
    }
    candidate.remark.clone_from(&source.remark);
    if candidate.validate_with_upstreams(None).is_err() {
        return false;
    }
    *target = candidate;
    *target != old
}

/// Merges hot-reloadable fields for existing streams into `hot_reload_streams`.
pub fn merge_hot_reload_streams(
    hot_reload_streams: &mut HashMap<String, StreamConf>,
    new_streams: &HashMap<String, StreamConf>,
) -> bool {
    let mut changed = false;
    for (name, new_stream) in new_streams {
        if let Some(target) = hot_reload_streams.get_mut(name)
            && merge_stream_runtime_fields(target, new_stream)
        {
            changed = true;
        }
    }
    changed
}

fn merge_server_client_auth_fields(
    target: &mut PingapServerConf,
    source: &PingapServerConf,
) -> bool {
    if target.global_certificates != Some(true)
        || source.global_certificates != Some(true)
    {
        return false;
    }
    let changed = target.tls_client_ca != source.tls_client_ca
        || target.tls_client_auth != source.tls_client_auth
        || target.tls_client_crl != source.tls_client_crl;
    if changed {
        target.tls_client_ca.clone_from(&source.tls_client_ca);
        target.tls_client_auth.clone_from(&source.tls_client_auth);
        target.tls_client_crl.clone_from(&source.tls_client_crl);
    }
    changed
}

fn merge_server_ja4_field(
    target: &mut PingapServerConf,
    source: &PingapServerConf,
) -> bool {
    if target.global_certificates != Some(true)
        || source.global_certificates != Some(true)
        || target.ja4 == source.ja4
    {
        return false;
    }
    target.ja4 = source.ja4;
    true
}

/// Merges hot-reloadable HTTP server fields from `source` onto `target`,
/// returning `(any_changed, runtime_reload_needed)`.
pub fn merge_server_runtime_fields(
    name: &str,
    target: &mut PingapServerConf,
    source: &PingapServerConf,
) -> (bool, bool) {
    let before = target.clone();
    if target.remark != source.remark {
        target.remark.clone_from(&source.remark);
    }
    copy_scalar_server_runtime_fields(target, source);
    copy_feature_gated_server_fields(name, target, source);
    let _ = merge_server_client_auth_fields(target, source);
    let _ = merge_server_ja4_field(target, source);

    let any_changed = !same_serde_value(target, &before);
    let mut before_without_remark = before;
    before_without_remark.remark.clone_from(&target.remark);
    let runtime_changed = !same_serde_value(target, &before_without_remark);
    (any_changed, runtime_changed)
}

fn copy_scalar_server_runtime_fields(
    target: &mut PingapServerConf,
    source: &PingapServerConf,
) {
    target.strict_sni = source.strict_sni;
    target.enable_server_timing = source.enable_server_timing;
    target.downstream_read_timeout = source.downstream_read_timeout;
    target.downstream_write_timeout = source.downstream_write_timeout;
    target.h1_pipelining = source.h1_pipelining;
    target.allow_ips.clone_from(&source.allow_ips);
    target.deny_ips.clone_from(&source.deny_ips);
    target.min_send_rate = source.min_send_rate;
    target.total_drain_timeout = source.total_drain_timeout;
    target.keepalive_request_limit = source.keepalive_request_limit;
    target.modules.clone_from(&source.modules);
}

fn copy_feature_gated_server_fields(
    name: &str,
    target: &mut PingapServerConf,
    source: &PingapServerConf,
) {
    #[cfg(feature = "tracing")]
    if target.prometheus_metrics != source.prometheus_metrics
        && pingap_proxy::can_hot_reload_server_prometheus_metrics(
            target.prometheus_metrics.as_ref(),
            source.prometheus_metrics.as_ref(),
        )
    {
        target
            .prometheus_metrics
            .clone_from(&source.prometheus_metrics);
    }
    #[cfg(feature = "tracing")]
    if target.otlp_exporter != source.otlp_exporter {
        target.otlp_exporter.clone_from(&source.otlp_exporter);
    }
    if target.access_log != source.access_log
        && pingap_proxy::can_hot_reload_server_access_log(
            name,
            target.access_log.as_ref(),
            source.access_log.as_ref(),
        )
    {
        target.access_log.clone_from(&source.access_log);
    }
}

/// Restores all hot-reloadable runtime fields onto `target` from `source`
/// when committing a listener runtime update fails.
pub fn restore_server_runtime_fields(
    target: &mut PingapServerConf,
    source: &PingapServerConf,
) {
    target.remark.clone_from(&source.remark);
    copy_scalar_server_runtime_fields(target, source);
    #[cfg(feature = "tracing")]
    {
        target
            .prometheus_metrics
            .clone_from(&source.prometheus_metrics);
        target.otlp_exporter.clone_from(&source.otlp_exporter);
    }
    target.tls_client_ca.clone_from(&source.tls_client_ca);
    target.tls_client_auth.clone_from(&source.tls_client_auth);
    target.tls_client_crl.clone_from(&source.tls_client_crl);
    target.ja4 = source.ja4;
    target.access_log.clone_from(&source.access_log);
}

/// Converts one configured HTTP server into a `pingap_proxy::ServerConf` with
/// fallback `error_template`.
#[must_use]
pub fn to_proxy_server_conf(
    name: &str,
    server: &PingapServerConf,
    error_template: Option<&str>,
) -> Option<pingap_proxy::ServerConf> {
    let mut servers = HashMap::with_capacity(1);
    servers.insert(name.to_string(), server.clone());
    let mut conf = PingapConfig::default();
    conf.basic.error_template = error_template.map(str::to_string);
    conf.servers = servers;
    pingap_proxy::parse_from_conf(conf).into_iter().next()
}

pub(crate) fn same_serde_value<T: serde::Serialize>(a: &T, b: &T) -> bool {
    match (serde_json::to_value(a), serde_json::to_value(b)) {
        (Ok(va), Ok(vb)) => va == vb,
        _ => false,
    }
}

/// Computes diff lines of `wanted` that a reload leaves for a process restart,
/// ignoring build-gated keys and appending unanswered HTTP-01 certificates.
#[must_use]
pub fn compute_left_for_restart(
    reloaded: &PingapConfig,
    wanted: &PingapConfig,
    unanswered_http: &[String],
) -> Vec<String> {
    let mut left = compute_left_for_restart_diff(reloaded, wanted);
    if !unanswered_http.is_empty() {
        left.push(format!(
            "certificate({}): HTTP-01 challenge requires a port 80 listener (restart needed)",
            unanswered_http.join(",")
        ));
    }
    left
}

/// Raw `PingapConfig::diff` between `reloaded` and `wanted` after masking
/// `log_level`, certificates, and build-gated keys.
#[must_use]
pub fn compute_left_for_restart_diff(
    reloaded: &PingapConfig,
    wanted: &PingapConfig,
) -> Vec<String> {
    let mut reloaded = reloaded.clone();
    let mut wanted = wanted.clone();
    reloaded.basic.log_level.clone_from(&wanted.basic.log_level);
    reloaded.certificates.clone_from(&wanted.certificates);
    crate::validate::clear_keys_of_other_builds(&mut reloaded);
    crate::validate::clear_keys_of_other_builds(&mut wanted);
    reloaded.diff(&wanted).1
}

/// Pure projection of what a hot reload can apply between `current` and
/// `wanted`, shared by preview endpoints and runtime reload execution.
#[derive(Clone, Debug)]
pub struct HotReloadPlan {
    pub projected: PingapConfig,
    pub reload_upstreams: bool,
    pub reload_plugins: bool,
    pub reload_locations: bool,
    pub reload_server_locations: bool,
    pub changed_runtime_servers: Vec<String>,
    pub reload_streams: bool,
    pub certificates: CertificateChangePlan,
    pub reload_identity: bool,
    pub reload_log_level: bool,
    pub left_for_restart: Vec<String>,
}

impl HotReloadPlan {
    /// Builds the unified hot-reload projection and restart remainder from
    /// `current`, `wanted`, and active `capabilities`.
    #[must_use]
    pub fn build(
        current: &PingapConfig,
        wanted: &PingapConfig,
        capabilities: RuntimeCapabilities,
    ) -> Self {
        let mut projected = current.clone();
        projected.extend_referenced_from(wanted);
        copy_hot_reload_basic(
            &mut projected.basic,
            &wanted.basic,
            capabilities,
        );

        let (reload_server_locations, changed_runtime_servers) =
            project_servers(current, wanted, &mut projected);
        let reload_streams =
            merge_hot_reload_streams(&mut projected.streams, &wanted.streams);

        projected.upstreams.clone_from(&wanted.upstreams);
        projected.locations.clone_from(&wanted.locations);
        projected.plugins.clone_from(&wanted.plugins);
        projected.storages.clone_from(&wanted.storages);

        let certificates = merge_certificates(
            &current.certificates,
            &wanted.certificates,
            capabilities,
        );
        projected.certificates.clone_from(&certificates.merged);

        let reload_upstreams = !same_serde_value(
            &effective_upstreams_for_config(current),
            &effective_upstreams_for_config(&projected),
        );
        let reload_plugins = current.plugins != projected.plugins;
        let reload_locations =
            !same_serde_value(&current.locations, &projected.locations);
        let reload_identity = current.basic.name != projected.basic.name
            || current.basic.labels != projected.basic.labels;
        let reload_log_level =
            current.basic.log_level != projected.basic.log_level;

        let left_for_restart = compute_left_for_restart(
            &projected,
            wanted,
            &certificates.unanswered_http,
        );

        Self {
            projected,
            reload_upstreams,
            reload_plugins,
            reload_locations,
            reload_server_locations,
            changed_runtime_servers,
            reload_streams,
            certificates,
            reload_identity,
            reload_log_level,
            left_for_restart,
        }
    }
}

fn project_servers(
    current: &PingapConfig,
    wanted: &PingapConfig,
    projected: &mut PingapConfig,
) -> (bool, Vec<String>) {
    let mut reload_server_locations = false;
    let mut runtime_set = BTreeSet::new();
    let error_template_changed =
        current.basic.error_template != wanted.basic.error_template;

    for (name, server) in &wanted.servers {
        if let Some(proj_server) = projected.servers.get_mut(name) {
            if server.locations != proj_server.locations {
                proj_server.locations.clone_from(&server.locations);
                reload_server_locations = true;
            }
            let (_, runtime_changed) =
                merge_server_runtime_fields(name, proj_server, server);
            if runtime_changed {
                runtime_set.insert(name.clone());
            }
        }
    }
    if error_template_changed {
        for name in projected.servers.keys() {
            runtime_set.insert(name.clone());
        }
    }
    (reload_server_locations, runtime_set.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_config::LocationConf;
    use pretty_assertions::assert_eq;

    fn test_config(toml: &str) -> PingapConfig {
        let cfg = PingapConfig::new(toml.as_bytes(), false).unwrap();
        cfg.validate().unwrap();
        cfg
    }

    #[test]
    fn test_effective_upstreams_udp_only_defaults_to_none_and_switches_on_tcp_ref()
     {
        let base = test_config(
            r#"
[upstreams.dns]
addrs = ["127.0.0.1:5353"]

[streams.dns_udp]
addr = "127.0.0.1:10053"
protocol = "udp"
upstream = "dns"
"#,
        );
        let eff_udp = effective_upstreams_for_config(&base);
        assert_eq!(Some("none"), eff_udp["dns"].health_check.as_deref());

        let mut with_http = base.clone();
        with_http.locations.insert(
            "http_dns".to_string(),
            LocationConf {
                path: Some("/dns".to_string()),
                upstream: Some("dns".to_string()),
                ..Default::default()
            },
        );
        let eff_http = effective_upstreams_for_config(&with_http);
        assert_eq!(None, eff_http["dns"].health_check);

        let plan = HotReloadPlan::build(
            &base,
            &with_http,
            RuntimeCapabilities::default(),
        );
        assert_eq!(true, plan.reload_upstreams);
    }

    #[test]
    fn test_merge_certificates_ignores_remark_and_partitions_acme() {
        let caps = RuntimeCapabilities {
            acme_orders: true,
            http_challenge_listener: false,
            docker_labels_reloadable: false,
        };
        let current = HashMap::from([(
            "dns_acme".to_string(),
            CertificateConf {
                domains: Some("example.com".to_string()),
                acme: Some("lets_encrypt".to_string()),
                dns_challenge: Some(true),
                tls_cert: Some("RUNTIME-CERT".to_string()),
                tls_key: Some("RUNTIME-KEY".to_string()),
                remark: Some("old".to_string()),
                ..Default::default()
            },
        )]);
        let mut wanted = HashMap::from([(
            "dns_acme".to_string(),
            CertificateConf {
                domains: Some("example.com".to_string()),
                acme: Some("lets_encrypt".to_string()),
                dns_challenge: Some(true),
                remark: Some("updated".to_string()),
                ..Default::default()
            },
        )]);
        wanted.insert(
            "http_acme".to_string(),
            CertificateConf {
                domains: Some("http.example.com".to_string()),
                acme: Some("lets_encrypt".to_string()),
                ..Default::default()
            },
        );

        let cert_plan = merge_certificates(&current, &wanted, caps);
        assert_eq!(true, cert_plan.kept.contains("dns_acme"));
        assert_eq!(
            Some("RUNTIME-CERT"),
            cert_plan.merged["dns_acme"].tls_cert.as_deref()
        );
        assert_eq!(
            Some("updated"),
            cert_plan.merged["dns_acme"].remark.as_deref()
        );
        assert_eq!(vec!["http_acme".to_string()], cert_plan.unanswered_http);
    }

    #[test]
    fn test_hot_reload_plan_tracks_docker_gate_protocol_and_error_template() {
        let base = test_config(
            r#"
[basic]
threads = 2

[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
upstream = "api"
path = "/api"

[servers.web_a]
addr = "127.0.0.1:18080"
locations = ["api"]

[servers.web_b]
addr = "127.0.0.1:18081"
locations = ["api"]

[streams.dns]
addr = "127.0.0.1:19053"
protocol = "udp"
upstream = "api"
"#,
        );
        let mut wanted = base.clone();
        wanted.basic.error_template = Some("custom {content}".to_string());
        wanted.basic.docker_labels_enabled = Some(true);
        wanted.streams.get_mut("dns").unwrap().protocol =
            Some("tcp".to_string());
        wanted.locations.insert(
            "health".to_string(),
            LocationConf {
                path: Some("/health".to_string()),
                ..Default::default()
            },
        );

        let plan = HotReloadPlan::build(
            &base,
            &wanted,
            RuntimeCapabilities {
                acme_orders: true,
                http_challenge_listener: false,
                docker_labels_reloadable: false,
            },
        );
        assert_eq!(
            vec!["web_a".to_string(), "web_b".to_string()],
            plan.changed_runtime_servers
        );
        assert_eq!(true, plan.reload_locations);
        assert_eq!(None, plan.projected.basic.docker_labels_enabled);
        let left = plan.left_for_restart.join("\n");
        assert_eq!(true, left.contains("docker_labels_enabled"), "{left}");
        assert_eq!(true, left.contains("protocol"), "{left}");

        let with_docker = HotReloadPlan::build(
            &base,
            &wanted,
            RuntimeCapabilities {
                acme_orders: true,
                http_challenge_listener: false,
                docker_labels_reloadable: true,
            },
        );
        assert_eq!(
            Some(true),
            with_docker.projected.basic.docker_labels_enabled
        );
    }

    #[test]
    fn test_copy_hot_reload_basic_selective_fields() {
        use std::time::Duration;

        let mut target = BasicConf {
            pid_file: Some("/run/original.pid".to_string()),
            user: Some("www".to_string()),
            group: Some("www".to_string()),
            threads: Some(4),
            work_stealing: Some(false),
            grace_period: Some(Duration::from_secs(15)),
            graceful_shutdown_timeout: Some(Duration::from_secs(10)),
            upstream_keepalive_pool_size: Some(128),
            max_blocking_threads: Some(32),
            listener_tasks_per_fd: Some(2),
            working_directory: Some("/srv/pingap".to_string()),
            error_log: Some("/var/log/err.log".to_string()),
            sentry: Some("https://old@sentry.io/1".to_string()),
            pyroscope: Some("http://pyro.local:4040".to_string()),
            downstream_tls_offload_threadpools: Some(2),
            downstream_tls_offload_thread_per_pool: Some(4),
            upstream_connect_offload_threadpools: Some(2),
            upstream_connect_offload_thread_per_pool: Some(4),
            ..Default::default()
        };

        let source = BasicConf {
            name: Some("edge-new".to_string()),
            labels: Some(vec!["env:prod".to_string()]),
            log_level: Some("debug".to_string()),
            trusted_proxies: Some(vec!["10.0.0.0/8".to_string()]),
            shutdown_drain_delay: Some(Duration::from_secs(3)),
            restart_ready_timeout: Some(Duration::from_secs(20)),
            auto_restart_check_interval: Some(Duration::from_secs(5)),
            error_template: Some("err: {content}".to_string()),
            upgrade_sock: Some("/tmp/new_upgrade.sock".to_string()),
            traffic_enabled: Some(false),
            traffic_file: Some("/tmp/traffic.json".to_string()),
            webhook: Some("https://hooks.example.test".to_string()),
            webhook_type: Some("normal".to_string()),
            webhook_notifications: Some(vec!["restart".to_string()]),
            webhook_batch_window: Some(Duration::from_secs(2)),
            webhook_batch_max_events: Some(16),
            webhook_min_level: Some("warn".to_string()),
            webhook_headers: Some(vec!["X-Hook: 1".to_string()]),
            webhook_secret: Some("sec".to_string()),
            webhook_template: Some("tpl".to_string()),
            webhook_retries: Some(3),
            auto_backup_interval: Some(Duration::from_secs(3600)),
            auto_backup_dir: Some("/tmp/backup".to_string()),
            auto_backup_max_count: Some(7),
            auto_backup_passphrase: Some("pass".to_string()),
            docker_labels_enabled: Some(true),
            docker_labels_server: Some("web".to_string()),
            docker_labels_tls_server: Some("tls".to_string()),
            log_compress_algorithm: Some("gzip".to_string()),
            log_compress_level: Some(6),
            log_compress_days_ago: Some(2),
            log_compress_time_point_hour: Some(3),
            // Cold-start fields differ in `source` and must NOT overwrite `target`.
            pid_file: Some("/run/ignored.pid".to_string()),
            user: Some("nobody".to_string()),
            group: Some("nogroup".to_string()),
            threads: Some(16),
            work_stealing: Some(true),
            grace_period: Some(Duration::from_secs(99)),
            graceful_shutdown_timeout: Some(Duration::from_secs(99)),
            upstream_keepalive_pool_size: Some(999),
            max_blocking_threads: Some(99),
            listener_tasks_per_fd: Some(8),
            working_directory: Some("/other".to_string()),
            error_log: Some("/var/log/other.log".to_string()),
            sentry: Some("https://new@sentry.io/2".to_string()),
            pyroscope: Some("http://other:4040".to_string()),
            downstream_tls_offload_threadpools: Some(9),
            downstream_tls_offload_thread_per_pool: Some(9),
            upstream_connect_offload_threadpools: Some(9),
            upstream_connect_offload_thread_per_pool: Some(9),
            ..Default::default()
        };

        let expected_cold = target.clone();
        copy_hot_reload_basic(
            &mut target,
            &source,
            RuntimeCapabilities {
                docker_labels_reloadable: false,
                ..Default::default()
            },
        );
        assert_eq!(source.name, target.name);
        assert_eq!(source.labels, target.labels);
        assert_eq!(source.log_level, target.log_level);
        assert_eq!(source.trusted_proxies, target.trusted_proxies);
        assert_eq!(source.shutdown_drain_delay, target.shutdown_drain_delay);
        assert_eq!(source.restart_ready_timeout, target.restart_ready_timeout);
        assert_eq!(
            source.auto_restart_check_interval,
            target.auto_restart_check_interval
        );
        assert_eq!(source.error_template, target.error_template);
        assert_eq!(source.upgrade_sock, target.upgrade_sock);
        assert_eq!(source.traffic_enabled, target.traffic_enabled);
        assert_eq!(source.traffic_file, target.traffic_file);
        assert_eq!(source.webhook, target.webhook);
        assert_eq!(source.webhook_retries, target.webhook_retries);
        assert_eq!(source.auto_backup_dir, target.auto_backup_dir);
        assert_eq!(source.log_compress_level, target.log_compress_level);
        assert_eq!(source.docker_labels_server, target.docker_labels_server);
        assert_eq!(None, target.docker_labels_enabled);

        // Cold-start fields remain unchanged.
        assert_eq!(expected_cold.pid_file, target.pid_file);
        assert_eq!(expected_cold.user, target.user);
        assert_eq!(expected_cold.group, target.group);
        assert_eq!(expected_cold.threads, target.threads);
        assert_eq!(expected_cold.work_stealing, target.work_stealing);
        assert_eq!(expected_cold.grace_period, target.grace_period);
        assert_eq!(
            expected_cold.graceful_shutdown_timeout,
            target.graceful_shutdown_timeout
        );
        assert_eq!(
            expected_cold.upstream_keepalive_pool_size,
            target.upstream_keepalive_pool_size
        );
        assert_eq!(
            expected_cold.max_blocking_threads,
            target.max_blocking_threads
        );
        assert_eq!(
            expected_cold.listener_tasks_per_fd,
            target.listener_tasks_per_fd
        );
        assert_eq!(expected_cold.working_directory, target.working_directory);
        assert_eq!(expected_cold.error_log, target.error_log);
        assert_eq!(expected_cold.sentry, target.sentry);
        assert_eq!(expected_cold.pyroscope, target.pyroscope);
        assert_eq!(
            expected_cold.downstream_tls_offload_threadpools,
            target.downstream_tls_offload_threadpools
        );
        assert_eq!(
            expected_cold.upstream_connect_offload_threadpools,
            target.upstream_connect_offload_threadpools
        );

        // When `docker_labels_reloadable` is true, enabling docker labels copies.
        copy_hot_reload_basic(
            &mut target,
            &source,
            RuntimeCapabilities {
                docker_labels_reloadable: true,
                ..Default::default()
            },
        );
        assert_eq!(Some(true), target.docker_labels_enabled);
    }

    #[test]
    fn test_merge_and_restore_server_runtime_fields_symmetry() {
        use std::time::Duration;

        let original = PingapServerConf {
            addr: "127.0.0.1:8443".to_string(),
            global_certificates: Some(true),
            access_log: Some("combined".to_string()),
            remark: Some("old".to_string()),
            strict_sni: Some(false),
            enable_server_timing: Some(false),
            downstream_read_timeout: Some(Duration::from_secs(10)),
            downstream_write_timeout: Some(Duration::from_secs(10)),
            h1_pipelining: Some(false),
            allow_ips: Some(vec!["127.0.0.1".to_string()]),
            deny_ips: Some(vec!["10.0.0.1".to_string()]),
            min_send_rate: serde_json::from_str("1024").unwrap(),
            total_drain_timeout: Some(Duration::from_secs(5)),
            keepalive_request_limit: Some(100),
            modules: Some(vec!["m1".to_string()]),
            tls_client_ca: Some("ca-old".to_string()),
            tls_client_auth: Some("optional".to_string()),
            tls_client_crl: Some("crl-old".to_string()),
            ja4: Some(false),
            #[cfg(feature = "tracing")]
            prometheus_metrics: Some("http://127.0.0.1:9091/push".to_string()),
            #[cfg(feature = "tracing")]
            otlp_exporter: Some("http://127.0.0.1:4317".to_string()),
            ..Default::default()
        };

        // Remark-only change reports `any_changed = true`, `runtime_changed = false`.
        let mut remark_only = original.clone();
        let mut remark_source = original.clone();
        remark_source.remark = Some("only-remark".to_string());
        assert_eq!(
            (true, false),
            merge_server_runtime_fields(
                "web",
                &mut remark_only,
                &remark_source
            )
        );
        assert_eq!(Some("only-remark"), remark_only.remark.as_deref());

        let mutated = PingapServerConf {
            addr: "127.0.0.1:8443".to_string(),
            global_certificates: Some(true),
            access_log: Some("tiny".to_string()),
            remark: Some("new".to_string()),
            strict_sni: Some(true),
            enable_server_timing: Some(true),
            downstream_read_timeout: Some(Duration::from_secs(30)),
            downstream_write_timeout: Some(Duration::from_secs(30)),
            h1_pipelining: Some(true),
            allow_ips: Some(vec!["192.168.0.0/16".to_string()]),
            deny_ips: Some(vec!["172.16.0.0/12".to_string()]),
            min_send_rate: serde_json::from_str("4096").unwrap(),
            total_drain_timeout: Some(Duration::from_secs(15)),
            keepalive_request_limit: Some(500),
            modules: Some(vec!["m2".to_string()]),
            tls_client_ca: Some("ca-new".to_string()),
            tls_client_auth: Some("require".to_string()),
            tls_client_crl: Some("crl-new".to_string()),
            ja4: Some(true),
            #[cfg(feature = "tracing")]
            prometheus_metrics: Some("http://127.0.0.1:9092/push".to_string()),
            #[cfg(feature = "tracing")]
            otlp_exporter: Some("http://127.0.0.1:4318".to_string()),
            ..Default::default()
        };

        let mut target = original.clone();
        assert_eq!(
            (true, true),
            merge_server_runtime_fields("web", &mut target, &mutated)
        );
        assert_eq!(true, same_serde_value(&target, &mutated));

        restore_server_runtime_fields(&mut target, &original);
        assert_eq!(true, same_serde_value(&target, &original));
    }
}
