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

//! The checks a configuration passes before this process runs with it, and
//! before the admin stores it.
//!
//! `PingapConfig::validate` sees the entries and what they refer to. What
//! only building an entry finds - a regex that does not compile, a plugin
//! option of the wrong type, a key that is not the certificate's - is found
//! here, by building each entry the way startup does. `--test` runs all of
//! it; so does the admin, on the configuration a change would leave in the
//! storage, because a change it accepted and startup then refuses stops
//! every reload after it and the next cold start.

use crate::plugin;
use async_trait::async_trait;
use pingap_certificate::{TlsCertificate, validate_tls_config};
use pingap_config::{
    ConfigManager, MissingReference, PingapConfig, PingapTomlConfig, PluginConf,
};
use pingap_core::{
    BackgroundTask, BackgroundTaskService, Error as ServiceError,
};
use std::error::Error;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tracing::warn;

static LOG_TARGET: &str = "validate";

/// Set on a control panel node (`--cp`), which stores a configuration that
/// other machines run.
static CONTROL_PANEL: AtomicBool = AtomicBool::new(false);

/// Limits [`validate_stored`] to the checks that do not depend on this
/// machine. Building an upstream reads its `ca`, a plugin may read its
/// files, a certificate given as a path is read from disk, and the TLS
/// options a server may carry depend on how the binary was built: none of
/// that says anything about the nodes the configuration is for.
pub fn set_control_panel() {
    CONTROL_PANEL.store(true, Ordering::Relaxed);
}

/// Returns whether this process runs in control-panel (`--cp`) mode.
pub fn is_control_panel() -> bool {
    CONTROL_PANEL.load(Ordering::Relaxed)
}

/// The `basic.trusted_proxies` a stored document has, as they are to be
/// used on this machine: a reference to its environment or to a file is
/// replaced when it names something here, and stays as it is written
/// (which is no address, and is left out when the list is used) when not.
///
/// An error when the basic settings are not ones that can be read: the
/// list written as a text, say. That is not a document without a list.
fn stored_trusted_proxies(
    document: PingapTomlConfig,
) -> Result<Option<Vec<String>>, String> {
    // Of the document only this: the rest of it is for other machines,
    // and what is wrong with it there is no reason to go without here.
    let basic = PingapTomlConfig {
        basic: document.basic,
        ..Default::default()
    };
    let config = match basic.to_running_config(MissingReference::Refuse) {
        Ok(config) => config,
        Err(_) => basic
            .to_running_config(MissingReference::Keep)
            .map_err(|e| e.to_string())?,
    };
    Ok(config.basic.trusted_proxies)
}

/// Whether the trusted proxies of the stored configuration could not be
/// had the last time they were asked for: said when it starts, not every
/// minute.
static TRUSTED_PROXIES_UNREAD: AtomicBool = AtomicBool::new(false);

/// One at a time: the list that is set is the one of the storage as it
/// was last read, not of a read that began earlier and ended later.
static TRUSTED_PROXIES_APPLYING: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

/// Puts the `basic.trusted_proxies` of the stored configuration to use
/// on a control panel node.
///
/// Such a node runs none of what it stores, so the setting never reached
/// it: behind an ingress every administrator had the address of the
/// ingress, and the failed logins of any of them - ten in five minutes -
/// locked all of them out. It is read when the node starts, every minute
/// after that, and when the basic settings are changed through it. A
/// storage that does not read, or whose basic settings do not, leaves
/// things as they are.
///
/// The whole of the stored configuration is read for it, as it is
/// loaded: the basic settings are not in a file of their own in every
/// directory.
pub async fn apply_stored_trusted_proxies(manager: &ConfigManager) {
    if !CONTROL_PANEL.load(Ordering::Relaxed) {
        return;
    }
    let _guard = TRUSTED_PROXIES_APPLYING.lock().await;
    let trusted = match manager.load_all().await {
        // Off this thread: a reference to a file is read from disk.
        Ok(document) => tokio::task::spawn_blocking(move || {
            stored_trusted_proxies(document)
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string())),
        Err(e) => Err(e.to_string()),
    };
    match trusted {
        Ok(trusted) => {
            TRUSTED_PROXIES_UNREAD.store(false, Ordering::Relaxed);
            pingap_core::set_trusted_proxies(&trusted);
        },
        Err(error) => {
            if !TRUSTED_PROXIES_UNREAD.swap(true, Ordering::Relaxed) {
                warn!(
                    target: LOG_TARGET,
                    error,
                    "the trusted proxies of the stored configuration could not be read, the ones in use stay"
                );
            }
        },
    }
}

struct TrustedProxiesRefresh {
    manager: Arc<ConfigManager>,
}

#[async_trait]
impl BackgroundTask for TrustedProxiesRefresh {
    async fn execute(&self, _count: u32) -> Result<bool, ServiceError> {
        apply_stored_trusted_proxies(&self.manager).await;
        Ok(true)
    }
}

/// The service of a control panel node that keeps its trusted proxies
/// those of the stored configuration: read as it starts and every minute.
/// A storage that is not there yet when the node starts - an etcd that
/// comes up after it - is so read once it is, and a change made through
/// another node or in the storage itself arrives without a restart.
pub fn new_trusted_proxies_service(
    manager: Arc<ConfigManager>,
) -> BackgroundTaskService {
    let name = "trusted_proxies";
    let mut service = BackgroundTaskService::new_single(
        name,
        Duration::from_secs(60),
        name,
        Box::new(TrustedProxiesRefresh { manager }),
    );
    service.set_immediately(true);
    service
}

/// `--strict`: what the configuration has that pingap does not read is an
/// error, where it is otherwise a warning.
static STRICT: AtomicBool = AtomicBool::new(false);

pub fn set_strict(strict: bool) {
    STRICT.store(strict, Ordering::Relaxed);
}

/// Returns whether `--strict` mode is active.
pub fn strict_mode() -> bool {
    STRICT.load(Ordering::Relaxed)
}

fn is_strict() -> bool {
    strict_mode()
}

/// The error of a configuration that has keys pingap does not read, when
/// it is held to having none.
fn refuse_unknown_keys(
    found: &[String],
    strict: bool,
) -> Result<(), Box<dyn Error>> {
    refuse_keys(found, strict, "pingap")
}

/// The same for the keys only this build does not read.
fn refuse_build_keys(
    found: &[String],
    strict: bool,
) -> Result<(), Box<dyn Error>> {
    refuse_keys(found, strict, "this build of pingap")
}

fn refuse_keys(
    found: &[String],
    strict: bool,
    reader: &str,
) -> Result<(), Box<dyn Error>> {
    if found.is_empty() || !strict {
        return Ok(());
    }
    Err(format!(
        "the config has {} that {reader} does not read, which --strict does not allow: {}",
        if found.len() == 1 { "a key" } else { "keys" },
        found.join("; ")
    )
    .into())
}

/// The cargo features this build was compiled with, as far as a key of
/// the configuration depends on one.
#[derive(Clone, Copy)]
struct BuildFeatures {
    tracing: bool,
    pyro: bool,
}

const BUILD_FEATURES: BuildFeatures = BuildFeatures {
    tracing: cfg!(feature = "tracing"),
    pyro: cfg!(feature = "pyro"),
};

/// What `config` sets that a build with `features` has no code for: the
/// metrics of a server, its traces, sentry and the pyroscope agent. Each
/// is a key pingap knows, so it is no unknown one, and one this build
/// does nothing with: a default build given `prometheus_metrics` started,
/// passed `--test`, and answered 404 where the metrics were expected.
fn keys_of_other_builds(
    config: &PingapConfig,
    features: BuildFeatures,
) -> Vec<String> {
    let set = |value: &Option<String>| {
        value.as_deref().is_some_and(|v| !v.is_empty())
    };
    let needs = |owner: &str, key: &str, feature: &str, builds: &str| {
        format!(
            "{owner}: \"{key}\" needs a build with the {feature} feature{builds}, this one does nothing with it"
        )
    };
    let full = " (the -full builds)";
    let mut found = vec![];
    if !features.tracing && set(&config.basic.sentry) {
        found.push(needs("basic", "sentry", "tracing", full));
    }
    if !features.pyro && set(&config.basic.pyroscope) {
        found.push(needs("basic", "pyroscope", "pyro", ""));
    }
    if !features.tracing {
        let mut names: Vec<&String> = config.servers.keys().collect();
        names.sort();
        for name in names {
            let server = &config.servers[name];
            let owner = format!("server({name})");
            for (key, value) in [
                ("prometheus_metrics", &server.prometheus_metrics),
                ("otlp_exporter", &server.otlp_exporter),
            ] {
                if set(value) {
                    found.push(needs(&owner, key, "tracing", full));
                }
            }
        }
    }
    found
}

/// Whether a header value is the JA4 fingerprint: `$ja4`, or one of its
/// forms as a field of the access log, `:ja4` and the like.
fn reads_ja4(value: &str) -> bool {
    matches!(
        value.trim(),
        "$ja4" | ":ja4" | ":ja4_r" | ":ja4_o" | ":ja4_ro"
    )
}

/// Whether one of `headers`, each `name: value`, is set from the JA4
/// fingerprint.
fn sets_ja4_header<'a>(headers: impl IntoIterator<Item = &'a String>) -> bool {
    headers.into_iter().any(|header| {
        header
            .split_once(':')
            .is_some_and(|(_, value)| reads_ja4(value))
    })
}

/// The texts of a plugin's configuration, those of lists included: where
/// a plugin of headers has them.
fn plugin_texts(conf: &PluginConf) -> Vec<&String> {
    conf.values()
        .flat_map(|value| -> Vec<&String> {
            match value {
                toml::Value::String(text) => vec![text],
                toml::Value::Array(items) => items
                    .iter()
                    .filter_map(|item| match item {
                        toml::Value::String(text) => Some(text),
                        _ => None,
                    })
                    .collect(),
                _ => vec![],
            }
        })
        .collect()
}

/// Where `config` goes by the JA4 fingerprint on a server that does not
/// collect it: a plugin that limits or turns requests away by it, a
/// header set from it (of a location or of a plugin), the access log of
/// the server. No request there has one: an allow list turns every one
/// away, a deny list lets every one through, a limit by `ja4` goes by its
/// `missing_key` and one by `ip_ja4` by the address alone, a header is the
/// literal text and a field of the log empty. That can be meant - one
/// location served over plain http and over TLS - so it is said, not
/// refused.
///
/// `running` is what the servers were started with. A reload puts the
/// plugins, locations, and `access_log` sinks to use at once and hot-reloads
/// `ja4` on servers that already listen over TLS; turning on TLS
/// (`global_certificates = true`) and `ja4` together on a running plain-HTTP
/// server still takes a restart. A server that is not in `running` does
/// not listen yet.
fn ja4_missing_reason_and_log<'a>(
    server: &'a pingap_config::ServerConf,
    running_server: Option<&'a pingap_config::ServerConf>,
) -> Option<(&'static str, &'a Option<String>)> {
    match (server.ja4.unwrap_or_default(), running_server) {
        (false, _) => Some((
            "which the server does not collect (ja4 = true)",
            &server.access_log,
        )),
        (true, Some(rs)) if !rs.global_certificates.unwrap_or_default() => {
            Some((
                "which the server collects only after a restart (ja4 = true is not in effect yet)",
                &server.access_log,
            ))
        },
        (true, _) => None,
    }
}

fn ja4_without_fingerprint(
    config: &PingapConfig,
    running: &PingapConfig,
) -> Vec<String> {
    let mut names: Vec<&String> = config.servers.keys().collect();
    names.sort();
    let mut found = vec![];
    for name in names {
        let server = &config.servers[name];
        let running_server = running.servers.get(name);
        let Some((why, access_log)) =
            ja4_missing_reason_and_log(server, running_server)
        else {
            continue;
        };
        if access_log.as_deref().is_some_and(|format| {
            ["{:ja4}", "{:ja4_r}", "{:ja4_o}", "{:ja4_ro}"]
                .iter()
                .any(|field| format.contains(field))
        }) {
            found.push(format!(
                "server({name}): the access log prints the JA4 fingerprint, {why}"
            ));
        }
        for location in server.locations.iter().flatten() {
            let Some(location_conf) = config.locations.get(location) else {
                continue;
            };
            if sets_ja4_header(
                location_conf
                    .proxy_set_headers
                    .iter()
                    .chain(location_conf.proxy_add_headers.iter())
                    .flatten(),
            ) {
                found.push(format!(
                    "server({name}): location({location}) sets a header from the JA4 fingerprint, {why}"
                ));
            }
            for plugin in location_conf.plugins.iter().flatten() {
                let Some(conf) = config.plugins.get(plugin) else {
                    continue;
                };
                let what = if pingap_plugin::needs_ja4(conf) {
                    "goes by"
                } else if sets_ja4_header(plugin_texts(conf)) {
                    "sets a header from"
                } else {
                    continue;
                };
                found.push(format!(
                    "server({name}): plugin({plugin}) of location({location}) {what} the JA4 fingerprint, {why}"
                ));
            }
        }
    }
    found
}

/// What the plugins of `config` have that they do not read, by their own
/// account (`pingap_plugin::unread_keys`): a `key` the tag of a limit does
/// not use, a setting that is no longer read.
fn unread_plugin_keys(config: &PingapConfig) -> Vec<String> {
    let mut names: Vec<&String> = config.plugins.keys().collect();
    names.sort();
    names
        .into_iter()
        .flat_map(|name| {
            let plugin = &config.plugins[name];
            pingap_plugin::unread_keys(plugin)
                .into_iter()
                .map(move |message| format!("plugin({name}): {message}"))
        })
        .collect()
}

/// Builds each location the way startup does, so `--test` reports what only
/// building one finds: a path or host regex that does not compile, a
/// rewrite rule with too many parts. `PingapConfig::validate` cannot do it,
/// the location type lives in a higher layer.
pub fn validate_locations(config: &PingapConfig) -> Result<(), Box<dyn Error>> {
    for (name, conf) in config.locations.iter() {
        pingap_location::Location::new(name, conf)
            .map_err(|e| format!("location \"{name}\" is invalid: {e}"))?;
    }
    Ok(())
}

/// Builds each upstream the way startup does. That is where an `alpn` that
/// is none of the known ones, a `ca` that does not load or a health check
/// with a bad parameter is found, and nothing is connected to or started
/// by it: checks and discovery only run from the background services.
pub fn validate_upstreams(config: &PingapConfig) -> Result<(), Box<dyn Error>> {
    for (name, conf) in config.upstreams.iter() {
        pingap_upstream::Upstream::new(name, conf, None)
            .map_err(|e| format!("upstream \"{name}\" is invalid: {e}"))?;
    }
    Ok(())
}

/// Dry-runs each configured plugin through the factory so `--test` reports bad
/// plugin configs, which `PingapConfig::validate` cannot check (the factory
/// lives in a higher layer). A feature-gated category that was compiled out
/// of this build is only warned about, matching runtime behaviour; any other
/// construction error, an unknown category included, is treated as fatal.
pub fn validate_plugins(config: &PingapConfig) -> Result<(), Box<dyn Error>> {
    let factory = crate::plugin::plugin_factory();
    let ephemeral = crate::runtime::ProxyRuntime::ephemeral();
    ephemeral.with_plugin_scope_if_unset(|| {
        for (name, conf) in config.plugins.iter() {
            let ctx = pingap_plugin::PluginBuildCtx::dry_run(
                name.as_str(),
                ephemeral.cluster_quota_registry().clone(),
            );
            match factory.build_staged(conf, ctx) {
                Ok(staged) => {
                    let _ = staged.discard_effects();
                },
                Err(e) if plugin::is_unavailable_in_build(&e) => {
                    warn!(
                        target: LOG_TARGET,
                        name = %name,
                        error = %e,
                        "plugin category is unavailable in this build, skipping validation"
                    );
                },
                Err(e) => {
                    return Err(format!("plugin \"{name}\" is invalid: {e}").into());
                },
            }
        }
        Ok(())
    })
}

/// Loads each certificate that has both its parts the way the certificate
/// store does. `CertificateConf::validate` parses the certificate and the
/// key each on its own; that the key is the certificate's is only seen
/// when the two are loaded together.
pub fn validate_certificates(
    config: &PingapConfig,
) -> Result<(), Box<dyn Error>> {
    let given = |value: &Option<String>| {
        value.as_deref().is_some_and(|value| !value.is_empty())
    };
    for (name, conf) in config.certificates.iter() {
        if !given(&conf.tls_cert) || !given(&conf.tls_key) {
            continue;
        }
        TlsCertificate::try_from(conf)
            .map_err(|e| format!("certificate \"{name}\" is invalid: {e}"))?;
    }
    Ok(())
}

/// Builds each server the way startup does, up to where its listeners
/// would open their sockets. That is where the TLS settings of a server
/// are made: a `tls_min_version` that is no version, a cipher list the TLS
/// library does not take. `ServerConf::validate` reads neither, and a
/// configuration with one of them passed `--test` and failed the start.
///
/// Nothing is bound, logged to or started: the access log of a server is
/// opened by startup itself, not by the server.
pub fn validate_servers(config: &PingapConfig) -> Result<(), Box<dyn Error>> {
    if config.servers.is_empty() {
        return Ok(());
    }
    // What a server is handed and only uses once it serves.
    let pingora_conf =
        Arc::new(pingora::server::configuration::ServerConf::default());
    let runtime = crate::runtime::ProxyRuntime::ephemeral();
    for server_conf in pingap_proxy::parse_from_conf(config.clone()) {
        let name = server_conf.name.clone();
        // A sampler that is not known would be every request traced.
        #[cfg(feature = "tracing")]
        if let Some(otlp_exporter) = &server_conf.otlp_exporter {
            pingap_otel::validate_endpoint(otlp_exporter)
                .map_err(|e| format!("server \"{name}\" is invalid: {e}"))?;
        }
        let ctx = runtime.app_context(None);
        pingap_proxy::Server::new(&server_conf, ctx)
            .and_then(|server| server.check(pingora_conf.clone()))
            .map_err(|e| format!("server \"{name}\" is invalid: {e}"))?;
    }
    Ok(())
}

/// Builds each configured L4 stream listener (runtime rules + listener
/// addresses/options/TLS) without binding sockets or publishing them.
pub fn validate_streams(config: &PingapConfig) -> Result<(), Box<dyn Error>> {
    if config.streams.is_empty() {
        return Ok(());
    }
    let server_conf =
        Arc::new(pingora::server::configuration::ServerConf::default());
    let runtime = crate::runtime::ProxyRuntime::ephemeral();
    for (name, stream_conf) in config.streams.iter() {
        let ctx = runtime.stream_context(server_conf.clone(), None);
        pingap_proxy::StreamServer::new(name.clone(), stream_conf.clone(), ctx)
            .and_then(|server| server.check())
            .map_err(|e| format!("stream \"{name}\" is invalid: {e}"))?;
    }
    Ok(())
}

/// Everything that is found by building the entries of a configuration.
pub fn validate_built(config: &PingapConfig) -> Result<(), Box<dyn Error>> {
    validate_tls_config(config)?;
    validate_upstreams(config)?;
    validate_locations(config)?;
    validate_plugins(config)?;
    validate_certificates(config)?;
    validate_streams(config)?;
    validate_servers(config)
}

/// The checks of `--test` on a configuration as it is, or would be, stored.
///
/// This runs inside a process that is serving, on a configuration that may
/// yet be refused, so nothing it builds may reach the running state. The
/// one constructor that touches process-wide state is the `cache` plugin's
/// (its backends), hence the dry run. It also resolves names and reads
/// files: call it from the blocking pool, not from a worker thread.
pub fn validate_stored(
    config: &PingapTomlConfig,
) -> Result<(), Box<dyn Error>> {
    validate_stored_as(config, is_strict())
}

/// [`validate_stored`], held to having no unknown keys or not.
fn validate_stored_as(
    config: &PingapTomlConfig,
    strict: bool,
) -> Result<(), Box<dyn Error>> {
    // What a reload would refuse is not stored through the admin either.
    refuse_unknown_keys(&config.unknown_keys(), strict)?;
    // With its references replaced, as a start reads it: an address that
    // comes from the environment is checked as the address it is. What a
    // control panel node can not look up says nothing about the machines
    // the configuration is for, and stays as it is written there.
    let control_panel = CONTROL_PANEL.load(Ordering::Relaxed);
    let config = config.to_running_config(if control_panel {
        MissingReference::Keep
    } else {
        MissingReference::Refuse
    })?;
    config.validate()?;
    if control_panel {
        // Which plugins this build has says nothing about the builds the
        // configuration is for.
        plugin::validate_plugin_names(&config)?;
        return validate_locations(&config);
    }
    // Here it is this build that runs what is stored.
    refuse_build_keys(&keys_of_other_builds(&config, BUILD_FEATURES), strict)?;
    plugin::validate_plugin_references(&config)?;
    pingap_cache::dry_run(|| validate_built(&config))
}

/// Takes out of `config` what [`keys_of_other_builds`] finds in it, for a
/// comparison of what this build runs with: such a key is the same
/// nothing whatever it is set to.
pub fn clear_keys_of_other_builds(config: &mut PingapConfig) {
    clear_keys_without(config, BUILD_FEATURES);
}

fn clear_keys_without(config: &mut PingapConfig, features: BuildFeatures) {
    if !features.pyro {
        config.basic.pyroscope = None;
    }
    if features.tracing {
        return;
    }
    config.basic.sentry = None;
    for server in config.servers.values_mut() {
        server.prometheus_metrics = None;
        server.otlp_exporter = None;
    }
}

/// The hash of the unknown keys that were last reported.
static UNKNOWN_KEYS_REPORTED: AtomicU64 = AtomicU64::new(0);

/// And of the keys of other builds.
static BUILD_KEYS_REPORTED: AtomicU64 = AtomicU64::new(0);

/// Warns about each of `found`, unless they are what `reported` holds as
/// told the last time.
fn warn_once(reported: &AtomicU64, found: &[String]) {
    let mut hasher = DefaultHasher::new();
    found.hash(&mut hasher);
    let hash = if found.is_empty() { 0 } else { hasher.finish() };
    if reported.swap(hash, Ordering::Relaxed) != hash {
        for message in found.iter() {
            warn!(target: LOG_TARGET, "config: {message}");
        }
    }
}

/// Warns about what `document` has that pingap does not read, see
/// [`PingapTomlConfig::unknown_keys`]. The same findings are reported
/// once, however often the document is looked at: at startup, and then by
/// every pass of the reload that reads it again.
///
/// With `--strict` they are an error as well, every time: a start or a
/// `--test` fails on them, and a reload does not take the document.
pub fn check_unknown_keys(
    document: &PingapTomlConfig,
) -> Result<(), Box<dyn Error>> {
    check_unknown_keys_with_strict(document, strict_mode())
}

pub(crate) fn check_unknown_keys_with_strict(
    document: &PingapTomlConfig,
    strict: bool,
) -> Result<(), Box<dyn Error>> {
    let found = document.unknown_keys();
    warn_once(&UNKNOWN_KEYS_REPORTED, &found);
    refuse_unknown_keys(&found, strict)
}

/// Warns about what `config` sets that this build was compiled without,
/// see [`keys_of_other_builds`]: once for the same findings, and as an
/// error with `--strict`, like [`check_unknown_keys`] and at the same
/// places. A configuration is often shared between builds, which is why
/// it is no error by itself.
pub fn check_build_keys(config: &PingapConfig) -> Result<(), Box<dyn Error>> {
    check_build_keys_with_strict(config, strict_mode())
}

pub(crate) fn check_build_keys_with_strict(
    config: &PingapConfig,
    strict: bool,
) -> Result<(), Box<dyn Error>> {
    let found = keys_of_other_builds(config, BUILD_FEATURES);
    warn_once(&BUILD_KEYS_REPORTED, &found);
    refuse_build_keys(&found, strict)
}

/// And of what goes by a fingerprint where there is none.
static JA4_REPORTED: AtomicU64 = AtomicU64::new(0);

/// Returns whether an upstream `addrs` entry targets port 443 (`host:443`,
/// `ipv4:443`, or `[ipv6]:443`, ignoring trailing weight and bare IPv6 literals).
fn addr_uses_port_443(addr: &str) -> bool {
    let host_port = addr.split_whitespace().next().unwrap_or("");
    if host_port.is_empty() || host_port.starts_with("unix:") {
        return false;
    }
    if let Some(rest) = host_port.strip_prefix('[') {
        return rest.split_once("]:").is_some_and(|(_, port)| port == "443");
    }
    if let Some((host, port)) = host_port.split_once(':') {
        // A bare IPv6 literal without brackets has more than one colon and no port.
        return !host.contains(':') && port == "443";
    }
    false
}

/// Upstreams that connect to port 443 without `sni`: Pingap only enables
/// upstream TLS when `sni` is set, so omitting `sni` sends plain HTTP to :443.
fn upstreams_port_443_without_sni(config: &PingapConfig) -> Vec<String> {
    let mut names: Vec<&String> = config.upstreams.keys().collect();
    names.sort();
    let mut found = vec![];
    for name in names {
        let upstream = &config.upstreams[name];
        if upstream
            .sni
            .as_deref()
            .is_some_and(|sni| !sni.trim().is_empty())
        {
            continue;
        }
        if upstream.addrs.iter().any(|addr| addr_uses_port_443(addr)) {
            found.push(format!(
                "upstream.{name}: addr uses port 443 without `sni`; Pingap only enables upstream TLS when `sni` is set (set `sni` or \"$host\")"
            ));
        }
    }
    found
}

/// Upstreams that disable backend stats (`enable_backend_stats = false`) while
/// configuring circuit-breaking thresholds: circuit breaking relies on backend
/// stats and will remain inactive.
fn upstreams_circuit_breaker_without_stats(
    config: &PingapConfig,
) -> Vec<String> {
    let mut names: Vec<&String> = config.upstreams.keys().collect();
    names.sort();
    let mut found = vec![];
    for name in names {
        let upstream = &config.upstreams[name];
        if upstream.enable_backend_stats != Some(false) {
            continue;
        }
        let has_circuit_breaker = upstream
            .circuit_break_max_consecutive_failures
            .unwrap_or_default()
            > 0
            || upstream
                .circuit_break_max_failure_percent
                .unwrap_or_default()
                > 0;
        if has_circuit_breaker {
            found.push(format!(
                "upstream.{name}: `enable_backend_stats = false` disables circuit breaking (`circuit_break_max_consecutive_failures` / `circuit_break_max_failure_percent` will have no effect)"
            ));
        }
        if upstream.backend_slow_threshold.is_some() {
            found.push(format!(
                "upstream.{name}: `enable_backend_stats = false` disables slow outlier tracking (`backend_slow_threshold` will have no effect)"
            ));
        }
    }
    found
}

/// And of what plugins have and do not read.
static UNREAD_KEYS_REPORTED: AtomicU64 = AtomicU64::new(0);

/// And of upstreams targeting port 443 without `sni`.
static PORT_443_WITHOUT_SNI_REPORTED: AtomicU64 = AtomicU64::new(0);

/// And of upstreams disabling `enable_backend_stats` while configuring circuit breaking.
static CIRCUIT_BREAKER_WITHOUT_STATS_REPORTED: AtomicU64 = AtomicU64::new(0);

/// And of `cluster_sync = true` plugins when no cluster event bus is active.
static CLUSTER_SYNC_WITHOUT_BUS_REPORTED: AtomicU64 = AtomicU64::new(0);

fn has_effective_cluster_sync(conf: &PluginConf) -> bool {
    let cluster_sync = conf
        .get("cluster_sync")
        .and_then(toml::Value::as_bool)
        .unwrap_or(false);
    if !cluster_sync {
        return false;
    }
    let category = conf
        .get("category")
        .and_then(toml::Value::as_str)
        .unwrap_or("");
    match category {
        "limit" => {
            let kind =
                conf.get("type").and_then(toml::Value::as_str).unwrap_or("");
            let mode =
                conf.get("mode").and_then(toml::Value::as_str).unwrap_or("");
            kind != "inflight" && mode == "exact"
        },
        "token_quota" => conf
            .get("max")
            .and_then(toml::Value::as_integer)
            .is_none_or(|m| m > 0),
        _ => false,
    }
}

fn plugins_cluster_sync_without_event_bus(
    config: &PingapConfig,
    has_event_bus: bool,
) -> Vec<String> {
    if has_event_bus {
        return vec![];
    }
    let mut names: Vec<&String> = config.plugins.keys().collect();
    names.sort();
    let mut found = vec![];
    for name in names {
        if has_effective_cluster_sync(&config.plugins[name]) {
            found.push(format!(
                "plugin({name}): `cluster_sync = true` requires an etcd:// config backend and has no effect in standalone/control-panel mode"
            ));
        }
    }
    found
}

/// Warns about the settings of `config` that have no effect - what
/// [`ja4_without_fingerprint`], [`unread_plugin_keys`],
/// [`upstreams_port_443_without_sni`],
/// [`upstreams_circuit_breaker_without_stats`], and
/// [`plugins_cluster_sync_without_event_bus`] find - once for
/// the same findings, at the places of [`check_build_keys`]: `running` is
/// `config` itself at a start, the configuration in use at a reload. Said
/// there and not where a plugin is built, which is every reload and every
/// save of the admin. Never an error, with `--strict` neither: they are
/// keys pingap knows.
pub fn check_settings_without_effect(
    config: &PingapConfig,
    running: &PingapConfig,
    has_event_bus: bool,
) {
    // Each list on its own: a change of one does not say the other again.
    warn_once(&JA4_REPORTED, &ja4_without_fingerprint(config, running));
    warn_once(&UNREAD_KEYS_REPORTED, &unread_plugin_keys(config));
    warn_once(
        &PORT_443_WITHOUT_SNI_REPORTED,
        &upstreams_port_443_without_sni(config),
    );
    warn_once(
        &CIRCUIT_BREAKER_WITHOUT_STATS_REPORTED,
        &upstreams_circuit_breaker_without_stats(config),
    );
    warn_once(
        &CLUSTER_SYNC_WITHOUT_BUS_REPORTED,
        &plugins_cluster_sync_without_event_bus(config, has_event_bus),
    );
}

/// The answer to a change the admin is about to store, for
/// [`pingap_config::ConfigManager::update_checked`].
///
/// A change is refused when the configuration it leads to does not pass
/// and the one in the storage does: the change is what broke it. A storage
/// that does not pass as it is takes the change: someone is repairing it
/// through the admin, an entry at a time, and each of those steps leaves it
/// broken until the last.
pub fn check_change(
    stored: &PingapTomlConfig,
    candidate: &PingapTomlConfig,
) -> Result<(), pingap_config::Error> {
    let Err(e) = validate_stored(candidate) else {
        return Ok(());
    };
    if validate_stored(stored).is_err() {
        return Ok(());
    }
    Err(pingap_config::Error::Invalid {
        message: e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    fn toml_config(data: &str) -> PingapTomlConfig {
        PingapTomlConfig::from_toml(data).unwrap()
    }

    /// What a control panel node takes from the configuration it stores:
    /// the trusted proxies, and those whatever else the document holds.
    #[test]
    fn test_stored_trusted_proxies() {
        let list = |items: &[&str]| -> Result<Option<Vec<String>>, String> {
            Ok(Some(items.iter().map(|item| item.to_string()).collect()))
        };
        assert_eq!(
            list(&["10.0.0.0/8", "192.168.1.1"]),
            stored_trusted_proxies(toml_config(
                "[basic]\ntrusted_proxies = [\"10.0.0.0/8\", \"192.168.1.1\"]\n"
            ))
        );
        assert_eq!(
            Ok(None),
            stored_trusted_proxies(toml_config("[basic]\nname = \"x\"\n"))
        );
        assert_eq!(Ok(None), stored_trusted_proxies(toml_config("")));
        // The rest of the document is for the machines that run it: an
        // entry of it that would not load there, or a secret that is not
        // on this machine, does not stand in the way.
        assert_eq!(
            list(&["10.0.0.0/8"]),
            stored_trusted_proxies(toml_config(
                r#"
[basic]
trusted_proxies = ["10.0.0.0/8"]
webhook = "$ENV:PINGAP_TEST_NO_SUCH_VARIABLE"

[upstreams.broken]
addrs = 1

[plugins.auth]
category = "jwt"
secret = "$FILE:/no/such/file"
"#
            ))
        );
        // Basic settings that do not read are not settings without a
        // list: the list in use is not to be dropped for them.
        assert_eq!(
            true,
            stored_trusted_proxies(toml_config(
                "[basic]\ntrusted_proxies = \"10.0.0.0/8\"\n"
            ))
            .is_err()
        );
    }

    const VALID: &str = r#"
[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[locations.l1]
upstream = "u1"
path = "/api"
"#;

    /// `--strict`: a key pingap does not read is an error, and a warning
    /// without it.
    #[test]
    fn test_strict_refuses_unknown_keys() {
        // spellchecker:off
        let document = toml_config(
            r#"
[upstreams.u1]
addrs = ["127.0.0.1:5000"]
read_timout = "3s"

[locations.l1]
upstream = "u1"
weigth = 10
"#,
        );
        let found = document.unknown_keys();
        assert_eq!(2, found.len(), "{found:?}");
        assert_eq!(true, refuse_unknown_keys(&found, false).is_ok());
        let refused =
            refuse_unknown_keys(&found, true).unwrap_err().to_string();
        assert_eq!(
            true,
            refused.starts_with("the config has keys that pingap does not read, which --strict does not allow: "),
            "{refused}"
        );
        // Each of them, so that one run names everything there is to fix.
        assert_eq!(true, refused.contains("read_timout"), "{refused}");
        assert_eq!(true, refused.contains("weigth"), "{refused}");
        // spellchecker:on
        // Nothing unknown is nothing to refuse.
        assert_eq!(
            true,
            refuse_unknown_keys(&toml_config(VALID).unknown_keys(), true)
                .is_ok()
        );

        // What the admin is asked to store is held to the same.
        assert_eq!(true, validate_stored_as(&document, false).is_ok());
        let refused =
            validate_stored_as(&document, true).unwrap_err().to_string();
        assert_eq!(true, refused.contains("--strict"), "{refused}");
        assert_eq!(true, validate_stored_as(&toml_config(VALID), true).is_ok());
        assert_eq!(
            true,
            check_unknown_keys_with_strict(&document, false).is_ok()
        );
        assert_eq!(
            true,
            check_unknown_keys_with_strict(&document, true).is_err()
        );
    }

    /// Regression: a key that needs a cargo feature was read by no code
    /// in a build without it, and nothing said so.
    #[test]
    fn test_keys_of_other_builds() {
        let config = toml_config(
            r#"
[basic]
sentry = "https://key@sentry.io/1"
pyroscope = "http://127.0.0.1:4040"

[servers.web]
addr = "127.0.0.1:6118"
prometheus_metrics = "/metrics"
otlp_exporter = "http://127.0.0.1:4317"

[servers.plain]
addr = "127.0.0.1:6119"
prometheus_metrics = ""
"#,
        )
        .to_running_config(MissingReference::Refuse)
        .unwrap();
        let found = |tracing: bool, pyro: bool| {
            keys_of_other_builds(&config, BuildFeatures { tracing, pyro })
        };
        // Taken out, there is nothing left to find: the two go by the
        // same keys.
        for (tracing, pyro) in
            [(true, true), (true, false), (false, true), (false, false)]
        {
            let features = BuildFeatures { tracing, pyro };
            let mut cleared = config.clone();
            clear_keys_without(&mut cleared, features);
            assert_eq!(
                Vec::<String>::new(),
                keys_of_other_builds(&cleared, features)
            );
            // And nothing that the build does read.
            assert_eq!(
                tracing,
                cleared.servers["web"].prometheus_metrics.is_some()
            );
            assert_eq!(pyro, cleared.basic.pyroscope.is_some());
        }
        // A build that has both reads all of it.
        assert_eq!(Vec::<String>::new(), found(true, true));
        assert_eq!(
            vec![
                "basic: \"pyroscope\" needs a build with the pyro feature, this one does nothing with it"
                    .to_string()
            ],
            found(true, false)
        );
        // The default build. An empty value is no setting.
        assert_eq!(
            vec![
                "basic: \"sentry\" needs a build with the tracing feature (the -full builds), this one does nothing with it",
                "server(web): \"prometheus_metrics\" needs a build with the tracing feature (the -full builds), this one does nothing with it",
                "server(web): \"otlp_exporter\" needs a build with the tracing feature (the -full builds), this one does nothing with it",
            ],
            found(false, true)
        );
        assert_eq!(4, found(false, false).len());

        // A warning, and an error with `--strict`.
        let found = found(false, false);
        assert_eq!(true, refuse_build_keys(&found, false).is_ok());
        let refused = refuse_build_keys(&found, true).unwrap_err().to_string();
        assert_eq!(
            true,
            refused.starts_with("the config has keys that this build of pingap does not read, which --strict does not allow: basic: \"sentry\""),
            "{refused}"
        );
        assert_eq!(true, refuse_build_keys(&[], true).is_ok());
    }

    /// What goes by the JA4 fingerprint on a server that does not collect
    /// it is said, by server and location: a plugin that limits or turns
    /// away by it, a header of the location or of a plugin set from it,
    /// the access log. The same on a server that does is not, nor is a
    /// limit by anything else or a header of another value.
    #[test]
    fn test_ja4_without_fingerprint() {
        let config = toml_config(
            r#"
[upstreams.app]
addrs = ["127.0.0.1:5000"]

[locations.api]
upstream = "app"
plugins = ["noScripts", "perKind", "perIp", "pingap:requestId"]

[locations.web]
upstream = "app"
plugins = ["perKind", "tagged", "plainHeaders"]
proxy_set_headers = ["X-Ja4: $ja4", "X-Host: $host"]

[plugins.tagged]
category = "response_headers"
add_headers = ["X-Client:ja4", "X-Ja4-R: :ja4_r"]

[plugins.plainHeaders]
category = "response_headers"
add_headers = ["X-Client: :ja4x"]

[servers.other]
addr = "127.0.0.1:6081"
locations = ["missing"]
access_log = "{method} {:ja4x}"

[plugins.noScripts]
category = "ja4_restriction"
ja4_list = ["^t13"]

[plugins.perKind]
category = "limit"
tag = "ip_ja4"
max = 10

[plugins.perIp]
category = "limit"
max = 10

[servers.tls]
addr = "127.0.0.1:6443"
global_certificates = true
ja4 = true
locations = ["api"]

[servers.plain]
addr = "127.0.0.1:6080"
locations = ["api", "web", "missing"]
access_log = "{method} {uri} {:ja4}"
"#,
        )
        .to_running_config(MissingReference::Refuse)
        .unwrap();
        assert_eq!(
            vec![
                "server(plain): the access log prints the JA4 fingerprint, which the server does not collect (ja4 = true)",
                "server(plain): plugin(noScripts) of location(api) goes by the JA4 fingerprint, which the server does not collect (ja4 = true)",
                "server(plain): plugin(perKind) of location(api) goes by the JA4 fingerprint, which the server does not collect (ja4 = true)",
                "server(plain): location(web) sets a header from the JA4 fingerprint, which the server does not collect (ja4 = true)",
                "server(plain): plugin(perKind) of location(web) goes by the JA4 fingerprint, which the server does not collect (ja4 = true)",
                "server(plain): plugin(tagged) of location(web) sets a header from the JA4 fingerprint, which the server does not collect (ja4 = true)",
            ],
            ja4_without_fingerprint(&config, &config)
        );
        let mut config = config;
        config.servers.remove("plain");
        assert_eq!(
            Vec::<String>::new(),
            ja4_without_fingerprint(&config, &config)
        );

        // Turning `ja4 = true` on a server that already runs over TLS
        // hot-reloads immediately without waiting for a restart.
        let mut running = config.clone();
        running.servers.get_mut("tls").unwrap().ja4 = None;
        config.servers.get_mut("tls").unwrap().access_log =
            Some("{:ja4}".to_string());
        assert_eq!(
            Vec::<String>::new(),
            ja4_without_fingerprint(&config, &running)
        );

        // Turning `global_certificates = true` + `ja4 = true` on a running
        // plain-HTTP server awaits a restart, while any `access_log` sink or
        // format hot-reloads in place immediately.
        running.servers.get_mut("tls").unwrap().global_certificates = None;
        config.servers.get_mut("tls").unwrap().access_log =
            Some("/tmp/tls-ja4.log {:ja4}".to_string());
        assert_eq!(
            vec![
                "server(tls): the access log prints the JA4 fingerprint, which the server collects only after a restart (ja4 = true is not in effect yet)",
                "server(tls): plugin(noScripts) of location(api) goes by the JA4 fingerprint, which the server collects only after a restart (ja4 = true is not in effect yet)",
                "server(tls): plugin(perKind) of location(api) goes by the JA4 fingerprint, which the server collects only after a restart (ja4 = true is not in effect yet)",
            ],
            ja4_without_fingerprint(&config, &running)
        );

        config.servers.get_mut("tls").unwrap().access_log =
            Some("{:ja4}".to_string());
        assert_eq!(
            vec![
                "server(tls): the access log prints the JA4 fingerprint, which the server collects only after a restart (ja4 = true is not in effect yet)",
                "server(tls): plugin(noScripts) of location(api) goes by the JA4 fingerprint, which the server collects only after a restart (ja4 = true is not in effect yet)",
                "server(tls): plugin(perKind) of location(api) goes by the JA4 fingerprint, which the server collects only after a restart (ja4 = true is not in effect yet)",
            ],
            ja4_without_fingerprint(&config, &running)
        );

        running.servers.remove("tls");
        assert_eq!(
            Vec::<String>::new(),
            ja4_without_fingerprint(&config, &running)
        );
    }

    /// What a plugin does not read, by its own account, said by name.
    #[test]
    fn test_unread_plugin_keys() {
        let doc = toml_config(
            r#"
[plugins.byIp]
category = "limit"
key = "X-User"
max = 10

[plugins.byUser]
category = "limit"
tag = "header"
key = "X-User"
max = 10

[plugins.statusBad]
category = "status_page"
bogus = 1
"#,
        );
        let config = doc
            .clone()
            .to_running_config(MissingReference::Refuse)
            .unwrap();
        assert_eq!(
            vec![
                "plugin(byIp): key is only read with a header, cookie or query tag, not with tag ip"
            ],
            unread_plugin_keys(&config)
        );
        // Misspelled/unknown plugin keys are caught by PingapTomlConfig::unknown_keys
        // and rejected when `--strict` is active.
        assert_eq!(
            vec![r#"plugin(statusBad): unknown key "bogus""#],
            doc.unknown_keys()
        );
        assert_eq!(true, validate_stored_as(&doc, true).is_err());
    }

    /// What only building a server finds, and that building one for a
    /// check opens no socket.
    #[test]
    fn test_validate_servers() {
        // Taken while the check runs: a check that bound the address of
        // the server would fail on it.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let config = |extra: &str| {
            toml_config(&format!(
                "{VALID}\n[servers.web]\naddr = \"{addr}\"\nlocations = [\"l1\"]\n{extra}\n"
            ))
            .to_pingap_config(true)
            .unwrap()
        };
        validate_servers(&config("")).unwrap();
        validate_servers(&config("global_certificates = true")).unwrap();
        validate_servers(&config(
            "prometheus_metrics = \"/metrics\"\naccess_log = \"combined\"",
        ))
        .unwrap();
        // No server, nothing to build.
        validate_servers(&toml_config(VALID).to_pingap_config(true).unwrap())
            .unwrap();

        // The TLS settings are made by the server, and only the OpenSSL
        // backend takes these: with rustls they are refused before, by
        // `validate_tls_config`.
        #[cfg(feature = "openssl")]
        for (extra, part) in [
            (
                "tls_min_version = \"tlsv9\"",
                "tls version \"tlsv9\" is invalid",
            ),
            (
                "tls_max_version = \"1.3\"",
                "tls version \"1.3\" is invalid",
            ),
            ("tls_cipher_list = \"NOT-A-CIPHER\"", "set cipher list fail"),
            (
                "tls_ciphersuites = \"NOT_A_SUITE\"",
                "set cipher suites fail",
            ),
        ] {
            let message = validate_servers(&config(&format!(
                "global_certificates = true\n{extra}"
            )))
            .unwrap_err()
            .to_string();
            assert_eq!(
                true,
                message.starts_with("server \"web\" is invalid: "),
                "{message}"
            );
            assert_eq!(true, message.contains(part), "{message}");
            // And through what `--test` and the admin run.
            let message = validate_built(&config(&format!(
                "global_certificates = true\n{extra}"
            )))
            .unwrap_err()
            .to_string();
            assert_eq!(true, message.contains(part), "{message}");
        }
        // The listener was there all along.
        assert_eq!(addr, listener.local_addr().unwrap());
    }

    /// A value read from the environment or a file is checked as what it
    /// stands for, and one that names nothing is refused where the
    /// configuration is to run.
    #[test]
    fn test_validate_stored_reads_references() {
        use std::io::Write;
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"127.0.0.1:5001\n").unwrap();
        let reference = format!("$FILE:{}", file.path().to_string_lossy());
        let document = |addr: &str| {
            toml_config(&format!(
                "[upstreams.u1]\naddrs = [\"{addr}\"]\n\n[locations.l1]\nupstream = \"u1\"\n"
            ))
        };
        validate_stored(&document(&reference)).unwrap();

        let message =
            validate_stored(&document("$ENV:PINGAP_NOT_SET_FOR_SURE"))
                .unwrap_err()
                .to_string();
        assert_eq!(
            "Invalid error upstream(u1): addrs[0]: environment variable PINGAP_NOT_SET_FOR_SURE is not set",
            message
        );
    }

    /// What `PingapConfig::validate` passes and startup refuses.
    #[test]
    fn test_validate_stored_builds_the_entries() {
        assert_eq!(true, validate_stored(&toml_config(VALID)).is_ok());

        let err = |extra: &str| {
            validate_stored(&toml_config(&format!("{VALID}{extra}")))
                .unwrap_err()
                .to_string()
        };
        // A regex that does not compile.
        let message =
            err("[locations.bad]\nupstream = \"u1\"\npath = \"~ ^/api/(\"\n");
        assert_eq!(
            true,
            message.starts_with("location \"bad\" is invalid"),
            "{message}"
        );
        // An option of the wrong type.
        let message = err(
            "[plugins.limiter]\ncategory = \"limit\"\ntype = \"inflight\"\ntag = \"ip\"\nmax = \"100\"\n",
        );
        assert_eq!(
            true,
            message.starts_with("plugin \"limiter\" is invalid"),
            "{message}"
        );
        // A reference to nothing.
        let message = err("[locations.lost]\nupstream = \"u2\"\n");
        assert_eq!(
            true,
            message.contains("upstream(u2) is not found"),
            "{message}"
        );
    }

    /// Checking a `cache` plugin leaves the cache backends alone: this
    /// runs in a serving process, on a configuration that may be refused.
    #[test]
    fn test_validate_stored_does_not_make_cache_backends() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("cache");
        let config = |extra: &str| {
            toml_config(&format!(
                "{VALID}[plugins.c]\ncategory = \"cache\"\ndirectory = \"{}?inactive=1m\"\nnamespace = \"web\"\nlock = \"7s\"\n{extra}",
                dir.display()
            ))
        };
        assert_eq!(true, validate_stored(&config("")).is_ok());
        assert_eq!(false, dir.exists());
        // One that is refused for another of its settings as well.
        let message = validate_stored(&config("max_ttl = \"oops\"\n"))
            .unwrap_err()
            .to_string();
        assert_eq!(
            true,
            message.starts_with("plugin \"c\" is invalid"),
            "{message}"
        );
        assert_eq!(false, dir.exists());
        // The setting of the backend itself is still checked.
        let broken = toml_config(&format!(
            "{VALID}[plugins.c]\ncategory = \"cache\"\ndirectory = \"{}?levels=9\"\n",
            dir.display()
        ));
        assert_eq!(true, validate_stored(&broken).is_err());
    }

    #[test]
    fn test_check_change() {
        let valid = toml_config(VALID);
        let broken = toml_config(&format!(
            "{VALID}[locations.bad]\nupstream = \"u1\"\npath = \"~ ^/api/(\"\n"
        ));
        // The change breaks a storage that was fine.
        let message = check_change(&valid, &broken).unwrap_err().to_string();
        assert_eq!(
            true,
            message.contains("location \"bad\" is invalid"),
            "{message}"
        );
        assert_eq!(true, check_change(&valid, &valid).is_ok());
        // A broken storage is being repaired: both the step that fixes it
        // and one that does not yet.
        assert_eq!(true, check_change(&broken, &valid).is_ok());
        assert_eq!(true, check_change(&broken, &broken).is_ok());
    }

    #[test]
    fn test_upstreams_port_443_without_sni() {
        let cfg = toml_config(
            r#"
[upstreams.no_sni_host]
addrs = ["api.example.com:443 2"]

[upstreams.no_sni_v6]
addrs = ["[::1]:443"]

[upstreams.bare_v6_443]
addrs = ["2001:db8::443"]

[upstreams.with_sni]
addrs = ["api.example.com:443"]
sni = "api.example.com"

[upstreams.with_host_sni]
addrs = ["10.0.0.1:443"]
sni = "$host"

[upstreams.plain_80]
addrs = ["127.0.0.1:80", "127.0.0.1:8443"]
"#,
        )
        .to_pingap_config(false)
        .unwrap();
        let warnings = upstreams_port_443_without_sni(&cfg);
        assert_eq!(
            vec![
                "upstream.no_sni_host: addr uses port 443 without `sni`; Pingap only enables upstream TLS when `sni` is set (set `sni` or \"$host\")".to_string(),
                "upstream.no_sni_v6: addr uses port 443 without `sni`; Pingap only enables upstream TLS when `sni` is set (set `sni` or \"$host\")".to_string(),
            ],
            warnings
        );
    }

    #[test]
    fn test_upstreams_circuit_breaker_without_stats() {
        let cfg = toml_config(
            r#"
[upstreams.disabled_consecutive]
addrs = ["127.0.0.1:8080"]
enable_backend_stats = false
circuit_break_max_consecutive_failures = 2

[upstreams.disabled_percent]
addrs = ["127.0.0.1:8081"]
enable_backend_stats = false
circuit_break_max_failure_percent = 50

[upstreams.disabled_no_breaker]
addrs = ["127.0.0.1:8082"]
enable_backend_stats = false
circuit_break_max_consecutive_failures = 0
circuit_break_max_failure_percent = 0

[upstreams.auto_stats]
addrs = ["127.0.0.1:8083"]
circuit_break_max_consecutive_failures = 2

[upstreams.explicit_true]
addrs = ["127.0.0.1:8084"]
enable_backend_stats = true
circuit_break_max_failure_percent = 50

[upstreams.disabled_slow_outlier]
addrs = ["127.0.0.1:8085"]
enable_backend_stats = false
backend_slow_threshold = "500ms"

[upstreams.auto_stats_slow_outlier]
addrs = ["127.0.0.1:8086"]
backend_slow_threshold = "500ms"
"#,
        )
        .to_pingap_config(false)
        .unwrap();
        let warnings = upstreams_circuit_breaker_without_stats(&cfg);
        assert_eq!(
            vec![
                "upstream.disabled_consecutive: `enable_backend_stats = false` disables circuit breaking (`circuit_break_max_consecutive_failures` / `circuit_break_max_failure_percent` will have no effect)".to_string(),
                "upstream.disabled_percent: `enable_backend_stats = false` disables circuit breaking (`circuit_break_max_consecutive_failures` / `circuit_break_max_failure_percent` will have no effect)".to_string(),
                "upstream.disabled_slow_outlier: `enable_backend_stats = false` disables slow outlier tracking (`backend_slow_threshold` will have no effect)".to_string(),
            ],
            warnings
        );
        check_settings_without_effect(&cfg, &cfg, false);
        assert_ne!(
            0,
            CIRCUIT_BREAKER_WITHOUT_STATS_REPORTED.load(Ordering::Relaxed)
        );
    }

    #[test]
    fn test_plugins_cluster_sync_without_event_bus() {
        let cfg = toml_config(
            r#"
[plugins.rate_sync]
category = "limit"
mode = "exact"
cluster_sync = true
max = 10

[plugins.tok_sync]
category = "token_quota"
cluster_sync = true
max = 100

[plugins.tok_telemetry]
category = "token_quota"
cluster_sync = true
max = 0
"#,
        )
        .to_pingap_config(false)
        .unwrap();
        let warnings = plugins_cluster_sync_without_event_bus(&cfg, false);
        assert_eq!(
            vec![
                "plugin(rate_sync): `cluster_sync = true` requires an etcd:// config backend and has no effect in standalone/control-panel mode".to_string(),
                "plugin(tok_sync): `cluster_sync = true` requires an etcd:// config backend and has no effect in standalone/control-panel mode".to_string(),
            ],
            warnings
        );
        assert_eq!(
            Vec::<String>::new(),
            plugins_cluster_sync_without_event_bus(&cfg, true)
        );

        // Even with no process-default ProxyRuntime (cold start / `pingap -t`),
        // passing an explicit event bus (`etcd://`) emits no warning, while
        // standalone (`false`) marks `CLUSTER_SYNC_WITHOUT_BUS_REPORTED`.
        static BUS_REPORTED_LOCK: parking_lot::Mutex<()> =
            parking_lot::Mutex::new(());
        let _guard = BUS_REPORTED_LOCK.lock();
        CLUSTER_SYNC_WITHOUT_BUS_REPORTED.store(0, Ordering::Relaxed);
        check_settings_without_effect(&cfg, &cfg, true);
        assert_eq!(
            0,
            CLUSTER_SYNC_WITHOUT_BUS_REPORTED.load(Ordering::Relaxed)
        );
        check_settings_without_effect(&cfg, &cfg, false);
        assert_ne!(
            0,
            CLUSTER_SYNC_WITHOUT_BUS_REPORTED.load(Ordering::Relaxed)
        );
        CLUSTER_SYNC_WITHOUT_BUS_REPORTED.store(0, Ordering::Relaxed);
    }

    #[test]
    fn test_validate_built_enforces_validate_tls_config() {
        let cfg = toml_config(
            r#"
[certificates.a]
is_default = true
tls_client_auth = "none"

[certificates.b]
is_default = true
"#,
        )
        .to_pingap_config(false)
        .unwrap();
        let err = validate_built(&cfg).unwrap_err().to_string();
        if pingap_certificate::TLS_BACKEND == "rustls" {
            assert!(err.contains("rustls backend does not support"), "{err}");
        } else {
            assert!(
                err.contains("different client authentication policies"),
                "{err}"
            );
        }
    }
}
