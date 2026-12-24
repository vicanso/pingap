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

use super::restart;
use crate::certificates::{
    try_reload_certificate_files, try_update_certificates_except,
};
use crate::locations::try_init_locations;
use crate::plugin;
use crate::server_locations::try_init_server_locations;
use crate::streams::try_init_streams;
use crate::upstreams::{
    effective_upstreams_for_config, remove_unconfigured_upstreams,
    try_reload_upstream_tls_files, try_update_upstreams,
};
use crate::webhook::{
    get_webhook_sender, reload_webhook_notification_sender, send_notification,
};
use arc_swap::{ArcSwap, ArcSwapOption};
use async_trait::async_trait;
use parking_lot::Mutex;
use pingap_certificate::{
    validate_certificates_tls_for_backend,
    validate_dual_certificate_client_auth, validate_servers_tls_for_backend,
    validate_streams_tls_for_backend,
};
use pingap_config::{
    CATEGORY_LOCATION, CATEGORY_PLUGIN, CATEGORY_STREAM, CATEGORY_UPSTREAM,
    CertificateConf, ConfigManager, FILE_REFERENCE_PREFIX, MissingReference,
    Observer, PingapConfig, PingapTomlConfig, StreamConf,
};
use pingap_core::{NotificationData, NotificationLevel};
use pingap_logger::LoggerReloadHandle;
use pingap_logger::new_env_filter;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::time::interval;
use tracing::{debug, error, info, warn};

static LOG_TARGET: &str = "main::auto_restart";

/// What the previous pass saw: the hash of the raw configuration document
/// and whether that pass was allowed to restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LastSeen {
    hash: u64,
    restart_eligible: bool,
}

static LAST_SEEN: ArcSwapOption<LastSeen> = ArcSwapOption::const_empty();

/// The document that could last not be applied, and why.
#[derive(Debug)]
struct LastFailed {
    hash: u64,
    at: Instant,
    message: String,
}

static LAST_FAILED: ArcSwapOption<LastFailed> = ArcSwapOption::const_empty();

/// Whether the configuration could not be read from its storage the last
/// time it was tried.
static LOAD_FAILING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Notes that the storage could not be read, and says whether that is
/// news: it could be read the time before. The poll and the watch of a
/// storage both come through here, and one of them is told so.
fn load_failure_is_news() -> bool {
    !LOAD_FAILING.swap(true, std::sync::atomic::Ordering::Relaxed)
}

/// Notes that the storage could be read.
fn load_succeeded() {
    LOAD_FAILING.store(false, std::sync::atomic::Ordering::Relaxed);
}

/// How long a document that could not be applied is left alone before it
/// is tried again as it is.
///
/// It is tried again because what stood in the way may pass by itself, a
/// name that did not resolve. It is not tried on every pass because most
/// of what stands in the way does not, and a pass means building every
/// upstream, location and plugin of the document: every ten seconds, with
/// the same error in the log each time, for as long as the document
/// stayed as it was.
const RETRY_FAILED_AFTER: Duration = Duration::from_secs(60);

/// Whether a pass over the document hashing to `hash` is one that failed
/// a moment ago and has no reason to go differently yet.
fn failed_recently(last: Option<&LastFailed>, hash: u64) -> bool {
    last.is_some_and(|last| {
        last.hash == hash && last.at.elapsed() < RETRY_FAILED_AFTER
    })
}

/// Loads the certificates whose files have changed.
///
/// A certificate given as a path is not in the configuration document, only
/// the path is. Replacing the file - what certbot does on every renewal -
/// changed nothing the check of the document could see, and the old
/// certificate was served until the next restart.
///
/// Run on every pass, whatever became of the document: a document that
/// does not load keeps the certificates it had, and their files may be
/// renewed all the same.
async fn reload_changed_certificate_files(config_manager: &ConfigManager) {
    let (updated, errors) = {
        // The certificates of the running configuration, while nobody
        // else is making another of it.
        let _guard = config_manager.lock_current_config().await;
        let config = config_manager.get_current_config();
        try_reload_certificate_files(&config.certificates)
    };
    report_certificate_reload(updated, errors).await;
}

async fn reload_changed_listener_tls_files(config_manager: &ConfigManager) {
    let (updated_servers, server_errors, updated_streams, stream_errors) = {
        let _guard = config_manager.lock_current_config().await;
        let config = config_manager.get_current_config();
        let (u_srv, e_srv) =
            pingap_proxy::try_reload_server_tls_files(&config.servers);
        let (u_str, e_str) =
            pingap_proxy::try_reload_stream_tls_files(&config.streams);
        (u_srv, e_srv, u_str, e_str)
    };
    if !updated_servers.is_empty() {
        info!(
            target: LOG_TARGET,
            servers = updated_servers.join(","),
            "reload server TLS client auth files success"
        );
        send_notification(NotificationData {
            category: "reload_config".to_string(),
            level: NotificationLevel::Info,
            message: format_reload_message("Server", &updated_servers),
            ..Default::default()
        })
        .await;
    }
    if !updated_streams.is_empty() {
        info!(
            target: LOG_TARGET,
            streams = updated_streams.join(","),
            "reload stream TLS client auth files success"
        );
        send_notification(NotificationData {
            category: "reload_config".to_string(),
            level: NotificationLevel::Info,
            message: format_reload_message("Stream", &updated_streams),
            ..Default::default()
        })
        .await;
    }
    let all_errors: Vec<String> =
        server_errors.into_iter().chain(stream_errors).collect();
    if !all_errors.is_empty() {
        let errors = all_errors.join(";");
        error!(
            target: LOG_TARGET,
            error = errors,
            "reload listener TLS client auth fail"
        );
        send_notification(NotificationData {
            category: "reload_config_fail".to_string(),
            level: NotificationLevel::Error,
            message: errors,
            ..Default::default()
        })
        .await;
    }
}

async fn reload_changed_upstream_tls_files(config_manager: &ConfigManager) {
    let (updated, errors) = {
        let _guard = config_manager.lock_current_config().await;
        let config = config_manager.get_current_config();
        let effective = effective_upstreams_for_config(&config);
        try_reload_upstream_tls_files(&effective, get_webhook_sender()).await
    };
    if !updated.is_empty() {
        info!(
            target: LOG_TARGET,
            upstreams = updated.join(","),
            "reload upstream TLS files success"
        );
        send_notification(NotificationData {
            category: "reload_config".to_string(),
            level: NotificationLevel::Info,
            message: format_reload_message("Upstream", &updated),
            ..Default::default()
        })
        .await;
    }
    if !errors.is_empty() {
        let errors = errors.join(";");
        error!(
            target: LOG_TARGET,
            error = errors,
            "reload upstream TLS files fail"
        );
        send_notification(NotificationData {
            category: "reload_config_fail".to_string(),
            level: NotificationLevel::Error,
            message: errors,
            ..Default::default()
        })
        .await;
    }
}

/// Logs and notifies what a reload of the certificates did.
async fn report_certificate_reload(updated: Vec<String>, errors: String) {
    if !updated.is_empty() {
        info!(
            target: LOG_TARGET,
            certificates = updated.join(","),
            "reload certificate success"
        );
        send_notification(NotificationData {
            category: "reload_config".to_string(),
            level: NotificationLevel::Info,
            message: format!("Certificate: {}", updated.join(", ")),
            ..Default::default()
        })
        .await;
    }
    if !errors.is_empty() {
        error!(
            target: LOG_TARGET,
            error = errors,
            "parse certificate fail"
        );
        send_notification(NotificationData {
            category: "parse_certificate_fail".to_string(),
            level: NotificationLevel::Error,
            message: errors,
            ..Default::default()
        })
        .await;
    }
}

fn raw_hash(raw: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    raw.hash(&mut hasher);
    hasher.finish()
}

/// Whether a pass over a document hashing to `hash` has nothing to do: the
/// document is the one the last pass already handled, and either that pass
/// could restart or this one cannot. A hot-reload-only pass may leave a
/// change behind that only a restart applies, so the next restart-eligible
/// pass still has to look at the same document.
fn should_skip(
    last: Option<&LastSeen>,
    hash: u64,
    hot_reload_only: bool,
) -> bool {
    last.is_some_and(|last| {
        last.hash == hash && (last.restart_eligible || hot_reload_only)
    })
}

/// Loads the configuration and, when it changed since the last pass,
/// applies it through `apply_config`. Returns `None` when there was nothing
/// new: the poll then costs one storage read and a hash instead of a parse,
/// a validation (which resolves every static upstream address) and a diff.
/// A document with `$FILE:` references is parsed on every pass all the
/// same, and those files are read: what they hold is a part of what may
/// have changed.
async fn diff_and_update_config(
    config_manager: Arc<ConfigManager>,
    hot_reload_only: bool,
) -> Result<Option<PingapConfig>, Box<dyn std::error::Error>> {
    let raw = match config_manager.load_all_raw().await {
        Ok(raw) => {
            load_succeeded();
            raw
        },
        Err(e) => {
            // A storage that can not be read - an etcd that is away, a
            // file whose permissions were changed - was a line in the log
            // at every pass and nothing else. It is said once, there and
            // to the webhook, when it starts: what is running goes on as
            // it is, and no change to the configuration is seen until
            // this is over.
            let message = format!("load config fail: {e}");
            if !load_failure_is_news() {
                debug!(
                    target: LOG_TARGET,
                    error = message,
                    "load config still fails"
                );
                return Ok(None);
            }
            send_notification(NotificationData {
                category: "reload_config_fail".to_string(),
                level: NotificationLevel::Error,
                message: message.clone(),
                ..Default::default()
            })
            .await;
            return Err(message.into());
        },
    };
    let mut hash = raw_hash(&raw);
    // A value that is read from a file changes without the document
    // changing: a secret rotated in place. What those files hold is a
    // part of what is compared, and read off this thread. A document that
    // does not parse has none of it, and says so itself below.
    if raw.contains(FILE_REFERENCE_PREFIX) {
        let text = raw.clone();
        hash ^= tokio::task::spawn_blocking(move || {
            PingapTomlConfig::from_toml(&text)
                .map(|document| document.referenced_files_hash())
                .unwrap_or_default()
        })
        .await
        .unwrap_or_default();
    }
    if should_skip(LAST_SEEN.load().as_deref(), hash, hot_reload_only) {
        debug!(target: LOG_TARGET, "config is unchanged");
        return Ok(None);
    }
    if failed_recently(LAST_FAILED.load().as_deref(), hash) {
        debug!(target: LOG_TARGET, "config is the one that just failed");
        return Ok(None);
    }
    let applied = async {
        let document = PingapTomlConfig::from_toml(&raw)?;
        crate::validate::check_unknown_keys(&document)?;
        // Off this thread: a `$FILE:` reference is read from disk.
        let new_config = tokio::task::spawn_blocking(move || {
            document
                .to_running_config(MissingReference::Refuse)
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())??;
        crate::validate::check_build_keys(&new_config)?;
        // The servers as they run: `ja4` on a plain HTTP server awaits
        // restart with `global_certificates`, while on a TLS server it
        // hot-reloads in place below.
        crate::validate::check_settings_without_effect(
            &new_config,
            &config_manager.get_current_config(),
        );
        let effective = crate::process::overlay_docker_routes(&new_config);
        let restart_requested =
            apply_config(config_manager, &effective, hot_reload_only).await?;
        Ok::<_, Box<dyn std::error::Error>>((new_config, restart_requested))
    }
    .await
    // As text: the error itself cannot be held while the notification
    // below is sent.
    .map_err(|e| e.to_string());
    let (new_config, restart_requested) = match applied {
        Ok(applied) => {
            LAST_FAILED.store(None);
            applied
        },
        Err(message) => {
            // Each pass that tried and was refused, also the repeated
            // ones that are not reported again below.
            pingap_performance::record_config_reload(false);
            // Said when it is news: once for a document and what is wrong
            // with it, in the log and to the webhook. A document that
            // does not build used to be reported to the webhook when its
            // parts were replaced one by one; held back whole, it was
            // only in the log, and there on every pass.
            let repeated = LAST_FAILED.load().as_deref().is_some_and(|last| {
                last.hash == hash && last.message == message
            });
            LAST_FAILED.store(Some(Arc::new(LastFailed {
                hash,
                at: Instant::now(),
                message: message.clone(),
            })));
            if repeated {
                debug!(
                    target: LOG_TARGET,
                    error = message,
                    "update config still fails"
                );
                return Ok(None);
            }
            send_notification(NotificationData {
                category: "reload_config_fail".to_string(),
                level: NotificationLevel::Error,
                message: message.clone(),
                ..Default::default()
            })
            .await;
            return Err(message.into());
        },
    };
    // Recorded only after a pass that finished. An error - the document
    // does not parse, an address does not resolve - is retried on the next
    // tick, and a pass that asked for a restart is repeated by the next
    // restart-eligible tick in case the restart was abandoned.
    LAST_SEEN.store(Some(Arc::new(LastSeen {
        hash,
        restart_eligible: !hot_reload_only && !restart_requested,
    })));
    Ok(Some(new_config))
}

/// What this process does for the certificates of ACME.
#[derive(Clone, Copy)]
struct AcmeHere {
    /// Its ACME service runs. With `PINGAP_DISABLE_ACME` it does not, and
    /// nobody here orders a certificate or stores one.
    orders: bool,
    /// One of its servers listens on port 80, where a CA asks for the
    /// answer to an http-01 challenge. A listener is not something a
    /// reload adds.
    http_listener: bool,
}

static ACME_ORDERS: AtomicBool = AtomicBool::new(true);
static HTTP_CHALLENGE_LISTENER: AtomicBool = AtomicBool::new(false);

/// Notes what this process does for the certificates of ACME: whether its
/// ACME service runs, and whether a server of it listens on port 80. Once,
/// when its services and servers are made.
pub fn set_acme_here(orders: bool, http_listener: bool) {
    ACME_ORDERS.store(orders, Ordering::Relaxed);
    HTTP_CHALLENGE_LISTENER.store(http_listener, Ordering::Relaxed);
}

/// Returns `(acme_orders_enabled, http_challenge_listener_active)` recorded
/// when the server started.
pub fn acme_here() -> (bool, bool) {
    (
        ACME_ORDERS.load(Ordering::Relaxed),
        HTTP_CHALLENGE_LISTENER.load(Ordering::Relaxed),
    )
}

/// Whether this process only ever reloads (`--autoreload`): a change that
/// takes a restart then waits for somebody to make one.
static ONLY_HOT_RELOAD: AtomicBool = AtomicBool::new(false);

/// The certificates that were last told to be waiting for a restart.
static LEFT_REPORTED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Notes the certificates that wait for a restart, and says whether they
/// are worth telling: there are some, and they are not the ones that were
/// told the last time. Every change to the configuration is a pass that
/// finds them still waiting.
fn left_is_news(left: &[String]) -> bool {
    is_news(&LEFT_REPORTED, left)
}

/// Notes `now` as what was told last, and says whether it is worth
/// telling: there is something, and it is not what was told the last time.
fn is_news(reported: &Mutex<Vec<String>>, now: &[String]) -> bool {
    let mut reported = reported.lock();
    if reported.as_slice() == now {
        return false;
    }
    *reported = now.to_vec();
    !now.is_empty()
}

/// The changes that were last told to be waiting for a restart.
static RESTART_NEEDED_REPORTED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// What of `wanted` is not in `reloaded`, the configuration as a reload
/// leaves it, and so takes a restart: the lines `PingapConfig::diff` gives
/// for it. A listen address, the threads, the TLS settings of a server.
///
/// Three things a reload does not put into `reloaded` are no part of it.
/// The log level is set on the running process by itself. The
/// certificates are reloaded entry by entry: the one that waits, for a
/// listener on port 80, is told as what it is. And a key this build has
/// no code for is nothing a restart applies either, which the check of
/// the configuration says.
fn left_for_restart(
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

/// Copies the `basic` configuration fields that can be hot-reloaded without
/// touching any global state (such as the active webhook sender). Also copies
/// `upgrade_sock`, because a graceful restart inherits the active socket via
/// `PINGAP_UPGRADE_SOCK` and cannot apply a new `upgrade_sock` without a cold
/// start.
fn copy_hot_reload_basic(
    target: &mut pingap_config::BasicConf,
    source: &pingap_config::BasicConf,
) {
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
    copy_hot_reload_docker_labels_basic(target, source);
    copy_hot_reload_log_compress_basic(target, source);
}

fn copy_hot_reload_auto_backup_basic(
    target: &mut pingap_config::BasicConf,
    source: &pingap_config::BasicConf,
) {
    target.auto_backup_interval = source.auto_backup_interval;
    target.auto_backup_dir.clone_from(&source.auto_backup_dir);
    target.auto_backup_max_count = source.auto_backup_max_count;
    target
        .auto_backup_passphrase
        .clone_from(&source.auto_backup_passphrase);
}

fn copy_hot_reload_log_compress_basic(
    target: &mut pingap_config::BasicConf,
    source: &pingap_config::BasicConf,
) {
    target
        .log_compress_algorithm
        .clone_from(&source.log_compress_algorithm);
    target.log_compress_level = source.log_compress_level;
    target.log_compress_days_ago = source.log_compress_days_ago;
    target.log_compress_time_point_hour = source.log_compress_time_point_hour;
}

fn copy_hot_reload_docker_labels_basic(
    target: &mut pingap_config::BasicConf,
    source: &pingap_config::BasicConf,
) {
    target
        .docker_labels_server
        .clone_from(&source.docker_labels_server);
    target
        .docker_labels_tls_server
        .clone_from(&source.docker_labels_tls_server);
    if crate::process::can_hot_reload_docker_labels_enabled(
        source.docker_labels_enabled,
    ) {
        target.docker_labels_enabled = source.docker_labels_enabled;
    }
}

fn sync_cold_start_upgrade_sock(
    target: &mut pingap_config::BasicConf,
    source: &pingap_config::BasicConf,
) {
    if target.upgrade_sock != source.upgrade_sock {
        warn!(
            target: LOG_TARGET,
            configured = ?source.upgrade_sock,
            "basic.upgrade_sock only takes effect on a cold start; stop and start pingap to apply the new socket"
        );
        target.upgrade_sock.clone_from(&source.upgrade_sock);
    }
}

fn reload_basic_identity(
    target: &mut pingap_config::BasicConf,
    source: &pingap_config::BasicConf,
) -> Result<bool, String> {
    if target.name == source.name && target.labels == source.labels {
        return Ok(false);
    }
    let labels = pingap_core::parse_labels(
        source.labels.as_deref().unwrap_or_default(),
    )?;
    let identity = pingap_core::Identity::new(source.name.as_deref(), labels);
    #[cfg(feature = "tracing")]
    pingap_otel::reload_resource_attributes(
        crate::app::trace_attributes_from_identity(&identity),
    )?;
    pingap_core::set_identity(identity);
    target.name.clone_from(&source.name);
    target.labels.clone_from(&source.labels);
    Ok(true)
}

/// Pure, side-effect-free preview of which changes between `current` and
/// `wanted` cannot be hot-reloaded and therefore require a process restart.
pub fn preview_left_for_restart(
    current: &PingapConfig,
    wanted: &PingapConfig,
) -> Vec<String> {
    let mut simulated = current.clone();
    simulated
        .referenced
        .extend(wanted.referenced.iter().cloned());
    copy_hot_reload_basic(&mut simulated.basic, &wanted.basic);

    for (name, server) in wanted.servers.iter() {
        if let Some(sim_srv) = simulated.servers.get_mut(name) {
            sim_srv.locations.clone_from(&server.locations);
            let _ = merge_server_runtime_fields(name, sim_srv, server);
        }
    }
    let _ = merge_hot_reload_streams(&mut simulated.streams, &wanted.streams);

    simulated.upstreams.clone_from(&wanted.upstreams);
    simulated.locations.clone_from(&wanted.locations);
    simulated.plugins.clone_from(&wanted.plugins);
    simulated.storages.clone_from(&wanted.storages);

    let certs = merge_certificates(
        &current.certificates,
        &wanted.certificates,
        AcmeHere {
            orders: ACME_ORDERS.load(Ordering::Relaxed),
            http_listener: HTTP_CHALLENGE_LISTENER.load(Ordering::Relaxed),
        },
    );
    simulated.certificates = certs.merged;

    let mut left = left_for_restart(&simulated, wanted);
    if !certs.left.is_empty() {
        left.push(format!(
            "certificate({}): HTTP-01 challenge requires a port 80 listener (restart needed)",
            certs.left.join(",")
        ));
    }
    left
}

/// Says what a reload left for a restart, in a process that never
/// restarts by itself (`--autoreload`): somebody has to do it, and until
/// then the process goes on with what it was started with. Such a change
/// used to be dropped without a word - a new `addr` of a server was not
/// listened on, the old one still was, and nothing in the log said why.
///
/// Told when it comes to wait, not with every later change that finds it
/// still waiting.
async fn report_left_for_restart(left: Vec<String>) {
    // `diff` gives the entries in no fixed order: what is compared with
    // the last time is the lines in theirs.
    let mut seen = left.clone();
    seen.sort();
    if !is_news(&RESTART_NEEDED_REPORTED, &seen) {
        return;
    }
    let changes = left.join("\n").trim().to_string();
    warn!(
        target: LOG_TARGET,
        changes,
        "a change of the configuration takes a restart to apply, and this process only reloads"
    );
    send_notification(NotificationData {
        category: "reload_config_fail".to_string(),
        level: NotificationLevel::Warn,
        message: format!("Restart to apply these changes:\n{changes}"),
        ..Default::default()
    })
    .await;
}

/// What a hot reload does with a change of the certificates.
struct CertificateChanges {
    /// The certificates once the reload is done.
    merged: HashMap<String, CertificateConf>,
    /// Whether the certificate store is to be brought up to date: an entry
    /// that is not in `kept` is not what it was.
    changed: bool,
    /// Whether that is so for an entry other than the ones in `handed`.
    changed_others: bool,
    /// The entries of ACME that are what they were. Their certificates
    /// are not loaded again here: what the store has under their names
    /// was put there by their service.
    kept: HashSet<String>,
    /// The entries the ACME service is handed with the settings they have
    /// now: new ones, ones that were given to it, and ones of its own
    /// whose settings changed. It looks at the ones it orders differently
    /// for at its next run.
    handed: Vec<String>,
    /// The entries that only a restart applies: their challenge is
    /// answered on port 80, and nothing listens there.
    left: Vec<String>,
}

/// Splits a change of the certificates into what a hot reload does with
/// each entry.
///
/// The ACME service reads the settings of its entries from the running
/// configuration at every run, and stores the certificate it orders into
/// the same entry. So an entry of ACME is taken with the settings the new
/// configuration has for it - a new one whole - and the service does the
/// rest. Such a change used to wait for a restart, with a warning in the
/// log of a process that never restarts by itself.
///
/// The certificate and the key of an entry that was the service's already
/// stay the running ones: what the storage holds was read a moment ago,
/// and the service may have renewed since. That write alone - `tls_cert`
/// and `tls_key` of an entry that is otherwise the same - is its own doing,
/// nothing to reload and nothing to report.
///
/// One thing a reload cannot give the service: a listener. An entry whose
/// challenge is answered over HTTP is left as it is, or left out, when no
/// server of this process is on port 80; the server that is added for it
/// when the process starts is not there.
///
/// An entry that is no longer one of ACME, or no longer there, is reloaded
/// like any other. Left in the running configuration, the service went on
/// renewing it: over the certificate that was put in its place, or for an
/// entry that is not stored any more.
///
/// And so is every entry where the service does not run: there is nobody
/// to hand it to, and nobody but the storage to have its certificate from.
/// The listener is missed there as well.
fn merge_certificates(
    current: &HashMap<String, CertificateConf>,
    new: &HashMap<String, CertificateConf>,
    acme: AcmeHere,
) -> CertificateChanges {
    let settings = |conf: Option<&CertificateConf>| {
        conf.map(|conf| CertificateConf {
            tls_cert: None,
            tls_key: None,
            remark: None,
            ..conf.clone()
        })
    };
    let mut changes = CertificateChanges {
        merged: HashMap::with_capacity(new.len()),
        changed: false,
        changed_others: false,
        kept: HashSet::new(),
        handed: vec![],
        left: vec![],
    };
    let names: BTreeSet<&String> = current.keys().chain(new.keys()).collect();
    for name in names {
        let (before, after) = (current.get(name), new.get(name));
        let of_acme = after.filter(|conf| conf.is_acme());
        let same_settings = settings(before) == settings(after);
        // A listener that is not there is missed whoever orders: an
        // instance that does not order answers the challenges of the
        // ones that do, when they share a storage. What is running stays
        // as it is, and the change waits for a restart.
        let unanswered = of_acme.is_some_and(|conf| {
            conf.is_acme_http_challenge() && !acme.http_listener
        });
        if unanswered && !same_settings {
            changes.left.push(name.clone());
            if let Some(running) = before {
                if acme.orders && running.is_acme() {
                    changes.kept.insert(name.clone());
                }
                changes.merged.insert(name.clone(), running.clone());
            }
            continue;
        }
        let Some(conf) = of_acme.filter(|_| acme.orders) else {
            let changed = before != after;
            changes.changed |= changed;
            changes.changed_others |= changed;
            if let Some(conf) = after {
                changes.merged.insert(name.clone(), conf.clone());
            }
            continue;
        };
        // The same entry of ACME: what is running stays as it is.
        if same_settings {
            if let Some(running) = before {
                changes.kept.insert(name.clone());
                let mut merged = running.clone();
                if let Some(after_conf) = after {
                    merged.remark.clone_from(&after_conf.remark);
                }
                changes.merged.insert(name.clone(), merged);
            }
            continue;
        }
        changes.changed = true;
        changes.handed.push(name.clone());
        let merged = match before.filter(|running| running.is_acme()) {
            Some(running) => CertificateConf {
                tls_cert: running.tls_cert.clone(),
                tls_key: running.tls_key.clone(),
                ..conf.clone()
            },
            None => conf.clone(),
        };
        changes.merged.insert(name.clone(), merged);
    }
    changes
}

/// Applies a runtime-synthesized configuration (e.g. Docker label overlay)
/// in hot-reload mode without mutating stored configuration on disk.
pub(crate) async fn apply_runtime_config(
    config_manager: Arc<ConfigManager>,
    new_config: &PingapConfig,
) -> Result<bool, Box<dyn std::error::Error>> {
    apply_config(config_manager, new_config, true).await
}

fn merge_stream_runtime_fields(
    name: &str,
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
    if candidate.access_log != source.access_log
        && crate::streams::can_hot_reload_stream_access_log(
            name,
            candidate.access_log.as_ref(),
            source.access_log.as_ref(),
        )
    {
        candidate.access_log.clone_from(&source.access_log);
    }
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

fn merge_hot_reload_streams(
    hot_reload_streams: &mut HashMap<String, StreamConf>,
    new_streams: &HashMap<String, StreamConf>,
) -> bool {
    let mut changed = false;
    for (name, new_stream) in new_streams.iter() {
        if let Some(clone_stream) = hot_reload_streams.get_mut(name)
            && merge_stream_runtime_fields(name, clone_stream, new_stream)
        {
            changed = true;
        }
    }
    changed
}

fn merge_server_client_auth_fields(
    target: &mut pingap_config::ServerConf,
    source: &pingap_config::ServerConf,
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
    target: &mut pingap_config::ServerConf,
    source: &pingap_config::ServerConf,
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

fn merge_server_runtime_fields(
    name: &str,
    target: &mut pingap_config::ServerConf,
    source: &pingap_config::ServerConf,
) -> (bool, bool) {
    let mut any_changed = false;
    let mut runtime_changed = false;
    if target.remark != source.remark {
        target.remark.clone_from(&source.remark);
        any_changed = true;
    }
    if target.strict_sni != source.strict_sni {
        target.strict_sni = source.strict_sni;
        any_changed = true;
        runtime_changed = true;
    }
    if target.enable_server_timing != source.enable_server_timing {
        target.enable_server_timing = source.enable_server_timing;
        any_changed = true;
        runtime_changed = true;
    }
    if target.downstream_read_timeout != source.downstream_read_timeout {
        target.downstream_read_timeout = source.downstream_read_timeout;
        any_changed = true;
        runtime_changed = true;
    }
    if target.downstream_write_timeout != source.downstream_write_timeout {
        target.downstream_write_timeout = source.downstream_write_timeout;
        any_changed = true;
        runtime_changed = true;
    }
    if target.h1_pipelining != source.h1_pipelining {
        target.h1_pipelining = source.h1_pipelining;
        any_changed = true;
        runtime_changed = true;
    }
    if target.allow_ips != source.allow_ips {
        target.allow_ips.clone_from(&source.allow_ips);
        any_changed = true;
        runtime_changed = true;
    }
    if target.deny_ips != source.deny_ips {
        target.deny_ips.clone_from(&source.deny_ips);
        any_changed = true;
        runtime_changed = true;
    }
    if target.min_send_rate != source.min_send_rate {
        target.min_send_rate = source.min_send_rate;
        any_changed = true;
        runtime_changed = true;
    }
    if target.total_drain_timeout != source.total_drain_timeout {
        target.total_drain_timeout = source.total_drain_timeout;
        any_changed = true;
        runtime_changed = true;
    }
    if target.keepalive_request_limit != source.keepalive_request_limit {
        target.keepalive_request_limit = source.keepalive_request_limit;
        any_changed = true;
        runtime_changed = true;
    }
    if target.modules != source.modules {
        target.modules.clone_from(&source.modules);
        any_changed = true;
        runtime_changed = true;
    }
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
        any_changed = true;
        runtime_changed = true;
    }
    if merge_server_client_auth_fields(target, source) {
        any_changed = true;
        runtime_changed = true;
    }
    if merge_server_ja4_field(target, source) {
        any_changed = true;
        runtime_changed = true;
    }
    #[cfg(feature = "tracing")]
    if target.otlp_exporter != source.otlp_exporter {
        target.otlp_exporter.clone_from(&source.otlp_exporter);
        any_changed = true;
        runtime_changed = true;
    }
    if target.access_log != source.access_log
        && pingap_proxy::can_hot_reload_server_access_log(
            name,
            target.access_log.as_ref(),
            source.access_log.as_ref(),
        )
    {
        target.access_log.clone_from(&source.access_log);
        any_changed = true;
        runtime_changed = true;
    }
    (any_changed, runtime_changed)
}

fn restore_server_runtime_fields(
    target: &mut pingap_config::ServerConf,
    source: &pingap_config::ServerConf,
) {
    target.remark.clone_from(&source.remark);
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
    #[cfg(feature = "tracing")]
    target
        .prometheus_metrics
        .clone_from(&source.prometheus_metrics);
    target.tls_client_ca.clone_from(&source.tls_client_ca);
    target.tls_client_auth.clone_from(&source.tls_client_auth);
    target.tls_client_crl.clone_from(&source.tls_client_crl);
    target.ja4 = source.ja4;
    #[cfg(feature = "tracing")]
    target.otlp_exporter.clone_from(&source.otlp_exporter);
    target.access_log.clone_from(&source.access_log);
}

fn to_proxy_server_conf(
    name: &str,
    server: &pingap_config::ServerConf,
    error_template: Option<&String>,
) -> Option<pingap_proxy::ServerConf> {
    let mut servers = HashMap::with_capacity(1);
    servers.insert(name.to_string(), server.clone());
    let mut conf = PingapConfig::default();
    conf.basic.error_template = error_template.cloned();
    conf.servers = servers;
    pingap_proxy::parse_from_conf(conf).into_iter().next()
}

async fn reload_servers_runtime(
    servers: &HashMap<String, pingap_config::ServerConf>,
    names: &[String],
    error_template: Option<&String>,
    reload_fail_messages: &mut Vec<String>,
) -> HashSet<String> {
    let mut failed = HashSet::new();
    let mut reloaded = Vec::new();
    for name in names {
        let Some(server_conf) = servers.get(name) else {
            continue;
        };
        let Some(proxy_conf) =
            to_proxy_server_conf(name, server_conf, error_template)
        else {
            continue;
        };
        match pingap_proxy::try_reload_server_runtime(name, &proxy_conf) {
            Ok(live_swapped) => {
                if live_swapped {
                    reloaded.push(name.clone());
                }
            },
            Err(e) => {
                let error = e.to_string();
                reload_fail_messages
                    .push(format!("server({name}) reload fail: {error}"));
                error!(
                    target: LOG_TARGET,
                    name,
                    error,
                    "reload server runtime fail"
                );
                failed.insert(name.clone());
            },
        }
    }
    if !reloaded.is_empty() {
        reloaded.sort();
        info!(
            target: LOG_TARGET,
            servers = reloaded.join(","),
            "reload server runtime success"
        );
        send_notification(NotificationData {
            category: "reload_config".to_string(),
            level: NotificationLevel::Info,
            message: format_reload_message("Server", &reloaded),
            ..Default::default()
        })
        .await;
    }
    failed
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

async fn reload_streams_runtime(
    upstream_reload_failed: bool,
    streams: &HashMap<String, StreamConf>,
    reload_fail_messages: &mut Vec<String>,
) -> bool {
    if upstream_reload_failed {
        reload_fail_messages.push(
            "stream reload skipped because upstream reload failed".to_string(),
        );
        return true;
    }
    match try_init_streams(streams) {
        Err(e) => {
            let error = e.to_string();
            reload_fail_messages.push(format!("stream reload fail: {error}"));
            error!(target: LOG_TARGET, error, "reload stream fail");
            true
        },
        Ok(updated_streams) => {
            let active_names: Vec<&str> =
                streams.keys().map(String::as_str).collect();
            pingap_performance::forget_removed_streams(&active_names);
            info!(target: LOG_TARGET, "reload stream success");
            if !updated_streams.is_empty() {
                send_notification(NotificationData {
                    category: "reload_config".to_string(),
                    level: NotificationLevel::Info,
                    message: format_reload_message("Stream", &updated_streams),
                    ..Default::default()
                })
                .await;
            }
            false
        },
    }
}

/// Compares configurations and handles updates through hot reload or full restart
///
/// This function:
/// 1. Validates the new configuration
/// 2. Compares it with current config to find differences
/// 3. Attempts hot reload for supported changes:
///    - Server locations
///    - Upstream configurations
///    - Location definitions
///    - Plugin configurations
///    - Certificates, entry by entry. One of ACME is handed to its service
///      with the settings it has now, see `merge_certificates`
///    - Webhook settings (`webhook`, `webhook_type`, `webhook_notifications`,
///      `webhook_batch_window`, `webhook_batch_max_events`,
///      `webhook_min_level`, `webhook_headers`, `webhook_secret`,
///      `webhook_template`, `webhook_retries`), `log_level`,
///      `trusted_proxies`, and `shutdown_drain_delay`
/// 4. Sends notifications for successful updates
/// 5. If hot_reload_only=false and there are non-hot-reloadable changes,
///    triggers a full server restart
///
/// Returns whether a restart was requested.
async fn apply_config(
    config_manager: Arc<ConfigManager>,
    new_config: &PingapConfig,
    hot_reload_only: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    let should_restart = apply_config_without_restart(
        config_manager,
        new_config,
        hot_reload_only,
    )
    .await?;
    if should_restart {
        restart().await;
    }
    Ok(should_restart)
}

async fn apply_config_without_restart(
    config_manager: Arc<ConfigManager>,
    new_config: &PingapConfig,
    hot_reload_only: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    // Off this thread: validating an upstream resolves the names among
    // its static addresses, with a blocking call.
    let checked = new_config.clone();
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
        #[cfg(feature = "tracing")]
        for (name, server) in checked.servers.iter() {
            if let Some(otlp_exporter) = server
                .otlp_exporter
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                pingap_otel::validate_endpoint(otlp_exporter).map_err(|e| {
                    format!("server \"{name}\" is invalid: {e}")
                })?;
            }
            if let Some(prom) =
                server.prometheus_metrics.as_deref().map(str::trim).filter(
                    |v| pingap_proxy::is_prometheus_push_metrics(Some(v)),
                )
            {
                pingap_performance::parse_push_metrics_target(prom).map_err(
                    |e| format!("server \"{name}\" is invalid: {e}"),
                )?;
            }
        }
        plugin::validate_plugin_references(&checked).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    // From here to where the running configuration is set: the ACME
    // service puts a certificate into its entry of that configuration, and
    // one that it put there while this reload went on was written over by
    // what the reload had read before, then ordered again.
    let running_guard = config_manager.lock_current_config().await;
    let current_config: PingapConfig =
        config_manager.get_current_config().as_ref().clone();

    let (updated_category_list, original_diff_result) =
        current_config.diff(new_config);
    debug!(
        target: LOG_TARGET,
        updated_category_list = updated_category_list.join(","),
        original_diff_result = original_diff_result.join("\n"),
        "current config diff from new config"
    );
    // no update config
    if original_diff_result.is_empty() {
        // Nor a certificate that waits for a restart: one that waits is
        // not in the running configuration as the storage has it. And
        // nothing else waits for one either.
        left_is_news(&[]);
        is_news(&RESTART_NEEDED_REPORTED, &[]);
        return Ok(false);
    }

    // What only building an entry finds - a regex that does not compile,
    // a plugin option of the wrong type, an address that does not resolve
    // - before anything is replaced. The reload goes category by
    // category, and one that failed halfway used to leave the others
    // applied: locations routing to an upstream that was not there, or
    // naming a plugin that had not been built.
    let builds = [
        CATEGORY_UPSTREAM,
        CATEGORY_LOCATION,
        CATEGORY_PLUGIN,
        CATEGORY_STREAM,
    ];
    if updated_category_list
        .iter()
        .any(|category| builds.contains(&category.as_str()))
    {
        let checked = new_config.clone();
        tokio::task::spawn_blocking(move || {
            pingap_cache::dry_run(|| {
                crate::validate::validate_upstreams(&checked)?;
                crate::validate::validate_locations(&checked)?;
                crate::validate::validate_plugins(&checked)?;
                crate::validate::validate_streams(&checked)
            })
            .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())??;
    }

    let mut reload_fail_messages = vec![];
    // The categories whose reload did not go through: they stay what
    // they are in the running configuration.
    let mut upstream_reload_failed = false;
    let mut plugin_reload_failed = false;
    let mut location_reload_failed = false;
    let mut server_location_reload_failed = false;
    let mut server_runtime_reload_failed = false;
    let mut failed_runtime_servers = HashSet::new();
    let mut stream_reload_failed = false;
    let mut certificate_reload_failed = false;
    // The entries of ACME this reload hands to their service.
    let mut handed_to_acme: Vec<String> = vec![];
    let has_unanswered_acme_http;
    let mut hot_reload_config = current_config.clone();
    // What the references of the new configuration stood for goes with
    // its entries. Left behind, a value that was read from a file or the
    // environment was only kept out of the difference until the first
    // reload: the running configuration then held the new value and the
    // set of the old one.
    hot_reload_config
        .referenced
        .extend(new_config.referenced.iter().cloned());
    let servers_to_reload_runtime: Vec<String>;
    {
        // hot reload first,
        // only validate server.locations, locations, upstreams and plugins
        let mut should_reload_server_location = false;
        let mut should_reload_upstream = false;
        let mut should_reload_location = false;
        let mut should_reload_plugin = false;

        // Identity goes first so webhook and reload notifications emitted
        // during this reload already carry the updated name and labels.
        match reload_basic_identity(
            &mut hot_reload_config.basic,
            &new_config.basic,
        ) {
            Ok(true) => info!(target: LOG_TARGET, "reload identity success"),
            Ok(false) => {},
            Err(error) => {
                reload_fail_messages
                    .push(format!("identity reload fail: {error}"));
                error!(target: LOG_TARGET, error, "reload identity fail");
            },
        }

        // The webhook goes first, so the notifications for everything else
        // this change reloads already go out with the new settings.
        if reload_webhook_notification_sender(
            &mut hot_reload_config.basic,
            &new_config.basic,
        ) {
            info!(target: LOG_TARGET, "reload webhook success");
            send_notification(NotificationData {
                category: "reload_config".to_string(),
                level: NotificationLevel::Info,
                message: "Webhook is modified".to_string(),
                ..Default::default()
            })
            .await;
        }
        hot_reload_config
            .basic
            .log_level
            .clone_from(&new_config.basic.log_level);
        hot_reload_config
            .basic
            .trusted_proxies
            .clone_from(&new_config.basic.trusted_proxies);
        hot_reload_config.basic.shutdown_drain_delay =
            new_config.basic.shutdown_drain_delay;
        hot_reload_config.basic.restart_ready_timeout =
            new_config.basic.restart_ready_timeout;
        hot_reload_config.basic.auto_restart_check_interval =
            new_config.basic.auto_restart_check_interval;
        hot_reload_config.basic.traffic_enabled =
            new_config.basic.traffic_enabled;
        hot_reload_config
            .basic
            .traffic_file
            .clone_from(&new_config.basic.traffic_file);
        copy_hot_reload_auto_backup_basic(
            &mut hot_reload_config.basic,
            &new_config.basic,
        );
        copy_hot_reload_docker_labels_basic(
            &mut hot_reload_config.basic,
            &new_config.basic,
        );
        copy_hot_reload_log_compress_basic(
            &mut hot_reload_config.basic,
            &new_config.basic,
        );
        sync_cold_start_upgrade_sock(
            &mut hot_reload_config.basic,
            &new_config.basic,
        );
        let error_template_changed = hot_reload_config.basic.error_template
            != new_config.basic.error_template;
        if error_template_changed {
            hot_reload_config
                .basic
                .error_template
                .clone_from(&new_config.basic.error_template);
        }

        // update the values which can be hot reload
        // set server locations and runtime fields
        let mut runtime_reload_set = BTreeSet::new();
        for (name, server) in new_config.servers.iter() {
            if let Some(clone_server_conf) =
                hot_reload_config.servers.get_mut(name)
            {
                if server.locations != clone_server_conf.locations {
                    clone_server_conf.locations.clone_from(&server.locations);
                    should_reload_server_location = true;
                }
                let (_, runtime_changed) = merge_server_runtime_fields(
                    name,
                    clone_server_conf,
                    server,
                );
                if runtime_changed {
                    runtime_reload_set.insert(name.clone());
                }
            }
        }
        if error_template_changed {
            for name in hot_reload_config.servers.keys() {
                runtime_reload_set.insert(name.clone());
            }
        }
        servers_to_reload_runtime = runtime_reload_set.into_iter().collect();
        let stream_runtime_changed = merge_hot_reload_streams(
            &mut hot_reload_config.streams,
            &new_config.streams,
        );

        // set upstream, location and plugin value
        hot_reload_config.upstreams = new_config.upstreams.clone();
        hot_reload_config.locations = new_config.locations.clone();
        hot_reload_config.plugins = new_config.plugins.clone();
        // A storage entry does nothing by itself. What an entry includes
        // from it is already part of that entry here, and shows up as a
        // change of its own; the rest is what the ACME task keeps there,
        // its account and the tokens of an order. Counted as a change that
        // needs a restart, every token it wrote restarted the process in
        // the middle of the order, and a certificate that kept failing did
        // so again on each attempt, ten minutes apart.
        hot_reload_config.storages = new_config.storages.clone();

        // Certificates are taken entry by entry. The certificate of an
        // entry of ACME is its service's to order and to store, and its
        // settings are what the service is handed here. With a single
        // such entry no certificate at all used to be reloaded, the ones
        // given in the configuration included, and nothing said so.
        let certificates = merge_certificates(
            &current_config.certificates,
            &new_config.certificates,
            AcmeHere {
                orders: ACME_ORDERS.load(Ordering::Relaxed),
                http_listener: HTTP_CHALLENGE_LISTENER.load(Ordering::Relaxed),
            },
        );
        hot_reload_config.certificates = certificates.merged;
        let certificates_kept = certificates.kept;
        let certificates_handed = certificates.handed;
        handed_to_acme.clone_from(&certificates_handed);
        let should_reload_certificate = certificates.changed;
        let certificates_changed_others = certificates.changed_others;
        has_unanswered_acme_http = !certificates.left.is_empty();
        let left_is_news = left_is_news(&certificates.left);
        if !certificates.left.is_empty() {
            let names = certificates.left.join(",");
            warn!(
                target: LOG_TARGET,
                certificates = names,
                "the http-01 challenge of a certificate of acme needs a server on port 80, which takes a restart to add"
            );
            // Who never restarts by itself is the one to be told: the
            // certificate is not ordered until somebody does it. Once,
            // not with every later change that finds it still waiting.
            if left_is_news && ONLY_HOT_RELOAD.load(Ordering::Relaxed) {
                send_notification(NotificationData {
                    category: "reload_config_fail".to_string(),
                    level: NotificationLevel::Warn,
                    message: format!(
                        "Certificate({names}) is ordered with the http-01 challenge, and no server listens on port 80: restart to apply"
                    ),
                    ..Default::default()
                })
                .await;
            }
        }

        for category in updated_category_list {
            match category.as_str() {
                CATEGORY_LOCATION => should_reload_location = true,
                CATEGORY_UPSTREAM => should_reload_upstream = true,
                CATEGORY_PLUGIN => should_reload_plugin = true,
                _ => {},
            };
        }

        let format_message = |name: &str, list: Vec<String>| -> String {
            if list.is_empty() {
                return format!("{name} is removed",);
            }
            if list.len() > 1 {
                return format!("{name}s({}) are modified", list.join(","));
            }
            format!("{name}({}) is modified", list.join(","))
        };

        if should_reload_upstream {
            let effective_upstreams =
                effective_upstreams_for_config(new_config);
            match try_update_upstreams(
                &effective_upstreams,
                get_webhook_sender(),
            )
            .await
            {
                Err(e) => {
                    upstream_reload_failed = true;
                    let error = e.to_string();
                    reload_fail_messages
                        .push(format!("upstream reload fail: {error}"));
                    error!(
                        target: LOG_TARGET,
                        error, "reload upstream fail"
                    );
                },
                Ok(updated_upstreams) => {
                    info!(target: LOG_TARGET, "reload upstream success");
                    send_notification(NotificationData {
                        category: "reload_config".to_string(),
                        level: NotificationLevel::Info,
                        message: format_message("Upstream", updated_upstreams),
                        ..Default::default()
                    })
                    .await;
                },
            };
        }
        // Plugins before locations: a location resolves its plugins by name,
        // and a name that is not loaded yet rejects the request.
        if should_reload_plugin {
            let (updated_plugins, error) =
                plugin::try_init_plugins(&new_config.plugins);
            if !updated_plugins.is_empty() {
                info!(target: LOG_TARGET, "reload plugin success");
                send_notification(NotificationData {
                    category: "reload_config".to_string(),
                    level: NotificationLevel::Info,
                    message: format_message("Plugin", updated_plugins),
                    ..Default::default()
                })
                .await;
            }
            if !error.is_empty() {
                plugin_reload_failed = true;
                error!(target: LOG_TARGET, error, "reload plugin fail");
                send_notification(NotificationData {
                    category: "reload_config_fail".to_string(),
                    level: NotificationLevel::Error,
                    message: error,
                    ..Default::default()
                })
                .await;
            }
        }
        if should_reload_location {
            match try_init_locations(&new_config.locations) {
                Err(e) => {
                    location_reload_failed = true;
                    let error = e.to_string();
                    reload_fail_messages
                        .push(format!("location reload fail: {error}",));
                    error!(
                        target: LOG_TARGET,
                        error, "reload location fail"
                    );
                },
                Ok(updated_locations) => {
                    info!(target: LOG_TARGET, "reload location success");
                    send_notification(NotificationData {
                        category: "reload_config".to_string(),
                        level: NotificationLevel::Info,
                        message: format_message("Location", updated_locations),
                        ..Default::default()
                    })
                    .await;
                },
            };
        }
        // The plugins this config no longer has were kept for the locations
        // that named them. Those locations are replaced now - unless their
        // reload failed, and then they still need the plugins.
        if should_reload_plugin && !location_reload_failed {
            plugin::remove_unconfigured_plugins(&new_config.plugins);
        }
        if should_reload_certificate {
            let (updated_certificates, errors) = try_update_certificates_except(
                &hot_reload_config.certificates,
                |name| certificates_kept.contains(name),
            );
            // The entries of ACME are told by themselves, and as what
            // they are: modified. Whether one is ordered for is its
            // service's to find, and to tell.
            if !certificates_handed.is_empty() {
                let names = certificates_handed.join(",");
                info!(
                    target: LOG_TARGET,
                    certificates = names,
                    "reload certificate of acme success"
                );
                send_notification(NotificationData {
                    category: "reload_config".to_string(),
                    level: NotificationLevel::Info,
                    message: format!(
                        "Certificate({names}) of acme is modified"
                    ),
                    ..Default::default()
                })
                .await;
            }
            let updated_certificates: Vec<String> = updated_certificates
                .into_iter()
                .filter(|name| !certificates_handed.contains(name))
                .collect();
            // Said when something was reloaded or taken out, not ahead of
            // the errors as if all of it had been.
            if !updated_certificates.is_empty()
                || (errors.is_empty() && certificates_changed_others)
            {
                info!(target: LOG_TARGET, "reload certificate success");
                send_notification(NotificationData {
                    category: "reload_config".to_string(),
                    level: NotificationLevel::Info,
                    message: format_message(
                        "Certificate",
                        updated_certificates,
                    ),
                    ..Default::default()
                })
                .await;
            }
            if !errors.is_empty() {
                certificate_reload_failed = true;
                error!(
                    target: LOG_TARGET,
                    error = errors,
                    "parse certificate fail"
                );
                send_notification(NotificationData {
                    category: "parse_certificate_fail".to_string(),
                    level: NotificationLevel::Error,
                    message: errors,
                    ..Default::default()
                })
                .await;
            }
        }
        // A server's routes are an index built from its locations: which
        // hosts each one answers for, and in what order they are tried.
        // The index is rebuilt when the locations themselves change too,
        // not only when a server's list of them does. Left alone, it kept
        // routing by the hosts, paths and weights of before: a location
        // moved to another host answered 404 on the old host and on the
        // new one.
        //
        // Not when the locations could not be rebuilt: the index would be
        // made of the new lists and the old locations, with every name
        // that is not there yet left out of it.
        if (should_reload_server_location || should_reload_location)
            && !location_reload_failed
        {
            match try_init_server_locations(
                &new_config.servers,
                &new_config.locations,
            ) {
                Err(e) => {
                    server_location_reload_failed = true;
                    let error = e.to_string();
                    reload_fail_messages
                        .push(format!("server reload fail: {error}"));
                    error!(
                        target: LOG_TARGET,
                        error, "reload server fail"
                    );
                },
                Ok(updated_servers) => {
                    info!(
                        target: LOG_TARGET,
                        "reload server location success"
                    );
                    // The servers whose list of locations changed. A
                    // rebuild for a location's own change has none, and
                    // that change was reported above.
                    if should_reload_server_location {
                        send_notification(NotificationData {
                            category: "reload_config".to_string(),
                            level: NotificationLevel::Info,
                            message: format_message(
                                "Server Location",
                                updated_servers,
                            ),
                            ..Default::default()
                        })
                        .await;
                    }
                },
            };
        }
        if !servers_to_reload_runtime.is_empty() {
            failed_runtime_servers = reload_servers_runtime(
                &hot_reload_config.servers,
                &servers_to_reload_runtime,
                hot_reload_config.basic.error_template.as_ref(),
                &mut reload_fail_messages,
            )
            .await;
            server_runtime_reload_failed = !failed_runtime_servers.is_empty();
        }
        if stream_runtime_changed {
            stream_reload_failed = reload_streams_runtime(
                upstream_reload_failed,
                &hot_reload_config.streams,
                &mut reload_fail_messages,
            )
            .await;
        }
    }

    // The upstreams this configuration no longer has were kept for the
    // locations that routed to them. Those are replaced now - unless
    // their reload failed, and then they still need the upstreams.
    let routes_failed = location_reload_failed
        || server_location_reload_failed
        || stream_reload_failed;
    if !upstream_reload_failed && !routes_failed {
        remove_unconfigured_upstreams(&new_config.upstreams);
    }

    // What is running: the new configuration where it was applied, the one
    // from before where it was not. `hot_reload_config` says what a hot
    // reload is able to apply, and decides below whether the rest takes a
    // restart. A category that failed used to be recorded as running all
    // the same, so the next change no longer showed it as one, and it was
    // not tried again with whatever that change put right.
    let mut running_config = hot_reload_config.clone();
    if upstream_reload_failed {
        running_config
            .upstreams
            .clone_from(&current_config.upstreams);
    }
    if plugin_reload_failed {
        running_config.plugins.clone_from(&current_config.plugins);
    }
    if location_reload_failed {
        running_config
            .locations
            .clone_from(&current_config.locations);
    }
    if stream_reload_failed {
        running_config.streams.clone_from(&current_config.streams);
    }
    if server_runtime_reload_failed {
        running_config
            .basic
            .error_template
            .clone_from(&current_config.basic.error_template);
        for name in &failed_runtime_servers {
            if let (Some(running), Some(current)) = (
                running_config.servers.get_mut(name),
                current_config.servers.get(name),
            ) {
                restore_server_runtime_fields(running, current);
            }
        }
    }
    running_config.prune_referenced();
    if routes_failed {
        for (name, server) in running_config.servers.iter_mut() {
            if let Some(current) = current_config.servers.get(name) {
                server.locations.clone_from(&current.locations);
            }
        }
    }

    let reload_fail_message = reload_fail_messages.join(";");
    // Every category that was to be reloaded was, certificates included.
    // The plugins and the certificates report what went wrong with them
    // on their own, and are not in the message above.
    let applied_whole = reload_fail_message.is_empty()
        && !upstream_reload_failed
        && !plugin_reload_failed
        && !location_reload_failed
        && !server_location_reload_failed
        && !server_runtime_reload_failed
        && !stream_reload_failed
        && !certificate_reload_failed;

    if hot_reload_only {
        let (updated_category_list, original_diff_result) =
            current_config.diff(&hot_reload_config);
        debug!(
            target: LOG_TARGET,
            updated_category_list = updated_category_list.join(","),
            original_diff_result = original_diff_result.join("\n"),
            "current config diff from hot reload config"
        );
        if ONLY_HOT_RELOAD.load(Ordering::Relaxed) {
            report_left_for_restart(left_for_restart(
                &hot_reload_config,
                new_config,
            ))
            .await;
        }
        // no update config
        if original_diff_result.is_empty() {
            return Ok(false);
        }
        // update current config to what is running now
        crate::process::set_shutdown_drain_delay(
            running_config.basic.shutdown_drain_delay,
        );
        crate::process::set_restart_ready_timeout(
            running_config.basic.restart_ready_timeout,
        );
        crate::process::apply_traffic_basic_conf(&running_config.basic);
        config_manager.set_current_config(running_config);
        // Said once the entries are running: the service looks for them
        // there.
        pingap_acme::hand_over(&handed_to_acme);
        // A reload that changed something, counted as it went: applied,
        // or with a part of it that did not go through. A pass that found
        // nothing to do is not one.
        pingap_performance::record_config_reload(applied_whole);
        if !original_diff_result.is_empty() {
            send_notification(NotificationData {
                category: "diff_config".to_string(),
                message: original_diff_result.join("\n").trim().to_string(),
                ..Default::default()
            })
            .await;
            if !reload_fail_message.is_empty() {
                // An error like the other failures of a reload: sent with
                // the default level, it was `info`, and a webhook that
                // only takes warnings and worse never heard of it.
                send_notification(NotificationData {
                    category: "reload_config_fail".to_string(),
                    level: NotificationLevel::Error,
                    message: reload_fail_message.clone(),
                    ..Default::default()
                })
                .await;
            }
        }
        return Ok(false);
    }
    // restart mode
    // update current config to what is running now
    crate::process::set_shutdown_drain_delay(
        running_config.basic.shutdown_drain_delay,
    );
    crate::process::set_restart_ready_timeout(
        running_config.basic.restart_ready_timeout,
    );
    crate::process::apply_traffic_basic_conf(&running_config.basic);
    config_manager.set_current_config(running_config);
    pingap_acme::hand_over(&handed_to_acme);

    // diff hot reload config and new config
    let new_config_result = left_for_restart(&hot_reload_config, new_config);
    debug!(
        target: LOG_TARGET,
        new_config_result = new_config_result.join("\n"),
        has_unanswered_acme_http,
        "hot reload config diff from new config"
    );

    let should_restart =
        !new_config_result.is_empty() || has_unanswered_acme_http;

    if !original_diff_result.is_empty() {
        // What is left for a restart is not counted as applied: the
        // restart is what applies it, and a pass that comes by again
        // while it has not happened would count the same change once
        // more. A part that did not go through is a failure either way.
        if !should_restart || !applied_whole {
            pingap_performance::record_config_reload(applied_whole);
        }
        send_notification(NotificationData {
            category: "diff_config".to_string(),
            message: original_diff_result.join("\n").trim().to_string(),
            ..Default::default()
        })
        .await;
        if !reload_fail_message.is_empty() {
            send_notification(NotificationData {
                category: "reload_config_fail".to_string(),
                level: NotificationLevel::Error,
                message: reload_fail_message.clone(),
                ..Default::default()
            })
            .await;
        }
    }
    drop(running_guard);
    Ok(should_restart)
}

static AUTO_RESTART_NAME: &str = "auto_restart";

/// Computes `(tick_period, restart_unit)` from the configured check interval
/// (or `fallback` when unset). `tick_period` is clamped to `[100ms, 10s]` so
/// hot-reload checks still run at least every 10s, while full restarts run
/// every `restart_unit` ticks.
fn compute_poll_schedule(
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

/// AutoRestartService manages configuration updates on a schedule.
///
/// The service re-reads `basic.auto_restart_check_interval` after each tick
/// and alternates between hot reloads and full restarts based on:
/// - `only_hot_reload`: forces hot-reload-only mode
/// - `restart_unit`: determines how many ticks make one full restart interval
pub struct AutoRestartService {
    /// Fallback interval used when `basic.auto_restart_check_interval` is unset.
    fallback_interval: Duration,
    /// If true, only perform hot reloads and never restart
    only_hot_reload: bool,
    /// Tracks if currently performing a hot reload
    running_hot_reload: AtomicBool,
    config_manager: Arc<ConfigManager>,
    log_reload_handle: LoggerReloadHandle,
    current_log_level: Arc<ArcSwap<String>>,
}

static LOG_RELOAD_STATE: LazyLock<
    ArcSwapOption<(LoggerReloadHandle, Arc<ArcSwap<String>>)>,
> = LazyLock::new(ArcSwapOption::empty);

/// Creates a new auto-restart service that checks for config changes periodically
pub fn new_auto_restart_service(
    config_manager: Arc<ConfigManager>,
    log_reload_handle: LoggerReloadHandle,
    interval: Duration,
    only_hot_reload: bool,
) -> AutoRestartService {
    let current_log_level = Arc::new(ArcSwap::from_pointee(
        config_manager
            .get_current_config()
            .basic
            .log_level
            .clone()
            .unwrap_or_default(),
    ));
    LOG_RELOAD_STATE.store(Some(Arc::new((
        log_reload_handle.clone(),
        current_log_level.clone(),
    ))));

    ONLY_HOT_RELOAD.store(only_hot_reload, Ordering::Relaxed);
    AutoRestartService {
        fallback_interval: interval,
        only_hot_reload,
        running_hot_reload: AtomicBool::new(false),
        config_manager,
        log_reload_handle,
        current_log_level,
    }
}

impl AutoRestartService {
    fn current_schedule(&self) -> (Duration, u32) {
        let configured = self
            .config_manager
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
        // Calculate if this iteration should be hot reload only.
        //
        // `restart_unit` is how many check ticks make one full config interval
        // (the service itself runs every min(interval, 10s)). Full restart is
        // offered when `count` is a multiple of `restart_unit`.
        //
        // When interval <= 10s, `restart_unit == 1`, so every tick after the
        // first is a full-restart opportunity — otherwise non-hot-reloadable
        // changes (server addr, threads, ...) would never take effect.
        //
        // count=0 is always hot-reload-only so the first pass is gentle.
        let hot_reload_only = self.only_hot_reload
            || count == 0
            || !count.is_multiple_of(restart_unit);
        self.running_hot_reload
            .store(hot_reload_only, Ordering::Relaxed);
        if let Some(new_config) = run_diff_and_update_config(
            self.config_manager.clone(),
            hot_reload_only,
        )
        .await
        {
            reload_log_level(
                &self.log_reload_handle,
                &self.current_log_level,
                &new_config,
            );
        }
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

/// ConfigObserverService provides real-time config file monitoring
///
/// This service:
/// 1. Watches the config file/storage for changes
/// 2. Triggers immediate hot reload when changes detected
/// 3. Can optionally perform full restarts if needed
/// 4. Runs continuously until server shutdown
///
/// The service uses tokio::select! to handle:
/// - Periodic checks (interval-based)
/// - File system events (real-time)
/// - Graceful shutdown signals
pub struct ConfigObserverService {
    config_manager: Arc<ConfigManager>,
    log_reload_handle: LoggerReloadHandle,
    current_log_level: Arc<ArcSwap<String>>,
    /// How often to check for changes
    interval: Duration,
    /// If true, only perform hot reloads when changes detected
    only_hot_reload: bool,
    delay: AtomicU32,
}

const MIN_DELAY: u32 = 500;
const MAX_DELAY: u32 = 60 * 1000;
/// How long a watch has to last to count as one that worked.
const WATCH_HELD: Duration = Duration::from_secs(60);

pub fn new_observer_service(
    config_manager: Arc<ConfigManager>,
    log_reload_handle: LoggerReloadHandle,
    interval: Duration,
    only_hot_reload: bool,
) -> ConfigObserverService {
    let current_log_level = Arc::new(ArcSwap::from_pointee(
        config_manager
            .get_current_config()
            .basic
            .log_level
            .clone()
            .unwrap_or_default(),
    ));
    LOG_RELOAD_STATE.store(Some(Arc::new((
        log_reload_handle.clone(),
        current_log_level.clone(),
    ))));

    ONLY_HOT_RELOAD.store(only_hot_reload, Ordering::Relaxed);
    ConfigObserverService {
        config_manager,
        log_reload_handle,
        interval,
        only_hot_reload,
        current_log_level,
        delay: AtomicU32::new(MIN_DELAY),
    }
}

static OBSERVER_NAME: &str = "configObserver";

/// What `ConfigObserverService::next_change` came back with.
enum WatchEvent {
    /// A watch was started. Whatever was written while nothing was
    /// watching has to be picked up now.
    Started,
    /// The watch reported a change.
    Changed,
    /// Nothing happened.
    Idle,
}

impl ConfigObserverService {
    /// Waits for the next event of the stored config. Without a watch it
    /// starts one first.
    ///
    /// An error is a watch that could not be started or that ended. The
    /// observer is dropped then, so the next call starts over; the caller
    /// waits in between.
    async fn next_change(
        &self,
        observer: Option<Observer>,
    ) -> (Option<Observer>, Result<WatchEvent, pingap_config::Error>) {
        let Some(mut current) = observer else {
            return match self.config_manager.observe().await {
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
        self.config_manager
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
        hot_reload_only: bool,
        current_interval: &mut Duration,
        period: &mut tokio::time::Interval,
    ) {
        if let Some(new_config) = run_diff_and_update_config(
            self.config_manager.clone(),
            hot_reload_only,
        )
        .await
        {
            reload_log_level(
                &self.log_reload_handle,
                &self.current_log_level,
                &new_config,
            );
        }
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
                    // Starting a watch does not show that it works: one that can
                    // be started and then fails at once would come round every
                    // 500ms, a connection and a full config read each time, if
                    // this reset the delay.
                    WatchEvent::Started => {
                        *watching_since = Some(Instant::now());
                    },
                    // A change did come through it.
                    WatchEvent::Changed => {
                        if delay > MIN_DELAY {
                            self.delay.store(MIN_DELAY, Ordering::Relaxed);
                        }
                    },
                    // The acknowledgement of the watch is one of these, and
                    // proves as little.
                    WatchEvent::Idle => {},
                }
                if !matches!(event, WatchEvent::Idle) {
                    // only hot reload for observe updated
                    self.run_poll_and_sync(true, current_interval, period)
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
                // A watch that held for a while was a working one, events or
                // not: the backoff starts over.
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
        if !self.config_manager.support_observer() {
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

        // When the current watch was started.
        let mut watching_since: Option<Instant> = None;

        // Keep one watch future across `select!` rounds so `period.tick()`
        // does not drop an in-flight `watch()` call mid-stream.
        let next = self.next_change(None);
        tokio::pin!(next);

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    break;
                }
                _ = period.tick() => {
                    // fetch and diff update
                    // some change may be restart
                    self.run_poll_and_sync(
                        self.only_hot_reload,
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

/// Helper function to run the config diff and update process
/// Logs any errors that occur during the update
async fn run_diff_and_update_config(
    config_manager: Arc<ConfigManager>,
    hot_reload_only: bool,
) -> Option<PingapConfig> {
    let new_config =
        match diff_and_update_config(config_manager.clone(), hot_reload_only)
            .await
        {
            Ok(new_config) => new_config,
            Err(e) => {
                error!(
                    target: LOG_TARGET,
                    error = %e,
                    "update config fail",
                );
                None
            },
        };
    // The document may be as it was while the files it points at are not.
    reload_changed_certificate_files(&config_manager).await;
    reload_changed_listener_tls_files(&config_manager).await;
    reload_changed_upstream_tls_files(&config_manager).await;
    new_config
}

/// Immediately evaluates and applies stored configuration changes via hot
/// reload without triggering a process restart.
pub async fn trigger_hot_reload(
    config_manager: Arc<ConfigManager>,
) -> Option<PingapConfig> {
    let new_config = run_diff_and_update_config(config_manager, true).await;
    if let Some(ref cfg) = new_config
        && let Some(state) = LOG_RELOAD_STATE.load_full()
    {
        reload_log_level(&state.0, &state.1, cfg);
    }
    new_config
}

/// Applies the log level of `new_config` when it differs from the one in
/// place, and remembers it so an unchanged level is not re-applied on the
/// next pass.
fn reload_log_level(
    handle: &LoggerReloadHandle,
    current: &ArcSwap<String>,
    new_config: &PingapConfig,
) {
    let new_level = new_config.basic.log_level.clone().unwrap_or_default();
    let current_level = current.load();
    if new_level == **current_level {
        return;
    }
    info!(
        target: LOG_TARGET,
        current_level = current_level.as_str(),
        new_level,
        "reload log level"
    );
    match handle.modify(|filter| *filter = new_env_filter(&new_level)) {
        Ok(()) => current.store(Arc::new(new_level)),
        Err(e) => error!(
            target: LOG_TARGET,
            error = %e,
            "reload log level fail"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::{AcmeHere, LastSeen, merge_certificates, should_skip};
    use crate::certificates::try_update_certificates_except;
    use crate::locations::try_init_locations;
    use crate::plugin;
    use crate::process::cluster_quota::GLOBAL_CLUSTER_QUOTA_TEST_LOCK;
    use crate::server_locations::try_init_server_locations;
    use crate::streams::try_init_streams;
    use crate::upstreams::try_update_upstreams;
    use pingap_config::CertificateConf;
    use pretty_assertions::assert_eq;
    use std::collections::{HashMap, HashSet};
    use std::sync::Arc;
    use std::time::Duration;

    /// The ACME service runs, and a server listens on port 80.
    const HERE: AcmeHere = AcmeHere {
        orders: true,
        http_listener: true,
    };
    const NO_LISTENER: AcmeHere = AcmeHere {
        orders: true,
        http_listener: false,
    };

    /// Regression: one certificate of ACME in the configuration and no
    /// certificate was hot reloaded, the ones given as PEM included.
    #[test]
    fn test_merge_certificates_goes_entry_by_entry() {
        let conf = |cert: &str, acme: bool| CertificateConf {
            domains: Some("example.com".to_string()),
            tls_cert: Some(cert.to_string()),
            tls_key: Some(cert.to_string()),
            acme: acme.then(|| "lets_encrypt".to_string()),
            ..Default::default()
        };
        let configs = |items: &[(&str, CertificateConf)]| {
            items
                .iter()
                .map(|(name, conf)| (name.to_string(), conf.clone()))
                .collect::<HashMap<_, _>>()
        };
        let current = configs(&[
            ("acme", conf("a1", true)),
            ("static", conf("s1", false)),
            ("gone", conf("g1", false)),
            ("was-acme", conf("w1", true)),
        ]);

        let sorted = |names: &HashSet<String>| {
            let mut names: Vec<_> = names.iter().cloned().collect();
            names.sort();
            names
        };

        // Nothing changed.
        let changes = merge_certificates(&current, &current, HERE);
        assert_eq!(current, changes.merged);
        assert_eq!(false, changes.changed);
        assert_eq!(true, changes.left.is_empty());
        assert_eq!(true, changes.handed.is_empty());
        assert_eq!(vec!["acme", "was-acme"], sorted(&changes.kept));

        let new = configs(&[
            // Renewed: what the ACME service itself stores.
            ("acme", conf("a2", true)),
            ("static", conf("s2", false)),
            ("added", conf("n1", false)),
            // No longer of ACME: reloaded, so that its service lets go.
            ("was-acme", conf("w2", false)),
            // Given to ACME, and a new one of ACME: both are its
            // service's from here on, as they are written.
            ("gone", conf("g1", true)),
            ("new-acme", conf("", true)),
        ]);
        let changes = merge_certificates(&current, &new, HERE);
        assert_eq!(true, changes.changed);
        assert_eq!(true, changes.changed_others);
        assert_eq!(
            configs(&[
                ("acme", conf("a1", true)),
                ("static", conf("s2", false)),
                ("added", conf("n1", false)),
                ("was-acme", conf("w2", false)),
                ("gone", conf("g1", true)),
                ("new-acme", conf("", true)),
            ]),
            changes.merged
        );
        assert_eq!(true, changes.left.is_empty());
        assert_eq!(
            vec!["gone".to_string(), "new-acme".to_string()],
            changes.handed
        );
        // Only the one that is what it was is not loaded again.
        assert_eq!(vec!["acme"], sorted(&changes.kept));

        // The last entry of ACME is taken out: reloaded like any other.
        // Left in the running configuration, its service went on renewing
        // a certificate that is not stored any more.
        let new = configs(&[("static", conf("s1", false))]);
        let changes = merge_certificates(&current, &new, HERE);
        assert_eq!(true, changes.changed);
        assert_eq!(new, changes.merged);
        assert_eq!(true, changes.left.is_empty());
        assert_eq!(true, changes.kept.is_empty());
    }

    /// Regression: a change to an entry of ACME - its domains, a new
    /// entry - was left for a restart, which a process that only reloads
    /// never makes. A warning in its log was all there was.
    #[test]
    fn test_merge_certificates_hands_the_settings_to_acme() {
        let conf = |domains: &str, cert: &str| CertificateConf {
            domains: Some(domains.to_string()),
            tls_cert: Some(cert.to_string()),
            tls_key: Some(cert.to_string()),
            acme: Some("lets_encrypt".to_string()),
            ..Default::default()
        };
        let configs = |items: &[(&str, CertificateConf)]| {
            items
                .iter()
                .map(|(name, conf)| (name.to_string(), conf.clone()))
                .collect::<HashMap<_, _>>()
        };
        let current = configs(&[("site", conf("example.com", "running"))]);

        // The settings are the new ones. The certificate is the one that
        // is running, not what the storage held when it was read: the
        // service may have stored another since.
        let new = configs(&[(
            "site",
            conf("example.com,www.example.com", "as stored"),
        )]);
        let changes = merge_certificates(&current, &new, HERE);
        assert_eq!(
            configs(&[(
                "site",
                conf("example.com,www.example.com", "running")
            )]),
            changes.merged
        );
        assert_eq!(vec!["site".to_string()], changes.handed);
        // Loaded again, for the domains it has now.
        assert_eq!(true, changes.changed);
        assert_eq!(false, changes.changed_others);
        assert_eq!(true, changes.kept.is_empty());
        assert_eq!(true, changes.left.is_empty());

        // A certificate stored by the service, and nothing else: not a
        // change of the entry.
        let new = configs(&[("site", conf("example.com", "as stored"))]);
        let changes = merge_certificates(&current, &new, HERE);
        assert_eq!(current, changes.merged);
        assert_eq!(false, changes.changed);
        assert_eq!(true, changes.handed.is_empty());
        assert_eq!(1, changes.kept.len());

        // Nothing listens on port 80, and a listener is not something a
        // reload adds: the entry stays as it is, a new one stays out, and
        // both are named.
        let new = configs(&[
            ("site", conf("example.com,www.example.com", "as stored")),
            ("other", conf("other.test", "")),
        ]);
        let changes = merge_certificates(&current, &new, NO_LISTENER);
        assert_eq!(current, changes.merged);
        assert_eq!(false, changes.changed);
        assert_eq!(true, changes.handed.is_empty());
        assert_eq!(vec!["other".to_string(), "site".to_string()], changes.left);
        assert_eq!(1, changes.kept.len());

        // Where the ACME service does not run (`PINGAP_DISABLE_ACME`)
        // there is nobody to hand an entry to, and nobody but the storage
        // to have its certificate from: every entry is reloaded as it is
        // written.
        let changes = merge_certificates(
            &current,
            &new,
            AcmeHere {
                orders: false,
                http_listener: true,
            },
        );
        assert_eq!(new, changes.merged);
        assert_eq!(true, changes.changed);
        assert_eq!(true, changes.changed_others);
        assert_eq!(true, changes.handed.is_empty());
        assert_eq!(true, changes.left.is_empty());
        assert_eq!(true, changes.kept.is_empty());
        // The listener is missed there too: such a process answers the
        // challenges of the ones that order. But a certificate that the
        // storage has anew, for an entry that is otherwise the same, is
        // nothing a listener is needed for.
        let here = AcmeHere {
            orders: false,
            http_listener: false,
        };
        let changes = merge_certificates(&current, &new, here);
        assert_eq!(current, changes.merged);
        assert_eq!(false, changes.changed);
        assert_eq!(vec!["other".to_string(), "site".to_string()], changes.left);
        assert_eq!(true, changes.kept.is_empty());
        let renewed = configs(&[("site", conf("example.com", "as stored"))]);
        let changes = merge_certificates(&current, &renewed, here);
        assert_eq!(renewed, changes.merged);
        assert_eq!(true, changes.changed);
        assert_eq!(true, changes.left.is_empty());

        // The challenge that is answered through the DNS needs none.
        let dns = |domains: &str, cert: &str| CertificateConf {
            dns_challenge: Some(true),
            dns_provider: Some("cf".to_string()),
            ..conf(domains, cert)
        };
        let current = configs(&[("site", dns("example.com", "running"))]);
        let new = configs(&[
            ("site", dns("*.example.com", "as stored")),
            ("other", dns("other.test", "")),
        ]);
        let changes = merge_certificates(&current, &new, NO_LISTENER);
        assert_eq!(
            configs(&[
                ("site", dns("*.example.com", "running")),
                ("other", dns("other.test", "")),
            ]),
            changes.merged
        );
        assert_eq!(
            vec!["other".to_string(), "site".to_string()],
            changes.handed
        );
        assert_eq!(true, changes.left.is_empty());
    }

    /// The certificates that wait for a restart are told when they come
    /// to wait, not at every change to the configuration after that.
    #[test]
    fn test_left_is_news() {
        let names = |names: &[&str]| -> Vec<String> {
            names.iter().map(|name| name.to_string()).collect()
        };
        assert_eq!(false, super::left_is_news(&[]));
        assert_eq!(true, super::left_is_news(&names(&["a"])));
        assert_eq!(false, super::left_is_news(&names(&["a"])));
        assert_eq!(true, super::left_is_news(&names(&["a", "b"])));
        // None any more is nothing to tell, and the same one is news
        // when it waits again.
        assert_eq!(false, super::left_is_news(&[]));
        assert_eq!(true, super::left_is_news(&names(&["a"])));
    }

    #[test]
    fn test_left_for_restart_streams() {
        use pingap_config::{MissingReference, PingapTomlConfig};
        let load = |body: &str| {
            PingapTomlConfig::from_toml(body)
                .unwrap()
                .to_running_config(MissingReference::Refuse)
                .unwrap()
        };
        let running = load(
            r#"
[basic]
trusted_proxies = ["10.0.0.0/8"]

[upstreams.tcp_a]
addrs = ["127.0.0.1:9001"]

[upstreams.tcp_b]
addrs = ["127.0.0.1:9002"]

[streams.mux]
addr = "127.0.0.1:9443"
upstream = "tcp_a"
sni_routes = { "a.test" = "tcp_a" }
"#,
        );
        // Runtime-only changes hot-reload without leaving anything for restart.
        let wanted_runtime = load(
            r#"
[basic]
trusted_proxies = ["10.0.0.0/8"]

[upstreams.tcp_a]
addrs = ["127.0.0.1:9001"]

[upstreams.tcp_b]
addrs = ["127.0.0.1:9002"]

[streams.mux]
addr = "127.0.0.1:9443"
upstream = "tcp_b"
sni_routes = { "a.test" = "tcp_b", "*.b.test" = "tcp_a" }
proxy_protocol = true
send_proxy_protocol = "v2"
access_log = "json"
connect_timeout = "2s"
idle_timeout = "30s"
sni_read_timeout = "3s"
max_connections = 64
allow_ips = ["127.0.0.1/32"]
deny_ips = ["192.0.2.0/24"]
remark = "hot updated"
"#,
        );
        let mut reloaded = running.clone();
        reloaded.upstreams.clone_from(&wanted_runtime.upstreams);
        assert_eq!(
            true,
            super::merge_hot_reload_streams(
                &mut reloaded.streams,
                &wanted_runtime.streams
            )
        );
        assert_eq!(
            Vec::<String>::new(),
            super::left_for_restart(&reloaded, &wanted_runtime)
        );

        // Stream TLS termination / CRL changes require a restart.
        let wanted_tls = load(
            r#"
[basic]
trusted_proxies = ["10.0.0.0/8"]

[upstreams.tcp_a]
addrs = ["127.0.0.1:9001"]

[streams.mux]
addr = "127.0.0.1:9443"
upstream = "tcp_a"
global_certificates = true
tls_client_ca = "/tmp/ca.pem"
tls_client_crl = "/tmp/crl.pem"
"#,
        );
        let mut reloaded_tls = running.clone();
        super::merge_hot_reload_streams(
            &mut reloaded_tls.streams,
            &wanted_tls.streams,
        );
        let left_tls =
            super::left_for_restart(&reloaded_tls, &wanted_tls).join("\n");
        assert_eq!(
            true,
            left_tls.contains("global_certificates = true"),
            "{left_tls}"
        );
        assert_eq!(
            true,
            left_tls.contains("tls_client_crl = \"/tmp/crl.pem\""),
            "{left_tls}"
        );

        // Listener-level changes and added/removed streams remain for restart.
        let wanted_restart = load(
            r#"
[basic]
trusted_proxies = ["10.0.0.0/8"]

[upstreams.tcp_a]
addrs = ["127.0.0.1:9001"]

[upstreams.tcp_b]
addrs = ["127.0.0.1:9002"]

[streams.mux]
addr = "127.0.0.1:9444"
upstream = "tcp_a"
threads = 2
reuse_port = true

[streams.extra]
addr = "127.0.0.1:9445"
upstream = "tcp_b"
"#,
        );
        let mut reloaded2 = running.clone();
        super::merge_hot_reload_streams(
            &mut reloaded2.streams,
            &wanted_restart.streams,
        );
        let left =
            super::left_for_restart(&reloaded2, &wanted_restart).join("\n");
        assert_eq!(true, left.contains("[MODIFIED] stream:mux"), "{left}");
        assert_eq!(
            true,
            left.contains("+ addr = \"127.0.0.1:9444\""),
            "{left}"
        );
        assert_eq!(true, left.contains("+ threads = 2"), "{left}");
        assert_eq!(true, left.contains("[ADDED] stream:extra"), "{left}");
    }

    /// Regression: under `--autoreload` a change that only a restart
    /// applies was dropped without a word. What is left for one is the
    /// difference a reload does not take away.
    #[test]
    fn test_left_for_restart() {
        use pingap_config::{MissingReference, PingapTomlConfig};
        let config = |addr: &str, threads: usize, level: &str, path: &str| {
            PingapTomlConfig::from_toml(&format!(
                r#"
[basic]
threads = {threads}
log_level = "{level}"

[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
upstream = "api"
path = "{path}"

[servers.web]
addr = "{addr}"
locations = ["api"]
"#
            ))
            .unwrap()
            .to_running_config(MissingReference::Refuse)
            .unwrap()
        };
        let running = config("127.0.0.1:6118", 1, "info", "/api");
        let wanted = config("127.0.0.1:6119", 2, "debug", "/v2");
        // What a reload does: the locations are the new ones.
        let mut reloaded = running.clone();
        reloaded.locations.clone_from(&wanted.locations);

        let left = super::left_for_restart(&reloaded, &wanted).join("\n");
        assert_eq!(true, left.contains("[MODIFIED] server:web"), "{left}");
        assert_eq!(true, left.contains("+ addr = \"127.0.0.1:6119\""));
        assert_eq!(true, left.contains("[MODIFIED] basic"), "{left}");
        assert_eq!(true, left.contains("+ threads = 2"), "{left}");
        // Applied without a restart, both of them.
        assert_eq!(false, left.contains("log_level"), "{left}");
        assert_eq!(false, left.contains("location"), "{left}");

        // The name and the labels of the deployment are read when the
        // process starts.
        let mut wanted = running.clone();
        wanted.basic.name = Some("edge-sh".to_string());
        wanted.basic.labels = Some(vec!["cluster:sh-prod".to_string()]);
        let left = super::left_for_restart(&running, &wanted).join("\n");
        assert_eq!(true, left.contains("+ name = \"edge-sh\""), "{left}");
        assert_eq!(true, left.contains("cluster:sh-prod"), "{left}");

        // The log level alone, or what a reload takes: nothing is left.
        let wanted = config("127.0.0.1:6118", 1, "debug", "/v2");
        let mut reloaded = running.clone();
        reloaded.locations.clone_from(&wanted.locations);
        assert_eq!(
            Vec::<String>::new(),
            super::left_for_restart(&reloaded, &wanted)
        );
    }

    #[test]
    fn test_failed_recently() {
        use std::time::{Duration, Instant};
        let failed = |ago: u64| super::LastFailed {
            hash: 1,
            at: Instant::now() - Duration::from_secs(ago),
            message: "no".to_string(),
        };
        assert_eq!(false, super::failed_recently(None, 1));
        // The same document, a moment ago: left alone.
        assert_eq!(true, super::failed_recently(Some(&failed(5)), 1));
        // Another document, or the same one a minute later: tried.
        assert_eq!(false, super::failed_recently(Some(&failed(5)), 2));
        assert_eq!(false, super::failed_recently(Some(&failed(61)), 1));
    }

    #[test]
    fn test_should_skip() {
        // Nothing seen yet: every pass runs.
        assert_eq!(false, should_skip(None, 1, true));
        assert_eq!(false, should_skip(None, 1, false));

        // A changed document runs whatever the last pass was.
        let hot_only = LastSeen {
            hash: 1,
            restart_eligible: false,
        };
        assert_eq!(false, should_skip(Some(&hot_only), 2, true));
        assert_eq!(false, should_skip(Some(&hot_only), 2, false));

        // Unchanged after a hot-reload-only pass: another hot-reload-only
        // pass has nothing to add, a restart-eligible one still has to look.
        assert_eq!(true, should_skip(Some(&hot_only), 1, true));
        assert_eq!(false, should_skip(Some(&hot_only), 1, false));

        // Unchanged after a restart-eligible pass that needed no restart:
        // nothing is left for either kind of pass.
        let settled = LastSeen {
            hash: 1,
            restart_eligible: true,
        };
        assert_eq!(true, should_skip(Some(&settled), 1, true));
        assert_eq!(true, should_skip(Some(&settled), 1, false));
    }

    /// A storage that can not be read is said when that starts, not at
    /// every pass it lasts; and again the next time, after it could be.
    #[test]
    fn test_load_failure_is_news() {
        use super::{load_failure_is_news, load_succeeded};
        load_succeeded();
        assert_eq!(true, load_failure_is_news());
        assert_eq!(false, load_failure_is_news());
        assert_eq!(false, load_failure_is_news());
        load_succeeded();
        load_succeeded();
        assert_eq!(true, load_failure_is_news());
        assert_eq!(false, load_failure_is_news());
        load_succeeded();
    }

    static APPLY_CONFIG_TEST_LOCK: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());

    struct ApplyConfigTestGuard {
        _reset: GlobalTestReset,
        _plugin_lock: tokio::sync::MutexGuard<'static, ()>,
        _location_lock: tokio::sync::MutexGuard<'static, ()>,
        _upstream_lock: tokio::sync::MutexGuard<'static, ()>,
        _stream_lock: tokio::sync::MutexGuard<'static, ()>,
        _cert_lock: tokio::sync::MutexGuard<'static, ()>,
        _shutdown_lock: tokio::sync::MutexGuard<'static, ()>,
        _apply_lock: tokio::sync::MutexGuard<'static, ()>,
    }

    async fn lock_apply_config_test_state() -> ApplyConfigTestGuard {
        let _apply_lock = APPLY_CONFIG_TEST_LOCK.lock().await;
        let _shutdown_lock =
            crate::process::SHUTDOWN_STATE_TEST_LOCK.lock().await;
        let _cert_lock = crate::certificates::CERTIFICATE_PROVIDER_TEST_LOCK
            .lock()
            .await;
        let _stream_lock =
            crate::streams::STREAM_PROVIDER_TEST_LOCK.lock().await;
        let _upstream_lock =
            crate::upstreams::UPSTREAM_PROVIDER_TEST_LOCK.lock().await;
        let _location_lock =
            crate::locations::LOCATION_PROVIDER_TEST_LOCK.lock().await;
        let _plugin_lock =
            crate::plugin::PLUGIN_PROVIDER_TEST_LOCK.lock().await;
        ApplyConfigTestGuard {
            _reset: GlobalTestReset,
            _plugin_lock,
            _location_lock,
            _upstream_lock,
            _stream_lock,
            _cert_lock,
            _shutdown_lock,
            _apply_lock,
        }
    }

    struct GlobalTestReset;

    impl Drop for GlobalTestReset {
        fn drop(&mut self) {
            super::set_acme_here(true, false);
            super::ONLY_HOT_RELOAD
                .store(false, std::sync::atomic::Ordering::Relaxed);
            pingap_core::set_trusted_proxies(&None);
            crate::process::set_shutdown_drain_delay(None);
            crate::process::set_restart_ready_timeout(None);
            pingap_core::set_identity(pingap_core::Identity::default());
            #[cfg(feature = "tracing")]
            pingap_otel::set_resource_attributes(Vec::new());
            try_update_certificates_except(&HashMap::new(), |_| false);
        }
    }

    fn test_pingap_config(toml: &str) -> pingap_config::PingapConfig {
        use pingap_config::{MissingReference, PingapTomlConfig};
        PingapTomlConfig::from_toml(toml)
            .unwrap()
            .to_running_config(MissingReference::Refuse)
            .unwrap()
    }

    fn self_signed_pem(domain: &str) -> (String, String) {
        use pingap_certificate::rcgen;
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec![domain.to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        (cert.pem(), key.serialize_pem())
    }

    #[tokio::test]
    async fn test_apply_config_hot_reloads_basic_log_level_and_trusted_proxies()
    {
        let _test_guard = lock_apply_config_test_state().await;

        let base = test_pingap_config(
            r#"
[basic]
log_level = "info"
trusted_proxies = ["10.0.0.0/8"]
"#,
        );
        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());
        assert_eq!(
            true,
            pingap_core::is_trusted_proxy("10.0.0.1".parse().unwrap())
        );

        // Changing only basic.log_level in hot-reload mode updates current_config
        // (does not return early) and does not request a restart.
        let mut with_debug = base.clone();
        with_debug.basic.log_level = Some("debug".to_string());
        let restart_requested =
            super::apply_config(manager.clone(), &with_debug, true)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Some("debug".to_string()),
            manager.get_current_config().basic.log_level
        );

        // Changing only basic.trusted_proxies in hot-reload mode updates
        // current_config and pingap_core::set_trusted_proxies without restart.
        let mut with_new_proxies = with_debug.clone();
        with_new_proxies.basic.trusted_proxies =
            Some(vec!["192.168.0.0/16".to_string()]);
        let restart_requested =
            super::apply_config(manager.clone(), &with_new_proxies, true)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Some(vec!["192.168.0.0/16".to_string()]),
            manager.get_current_config().basic.trusted_proxies
        );
        assert_eq!(
            true,
            pingap_core::is_trusted_proxy("192.168.1.10".parse().unwrap())
        );
        assert_eq!(
            false,
            pingap_core::is_trusted_proxy("10.0.0.1".parse().unwrap())
        );

        // Changing only basic.log_level or basic.trusted_proxies in restart mode
        // does not request a restart either.
        let mut with_warn = with_new_proxies;
        with_warn.basic.log_level = Some("warn".to_string());
        let restart_requested =
            super::apply_config(manager.clone(), &with_warn, false)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Some("warn".to_string()),
            manager.get_current_config().basic.log_level
        );
    }

    #[tokio::test]
    async fn test_apply_config_restart_mode_skips_false_restarts_and_keeps_acme_http()
     {
        let _test_guard = lock_apply_config_test_state().await;
        super::set_acme_here(true, false);

        let (cert_1, key_1) = self_signed_pem("example.com");
        let (cert_2, key_2) = self_signed_pem("example.com");

        let mut base = test_pingap_config(
            r#"
[basic]
log_level = "info"
"#,
        );
        base.certificates.insert(
            "acme".to_string(),
            CertificateConf {
                domains: Some("example.com".to_string()),
                acme: Some("lets_encrypt".to_string()),
                tls_cert: Some(cert_1.clone()),
                tls_key: Some(key_1),
                ..Default::default()
            },
        );

        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());

        // 1. Uncompiled feature keys should not trigger a restart in restart mode.
        #[cfg(not(feature = "pyro"))]
        {
            let mut with_pyro = manager.get_current_config().as_ref().clone();
            with_pyro.basic.pyroscope =
                Some("http://127.0.0.1:4040".to_string());
            let restart_requested =
                super::apply_config(manager.clone(), &with_pyro, false)
                    .await
                    .unwrap();
            assert_eq!(false, restart_requested);
        }
        #[cfg(not(feature = "tracing"))]
        {
            let mut with_sentry = manager.get_current_config().as_ref().clone();
            with_sentry.basic.sentry =
                Some("https://key@sentry.io/1".to_string());
            let restart_requested =
                super::apply_config(manager.clone(), &with_sentry, false)
                    .await
                    .unwrap();
            assert_eq!(false, restart_requested);
        }

        // 2. ACME kept certificates with PEM skew should not trigger a restart.
        let mut with_pem_skew = manager.get_current_config().as_ref().clone();
        if let Some(cert) = with_pem_skew.certificates.get_mut("acme") {
            cert.tls_cert = Some(cert_2);
            cert.tls_key = Some(key_2);
        }
        let restart_requested =
            super::apply_config(manager.clone(), &with_pem_skew, false)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Some(cert_1),
            manager.get_current_config().certificates["acme"].tls_cert
        );

        // 3. Unanswered http-01 ACME certificate still requests a restart in
        // restart mode when no port-80 listener is active.
        let mut with_unanswered_acme =
            manager.get_current_config().as_ref().clone();
        with_unanswered_acme.certificates.insert(
            "new_http_acme".to_string(),
            CertificateConf {
                domains: Some("new.example.com".to_string()),
                acme: Some("lets_encrypt".to_string()),
                ..Default::default()
            },
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &with_unanswered_acme,
            false,
        )
        .await
        .unwrap();
        assert_eq!(true, restart_requested);
    }

    #[tokio::test]
    async fn test_apply_config_hot_reloads_server_runtime_and_keeps_listener_restarts()
     {
        let _test_guard = lock_apply_config_test_state().await;

        let dir = tempfile::tempdir().unwrap();
        let file_a = dir.path().join("a.log");
        let file_b = dir.path().join("b.log");
        let access_a =
            format!("{}?rolling=hourly&skip=^/health$ tiny", file_a.display());
        let access_a_new_filter = format!(
            "{}?rolling=hourly&min_status=500&sample=0.5 json",
            file_a.display()
        );
        let access_b = format!("{}?rolling=hourly tiny", file_b.display());

        let base = test_pingap_config(&format!(
            r#"
[basic]
log_level = "info"

[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
upstream = "api"
path = "/api"

[servers.web]
addr = "127.0.0.1:18180"
access_log = "{access_a}"
locations = ["api"]
"#
        ));
        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());

        // 1. Hot-reloadable runtime fields + basic.error_template + sink-compatible
        // access_log format/filter changes leave nothing for restart.
        let parsed_rate = test_pingap_config(
            r#"
[servers.web]
addr = "127.0.0.1:18180"
min_send_rate = "4096B"
"#,
        )
        .servers["web"]
            .min_send_rate;
        let mut runtime_updated = base.clone();
        runtime_updated.basic.error_template =
            Some(r#"{"error":"{{content}}"}"#.to_string());
        if let Some(web) = runtime_updated.servers.get_mut("web") {
            web.enable_server_timing = Some(true);
            web.downstream_read_timeout =
                Some(std::time::Duration::from_secs(10));
            web.downstream_write_timeout =
                Some(std::time::Duration::from_secs(15));
            web.h1_pipelining = Some(true);
            web.allow_ips = Some(vec!["127.0.0.0/8".to_string()]);
            web.deny_ips = Some(vec!["127.0.0.9".to_string()]);
            web.min_send_rate = parsed_rate;
            web.total_drain_timeout = Some(std::time::Duration::from_secs(12));
            web.remark = Some("updated remark".to_string());
            web.access_log = Some(access_a_new_filter.clone());
        }
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &runtime_updated,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Vec::<String>::new(),
            super::left_for_restart(
                manager.get_current_config().as_ref(),
                &runtime_updated
            )
        );
        let current = manager.get_current_config();
        assert_eq!(
            Some(r#"{"error":"{{content}}"}"#.to_string()),
            current.basic.error_template
        );
        assert_eq!(Some(true), current.servers["web"].enable_server_timing);
        assert_eq!(
            Some(std::time::Duration::from_secs(10)),
            current.servers["web"].downstream_read_timeout
        );
        assert_eq!(
            Some(std::time::Duration::from_secs(15)),
            current.servers["web"].downstream_write_timeout
        );
        assert_eq!(Some(true), current.servers["web"].h1_pipelining);
        assert_eq!(
            Some(vec!["127.0.0.0/8".to_string()]),
            current.servers["web"].allow_ips
        );
        assert_eq!(
            Some(vec!["127.0.0.9".to_string()]),
            current.servers["web"].deny_ips
        );
        assert_eq!(parsed_rate, current.servers["web"].min_send_rate);
        assert_eq!(
            Some(std::time::Duration::from_secs(12)),
            current.servers["web"].total_drain_timeout
        );
        assert_eq!(
            Some("updated remark".to_string()),
            current.servers["web"].remark
        );
        assert_eq!(
            Some(access_a_new_filter.clone()),
            current.servers["web"].access_log
        );

        // `strict_sni` on a TLS server also hot-reloads cleanly without restart.
        let mut tls_base = base.clone();
        if let Some(web) = tls_base.servers.get_mut("web") {
            web.global_certificates = Some(true);
            web.strict_sni = Some(false);
        }
        manager.set_current_config(tls_base.clone());
        let mut tls_strict = tls_base.clone();
        if let Some(web) = tls_strict.servers.get_mut("web") {
            web.strict_sni = Some(true);
        }
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &tls_strict,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Some(true),
            manager.get_current_config().servers["web"].strict_sni
        );

        // 2. Invalid access_log filter fails server runtime reload and keeps
        // the prior running config in place without asking for restart.
        let mut invalid_filter = tls_strict.clone();
        if let Some(web) = invalid_filter.servers.get_mut("web") {
            web.access_log = Some(format!(
                "{}?rolling=hourly&skip=( tiny",
                file_a.display()
            ));
            web.enable_server_timing = Some(false);
        }
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &invalid_filter,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Some(access_a),
            manager.get_current_config().servers["web"].access_log
        );
        assert_eq!(
            None,
            manager.get_current_config().servers["web"].enable_server_timing
        );

        // 3. Switching access_log to a different file path or toggling it off/on
        // hot-reloads in place without leaving changes for restart.
        let mut new_file = tls_strict.clone();
        if let Some(web) = new_file.servers.get_mut("web") {
            web.access_log = Some(access_b.clone());
        }
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&tls_strict, &new_file)
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &new_file,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Some(access_b),
            manager.get_current_config().servers["web"].access_log
        );
        assert_eq!(
            Vec::<String>::new(),
            super::left_for_restart(
                manager.get_current_config().as_ref(),
                &new_file
            )
        );

        let mut no_log = new_file.clone();
        if let Some(web) = no_log.servers.get_mut("web") {
            web.access_log = None;
        }
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &no_log,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            None,
            manager.get_current_config().servers["web"].access_log
        );

        // 4. Changing `addr` still leaves changes for restart.
        let mut new_addr = tls_strict.clone();
        if let Some(web) = new_addr.servers.get_mut("web") {
            web.addr = "127.0.0.1:18181".to_string();
        }
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &new_addr,
            false,
        )
        .await
        .unwrap();
        assert_eq!(true, restart_requested);
        let left = super::left_for_restart(
            manager.get_current_config().as_ref(),
            &new_addr,
        )
        .join("\n");
        assert_eq!(true, left.contains("127.0.0.1:18181"), "{left}");
    }

    #[tokio::test]
    async fn test_reload_streams_runtime_forgets_removed_stream_metrics() {
        let _test_guard = lock_apply_config_test_state().await;

        let pid = std::process::id();
        let keep_name = format!("reload-keep-{pid}");
        let gone_name = format!("reload-gone-{pid}");
        pingap_performance::stream_connection_open(&keep_name);
        pingap_performance::stream_connection_close(
            &keep_name, "up", "ok", 10, 20,
        );
        pingap_performance::stream_connection_open(&gone_name);
        pingap_performance::stream_connection_close(
            &gone_name, "up", "ok", 30, 40,
        );

        let mut streams = HashMap::new();
        streams.insert(
            keep_name.clone(),
            pingap_config::StreamConf {
                addr: "127.0.0.1:19443".to_string(),
                upstream: Some("tcp_a".to_string()),
                ..Default::default()
            },
        );
        let mut fails = Vec::new();
        let failed =
            super::reload_streams_runtime(false, &streams, &mut fails).await;
        assert_eq!(false, failed);
        assert_eq!(true, fails.is_empty());

        let snap = pingap_performance::stream_metrics_snapshot();
        assert_eq!(true, snap.active.iter().any(|(s, _)| s == &keep_name));
        assert_eq!(false, snap.active.iter().any(|(s, _)| s == &gone_name));
    }

    #[tokio::test]
    async fn test_preview_left_for_restart_is_pure_and_accurate() {
        let _test_guard = lock_apply_config_test_state().await;
        super::set_acme_here(true, false);

        let base = test_pingap_config(
            r#"
[basic]
threads = 2
log_level = "info"
trusted_proxies = ["10.0.0.0/8"]
webhook = "https://hook.test/base"

[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
upstream = "api"
path = "/api"

[servers.web]
addr = "127.0.0.1:18080"
locations = ["api"]

[streams.tcp]
addr = "127.0.0.1:19000"
upstream = "api"

[streams.dns]
addr = "127.0.0.1:19053"
protocol = "udp"
upstream = "api"
udp_responses = 1
"#,
        );

        // Hot-reloadable changes across basic, server runtime/locations,
        // stream runtime, upstreams, locations, plugins, and storages leave nothing.
        let mut hot = base.clone();
        hot.basic.log_level = Some("debug".to_string());
        hot.basic.trusted_proxies = Some(vec!["192.168.0.0/16".to_string()]);
        hot.basic.shutdown_drain_delay =
            Some(std::time::Duration::from_secs(10));
        hot.basic.error_template = Some("err:{{content}}".to_string());
        hot.basic.webhook = Some("https://hook.test/updated".to_string());
        hot.basic.webhook_secret = Some("secret-updated".to_string());
        hot.upstreams.get_mut("api").unwrap().addrs =
            vec!["127.0.0.1:9001".to_string()];
        hot.locations.get_mut("api").unwrap().path = Some("/v2".to_string());
        if let Some(web) = hot.servers.get_mut("web") {
            web.enable_server_timing = Some(true);
            web.remark = Some("hot remark".to_string());
        }
        if let Some(tcp) = hot.streams.get_mut("tcp") {
            tcp.remark = Some("hot stream".to_string());
            tcp.idle_timeout = Some(std::time::Duration::from_secs(30));
        }
        if let Some(dns) = hot.streams.get_mut("dns") {
            dns.udp_responses = Some(2);
            dns.idle_timeout = Some(std::time::Duration::from_secs(10));
        }
        let left = super::preview_left_for_restart(&base, &hot);
        assert_eq!(Vec::<String>::new(), left);

        // Listener addr, stream protocol, threads, and unanswered ACME http-01 certs require restart.
        let mut restart_needed = hot.clone();
        restart_needed.basic.threads = Some(4);
        restart_needed.servers.get_mut("web").unwrap().addr =
            "127.0.0.1:18081".to_string();
        restart_needed.streams.get_mut("tcp").unwrap().addr =
            "127.0.0.1:19001".to_string();
        restart_needed.streams.get_mut("dns").unwrap().protocol =
            Some("tcp".to_string());
        restart_needed.certificates.insert(
            "acme_http".to_string(),
            CertificateConf {
                domains: Some("example.com".to_string()),
                acme: Some("lets_encrypt".to_string()),
                ..Default::default()
            },
        );
        let left = super::preview_left_for_restart(&base, &restart_needed);
        let joined = left.join("\n");
        assert_eq!(true, joined.contains("threads = 4"), "{joined}");
        assert_eq!(true, joined.contains("127.0.0.1:18081"), "{joined}");
        assert_eq!(true, joined.contains("127.0.0.1:19001"), "{joined}");
        assert_eq!(true, joined.contains("protocol"), "{joined}");
        assert_eq!(
            true,
            joined.contains("certificate(acme_http): HTTP-01 challenge requires a port 80 listener"),
            "{joined}"
        );

        // Once port-80 listener exists, ACME http-01 no longer flags restart.
        super::set_acme_here(true, true);
        let left_with_80 =
            super::preview_left_for_restart(&base, &restart_needed);
        assert_eq!(
            false,
            left_with_80
                .iter()
                .any(|line| line.contains("HTTP-01 challenge"))
        );
    }

    #[tokio::test]
    async fn test_config_observer_service_aborts_error_backoff_on_shutdown() {
        use pingora::services::background::BackgroundService;
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        static LOG_HANDLE: std::sync::LazyLock<
            pingap_logger::LoggerReloadHandle,
        > = std::sync::LazyLock::new(|| {
            pingap_logger::logger_try_init(pingap_logger::LoggerParams {
                log: String::new(),
                level: "error".to_string(),
                capacity: 0,
                json: false,
            })
            .unwrap()
            .0
        });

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

        let service = super::new_observer_service(
            manager,
            LOG_HANDLE.clone(),
            Duration::from_secs(60),
            true,
        );
        service
            .delay
            .store(super::MAX_DELAY, std::sync::atomic::Ordering::Relaxed);

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move {
            service.start(shutdown_rx).await;
        });

        // Allow `observe()` to fail against the closed port and enter the 60s backoff sleep.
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
    async fn test_apply_config_hot_reloads_shutdown_drain_delay() {
        let _test_guard = lock_apply_config_test_state().await;
        crate::process::set_shutdown_drain_delay(None);

        let base = test_pingap_config(
            r#"
[basic]
log_level = "info"
"#,
        );
        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());
        assert_eq!(
            std::time::Duration::ZERO,
            crate::process::shutdown_drain_delay()
        );

        let mut with_delay = base.clone();
        with_delay.basic.shutdown_drain_delay =
            Some(std::time::Duration::from_secs(10));
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&base, &with_delay)
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &with_delay,
            true,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Some(std::time::Duration::from_secs(10)),
            manager.get_current_config().basic.shutdown_drain_delay
        );
        assert_eq!(
            std::time::Duration::from_secs(10),
            crate::process::shutdown_drain_delay()
        );

        // Also in restart mode (`hot_reload_only = false`), changing
        // `shutdown_drain_delay` applies in place with empty `left_for_restart`.
        let mut shorter = with_delay.clone();
        shorter.basic.shutdown_drain_delay =
            Some(std::time::Duration::from_secs(3));
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &shorter,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Vec::<String>::new(),
            super::left_for_restart(
                manager.get_current_config().as_ref(),
                &shorter
            )
        );
        assert_eq!(
            std::time::Duration::from_secs(3),
            crate::process::shutdown_drain_delay()
        );

        // Clearing back to `None` resets the drain delay to zero immediately.
        let restart_requested =
            super::apply_config_without_restart(manager.clone(), &base, false)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            None,
            manager.get_current_config().basic.shutdown_drain_delay
        );
        assert_eq!(
            std::time::Duration::ZERO,
            crate::process::shutdown_drain_delay()
        );
    }

    #[tokio::test]
    async fn test_apply_config_hot_reloads_restart_ready_timeout() {
        let _test_guard = lock_apply_config_test_state().await;
        crate::process::set_restart_ready_timeout(None);

        let base = test_pingap_config(
            r#"
[basic]
log_level = "info"
"#,
        );
        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());
        assert_eq!(
            crate::process::DEFAULT_RESTART_READY_TIMEOUT,
            crate::process::restart_ready_timeout()
        );

        let mut with_timeout = base.clone();
        with_timeout.basic.restart_ready_timeout =
            Some(std::time::Duration::from_secs(15));
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&base, &with_timeout)
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &with_timeout,
            true,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Some(std::time::Duration::from_secs(15)),
            manager.get_current_config().basic.restart_ready_timeout
        );
        assert_eq!(
            std::time::Duration::from_secs(15),
            crate::process::restart_ready_timeout()
        );

        // In restart mode (`hot_reload_only = false`), updating
        // `restart_ready_timeout` applies in place with empty `left_for_restart`.
        let mut shorter = with_timeout.clone();
        shorter.basic.restart_ready_timeout =
            Some(std::time::Duration::from_secs(5));
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &shorter,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Vec::<String>::new(),
            super::left_for_restart(
                manager.get_current_config().as_ref(),
                &shorter
            )
        );
        assert_eq!(
            std::time::Duration::from_secs(5),
            crate::process::restart_ready_timeout()
        );

        // Clearing back to `None` resets to DEFAULT_RESTART_READY_TIMEOUT.
        let restart_requested =
            super::apply_config_without_restart(manager.clone(), &base, false)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            None,
            manager.get_current_config().basic.restart_ready_timeout
        );
        assert_eq!(
            crate::process::DEFAULT_RESTART_READY_TIMEOUT,
            crate::process::restart_ready_timeout()
        );
    }

    #[test]
    fn test_compute_poll_schedule() {
        assert_eq!(
            (Duration::from_millis(100), 1),
            super::compute_poll_schedule(None, Duration::from_millis(50))
        );
        assert_eq!(
            (Duration::from_secs(5), 1),
            super::compute_poll_schedule(
                Some(Duration::from_secs(5)),
                Duration::from_secs(60),
            )
        );
        assert_eq!(
            (Duration::from_secs(10), 1),
            super::compute_poll_schedule(
                Some(Duration::from_secs(10)),
                Duration::from_secs(60),
            )
        );
        assert_eq!(
            (Duration::from_secs(10), 3),
            super::compute_poll_schedule(
                Some(Duration::from_secs(30)),
                Duration::from_secs(5),
            )
        );
        assert_eq!(
            (Duration::from_secs(10), 2),
            super::compute_poll_schedule(
                Some(Duration::from_secs(25)),
                Duration::from_secs(5),
            )
        );
    }

    #[tokio::test]
    async fn test_apply_config_hot_reloads_auto_restart_check_interval() {
        let _test_guard = lock_apply_config_test_state().await;

        let base = test_pingap_config(
            r#"
[basic]
log_level = "info"
"#,
        );
        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());

        let mut updated = base.clone();
        updated.basic.auto_restart_check_interval =
            Some(std::time::Duration::from_secs(15));
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&base, &updated)
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &updated,
            true,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Some(std::time::Duration::from_secs(15)),
            manager
                .get_current_config()
                .basic
                .auto_restart_check_interval
        );

        let mut shorter = updated.clone();
        shorter.basic.auto_restart_check_interval =
            Some(std::time::Duration::from_secs(2));
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &shorter,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Vec::<String>::new(),
            super::left_for_restart(
                manager.get_current_config().as_ref(),
                &shorter
            )
        );
        assert_eq!(
            Some(std::time::Duration::from_secs(2)),
            manager
                .get_current_config()
                .basic
                .auto_restart_check_interval
        );

        let restart_requested =
            super::apply_config_without_restart(manager.clone(), &base, false)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            None,
            manager
                .get_current_config()
                .basic
                .auto_restart_check_interval
        );
    }

    #[tokio::test]
    async fn test_auto_restart_service_reloads_interval_live() {
        use pingap_config::MissingReference;
        use pingora::services::background::BackgroundService;
        use std::sync::Arc;
        use std::time::Duration;

        static SERVICE_LOG_HANDLE: std::sync::LazyLock<
            pingap_logger::LoggerReloadHandle,
        > = std::sync::LazyLock::new(|| {
            pingap_logger::logger_try_init(pingap_logger::LoggerParams {
                log: String::new(),
                level: "error".to_string(),
                capacity: 0,
                json: false,
            })
            .unwrap()
            .0
        });

        let _test_guard = lock_apply_config_test_state().await;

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

        // Next reload updates error_template and slows the check interval to 1s.
        std::fs::write(
            &conf_path,
            "[basic]\nlog_level = \"error\"\nerror_template = \"v2\"\nauto_restart_check_interval = \"1s\"\n",
        )
        .unwrap();

        let service = super::new_auto_restart_service(
            manager.clone(),
            SERVICE_LOG_HANDLE.clone(),
            Duration::from_millis(100),
            true,
        );
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move {
            service.start(shutdown_rx).await;
        });

        // Tick 0 runs on the 100ms fallback interval and picks up v2 + 1s.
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

        // Write v3; because the active period is now 1s, 250ms is too early.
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

        // Within ~1s of the rescheduled period, tick 1 picks up v3.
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

    #[test]
    fn test_merge_certificates_ignores_remark_on_acme() {
        let cert_with = |remark: Option<&str>, pem: &str| CertificateConf {
            domains: Some("example.com".to_string()),
            tls_cert: Some(pem.to_string()),
            tls_key: Some(pem.to_string()),
            acme: Some("lets_encrypt".to_string()),
            remark: remark.map(str::to_string),
            ..Default::default()
        };
        let current =
            HashMap::from([("site".to_string(), cert_with(None, "running"))]);
        let new = HashMap::from([(
            "site".to_string(),
            cert_with(Some("xxxx"), "as stored"),
        )]);

        for here in [NO_LISTENER, HERE] {
            let changes = merge_certificates(&current, &new, here);
            assert_eq!(Vec::<String>::new(), changes.left);
            assert_eq!(Vec::<String>::new(), changes.handed);
            assert_eq!(false, changes.changed);
            assert_eq!(true, changes.kept.contains("site"));
            assert_eq!(Some("xxxx".to_string()), changes.merged["site"].remark);
            assert_eq!(
                Some("running".to_string()),
                changes.merged["site"].tls_cert
            );
            assert_eq!(
                Some("running".to_string()),
                changes.merged["site"].tls_key
            );
        }
    }

    #[tokio::test]
    async fn test_apply_config_hot_reloads_server_and_acme_certificate_remark()
    {
        let _test_guard = lock_apply_config_test_state().await;
        super::set_acme_here(true, false);

        let (cert_1, key_1) = self_signed_pem("example.com");
        let mut base = test_pingap_config(
            r#"
[basic]
log_level = "info"

[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
upstream = "api"
path = "/api"

[servers.web]
addr = "127.0.0.1:18181"
locations = ["api"]
"#,
        );
        base.certificates.insert(
            "acme".to_string(),
            CertificateConf {
                domains: Some("example.com".to_string()),
                acme: Some("lets_encrypt".to_string()),
                tls_cert: Some(cert_1.clone()),
                tls_key: Some(key_1.clone()),
                ..Default::default()
            },
        );
        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());

        // 1. Adding remark to [servers.*] hot-reloads cleanly without restart.
        let mut with_server_remark = base.clone();
        if let Some(web) = with_server_remark.servers.get_mut("web") {
            web.remark = Some("xxxx".to_string());
        }
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&base, &with_server_remark)
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &with_server_remark,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Some("xxxx".to_string()),
            manager.get_current_config().servers["web"].remark
        );

        // 2. Adding/changing certificate.remark on an ACME HTTP-01 cert (with
        //    http_listener = false and orders = true) does not request a restart.
        for note in ["cert-remark-1", "cert-remark-2"] {
            let current_before = manager.get_current_config();
            let mut next = current_before.as_ref().clone();
            if let Some(cert) = next.certificates.get_mut("acme") {
                cert.remark = Some(note.to_string());
            }
            assert_eq!(
                Vec::<String>::new(),
                super::preview_left_for_restart(current_before.as_ref(), &next)
            );
            let restart_requested = super::apply_config_without_restart(
                manager.clone(),
                &next,
                false,
            )
            .await
            .unwrap();
            assert_eq!(false, restart_requested);
            let updated = manager.get_current_config();
            assert_eq!(
                Some(note.to_string()),
                updated.certificates["acme"].remark
            );
            assert_eq!(
                Some(cert_1.clone()),
                updated.certificates["acme"].tls_cert
            );
            assert_eq!(
                Some(key_1.clone()),
                updated.certificates["acme"].tls_key
            );
        }
    }

    #[tokio::test]
    async fn test_apply_config_hot_reloads_server_and_stream_client_auth() {
        let _test_guard = lock_apply_config_test_state().await;

        let dir = tempfile::tempdir().unwrap();
        let (ca_pem, _) = self_signed_pem("ca.test");
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, &ca_pem).unwrap();

        let base = test_pingap_config(&format!(
            r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
upstream = "api"
path = "/api"

[servers.web]
addr = "127.0.0.1:18281"
locations = ["api"]
global_certificates = true
tls_client_ca = "{}"
tls_client_auth = "require"

[servers.plain]
addr = "127.0.0.1:18282"
locations = ["api"]

[streams.tls]
addr = "127.0.0.1:19281"
upstream = "api"
global_certificates = true
tls_client_ca = "{}"
tls_client_auth = "require"
"#,
            ca_path.display(),
            ca_path.display()
        ));
        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());

        // 1. Changing tls_client_auth / tls_client_ca on global_certificates = true server+stream hot-reloads cleanly.
        let (ca2_pem, _) = self_signed_pem("ca2.test");
        let ca2_path = dir.path().join("ca2.pem");
        std::fs::write(&ca2_path, &ca2_pem).unwrap();
        let mut next = base.clone();
        if let Some(web) = next.servers.get_mut("web") {
            web.tls_client_ca = Some(ca2_path.to_string_lossy().into_owned());
            web.tls_client_auth = Some("optional".to_string());
        }
        if let Some(tls_stream) = next.streams.get_mut("tls") {
            tls_stream.tls_client_ca =
                Some(ca2_path.to_string_lossy().into_owned());
            tls_stream.tls_client_auth = Some("optional".to_string());
        }
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&base, &next)
        );
        let restart_requested =
            super::apply_config_without_restart(manager.clone(), &next, false)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        let updated = manager.get_current_config();
        assert_eq!(
            Some("optional".to_string()),
            updated.servers["web"].tls_client_auth
        );
        assert_eq!(
            Some("optional".to_string()),
            updated.streams["tls"].tls_client_auth
        );

        // 2. Enabling global_certificates from false -> true still requires restart.
        let mut flip_tls = updated.as_ref().clone();
        if let Some(plain) = flip_tls.servers.get_mut("plain") {
            plain.global_certificates = Some(true);
            plain.tls_client_ca = Some(ca_path.to_string_lossy().into_owned());
        }
        let left = super::preview_left_for_restart(&updated, &flip_tls);
        assert_eq!(false, left.is_empty());

        // 3. Invalid tls_client_ca fails per-server runtime validation and
        // rolls back `web` fields without disturbing the running config.
        let mut bad = updated.as_ref().clone();
        if let Some(web) = bad.servers.get_mut("web") {
            web.tls_client_ca =
                Some(dir.path().join("missing.pem").to_string_lossy().into());
        }
        let _ =
            super::apply_config_without_restart(manager.clone(), &bad, false)
                .await
                .unwrap();
        assert_eq!(
            Some(ca2_path.to_string_lossy().into_owned()),
            manager.get_current_config().servers["web"].tls_client_ca
        );
    }

    #[cfg(feature = "tracing")]
    #[tokio::test]
    async fn test_apply_config_hot_reloads_otlp_exporter() {
        let _test_guard = lock_apply_config_test_state().await;

        let base = test_pingap_config(
            r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
upstream = "api"
path = "/api"

[servers.web]
addr = "127.0.0.1:18381"
locations = ["api"]
"#,
        );
        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());

        let mut with_otel = base.clone();
        with_otel.servers.get_mut("web").unwrap().otlp_exporter = Some(
            "http://127.0.0.1:4318?protocol=http&sampler=always_on".to_string(),
        );
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&base, &with_otel)
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &with_otel,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            with_otel.servers["web"].otlp_exporter,
            manager.get_current_config().servers["web"].otlp_exporter
        );

        let mut invalid = with_otel.clone();
        invalid.servers.get_mut("web").unwrap().otlp_exporter =
            Some("http://127.0.0.1:4317?sampler=bogus".to_string());
        assert_eq!(
            true,
            super::apply_config_without_restart(
                manager.clone(),
                &invalid,
                false
            )
            .await
            .is_err()
        );
        assert_eq!(
            with_otel.servers["web"].otlp_exporter,
            manager.get_current_config().servers["web"].otlp_exporter
        );

        let mut cleared = with_otel.clone();
        cleared.servers.get_mut("web").unwrap().otlp_exporter = None;
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&with_otel, &cleared)
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &cleared,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            None,
            manager.get_current_config().servers["web"].otlp_exporter
        );
    }

    #[test]
    fn test_merge_hot_reload_streams_skips_protocol_change() {
        let udp_stream = pingap_config::StreamConf {
            addr: "127.0.0.1:5353".to_string(),
            protocol: Some("udp".to_string()),
            upstream: Some("dns_up".to_string()),
            udp_responses: Some(1),
            ..Default::default()
        };
        let mut hot_streams =
            HashMap::from([("s".to_string(), udp_stream.clone())]);
        let new_streams = HashMap::from([(
            "s".to_string(),
            pingap_config::StreamConf {
                addr: "127.0.0.1:5353".to_string(),
                protocol: Some("tcp".to_string()),
                upstream: Some("tcp_up".to_string()),
                send_proxy_protocol: Some("v1".to_string()),
                ..Default::default()
            },
        )]);

        let changed =
            super::merge_hot_reload_streams(&mut hot_streams, &new_streams);
        assert_eq!(false, changed);
        assert_eq!(udp_stream, hot_streams["s"]);

        let next_udp = HashMap::from([(
            "s".to_string(),
            pingap_config::StreamConf {
                fallback_upstream: Some("dns_backup".to_string()),
                ..udp_stream
            },
        )]);
        assert_eq!(
            true,
            super::merge_hot_reload_streams(&mut hot_streams, &next_udp)
        );
        assert_eq!(
            Some("dns_backup".to_string()),
            hot_streams["s"].fallback_upstream
        );
    }

    struct AutoRestartMtlsCa {
        ca_pem: String,
        #[cfg(feature = "tls-rustls")]
        ca_der: Vec<u8>,
        ca_key_pem: String,
        crl_ok_pem: String,
        crl_revoked_pem: String,
        #[cfg(feature = "openssl")]
        client_cert_pem: String,
        #[cfg(feature = "tls-rustls")]
        client_cert_der: Vec<u8>,
        #[cfg(feature = "openssl")]
        client_key_pem: String,
        #[cfg(feature = "tls-rustls")]
        client_key_der: Vec<u8>,
    }

    fn build_auto_restart_mtls_ca(
        ca_cn: &str,
        client_serial: u64,
    ) -> AutoRestartMtlsCa {
        use pingap_certificate::rcgen;

        let mut ca_params =
            rcgen::CertificateParams::new(vec![ca_cn.to_string()]).unwrap();
        ca_params.is_ca =
            rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();
        #[cfg(feature = "tls-rustls")]
        let ca_der = ca_cert.der().to_vec();
        let ca_key_pem = ca_key.serialize_pem();
        let issuer = rcgen::Issuer::from_ca_cert_pem(&ca_pem, &ca_key).unwrap();

        let mut client_params = rcgen::CertificateParams::new(vec![format!(
            "client-{client_serial}"
        )])
        .unwrap();
        client_params.serial_number =
            Some(rcgen::SerialNumber::from(client_serial));
        client_params.extended_key_usages =
            vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, format!("client-{client_serial}"));
        client_params.distinguished_name = dn;
        let client_key = rcgen::KeyPair::generate().unwrap();
        let client_cert =
            client_params.signed_by(&client_key, &issuer).unwrap();

        let t1 = rcgen::date_time_ymd(2025, 1, 1);
        let t2 = rcgen::date_time_ymd(2035, 1, 1);
        let crl_ok = rcgen::CertificateRevocationListParams {
            this_update: t1,
            next_update: t2,
            crl_number: rcgen::SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: vec![],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&issuer)
        .unwrap();
        let crl_revoked = rcgen::CertificateRevocationListParams {
            this_update: t1,
            next_update: t2,
            crl_number: rcgen::SerialNumber::from(2u64),
            issuing_distribution_point: None,
            revoked_certs: vec![rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from(client_serial),
                revocation_time: t1,
                reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                invalidity_date: None,
            }],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&issuer)
        .unwrap();

        AutoRestartMtlsCa {
            ca_pem,
            #[cfg(feature = "tls-rustls")]
            ca_der,
            ca_key_pem,
            crl_ok_pem: crl_ok.pem().unwrap(),
            crl_revoked_pem: crl_revoked.pem().unwrap(),
            #[cfg(feature = "openssl")]
            client_cert_pem: client_cert.pem(),
            #[cfg(feature = "tls-rustls")]
            client_cert_der: client_cert.der().to_vec(),
            #[cfg(feature = "openssl")]
            client_key_pem: client_key.serialize_pem(),
            #[cfg(feature = "tls-rustls")]
            client_key_der: client_key.serialize_der(),
        }
    }

    fn sign_server_leaf(
        ca_pem: &str,
        ca_key_pem: &str,
        domain: &str,
        serial: u64,
    ) -> (String, String) {
        use pingap_certificate::rcgen;
        let ca_key = rcgen::KeyPair::from_pem(ca_key_pem).unwrap();
        let issuer = rcgen::Issuer::from_ca_cert_pem(ca_pem, &ca_key).unwrap();
        let mut params =
            rcgen::CertificateParams::new(vec![domain.to_string()]).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from(serial));
        params.extended_key_usages =
            vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    #[cfg(feature = "openssl")]
    #[tokio::test]
    async fn test_apply_config_per_sni_client_auth_and_dual_cert_rejection() {
        use pingap_certificate::rcgen;

        let _test_guard = lock_apply_config_test_state().await;
        try_update_certificates_except(&HashMap::new(), |_| false);

        let dir = tempfile::tempdir().unwrap();
        let ca_a = build_auto_restart_mtls_ca("CA A", 1);
        let ca_b = build_auto_restart_mtls_ca("CA B", 2);
        let ca_a_path = dir.path().join("ca_a.pem");
        let ca_b_path = dir.path().join("ca_b.pem");
        std::fs::write(&ca_a_path, &ca_a.ca_pem).unwrap();
        std::fs::write(&ca_b_path, &ca_b.ca_pem).unwrap();

        let (ec_pem, ec_key) = self_signed_pem("sni.example.com");
        let rsa_key = rcgen::KeyPair::generate_rsa_for(
            &rcgen::PKCS_RSA_SHA256,
            rcgen::RsaKeySize::_2048,
        )
        .unwrap();
        let rsa_cert =
            rcgen::CertificateParams::new(vec!["sni.example.com".to_string()])
                .unwrap()
                .self_signed(&rsa_key)
                .unwrap();
        let rsa_pem = rsa_cert.pem();
        let rsa_key_pem = rsa_key.serialize_pem();

        let ec_pem_path = dir.path().join("ec.pem");
        let ec_key_path = dir.path().join("ec.key");
        let rsa_pem_path = dir.path().join("rsa.pem");
        let rsa_key_path = dir.path().join("rsa.key");
        std::fs::write(&ec_pem_path, &ec_pem).unwrap();
        std::fs::write(&ec_key_path, &ec_key).unwrap();
        std::fs::write(&rsa_pem_path, &rsa_pem).unwrap();
        std::fs::write(&rsa_key_path, &rsa_key_pem).unwrap();

        let initial = test_pingap_config(
            r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
upstream = "api"
path = "/api"

[servers.web]
addr = "127.0.0.1:18391"
locations = ["api"]
global_certificates = true
"#,
        );
        let base = test_pingap_config(&format!(
            r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
upstream = "api"
path = "/api"

[certificates.leaf_ec]
domains = "sni.example.com"
tls_cert = "{}"
tls_key = "{}"

[servers.web]
addr = "127.0.0.1:18391"
locations = ["api"]
global_certificates = true
"#,
            ec_pem_path.display(),
            ec_key_path.display()
        ));

        let cert_provider = crate::certificates::new_certificate_provider();
        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(initial);

        // 1. Load plain certificate -> has_client_auth_overrides() == false.
        let restart_requested =
            super::apply_config_without_restart(manager.clone(), &base, false)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(false, cert_provider.has_client_auth_overrides());

        // 2. Add per-SNI tls_client_ca/tls_client_auth = "require" -> flips true.
        let mut with_sni_auth = base.clone();
        if let Some(cert) = with_sni_auth.certificates.get_mut("leaf_ec") {
            cert.tls_client_ca = Some(ca_a_path.to_string_lossy().into_owned());
            cert.tls_client_auth = Some("require".to_string());
        }
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&base, &with_sni_auth)
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &with_sni_auth,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(true, cert_provider.has_client_auth_overrides());

        // 3. Dual-certificate conflicting per-SNI client auth overrides fail validation
        //    before modifying live state.
        let mut conflicting = with_sni_auth.clone();
        conflicting.certificates.insert(
            "leaf_rsa".to_string(),
            CertificateConf {
                domains: Some("sni.example.com".to_string()),
                tls_cert: Some(rsa_pem_path.to_string_lossy().into_owned()),
                tls_key: Some(rsa_key_path.to_string_lossy().into_owned()),
                tls_client_ca: Some(ca_b_path.to_string_lossy().into_owned()),
                tls_client_auth: Some("require".to_string()),
                ..Default::default()
            },
        );
        let err = super::apply_config_without_restart(
            manager.clone(),
            &conflicting,
            false,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("sni.example.com") || err.contains("client_auth"),
            "unexpected dual cert conflict error: {err}"
        );
        assert_eq!(true, cert_provider.has_client_auth_overrides());
        assert_eq!(
            false,
            manager
                .get_current_config()
                .certificates
                .contains_key("leaf_rsa")
        );

        // 4. Removing per-SNI client auth overrides flips flag back to false.
        let restart_requested =
            super::apply_config_without_restart(manager.clone(), &base, false)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(false, cert_provider.has_client_auth_overrides());
    }

    #[tokio::test]
    async fn test_reload_changed_certificate_and_listener_tls_files() {
        use pingap_config::Hashable;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        #[derive(Debug, PartialEq, Eq)]
        enum ProbeOutcome {
            NotReady,
            Accepted,
            Rejected,
        }

        async fn probe_mtls_with_roots(
            addr: std::net::SocketAddr,
            trusted_ca_ders: &[Vec<u8>],
            client: &AutoRestartMtlsCa,
            req: &'static [u8],
            expected_prefix: &'static [u8],
        ) -> ProbeOutcome {
            #[cfg(feature = "openssl")]
            {
                use pingora::tls::pkey::PKey;
                use pingora::tls::ssl::{
                    SslConnector, SslMethod, SslVerifyMode,
                };
                use pingora::tls::x509::X509;
                use std::io::{ErrorKind, Read, Write};

                let _ = trusted_ca_ders;
                let cert_pem = client.client_cert_pem.clone();
                let key_pem = client.client_key_pem.clone();
                tokio::task::spawn_blocking(move || {
                    let tcp = match std::net::TcpStream::connect_timeout(
                        &addr,
                        Duration::from_secs(1),
                    ) {
                        Ok(s) => s,
                        Err(err)
                            if err.kind() == ErrorKind::ConnectionRefused =>
                        {
                            return ProbeOutcome::NotReady;
                        },
                        Err(_) => return ProbeOutcome::Rejected,
                    };
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));

                    let mut builder =
                        SslConnector::builder(SslMethod::tls()).unwrap();
                    builder.set_verify(SslVerifyMode::NONE);
                    let cert = X509::from_pem(cert_pem.as_bytes()).unwrap();
                    let key =
                        PKey::private_key_from_pem(key_pem.as_bytes()).unwrap();
                    builder.set_certificate(&cert).unwrap();
                    builder.set_private_key(&key).unwrap();
                    let ssl = builder
                        .build()
                        .configure()
                        .unwrap()
                        .into_ssl("reload.example.com")
                        .unwrap();
                    let Ok(mut tls) = ssl.connect(tcp) else {
                        return ProbeOutcome::Rejected;
                    };
                    if tls.write_all(req).is_err() || tls.flush().is_err() {
                        return ProbeOutcome::Rejected;
                    }
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 256];
                    loop {
                        match tls.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                buf.extend_from_slice(&chunk[..n]);
                                if buf.starts_with(expected_prefix) {
                                    return ProbeOutcome::Accepted;
                                }
                            },
                        }
                    }
                    ProbeOutcome::Rejected
                })
                .await
                .unwrap()
            }
            #[cfg(feature = "tls-rustls")]
            {
                use pingora::tls::{
                    CertificateDer, ClientConfig, PrivateKeyDer, RootCertStore,
                    ServerName, TlsConnector,
                };
                use std::io::ErrorKind;

                let tcp = match tokio::net::TcpStream::connect(addr).await {
                    Ok(s) => s,
                    Err(err) if err.kind() == ErrorKind::ConnectionRefused => {
                        return ProbeOutcome::NotReady;
                    },
                    Err(_) => return ProbeOutcome::Rejected,
                };
                let mut roots = RootCertStore::empty();
                for der in trusted_ca_ders {
                    roots.add(CertificateDer::from(der.clone())).unwrap();
                }
                let client_certs =
                    vec![CertificateDer::from(client.client_cert_der.clone())];
                let client_key =
                    PrivateKeyDer::try_from(client.client_key_der.clone())
                        .unwrap();
                let cfg = Arc::new(
                    ClientConfig::builder_with_provider(
                        pingap_certificate::default_crypto_provider(),
                    )
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_client_auth_cert(client_certs, client_key)
                    .unwrap(),
                );
                let connector = TlsConnector::from(cfg);
                let server_name =
                    ServerName::try_from("reload.example.com").unwrap();
                let Ok(mut tls) = connector.connect(server_name, tcp).await
                else {
                    return ProbeOutcome::Rejected;
                };
                if tls.write_all(req).await.is_err()
                    || tls.flush().await.is_err()
                {
                    return ProbeOutcome::Rejected;
                }
                let mut buf = Vec::new();
                let mut chunk = [0u8; 256];
                for _ in 0..8 {
                    match tokio::time::timeout(
                        Duration::from_secs(2),
                        tls.read(&mut chunk),
                    )
                    .await
                    {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(n)) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.starts_with(expected_prefix) {
                                return ProbeOutcome::Accepted;
                            }
                        },
                    }
                }
                ProbeOutcome::Rejected
            }
        }

        async fn wait_probe(
            addr: std::net::SocketAddr,
            trusted_ca_ders: &[Vec<u8>],
            client: &AutoRestartMtlsCa,
            req: &'static [u8],
            expected_prefix: &'static [u8],
        ) -> bool {
            for _ in 0..100 {
                match probe_mtls_with_roots(
                    addr,
                    trusted_ca_ders,
                    client,
                    req,
                    expected_prefix,
                )
                .await
                {
                    ProbeOutcome::NotReady => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    },
                    ProbeOutcome::Accepted => return true,
                    ProbeOutcome::Rejected => return false,
                }
            }
            false
        }

        struct CleanupServices {
            stop_http: tokio::sync::watch::Sender<bool>,
            stop_stream: tokio::sync::watch::Sender<bool>,
            http_up: tokio::task::JoinHandle<()>,
            stream_up: tokio::task::JoinHandle<()>,
        }
        impl Drop for CleanupServices {
            fn drop(&mut self) {
                let _ = self.stop_http.send(true);
                let _ = self.stop_stream.send(true);
                self.http_up.abort();
                self.stream_up.abort();
            }
        }

        let _test_guard = lock_apply_config_test_state().await;
        pingap_certificate::install_default_crypto_provider();
        try_update_certificates_except(&HashMap::new(), |_| false);

        let dir = tempfile::tempdir().unwrap();
        let ca1 = build_auto_restart_mtls_ca("Listener CA 1", 1001);
        let ca2 = build_auto_restart_mtls_ca("Listener CA 2", 2001);
        let (leaf1_pem, leaf1_key) = sign_server_leaf(
            &ca1.ca_pem,
            &ca1.ca_key_pem,
            "reload.example.com",
            3001,
        );
        let (leaf2_pem, leaf2_key) = sign_server_leaf(
            &ca1.ca_pem,
            &ca1.ca_key_pem,
            "reload.example.com",
            3002,
        );
        #[cfg(feature = "tls-rustls")]
        let trusted_ca_ders = vec![ca1.ca_der.clone(), ca2.ca_der.clone()];
        #[cfg(feature = "openssl")]
        let trusted_ca_ders: Vec<Vec<u8>> = Vec::new();

        let ca_path = dir.path().join("ca.pem");
        let crl_path = dir.path().join("crl.pem");
        let leaf_cert_path = dir.path().join("leaf.pem");
        let leaf_key_path = dir.path().join("leaf.key");
        std::fs::write(&ca_path, &ca1.ca_pem).unwrap();
        std::fs::write(&crl_path, &ca1.crl_ok_pem).unwrap();
        std::fs::write(&leaf_cert_path, &leaf1_pem).unwrap();
        std::fs::write(&leaf_key_path, &leaf1_key).unwrap();

        let http_up_listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_up_addr = http_up_listener.local_addr().unwrap();
        let http_up = tokio::spawn(async move {
            while let Ok((mut sock, _)) = http_up_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    while let Ok(n) = sock.read(&mut chunk).await {
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let stream_up_listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream_up_addr = stream_up_listener.local_addr().unwrap();
        let stream_up = tokio::spawn(async move {
            while let Ok((mut sock, _)) = stream_up_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock.write_all(b"PONG\n").await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let web_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let web_addr = web_probe.local_addr().unwrap();
        let stream_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream_addr = stream_probe.local_addr().unwrap();
        drop((web_probe, stream_probe));

        let suffix = nanoid::nanoid!(6);
        let web_name = format!("web-rl-{suffix}");
        let stream_name = format!("stream-rl-{suffix}");
        let cfg = test_pingap_config(&format!(
            r#"
[upstreams.http_be]
addrs = ["{http_up_addr}"]

[upstreams.tcp_be]
addrs = ["{stream_up_addr}"]

[locations.root]
upstream = "http_be"
path = "/"

[certificates.leaf]
domains = "reload.example.com"
tls_cert = "{}"
tls_key = "{}"
is_default = true

[servers.{web_name}]
addr = "{web_addr}"
locations = ["root"]
global_certificates = true
tls_client_ca = "{}"
tls_client_crl = "{}"
tls_client_auth = "require"

[streams.{stream_name}]
addr = "{stream_addr}"
upstream = "tcp_be"
global_certificates = true
tls_client_ca = "{}"
tls_client_crl = "{}"
tls_client_auth = "require"
"#,
            leaf_cert_path.display(),
            leaf_key_path.display(),
            ca_path.display(),
            crl_path.display(),
            ca_path.display(),
            crl_path.display(),
        ));

        let leaf1_hash = cfg.certificates["leaf"].hash_key();
        try_update_certificates_except(&cfg.certificates, |_| false);
        let _ = try_update_upstreams(&cfg.upstreams, None).await;
        let _ = try_init_locations(&cfg.locations);
        let _ = try_init_server_locations(&cfg.servers, &cfg.locations);
        let _ = try_init_streams(&cfg.streams);

        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(cfg.clone());

        let pingora_conf =
            Arc::new(pingora::server::configuration::ServerConf::default());
        let sconf = pingap_proxy::parse_from_conf(cfg.clone())
            .into_iter()
            .find(|s| s.name == web_name)
            .unwrap();
        let mut http_services = pingap_proxy::Server::new(
            &sconf,
            pingap_proxy::AppContext {
                logger: None,
                config_manager: manager.clone(),
                server_locations_provider:
                    crate::server_locations::new_server_locations_provider(),
                location_provider: crate::locations::new_location_provider(),
                upstream_provider: crate::upstreams::new_upstream_provider(),
                plugin_provider: plugin::new_plugin_provider(),
                certificate_provider:
                    crate::certificates::new_certificate_provider(),
            },
        )
        .unwrap()
        .run(pingora_conf.clone())
        .unwrap();

        let mut stream_svc = pingap_proxy::StreamServer::new(
            stream_name.clone(),
            cfg.streams[&stream_name].clone(),
            pingap_proxy::StreamContext {
                stream_provider: crate::streams::new_stream_provider(),
                upstream_provider: crate::upstreams::new_upstream_provider(),
                certificate_provider:
                    crate::certificates::new_certificate_provider(),
                server_conf: pingora_conf,
                logger: None,
            },
        )
        .unwrap()
        .build_service()
        .unwrap();

        let (stop_http, stop_rx_http) = tokio::sync::watch::channel(false);
        let (stop_stream, stop_rx_stream) = tokio::sync::watch::channel(false);
        let _cleanup = CleanupServices {
            stop_http,
            stop_stream,
            http_up,
            stream_up,
        };

        let http_task = tokio::spawn(async move {
            let (tx, _rx) = tokio::sync::watch::channel(false);
            let notifier = pingora::services::ServiceReadyNotifier::new(tx);
            #[cfg(unix)]
            http_services
                .lb
                .start_service(None, stop_rx_http, 1, notifier)
                .await;
            #[cfg(not(unix))]
            http_services
                .lb
                .start_service(stop_rx_http, 1, notifier)
                .await;
        });
        let stream_task = tokio::spawn(async move {
            let (tx, _rx) = tokio::sync::watch::channel(false);
            let notifier = pingora::services::ServiceReadyNotifier::new(tx);
            #[cfg(unix)]
            stream_svc
                .start_service(None, stop_rx_stream, 1, notifier)
                .await;
            #[cfg(not(unix))]
            stream_svc.start_service(stop_rx_stream, 1, notifier).await;
        });

        let http_req =
            b"GET / HTTP/1.1\r\nHost: reload.example.com\r\nConnection: close\r\n\r\n";
        let stream_req = b"ping\n";

        // 1. Initial CA 1 + empty CRL: client 1 accepted on both HTTP and stream, client 2 rejected.
        assert_eq!(
            true,
            wait_probe(
                web_addr,
                &trusted_ca_ders,
                &ca1,
                http_req,
                b"HTTP/1.1 200 OK"
            )
            .await
        );
        assert_eq!(
            true,
            wait_probe(
                stream_addr,
                &trusted_ca_ders,
                &ca1,
                stream_req,
                b"PONG"
            )
            .await
        );
        assert_eq!(
            false,
            wait_probe(
                web_addr,
                &trusted_ca_ders,
                &ca2,
                http_req,
                b"HTTP/1.1 200 OK"
            )
            .await
        );
        assert_eq!(
            false,
            wait_probe(
                stream_addr,
                &trusted_ca_ders,
                &ca2,
                stream_req,
                b"PONG"
            )
            .await
        );

        // 2. Corrupt CRL PEM + corrupt server cert PEM on disk -> active verifiers & cert preserved.
        std::fs::write(&crl_path, "-----BEGIN X509 CRL-----\nbad\n").unwrap();
        std::fs::write(&leaf_cert_path, "-----BEGIN CERTIFICATE-----\nbad\n")
            .unwrap();
        super::reload_changed_certificate_files(&manager).await;
        super::reload_changed_listener_tls_files(&manager).await;

        let cert_provider = crate::certificates::new_certificate_provider();
        assert_eq!(
            Some(leaf1_hash.clone()),
            cert_provider
                .get("reload.example.com")
                .map(|c| c.hash_key.clone())
        );
        assert_eq!(
            true,
            wait_probe(
                web_addr,
                &trusted_ca_ders,
                &ca1,
                http_req,
                b"HTTP/1.1 200 OK"
            )
            .await
        );
        assert_eq!(
            true,
            wait_probe(
                stream_addr,
                &trusted_ca_ders,
                &ca1,
                stream_req,
                b"PONG"
            )
            .await
        );

        // 3. Rotate CRL to revoke client 1 AND rotate leaf cert/key to leaf 2.
        std::fs::write(&crl_path, &ca1.crl_revoked_pem).unwrap();
        std::fs::write(&leaf_cert_path, &leaf2_pem).unwrap();
        std::fs::write(&leaf_key_path, &leaf2_key).unwrap();
        let leaf2_hash = cfg.certificates["leaf"].hash_key();
        assert_ne!(leaf1_hash, leaf2_hash);

        super::reload_changed_certificate_files(&manager).await;
        super::reload_changed_listener_tls_files(&manager).await;

        assert_eq!(
            Some(leaf2_hash),
            cert_provider
                .get("reload.example.com")
                .map(|c| c.hash_key.clone())
        );
        assert_eq!(
            false,
            wait_probe(
                web_addr,
                &trusted_ca_ders,
                &ca1,
                http_req,
                b"HTTP/1.1 200 OK"
            )
            .await
        );
        assert_eq!(
            false,
            wait_probe(
                stream_addr,
                &trusted_ca_ders,
                &ca1,
                stream_req,
                b"PONG"
            )
            .await
        );

        // 4. Rotate CA to CA 2 + empty CRL 2 -> client 2 accepted on both, client 1 stays rejected.
        std::fs::write(&ca_path, &ca2.ca_pem).unwrap();
        std::fs::write(&crl_path, &ca2.crl_ok_pem).unwrap();
        super::reload_changed_listener_tls_files(&manager).await;

        assert_eq!(
            true,
            wait_probe(
                web_addr,
                &trusted_ca_ders,
                &ca2,
                http_req,
                b"HTTP/1.1 200 OK"
            )
            .await
        );
        assert_eq!(
            true,
            wait_probe(
                stream_addr,
                &trusted_ca_ders,
                &ca2,
                stream_req,
                b"PONG"
            )
            .await
        );
        assert_eq!(
            false,
            wait_probe(
                web_addr,
                &trusted_ca_ders,
                &ca1,
                http_req,
                b"HTTP/1.1 200 OK"
            )
            .await
        );

        drop(_cleanup);
        let _ = tokio::time::timeout(Duration::from_secs(2), http_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), stream_task).await;
    }

    #[tokio::test]
    async fn test_apply_config_v017_udp_streams_locations_upstreams_plugins_and_dry_run_isolation()
     {
        struct PluginCleanup;
        impl Drop for PluginCleanup {
            fn drop(&mut self) {
                let empty_plugins = HashMap::new();
                let _ = plugin::try_init_plugins(&empty_plugins);
                plugin::remove_unconfigured_plugins(&empty_plugins);
                let _ = try_init_streams(&HashMap::new());
                let _ = try_init_locations(&HashMap::new());
                let _ =
                    try_init_server_locations(&HashMap::new(), &HashMap::new());
            }
        }

        let _test_guard = lock_apply_config_test_state().await;
        let _quota_lock = GLOBAL_CLUSTER_QUOTA_TEST_LOCK.lock().await;
        let _plugin_cleanup = PluginCleanup;

        let empty = HashMap::new();
        let _ = plugin::try_init_plugins(&empty);
        plugin::remove_unconfigured_plugins(&empty);
        tokio::time::sleep(Duration::from_millis(60)).await;
        let _ = pingap_core::global_cluster_quota_registry()
            .drain_due("v017-pre-clean", 2_000);

        let base = test_pingap_config(
            r#"
[upstreams.udp_a]
addrs = ["127.0.0.1:9101"]
health_check = "udp://127.0.0.1:9101?send=PING&expect=PONG"

[upstreams.udp_b]
addrs = ["127.0.0.1:9102"]
health_check = "none"

[upstreams.http_api]
addrs = ["127.0.0.1:9103"]
health_check = "none"
backend_slow_threshold = "500ms"
h2_ping_interval = "15s"

[locations.api]
upstream = "http_api"
path = "/v1"
match_methods = ["GET", "HEAD"]

[streams.udp_svc]
addr = "127.0.0.1:19510"
protocol = "udp"
upstream = "udp_a"
udp_responses = 1

[servers.web]
addr = "127.0.0.1:18510"
locations = ["api"]
"#,
        );
        let _ = try_update_upstreams(&base.upstreams, None).await;
        let _ = try_init_locations(&base.locations);
        let _ = try_init_server_locations(&base.servers, &base.locations);
        let _ = try_init_streams(&base.streams);

        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());
        let stream_provider = crate::streams::new_stream_provider();

        // 1. Hot reload UDP stream (`udp_responses` + `upstream`): no restart needed.
        let mut hot_udp = base.clone();
        if let Some(udp_svc) = hot_udp.streams.get_mut("udp_svc") {
            udp_svc.udp_responses = Some(3);
            udp_svc.upstream = Some("udp_b".to_string());
        }
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&base, &hot_udp)
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &hot_udp,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Vec::<String>::new(),
            super::left_for_restart(
                manager.get_current_config().as_ref(),
                &hot_udp,
            )
        );
        let live_udp = stream_provider.get("udp_svc").unwrap();
        assert_eq!(true, live_udp.is_udp);
        assert_eq!(Some(3), live_udp.udp_responses);
        assert_eq!(Some("udp_b"), live_udp.default_upstream.as_deref());

        // 2. `send_proxy_protocol = "v1"` on UDP stream fails validation before mutating runtime.
        let mut invalid_pp = hot_udp.clone();
        if let Some(udp_svc) = invalid_pp.streams.get_mut("udp_svc") {
            udp_svc.send_proxy_protocol = Some("v1".to_string());
        }
        assert_eq!(
            true,
            super::apply_config_without_restart(
                manager.clone(),
                &invalid_pp,
                false,
            )
            .await
            .is_err()
        );
        let still_udp = stream_provider.get("udp_svc").unwrap();
        assert_eq!(true, still_udp.is_udp);
        assert_eq!(Some(3), still_udp.udp_responses);
        assert_eq!(
            None,
            manager.get_current_config().streams["udp_svc"].send_proxy_protocol
        );

        // 3. Flipping `protocol = "tcp"` in restart mode requests restart without replacing UDP runtime.
        let mut flip_tcp = hot_udp.clone();
        if let Some(udp_svc) = flip_tcp.streams.get_mut("udp_svc") {
            udp_svc.protocol = Some("tcp".to_string());
            udp_svc.udp_responses = None;
        }
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &flip_tcp,
            false,
        )
        .await
        .unwrap();
        assert_eq!(true, restart_requested);
        let left = super::left_for_restart(
            manager.get_current_config().as_ref(),
            &flip_tcp,
        )
        .join("\n");
        assert_eq!(true, left.contains("protocol"), "{left}");
        assert_eq!(
            Some("udp"),
            manager.get_current_config().streams["udp_svc"]
                .protocol
                .as_deref()
        );
        assert_eq!(true, stream_provider.get("udp_svc").unwrap().is_udp);

        // 4. v0.17.0 locations (`match_methods`), upstreams (`backend_slow_threshold`,
        //    `h2_ping_interval`, `health_check`), and plugins (`token_quota`,
        //    `credential_pool`, `cache` `slice_size`/`bypass_range`, `limit` `cluster_sync`)
        //    all hot-reload cleanly with empty `left_for_restart`.
        let v017 = test_pingap_config(
            r#"
[upstreams.udp_a]
addrs = ["127.0.0.1:9101"]
health_check = "none"

[upstreams.udp_b]
addrs = ["127.0.0.1:9102"]
health_check = "udp://127.0.0.1:9102?send=PING&expect=PONG"

[upstreams.http_api]
addrs = ["127.0.0.1:9103"]
health_check = "none"
backend_slow_threshold = "250ms"
h2_ping_interval = "30s"

[plugins.v17_tq]
category = "token_quota"
tag = "header"
key = "x-tenant"
max = 1000
interval = "1m"
cluster_sync = true
sync_interval = "100ms"

[plugins.v17_pool]
category = "credential_pool"
credentials = ["sk-1 3", "sk-2 1"]
mode = "round_robin"
target = "header"
header = "Authorization"
prefix = "Bearer "
cooldown = "30s"
cooldown_status_codes = ["429", "503"]

[plugins.v17_cache_slice]
category = "cache"
bypass_range = false
slice_size = "1MB"

[plugins.v17_cache_bypass]
category = "cache"
bypass_range = true

[plugins.v17_limit]
category = "limit"
tag = "ip"
mode = "exact"
max = 100
interval = "1m"
cluster_sync = true
sync_interval = "100ms"

[locations.api]
upstream = "http_api"
path = "/v1"
match_methods = ["GET", "POST"]
plugins = ["v17_tq", "v17_pool", "v17_cache_slice", "v17_cache_bypass", "v17_limit"]

[streams.udp_svc]
addr = "127.0.0.1:19510"
protocol = "udp"
upstream = "udp_b"
udp_responses = 3

[servers.web]
addr = "127.0.0.1:18510"
locations = ["api"]
"#,
        );
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&hot_udp, &v017)
        );
        let restart_requested =
            super::apply_config_without_restart(manager.clone(), &v017, false)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Vec::<String>::new(),
            super::left_for_restart(
                manager.get_current_config().as_ref(),
                &v017,
            )
        );

        // 5. Failing dry-run builds cluster-synced plugins inside `pingap_cache::dry_run`
        //    and MUST NOT leak handles into `global_cluster_quota_registry()`.
        let active_before =
            pingap_core::global_cluster_quota_registry().active_buckets();
        let failing_dry = test_pingap_config(
            r#"
[upstreams.udp_a]
addrs = ["127.0.0.1:9101"]
health_check = "none"

[upstreams.udp_b]
addrs = ["127.0.0.1:9102"]
health_check = "udp://127.0.0.1:9102?send=PING&expect=PONG"

[upstreams.http_api]
addrs = ["127.0.0.1:9103"]
health_check = "none"
backend_slow_threshold = "250ms"
h2_ping_interval = "30s"

[plugins.v17_tq]
category = "token_quota"
tag = "header"
key = "x-tenant"
max = 1000
interval = "1m"
cluster_sync = true
sync_interval = "100ms"

[plugins.v17_limit]
category = "limit"
tag = "ip"
mode = "exact"
max = 100
interval = "1m"
cluster_sync = true
sync_interval = "100ms"

[plugins.dry_leak_limit]
category = "limit"
tag = "ip"
mode = "exact"
max = 50
interval = "1m"
cluster_sync = true
sync_interval = "100ms"

[plugins.dry_leak_tq]
category = "token_quota"
tag = "header"
key = "x-api"
max = 500
interval = "1m"
cluster_sync = true
sync_interval = "100ms"

[locations.api]
upstream = "http_api"
path = "/v1"
match_methods = ["GET", "POST"]
plugins = ["dry_leak_limit", "dry_leak_tq"]

[streams.udp_svc]
addr = "127.0.0.1:19510"
protocol = "udp"
upstream = "udp_b"
udp_responses = 3

[streams.bad_tls]
addr = "127.0.0.1:19599"
upstream = "http_api"
global_certificates = true
tls_client_ca = "/nonexistent/pingap-dry-run-missing-ca.pem"

[servers.web]
addr = "127.0.0.1:18510"
locations = ["api"]
"#,
        );
        assert_eq!(
            true,
            super::apply_config_without_restart(
                manager.clone(),
                &failing_dry,
                false,
            )
            .await
            .is_err()
        );
        let active_after =
            pingap_core::global_cluster_quota_registry().active_buckets();
        assert_eq!(active_before, active_after);
    }

    #[cfg(not(feature = "tracing"))]
    #[test]
    fn test_left_for_restart_ignores_otlp_exporter() {
        let running = test_pingap_config(
            r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
upstream = "api"
path = "/"

[servers.web]
addr = "127.0.0.1:6118"
locations = ["api"]
"#,
        );
        let mut wanted = running.clone();
        wanted.servers.get_mut("web").unwrap().otlp_exporter =
            Some("http://127.0.0.1:4318".to_string());
        assert_eq!(
            Vec::<String>::new(),
            super::left_for_restart(&running, &wanted)
        );
    }

    #[tokio::test]
    async fn test_upgrade_sock_change_does_not_request_restart() {
        let _test_guard = lock_apply_config_test_state().await;

        let base = test_pingap_config(
            r#"
[basic]
log_level = "info"
upgrade_sock = "/tmp/pingap_old.sock"
"#,
        );
        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());

        let mut changed = base.clone();
        changed.basic.upgrade_sock = Some("/tmp/pingap_new.sock".to_string());
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&base, &changed)
        );

        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &changed,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Some("/tmp/pingap_new.sock".to_string()),
            manager.get_current_config().basic.upgrade_sock
        );
        assert_eq!(
            Vec::<String>::new(),
            super::left_for_restart(
                manager.get_current_config().as_ref(),
                &changed
            )
        );

        // Clearing upgrade_sock also leaves no restart pending.
        let mut cleared = changed.clone();
        cleared.basic.upgrade_sock = None;
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&changed, &cleared)
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &cleared,
            true,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(None, manager.get_current_config().basic.upgrade_sock);
    }

    #[tokio::test]
    async fn test_docker_labels_hot_reload_and_restart_gate() {
        use pingap_discovery::DockerLabelRoute;

        struct DockerResetGuard;
        impl Drop for DockerResetGuard {
            fn drop(&mut self) {
                crate::process::set_docker_labels_service_running(false);
                crate::process::set_docker_routes_for_test(Vec::new());
                crate::process::clear_static_base_config_for_test();
            }
        }

        let _test_guard = lock_apply_config_test_state().await;
        let _docker_lock = crate::process::DOCKER_LABELS_TEST_LOCK.lock().await;
        let _docker_reset = DockerResetGuard;

        crate::process::set_docker_labels_service_running(true);
        crate::process::set_docker_routes_for_test(vec![
            DockerLabelRoute {
                name: "web".to_string(),
                addrs: vec!["172.17.0.2:8080".to_string()],
                hosts: vec!["web.example.com".to_string()],
                path: Some("/".to_string()),
                tls: None,
                plugins: vec![],
                server: None,
                weight: None,
            },
            DockerLabelRoute {
                name: "tls".to_string(),
                addrs: vec!["172.17.0.3:8443".to_string()],
                hosts: vec!["tls.example.com".to_string()],
                path: Some("/".to_string()),
                tls: Some("true".to_string()),
                plugins: vec![],
                server: None,
                weight: None,
            },
        ]);

        let base = test_pingap_config(
            r#"
[basic]
docker_labels_enabled = true
docker_labels_server = "http_a"
docker_labels_tls_server = "https_a"

[servers.http_a]
addr = "127.0.0.1:18180"

[servers.http_b]
addr = "127.0.0.1:18181"

[servers.https_a]
addr = "127.0.0.1:18443"
global_certificates = true

[servers.https_b]
addr = "127.0.0.1:18444"
global_certificates = true
"#,
        );
        let initial_effective = crate::process::overlay_docker_routes(&base);
        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(initial_effective.clone());
        assert_eq!(
            true,
            manager.get_current_config().servers["http_a"]
                .locations
                .as_ref()
                .is_some_and(|l| l.contains(&"docker_web".to_string()))
        );
        assert_eq!(
            true,
            manager.get_current_config().servers["https_a"]
                .locations
                .as_ref()
                .is_some_and(|l| l.contains(&"docker_tls".to_string()))
        );

        // 1. Retargeting docker_labels_server / docker_labels_tls_server hot-reloads
        // active DOCKER_ROUTES onto the new servers without restart.
        let mut retargeted = base.clone();
        retargeted.basic.docker_labels_server = Some("http_b".to_string());
        retargeted.basic.docker_labels_tls_server = Some("https_b".to_string());
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&base, &retargeted)
        );
        let retargeted_effective =
            crate::process::overlay_docker_routes(&retargeted);
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &retargeted_effective,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        let current = manager.get_current_config();
        assert_eq!(
            Some("http_b"),
            current.basic.docker_labels_server.as_deref()
        );
        assert_eq!(
            Some("https_b"),
            current.basic.docker_labels_tls_server.as_deref()
        );
        assert_eq!(None, current.servers["http_a"].locations);
        assert_eq!(
            true,
            current.servers["http_b"]
                .locations
                .as_ref()
                .is_some_and(|l| l.contains(&"docker_web".to_string()))
        );
        assert_eq!(None, current.servers["https_a"].locations);
        assert_eq!(
            true,
            current.servers["https_b"]
                .locations
                .as_ref()
                .is_some_and(|l| l.contains(&"docker_tls".to_string()))
        );

        // 2. Disabling docker_labels_enabled (Some(true) -> Some(false)) strips
        // docker_* routes and leaves preview_left_for_restart empty.
        let mut disabled = retargeted.clone();
        disabled.basic.docker_labels_enabled = Some(false);
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(current.as_ref(), &disabled)
        );
        let disabled_effective =
            crate::process::overlay_docker_routes(&disabled);
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &disabled_effective,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        let after_disable = manager.get_current_config();
        assert_eq!(Some(false), after_disable.basic.docker_labels_enabled);
        assert_eq!(false, after_disable.upstreams.contains_key("docker_web"));
        assert_eq!(false, after_disable.locations.contains_key("docker_web"));
        assert_eq!(false, after_disable.locations.contains_key("docker_tls"));
        assert_eq!(None, after_disable.servers["http_b"].locations);
        assert_eq!(None, after_disable.servers["https_b"].locations);

        // 3. Re-enabling docker_labels_enabled when service is NOT running
        // requires a restart and preserves docker_labels_enabled = Some(false).
        crate::process::set_docker_labels_service_running(false);
        let mut re_enabled = disabled.clone();
        re_enabled.basic.docker_labels_enabled = Some(true);
        let left =
            super::preview_left_for_restart(&disabled, &re_enabled).join("\n");
        assert_eq!(
            true,
            left.contains("docker_labels_enabled"),
            "expected docker_labels_enabled in preview_left_for_restart: {left}"
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &re_enabled,
            false,
        )
        .await
        .unwrap();
        assert_eq!(true, restart_requested);
        assert_eq!(
            Some(false),
            manager.get_current_config().basic.docker_labels_enabled
        );

        // 4. Re-enabling when DockerLabelService IS running hot-reloads cleanly.
        crate::process::set_docker_labels_service_running(true);
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&disabled, &re_enabled)
        );
        let re_enabled_effective =
            crate::process::overlay_docker_routes(&re_enabled);
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &re_enabled_effective,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        let after_reenable = manager.get_current_config();
        assert_eq!(Some(true), after_reenable.basic.docker_labels_enabled);
        assert_eq!(
            true,
            after_reenable.servers["http_b"]
                .locations
                .as_ref()
                .is_some_and(|l| l.contains(&"docker_web".to_string()))
        );
        assert_eq!(
            true,
            after_reenable.servers["https_b"]
                .locations
                .as_ref()
                .is_some_and(|l| l.contains(&"docker_tls".to_string()))
        );
    }

    #[tokio::test]
    async fn test_apply_config_hot_reloads_log_compress_settings() {
        let _test_guard = lock_apply_config_test_state().await;

        let base = test_pingap_config(
            r#"
[basic]
log_level = "info"
"#,
        );
        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());

        let mut gzip_conf = base.clone();
        gzip_conf.basic.log_compress_algorithm = Some("gzip".to_string());
        gzip_conf.basic.log_compress_level = Some(6);
        gzip_conf.basic.log_compress_days_ago = Some(3);
        gzip_conf.basic.log_compress_time_point_hour = Some(2);

        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&base, &gzip_conf)
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &gzip_conf,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        let current = manager.get_current_config();
        assert_eq!(
            Some("gzip".to_string()),
            current.basic.log_compress_algorithm
        );
        assert_eq!(Some(6), current.basic.log_compress_level);
        assert_eq!(Some(3), current.basic.log_compress_days_ago);
        assert_eq!(Some(2), current.basic.log_compress_time_point_hour);
        assert_eq!(
            Vec::<String>::new(),
            super::left_for_restart(current.as_ref(), &gzip_conf)
        );

        let mut zstd_conf = gzip_conf.clone();
        zstd_conf.basic.log_compress_algorithm = Some("zstd".to_string());
        zstd_conf.basic.log_compress_level = Some(3);
        zstd_conf.basic.log_compress_days_ago = Some(7);
        zstd_conf.basic.log_compress_time_point_hour = Some(5);
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(current.as_ref(), &zstd_conf)
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &zstd_conf,
            true,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        let current = manager.get_current_config();
        assert_eq!(
            Some("zstd".to_string()),
            current.basic.log_compress_algorithm
        );
        assert_eq!(Some(3), current.basic.log_compress_level);
        assert_eq!(Some(7), current.basic.log_compress_days_ago);
        assert_eq!(Some(5), current.basic.log_compress_time_point_hour);

        let restart_requested =
            super::apply_config_without_restart(manager.clone(), &base, false)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        let cleared = manager.get_current_config();
        assert_eq!(None, cleared.basic.log_compress_algorithm);
        assert_eq!(None, cleared.basic.log_compress_level);
        assert_eq!(None, cleared.basic.log_compress_days_ago);
        assert_eq!(None, cleared.basic.log_compress_time_point_hour);
    }

    #[tokio::test]
    async fn test_apply_config_hot_reloads_server_modules() {
        let _test_guard = lock_apply_config_test_state().await;

        let base = test_pingap_config(
            r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
upstream = "api"
path = "/"
grpc_web = true

[servers.web]
addr = "127.0.0.1:18280"
locations = ["api"]
"#,
        );
        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());

        let mut enabled = base.clone();
        enabled.servers.get_mut("web").unwrap().modules =
            Some(vec!["grpc-web".to_string()]);
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&base, &enabled)
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &enabled,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Some(vec!["grpc-web".to_string()]),
            manager.get_current_config().servers["web"].modules
        );
        assert_eq!(
            Vec::<String>::new(),
            super::left_for_restart(
                manager.get_current_config().as_ref(),
                &enabled
            )
        );

        let restart_requested =
            super::apply_config_without_restart(manager.clone(), &base, true)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(None, manager.get_current_config().servers["web"].modules);
        assert_eq!(
            Vec::<String>::new(),
            super::left_for_restart(
                manager.get_current_config().as_ref(),
                &base
            )
        );
    }

    #[cfg(feature = "tracing")]
    #[tokio::test]
    async fn test_apply_config_hot_reloads_pull_prometheus_metrics() {
        let _test_guard = lock_apply_config_test_state().await;

        let base = test_pingap_config(
            r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
upstream = "api"
path = "/"

[servers.web]
addr = "127.0.0.1:18380"
locations = ["api"]
"#,
        );
        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());

        // Enable pull metrics on `/metrics`.
        let mut pull = base.clone();
        pull.servers.get_mut("web").unwrap().prometheus_metrics =
            Some("/metrics".to_string());
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&base, &pull)
        );
        let restart_requested =
            super::apply_config_without_restart(manager.clone(), &pull, false)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Some("/metrics".to_string()),
            manager.get_current_config().servers["web"].prometheus_metrics
        );

        // Retarget pull path `/metrics` -> `/_prom`.
        let mut retarget = pull.clone();
        retarget.servers.get_mut("web").unwrap().prometheus_metrics =
            Some("/_prom".to_string());
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&pull, &retarget)
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &retarget,
            true,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Some("/_prom".to_string()),
            manager.get_current_config().servers["web"].prometheus_metrics
        );

        // Disable pull metrics `/_prom` -> None.
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&retarget, &base)
        );
        let restart_requested =
            super::apply_config_without_restart(manager.clone(), &base, false)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            None,
            manager.get_current_config().servers["web"].prometheus_metrics
        );

        // Push-mode URL transitions (`None -> push_a -> push_b -> pull -> None`)
        // must also hot-reload without requesting a restart.
        let mut push_a = base.clone();
        push_a.servers.get_mut("web").unwrap().prometheus_metrics =
            Some("http://127.0.0.1:9091/metrics/job/pingap".to_string());
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&base, &push_a)
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &push_a,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            push_a.servers["web"].prometheus_metrics,
            manager.get_current_config().servers["web"].prometheus_metrics
        );

        let mut push_b = base.clone();
        push_b.servers.get_mut("web").unwrap().prometheus_metrics =
            Some("http://127.0.0.1:9092/metrics/job/pingap".to_string());
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&push_a, &push_b)
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &push_b,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            push_b.servers["web"].prometheus_metrics,
            manager.get_current_config().servers["web"].prometheus_metrics
        );

        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&push_b, &pull)
        );
        let restart_requested =
            super::apply_config_without_restart(manager.clone(), &pull, false)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            pull.servers["web"].prometheus_metrics,
            manager.get_current_config().servers["web"].prometheus_metrics
        );

        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&pull, &base)
        );
        let restart_requested =
            super::apply_config_without_restart(manager.clone(), &base, false)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            None,
            manager.get_current_config().servers["web"].prometheus_metrics
        );
    }

    #[tokio::test]
    async fn test_apply_config_hot_reloads_keepalive_request_limit() {
        let _test_guard = lock_apply_config_test_state().await;

        let base = test_pingap_config(
            r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
upstream = "api"
path = "/"

[servers.web]
addr = "127.0.0.1:18480"
locations = ["api"]
"#,
        );
        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());

        let mut limited = base.clone();
        limited
            .servers
            .get_mut("web")
            .unwrap()
            .keepalive_request_limit = Some(3);
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&base, &limited)
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &limited,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            Some(3),
            manager.get_current_config().servers["web"].keepalive_request_limit
        );
        assert_eq!(
            Vec::<String>::new(),
            super::left_for_restart(
                manager.get_current_config().as_ref(),
                &limited
            )
        );

        let restart_requested =
            super::apply_config_without_restart(manager.clone(), &base, true)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(
            None,
            manager.get_current_config().servers["web"].keepalive_request_limit
        );
    }

    #[tokio::test]
    async fn test_apply_config_hot_reloads_server_ja4() {
        let _test_guard = lock_apply_config_test_state().await;

        let base = test_pingap_config(
            r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
upstream = "api"
path = "/"

[servers.web]
addr = "127.0.0.1:18443"
global_certificates = true
locations = ["api"]
"#,
        );
        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());

        let mut ja4_on = base.clone();
        ja4_on.servers.get_mut("web").unwrap().ja4 = Some(true);
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&base, &ja4_on)
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &ja4_on,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(Some(true), manager.get_current_config().servers["web"].ja4);
        assert_eq!(
            Vec::<String>::new(),
            super::left_for_restart(
                manager.get_current_config().as_ref(),
                &ja4_on
            )
        );

        let restart_requested =
            super::apply_config_without_restart(manager.clone(), &base, true)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        assert_eq!(None, manager.get_current_config().servers["web"].ja4);

        // Switching `global_certificates` still requires a restart and does
        // not merge `ja4` on a plain HTTP server.
        let mut plain = base.clone();
        plain.servers.get_mut("web").unwrap().global_certificates = None;
        manager.set_current_config(plain.clone());
        let left = super::preview_left_for_restart(&plain, &ja4_on).join("\n");
        assert_eq!(
            true,
            left.contains("global_certificates") && left.contains("ja4"),
            "expected global_certificates and ja4 in left_for_restart: {left}"
        );
        let restart_requested = super::apply_config_without_restart(
            manager.clone(),
            &ja4_on,
            false,
        )
        .await
        .unwrap();
        assert_eq!(true, restart_requested);
        assert_eq!(None, manager.get_current_config().servers["web"].ja4);
    }

    #[tokio::test]
    async fn test_apply_config_hot_reloads_basic_identity() {
        let _test_guard = lock_apply_config_test_state().await;
        pingap_core::set_identity(pingap_core::Identity::default());

        let base = test_pingap_config(
            r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
upstream = "api"
path = "/"

[servers.web]
addr = "127.0.0.1:18488"
locations = ["api"]
"#,
        );
        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());

        let mut named = base.clone();
        named.basic.name = Some("edge-sh".to_string());
        named.basic.labels =
            Some(vec!["cluster:sh-prod".to_string(), "env:prod".to_string()]);
        assert_eq!(
            Vec::<String>::new(),
            super::preview_left_for_restart(&base, &named)
        );

        let restart_requested =
            super::apply_config_without_restart(manager.clone(), &named, false)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        let current_id = pingap_core::get_identity();
        assert_eq!("edge-sh", current_id.name);
        assert_eq!(Some("sh-prod"), current_id.label("cluster"));
        assert_eq!(Some("prod"), current_id.label("env"));
        #[cfg(feature = "tracing")]
        assert_eq!(
            vec![
                ("cluster".to_string(), "sh-prod".to_string()),
                ("env".to_string(), "prod".to_string()),
                ("service.namespace".to_string(), "edge-sh".to_string()),
                (
                    "service.version".to_string(),
                    env!("CARGO_PKG_VERSION").to_string(),
                ),
            ],
            pingap_otel::current_resource_attributes()
        );
        assert_eq!(
            Some("edge-sh".to_string()),
            manager.get_current_config().basic.name
        );
        assert_eq!(
            Vec::<String>::new(),
            super::left_for_restart(
                manager.get_current_config().as_ref(),
                &named
            )
        );

        // Clearing `basic.name` and `basic.labels` restores the default identity.
        let restart_requested =
            super::apply_config_without_restart(manager.clone(), &base, true)
                .await
                .unwrap();
        assert_eq!(false, restart_requested);
        let restored_id = pingap_core::get_identity();
        assert_eq!("pingap", restored_id.name);
        assert_eq!(true, restored_id.labels.is_empty());
        #[cfg(feature = "tracing")]
        assert_eq!(
            vec![(
                "service.version".to_string(),
                env!("CARGO_PKG_VERSION").to_string(),
            )],
            pingap_otel::current_resource_attributes()
        );
        assert_eq!(None, manager.get_current_config().basic.name);
    }

    #[tokio::test]
    async fn test_apply_config_hot_reloads_stream_access_log_sink() {
        struct StreamCleanup;
        impl Drop for StreamCleanup {
            fn drop(&mut self) {
                let _ = try_init_streams(&HashMap::new());
            }
        }

        let _test_guard = lock_apply_config_test_state().await;
        let _cleanup = StreamCleanup;

        let dir = tempfile::tempdir().unwrap();
        let file_a = dir.path().join("stream_a.log");
        let file_b = dir.path().join("stream_b.log");

        let base = test_pingap_config(
            r#"
[upstreams.tcp_up]
addrs = ["127.0.0.1:9000"]

[streams.edge]
addr = "127.0.0.1:19443"
upstream = "tcp_up"
"#,
        );
        let _ = try_update_upstreams(&base.upstreams, None).await;
        let _ = try_init_streams(&base.streams);

        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());

        let with_log = |access_log: Option<String>| {
            let mut next = base.clone();
            next.streams.get_mut("edge").unwrap().access_log = access_log;
            next
        };

        let a_conf = with_log(Some(format!("{} tiny", file_a.display())));
        let app_conf = with_log(Some("json".to_string()));
        let b_conf =
            with_log(Some(format!("{}?rolling=never short", file_b.display())));

        for step in [&a_conf, &app_conf, &b_conf, &base] {
            let cur = manager.get_current_config();
            assert_eq!(
                Vec::<String>::new(),
                super::preview_left_for_restart(cur.as_ref(), step)
            );
            let restart_requested = super::apply_config_without_restart(
                manager.clone(),
                step,
                false,
            )
            .await
            .unwrap();
            assert_eq!(false, restart_requested);
            assert_eq!(
                step.streams["edge"].access_log,
                manager.get_current_config().streams["edge"].access_log
            );
            assert_eq!(
                Vec::<String>::new(),
                super::left_for_restart(
                    manager.get_current_config().as_ref(),
                    step
                )
            );
        }
    }

    #[tokio::test]
    async fn test_reload_changed_upstream_tls_files() {
        struct UpstreamCleanup;
        impl Drop for UpstreamCleanup {
            fn drop(&mut self) {
                super::LAST_SEEN.store(None);
                crate::upstreams::remove_unconfigured_upstreams(&HashMap::new());
            }
        }

        let _test_guard = lock_apply_config_test_state().await;
        let _cleanup = UpstreamCleanup;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("upstream-ca.pem");
        let cert_path = dir.path().join("upstream-client.pem");
        let key_path = dir.path().join("upstream-client.key");

        let ca1 = build_auto_restart_mtls_ca("Upstream CA 1", 101);
        let ca2 = build_auto_restart_mtls_ca("Upstream CA 2", 202);

        let gen_client = |cn: &str| {
            use pingap_certificate::rcgen;
            let mut params =
                rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
            params.extended_key_usages =
                vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = params.self_signed(&key).unwrap();
            (cert.pem(), key.serialize_pem())
        };
        let (cert1_pem, key1_pem) = gen_client("upstream-client-1");
        let (cert2_pem, key2_pem) = gen_client("upstream-client-2");

        std::fs::write(&ca_path, &ca1.ca_pem).unwrap();
        std::fs::write(&cert_path, &cert1_pem).unwrap();
        std::fs::write(&key_path, &key1_pem).unwrap();

        let toml_text = format!(
            r#"
[upstreams.mtls_up]
addrs = ["{addr}"]
sni = "upstream.example.com"
verify_cert = true
ca = "{}"
client_cert = "{}"
client_key = "{}"
enable_backend_stats = true
health_check = "none"

[upstreams.plain_up]
addrs = ["{addr}"]
health_check = "none"
"#,
            ca_path.display(),
            cert_path.display(),
            key_path.display(),
        );
        let cfg = test_pingap_config(&toml_text);

        crate::upstreams::try_init_upstreams(&cfg.upstreams, None).unwrap();
        let provider = crate::upstreams::new_upstream_provider();
        let mtls_0 = provider.get("mtls_up").unwrap();
        let plain_0 = provider.get("plain_up").unwrap();

        // Seed runtime backend stats so rebuild migration is verified.
        use pingap_core::UpstreamInstance;
        mtls_0.on_transport_failure(&addr);

        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager(&toml_text, None),
        );
        manager.set_current_config(cfg.clone());
        // Prime LAST_SEEN with the unchanged document so run_diff_and_update_config
        // skips config rebuild and relies on reload_changed_upstream_tls_files.
        let _ = super::run_diff_and_update_config(manager.clone(), true).await;
        assert_eq!(
            true,
            Arc::ptr_eq(&mtls_0, &provider.get("mtls_up").unwrap())
        );
        assert_eq!(
            true,
            Arc::ptr_eq(&plain_0, &provider.get("plain_up").unwrap())
        );

        // 1. Rotate CA on disk without touching config document -> polling loop rebuilds only mtls_up.
        std::fs::write(&ca_path, &ca2.ca_pem).unwrap();
        let updated_cfg =
            super::run_diff_and_update_config(manager.clone(), true).await;
        assert_eq!(true, updated_cfg.is_none());
        let mtls_1 = provider.get("mtls_up").unwrap();
        assert_eq!(false, Arc::ptr_eq(&mtls_0, &mtls_1));
        assert_eq!(
            true,
            Arc::ptr_eq(&plain_0, &provider.get("plain_up").unwrap())
        );
        assert_eq!(
            1,
            mtls_1
                .stats()
                .backend_stats
                .get(&addr)
                .unwrap()
                .total_requests
        );

        // 2. Corrupt CA on disk -> mtls_1 stays active and second pass stays throttled.
        std::fs::write(&ca_path, "-----BEGIN CERTIFICATE-----\nbad\n").unwrap();
        super::reload_changed_upstream_tls_files(&manager).await;
        assert_eq!(
            true,
            Arc::ptr_eq(&mtls_1, &provider.get("mtls_up").unwrap())
        );
        super::reload_changed_upstream_tls_files(&manager).await;
        assert_eq!(
            true,
            Arc::ptr_eq(&mtls_1, &provider.get("mtls_up").unwrap())
        );

        // 3. Restore valid CA and rotate client_cert + client_key -> rebuilds mtls_up again.
        std::fs::write(&ca_path, &ca1.ca_pem).unwrap();
        std::fs::write(&cert_path, &cert2_pem).unwrap();
        std::fs::write(&key_path, &key2_pem).unwrap();
        super::reload_changed_upstream_tls_files(&manager).await;
        let mtls_2 = provider.get("mtls_up").unwrap();
        assert_eq!(false, Arc::ptr_eq(&mtls_1, &mtls_2));
        assert_eq!(
            true,
            Arc::ptr_eq(&plain_0, &provider.get("plain_up").unwrap())
        );
        assert_eq!(
            1,
            mtls_2
                .stats()
                .backend_stats
                .get(&addr)
                .unwrap()
                .total_requests
        );
    }

    #[cfg(feature = "tracing")]
    #[tokio::test]
    async fn test_apply_config_rejects_invalid_prometheus_push_atomically() {
        let _test_guard = lock_apply_config_test_state().await;

        let parse = |toml_str: &str| {
            pingap_config::PingapTomlConfig::from_toml(toml_str)
                .unwrap()
                .to_running_config(pingap_config::MissingReference::Refuse)
                .unwrap()
        };

        let base = parse(
            r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
upstream = "api"
path = "/"

[servers.web]
addr = "127.0.0.1:18390"
locations = ["api"]
"#,
        );
        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());
        super::LAST_SEEN.store(None);

        let applied =
            super::apply_config_without_restart(manager.clone(), &base, false)
                .await
                .unwrap();
        assert_eq!(false, applied);

        let mut bad = base.clone();
        bad.upstreams.get_mut("api").unwrap().remark =
            Some("should-not-commit".to_string());
        bad.servers.get_mut("web").unwrap().prometheus_metrics =
            Some("ftp://127.0.0.1:9091/metrics/job/p".to_string());

        let res =
            super::apply_config_without_restart(manager.clone(), &bad, false)
                .await;
        assert_eq!(true, res.is_err());
        assert_eq!(None, manager.get_current_config().upstreams["api"].remark);
        assert_eq!(
            None,
            manager.get_current_config().servers["web"].prometheus_metrics
        );
        assert_eq!(true, super::LAST_SEEN.load().is_none());
    }

    #[tokio::test]
    async fn test_traffic_basic_config_hot_reloads_in_place() {
        let _traffic_lock =
            crate::process::TRAFFIC_RUNTIME_TEST_LOCK.lock().await;
        let _test_guard = lock_apply_config_test_state().await;

        let parse = |toml_str: &str| {
            pingap_config::PingapTomlConfig::from_toml(toml_str)
                .unwrap()
                .to_running_config(pingap_config::MissingReference::Refuse)
                .unwrap()
        };

        let base = parse(
            r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
upstream = "api"
path = "/"

[servers.web]
addr = "127.0.0.1:18391"
locations = ["api"]
"#,
        );
        let mut wanted = base.clone();
        wanted.basic.traffic_enabled = Some(false);
        wanted.basic.traffic_file = Some("off".to_string());

        let left = super::preview_left_for_restart(&base, &wanted);
        assert_eq!(Vec::<String>::new(), left);

        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());
        super::LAST_SEEN.store(None);

        let should_restart = super::apply_config_without_restart(
            manager.clone(),
            &wanted,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, should_restart);
        assert_eq!(
            Some(false),
            manager.get_current_config().basic.traffic_enabled
        );
        assert_eq!(
            Some("off".to_string()),
            manager.get_current_config().basic.traffic_file
        );

        // Restore global enabled state for subsequent tests.
        pingap_performance::set_traffic_enabled(true);
    }

    #[tokio::test]
    async fn test_apply_config_hot_reloads_auto_backup_fields() {
        let parse = |raw: &str| {
            pingap_config::PingapTomlConfig::from_toml(raw)
                .unwrap()
                .to_running_config(pingap_config::MissingReference::Refuse)
                .unwrap()
        };

        let base = parse(
            r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
upstream = "api"
path = "/"

[servers.web]
addr = "127.0.0.1:18392"
locations = ["api"]
"#,
        );
        let mut wanted = base.clone();
        wanted.basic.auto_backup_interval =
            Some(std::time::Duration::from_secs(3600));
        wanted.basic.auto_backup_dir = Some("/tmp/pingap-backups".to_string());
        wanted.basic.auto_backup_max_count = Some(14);
        wanted.basic.auto_backup_passphrase = Some("backup-secret".to_string());

        let left = super::preview_left_for_restart(&base, &wanted);
        assert_eq!(Vec::<String>::new(), left);

        let manager = std::sync::Arc::new(
            pingap_config::new_memory_config_manager("", None),
        );
        manager.set_current_config(base.clone());
        super::LAST_SEEN.store(None);

        let should_restart = super::apply_config_without_restart(
            manager.clone(),
            &wanted,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, should_restart);

        let updated = manager.get_current_config();
        assert_eq!(
            Some(std::time::Duration::from_secs(3600)),
            updated.basic.auto_backup_interval
        );
        assert_eq!(
            Some("/tmp/pingap-backups"),
            updated.basic.auto_backup_dir.as_deref()
        );
        assert_eq!(Some(14), updated.basic.auto_backup_max_count);
        assert_eq!(
            Some("backup-secret"),
            updated.basic.auto_backup_passphrase.as_deref()
        );
    }
}
