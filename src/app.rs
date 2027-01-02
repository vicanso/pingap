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

use crate::process::{
    get_admin_addr, get_start_time, new_auto_restart_service,
    new_observer_service, set_admin_addr,
};
use crate::runtime::{ProxyRuntime, effective_upstreams_for_config};
use crate::{plugin, process, quick_start, validate, webhook};
use arc_swap::ArcSwap;
use bytes::BytesMut;
use clap::Parser;
use crossbeam_channel::Receiver;
use pingap_acme::new_lets_encrypt_service;
use pingap_cache::new_storage_clear_service;
use pingap_certificate::{
    install_default_crypto_provider, new_certificate_validity_service,
    new_ocsp_stapling_service, new_self_signed_certificate_validity_service,
    validate_tls_config,
};
use pingap_config::{
    ConfigManager, ETCD_PROTOCOL, PingapConfig, new_config_manager,
    new_memory_config_manager,
};
use pingap_core::BackgroundTaskService;
use pingap_logger::parse_access_log_directive;
use pingap_logger::{
    LogCompressParams, new_dynamic_log_compress_service, open_async_logger,
};
#[cfg(feature = "tracing")]
use pingap_otel::OtelService;
use pingap_performance::new_performance_metrics_log_service;
#[cfg(feature = "tracing")]
use pingap_performance::{
    set_metrics_certificate_provider, set_metrics_location_provider,
    set_metrics_upstream_provider,
};
use pingap_proxy::{Server, ServerConf, parse_from_conf};
use pingap_upstream::new_upstream_health_check_task;
use pingora::server;
use pingora::server::configuration::Opt;
use pingora::services::background::background_service;
use std::collections::HashMap;
use std::error::Error;
use std::ffi::OsString;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use sysinfo::System;

use tracing::{error, info, warn};

static COMPRESSIBLE_LOG_FILES: std::sync::LazyLock<
    parking_lot::RwLock<Vec<pingap_logger::LogFiles>>,
> = std::sync::LazyLock::new(|| parking_lot::RwLock::new(Vec::new()));

pub(crate) fn register_compressible_log_files(files: pingap_logger::LogFiles) {
    let mut list = COMPRESSIBLE_LOG_FILES.write();
    if !list.contains(&files) {
        list.push(files);
    }
}

fn snapshot_compressible_log_files() -> Vec<pingap_logger::LogFiles> {
    COMPRESSIBLE_LOG_FILES.read().clone()
}

fn build_log_compress_params(
    basic: &pingap_config::BasicConf,
    logs: Vec<pingap_logger::LogFiles>,
) -> Option<LogCompressParams> {
    let algorithm = basic.log_compress_algorithm.as_deref()?.trim();
    if algorithm.is_empty() || logs.is_empty() {
        return None;
    }
    let mut params = LogCompressParams::new(logs);
    params.set_compression(algorithm.to_string());
    params.set_level(basic.log_compress_level.unwrap_or_default());
    params.set_days_ago(basic.log_compress_days_ago.unwrap_or_default());
    params.set_time_point_hour(
        basic.log_compress_time_point_hour.unwrap_or_default(),
    );
    Some(params)
}

#[cfg(feature = "tracing")]
pub(crate) fn trace_attributes_from_identity(
    identity: &pingap_core::Identity,
) -> Vec<(String, String)> {
    let mut attributes = identity.labels.clone();
    if identity.is_named() {
        attributes
            .push(("service.namespace".to_string(), identity.name.clone()));
    }
    attributes.push((
        "service.version".to_string(),
        env!("CARGO_PKG_VERSION").to_string(),
    ));
    attributes
}

static TEMPLATE_CONFIG: &str = r###"
[basic]
log_level = "INFO"
name = "pingap"
pid_file = "/run/pingap.pid"

[locations.httpLocation]
path = "/"
upstream = "httpUpstream"

[servers.httpServer]
access_log = "combined"
addr = "0.0.0.0:80"
locations = ["httpLocation"]

[upstreams.httpUpstream]
addrs = ["127.0.0.1:5000"]
"###;

use std::sync::LazyLock;

static LOG_TARGET: &str = "main";

/// The commit this binary was built from, or "unknown" when the tree had no
/// git metadata (a source export or a crates.io tarball; see build.rs).
pub(crate) fn git_hash() -> &'static str {
    match env!("VERGEN_GIT_SHA") {
        "VERGEN_IDEMPOTENT_OUTPUT" => "unknown",
        sha => sha,
    }
}

static LONG_VERSION: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{} ({}, tls={})",
        env!("CARGO_PKG_VERSION"),
        git_hash(),
        pingap_certificate::TLS_BACKEND,
    )
});

/// Command line arguments structure for the pingap.
/// A reverse proxy like nginx.
#[derive(Parser, Debug, Default)]
#[command(author, version, about, long_version = LONG_VERSION.as_str(), long_about = None)]
struct Args {
    /// The config file or directory path
    #[arg(
        short,
        long,
        required_unless_present_any = [
            "upstream",
            "from_nginx",
            "from_caddy",
            "local_ca_export",
        ]
    )]
    conf: Option<String>,
    /// Upstream addresses ("host:port", comma separated). Starts a proxy
    /// straight from the command line, without a config file
    #[arg(long, conflicts_with = "conf")]
    upstream: Option<String>,
    /// Domains served by the command line proxy (comma separated)
    #[arg(long, requires = "upstream", conflicts_with = "conf")]
    domain: Option<String>,
    /// TLS certificate for the command line proxy: a PEM file, or a directory
    /// containing one (fullchain.pem, cert.pem, tls.crt, ...)
    #[arg(long, requires = "upstream", conflicts_with = "conf")]
    cert: Option<String>,
    /// TLS private key for the command line proxy, defaults to the key found
    /// next to the certificate
    #[arg(long, requires = "cert", conflicts_with = "conf")]
    key: Option<String>,
    /// Listen address of the command line proxy, defaults to 0.0.0.0:443 with
    /// a certificate and 0.0.0.0:80 without
    #[arg(long, requires = "upstream", conflicts_with = "conf")]
    addr: Option<String>,
    /// Persist the generated quick-start configuration to a file, directory,
    /// or etcd URL, then run Pingap backed by that storage
    #[arg(
        long,
        requires = "upstream",
        conflicts_with = "conf",
        conflicts_with = "sync"
    )]
    save_conf: Option<String>,
    /// Run server in background mode
    #[arg(short, long)]
    daemon: bool,
    /// Enable hot upgrade from a running old server instance
    #[arg(short, long)]
    upgrade: bool,
    /// Validate configuration without starting the server
    #[arg(short, long)]
    test: bool,
    /// Application log: a file path (with `?rolling=...` etc.), `stdout`,
    /// `stderr` (the default) or a `syslog://` URL
    #[arg(long)]
    log: Option<String>,
    /// Admin server address for management interface
    #[arg(long)]
    admin: Option<String>,
    /// Enable control panel mode (admin-only, no service running)
    #[arg(long, conflicts_with = "upstream")]
    cp: bool,
    /// Enable automatic server restart capability
    #[arg(short, long)]
    autorestart: bool,
    /// Enable automatic config reload capability
    #[arg(long)]
    autoreload: bool,
    /// Fail on config keys that are not known, or that this build has no
    /// feature for, instead of warning: at start, with --test, and for a
    /// reload
    #[arg(long)]
    strict: bool,
    /// Sync configuration to specified storage location
    #[arg(long)]
    sync: Option<String>,
    /// Output template configuration
    #[arg(long)]
    template: bool,
    /// Convert configuration to HCL format and output
    #[arg(long)]
    to_hcl: bool,
    /// Convert configuration to KDL format and output
    #[arg(long)]
    to_kdl: bool,
    /// Import an Nginx configuration file or directory and output Pingap TOML
    #[arg(long, value_name = "PATH", conflicts_with = "from_caddy")]
    from_nginx: Option<String>,
    /// Import a Caddyfile or directory and output Pingap TOML
    #[arg(long, value_name = "PATH", conflicts_with = "from_nginx")]
    from_caddy: Option<String>,
    /// Export the local development Root CA public certificate to PATH and exit
    #[arg(long, value_name = "PATH")]
    local_ca_export: Option<String>,
    /// Print what would change if the configuration at this address
    /// replaced the one of --conf, and exit
    #[arg(long, conflicts_with = "upstream")]
    diff: Option<String>,
    /// Default threads for each server
    #[arg(long)]
    threads: Option<usize>,
    /// Whether `conf` and `admin` were taken from the environment
    /// (`PINGAP_CONF`, `PINGAP_ADMIN_*`) and not from the command line.
    #[arg(skip)]
    conf_from_env: bool,
    #[arg(skip)]
    admin_from_env: bool,
}

const DEFAULT_UPGRADE_SOCK: &str = "/tmp/pingap_upgrade.sock";

/// pingora's upgrade socket as the configuration has it:
/// `basic.upgrade_sock`, or the path pingap has always defaulted to.
fn configured_upgrade_sock(basic_conf: &pingap_config::BasicConf) -> String {
    basic_conf
        .upgrade_sock
        .clone()
        .unwrap_or_else(|| DEFAULT_UPGRADE_SOCK.to_string())
}

/// pingora's upgrade socket for this process: the configured one, unless
/// this process takes over from the one that started it (`-u`, with
/// `handed_over` the path that one sends its sockets to).
///
/// The two halves of a hand-over meet on that path, and the running
/// process sends to the one it was started with. A replacement that went
/// by a `basic.upgrade_sock` changed since then waited on another path:
/// it had reported ready by then, the running process had signalled
/// itself, and both were gone. So the path in use is kept from one
/// process to its replacement, and a changed one applies when pingap is
/// stopped and started.
fn upgrade_sock_path(
    configured: String,
    handed_over: Option<String>,
    upgrade: bool,
) -> String {
    handed_over
        .filter(|path| upgrade && !path.is_empty())
        .unwrap_or(configured)
}

/// Every server a process on `config` listens with: the ones of the
/// configuration, the admin where it has an address of its own, and the
/// one that is added on port 80 for the http-01 challenge when no other
/// server is there. In one place, because a restart asks it of the stored
/// configuration before it starts a replacement (`process::restart_now`).
fn servers_to_run(
    config: &PingapConfig,
    admin_addr: Option<&str>,
) -> Result<Vec<ServerConf>, Box<dyn Error>> {
    let mut servers: Vec<ServerConf> = parse_from_conf(config.clone());
    if let Some(addr) = admin_addr {
        let (admin, _, _) = plugin::parse_admin_plugin(addr)?;
        if let Some(server) =
            servers.iter_mut().find(|item| item.addr == admin.addr)
        {
            server.admin = true;
        } else {
            servers.push(admin);
        }
    }
    let http_challenge = config
        .certificates
        .values()
        .any(|certificate| certificate.is_acme_http_challenge());
    // no server listen 80 and lets encrypt domains is not empty
    if http_challenge
        && !servers.iter().any(|item| listens_on_port_80(&item.addr))
    {
        servers.push(ServerConf {
            name: "lets encrypt".to_string(),
            addr: "0.0.0.0:80".to_string(),
            ..Default::default()
        });
    }
    Ok(servers)
}

/// The addresses `servers` listen on, each as pingora is given it and
/// with what its socket is bound with.
fn listen_addresses(servers: &[ServerConf]) -> Vec<process::ListenAddress> {
    servers
        .iter()
        .flat_map(|server| {
            server
                .addr
                .split(',')
                .map(str::trim)
                .filter(|addr| !addr.is_empty())
                .map(|addr| process::ListenAddress {
                    protocol: process::ListenProtocol::Tcp,
                    addr: addr.to_string(),
                    reuse_port: server.reuse_port,
                })
        })
        .collect()
}

/// What a process on `config` would listen on, for a restart to go by.
fn append_stream_listen_addresses(
    streams: &std::collections::HashMap<String, pingap_config::StreamConf>,
    out: &mut Vec<process::ListenAddress>,
) {
    for stream in streams.values() {
        let protocol = if stream.is_udp() {
            process::ListenProtocol::Udp
        } else {
            process::ListenProtocol::Tcp
        };
        let reuse_port = stream.effective_reuse_port();
        for addr in stream
            .addr
            .split(',')
            .map(str::trim)
            .filter(|addr| !addr.is_empty())
        {
            out.push(process::ListenAddress {
                protocol,
                addr: addr.to_string(),
                reuse_port,
            });
        }
    }
}

fn planned_listen_addresses(
    config: &PingapConfig,
) -> Result<Vec<process::ListenAddress>, Box<dyn Error>> {
    let servers = servers_to_run(config, get_admin_addr().as_deref())?;
    let mut addrs = listen_addresses(&servers);
    append_stream_listen_addresses(&config.streams, &mut addrs);
    Ok(addrs)
}

fn server_run_args() -> server::RunArgs {
    #[cfg(unix)]
    {
        server::RunArgs {
            shutdown_signal: Box::new(process::DrainShutdownSignalWatch),
        }
    }
    #[cfg(not(unix))]
    {
        server::RunArgs::default()
    }
}

fn new_server_config(
    args: &Args,
    conf: &PingapConfig,
    upgrade_sock: &str,
) -> server::configuration::ServerConf {
    let basic_conf = &conf.basic;
    let mut server_conf = server::configuration::ServerConf {
        pid_file: basic_conf.get_pid_file(),
        upgrade_sock: upgrade_sock.to_string(),
        user: basic_conf.user.clone(),
        group: basic_conf.group.clone(),
        daemon: args.daemon,
        // Pingora only redirects the daemon's stderr when this is set;
        // otherwise it keeps the inherited one, which is `/dev/null` for a
        // process started by an auto restart.
        error_log: basic_conf.error_log.clone(),
        ..Default::default()
    };
    if let Some(value) = basic_conf.grace_period {
        server_conf.grace_period_seconds = Some(value.as_secs());
    }
    if let Some(value) = basic_conf.graceful_shutdown_timeout {
        server_conf.graceful_shutdown_timeout_seconds = Some(value.as_secs());
    }
    if let Some(upstream_keepalive_pool_size) =
        basic_conf.upstream_keepalive_pool_size
    {
        server_conf.upstream_keepalive_pool_size = upstream_keepalive_pool_size;
    }
    // `0` is one thread per core, as the sample config says and as it is
    // for a server's own `threads`. Here it used to become 1.
    let resolve_threads = |threads: usize| match threads {
        0 => std::thread::available_parallelism().map_or(1, |n| n.get()),
        _ => threads,
    };
    if let Some(threads) = basic_conf.threads {
        server_conf.threads = resolve_threads(threads);
    }
    if let Some(threads) = args.threads {
        server_conf.threads = resolve_threads(threads);
    }
    if let Some(max_blocking_threads) = basic_conf.max_blocking_threads {
        server_conf.max_blocking_threads = Some(max_blocking_threads);
    }
    if let Some(work_stealing) = basic_conf.work_stealing {
        server_conf.work_stealing = work_stealing
    }
    if let Some(listener_tasks_per_fd) = basic_conf.listener_tasks_per_fd {
        server_conf.listener_tasks_per_fd = listener_tasks_per_fd;
    }
    // Downstream TLS handshake offload. pingora reads the pair back from this
    // conf when each TLS listener calls
    // `TlsSettings::set_offload_threadpool_from_server_conf`, so copying the
    // values is all that is needed here.
    server_conf.downstream_tls_offload_threadpools =
        basic_conf.downstream_tls_offload_threadpools;
    server_conf.downstream_tls_offload_thread_per_pool =
        basic_conf.downstream_tls_offload_thread_per_pool;
    // Upstream connect offload needs nothing on pingap's side beyond this:
    // pingora-proxy builds its connector with
    // `ConnectorOptions::from_server_conf`, which reads the pair back.
    server_conf.upstream_connect_offload_threadpools =
        basic_conf.upstream_connect_offload_threadpools;
    server_conf.upstream_connect_offload_thread_per_pool =
        basic_conf.upstream_connect_offload_thread_per_pool;
    if let Some(dir) = &basic_conf.working_directory {
        server_conf.working_directory = Some(std::path::PathBuf::from(dir));
    }
    // pingora's own `daemon_wait_for_ready` stays off on purpose. Its parent
    // side waits on a tokio SIGUSR1 listener, and tokio's signal wake-up pipe
    // is process-global: pingap has already created it before the fork (the
    // config is loaded on a tokio runtime), so the daemon inherits the same
    // pipe, its runtimes drain the wake-up, and the parent never sees the
    // signal - it waits the full timeout and exits 1 while the daemon runs
    // fine. The readiness hand-over pingap needs lives in
    // `process::restart_now` instead, over a unix socket of its own.

    server_conf
}

async fn migrate_config_layout(config_manager: &ConfigManager) {
    match config_manager.migrate_layout().await {
        Ok(retired) => {
            for item in retired {
                // use println because log is not init during normal startup
                println!("config layout migrated: {item}");
            }
        },
        Err(e) => {
            println!("config layout migration fail, {e}");
        },
    }
}

/// Loads the config on a runtime of its own. `migrate_layout` is for a
/// process that is going to run with it; a command that only reads the
/// config (`--test`, `--to-hcl`, `--to-kdl`, `--sync`) must leave the
/// storage as it found it.
///
/// Gives the config with every `includes` replaced by what it names and
/// every `$ENV:` or `$FILE:` reference by what it stands for, which is the
/// one to run with, and the document it was read from, which is the one
/// to print (`--to-hcl`, `--to-kdl`). Only the first has to read
/// as a config: an entry may take a required field, the `addrs` of an
/// upstream, from its include.
fn get_config(
    config_manager: Arc<ConfigManager>,
    migrate_layout: bool,
    missing: pingap_config::MissingReference,
) -> Receiver<
    Result<
        (PingapConfig, pingap_config::PingapTomlConfig),
        pingap_config::Error,
    >,
> {
    let (s, r) = crossbeam_channel::bounded(0);
    std::thread::spawn(move || {
        match tokio::runtime::Runtime::new() {
            Ok(rt) => {
                let send = async move {
                    // Before the first read, and before anything can write:
                    // fold any layout left over from a previous `ConfigMode`
                    // into the current one. Failing here must not be fatal - a
                    // read only config directory holding a single old layout
                    // loads perfectly well, and used to.
                    if migrate_layout {
                        migrate_config_layout(&config_manager).await;
                    }
                    match config_manager.load_all().await {
                        Ok(config) => {
                            let result = config
                                .to_running_config(missing)
                                .map(|resolved| (resolved, config));
                            if let Err(e) = s.send(result) {
                                println!("sender fail, {e}");
                            }
                        },
                        Err(e) => {
                            if let Err(e) = s.send(Err(e)) {
                                println!("sender fail, {e}");
                            }
                        },
                    }
                };
                rt.block_on(send);
            },
            Err(e) => {
                if let Err(e) = s.send(Err(pingap_config::Error::Invalid {
                    message: e.to_string(),
                })) {
                    // use println because log is not init
                    println!("sender fail, {e}");
                }
            },
        };
    });
    r
}

/// The arguments the replacement process of a restart is started with.
fn restart_arguments(args: &Args) -> Vec<String> {
    // What came from the environment stays there: the replacement
    // inherits it, and reads it the same way. Written out as
    // arguments, the password of the admin and the one in an etcd
    // address were in the process list for anyone on the machine,
    // which is what giving them through the environment avoids.
    let mut new_args = vec!["-d".to_string(), "-u".to_string()];
    if let Some(conf) = args.conf.as_ref().filter(|_| !args.conf_from_env) {
        let conf_path = if conf.starts_with(ETCD_PROTOCOL) {
            conf.clone()
        } else {
            pingap_util::resolve_path(conf)
        };
        new_args.push(format!("-c={conf_path}"));
    } else if let Some(save_conf) = &args.save_conf {
        // Quick-start config was already persisted to `save_conf`; reload from
        // that storage on restart so any Admin edits survive.
        let conf_path = if save_conf.starts_with(ETCD_PROTOCOL) {
            save_conf.clone()
        } else {
            pingap_util::resolve_path(save_conf)
        };
        new_args.push(format!("-c={conf_path}"));
    }
    // The command line proxy without `--save-conf` has no config file to point
    // the new process at, so pass the arguments it was built from instead.
    if args.save_conf.is_none() {
        for (name, value) in [
            ("upstream", &args.upstream),
            ("domain", &args.domain),
            ("cert", &args.cert),
            ("key", &args.key),
            ("addr", &args.addr),
        ] {
            if let Some(value) = value {
                new_args.push(format!("--{name}={value}"));
            }
        }
    }
    if let Some(log) = &args.log {
        new_args.push(format!("--log={log}"));
    }
    if let Some(admin) = args.admin.as_ref().filter(|_| !args.admin_from_env) {
        new_args.push(format!("--admin={admin}"));
    }
    // Only on the command line: it overrides `basic.threads`, so leaving it
    // out silently drops the replacement process back to the configured
    // value, or to one thread.
    if let Some(threads) = args.threads {
        new_args.push(format!("--threads={threads}"));
    }
    // `--autorestart` implies `--autoreload`. Started with the latter
    // alone, a process restarted from the admin used to come back with
    // neither, and no longer followed its config.
    if args.autorestart {
        new_args.push("--autorestart".to_string());
    } else if args.autoreload {
        new_args.push("--autoreload".to_string());
    }
    // From the command line or the environment alike: the replacement
    // holds the configuration to what this process held it to.
    if args.strict {
        new_args.push("--strict".to_string());
    }
    new_args
}

fn has_incomplete_include(config: &PingapConfig) -> bool {
    let has_inc = |includes: &Option<Vec<String>>| {
        includes.as_ref().is_some_and(|list| !list.is_empty())
    };
    config
        .upstreams
        .values()
        .any(|u| u.addrs.is_empty() && has_inc(&u.includes))
        || config
            .servers
            .values()
            .any(|s| s.addr.trim().is_empty() && has_inc(&s.includes))
        || config
            .streams
            .values()
            .any(|s| s.addr.trim().is_empty() && has_inc(&s.includes))
}

/// The config as it is written, includes left in place, for `--to-hcl`
/// and `--to-kdl`. Through the typed config where the document reads as
/// one, which is the form these commands have always printed; an entry
/// that is only complete with its include does not, and then the document
/// is printed as it is stored.
fn as_written_toml(
    stored: &pingap_config::PingapTomlConfig,
) -> Result<String, Box<dyn Error>> {
    match stored.to_pingap_config(false) {
        Ok(config) if !has_incomplete_include(&config) => {
            Ok(toml::to_string_pretty(&config)?)
        },
        _ => Ok(stored.to_toml()?),
    }
}

/// The difference between `config` and the configuration at `other`, as
/// [`PingapConfig::diff`] writes it: what `other` adds, removes and
/// changes. Only reads `other`: its layout is left as it is.
fn diff_config(
    config: PingapConfig,
    other: String,
) -> Receiver<Result<Vec<String>, pingap_config::Error>> {
    let (s, r) = crossbeam_channel::bounded(0);
    std::thread::spawn(move || {
        let result = tokio::runtime::Runtime::new()
            .map_err(|e| pingap_config::Error::Invalid {
                message: e.to_string(),
            })
            .and_then(|rt| {
                rt.block_on(async {
                    // A path that is not there reads as a configuration
                    // with nothing in it, and the difference to that is
                    // every entry removed.
                    let path = other.split_once('?').map_or(&*other, |v| v.0);
                    if !other.starts_with(ETCD_PROTOCOL)
                        && !std::path::Path::new(&pingap_util::resolve_path(
                            path,
                        ))
                        .exists()
                    {
                        return Err(pingap_config::Error::Invalid {
                            message: format!("{path} does not exist"),
                        });
                    }
                    // A directory is opened without the parameters of
                    // its address: they say how it is written to, and
                    // `enable_history` makes the directory of the
                    // history. Reading takes any layout as it is.
                    let address = if other.starts_with(ETCD_PROTOCOL) {
                        other.as_str()
                    } else {
                        path
                    };
                    let manager = pingap_config::new_config_manager(address)?;
                    let raw = manager.load_all_raw().await?;
                    // An etcd prefix with a slip in it is there, and has
                    // nothing under it.
                    if raw.trim().is_empty() {
                        return Err(pingap_config::Error::Invalid {
                            message: format!(
                                "{path} has no configuration in it"
                            ),
                        });
                    }
                    let other_config =
                        pingap_config::PingapTomlConfig::from_toml(&raw)?
                            .to_running_config(
                                pingap_config::MissingReference::Keep,
                            )?;
                    Ok(config.diff(&other_config).1)
                })
            });
        if let Err(e) = s.send(result) {
            println!("sender fail, {e}");
        }
    });
    r
}

fn location_has_unresolved_route_ref(
    loc: &pingap_config::LocationConf,
) -> bool {
    [
        loc.rewrite.as_deref(),
        loc.path.as_deref(),
        loc.host.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|value| pingap_config::is_reference(value.trim()))
}

fn validate_for_sync(
    config: &PingapConfig,
    stored: &pingap_config::PingapTomlConfig,
    strict: bool,
) -> Result<(), Box<dyn Error>> {
    validate::check_unknown_keys_with_strict(stored, strict)?;
    config.validate()?;
    plugin::validate_plugin_names_for_sync(config)?;
    let sync_locations: HashMap<String, pingap_config::LocationConf> = config
        .locations
        .iter()
        .filter(|(_, loc)| !location_has_unresolved_route_ref(loc))
        .map(|(name, loc)| (name.clone(), loc.clone()))
        .collect();
    if !sync_locations.is_empty() {
        let loc_cfg = PingapConfig {
            locations: sync_locations,
            ..Default::default()
        };
        validate::validate_locations(&loc_cfg)?;
    }
    Ok(())
}

fn sync_config(
    config_manager: Arc<ConfigManager>,
    path: String,
) -> Receiver<Result<(), pingap_config::Error>> {
    let (s, r) = crossbeam_channel::bounded(0);
    std::thread::spawn(move || {
        match tokio::runtime::Runtime::new() {
            Ok(rt) => {
                let send = async move {
                    let result =
                        pingap_config::sync_to_path(config_manager, &path)
                            .await;
                    if let Err(e) = s.send(result) {
                        // use println because log is not init
                        println!("sender fail, {e}");
                    }
                };
                rt.block_on(send);
            },
            Err(e) => {
                if let Err(e) = s.send(Err(pingap_config::Error::Invalid {
                    message: e.to_string(),
                })) {
                    // use println because log is not init
                    println!("sender fail, {e}");
                }
            },
        };
    });
    r
}

struct AccessLogRuntimeService {
    base_dir: Option<std::path::PathBuf>,
}

#[async_trait::async_trait]
impl pingora::services::background::BackgroundService
    for AccessLogRuntimeService
{
    async fn start(&self, mut shutdown: pingora::server::ShutdownWatch) {
        pingap_proxy::set_access_log_base_dir(self.base_dir.clone());
        pingap_proxy::register_access_log_runtime(
            tokio::runtime::Handle::current(),
            shutdown.clone(),
        );
        let _ = shutdown.changed().await;
        pingap_proxy::clear_access_log_runtime();
    }
}

/// The memory the caches may plan with: what the machine has available,
/// and no more than the container is allowed.
///
/// The machine's figure alone is the host's. In a container limited to
/// less than a quarter of that the memory cache was sized by the host,
/// up to its cap of 1 GB, and the kernel ended the process once it had
/// filled a part of it.
///
/// The limit, not what is left of it: that counts the page cache and,
/// during an upgrade, the process this one replaces, and is nothing at all
/// in a container that is full - where it was needed most.
fn available_memory(machine: u64, cgroup_limit: Option<u64>) -> u64 {
    match cgroup_limit {
        Some(limit) if limit > 0 => machine.min(limit),
        _ => machine,
    }
}

/// Whether a server with this `addr` listens on port 80, where a CA comes
/// for the answer to an http-01 challenge.
///
/// `addr` may list several addresses. Only the last one used to be looked
/// at: a server on `0.0.0.0:80,[::]:8080` was not taken for one on port
/// 80, so it did not answer the challenge, and the server that is added
/// for the challenge when there is none was added on the same address.
/// The two then shared the socket, and each got a part of the connections:
/// the challenge was answered now and then, and so was everything else.
fn listens_on_port_80(addr: &str) -> bool {
    addr.split(',').any(|addr| {
        let addr = addr.trim();
        // `unix:/tmp/app.sock:80` is a path, not port 80.
        !addr.starts_with("unix:/") && addr.ends_with(":80")
    })
}

/// The process settings a control-panel node runs with.
///
/// Not the `basic` of the configuration it stores: that is for the machines
/// that proxy, and this node applies only `basic.trusted_proxies` of it.
/// `daemon` is how this process was started. The upgrade socket is pingap's
/// own default, the one `new_with_opt_and_conf` snapshots, rather than
/// pingora's. The node does not take part in a hot upgrade.
fn control_panel_server_conf(
    daemon: bool,
) -> server::configuration::ServerConf {
    server::configuration::ServerConf {
        daemon,
        upgrade_sock: DEFAULT_UPGRADE_SOCK.to_string(),
        ..Default::default()
    }
}

fn run_admin_node(args: Args) -> Result<(), Box<dyn Error>> {
    pingap_logger::logger_try_init(pingap_logger::LoggerParams {
        ..Default::default()
    })?;
    let (server_conf, name, proxy_plugin_info) =
        plugin::parse_admin_plugin(&args.admin.unwrap_or_default())?;
    plugin::warn_if_admin_has_no_credentials(
        &proxy_plugin_info,
        &server_conf.addr,
    );
    warn_if_admin_insecure_http([(
        server_conf.addr.as_str(),
        server_conf.global_certificates,
    )]);
    // What this node stores is run elsewhere.
    validate::set_control_panel();
    process::init_traffic_runtime(
        &args.conf.clone().unwrap_or_default(),
        &pingap_config::BasicConf::default(),
        true,
    );

    // The admin plugin takes the config manager when it is built, so the
    // manager comes first. The other way round the plugin was never created
    // and this node answered 404 to everything.
    let config_manager =
        Arc::new(new_config_manager(&args.conf.clone().unwrap_or_default())?);
    let runtime =
        ProxyRuntime::new(config_manager.clone(), None, get_admin_addr(), true);
    ProxyRuntime::install_process_default(&runtime);
    let (_, error) = runtime.with_plugin_scope(|| {
        runtime.plugin_store().try_init(
            &HashMap::from([(name, proxy_plugin_info)]),
            None,
            runtime.location_store(),
        )
    });
    if !error.is_empty() {
        return Err(format!("init plugins fail: {error}").into());
    }
    tokio::runtime::Runtime::new()?.block_on(async {
        migrate_config_layout(&config_manager).await;
        process::apply_stored_traffic_config(&config_manager).await;
    });
    // `upgrade` stays false: this node does not take over listeners.
    // The configuration goes in at construction. `Server::new` would
    // snapshot pingora's own upgrade socket into `Bootstrap`, and a later
    // assignment would never reach the receiving half of an upgrade.
    let opt = Opt {
        daemon: args.daemon,
        ..Default::default()
    };
    // config::set_config_path(&args.conf);
    let mut my_server = server::Server::new_with_opt_and_conf(
        Some(opt),
        control_panel_server_conf(args.daemon),
    );
    // The one setting of what it stores that this node runs with: who
    // the proxies in front of it are, for the address a failed login is
    // counted by.
    let trusted_proxies =
        validate::new_trusted_proxies_service(config_manager.clone());
    let service_name = trusted_proxies.name().to_string();
    my_server.add_service(background_service(&service_name, trusted_proxies));
    let ctx = runtime.app_context(None);
    let ps = Server::new(&server_conf, ctx)?;
    let services = ps.run(my_server.configuration.clone())?;
    // See run(): bootstrap as a service, with the listener depending on it so
    // it waits for the inherited sockets instead of binding fresh ones.
    let bootstrap_handle = my_server.bootstrap_as_a_service();
    my_server
        .add_boxed_service(services.lb)
        .add_dependency(&bootstrap_handle);
    // Same shutdown as `run`. This service flushes while the runtimes are
    // still up (SIGTERM, SIGQUIT). Nothing here reads `basic.webhook`.
    my_server.add_service(background_service(
        "webhook_flush",
        webhook::WebhookFlushService,
    ));
    info!(target: LOG_TARGET, "Admin node server is running");
    let _ = get_start_time();

    let _ = &runtime;
    // `run`, not `run_forever`: it returns once the runtimes have exited.
    // A fast stop (SIGINT) never runs the flush service, so the same flush
    // runs once more here. This path writes no exit mark.
    my_server.run(server_run_args());
    process::remove_on_clean_exit();
    #[cfg(feature = "tracing")]
    pingap_otel::shutdown_all_providers();
    webhook::flush_pending_before_exit();
    pingap_logger::flush_application_log();
    std::process::exit(0);
}

fn apply_env_overlays<F>(args: &mut Args, get_from_env: &F)
where
    F: Fn(&str) -> String,
{
    if !args.daemon && !get_from_env("daemon").is_empty() {
        args.daemon = true;
    }
    if !args.upgrade && !get_from_env("upgrade").is_empty() {
        args.upgrade = true;
    }
    if args.log.is_none() {
        let log = get_from_env("log");
        if !log.is_empty() {
            args.log = Some(log);
        }
    }
    let mut addr = get_from_env("admin_addr");
    if args.admin.is_none() && !addr.is_empty() {
        let user = get_from_env("admin_user");
        let password = get_from_env("admin_password");
        if !user.is_empty() && !password.is_empty() {
            addr = plugin::admin_addr_with_credentials(&addr, &user, &password);
        }
        args.admin = Some(addr);
        args.admin_from_env = true;
    }
    if !args.cp && !get_from_env("cp").is_empty() {
        args.cp = true;
    }
    if !args.autorestart && !get_from_env("autorestart").is_empty() {
        args.autorestart = true;
    }
    if !args.autoreload && !get_from_env("autoreload").is_empty() {
        args.autoreload = true;
    }
    if !args.strict && !get_from_env("strict").is_empty() {
        args.strict = true;
    }
}

fn try_parse_arguments_from_with_env<I, T, F>(
    input: I,
    get_from_env: F,
) -> Result<Option<Args>, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
    F: Fn(&str) -> String,
{
    let mut arr = vec![];
    let mut exist_config_argument = false;
    for arg in input.into_iter().map(Into::into) {
        // `--upstream` builds the config from the command line, it conflicts
        // with `-c`, so the PINGAP_CONF fallback must not be applied either.
        for item in [
            "-c",
            "--conf",
            "--upstream",
            "--from-nginx",
            "--from-caddy",
            "--local-ca-export",
        ] {
            if arg == item
                || arg.to_string_lossy().starts_with(&format!("{item}="))
            {
                exist_config_argument = true;
            }
        }
        arr.push(arg);
    }
    let mut conf_from_env = false;
    if !exist_config_argument {
        let conf = get_from_env("conf");
        if !conf.is_empty() {
            arr.push(format!("-c={conf}").into());
            conf_from_env = true;
        }
    }

    if arr.contains(&OsString::from_str("--template").unwrap_or_default()) {
        return Ok(Some(Args {
            template: true,
            ..Default::default()
        }));
    }
    let mut args = match Args::try_parse_from(arr) {
        Ok(args) => args,
        Err(err)
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp
                    | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            let _ = err.print();
            return Ok(None);
        },
        Err(err) => return Err(err),
    };
    args.conf_from_env = conf_from_env;
    apply_env_overlays(&mut args, &get_from_env);
    Ok(Some(args))
}

fn parse_arguments_from<I, T>(input: I) -> Result<Option<Args>, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    try_parse_arguments_from_with_env(input, |key| {
        let k = format!("PINGAP_{key}").to_uppercase();
        std::env::var(k).unwrap_or_default()
    })
}

fn format_import_output(
    converted: &pingap_config::import::ImportResult,
    to_hcl: bool,
    to_kdl: bool,
) -> Result<String, Box<dyn Error>> {
    if to_hcl {
        let mut hcl = pingap_config::hcl::convert_toml_to_hcl(&converted.toml)?;
        if !converted.warnings.is_empty() {
            let mut header = String::new();
            for w in &converted.warnings {
                header.push_str(&format!("# TODO: {w}\n"));
            }
            hcl = format!("{header}\n{hcl}");
        }
        return Ok(hcl);
    }
    if to_kdl {
        let mut kdl = pingap_config::kdl::convert_toml_to_kdl(&converted.toml)?;
        if !converted.warnings.is_empty() {
            let mut header = String::new();
            for w in &converted.warnings {
                header.push_str(&format!("// TODO: {w}\n"));
            }
            kdl = format!("{header}\n{kdl}");
        }
        return Ok(kdl);
    }
    Ok(converted.toml.clone())
}

fn handle_import_args(args: &Args) -> Result<bool, Box<dyn Error>> {
    let (path, is_nginx) = if let Some(path) = args.from_nginx.as_deref() {
        (path, true)
    } else if let Some(path) = args.from_caddy.as_deref() {
        (path, false)
    } else {
        return Ok(false);
    };
    let target = std::path::Path::new(path);
    let converted = if is_nginx {
        pingap_config::import::convert_nginx_path_to_toml(target)
    } else {
        pingap_config::import::convert_caddy_path_to_toml(target)
    }?;
    for warning in &converted.warnings {
        eprintln!("warning: {warning}");
    }
    let output = format_import_output(&converted, args.to_hcl, args.to_kdl)?;
    print!("{output}");
    Ok(true)
}

fn export_local_ca_to_path(
    ca_dir: &std::path::Path,
    export_path: &std::path::Path,
) -> Result<String, Box<dyn Error>> {
    let written =
        pingap_certificate::export_local_ca_cert(ca_dir, export_path)?;
    Ok(pingap_certificate::local_ca_trust_instructions(&written))
}

fn handle_local_ca_export_arg(args: &Args) -> Result<bool, Box<dyn Error>> {
    let Some(export_path) = args.local_ca_export.as_deref() else {
        return Ok(false);
    };
    let instructions = export_local_ca_to_path(
        &pingap_certificate::default_local_ca_dir(),
        std::path::Path::new(export_path),
    )?;
    print!("{instructions}");
    Ok(true)
}

fn server_has_admin_plugin(config: &PingapConfig, server: &ServerConf) -> bool {
    if server.admin {
        return true;
    }
    server.locations.iter().any(|loc_name| {
        config
            .locations
            .get(loc_name)
            .and_then(|loc| loc.plugins.as_ref())
            .is_some_and(|plugins| {
                plugins.iter().any(|plugin_name| {
                    config
                        .plugins
                        .get(plugin_name)
                        .and_then(|conf| conf.get("category"))
                        .and_then(|val| val.as_str())
                        == Some("admin")
                })
            })
    })
}

fn collect_admin_server_listeners<'a>(
    config: &PingapConfig,
    servers: &'a [ServerConf],
) -> Vec<(&'a str, bool)> {
    servers
        .iter()
        .filter(|server| server_has_admin_plugin(config, server))
        .map(|server| (server.addr.as_str(), server.global_certificates))
        .collect()
}

fn warn_if_admin_insecure_http<'a>(
    admin_servers: impl IntoIterator<Item = (&'a str, bool)>,
) {
    let insecure_addrs =
        plugin::check_and_record_admin_insecure_http(admin_servers);
    if !insecure_addrs.is_empty() {
        warn!(
            target: LOG_TARGET,
            addrs = insecure_addrs.join(","),
            "admin server is listening over plaintext HTTP on a non-loopback address; bind to 127.0.0.1 or a unix socket, enable TLS, or tunnel over SSH/WireGuard"
        );
    }
}

fn start_access_logger(
    access_log: Option<&String>,
    my_server: &mut pingora::server::Server,
    application_log_paths: &mut Vec<pingap_logger::LogFiles>,
) -> Result<Option<tokio::sync::mpsc::Sender<BytesMut>>, Box<dyn Error>> {
    let (log_format, log_path) = parse_access_log_directive(access_log);
    if let Some(log_path) = log_path {
        let (tx, task) = open_async_logger(&log_path)?;
        if let Some(files) = task.get_log_files() {
            application_log_paths.push(files);
        }
        my_server.add_service(background_service("access_logger", task));
        Ok(Some(tx))
    } else if log_format.is_some() {
        // No destination: the lines go to the application log, and
        // through a task as well, so that the thread a request ends
        // on does not write them there itself.
        let (tx, task) = pingap_logger::new_application_logger();
        my_server.add_service(background_service("access_logger", task));
        Ok(Some(tx))
    } else {
        Ok(None)
    }
}

fn startup_missing_reference(
    read_only: bool,
    cp: bool,
    test: bool,
) -> pingap_config::MissingReference {
    // A configuration that is to run needs every `$ENV:` and `$FILE:` it
    // names, and `--test` says whether it has them. One that is only
    // printed, compared or copied may be looked at on a machine that has
    // none of them, as it could before there were references.
    if (read_only || cp) && !test {
        pingap_config::MissingReference::Keep
    } else {
        pingap_config::MissingReference::Refuse
    }
}

pub(crate) fn run() -> Result<(), Box<dyn Error>> {
    run_with_args(std::env::args_os())
}

pub(crate) fn run_with_args<I, T>(input: I) -> Result<(), Box<dyn Error>>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    pingap_util::set_pkg_version(env!("CARGO_PKG_VERSION"));
    let Some(args) = parse_arguments_from(input)? else {
        return Ok(());
    };
    run_with_parsed_args(args)
}

fn run_with_parsed_args(args: Args) -> Result<(), Box<dyn Error>> {
    // Handle template output request
    if args.template {
        println!("{TEMPLATE_CONFIG}");
        return Ok(());
    }
    if handle_import_args(&args)? {
        return Ok(());
    }
    if handle_local_ca_export_arg(&args)? {
        return Ok(());
    }

    // Set up admin node if specified
    if let Some(admin) = &args.admin {
        set_admin_addr(admin);
    }
    if args.cp && args.admin.is_some() {
        return run_admin_node(args);
    }

    let memory = match System::new() {
        Ok(mut sys) => {
            sys.refresh_memory();
            available_memory(
                sys.available_memory(),
                sys.cgroup_limits().map(|limits| limits.total_memory),
            )
        },
        // The cache then uses its own fallback budget.
        Err(_) => 0,
    };
    pingap_cache::update_available_memory(memory);

    // Initialize configuration. With `--upstream` the whole config is built
    // from the command line and kept in memory, so no config file is needed.
    let config_manager = if let Some(upstream) = &args.upstream {
        let mut config =
            quick_start::build_config(&quick_start::QuickStartParams {
                domains: args.domain.clone(),
                upstreams: upstream.clone(),
                cert: args.cert.clone(),
                key: args.key.clone(),
                addr: args.addr.clone(),
            })?;
        // Without a certificate the generated config asks let's encrypt for
        // one, and that has to survive a restart: issuing is rate limited.
        let acme_state_path = quick_start::acme_state_path(&config);
        if let Some(path) = &acme_state_path {
            let restored =
                quick_start::restore_acme_certificate(&mut config, path);
            // The logger is not initialized yet, but the operator needs to know
            // where the certificate is kept.
            println!(
                "acme state: {} ({})",
                path.to_string_lossy(),
                if restored {
                    "certificate restored"
                } else {
                    "no certificate yet, one will be requested"
                }
            );
        }
        if let Some(save_path) = &args.save_conf
            && !args.test
        {
            quick_start::save_config_blocking(&config, save_path)?;
            println!("saved quick-start config to: {save_path}");
            Arc::new(new_config_manager(save_path)?)
        } else {
            Arc::new(new_memory_config_manager(
                &toml::to_string_pretty(&config)?,
                acme_state_path,
            ))
        }
    } else {
        Arc::new(new_config_manager(&args.conf.clone().unwrap_or_default())?)
    };

    // Checking or converting a config is not the moment to rewrite it:
    // `pingap -t` on a directory used to split its combined file into one
    // file per category and rename the original.
    let read_only = args.test
        || args.to_hcl
        || args.to_kdl
        || args.sync.is_some()
        || args.diff.is_some();
    let missing_reference =
        startup_missing_reference(read_only, args.cp, args.test);
    let r = get_config(config_manager.clone(), !read_only, missing_reference);
    // A broken config is fatal on its own, but not with `--admin`: the admin
    // server has to come up so the configuration can be repaired through it.
    // Starting on an empty config is indistinguishable from a healthy server
    // that simply has nothing configured, though, so the reason has to be
    // reported. This runs before the logger exists, hence stderr.
    //
    // Not for a process that is to replace a running one: that one is
    // serving the config it loaded, and handing its listeners to a process
    // with nothing configured - because the storage could not be read just
    // now - would answer every request with a 404.
    //
    // Nor for a command that only reads the config. It starts no admin
    // server to repair anything with, and the admin address is often there
    // all the same, from the environment of a container: `--test` then
    // called a config that does not parse valid, and `--sync` wrote the
    // empty one over its target.
    let empty_config = |e: Box<dyn Error>| -> Result<
        (PingapConfig, pingap_config::PingapTomlConfig),
        Box<dyn Error>,
    > {
        if args.admin.is_none() || args.upgrade || read_only {
            return Err(e);
        }
        eprintln!(
            "load config fail, starting with an empty config so it can be fixed through the admin server: {e}"
        );
        Ok((PingapConfig::default(), Default::default()))
    };
    let (config, config_as_stored) = match r.recv() {
        Ok(Ok(conf)) => conf,
        Ok(Err(e)) => empty_config(e.into())?,
        Err(e) => empty_config(e.into())?,
    };

    config_manager.set_current_config(config.clone());
    pingap_core::set_trusted_proxies(&config.basic.trusted_proxies);

    // Convert config to HCL and output. As it is written: with the
    // includes replaced, the output kept the shared fragments and no entry
    // that referred to them.
    if args.to_hcl {
        let toml_str = as_written_toml(&config_as_stored)?;
        let hcl_str = pingap_config::hcl::convert_toml_to_hcl(&toml_str)?;
        println!("{hcl_str}");
        return Ok(());
    }

    // Convert config to KDL and output
    if args.to_kdl {
        let toml_str = as_written_toml(&config_as_stored)?;
        let kdl_str = pingap_config::kdl::convert_toml_to_kdl(&toml_str)?;
        println!("{kdl_str}");
        return Ok(());
    }

    // What would change if the other configuration replaced this one, the
    // way a reload reports it: credentials as checksums, and both sides
    // with their includes and references replaced.
    if let Some(other) = args.diff {
        let lines = diff_config(config.clone(), other).recv()??;
        if lines.is_empty() {
            println!("no difference");
        } else {
            println!("{}", lines.join("\n").trim_end());
        }
        return Ok(());
    }

    let mut application_log_paths = vec![];

    // Initialize logging system
    let (reload_handle, log_path) =
        pingap_logger::logger_try_init(pingap_logger::LoggerParams {
            capacity: config
                .basic
                .log_buffered_size
                .unwrap_or_default()
                .as_u64(),
            log: args.log.clone().unwrap_or_default(),
            level: config.basic.log_level.clone().unwrap_or_default(),
            json: config.basic.log_format_json.unwrap_or_default(),
        })?;
    if let Some(log_path) = log_path {
        application_log_paths.push(log_path);
    }
    if args.upstream.is_some()
        && config
            .certificates
            .values()
            .any(|cert| cert.local_ca == Some(true))
    {
        info!(
            target: LOG_TARGET,
            "local development CA enabled for quick-start domains; export and trust the root CA with: pingap --local-ca-export ./pingap-local-ca.pem"
        );
    }
    // sync config to other storage: validate schema and cross-entry plugin
    // names without binary- or runtime-bound checks that block syncing a
    // config intended for another build or machine.
    if let Some(sync_path) = args.sync {
        validate_for_sync(&config, &config_as_stored, args.strict)?;
        let r = sync_config(config_manager.clone(), sync_path);
        r.recv()??;
        info!(target: LOG_TARGET, "sync config success");
        return Ok(());
    }

    // After the logger is there, so that `--test` shows it like a start
    // does: the document is valid, and says something pingap does not read.
    validate::set_strict(args.strict);
    validate::check_unknown_keys(&config_as_stored)?;
    validate::check_build_keys(&config)?;
    validate::check_settings_without_effect(
        &config,
        &config,
        !args.cp && config_manager.support_events(),
    );

    config.validate()?;
    // Reject TLS version/cipher/per-cert settings the active backend cannot
    // apply and mismatched dual-certificate client-auth overrides. Must run
    // for `--test` too.
    validate_tls_config(&config)?;
    plugin::validate_plugin_references(&config)?;
    // Install aws-lc-rs before ACME / any other rustls user can race to install
    // a different CryptoProvider. No-op for the OpenSSL backend.
    install_default_crypto_provider();

    let basic_conf = &config.basic;

    webhook::set_webhook_notification_sender(basic_conf);
    process::set_shutdown_drain_delay(basic_conf.shutdown_drain_delay);

    // return if test mode
    if args.test {
        validate::validate_built(&config)?;
        info!(target: LOG_TARGET, "Validate config success");
        return Ok(());
    }

    let auto_restart_check_interval = basic_conf
        .auto_restart_check_interval
        .unwrap_or(Duration::from_secs(90));

    let configured_sock = configured_upgrade_sock(basic_conf);
    let upgrade_sock = upgrade_sock_path(
        configured_sock.clone(),
        process::handed_over_upgrade_sock(),
        args.upgrade,
    );
    if upgrade_sock != configured_sock {
        warn!(
            target: LOG_TARGET,
            configured = configured_sock,
            in_use = upgrade_sock,
            "basic.upgrade_sock is not the one the running process hands its sockets over on, which is kept: stop and start pingap to apply the new one"
        );
    }

    #[cfg(feature = "perf")]
    info!(target: LOG_TARGET, "Enable feature perf");

    // Who this process is, for what it says about itself: the name and
    // the labels of the deployment go into notifications, the access log
    // and the traces. The validation above has taken the labels.
    pingap_core::set_identity(pingap_core::Identity::new(
        basic_conf.name.as_deref(),
        pingap_core::parse_labels(
            basic_conf.labels.as_deref().unwrap_or_default(),
        )?,
    ));

    // Whether a restart is something this process can do: what the admin
    // and `--autorestart` go by.
    process::set_restart_mode(args.daemon);

    if let Ok(exec_path) = std::env::current_exe() {
        let mut cmd = process::RestartProcessCommand {
            exec_path,
            // Read here, before the server daemonizes and moves to `/`.
            current_dir: std::env::current_dir().ok(),
            ..Default::default()
        };
        if let Ok(env) = std::env::var("RUST_LOG") {
            cmd.log_level = env;
        }
        let new_args = restart_arguments(&args);
        // The readiness channel for the hand-over: a unix socket next to the
        // upgrade socket, plus the pid file both generations share so that a
        // daemon dying before it reports is noticed.
        cmd.ready_sock =
            std::path::PathBuf::from(format!("{upgrade_sock}.ready"));
        // And the upgrade socket itself, which the replacement is to wait
        // on whatever the configuration says by then.
        cmd.upgrade_sock.clone_from(&upgrade_sock);
        cmd.ready_timeout = config
            .basic
            .restart_ready_timeout
            .unwrap_or(process::DEFAULT_RESTART_READY_TIMEOUT);
        cmd.pid_file = config.basic.get_pid_file();
        cmd.args = new_args;
        process::set_restart_process_command(cmd);
    }

    let current_log_level = Arc::new(ArcSwap::from_pointee(
        config.basic.log_level.clone().unwrap_or_default(),
    ));
    let only_hot_reload = !args.autorestart || process::no_restart().is_some();
    let runtime = ProxyRuntime::new(
        config_manager.clone(),
        Some((reload_handle, current_log_level)),
        get_admin_addr(),
        only_hot_reload,
    );
    ProxyRuntime::install_process_default(&runtime);
    runtime.set_static_base_config(&config);

    let effective_upstreams = effective_upstreams_for_config(&config);
    runtime
        .upstream_store()
        .try_init(&effective_upstreams, webhook::get_webhook_sender())?;
    // Wire upstreams into Prometheus scrapes for per-backend gauges.
    #[cfg(feature = "tracing")]
    set_metrics_upstream_provider(runtime.upstream_provider());
    runtime.location_store().try_init(&config.locations)?;
    // And the locations, for the series of the ones that are gone.
    #[cfg(feature = "tracing")]
    set_metrics_location_provider(runtime.location_provider());
    runtime.server_locations_store().try_init(
        &config.servers,
        &config.locations,
        runtime.location_store(),
    );
    runtime
        .stream_store()
        .try_init(&config.streams, runtime.listeners())?;
    let certificates = config.certificates.clone();

    let opt = Opt {
        upgrade: args.upgrade,
        daemon: args.daemon,
        nocapture: false,
        test: false,
        conf: None,
    };
    let server_conf = new_server_config(&args, &config, &upgrade_sock);
    // The configuration has to be handed to the constructor, not assigned to
    // `my_server.configuration` afterwards. `Server::new` snapshots the
    // configuration it builds into a `Bootstrap`, and `Bootstrap` is what the
    // *receiving* half of a hot upgrade reads `upgrade_sock` from - a later
    // assignment never reaches it. The *sending* half reads
    // `Server::configuration` instead, so the two halves ended up looking for
    // each other on different sockets: the old process sent to our
    // `/tmp/pingap_upgrade.sock` while the new one listened on pingora's
    // default `/tmp/pingora_upgrade.sock`. Both then gave up, and the old
    // process shut down anyway because it had already signalled itself.
    let mut my_server =
        server::Server::new_with_opt_and_conf(Some(opt), server_conf);
    let server_conf = my_server.configuration.as_ref();
    info!(
        target: LOG_TARGET,
        tls_backend = pingap_certificate::TLS_BACKEND,
        pid_file = server_conf.pid_file,
        error_log = server_conf.error_log,
        upgrade_sock = server_conf.upgrade_sock,
        user = server_conf.user,
        group = server_conf.group,
        threads = server_conf.threads,
        work_stealing = server_conf.work_stealing,
        grace_period_seconds = server_conf.grace_period_seconds,
        graceful_shutdown_timeout_seconds =
            server_conf.graceful_shutdown_timeout_seconds,
        shutdown_drain_delay = {
            let delay = process::shutdown_drain_delay();
            (!delay.is_zero())
                .then(|| pingap_util::format_duration(delay).to_string())
        },
        upstream_keepalive_pool_size = server_conf.upstream_keepalive_pool_size,
        listener_tasks_per_fd = server_conf.listener_tasks_per_fd,
        "server configuration"
    );
    // With `tracing`, as the READMEs of both say, and not only with `full`:
    // a build with tracing and without image optimization had the two
    // compiled in and neither started.
    #[cfg(feature = "tracing")]
    {
        let sentry_dsn = basic_conf.sentry.clone().unwrap_or_default();
        if !sentry_dsn.is_empty() {
            match pingap_sentry::new_sentry_options(&sentry_dsn) {
                Ok(opts) => {
                    my_server.set_sentry_config(opts);
                },
                Err(e) => {
                    error!(error = e.to_string(), "sentry init fail");
                },
            }
        }
    }
    // Bootstrap runs as a service rather than up front so that a restart's
    // readiness report (next) can be ordered *before* it: bootstrap is where
    // the new process asks the old one for the listening sockets, and the
    // old one only hands them over after that report. Every listener below
    // declares a dependency on this handle: a listening service builds its
    // sockets from the inherited fds when it starts, and would bind fresh
    // ones if it ran first.
    let bootstrap_handle = my_server.bootstrap_as_a_service();
    // Started by `--autorestart`? Report readiness to the process that
    // spawned us right before bootstrap asks it for the listening sockets;
    // that report is what lets it send itself SIGQUIT.
    if let Some(service) = process::new_ready_notify_service() {
        let notify_handle =
            my_server.add_service(background_service("ready_notify", service));
        bootstrap_handle.add_dependency(&notify_handle);
    }
    // Whether the run before ended cleanly, and the mark of this one: once
    // the process has its sockets, a daemon after the fork that gives it
    // its pid. Where it is is worked out here, before the daemon changes
    // its directory.
    process::install_panic_hook();
    let conf_source = args
        .conf
        .as_deref()
        .or(args.save_conf.as_deref())
        .unwrap_or_default();
    process::init_traffic_runtime(conf_source, &config.basic, args.cp);
    let exit_mark =
        process::ExitMark::new(conf_source, &config.basic.get_pid_file());
    my_server
        .add_service(background_service(
            "exit_mark",
            process::ExitMarkService {
                mark: exit_mark,
                upgrade: args.upgrade,
            },
        ))
        .add_dependency(&bootstrap_handle);

    #[cfg(feature = "pyro")]
    if let Some(url) = &config.basic.pyroscope {
        my_server.add_service(background_service(
            "pyro_agent",
            pingap_pyroscope::new_agent_service(url),
        ));
    }

    info!(
        target: LOG_TARGET,
        plugins = plugin::plugin_factory().supported_plugins().join(","),
        "plugins are registered"
    );
    let (_, error) = runtime.with_plugin_scope(|| {
        runtime.plugin_store().try_init(
            &config.plugins,
            runtime.admin_addr().as_deref(),
            runtime.location_store(),
        )
    });
    if !error.is_empty() {
        // A plugin that does not build is fatal: logging it and going on
        // served its locations without it. With the admin server up a
        // fresh start stays, so the config can be repaired through it -
        // the locations naming the plugin reject their requests meanwhile.
        let admin_ready = get_admin_addr().is_some()
            && runtime
                .plugin_provider()
                .get(plugin::ADMIN_SERVER_PLUGIN)
                .is_some();
        // Not when this process is to replace a running one. That one is
        // serving, with the plugins it had built: exiting here leaves it
        // in place, while taking over would trade a working site for
        // locations that answer 500.
        if !admin_ready || args.upgrade {
            return Err(format!("init plugins fail: {error}").into());
        }
        error!(target: LOG_TARGET, error, "init plugins fail",);
    }

    let server_conf_list =
        servers_to_run(&config, get_admin_addr().as_deref())?;
    let admin_servers =
        collect_admin_server_listeners(&config, &server_conf_list);
    warn_if_admin_insecure_http(admin_servers);
    let mut current_listen_addresses = listen_addresses(&server_conf_list);
    append_stream_listen_addresses(
        &config.streams,
        &mut current_listen_addresses,
    );
    // What a restart compares the stored configuration with.
    process::set_listen_addresses(
        current_listen_addresses,
        planned_listen_addresses,
    );

    if let Some(addr) = &get_admin_addr() {
        let (server_conf, _, plugin_conf) = plugin::parse_admin_plugin(addr)?;
        let path = if let Some(path) = plugin_conf.get("path") {
            path.to_string()
        } else {
            "".to_string()
        };
        info!(
            target: LOG_TARGET,
            admin_addr = server_conf.addr,
            path, "admin plugin is created"
        );
        plugin::warn_if_admin_has_no_credentials(
            &plugin_conf,
            &server_conf.addr,
        );
    }

    // One of them listens on port 80, where a CA asks for the answer to
    // an http-01 challenge: a server of the configuration, or the one
    // that was added for it.
    let exits_80_server = server_conf_list
        .iter()
        .any(|item| listens_on_port_80(&item.addr));
    // What every span is from besides its service: the labels of the
    // deployment, its name where it has one of its own, and the version.
    #[cfg(feature = "tracing")]
    let trace_attributes =
        trace_attributes_from_identity(&pingap_core::get_identity());
    #[cfg(feature = "tracing")]
    {
        pingap_otel::set_resource_attributes(trace_attributes);
        let mut initial_exporters = Vec::new();
        for serve_conf in server_conf_list.iter() {
            if let Some(otlp_exporter) = serve_conf
                .otlp_exporter
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                // What `--test` refuses is not started with: read as if it
                // were not there, a sampler with a typo traces everything.
                pingap_otel::validate_endpoint(otlp_exporter).map_err(|e| {
                    format!("server \"{}\" is invalid: {e}", serve_conf.name)
                })?;
                initial_exporters
                    .push((serve_conf.name.clone(), otlp_exporter.to_string()));
            }
        }
        my_server.add_service(background_service(
            "otlp",
            OtelService::new(initial_exporters),
        ));
    }
    let certificate_provider = runtime.certificate_provider();
    #[cfg(feature = "tracing")]
    set_metrics_certificate_provider(certificate_provider.clone());

    let mut simple_background_service = BackgroundTaskService::new(
        "simple_background_service",
        Duration::from_secs(60),
        vec![
            (
                "validity_checker".to_string(),
                new_certificate_validity_service(
                    certificate_provider.clone(),
                    webhook::get_webhook_sender(),
                ),
            ),
            (
                "self_signed_certificate_stale".to_string(),
                new_self_signed_certificate_validity_service(),
            ),
            (
                "ocsp_stapling".to_string(),
                new_ocsp_stapling_service(certificate_provider.clone()),
            ),
            (
                "performance_metrics".to_string(),
                new_performance_metrics_log_service(
                    runtime.location_provider(),
                    runtime.upstream_provider(),
                ),
            ),
        ],
    );
    simple_background_service.set_immediately(true);
    simple_background_service.set_initial_delay(Some(Duration::from_secs(3)));

    if let Some(task) = new_storage_clear_service() {
        simple_background_service.add_task("storage_clear", task);
    }
    if !args.cp {
        simple_background_service
            .add_task("traffic_persist", process::new_traffic_persist_task());
        simple_background_service.add_task(
            "auto_backup",
            plugin::new_auto_backup_task(config_manager.clone()),
        );
    }

    let acme_enabled = std::env::var("PINGAP_DISABLE_ACME")
        .unwrap_or_default()
        .is_empty();
    if acme_enabled {
        simple_background_service.add_task(
            "lets_encrypt",
            new_lets_encrypt_service(
                config_manager.clone(),
                certificate_provider.clone(),
                webhook::get_webhook_sender(),
            ),
        );
    }

    let cert_report = runtime
        .certificate_store()
        .try_update_except(&certificates, |_| false);
    if !cert_report.updated.is_empty() {
        info!(
            target: LOG_TARGET,
            updated_certificates = cert_report.updated.join(","),
            "init certificates success"
        );
    }
    if !cert_report.error_messages.is_empty() {
        error!(
            target: LOG_TARGET,
            error = cert_report.error_messages,
            "parse certificate fail"
        );
    }

    // What a reload goes by when it is given a certificate of ACME:
    // whether the service above is there to hand it to, and whether a
    // server is there for the http-01 challenge - it cannot add one.
    runtime.set_acme_capabilities(acme_enabled, exits_80_server);

    for server_conf in server_conf_list {
        let listen_80_port = listens_on_port_80(&server_conf.addr);
        let access_logger = start_access_logger(
            server_conf.access_log.as_ref(),
            &mut my_server,
            &mut application_log_paths,
        )?;
        let ctx = runtime.app_context(access_logger);
        let mut ps = Server::new(&server_conf, ctx)?;
        // Every server on port 80, whether or not a certificate is
        // ordered with the http-01 challenge now: one may be after the
        // next reload, and a request is only taken as a challenge while
        // there is one.
        if listen_80_port {
            ps.enable_lets_encrypt();
        }
        #[cfg(feature = "tracing")]
        my_server.add_service(background_service(
            &format!("prometheus_push_{}", server_conf.name),
            ps.prometheus_push_service(),
        ));
        let services = ps.run(my_server.configuration.clone())?;
        my_server
            .add_boxed_service(services.lb)
            .add_dependency(&bootstrap_handle);
    }

    let access_log_base_dir = config
        .basic
        .working_directory
        .as_deref()
        .map(str::trim)
        .filter(|dir| !dir.is_empty())
        .map(std::path::PathBuf::from)
        .map(|dir| {
            if dir.is_relative() {
                std::env::current_dir()
                    .map_or_else(|_| dir.clone(), |cwd| cwd.join(&dir))
            } else {
                dir
            }
        })
        .or_else(|| std::env::current_dir().ok());

    for (name, stream_conf) in config.streams.iter() {
        let stream_logger = start_access_logger(
            stream_conf.access_log.as_ref(),
            &mut my_server,
            &mut application_log_paths,
        )?;
        let ctx = runtime
            .stream_context(my_server.configuration.clone(), stream_logger);
        let stream_server = pingap_proxy::StreamServer::new(
            name.clone(),
            stream_conf.clone(),
            ctx,
        )?;
        my_server
            .add_boxed_service(stream_server.build_service()?)
            .add_dependency(&bootstrap_handle);
    }

    pingap_proxy::set_access_log_files_hook(register_compressible_log_files);
    my_server.add_service(background_service(
        "access_log_runtime",
        AccessLogRuntimeService {
            base_dir: access_log_base_dir,
        },
    ));
    for files in application_log_paths {
        register_compressible_log_files(files);
    }
    let compress_config_manager = config_manager.clone();
    simple_background_service.add_task(
        "log_compress",
        new_dynamic_log_compress_service(move || {
            let current = compress_config_manager.get_current_config();
            build_log_compress_params(
                &current.basic,
                snapshot_compressible_log_files(),
            )
        }),
    );
    // A buffered application log is otherwise only written when the buffer
    // fills; this bounds the delay to one tick.
    if let Some(task) = pingap_logger::new_log_flush_service() {
        simple_background_service.add_task("log_flush", task);
    }

    if args.autorestart || args.autoreload {
        // `--autorestart` where no restart can be made is `--autoreload`:
        // what only a restart applies is said, and waits for one. Tried
        // all the same, it ended the container this process is the first
        // one of, the replacement included.
        let no_restart = process::no_restart().filter(|_| args.autorestart);
        if let Some(obstacle) = no_restart {
            warn!(
                target: LOG_TARGET,
                reason = obstacle.reason(),
                "--autorestart only reloads here: what a reload cannot apply is reported, and waits"
            );
        }
        if config_manager.support_observer() {
            my_server.add_service(background_service(
                "observer",
                new_observer_service(
                    runtime.clone(),
                    auto_restart_check_interval,
                ),
            ));
        } else {
            my_server.add_service(background_service(
                "auto_restart",
                new_auto_restart_service(
                    runtime.clone(),
                    auto_restart_check_interval,
                ),
            ));
        }
    }

    let name = simple_background_service.name().to_string();

    my_server.add_service(background_service(&name, simple_background_service));

    let upstream_health_check_task = new_upstream_health_check_task(
        runtime.upstream_provider(),
        Duration::from_secs(10),
        webhook::get_webhook_sender(),
    );
    let name = upstream_health_check_task.name().to_string();
    my_server
        .add_service(background_service(&name, upstream_health_check_task));

    my_server.add_service(background_service(
        "webhook_flush",
        webhook::WebhookFlushService,
    ));
    if !args.cp {
        my_server.add_service(background_service(
            "traffic_flush",
            process::TrafficFlushService,
        ));
    }

    let docker_labels_enabled =
        config.basic.docker_labels_enabled.unwrap_or_default() && !args.cp;
    runtime.set_docker_labels_reloadable(docker_labels_enabled);
    if docker_labels_enabled {
        my_server.add_service(background_service(
            "docker_labels",
            process::new_docker_label_service(runtime.clone()),
        ));
    }
    if config_manager.support_events() && !args.cp {
        my_server.add_service(background_service(
            "cache_purge",
            process::new_cache_purge_service(config_manager.clone()),
        ));
        my_server.add_service(background_service(
            "cluster_quota",
            process::ClusterQuotaService::with_registry(
                config_manager.clone(),
                runtime.cluster_quota_registry().clone(),
            ),
        ));
    }

    // What it does, which is not what it was asked for where no restart
    // can be made.
    let only_reloads = args.autorestart && process::no_restart().is_some();
    info!(
        target: LOG_TARGET,
        daemon = args.daemon,
        upgrade = args.upgrade,
        auto_restart = args.autorestart && !only_reloads,
        auto_reload = args.autoreload || only_reloads,
        control_plane = args.cp,
        "server is running"
    );
    let _ = get_start_time();

    let _ = &runtime;
    // `run`, not `run_forever`: it returns once the runtimes have exited, and
    // a fast shutdown (SIGINT) takes them down without running the flush
    // service, so the webhook gets one more chance to post its last batch
    // before the process goes.
    my_server.run(server_run_args());
    // The end of a fast stop (SIGINT), which says nothing as it begins:
    // the mark goes now. A graceful one took it away as it began.
    process::remove_on_clean_exit();
    process::flush_traffic_if_dirty();
    #[cfg(feature = "tracing")]
    pingap_otel::shutdown_all_providers();
    webhook::flush_pending_before_exit();
    // `exit` runs no destructors, so a buffered application log would keep
    // its last lines.
    pingap_logger::flush_application_log();
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    /// Regression: a `basic.upgrade_sock` changed while pingap ran took
    /// the service down at the next restart.
    #[test]
    fn test_upgrade_sock_path() {
        let path = |handed_over: Option<&str>, upgrade: bool| {
            upgrade_sock_path(
                "/run/new.sock".to_string(),
                handed_over.map(str::to_string),
                upgrade,
            )
        };
        // A start by itself goes by the configuration.
        assert_eq!("/run/new.sock", path(None, false));
        assert_eq!("/run/new.sock", path(None, true));
        // A replacement waits where the running process sends to.
        assert_eq!("/run/old.sock", path(Some("/run/old.sock"), true));
        // Not a process that takes over from nobody, with the variable
        // left in its environment.
        assert_eq!("/run/new.sock", path(Some("/run/old.sock"), false));
        assert_eq!("/run/new.sock", path(Some(""), true));
    }

    /// A control-panel node does not take the process settings of the
    /// configuration it stores. Only whether it daemonizes, and pingap's
    /// own upgrade socket, differ from pingora's defaults.
    #[test]
    fn test_control_panel_server_conf() {
        let defaults = server::configuration::ServerConf::default();
        assert_eq!("/tmp/pingora_upgrade.sock", defaults.upgrade_sock);
        for daemon in [false, true] {
            let conf = control_panel_server_conf(daemon);
            assert_eq!(daemon, conf.daemon);
            assert_eq!(DEFAULT_UPGRADE_SOCK, conf.upgrade_sock);
            assert_eq!(defaults.pid_file, conf.pid_file);
            assert_eq!(defaults.error_log, conf.error_log);
            assert_eq!(defaults.user, conf.user);
            assert_eq!(defaults.group, conf.group);
            assert_eq!(defaults.working_directory, conf.working_directory);
            assert_eq!(defaults.threads, conf.threads);
            assert_eq!(defaults.work_stealing, conf.work_stealing);
            assert_eq!(
                defaults.listener_tasks_per_fd,
                conf.listener_tasks_per_fd
            );
            assert_eq!(
                defaults.grace_period_seconds,
                conf.grace_period_seconds
            );
            assert_eq!(
                defaults.graceful_shutdown_timeout_seconds,
                conf.graceful_shutdown_timeout_seconds
            );
            assert_eq!(
                defaults.upstream_keepalive_pool_size,
                conf.upstream_keepalive_pool_size
            );
            assert_eq!(
                defaults.max_blocking_threads,
                conf.max_blocking_threads
            );
            assert_eq!(
                defaults.daemon_wait_for_ready,
                conf.daemon_wait_for_ready
            );
        }
    }

    /// The servers a process listens with, which a restart compares with
    /// the ones of the stored configuration.
    #[test]
    fn test_servers_to_run() {
        let config = |text: &str| {
            pingap_config::PingapTomlConfig::from_toml(text)
                .unwrap()
                .to_running_config(pingap_config::MissingReference::Refuse)
                .unwrap()
        };
        let addrs = |text: &str, admin: Option<&str>| {
            let mut addrs: Vec<String> = listen_addresses(
                &servers_to_run(&config(text), admin).unwrap(),
            )
            .into_iter()
            .map(|item| format!("{}/{:?}", item.addr, item.reuse_port))
            .collect();
            addrs.sort();
            addrs
        };
        let servers = r#"
[servers.web]
addr = "127.0.0.1:6118, [::1]:6118"
reuse_port = true

[servers.api]
addr = "127.0.0.1:6119"
"#;
        assert_eq!(
            vec![
                "127.0.0.1:6118/Some(true)",
                "127.0.0.1:6119/None",
                "[::1]:6118/Some(true)",
            ],
            addrs(servers, None)
        );
        // The admin has an address of its own, or shares a server's.
        assert_eq!(4, addrs(servers, Some("127.0.0.1:3018")).len());
        assert_eq!(3, addrs(servers, Some("127.0.0.1:6119")).len());

        // A certificate ordered over http-01 adds a server on port 80,
        // unless one is there.
        let acme = r#"
[certificates.site]
acme = "lets_encrypt"
domains = "example.com"
"#;
        assert_eq!(
            true,
            addrs(&format!("{servers}{acme}"), None)
                .contains(&"0.0.0.0:80/None".to_string())
        );
        let on_80 = r#"
[servers.http]
addr = "127.0.0.1:80"
"#;
        assert_eq!(
            false,
            addrs(&format!("{servers}{on_80}{acme}"), None)
                .contains(&"0.0.0.0:80/None".to_string())
        );

        let local_ca = r#"
[certificates.local_site]
local_ca = true
domains = "app.localhost"
"#;
        assert_eq!(
            false,
            addrs(&format!("{servers}{local_ca}"), None)
                .contains(&"0.0.0.0:80/None".to_string())
        );
    }

    #[test]
    fn test_append_stream_listen_addresses() {
        let cfg = pingap_config::PingapTomlConfig::from_toml(
            r#"
[upstreams.u]
addrs = ["127.0.0.1:1"]

[streams.tcp_s]
addr = "127.0.0.1:5300"
upstream = "u"

[streams.udp_s]
addr = "127.0.0.1:5300"
protocol = "udp"
upstream = "u"
"#,
        )
        .unwrap()
        .to_running_config(pingap_config::MissingReference::Refuse)
        .unwrap();
        let mut addrs = Vec::new();
        append_stream_listen_addresses(&cfg.streams, &mut addrs);
        assert_eq!(2, addrs.len());
        let udp = addrs
            .iter()
            .find(|item| item.protocol == process::ListenProtocol::Udp)
            .unwrap();
        assert_eq!("127.0.0.1:5300", udp.addr);
        assert_eq!(Some(true), udp.reuse_port);
        let tcp = addrs
            .iter()
            .find(|item| item.protocol == process::ListenProtocol::Tcp)
            .unwrap();
        assert_eq!("127.0.0.1:5300", tcp.addr);
        assert_eq!(None, tcp.reuse_port);
    }

    #[test]
    fn test_listens_on_port_80() {
        for addr in [
            "0.0.0.0:80",
            "[::]:80",
            "0.0.0.0:80,[::]:8080",
            "127.0.0.1:8080, 0.0.0.0:80",
            "0.0.0.0:443 , [::]:80 ,127.0.0.1:8080",
            // The host `unix`, not a socket path.
            "unix:80",
        ] {
            assert_eq!(true, listens_on_port_80(addr), "{addr}");
        }
        for addr in [
            "0.0.0.0:8080",
            "0.0.0.0:443,[::]:8080",
            "127.0.0.1:180",
            "",
            "unix:/tmp/app.sock",
            "unix:/tmp/app.sock:80",
            "127.0.0.1:8080,unix:/tmp/app.sock",
        ] {
            assert_eq!(false, listens_on_port_80(addr), "{addr}");
        }
        assert_eq!(true, listens_on_port_80("unix:/tmp/app.sock,127.0.0.1:80"));
    }

    #[test]
    fn test_available_memory_keeps_to_the_container() {
        let gb = 1024 * 1024 * 1024;
        assert_eq!(64 * gb, available_memory(64 * gb, None));
        assert_eq!(64 * gb, available_memory(64 * gb, Some(0)));
        assert_eq!(gb / 4, available_memory(64 * gb, Some(gb / 4)));
        // A limit above what there is changes nothing.
        assert_eq!(2 * gb, available_memory(2 * gb, Some(8 * gb)));
    }

    /// Regression: a restart handed the admin credentials and the config
    /// address to the new process as arguments, also when this process had
    /// been given them through the environment - which is done to keep
    /// them out of the process list.
    #[test]
    fn test_restart_arguments_leave_the_environment_alone() {
        let args = Args {
            conf: Some("etcd://user:pass@127.0.0.1:2379/pingap".to_string()),
            admin: Some("YWRtaW46MTIzMTIz@127.0.0.1:3018".to_string()),
            autoreload: true,
            ..Default::default()
        };
        // Given on the command line: passed on as they were.
        assert_eq!(
            vec![
                "-d",
                "-u",
                "-c=etcd://user:pass@127.0.0.1:2379/pingap",
                "--admin=YWRtaW46MTIzMTIz@127.0.0.1:3018",
                "--autoreload",
            ],
            restart_arguments(&args)
        );
        // Taken from the environment: the new process finds them there.
        let args = Args {
            conf_from_env: true,
            admin_from_env: true,
            ..args
        };
        assert_eq!(vec!["-d", "-u", "--autoreload"], restart_arguments(&args));
        // What the configuration is held to goes with the process.
        let args = Args {
            strict: true,
            ..args
        };
        assert_eq!(
            vec!["-d", "-u", "--autoreload", "--strict"],
            restart_arguments(&args)
        );
    }

    #[test]
    fn test_restart_arguments_use_saved_conf() {
        let args = Args {
            upstream: Some("127.0.0.1:3000".to_string()),
            domain: Some("app.example.com".to_string()),
            save_conf: Some("/tmp/pingap-quick-conf".to_string()),
            ..Default::default()
        };
        assert_eq!(
            vec!["-d", "-u", "-c=/tmp/pingap-quick-conf"],
            restart_arguments(&args)
        );
    }

    /// An entry may take a required field from its include, the `addrs`
    /// of an upstream for one. Such a config only reads as a whole with
    /// the includes put in, which is all a start may ask of it; printed,
    /// it keeps them.
    #[test]
    fn test_config_that_is_complete_only_with_its_include() {
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        std::fs::write(
            file.path(),
            r#"
[upstreams.api]
includes = ["pool"]

[storages.pool]
category = "config"
value = 'addrs = ["127.0.0.1:9001"]'
"#,
        )
        .unwrap();
        let manager = Arc::new(
            pingap_config::new_config_manager(&file.path().to_string_lossy())
                .unwrap(),
        );
        let (config, stored) =
            get_config(manager, false, pingap_config::MissingReference::Refuse)
                .recv()
                .unwrap()
                .unwrap();
        assert_eq!(
            vec!["127.0.0.1:9001".to_string()],
            config.upstreams["api"].addrs
        );
        let unexpanded = stored.to_pingap_config(false).unwrap();
        assert_eq!(true, unexpanded.upstreams["api"].addrs.is_empty());
        assert_eq!(true, unexpanded.validate().is_err());

        let text = as_written_toml(&stored).unwrap();
        assert_eq!(true, text.contains(r#"includes = ["pool"]"#), "{text}");
        assert_eq!(false, text.contains("addrs = []"), "{text}");
        let kdl = pingap_config::kdl::convert_toml_to_kdl(&text).unwrap();
        assert_eq!(true, kdl.contains(r#"includes "pool""#), "{kdl}");
        assert_eq!(false, kdl.contains("addrs \"127"), "{kdl}");
        let hcl = pingap_config::hcl::convert_toml_to_hcl(&text).unwrap();
        assert_eq!(true, hcl.contains("includes"), "{hcl}");
    }

    #[test]
    fn test_run_with_args_returns_err_on_invalid_flag_and_ok_on_version() {
        assert_eq!(
            true,
            super::run_with_args(["pingap", "--no-such-flag"]).is_err()
        );
        assert_eq!(true, super::run_with_args(["pingap", "--version"]).is_ok());
    }

    #[test]
    fn test_parse_arguments_overlays_daemon_and_upgrade_env() {
        let parsed = try_parse_arguments_from_with_env(
            ["my-gw", "-c=/tmp/x.toml"],
            |key| match key {
                "daemon" | "upgrade" => "1".to_string(),
                _ => String::new(),
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(true, parsed.daemon);
        assert_eq!(true, parsed.upgrade);
        assert_eq!(Some("/tmp/x.toml".to_string()), parsed.conf);
    }

    #[test]
    fn test_local_ca_export_cli_arg_and_instructions() {
        let parsed = try_parse_arguments_from_with_env(
            ["my-gw", "--local-ca-export", "./pingap-local-ca.pem"],
            |key| match key {
                "conf" => "/tmp/ignored.toml".to_string(),
                _ => String::new(),
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(None, parsed.conf);
        assert_eq!(
            Some("./pingap-local-ca.pem".to_string()),
            parsed.local_ca_export
        );

        let ca_dir = tempfile::tempdir().unwrap();
        let out_dir = tempfile::tempdir().unwrap();
        let out_file = out_dir.path().join("pingap-local-ca.pem");
        let instructions =
            export_local_ca_to_path(ca_dir.path(), &out_file).unwrap();
        assert!(out_file.is_file());
        let pem = std::fs::read_to_string(&out_file).unwrap();
        assert!(pem.contains("BEGIN CERTIFICATE"));
        assert!(!pem.contains("PRIVATE KEY"));
        assert!(instructions.contains("pingap-local-ca.pem"));
    }

    #[test]
    fn test_compressible_log_files_registry_and_params() {
        struct ClearGuard;
        impl Drop for ClearGuard {
            fn drop(&mut self) {
                COMPRESSIBLE_LOG_FILES.write().clear();
            }
        }
        static REGISTRY_LOCK: parking_lot::Mutex<()> =
            parking_lot::Mutex::new(());

        let _lock = REGISTRY_LOCK.lock();
        COMPRESSIBLE_LOG_FILES.write().clear();
        let _guard = ClearGuard;

        let f1 = pingap_logger::LogFiles {
            dir: "/var/log/pingap".to_string(),
            prefix: "access.log".to_string(),
        };
        let f2 = pingap_logger::LogFiles {
            dir: "/var/log/pingap".to_string(),
            prefix: "stream.log".to_string(),
        };
        register_compressible_log_files(f1.clone());
        register_compressible_log_files(f1.clone());
        register_compressible_log_files(f2.clone());
        assert_eq!(vec![f1, f2], snapshot_compressible_log_files());

        let mut basic = pingap_config::BasicConf::default();
        assert_eq!(
            true,
            build_log_compress_params(
                &basic,
                snapshot_compressible_log_files()
            )
            .is_none()
        );
        basic.log_compress_algorithm = Some("   ".to_string());
        assert_eq!(
            true,
            build_log_compress_params(
                &basic,
                snapshot_compressible_log_files()
            )
            .is_none()
        );
        basic.log_compress_algorithm = Some("gzip".to_string());
        basic.log_compress_level = Some(6);
        basic.log_compress_days_ago = Some(3);
        basic.log_compress_time_point_hour = Some(4);
        assert_eq!(
            true,
            build_log_compress_params(&basic, Vec::new()).is_none()
        );
        let params = build_log_compress_params(
            &basic,
            snapshot_compressible_log_files(),
        )
        .expect("params must build");
        let debug = format!("{params:?}");
        assert_eq!(true, debug.contains("compression: \"gzip\""), "{debug}");
        assert_eq!(true, debug.contains("level: 6"), "{debug}");
        assert_eq!(true, debug.contains("days_ago: 3"), "{debug}");
        assert_eq!(true, debug.contains("time_point_hour: 4"), "{debug}");
    }

    #[test]
    fn test_sync_allows_kept_references_and_other_build_settings_while_validating_plugin_names()
     {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.toml");
        let dst = dir.path().join("dst.toml");
        let src_toml = r#"
[basic]
webhook_min_level = "$ENV:PINGAP_SYNC_WH_LEVEL"
log_compress_algorithm = "$ENV:PINGAP_SYNC_LOG_ALG"
webhook_headers = ["$ENV:PINGAP_SYNC_WH_HDR"]
pyroscope = "http://pyroscope.internal:4040"
sentry = "https://key@sentry.internal/1"

[upstreams.api]
addrs = ["127.0.0.1:9001"]
send_proxy_protocol = "$ENV:PINGAP_SYNC_PP"
h1_upgrade = "$ENV:PINGAP_SYNC_H1"
discovery = "$ENV:PINGAP_SYNC_DISC"

[plugins.opt]
category = "image_optim"

[plugins.rate_sync]
category = "limit"
mode = "exact"
cluster_sync = true
max = 10

[locations.api]
upstream = "api"
path = "/api"
plugins = ["opt", "rate_sync"]

[servers.web]
addr = "127.0.0.1:8443"
global_certificates = true
tls_min_version = "TLSv1.2"
tls_ciphersuites = "TLS_AES_256_GCM_SHA384"
prometheus_metrics = "/metrics"
otlp_exporter = "http://otel.internal:4317"
locations = ["api"]

[certificates.a]
is_default = true
tls_client_auth = "none"

[certificates.b]
is_default = true
"#;
        std::fs::write(&src, src_toml).unwrap();

        super::run_with_args([
            "pingap",
            "-c",
            &src.to_string_lossy(),
            "--sync",
            &dst.to_string_lossy(),
        ])
        .unwrap();

        let synced = std::fs::read_to_string(&dst).unwrap();
        assert_eq!(
            true,
            synced.contains("$ENV:PINGAP_SYNC_WH_LEVEL"),
            "{synced}"
        );
        assert_eq!(
            true,
            synced.contains("$ENV:PINGAP_SYNC_LOG_ALG"),
            "{synced}"
        );
        assert_eq!(true, synced.contains("image_optim"), "{synced}");

        let stored =
            pingap_config::PingapTomlConfig::from_toml(src_toml).unwrap();
        let cfg = stored
            .to_running_config(pingap_config::MissingReference::Keep)
            .unwrap();
        validate_for_sync(&cfg, &stored, true).unwrap();

        // Undefined location plugin still fails sync validation.
        let bad_toml = format!(
            "{src_toml}\n[locations.broken]\nupstream = \"api\"\nplugins = [\"no_such_plugin\"]\n"
        );
        let bad_stored =
            pingap_config::PingapTomlConfig::from_toml(&bad_toml).unwrap();
        let bad_cfg = bad_stored
            .to_running_config(pingap_config::MissingReference::Keep)
            .unwrap();
        let err = validate_for_sync(&bad_cfg, &bad_stored, false)
            .unwrap_err()
            .to_string();
        assert_eq!(true, err.contains("no_such_plugin"), "{err}");

        // Unknown keys with `strict = true` still fail sync validation.
        let unknown_toml =
            src_toml.replacen("[basic]\n", "[basic]\nunknown_opt = 1\n", 1);
        let unknown_stored =
            pingap_config::PingapTomlConfig::from_toml(&unknown_toml).unwrap();
        let unknown_cfg = unknown_stored
            .to_running_config(pingap_config::MissingReference::Keep)
            .unwrap();
        assert_eq!(
            true,
            validate_for_sync(&unknown_cfg, &unknown_stored, true).is_err()
        );

        // `validate_for_sync` allows `pingap:admin` and `$ENV:`/`$FILE:` plugin names and
        // unresolved `rewrite`/`path`/`host` refs even without `--admin`, while still
        // validating concrete location routes via `validate_locations`.
        let sync_ref_toml = format!(
            r#"{src_toml}
[locations.admin_loc]
path = "/admin"
plugins = ["pingap:admin", "$ENV:PINGAP_SYNC_PLUGIN"]

[locations.ref_route]
upstream = "api"
path = "$ENV:PINGAP_SYNC_PATH"
host = "$FILE:/tmp/sync-host"
rewrite = "$ENV:PINGAP_SYNC_REWRITE"
"#
        );
        let sync_ref_stored =
            pingap_config::PingapTomlConfig::from_toml(&sync_ref_toml).unwrap();
        let sync_ref_cfg = sync_ref_stored
            .to_running_config(pingap_config::MissingReference::Keep)
            .unwrap();
        validate_for_sync(&sync_ref_cfg, &sync_ref_stored, true).unwrap();

        let bad_loc_toml = format!(
            r#"{src_toml}
[locations.bad_path]
upstream = "api"
path = "~[unclosed"
"#
        );
        let bad_loc_stored =
            pingap_config::PingapTomlConfig::from_toml(&bad_loc_toml).unwrap();
        let bad_loc_cfg = bad_loc_stored
            .to_running_config(pingap_config::MissingReference::Keep)
            .unwrap();
        assert!(
            validate_for_sync(&bad_loc_cfg, &bad_loc_stored, true).is_err()
        );

        let bad_rewrite_toml = format!(
            r#"{src_toml}
[locations.bad_rewrite]
upstream = "api"
path = "/bad"
rewrite = "^([unclosed /$1"
"#
        );
        let bad_rewrite_stored =
            pingap_config::PingapTomlConfig::from_toml(&bad_rewrite_toml)
                .unwrap();
        let bad_rewrite_cfg = bad_rewrite_stored
            .to_running_config(pingap_config::MissingReference::Keep)
            .unwrap();
        assert!(
            validate_for_sync(&bad_rewrite_cfg, &bad_rewrite_stored, true)
                .is_err()
        );
    }

    #[test]
    fn test_event_bus_config_manager_supports_events() {
        let hub = pingap_config::MemoryEventHub::new();
        let clustered = pingap_config::new_memory_config_manager_with_events(
            "",
            None,
            hub.for_peer("node-1"),
        );
        let standalone = pingap_config::new_memory_config_manager("", None);
        assert_eq!(true, clustered.support_events());
        assert_eq!(false, standalone.support_events());
    }

    #[test]
    fn test_startup_missing_reference_for_control_panel() {
        assert!(matches!(
            startup_missing_reference(false, true, false),
            pingap_config::MissingReference::Keep
        ));
        assert!(matches!(
            startup_missing_reference(false, true, true),
            pingap_config::MissingReference::Refuse
        ));
        assert!(matches!(
            startup_missing_reference(true, false, true),
            pingap_config::MissingReference::Refuse
        ));
        assert!(matches!(
            startup_missing_reference(true, false, false),
            pingap_config::MissingReference::Keep
        ));
        assert!(matches!(
            startup_missing_reference(false, false, false),
            pingap_config::MissingReference::Refuse
        ));
    }

    #[test]
    fn test_handle_import_args_directory_and_formats() {
        let dir = tempfile::tempdir().unwrap();
        let nginx_dir = dir.path().join("nginx");
        std::fs::create_dir_all(nginx_dir.join("conf.d")).unwrap();
        std::fs::write(
            nginx_dir.join("nginx.conf"),
            "http { include conf.d/*.conf; }",
        )
        .unwrap();
        std::fs::write(
            nginx_dir.join("conf.d/app.conf"),
            "server { listen 80; server_name dir.test; location / { proxy_pass http://127.0.0.1:8080; } }",
        )
        .unwrap();

        let args = Args {
            from_nginx: Some(nginx_dir.to_string_lossy().into_owned()),
            ..Default::default()
        };
        assert_eq!(true, handle_import_args(&args).unwrap());

        let converted =
            pingap_config::import::convert_nginx_path_to_toml(&nginx_dir)
                .unwrap();
        let hcl = format_import_output(&converted, true, false).unwrap();
        assert_eq!(true, hcl.contains("dir.test"));
        let kdl = format_import_output(&converted, false, true).unwrap();
        assert_eq!(true, kdl.contains("dir.test"));
    }
}
