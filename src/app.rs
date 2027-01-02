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

mod cli;
mod control_panel;
mod listeners;
mod oneshot;

pub(crate) use cli::git_hash;

use crate::process::{
    get_admin_addr, get_start_time, new_auto_restart_service,
    new_observer_service, set_admin_addr,
};
use crate::runtime::{ProxyRuntime, effective_upstreams_for_config};
use crate::{plugin, process, quick_start, validate, webhook};
use arc_swap::ArcSwap;
use cli::{Args, TEMPLATE_CONFIG, parse_arguments_from, restart_arguments};
use control_panel::run_admin_node;
use listeners::{
    AccessLogRuntimeService, append_stream_listen_addresses, available_memory,
    collect_admin_server_listeners, configured_upgrade_sock, listen_addresses,
    listens_on_port_80, new_server_config, planned_listen_addresses,
    server_run_args, servers_to_run, start_access_logger,
    startup_missing_reference, upgrade_sock_path, warn_if_admin_insecure_http,
};
use oneshot::{
    as_written_toml, diff_config, get_config, handle_import_args,
    handle_local_ca_export_arg, sync_config, validate_for_sync,
};
use pingap_acme::new_lets_encrypt_service;
use pingap_cache::new_storage_clear_service;
use pingap_certificate::{
    install_default_crypto_provider, new_certificate_validity_service,
    new_ocsp_stapling_service, new_self_signed_certificate_validity_service,
    validate_tls_config,
};
use pingap_config::{
    ConfigManager, PingapConfig, new_config_manager, new_memory_config_manager,
};
use pingap_core::BackgroundTaskService;
use pingap_logger::{
    LogCompressParams, LoggerReloadHandle, new_dynamic_log_compress_service,
};
#[cfg(feature = "tracing")]
use pingap_otel::OtelService;
use pingap_performance::new_performance_metrics_log_service;
#[cfg(feature = "tracing")]
use pingap_performance::{
    set_metrics_certificate_provider, set_metrics_location_provider,
    set_metrics_upstream_provider,
};
use pingap_proxy::{Server, ServerConf};
use pingora::server;
use pingora::server::configuration::Opt;
use pingora::services::ServiceHandle;
use pingora::services::background::background_service;
use std::error::Error;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use sysinfo::System;
use tracing::{error, info, warn};

static LOG_TARGET: &str = "main";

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

fn init_memory_budget() {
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
}

fn build_quick_start_config_manager(
    args: &Args,
    upstream: &str,
) -> Result<Arc<ConfigManager>, Box<dyn Error>> {
    let mut config =
        quick_start::build_config(&quick_start::QuickStartParams {
            domains: args.domain.clone(),
            upstreams: upstream.to_string(),
            cert: args.cert.clone(),
            key: args.key.clone(),
            addr: args.addr.clone(),
        })?;
    // Without a certificate the generated config asks let's encrypt for
    // one, and that has to survive a restart: issuing is rate limited.
    let acme_state_path = quick_start::acme_state_path(&config);
    if let Some(path) = &acme_state_path {
        let restored = quick_start::restore_acme_certificate(&mut config, path);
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
        return Ok(Arc::new(new_config_manager(save_path)?));
    }
    Ok(Arc::new(new_memory_config_manager(
        &toml::to_string_pretty(&config)?,
        acme_state_path,
    )))
}

fn build_startup_config_manager(
    args: &Args,
) -> Result<Arc<ConfigManager>, Box<dyn Error>> {
    // Initialize configuration. With `--upstream` the whole config is built
    // from the command line and kept in memory, so no config file is needed.
    if let Some(upstream) = &args.upstream {
        return build_quick_start_config_manager(args, upstream);
    }
    Ok(Arc::new(new_config_manager(
        &args.conf.clone().unwrap_or_default(),
    )?))
}

fn load_initial_config(
    args: &Args,
    config_manager: &Arc<ConfigManager>,
    read_only: bool,
) -> Result<(PingapConfig, pingap_config::PingapTomlConfig), Box<dyn Error>> {
    // Checking or converting a config is not the moment to rewrite it:
    // `pingap -t` on a directory used to split its combined file into one
    // file per category and rename the original.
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
    Ok((config, config_as_stored))
}

fn handle_read_only_inspection(
    args: &Args,
    config: &PingapConfig,
    config_as_stored: &pingap_config::PingapTomlConfig,
) -> Result<bool, Box<dyn Error>> {
    // Convert config to HCL and output. As it is written: with the
    // includes replaced, the output kept the shared fragments and no entry
    // that referred to them.
    if args.to_hcl {
        let toml_str = as_written_toml(config_as_stored)?;
        let hcl_str = pingap_config::hcl::convert_toml_to_hcl(&toml_str)?;
        println!("{hcl_str}");
        return Ok(true);
    }

    // Convert config to KDL and output
    if args.to_kdl {
        let toml_str = as_written_toml(config_as_stored)?;
        let kdl_str = pingap_config::kdl::convert_toml_to_kdl(&toml_str)?;
        println!("{kdl_str}");
        return Ok(true);
    }

    // What would change if the other configuration replaced this one, the
    // way a reload reports it: credentials as checksums, and both sides
    // with their includes and references replaced.
    if let Some(other) = &args.diff {
        let lines = diff_config(config.clone(), other.clone()).recv()??;
        if lines.is_empty() {
            println!("no difference");
        } else {
            println!("{}", lines.join("\n").trim_end());
        }
        return Ok(true);
    }

    Ok(false)
}

fn init_startup_logger(
    args: &Args,
    config: &PingapConfig,
    application_log_paths: &mut Vec<pingap_logger::LogFiles>,
) -> Result<LoggerReloadHandle, Box<dyn Error>> {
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
    Ok(reload_handle)
}

fn run_startup_validations(
    args: &Args,
    config: &PingapConfig,
    config_as_stored: &pingap_config::PingapTomlConfig,
    config_manager: &ConfigManager,
) -> Result<(), Box<dyn Error>> {
    // After the logger is there, so that `--test` shows it like a start
    // does: the document is valid, and says something pingap does not read.
    validate::set_strict(args.strict);
    validate::check_unknown_keys(config_as_stored)?;
    validate::check_build_keys(config)?;
    validate::check_settings_without_effect(
        config,
        config,
        !args.cp && config_manager.support_events(),
    );

    config.validate()?;
    // Reject TLS version/cipher/per-cert settings the active backend cannot
    // apply and mismatched dual-certificate client-auth overrides. Must run
    // for `--test` too.
    validate_tls_config(config)?;
    plugin::validate_plugin_references(config)?;
    // Install aws-lc-rs before ACME / any other rustls user can race to install
    // a different CryptoProvider. No-op for the OpenSSL backend.
    install_default_crypto_provider();
    Ok(())
}

fn configure_process_restart_and_identity(
    args: &Args,
    config: &PingapConfig,
) -> Result<String, Box<dyn Error>> {
    let basic_conf = &config.basic;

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
            ready_sock: PathBuf::from(format!("{upgrade_sock}.ready")),
            upgrade_sock: upgrade_sock.clone(),
            ready_timeout: config
                .basic
                .restart_ready_timeout
                .unwrap_or(process::DEFAULT_RESTART_READY_TIMEOUT),
            pid_file: config.basic.get_pid_file(),
            args: restart_arguments(args),
            ..Default::default()
        };
        if let Ok(env) = std::env::var("RUST_LOG") {
            cmd.log_level = env;
        }
        process::set_restart_process_command(cmd);
    }

    Ok(upgrade_sock)
}

fn init_runtime_stores(
    args: &Args,
    config: &PingapConfig,
    config_manager: Arc<ConfigManager>,
    reload_handle: LoggerReloadHandle,
) -> Result<Arc<ProxyRuntime>, Box<dyn Error>> {
    let current_log_level = Arc::new(ArcSwap::from_pointee(
        config.basic.log_level.clone().unwrap_or_default(),
    ));
    let only_hot_reload = !args.autorestart || process::no_restart().is_some();
    let runtime = ProxyRuntime::new(
        config_manager,
        Some((reload_handle, current_log_level)),
        get_admin_addr(),
        only_hot_reload,
    );
    ProxyRuntime::install_process_default(&runtime);
    runtime.set_static_base_config(config);

    let effective_upstreams = effective_upstreams_for_config(config);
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
    Ok(runtime)
}

fn create_pingora_server(
    args: &Args,
    config: &PingapConfig,
    upgrade_sock: &str,
) -> server::Server {
    let opt = Opt {
        upgrade: args.upgrade,
        daemon: args.daemon,
        nocapture: false,
        test: false,
        conf: None,
    };
    let server_conf = new_server_config(args, config, upgrade_sock);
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
    #[allow(unused_mut)]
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
        let sentry_dsn = config.basic.sentry.clone().unwrap_or_default();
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
    my_server
}

fn attach_process_lifecycle_services(
    args: &Args,
    config: &PingapConfig,
    my_server: &mut server::Server,
    bootstrap_handle: &ServiceHandle,
) {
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
        .add_dependency(bootstrap_handle);

    #[cfg(feature = "pyro")]
    if let Some(url) = &config.basic.pyroscope {
        my_server.add_service(background_service(
            "pyro_agent",
            pingap_pyroscope::new_agent_service(url),
        ));
    }
}

fn init_runtime_plugins(
    args: &Args,
    config: &PingapConfig,
    runtime: &Arc<ProxyRuntime>,
) -> Result<(), Box<dyn Error>> {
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
    Ok(())
}

fn register_listen_addresses_and_admin(
    config: &PingapConfig,
) -> Result<(Vec<ServerConf>, bool), Box<dyn Error>> {
    let server_conf_list = servers_to_run(config, get_admin_addr().as_deref())?;
    let admin_servers =
        collect_admin_server_listeners(config, &server_conf_list);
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
        let path = plugin_conf
            .get("path")
            .map(ToString::to_string)
            .unwrap_or_default();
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
    Ok((server_conf_list, exits_80_server))
}

#[cfg(feature = "tracing")]
fn attach_telemetry_service(
    server_conf_list: &[ServerConf],
    runtime: &Arc<ProxyRuntime>,
    my_server: &mut server::Server,
) -> Result<(), Box<dyn Error>> {
    // What every span is from besides its service: the labels of the
    // deployment, its name where it has one of its own, and the version.
    let trace_attributes =
        trace_attributes_from_identity(&pingap_core::get_identity());
    pingap_otel::set_resource_attributes(trace_attributes);
    let mut initial_exporters = Vec::new();
    for serve_conf in server_conf_list {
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
    set_metrics_certificate_provider(runtime.certificate_provider());
    Ok(())
}

#[cfg(not(feature = "tracing"))]
fn attach_telemetry_service(
    _server_conf_list: &[ServerConf],
    _runtime: &Arc<ProxyRuntime>,
    _my_server: &mut server::Server,
) -> Result<(), Box<dyn Error>> {
    Ok(())
}

fn build_periodic_tasks(
    args: &Args,
    config_manager: &Arc<ConfigManager>,
    runtime: &Arc<ProxyRuntime>,
) -> (BackgroundTaskService, bool) {
    let certificate_provider = runtime.certificate_provider();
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
                certificate_provider,
                webhook::get_webhook_sender(),
            ),
        );
    }
    (simple_background_service, acme_enabled)
}

fn init_startup_certificates(
    config: &PingapConfig,
    runtime: &Arc<ProxyRuntime>,
    acme_enabled: bool,
    exits_80_server: bool,
) {
    let cert_report = runtime
        .certificate_store()
        .try_update_except(&config.certificates, |_| false);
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
}

fn attach_proxy_listeners(
    config: &PingapConfig,
    server_conf_list: Vec<ServerConf>,
    runtime: &Arc<ProxyRuntime>,
    my_server: &mut server::Server,
    application_log_paths: &mut Vec<pingap_logger::LogFiles>,
    bootstrap_handle: &ServiceHandle,
) -> Result<(), Box<dyn Error>> {
    for server_conf in server_conf_list {
        let listen_80_port = listens_on_port_80(&server_conf.addr);
        let access_logger = start_access_logger(
            server_conf.access_log.as_ref(),
            my_server,
            application_log_paths,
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
            .add_dependency(bootstrap_handle);
    }

    for (name, stream_conf) in config.streams.iter() {
        let stream_logger = start_access_logger(
            stream_conf.access_log.as_ref(),
            my_server,
            application_log_paths,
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
            .add_dependency(bootstrap_handle);
    }

    Ok(())
}

fn resolve_access_log_base_dir(config: &PingapConfig) -> Option<PathBuf> {
    config
        .basic
        .working_directory
        .as_deref()
        .map(str::trim)
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
        .map(|dir| {
            if dir.is_relative() {
                std::env::current_dir()
                    .map_or_else(|_| dir.clone(), |cwd| cwd.join(&dir))
            } else {
                dir
            }
        })
        .or_else(|| std::env::current_dir().ok())
}

fn attach_reload_service(
    args: &Args,
    config_manager: &Arc<ConfigManager>,
    runtime: &Arc<ProxyRuntime>,
    my_server: &mut server::Server,
    auto_restart_check_interval: Duration,
) {
    if !args.autorestart && !args.autoreload {
        return;
    }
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
            new_observer_service(runtime.clone(), auto_restart_check_interval),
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

fn attach_background_services(
    args: &Args,
    config: &PingapConfig,
    runtime: &Arc<ProxyRuntime>,
    my_server: &mut server::Server,
    mut simple_background_service: BackgroundTaskService,
    application_log_paths: Vec<pingap_logger::LogFiles>,
) {
    let config_manager = runtime.config_manager();
    let auto_restart_check_interval = config
        .basic
        .auto_restart_check_interval
        .unwrap_or(Duration::from_secs(90));
    pingap_proxy::set_access_log_files_hook(register_compressible_log_files);
    my_server.add_service(background_service(
        "access_log_runtime",
        AccessLogRuntimeService {
            base_dir: resolve_access_log_base_dir(config),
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

    attach_reload_service(
        args,
        config_manager,
        runtime,
        my_server,
        auto_restart_check_interval,
    );

    let name = simple_background_service.name().to_string();
    my_server.add_service(background_service(&name, simple_background_service));

    let upstream_health_check_task =
        pingap_upstream::new_upstream_health_check_task(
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
}

fn run_with_parsed_args(args: Args) -> Result<(), Box<dyn Error>> {
    // Handle template output, imports, local CA export, or admin-only CP mode.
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
    if let Some(admin) = &args.admin {
        set_admin_addr(admin);
    }
    if args.cp && args.admin.is_some() {
        return run_admin_node(args);
    }

    init_memory_budget();
    let config_manager = build_startup_config_manager(&args)?;
    let read_only = args.test
        || args.to_hcl
        || args.to_kdl
        || args.sync.is_some()
        || args.diff.is_some();
    let (config, config_as_stored) =
        load_initial_config(&args, &config_manager, read_only)?;

    if handle_read_only_inspection(&args, &config, &config_as_stored)? {
        return Ok(());
    }

    let mut application_log_paths = vec![];
    let reload_handle =
        init_startup_logger(&args, &config, &mut application_log_paths)?;

    // sync config to other storage: validate schema and cross-entry plugin
    // names without binary- or runtime-bound checks that block syncing a
    // config intended for another build or machine.
    if let Some(sync_path) = args.sync {
        validate_for_sync(&config, &config_as_stored, args.strict)?;
        sync_config(config_manager.clone(), sync_path).recv()??;
        info!(target: LOG_TARGET, "sync config success");
        return Ok(());
    }

    run_startup_validations(
        &args,
        &config,
        &config_as_stored,
        &config_manager,
    )?;
    webhook::set_webhook_notification_sender(&config.basic);
    process::set_shutdown_drain_delay(config.basic.shutdown_drain_delay);

    // return if test mode
    if args.test {
        validate::validate_built(&config)?;
        info!(target: LOG_TARGET, "Validate config success");
        return Ok(());
    }

    let upgrade_sock = configure_process_restart_and_identity(&args, &config)?;
    let runtime = init_runtime_stores(
        &args,
        &config,
        config_manager.clone(),
        reload_handle,
    )?;

    let mut my_server = create_pingora_server(&args, &config, &upgrade_sock);
    // Bootstrap runs as a service rather than up front so that a restart's
    // readiness report can be ordered *before* it: bootstrap is where the new
    // process asks the old one for the listening sockets, and the old one only
    // hands them over after that report. Every listener below declares a
    // dependency on this handle: a listening service builds its sockets from
    // the inherited fds when it starts, and would bind fresh ones if it ran
    // first.
    let bootstrap_handle = my_server.bootstrap_as_a_service();
    attach_process_lifecycle_services(
        &args,
        &config,
        &mut my_server,
        &bootstrap_handle,
    );

    init_runtime_plugins(&args, &config, &runtime)?;
    let (server_conf_list, exits_80_server) =
        register_listen_addresses_and_admin(&config)?;
    attach_telemetry_service(&server_conf_list, &runtime, &mut my_server)?;

    let (simple_background_service, acme_enabled) =
        build_periodic_tasks(&args, &config_manager, &runtime);
    init_startup_certificates(&config, &runtime, acme_enabled, exits_80_server);

    attach_proxy_listeners(
        &config,
        server_conf_list,
        &runtime,
        &mut my_server,
        &mut application_log_paths,
        &bootstrap_handle,
    )?;
    attach_background_services(
        &args,
        &config,
        &runtime,
        &mut my_server,
        simple_background_service,
        application_log_paths,
    );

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

    #[test]
    fn test_run_with_args_returns_err_on_invalid_flag_and_ok_on_version() {
        assert_eq!(
            true,
            super::run_with_args(["pingap", "--no-such-flag"]).is_err()
        );
        assert_eq!(true, super::run_with_args(["pingap", "--version"]).is_ok());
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
}
