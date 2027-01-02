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

use super::LOG_TARGET;
use super::cli::Args;
use super::listeners::{
    DEFAULT_UPGRADE_SOCK, server_run_args, warn_if_admin_insecure_http,
};
use super::oneshot::migrate_config_layout;
use crate::process::{get_admin_addr, get_start_time};
use crate::runtime::ProxyRuntime;
use crate::{plugin, process, validate, webhook};
use pingap_config::new_config_manager;
use pingap_proxy::Server;
use pingora::server;
use pingora::server::configuration::Opt;
use pingora::services::background::background_service;
use std::collections::HashMap;
use std::error::Error;
use std::sync::Arc;
use tracing::info;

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

pub(super) fn run_admin_node(args: Args) -> Result<(), Box<dyn Error>> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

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
}
