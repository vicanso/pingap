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
use crate::process::get_admin_addr;
use crate::{plugin, process};
use bytes::BytesMut;
use pingap_config::PingapConfig;
use pingap_logger::{open_async_logger, parse_access_log_directive};
use pingap_proxy::{ServerConf, parse_from_conf};
use pingora::server;
use pingora::services::background::background_service;
use std::collections::HashMap;
use std::error::Error;
use tracing::warn;

pub(super) const DEFAULT_UPGRADE_SOCK: &str = "/tmp/pingap_upgrade.sock";

/// pingora's upgrade socket as the configuration has it:
/// `basic.upgrade_sock`, or the path pingap has always defaulted to.
pub(super) fn configured_upgrade_sock(
    basic_conf: &pingap_config::BasicConf,
) -> String {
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
pub(super) fn upgrade_sock_path(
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
pub(super) fn servers_to_run(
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
pub(super) fn listen_addresses(
    servers: &[ServerConf],
) -> Vec<process::ListenAddress> {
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
pub(super) fn append_stream_listen_addresses(
    streams: &HashMap<String, pingap_config::StreamConf>,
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

pub(super) fn planned_listen_addresses(
    config: &PingapConfig,
) -> Result<Vec<process::ListenAddress>, Box<dyn Error>> {
    let servers = servers_to_run(config, get_admin_addr().as_deref())?;
    let mut addrs = listen_addresses(&servers);
    append_stream_listen_addresses(&config.streams, &mut addrs);
    Ok(addrs)
}

pub(super) fn server_run_args() -> server::RunArgs {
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

fn apply_server_timeouts_and_pools(
    server_conf: &mut server::configuration::ServerConf,
    basic_conf: &pingap_config::BasicConf,
) {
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
    if let Some(dir) = &basic_conf.working_directory {
        server_conf.working_directory = Some(std::path::PathBuf::from(dir));
    }
}

fn apply_server_threading_and_offload(
    server_conf: &mut server::configuration::ServerConf,
    args: &Args,
    basic_conf: &pingap_config::BasicConf,
) {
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
        server_conf.work_stealing = work_stealing;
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
}

pub(super) fn new_server_config(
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
    apply_server_timeouts_and_pools(&mut server_conf, basic_conf);
    apply_server_threading_and_offload(&mut server_conf, args, basic_conf);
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

pub(super) struct AccessLogRuntimeService {
    pub(super) base_dir: Option<std::path::PathBuf>,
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
pub(super) fn available_memory(machine: u64, cgroup_limit: Option<u64>) -> u64 {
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
pub(super) fn listens_on_port_80(addr: &str) -> bool {
    addr.split(',').any(|addr| {
        let addr = addr.trim();
        // `unix:/tmp/app.sock:80` is a path, not port 80.
        !addr.starts_with("unix:/") && addr.ends_with(":80")
    })
}

fn location_has_admin_plugin(config: &PingapConfig, loc_name: &str) -> bool {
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
}

fn server_has_admin_plugin(config: &PingapConfig, server: &ServerConf) -> bool {
    server.admin
        || server
            .locations
            .iter()
            .any(|loc_name| location_has_admin_plugin(config, loc_name))
}

pub(super) fn collect_admin_server_listeners<'a>(
    config: &PingapConfig,
    servers: &'a [ServerConf],
) -> Vec<(&'a str, bool)> {
    servers
        .iter()
        .filter(|server| server_has_admin_plugin(config, server))
        .map(|server| (server.addr.as_str(), server.global_certificates))
        .collect()
}

pub(super) fn warn_if_admin_insecure_http<'a>(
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

pub(super) fn start_access_logger(
    access_log: Option<&String>,
    my_server: &mut server::Server,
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

pub(super) fn startup_missing_reference(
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
}
