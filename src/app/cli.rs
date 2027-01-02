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

use crate::plugin;
use clap::Parser;
use pingap_config::ETCD_PROTOCOL;
use std::ffi::{OsStr, OsString};
use std::str::FromStr;
use std::sync::LazyLock;

pub(super) static TEMPLATE_CONFIG: &str = r###"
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
pub(super) struct Args {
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
    pub(super) conf: Option<String>,
    /// Upstream addresses ("host:port", comma separated). Starts a proxy
    /// straight from the command line, without a config file
    #[arg(long, conflicts_with = "conf")]
    pub(super) upstream: Option<String>,
    /// Domains served by the command line proxy (comma separated)
    #[arg(long, requires = "upstream", conflicts_with = "conf")]
    pub(super) domain: Option<String>,
    /// TLS certificate for the command line proxy: a PEM file, or a directory
    /// containing one (fullchain.pem, cert.pem, tls.crt, ...)
    #[arg(long, requires = "upstream", conflicts_with = "conf")]
    pub(super) cert: Option<String>,
    /// TLS private key for the command line proxy, defaults to the key found
    /// next to the certificate
    #[arg(long, requires = "cert", conflicts_with = "conf")]
    pub(super) key: Option<String>,
    /// Listen address of the command line proxy, defaults to 0.0.0.0:443 with
    /// a certificate and 0.0.0.0:80 without
    #[arg(long, requires = "upstream", conflicts_with = "conf")]
    pub(super) addr: Option<String>,
    /// Persist the generated quick-start configuration to a file, directory,
    /// or etcd URL, then run Pingap backed by that storage
    #[arg(
        long,
        requires = "upstream",
        conflicts_with = "conf",
        conflicts_with = "sync"
    )]
    pub(super) save_conf: Option<String>,
    /// Run server in background mode
    #[arg(short, long)]
    pub(super) daemon: bool,
    /// Enable hot upgrade from a running old server instance
    #[arg(short, long)]
    pub(super) upgrade: bool,
    /// Validate configuration without starting the server
    #[arg(short, long)]
    pub(super) test: bool,
    /// Application log: a file path (with `?rolling=...` etc.), `stdout`,
    /// `stderr` (the default) or a `syslog://` URL
    #[arg(long)]
    pub(super) log: Option<String>,
    /// Admin server address for management interface
    #[arg(long)]
    pub(super) admin: Option<String>,
    /// Enable control panel mode (admin-only, no service running)
    #[arg(long, conflicts_with = "upstream")]
    pub(super) cp: bool,
    /// Enable automatic server restart capability
    #[arg(short, long)]
    pub(super) autorestart: bool,
    /// Enable automatic config reload capability
    #[arg(long)]
    pub(super) autoreload: bool,
    /// Fail on config keys that are not known, or that this build has no
    /// feature for, instead of warning: at start, with --test, and for a
    /// reload
    #[arg(long)]
    pub(super) strict: bool,
    /// Sync configuration to specified storage location
    #[arg(long)]
    pub(super) sync: Option<String>,
    /// Output template configuration
    #[arg(long)]
    pub(super) template: bool,
    /// Convert configuration to HCL format and output
    #[arg(long)]
    pub(super) to_hcl: bool,
    /// Convert configuration to KDL format and output
    #[arg(long)]
    pub(super) to_kdl: bool,
    /// Import an Nginx configuration file or directory and output Pingap TOML
    #[arg(long, value_name = "PATH", conflicts_with = "from_caddy")]
    pub(super) from_nginx: Option<String>,
    /// Import a Caddyfile or directory and output Pingap TOML
    #[arg(long, value_name = "PATH", conflicts_with = "from_nginx")]
    pub(super) from_caddy: Option<String>,
    /// Export the local development Root CA public certificate to PATH and exit
    #[arg(long, value_name = "PATH")]
    pub(super) local_ca_export: Option<String>,
    /// Print what would change if the configuration at this address
    /// replaced the one of --conf, and exit
    #[arg(long, conflicts_with = "upstream")]
    pub(super) diff: Option<String>,
    /// Default threads for each server
    #[arg(long)]
    pub(super) threads: Option<usize>,
    /// Whether `conf` and `admin` were taken from the environment
    /// (`PINGAP_CONF`, `PINGAP_ADMIN_*`) and not from the command line.
    #[arg(skip)]
    pub(super) conf_from_env: bool,
    #[arg(skip)]
    pub(super) admin_from_env: bool,
}

fn resolve_admin_from_env<F>(args: &mut Args, get_from_env: &F)
where
    F: Fn(&str) -> String,
{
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
    resolve_admin_from_env(args, get_from_env);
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

fn is_config_source_arg(arg: &OsStr) -> bool {
    let text = arg.to_string_lossy();
    [
        "-c",
        "--conf",
        "--upstream",
        "--from-nginx",
        "--from-caddy",
        "--local-ca-export",
    ]
    .into_iter()
    .any(|item| arg == item || text.starts_with(&format!("{item}=")))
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
        if is_config_source_arg(&arg) {
            exist_config_argument = true;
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

pub(super) fn parse_arguments_from<I, T>(
    input: I,
) -> Result<Option<Args>, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    try_parse_arguments_from_with_env(input, |key| {
        let k = format!("PINGAP_{key}").to_uppercase();
        std::env::var(k).unwrap_or_default()
    })
}

fn resolve_storage_arg(path: &str) -> String {
    if path.starts_with(ETCD_PROTOCOL) {
        path.to_string()
    } else {
        pingap_util::resolve_path(path)
    }
}

/// The arguments the replacement process of a restart is started with.
pub(super) fn restart_arguments(args: &Args) -> Vec<String> {
    // What came from the environment stays there: the replacement
    // inherits it, and reads it the same way. Written out as
    // arguments, the password of the admin and the one in an etcd
    // address were in the process list for anyone on the machine,
    // which is what giving them through the environment avoids.
    let mut new_args = vec!["-d".to_string(), "-u".to_string()];
    if let Some(conf) = args.conf.as_ref().filter(|_| !args.conf_from_env) {
        new_args.push(format!("-c={}", resolve_storage_arg(conf)));
    } else if let Some(save_conf) = &args.save_conf {
        // Quick-start config was already persisted to `save_conf`; reload from
        // that storage on restart so any Admin edits survive.
        new_args.push(format!("-c={}", resolve_storage_arg(save_conf)));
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

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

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
    fn test_local_ca_export_cli_arg() {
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
    }
}
