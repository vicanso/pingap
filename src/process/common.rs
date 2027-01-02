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

pub(crate) use super::listen_check::{
    ListenAddress, ListenProtocol, set_listen_addresses,
};
#[cfg(unix)]
use super::listen_check::{
    check_listen_addresses, resolve_restart_pid_file, stored_restart_pid_file,
};
use super::ready_channel::READY_SOCK_ENV;
pub(crate) use super::ready_channel::new_ready_notify_service;
#[cfg(unix)]
use super::ready_channel::{ReadyListener, wait_for_ready};
use crate::webhook::send_notification;
use pingap_core::{NotificationData, NotificationLevel};
use std::io;
use std::path::PathBuf;
use std::process;
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::Duration;
use tracing::{error, info, warn};

static LOG_TARGET: &str = "main::process";

static START_TIME: LazyLock<Duration> =
    LazyLock::new(|| Duration::from_secs(pingap_core::now_sec()));

static ADMIN_ADDR: OnceLock<String> = OnceLock::new();

/// Sets the admin address for the application.
/// This address is used for administrative access and can only be set once.
///
/// # Arguments
/// * `addr` - The address string to use for admin access
pub fn set_admin_addr(addr: &str) {
    ADMIN_ADDR.get_or_init(|| addr.to_string());
}

/// Returns the currently configured admin address, if one is set.
///
/// Returns:
/// * `Option<String>` - The admin address if configured, None otherwise
pub fn get_admin_addr() -> Option<String> {
    ADMIN_ADDR.get().cloned()
}

/// Returns the process start time in seconds since startup.
///
/// Returns:
/// * `u64` - Number of seconds since the process started
pub fn get_start_time() -> u64 {
    START_TIME.as_secs()
}

#[derive(Debug, Default)]
pub struct RestartProcessCommand {
    pub exec_path: PathBuf,
    pub log_level: String,
    pub args: Vec<String>,
    /// The directory this process was started in, which the replacement is
    /// started in as well. A daemon runs in `/`, and a replacement started
    /// from there resolved every relative path of the command line and the
    /// config - `--log=logs/pingap.log` for one - against `/`.
    pub current_dir: Option<PathBuf>,
    /// Unix socket the replacement connects to once it is ready for the
    /// listening sockets; lives next to the upgrade socket.
    pub ready_sock: PathBuf,
    /// How long to wait for that before abandoning the restart.
    pub ready_timeout: Duration,
    /// The pid file both generations share. The replacement's daemon writes
    /// its pid there as soon as it has forked, which lets the wait notice a
    /// daemon that died before it could report.
    pub pid_file: String,
    /// The upgrade socket this process hands its listening sockets over
    /// on, which the replacement is told to wait on, see
    /// [`UPGRADE_SOCK_ENV`].
    pub upgrade_sock: String,
}

impl RestartProcessCommand {
    /// Spawns the replacement process **without waiting** for it to exit.
    ///
    /// The new process is started with `-d` (daemon) and `-u` (upgrade), so it
    /// daemonizes itself and takes over the listening sockets from the current
    /// process. We must NOT use `Command::output()` here: it blocks until the
    /// child exits and reads its stdout/stderr to EOF, which never happens for a
    /// long-running daemon, and it would keep this task blocked while the old
    /// process is being torn down. Return the child handle instead.
    ///
    /// stdout/stderr are **inherited**, not discarded. Pingora only redirects a
    /// daemon's stderr when `basic.error_log` is configured; otherwise it keeps
    /// whatever it was given (`Stdio::keep()`). Handing the child `/dev/null`
    /// here therefore threw away every diagnostic the new process produced
    /// before its own logger was up - which is exactly the window where a
    /// failed hot upgrade dies.
    #[cfg(unix)]
    fn exec(&self) -> io::Result<process::Child> {
        self.command().spawn()
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.exec_path);
        command
            .env(READY_SOCK_ENV, &self.ready_sock)
            .args(&self.args)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        // What this process was started with, where it was started with
        // one. Set to nothing for a process that had none, the replacement
        // took the empty value for a level and logged errors only: after
        // the first restart the application log was all but silent, the
        // access log lines that go to it included.
        if !self.log_level.trim().is_empty() {
            command.env("RUST_LOG", &self.log_level);
        }
        if !self.upgrade_sock.is_empty() {
            command.env(UPGRADE_SOCK_ENV, &self.upgrade_sock);
        }
        // Always propagate daemon/upgrade via env too so external library
        // binaries calling `run_with_args` with fixed arguments still take over
        // the listening sockets and daemonize across restarts.
        command.env("PINGAP_DAEMON", "1").env("PINGAP_UPGRADE", "1");
        // A directory that is gone by now cannot be started in; the
        // replacement then starts where this process is, as before.
        if let Some(dir) = self.current_dir.as_ref().filter(|dir| dir.is_dir())
        {
            command.current_dir(dir);
        }
        command
    }
}

static CMD: OnceLock<RestartProcessCommand> = OnceLock::new();

static RESTART_READY_TIMEOUT_MS: AtomicU64 =
    AtomicU64::new(DEFAULT_RESTART_READY_TIMEOUT.as_millis() as u64);

/// Updates how long [`restart_now`] waits for the replacement process to
/// report readiness before abandoning the restart.
pub fn set_restart_ready_timeout(timeout: Option<Duration>) {
    let ms = timeout
        .unwrap_or(DEFAULT_RESTART_READY_TIMEOUT)
        .as_millis()
        .min(u128::from(u64::MAX)) as u64;
    RESTART_READY_TIMEOUT_MS.store(ms, Ordering::Release);
}

/// Returns how long [`restart_now`] waits for replacement readiness.
pub fn restart_ready_timeout() -> Duration {
    Duration::from_millis(RESTART_READY_TIMEOUT_MS.load(Ordering::Acquire))
}

/// Sets the command configuration used for process restarts.
/// This configuration is stored statically and can only be set once.
///
/// # Arguments
/// * `data` - The restart command configuration to store
pub fn set_restart_process_command(data: RestartProcessCommand) {
    let ready_timeout = data.ready_timeout;
    if CMD.set(data).is_ok() {
        set_restart_ready_timeout(Some(ready_timeout));
    }
}

/// Why a process is not one that can be restarted by handing its
/// listening sockets to a new one.
///
/// A restart starts the replacement as a daemon and lets this process
/// exit. That is a restart where this process is a daemon itself, found
/// through its pid file. Anywhere else whoever started it - a container,
/// a service manager, a shell - sees the process it started end, and
/// takes the service for ended with it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum NoRestart {
    /// pingora hands sockets from one process to another on Linux only.
    Platform,
    /// The first process of a container. When it exits the container
    /// does, and takes the replacement with it: the restart ended, some
    /// minutes later, with nothing running.
    Container,
    /// In the foreground, under whatever started it.
    Foreground,
}

impl NoRestart {
    /// What it is called for the page of the admin, which says it in the
    /// language of whoever is looking.
    pub fn code(&self) -> &'static str {
        match self {
            NoRestart::Platform => "platform",
            NoRestart::Container => "container",
            NoRestart::Foreground => "foreground",
        }
    }
    /// What it is, for the log and for the answer to a request.
    pub fn reason(&self) -> &'static str {
        match self {
            NoRestart::Platform => {
                "a restart hands the listening sockets to a new process, which is done on Linux only: stop and start pingap instead"
            },
            NoRestart::Container => {
                "pingap is the first process of a container, which ends when this process does: restart the container instead"
            },
            NoRestart::Foreground => {
                "pingap runs in the foreground, and a restart would leave a daemon behind while this process exits: restart it where it was started (the service, the container), or run it as a daemon (-d)"
            },
        }
    }
}

/// What keeps a process from being restarted by a hand-over, if anything
/// does: one that runs on `linux` or not, as a `daemon` or not, with
/// `pid`.
fn restart_obstacle(linux: bool, daemon: bool, pid: u32) -> Option<NoRestart> {
    if !linux {
        return Some(NoRestart::Platform);
    }
    if daemon {
        return None;
    }
    if pid == 1 {
        return Some(NoRestart::Container);
    }
    Some(NoRestart::Foreground)
}

static NO_RESTART: OnceLock<Option<NoRestart>> = OnceLock::new();

/// Notes whether this process can be restarted by a hand-over, from how
/// it was started. Once, before anything asks.
pub fn set_restart_mode(daemon: bool) {
    NO_RESTART.get_or_init(|| {
        restart_obstacle(cfg!(target_os = "linux"), daemon, std::process::id())
    });
}

/// Why this process cannot be restarted by a hand-over, where it cannot.
pub fn no_restart() -> Option<NoRestart> {
    NO_RESTART.get().copied().flatten()
}

static PROCESS_RESTAR_COUNT: LazyLock<AtomicU8> =
    LazyLock::new(|| AtomicU8::new(0));
static PROCESS_RESTARTING: LazyLock<AtomicBool> =
    LazyLock::new(|| AtomicBool::new(false));

/// Environment variable through which a restarting pingap tells its
/// replacement which upgrade socket it sends the listening sockets to.
/// The replacement waits there, whatever `basic.upgrade_sock` is by then.
pub const UPGRADE_SOCK_ENV: &str = "PINGAP_UPGRADE_SOCK";

/// The upgrade socket of the process that started this one for a restart,
/// `None` for a process that was started any other way.
pub fn handed_over_upgrade_sock() -> Option<String> {
    std::env::var(UPGRADE_SOCK_ENV)
        .ok()
        .filter(|path| !path.is_empty())
}

/// Default for `basic.restart_ready_timeout`.
pub const DEFAULT_RESTART_READY_TIMEOUT: Duration = Duration::from_secs(60);

/// Initiates an immediate process restart.
///
/// This function will:
/// 1. Check if a restart is already in progress
/// 2. Send a notification about the restart
/// 3. Bind the readiness socket, then spawn the replacement process (with
///    `-d -u`, so it daemonizes and takes over the listeners) with the
///    socket's path in its environment
/// 4. Wait for the replacement to connect to that socket, which it does right
///    before its bootstrap asks this process for the listening sockets; abort
///    the restart if it exits, its daemon dies, or `restart_ready_timeout`
///    passes first (see [`wait_for_ready`])
/// 5. Send a SIGQUIT signal to the current process so it hands off the listening
///    sockets and exits gracefully
///
/// **Ordering matters.** Pingora's zero-downtime upgrade makes the *new* process
/// the fd receiver (it binds and listens on the upgrade socket, then `accept`s)
/// and the *old* process the fd sender (it `connect`s to that socket on SIGQUIT).
/// Both sides only retry the handshake for ~5s. If we signalled the old process
/// first and spawned the new one afterwards (the previous behaviour), the old
/// process could exhaust its retries and shut down before the new one finished
/// booting and bound the socket — leaving the old process exited and the new one
/// failing its bootstrap. So we start the new process first, then signal.
///
/// Note: pingora's fd transfer is **Linux only**. On other platforms
/// (e.g. macOS) the new `-u` process cannot acquire the listeners and exits;
/// use `--autoreload` (hot reload) for local development instead.
///
/// # Errors
/// Returns an error if:
/// - A restart is already in progress
/// - The restart command is not configured
/// - The restart command fails to spawn
#[cfg(unix)]
pub async fn restart_now() -> io::Result<()> {
    // Not started at all where it could only end with nothing running.
    if let Some(obstacle) = no_restart() {
        warn!(
            target: LOG_TARGET,
            reason = obstacle.reason(),
            "a restart is not something this process can do"
        );
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            obstacle.reason(),
        ));
    }
    let restarting = PROCESS_RESTARTING.swap(true, Ordering::Relaxed);
    if restarting {
        error!(target: LOG_TARGET, "pingap is restarting now");
        return Err(std::io::Error::new(
            io::ErrorKind::InvalidInput,
            "Pingap is restarting",
        ));
    }
    let Some(cmd) = CMD.get() else {
        PROCESS_RESTARTING.store(false, Ordering::Relaxed);
        return Err(std::io::Error::new(
            io::ErrorKind::NotFound,
            "Command not found",
        ));
    };
    // Before anything is announced or started.
    if let Err(e) = check_listen_addresses().await {
        PROCESS_RESTARTING.store(false, Ordering::Relaxed);
        error!(
            target: LOG_TARGET,
            error = %e,
            "a new listen address cannot be bound, not restarting"
        );
        return Err(e);
    }
    let target_pid_file = resolve_restart_pid_file(
        &stored_restart_pid_file(&cmd.pid_file).await,
        cmd.current_dir.as_deref(),
    );
    super::flush_traffic_if_dirty();
    info!(target: LOG_TARGET, "pingap will restart");
    send_notification(NotificationData {
        category: "restart".to_string(),
        message: format!("Restart now, pid:{}", std::process::id()),
        ..Default::default()
    })
    .await;

    // Bind the readiness socket before spawning, so the replacement can never
    // report to nobody ...
    let listener = match ReadyListener::bind(&cmd.ready_sock) {
        Ok(listener) => listener,
        Err(e) => {
            PROCESS_RESTARTING.store(false, Ordering::Relaxed);
            error!(
                target: LOG_TARGET,
                path = %cmd.ready_sock.display(), error = %e,
                "unable to bind the readiness socket, not restarting"
            );
            return Err(e);
        },
    };
    // ... then start it, so it can bind the upgrade socket and wait to receive
    // the listening fds ...
    let child = match cmd.exec() {
        Ok(child) => child,
        Err(e) => {
            PROCESS_RESTARTING.store(false, Ordering::Relaxed);
            return Err(e);
        },
    };
    let new_pid = child.id();
    info!(
        target: LOG_TARGET,
        new_pid,
        "new pingap process spawned, sending sockets to it"
    );

    // A successful spawn only means `execve` worked. The signal below is a
    // point of no return: pingora stops accepting once its close timeout
    // elapses and exits when the grace period does, so signalling ourselves
    // next to a replacement that already died takes the whole service down -
    // several minutes later, which makes it look unrelated to the restart.
    if let Err(e) = wait_for_ready(
        listener,
        child,
        new_pid,
        restart_ready_timeout(),
        &target_pid_file,
    )
    .await
    {
        PROCESS_RESTARTING.store(false, Ordering::Relaxed);
        error!(
            target: LOG_TARGET,
            new_pid, error = %e,
            "new pingap process is not ready, keeping the current one"
        );
        return Err(e);
    }

    // ... then signal the current process to transfer its sockets and exit.
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(std::process::id() as i32),
        nix::sys::signal::SIGQUIT,
    )?;
    Ok(())
}

/// Initiates an immediate process restart (Windows systems - not supported)
#[cfg(windows)]
pub async fn restart_now() -> io::Result<()> {
    return Err(io::Error::new(
        io::ErrorKind::Other,
        "Not support restart".to_string(),
    ));
}

/// Schedules a process restart after a 60-second delay.
///
/// This function will:
/// 1. Increment the restart counter
/// 2. Wait 60 seconds
/// 3. Verify no other restart was requested during the wait
/// 4. Execute the restart if this is still the most recent restart request
///
/// If the restart fails, an error notification will be sent.
pub async fn restart() {
    let count = PROCESS_RESTAR_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    tokio::time::sleep(Duration::from_secs(60)).await;
    if count == PROCESS_RESTAR_COUNT.load(Ordering::Relaxed)
        && let Err(e) = restart_now().await
    {
        error!(
            target: LOG_TARGET,
            error = %e,
            "restart fail"
        );
        send_notification(NotificationData {
            level: NotificationLevel::Error,
            category: "restart_fail".to_string(),
            message: e.to_string(),
            ..Default::default()
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    /// Regression: a restart asked of the first process of a container
    /// handed the sockets to a daemon and exited, which ended the
    /// container, the daemon included.
    #[test]
    fn test_restart_obstacle() {
        // A daemon on Linux, whatever its pid.
        assert_eq!(None, restart_obstacle(true, true, 4321));
        assert_eq!(None, restart_obstacle(true, true, 1));
        assert_eq!(
            Some(NoRestart::Container),
            restart_obstacle(true, false, 1)
        );
        assert_eq!(
            Some(NoRestart::Foreground),
            restart_obstacle(true, false, 4321)
        );
        // Nowhere else, as whatever.
        assert_eq!(Some(NoRestart::Platform), restart_obstacle(false, true, 7));
        assert_eq!(
            Some(NoRestart::Platform),
            restart_obstacle(false, false, 1)
        );
        for obstacle in [
            NoRestart::Platform,
            NoRestart::Container,
            NoRestart::Foreground,
        ] {
            assert_eq!(false, obstacle.code().is_empty());
            assert_eq!(false, obstacle.reason().is_empty());
        }
    }

    /// Regression: a replacement went by the `basic.upgrade_sock` of the
    /// stored configuration, and waited on a path the running process
    /// never sent to.
    #[test]
    fn test_replacement_is_told_the_upgrade_sock() {
        let told = |upgrade_sock: &str| {
            RestartProcessCommand {
                exec_path: PathBuf::from("pwd"),
                upgrade_sock: upgrade_sock.to_string(),
                ..Default::default()
            }
            .command()
            .get_envs()
            .find(|(name, _)| *name == UPGRADE_SOCK_ENV)
            .map(|(_, value)| value.map(|value| value.to_os_string()))
        };
        assert_eq!(None, told(""));
        assert_eq!(
            Some(Some("/run/pingap_upgrade.sock".into())),
            told("/run/pingap_upgrade.sock")
        );
    }

    #[test]
    fn test_restart_command_carries_daemon_and_upgrade_in_env() {
        let cmd = RestartProcessCommand {
            exec_path: PathBuf::from("/bin/true"),
            ready_sock: PathBuf::from("/tmp/pingap-ready-env-check.sock"),
            upgrade_sock: "/tmp/pingap_upgrade.sock".to_string(),
            args: vec![
                "-d".to_string(),
                "-u".to_string(),
                "-c=/tmp/pingap.toml".to_string(),
            ],
            ..Default::default()
        };
        let command = cmd.command();
        let envs: Vec<(String, String)> = command
            .get_envs()
            .filter_map(|(k, v)| {
                Some((
                    k.to_string_lossy().into_owned(),
                    v?.to_string_lossy().into_owned(),
                ))
            })
            .collect();
        assert_eq!(
            true,
            envs.iter()
                .any(|(k, v)| k == "PINGAP_DAEMON" && !v.is_empty()),
            "expected PINGAP_DAEMON in restart env, got {envs:?}"
        );
        assert_eq!(
            true,
            envs.iter()
                .any(|(k, v)| k == "PINGAP_UPGRADE" && !v.is_empty()),
            "expected PINGAP_UPGRADE in restart env, got {envs:?}"
        );
        assert_eq!(
            true,
            envs.iter()
                .any(|(k, v)| k == READY_SOCK_ENV && !v.is_empty()),
            "expected {READY_SOCK_ENV} in restart env, got {envs:?}"
        );
    }

    #[tokio::test]
    async fn test_restart_ready_timeout() {
        struct ResetGuard;
        impl Drop for ResetGuard {
            fn drop(&mut self) {
                set_restart_ready_timeout(None);
            }
        }

        let _lock = crate::process::SHUTDOWN_STATE_TEST_LOCK.lock().await;
        let _guard = ResetGuard;
        set_restart_ready_timeout(None);
        assert_eq!(DEFAULT_RESTART_READY_TIMEOUT, restart_ready_timeout());

        set_restart_process_command(RestartProcessCommand {
            ready_timeout: Duration::from_secs(25),
            ..Default::default()
        });
        assert_eq!(Duration::from_secs(25), restart_ready_timeout());

        // Subsequent calls when CMD is already initialized must not overwrite.
        set_restart_process_command(RestartProcessCommand {
            ready_timeout: Duration::from_secs(99),
            ..Default::default()
        });
        assert_eq!(Duration::from_secs(25), restart_ready_timeout());

        set_restart_ready_timeout(Some(Duration::from_secs(15)));
        assert_eq!(Duration::from_secs(15), restart_ready_timeout());

        set_restart_ready_timeout(None);
        assert_eq!(DEFAULT_RESTART_READY_TIMEOUT, restart_ready_timeout());

        set_restart_ready_timeout(Some(Duration::MAX));
        assert_eq!(Duration::from_millis(u64::MAX), restart_ready_timeout());
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::*;
    use pretty_assertions::assert_eq;

    /// Regression: the replacement was started wherever the old process
    /// happened to be - `/` for a daemon - and resolved its relative paths
    /// from there.
    #[test]
    fn test_replacement_starts_in_the_original_directory() {
        // And with the `RUST_LOG` this process had, or none: an empty one
        // is a level to the replacement, the one that logs errors only.
        let rust_log = |log_level: &str| {
            RestartProcessCommand {
                exec_path: PathBuf::from("pwd"),
                log_level: log_level.to_string(),
                ..Default::default()
            }
            .command()
            .get_envs()
            .find(|(name, _)| *name == "RUST_LOG")
            .map(|(_, value)| value.map(|value| value.to_os_string()))
        };
        assert_eq!(None, rust_log(""));
        assert_eq!(None, rust_log(" "));
        assert_eq!(Some(Some("debug".into())), rust_log("debug"));

        let dir = tempfile::tempdir().unwrap();
        let started_in = |current_dir: Option<PathBuf>| {
            let output = RestartProcessCommand {
                exec_path: PathBuf::from("pwd"),
                current_dir,
                ..Default::default()
            }
            .command()
            .stdout(Stdio::piped())
            .output()
            .unwrap();
            PathBuf::from(String::from_utf8_lossy(&output.stdout).trim())
                .canonicalize()
                .unwrap()
        };
        assert_eq!(
            dir.path().canonicalize().unwrap(),
            started_in(Some(dir.path().to_path_buf()))
        );
        // A directory that no longer exists does not fail the restart.
        let here = std::env::current_dir().unwrap().canonicalize().unwrap();
        assert_eq!(here, started_in(Some(dir.path().join("gone"))));
        assert_eq!(here, started_in(None));
    }
}
