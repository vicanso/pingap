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

use std::io;
use std::path::PathBuf;
use tracing::{info, warn};

#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::process;
#[cfg(unix)]
use std::time::Duration;
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static LOG_TARGET: &str = "main::process";

/// Environment variable through which a restarting pingap tells its
/// replacement where to report readiness: set on the spawned process by
/// [`super::restart_now`], read by [`new_ready_notify_service`] in the new one.
pub const READY_SOCK_ENV: &str = "PINGAP_READY_SOCK";

/// How often the wait looks at the spawned process and the pid file.
#[cfg(unix)]
const READY_POLL_INTERVAL: Duration = Duration::from_millis(200);

/// The listening end of the readiness channel. Bound before the replacement
/// is spawned; the socket file is removed again on drop, whichever way the
/// restart ends.
#[cfg(unix)]
pub(super) struct ReadyListener {
    path: PathBuf,
    listener: tokio::net::UnixListener,
}

#[cfg(unix)]
impl ReadyListener {
    pub(super) fn bind(path: &Path) -> io::Result<Self> {
        // A leftover from a restart that never completed would fail the bind.
        if let Err(e) = std::fs::remove_file(path)
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(e);
        }
        let listener = tokio::net::UnixListener::bind(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            listener,
        })
    }

    /// Waits for the replacement to connect and identify itself by pid.
    async fn accept(&self) -> io::Result<u32> {
        let (mut stream, _) = self.listener.accept().await?;
        let mut buf = [0u8; 32];
        let n = stream.read(&mut buf).await?;
        Ok(std::str::from_utf8(&buf[..n])
            .ok()
            .and_then(|pid| pid.trim().parse().ok())
            .unwrap_or_default())
    }
}

#[cfg(unix)]
impl Drop for ReadyListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(unix)]
fn check_spawned_child(
    child: &mut process::Child,
    new_pid: u32,
    spawned_exited: &mut bool,
    pid_file: &Path,
) -> io::Result<()> {
    if !*spawned_exited {
        match child.try_wait() {
            Ok(Some(status)) if !status.success() => {
                return Err(io::Error::other(format!(
                    "new process({new_pid}) exited with {status} before it was ready"
                )));
            },
            // With `-d` the spawned process leaves as soon as it has forked the
            // daemon; the pid file tracks it from here on.
            Ok(Some(_)) => *spawned_exited = true,
            Ok(None) => {},
            Err(e) => warn!(
                target: LOG_TARGET,
                new_pid, error = %e,
                "unable to check the new pingap process"
            ),
        }
        return Ok(());
    }
    if let Some(pid) = daemon_pid_from(pid_file)
        && !process_is_running(pid)
    {
        return Err(io::Error::other(format!(
            "new daemon({pid}) exited before it was ready"
        )));
    }
    Ok(())
}

/// Waits until the replacement reports that it is ready for the listening
/// sockets, or until it is clear that it never will.
///
/// Three things end the wait. Success: the replacement connects to the
/// readiness socket. Failure: the spawned process exits non-zero, or the
/// daemon it forked - found through the shared pid file - is gone before it
/// reported, or `ready_timeout` passes. Waiting here cannot deadlock the
/// hand-over: the replacement reports *before* its bootstrap asks this process
/// for the sockets, and those only leave on SIGQUIT.
#[cfg(unix)]
pub(super) async fn wait_for_ready(
    listener: ReadyListener,
    mut child: process::Child,
    new_pid: u32,
    ready_timeout: Duration,
    pid_file: &Path,
) -> io::Result<()> {
    let deadline = tokio::time::Instant::now() + ready_timeout;
    let mut poll = tokio::time::interval(READY_POLL_INTERVAL);
    let mut spawned_exited = false;
    // One accept future for the whole wait. `select!` drops the losing
    // branch every round, and a fresh `accept()` per iteration could be
    // dropped by a poll tick between accepting the connection and reading
    // the pid from it, silently losing the report and timing out.
    let accept = listener.accept();
    tokio::pin!(accept);
    loop {
        tokio::select! {
            accepted = &mut accept => {
                let daemon_pid = accepted?;
                info!(
                    target: LOG_TARGET,
                    new_pid, daemon_pid,
                    "new pingap process is ready for the sockets"
                );
                return Ok(());
            },
            _ = poll.tick() => {
                check_spawned_child(
                    &mut child,
                    new_pid,
                    &mut spawned_exited,
                    pid_file,
                )?;
                if tokio::time::Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "new process({new_pid}) did not report readiness within {ready_timeout:?}"
                        ),
                    ));
                }
            },
        }
    }
}

/// The pid the replacement's daemon wrote to the shared pid file, if any and
/// if it is not this process's own (pingora renames the old file away before
/// forking, but be safe).
#[cfg(unix)]
fn daemon_pid_from(pid_file: &Path) -> Option<i32> {
    let pid: i32 = std::fs::read_to_string(pid_file)
        .ok()?
        .trim()
        .parse()
        .ok()?;
    (pid != std::process::id() as i32).then_some(pid)
}

#[cfg(unix)]
fn process_is_running(pid: i32) -> bool {
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None).is_ok()
}

/// Reports readiness to the pingap that spawned this one. Runs as a service
/// the bootstrap service depends on, so the report goes out right before this
/// process asks the old one for the listening sockets - which the old one
/// only sends once it has that report.
pub struct ReadyNotifyService {
    path: PathBuf,
}

/// The service to run before bootstrap when this process was started by a
/// restart, `None` for a normal start. The variable is left in place: a
/// restart from this process sets a fresh value on the process it spawns.
pub fn new_ready_notify_service() -> Option<ReadyNotifyService> {
    let path = std::env::var_os(READY_SOCK_ENV)?;
    Some(ReadyNotifyService {
        path: PathBuf::from(path),
    })
}

#[async_trait::async_trait]
impl pingora::services::background::BackgroundService for ReadyNotifyService {
    async fn start_with_ready_notifier(
        &self,
        _shutdown: pingora::server::ShutdownWatch,
        ready_notifier: pingora::services::ServiceReadyNotifier,
    ) {
        match notify_ready(&self.path).await {
            Ok(()) => info!(
                target: LOG_TARGET,
                path = %self.path.display(),
                "reported readiness to the previous pingap process"
            ),
            // Not fatal here: the old process decides what silence means
            // (it abandons the restart and keeps serving), and bootstrap
            // must still run for the failure to surface on this side.
            Err(e) => warn!(
                target: LOG_TARGET,
                path = %self.path.display(), error = %e,
                "unable to report readiness to the previous pingap process"
            ),
        }
        ready_notifier.notify_ready();
    }
}

#[cfg(unix)]
async fn notify_ready(path: &Path) -> io::Result<()> {
    let mut stream = tokio::net::UnixStream::connect(path).await?;
    stream
        .write_all(std::process::id().to_string().as_bytes())
        .await?;
    stream.shutdown().await
}

#[cfg(not(unix))]
async fn notify_ready(_path: &PathBuf) -> io::Result<()> {
    Err(io::Error::other("readiness reporting needs unix sockets"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingora::services::background::BackgroundService;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_new_ready_notify_service_needs_the_env() {
        // The variable is never set in the test process.
        assert_eq!(true, new_ready_notify_service().is_none());
    }

    #[tokio::test]
    async fn test_ready_notify_service_missing_socket_still_notifies_ready() {
        let service = ReadyNotifyService {
            path: PathBuf::from("/nonexistent/pingap-missing-ready.sock"),
        };
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (ready_tx, ready_rx) = tokio::sync::watch::channel(false);
        let notifier = pingora::services::ServiceReadyNotifier::new(ready_tx);
        service
            .start_with_ready_notifier(shutdown_rx, notifier)
            .await;
        assert_eq!(true, *ready_rx.borrow());
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::*;
    use pingora::services::background::BackgroundService;
    use pretty_assertions::assert_eq;
    use std::process::Command;

    /// Short on purpose: AF_UNIX paths are capped at about 100 bytes and a
    /// TMPDIR can eat most of that.
    fn sock_path(tag: &str) -> PathBuf {
        PathBuf::from(format!(
            "/tmp/pingap-ready-{}-{tag}.sock",
            std::process::id()
        ))
    }

    #[tokio::test]
    async fn test_ready_channel_round_trip() {
        let path = sock_path("ok");
        let listener = ReadyListener::bind(&path).unwrap();
        // Stands in for the spawned process: alive for the whole wait.
        let child = Command::new("sleep").arg("5").spawn().unwrap();
        let new_pid = child.id();
        // Report and wait side by side, the way the two processes do.
        let (waited, reported) = tokio::join!(
            wait_for_ready(
                listener,
                child,
                new_pid,
                Duration::from_secs(5),
                Path::new("/nonexistent/pingap-test.pid"),
            ),
            notify_ready(&path),
        );
        reported.expect("the report must go through");
        waited.expect("the report must end the wait");
        // The socket file does not outlive the wait.
        assert_eq!(false, path.exists());
    }

    #[tokio::test]
    async fn test_ready_wait_notices_an_early_exit() {
        let path = sock_path("exit");
        let listener = ReadyListener::bind(&path).unwrap();
        let child = Command::new("sh").args(["-c", "exit 3"]).spawn().unwrap();
        let new_pid = child.id();
        let err = wait_for_ready(
            listener,
            child,
            new_pid,
            Duration::from_secs(5),
            Path::new("/nonexistent/pingap-test.pid"),
        )
        .await
        .expect_err("must fail");
        assert_eq!(
            true,
            err.to_string()
                .contains("exited with exit status: 3 before it was ready"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn test_ready_wait_times_out() {
        let path = sock_path("timeout");
        let listener = ReadyListener::bind(&path).unwrap();
        let child = Command::new("sleep").arg("5").spawn().unwrap();
        let new_pid = child.id();
        let err = wait_for_ready(
            listener,
            child,
            new_pid,
            Duration::from_millis(500),
            Path::new("/nonexistent/pingap-test.pid"),
        )
        .await
        .expect_err("must time out");
        assert_eq!(io::ErrorKind::TimedOut, err.kind());
        assert_eq!(false, path.exists());
    }

    #[tokio::test]
    async fn test_ready_wait_watches_updated_pid_file() {
        let mut dead_child = Command::new("true").spawn().unwrap();
        let dead_pid = dead_child.id();
        let _ = dead_child.wait().unwrap();
        assert_eq!(false, process_is_running(dead_pid as i32));

        let dir = tempfile::tempdir().unwrap();
        let old_pid_file = dir.path().join("old.pid");
        let new_pid_file = dir.path().join("new.pid");
        std::fs::write(&old_pid_file, format!("{}\n", std::process::id()))
            .unwrap();

        let path = sock_path("updated-pid");
        let listener = ReadyListener::bind(&path).unwrap();
        let child = Command::new("sh")
            .args([
                "-c",
                "printf '%s\\n' \"$1\" > \"$2\"",
                "_",
                &dead_pid.to_string(),
                &new_pid_file.to_string_lossy(),
            ])
            .spawn()
            .unwrap();
        let new_pid = child.id();
        let started = std::time::Instant::now();
        let err = wait_for_ready(
            listener,
            child,
            new_pid,
            Duration::from_secs(5),
            &new_pid_file,
        )
        .await
        .expect_err("must detect dead daemon in new pid_file");
        let elapsed = started.elapsed();

        assert_eq!(
            true,
            err.to_string().contains(&format!(
                "new daemon({dead_pid}) exited before it was ready"
            )),
            "{err}"
        );
        assert_eq!(
            true,
            elapsed < Duration::from_secs(1),
            "expected immediate failure from new pid_file, took {elapsed:?}"
        );
        assert_eq!(None, daemon_pid_from(&old_pid_file));
    }

    #[tokio::test]
    async fn test_ready_wait_post_fork_dead_daemon_pid_in_existing_pid_file() {
        let mut dead_child = Command::new("true").spawn().unwrap();
        let dead_pid = dead_child.id();
        let _ = dead_child.wait().unwrap();
        assert_eq!(false, process_is_running(dead_pid as i32));

        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("daemon.pid");
        std::fs::write(&pid_file, format!("{dead_pid}\n")).unwrap();

        let path = sock_path("dead-daemon");
        let listener = ReadyListener::bind(&path).unwrap();
        let child = Command::new("true").spawn().unwrap();
        let new_pid = child.id();

        let err = wait_for_ready(
            listener,
            child,
            new_pid,
            Duration::from_secs(5),
            &pid_file,
        )
        .await
        .expect_err("must detect dead daemon pid after fork exit");
        assert_eq!(
            true,
            err.to_string().contains(&format!(
                "new daemon({dead_pid}) exited before it was ready"
            )),
            "{err}"
        );
    }

    #[tokio::test]
    async fn test_ready_listener_bind_cleans_stale_socket_and_rejects_dir() {
        let path = sock_path("stale");
        {
            let _stale = std::os::unix::net::UnixListener::bind(&path).unwrap();
        }
        assert_eq!(true, path.exists());
        let listener = ReadyListener::bind(&path).unwrap();
        drop(listener);
        assert_eq!(false, path.exists());

        let dir = tempfile::tempdir().unwrap();
        let dir_collision = dir.path().join("ready.sock");
        std::fs::create_dir(&dir_collision).unwrap();
        let err = match ReadyListener::bind(&dir_collision) {
            Ok(_) => panic!("directory collision must fail bind"),
            Err(err) => err,
        };
        assert_ne!(io::ErrorKind::NotFound, err.kind());
    }

    #[test]
    fn test_daemon_pid_from_ignores_self_and_malformed_text() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.pid");
        assert_eq!(None, daemon_pid_from(&missing));

        let pid_file = dir.path().join("pingap.pid");
        std::fs::write(&pid_file, "   \n").unwrap();
        assert_eq!(None, daemon_pid_from(&pid_file));

        std::fs::write(&pid_file, "not-a-pid\n").unwrap();
        assert_eq!(None, daemon_pid_from(&pid_file));

        std::fs::write(&pid_file, format!("{}\n", std::process::id())).unwrap();
        assert_eq!(None, daemon_pid_from(&pid_file));

        std::fs::write(&pid_file, "424242\n").unwrap();
        assert_eq!(Some(424_242), daemon_pid_from(&pid_file));
    }

    #[tokio::test]
    async fn test_ready_notify_service_happy_path_reports_pid_and_notifies_ready()
     {
        let path = sock_path("svc-ok");
        let listener = ReadyListener::bind(&path).unwrap();
        let service = ReadyNotifyService { path: path.clone() };
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (ready_tx, ready_rx) = tokio::sync::watch::channel(false);
        let notifier = pingora::services::ServiceReadyNotifier::new(ready_tx);

        let (accepted, ()) = tokio::join!(
            listener.accept(),
            service.start_with_ready_notifier(shutdown_rx, notifier),
        );
        assert_eq!(std::process::id(), accepted.unwrap());
        assert_eq!(true, *ready_rx.borrow());
        drop(listener);
        assert_eq!(false, path.exists());
    }
}
