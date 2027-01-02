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

use super::{Error, Result, Validate, serialize_byte_size};
use crate::reference::{is_reference, label_to_check};
use bytesize::ByteSize;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tempfile::tempfile_in;
use url::Url;

/// Basic configuration options for the application
#[derive(Debug, Default, Deserialize, Clone, Serialize)]
pub struct BasicConf {
    /// What this deployment is called, `pingap` unless set. It is who a
    /// notification is from, and `{$name}` in an access log.
    pub name: Option<String>,
    /// What tells this deployment from the others, each `key:value`:
    /// `cluster:sh-prod`, `env:prod`. They go into notifications, into the
    /// access log where its format asks for one (`{$label:cluster}`) and
    /// into the traces. A value may be `$ENV:NAME`.
    pub labels: Option<Vec<String>>,
    /// Error page template
    pub error_template: Option<String>,
    /// Path to PID file (default: /run/pingap.pid)
    pub pid_file: Option<String>,
    /// File the daemon redirects its stderr to. Only used with `--daemon`:
    /// without it the daemonized process keeps whatever stderr it inherited,
    /// which is the spawning terminal for a manual start and `/dev/null` for a
    /// process spawned by an auto restart. Set this to keep the panics and the
    /// early startup errors that happen before the logger is initialized.
    pub error_log: Option<String>,
    /// Unix domain socket path for graceful upgrades(default: /tmp/pingap_upgrade.sock)
    pub upgrade_sock: Option<String>,
    /// Working directory the daemon switches to right after forking, only
    /// used together with `--daemon`. Unset keeps pingora's default.
    pub working_directory: Option<String>,
    /// How long `--autorestart` waits for the replacement process to report
    /// that it is ready for the listening sockets before abandoning the
    /// restart and keeping the current process(default: 1m)
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub restart_ready_timeout: Option<Duration>,
    /// User for daemon
    pub user: Option<String>,
    /// Group for daemon
    pub group: Option<String>,
    /// Number of worker threads(default: 1)
    pub threads: Option<usize>,
    /// Upper bound of each worker runtime's blocking thread pool, which
    /// serves `spawn_blocking` work such as file cache I/O. Unset keeps
    /// tokio's default of 512.
    pub max_blocking_threads: Option<usize>,
    /// Enable work stealing between worker threads(default: true)
    pub work_stealing: Option<bool>,
    /// Number of listener tasks to use per fd. This allows for parallel accepts.
    pub listener_tasks_per_fd: Option<usize>,
    /// Number of dedicated thread pools that run downstream TLS handshakes
    /// off the worker threads, sharded by connection. Only takes effect
    /// together with `downstream_tls_offload_thread_per_pool`; both unset
    /// keeps handshakes on the workers, which is pingora's default.
    pub downstream_tls_offload_threadpools: Option<usize>,
    /// Threads in each of those pools. Only takes effect together with
    /// `downstream_tls_offload_threadpools`.
    pub downstream_tls_offload_thread_per_pool: Option<usize>,
    /// Number of dedicated thread pools that establish upstream connections
    /// (TCP connect and TLS handshake) off the worker threads. Only takes
    /// effect together with `upstream_connect_offload_thread_per_pool`; both
    /// unset keeps connecting on the workers, which is pingora's default.
    pub upstream_connect_offload_threadpools: Option<usize>,
    /// Threads in each of those pools. Only takes effect together with
    /// `upstream_connect_offload_threadpools`.
    pub upstream_connect_offload_thread_per_pool: Option<usize>,
    /// Grace period before forcefully terminating during shutdown(default: 5m)
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub grace_period: Option<Duration>,
    /// Maximum time to wait for graceful shutdown
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub graceful_shutdown_timeout: Option<Duration>,
    /// Optional pre-drain delay after `SIGTERM` before closing listening
    /// sockets (default: none / immediate close). While waiting, `/health`
    /// immediately answers `503` with `"draining":true` so load balancers
    /// and Kubernetes can pull the instance out of rotation while listeners
    /// keep serving in-flight and propagation-delayed requests.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub shutdown_drain_delay: Option<Duration>,
    /// Maximum number of idle connections to keep in upstream connection pool
    pub upstream_keepalive_pool_size: Option<usize>,
    /// Trusted downstream proxy IPs/CIDRs. When set, `X-Forwarded-For` /
    /// `X-Real-IP` are only honoured for connections coming directly from one
    /// of these addresses; otherwise the direct peer address is used as the
    /// client IP. Leave unset to trust forwarded headers unconditionally.
    pub trusted_proxies: Option<Vec<String>>,
    /// Webhook URL for notifications
    pub webhook: Option<String>,
    /// Type of webhook (e.g. "wecom", "dingtalk", "ntfy")
    pub webhook_type: Option<String>,
    /// List of events to send webhook notifications for
    pub webhook_notifications: Option<Vec<String>>,
    /// Notifications no more than this far apart are merged into one webhook
    /// post; each one extends the wait (default: 10s, 0s posts every
    /// notification on its own)
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub webhook_batch_window: Option<Duration>,
    /// A batch is posted as soon as it holds this many notifications
    /// (default: 5, 1 posts every notification on its own)
    pub webhook_batch_max_events: Option<usize>,
    /// Notifications below this level are not sent: "info" (default),
    /// "warn" or "error"
    pub webhook_min_level: Option<String>,
    /// Headers of the webhook request, each "Name: value": the token a
    /// receiver asks for
    pub webhook_headers: Option<Vec<String>>,
    /// What a post is signed with: the secret of a dingtalk robot with
    /// signing on, or, for a receiver of one's own, the key of the
    /// `X-Pingap-Signature` of the body
    pub webhook_secret: Option<String>,
    /// The text of the message in place of the built-in one, with
    /// `{{title}}`, `{{message}}`, `{{level}}`, `{{category}}`,
    /// `{{hostname}}`, `{{ip}}`, `{{name}}`, `{{version}}`, `{{labels}}`,
    /// `{{label.<key>}}` and `{{count}}` in it
    pub webhook_template: Option<String>,
    /// How many times a post that failed is tried again (default: 0)
    pub webhook_retries: Option<u32>,
    /// Log level (debug, info, warn, error)
    pub log_level: Option<String>,
    /// Size of log buffer before flushing
    #[serde(default, serialize_with = "serialize_byte_size")]
    pub log_buffered_size: Option<ByteSize>,
    /// Whether to format logs as JSON
    pub log_format_json: Option<bool>,
    /// Sentry DSN for error reporting
    pub sentry: Option<String>,
    /// Pyroscope server URL for continuous profiling
    pub pyroscope: Option<String>,
    /// How often to check for configuration changes that require restart
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub auto_restart_check_interval: Option<Duration>,

    // log compress algorithm: gzip, zstd
    pub log_compress_algorithm: Option<String>,
    /// Log compress level
    pub log_compress_level: Option<u8>,
    /// Log compress days ago
    pub log_compress_days_ago: Option<u16>,
    /// Log compress time point hour
    pub log_compress_time_point_hour: Option<u8>,
    /// Enable automatic runtime route discovery from Docker container labels (`pingap.*`)
    pub docker_labels_enabled: Option<bool>,
    /// Target HTTP server name for Docker-label discovered routes (defaults to first server)
    pub docker_labels_server: Option<String>,
    /// Target HTTPS server name for Docker-label routes with `pingap.tls=acme`
    pub docker_labels_tls_server: Option<String>,
    /// Enable in-memory multi-window traffic & analytics collection (default: true)
    pub traffic_enabled: Option<bool>,
    /// Path to persist multi-window traffic snapshots across restarts (default: auto; set `"off"` to disable disk persistence)
    pub traffic_file: Option<String>,
    /// Interval for scheduled automatic backups (disabled when unset or `0s`; minimum `1m` when enabled)
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub auto_backup_interval: Option<Duration>,
    /// Directory where scheduled automatic backups are written (default: `~/.pingap/backups`)
    pub auto_backup_dir: Option<String>,
    /// Maximum number of scheduled automatic backups retained in `auto_backup_dir` (default: 7)
    pub auto_backup_max_count: Option<usize>,
    /// Optional passphrase to encrypt scheduled automatic backups (`pingap-backup-encrypted-v1`)
    pub auto_backup_passphrase: Option<String>,
}

impl Validate for BasicConf {
    fn validate(&self) -> Result<()> {
        // Anything shorter than the restart's own polling would abandon
        // every restart before the replacement can even fork.
        if let Some(value) = self.restart_ready_timeout
            && value < Duration::from_secs(1)
        {
            return Err(Error::Invalid {
                message: "restart ready timeout should be at least 1s"
                    .to_string(),
            });
        }
        // pingora rejects a zero-sized blocking pool at startup; fail the
        // config check instead.
        if self.max_blocking_threads == Some(0) {
            return Err(Error::Invalid {
                message: "max blocking threads should be greater than 0"
                    .to_string(),
            });
        }
        // The interval is the period of a timer, and a timer with a period
        // of zero panics the moment it is created: the config check passed
        // and the background service died at startup.
        if let Some(value) = self.auto_restart_check_interval
            && value < Duration::from_secs(1)
        {
            return Err(Error::Invalid {
                message: "auto restart check interval should be at least 1s"
                    .to_string(),
            });
        }
        // The number of accept loops per listening socket. With none the
        // socket is bound and nothing ever accepts on it.
        if self.listener_tasks_per_fd == Some(0) {
            return Err(Error::Invalid {
                message: "listener tasks per fd should be greater than 0"
                    .to_string(),
            });
        }
        // Anything else was taken for zstd without a word.
        if let Some(value) = &self.log_compress_algorithm
            && !is_reference(value)
            && !["", "gzip", "zstd"].contains(&value.as_str())
        {
            return Err(Error::Invalid {
                message: format!(
                    "log compress algorithm {value} is invalid, expected gzip or zstd"
                ),
            });
        }
        // An hour of the day; past 23 the compression never ran.
        if self
            .log_compress_time_point_hour
            .is_some_and(|hour| hour > 23)
        {
            return Err(Error::Invalid {
                message: "log compress time point hour should be 0 to 23"
                    .to_string(),
            });
        }
        // pingora only offloads when both values of a pair are set and
        // non-zero, and says nothing otherwise; refuse the half-configured
        // states instead.
        validate_offload_pair(
            "downstream tls offload",
            self.downstream_tls_offload_threadpools,
            self.downstream_tls_offload_thread_per_pool,
        )?;
        validate_offload_pair(
            "upstream connect offload",
            self.upstream_connect_offload_threadpools,
            self.upstream_connect_offload_thread_per_pool,
        )?;
        // What the webhook would not take when it is built: there it can
        // only be reported, and the notifications of a typo are lost.
        let invalid = |message: String| Error::Invalid { message };
        if !self.webhook_min_level.as_deref().is_some_and(is_reference) {
            pingap_core::parse_notification_level(
                self.webhook_min_level.as_deref(),
            )
            .map_err(invalid)?;
        }
        let webhook_headers: Vec<String> = self
            .webhook_headers
            .iter()
            .flatten()
            .filter(|item| !is_reference(item))
            .cloned()
            .collect();
        pingap_core::parse_notification_headers(&webhook_headers)
            .map_err(invalid)?;
        pingap_core::parse_notification_retries(self.webhook_retries)
            .map_err(invalid)?;
        // The name and the labels of the deployment: a name of one
        // line, keys that can be written wherever one is named, and
        // values. A value that is still a reference is for another
        // machine to read, and its key is checked all the same.
        if !self.name.as_deref().is_some_and(is_reference) {
            pingap_core::parse_identity_name(self.name.as_deref())
                .map_err(invalid)?;
        }
        let labels: Vec<String> = self
            .labels
            .iter()
            .flatten()
            .filter_map(|item| label_to_check(item))
            .collect();
        pingap_core::parse_labels(&labels).map_err(invalid)?;
        // A topic of ntfy has a url of a shape of its own. One that is
        // still a reference is for another machine to read.
        let webhook_type = self.webhook_type.as_deref().unwrap_or_default();
        let webhook = self.webhook.as_deref().unwrap_or_default();
        if pingap_core::is_ntfy_notification(webhook_type)
            && !webhook.trim().is_empty()
            && !crate::reference::is_reference(webhook)
        {
            pingap_core::parse_ntfy_url(webhook).map_err(invalid)?;
        }
        if webhook_type.trim().eq_ignore_ascii_case("telegram")
            && !webhook.trim().is_empty()
            && !crate::reference::is_reference(webhook)
        {
            validate_telegram_webhook_url(webhook).map_err(invalid)?;
        }
        if let Some(value) = &self.traffic_file
            && value.contains('\0')
        {
            return Err(Error::Invalid {
                message: "traffic_file contains null byte".to_string(),
            });
        }
        if let Some(value) = self.auto_backup_interval
            && !value.is_zero()
            && value < Duration::from_secs(60)
        {
            return Err(Error::Invalid {
                message: "auto_backup_interval should be at least 1m"
                    .to_string(),
            });
        }
        if self.auto_backup_max_count == Some(0) {
            return Err(Error::Invalid {
                message: "auto_backup_max_count should be at least 1"
                    .to_string(),
            });
        }
        if let Some(value) = &self.auto_backup_dir
            && value.contains('\0')
        {
            return Err(Error::Invalid {
                message: "auto_backup_dir contains null byte".to_string(),
            });
        }

        Ok(())
    }
}

fn validate_telegram_webhook_url(raw: &str) -> std::result::Result<(), String> {
    let parsed = Url::parse(raw.trim())
        .map_err(|_| "telegram webhook url is invalid".to_string())?;
    if !["http", "https"].contains(&parsed.scheme())
        || parsed.host_str().is_none_or(str::is_empty)
    {
        return Err("telegram webhook url must be http or https".to_string());
    }
    let mut has_chat_id = false;
    for (key, value) in parsed.query_pairs() {
        let trimmed = value.trim();
        if key == "chat_id" && !trimmed.is_empty() {
            has_chat_id = true;
        } else if key == "message_thread_id"
            && !trimmed.is_empty()
            && trimmed.parse::<i64>().is_err()
        {
            return Err(
                "telegram webhook message_thread_id must be an integer"
                    .to_string(),
            );
        }
    }
    if !has_chat_id {
        return Err("telegram webhook url is missing chat_id query parameter"
            .to_string());
    }
    Ok(())
}

/// An offload pool is described by two numbers that only mean something
/// together: how many pools, and how many threads in each.
fn validate_offload_pair(
    name: &str,
    pools: Option<usize>,
    threads: Option<usize>,
) -> Result<()> {
    match (pools, threads) {
        (None, None) => Ok(()),
        (Some(pools), Some(threads)) if pools > 0 && threads > 0 => Ok(()),
        (Some(_), Some(_)) => Err(Error::Invalid {
            message: format!(
                "{name} threadpools and thread per pool should be greater than 0"
            ),
        }),
        _ => Err(Error::Invalid {
            message: format!(
                "{name} threadpools and thread per pool should be set together"
            ),
        }),
    }
}

impl BasicConf {
    /// Returns the path to the PID file
    /// - If pid_file is explicitly configured, uses that value
    /// - Otherwise tries to use /run/pingap.pid or /var/run/pingap.pid if writable
    /// - Falls back to /tmp/pingap.pid if neither system directories are writable
    pub fn get_pid_file(&self) -> String {
        if let Some(pid_file) = &self.pid_file {
            return pid_file.clone();
        }
        for dir in ["/run", "/var/run"] {
            if tempfile_in(dir).is_ok() {
                return format!("{dir}/pingap.pid");
            }
        }
        "/tmp/pingap.pid".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::super::{ServerConf, UpstreamConf};
    use super::{BasicConf, Validate};
    use pretty_assertions::assert_eq;
    use std::time::Duration;

    #[test]
    fn test_basic_daemon_conf() {
        let conf: BasicConf = toml::from_str(
            r#"
working_directory = "/var/lib/pingap"
restart_ready_timeout = "2m"
"#,
        )
        .unwrap();
        assert_eq!(Some("/var/lib/pingap".to_string()), conf.working_directory);
        assert_eq!(Some(Duration::from_secs(120)), conf.restart_ready_timeout);
        assert_eq!(true, conf.validate().is_ok());

        // Unset everywhere is the default and validates.
        assert_eq!(true, BasicConf::default().validate().is_ok());

        // A sub-second wait is refused up front.
        let conf = BasicConf {
            restart_ready_timeout: Some(Duration::from_millis(500)),
            ..Default::default()
        };
        let result = conf.validate();
        assert_eq!(true, result.is_err());
        assert_eq!(
            "Invalid error restart ready timeout should be at least 1s",
            result.expect_err("").to_string()
        );
    }

    /// Values that used to pass the check and only fail, or silently do
    /// nothing, in the running process.
    #[test]
    fn test_basic_values_that_fail_at_runtime() {
        let invalid = |conf: &str| {
            toml::from_str::<BasicConf>(conf)
                .unwrap()
                .validate()
                .unwrap_err()
                .to_string()
        };
        // A timer with a period of zero panics when it is created.
        for value in ["0s", "500ms"] {
            assert_eq!(
                "Invalid error auto restart check interval should be at least 1s",
                invalid(&format!("auto_restart_check_interval = \"{value}\""))
            );
        }
        // No accept loop: the listener is bound and never answers.
        assert_eq!(
            "Invalid error listener tasks per fd should be greater than 0",
            invalid("listener_tasks_per_fd = 0")
        );
        assert_eq!(
            "Invalid error log compress algorithm brotli is invalid, expected gzip or zstd",
            invalid("log_compress_algorithm = \"brotli\"")
        );
        assert_eq!(
            "Invalid error log compress time point hour should be 0 to 23",
            invalid("log_compress_time_point_hour = 24")
        );
        assert_eq!(
            "Invalid error traffic_file contains null byte",
            invalid("traffic_file = \"bad\\u0000path\"")
        );
        assert_eq!(
            "Invalid error auto_backup_interval should be at least 1m",
            invalid("auto_backup_interval = \"30s\"")
        );
        assert_eq!(
            "Invalid error auto_backup_max_count should be at least 1",
            invalid("auto_backup_max_count = 0")
        );
        assert_eq!(
            "Invalid error auto_backup_dir contains null byte",
            invalid("auto_backup_dir = \"bad\\u0000dir\"")
        );

        for conf in [
            "auto_restart_check_interval = \"1s\"",
            "listener_tasks_per_fd = 1",
            "log_compress_algorithm = \"gzip\"",
            "log_compress_algorithm = \"zstd\"",
            "log_compress_time_point_hour = 23",
            "log_compress_time_point_hour = 0",
            "traffic_enabled = true\ntraffic_file = \"off\"",
            "traffic_enabled = false\ntraffic_file = \"/var/lib/pingap/traffic.json\"",
            "auto_backup_interval = \"0s\"",
            "auto_backup_interval = \"1m\"\nauto_backup_max_count = 1\nauto_backup_dir = \"/tmp/backups\"",
        ] {
            let result = toml::from_str::<BasicConf>(conf).unwrap().validate();
            assert_eq!(true, result.is_ok(), "{conf}: {result:?}");
        }
    }

    /// The kernel takes the keepalive timings in whole seconds and refuses
    /// a zero, so a value under one second failed every connection.
    #[test]
    fn test_tcp_keepalive_values() {
        let upstream = |conf: &str| {
            toml::from_str::<UpstreamConf>(&format!(
                "addrs = [\"127.0.0.1:8080\"]\n{conf}"
            ))
            .unwrap()
            .validate()
            .map_err(|e| e.to_string())
        };
        let server = |conf: &str| {
            toml::from_str::<ServerConf>(&format!(
                "addr = \"127.0.0.1:8080\"\n{conf}"
            ))
            .unwrap()
            .validate()
            .map_err(|e| e.to_string())
        };
        for (conf, expected) in [
            ("tcp_idle = \"500ms\"", "tcp idle should be at least 1s"),
            ("tcp_idle = \"0s\"", "tcp idle should be at least 1s"),
            (
                "tcp_interval = \"999ms\"",
                "tcp interval should be at least 1s",
            ),
            (
                "tcp_probe_count = 0",
                "tcp probe count should be greater than 0",
            ),
        ] {
            let expected = Err(format!("Invalid error {expected}"));
            assert_eq!(expected, upstream(conf), "upstream: {conf}");
            assert_eq!(expected, server(conf), "server: {conf}");
        }
        for conf in [
            "tcp_idle = \"1s\"\ntcp_interval = \"1s\"\ntcp_probe_count = 1",
            // on its own: the other three take the kernel's defaults
            "tcp_user_timeout = \"30s\"",
            "tcp_idle = \"2m\"",
        ] {
            assert_eq!(Ok(()), upstream(conf), "upstream: {conf}");
            assert_eq!(Ok(()), server(conf), "server: {conf}");
        }
    }

    /// What the webhook would not take when it is built is refused with
    /// the rest of the configuration.
    #[test]
    fn test_basic_webhook_options() {
        let basic = |conf: &str| {
            toml::from_str::<BasicConf>(conf)
                .unwrap()
                .validate()
                .map_err(|e| e.to_string())
        };
        assert_eq!(
            Ok(()),
            basic(
                "webhook_min_level = \"warn\"\nwebhook_headers = [\"Authorization: Bearer t0ken\"]\nwebhook_secret = \"SECabc\"\nwebhook_template = \"{{message}}\"\nwebhook_retries = 3"
            )
        );
        for (conf, message) in [
            (
                "webhook_min_level = \"fatal\"",
                "webhook_min_level(fatal) should be info, warn or error",
            ),
            (
                "webhook_headers = [\"Authorization Bearer t0ken\"]",
                "should be `Name: value`",
            ),
            (
                "webhook_headers = [\"X Y: t0ken\"]",
                "webhook_headers: \"X\" should be `Name: value`",
            ),
            (
                "webhook_retries = 11",
                "webhook_retries(11) should be at most 10",
            ),
            (
                "webhook_type = \"ntfy\"\nwebhook = \"https://ntfy.sh\"",
                "the url of ntfy names no topic",
            ),
        ] {
            let error = basic(conf).unwrap_err();
            assert_eq!(true, error.contains(message), "{conf}: {error}");
            // the token of a header is not in what is reported
            assert_eq!(false, error.contains("t0ken"), "{conf}: {error}");
        }
        // The labels of a deployment.
        for conf in [
            "labels = [\"cluster:sh-prod\", \"env:prod\"]",
            // read by another machine, or not read yet
            "labels = [\"cluster:$ENV:CLUSTER\", \"$ENV:PINGAP_LABEL\"]",
            "labels = []",
        ] {
            assert_eq!(Ok(()), basic(conf), "{conf}");
        }
        for (conf, message) in [
            (
                "labels = [\"cluster\"]",
                "labels: \"cluster\" should be `key:value`",
            ),
            ("labels = [\"a.b:c\"]", "labels: \"a.b\" should be a key of"),
            // Also where the value is for another machine to read.
            (
                "labels = [\"my cluster:$ENV:C\"]",
                "labels: \"my cluster\" should be a key of",
            ),
            (
                "labels = [\"a:$ENV:C\", \"a:b\"]",
                "labels: \"a\" is there twice",
            ),
            ("labels = [\"a:$FILE:/etc/a\"]", "starts with $"),
            ("name = \"a\\nb\"", "name should be one line"),
            (
                "labels = [\"a:b\", \"a:c\"]",
                "labels: \"a\" is there twice",
            ),
        ] {
            let error = basic(conf).unwrap_err();
            assert_eq!(true, error.contains(message), "{conf}: {error}");
        }
        // ntfy: the url of a topic, a reference that another machine
        // reads, or no webhook at all. Any other type takes any url.
        for conf in [
            "webhook_type = \"ntfy\"\nwebhook = \"https://ntfy.sh/alerts\"",
            "webhook_type = \"ntfy\"\nwebhook = \"$ENV:NTFY_URL\"",
            "webhook_type = \"ntfy\"",
            "webhook_type = \"telegram\"\nwebhook = \"https://api.telegram.org/botTOKEN/sendMessage?chat_id=-100123456\"",
            "webhook_type = \"telegram\"\nwebhook = \"https://api.telegram.org/botTOKEN/sendMessage?chat_id=@ops&message_thread_id=42\"",
            "webhook_type = \"telegram\"\nwebhook = \"$ENV:TELEGRAM_WEBHOOK\"",
            "webhook_type = \"telegram\"",
            "webhook_type = \"normal\"\nwebhook = \"https://example.com\"",
        ] {
            assert_eq!(Ok(()), basic(conf), "{conf}");
        }
        for (conf, message) in [
            (
                "webhook_type = \"telegram\"\nwebhook = \"not-a-url\"",
                "telegram webhook url is invalid",
            ),
            (
                "webhook_type = \"telegram\"\nwebhook = \"ftp://api.telegram.org/bot/sendMessage?chat_id=1\"",
                "telegram webhook url must be http or https",
            ),
            (
                "webhook_type = \"telegram\"\nwebhook = \"https://api.telegram.org/botTOKEN/sendMessage\"",
                "missing chat_id query parameter",
            ),
            (
                "webhook_type = \"telegram\"\nwebhook = \"https://api.telegram.org/botTOKEN/sendMessage?chat_id=  \"",
                "missing chat_id query parameter",
            ),
            (
                "webhook_type = \"telegram\"\nwebhook = \"https://api.telegram.org/botTOKEN/sendMessage?chat_id=1&message_thread_id=abc\"",
                "message_thread_id must be an integer",
            ),
        ] {
            let error = basic(conf).unwrap_err();
            assert_eq!(true, error.contains(message), "{conf}: {error}");
            assert_eq!(false, error.contains("TOKEN"), "{conf}: {error}");
        }
    }

    #[test]
    fn test_basic_max_blocking_threads() {
        let conf: BasicConf =
            toml::from_str("max_blocking_threads = 64").unwrap();
        assert_eq!(Some(64), conf.max_blocking_threads);
        assert_eq!(true, conf.validate().is_ok());

        // Unset keeps tokio's default; zero is refused up front.
        let conf = BasicConf::default();
        assert_eq!(None, conf.max_blocking_threads);
        assert_eq!(true, conf.validate().is_ok());
        let conf = BasicConf {
            max_blocking_threads: Some(0),
            ..Default::default()
        };
        let err = conf.validate().unwrap_err().to_string();
        assert_eq!(true, err.contains("max blocking threads"), "{err}");
    }

    #[test]
    fn test_basic_tls_offload_conf() {
        let conf: BasicConf = toml::from_str(
            r#"
downstream_tls_offload_threadpools = 2
downstream_tls_offload_thread_per_pool = 4
"#,
        )
        .unwrap();
        assert_eq!(Some(2), conf.downstream_tls_offload_threadpools);
        assert_eq!(Some(4), conf.downstream_tls_offload_thread_per_pool);
        assert_eq!(true, conf.validate().is_ok());

        // Half a configuration would be a silent no-op in pingora.
        let conf = BasicConf {
            downstream_tls_offload_threadpools: Some(2),
            ..Default::default()
        };
        assert_eq!(
            "Invalid error downstream tls offload threadpools and thread per pool should be set together",
            conf.validate().expect_err("").to_string()
        );
        // So would a zero.
        let conf = BasicConf {
            downstream_tls_offload_threadpools: Some(2),
            downstream_tls_offload_thread_per_pool: Some(0),
            ..Default::default()
        };
        assert_eq!(
            "Invalid error downstream tls offload threadpools and thread per pool should be greater than 0",
            conf.validate().expect_err("").to_string()
        );

        // The upstream pair follows the same rule.
        let conf: BasicConf = toml::from_str(
            r#"
upstream_connect_offload_threadpools = 1
upstream_connect_offload_thread_per_pool = 8
"#,
        )
        .unwrap();
        assert_eq!(Some(1), conf.upstream_connect_offload_threadpools);
        assert_eq!(Some(8), conf.upstream_connect_offload_thread_per_pool);
        assert_eq!(true, conf.validate().is_ok());
        let conf = BasicConf {
            upstream_connect_offload_thread_per_pool: Some(8),
            ..Default::default()
        };
        assert_eq!(
            "Invalid error upstream connect offload threadpools and thread per pool should be set together",
            conf.validate().expect_err("").to_string()
        );
    }
}
