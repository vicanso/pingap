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

use arc_swap::ArcSwap;
use async_trait::async_trait;
use pingap_config::BasicConf;
use pingap_core::{
    Notification, NotificationData, NotificationLevel, NotificationSender,
};
use pingap_webhook::{
    DEFAULT_BATCH_MAX_EVENTS, DEFAULT_BATCH_WINDOW, WebhookNotificationSender,
    WebhookOptions,
};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tracing::{info, warn};

static LOG_TARGET: &str = "main::webhook";

/// How long the exit path waits for the last post; an unreachable endpoint
/// must not hold the process up for the whole HTTP timeout.
const EXIT_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

/// The webhook in effect. Replaced as a whole when any `webhook*` setting
/// changes, so a hot reload applies them. A batch
/// the replaced webhook was still collecting goes out with the settings it
/// was collected under.
static WEBHOOK: LazyLock<ArcSwap<WebhookNotificationSender>> =
    LazyLock::new(|| ArcSwap::from_pointee(new_sender(&BasicConf::default())));

fn new_sender(basic: &BasicConf) -> WebhookNotificationSender {
    let sender = WebhookNotificationSender::new(
        basic.webhook.clone().unwrap_or_default(),
        basic.webhook_type.clone().unwrap_or_default(),
        basic.webhook_notifications.clone().unwrap_or_default(),
    )
    .with_batch(
        basic.webhook_batch_window.unwrap_or(DEFAULT_BATCH_WINDOW),
        basic
            .webhook_batch_max_events
            .unwrap_or(DEFAULT_BATCH_MAX_EVENTS),
    );
    // The validation of the configuration has taken them, so this does
    // not fail; should it, the webhook goes on without them.
    let sender = match WebhookOptions::parse(
        basic.webhook_min_level.as_deref(),
        basic.webhook_headers.as_deref().unwrap_or_default(),
        basic.webhook_secret.as_deref(),
        basic.webhook_template.as_deref(),
        basic.webhook_retries,
    ) {
        Ok(options) => sender.with_options(options),
        Err(e) => {
            tracing::error!(error = e, "webhook options are invalid");
            sender
        },
    };
    // The tests below read the endpoint right after `notify` returns; the
    // batching they would otherwise wait on is covered by pingap-webhook's
    // own tests.
    #[cfg(test)]
    let sender = sender.with_batch(std::time::Duration::ZERO, 1);
    sender
}

/// What `get_webhook_sender` hands out. Upstreams, discovery and the
/// certificate checkers keep that `Arc` for as long as they live, so it cannot
/// be the webhook itself: this forwards each notification to whichever
/// webhook is in effect when it is sent.
struct CurrentWebhook;

#[async_trait]
impl Notification for CurrentWebhook {
    async fn notify(&self, data: NotificationData) {
        send_notification(data).await;
    }
}

static CURRENT_WEBHOOK: LazyLock<Arc<NotificationSender>> =
    LazyLock::new(|| Arc::new(Box::new(CurrentWebhook)));

/// Puts the webhook configured in `basic` into effect, asynchronously
/// flushing any pending batch on the sender it replaces.
pub fn set_webhook_notification_sender(basic: &BasicConf) {
    let previous = WEBHOOK.swap(Arc::new(new_sender(basic)));
    pingap_core::set_global_notification_sender(get_webhook_sender());
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            previous.flush().await;
        });
    }
}

/// Brings the webhook settings in `current` up to those in `new` and puts
/// them into effect. Returns `false`, changing nothing, if they already match.
pub fn reload_webhook_notification_sender(
    current: &mut BasicConf,
    new: &BasicConf,
) -> bool {
    if current.webhook == new.webhook
        && current.webhook_type == new.webhook_type
        && current.webhook_notifications == new.webhook_notifications
        && current.webhook_batch_window == new.webhook_batch_window
        && current.webhook_batch_max_events == new.webhook_batch_max_events
        && current.webhook_min_level == new.webhook_min_level
        && current.webhook_headers == new.webhook_headers
        && current.webhook_secret == new.webhook_secret
        && current.webhook_template == new.webhook_template
        && current.webhook_retries == new.webhook_retries
    {
        return false;
    }
    current.webhook.clone_from(&new.webhook);
    current.webhook_type.clone_from(&new.webhook_type);
    current
        .webhook_notifications
        .clone_from(&new.webhook_notifications);
    current.webhook_batch_window = new.webhook_batch_window;
    current.webhook_batch_max_events = new.webhook_batch_max_events;
    current.webhook_min_level.clone_from(&new.webhook_min_level);
    current.webhook_headers.clone_from(&new.webhook_headers);
    current.webhook_secret.clone_from(&new.webhook_secret);
    current.webhook_template.clone_from(&new.webhook_template);
    current.webhook_retries = new.webhook_retries;
    set_webhook_notification_sender(current);
    true
}

/// Always `Some`; the `Option` is what the consumers accept.
pub fn get_webhook_sender() -> Option<Arc<NotificationSender>> {
    Some(CURRENT_WEBHOOK.clone())
}

pub async fn send_notification(data: NotificationData) {
    if matches!(
        data.category.as_str(),
        "reload_config_fail" | "restart_fail"
    ) {
        pingap_core::record_recent_event(pingap_core::RecentEvent {
            kind: pingap_core::RecentEventKind::ReloadFail,
            category: Some(data.category.clone()),
            message: data.message.clone(),
            ..Default::default()
        });
    }
    // `load_full`, not `load`: a guard must not be held across the HTTP send.
    WEBHOOK.load_full().send_notification(data).await;
}

pub(crate) fn build_test_sender(
    basic: &BasicConf,
) -> Result<WebhookNotificationSender, String> {
    let options = WebhookOptions::parse(
        basic.webhook_min_level.as_deref(),
        basic.webhook_headers.as_deref().unwrap_or_default(),
        basic.webhook_secret.as_deref(),
        basic.webhook_template.as_deref(),
        basic.webhook_retries,
    )?;
    Ok(WebhookNotificationSender::new(
        basic.webhook.clone().unwrap_or_default(),
        basic.webhook_type.clone().unwrap_or_default(),
        basic.webhook_notifications.clone().unwrap_or_default(),
    )
    .with_options(options))
}

/// Sends a single test notification using `override_basic` if provided, or
/// the currently active webhook settings otherwise.
pub async fn send_test_webhook(
    override_basic: Option<&BasicConf>,
) -> Result<(), String> {
    let data = NotificationData {
        category: "test".to_string(),
        level: NotificationLevel::Info,
        title: "Pingap Test Notification".to_string(),
        message: "This is a test notification from Pingap.".to_string(),
    };
    if let Some(basic) = override_basic {
        let sender = build_test_sender(basic)?;
        return sender.send_test_notification(data).await;
    }
    let sender = WEBHOOK.load_full();
    sender.send_test_notification(data).await
}

/// Posts what the webhook is still collecting, without waiting for the batch
/// window.
pub async fn flush_pending() {
    WEBHOOK.load_full().flush().await;
}

async fn flush_pending_bounded(context: &str) {
    if tokio::time::timeout(EXIT_FLUSH_TIMEOUT, flush_pending())
        .await
        .is_err()
    {
        warn!(
            target: LOG_TARGET,
            timeout = ?EXIT_FLUSH_TIMEOUT,
            context,
            "webhook flush timed out"
        );
    }
}

/// Flushes the webhook the moment the server starts shutting down (SIGTERM,
/// SIGQUIT), while the runtimes are still up, so a batch collected in the
/// last seconds is posted instead of lost. A fast shutdown (SIGINT) never
/// broadcasts, so that case is left to `flush_pending_before_exit`.
pub struct WebhookFlushService;

#[async_trait]
impl BackgroundService for WebhookFlushService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        // `changed` only fails once the sender is gone, which is a shutdown
        // as well.
        let _ = shutdown.changed().await;
        info!(target: LOG_TARGET, "flushing webhook before shutdown");
        flush_pending_bounded("shutdown").await;
    }
}

/// Posts what the webhook is still collecting once the server runtimes have
/// exited, on a runtime of its own: a fast shutdown drops the task waiting on
/// the batch window without running anything. Bounded by
/// `EXIT_FLUSH_TIMEOUT`.
pub fn flush_pending_before_exit() {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            warn!(target: LOG_TARGET, error = %e, "webhook exit flush skipped");
            return;
        },
    };
    runtime.block_on(flush_pending_bounded("exit"));
}

#[cfg(test)]
pub(crate) static NOTIFICATION_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    /// A webhook endpoint that answers 200 and passes on each request body.
    async fn spawn_endpoint() -> (String, mpsc::UnboundedReceiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    request.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&request);
                    let Some((head, body)) = text.split_once("\r\n\r\n") else {
                        continue;
                    };
                    let content_length = head
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            if !name.eq_ignore_ascii_case("content-length") {
                                return None;
                            }
                            value.trim().parse::<usize>().ok()
                        })
                        .unwrap_or_default();
                    if body.len() >= content_length {
                        let _ = tx.send(body.to_string());
                        break;
                    }
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });
        (url, rx)
    }

    #[tokio::test]
    async fn test_reload_reaches_senders_handed_out_earlier() {
        struct ResetNotify;
        impl Drop for ResetNotify {
            fn drop(&mut self) {
                pingap_core::set_global_notification_sender(None);
            }
        }
        let _notify_lock = NOTIFICATION_TEST_LOCK.lock().await;
        let _reset = ResetNotify;
        let (url, mut bodies) = spawn_endpoint().await;
        let mut current = BasicConf {
            webhook: Some(url),
            webhook_notifications: Some(vec!["test_webhook_a".to_string()]),
            ..Default::default()
        };
        set_webhook_notification_sender(&current);
        // Taken before the reload, the way upstreams and discovery hold it.
        let sender = get_webhook_sender().unwrap();
        let notify = |category: &str| {
            sender.notify(NotificationData {
                category: category.to_string(),
                ..Default::default()
            })
        };

        // Not in the allow-list yet: nothing is posted.
        notify("test_webhook_b").await;
        assert_eq!(true, bodies.try_recv().is_err());

        let mut new = current.clone();
        new.webhook_notifications = Some(vec![
            "test_webhook_a".to_string(),
            "test_webhook_b".to_string(),
        ]);
        assert_eq!(
            true,
            reload_webhook_notification_sender(&mut current, &new)
        );
        assert_eq!(new.webhook_notifications, current.webhook_notifications);

        // The sender taken earlier now delivers the newly listed category.
        notify("test_webhook_b").await;
        let body = bodies.try_recv().expect("the category must be posted");
        assert_eq!(
            true,
            body.contains(r#""category":"test_webhook_b""#),
            "{body}"
        );

        // Nothing to do once the settings match.
        assert_eq!(
            false,
            reload_webhook_notification_sender(&mut current, &new)
        );

        // The batching settings are part of the comparison too.
        new.webhook_batch_window = Some(std::time::Duration::from_secs(2));
        new.webhook_batch_max_events = Some(3);
        assert_eq!(
            true,
            reload_webhook_notification_sender(&mut current, &new)
        );
        assert_eq!(new.webhook_batch_window, current.webhook_batch_window);
        assert_eq!(
            new.webhook_batch_max_events,
            current.webhook_batch_max_events
        );

        // And so is each of what a webhook does beyond posting: a change
        // of one of them alone used to wait for a restart.
        let changes: [fn(&mut BasicConf); 5] = [
            |basic| basic.webhook_min_level = Some("error".to_string()),
            |basic| {
                basic.webhook_headers = Some(vec!["X-Team: ops".to_string()])
            },
            |basic| basic.webhook_secret = Some("s3cret".to_string()),
            |basic| basic.webhook_template = Some("{{message}}".to_string()),
            |basic| basic.webhook_retries = Some(2),
        ];
        for change in changes {
            change(&mut new);
            assert_eq!(
                true,
                reload_webhook_notification_sender(&mut current, &new)
            );
            assert_eq!(
                false,
                reload_webhook_notification_sender(&mut current, &new)
            );
        }
        assert_eq!(new.webhook_min_level, current.webhook_min_level);
        assert_eq!(new.webhook_headers, current.webhook_headers);
        assert_eq!(new.webhook_secret, current.webhook_secret);
        assert_eq!(new.webhook_template, current.webhook_template);
        assert_eq!(new.webhook_retries, current.webhook_retries);

        // They are in effect: below the level, nothing is posted.
        while bodies.try_recv().is_ok() {}
        notify("test_webhook_a").await;
        assert_eq!(true, bodies.try_recv().is_err());
    }

    #[tokio::test]
    async fn test_send_test_webhook_with_override_and_empty_url() {
        let err = send_test_webhook(Some(&BasicConf::default()))
            .await
            .unwrap_err();
        assert!(err.contains("empty"), "{err}");

        let (url, mut bodies) = spawn_endpoint().await;
        let basic = BasicConf {
            webhook: Some(url),
            webhook_type: Some("normal".to_string()),
            ..Default::default()
        };
        send_test_webhook(Some(&basic)).await.unwrap();
        let body = bodies.try_recv().expect("test webhook body expected");
        assert!(body.contains("Pingap Test Notification"), "{body}");
    }

    #[tokio::test]
    async fn test_set_webhook_flushes_old_sender_on_replacement() {
        struct ResetNotify;
        impl Drop for ResetNotify {
            fn drop(&mut self) {
                WEBHOOK.store(Arc::new(new_sender(&BasicConf::default())));
                pingap_core::set_global_notification_sender(None);
            }
        }
        let _notify_lock = NOTIFICATION_TEST_LOCK.lock().await;
        let _reset = ResetNotify;

        let (old_url, mut old_bodies) = spawn_endpoint().await;
        let (new_url, _new_bodies) = spawn_endpoint().await;

        let batched_old = WebhookNotificationSender::new(
            old_url,
            "normal".to_string(),
            vec!["old_pending".to_string()],
        )
        .with_batch(Duration::from_secs(60), 10);
        WEBHOOK.store(Arc::new(batched_old));

        send_notification(NotificationData {
            category: "old_pending".to_string(),
            message: "flush-before-swap".to_string(),
            ..Default::default()
        })
        .await;
        assert_eq!(true, old_bodies.try_recv().is_err());

        set_webhook_notification_sender(&BasicConf {
            webhook: Some(new_url),
            ..Default::default()
        });

        let body =
            tokio::time::timeout(Duration::from_secs(2), old_bodies.recv())
                .await
                .expect("old sender should flush on replacement")
                .expect("old body received");
        assert_eq!(true, body.contains("flush-before-swap"), "{body}");
    }

    #[tokio::test]
    async fn test_webhook_flush_service_bounds_hanging_receiver() {
        struct ResetNotify;
        impl Drop for ResetNotify {
            fn drop(&mut self) {
                WEBHOOK.store(Arc::new(new_sender(&BasicConf::default())));
                pingap_core::set_global_notification_sender(None);
            }
        }
        let _notify_lock = NOTIFICATION_TEST_LOCK.lock().await;
        let _reset = ResetNotify;

        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_bg = hits.clone();
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let mut held_streams = Vec::new();
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    res = listener.accept() => {
                        let Ok((stream, _)) = res else { break };
                        hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        held_streams.push(stream);
                    }
                }
            }
        });

        let hanging_sender = WebhookNotificationSender::new(
            format!("http://{addr}/hook"),
            "normal".to_string(),
            vec!["hang_test".to_string()],
        )
        .with_batch(Duration::from_secs(60), 10);
        WEBHOOK.store(Arc::new(hanging_sender));

        send_notification(NotificationData {
            category: "hang_test".to_string(),
            message: "shutdown-bounded".to_string(),
            ..Default::default()
        })
        .await;

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let started = std::time::Instant::now();
        let svc_task = tokio::spawn(async move {
            WebhookFlushService.start(shutdown_rx).await;
        });
        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(
            EXIT_FLUSH_TIMEOUT + Duration::from_secs(5),
            svc_task,
        )
        .await
        .expect("WebhookFlushService should bound hanging flush by EXIT_FLUSH_TIMEOUT")
        .unwrap();
        let elapsed = started.elapsed();

        assert!(
            hits.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "expected flush attempt against hanging TCP listener"
        );
        assert!(
            elapsed < EXIT_FLUSH_TIMEOUT + Duration::from_secs(5),
            "flush took too long: {elapsed:?}"
        );

        let _ = stop_tx.send(());
        let _ = server_task.await;
    }
}
