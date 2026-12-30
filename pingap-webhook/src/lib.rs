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

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use parking_lot::{Mutex, MutexGuard};
use pingap_core::{
    Notification, NotificationData, NotificationLevel, get_hostname,
    get_identity, parse_notification_headers, parse_notification_level,
    parse_notification_retries, parse_ntfy_url,
};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Map, Value};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;
use tracing::{error, info, warn};

mod channels;

use channels::*;
pub use channels::{KNOWN_NOTIFICATION_CATEGORIES, SUPPORTED_WEBHOOK_TYPES};

pub static LOG_TARGET: &str = "pingap::webhook";

/// Notifications that arrive no more than this far apart are merged into one
/// post. Each one extends the wait, so a burst goes out once it has been quiet
/// for this long.
pub const DEFAULT_BATCH_WINDOW: Duration = Duration::from_secs(10);
/// At most this many notifications go into one post; the batch goes out as
/// soon as it is full.
pub const DEFAULT_BATCH_MAX_EVENTS: usize = 5;

/// The version of pingap, which a notification says: with several
/// deployments, some of them a version behind, it is the first thing
/// asked about one that reports.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// In the list of categories to send (`webhook_notifications`): every
/// category there is, and every one a later version adds.
pub const ALL_NOTIFICATIONS: &str = "*";

/// Notifications waiting to be posted together.
struct Batch {
    events: Vec<NotificationData>,
    /// When the batch goes out unless another notification extends it.
    deadline: Instant,
    /// Lets the task waiting on this batch tell whether the pending batch is
    /// still the one it was started for.
    id: u64,
}

/// What a webhook does beyond posting each notification to its url.
#[derive(Clone, Debug, Default)]
pub struct WebhookOptions {
    /// Notifications below this level are not sent.
    pub min_level: NotificationLevel,
    /// Headers of the request, beyond those it has anyway: the token a
    /// receiver asks for.
    pub headers: Vec<(HeaderName, HeaderValue)>,
    /// What a post is signed with. For `dingtalk` it is the secret of a
    /// robot with signing on, and adds `timestamp` and `sign` to the
    /// url. For `feishu` / `lark` it adds `timestamp` (Unix seconds) and
    /// `sign` to the JSON payload. For a generic receiver (`normal` / other
    /// custom types) the body is signed: `X-Pingap-Signature: sha256=<hex>`,
    /// the HMAC-SHA256 of the body under the secret.
    pub secret: Option<String>,
    /// The text of the message in place of the built-in one, with
    /// `{{name}}`, `{{level}}`, `{{title}}`, `{{hostname}}`, `{{ip}}`,
    /// `{{category}}`, `{{message}}` and `{{count}}` in it. For chat and
    /// push channels (`wecom`, `dingtalk`, `feishu`, `lark`, `telegram`,
    /// `bark`, `slack`, `discord`, `serverchan`, `ntfy`) it replaces the
    /// message text. For a generic receiver it is the whole JSON body, and
    /// what is put into it is escaped as the text of a JSON string.
    pub template: Option<String>,
    /// How many times a post that failed is tried again: one that was
    /// not answered, or answered with a `5xx` or a `429`.
    pub retries: u32,
}

impl WebhookOptions {
    /// The options as the configuration has them: `min_level` is `info`,
    /// `warn` or `error`, and each of `headers` is `Name: value`. An
    /// error says which of them is not that.
    pub fn parse(
        min_level: Option<&str>,
        headers: &[String],
        secret: Option<&str>,
        template: Option<&str>,
        retries: Option<u32>,
    ) -> Result<Self, String> {
        let min_level = parse_notification_level(min_level)?;
        let parsed = parse_notification_headers(headers)?;
        let retries = parse_notification_retries(retries)?;
        Ok(Self {
            min_level,
            headers: parsed,
            secret: secret
                .map(str::trim)
                .filter(|secret| !secret.is_empty())
                .map(str::to_string),
            template: template
                .filter(|template| !template.trim().is_empty())
                .map(str::to_string),
            retries,
        })
    }
}

struct Inner {
    url: String,
    category: String,
    notifications: Vec<String>,
    options: WebhookOptions,
    window: Duration,
    max_events: usize,
    client: reqwest::Client,
    pending: Mutex<Option<Batch>>,
    next_batch_id: AtomicU64,
    in_flight: AtomicUsize,
    idle_notify: Notify,
}

struct InFlightGuard {
    inner: Arc<Inner>,
}

impl InFlightGuard {
    fn acquire(inner: Arc<Inner>) -> Self {
        inner.in_flight.fetch_add(1, Ordering::AcqRel);
        Self { inner }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.inner.in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.inner.idle_notify.notify_waiters();
        }
    }
}

pub struct WebhookNotificationSender {
    inner: Arc<Inner>,
}

impl WebhookNotificationSender {
    /// Creates a sender that merges bursts with the default policy
    /// ([`DEFAULT_BATCH_WINDOW`], [`DEFAULT_BATCH_MAX_EVENTS`]).
    pub fn new(
        url: String,
        category: String,
        notifications: Vec<String>,
    ) -> Self {
        Self::build(
            url,
            category,
            notifications,
            WebhookOptions::default(),
            DEFAULT_BATCH_WINDOW,
            DEFAULT_BATCH_MAX_EVENTS,
            reqwest::Client::new(),
        )
    }

    /// Sets what the webhook does beyond posting: see [`WebhookOptions`].
    #[must_use]
    pub fn with_options(self, options: WebhookOptions) -> Self {
        Self::build(
            self.inner.url.clone(),
            self.inner.category.clone(),
            self.inner.notifications.clone(),
            options,
            self.inner.window,
            self.inner.max_events,
            self.inner.client.clone(),
        )
    }

    /// Changes the batching policy: notifications no more than `window` apart
    /// are merged, at most `max_events` per post. A zero `window` or a
    /// `max_events` of at most one posts every notification on its own,
    /// before `send_notification` returns.
    #[must_use]
    pub fn with_batch(self, window: Duration, max_events: usize) -> Self {
        Self::build(
            self.inner.url.clone(),
            self.inner.category.clone(),
            self.inner.notifications.clone(),
            self.inner.options.clone(),
            window,
            max_events,
            self.inner.client.clone(),
        )
    }

    /// Posts the batch still being collected, if there is one, without
    /// waiting for the window, and waits for any in-flight deliveries to
    /// finish. Runs bounded retries inline so shutdown flushes finish within
    /// their timeout budget without spawning detached tasks on a dying runtime.
    pub async fn flush(&self) {
        let pending = self.inner.lock_pending().take();
        if let Some(batch) = pending {
            let guard = InFlightGuard::acquire(self.inner.clone());
            self.inner.post_with_guard(batch.events, guard, true).await;
        }
        self.inner.wait_in_flight().await;
    }

    fn build(
        url: String,
        category: String,
        notifications: Vec<String>,
        options: WebhookOptions,
        window: Duration,
        max_events: usize,
        client: reqwest::Client,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                url,
                category,
                notifications,
                options,
                window,
                max_events,
                client,
                pending: Mutex::new(None),
                next_batch_id: AtomicU64::new(0),
                in_flight: AtomicUsize::new(0),
                idle_notify: Notify::new(),
            }),
        }
    }

    /// Sends a single test notification immediately once, bypassing batching
    /// and `notifications` / `min_level` filters, and returns the delivery
    /// result.
    pub async fn send_test_notification(
        &self,
        params: NotificationData,
    ) -> Result<(), String> {
        if self.inner.url.trim().is_empty() {
            return Err("webhook url is empty".to_string());
        }
        info!(
            target: LOG_TARGET,
            notification = params.category,
            title = params.title,
            message = params.message,
            "webhook test notification"
        );
        let kind = Kind::of(&self.inner.category);
        let body = self.inner.build_body(kind, params, 1)?;
        match self.inner.post_once(&self.inner.client, kind, &body).await {
            Outcome::Sent => {
                info!(target: LOG_TARGET, "send test webhook success");
                Ok(())
            },
            Outcome::Refused(reason) | Outcome::Failed(reason) => {
                error!(
                    target: LOG_TARGET,
                    reason,
                    "send test webhook fail"
                );
                Err(reason)
            },
        }
    }

    /// Sends a notification via configured webhook
    ///
    /// Formats and sends the notification based on the webhook type (wecom, dingtalk, etc).
    /// Will log success/failure and handle timeouts.
    ///
    /// Notifications close together in time are merged into one post (see
    /// [`WebhookNotificationSender::with_batch`]); a batched notification is
    /// posted later, from a background task.
    ///
    /// # Arguments
    /// * `params` - The notification parameters including category, level, message and optional remark
    pub async fn send_notification(&self, params: NotificationData) {
        info!(
            target: LOG_TARGET,
            notification = params.category,
            title = params.title,
            message = params.message,
            "webhook notification"
        );
        let inner = &self.inner;
        if inner.url.is_empty() {
            return;
        }
        if !inner.wants(&params.category)
            || params.level < inner.options.min_level
        {
            return;
        }
        if inner.window.is_zero() || inner.max_events <= 1 {
            let guard = InFlightGuard::acquire(inner.clone());
            inner.post_with_guard(vec![params], guard, false).await;
            return;
        }

        let full = {
            let mut pending = inner.lock_pending();
            let full = match pending.as_mut() {
                Some(batch) => {
                    batch.events.push(params);
                    batch.deadline = Instant::now() + inner.window;
                    batch.events.len() >= inner.max_events
                },
                None => {
                    let id =
                        inner.next_batch_id.fetch_add(1, Ordering::Relaxed);
                    *pending = Some(Batch {
                        events: vec![params],
                        deadline: Instant::now() + inner.window,
                        id,
                    });
                    tokio::spawn(flush_when_quiet(inner.clone(), id));
                    false
                },
            };
            // Taken under the same lock, so the task waiting on the batch
            // cannot flush it a second time.
            if full { pending.take() } else { None }
        };
        if let Some(batch) = full {
            let inner = inner.clone();
            let guard = InFlightGuard::acquire(inner.clone());
            tokio::spawn(async move {
                inner.post_with_guard(batch.events, guard, false).await;
            });
        }
    }
}

/// Posts the batch `id` once it has been quiet for the window. Started when
/// the batch is created; if the batch fills up first it is posted from
/// `send_notification` and this finds nothing left to do.
async fn flush_when_quiet(inner: Arc<Inner>, id: u64) {
    enum Step {
        Wait(Instant),
        Flush(Vec<NotificationData>, InFlightGuard),
        Done,
    }
    let mut deadline = Instant::now() + inner.window;
    loop {
        tokio::time::sleep_until(deadline).await;
        let step = {
            let mut pending = inner.lock_pending();
            let current = match pending.as_ref() {
                Some(batch) if batch.id == id => Some(batch.deadline),
                _ => None,
            };
            match current {
                None => Step::Done,
                Some(until) if until > Instant::now() => Step::Wait(until),
                Some(_) => {
                    let guard = InFlightGuard::acquire(inner.clone());
                    let events = pending
                        .take()
                        .map(|batch| batch.events)
                        .unwrap_or_default();
                    Step::Flush(events, guard)
                },
            }
        };
        match step {
            Step::Wait(until) => deadline = until,
            Step::Flush(events, guard) => {
                inner.post_with_guard(events, guard, false).await;
                return;
            },
            Step::Done => return,
        }
    }
}

/// Folds a batch into the one notification that gets posted. A batch of one
/// is posted as it is, so nothing changes for a notification that arrived on
/// its own.
fn merge(mut events: Vec<NotificationData>) -> Option<NotificationData> {
    if events.len() <= 1 {
        return events.pop();
    }
    let level = events
        .iter()
        .map(|event| event.level)
        .max()
        .unwrap_or_default();
    let mut categories: Vec<&str> = vec![];
    for event in events.iter() {
        if !categories.contains(&event.category.as_str()) {
            categories.push(&event.category);
        }
    }
    let category = categories.join(",");
    let same_title = events.iter().all(|event| event.title == events[0].title);
    let title = if same_title {
        events[0].title.clone()
    } else {
        format!("{} notifications", events.len())
    };
    let message = events
        .iter()
        .enumerate()
        .map(|(index, event)| {
            let mut line = format!(
                "{}. [{}] {}: ",
                index + 1,
                event.level,
                event.category
            );
            if !same_title && !event.title.is_empty() {
                line.push_str(&event.title);
                line.push_str(" - ");
            }
            line.push_str(&event.message);
            line
        })
        .collect::<Vec<_>>()
        .join("\n");
    Some(NotificationData {
        category,
        level,
        title,
        message,
    })
}

impl Inner {
    /// Whether notifications of `category` are among the ones to send:
    /// the category is listed, or `*` is. Naming every category did for
    /// the ones there were, and the next version's new one was dropped
    /// without a word.
    fn wants(&self, category: &str) -> bool {
        self.notifications
            .iter()
            .any(|item| item == ALL_NOTIFICATIONS || item == category)
    }

    fn lock_pending(&self) -> MutexGuard<'_, Option<Batch>> {
        // A panic while the lock was held cannot have left a half-updated
        // batch worth protecting: at worst a notification is posted twice.
        self.pending.lock()
    }

    fn build_body(
        &self,
        kind: Kind,
        params: NotificationData,
        count: usize,
    ) -> Result<String, String> {
        // Who it is from: the name and the labels of the deployment, as
        // the configuration has them. It used to say `pingap` whatever
        // `basic.name` was.
        let identity = get_identity();
        let message = Message {
            name: identity.name.clone(),
            labels: identity.labels.clone(),
            version: VERSION.to_string(),
            level: params.level,
            title: params.title,
            hostname: get_hostname().to_string(),
            ip: local_ip_list().join(";"),
            category: params.category,
            message: params.message,
            count,
        };
        let topic = match kind {
            Kind::Ntfy => parse_ntfy_url(&self.url)?.topic,
            _ => String::new(),
        };
        let telegram = match kind {
            Kind::Telegram => Some(parse_telegram_url(&self.url)?),
            _ => None,
        };
        let target = ChannelTarget {
            topic: &topic,
            telegram: telegram.as_ref(),
        };
        Ok(message.body_with_target(
            kind,
            self.options.template.as_deref(),
            &target,
        ))
    }

    async fn wait_in_flight(&self) {
        loop {
            let notified = self.idle_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.in_flight.load(Ordering::Acquire) == 0 {
                break;
            }
            notified.await;
        }
    }

    async fn retry_loop(&self, kind: Kind, body: &str, count: usize) {
        let mut tried = 1u32;
        let mut delay = retry_delay(tried);
        loop {
            tokio::time::sleep(delay).await;
            let Some(reason) =
                self.try_post(&self.client, kind, body, count, tried).await
            else {
                return;
            };
            tried += 1;
            delay = retry_delay(tried);
            warn!(
                target: LOG_TARGET,
                count,
                reason,
                retry_in = ?delay,
                "send webhook fail, it is tried again"
            );
        }
    }

    async fn post_with_guard(
        self: &Arc<Self>,
        events: Vec<NotificationData>,
        guard: InFlightGuard,
        retry_inline: bool,
    ) {
        let count = events.len();
        let Some(params) = merge(events) else {
            return;
        };
        let kind = Kind::of(&self.category);
        let body = match self.build_body(kind, params, count) {
            Ok(body) => body,
            Err(reason) => {
                error!(
                    target: LOG_TARGET,
                    count,
                    reason,
                    "send webhook fail"
                );
                return;
            },
        };
        let Some(reason) =
            self.try_post(&self.client, kind, &body, count, 0).await
        else {
            return;
        };
        // Said here, before the tries that follow are handed to a task
        // of their own: at a fast exit that task never runs, and a last
        // post that failed left no line at all.
        let delay = retry_delay(1);
        warn!(
            target: LOG_TARGET,
            count,
            reason,
            retry_in = ?delay,
            "send webhook fail, it is tried again"
        );
        if retry_inline {
            let _keep_guard = guard;
            self.retry_loop(kind, &body, count).await;
            return;
        }
        // Whoever raised the notification - a health check, a reload - is
        // not held up for the minutes the tries may take, while `_guard` keeps
        // shutdown `flush()` waiting until the delivery completes or times out.
        let inner = self.clone();
        tokio::spawn(async move {
            let _keep_guard = guard;
            inner.retry_loop(kind, &body, count).await;
        });
    }

    /// One try at a post, the `tried`th after the first. `None` when
    /// there is no more to do, which is said in the log: it was sent, it
    /// was refused, or it failed for the last time. Why it failed, when
    /// it is to be tried again.
    async fn try_post(
        &self,
        client: &reqwest::Client,
        kind: Kind,
        body: &str,
        count: usize,
        tried: u32,
    ) -> Option<String> {
        match self.post_once(client, kind, body).await {
            Outcome::Sent => {
                info!(target: LOG_TARGET, count, "send webhook success");
                None
            },
            // Asking again gets the same answer.
            Outcome::Refused(reason) => {
                error!(target: LOG_TARGET, count, reason, "send webhook fail");
                None
            },
            Outcome::Failed(reason) if tried >= self.options.retries => {
                error!(
                    target: LOG_TARGET,
                    count,
                    reason,
                    tried,
                    "send webhook fail"
                );
                None
            },
            Outcome::Failed(reason) => Some(reason),
        }
    }

    /// The url of one post: for a `dingtalk` robot that asks for signed
    /// posts, with the time and the signature of that time. For `ntfy`
    /// the server the topic is on: a message as JSON is taken there, and
    /// not at the url of the topic. For `telegram` the base `/sendMessage`
    /// url without query parameters.
    fn post_url(&self, kind: Kind, now_ms: u128) -> String {
        if kind == Kind::Ntfy {
            // Left to fail where it is sent, should it be no such url.
            return parse_ntfy_url(&self.url)
                .map(|target| target.url)
                .unwrap_or_else(|_| self.url.clone());
        }
        if kind == Kind::Telegram {
            return parse_telegram_url(&self.url)
                .map(|target| target.url)
                .unwrap_or_else(|_| self.url.clone());
        }
        let Some(secret) = self
            .options
            .secret
            .as_deref()
            .filter(|_| kind == Kind::DingTalk)
        else {
            return self.url.clone();
        };
        let sign = STANDARD.encode(hmac_sha256::HMAC::mac(
            format!("{now_ms}\n{secret}"),
            secret,
        ));
        match reqwest::Url::parse(&self.url) {
            Ok(mut url) => {
                url.query_pairs_mut()
                    .append_pair("timestamp", &now_ms.to_string())
                    .append_pair("sign", &sign);
                url.to_string()
            },
            // Left to fail where it is sent, with what is wrong with it.
            Err(_) => self.url.clone(),
        }
    }

    fn checked_post_url(
        &self,
        kind: Kind,
        now_ms: u128,
    ) -> Result<String, String> {
        match kind {
            Kind::Ntfy => parse_ntfy_url(&self.url).map(|target| target.url),
            Kind::Telegram => {
                parse_telegram_url(&self.url).map(|target| target.url)
            },
            _ => Ok(self.post_url(kind, now_ms)),
        }
    }

    async fn post_once(
        &self,
        client: &reqwest::Client,
        kind: Kind,
        body: &str,
    ) -> Outcome {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let now_ms = now.as_millis();
        let url = match self.checked_post_url(kind, now_ms) {
            Ok(url) => url,
            Err(reason) => return Outcome::Refused(reason),
        };
        let payload = if kind == Kind::Feishu
            && let Some(secret) = self.options.secret.as_deref()
        {
            apply_feishu_signature(body, now.as_secs(), secret)
        } else {
            body.to_string()
        };
        let mut headers = HeaderMap::new();
        headers
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if kind == Kind::Other
            && let Some(secret) = &self.options.secret
        {
            let signature = hmac_sha256::HMAC::mac(&payload, secret)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            if let Ok(value) =
                HeaderValue::from_str(&format!("sha256={signature}"))
            {
                headers.insert("x-pingap-signature", value);
            }
        }
        // Last, so that what is configured has the last word, on the
        // type of the body as well.
        for (name, value) in self.options.headers.iter() {
            headers.insert(name.clone(), value.clone());
        }
        let result = client
            .post(url)
            .headers(headers)
            .body(payload)
            .timeout(Duration::from_secs(30))
            .send()
            .await;
        let response = match result {
            Ok(response) => response,
            // Without the url: the error names the address it was sent
            // to, and the key of a webhook is part of that.
            Err(e) => return Outcome::Failed(e.without_url().to_string()),
        };
        let status = response.status();
        if status.as_u16() < 400
            && matches!(kind, Kind::Other | Kind::Slack | Kind::Discord)
        {
            return Outcome::Sent;
        }
        let answer = response.text().await.unwrap_or_default();
        inspect_response(kind, status, &answer)
    }
}

/// How long to wait before a post is tried for the `tried`th time more:
/// a second, then two, four... and no more than five minutes.
fn retry_delay(tried: u32) -> Duration {
    // A test does not wait for seconds: the same steps, a thousand times
    // as fast.
    if cfg!(test) {
        return Duration::from_millis(retry_delay_secs(tried));
    }
    Duration::from_secs(retry_delay_secs(tried))
}

fn retry_delay_secs(tried: u32) -> u64 {
    (1u64 << tried.saturating_sub(1).min(16)).min(300)
}

/// What is posted, as the parts a template is made of.
struct Message {
    name: String,
    /// The labels of the deployment, each a key and a value.
    labels: Vec<(String, String)>,
    version: String,
    level: NotificationLevel,
    title: String,
    hostname: String,
    ip: String,
    category: String,
    message: String,
    count: usize,
}

impl Message {
    /// The labels in one line: `cluster=sh-prod, env=prod`.
    fn labels_text(&self) -> String {
        self.labels
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// What stands for `{{name}}` in a template.
    fn part(&self, name: &str) -> Option<String> {
        // One label, `{{label.cluster}}`: nothing where the deployment
        // has no such label, so that one template does for all of them.
        if let Some(key) = name.strip_prefix("label.") {
            return Some(
                self.labels
                    .iter()
                    .find(|(name, _)| name == key)
                    .map(|(_, value)| value.clone())
                    .unwrap_or_default(),
            );
        }
        Some(match name {
            "name" => self.name.clone(),
            "version" => self.version.clone(),
            "labels" => self.labels_text(),
            "level" => self.level.to_string(),
            "title" => self.title.clone(),
            "hostname" => self.hostname.clone(),
            "ip" => self.ip.clone(),
            "category" => self.category.clone(),
            "count" => self.count.to_string(),
            "message" => self.message.clone(),
            _ => return None,
        })
    }

    /// `template` with each `{{part}}` replaced, as `escape` has it.
    ///
    /// In one pass over the template: what is put in is not looked
    /// through again. Replaced one part after the other, a title that
    /// read `{{message}}` had the message put where the title belonged.
    fn render(&self, template: &str, escape: fn(&str) -> String) -> String {
        let mut text =
            String::with_capacity(template.len() + self.message.len());
        let mut rest = template;
        while let Some(start) = rest.find("{{") {
            text.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let part = after
                .find("}}")
                .and_then(|end| Some((end, self.part(&after[..end])?)));
            match part {
                Some((end, value)) => {
                    text.push_str(&escape(&value));
                    rest = &after[end + 2..];
                },
                // Not one of the parts: it stands as it is written.
                None => {
                    text.push_str("{{");
                    rest = after;
                },
            }
        }
        text.push_str(rest);
        text
    }

    fn display_title(&self) -> String {
        let title = if self.title.is_empty() {
            &self.category
        } else {
            &self.title
        };
        // Ahead of it, the deployment it is about, where that has a name
        // of its own: the title is all a phone shows of a message.
        if self.name == pingap_core::DEFAULT_IDENTITY_NAME {
            title.clone()
        } else {
            format!("{}: {title}", self.name)
        }
    }

    fn plain_text(&self, template: Option<&str>) -> String {
        if let Some(template) = template {
            return self.render(template, |text| text.to_string());
        }
        let heading = if self.title.is_empty() {
            format!("[{}] {} ({})", self.level, self.name, self.category)
        } else {
            format!(
                "[{}] {}: {} ({})",
                self.level, self.name, self.title, self.category
            )
        };
        let mut lines = vec![heading, format!("hostname: {}", self.hostname)];
        if !self.ip.is_empty() {
            lines.push(format!("ip: {}", self.ip));
        }
        let labels = self.labels_text();
        if !labels.is_empty() {
            lines.push(format!("labels: {labels}"));
        }
        lines.push(format!("version: {}", self.version));
        if !self.message.is_empty() {
            lines.push(String::new());
            lines.push(self.message.clone());
        }
        lines.join("\n")
    }

    fn push_body(&self, template: Option<&str>, markdown: bool) -> String {
        if let Some(template) = template {
            return self.render(template, |text| text.to_string());
        }
        let mut meta = vec![
            format!("level: {}", self.level),
            format!("category: {}", self.category),
            format!("hostname: {}", self.hostname),
        ];
        if !self.ip.is_empty() {
            meta.push(format!("ip: {}", self.ip));
        }
        let labels = self.labels_text();
        if !labels.is_empty() {
            meta.push(format!("labels: {labels}"));
        }
        meta.push(format!("version: {}", self.version));
        let meta_text = if markdown {
            meta.into_iter()
                .map(|line| format!("- {line}"))
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            meta.join("\n")
        };
        if self.message.is_empty() {
            meta_text
        } else {
            format!("{}\n\n{meta_text}", self.message)
        }
    }

    /// The message as ntfy is given it, for `topic`.
    ///
    /// The level is the priority (default, high, the highest) and the
    /// first tag, which ntfy shows as a sign in front of the title. The
    /// categories are tags as well: a subscription can be told to show
    /// some of them. The title is the one of the notification, or the
    /// category where it has none, which is most of them.
    fn ntfy(&self, template: Option<&str>, topic: &str) -> Map<String, Value> {
        let (priority, sign) = match self.level {
            NotificationLevel::Error => (5, "rotating_light"),
            NotificationLevel::Warn => (4, "warning"),
            NotificationLevel::Info => (3, "information_source"),
        };
        // The labels are tags as well, `cluster=sh-prod`. ntfy takes the
        // tags as one list with commas between them, and no more than
        // 512 bytes of them in all: a message with more is refused, so
        // the labels that find no room among them are told in the text.
        let mut tags: Vec<String> = std::iter::once(sign)
            .chain(self.category.split(',').filter(|tag| !tag.is_empty()))
            .map(str::to_string)
            .collect();
        let mut used: usize = tags.iter().map(String::len).sum();
        let mut left_out = vec![];
        for (key, value) in self.labels.iter() {
            let tag = format!("{key}={}", value.replace(',', " "));
            if used + tag.len() <= NTFY_TAGS_LIMIT {
                used += tag.len();
                tags.push(tag);
            } else {
                left_out.push(tag);
            }
        }
        let rendered = template
            .map(|template| self.render(template, |text| text.to_string()));
        // The text, of `limit` bytes at most.
        let text = |limit: usize| match &rendered {
            Some(rendered) => shortened(rendered, limit),
            None => {
                // Who it is from goes last, and is kept when the
                // message is cut.
                let mut from = self.hostname.clone();
                if !self.ip.is_empty() {
                    from = format!("{from} ({})", self.ip);
                }
                from = format!("{from}, v{}", self.version);
                if !left_out.is_empty() {
                    from = format!("{from}\n{}", left_out.join(", "));
                }
                let room = limit.saturating_sub(from.len() + 2);
                format!("{}\n\n{from}", shortened(&self.message, room))
            },
        };
        let title = self.display_title();
        let tags = tags.into_iter().map(Value::String).collect();
        let mut data = Map::new();
        data.insert("topic".to_string(), Value::String(topic.to_string()));
        data.insert(
            "title".to_string(),
            Value::String(shortened(&title, NTFY_TITLE_LIMIT)),
        );
        data.insert("priority".to_string(), Value::from(priority));
        data.insert("tags".to_string(), Value::Array(tags));
        // As much of the text as the body has room for: what the JSON
        // is longer by than ntfy reads is taken off the text, which
        // makes the JSON shorter by as much at least.
        let mut limit = NTFY_MESSAGE_LIMIT;
        loop {
            data.insert("message".to_string(), Value::String(text(limit)));
            let over = Value::Object(data.clone())
                .to_string()
                .len()
                .saturating_sub(NTFY_BODY_LIMIT);
            if over == 0 || limit == 0 {
                return data;
            }
            limit = limit.saturating_sub(over);
        }
    }

    /// The body of the post for a webhook of `kind`. `topic` is the one
    /// of ntfy, and nothing to the others.
    #[cfg(test)]
    fn body(&self, kind: Kind, template: Option<&str>, topic: &str) -> String {
        self.body_with_target(
            kind,
            template,
            &ChannelTarget {
                topic,
                telegram: None,
            },
        )
    }

    fn body_with_target(
        &self,
        kind: Kind,
        template: Option<&str>,
        target: &ChannelTarget<'_>,
    ) -> String {
        // The markdown of a chat message: the template as it is filled
        // in, or the one that is built in.
        let markdown = || match template {
            Some(template) => self.render(template, |text| text.to_string()),
            None => {
                let color_type = match self.level {
                    NotificationLevel::Error => "warning",
                    NotificationLevel::Warn => "warning",
                    _ => "comment",
                };
                // The labels have a line where there are some.
                let mut labels = self.labels_text();
                if !labels.is_empty() {
                    labels = format!("\n                >labels: {labels}");
                }
                format!(
                    r###" <font color="{color_type}">{}({})</font>
                >title: {}
                >hostname: {}
                >ip: {}{labels}
                >version: {}
                >category: {}
                >message: {}"###,
                    self.name,
                    self.level,
                    self.title,
                    self.hostname,
                    self.ip,
                    self.version,
                    self.category,
                    self.message
                )
            },
        };
        let mut data = Map::new();
        match kind {
            Kind::WeCom => {
                let mut markdown_data = Map::new();
                markdown_data
                    .insert("content".to_string(), Value::String(markdown()));
                data.insert(
                    "msgtype".to_string(),
                    Value::String("markdown".to_string()),
                );
                data.insert(
                    "markdown".to_string(),
                    Value::Object(markdown_data),
                );
            },
            Kind::DingTalk => {
                let mut markdown_data = Map::new();
                markdown_data.insert(
                    "title".to_string(),
                    Value::String(self.category.clone()),
                );
                markdown_data
                    .insert("text".to_string(), Value::String(markdown()));
                data.insert(
                    "msgtype".to_string(),
                    Value::String("markdown".to_string()),
                );
                data.insert(
                    "markdown".to_string(),
                    Value::Object(markdown_data),
                );
            },
            Kind::Feishu => data = feishu_payload(self.plain_text(template)),
            Kind::Telegram => {
                data = telegram_payload(
                    target.telegram,
                    self.plain_text(template),
                );
            },
            Kind::Bark => {
                data = bark_payload(
                    self.display_title(),
                    self.push_body(template, false),
                    self.level,
                );
            },
            Kind::Slack => data = slack_payload(self.plain_text(template)),
            Kind::Discord => {
                data = discord_payload(&self.plain_text(template));
            },
            Kind::ServerChan => {
                data = serverchan_payload(
                    self.display_title(),
                    self.push_body(template, true),
                );
            },
            Kind::Ntfy => data = self.ntfy(template, target.topic),
            Kind::Other => {
                // The body is the template's to say, whole: what goes
                // into it is escaped for the JSON string it stands in.
                if let Some(template) = template {
                    return self.render(template, |text| {
                        let quoted =
                            Value::String(text.to_string()).to_string();
                        quoted[1..quoted.len() - 1].to_string()
                    });
                }
                data.insert(
                    "name".to_string(),
                    Value::String(self.name.clone()),
                );
                // The two chat formats have it in their text; this one
                // left it out, though every notification has one.
                data.insert(
                    "title".to_string(),
                    Value::String(self.title.clone()),
                );
                data.insert(
                    "level".to_string(),
                    Value::String(self.level.to_string()),
                );
                data.insert(
                    "hostname".to_string(),
                    Value::String(self.hostname.clone()),
                );
                data.insert("ip".to_string(), Value::String(self.ip.clone()));
                data.insert(
                    "version".to_string(),
                    Value::String(self.version.clone()),
                );
                // An object, empty where the deployment has no labels.
                data.insert(
                    "labels".to_string(),
                    Value::Object(
                        self.labels
                            .iter()
                            .map(|(key, value)| {
                                (key.clone(), Value::String(value.clone()))
                            })
                            .collect(),
                    ),
                );
                data.insert(
                    "category".to_string(),
                    Value::String(self.category.clone()),
                );
                data.insert(
                    "message".to_string(),
                    Value::String(self.message.clone()),
                );
            },
        }
        Value::Object(data).to_string()
    }
}

#[async_trait]
impl Notification for WebhookNotificationSender {
    async fn notify(&self, data: NotificationData) {
        self.send_notification(data).await;
    }
}

/// Returns a list of non-loopback IP addresses (both IPv4 and IPv6) for the local machine
///
/// # Returns
/// A vector of IP addresses as strings
fn local_ip_list() -> Vec<String> {
    let mut ip_list = vec![];

    if let Ok(value) = local_ip_address::local_ip() {
        ip_list.push(value);
    }
    if let Ok(value) = local_ip_address::local_ipv6() {
        ip_list.push(value);
    }

    ip_list
        .iter()
        .filter(|item| !item.is_loopback())
        .map(|item| item.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    fn event(
        category: &str,
        level: NotificationLevel,
        title: &str,
        message: &str,
    ) -> NotificationData {
        NotificationData {
            category: category.to_string(),
            level,
            title: title.to_string(),
            message: message.to_string(),
        }
    }

    /// A webhook endpoint that answers 200 and passes on each posted body.
    async fn spawn_endpoint() -> (String, mpsc::UnboundedReceiver<Value>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}/", listener.local_addr().expect("addr"));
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
                        if let Ok(value) = serde_json::from_str(body) {
                            let _ = tx.send(value);
                        }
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

    async fn next_body(rx: &mut mpsc::UnboundedReceiver<Value>) -> Value {
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("a webhook must be posted")
            .expect("endpoint alive")
    }

    fn field<'a>(body: &'a Value, name: &str) -> &'a str {
        body[name].as_str().unwrap_or_default()
    }

    #[test]
    fn test_merge() {
        // One notification is posted untouched.
        let single = merge(vec![event(
            "backend_status",
            NotificationLevel::Info,
            "T",
            "m",
        )])
        .expect("kept");
        assert_eq!("backend_status", single.category);
        assert_eq!("T", single.title);
        assert_eq!("m", single.message);
        assert_eq!(true, merge(vec![]).is_none());

        // Same title: kept; the level is the highest; categories are
        // listed once each, in order of first appearance.
        let merged = merge(vec![
            event("backend_status", NotificationLevel::Info, "T", "m1"),
            event("backend_status", NotificationLevel::Error, "T", "m2"),
            event("upstream_status", NotificationLevel::Warn, "T", "m3"),
        ])
        .expect("merged");
        assert_eq!("backend_status,upstream_status", merged.category);
        assert_eq!(NotificationLevel::Error, merged.level);
        assert_eq!("T", merged.title);
        assert_eq!(
            "1. [info] backend_status: m1\n2. [error] backend_status: m2\n3. [warn] upstream_status: m3",
            merged.message
        );

        // Different titles: counted in the title, and each non-empty title
        // travels with its own line.
        let merged = merge(vec![
            event("reload_config", NotificationLevel::Info, "", "m1"),
            event("backend_status", NotificationLevel::Info, "Changed", "m2"),
        ])
        .expect("merged");
        assert_eq!("2 notifications", merged.title);
        assert_eq!(
            "1. [info] reload_config: m1\n2. [info] backend_status: Changed - m2",
            merged.message
        );
    }

    #[tokio::test]
    async fn test_burst_is_merged_into_one_post() {
        let (url, mut bodies) = spawn_endpoint().await;
        let sender = WebhookNotificationSender::new(
            url,
            "normal".to_string(),
            vec!["a".to_string(), "b".to_string()],
        )
        .with_batch(Duration::from_millis(500), 5);

        sender
            .send_notification(event("a", NotificationLevel::Info, "T", "m1"))
            .await;
        // Not in the allow-list: dropped before batching, so not counted.
        sender
            .send_notification(event("c", NotificationLevel::Error, "T", "m2"))
            .await;
        sender
            .send_notification(event("b", NotificationLevel::Warn, "T", "m3"))
            .await;
        // Nothing goes out while the batch is still collecting.
        assert_eq!(true, bodies.try_recv().is_err());

        let body = next_body(&mut bodies).await;
        assert_eq!("a,b", field(&body, "category"));
        assert_eq!("warn", field(&body, "level"));
        // Regression: the generic payload had no title.
        assert_eq!("T", field(&body, "title"));
        assert_eq!("1. [info] a: m1\n2. [warn] b: m3", field(&body, "message"));
        // And only once.
        assert_eq!(
            true,
            tokio::time::timeout(Duration::from_millis(300), bodies.recv())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn test_full_batch_is_posted_at_once() {
        let (url, mut bodies) = spawn_endpoint().await;
        let sender = WebhookNotificationSender::new(
            url,
            "normal".to_string(),
            vec!["a".to_string()],
        )
        .with_batch(Duration::from_millis(300), 5);

        for index in 1..=6 {
            sender
                .send_notification(event(
                    "a",
                    NotificationLevel::Info,
                    "T",
                    &format!("m{index}"),
                ))
                .await;
        }
        // The first five go out as soon as the fifth arrives ...
        let body = next_body(&mut bodies).await;
        assert_eq!(
            "1. [info] a: m1\n2. [info] a: m2\n3. [info] a: m3\n4. [info] a: m4\n5. [info] a: m5",
            field(&body, "message")
        );
        // ... and the sixth starts a batch of its own, posted as a plain
        // notification once the window passes.
        let body = next_body(&mut bodies).await;
        assert_eq!("m6", field(&body, "message"));
    }

    #[tokio::test]
    async fn test_gap_longer_than_window_is_not_merged() {
        let (url, mut bodies) = spawn_endpoint().await;
        let sender = WebhookNotificationSender::new(
            url,
            "normal".to_string(),
            vec!["a".to_string()],
        )
        .with_batch(Duration::from_millis(200), 5);

        sender
            .send_notification(event("a", NotificationLevel::Info, "T", "m1"))
            .await;
        assert_eq!("m1", field(&next_body(&mut bodies).await, "message"));
        sender
            .send_notification(event("a", NotificationLevel::Info, "T", "m2"))
            .await;
        assert_eq!("m2", field(&next_body(&mut bodies).await, "message"));
    }

    #[tokio::test]
    async fn test_batching_disabled_posts_before_returning() {
        let (url, mut bodies) = spawn_endpoint().await;
        let sender = WebhookNotificationSender::new(
            url,
            "normal".to_string(),
            vec!["a".to_string()],
        )
        .with_batch(Duration::ZERO, 5);

        sender
            .send_notification(event("a", NotificationLevel::Info, "T", "m1"))
            .await;
        let body = bodies.try_recv().expect("posted inline");
        assert_eq!("m1", field(&body, "message"));
    }

    /// An empty url sends nothing. A batch of at most one event is posted
    /// before `send_notification` returns, even when the window is long.
    #[tokio::test]
    async fn test_empty_url_and_a_batch_of_one_post_nothing_later() {
        let (url, mut bodies) = spawn_endpoint().await;
        let quiet = WebhookNotificationSender::new(
            String::new(),
            "normal".to_string(),
            vec!["a".to_string()],
        );
        quiet
            .send_notification(event("a", NotificationLevel::Error, "T", "m"))
            .await;
        assert_eq!(true, bodies.try_recv().is_err());

        for max_events in [0, 1] {
            let sender = WebhookNotificationSender::new(
                url.clone(),
                "normal".to_string(),
                vec!["a".to_string()],
            )
            .with_batch(Duration::from_secs(30), max_events);
            sender
                .send_notification(event(
                    "a",
                    NotificationLevel::Info,
                    "T",
                    "now",
                ))
                .await;
            let body = bodies.try_recv().expect("posted inline");
            assert_eq!("now", field(&body, "message"));
        }
    }

    #[tokio::test]
    async fn test_flush_posts_the_pending_batch_now() {
        let (url, mut bodies) = spawn_endpoint().await;
        let sender = WebhookNotificationSender::new(
            url,
            "normal".to_string(),
            vec!["a".to_string()],
        )
        .with_batch(Duration::from_secs(10), 5);

        sender
            .send_notification(event("a", NotificationLevel::Info, "T", "m1"))
            .await;
        sender
            .send_notification(event("a", NotificationLevel::Warn, "T", "m2"))
            .await;
        assert_eq!(true, bodies.try_recv().is_err());

        // Flushing posts the batch before it returns, long before the window.
        sender.flush().await;
        let body = bodies.try_recv().expect("posted by flush");
        assert_eq!("1. [info] a: m1\n2. [warn] a: m2", field(&body, "message"));

        // Nothing left: a second flush posts nothing, and the task that was
        // waiting on the window finds nothing either.
        sender.flush().await;
        assert_eq!(true, bodies.try_recv().is_err());
    }

    /// An endpoint that answers each post with the next of `answers` -
    /// the last of them from then on - and passes on what it was sent:
    /// the head of the request, and its body.
    async fn spawn_scripted(
        answers: Vec<(u16, &'static str)>,
    ) -> (String, mpsc::UnboundedReceiver<(String, String)>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!(
            "http://{}/hook?key=k1",
            listener.local_addr().expect("addr")
        );
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut count = 0;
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
                        let _ = tx.send((head.to_string(), body.to_string()));
                        break;
                    }
                }
                let (status, answer) = answers[count.min(answers.len() - 1)];
                count += 1;
                let _ = stream
                    .write_all(
                        format!(
                            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                            answer.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            }
        });
        (url, rx)
    }

    fn options(
        min_level: Option<&str>,
        headers: &[&str],
        secret: Option<&str>,
        template: Option<&str>,
        retries: Option<u32>,
    ) -> Result<WebhookOptions, String> {
        let headers: Vec<String> =
            headers.iter().map(|item| item.to_string()).collect();
        WebhookOptions::parse(min_level, &headers, secret, template, retries)
    }

    #[test]
    fn test_webhook_options() {
        let parsed = options(None, &[], None, None, None).expect("defaults");
        assert_eq!(NotificationLevel::Info, parsed.min_level);
        assert_eq!(0, parsed.retries);
        assert_eq!(true, parsed.secret.is_none() && parsed.template.is_none());
        let parsed = options(
            Some(" warn "),
            &["Authorization: Bearer t0ken", "X-Team:ops"],
            Some(" s3cret "),
            Some("{{title}}"),
            Some(3),
        )
        .expect("valid");
        assert_eq!(NotificationLevel::Warn, parsed.min_level);
        assert_eq!("Bearer t0ken", parsed.headers[0].1);
        assert_eq!("x-team", parsed.headers[1].0.as_str());
        assert_eq!(Some("s3cret"), parsed.secret.as_deref());
        // nothing is no secret and no template
        let parsed =
            options(Some(""), &[], Some("  "), Some(" "), None).expect("valid");
        assert_eq!(true, parsed.secret.is_none() && parsed.template.is_none());

        for (result, message) in [
            (
                options(Some("fatal"), &[], None, None, None),
                "webhook_min_level(fatal) should be info, warn or error",
            ),
            (
                options(
                    None,
                    &["Authorization Bearer t0ken"],
                    None,
                    None,
                    None,
                ),
                "webhook_headers: \"Authorization\" should be",
            ),
            (
                options(None, &["X Y: t0ken"], None, None, None),
                "webhook_headers: \"X\" should be",
            ),
            (
                options(None, &[], None, None, Some(11)),
                "webhook_retries(11) should be at most 10",
            ),
        ] {
            let error = result.expect_err("invalid");
            assert_eq!(true, error.contains(message), "{error}");
        }
        // The value of a header is a credential: an error names the
        // header and not what it was set to.
        for header in ["X Y: t0ken", "Authorization Bearer t0ken"] {
            let error = options(None, &[header], None, None, None)
                .expect_err("invalid");
            assert_eq!(false, error.contains("t0ken"), "{error}");
        }
    }

    #[tokio::test]
    async fn test_min_level() {
        let (url, mut posts) = spawn_scripted(vec![(200, "")]).await;
        let sender = WebhookNotificationSender::new(
            url,
            "normal".to_string(),
            vec!["a".to_string()],
        )
        .with_options(
            options(Some("warn"), &[], None, None, None).expect("valid"),
        )
        .with_batch(Duration::ZERO, 1);
        sender
            .send_notification(event(
                "a",
                NotificationLevel::Info,
                "T",
                "quiet",
            ))
            .await;
        assert_eq!(true, posts.try_recv().is_err());
        sender
            .send_notification(event("a", NotificationLevel::Warn, "T", "loud"))
            .await;
        let (_, body) = posts.try_recv().expect("posted");
        assert_eq!(true, body.contains("loud"), "{body}");
        sender
            .send_notification(event(
                "a",
                NotificationLevel::Error,
                "T",
                "louder",
            ))
            .await;
        assert_eq!(true, posts.try_recv().is_ok());
    }

    /// The categories that are sent: the ones that are listed, every one
    /// with `*`, and none with nothing.
    #[tokio::test]
    async fn test_notifications_filter() {
        let (url, mut posts) = spawn_scripted(vec![(200, "")]).await;
        let sender = |notifications: &[&str]| {
            WebhookNotificationSender::new(
                url.clone(),
                "normal".to_string(),
                notifications.iter().map(|item| item.to_string()).collect(),
            )
            .with_batch(Duration::ZERO, 1)
        };
        let mut posted = async |notifications: &[&str], category: &str| {
            sender(notifications)
                .send_notification(event(
                    category,
                    NotificationLevel::Info,
                    "T",
                    "m",
                ))
                .await;
            posts.try_recv().is_ok()
        };
        assert_eq!(true, posted(&["a", "b"], "b").await);
        assert_eq!(false, posted(&["a", "b"], "c").await);
        assert_eq!(false, posted(&[], "a").await);
        // Every category, one nobody has heard of yet included.
        assert_eq!(true, posted(&["*"], "a").await);
        assert_eq!(true, posted(&["*"], "a_category_of_later").await);
        assert_eq!(true, posted(&["a", "*"], "c").await);
        // A star in a name is a part of the name.
        assert_eq!(false, posted(&["a*"], "ab").await);
    }

    /// A receiver of one's own: the headers it asks for, a body of one's
    /// own making, and a signature of that body.
    #[tokio::test]
    async fn test_headers_template_and_signature() {
        let (url, mut posts) = spawn_scripted(vec![(200, "")]).await;
        let sender = WebhookNotificationSender::new(
            url,
            "normal".to_string(),
            vec!["a".to_string()],
        )
        .with_options(
            options(
                None,
                &["Authorization: Bearer t0ken", "X-Team: ops"],
                Some("s3cret"),
                Some(
                    r#"{"text":"[{{level}}] {{title}}: {{message}}","source":"{{name}}@{{hostname}}","tags":["{{category}}"],"count":{{count}}}"#,
                ),
                None,
            )
            .expect("valid"),
        )
        .with_batch(Duration::ZERO, 1);
        sender
            .send_notification(event(
                "a",
                NotificationLevel::Error,
                "Backend \"api\" down",
                "line 1\nline 2 {{title}}",
            ))
            .await;
        let (head, body) = posts.try_recv().expect("posted");
        let head = head.to_lowercase();
        assert_eq!(
            true,
            head.contains("authorization: bearer t0ken"),
            "{head}"
        );
        assert_eq!(true, head.contains("x-team: ops"), "{head}");
        assert_eq!(
            true,
            head.contains("content-type: application/json"),
            "{head}"
        );
        // What a message says stays text: its quotes and line feeds do
        // not end the string it is put into, and a `{{part}}` in it is
        // not filled in.
        let value: Value = serde_json::from_str(&body).expect("json");
        assert_eq!(
            "[error] Backend \"api\" down: line 1\nline 2 {{title}}",
            field(&value, "text")
        );
        assert_eq!("a", value["tags"][0].as_str().unwrap_or_default());
        assert_eq!(1, value["count"].as_i64().unwrap_or_default());
        assert_eq!(
            true,
            field(&value, "source").starts_with("pingap@"),
            "{body}"
        );
        let signature = hmac_sha256::HMAC::mac(&body, "s3cret")
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(
            true,
            head.contains(&format!("x-pingap-signature: sha256={signature}")),
            "{head}"
        );
    }

    /// The two chats: the template is the markdown, a `dingtalk` robot
    /// gets its time and signature, and what they answer is read.
    #[tokio::test]
    async fn test_chat_webhooks() {
        let (url, mut posts) = spawn_scripted(vec![
            (200, r#"{"errcode":0,"errmsg":"ok"}"#),
            (200, r#"{"errcode":310000,"errmsg":"sign not match"}"#),
        ])
        .await;
        let sender = WebhookNotificationSender::new(
            url.clone(),
            "dingtalk".to_string(),
            vec!["a".to_string()],
        )
        .with_options(
            options(
                None,
                &[],
                Some("SECabc"),
                Some("**{{title}}**\n\n{{message}}"),
                None,
            )
            .expect("valid"),
        );
        let inner = &sender.inner;
        // The url of a post: the key it had, the time, and the
        // signature of that time under the secret.
        let now_ms = 1_791_532_800_000u128;
        let signed = inner.post_url(Kind::DingTalk, now_ms);
        let sign = STANDARD.encode(hmac_sha256::HMAC::mac(
            format!("{now_ms}\nSECabc"),
            "SECabc",
        ));
        let parsed = reqwest::Url::parse(&signed).expect("url");
        let query: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        assert_eq!(
            vec![
                ("key".to_string(), "k1".to_string()),
                ("timestamp".to_string(), now_ms.to_string()),
                ("sign".to_string(), sign),
            ],
            query
        );
        // Only that robot signs a url.
        assert_eq!(url, inner.post_url(Kind::WeCom, now_ms));
        assert_eq!(url, inner.post_url(Kind::Other, now_ms));

        let message = Message {
            name: "pingap".to_string(),
            labels: vec![],
            version: "0.16.0".to_string(),
            level: NotificationLevel::Warn,
            title: "T".to_string(),
            hostname: "h".to_string(),
            ip: "1.1.1.1".to_string(),
            category: "a".to_string(),
            message: "m \"quoted\"".to_string(),
            count: 1,
        };
        let template = inner.options.template.as_deref();
        let body = message.body(Kind::DingTalk, template, "");
        let value: Value = serde_json::from_str(&body).expect("json");
        assert_eq!("markdown", field(&value, "msgtype"));
        assert_eq!(
            "**T**\n\nm \"quoted\"",
            value["markdown"]["text"].as_str().unwrap_or_default()
        );
        let body = message.body(Kind::WeCom, template, "");
        let value: Value = serde_json::from_str(&body).expect("json");
        assert_eq!(
            "**T**\n\nm \"quoted\"",
            value["markdown"]["content"].as_str().unwrap_or_default()
        );
        // Without a template, the text that is built in.
        let body = message.body(Kind::WeCom, None, "");
        assert_eq!(true, body.contains(">title: T"), "{body}");
        // A template is filled in once. What a part says is not looked
        // through for parts again, whichever part it is, and what is no
        // part stands as it was written.
        let tricky = Message {
            title: "{{message}} {{count}}".to_string(),
            message: "{{title}}".to_string(),
            ..message
        };
        assert_eq!(
            "{{message}} {{count}}|{{title}}|1|{{other}}|{{ {{title",
            tricky.render(
                "{{title}}|{{message}}|{{count}}|{{other}}|{{ {{title",
                |text| text.to_string()
            )
        );

        // Taken, and then not: `200` both times, and the body says which.
        let client = reqwest::Client::new();
        assert_eq!(
            Outcome::Sent,
            inner.post_once(&client, Kind::DingTalk, &body).await
        );
        let (head, _) = posts.try_recv().expect("posted");
        assert_eq!(true, head.contains("&timestamp="), "{head}");
        assert_eq!(true, head.contains("&sign="), "{head}");
        assert_eq!(
            Outcome::Refused("errcode 310000: sign not match".to_string()),
            inner.post_once(&client, Kind::DingTalk, &body).await
        );

        assert_eq!(None, chat_error(""));
        assert_eq!(None, chat_error("ok"));
        assert_eq!(None, chat_error(r#"{"errcode":0}"#));
        assert_eq!(
            Some("errcode 93000: invalid webhook url".to_string()),
            chat_error(r#"{"errcode":93000,"errmsg":"invalid webhook url"}"#)
        );
    }

    /// ntfy: the message goes to the server as JSON that names the topic,
    /// with the level as its priority and its sign, and what the server
    /// answers a post it does not take with is in the log.
    #[tokio::test]
    async fn test_ntfy() {
        assert_eq!(Kind::Ntfy, Kind::of("ntfy"));
        assert_eq!(Kind::Ntfy, Kind::of("Ntfy"));
        assert_eq!(Kind::WeCom, Kind::of(" WeCom "));
        assert_eq!(Kind::DingTalk, Kind::of("DingTalk"));
        assert_eq!(Kind::Slack, Kind::of("slack"));
        assert_eq!(Kind::Other, Kind::of("custom"));

        // The url of the endpoint is the one of a topic `hook`.
        let (url, mut posts) = spawn_scripted(vec![
            (200, r#"{"id":"x","event":"message"}"#),
            (200, "<!DOCTYPE html><html>ntfy web</html>"),
            (403, r#"{"code":40301,"http":403,"error":"forbidden"}"#),
            (429, r#"{"code":42901,"http":429,"error":"limit reached"}"#),
            (500, "oops"),
        ])
        .await;
        let sender = WebhookNotificationSender::new(
            url.clone(),
            "ntfy".to_string(),
            vec!["backend_status".to_string()],
        )
        .with_options(
            options(
                None,
                &["Authorization: Bearer tk_t0ken"],
                Some("s3cret"),
                None,
                None,
            )
            .expect("valid"),
        )
        .with_batch(Duration::ZERO, 1);
        sender
            .send_notification(event(
                "backend_status",
                NotificationLevel::Error,
                "",
                "上游 api(10.0.0.1:8080) becomes unhealthy",
            ))
            .await;
        let (head, body) = posts.try_recv().expect("posted");
        // To the server, not to the topic, with what the url had after it.
        assert_eq!(true, head.starts_with("POST /?key=k1 HTTP/1.1"), "{head}");
        let head = head.to_lowercase();
        assert_eq!(
            true,
            head.contains("authorization: bearer tk_t0ken"),
            "{head}"
        );
        // Nothing of ntfy reads a signature.
        assert_eq!(false, head.contains("x-pingap-signature"), "{head}");
        let value: Value = serde_json::from_str(&body).expect("json");
        assert_eq!("hook", field(&value, "topic"));
        // No title of its own: the category stands for it.
        assert_eq!("backend_status", field(&value, "title"));
        assert_eq!(Some(5), value["priority"].as_i64());
        assert_eq!(
            serde_json::json!(["rotating_light", "backend_status"]),
            value["tags"]
        );
        let text = field(&value, "message");
        assert_eq!(
            true,
            text.starts_with("上游 api(10.0.0.1:8080) becomes unhealthy\n\n"),
            "{text}"
        );
        assert_eq!(true, text.contains(get_hostname()), "{text}");

        // What ntfy refuses says why, and is not asked again; too many
        // messages and an error of the server are.
        let inner = &sender.inner;
        let client = reqwest::Client::new();
        // Answered with `200`, and not as ntfy answers: its own page,
        // which a post gets that was redirected, or another server.
        assert_eq!(
            Outcome::Refused(
                "status 200 OK, and the answer is not the one of ntfy to a message: the url is redirected, or is not one of an ntfy server"
                    .to_string()
            ),
            inner.post_once(&client, Kind::Ntfy, &body).await
        );
        assert_eq!(
            Outcome::Refused("status 403 Forbidden: forbidden".to_string()),
            inner.post_once(&client, Kind::Ntfy, &body).await
        );
        assert_eq!(
            Outcome::Failed(
                "status 429 Too Many Requests: limit reached".to_string()
            ),
            inner.post_once(&client, Kind::Ntfy, &body).await
        );
        assert_eq!(
            Outcome::Failed("status 500 Internal Server Error".to_string()),
            inner.post_once(&client, Kind::Ntfy, &body).await
        );
        // The url of the topic is the one of ntfy alone.
        assert_eq!(url, inner.post_url(Kind::Other, 0));

        let message = Message {
            name: "pingap".to_string(),
            labels: vec![],
            version: "0.16.0".to_string(),
            level: NotificationLevel::Warn,
            title: "2 notifications".to_string(),
            hostname: "web-1".to_string(),
            ip: "10.0.0.5".to_string(),
            category: "backend_status,reload_config_fail".to_string(),
            message: "1. [warn] a\n2. [info] b".to_string(),
            count: 2,
        };
        let value: Value =
            serde_json::from_str(&message.body(Kind::Ntfy, None, "alerts"))
                .expect("json");
        assert_eq!("alerts", field(&value, "topic"));
        assert_eq!("2 notifications", field(&value, "title"));
        assert_eq!(Some(4), value["priority"].as_i64());
        // Each category of a post that merges several is a tag.
        assert_eq!(
            serde_json::json!([
                "warning",
                "backend_status",
                "reload_config_fail"
            ]),
            value["tags"]
        );
        assert_eq!(
            "1. [warn] a\n2. [info] b\n\nweb-1 (10.0.0.5), v0.16.0",
            field(&value, "message")
        );
        // A template is the text, as it is written.
        let value: Value = serde_json::from_str(&message.body(
            Kind::Ntfy,
            Some("{{count}} from {{hostname}}: \"{{message}}\""),
            "alerts",
        ))
        .expect("json");
        assert_eq!(
            "2 from web-1: \"1. [warn] a\n2. [info] b\"",
            field(&value, "message")
        );
        let info = Message {
            level: NotificationLevel::Info,
            ip: String::new(),
            // Longer than ntfy takes, and cut between two characters.
            message: "变".repeat(2000),
            ..message
        };
        let value: Value =
            serde_json::from_str(&info.body(Kind::Ntfy, None, "alerts"))
                .expect("json");
        assert_eq!(Some(3), value["priority"].as_i64());
        assert_eq!("information_source", value["tags"][0]);
        let text = field(&value, "message");
        assert_eq!(true, text.len() <= 4096, "{}", text.len());
        assert_eq!(true, text.len() > 3900, "{}", text.len());
        // Who it is from is still there.
        assert_eq!(true, text.ends_with("…\n\nweb-1, v0.16.0"), "{text}");
        // A text that is twice as long as JSON, with a topic and a
        // title as long as they get: the body stays one ntfy reads.
        let escaped = Message {
            title: "t".repeat(300),
            message: "\"\n".repeat(4000),
            ..info
        };
        for template in [None, Some("{{message}}")] {
            let body = escaped.body(Kind::Ntfy, template, &"a".repeat(64));
            assert_eq!(true, body.len() <= 8192, "{}", body.len());
            assert_eq!(true, body.len() > 7000, "{}", body.len());
            let value: Value = serde_json::from_str(&body).expect("json");
            assert_eq!(253, field(&value, "title").len());
            assert_eq!(true, field(&value, "message").starts_with("\"\n\""));
        }
        assert_eq!("ab…", shortened("abc", 2));
        assert_eq!("abc", shortened("abc", 3));
        assert_eq!("变…", shortened("变化", 5));
        assert_eq!("…", shortened("变化", 2));

        assert_eq!(true, is_ntfy_message(r#"{"id":"x","event":"message"}"#));
        assert_eq!(false, is_ntfy_message(""));
        assert_eq!(false, is_ntfy_message("{}"));
        assert_eq!(false, is_ntfy_message("<html>"));
        assert_eq!(None, ntfy_error("oops"));
        assert_eq!(None, ntfy_error(r#"{"id":"x"}"#));
        assert_eq!(None, ntfy_error(r#"{"error":""}"#));
        assert_eq!(
            Some("forbidden".to_string()),
            ntfy_error(r#"{"code":40301,"http":403,"error":"forbidden"}"#)
        );

        // A url that names no topic: nothing is posted anywhere.
        let (url, mut posts) = spawn_scripted(vec![(200, "")]).await;
        let root = url.replace("/hook?key=k1", "/");
        let sender = WebhookNotificationSender::new(
            root,
            "ntfy".to_string(),
            vec!["a".to_string()],
        )
        .with_batch(Duration::ZERO, 1);
        sender
            .send_notification(event("a", NotificationLevel::Error, "T", "m"))
            .await;
        assert_eq!(true, posts.try_recv().is_err());
    }

    /// Which deployment a notification is from: its name, its labels
    /// and its version, in every format.
    #[test]
    fn test_identity_in_notifications() {
        let message = |name: &str, labels: &[(&str, &str)]| Message {
            name: name.to_string(),
            labels: labels
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
            version: "0.16.0".to_string(),
            level: NotificationLevel::Error,
            title: "Upstream unhealthy".to_string(),
            hostname: "pod-x2k4q".to_string(),
            ip: "10.0.0.5".to_string(),
            category: "upstream_status".to_string(),
            message: "api".to_string(),
            count: 1,
        };
        let named =
            message("edge-sh", &[("cluster", "sh-prod"), ("env", "a,b")]);
        let plain = message("pingap", &[]);
        let json = |message: &Message, kind: Kind| -> Value {
            serde_json::from_str(&message.body(kind, None, "alerts"))
                .expect("json")
        };

        // The generic post: the name, the version, and the labels as an
        // object, which is empty where there are none.
        let value = json(&named, Kind::Other);
        assert_eq!("edge-sh", field(&value, "name"));
        assert_eq!("0.16.0", field(&value, "version"));
        assert_eq!(
            serde_json::json!({"cluster": "sh-prod", "env": "a,b"}),
            value["labels"]
        );
        let value = json(&plain, Kind::Other);
        assert_eq!("pingap", field(&value, "name"));
        assert_eq!(serde_json::json!({}), value["labels"]);

        // The chats: a line for the labels where there are some.
        let text = json(&named, Kind::WeCom)["markdown"]["content"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert_eq!(true, text.contains(">edge-sh(error)</font>"), "{text}");
        assert_eq!(
            true,
            text.contains(">labels: cluster=sh-prod, env=a,b\n"),
            "{text}"
        );
        assert_eq!(true, text.contains(">version: 0.16.0\n"), "{text}");
        let text = json(&plain, Kind::DingTalk)["markdown"]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert_eq!(false, text.contains("labels"), "{text}");
        assert_eq!(true, text.contains(">version: 0.16.0\n"), "{text}");

        // ntfy: the name ahead of the title where it is one of its own,
        // and the labels among the tags.
        let value = json(&named, Kind::Ntfy);
        assert_eq!("edge-sh: Upstream unhealthy", field(&value, "title"));
        assert_eq!(
            serde_json::json!([
                "rotating_light",
                "upstream_status",
                "cluster=sh-prod",
                "env=a b"
            ]),
            value["tags"]
        );
        let value = json(&plain, Kind::Ntfy);
        assert_eq!("Upstream unhealthy", field(&value, "title"));
        assert_eq!(
            serde_json::json!(["rotating_light", "upstream_status"]),
            value["tags"]
        );

        // More labels than ntfy takes tags for: the message is one it
        // takes all the same, and the rest of them are in its text.
        let many: Vec<(String, String)> = (0..16)
            .map(|i| (format!("{}{i:02}", "k".repeat(30)), "v".repeat(128)))
            .collect();
        let crowded = Message {
            labels: many.clone(),
            ..message("edge-sh", &[])
        };
        let value = json(&crowded, Kind::Ntfy);
        let tags: Vec<&str> = value["tags"]
            .as_array()
            .map(|tags| tags.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let size: usize = tags.iter().map(|tag| tag.len()).sum();
        assert_eq!(true, size <= 512, "{size}");
        // the sign, the category, and the labels there was room for
        assert_eq!(4, tags.len(), "{tags:?}");
        let text = field(&value, "message");
        for (index, (key, _)) in many.iter().enumerate() {
            let told = tags.iter().any(|tag| tag.starts_with(key.as_str()))
                || text.contains(&format!("{key}="));
            assert_eq!(true, told, "label {index} is told nowhere");
        }
        assert_eq!(
            true,
            text.starts_with("api\n\npod-x2k4q (10.0.0.5), v0.16.0\n")
        );

        // A template: all labels, one of them, and one there is none of.
        assert_eq!(
            "edge-sh 0.16.0 [cluster=sh-prod, env=a,b] sh-prod|| {{label}}",
            named.render(
                "{{name}} {{version}} [{{labels}}] {{label.cluster}}|{{label.region}}| {{label}}",
                |text| text.to_string()
            )
        );
        assert_eq!("[]", plain.render("[{{labels}}]", |text| text.to_string()));
    }

    /// A post that failed is tried again as often as is asked for, when
    /// trying again can help.
    #[tokio::test]
    async fn test_retries() {
        assert_eq!(
            vec![1, 1, 2, 4, 8, 256, 300, 300],
            [0, 1, 2, 3, 4, 9, 10, 40]
                .iter()
                .map(|tried| retry_delay_secs(*tried))
                .collect::<Vec<_>>()
        );
        let post = async |answers: Vec<(u16, &'static str)>,
                          retries: u32,
                          expected: usize| {
            let (url, mut posts) = spawn_scripted(answers).await;
            let sender = WebhookNotificationSender::new(
                url,
                "normal".to_string(),
                vec!["a".to_string()],
            )
            .with_options(
                options(None, &[], None, None, Some(retries)).expect("valid"),
            )
            .with_batch(Duration::ZERO, 1);
            sender
                .send_notification(event(
                    "a",
                    NotificationLevel::Info,
                    "T",
                    "m",
                ))
                .await;
            let mut count = 0;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while count < expected {
                match tokio::time::timeout_at(deadline, posts.recv()).await {
                    Ok(Some(_)) => count += 1,
                    _ => break,
                }
            }
            if tokio::time::timeout(Duration::from_millis(150), posts.recv())
                .await
                .is_ok_and(|item| item.is_some())
            {
                count += 1;
            }
            count
        };
        // Not answered well twice, then taken: three posts.
        assert_eq!(3, post(vec![(503, ""), (429, ""), (200, "")], 2, 3).await);
        // No more often than is asked for, and not at all by default.
        assert_eq!(3, post(vec![(503, "")], 2, 3).await);
        assert_eq!(1, post(vec![(503, "")], 0, 1).await);
        // What the receiver will not take is not sent again.
        assert_eq!(1, post(vec![(400, ""), (200, "")], 2, 1).await);
        assert_eq!(1, post(vec![(404, "")], 2, 1).await);
    }

    #[tokio::test]
    async fn test_notification_trait_parse_errors_and_local_ips() {
        let _ = local_ip_list();

        assert_eq!(
            true,
            WebhookOptions::parse(Some("trace"), &[], None, None, None)
                .is_err()
        );
        assert_eq!(
            true,
            WebhookOptions::parse(
                None,
                &["MissingColon".to_string()],
                None,
                None,
                None,
            )
            .is_err()
        );
        assert_eq!(
            true,
            WebhookOptions::parse(None, &[], None, None, Some(100)).is_err()
        );

        let (url, mut rx) = spawn_endpoint().await;
        let sender = WebhookNotificationSender::new(
            url,
            "normal".to_string(),
            vec!["ops".to_string()],
        )
        .with_batch(Duration::ZERO, 1);
        let notifier: &dyn Notification = &sender;
        notifier
            .notify(event(
                "ops",
                NotificationLevel::Warn,
                "TraitDispatch",
                "via Notification::notify",
            ))
            .await;
        let body = next_body(&mut rx).await;
        assert_eq!("TraitDispatch", field(&body, "title"));
        assert_eq!("via Notification::notify", field(&body, "message"));
    }

    #[test]
    fn test_supported_types_and_known_categories() {
        assert_eq!(
            &[
                "normal",
                "wecom",
                "dingtalk",
                "feishu",
                "lark",
                "telegram",
                "bark",
                "slack",
                "discord",
                "serverchan",
                "ntfy",
            ],
            SUPPORTED_WEBHOOK_TYPES
        );
        for expected in [
            "abnormal_exit",
            "auto_backup_fail",
            "auto_ban",
            "backend_status",
            "diff_config",
            "lets_encrypt",
            "parse_certificate_fail",
            "reload_config",
            "reload_config_fail",
            "restart",
            "restart_fail",
            "service_discover_fail",
            "tls_validity",
            "upstream_status",
        ] {
            assert_eq!(
                true,
                KNOWN_NOTIFICATION_CATEGORIES.contains(&expected),
                "missing category: {expected}"
            );
        }

        assert_eq!(Kind::Feishu, Kind::of("feishu"));
        assert_eq!(Kind::Feishu, Kind::of(" Lark "));
        assert_eq!(Kind::Telegram, Kind::of("Telegram"));
        assert_eq!(Kind::Bark, Kind::of("bark"));
        assert_eq!(Kind::Slack, Kind::of("SLACK"));
        assert_eq!(Kind::Discord, Kind::of("discord"));
        assert_eq!(Kind::ServerChan, Kind::of("ServerChan"));
        assert_eq!(Kind::Other, Kind::of("normal"));
        assert_eq!(Kind::Other, Kind::of(""));
    }

    #[tokio::test]
    async fn test_feishu_and_lark_webhook() {
        // spellchecker:off
        assert_eq!(
            "l1N0gAcBjdwBvGm1xMjOF0XSyaLRpR7tuO5dHfhAYc8=",
            feishu_sign(1_599_360_473, "demo")
        );
        // spellchecker:on

        let signed = apply_feishu_signature(
            r#"{"msg_type":"text","content":{"text":"hello"}}"#,
            1_599_360_473,
            "demo",
        );
        let signed_val: Value = serde_json::from_str(&signed).expect("json");
        assert_eq!("text", field(&signed_val, "msg_type"));
        assert_eq!(
            "hello",
            signed_val["content"]["text"].as_str().unwrap_or_default()
        );
        assert_eq!("1599360473", field(&signed_val, "timestamp"));
        // spellchecker:off
        assert_eq!(
            "l1N0gAcBjdwBvGm1xMjOF0XSyaLRpR7tuO5dHfhAYc8=",
            field(&signed_val, "sign")
        );
        // spellchecker:on

        let (url, mut posts) = spawn_scripted(vec![
            (200, r#"{"code":0,"msg":"success"}"#),
            (200, r#"{"code":19021,"msg":"sign match fail"}"#),
        ])
        .await;
        let sender = WebhookNotificationSender::new(
            url,
            "lark".to_string(),
            vec!["backend_status".to_string()],
        )
        .with_options(
            options(None, &[], Some("feishu_secret"), None, None)
                .expect("valid"),
        )
        .with_batch(Duration::ZERO, 1);

        sender
            .send_test_notification(event(
                "backend_status",
                NotificationLevel::Error,
                "Upstream down",
                "api-1 failed",
            ))
            .await
            .expect("code 0 succeeds");

        let (head, body) = posts.try_recv().expect("posted");
        assert_eq!(false, head.to_lowercase().contains("x-pingap-signature"));
        let val: Value = serde_json::from_str(&body).expect("json");
        assert_eq!("text", field(&val, "msg_type"));
        let text = val["content"]["text"].as_str().unwrap_or_default();
        assert_eq!(true, text.contains("Upstream down"), "{text}");
        assert_eq!(true, text.contains("api-1 failed"), "{text}");
        let ts_str = field(&val, "timestamp");
        let ts: u64 = ts_str.parse().expect("unix seconds");
        assert_eq!(feishu_sign(ts, "feishu_secret"), field(&val, "sign"));

        let err = sender
            .send_test_notification(event(
                "backend_status",
                NotificationLevel::Info,
                "T",
                "m",
            ))
            .await
            .expect_err("code != 0 refused");
        assert_eq!("code 19021: sign match fail", err);
    }

    #[tokio::test]
    async fn test_telegram_webhook() {
        // spellchecker:off
        let target = parse_telegram_url(
            "https://api.telegram.org/bot123456:ABC-DEF/sendMessage?chat_id=-1001234567890&message_thread_id=42",
        )
        .expect("valid telegram url");
        assert_eq!(
            "https://api.telegram.org/bot123456:ABC-DEF/sendMessage",
            target.url
        );
        // spellchecker:on
        assert_eq!("-1001234567890", target.chat_id);
        assert_eq!(Some(42), target.message_thread_id);

        // Without message_thread_id
        // spellchecker:off
        let target_no_thread = parse_telegram_url(
            "https://api.telegram.org/botTOKEN/sendMessage?chat_id=@ops_alerts",
        )
        .expect("valid");
        assert_eq!(
            "https://api.telegram.org/botTOKEN/sendMessage",
            target_no_thread.url
        );
        // spellchecker:on
        assert_eq!("@ops_alerts", target_no_thread.chat_id);
        assert_eq!(None, target_no_thread.message_thread_id);

        // Missing or empty chat_id returns clear error
        // spellchecker:off
        let missing = parse_telegram_url(
            "https://api.telegram.org/botTOKEN/sendMessage?message_thread_id=1",
        )
        .expect_err("missing chat_id");
        assert_eq!(true, missing.contains("chat_id"), "{missing}");
        let empty = parse_telegram_url(
            "https://api.telegram.org/botTOKEN/sendMessage?chat_id=  ",
        )
        .expect_err("empty chat_id");
        assert_eq!(true, empty.contains("chat_id"), "{empty}");

        let (base_url, mut posts) = spawn_scripted(vec![
            (200, r#"{"ok":true,"result":{"message_id":10}}"#),
            (
                400,
                r#"{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}"#,
            ),
            (200, r#"{"ok":false,"description":"Forbidden: bot was blocked"}"#),
        ])
        .await;
        let tg_url = base_url.replace(
            "/hook?key=k1",
            "/botTOKEN/sendMessage?chat_id=-10099&message_thread_id=7",
        );
        // spellchecker:on

        let sender = WebhookNotificationSender::new(
            tg_url,
            "telegram".to_string(),
            vec!["*".to_string()],
        )
        .with_batch(Duration::ZERO, 1);

        sender
            .send_test_notification(event(
                "auto_ban",
                NotificationLevel::Warn,
                "Auto-ban triggered",
                "banned 192.0.2.1",
            ))
            .await
            .expect("ok: true succeeds");

        let (head, body) = posts.try_recv().expect("posted");
        let request_line = head.lines().next().unwrap_or_default();
        // spellchecker:off
        assert_eq!("POST /botTOKEN/sendMessage HTTP/1.1", request_line);
        // spellchecker:on
        assert_eq!(false, head.contains("chat_id="), "{head}");
        assert_eq!(false, head.contains("message_thread_id="), "{head}");
        let val: Value = serde_json::from_str(&body).expect("json");
        assert_eq!("-10099", field(&val, "chat_id"));
        assert_eq!(Some(7), val["message_thread_id"].as_i64());
        let text = field(&val, "text");
        assert_eq!(true, text.contains("Auto-ban triggered"), "{text}");
        assert_eq!(true, text.contains("banned 192.0.2.1"), "{text}");

        // HTTP 400 with ok=false -> Refused(description)
        let err = sender
            .send_test_notification(event(
                "auto_ban",
                NotificationLevel::Info,
                "T",
                "m",
            ))
            .await
            .expect_err("ok=false refused");
        assert_eq!("Bad Request: chat not found", err);
        let _ = posts.try_recv().expect("second request received");

        // HTTP 200 with ok=false -> Refused(description)
        let err = sender
            .send_test_notification(event(
                "auto_ban",
                NotificationLevel::Info,
                "T",
                "m",
            ))
            .await
            .expect_err("ok=false refused");
        assert_eq!("Forbidden: bot was blocked", err);
        let _ = posts.try_recv().expect("third request received");

        // Missing chat_id fails before posting anything
        // spellchecker:off
        let bad_url = base_url.replace("/hook?key=k1", "/botTOKEN/sendMessage");
        // spellchecker:on
        let bad_sender = WebhookNotificationSender::new(
            bad_url,
            "telegram".to_string(),
            vec!["*".to_string()],
        );
        let err = bad_sender
            .send_test_notification(event(
                "auto_ban",
                NotificationLevel::Info,
                "T",
                "m",
            ))
            .await
            .expect_err("missing chat_id");
        assert_eq!(true, err.contains("chat_id"), "{err}");
        assert_eq!(true, posts.try_recv().is_err());
    }

    #[tokio::test]
    async fn test_bark_slack_discord_and_serverchan() {
        // Bark
        let (url, mut posts) = spawn_scripted(vec![
            (200, r#"{"code":200,"message":"success"}"#),
            (
                200,
                r#"{"code":400,"message":"failed to get device token"}"#,
            ),
        ])
        .await;
        let bark = WebhookNotificationSender::new(
            url,
            "bark".to_string(),
            vec!["*".to_string()],
        );
        bark.send_test_notification(event(
            "tls_validity",
            NotificationLevel::Error,
            "Cert expiring",
            "example.com expires in 2d",
        ))
        .await
        .expect("bark 200 ok");
        let (_, body) = posts.try_recv().expect("posted");
        let val: Value = serde_json::from_str(&body).expect("json");
        assert_eq!("Cert expiring", field(&val, "title"));
        assert_eq!("pingap", field(&val, "group"));
        assert_eq!("timeSensitive", field(&val, "level"));
        assert_eq!(
            true,
            field(&val, "body").starts_with("example.com expires in 2d")
        );

        // Non-Error uses "active" level; code != 200 is refused
        let err = bark
            .send_test_notification(event(
                "tls_validity",
                NotificationLevel::Warn,
                "Cert notice",
                "m",
            ))
            .await
            .expect_err("code != 200 refused");
        assert_eq!("code 400: failed to get device token", err);
        let (_, body) = posts.try_recv().expect("posted");
        let val: Value = serde_json::from_str(&body).expect("json");
        assert_eq!("active", field(&val, "level"));

        // Slack
        let (url, mut posts) = spawn_scripted(vec![(200, "ok")]).await;
        let slack = WebhookNotificationSender::new(
            url,
            "slack".to_string(),
            vec!["*".to_string()],
        );
        slack
            .send_test_notification(event(
                "restart",
                NotificationLevel::Info,
                "Restart",
                "Restart now",
            ))
            .await
            .expect("slack ok");
        let (_, body) = posts.try_recv().expect("posted");
        let val: Value = serde_json::from_str(&body).expect("json");
        assert_eq!(true, field(&val, "text").contains("Restart now"), "{body}");

        // Discord: 2000-char UTF-8 safe truncation
        assert_eq!("abc", truncate_chars("abc", 3));
        assert_eq!("ab…", truncate_chars("abcd", 3));
        assert_eq!("🎉🎉🎉", truncate_chars("🎉🎉🎉", 3));
        assert_eq!("🎉🎉…", truncate_chars("🎉🎉🎉🎉", 3));
        let exact_2000 = "中".repeat(2000);
        assert_eq!(exact_2000, truncate_chars(&exact_2000, 2000));
        let over_2000 = "🚀".repeat(2005);
        let truncated = truncate_chars(&over_2000, 2000);
        assert_eq!(2000, truncated.chars().count());
        assert_eq!(true, truncated.ends_with('…'));

        let (url, mut posts) = spawn_scripted(vec![(204, "")]).await;
        let discord = WebhookNotificationSender::new(
            url,
            "discord".to_string(),
            vec!["*".to_string()],
        );
        discord
            .send_test_notification(event(
                "diff_config",
                NotificationLevel::Info,
                "Config diff",
                &"中".repeat(2500),
            ))
            .await
            .expect("discord 204 ok");
        let (_, body) = posts.try_recv().expect("posted");
        let val: Value = serde_json::from_str(&body).expect("json");
        let content = field(&val, "content");
        assert_eq!(2000, content.chars().count());
        assert_eq!(true, content.ends_with('…'));

        // ServerChan
        let (url, mut posts) = spawn_scripted(vec![
            (200, r#"{"code":0,"message":""}"#),
            (200, r#"{"code":40001,"message":"invalid sendkey"}"#),
        ])
        .await;
        let sc = WebhookNotificationSender::new(
            url,
            "serverchan".to_string(),
            vec!["*".to_string()],
        );
        sc.send_test_notification(event(
            "upstream_status",
            NotificationLevel::Error,
            "Upstream unhealthy",
            "api is down",
        ))
        .await
        .expect("serverchan code 0 ok");
        let (_, body) = posts.try_recv().expect("posted");
        let val: Value = serde_json::from_str(&body).expect("json");
        assert_eq!("Upstream unhealthy", field(&val, "title"));
        assert_eq!(true, field(&val, "desp").contains("api is down"), "{body}");

        let err = sc
            .send_test_notification(event(
                "upstream_status",
                NotificationLevel::Info,
                "T",
                "m",
            ))
            .await
            .expect_err("code != 0 refused");
        // spellchecker:off
        assert_eq!("code 40001: invalid sendkey", err);
        // spellchecker:on
    }

    #[tokio::test]
    async fn test_send_test_notification_filters_batching_and_errors() {
        // Empty or whitespace URL returns exact error
        let empty = WebhookNotificationSender::new(
            "   ".to_string(),
            "normal".to_string(),
            vec!["*".to_string()],
        );
        let err = empty
            .send_test_notification(event(
                "backend_status",
                NotificationLevel::Info,
                "Test",
                "msg",
            ))
            .await
            .expect_err("empty url");
        assert_eq!("webhook url is empty", err);

        // Bypasses window batching, allow-list, and min_level; posts once
        // without retries even on 500.
        let (url, mut posts) =
            spawn_scripted(vec![(200, ""), (500, "internal error")]).await;
        let sender = WebhookNotificationSender::new(
            url,
            "normal".to_string(),
            vec!["only_this_category".to_string()],
        )
        .with_options(
            options(Some("error"), &[], None, None, Some(3)).expect("valid"),
        )
        .with_batch(Duration::from_secs(60), 10);

        sender
            .send_test_notification(event(
                "unlisted_category",
                NotificationLevel::Info,
                "Test alert",
                "hello from test",
            ))
            .await
            .expect("bypasses filters and succeeds immediately");
        let (_, body) = posts.try_recv().expect("posted immediately");
        let val: Value = serde_json::from_str(&body).expect("json");
        assert_eq!("unlisted_category", field(&val, "category"));
        assert_eq!("Test alert", field(&val, "title"));
        assert_eq!("hello from test", field(&val, "message"));

        // Failure (500) returns Err immediately and does not retry
        let err = sender
            .send_test_notification(event(
                "unlisted_category",
                NotificationLevel::Info,
                "Test alert",
                "second",
            ))
            .await
            .expect_err("500 maps to Err");
        assert_eq!(true, err.contains("500"), "{err}");
        assert_eq!(true, posts.try_recv().is_ok());
        assert_eq!(
            true,
            tokio::time::timeout(Duration::from_millis(100), posts.recv())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn test_flush_waits_for_inflight_and_runs_inline_retries() {
        // 1. In-flight delivery tracking: `flush()` waits until a spawned
        // full-batch post finishes before returning.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url =
            format!("http://{}/", listener.local_addr().expect("local_addr"));
        let (started_tx, mut started_rx) = mpsc::unbounded_channel();
        let release = Arc::new(tokio::sync::Notify::new());
        let release_srv = release.clone();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = started_tx.send(());
                release_srv.notified().await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });

        let sender = Arc::new(
            WebhookNotificationSender::new(
                url,
                "normal".to_string(),
                vec!["a".to_string()],
            )
            .with_batch(Duration::from_secs(60), 2),
        );
        sender
            .send_notification(event("a", NotificationLevel::Info, "T", "m1"))
            .await;
        sender
            .send_notification(event("a", NotificationLevel::Info, "T", "m2"))
            .await;
        started_rx.recv().await.expect("post started");
        assert_eq!(1, sender.inner.in_flight.load(Ordering::Acquire));

        let sender_flush = sender.clone();
        let mut flush_task =
            tokio::spawn(async move { sender_flush.flush().await });
        assert_eq!(
            true,
            tokio::time::timeout(Duration::from_millis(60), &mut flush_task)
                .await
                .is_err(),
            "flush must wait for active delivery"
        );
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), flush_task)
            .await
            .expect("flush completes after server responds")
            .expect("join flush");
        assert_eq!(0, sender.inner.in_flight.load(Ordering::Acquire));

        // 2. Bounded inline retries during `flush()`: all configured retries
        // complete before `flush()` returns.
        let (retry_url, mut retry_posts) =
            spawn_scripted(vec![(503, ""), (429, ""), (200, "")]).await;
        let retry_sender = WebhookNotificationSender::new(
            retry_url,
            "normal".to_string(),
            vec!["a".to_string()],
        )
        .with_options(
            options(None, &[], None, None, Some(2)).expect("valid retries"),
        )
        .with_batch(Duration::from_secs(60), 5);

        retry_sender
            .send_notification(event("a", NotificationLevel::Info, "T", "r1"))
            .await;
        assert_eq!(true, retry_posts.try_recv().is_err());

        retry_sender.flush().await;
        for attempt in 0..3 {
            retry_posts
                .try_recv()
                .unwrap_or_else(|_| panic!("missing attempt {attempt}"));
        }
        assert_eq!(0, retry_sender.inner.in_flight.load(Ordering::Acquire));
    }
}
