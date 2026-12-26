// Copyright 2024-2026 Tree xie.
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

//! Cluster event stream **seam** and in-memory multi-node event bus **adapter**.
//!
//! `EventObserver` seals backend watch mechanics behind a private
//! [`EventStream`] trait implemented by both [`crate::etcd_storage::EtcdStorage`]
//! (production `etcd://`) and [`MemoryEventHub`] (attached to [`crate::MemoryStorage`]
//! for deterministic multi-node tests).

use crate::{Error, Result};
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, mpsc};

#[async_trait]
pub(crate) trait EventStream: Send {
    async fn next_events(&mut self) -> Result<Vec<String>>;
}

/// Live stream of ephemeral cluster events emitted on a named channel.
///
/// Seals `etcd` watch streams and in-memory event hubs behind one interface.
pub struct EventObserver {
    stream: Box<dyn EventStream>,
}

impl EventObserver {
    pub(crate) fn new(stream: Box<dyn EventStream>) -> Self {
        Self { stream }
    }

    /// Waits for the next batch of UTF-8 event payloads. Returns an empty `Vec`
    /// on backend control acknowledgements (e.g., etcd watch creation frames).
    pub async fn next_events(&mut self) -> Result<Vec<String>> {
        self.stream.next_events().await
    }
}

#[derive(Clone)]
enum HubSignal {
    Event {
        payload: String,
        expires_at: Instant,
    },
    Disconnect,
}

struct SubscriberEntry {
    id: u64,
    peer_id: Option<Arc<str>>,
    tx: mpsc::UnboundedSender<HubSignal>,
}

#[derive(Default)]
struct FaultState {
    offline: bool,
    fail_publishes: usize,
    fail_subscribes: usize,
}

impl FaultState {
    fn check_publish(&mut self) -> Result<()> {
        if self.offline {
            return Err(Error::Invalid {
                message: "memory event hub is offline".to_string(),
            });
        }
        if self.fail_publishes > 0 {
            self.fail_publishes -= 1;
            return Err(Error::Invalid {
                message: "injected publish failure".to_string(),
            });
        }
        Ok(())
    }

    fn check_subscribe(&mut self) -> Result<()> {
        if self.offline {
            return Err(Error::Invalid {
                message: "memory event hub is offline".to_string(),
            });
        }
        if self.fail_subscribes > 0 {
            self.fail_subscribes -= 1;
            return Err(Error::Invalid {
                message: "injected subscribe failure".to_string(),
            });
        }
        Ok(())
    }
}

#[derive(Default)]
struct HubState {
    channels: HashMap<String, Vec<SubscriberEntry>>,
    published_counts: HashMap<String, u64>,
    global_faults: FaultState,
    peer_faults: HashMap<Arc<str>, FaultState>,
}

struct MemoryEventHubInner {
    state: Mutex<HubState>,
    next_sub_id: AtomicU64,
    sub_notify: Notify,
}

impl Default for MemoryEventHubInner {
    fn default() -> Self {
        Self {
            state: Mutex::new(HubState::default()),
            next_sub_id: AtomicU64::new(1),
            sub_notify: Notify::new(),
        }
    }
}

/// Multi-node in-memory cluster event bus **adapter** for
/// [`crate::MemoryStorage`] and [`crate::ConfigManager`].
///
/// Cloning shares the same underlying bus. Call [`Self::for_peer`] to obtain a
/// node-scoped handle whose fault/disconnect controls only affect that peer.
#[derive(Clone, Default)]
pub struct MemoryEventHub {
    inner: Arc<MemoryEventHubInner>,
    peer_id: Option<Arc<str>>,
}

fn scope_matches(
    subscriber_peer: Option<&Arc<str>>,
    scope_peer: Option<&Arc<str>>,
) -> bool {
    match scope_peer {
        None => true,
        Some(target) => subscriber_peer == Some(target),
    }
}

fn normalize_channel(channel: &str) -> Result<String> {
    let trimmed = channel.trim_matches('/');
    if trimmed.is_empty() {
        return Err(Error::Invalid {
            message: "event channel should not be empty".to_string(),
        });
    }
    Ok(trimmed.to_string())
}

impl MemoryEventHub {
    /// Creates an online multi-node in-memory event hub.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a handle to this same bus tagged with `peer_id` so
    /// [`Self::set_offline`], [`Self::fail_next_publishes`],
    /// [`Self::fail_next_subscribes`], and [`Self::disconnect_subscribers`]
    /// target only that peer instead of the entire hub.
    #[must_use]
    pub fn for_peer(&self, peer_id: impl Into<Arc<str>>) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            peer_id: Some(peer_id.into()),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, HubState> {
        self.inner.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn with_scoped_faults<T>(&self, f: impl FnOnce(&mut FaultState) -> T) -> T {
        let mut guard = self.lock_state();
        match &self.peer_id {
            None => f(&mut guard.global_faults),
            Some(peer) => {
                let entry =
                    guard.peer_faults.entry(Arc::clone(peer)).or_default();
                f(entry)
            },
        }
    }

    fn check_publish_faults(
        state: &mut HubState,
        peer_id: Option<&Arc<str>>,
    ) -> Result<()> {
        state.global_faults.check_publish()?;
        if let Some(peer) = peer_id
            && let Some(fault) = state.peer_faults.get_mut(peer)
        {
            fault.check_publish()?;
        }
        Ok(())
    }

    fn check_subscribe_faults(
        state: &mut HubState,
        peer_id: Option<&Arc<str>>,
    ) -> Result<()> {
        state.global_faults.check_subscribe()?;
        if let Some(peer) = peer_id
            && let Some(fault) = state.peer_faults.get_mut(peer)
        {
            fault.check_subscribe()?;
        }
        Ok(())
    }

    fn send_disconnect_in_scope(
        channels: &mut HashMap<String, Vec<SubscriberEntry>>,
        scope_peer: Option<&Arc<str>>,
    ) {
        for subs in channels.values_mut() {
            subs.retain(|entry| {
                if !scope_matches(entry.peer_id.as_ref(), scope_peer) {
                    return !entry.tx.is_closed();
                }
                let _ = entry.tx.send(HubSignal::Disconnect);
                false
            });
        }
    }

    /// Toggles availability in scope (all peers on root handles, or this peer
    /// on [`Self::for_peer`]). Switching to `false` immediately severs active
    /// subscribers in scope so waiting watches fail instead of hanging.
    pub fn set_offline(&self, offline: bool) {
        {
            let mut guard = self.lock_state();
            match &self.peer_id {
                None => guard.global_faults.offline = offline,
                Some(peer) => {
                    guard
                        .peer_faults
                        .entry(Arc::clone(peer))
                        .or_default()
                        .offline = offline;
                },
            }
            if offline {
                Self::send_disconnect_in_scope(
                    &mut guard.channels,
                    self.peer_id.as_ref(),
                );
            }
        }
        self.inner.sub_notify.notify_waiters();
    }

    /// Fails the next `count` `publish_event` calls in scope, then recovers.
    pub fn fail_next_publishes(&self, count: usize) {
        self.with_scoped_faults(|fault| {
            fault.fail_publishes = fault.fail_publishes.saturating_add(count);
        });
    }

    /// Fails the next `count` `subscribe_events` calls in scope, then recovers.
    pub fn fail_next_subscribes(&self, count: usize) {
        self.with_scoped_faults(|fault| {
            fault.fail_subscribes = fault.fail_subscribes.saturating_add(count);
        });
    }

    /// Drops active [`EventObserver`] streams in scope so their next
    /// `next_events().await` returns `Err`.
    pub fn disconnect_subscribers(&self) {
        {
            let mut guard = self.lock_state();
            Self::send_disconnect_in_scope(
                &mut guard.channels,
                self.peer_id.as_ref(),
            );
        }
        self.inner.sub_notify.notify_waiters();
    }

    /// Returns the number of active subscribers currently listening on `channel`.
    #[must_use]
    pub fn active_subscribers(&self, channel: &str) -> usize {
        let Ok(channel) = normalize_channel(channel) else {
            return 0;
        };
        let mut guard = self.lock_state();
        let Some(subs) = guard.channels.get_mut(&channel) else {
            return 0;
        };
        subs.retain(|entry| !entry.tx.is_closed());
        subs.len()
    }

    /// Returns total successful publishes delivered through this hub on `channel`.
    #[must_use]
    pub fn published_count(&self, channel: &str) -> u64 {
        let Ok(channel) = normalize_channel(channel) else {
            return 0;
        };
        let guard = self.lock_state();
        guard.published_counts.get(&channel).copied().unwrap_or(0)
    }

    /// Waits without polling sleeps until at least `min_count` subscribers are
    /// attached to `channel`.
    pub async fn wait_for_subscribers(&self, channel: &str, min_count: usize) {
        loop {
            let notified = self.inner.sub_notify.notified();
            if self.active_subscribers(channel) >= min_count {
                return;
            }
            notified.await;
        }
    }

    pub(crate) fn publish(
        &self,
        channel: &str,
        payload: &str,
        ttl: Duration,
    ) -> Result<()> {
        let channel = normalize_channel(channel)?;
        let ttl = ttl.max(Duration::from_millis(1));
        let mut guard = self.lock_state();
        Self::check_publish_faults(&mut guard, self.peer_id.as_ref())?;
        let count = guard.published_counts.entry(channel.clone()).or_insert(0);
        *count = count.saturating_add(1);
        let expires_at = Instant::now() + ttl;
        if let Some(subs) = guard.channels.get_mut(&channel) {
            let msg = HubSignal::Event {
                payload: payload.to_string(),
                expires_at,
            };
            subs.retain(|entry| {
                !entry.tx.is_closed() && entry.tx.send(msg.clone()).is_ok()
            });
        }
        Ok(())
    }

    pub(crate) fn subscribe(
        &self,
        channel: &str,
    ) -> Result<Option<EventObserver>> {
        let channel = normalize_channel(channel)?;
        let (tx, rx) = mpsc::unbounded_channel();
        let id = self.inner.next_sub_id.fetch_add(1, Ordering::Relaxed);
        {
            let mut guard = self.lock_state();
            Self::check_subscribe_faults(&mut guard, self.peer_id.as_ref())?;
            guard.channels.entry(channel.clone()).or_default().push(
                SubscriberEntry {
                    id,
                    peer_id: self.peer_id.clone(),
                    tx,
                },
            );
        }
        self.inner.sub_notify.notify_waiters();
        Ok(Some(EventObserver::new(Box::new(MemoryEventStream {
            inner: Arc::clone(&self.inner),
            channel,
            id,
            rx,
        }))))
    }
}

struct MemoryEventStream {
    inner: Arc<MemoryEventHubInner>,
    channel: String,
    id: u64,
    rx: mpsc::UnboundedReceiver<HubSignal>,
}

impl Drop for MemoryEventStream {
    fn drop(&mut self) {
        {
            let mut guard =
                self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(subs) = guard.channels.get_mut(&self.channel) {
                subs.retain(|entry| {
                    entry.id != self.id && !entry.tx.is_closed()
                });
            }
        }
        self.inner.sub_notify.notify_waiters();
    }
}

fn collect_signal(
    signal: HubSignal,
    now: Instant,
    out: &mut Vec<String>,
) -> Result<()> {
    match signal {
        HubSignal::Disconnect => Err(Error::Invalid {
            message: "memory event stream is disconnected".to_string(),
        }),
        HubSignal::Event {
            payload,
            expires_at,
        } => {
            if now <= expires_at {
                out.push(payload);
            }
            Ok(())
        },
    }
}

#[async_trait]
impl EventStream for MemoryEventStream {
    async fn next_events(&mut self) -> Result<Vec<String>> {
        let Some(first) = self.rx.recv().await else {
            return Err(Error::Invalid {
                message: "memory event stream is closed".to_string(),
            });
        };
        let now = Instant::now();
        let mut out = Vec::new();
        collect_signal(first, now, &mut out)?;
        while let Ok(next) = self.rx.try_recv() {
            collect_signal(next, now, &mut out)?;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MemoryStorage, Storage};
    use pretty_assertions::assert_eq;

    #[tokio::test]
    async fn test_memory_event_hub_broadcast_channel_isolation_and_ttl() {
        let hub = MemoryEventHub::new();
        let stor_a = MemoryStorage::new("").with_event_hub(hub.for_peer("a"));
        let stor_b = MemoryStorage::new("").with_event_hub(hub.for_peer("b"));
        assert_eq!(true, stor_a.support_events());

        let mut sub_a =
            stor_a.subscribe_events("quota").await.unwrap().unwrap();
        let mut sub_b =
            stor_b.subscribe_events("quota").await.unwrap().unwrap();
        let mut sub_other =
            stor_b.subscribe_events("purge").await.unwrap().unwrap();
        hub.wait_for_subscribers("quota", 2).await;
        assert_eq!(2, hub.active_subscribers("quota"));
        assert_eq!(1, hub.active_subscribers("purge"));

        // Publish on "quota" fans out to both subscribers (including sender for
        // self-echo parity) and does not leak to "purge".
        stor_a
            .publish_event("quota", "delta-1", Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(
            vec!["delta-1".to_string()],
            sub_a.next_events().await.unwrap()
        );
        assert_eq!(
            vec!["delta-1".to_string()],
            sub_b.next_events().await.unwrap()
        );
        assert_eq!(1, hub.published_count("quota"));
        assert_eq!(
            true,
            tokio::time::timeout(
                Duration::from_millis(20),
                sub_other.next_events()
            )
            .await
            .is_err()
        );

        // Expired events are filtered cleanly before delivery.
        stor_a
            .publish_event("purge", "stale", Duration::from_millis(1))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert_eq!(
            Vec::<String>::new(),
            sub_other.next_events().await.unwrap()
        );
    }

    #[tokio::test]
    async fn test_memory_event_hub_scoped_faults_and_disconnect() {
        let hub = MemoryEventHub::new();
        let peer_a = hub.for_peer("node-a");
        let peer_b = hub.for_peer("node-b");

        let mut sub_a = peer_a.subscribe("quota").unwrap().unwrap();
        let mut sub_b = peer_b.subscribe("quota").unwrap().unwrap();
        hub.wait_for_subscribers("quota", 2).await;

        // Failure on peer_a does not affect peer_b.
        peer_a.fail_next_publishes(1);
        assert_eq!(
            true,
            peer_a
                .publish("quota", "fail-once", Duration::from_secs(10))
                .is_err()
        );
        peer_b
            .publish("quota", "ok-b", Duration::from_secs(10))
            .unwrap();
        assert_eq!(
            vec!["ok-b".to_string()],
            sub_a.next_events().await.unwrap()
        );
        assert_eq!(
            vec!["ok-b".to_string()],
            sub_b.next_events().await.unwrap()
        );

        // Scoped disconnect hits only peer_b; peer_a stays connected.
        peer_b.disconnect_subscribers();
        assert_eq!(true, sub_b.next_events().await.is_err());
        assert_eq!(1, hub.active_subscribers("quota"));
        peer_a
            .publish("quota", "still-up", Duration::from_secs(10))
            .unwrap();
        assert_eq!(
            vec!["still-up".to_string()],
            sub_a.next_events().await.unwrap()
        );

        // Hub-wide offline tears down remaining subscribers and rejects subscribe.
        hub.set_offline(true);
        assert_eq!(true, sub_a.next_events().await.is_err());
        peer_a.fail_next_subscribes(1);
        assert_eq!(true, peer_b.subscribe("quota").is_err());
        hub.set_offline(false);
        assert_eq!(true, peer_a.subscribe("quota").is_err());
        assert_eq!(true, peer_a.subscribe("quota").unwrap().is_some());
    }
}
