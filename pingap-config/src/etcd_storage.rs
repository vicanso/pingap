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

use crate::event::EventStream;
use crate::storage::{
    CasCommitOutcome, ConfigSnapshot, History, Storage, StorageDeltaOp,
    StorageLock, StorageRevisionGuard, StoredEntry,
    sort_snapshots_newest_first,
};
use crate::{Error, EventObserver, Observer};
use async_trait::async_trait;
use etcd_client::{
    Certificate, Client, Compare, CompareOp, ConnectOptions, GetOptions,
    Identity, KeyValue, KvClient, PutOptions, SortOrder, SortTarget,
    TlsOptions, Txn, TxnOp, WatchOptions, WatchStream,
};
use pingap_core::{now_ms, now_sec};
use pingap_util::path_join;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::Mutex;
use tracing::{debug, warn};

type Result<T, E = Error> = std::result::Result<T, E>;

fn etcd_error(e: etcd_client::Error) -> Error {
    Error::Etcd {
        source: Box::new(e),
    }
}

pub struct EtcdStorage {
    // Base path for all config entries in etcd
    path: String,
    // History path for all config entries in etcd
    history_path: String,
    // Sibling path for advisory distributed locks (kept outside `path` so
    // `load_all` and `observe` never see lock keys as config changes)
    lock_path: String,
    // Sibling path for ephemeral cluster pub/sub events (also outside `path`)
    event_path: String,
    // Sibling path for persisted full-config snapshots (outside `path`)
    snapshots_path: String,
    // List of etcd server addresses
    addrs: Vec<String>,
    // Connection options (timeout, auth, etc)
    options: ConnectOptions,
    // Enable history
    enable_history: bool,
    /// The connection, made on first use and kept. `etcd_client::Client`
    /// is a handle over a shared channel, so handing out clones is cheap;
    /// every request used to open a fresh connection, which the reload loop
    /// did every few seconds.
    client: Mutex<Option<Client>>,
    /// How many keys a page of a prefix holds: `PAGE_SIZE`, or what it
    /// was last brought down to by values too large for that many.
    page_size: AtomicI64,
}
pub const ETCD_PROTOCOL: &str = "etcd://";

/// What a request and a connection attempt get when the url says nothing.
///
/// There used to be no limit at all. A connection that had gone quiet -
/// a firewall dropping it, etcd behind a load balancer that went away -
/// held the poll that was waiting on it for good, and with it every save,
/// which waits its turn behind the same client.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// HTTP/2 pings on a connection with a call open, so that one that died
/// without a word is noticed: the watch has nothing else to tell it by.
/// No more often than etcd allows a client to ping (5s by default).
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// How many keys of a prefix are asked for at a time.
const PAGE_SIZE: i64 = 64;
/// How many earlier versions of one key are kept.
const HISTORY_KEEP: usize = 100;
/// How many versions of a key are read for whoever asks for its history:
/// as many as the admin shows of an entry.
const HISTORY_SHOWN: i64 = 20;
/// How many of the versions over that are removed by one save: an old
/// history is brought down over a number of saves, not by one that takes
/// a minute.
const HISTORY_REMOVE_AT_ONCE: usize = 64;

/// `path` as the prefix of the keys below it and of nothing else.
fn as_prefix(path: &str) -> String {
    format!("{}/", path.trim_end_matches('/'))
}

/// The end of the range of keys that start with `prefix`.
fn prefix_end(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    while let Some(last) = end.pop() {
        if last < 0xff {
            end.push(last + 1);
            return end;
        }
    }
    // Nothing but 0xff: everything from the prefix on.
    vec![0]
}

/// Whether a request failed for the size of its answer: the keys asked
/// for hold more than one message carries (4 MiB by default).
fn is_too_large(error: &Error) -> bool {
    let Error::Etcd { source } = error else {
        return false;
    };
    let etcd_client::Error::GRpcStatus(status) = source.as_ref() else {
        return false;
    };
    // gRPC's OUT_OF_RANGE, which is what the client says when it will not
    // decode an answer of that size, and RESOURCE_EXHAUSTED, which is the
    // server's word for the same. By number: the type is another crate's.
    matches!(status.code() as i32, 8 | 11)
}

#[derive(Debug, PartialEq, Deserialize, Serialize, Default)]
struct EtcdStorageParams {
    #[serde(default)]
    user: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    timeout: Option<Duration>,
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    connect_timeout: Option<Duration>,
    #[serde(default)]
    enable_history: bool,
    /// Speak TLS to etcd, verifying its certificate with the roots of
    /// the system. Implied by any of the four below.
    #[serde(default)]
    tls: bool,
    /// A PEM file with the CA etcd's certificate is verified with, in
    /// place of the roots of the system.
    #[serde(default)]
    ca: String,
    /// PEM files with the certificate and the key this side shows to an
    /// etcd that asks its clients for one (`--client-cert-auth`).
    #[serde(default)]
    cert: String,
    #[serde(default)]
    key: String,
    /// The name etcd's certificate is verified for, where that is not
    /// the host of the url (an address, a name behind a balancer).
    #[serde(default)]
    server_name: String,
}

impl EtcdStorageParams {
    /// How the connection is secured, as far as the url says; `None`
    /// for a plain one. The files are read here, once: a process is
    /// started again to take a certificate that was replaced.
    fn tls_options(&self) -> Result<Option<TlsOptions>> {
        let wanted = self.tls
            || [&self.ca, &self.cert, &self.key, &self.server_name]
                .iter()
                .any(|value| !value.is_empty());
        if !wanted {
            return Ok(None);
        }
        if self.cert.is_empty() != self.key.is_empty() {
            return Err(Error::Invalid {
                message: "etcd: cert and key should be set together"
                    .to_string(),
            });
        }
        // What a file holds is said here: the client would only say so
        // with the first connection, as a handshake that failed.
        let read = |name: &str, path: &str| {
            use rustls_pki_types::pem::PemObject;
            let pem = std::fs::read(pingap_util::resolve_path(path)).map_err(
                |e| Error::Invalid {
                    message: format!(
                        "etcd: {name}({path}) can not be read: {e}"
                    ),
                },
            )?;
            let holds = if name == "key" {
                rustls_pki_types::PrivateKeyDer::from_pem_slice(&pem).is_ok()
            } else {
                rustls_pki_types::CertificateDer::pem_slice_iter(&pem)
                    .next()
                    .is_some_and(|cert| cert.is_ok())
            };
            if !holds {
                let what = if name == "key" { "key" } else { "certificate" };
                return Err(Error::Invalid {
                    message: format!("etcd: {name}({path}) holds no {what}"),
                });
            }
            Ok(pem)
        };
        // rustls wants to be told whose cryptography to use where more
        // than one is built in, and nothing else has said so by the time
        // the configuration is loaded.
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ =
                rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let mut tls = TlsOptions::new();
        tls = if self.ca.is_empty() {
            tls.with_native_roots()
        } else {
            tls.ca_certificate(Certificate::from_pem(read("ca", &self.ca)?))
        };
        if !self.cert.is_empty() {
            tls = tls.identity(Identity::from_pem(
                read("cert", &self.cert)?,
                read("key", &self.key)?,
            ));
        }
        if !self.server_name.is_empty() {
            tls = tls.domain_name(self.server_name.clone());
        }
        Ok(Some(tls))
    }
}

impl std::str::FromStr for EtcdStorageParams {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        let params = serde_qs::from_str(value).map_err(|e| Error::Invalid {
            message: e.to_string(),
        })?;
        Ok(params)
    }
}

impl TryFrom<&str> for EtcdStorageParams {
    type Error = Error;
    fn try_from(value: &str) -> Result<Self> {
        <Self as std::str::FromStr>::from_str(value)
    }
}

struct EtcdEventStream {
    etcd_watch_stream: WatchStream,
    _etcd_client: Client,
}

#[async_trait]
impl EventStream for EtcdEventStream {
    async fn next_events(&mut self) -> Result<Vec<String>> {
        let resp = self.etcd_watch_stream.message().await.map_err(|e| {
            Error::Etcd {
                source: Box::new(e),
            }
        })?;
        let Some(resp) = resp else {
            return Err(Error::Invalid {
                message: "etcd event watch stream is closed".to_string(),
            });
        };
        if resp.canceled() {
            return Err(Error::Invalid {
                message: format!(
                    "etcd event watch is canceled: {}",
                    resp.cancel_reason()
                ),
            });
        }
        let payloads = resp
            .events()
            .iter()
            .filter(|event| event.event_type() == etcd_client::EventType::Put)
            .filter_map(|event| {
                event
                    .kv()
                    .and_then(|kv| kv.value_str().ok())
                    .map(str::to_string)
            })
            .collect();
        Ok(payloads)
    }
}

impl EtcdStorage {
    /// Create a new etcd storage for config.
    /// Connection url format: etcd://host1:port1,host2:port2/pingap?timeout=10s&connect_timeout=5s&user=**&password=**
    /// Over TLS: `&tls=true`, or `&ca=/path/ca.pem`, with
    /// `&cert=/path/client.pem&key=/path/client.key` for an etcd that asks
    /// for a client certificate and `&server_name=etcd.internal` where the
    /// certificate is not for the host of the url.
    pub fn new(value: &str) -> Result<Self> {
        let rest = value.strip_prefix(ETCD_PROTOCOL).unwrap_or(value);
        // `hosts/path?query`; a missing path is the root.
        let (hosts, path_query) = rest.split_once('/').unwrap_or((rest, ""));
        let (path, query) =
            path_query.split_once('?').unwrap_or((path_query, ""));
        if hosts.is_empty() {
            return Err(Error::Invalid {
                message: format!("etcd url {value} names no host"),
            });
        }
        let path = format!("/{path}");

        let addrs: Vec<String> =
            hosts.split(',').map(|item| item.to_string()).collect();
        let params = EtcdStorageParams::try_from(query)?;
        let mut options = ConnectOptions::default();
        if let Some(tls) = params.tls_options()? {
            options = options.with_tls(tls);
        }

        if !params.user.is_empty() && !params.password.is_empty() {
            options = options.with_user(params.user, params.password);
        };
        options = options
            .with_timeout(params.timeout.unwrap_or(DEFAULT_TIMEOUT))
            .with_connect_timeout(
                params.connect_timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT),
            )
            // Not while idle: etcd closes a connection that pings without
            // a call open on it. The watch always has one, and that is
            // the connection nothing else would tell dead from quiet; a
            // request on a dead one runs into its timeout.
            .with_keep_alive(KEEP_ALIVE_INTERVAL, KEEP_ALIVE_TIMEOUT);
        let history_path = format!("{}-history", path.trim_end_matches('/'));
        let lock_path = format!("{}-locks", path.trim_end_matches('/'));
        let event_path = format!("{}-events", path.trim_end_matches('/'));
        let snapshots_path =
            format!("{}-snapshots", path.trim_end_matches('/'));

        Ok(Self {
            addrs,
            options,
            path,
            history_path,
            lock_path,
            event_path,
            snapshots_path,
            enable_history: params.enable_history,
            client: Mutex::new(None),
            page_size: AtomicI64::new(PAGE_SIZE),
        })
    }

    /// The shared connection, opened on first use.
    async fn client(&self) -> Result<Client> {
        let mut slot = self.client.lock().await;
        if let Some(client) = slot.as_ref() {
            return Ok(client.clone());
        }
        let client = Client::connect(&self.addrs, Some(self.options.clone()))
            .await
            .map_err(etcd_error)?;
        *slot = Some(client.clone());
        Ok(client)
    }

    /// Runs `op` on the shared connection. A request that fails is tried
    /// once more on a fresh connection, in case the old one went stale
    /// (etcd restarted, an auth token expired); every operation here is
    /// idempotent, so the retry is safe.
    async fn with_kv<T, F, Fut>(&self, op: F) -> Result<T>
    where
        F: Fn(KvClient) -> Fut,
        Fut: Future<Output = std::result::Result<T, etcd_client::Error>>,
    {
        let client = self.client().await?;
        match op(client.kv_client()).await {
            Ok(value) => Ok(value),
            Err(e) => {
                debug!(error = %e, "etcd request failed, reconnecting");
                *self.client.lock().await = None;
                let client = self.client().await?;
                op(client.kv_client()).await.map_err(etcd_error)
            },
        }
    }

    fn get_path(&self, key: &str) -> String {
        path_join(&self.path, key)
    }
    fn get_history_path(&self, key: &str) -> String {
        path_join(&self.history_path, key)
    }
    async fn fetch_latest(&self, key: &str) -> Result<Option<KeyValue>> {
        let key = self.get_path(key);
        let mut resp = self
            .with_kv(|mut kv| {
                let key = key.clone();
                async move { kv.get(key, None).await }
            })
            .await?;
        Ok(resp.take_kvs().into_iter().next())
    }

    async fn save_history(&self, key: &str) -> Result<()> {
        if !self.enable_history {
            return Ok(());
        }
        let latest = self.fetch_latest(key).await?;
        let Some(latest) = latest else {
            return Ok(());
        };
        self.save_history_kv(key, &latest).await
    }

    async fn save_history_kv(
        &self,
        key: &str,
        latest: &KeyValue,
    ) -> Result<()> {
        if !self.enable_history {
            return Ok(());
        }
        let name = format!("{}-{}", latest.mod_revision(), now_sec());

        let history_key = path_join(&self.get_history_path(key), &name);
        let value = latest.value().to_vec();
        self.with_kv(|mut kv| {
            let history_key = history_key.clone();
            let value = value.clone();
            async move { kv.put(history_key, value, None).await }
        })
        .await?;
        // What is written is written: a history that could not be trimmed
        // is no reason to refuse the save it belongs to.
        if let Err(e) = self.trim_history(key).await {
            warn!(error = %e, key, "trim config history failed");
        }
        Ok(())
    }

    /// Removes the versions of `key` beyond the newest `HISTORY_KEEP`.
    /// Every save added one and nothing ever took one away.
    async fn trim_history(&self, key: &str) -> Result<()> {
        let prefix = as_prefix(&self.get_history_path(key));
        let opts = GetOptions::new()
            .with_prefix()
            .with_keys_only()
            .with_sort(SortTarget::Create, SortOrder::Descend)
            .with_limit((HISTORY_KEEP + HISTORY_REMOVE_AT_ONCE) as i64);
        let mut resp = self
            .with_kv(|mut kv| {
                let prefix = prefix.clone();
                let opts = opts.clone();
                async move { kv.get(prefix, Some(opts)).await }
            })
            .await?;
        for item in resp.take_kvs().into_iter().skip(HISTORY_KEEP) {
            let old = item.key().to_vec();
            self.with_kv(|mut kv| {
                let old = old.clone();
                async move { kv.delete(old, None).await }
            })
            .await?;
        }
        Ok(())
    }

    /// Every key that starts with `prefix`, with its value.
    ///
    /// Asked for a page at a time. One request for all of them is one
    /// answer with all of them in it, and an answer has a size it cannot
    /// exceed: a configuration of a few MiB - some hundred certificates -
    /// could be written key by key and then not be read. A page that is
    /// too much for one answer is asked for again at half its length.
    async fn fetch_prefix(&self, prefix: &str) -> Result<Vec<KeyValue>> {
        let end = prefix_end(prefix.as_bytes());
        let mut start = prefix.as_bytes().to_vec();
        // What the last read came down to: a configuration that does not
        // fit sixty-four keys to a page is not asked for them again on
        // every poll, to be told the same.
        let mut limit = self.page_size.load(Ordering::Relaxed).max(1);
        // Every page as of the first one's revision, or a change between
        // two pages would give a mix of two configurations.
        let mut revision = None;
        let mut kvs = vec![];
        loop {
            let mut opts =
                GetOptions::new().with_range(end.clone()).with_limit(limit);
            if let Some(revision) = revision {
                opts = opts.with_revision(revision);
            }
            let mut resp = match self.get_page(&start, &opts).await {
                Ok(resp) => resp,
                Err(e) if limit > 1 && is_too_large(&e) => {
                    limit /= 2;
                    self.page_size.store(limit, Ordering::Relaxed);
                    continue;
                },
                Err(e) => return Err(e),
            };
            if revision.is_none() {
                revision = resp.header().map(|header| header.revision());
            }
            let more = resp.more();
            let page = resp.take_kvs();
            let Some(last) = page.last() else {
                break;
            };
            // The key right after the last one of this page.
            start = last.key().to_vec();
            start.push(0);
            kvs.extend(page);
            if !more {
                break;
            }
        }
        Ok(kvs)
    }

    /// One page. An answer that is too large is not the connection's
    /// fault: it is given back as it is, where `with_kv` would open a new
    /// connection to ask for the same again.
    async fn get_page(
        &self,
        start: &[u8],
        opts: &GetOptions,
    ) -> Result<etcd_client::GetResponse> {
        let client = self.client().await?;
        let first = client
            .kv_client()
            .get(start.to_vec(), Some(opts.clone()))
            .await
            .map_err(etcd_error);
        match first {
            Err(e) if !is_too_large(&e) => {
                debug!(error = %e, "etcd request failed, reconnecting");
                *self.client.lock().await = None;
                let client = self.client().await?;
                client
                    .kv_client()
                    .get(start.to_vec(), Some(opts.clone()))
                    .await
                    .map_err(etcd_error)
            },
            other => other,
        }
    }
}

static EVENT_SEQ: AtomicU64 = AtomicU64::new(0);

async fn publish_event_once(
    mut client: Client,
    key: &str,
    payload: &str,
    ttl_secs: i64,
) -> std::result::Result<(), etcd_client::Error> {
    let lease = client.lease_grant(ttl_secs, None).await?;
    let lease_id = lease.id();
    let opts = PutOptions::new().with_lease(lease_id);
    if let Err(err) = client.kv_client().put(key, payload, Some(opts)).await {
        let _ = client.lease_revoke(lease_id).await;
        return Err(err);
    }
    Ok(())
}

/// Maximum number of comparisons or mutations packed into a single etcd `Txn`.
const ETCD_MAX_TXN_OPS: usize = 64;

fn build_etcd_compare(full_key: &str, expected_revision: u64) -> Compare {
    if expected_revision == 0 {
        Compare::create_revision(full_key.as_bytes(), CompareOp::Equal, 0)
    } else {
        Compare::mod_revision(
            full_key.as_bytes(),
            CompareOp::Equal,
            i64::try_from(expected_revision).unwrap_or(i64::MAX),
        )
    }
}

fn collect_guard_revisions(
    guards: &[StorageRevisionGuard],
) -> Option<BTreeMap<&str, u64>> {
    let mut map = BTreeMap::new();
    for guard in guards {
        if let Some(prev) =
            map.insert(guard.key.as_str(), guard.expected_revision)
            && prev != guard.expected_revision
        {
            return None;
        }
    }
    Some(map)
}

fn build_cas_txn(
    storage: &EtcdStorage,
    guard_map: &BTreeMap<&str, u64>,
    ops: &[StorageDeltaOp],
) -> Txn {
    let compares: Vec<Compare> = guard_map
        .iter()
        .map(|(key, rev)| build_etcd_compare(&storage.get_path(key), *rev))
        .collect();
    let txn_ops: Vec<TxnOp> = ops
        .iter()
        .map(|op| match op {
            StorageDeltaOp::Put { key, value } => {
                let has_prev =
                    guard_map.get(key.as_str()).is_some_and(|r| *r > 0);
                let opts = (storage.enable_history && has_prev)
                    .then(|| PutOptions::new().with_prev_key());
                TxnOp::put(
                    storage.get_path(key).into_bytes(),
                    value.as_bytes(),
                    opts,
                )
            },
            StorageDeltaOp::Delete { key } => {
                TxnOp::delete(storage.get_path(key).into_bytes(), None)
            },
        })
        .collect();
    let txn = Txn::new().when(compares);
    if txn_ops.is_empty() {
        txn
    } else {
        txn.and_then(txn_ops)
    }
}

impl EtcdStorage {
    async fn save_txn_put_histories(
        &self,
        ops: &[StorageDeltaOp],
        op_responses: &[etcd_client::TxnOpResponse],
    ) -> Result<()> {
        if !self.enable_history {
            return Ok(());
        }
        for (op, op_resp) in ops.iter().zip(op_responses.iter()) {
            if let (
                StorageDeltaOp::Put { key, .. },
                etcd_client::TxnOpResponse::Put(put_resp),
            ) = (op, op_resp)
                && let Some(prev_kv) = put_resp.prev_key()
            {
                self.save_history_kv(key, prev_kv).await?;
            }
        }
        Ok(())
    }

    async fn acquire_txn_lock(&self) -> Result<Option<StorageLock>> {
        for attempt in 0..25 {
            if let Some(lock) = self
                .try_acquire_lock("config-write-txn", Duration::from_secs(30))
                .await?
            {
                return Ok(Some(lock));
            }
            if attempt < 24 {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
        Ok(None)
    }

    async fn commit_delta_with_lock(
        &self,
        guard_map: &BTreeMap<&str, u64>,
        ops: &[StorageDeltaOp],
    ) -> Result<CasCommitOutcome> {
        let Some(lock) = self.acquire_txn_lock().await? else {
            return Ok(CasCommitOutcome::Conflict);
        };
        let res = async {
            let current = self.fetch_all_entries().await?.unwrap_or_default();
            for (key, expected) in guard_map {
                let actual =
                    current.get(*key).and_then(|e| e.revision).unwrap_or(0);
                if actual != *expected {
                    return Ok(CasCommitOutcome::Conflict);
                }
            }
            for op in ops {
                match op {
                    StorageDeltaOp::Put { key, value } => {
                        self.save(key, value).await?;
                    },
                    StorageDeltaOp::Delete { key } => {
                        self.delete(key).await?;
                    },
                }
            }
            Ok(CasCommitOutcome::Committed)
        }
        .await;
        lock.release().await;
        res
    }
}

#[async_trait]
impl Storage for EtcdStorage {
    async fn fetch(&self, key: &str) -> Result<String> {
        let key = self.get_path(key);
        let kvs = if key.ends_with(".toml") {
            self.with_kv(|mut kv| {
                let key = key.clone();
                async move { kv.get(key, None).await }
            })
            .await?
            .take_kvs()
        } else {
            self.fetch_prefix(&key).await?
        };
        let mut buffer = vec![];
        for item in kvs {
            buffer.extend(item.value());
            buffer.push(0x0a);
        }
        Ok(String::from_utf8_lossy(buffer.as_slice()).to_string())
    }

    async fn save(&self, key: &str, value: &str) -> Result<()> {
        self.save_history(key).await?;
        let key = self.get_path(key);
        self.with_kv(|mut kv| {
            let key = key.clone();
            let value = value.to_string();
            async move { kv.put(key, value, None).await }
        })
        .await?;
        Ok(())
    }

    async fn fetch_entry(&self, key: &str) -> Result<StoredEntry> {
        if key.ends_with(".toml") {
            return match self.fetch_latest(key).await? {
                Some(kv) => Ok(StoredEntry {
                    value: Some(
                        String::from_utf8_lossy(kv.value()).into_owned(),
                    ),
                    revision: Some(kv.mod_revision().max(0) as u64),
                }),
                None => Ok(StoredEntry {
                    value: None,
                    revision: Some(0),
                }),
            };
        }
        let data = self.fetch(key).await?;
        Ok(StoredEntry {
            value: (!data.is_empty()).then_some(data),
            revision: None,
        })
    }

    async fn save_if_revision(
        &self,
        key: &str,
        value: &str,
        expected_revision: Option<u64>,
    ) -> Result<bool> {
        let Some(rev) = expected_revision else {
            self.save(key, value).await?;
            return Ok(true);
        };
        let full_key = self.get_path(key);
        let compare = if rev == 0 {
            Compare::create_revision(full_key.as_bytes(), CompareOp::Equal, 0)
        } else {
            Compare::mod_revision(
                full_key.as_bytes(),
                CompareOp::Equal,
                i64::try_from(rev).unwrap_or(i64::MAX),
            )
        };
        let put_opts = (self.enable_history && rev > 0)
            .then(|| PutOptions::new().with_prev_key());
        let resp = self
            .with_kv(|mut kv| {
                let txn =
                    Txn::new().when([compare.clone()]).and_then([TxnOp::put(
                        full_key.as_bytes(),
                        value.as_bytes(),
                        put_opts.clone(),
                    )]);
                async move { kv.txn(txn).await }
            })
            .await?;
        if !resp.succeeded() {
            return Ok(false);
        }
        if self.enable_history
            && rev > 0
            && let Some(etcd_client::TxnOpResponse::Put(put_resp)) =
                resp.op_responses().into_iter().next()
            && let Some(prev_kv) = put_resp.prev_key()
        {
            self.save_history_kv(key, prev_kv).await?;
        }
        Ok(true)
    }

    async fn delete_if_revision(
        &self,
        key: &str,
        expected_revision: Option<u64>,
    ) -> Result<bool> {
        let Some(rev) = expected_revision else {
            self.delete(key).await?;
            return Ok(true);
        };
        let full_key = self.get_path(key);
        let resp = self
            .with_kv(|mut kv| {
                let txn = if rev == 0 {
                    Txn::new().when([Compare::create_revision(
                        full_key.as_bytes(),
                        CompareOp::Equal,
                        0,
                    )])
                } else {
                    Txn::new()
                        .when([Compare::mod_revision(
                            full_key.as_bytes(),
                            CompareOp::Equal,
                            i64::try_from(rev).unwrap_or(i64::MAX),
                        )])
                        .and_then([TxnOp::delete(full_key.as_bytes(), None)])
                };
                async move { kv.txn(txn).await }
            })
            .await?;
        Ok(resp.succeeded())
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let key = self.get_path(key);
        self.with_kv(|mut kv| {
            let key = key.clone();
            async move { kv.delete(key, None).await }
        })
        .await?;
        Ok(())
    }

    /// Indicates that this storage supports watching for changes
    fn support_observer(&self) -> bool {
        true
    }
    fn support_history(&self) -> bool {
        self.enable_history
    }
    async fn fetch_history(&self, key: &str) -> Result<Option<Vec<History>>> {
        // The versions of this key, not those of a key that starts with it.
        let key = as_prefix(&self.get_history_path(key));
        let opts = GetOptions::new()
            .with_prefix()
            .with_sort(SortTarget::Create, SortOrder::Descend)
            .with_limit(HISTORY_SHOWN);

        let mut resp = self
            .with_kv(|mut kv| {
                let key = key.clone();
                let opts = opts.clone();
                async move { kv.get(key, Some(opts)).await }
            })
            .await?;

        let histories = resp
            .take_kvs()
            .iter()
            .filter_map(|item| {
                let key_str = item.key_str().ok()?;
                let value_str = item.value_str().ok()?;
                let created_at = key_str
                    .split('-')
                    .next_back()
                    .and_then(|s| s.parse::<u64>().ok())?;
                Some(History {
                    data: value_str.to_string(),
                    created_at,
                })
            })
            .collect();

        Ok(Some(histories))
    }
    /// Sets up a watch on the config path to observe changes
    /// Note: May miss changes if processing takes too long between updates
    /// Should be used with periodic full fetches to ensure consistency
    async fn observe(&self) -> Result<Observer> {
        // A watch can miss a change made while an earlier one is still being
        // handled, so the caller pairs it with periodic full fetches.
        //
        // The watch gets a connection of its own. The shared one belongs to
        // the runtime it was opened on, and the config is first loaded on a
        // short-lived runtime at startup: a watch started on that connection
        // from the server's runtime failed at once, so nothing ever watched
        // and changes in etcd were not picked up.
        let client = Client::connect(&self.addrs, Some(self.options.clone()))
            .await
            .map_err(etcd_error)?;
        // The keys below the path. The path itself as the prefix took in
        // its neighbours: `/pingap` also watched `/pingap2`, another
        // installation's, and `/pingap-history`, where every save of this
        // one writes first - each of them a reload pass for nothing.
        let stream = client
            .watch_client()
            .watch(
                as_prefix(&self.path),
                Some(WatchOptions::default().with_prefix()),
            )
            .await
            .map_err(etcd_error)?;
        Ok(Observer {
            etcd_watch_stream: Some(stream),
            _etcd_client: Some(client),
        })
    }

    async fn try_acquire_lock(
        &self,
        key: &str,
        ttl: Duration,
    ) -> Result<Option<StorageLock>> {
        let ttl_secs = i64::try_from(ttl.as_secs().max(10)).unwrap_or(60);
        let full_key = path_join(&self.lock_path, key);
        let owner = format!("pid:{}", std::process::id());

        let mut client = self.client().await?;
        let lease = client
            .lease_grant(ttl_secs, None)
            .await
            .map_err(etcd_error)?;
        let lease_id = lease.id();

        let txn = Txn::new()
            .when([Compare::create_revision(
                full_key.as_bytes(),
                CompareOp::Equal,
                0,
            )])
            .and_then([TxnOp::put(
                full_key.as_bytes(),
                owner.as_bytes(),
                Some(PutOptions::new().with_lease(lease_id)),
            )]);
        let resp = match client.kv_client().txn(txn).await {
            Ok(resp) => resp,
            Err(e) => {
                let _ = client.lease_revoke(lease_id).await;
                return Err(etcd_error(e));
            },
        };
        if !resp.succeeded() {
            let _ = client.lease_revoke(lease_id).await;
            return Ok(None);
        }

        let renew_every = Duration::from_secs(((ttl_secs / 3).max(5)) as u64);
        let mut keep_alive_client = client.clone();
        let keep_alive = tokio::spawn(async move {
            let Ok((mut keeper, mut stream)) =
                keep_alive_client.lease_keep_alive(lease_id).await
            else {
                return;
            };
            let mut ticker = tokio::time::interval(renew_every);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if keeper.keep_alive().await.is_err() {
                    break;
                }
                match stream.message().await {
                    Ok(Some(_)) => {},
                    _ => break,
                }
            }
        });

        let mut revoke_client = client;
        let release = Box::pin(async move {
            if let Err(e) = revoke_client.lease_revoke(lease_id).await {
                warn!(
                    error = %e,
                    lease_id,
                    "failed to revoke etcd lock lease"
                );
            }
        });
        Ok(Some(StorageLock::new(release, keep_alive.abort_handle())))
    }

    fn support_events(&self) -> bool {
        true
    }

    async fn publish_event(
        &self,
        channel: &str,
        payload: &str,
        ttl: Duration,
    ) -> Result<()> {
        let channel = channel.trim_matches('/');
        if channel.is_empty() {
            return Err(Error::Invalid {
                message: "etcd event channel should not be empty".to_string(),
            });
        }
        let ttl_secs = i64::try_from(ttl.as_secs().max(5)).unwrap_or(60);
        let seq = EVENT_SEQ.fetch_add(1, Ordering::Relaxed);
        let leaf = format!("{}-{seq}-{}", now_ms(), std::process::id());
        let prefix = path_join(&self.event_path, channel);
        let key = path_join(&prefix, &leaf);

        let client = self.client().await?;
        match publish_event_once(client, &key, payload, ttl_secs).await {
            Ok(()) => Ok(()),
            Err(e) => {
                debug!(error = %e, "etcd event publish failed, reconnecting");
                *self.client.lock().await = None;
                let client = self.client().await?;
                publish_event_once(client, &key, payload, ttl_secs)
                    .await
                    .map_err(etcd_error)
            },
        }
    }

    async fn subscribe_events(
        &self,
        channel: &str,
    ) -> Result<Option<EventObserver>> {
        let channel = channel.trim_matches('/');
        if channel.is_empty() {
            return Err(Error::Invalid {
                message: "etcd event channel should not be empty".to_string(),
            });
        }
        let client = Client::connect(&self.addrs, Some(self.options.clone()))
            .await
            .map_err(etcd_error)?;
        let prefix = as_prefix(&path_join(&self.event_path, channel));
        let stream = client
            .watch_client()
            .watch(prefix, Some(WatchOptions::default().with_prefix()))
            .await
            .map_err(etcd_error)?;
        Ok(Some(EventObserver::new(Box::new(EtcdEventStream {
            etcd_watch_stream: stream,
            _etcd_client: client,
        }))))
    }

    fn support_snapshots(&self) -> bool {
        true
    }

    async fn load_snapshots(&self) -> Result<Vec<ConfigSnapshot>> {
        let prefix = as_prefix(&self.snapshots_path);
        let kvs = self.fetch_prefix(&prefix).await?;
        let mut items: Vec<ConfigSnapshot> = kvs
            .into_iter()
            .filter_map(|kv| {
                let raw = kv.value_str().ok()?;
                serde_json::from_str::<ConfigSnapshot>(raw).ok()
            })
            .collect();
        sort_snapshots_newest_first(&mut items);
        Ok(items)
    }

    async fn save_snapshot(
        &self,
        snapshot: &ConfigSnapshot,
        keep: usize,
    ) -> Result<()> {
        let key = path_join(&self.snapshots_path, &snapshot.id);
        let payload =
            serde_json::to_vec(snapshot).map_err(|e| Error::Invalid {
                message: format!("serialize config snapshot failed: {e}"),
            })?;
        self.with_kv(|mut kv| {
            let key = key.clone();
            let payload = payload.clone();
            async move { kv.put(key, payload, None).await }
        })
        .await?;

        if keep > 0 {
            let prefix = as_prefix(&self.snapshots_path);
            let kvs = self.fetch_prefix(&prefix).await?;
            let mut entries: Vec<(ConfigSnapshot, Vec<u8>)> = kvs
                .into_iter()
                .filter_map(|kv| {
                    let raw = kv.value_str().ok()?;
                    let item =
                        serde_json::from_str::<ConfigSnapshot>(raw).ok()?;
                    Some((item, kv.key().to_vec()))
                })
                .collect();
            let mut sorted: Vec<ConfigSnapshot> =
                entries.iter().map(|(s, _)| s.clone()).collect();
            sort_snapshots_newest_first(&mut sorted);
            let keep_ids: std::collections::HashSet<&str> =
                sorted.iter().take(keep).map(|s| s.id.as_str()).collect();
            entries.retain(|(s, _)| !keep_ids.contains(s.id.as_str()));
            for (_, old_key) in entries {
                if let Err(e) = self
                    .with_kv(|mut kv| {
                        let old_key = old_key.clone();
                        async move { kv.delete(old_key, None).await }
                    })
                    .await
                {
                    warn!(error = %e, "trim etcd config snapshot failed");
                }
            }
        }
        Ok(())
    }

    async fn fetch_all_entries(
        &self,
    ) -> Result<Option<BTreeMap<String, StoredEntry>>> {
        let prefix = as_prefix(&self.path);
        let kvs = self.fetch_prefix(&prefix).await?;
        let mut entries = BTreeMap::new();
        for kv in kvs {
            let Ok(full_key) = kv.key_str() else {
                continue;
            };
            let Some(rel_key) = full_key.strip_prefix(&prefix) else {
                continue;
            };
            let val = String::from_utf8_lossy(kv.value()).into_owned();
            entries.insert(
                rel_key.to_string(),
                StoredEntry {
                    value: (!val.is_empty()).then_some(val),
                    revision: Some(kv.mod_revision().max(0) as u64),
                },
            );
        }
        Ok(Some(entries))
    }

    async fn commit_cas_delta(
        &self,
        guards: &[StorageRevisionGuard],
        ops: &[StorageDeltaOp],
    ) -> Result<CasCommitOutcome> {
        if guards.is_empty() && ops.is_empty() {
            return Ok(CasCommitOutcome::Committed);
        }
        let Some(guard_map) = collect_guard_revisions(guards) else {
            return Ok(CasCommitOutcome::Conflict);
        };
        if guard_map.len() <= ETCD_MAX_TXN_OPS && ops.len() <= ETCD_MAX_TXN_OPS
        {
            let resp = self
                .with_kv(|mut kv| {
                    let txn = build_cas_txn(self, &guard_map, ops);
                    async move { kv.txn(txn).await }
                })
                .await?;
            if !resp.succeeded() {
                return Ok(CasCommitOutcome::Conflict);
            }
            self.save_txn_put_histories(ops, &resp.op_responses())
                .await?;
            return Ok(CasCommitOutcome::Committed);
        }
        self.commit_delta_with_lock(&guard_map, ops).await
    }
}

#[cfg(test)]
pub(crate) async fn test_cleanup_etcd_prefix(url: &str) {
    if let Ok(storage) = EtcdStorage::new(url) {
        for path in [storage.path.as_str(), storage.snapshots_path.as_str()] {
            let prefix = as_prefix(path);
            if let Ok(items) = storage.fetch_prefix(&prefix).await {
                for item in items {
                    let key = item.key().to_vec();
                    let _ = storage
                        .with_kv(|mut kv| {
                            let key = key.clone();
                            async move { kv.delete(key, None).await }
                        })
                        .await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_parse_params() {
        let storage =
            EtcdStorage::new("etcd://127.0.0.1:2379/pingap?timeout=10s")
                .unwrap();
        assert_eq!("/pingap-locks", storage.lock_path);
        assert_eq!(
            false,
            storage.lock_path.starts_with(&as_prefix(&storage.path))
        );
        assert_eq!("/pingap-events", storage.event_path);
        assert_eq!(
            false,
            storage.event_path.starts_with(&as_prefix(&storage.path))
        );
        assert_eq!("/pingap-snapshots", storage.snapshots_path);
        assert_eq!(
            false,
            storage
                .snapshots_path
                .starts_with(&as_prefix(&storage.path))
        );

        // timeout=10s&connect_timeout=5s&user=abc&password=pwd
        let params = EtcdStorageParams::try_from(
            "timeout=10s&connect_timeout=5s&user=abc&password=pwd",
        )
        .unwrap();
        assert_eq!(params.timeout, Some(Duration::from_secs(10)));
        assert_eq!(params.connect_timeout, Some(Duration::from_secs(5)));
        assert_eq!(params.user, "abc");
        assert_eq!(params.password, "pwd");
    }

    /// What the url says of TLS: nothing is a plain connection, and what
    /// it names has to be there.
    #[test]
    fn test_tls_params() {
        let params = |query: &str| EtcdStorageParams::try_from(query).unwrap();
        let error = |query: &str| {
            params(query).tls_options().err().map(|e| e.to_string())
        };
        assert_eq!(
            true,
            params("timeout=10s").tls_options().unwrap().is_none()
        );
        assert_eq!(true, params("tls=false").tls_options().unwrap().is_none());
        // by the roots of the system
        assert_eq!(true, params("tls=true").tls_options().unwrap().is_some());
        assert_eq!(
            true,
            params("server_name=etcd.internal")
                .tls_options()
                .unwrap()
                .is_some()
        );

        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str, content: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, content).unwrap();
            path.to_string_lossy().to_string()
        };
        // spellchecker:off
        let ca = file(
            "ca.pem",
            "-----BEGIN CERTIFICATE-----\nMIIBeDCCAR+gAwIBAgIUNClp5P/VCqYvyxD/pG2zGGDTQlEwCgYIKoZIzj0EAwIw\n-----END CERTIFICATE-----\n",
        );
        let cert = ca.clone();
        let key = file(
            "c.key",
            "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n-----END PRIVATE KEY-----\n",
        );
        // spellchecker:on
        assert_eq!(None, error(&format!("ca={ca}")));
        assert_eq!(None, error(&format!("ca={ca}&cert={cert}&key={key}")));
        assert_eq!(
            Some(
                "Invalid error etcd: cert and key should be set together"
                    .to_string()
            ),
            error(&format!("ca={ca}&cert={cert}"))
        );
        let missing = error("ca=/nowhere/ca.pem").unwrap();
        assert_eq!(
            true,
            missing.starts_with(
                "Invalid error etcd: ca(/nowhere/ca.pem) can not be read"
            ),
            "{missing}"
        );
        // a file that is there and is not what it is given as
        assert_eq!(
            Some(format!(
                "Invalid error etcd: ca({key}) holds no certificate"
            )),
            error(&format!("ca={key}"))
        );
        assert_eq!(
            Some(format!("Invalid error etcd: key({cert}) holds no key")),
            error(&format!("ca={ca}&cert={cert}&key={cert}"))
        );
        // And the url as a whole: an error of the storage, not of the
        // first request.
        assert_eq!(
            true,
            EtcdStorage::new("etcd://127.0.0.1:2379/pingap?ca=/nowhere/ca.pem")
                .is_err()
        );
        assert_eq!(
            true,
            EtcdStorage::new(&format!(
                "etcd://127.0.0.1:2379/pingap?ca={ca}&server_name=etcd"
            ))
            .is_ok()
        );
    }

    #[test]
    fn test_parse_url() {
        let storage = EtcdStorage::new(
            "etcd://a:2379,b:2379/pingap/?timeout=10s&enable_history=true",
        )
        .unwrap();
        assert_eq!(
            vec!["a:2379".to_string(), "b:2379".to_string()],
            storage.addrs
        );
        assert_eq!("/pingap/", storage.path);
        assert_eq!("/pingap-history", storage.history_path);
        assert_eq!(true, storage.enable_history);
        assert_eq!("/pingap/basic.toml", storage.get_path("basic.toml"));

        // No path means the root; no host is an error rather than a
        // connection attempt to "".
        let storage = EtcdStorage::new("etcd://127.0.0.1:2379").unwrap();
        assert_eq!("/", storage.path);
        assert_eq!(true, EtcdStorage::new("etcd:///pingap").is_err());
    }

    #[test]
    fn test_prefix_end() {
        assert_eq!(b"/pingap0".to_vec(), prefix_end(b"/pingap/"));
        assert_eq!(b"b".to_vec(), prefix_end(b"a\xff"));
        assert_eq!(vec![0], prefix_end(b"\xff\xff"));
        assert_eq!("/pingap/", as_prefix("/pingap"));
        assert_eq!("/pingap/", as_prefix("/pingap/"));
        assert_eq!("/", as_prefix("/"));
    }

    /// A storage on the local etcd under a prefix of its own.
    fn local(name: &str, params: &str) -> EtcdStorage {
        EtcdStorage::new(&format!("etcd://127.0.0.1:2379/{name}?{params}"))
            .unwrap()
    }

    async fn remove_all(storage: &EtcdStorage, path: &str) {
        for item in storage.fetch_prefix(&as_prefix(path)).await.unwrap() {
            let key = item.key().to_vec();
            storage
                .with_kv(|mut kv| {
                    let key = key.clone();
                    async move { kv.delete(key, None).await }
                })
                .await
                .unwrap();
        }
    }

    /// Regression: the watch was on everything that starts with the path,
    /// which took in the history of the same installation and the keys of
    /// any other whose path starts alike. Needs the etcd of the tests on
    /// 127.0.0.1:2379.
    #[tokio::test]
    async fn test_watch_keeps_to_its_own_keys() {
        let name = format!("watch-{}", nanoid::nanoid!(12));
        // A request timeout shorter than the test: a watch outlives it.
        let storage = local(&name, "timeout=1s&enable_history=true");
        let neighbour = local(&format!("{name}2"), "");
        storage.save("basic.toml", "a = 1").await.unwrap();
        let mut observer = storage.observe().await.unwrap();
        // Whether a change is reported within `wait`. The message that
        // acknowledges the watch is none.
        let changed = async |observer: &mut Observer, wait: u64| {
            let deadline =
                tokio::time::Instant::now() + Duration::from_millis(wait);
            loop {
                let Ok(result) =
                    tokio::time::timeout_at(deadline, observer.watch()).await
                else {
                    return false;
                };
                if result.unwrap() {
                    return true;
                }
            }
        };

        neighbour.save("basic.toml", "a = 1").await.unwrap();
        assert_eq!(false, changed(&mut observer, 400).await);

        // Its own change is seen once, after a second of nothing: the
        // version this save put into the history is not another change.
        tokio::time::sleep(Duration::from_millis(1200)).await;
        storage.save("basic.toml", "a = 2").await.unwrap();
        assert_eq!(true, changed(&mut observer, 3000).await);
        assert_eq!(false, changed(&mut observer, 400).await);

        remove_all(&storage, &storage.path).await;
        remove_all(&storage, &storage.history_path).await;
        remove_all(&neighbour, &neighbour.path).await;
    }

    /// Regression: a prefix was read with one request, and a
    /// configuration larger than one answer may be could not be read at
    /// all. Needs the etcd of the tests.
    #[tokio::test]
    async fn test_fetch_reads_a_prefix_in_pages() {
        let storage = local(&format!("pages-{}", nanoid::nanoid!(12)), "");
        // More keys than a page holds.
        for index in 0..150 {
            storage
                .save(&format!("small/{index:03}.toml"), &format!("v{index}"))
                .await
                .unwrap();
        }
        let all = storage.fetch("small").await.unwrap();
        let lines: Vec<_> = all.lines().collect();
        assert_eq!(150, lines.len());
        assert_eq!("v0", lines[0]);
        assert_eq!("v149", lines[149]);

        // More bytes than an answer holds: five values of a MiB.
        let large = "x".repeat(1024 * 1024);
        for index in 0..5 {
            storage
                .save(&format!("large/{index}.toml"), &large)
                .await
                .unwrap();
        }
        let all = storage.fetch("large").await.unwrap();
        assert_eq!(5 * (large.len() + 1), all.len());
        // What it came down to is where the next read starts.
        let page_size = storage.page_size.load(Ordering::Relaxed);
        assert_eq!(true, (1..PAGE_SIZE).contains(&page_size), "{page_size}");
        // A single key is still a single key.
        assert_eq!("v7\n", storage.fetch("small/007.toml").await.unwrap());

        remove_all(&storage, &storage.path).await;
    }

    /// Regression: every save added a version to the history and nothing
    /// took one away. Needs the etcd of the tests.
    #[tokio::test]
    async fn test_history_is_trimmed() {
        let storage = local(
            &format!("history-{}", nanoid::nanoid!(12)),
            "enable_history=true",
        );
        for index in 0..HISTORY_KEEP + 6 {
            storage
                .save("basic.toml", &format!("a = {index}"))
                .await
                .unwrap();
        }
        let versions = storage
            .fetch_prefix(&as_prefix(&storage.get_history_path("basic.toml")))
            .await
            .unwrap();
        assert_eq!(HISTORY_KEEP, versions.len());
        // The newest ones are the ones that are kept.
        let latest =
            storage.fetch_history("basic.toml").await.unwrap().unwrap();
        assert_eq!(format!("a = {}", HISTORY_KEEP + 4), latest[0].data);

        remove_all(&storage, &storage.path).await;
        remove_all(&storage, &storage.history_path).await;
    }

    #[tokio::test]
    async fn test_event_pub_sub_isolated_from_config_watch() {
        let name = format!("events-{}", nanoid::nanoid!(12));
        let publisher = local(&name, "timeout=2s");
        let subscriber = local(&name, "timeout=2s");
        assert_eq!(true, publisher.support_events());

        let mut config_observer = subscriber.observe().await.unwrap();
        let mut events_observer = subscriber
            .subscribe_events("cache_purge")
            .await
            .unwrap()
            .unwrap();

        // Drain initial watch creation ack messages so only real events matter.
        let _ = tokio::time::timeout(
            Duration::from_millis(200),
            events_observer.next_events(),
        )
        .await;
        let _ = tokio::time::timeout(
            Duration::from_millis(200),
            config_observer.watch(),
        )
        .await;

        publisher
            .publish_event(
                "cache_purge",
                r#"{"origin":"node-a","action":{"kind":"entries","entries":[]}}"#,
                Duration::from_secs(30),
            )
            .await
            .unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut received = Vec::new();
        loop {
            let Ok(res) = tokio::time::timeout_at(
                deadline,
                events_observer.next_events(),
            )
            .await
            else {
                break;
            };
            let batch = res.unwrap();
            if !batch.is_empty() {
                received.extend(batch);
                break;
            }
        }
        assert_eq!(
            vec![
                r#"{"origin":"node-a","action":{"kind":"entries","entries":[]}}"#
                    .to_string()
            ],
            received
        );

        // Publishing onto `-events` must neither trigger config watch nor
        // leak into `fetch("")`.
        let config_changed = tokio::time::timeout(
            Duration::from_millis(300),
            config_observer.watch(),
        )
        .await;
        assert_eq!(true, config_changed.is_err());
        assert_eq!("", subscriber.fetch("").await.unwrap());

        remove_all(&publisher, &publisher.event_path).await;
    }

    #[tokio::test]
    async fn test_try_acquire_lock_contention_release_and_expiry() {
        let name = format!("lock-{}", nanoid::nanoid!(12));
        let node_a = local(&name, "timeout=2s");
        let node_b = local(&name, "timeout=2s");

        // Acquire succeeds and stays isolated under `<path>-locks`.
        let lock_a = node_a
            .try_acquire_lock("renew/example.com", Duration::from_secs(10))
            .await
            .unwrap()
            .expect("node_a should acquire uncontested lock");
        assert_eq!("", node_a.fetch("").await.unwrap());
        let lock_entries = node_a
            .fetch_prefix(&as_prefix(&node_a.lock_path))
            .await
            .unwrap();
        assert_eq!(1, lock_entries.len());

        // Concurrent second acquire on the same lock name returns Ok(None).
        let contested = node_b
            .try_acquire_lock("renew/example.com", Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(true, contested.is_none());

        // Distinct lock name can still be acquired concurrently.
        let other = node_b
            .try_acquire_lock("renew/other.com", Duration::from_secs(10))
            .await
            .unwrap()
            .expect("distinct lock key should be acquirable");
        other.release().await;

        // Explicit release allows immediate re-acquire.
        lock_a.release().await;
        let lock_b = node_b
            .try_acquire_lock("renew/example.com", Duration::from_secs(10))
            .await
            .unwrap()
            .expect("node_b should acquire released lock immediately");

        // Dropping without `release()` stops keep-alive without revoking the
        // lease immediately; once the short TTL expires in etcd, node_a can
        // take over without an explicit release.
        drop(lock_b);
        let before_expiry = node_a
            .try_acquire_lock("renew/example.com", Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(true, before_expiry.is_none());

        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut takeover = None;
        while tokio::time::Instant::now() < deadline {
            if let Some(lock) = node_a
                .try_acquire_lock("renew/example.com", Duration::from_secs(2))
                .await
                .unwrap()
            {
                takeover = Some(lock);
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let takeover =
            takeover.expect("node_a should take over lock after lease expiry");
        takeover.release().await;

        remove_all(&node_a, &node_a.lock_path).await;
    }

    #[tokio::test]
    async fn test_etcd_storage_snapshots_persist_and_share() {
        use crate::storage::{ConfigSnapshot, MAX_CONFIG_SNAPSHOTS};

        let prefix = format!("snaps-{}", nanoid::nanoid!(12));
        let node_a = local(&prefix, "");
        let node_b = local(&prefix, "");
        assert_eq!(true, node_a.support_snapshots());
        assert_eq!(true, node_a.load_snapshots().await.unwrap().is_empty());

        for idx in 0..23u64 {
            let snap = ConfigSnapshot {
                id: format!("1000-{}", idx + 1),
                created_at: 1000 + (idx / 4),
                source: "manual".to_string(),
                remark: format!("etcd-{idx}"),
                hash: format!("h-{idx:02}"),
                lines: 1,
                toml: format!("[basic]\nname = \"n-{idx}\"\n"),
            };
            node_a
                .save_snapshot(&snap, MAX_CONFIG_SNAPSHOTS)
                .await
                .unwrap();
        }

        // Sibling node sees all persisted snapshots trimmed to 20, newest-first.
        let loaded = node_b.load_snapshots().await.unwrap();
        assert_eq!(MAX_CONFIG_SNAPSHOTS, loaded.len());
        assert_eq!("etcd-22", loaded[0].remark);
        assert_eq!("etcd-3", loaded[19].remark);

        // Live config prefix remains clean (never sees snapshot entries).
        assert_eq!("", node_b.fetch("basic.toml").await.unwrap());

        remove_all(&node_a, &node_a.snapshots_path).await;
    }

    #[tokio::test]
    async fn test_etcd_storage_snapshots_isolation_and_edge_cases() {
        use crate::storage::{ConfigSnapshot, MAX_CONFIG_SNAPSHOTS};

        let prefix = format!("snaps-iso-{}", nanoid::nanoid!(12));
        let node = local(&prefix, "timeout=5s");
        let watcher = local(&prefix, "timeout=5s");

        let mut observer = watcher.observe().await.unwrap();
        let _ =
            tokio::time::timeout(Duration::from_millis(200), observer.watch())
                .await;

        let snap_1 = ConfigSnapshot {
            id: "1000-1".to_string(),
            created_at: 1000,
            source: "manual".to_string(),
            remark: "first".to_string(),
            hash: "h1".to_string(),
            lines: 1,
            toml: "[basic]\nname = \"v1\"\n".to_string(),
        };
        node.save_snapshot(&snap_1, MAX_CONFIG_SNAPSHOTS)
            .await
            .unwrap();

        // Saving snapshots must neither appear in full `fetch("")` nor wake `observe()`.
        assert_eq!("", watcher.fetch("").await.unwrap());
        let watch_res =
            tokio::time::timeout(Duration::from_millis(250), observer.watch())
                .await;
        assert_eq!(true, watch_res.is_err());

        // Overwrite existing ID in place and keep=0 does not prune.
        let snap_1_updated = ConfigSnapshot {
            remark: "updated".to_string(),
            ..snap_1
        };
        node.save_snapshot(&snap_1_updated, 0).await.unwrap();

        // Corrupt JSON entry under `-snapshots` is skipped cleanly.
        let corrupt_key =
            format!("{}/corrupt.json", as_prefix(&node.snapshots_path));
        node.with_kv(|mut kv| {
            let corrupt_key = corrupt_key.clone();
            async move { kv.put(corrupt_key, "{bad json", None).await }
        })
        .await
        .unwrap();

        let loaded = node.load_snapshots().await.unwrap();
        assert_eq!(vec![snap_1_updated], loaded);

        // Root prefix URL (`etcd://127.0.0.1:2379`) creates isolated `-snapshots` path.
        let root_storage = EtcdStorage::new("etcd://127.0.0.1:2379").unwrap();
        assert_eq!("-snapshots", root_storage.snapshots_path);

        remove_all(&node, &node.snapshots_path).await;
    }

    #[test]
    fn test_collect_guard_revisions_unit() {
        let empty = collect_guard_revisions(&[]);
        assert_eq!(Some(BTreeMap::new()), empty);

        let consistent_guards = [
            StorageRevisionGuard {
                key: "servers/web.toml".to_string(),
                expected_revision: 10,
            },
            StorageRevisionGuard {
                key: "basic.toml".to_string(),
                expected_revision: 3,
            },
            StorageRevisionGuard {
                key: "servers/web.toml".to_string(),
                expected_revision: 10,
            },
        ];
        let consistent = collect_guard_revisions(&consistent_guards);
        assert_eq!(
            Some(BTreeMap::from([
                ("basic.toml", 3),
                ("servers/web.toml", 10)
            ])),
            consistent
        );

        let conflicting_guards = [
            StorageRevisionGuard {
                key: "servers/web.toml".to_string(),
                expected_revision: 10,
            },
            StorageRevisionGuard {
                key: "servers/web.toml".to_string(),
                expected_revision: 11,
            },
        ];
        let conflicting = collect_guard_revisions(&conflicting_guards);
        assert_eq!(None, conflicting);
    }

    #[test]
    fn test_is_too_large_grpc_and_non_grpc() {
        let wrap_grpc = |status: tonic::Status| Error::Etcd {
            source: Box::new(etcd_client::Error::GRpcStatus(status)),
        };

        // gRPC RESOURCE_EXHAUSTED (code 8) and OUT_OF_RANGE (code 11)
        assert_eq!(
            true,
            is_too_large(&wrap_grpc(tonic::Status::resource_exhausted(
                "max message size exceeded"
            )))
        );
        assert_eq!(
            true,
            is_too_large(&wrap_grpc(tonic::Status::out_of_range(
                "grpc: received message larger than max"
            )))
        );

        // Other gRPC statuses must return false
        assert_eq!(
            false,
            is_too_large(&wrap_grpc(tonic::Status::unavailable("down")))
        );
        assert_eq!(
            false,
            is_too_large(&wrap_grpc(tonic::Status::invalid_argument("bad")))
        );
        assert_eq!(
            false,
            is_too_large(&wrap_grpc(tonic::Status::internal("err")))
        );

        // Non-GRpcStatus etcd error and non-Etcd Error must return false
        assert_eq!(
            false,
            is_too_large(&Error::Etcd {
                source: Box::new(etcd_client::Error::InvalidArgs(
                    "missing endpoint".to_string()
                )),
            })
        );
        assert_eq!(
            false,
            is_too_large(&Error::Invalid {
                message: "not etcd".to_string(),
            })
        );
    }

    #[test]
    fn test_as_prefix_and_params_validation() {
        assert_eq!("/", as_prefix(""));
        assert_eq!("/", as_prefix("/"));
        assert_eq!("/", as_prefix("///"));
        assert_eq!("/pingap/", as_prefix("/pingap"));
        assert_eq!("/pingap/", as_prefix("/pingap///"));
        assert_eq!("pingap/", as_prefix("pingap"));

        let empty_params: EtcdStorageParams = "".parse().unwrap();
        assert_eq!(EtcdStorageParams::default(), empty_params);
        assert_eq!(true, empty_params.tls_options().unwrap().is_none());

        let invalid_timeout =
            "timeout=not-a-duration".parse::<EtcdStorageParams>();
        assert_eq!(true, invalid_timeout.is_err());

        let invalid_flag =
            "enable_history=not-a-bool".parse::<EtcdStorageParams>();
        assert_eq!(true, invalid_flag.is_err());

        let key_only =
            "key=/tmp/client.key".parse::<EtcdStorageParams>().unwrap();
        let err = key_only.tls_options().err().unwrap().to_string();
        assert_eq!(
            "Invalid error etcd: cert and key should be set together",
            err
        );

        let missing_host =
            EtcdStorage::new("etcd://").err().unwrap().to_string();
        assert_eq!(true, missing_host.contains("Invalid"));

        let bad_scheme_params =
            EtcdStorage::new("etcd://127.0.0.1:2379/pingap?timeout=bad")
                .err()
                .unwrap();
        assert_eq!(true, bad_scheme_params.to_string().contains("Invalid"));
    }
}
