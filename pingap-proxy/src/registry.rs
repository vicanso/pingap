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

use crate::server::{PreparedServerRuntime, ServerReloadEntry};
use crate::stream::PreparedStreamTls;
use crate::{
    ActiveAccessLogger, Error, ListenerTlsEntry, ServerConf,
    prepare_access_logger_reload,
};
use ahash::AHashMap;
use arc_swap::ArcSwap;
use parking_lot::RwLock;
use pingap_config::StreamConf;
use std::collections::HashMap;
use std::sync::Arc;

type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Default)]
struct ListenerRegistryInner {
    servers: RwLock<AHashMap<String, ServerReloadEntry>>,
    stream_tls: RwLock<AHashMap<String, Arc<ListenerTlsEntry>>>,
    stream_loggers: RwLock<AHashMap<String, Arc<ArcSwap<ActiveAccessLogger>>>>,
}

/// Summary of on-disk listener TLS `tls_client_ca` / `tls_client_crl`
/// file-watch reloads across live HTTP servers and terminated-TLS `Stream`s.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ListenerTlsPoll {
    pub updated_servers: Vec<String>,
    pub updated_streams: Vec<String>,
    pub errors: Vec<String>,
}

/// Instance-owned registry of live HTTP listeners and Layer 4 `Stream`
/// listeners (`Client Auth Policy` handles, access-log sinks, and runtime rules).
///
/// `Server::run` and `StreamServer::build_service` register listeners into an
/// instance of `ListenerRegistry`, while `Server::check` and `StreamServer::check`
/// leave it untouched.
#[derive(Clone, Default)]
pub struct ListenerRegistry {
    inner: Arc<ListenerRegistryInner>,
}

fn poll_tls_entries<C, Lookup, Fields>(
    configs: &HashMap<String, C>,
    lookup: Lookup,
    label_prefix: &str,
    fields: Fields,
) -> (Vec<String>, Vec<String>)
where
    Lookup: Fn(&str) -> Option<Arc<ListenerTlsEntry>>,
    Fields: Fn(&C) -> (bool, Option<&str>, bool, Option<&str>, Option<u64>),
{
    let mut updated = Vec::new();
    let mut errors = Vec::new();
    let mut names: Vec<&String> = configs.keys().collect();
    names.sort();
    for name in names {
        let Some(conf) = configs.get(name) else {
            continue;
        };
        let (global_certs, client_ca, optional, client_crl, files_hash) =
            fields(conf);
        if !global_certs {
            continue;
        }
        let Some(entry) = lookup(name.as_str()) else {
            continue;
        };
        let owner = format!("{label_prefix}({name})");
        match entry.reload_if_hash_changed(
            &owner, client_ca, optional, client_crl, files_hash,
        ) {
            Ok(true) => updated.push(name.clone()),
            Ok(false) => {},
            Err(err) => errors.push(err),
        }
    }
    (updated, errors)
}

impl ListenerRegistry {
    /// Creates an empty, isolated listener registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn insert_server(&self, name: String, entry: ServerReloadEntry) {
        self.inner.servers.write().insert(name, entry);
    }

    pub(crate) fn insert_stream_logger(
        &self,
        name: String,
        handle: Arc<ArcSwap<ActiveAccessLogger>>,
    ) {
        self.inner.stream_loggers.write().insert(name, handle);
    }

    pub(crate) fn insert_stream_tls(
        &self,
        name: String,
        entry: Arc<ListenerTlsEntry>,
    ) {
        self.inner.stream_tls.write().insert(name, entry);
    }

    /// Commits a precompiled [`PreparedServerRuntime`] onto live HTTP server
    /// `prepared.name()`, opening any changed access-log sink and refreshing
    /// `reload_tracer` before mutating live handles.
    ///
    /// Returns `Ok(false)` when no listener with that name is registered on
    /// this registry.
    pub fn commit_server_runtime<F>(
        &self,
        prepared: PreparedServerRuntime,
        reload_tracer: F,
    ) -> Result<bool>
    where
        F: FnOnce(&str, Option<&str>) -> std::result::Result<(), String>,
    {
        let entry = self.inner.servers.read().get(prepared.name()).cloned();
        let Some(entry) = entry else {
            return Ok(false);
        };
        crate::server::commit_server_entry(&entry, prepared, reload_tracer)?;
        Ok(true)
    }

    /// Compiles and commits a hot-reloadable server runtime update onto live
    /// HTTP server `name`.
    pub fn try_reload_server_runtime(
        &self,
        name: &str,
        conf: &ServerConf,
    ) -> Result<bool> {
        let prepared =
            PreparedServerRuntime::try_from_conf(conf)?.with_name(name);
        #[cfg(feature = "tracing")]
        let res = self.commit_server_runtime(prepared, |srv, otel| {
            pingap_otel::reload_server_tracer(srv, otel).map(|_| ())
        });
        #[cfg(not(feature = "tracing"))]
        let res = self.commit_server_runtime(prepared, |_, _| Ok(()));
        res
    }

    /// Commits a live `Stream` listener's access-log sink update and optional
    /// precompiled `Client Auth Policy` swap atomically.
    ///
    /// Opens/validates `access_log` before touching TLS state so an unwritable
    /// log path fails cleanly without leaving partial updates on the listener.
    /// Returns `Ok(false)` when `name` is not registered as a live `Stream`.
    pub fn commit_stream_listener(
        &self,
        name: &str,
        tls: Option<PreparedStreamTls>,
        access_log: Option<&str>,
    ) -> Result<bool> {
        let logger_handle = self.inner.stream_loggers.read().get(name).cloned();
        let tls_entry = self.inner.stream_tls.read().get(name).cloned();
        if logger_handle.is_none() && tls_entry.is_none() {
            return Ok(false);
        }
        let access_log_owned = access_log.map(str::to_string);
        let prepared_logger = if let Some(handle) = &logger_handle {
            Some((
                handle,
                prepare_access_logger_reload(
                    &handle.load(),
                    access_log_owned.as_ref(),
                )
                .map_err(|message| Error::Common {
                    category: "access_log".to_string(),
                    message,
                })?,
            ))
        } else {
            None
        };
        if let Some((handle, prepared)) = prepared_logger {
            prepared.apply(handle);
        }
        if let (Some(entry), Some(tls)) = (tls_entry, tls) {
            entry.store_policy(tls.policy, tls.files_hash);
        }
        Ok(true)
    }

    /// Compiles and swaps a terminated-TLS `Stream` listener's `Client Auth Policy`
    /// without altering its access-log handle.
    pub fn try_reload_stream_tls(
        &self,
        name: &str,
        conf: &StreamConf,
    ) -> Result<bool> {
        let Some(prepared) = PreparedStreamTls::try_from_conf(name, conf)?
        else {
            return Ok(false);
        };
        let Some(entry) = self.inner.stream_tls.read().get(name).cloned()
        else {
            return Ok(false);
        };
        entry.store_policy(prepared.policy, prepared.files_hash);
        Ok(true)
    }

    /// Validates and swaps only the access-log sink for live `Stream` `name`.
    pub fn reload_stream_access_logger(
        &self,
        name: &str,
        access_log: Option<&str>,
    ) -> Result<bool> {
        let Some(handle) = self.inner.stream_loggers.read().get(name).cloned()
        else {
            return Ok(false);
        };
        let access_log_owned = access_log.map(str::to_string);
        let prepared = prepare_access_logger_reload(
            &handle.load(),
            access_log_owned.as_ref(),
        )
        .map_err(|message| Error::Common {
            category: "access_log".to_string(),
            message,
        })?;
        prepared.apply(&handle);
        Ok(true)
    }

    /// Reloads listener `Client Auth Policy` CAs/CRLs for live registered HTTP
    /// servers whose on-disk `tls_client_ca`/`tls_client_crl` file hashes changed.
    pub fn reload_server_tls_files(
        &self,
        servers: &HashMap<String, pingap_config::ServerConf>,
    ) -> (Vec<String>, Vec<String>) {
        poll_tls_entries(
            servers,
            |name| {
                self.inner
                    .servers
                    .read()
                    .get(name)
                    .filter(|e| e.global_certificates)
                    .map(|e| Arc::clone(&e.tls))
            },
            "server",
            |conf| {
                let optional = conf
                    .tls_client_auth
                    .as_deref()
                    .is_some_and(|mode| mode.trim() == "optional");
                (
                    conf.global_certificates.unwrap_or_default(),
                    conf.tls_client_ca.as_deref(),
                    optional,
                    conf.tls_client_crl.as_deref(),
                    conf.tls_files_hash(),
                )
            },
        )
    }

    /// Reloads listener `Client Auth Policy` CAs/CRLs for live registered TLS
    /// `Stream` listeners whose on-disk `tls_client_ca`/`tls_client_crl` hashes changed.
    pub fn reload_stream_tls_files(
        &self,
        streams: &HashMap<String, StreamConf>,
    ) -> (Vec<String>, Vec<String>) {
        poll_tls_entries(
            streams,
            |name| self.inner.stream_tls.read().get(name).cloned(),
            "stream",
            |conf| {
                let optional = conf
                    .tls_client_auth
                    .as_deref()
                    .is_some_and(|mode| mode.trim() == "optional");
                (
                    conf.global_certificates.unwrap_or_default(),
                    conf.tls_client_ca.as_deref(),
                    optional,
                    conf.tls_client_crl.as_deref(),
                    conf.tls_files_hash(),
                )
            },
        )
    }

    /// Polls on-disk `Client Auth Policy` CA/CRL files across all registered
    /// HTTP servers and terminated-TLS `Stream` listeners.
    pub fn poll_tls_files(
        &self,
        servers: &HashMap<String, pingap_config::ServerConf>,
        streams: &HashMap<String, StreamConf>,
    ) -> ListenerTlsPoll {
        let (updated_servers, mut errors) =
            self.reload_server_tls_files(servers);
        let (updated_streams, stream_errors) =
            self.reload_stream_tls_files(streams);
        errors.extend(stream_errors);
        ListenerTlsPoll {
            updated_servers,
            updated_streams,
            errors,
        }
    }

    #[cfg(test)]
    pub(crate) fn contains_server(&self, name: &str) -> bool {
        self.inner.servers.read().contains_key(name)
    }

    #[cfg(test)]
    pub(crate) fn server_entry(&self, name: &str) -> Option<ServerReloadEntry> {
        self.inner.servers.read().get(name).cloned()
    }

    #[cfg(test)]
    pub(crate) fn stream_tls_entry(
        &self,
        name: &str,
    ) -> Option<Arc<ListenerTlsEntry>> {
        self.inner.stream_tls.read().get(name).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_certificate::{ClientAuthPolicy, ListenerClientAuth};
    use pretty_assertions::assert_eq;

    #[test]
    fn test_listener_registry_isolated_and_commit_ordering() {
        let reg = ListenerRegistry::new();
        assert_eq!(false, reg.contains_server("missing"));
        assert_eq!(
            false,
            reg.try_reload_server_runtime("missing", &ServerConf::default())
                .unwrap()
        );
        assert_eq!(
            false,
            reg.commit_stream_listener("missing", None, None).unwrap()
        );
        assert_eq!(
            false,
            reg.reload_stream_access_logger("missing", None).unwrap()
        );

        let tls_entry = Arc::new(ListenerTlsEntry::new(
            ListenerClientAuth::new(
                ClientAuthPolicy::from_listener("s", None, false, None)
                    .unwrap(),
            ),
            Some(1),
        ));
        let logger_handle =
            Arc::new(ArcSwap::from_pointee(ActiveAccessLogger::default()));
        reg.insert_stream_tls("s".to_string(), tls_entry.clone());
        reg.insert_stream_logger("s".to_string(), logger_handle);

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("blocker");
        std::fs::write(&file, b"x").unwrap();
        let bad_log = format!("{}/access.log tiny", file.display());
        let bad_tls = PreparedStreamTls::try_from_conf(
            "s",
            &StreamConf {
                global_certificates: Some(true),
                tls_client_auth: Some("optional".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            true,
            reg.commit_stream_listener("s", bad_tls, Some(&bad_log))
                .is_err()
        );
        // Logger open failure must prevent the TLS policy from being swapped.
        assert_eq!(Some(1), *tls_entry.files_hash.lock());
    }
}
