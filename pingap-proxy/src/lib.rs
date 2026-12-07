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

use ahash::AHashMap;
use std::sync::Arc;

mod cache;
mod error_template;
mod headers;
mod ja4;
mod proxy_protocol;
mod server;
mod server_conf;
mod slice;
mod stream;
#[cfg(feature = "tracing")]
mod tracing;
mod udp_stream;
static LOG_TARGET: &str = "pingap::proxy";

pub use error_template::ErrorTemplate;
pub(crate) use headers::*;
pub use server::*;
pub use server_conf::*;
pub use stream::*;
#[allow(unused_imports)]
#[cfg(feature = "tracing")]
pub(crate) use tracing::*;

pub use pingap_location::ServerLocationRoute;

pub trait ServerLocationsProvider: Send + Sync {
    /// Get the weight-ordered locations and host index for a server.
    ///
    /// # Arguments
    /// * `name` - The name of the server to get
    ///
    /// # Returns
    /// * `Option<Arc<ServerLocationRoute>>` - Route table if the server exists
    fn get(&self, name: &str) -> Option<Arc<ServerLocationRoute>>;
}
pub type ServerLocations = AHashMap<String, Arc<ServerLocationRoute>>;

pub(crate) struct ListenerTlsEntry {
    pub auth: pingap_certificate::ListenerClientAuth,
    pub files_hash: parking_lot::Mutex<Option<u64>>,
}

impl ListenerTlsEntry {
    pub fn new(
        auth: pingap_certificate::ListenerClientAuth,
        initial_hash: Option<u64>,
    ) -> Self {
        Self {
            auth,
            files_hash: parking_lot::Mutex::new(initial_hash),
        }
    }

    pub fn store_policy(
        &self,
        policy: pingap_certificate::ClientAuthPolicy,
        new_hash: Option<u64>,
    ) {
        *self.files_hash.lock() = new_hash;
        self.auth.store(policy);
    }

    pub fn reload_if_hash_changed(
        &self,
        owner: &str,
        client_ca: Option<&str>,
        client_auth_optional: bool,
        client_crl: Option<&str>,
        new_hash: Option<u64>,
    ) -> std::result::Result<bool, String> {
        let unchanged = *self.files_hash.lock() == new_hash;
        if unchanged {
            return Ok(false);
        }
        let policy = pingap_certificate::ClientAuthPolicy::from_listener(
            owner,
            client_ca,
            client_auth_optional,
            client_crl,
        )
        .map_err(|e| format!("{owner} TLS client auth reload fail: {e}"))?;
        // Only update the cached hash once compilation succeeds so transient
        // partial writes to CA/CRL files retry on the next tick.
        self.store_policy(policy, new_hash);
        Ok(true)
    }
}
