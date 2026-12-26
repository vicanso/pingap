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

mod access_log;
mod cache;
mod error_template;
mod headers;
mod ja4;
mod l4_dial;
mod proxy_protocol;
mod registry;
mod server;
mod server_conf;
mod slice;
mod stream;
#[cfg(feature = "tracing")]
mod tracing;
mod udp_stream;
static LOG_TARGET: &str = "pingap::proxy";

pub use access_log::*;
pub use error_template::ErrorTemplate;
pub(crate) use headers::*;
pub use registry::*;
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

    /// Generation counter bumped whenever stored routes change.
    ///
    /// A return value of `0` signals an unversioned provider whose callers
    /// should bypass per-server route caching.
    fn version(&self) -> u64 {
        0
    }
}
pub type ServerLocations = AHashMap<String, Arc<ServerLocationRoute>>;
