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

//! Pingap reverse proxy library entry point (`#79`).
//!
//! Downstream Rust binaries can register compile-time custom [`Plugin`]
//! implementations before invoking [`run`] or [`run_with_args`] so custom
//! plugins and built-in plugins run inside a single compiled binary:
//!
//! - When depending on `pingap` via `git` (instead of crates.io), run
//!   `make build-web` in the repository first so `dist/` exists for the
//!   embedded Admin UI assets.
//! - Pass `argv[0]` (the program name) as the first element when calling
//!   [`run_with_args`], e.g. `pingap::run_with_args(["my-gw", "-c", "/etc/gw.toml"])`.
//! - One-shot commands (`-t`, `--template`, `--version`, `--help`, imports)
//!   return `Ok(())`; entering the proxy serving loop terminates via
//!   `std::process::exit(0)` after flushing logs and webhooks on shutdown.
//!
//! ```rust,no_run
//! use pingap::{
//!     async_trait, Ctx, HttpResponse, PingoraResult, Plugin, PluginConf,
//!     PluginError, PluginStep, RequestPluginResult, Session,
//! };
//! use std::borrow::Cow;
//! use std::sync::Arc;
//!
//! struct CustomPlugin {
//!     hash_key: String,
//! }
//!
//! #[async_trait]
//! impl Plugin for CustomPlugin {
//!     fn config_key(&self) -> Cow<'_, str> {
//!         Cow::Borrowed(&self.hash_key)
//!     }
//!
//!     async fn handle_request(
//!         &self,
//!         _step: PluginStep,
//!         _session: &mut Session,
//!         _ctx: &mut Ctx,
//!     ) -> PingoraResult<RequestPluginResult> {
//!         Ok(RequestPluginResult::Continue)
//!     }
//! }
//!
//! fn main() {
//!     pingap::register_plugin("custom_example", |conf: &PluginConf| {
//!         Ok(Arc::new(CustomPlugin {
//!             hash_key: pingap::get_hash_key(conf),
//!         }))
//!     })
//!     .expect("register custom plugin");
//!     if let Err(err) = pingap::run() {
//!         eprintln!("{err}");
//!         std::process::exit(1);
//!     }
//! }
//! ```

#[cfg(all(feature = "openssl", feature = "tls-rustls"))]
compile_error!(
    "the `openssl` and `tls-rustls` features are mutually exclusive; build rustls with `--no-default-features --features tls-rustls[,full]`"
);
#[cfg(not(any(feature = "openssl", feature = "tls-rustls")))]
compile_error!(
    "pingap needs a TLS backend: enable `openssl` (default) or build with `--no-default-features --features tls-rustls`"
);

use std::ffi::OsString;
use std::sync::Arc;

pub use async_trait::async_trait;
pub use bytes::Bytes;
pub use http;
pub use pingap_config::{
    PluginConf, PluginFieldSpec, PluginFieldType, PluginSchema,
    register_custom_plugin_schema,
};
pub use pingap_core::{
    Ctx, HttpResponse, Plugin, PluginStep, RequestPluginResult,
    ResponseBodyPluginResult, ResponsePluginResult,
};
pub use pingap_plugin::{
    Error as PluginError, PluginBuildCtx, PluginEffects, PluginFactory,
    StagedPlugin, get_bool_conf, get_hash_key, get_int_conf, get_step_conf,
    get_str_conf, get_str_slice_conf,
};
pub use pingora;
pub use pingora::http::{RequestHeader, ResponseHeader};
pub use pingora::proxy::Session;
pub use pingora::{BError, Error as PingoraError, Result as PingoraResult};

mod app;
mod plugin;
mod process;
mod quick_start;
mod runtime;
mod validate;
mod webhook;

pub(crate) use app::git_hash;

/// Returns the global plugin factory initialized with built-in and binary
/// plugins.
pub fn plugin_factory() -> &'static PluginFactory {
    plugin::plugin_factory()
}

/// Registers a custom [`Plugin`] builder under `category` on Pingap's global
/// [`PluginFactory`].
///
/// Register custom plugins before calling [`run`] or [`run_with_args`]. Fails
/// if `category` is empty or already registered.
pub fn register_plugin<F>(category: &str, creator: F) -> Result<(), PluginError>
where
    F: Fn(&PluginConf) -> Result<Arc<dyn Plugin>, PluginError>
        + Send
        + Sync
        + 'static,
{
    plugin_factory().register(category, creator)
}

/// Registers a contextual custom [`Plugin`] builder receiving an explicit
/// [`PluginBuildCtx`] under `category` on Pingap's global [`PluginFactory`].
pub fn register_plugin_with_ctx<F>(
    category: &str,
    creator: F,
) -> Result<(), PluginError>
where
    F: Fn(&PluginConf, &PluginBuildCtx) -> Result<Arc<dyn Plugin>, PluginError>
        + Send
        + Sync
        + 'static,
{
    plugin_factory().register_with_ctx(category, creator)
}

/// Runs Pingap reading CLI flags and `PINGAP_*` environment variables from the
/// current process.
///
/// One-shot commands (`-t`, `--template`, `--version`, `--help`, imports)
/// return `Ok(())`; once the proxy serving loop starts, shutdown terminates
/// the process via `std::process::exit(0)` after flushing logs and webhooks.
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    app::run()
}

/// Runs Pingap with explicit CLI arguments (overlaid with `PINGAP_*`
/// environment variables).
///
/// `args` follows `argv` convention: the first element (`args[0]`) is the
/// program name, e.g. `run_with_args(["my-gw", "-c", "/etc/gw.toml"])`.
/// Returns `Err` on invalid flags or startup failure; `--help` / `--version`
/// and `-t` return `Ok(())`; entering the proxy serving loop terminates via
/// `std::process::exit(0)` after flushing logs and webhooks on shutdown.
pub fn run_with_args<I, T>(args: I) -> Result<(), Box<dyn std::error::Error>>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    app::run_with_args(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lib_plugin_factory_and_registration_guards() {
        let supported = plugin_factory().supported_plugins();
        for expected in ["ping", "admin", "health", "stats"] {
            assert!(
                supported.iter().any(|name| name == expected),
                "missing plugin {expected} in {supported:?}"
            );
        }
        assert!(!git_hash().is_empty());

        // Registering an empty category or an already built-in category fails
        // without altering the factory.
        let empty_res = register_plugin("", |_| unreachable!());
        assert!(empty_res.is_err());

        let dup_res = register_plugin("ping", |_| unreachable!());
        assert!(dup_res.is_err());
    }
}
