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

use crate::process::get_admin_addr;
use ahash::AHashMap;
use arc_swap::ArcSwap;
use pingap_config::{PingapConfig, PluginConf};
use pingap_core::{Plugin, PluginProvider, PluginStep, Plugins};
use pingap_plugin::{PluginFactory, get_plugin_factory};
// Reuse the canonical plugin-config helpers instead of keeping a second copy.
// `get_hash_key` in particular MUST stay byte-identical to the one plugins use
// to compute their config key, otherwise hot-reload change detection breaks.
pub(crate) use pingap_plugin::{
    get_bool_conf, get_hash_key, get_int_conf, get_step_conf, get_str_conf,
    get_str_slice_conf,
};
use pingap_proxy::ServerConf;
use pingap_util::base64_encode;
use serde::{Deserialize, Serialize};
use snafu::Snafu;
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Once};
use tracing::{error, info, warn};

mod admin;
mod admin_mcp;
mod health;
mod stats;

/// The factory every plugin of this build is created by. pingap-plugin
/// fills it with its own plugins the first time it is asked for; the
/// plugins of this binary and `image_optim`, which pingap-plugin cannot
/// name, are added here, once, before it is handed out. Everything in the
/// binary goes through this function, never `get_plugin_factory` itself,
/// so no use of the factory can come before they are in it. The `register`
/// functions it calls go to `get_plugin_factory`: one that called this
/// function instead would wait on its own `Once`.
pub fn plugin_factory() -> &'static PluginFactory {
    static REGISTERED: Once = Once::new();
    REGISTERED.call_once(|| {
        admin::register();
        health::register();
        stats::register();
        #[cfg(feature = "imageoptim")]
        pingap_imageoptim::register();
    });
    get_plugin_factory()
}

/// UUID for the admin server plugin, generated at runtime
pub static ADMIN_SERVER_PLUGIN: &str = "pingap:admin";

static LOG_TARGET: &str = "main::plugin";

#[derive(Debug, PartialEq, Deserialize, Serialize, Default)]
struct AdminPluginParams {
    max_age: Option<String>,
}

/// Parses admin plugin configuration from an address string.
///
/// # Arguments
/// * `addr` - The address string to parse in URL format
///
/// # Returns
/// A tuple containing:
/// - ServerConf: The server configuration
/// - String: The plugin name
/// - PluginConf: The plugin configuration
///
/// # Errors
/// Returns Error::Invalid if URL parsing fails
pub fn parse_admin_plugin(
    addr: &str,
) -> Result<(ServerConf, String, PluginConf)> {
    let info = url::Url::from_str(&format!("http://{addr}")).map_err(|e| {
        Error::Invalid {
            category: "url".to_string(),
            message: e.to_string(),
        }
    })?;
    let mut addr = info.host_str().unwrap_or_default().to_string();
    addr = format!("{addr}:{}", info.port().unwrap_or(80));

    // The url parser keeps the user info percent-encoded. The password used
    // to be taken in that form, so `p=ss` became `p%3Dss` and the login
    // with the password as typed failed.
    let decode = |value: &str| {
        urlencoding::decode(value)
            .map(|value| value.to_string())
            .unwrap_or_else(|_| value.to_string())
    };
    let user = decode(info.username());
    let authorization = match info.password() {
        Some(pass) => base64_encode(format!("{user}:{}", decode(pass))),
        // No password: the user part is the base64 of `user:password`.
        // Anything else was dropped later on, which left the admin without
        // credentials and so without authentication (`--admin root@addr`).
        None => {
            if !user.is_empty() && !is_base64_credential(&user) {
                return Err(Error::Invalid {
                    category: "admin".to_string(),
                    message: "expect user:password@addr, or the base64 of user:password in place of the user".to_string(),
                });
            }
            user
        },
    };
    let mut path = info.path().to_string();
    if path.is_empty() {
        path = "/".to_string();
    }
    let params: AdminPluginParams =
        serde_qs::from_str(info.query().unwrap_or_default())
            .unwrap_or_default();
    let max_age = params.max_age.unwrap_or("2d".to_string());
    // The other accounts of the admin, which had no place in the address
    // and took a plugin of the configuration to declare: accounts that
    // look and do not change, and tokens of either kind. Each may be
    // given more than once.
    let mut readonly_authorizations = vec![];
    let mut tokens = vec![];
    let mut readonly_tokens = vec![];
    let mut enable_mcp = false;
    for pair in info.query().unwrap_or_default().split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            if pair == "enable_mcp" {
                return Err(Error::Invalid {
                    category: "admin".to_string(),
                    message: "enable_mcp: expect true, false, 1, or 0"
                        .to_string(),
                });
            }
            continue;
        };
        // What is percent-encoded is decoded and nothing else is touched,
        // as before the `@`: read as a form, a `+` in a password was a
        // space, and the account could not log in with the password it
        // was given.
        let value = decode(value);
        match key {
            // `user:password` as it is typed, or the base64 of it.
            "readonly" => {
                let authorization = if is_base64_credential(&value) {
                    value.clone()
                } else if value.contains(':') {
                    base64_encode(&value)
                } else {
                    return Err(Error::Invalid {
                        category: "admin".to_string(),
                        message: "readonly: expect user:password, or the base64 of it".to_string(),
                    });
                };
                readonly_authorizations.push(authorization);
            },
            // `name:<sha256 of the token>`, checked where the plugin is
            // built.
            "token" => tokens.push(value),
            "readonly_token" => readonly_tokens.push(value),
            "enable_mcp" => {
                enable_mcp = match value.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" => true,
                    "false" | "0" => false,
                    _ => {
                        return Err(Error::Invalid {
                            category: "admin".to_string(),
                            message: "enable_mcp: expect true, false, 1, or 0"
                                .to_string(),
                        });
                    },
                };
            },
            _ => {},
        }
    }

    // Built as a table, not as formatted text: a `"` in the path or the
    // user info broke the toml, and the fallback was an empty plugin config.
    let mut conf = PluginConf::new();
    conf.insert("category".to_string(), "admin".into());
    conf.insert("path".to_string(), path.into());
    conf.insert("authorizations".to_string(), vec![authorization].into());
    conf.insert("max_age".to_string(), max_age.into());
    if enable_mcp {
        conf.insert("enable_mcp".to_string(), true.into());
    }
    for (key, values) in [
        ("readonly_authorizations", readonly_authorizations),
        ("tokens", tokens),
        ("readonly_tokens", readonly_tokens),
    ] {
        if !values.is_empty() {
            conf.insert(key.to_string(), values.into());
        }
    }
    conf.insert("remark".to_string(), "Admin serve".into());
    Ok((
        ServerConf {
            name: "pingap:admin".to_string(),
            admin: true,
            addr,
            ..Default::default()
        },
        ADMIN_SERVER_PLUGIN.to_string(),
        conf,
    ))
}

/// The address of `--admin` for an account that is given apart from it,
/// as `PINGAP_ADMIN_USER` and `PINGAP_ADMIN_PASSWORD` give it.
///
/// The account goes in as the base64 of `user:password`, percent-encoded:
/// base64 has `/` in it for some passwords and `+` for others, and put
/// before the `@` as it is, a `/` ended the host there - the admin was
/// then at an address made of the first half of the credentials.
pub fn admin_addr_with_credentials(
    addr: &str,
    user: &str,
    password: &str,
) -> String {
    let credentials = base64_encode(format!("{user}:{password}"));
    format!("{}@{addr}", urlencoding::encode(&credentials))
}

/// Says so, once at startup, when the admin of `--admin` has no
/// credentials. It is a common way to run it on a machine of one's own,
/// and it is as open as it sounds: nothing but the address stands between
/// a request and the configuration, private keys included.
pub fn warn_if_admin_has_no_credentials(conf: &PluginConf, addr: &str) {
    // Any of the four kinds: an admin that takes a token and nothing else
    // is not open.
    let has_credentials = [
        "authorizations",
        "readonly_authorizations",
        "tokens",
        "readonly_tokens",
    ]
    .iter()
    .any(|key| {
        conf.get(*key)
            .and_then(|value| value.as_array())
            .is_some_and(|items| {
                items.iter().any(|item| {
                    item.as_str().is_some_and(|item| !item.is_empty())
                })
            })
    });
    if !has_credentials {
        warn!(
            target: LOG_TARGET,
            addr,
            "the admin has no credentials: whoever reaches this address can read and replace the configuration, private keys included. Set them with --admin=user:password@addr"
        );
    }
}

fn is_base64_credential(value: &str) -> bool {
    let Ok(data) = pingap_util::base64_decode(value) else {
        return false;
    };
    String::from_utf8_lossy(&data)
        .split_once(':')
        .is_some_and(|(user, pass)| !user.is_empty() && !pass.is_empty())
}

/// Error types for plugin operations
#[derive(Debug, Snafu)]
pub enum Error {
    #[snafu(display("Plugin {category} invalid, message: {message}"))]
    Invalid { category: String, message: String },
}
type Result<T, E = Error> = std::result::Result<T, E>;

/// Returns a list of built-in plugins with their default configurations.
///
/// Includes plugins for:
/// - Compression (gzip, br, zstd)
/// - Ping health check
/// - Stats reporting
/// - Request ID generation
/// - Accept-Encoding adjustment
pub fn get_builtin_proxy_plugins() -> Vec<(String, PluginConf)> {
    vec![
        // default level, gzip:6 br:6 zstd:3
        (
            "pingap:compression".to_string(),
            toml::from_str::<PluginConf>(
                r###"
category = "compression"
gzip_level = 6
br_level = 6
zstd_level = 6
remark = "Compression for http, support zstd:6, br:6, gzip:6"
"###,
            )
            .unwrap_or_default(),
        ),
        (
            "pingap:compressionUpstream".to_string(),
            toml::from_str::<PluginConf>(
                r###"
category = "compression"
gzip_level = 6
br_level = 6
zstd_level = 6 
mode = "upstream"
remark = "Compression for upstream response, support zstd:6, br:6, gzip:6"
"###,
            )
            .unwrap_or_default(),
        ),
        (
            "pingap:ping".to_string(),
            toml::from_str::<PluginConf>(
                r###"
category = "ping"
path = "/ping"
remark = "Ping pong"
"###,
            )
            .unwrap_or_default(),
        ),
        (
            "pingap:stats".to_string(),
            toml::from_str::<PluginConf>(
                r###"
category = "stats"
path = "/stats"
remark = "Get stats of server"
"###,
            )
            .unwrap_or_default(),
        ),
        (
            "pingap:requestId".to_string(),
            toml::from_str::<PluginConf>(
                r###"
category = "request_id"
remark = "Generate a request id for service"
"###,
            )
            .unwrap_or_default(),
        ),
        (
            "pingap:acceptEncodingAdjustment".to_string(),
            toml::from_str::<PluginConf>(
                r###"
category = "accept_encoding"
encodings = "zstd, br, gzip"
only_one_encoding = true
remark = "Adjust the accept encoding order and choose one encoding"
"###,
            )
            .unwrap_or_default(),
        ),
    ]
}

struct Provider {
    plugins: ArcSwap<Plugins>,
    /// Bumped on every `store`, so locations drop the plugin lists they
    /// resolved against the previous set.
    version: AtomicU64,
}

impl Provider {
    fn store(&self, data: Plugins) {
        self.plugins.store(Arc::new(data));
        self.version.fetch_add(1, Ordering::Release);
    }
}

static PLUGIN_PROVIDER: LazyLock<Arc<Provider>> = LazyLock::new(|| {
    Arc::new(Provider {
        plugins: ArcSwap::from_pointee(AHashMap::new()),
        version: AtomicU64::new(0),
    })
});

impl PluginProvider for Provider {
    fn get(&self, name: &str) -> Option<Arc<dyn Plugin>> {
        self.plugins.load().get(name).cloned()
    }

    fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }
}

pub fn new_plugin_provider() -> Arc<dyn PluginProvider> {
    PLUGIN_PROVIDER.clone()
}

/// A plugin category that only some builds have.
struct GatedCategory {
    category: &'static str,
    /// The cargo feature that brings it in.
    feature: &'static str,
    /// Whether a location may be served without it. An image that is not
    /// re-encoded is still the image; a request that is not checked
    /// against the country list is a request let through.
    optional: bool,
}

/// One config is often shared between builds, so a plugin of one of these
/// categories is not an error where the category is missing. What happens
/// to the locations that name it depends on `optional`.
const FEATURE_GATED_CATEGORIES: &[GatedCategory] = &[
    GatedCategory {
        category: "image_optim",
        feature: "imageoptim",
        optional: true,
    },
    GatedCategory {
        category: "geo_restriction",
        feature: "geo",
        optional: false,
    },
];

fn gated_category(category: &str) -> Option<&'static GatedCategory> {
    FEATURE_GATED_CATEGORIES
        .iter()
        .find(|gated| gated.category == category)
}

/// The gated category `err` is about, when all it says is that this build
/// was compiled without it. Any other unknown category is a mistake in the
/// config (`basic_auht`) and has to be reported as one.
fn unavailable_category(
    err: &pingap_plugin::Error,
) -> Option<&'static GatedCategory> {
    match err {
        pingap_plugin::Error::NotFound { category } => gated_category(category),
        _ => None,
    }
}

/// Whether `err` only says that this build was compiled without the
/// plugin's category.
pub fn is_unavailable_in_build(err: &pingap_plugin::Error) -> bool {
    unavailable_category(err).is_some()
}

/// Stands in for a plugin whose category this build was compiled without,
/// and does nothing. It keeps the name resolvable: a name that resolves to
/// nothing makes the location reject its requests (`MissingPlugin`).
struct UnavailablePlugin {
    hash_value: String,
}

impl Plugin for UnavailablePlugin {
    fn config_key(&self) -> std::borrow::Cow<'_, str> {
        std::borrow::Cow::Borrowed(&self.hash_value)
    }
}

/// Checks that every plugin a location names exists: defined in the config,
/// or one of the built-in `pingap:*` plugins.
///
/// A misspelled name used to pass `--test` and load, and the location then
/// served without that plugin.
pub fn validate_plugin_references(config: &PingapConfig) -> Result<()> {
    validate_plugin_names(config)?;
    validate_plugin_features(config)
}

/// The part of [`validate_plugin_references`] that holds for any build:
/// every plugin a location names is defined, or built in.
pub fn validate_plugin_names(config: &PingapConfig) -> Result<()> {
    let builtin: Vec<String> = get_builtin_proxy_plugins()
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    // The admin plugin is only there when this process was given `--admin`.
    let has_admin = get_admin_addr().is_some();
    for (location_name, location) in config.locations.iter() {
        for name in location.plugins.iter().flatten() {
            if config.plugins.contains_key(name)
                || builtin.contains(name)
                || (has_admin && name == ADMIN_SERVER_PLUGIN)
            {
                continue;
            }
            return Err(Error::Invalid {
                category: "location".to_string(),
                message: format!(
                    "plugin({name}) of location({location_name}) is not found"
                ),
            });
        }
    }
    Ok(())
}

/// The part of [`validate_plugin_references`] that depends on this build.
fn validate_plugin_features(config: &PingapConfig) -> Result<()> {
    // A plugin this build can not provide and a location can not go
    // without. Defining one is harmless, the config may be meant for
    // another build as well; naming it in a location is not.
    let supported = plugin_factory().supported_plugins();
    for (location_name, location) in config.locations.iter() {
        for name in location.plugins.iter().flatten() {
            let Some(gated) = config
                .plugins
                .get(name)
                .and_then(|conf| conf.get("category"))
                .and_then(|category| category.as_str())
                .and_then(gated_category)
            else {
                continue;
            };
            if gated.optional
                || supported.iter().any(|item| item == gated.category)
            {
                continue;
            }
            return Err(Error::Invalid {
                category: "location".to_string(),
                message: format!(
                    "plugin({name}) of location({location_name}) is a {} plugin, which needs a build with the {} feature",
                    gated.category, gated.feature
                ),
            });
        }
    }
    Ok(())
}

/// Parses plugin configurations and instantiates plugin instances.
///
/// # Arguments
/// * `configs` - Vector of (name, config) tuples for plugins to initialize
///
/// # Returns
/// The plugins that were built, and one error for each that was not.
pub fn parse_plugins(
    configs: Vec<(String, PluginConf)>,
) -> (Plugins, Vec<Error>) {
    let mut plugins: Plugins = AHashMap::new();
    let mut errors: Vec<Error> = vec![];
    for (name, conf) in configs.iter() {
        let name = name.to_string();
        let category = if let Some(value) = conf.get("category") {
            value.as_str().unwrap_or_default().to_string()
        } else {
            "".to_string()
        };
        if category.is_empty() {
            errors.push(Error::Invalid {
                category: "".to_string(),
                message: format!("category of {name} can not be empty"),
            });
            continue;
        }

        match plugin_factory().create(conf) {
            Ok(plugin) => {
                plugins.insert(name.clone(), plugin.clone());
            },
            Err(e) => match unavailable_category(&e) {
                Some(gated) if gated.optional => {
                    warn!(
                        target: LOG_TARGET,
                        name,
                        category,
                        feature = gated.feature,
                        "plugin category is unavailable in this build, the plugin does nothing"
                    );
                    plugins.insert(
                        name.clone(),
                        Arc::new(UnavailablePlugin {
                            hash_value: get_hash_key(conf),
                        }),
                    );
                },
                // Not loaded. A location naming it is refused by
                // `validate_plugin_references`, and rejects its requests if
                // it gets that far anyway.
                Some(gated) => {
                    warn!(
                        target: LOG_TARGET,
                        name,
                        category,
                        feature = gated.feature,
                        "plugin category is unavailable in this build, the plugin is not loaded"
                    );
                },
                None => {
                    errors.push(Error::Invalid {
                        category,
                        message: format!("create plugin {name} failed, {e}"),
                    });
                },
            },
        }
    }

    (plugins, errors)
}

/// Initializes or updates plugins based on configuration.
///
/// A plugin whose new config fails to build keeps its previous instance.
/// Dropping it left its locations without the plugin - without the
/// authentication, when that is what it was - for as long as the config
/// stayed broken. A plugin that never built has no instance to keep, and
/// the locations naming it reject their requests.
///
/// # Arguments
/// * `plugins` - HashMap of plugin names to configurations
///
/// # Returns
/// The names of the plugins that were created or updated, and the errors
/// joined into one message (empty when everything built).
pub fn try_init_plugins(
    plugins: &HashMap<String, PluginConf>,
) -> (Vec<String>, String) {
    let mut plugin_configs: Vec<(String, PluginConf)> = plugins
        .iter()
        .map(|(name, value)| (name.to_string(), value.clone()))
        .collect();

    // add admin plugin
    let mut errors = vec![];
    if let Some(addr) = &get_admin_addr() {
        match parse_admin_plugin(addr) {
            Ok((_, name, proxy_plugin_info)) => {
                plugin_configs.push((name, proxy_plugin_info));
            },
            Err(e) => {
                errors.push(e);
            },
        }
    }

    plugin_configs.extend(get_builtin_proxy_plugins());

    let mut pending_plugins = vec![];
    let mut plugins = AHashMap::new();
    let plugin_configs: Vec<(String, PluginConf)> = plugin_configs
        .into_iter()
        .filter(|(name, conf)| {
            let conf_hash_key = get_hash_key(conf);
            let mut exists = false;
            if let Some(plugin) = PLUGIN_PROVIDER.get(name) {
                exists = true;
                // exists plugin with same config
                if plugin.config_key() == conf_hash_key {
                    plugins.insert(name.to_string(), plugin);
                    return false;
                }
            }
            let step = get_step_conf(conf, PluginStep::Request).to_string();
            let category = if let Some(value) = conf.get("category") {
                value.as_str().unwrap_or_default().to_string()
            } else {
                "".to_string()
            };
            if exists {
                info!(target: LOG_TARGET, name, step, category, "plugin will be reloaded");
            } else {
                info!(target: LOG_TARGET, name, step, category, "plugin will be created");
            }
            pending_plugins.push(name.to_string());
            true
        })
        .collect();
    let (mut new_plugins, new_errors) = parse_plugins(plugin_configs);
    let mut updated_plugins = vec![];
    for name in pending_plugins {
        if let Some(plugin) = new_plugins.remove(&name) {
            plugins.insert(name.clone(), plugin);
            updated_plugins.push(name);
        } else if let Some(plugin) = PLUGIN_PROVIDER.get(&name) {
            warn!(
                target: LOG_TARGET,
                name,
                "plugin reload failed, the previous instance stays in use"
            );
            plugins.insert(name, plugin);
        }
    }
    errors.extend(new_errors);
    // A plugin that is no longer configured stays for now. Locations are
    // reloaded after the plugins, and until they are, one of them may still
    // name it: taken away here, that location answered 500 in between.
    // `remove_unconfigured_plugins` drops it once the locations are in.
    for (name, plugin) in PLUGIN_PROVIDER.plugins.load().iter() {
        if !plugins.contains_key(name) {
            plugins.insert(name.clone(), plugin.clone());
        }
    }
    PLUGIN_PROVIDER.store(plugins);
    let error = if !errors.is_empty() {
        let error = errors
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join(";");
        error!(target: LOG_TARGET, error, "parse plugins failed");
        error
    } else {
        "".to_string()
    };

    (updated_plugins, error)
}

/// Drops the plugins that `configs` no longer has, the second half of a
/// plugin reload: `try_init_plugins` keeps them until the locations that
/// named them are gone.
pub fn remove_unconfigured_plugins(configs: &HashMap<String, PluginConf>) {
    let builtin: Vec<String> = get_builtin_proxy_plugins()
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    let configured = |name: &String| {
        configs.contains_key(name)
            || builtin.contains(name)
            || name == ADMIN_SERVER_PLUGIN
    };
    let current = PLUGIN_PROVIDER.plugins.load();
    if current.keys().all(configured) {
        return;
    }
    let plugins: Plugins = current
        .iter()
        .filter(|(name, _)| configured(name))
        .map(|(name, plugin)| (name.clone(), plugin.clone()))
        .collect();
    PLUGIN_PROVIDER.store(plugins);
}

#[test]
pub fn initialize_test_plugins() {
    let plugins = HashMap::from([
        (
            "test:mock".to_string(),
            toml::from_str::<PluginConf>(
                r###"
category = "mock"
path = "/mock"
status = 999
data = "abc"
"###,
            )
            .unwrap(),
        ),
        (
            "test:add_headers".to_string(),
            toml::from_str::<PluginConf>(
                r###"
category = "response_headers"
step = "response"
add_headers = [
"X-Service:1",
"X-Service:2",
]
set_headers = [
"X-Response-Id:123"
]
remove_headers = [
"Content-Type"
]
"###,
            )
            .unwrap(),
        ),
    ]);
    let (_, error) = try_init_plugins(&plugins);
    assert!(error.is_empty());

    // A reload that breaks one plugin and adds a broken one. Same test on
    // purpose: the provider is one global, and tests run in parallel.
    let mock = PLUGIN_PROVIDER.get("test:mock").unwrap();
    let mut broken = plugins.clone();
    broken.insert(
        "test:mock".to_string(),
        toml::from_str::<PluginConf>(
            r###"
category = "mock"
path = "/mock"
status = 999
data = "abc"
step = "response"
"###,
        )
        .unwrap(),
    );
    broken.insert(
        "test:typo".to_string(),
        toml::from_str::<PluginConf>(r#"category = "basic_auht""#).unwrap(),
    );
    let (updated, error) = try_init_plugins(&broken);
    assert!(updated.is_empty());
    assert!(error.contains("create plugin test:mock failed"));
    assert!(error.contains("create plugin test:typo failed"));
    // The plugin that was running stays, the very same instance.
    let kept = PLUGIN_PROVIDER.get("test:mock").unwrap();
    assert!(Arc::ptr_eq(&mock, &kept));
    // The one that never built is absent: its locations reject requests.
    assert!(PLUGIN_PROVIDER.get("test:typo").is_none());
    assert!(PLUGIN_PROVIDER.get("test:add_headers").is_some());

    // A plugin taken out of the config outlives the plugin reload, for the
    // locations that still name it, and goes once they have been reloaded.
    let mut fewer = plugins.clone();
    fewer.remove("test:add_headers");
    let version = PLUGIN_PROVIDER.version();
    let (_, error) = try_init_plugins(&fewer);
    assert!(error.is_empty());
    assert!(PLUGIN_PROVIDER.get("test:add_headers").is_some());
    remove_unconfigured_plugins(&fewer);
    assert!(PLUGIN_PROVIDER.get("test:add_headers").is_none());
    assert!(PLUGIN_PROVIDER.get("test:mock").is_some());
    assert!(PLUGIN_PROVIDER.get("pingap:requestId").is_some());
    assert!(PLUGIN_PROVIDER.version() > version);
    // Nothing to drop: the plugins are left as they are.
    let version = PLUGIN_PROVIDER.version();
    remove_unconfigured_plugins(&fewer);
    assert_eq!(version, PLUGIN_PROVIDER.version());
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    /// The plugins of the binary, and `image_optim` in a build that has it,
    /// are in the factory for whoever uses it first: there is no call that
    /// has to come before.
    #[test]
    fn test_plugin_factory_has_the_plugins_of_the_build() {
        let supported = plugin_factory().supported_plugins();
        let has =
            |category: &str| supported.iter().any(|item| item == category);
        for category in ["admin", "health", "stats", "ping", "uri_block"] {
            assert_eq!(true, has(category), "{category}");
        }
        assert_eq!(cfg!(feature = "imageoptim"), has("image_optim"));
    }

    fn authorizations(conf: &PluginConf) -> Vec<String> {
        get_str_slice_conf(conf, "authorizations")
    }

    /// The accounts that had no place in the address of `--admin`: the
    /// ones that look and do not change, and the tokens.
    #[test]
    fn test_parse_admin_plugin_with_more_accounts() {
        let digest = "a".repeat(64);
        let ops = base64_encode("ops:x y");
        let addr = format!(
            "admin:secret@127.0.0.1:3018/?max_age=1h&readonly=viewer:p%40ss&readonly={ops}&token=ci:{digest}&readonly_token=mon:{digest}&unknown=1"
        );
        let (server, _, conf) = parse_admin_plugin(&addr).unwrap();
        assert_eq!("127.0.0.1:3018", server.addr);
        assert_eq!("1h", get_str_conf(&conf, "max_age"));
        assert_eq!(vec![base64_encode("admin:secret")], authorizations(&conf));
        // As it is typed, or as the base64 of it.
        assert_eq!(
            vec![base64_encode("viewer:p@ss"), ops],
            get_str_slice_conf(&conf, "readonly_authorizations")
        );
        assert_eq!(
            vec![format!("ci:{digest}")],
            get_str_slice_conf(&conf, "tokens")
        );
        assert_eq!(
            vec![format!("mon:{digest}")],
            get_str_slice_conf(&conf, "readonly_tokens")
        );
        // It is a configuration the admin takes. The admin is built on
        // the configuration of the process, which a test has to give it.
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        crate::config_manager::try_init_config_manager(
            &file.path().to_string_lossy(),
        )
        .unwrap();
        assert_eq!(
            None,
            admin::AdminServe::new(&conf).err().map(|e| e.to_string())
        );

        // A `+` is a plus, in a password after the address as in the one
        // before it; what stands for something else in an address is
        // written percent-encoded.
        let (_, _, conf) = parse_admin_plugin(
            "admin:a+b@127.0.0.1:3018?readonly=viewer:a+b&readonly=ops:x%26y%23z",
        )
        .unwrap();
        assert_eq!(vec![base64_encode("admin:a+b")], authorizations(&conf));
        assert_eq!(
            vec![base64_encode("viewer:a+b"), base64_encode("ops:x&y#z")],
            get_str_slice_conf(&conf, "readonly_authorizations")
        );
        // The base64 of an account, which may have a `+` or a `/` in it.
        let odd = base64_encode("viewer:~~~?>");
        assert_eq!(true, odd.contains('+') || odd.contains('/'), "{odd}");
        let (_, _, conf) = parse_admin_plugin(&format!(
            "a:b@127.0.0.1:3018?readonly={}",
            urlencoding::encode(&odd)
        ))
        .unwrap();
        assert_eq!(
            vec![odd],
            get_str_slice_conf(&conf, "readonly_authorizations")
        );

        // None of them given: none of the keys.
        let (_, _, conf) = parse_admin_plugin("a:b@127.0.0.1:3018").unwrap();
        for key in ["readonly_authorizations", "tokens", "readonly_tokens"] {
            assert_eq!(false, conf.contains_key(key), "{key}");
        }
        // What is no account is refused here, and what is no token where
        // the admin is built - without the token in the message.
        assert_eq!(
            true,
            parse_admin_plugin("a:b@127.0.0.1:3018?readonly=viewer")
                .unwrap_err()
                .to_string()
                .contains("readonly: expect user:password")
        );
        let (_, _, conf) =
            parse_admin_plugin("a:b@127.0.0.1:3018?token=ci:plain-token")
                .unwrap();
        let error = admin::AdminServe::new(&conf)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert_eq!(false, error.is_empty());
        assert_eq!(false, error.contains("plain-token"), "{error}");
    }

    /// Regression: `PINGAP_ADMIN_USER` and `PINGAP_ADMIN_PASSWORD` were
    /// put before the address as the base64 of the two. For a password
    /// whose base64 has a `/` in it that was an address with another host
    /// and no account.
    #[test]
    fn test_admin_addr_with_credentials() {
        for password in ["123123", "pa?s", "a/b", "p@ss:word", "~~~?>", "a+b c"]
        {
            let addr = admin_addr_with_credentials(
                "127.0.0.1:3018",
                "admin",
                password,
            );
            let (server, _, conf) = parse_admin_plugin(&addr).unwrap();
            assert_eq!("127.0.0.1:3018", server.addr, "{password}");
            assert_eq!(
                vec![base64_encode(format!("admin:{password}"))],
                authorizations(&conf),
                "{password}"
            );
        }
        // As it was put together before, for one of them.
        let before = format!("{}@127.0.0.1:3018", base64_encode("admin:pa?s"));
        assert_eq!(true, before.contains('/'), "{before}");
        let parsed = parse_admin_plugin(&before);
        assert_eq!(
            false,
            parsed.is_ok_and(|(server, _, _)| server.addr == "127.0.0.1:3018")
        );
    }

    #[test]
    fn test_parse_admin_plugin() {
        let (server, name, conf) =
            parse_admin_plugin("pingap:123123@127.0.0.1:3018/pingap").unwrap();
        assert_eq!("127.0.0.1:3018", server.addr);
        assert_eq!(true, server.admin);
        assert_eq!(ADMIN_SERVER_PLUGIN, name);
        assert_eq!("/pingap", get_str_conf(&conf, "path"));
        assert_eq!("2d", get_str_conf(&conf, "max_age"));
        // spellchecker:off
        assert_eq!(vec!["cGluZ2FwOjEyMzEyMw=="], authorizations(&conf));

        // The base64 of `user:password` in place of the user.
        let (_, _, conf) =
            parse_admin_plugin("cGluZ2FwOjEyMzEyMw==@127.0.0.1:3018").unwrap();
        assert_eq!(vec!["cGluZ2FwOjEyMzEyMw=="], authorizations(&conf));
        // spellchecker:on

        // No credentials: the documented way to run without a password.
        let (_, _, conf) = parse_admin_plugin("127.0.0.1:3018").unwrap();
        assert_eq!(vec![""], authorizations(&conf));
        assert_eq!("/", get_str_conf(&conf, "path"));

        // The password is what was typed, not its percent-encoded form.
        for (addr, credential) in [
            ("root:p=ss@127.0.0.1:3018", "root:p=ss"),
            ("root:p%40ss@127.0.0.1:3018", "root:p@ss"),
            ("r%40t:a b@127.0.0.1:3018", "r@t:a b"),
        ] {
            let (_, _, conf) = parse_admin_plugin(addr).unwrap();
            assert_eq!(
                vec![base64_encode(credential)],
                authorizations(&conf),
                "{addr}"
            );
        }

        // A user without a password used to give an admin without
        // authentication.
        for addr in ["root@127.0.0.1:3018", "root:@127.0.0.1:3018"] {
            assert_eq!(
                "Plugin admin invalid, message: expect user:password@addr, or the base64 of user:password in place of the user",
                parse_admin_plugin(addr).unwrap_err().to_string(),
                "{addr}"
            );
        }
    }

    #[test]
    fn test_parse_admin_plugin_enable_mcp() {
        let (_, _, conf) = parse_admin_plugin("a:b@127.0.0.1:3018").unwrap();
        assert_eq!(false, conf.contains_key("enable_mcp"));
        assert_eq!(false, get_bool_conf(&conf, "enable_mcp"));

        for query in ["enable_mcp=true", "enable_mcp=1"] {
            let (_, _, conf) =
                parse_admin_plugin(&format!("a:b@127.0.0.1:3018?{query}"))
                    .unwrap();
            assert_eq!(
                Some(&toml::Value::Boolean(true)),
                conf.get("enable_mcp"),
                "{query}"
            );
            assert_eq!(true, get_bool_conf(&conf, "enable_mcp"), "{query}");
        }

        for query in ["enable_mcp=false", "enable_mcp=0"] {
            let (_, _, conf) =
                parse_admin_plugin(&format!("a:b@127.0.0.1:3018?{query}"))
                    .unwrap();
            assert_eq!(false, conf.contains_key("enable_mcp"), "{query}");
            assert_eq!(false, get_bool_conf(&conf, "enable_mcp"), "{query}");
        }

        for bad in ["enable_mcp=maybe", "enable_mcp=", "enable_mcp"] {
            assert_eq!(
                true,
                parse_admin_plugin(&format!("a:b@127.0.0.1:3018?{bad}"))
                    .unwrap_err()
                    .to_string()
                    .contains("enable_mcp"),
                "{bad}"
            );
        }
    }

    #[test]
    fn test_validate_plugin_references() {
        let validate = |plugins: &str| {
            let config = PingapConfig::new(
                format!(
                    r#"
[plugins.auth]
category = "basic_auth"

[locations.app]
plugins = {plugins}
"#
                )
                .as_bytes(),
                false,
            )
            .unwrap();
            validate_plugin_references(&config).map_err(|e| e.to_string())
        };
        assert_eq!(Ok(()), validate(r#"["auth"]"#));
        assert_eq!(Ok(()), validate(r#"["auth", "pingap:requestId"]"#));
        assert_eq!(Ok(()), validate("[]"));
        assert_eq!(
            "Plugin location invalid, message: plugin(auht) of location(app) is not found",
            validate(r#"["auht"]"#).unwrap_err()
        );
        // The `pingap:` prefix alone is not enough, the name has to exist.
        assert_eq!(
            "Plugin location invalid, message: plugin(pingap:requestid) of location(app) is not found",
            validate(r#"["pingap:requestid"]"#).unwrap_err()
        );
        // The admin plugin exists only in a process started with `--admin`,
        // which a test is not.
        assert_eq!(
            "Plugin location invalid, message: plugin(pingap:admin) of location(app) is not found",
            validate(r#"["pingap:admin"]"#).unwrap_err()
        );
    }

    #[test]
    fn test_unavailable_in_build() {
        let not_found = |category: &str| pingap_plugin::Error::NotFound {
            category: category.to_string(),
        };
        assert_eq!(true, is_unavailable_in_build(&not_found("image_optim")));
        assert_eq!(
            true,
            is_unavailable_in_build(&not_found("geo_restriction"))
        );
        // A misspelled category is a config error, not a build variant.
        assert_eq!(false, is_unavailable_in_build(&not_found("basic_auht")));
    }

    /// A gated plugin may be defined in any build. Whether a location may
    /// name it where it is missing depends on what the location loses.
    #[test]
    fn test_gated_plugin_references() {
        let validate = |category: &str, plugins: &str| {
            let config = PingapConfig::new(
                format!(
                    r#"
[plugins.gated]
category = "{category}"

[locations.app]
plugins = {plugins}
"#
                )
                .as_bytes(),
                false,
            )
            .unwrap();
            validate_plugin_references(&config).map_err(|e| e.to_string())
        };
        let supported = plugin_factory().supported_plugins();
        let has = |category: &str| supported.iter().any(|c| c == category);

        // Defined and not used: fine everywhere.
        assert_eq!(Ok(()), validate("geo_restriction", "[]"));
        assert_eq!(Ok(()), validate("image_optim", "[]"));
        // Images are served as they are without the optimizer.
        assert_eq!(Ok(()), validate("image_optim", r#"["gated"]"#));
        // Access control is not something to go without.
        let result = validate("geo_restriction", r#"["gated"]"#);
        if has("geo_restriction") {
            assert_eq!(Ok(()), result);
        } else {
            assert_eq!(
                "Plugin location invalid, message: plugin(gated) of location(app) is a geo_restriction plugin, which needs a build with the geo feature",
                result.unwrap_err()
            );
        }
    }
}
