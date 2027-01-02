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
use pingap_config::{PingapConfig, PluginConf};
use pingap_core::{ClusterQuotaRegistry, Plugin, Plugins};
use pingap_plugin::{
    PluginBuildCtx, PluginEffects, PluginFactory, get_plugin_factory,
};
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
use std::str::FromStr;
use std::sync::Arc;
use std::sync::Once;
use tracing::warn;

mod admin;
mod admin_backup;
mod admin_cache;
mod admin_cert_preflight;
mod admin_live;
mod admin_mcp;
mod admin_security;
mod config_mutation;
mod health;
mod stats;
mod status_page;

pub(crate) use admin_backup::new_auto_backup_task;
#[cfg(test)]
pub(crate) use admin_cache::CACHE_PURGE_TEST_LOCK;
pub(crate) use admin_security::check_and_record_admin_insecure_http;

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
        status_page::register();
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
    let mut totp_secret = None;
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
            "totp_secret" => {
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    totp_secret = Some(trimmed.to_string());
                }
            },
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
    if let Some(secret) = totp_secret {
        conf.insert("totp_secret".to_string(), secret.into());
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
    validate_plugin_references_with_admin(config, get_admin_addr().is_some())
}

/// Checks that every plugin a location names exists: defined in the config,
/// one of the built-in `pingap:*` plugins, or `pingap:admin` when `has_admin`
/// is true.
pub fn validate_plugin_references_with_admin(
    config: &PingapConfig,
    has_admin: bool,
) -> Result<()> {
    validate_plugin_names_with_admin(config, has_admin)?;
    validate_plugin_features(config)
}

/// The part of [`validate_plugin_references`] that holds for any build:
/// every plugin a location names is defined, or built in.
pub fn validate_plugin_names(config: &PingapConfig) -> Result<()> {
    validate_plugin_names_with_admin(config, get_admin_addr().is_some())
}

/// Checks that every plugin a location names is defined or built in, allowing
/// `pingap:admin` only when `has_admin` is true.
pub fn validate_plugin_names_with_admin(
    config: &PingapConfig,
    has_admin: bool,
) -> Result<()> {
    validate_plugin_names_inner(config, has_admin, false)
}

/// Checks location plugin references for `--sync`, allowing `pingap:admin`
/// even when `--admin` is not passed on this invocation and keeping
/// unresolved `$ENV:` / `$FILE:` plugin-name references intact.
pub fn validate_plugin_names_for_sync(config: &PingapConfig) -> Result<()> {
    validate_plugin_names_inner(config, true, true)
}

fn validate_plugin_names_inner(
    config: &PingapConfig,
    has_admin: bool,
    allow_reference: bool,
) -> Result<()> {
    let builtin: Vec<String> = get_builtin_proxy_plugins()
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    for (location_name, location) in config.locations.iter() {
        for name in location.plugins.iter().flatten() {
            if config.plugins.contains_key(name)
                || builtin.contains(name)
                || (has_admin && name == ADMIN_SERVER_PLUGIN)
                || (allow_reference && pingap_config::is_reference(name))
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

fn handle_staged_plugin_error(
    name: String,
    category: String,
    conf: &PluginConf,
    err: pingap_plugin::Error,
    plugins: &mut Plugins,
    errors: &mut Vec<Error>,
) {
    match unavailable_category(&err) {
        Some(gated) if gated.optional => {
            warn!(
                target: LOG_TARGET,
                name,
                category,
                feature = gated.feature,
                "plugin category is unavailable in this build, the plugin does nothing"
            );
            plugins.insert(
                name,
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
                message: format!("create plugin {name} failed, {err}"),
            });
        },
    }
}

/// Instantiates plugin configurations using an explicit `dry_run` flag and
/// target [`ClusterQuotaRegistry`], returning built plugins alongside uncommitted
/// side effects so live reloads can commit them atomically under lock.
pub fn stage_plugins(
    configs: Vec<(String, PluginConf)>,
    dry_run: bool,
    quota_registry: &Arc<ClusterQuotaRegistry>,
) -> (Plugins, PluginEffects, Vec<Error>) {
    let mut plugins: Plugins = AHashMap::new();
    let mut effects = PluginEffects::default();
    let mut errors: Vec<Error> = vec![];
    let factory = plugin_factory();

    for (name, conf) in configs {
        let category = conf
            .get("category")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        if category.is_empty() {
            errors.push(Error::Invalid {
                category: "".to_string(),
                message: format!("category of {name} can not be empty"),
            });
            continue;
        }
        let ctx = if dry_run {
            PluginBuildCtx::dry_run(name.as_str(), quota_registry.clone())
        } else {
            PluginBuildCtx::live(name.as_str(), quota_registry.clone())
        };
        match factory.build_staged(&conf, ctx) {
            Ok(staged) => {
                let (plugin, staged_effects) = staged.into_parts();
                plugins.insert(name, plugin);
                effects.merge(staged_effects);
            },
            Err(err) => handle_staged_plugin_error(
                name,
                category,
                &conf,
                err,
                &mut plugins,
                &mut errors,
            ),
        }
    }

    (plugins, effects, errors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_core::PluginProvider;
    use pretty_assertions::assert_eq;
    use std::collections::HashMap;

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
        let rt = crate::runtime::ProxyRuntime::ephemeral();
        rt.with_plugin_scope(|| {
            assert_eq!(
                None,
                admin::AdminServe::new(&conf).err().map(|e| e.to_string())
            );
        });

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
        let admin_cfg = PingapConfig::new(
            br#"
[locations.app]
plugins = ["pingap:admin"]
"#,
            false,
        )
        .unwrap();
        assert_eq!(
            Ok(()),
            validate_plugin_references_with_admin(&admin_cfg, true)
                .map_err(|e| e.to_string())
        );
        assert_eq!(
            Err("Plugin location invalid, message: plugin(pingap:admin) of location(app) is not found".to_string()),
            validate_plugin_references_with_admin(&admin_cfg, false)
                .map_err(|e| e.to_string())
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

    #[tokio::test]
    async fn test_ai_gateway_credential_pool_and_token_quota_end_to_end() {
        use pingap_certificate::{DynamicCertificates, TlsCertificate};
        use pingap_location::{Location, LocationProvider, LocationStats};
        use pingap_proxy::{
            AppContext, Server, ServerLocationRoute, ServerLocationsProvider,
            parse_from_conf,
        };
        use pingap_upstream::{Upstream, UpstreamProvider};
        use pingora::apps::ServerApp;
        use pingora::protocols::GetSocketDigest;
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use pingora::proxy::http_proxy;
        use pingora::server::configuration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let seen_auths: Arc<parking_lot::Mutex<Vec<String>>> =
            Arc::new(parking_lot::Mutex::new(Vec::new()));
        let seen_bodies: Arc<parking_lot::Mutex<Vec<String>>> =
            Arc::new(parking_lot::Mutex::new(Vec::new()));
        let seen_auths_srv = seen_auths.clone();
        let seen_bodies_srv = seen_bodies.clone();

        let upstream_listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap().to_string();
        let upstream_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = upstream_listener.accept().await {
                let auths = seen_auths_srv.clone();
                let bodies = seen_bodies_srv.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    let mut expected = None;
                    let mut hdr_end = 0usize;
                    loop {
                        let n = stream.read(&mut tmp).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if expected.is_none()
                            && let Some(pos) =
                                buf.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            hdr_end = pos + 4;
                            let head = String::from_utf8_lossy(&buf[..pos]);
                            let len = head
                                .lines()
                                .find_map(|line| {
                                    let (k, v) = line.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            expected = Some(len);
                        }
                        if let Some(len) = expected
                            && buf.len() >= hdr_end + len
                        {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf[..hdr_end - 4]);
                    let auth = head
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("authorization")
                                .then(|| v.trim().to_string())
                        })
                        .unwrap_or_default();
                    let body =
                        String::from_utf8_lossy(&buf[hdr_end..]).into_owned();
                    auths.lock().push(auth.clone());
                    bodies.lock().push(body);

                    if auth == "Bearer sk-rate-limited" {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 21\r\nConnection: close\r\n\r\n{\"error\":\"rate limit\"}",
                            )
                            .await;
                    } else {
                        let chunks = [
                            "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
                            "data: {\"usage\":{\"prompt_tokens\":30,\"completion_tokens\":20,\"total_tokens\":50}}\n\n",
                            "data: [DONE]\n\n",
                        ];
                        let mut sse = String::from(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                        );
                        for c in chunks {
                            sse.push_str(&format!("{:x}\r\n{c}\r\n", c.len()));
                        }
                        sse.push_str("0\r\n\r\n");
                        let _ = stream.write_all(sse.as_bytes()).await;
                    }
                });
            }
        });

        let toml_conf = format!(
            r#"
[upstreams.openai]
addrs = ["{upstream_addr}"]

[plugins.pool]
category = "credential_pool"
credentials = ["sk-rate-limited 100", "sk-healthy 1"]
cooldown = "30s"

[plugins.quota]
category = "token_quota"
tag = "header"
key = "x-tenant-key"
max = 40
interval = "1m"
headers = true

[locations.chat]
path = "/v1/"
upstream = "openai"
max_retries = 1
plugins = ["quota", "pool"]

[servers.gw]
addr = "127.0.0.1:0"
locations = ["chat"]
"#
        );
        let pingap_conf =
            PingapConfig::new(toml_conf.as_bytes(), false).unwrap();
        let factory = plugin_factory();
        let mut plugins_map = AHashMap::new();
        for (name, pconf) in &pingap_conf.plugins {
            plugins_map.insert(name.clone(), factory.create(pconf).unwrap());
        }
        struct LocalPlugins(AHashMap<String, Arc<dyn Plugin>>);
        impl PluginProvider for LocalPlugins {
            fn get(&self, name: &str) -> Option<Arc<dyn Plugin>> {
                self.0.get(name).cloned()
            }
        }
        struct LocalLocations(Arc<Location>);
        impl LocationProvider for LocalLocations {
            fn get(&self, _name: &str) -> Option<Arc<Location>> {
                Some(self.0.clone())
            }
            fn stats(&self) -> HashMap<String, LocationStats> {
                HashMap::new()
            }
        }
        struct LocalUpstreams(Arc<Upstream>);
        impl UpstreamProvider for LocalUpstreams {
            fn get(&self, _name: &str) -> Option<Arc<Upstream>> {
                Some(self.0.clone())
            }
            fn list(&self) -> Vec<(String, Arc<Upstream>)> {
                vec![("openai".to_string(), self.0.clone())]
            }
        }
        struct LocalRoutes(Arc<ServerLocationRoute>);
        impl ServerLocationsProvider for LocalRoutes {
            fn get(&self, _name: &str) -> Option<Arc<ServerLocationRoute>> {
                Some(self.0.clone())
            }
        }
        struct NoCerts;
        impl pingap_certificate::CertificateProvider for NoCerts {
            fn get(&self, _sni: &str) -> Option<Arc<TlsCertificate>> {
                None
            }
            fn list(&self) -> Arc<DynamicCertificates> {
                Arc::new(AHashMap::new())
            }
            fn store(&self, _data: DynamicCertificates) {}
        }

        let location = Arc::new(
            Location::new("chat", &pingap_conf.locations["chat"]).unwrap(),
        );
        let upstream = Arc::new(
            Upstream::new("openai", &pingap_conf.upstreams["openai"], None)
                .unwrap(),
        );
        let route = Arc::new(ServerLocationRoute::build(
            vec!["chat".to_string()],
            |_| Some(location.clone()),
        ));
        let tmp_cfg = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        let sconf = parse_from_conf(pingap_conf).pop().unwrap();
        let server = Server::new(
            &sconf,
            AppContext {
                logger: None,
                config_manager: Arc::new(
                    pingap_config::new_file_config_manager(
                        &tmp_cfg.path().to_string_lossy(),
                    )
                    .unwrap(),
                ),
                server_locations_provider: Arc::new(LocalRoutes(route)),
                location_provider: Arc::new(LocalLocations(location)),
                upstream_provider: Arc::new(LocalUpstreams(upstream)),
                plugin_provider: Arc::new(LocalPlugins(plugins_map)),
                certificate_provider: Arc::new(NoCerts),
                listeners: pingap_proxy::ListenerRegistry::new(),
            },
        )
        .unwrap();

        let pconf = Arc::new(configuration::ServerConf::default());
        let app = Arc::new(http_proxy(&pconf, server));
        let proxy_listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let proxy_task = tokio::spawn(async move {
            while let Ok((accepted, _)) = proxy_listener.accept().await {
                let app = app.clone();
                let rx = rx.clone();
                tokio::spawn(async move {
                    let mut stream = L4Stream::from(accepted);
                    #[cfg(unix)]
                    {
                        use std::os::unix::io::AsRawFd;
                        let fd = stream.as_raw_fd();
                        stream.set_socket_digest(
                            pingora::protocols::SocketDigest::from_raw_fd(fd),
                        );
                    }
                    let _ = app.process_new(Box::new(stream), &rx).await;
                });
            }
        });

        async fn post_chat(
            addr: std::net::SocketAddr,
            tenant: &str,
            body: &str,
        ) -> String {
            let mut client =
                tokio::net::TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "POST /v1/chat/completions HTTP/1.1\r\nHost: ai.local\r\nx-tenant-key: {tenant}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            client.read_to_end(&mut out).await.unwrap();
            String::from_utf8_lossy(&out).into_owned()
        }

        // 1. Tenant A POST hits 429 on `sk-rate-limited`, replays full POST body
        //    with `sk-healthy`, returns 200 SSE, and debits 50 tokens (> max 40).
        let payload = r#"{"model":"gpt-4o","stream":true}"#;
        let resp1 = post_chat(proxy_addr, "tenant-a", payload).await;
        assert_eq!(true, resp1.starts_with("HTTP/1.1 200 OK"), "{resp1}");
        assert_eq!(true, resp1.contains("total_tokens"), "{resp1}");
        assert_eq!(
            vec![
                "Bearer sk-rate-limited".to_string(),
                "Bearer sk-healthy".to_string()
            ],
            *seen_auths.lock()
        );
        assert_eq!(
            vec![payload.to_string(), payload.to_string()],
            *seen_bodies.lock()
        );

        // 2. Tenant A second POST is blocked pre-flight (50 >= 40) with 429 and
        //    never touches the upstream.
        let resp2 = post_chat(proxy_addr, "tenant-a", payload).await;
        assert_eq!(
            true,
            resp2.starts_with("HTTP/1.1 429 Too Many Requests"),
            "{resp2}"
        );
        assert_eq!(2, seen_auths.lock().len());

        // 3. Tenant B goes straight to `sk-healthy` on Attempt 1 because
        //    `sk-rate-limited` is still in cooldown.
        let resp3 = post_chat(proxy_addr, "tenant-b", payload).await;
        assert_eq!(true, resp3.starts_with("HTTP/1.1 200 OK"), "{resp3}");
        assert_eq!(
            vec![
                "Bearer sk-rate-limited".to_string(),
                "Bearer sk-healthy".to_string(),
                "Bearer sk-healthy".to_string(),
            ],
            *seen_auths.lock()
        );

        proxy_task.abort();
        upstream_task.abort();
    }

    fn minimal_plugin_toml(category: &str, dir: &str) -> &'static str {
        let _ = dir;
        match category {
            "accept_encoding" => "encodings = [\"gzip\"]\n",
            "admin" => {
                "path = \"/admin\"\nauthorizations = [\"dXNlcjpwYXNz\"]\n"
            },
            "auto_ban" => "ban_duration = \"60s\"\nwindow = \"60s\"\n",
            "bandwidth_limit" => "rate = \"1MiB\"\n",
            "basic_auth" => "authorizations = [\"dXNlcjpwYXNz\"]\n",
            "cache" => "",
            "combined_auth" => {
                "[[plugins.probe.authorizations]]\napp_id = \"myapp\"\nsecret = \"mysecret\"\ndeviation = 60\nip_list = [\"127.0.0.1\"]\n"
            },
            "compression" => "gzip_level = 6\n",
            "cors" => "path = \"/\"\n",
            "credential_pool" => {
                "target = \"header\"\nheader = \"authorization\"\nprefix = \"Bearer \"\ncredentials = [\"sk-test\"]\n"
            },
            "csrf" => {
                "token_path = \"/csrf\"\nname = \"csrf\"\nkey = \"0123456789abcdef0123456789abcdef\"\n"
            },
            "directory" => "",
            "error_page" => "json = true\n",
            "forward_auth" => "auth_url = \"http://127.0.0.1:8080/auth\"\n",
            "geo_restriction" => "type = \"allow\"\ncountry_codes = [\"US\"]\n",
            "health" => "path = \"/health\"\n",
            "hmac_auth" => "keys = [\"k1:secret\"]\n",
            "image_optim" => "output_types = \"webp\"\n",
            "ip_restriction" => "type = \"allow\"\nip_list = [\"127.0.0.1\"]\n",
            "ja4_restriction" => {
                "type = \"allow\"\nja4_list = [\"t13d1516h2_8daaf6152771_b186095e22b6\"]\n"
            },
            "jwt" => "header = \"authorization\"\nsecret = \"super-secret\"\n",
            "key_auth" => "header = \"x-api-key\"\nkeys = [\"secret-key\"]\n",
            "limit" => {
                "mode = \"exact\"\nmax = 10\ninterval = \"1m\"\ncluster_sync = true\nsync_interval = \"100ms\"\n"
            },
            "llm_router" => "default_upstream = \"up1\"\n",
            "maintenance" => "enabled = true\n",
            "mirror" => "target = \"http://127.0.0.1:8080\"\n",
            "mock" => "data = \"ok\"\n",
            "oidc" => {
                "issuer = \"https://accounts.example.com\"\nclient_id = \"cid\"\nclient_secret = \"csecret\"\ncookie_secret = \"0123456789abcdef\"\n"
            },
            "ping" => "path = \"/ping\"\n",
            "redirect" => "prefix = \"/old\"\n",
            "referer_restriction" => {
                "type = \"allow\"\nreferer_list = [\"https://example.com\"]\n"
            },
            "request_headers" => "add_headers = [\"X-Test:1\"]\n",
            "request_id" => "algorithm = \"uuid\"\n",
            "response_headers" => "add_headers = [\"X-Test:1\"]\n",
            "stats" => "path = \"/stats\"\n",
            "status_page" => "path = \"/status\"\n",
            "sub_filter" => "filters = [\"sub_filter 'old' 'new' g\"]\n",
            "token_quota" => {
                "max = 100\ninterval = \"1m\"\ncluster_sync = true\nsync_interval = \"100ms\"\n"
            },
            "traffic_splitting" => "upstream = \"up1\"\nweight = 10\n",
            "ua_restriction" => "type = \"allow\"\nua_list = [\"curl\"]\n",
            "uri_block" => "paths = [\"/admin\"]\n",
            other => panic!("missing minimal config template for {other}"),
        }
    }

    fn build_plugin_toml(category: &str, body: &str, dir: &str) -> String {
        if category == "combined_auth" {
            return format!(
                "[plugins.probe]\ncategory = \"combined_auth\"\n{body}"
            );
        }
        let dir_line = if category == "directory" {
            format!("path = {:?}\n", dir)
        } else {
            String::new()
        };
        format!("[plugins.probe]\ncategory = \"{category}\"\n{dir_line}{body}")
    }

    fn parse_plugin_conf(toml_doc: &str) -> PluginConf {
        let doc = pingap_config::PingapTomlConfig::from_toml(toml_doc)
            .unwrap_or_else(|e| panic!("failed parsing:\n{toml_doc}\n{e}"));
        assert_eq!(Vec::<String>::new(), doc.unknown_keys(), "{toml_doc}");
        let cfg = pingap_config::PingapConfig::new(toml_doc.as_bytes(), false)
            .unwrap_or_else(|e| panic!("failed loading:\n{toml_doc}\n{e}"));
        cfg.plugins.get("probe").unwrap().clone()
    }

    fn probe_base_conf(category: &str, field: &str, dir: &str) -> PluginConf {
        let custom_doc = match (category, field) {
            ("credential_pool", "query_param") => Some(
                "[plugins.probe]\ncategory = \"credential_pool\"\ntarget = \"query\"\ncredentials = [\"sk-test\"]\n"
                    .to_string(),
            ),
            ("jwt", "jwks_ttl") => Some(
                "[plugins.probe]\ncategory = \"jwt\"\nheader = \"authorization\"\njwks_url = \"http://127.0.0.1:9/jwks\"\n"
                    .to_string(),
            ),
            _ => None,
        };
        if let Some(doc) = custom_doc {
            return parse_plugin_conf(&doc);
        }
        let toml_doc = build_plugin_toml(
            category,
            minimal_plugin_toml(category, dir),
            dir,
        );
        parse_plugin_conf(&toml_doc)
    }

    fn wrong_value_for(
        field_type: pingap_config::PluginFieldType,
    ) -> toml::Value {
        match field_type {
            pingap_config::PluginFieldType::Bool => toml::Value::Array(vec![]),
            _ => toml::Value::Boolean(true),
        }
    }

    fn is_schema_compiled_in(schema: &pingap_config::PluginSchema) -> bool {
        match schema.feature {
            None => true,
            Some("imageoptim") => cfg!(feature = "imageoptim"),
            Some("geo") => cfg!(feature = "geo"),
            Some(other) => panic!("unexpected feature gate: {other}"),
        }
    }

    fn assert_schema_factory_parity(supported: &[String]) {
        assert_eq!(41, pingap_config::BUILTIN_PLUGIN_SCHEMAS.len());
        for category in supported {
            assert!(
                pingap_config::builtin_plugin_schema(category).is_some(),
                "factory plugin {category:?} missing from BUILTIN_PLUGIN_SCHEMAS"
            );
        }
        for schema in pingap_config::BUILTIN_PLUGIN_SCHEMAS {
            let expected = is_schema_compiled_in(schema);
            assert_eq!(
                expected,
                supported.iter().any(|name| name == schema.category),
                "feature parity mismatch for plugin schema {}",
                schema.category
            );
        }
    }

    fn assert_schema_constructor_and_fields(
        factory: &PluginFactory,
        schema: &pingap_config::PluginSchema,
        rt: &Arc<crate::runtime::ProxyRuntime>,
        dir: &str,
    ) {
        let base_conf = parse_plugin_conf(&build_plugin_toml(
            schema.category,
            minimal_plugin_toml(schema.category, dir),
            dir,
        ));
        let staged = rt.with_plugin_scope(|| {
            factory.build_staged(
                &base_conf,
                pingap_plugin::PluginBuildCtx::dry_run(
                    "probe",
                    rt.cluster_quota_registry().clone(),
                ),
            )
        });
        assert!(
            staged.is_ok(),
            "minimal valid config failed for {}: {:?}",
            schema.category,
            staged.err()
        );

        for field in schema.fields {
            let mut bad_conf =
                probe_base_conf(schema.category, field.name, dir);
            bad_conf.insert(
                field.name.to_string(),
                wrong_value_for(field.field_type),
            );
            let err = rt.with_plugin_scope(|| {
                factory.build_staged(
                    &bad_conf,
                    pingap_plugin::PluginBuildCtx::dry_run(
                        "probe",
                        rt.cluster_quota_registry().clone(),
                    ),
                )
            });
            assert!(
                err.is_err(),
                "expected wrong-type rejection for {}.{}, base={bad_conf:?}",
                schema.category,
                field.name
            );
        }
    }

    #[test]
    fn test_all_41_plugin_schemas_match_factory_and_constructors() {
        let factory = plugin_factory();
        let supported = factory.supported_plugins();
        assert_schema_factory_parity(&supported);

        let dir = tempfile::tempdir().unwrap();
        let dir_str = dir.path().to_string_lossy().to_string();
        let manager =
            Arc::new(pingap_config::new_memory_config_manager("", None));
        let (rt, _) = crate::runtime::ProxyRuntime::new_for_test(manager);

        for schema in pingap_config::BUILTIN_PLUGIN_SCHEMAS {
            if !is_schema_compiled_in(schema) {
                continue;
            }
            assert_schema_constructor_and_fields(
                factory, schema, &rt, &dir_str,
            );
        }

        // Also validate nested TableList column wrong-type rejection on `combined_auth`.
        let nested_bad = parse_plugin_conf(
            "[plugins.probe]\ncategory = \"combined_auth\"\n[[plugins.probe.authorizations]]\napp_id = \"myapp\"\nsecret = \"mysecret\"\ndeviation = 60\nip_list = true\n",
        );
        let res = rt.with_plugin_scope(|| {
            factory.build_staged(
                &nested_bad,
                pingap_plugin::PluginBuildCtx::dry_run(
                    "probe",
                    rt.cluster_quota_registry().clone(),
                ),
            )
        });
        assert!(
            res.is_err(),
            "expected nested combined_auth TableList error"
        );
    }

    #[test]
    fn test_validate_plugin_names_for_sync_allows_admin_and_references() {
        let mut config = PingapConfig::default();
        config.locations.insert(
            "admin_route".to_string(),
            pingap_config::LocationConf {
                plugins: Some(vec![
                    ADMIN_SERVER_PLUGIN.to_string(),
                    "$ENV:SYNC_EDGE_PLUGIN".to_string(),
                    "$FILE:/etc/pingap/plugin_name".to_string(),
                ]),
                ..Default::default()
            },
        );
        // Without `--admin` registered, `validate_plugin_names` rejects `pingap:admin`.
        assert!(validate_plugin_names(&config).is_err());
        // Sync check allows both `pingap:admin` and `$ENV:`/`$FILE:` references.
        validate_plugin_names_for_sync(&config).unwrap();

        // Unknown literal plugin names are still rejected.
        config.locations.insert(
            "bad".to_string(),
            pingap_config::LocationConf {
                plugins: Some(vec!["does_not_exist".to_string()]),
                ..Default::default()
            },
        );
        assert!(validate_plugin_names_for_sync(&config).is_err());
    }
}
