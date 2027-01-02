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

use super::{get_bool_conf, get_hash_key, get_int_conf, get_str_conf};
use crate::runtime::{ProxyRuntime, RuntimeCapabilities};
use async_trait::async_trait;
use auth::{ApiToken, parse_accounts, parse_tokens};
use pingap_config::{ConfigManager, PluginConf};
use pingap_core::{Ctx, Plugin, PluginStep, RequestPluginResult, TtlLruLimit};
use pingap_plugin::{Error, get_plugin_factory};
use pingap_util::parse_duration;
use pingora::proxy::Session;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::sync::{Arc, Weak};
use std::time::Duration;
use substring::Substring;
use tracing::{debug, warn};

mod assets;
mod auth;
mod configs_api;
mod debug_api;
mod ops_api;
mod router;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests_auth;
#[cfg(test)]
mod tests_configs;
#[cfg(test)]
mod tests_ops;
#[cfg(test)]
mod tests_snapshots;

pub(super) use auth::Identity;
pub(super) use debug_api::recent_events_from_params;
pub(super) use ops_api::{
    admin_traffic_snapshot, certificates_json, convert_config_from_bytes,
    upstreams_status_json,
};
pub(super) use router::{
    audit, config_error_response, get_request_body, handle_request_admin,
    is_dry_run_query, query_param, security_headers,
};

#[cfg(test)]
pub(super) mod tests {
    pub(in crate::plugin) use super::test_support::call_with_headers;
}

type Result<T> = std::result::Result<T, Error>;

static LOG_TARGET: &str = "main::admin";

#[derive(Serialize, Deserialize)]
pub(super) struct ErrorResponse {
    pub(super) message: String,
}

pub struct AdminServe {
    pub path: String,
    pub authorizations: Vec<(String, String)>,
    /// Accounts that may look and not change: `readonly_authorizations`.
    readonly_authorizations: Vec<(String, String)>,
    /// Tokens for what is not a person at the login page: `tokens` and
    /// `readonly_tokens`.
    tokens: Vec<ApiToken>,
    pub plugin_step: PluginStep,
    pub(super) manager: Arc<ConfigManager>,
    pub(crate) runtime: Weak<ProxyRuntime>,
    #[cfg(test)]
    pub(crate) test_runtime: Option<Arc<ProxyRuntime>>,
    max_age: Duration,
    hash_value: String,
    ip_fail_limit: TtlLruLimit,
    pub(super) enable_mcp: bool,
    totp_secret: Option<Vec<u8>>,
}

impl AdminServe {
    pub fn new(params: &PluginConf) -> Result<Self> {
        debug!(target: LOG_TARGET, params = pingap_config::masked_toml(params), "new admin server plugin");
        let serve = AdminServe::try_from(params)?;

        Ok(serve)
    }

    pub(crate) fn runtime(&self) -> Option<Arc<ProxyRuntime>> {
        #[cfg(test)]
        if let Some(rt) = &self.test_runtime {
            return Some(rt.clone());
        }
        self.runtime.upgrade().or_else(|| {
            ProxyRuntime::try_process_default()
                .filter(|rt| Arc::ptr_eq(rt.config_manager(), &self.manager))
        })
    }

    pub(crate) fn capabilities(&self) -> RuntimeCapabilities {
        self.runtime()
            .map(|rt| rt.capabilities())
            .unwrap_or_default()
    }
}

impl TryFrom<&PluginConf> for AdminServe {
    type Error = Error;
    fn try_from(value: &PluginConf) -> Result<Self> {
        let hash_value = get_hash_key(value);
        let authorizations = parse_accounts(value, "authorizations")?;
        let readonly_authorizations =
            parse_accounts(value, "readonly_authorizations")?;
        let mut tokens = parse_tokens(value, "tokens", false)?;
        tokens.extend(parse_tokens(value, "readonly_tokens", true)?);
        // A user that may write by one list and not by the other is
        // neither. Twice in one list is as it has always been taken: two
        // passwords for one account, while one of them is being replaced.
        if let Some((user, _)) =
            readonly_authorizations.iter().find(|(user, _)| {
                authorizations.iter().any(|(writer, _)| writer == user)
            })
        {
            return Err(Error::Invalid {
                category: "admin".to_string(),
                message: format!(
                    "user {user} is in authorizations and in readonly_authorizations"
                ),
            });
        }
        // The name of a token is what the audit log has of it.
        let mut names: Vec<&str> =
            tokens.iter().map(|token| token.name.as_str()).collect();
        names.sort_unstable();
        if let Some(pair) = names.windows(2).find(|pair| pair[0] == pair[1]) {
            return Err(Error::Invalid {
                category: "admin".to_string(),
                message: format!("token {} is there more than once", pair[0]),
            });
        }
        // Who may only look is told from who may not get in at all by a
        // login: with no account that may write, nobody could change
        // anything, and an admin of that kind is a slip.
        if authorizations.is_empty()
            && tokens.iter().all(|token| token.read_only)
            && (!readonly_authorizations.is_empty() || !tokens.is_empty())
        {
            return Err(Error::Invalid {
                category: "admin".to_string(),
                message: "there are read-only accounts or tokens and none that may write: add one to authorizations or tokens".to_string(),
            });
        }
        let mut ip_fail_limit = get_int_conf(value, "ip_fail_limit");
        if ip_fail_limit <= 0 {
            ip_fail_limit = 10;
        }
        let max_age_value = &get_str_conf(value, "max_age");
        let mut max_age = Duration::from_secs(2 * 24 * 3600);
        if !max_age_value.is_empty() {
            max_age = parse_duration(max_age_value).map_err(|e| {
                Error::ParseDuration {
                    category: "admin".to_string(),
                    source: e,
                }
            })?;
        }
        let mut path = get_str_conf(value, "path");
        if path.len() > 1 && path.ends_with("/") {
            path = path.substring(0, path.len() - 1).to_string();
        }

        let enable_mcp = get_bool_conf(value, "enable_mcp");
        let raw_totp_secret = match value.get("totp_secret") {
            None => String::new(),
            Some(toml::Value::String(val)) => val.clone(),
            Some(_) => {
                return Err(Error::Invalid {
                    category: "admin".to_string(),
                    message: "totp_secret must be a base32 string".to_string(),
                });
            },
        };
        let env_totp_secret = std::env::var("PINGAP_ADMIN_TOTP_SECRET").ok();
        let totp_secret = super::admin_security::resolve_totp_secret(
            &raw_totp_secret,
            env_totp_secret.as_deref(),
        )
        .map_err(|message| Error::Invalid {
            category: "admin".to_string(),
            message,
        })?;

        let runtime = ProxyRuntime::resolve_for_plugin().ok_or_else(|| {
            Error::Invalid {
                category: "config_manager".to_string(),
                message: "proxy runtime is not initialized".to_string(),
            }
        })?;
        let params = AdminServe {
            hash_value,
            max_age,
            plugin_step: PluginStep::Request,
            path,
            ip_fail_limit: TtlLruLimit::new_compact(
                512,
                Duration::from_secs(5 * 60),
                ip_fail_limit as usize,
            ),
            manager: runtime.config_manager().clone(),
            runtime: Arc::downgrade(&runtime),
            #[cfg(test)]
            test_runtime: None,
            authorizations,
            readonly_authorizations,
            tokens,
            enable_mcp,
            totp_secret,
        };

        Ok(params)
    }
}

#[async_trait]
impl Plugin for AdminServe {
    #[inline]
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_value)
    }
    async fn handle_request(
        &self,
        step: PluginStep,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        if self.plugin_step != step {
            return Ok(RequestPluginResult::Skipped);
        }
        if !session.req_header().uri.path().starts_with(&self.path) {
            return Ok(RequestPluginResult::Skipped);
        }
        let resp = handle_request_admin(self, session, ctx).await?;
        if let Some(mut resp) = resp {
            ctx.state.admin = true;
            if resp.status.as_u16() < 900 {
                resp.headers
                    .get_or_insert_default()
                    .extend(security_headers());
            }
            return Ok(RequestPluginResult::Respond(resp));
        }
        Ok(RequestPluginResult::Continue)
    }
}

/// Puts the `admin` plugin into the plugin factory: see
/// [`super::plugin_factory`].
pub(super) fn register() {
    debug_assert!(
        pingap_config::builtin_plugin_schema("admin").is_some(),
        "missing static plugin schema for admin"
    );
    if let Err(err) = get_plugin_factory()
        .register("admin", |params| Ok(Arc::new(AdminServe::new(params)?)))
    {
        warn!(target: LOG_TARGET, error = %err, "register builtin plugin fail");
    }
}
