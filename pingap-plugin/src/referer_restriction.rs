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

use super::{
    DryRun, Error, RestrictionCategory, get_hash_key,
    get_restriction_category_conf, get_str_conf, get_str_slice_conf,
};
use async_trait::async_trait;
use bytes::Bytes;
use http::StatusCode;
use pingap_config::PluginConf;
use pingap_core::{Ctx, HttpResponse, Plugin, PluginStep, RequestPluginResult};
use pingora::proxy::Session;
use std::borrow::Cow;
use tracing::debug;

type Result<T, E = Error> = std::result::Result<T, E>;

/// A plugin that controls access to resources based on the HTTP Referer header
///
/// This plugin allows implementing referer-based access control by either allowing or denying
/// requests based on their Referer header. It supports both exact domain matches and wildcard
/// prefix matching (e.g., "*.example.com").
///
/// # Configuration
/// The plugin accepts the following configuration parameters:
/// - `referer_list`: List of referer domains to match against
/// - `type`: Either "allow" or "deny" to specify the restriction type
/// - `message`: Custom message for forbidden responses (optional)
///
/// # Examples
/// ```toml
/// referer_list = [
///     "github.com",      # Exact match
///     "*.example.com",   # Wildcard prefix match
/// ]
/// type = "deny"          # Deny requests from these referrers
/// message = "Access denied by referrer policy"
/// ```
pub struct RefererRestriction {
    /// The step at which this plugin should execute (should be "request")
    plugin_step: PluginStep,
    /// List of exact domain matches (e.g., "github.com")
    referer_list: Vec<String>,
    /// List of wildcard domain suffixes (e.g., ".example.com" from "*.example.com")
    prefix_referer_list: Vec<String>,
    /// The type of restriction: whitelist or blacklist
    restriction_category: RestrictionCategory,
    /// The HTTP response to return when access is forbidden
    forbidden_resp: HttpResponse,
    /// Requests are let through and the refusal is only logged.
    dry_run: DryRun,
    /// Unique identifier for this plugin instance
    hash_value: String,
}

impl TryFrom<&PluginConf> for RefererRestriction {
    type Error = Error;
    /// Attempts to create a RefererRestriction instance from plugin configuration
    ///
    /// # Arguments
    /// * `value` - The plugin configuration containing referer rules
    ///
    /// # Returns
    /// * `Result<Self>` - A configured RefererRestriction instance
    ///
    /// # Errors
    /// Returns an error if:
    /// - The plugin step is not set to "request"
    /// - Required configuration fields are missing
    fn try_from(value: &PluginConf) -> Result<Self> {
        let hash_value = get_hash_key(value);
        let mut referer_list = vec![];
        let mut prefix_referer_list = vec![];
        for item in get_str_slice_conf(value, "referer_list").iter() {
            // Host names are case-insensitive and the URL parser hands
            // them back lowercased, so an entry written as `GitHub.com`
            // used to match nothing.
            let item = item.trim().to_ascii_lowercase();
            if let Some(suffix) = item.strip_prefix('*') {
                prefix_referer_list.push(suffix.to_string());
            } else {
                referer_list.push(item);
            }
        }

        let mut message = get_str_conf(value, "message");
        if message.is_empty() {
            message = "Request is forbidden".to_string();
        }
        let params = Self {
            hash_value,
            plugin_step: PluginStep::Request,
            prefix_referer_list,
            referer_list,
            restriction_category: get_restriction_category_conf(
                value,
                "referer_restriction",
            )?,
            forbidden_resp: HttpResponse {
                status: StatusCode::FORBIDDEN,
                body: Bytes::from(message),
                ..Default::default()
            },
            dry_run: DryRun::new(value),
        };

        Ok(params)
    }
}

impl RefererRestriction {
    /// Creates a new RefererRestriction plugin instance from the provided configuration
    ///
    /// # Arguments
    /// * `params` - Plugin configuration containing:
    ///   - `referer_list`: List of domains to match against
    ///   - `type`: "allow" or "deny" to specify restriction behavior
    ///   - `message`: Optional custom forbidden message
    ///
    /// # Returns
    /// * `Result<Self>` - New RefererRestriction instance or error if configuration is invalid
    ///
    /// # Example Configuration
    /// ```toml
    /// referer_list = ["github.com", "*.example.com"]
    /// type = "deny"
    /// message = "Access denied"
    /// ```
    pub fn new(params: &PluginConf) -> Result<Self> {
        debug!(
            params = pingap_config::masked_toml(params),
            "new referer restriction plugin"
        );
        Self::try_from(params)
    }
}

#[async_trait]
impl Plugin for RefererRestriction {
    #[inline]
    /// Returns a unique hash key for this plugin instance
    ///
    /// This is used for plugin caching and identification purposes
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_value)
    }

    /// Handles incoming HTTP requests by checking the Referer header against allowed/denied lists
    ///
    /// This function implements the core referer restriction logic:
    /// 1. Extracts the Referer header from the request
    /// 2. Parses the referer URL to get the host
    /// 3. Checks the host against both exact matches and wildcard prefix matches
    /// 4. Allows or denies the request based on the restriction type ("allow" or "deny")
    ///
    /// # Arguments
    /// * `step` - Current plugin execution step (must match plugin_step)
    /// * `session` - HTTP session containing request details and headers
    /// * `_ctx` - Ctx context (unused in this plugin)
    ///
    /// # Returns
    /// * `pingora::Result<Option<HttpResponse>>` - Returns:
    ///   - `Some(HttpResponse)` with 403 Forbidden if request is blocked
    ///   - `None` if request is allowed to proceed
    ///   - Error if request processing fails
    #[inline]
    async fn handle_request(
        &self,
        step: PluginStep,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        if step != self.plugin_step {
            return Ok(RequestPluginResult::Skipped);
        }
        // The referer's host, matched in place: no copy of the header, and
        // none of the host.
        let found = session
            .get_header(http::header::REFERER)
            .and_then(|value| value.to_str().ok())
            .and_then(|referer| url::Url::parse(referer).ok())
            .is_some_and(|referer| {
                referer.host_str().is_some_and(|host| {
                    self.referer_list.iter().any(|item| item == host)
                        || self
                            .prefix_referer_list
                            .iter()
                            .any(|item| host.ends_with(item.as_str()))
                })
            });
        if !self.restriction_category.allows(found) {
            let session: &Session = session;
            return Ok(self.dry_run.refuse(
                "referer_restriction",
                session,
                ctx,
                self.forbidden_resp.clone(),
                |_| {
                    session
                        .get_header(http::header::REFERER)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                        .to_string()
                },
            ));
        }
        Ok(RequestPluginResult::Continue)
    }
}

register_plugin!("referer_restriction", RefererRestriction);

#[cfg(test)]
mod tests {
    use super::*;
    use http::StatusCode;
    use pingap_config::PluginConf;
    use pingap_core::{ConnectionInfo, Ctx, PluginStep};
    use pingora::proxy::Session;
    use pretty_assertions::assert_eq;
    use tokio_test::io::Builder;

    #[test]
    fn test_referer_restriction_params() {
        let params = RefererRestriction::try_from(
            &toml::from_str::<PluginConf>(
                r###"
referer_list = [
    "github.com",
    "*.bing.cn",
]
type = "deny"
"###,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!("request", params.plugin_step.to_string());
        assert_eq!(".bing.cn", params.prefix_referer_list.join(","));
        assert_eq!("github.com", params.referer_list.join(","));

        // Entries are lowercased, since hosts compare case-insensitively.
        let params = RefererRestriction::try_from(
            &toml::from_str::<PluginConf>(
                "referer_list = [\"GitHub.com\", \"*.Bing.CN \"]\ntype = \"deny\"",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(".bing.cn", params.prefix_referer_list.join(","));
        assert_eq!("github.com", params.referer_list.join(","));
    }

    #[tokio::test]
    async fn test_referer_restriction() {
        let deny = RefererRestriction::new(
            &toml::from_str::<PluginConf>(
                r###"
referer_list = [
    "github.com",
    "*.bing.cn",
]
type = "deny"
    "###,
            )
            .unwrap(),
        )
        .unwrap();

        let headers = ["Referer: https://google.com/"].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let result = deny
            .handle_request(
                PluginStep::Request,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        assert_eq!(true, result == RequestPluginResult::Continue);

        let headers = ["Referer: https://github.com/"].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let result = deny
            .handle_request(
                PluginStep::Request,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        let RequestPluginResult::Respond(resp) = result else {
            panic!("result is not Respond");
        };
        assert_eq!(StatusCode::FORBIDDEN, resp.status);

        let headers = ["Referer: https://test.bing.cn/"].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let result = deny
            .handle_request(
                PluginStep::Request,
                &mut session,
                &mut Ctx {
                    conn: ConnectionInfo {
                        client_ip: Some("1.1.1.2".to_string()),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let RequestPluginResult::Respond(resp) = result else {
            panic!("result is not Respond");
        };
        assert_eq!(StatusCode::FORBIDDEN, resp.status);
    }

    #[tokio::test]
    async fn test_referer_restriction_allow_dry_run_and_step() {
        let allow = RefererRestriction::new(
            &toml::from_str::<PluginConf>(
                r#"
referer_list = ["allowed.example", "*.sub.example"]
type = "allow"
message = "blocked"
"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(false, allow.config_key().is_empty());

        async fn run(
            plugin: &RefererRestriction,
            step: PluginStep,
            req: &str,
        ) -> (RequestPluginResult, Ctx) {
            let mock_io = Builder::new().read(req.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            let res = plugin
                .handle_request(step, &mut session, &mut ctx)
                .await
                .unwrap();
            (res, ctx)
        }

        // Wrong step -> Skipped.
        assert_eq!(
            RequestPluginResult::Skipped,
            run(&allow, PluginStep::ProxyUpstream, "GET / HTTP/1.1\r\n\r\n")
                .await
                .0
        );
        // Matching suffix referer -> Continue.
        assert_eq!(
            RequestPluginResult::Continue,
            run(
                &allow,
                PluginStep::Request,
                "GET / HTTP/1.1\r\nReferer: https://app.sub.example/p\r\n\r\n",
            )
            .await
            .0
        );
        // Missing or unparsable referer in allow mode -> 403 custom message.
        for req in [
            "GET / HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1\r\nReferer: not a url\r\n\r\n",
        ] {
            let (res, _) = run(&allow, PluginStep::Request, req).await;
            let RequestPluginResult::Respond(resp) = res else {
                panic!("expected 403 for {req}");
            };
            assert_eq!(StatusCode::FORBIDDEN, resp.status);
            assert_eq!(Bytes::from_static(b"blocked"), resp.body);
        }

        // Dry-run allows denied request through and leaves a note on Ctx.
        let dry = RefererRestriction::new(
            &toml::from_str::<PluginConf>(
                "referer_list = [\"allowed.example\"]\ntype = \"allow\"\ndry_run = true",
            )
            .unwrap(),
        )
        .unwrap();
        let (res, _) =
            run(&dry, PluginStep::Request, "GET / HTTP/1.1\r\n\r\n").await;
        assert_eq!(RequestPluginResult::Continue, res);
    }
}
