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
    Error, get_bool_conf, get_hash_key, get_int_conf, get_step_conf_in,
    get_str_conf, get_str_slice_conf,
};
use ahash::AHashMap;
use async_trait::async_trait;
use bytes::Bytes;
use http::HeaderValue;
use http::header::HeaderName;
use pingap_config::{PluginCategory, PluginConf};
use pingap_core::{
    Ctx, MAX_BUFFERED_REQUEST_BODY, Plugin, PluginStep, RequestPluginResult,
    UpstreamAttemptHook, read_buffered_request_body,
};
use pingora::http::RequestHeader;
use pingora::proxy::Session;
use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::Arc;
use tracing::debug;

type Result<T, E = Error> = std::result::Result<T, E>;

const KNOWN_KEYS: [&str; 9] = [
    "category",
    "step",
    "remark",
    "model_header",
    "path_model",
    "rules",
    "fallback_models",
    "default_upstream",
    "max_body_bytes",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum ModelPattern {
    Wildcard,
    Prefix(String),
    Exact(String),
}

impl ModelPattern {
    fn matches(&self, model: &str) -> bool {
        match self {
            Self::Wildcard => true,
            Self::Prefix(prefix) => model.starts_with(prefix.as_str()),
            Self::Exact(exact) => model == exact,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RoutingRule {
    pattern: ModelPattern,
    upstream: Arc<str>,
    rewrite_model: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModelSource {
    Header,
    Path,
    Body,
}

/// Routes requests across LLM upstreams based on model name and optionally
/// rewrites virtual model aliases for primary and fallback attempts.
pub struct LlmRouter {
    plugin_step: PluginStep,
    model_header: Option<HeaderName>,
    path_model: bool,
    rules: Vec<RoutingRule>,
    fallback_models: Arc<AHashMap<Arc<str>, String>>,
    default_upstream: Option<Arc<str>>,
    max_body_bytes: usize,
    hash_value: String,
}

struct LlmRouterAttemptHook {
    fallback_models: Arc<AHashMap<Arc<str>, String>>,
    primary_model: Option<String>,
    model_header: Option<(HeaderName, String)>,
    rewrite_path_model: Option<String>,
    original_body: Option<Bytes>,
}

fn invalid_error(message: impl Into<String>) -> Error {
    Error::Invalid {
        category: PluginCategory::LlmRouter.to_string(),
        message: message.into(),
    }
}

fn parse_pattern(pattern: &str) -> Result<ModelPattern> {
    if pattern == "*" {
        return Ok(ModelPattern::Wildcard);
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        if prefix.is_empty() {
            return Ok(ModelPattern::Wildcard);
        }
        if prefix.contains('*') {
            return Err(invalid_error(format!(
                "invalid llm_router pattern({pattern}): only trailing '*' wildcard is supported"
            )));
        }
        return Ok(ModelPattern::Prefix(prefix.to_string()));
    }
    if pattern.contains('*') {
        return Err(invalid_error(format!(
            "invalid llm_router pattern({pattern}): only trailing '*' wildcard is supported"
        )));
    }
    Ok(ModelPattern::Exact(pattern.to_string()))
}

fn parse_rule(raw: &str) -> Result<RoutingRule> {
    let trimmed = raw.trim();
    let Some((lhs, rhs)) = trimmed.split_once("->") else {
        return Err(invalid_error(format!(
            "invalid llm_router rule({raw}): expect '<pattern> -> <upstream>[ = <rewrite_model>]'"
        )));
    };
    let pattern_str = lhs.trim();
    if pattern_str.is_empty() {
        return Err(invalid_error(format!(
            "invalid llm_router rule({raw}): model pattern must not be empty"
        )));
    }
    let pattern = parse_pattern(pattern_str)?;
    let rhs = rhs.trim();
    let (upstream_str, rewrite_model) = match rhs.split_once('=') {
        Some((up, model)) => {
            let up = up.trim();
            let model = model.trim();
            if model.is_empty() {
                return Err(invalid_error(format!(
                    "invalid llm_router rule({raw}): rewrite model must not be empty"
                )));
            }
            (up, Some(model.to_string()))
        },
        None => (rhs, None),
    };
    if upstream_str.is_empty() {
        return Err(invalid_error(format!(
            "invalid llm_router rule({raw}): target upstream must not be empty"
        )));
    }
    Ok(RoutingRule {
        pattern,
        upstream: Arc::from(upstream_str),
        rewrite_model,
    })
}

fn parse_fallback_model(raw: &str) -> Result<(Arc<str>, String)> {
    let trimmed = raw.trim();
    let Some((up, model)) = trimmed.split_once('=') else {
        return Err(invalid_error(format!(
            "invalid fallback_models entry({raw}): expect '<upstream> = <target_model>'"
        )));
    };
    let upstream = up.trim();
    let model = model.trim();
    if upstream.is_empty() || model.is_empty() {
        return Err(invalid_error(format!(
            "invalid fallback_models entry({raw}): expect '<upstream> = <target_model>'"
        )));
    }
    Ok((Arc::from(upstream), model.to_string()))
}

fn extract_gemini_path_model(path: &str) -> Option<&str> {
    let prefix_idx = path.rfind("/models/")?;
    let rest = &path[prefix_idx + "/models/".len()..];
    if rest.contains('/') {
        return None;
    }
    let (model, action) = rest.split_once(':')?;
    let model = model.trim();
    let action = action.trim();
    if model.is_empty() || action.is_empty() {
        return None;
    }
    Some(model)
}

fn rewrite_gemini_path_uri(
    uri: &http::Uri,
    target_model: &str,
) -> Option<http::Uri> {
    let path = uri.path();
    let prefix_idx = path.rfind("/models/")?;
    let split_at = prefix_idx + "/models/".len();
    let rest = &path[split_at..];
    if rest.contains('/') {
        return None;
    }
    let (old_model, action) = rest.split_once(':')?;
    if old_model == target_model || old_model.is_empty() || action.is_empty() {
        return None;
    }
    let prefix = &path[..split_at];
    let path_and_query = match uri.query() {
        Some(query) => format!("{prefix}{target_model}:{action}?{query}"),
        None => format!("{prefix}{target_model}:{action}"),
    };
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = path_and_query.parse().ok();
    parts.path_and_query.as_ref()?;
    http::Uri::from_parts(parts).ok()
}

fn extract_json_model(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let model = value.as_object()?.get("model")?.as_str()?.trim();
    if model.is_empty() {
        return None;
    }
    Some(model.to_string())
}

fn rewrite_json_model(body: &[u8], target_model: &str) -> Option<Bytes> {
    let mut value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let obj = value.as_object_mut()?;
    let existing = obj.get("model")?;
    if existing.as_str() == Some(target_model) {
        return None;
    }
    obj.insert(
        "model".to_string(),
        serde_json::Value::String(target_model.to_string()),
    );
    serde_json::to_vec(&value).ok().map(Bytes::from)
}

/// Returns keys configured on `llm_router` that are ignored by the plugin.
pub(crate) fn unread_keys(value: &PluginConf) -> Vec<String> {
    let known: HashSet<&str> = KNOWN_KEYS.into_iter().collect();
    let mut found: Vec<String> = value
        .keys()
        .filter(|k| !known.contains(k.as_str()))
        .map(|k| format!("unknown key \"{k}\""))
        .collect();
    found.sort();
    found
}

impl TryFrom<&PluginConf> for LlmRouter {
    type Error = Error;
    fn try_from(value: &PluginConf) -> Result<Self> {
        let hash_value = get_hash_key(value);
        let category = PluginCategory::LlmRouter.to_string();
        let step = get_step_conf_in(
            value,
            &category,
            PluginStep::Request,
            &[PluginStep::Request, PluginStep::ProxyUpstream],
        )?;

        let header_raw = get_str_conf(value, "model_header");
        let model_header = match header_raw.trim() {
            "" => None,
            name => {
                let header =
                    HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                        invalid_error(format!("invalid model_header({name})"))
                    })?;
                Some(header)
            },
        };

        let path_model = if value.contains_key("path_model") {
            get_bool_conf(value, "path_model")
        } else {
            true
        };

        let mut rules = Vec::new();
        for raw in get_str_slice_conf(value, "rules") {
            rules.push(parse_rule(&raw)?);
        }

        let mut fallback_models = AHashMap::new();
        for raw in get_str_slice_conf(value, "fallback_models") {
            let (upstream, model) = parse_fallback_model(&raw)?;
            if fallback_models.contains_key(upstream.as_ref()) {
                return Err(invalid_error(format!(
                    "duplicate fallback_models entry for upstream({upstream})"
                )));
            }
            fallback_models.insert(upstream, model);
        }

        let default_raw = get_str_conf(value, "default_upstream");
        let default_trimmed = default_raw.trim();
        let default_upstream =
            (!default_trimmed.is_empty()).then(|| Arc::from(default_trimmed));

        let max_body_bytes = if value.contains_key("max_body_bytes") {
            let configured = get_int_conf(value, "max_body_bytes");
            if configured < 0 {
                return Err(invalid_error(
                    "max_body_bytes must not be negative",
                ));
            }
            (configured as usize).min(MAX_BUFFERED_REQUEST_BODY)
        } else {
            MAX_BUFFERED_REQUEST_BODY
        };

        Ok(Self {
            plugin_step: step,
            model_header,
            path_model,
            rules,
            fallback_models: Arc::new(fallback_models),
            default_upstream,
            max_body_bytes,
            hash_value,
        })
    }
}

impl LlmRouter {
    /// Creates a new `LlmRouter` plugin instance from plugin configuration.
    pub fn new(params: &PluginConf) -> Result<Self> {
        debug!(
            params = pingap_config::masked_toml(params),
            "new llm router plugin"
        );
        Self::try_from(params)
    }

    fn match_rule(&self, model: &str) -> Option<&RoutingRule> {
        self.rules.iter().find(|rule| rule.pattern.matches(model))
    }

    fn extract_header_or_path(
        &self,
        session: &Session,
    ) -> Option<(String, ModelSource)> {
        if let Some(ref hdr) = self.model_header
            && let Some(val) = session
                .req_header()
                .headers
                .get(hdr)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|v| !v.is_empty())
        {
            return Some((val.to_string(), ModelSource::Header));
        }
        if self.path_model
            && let Some(model) =
                extract_gemini_path_model(session.req_header().uri.path())
        {
            return Some((model.to_string(), ModelSource::Path));
        }
        None
    }

    async fn read_body_candidate(
        &self,
        session: &mut Session,
        ctx: &Ctx,
    ) -> pingora::Result<Option<Bytes>> {
        if self.max_body_bytes == 0 || !crate::is_json_post_request(session) {
            return Ok(None);
        }
        if let Some(existing) = ctx.request_body_override() {
            return Ok(Some(existing.clone()));
        }
        read_buffered_request_body(session, self.max_body_bytes).await
    }
}

impl UpstreamAttemptHook for LlmRouterAttemptHook {
    fn prepare_upstream_request(
        &mut self,
        upstream_name: &str,
        upstream_request: &mut RequestHeader,
    ) -> pingora::Result<()> {
        let target = self
            .fallback_models
            .get(upstream_name)
            .map(String::as_str)
            .or(self.primary_model.as_deref());
        if let Some(ref orig_model) = self.rewrite_path_model {
            let desired = target.unwrap_or(orig_model.as_str());
            if let Some(next_uri) =
                rewrite_gemini_path_uri(&upstream_request.uri, desired)
            {
                upstream_request.set_uri(next_uri);
            }
        }
        if let Some((ref hdr, ref orig_val)) = self.model_header {
            let value = target.unwrap_or(orig_val.as_str());
            if let Ok(hv) = HeaderValue::from_str(value) {
                let _ = upstream_request.insert_header(hdr.clone(), hv);
            }
        }
        Ok(())
    }

    fn prepare_upstream_body(
        &mut self,
        upstream_name: &str,
        current_body: Option<&[u8]>,
    ) -> Option<Bytes> {
        let target = self.fallback_models.get(upstream_name)?;
        let source = current_body.or(self.original_body.as_deref())?;
        rewrite_json_model(source, target)
    }
}

#[async_trait]
impl Plugin for LlmRouter {
    #[inline]
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_value)
    }

    #[inline]
    fn step(&self) -> PluginStep {
        self.plugin_step
    }

    async fn handle_request(
        &self,
        step: PluginStep,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        if step != self.plugin_step {
            return Ok(RequestPluginResult::Skipped);
        }

        let mut body_bytes = None;
        let extracted = match self.extract_header_or_path(session) {
            Some(found) => Some(found),
            None => {
                body_bytes = self.read_body_candidate(session, ctx).await?;
                body_bytes
                    .as_deref()
                    .and_then(extract_json_model)
                    .map(|model| (model, ModelSource::Body))
            },
        };

        let mut rewrite_model: Option<String> = None;
        let mut source_kind = None;
        let mut header_orig: Option<(HeaderName, String)> = None;
        let mut path_orig_model: Option<String> = None;
        if let Some((model, source)) = extracted {
            ctx.features.get_or_insert_default().llm_model =
                Some(Arc::from(model.as_str()));
            source_kind = Some(source);
            if source == ModelSource::Header
                && let Some(ref hdr) = self.model_header
            {
                header_orig = Some((hdr.clone(), model.clone()));
            } else if source == ModelSource::Path {
                path_orig_model = Some(model.clone());
            }
            if let Some(rule) = self.match_rule(&model) {
                ctx.upstream.name = Arc::clone(&rule.upstream);
                rewrite_model = rule.rewrite_model.clone();
            } else if let Some(ref default_upstream) = self.default_upstream {
                ctx.upstream.name = Arc::clone(default_upstream);
            }
        } else if let Some(ref default_upstream) = self.default_upstream {
            ctx.upstream.name = Arc::clone(default_upstream);
        }

        let needs_body_for_header = source_kind == Some(ModelSource::Header)
            && body_bytes.is_none()
            && (rewrite_model.is_some() || !self.fallback_models.is_empty());
        if needs_body_for_header {
            body_bytes = self.read_body_candidate(session, ctx).await?;
        }

        if let Some(ref target) = rewrite_model
            && let Some(ref body) = body_bytes
            && let Some(updated) = rewrite_json_model(body, target)
        {
            ctx.set_request_body_override(updated);
        }

        let needs_header_or_path_hook = rewrite_model.is_some()
            && matches!(
                source_kind,
                Some(ModelSource::Header | ModelSource::Path)
            );
        if needs_header_or_path_hook || !self.fallback_models.is_empty() {
            let rewrite_path_model = path_orig_model
                .filter(|_| source_kind == Some(ModelSource::Path));
            let original_body =
                body_bytes.filter(|_| ctx.request_body_override().is_none());
            ctx.push_upstream_attempt_hook(Box::new(LlmRouterAttemptHook {
                fallback_models: Arc::clone(&self.fallback_models),
                primary_model: rewrite_model,
                model_header: header_orig,
                rewrite_path_model,
                original_body,
            }));
        }

        Ok(RequestPluginResult::Continue)
    }
}

register_plugin!("llm_router", LlmRouter);

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use tokio_test::io::Builder;

    fn parse_conf(toml_str: &str) -> PluginConf {
        toml::from_str(toml_str).unwrap()
    }

    async fn json_post_session(
        path: &str,
        extra_headers: &[&str],
        body: &str,
    ) -> Session {
        let mut raw = format!(
            "POST {path} HTTP/1.1\r\nHost: ai.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
        for hdr in extra_headers {
            raw.push_str(hdr);
            raw.push_str("\r\n");
        }
        raw.push_str("\r\n");
        let mut wire = raw.into_bytes();
        wire.extend_from_slice(body.as_bytes());
        let mock_io = Builder::new().read(&wire).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        session
    }

    async fn get_session(path: &str, extra_headers: &[&str]) -> Session {
        let mut raw = format!("GET {path} HTTP/1.1\r\nHost: ai.example\r\n");
        for hdr in extra_headers {
            raw.push_str(hdr);
            raw.push_str("\r\n");
        }
        raw.push_str("\r\n");
        let mock_io = Builder::new().read(raw.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        session
    }

    #[test]
    fn test_config_validation_and_unread_keys() {
        assert!(
            LlmRouter::new(&parse_conf(
                r#"
category = "llm_router"
step = "request"
model_header = "X-Model"
path_model = true
rules = [
  "claude-* -> anthropic = claude-3-7-sonnet",
  "gpt-4o -> openai",
  "* -> fallback_up"
]
fallback_models = ["fallback_up = qwen-plus"]
default_upstream = "openai"
max_body_bytes = 32768
"#
            ))
            .is_ok()
        );

        assert!(
            LlmRouter::new(&parse_conf(
                r#"
category = "llm_router"
step = "proxy_upstream"
rules = ["* -> default_ai"]
"#
            ))
            .is_ok()
        );

        for invalid in [
            "category = \"llm_router\"\nstep = \"response\"",
            "category = \"llm_router\"\nmodel_header = \"bad header\"",
            "category = \"llm_router\"\nrules = [\"no-arrow\"]",
            "category = \"llm_router\"\nrules = [\"-> openai\"]",
            "category = \"llm_router\"\nrules = [\"*mid -> openai\"]",
            "category = \"llm_router\"\nrules = [\"foo*bar -> openai\"]",
            "category = \"llm_router\"\nrules = [\"gpt-* -> \"]",
            "category = \"llm_router\"\nrules = [\"gpt-* -> openai = \"]",
            "category = \"llm_router\"\nfallback_models = [\"no_equals\"]",
            "category = \"llm_router\"\nfallback_models = [\"openai = \"]",
            "category = \"llm_router\"\nfallback_models = [\"openai = a\", \"openai = b\"]",
            "category = \"llm_router\"\nmax_body_bytes = -1",
        ] {
            assert_eq!(
                true,
                LlmRouter::new(&parse_conf(invalid)).is_err(),
                "{invalid}"
            );
        }

        // max_body_bytes clamps cleanly at 64 KiB.
        let clamped = LlmRouter::new(&parse_conf(
            r#"
category = "llm_router"
max_body_bytes = 524288
"#,
        ))
        .unwrap();
        assert_eq!(MAX_BUFFERED_REQUEST_BODY, clamped.max_body_bytes);

        let clean = parse_conf(
            r#"
category = "llm_router"
step = "request"
model_header = "X-Model"
path_model = false
rules = ["* -> openai"]
fallback_models = ["backup = gpt-4o-mini"]
default_upstream = "openai"
max_body_bytes = 1024
remark = "router"
"#,
        );
        assert_eq!(Vec::<String>::new(), unread_keys(&clean));

        let noisy = parse_conf(
            r#"
category = "llm_router"
rule = ["* -> openai"]
unknown_opt = 1
"#,
        );
        assert_eq!(
            vec![
                "unknown key \"rule\"".to_string(),
                "unknown key \"unknown_opt\"".to_string(),
            ],
            unread_keys(&noisy)
        );
    }

    #[tokio::test]
    async fn test_extract_priority_rules_and_alias_rewrite() {
        let plugin = LlmRouter::new(&parse_conf(
            r#"
category = "llm_router"
model_header = "X-LLM-Model"
rules = [
  "smart-alias -> openai = gpt-4o",
  "claude-* -> anthropic",
  "gemini-* -> gemini = gemini-2.5-flash",
  "* -> catchall"
]
default_upstream = "default_ai"
"#,
        ))
        .unwrap();

        // 1. Exact rule + JSON alias rewrite + skipped step check.
        let body = r#"{"model":"smart-alias","messages":[{"role":"user","content":"hi"}]}"#;
        let mut session =
            json_post_session("/v1/chat/completions", &[], body).await;
        let mut ctx = Ctx::default();
        assert_eq!(
            true,
            matches!(
                plugin
                    .handle_request(
                        PluginStep::ProxyUpstream,
                        &mut session,
                        &mut ctx
                    )
                    .await
                    .unwrap(),
                RequestPluginResult::Skipped
            )
        );
        assert_eq!(
            true,
            matches!(
                plugin
                    .handle_request(PluginStep::Request, &mut session, &mut ctx)
                    .await
                    .unwrap(),
                RequestPluginResult::Continue
            )
        );
        assert_eq!("openai", ctx.upstream.name.as_ref());
        assert_eq!(
            Some("smart-alias"),
            ctx.features.as_ref().and_then(|f| f.llm_model.as_deref())
        );
        let rewritten: serde_json::Value = serde_json::from_slice(
            ctx.request_body_override().unwrap().as_ref(),
        )
        .unwrap();
        assert_eq!("gpt-4o", rewritten["model"]);
        assert_eq!("hi", rewritten["messages"][0]["content"]);

        // 2. Prefix wildcard match without rewrite keeps original body untouched.
        let claude_body = r#"{"model":"claude-3-7-sonnet","max_tokens":16}"#;
        let mut s_claude =
            json_post_session("/v1/messages", &[], claude_body).await;
        let mut ctx_claude = Ctx::default();
        plugin
            .handle_request(PluginStep::Request, &mut s_claude, &mut ctx_claude)
            .await
            .unwrap();
        assert_eq!("anthropic", ctx_claude.upstream.name.as_ref());
        assert_eq!(None, ctx_claude.request_body_override());
        assert_eq!(
            Some("claude-3-7-sonnet"),
            ctx_claude
                .features
                .as_ref()
                .and_then(|f| f.llm_model.as_deref())
        );

        // 3. Header takes precedence over path and JSON body, and rewrites both upstream header and JSON body.
        let mut s_hdr = json_post_session(
            "/v1beta/models/gemini-2.0-flash:generateContent",
            &["X-LLM-Model:  smart-alias  "],
            r#"{"model":"ignored-body-model"}"#,
        )
        .await;
        let mut ctx_hdr = Ctx::default();
        plugin
            .handle_request(PluginStep::Request, &mut s_hdr, &mut ctx_hdr)
            .await
            .unwrap();
        assert_eq!("openai", ctx_hdr.upstream.name.as_ref());
        assert_eq!(
            Some("smart-alias"),
            ctx_hdr
                .features
                .as_ref()
                .and_then(|f| f.llm_model.as_deref())
        );
        let rewritten_json: serde_json::Value = serde_json::from_slice(
            ctx_hdr.request_body_override().unwrap().as_ref(),
        )
        .unwrap();
        assert_eq!("gpt-4o", rewritten_json["model"]);
        let mut up_hdr =
            RequestHeader::build("POST", b"/v1/chat", None).unwrap();
        for hook in ctx_hdr
            .features
            .as_mut()
            .unwrap()
            .upstream_attempt_hooks
            .as_mut()
            .unwrap()
        {
            hook.prepare_upstream_request("openai", &mut up_hdr)
                .unwrap();
        }
        assert_eq!(
            Some("gpt-4o"),
            up_hdr
                .headers
                .get("X-LLM-Model")
                .and_then(|v| v.to_str().ok())
        );

        // 4. Gemini URI path extraction & URI rewrite (whitespace-only header falls back cleanly).
        let mut s_gemini = json_post_session(
            "/v1beta/models/gemini-pro-alias:streamGenerateContent?alt=sse",
            &["X-LLM-Model:   "],
            r#"{"contents":[]}"#,
        )
        .await;
        let mut ctx_gemini = Ctx::default();
        plugin
            .handle_request(PluginStep::Request, &mut s_gemini, &mut ctx_gemini)
            .await
            .unwrap();
        assert_eq!("gemini", ctx_gemini.upstream.name.as_ref());
        assert_eq!(
            Some("gemini-pro-alias"),
            ctx_gemini
                .features
                .as_ref()
                .and_then(|f| f.llm_model.as_deref())
        );
        assert_eq!(None, ctx_gemini.request_body_override());
        let mut gemini_up = RequestHeader::build(
            "POST",
            b"/v1beta/models/gemini-pro-alias:streamGenerateContent?alt=sse",
            None,
        )
        .unwrap();
        for hook in ctx_gemini
            .features
            .as_mut()
            .unwrap()
            .upstream_attempt_hooks
            .as_mut()
            .unwrap()
        {
            hook.prepare_upstream_request("gemini", &mut gemini_up)
                .unwrap();
        }
        assert_eq!(
            "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse",
            gemini_up.uri.to_string()
        );
    }

    #[tokio::test]
    async fn test_default_upstream_and_disabled_path_model() {
        let plugin = LlmRouter::new(&parse_conf(
            r#"
category = "llm_router"
path_model = false
rules = ["claude-* -> anthropic"]
default_upstream = "default_ai"
"#,
        ))
        .unwrap();

        // With path_model = false, Gemini URI does not extract model -> default_upstream applies.
        let mut s_path =
            get_session("/models/claude-3:generateContent", &[]).await;
        let mut ctx_path = Ctx::default();
        plugin
            .handle_request(PluginStep::Request, &mut s_path, &mut ctx_path)
            .await
            .unwrap();
        assert_eq!("default_ai", ctx_path.upstream.name.as_ref());
        assert_eq!(
            None,
            ctx_path
                .features
                .as_ref()
                .and_then(|f| f.llm_model.as_deref())
        );
    }

    #[tokio::test]
    async fn test_fallback_models_and_composition_with_token_quota_both_orders()
    {
        let router = LlmRouter::new(&parse_conf(
            r#"
category = "llm_router"
rules = ["alias-chat -> openai = gpt-4o"]
fallback_models = ["backup = qwen-plus"]
"#,
        ))
        .unwrap();
        let quota = crate::token_quota::TokenQuota::new(&parse_conf(
            r#"
category = "token_quota"
tag = "ip"
max = 10000
ensure_stream_usage = true
"#,
        ))
        .unwrap();

        let body = r#"{"model":"alias-chat","stream":true,"messages":[]}"#;

        // Order A: llm_router -> token_quota
        let mut s_a =
            json_post_session("/v1/chat/completions", &[], body).await;
        let mut ctx_a = Ctx::default();
        router
            .handle_request(PluginStep::Request, &mut s_a, &mut ctx_a)
            .await
            .unwrap();
        quota
            .handle_request(PluginStep::Request, &mut s_a, &mut ctx_a)
            .await
            .unwrap();

        let primary_a: serde_json::Value = serde_json::from_slice(
            ctx_a.request_body_override().unwrap().as_ref(),
        )
        .unwrap();
        assert_eq!("gpt-4o", primary_a["model"]);
        assert_eq!(true, primary_a["stream_options"]["include_usage"]);

        let base_a = ctx_a.request_body_override().cloned();
        let hook_a = &mut ctx_a
            .features
            .as_mut()
            .unwrap()
            .upstream_attempt_hooks
            .as_mut()
            .unwrap()[0];
        assert_eq!(
            None,
            hook_a.prepare_upstream_body("openai", base_a.as_deref())
        );
        let backup_bytes_a = hook_a
            .prepare_upstream_body("backup", base_a.as_deref())
            .unwrap();
        let backup_a: serde_json::Value =
            serde_json::from_slice(&backup_bytes_a).unwrap();
        assert_eq!("qwen-plus", backup_a["model"]);
        assert_eq!(true, backup_a["stream_options"]["include_usage"]);

        // Order B: token_quota -> llm_router
        let mut s_b =
            json_post_session("/v1/chat/completions", &[], body).await;
        let mut ctx_b = Ctx::default();
        quota
            .handle_request(PluginStep::Request, &mut s_b, &mut ctx_b)
            .await
            .unwrap();
        router
            .handle_request(PluginStep::Request, &mut s_b, &mut ctx_b)
            .await
            .unwrap();

        let primary_b: serde_json::Value = serde_json::from_slice(
            ctx_b.request_body_override().unwrap().as_ref(),
        )
        .unwrap();
        assert_eq!("gpt-4o", primary_b["model"]);
        assert_eq!(true, primary_b["stream_options"]["include_usage"]);

        let run_body_hooks = |ctx: &mut Ctx, upstream: &str| {
            let mut cur = ctx.request_body_override().cloned();
            for hook in ctx
                .features
                .as_mut()
                .unwrap()
                .upstream_attempt_hooks
                .as_mut()
                .unwrap()
                .iter_mut()
            {
                if let Some(next) =
                    hook.prepare_upstream_body(upstream, cur.as_deref())
                {
                    cur = Some(next);
                }
            }
            cur.unwrap()
        };
        let backup_bytes_b = run_body_hooks(&mut ctx_b, "backup");
        let backup_b: serde_json::Value =
            serde_json::from_slice(&backup_bytes_b).unwrap();
        assert_eq!("qwen-plus", backup_b["model"]);
        assert_eq!(true, backup_b["stream_options"]["include_usage"]);

        assert_eq!(PluginStep::Request, router.step());
        assert_eq!(false, router.config_key().is_empty());
    }

    #[tokio::test]
    async fn test_gemini_path_credential_query_h2_authority_and_edge_cases() {
        use crate::credential_pool::CredentialPool;

        // 1. Pure path helper edge cases.
        assert_eq!(
            None,
            extract_gemini_path_model(
                "/v1beta/models/tunedModels/foo:generateContent"
            )
        );
        assert_eq!(
            None,
            extract_gemini_path_model("/v1beta/models/gemini-pro")
        );
        assert_eq!(
            None,
            extract_gemini_path_model("/v1beta/models/:generateContent")
        );
        assert_eq!(
            None,
            extract_gemini_path_model("/v1beta/models/gemini-pro:")
        );
        let unchanged = http::Uri::from_static(
            "/v1beta/models/gemini-2.5-flash:generateContent?alt=sse",
        );
        assert_eq!(
            None,
            rewrite_gemini_path_uri(&unchanged, "gemini-2.5-flash")
        );

        // 2. Gemini path rewrite composed with credential_pool(target="query") in BOTH plugin orders
        //    + HTTP/2 URI authority preservation + failover to fallback_models & non-listed backup.
        let router = LlmRouter::new(&parse_conf(
            r#"
category = "llm_router"
rules = ["gemini-alias -> gemini = gemini-2.5-flash"]
fallback_models = ["gem_fb = gemini-2.5-pro"]
"#,
        ))
        .unwrap();
        let pool = CredentialPool::new(&parse_conf(
            r#"
category = "credential_pool"
target = "query"
query_param = "key"
credentials = ["gem-key-1", "gem-key-2"]
"#,
        ))
        .unwrap();

        for router_first in [true, false] {
            let mut s = json_post_session(
                "/v1beta/models/gemini-alias:streamGenerateContent?alt=sse",
                &[],
                r#"{"contents":[]}"#,
            )
            .await;
            let mut ctx = Ctx::default();
            if router_first {
                router
                    .handle_request(PluginStep::Request, &mut s, &mut ctx)
                    .await
                    .unwrap();
                pool.handle_request(PluginStep::Request, &mut s, &mut ctx)
                    .await
                    .unwrap();
            } else {
                pool.handle_request(PluginStep::Request, &mut s, &mut ctx)
                    .await
                    .unwrap();
                router
                    .handle_request(PluginStep::Request, &mut s, &mut ctx)
                    .await
                    .unwrap();
            }

            let mut up_req = RequestHeader::build(
                "POST",
                b"/v1beta/models/gemini-alias:streamGenerateContent?alt=sse",
                None,
            )
            .unwrap();
            up_req.set_version(http::Version::HTTP_2);
            up_req.set_uri(http::Uri::from_static(
                "https://gemini.override.internal/v1beta/models/gemini-alias:streamGenerateContent?alt=sse",
            ));

            let hooks = ctx
                .features
                .as_mut()
                .unwrap()
                .upstream_attempt_hooks
                .as_mut()
                .unwrap();
            for hook in hooks.iter_mut() {
                hook.prepare_upstream_request("gemini", &mut up_req)
                    .unwrap();
            }
            assert_eq!(
                "https://gemini.override.internal/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse&key=gem-key-1",
                up_req.uri.to_string(),
                "router_first={router_first}"
            );

            // Failover to `gem_fb` rewrites model to `gemini-2.5-pro` while keeping authority & query key.
            let mut fb_req = RequestHeader::build(
                "POST",
                b"/v1beta/models/gemini-alias:streamGenerateContent?alt=sse",
                None,
            )
            .unwrap();
            fb_req.set_version(http::Version::HTTP_2);
            fb_req.set_uri(http::Uri::from_static(
                "https://fb.internal/v1beta/models/gemini-alias:streamGenerateContent?alt=sse",
            ));
            for hook in hooks.iter_mut() {
                hook.prepare_upstream_request("gem_fb", &mut fb_req)
                    .unwrap();
            }
            assert_eq!(
                "https://fb.internal/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse&key=gem-key-2",
                fb_req.uri.to_string(),
                "router_first={router_first}"
            );
        }

        // 3. model_header with primary unchanged + bodyless JSON, then fallback rewrite,
        //    max_body_bytes = 0, step = "proxy_upstream", and unmatched without default_upstream.
        let hdr_router = LlmRouter::new(&parse_conf(
            r#"
category = "llm_router"
step = "proxy_upstream"
model_header = "X-LLM-Model"
rules = ["custom-a -> primary"]
fallback_models = ["backup = qwen-max"]
max_body_bytes = 0
"#,
        ))
        .unwrap();
        assert_eq!(PluginStep::ProxyUpstream, hdr_router.step());

        let mut s_hdr = json_post_session(
            "/v1/chat/completions",
            &["X-LLM-Model: custom-a"],
            r#"{"model":"ignored"}"#,
        )
        .await;
        let mut ctx_hdr = Ctx::default();
        assert_eq!(
            RequestPluginResult::Skipped,
            hdr_router
                .handle_request(PluginStep::Request, &mut s_hdr, &mut ctx_hdr)
                .await
                .unwrap()
        );
        hdr_router
            .handle_request(PluginStep::ProxyUpstream, &mut s_hdr, &mut ctx_hdr)
            .await
            .unwrap();
        assert_eq!("primary", ctx_hdr.upstream.name.as_ref());
        assert_eq!(false, s_hdr.as_mut().is_body_done());

        let hook = &mut ctx_hdr
            .features
            .as_mut()
            .unwrap()
            .upstream_attempt_hooks
            .as_mut()
            .unwrap()[0];
        let mut req_pri =
            RequestHeader::build("POST", b"/v1/chat/completions", None)
                .unwrap();
        hook.prepare_upstream_request("primary", &mut req_pri)
            .unwrap();
        assert_eq!(
            Some("custom-a"),
            req_pri
                .headers
                .get("X-LLM-Model")
                .and_then(|v| v.to_str().ok())
        );
        let mut req_fb =
            RequestHeader::build("POST", b"/v1/chat/completions", None)
                .unwrap();
        hook.prepare_upstream_request("backup", &mut req_fb)
            .unwrap();
        assert_eq!(
            Some("qwen-max"),
            req_fb
                .headers
                .get("X-LLM-Model")
                .and_then(|v| v.to_str().ok())
        );

        let mut s_unmatched = json_post_session(
            "/v1/chat/completions",
            &["X-LLM-Model: unknown-model"],
            "{}",
        )
        .await;
        let mut ctx_unmatched = Ctx::default();
        ctx_unmatched.upstream.name = "original_up".into();
        hdr_router
            .handle_request(
                PluginStep::ProxyUpstream,
                &mut s_unmatched,
                &mut ctx_unmatched,
            )
            .await
            .unwrap();
        assert_eq!("original_up", ctx_unmatched.upstream.name.as_ref());
        assert_eq!(
            Some("unknown-model"),
            ctx_unmatched
                .features
                .as_ref()
                .and_then(|f| f.llm_model.as_deref())
        );

        let bodyless_router = LlmRouter::new(&parse_conf(
            r#"
category = "llm_router"
model_header = "X-LLM-Model"
rules = ["alias -> openai = gpt-4o"]
"#,
        ))
        .unwrap();
        let mut s_no_model = json_post_session(
            "/v1/chat/completions",
            &["X-LLM-Model: alias"],
            r#"{"messages":[]}"#,
        )
        .await;
        let mut ctx_no_model = Ctx::default();
        bodyless_router
            .handle_request(
                PluginStep::Request,
                &mut s_no_model,
                &mut ctx_no_model,
            )
            .await
            .unwrap();
        assert_eq!(None, ctx_no_model.request_body_override());
    }
}
