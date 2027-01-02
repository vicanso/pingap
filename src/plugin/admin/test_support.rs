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

use super::router::handle_request_admin;
use super::{AdminServe, Result};
use crate::runtime::ProxyRuntime;
use hex::ToHex;
use pingap_config::PluginConf;
use pingap_core::{Ctx, HttpResponse, Plugin, PluginStep};
use pingora::proxy::Session;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio_test::io::Builder;

pub(super) const STORED: &str = r#"[basic]
name = "pingap"
threads = 2

[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[locations.l1]
upstream = "u1"
path = "/api"
"#;

pub(super) async fn new_admin_session(req: &str) -> Session {
    let mock_io = Builder::new().read(req.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    session
}

/// An admin without credentials on a config file of its own. The
/// manager the plugin is built with is the one of the process, shared
/// by every test; a test that writes gets its own.
pub(super) fn try_admin_from_conf(
    manager: Arc<pingap_config::ConfigManager>,
    conf: &PluginConf,
) -> Result<AdminServe> {
    let rt = ProxyRuntime::new(manager, None, None, false);
    rt.with_plugin_scope(|| {
        let mut admin = AdminServe::try_from(conf)?;
        admin.test_runtime = Some(rt.clone());
        Ok(admin)
    })
}

pub(crate) fn new_admin_with_manager(
    manager: Arc<pingap_config::ConfigManager>,
    conf: &str,
) -> AdminServe {
    let parsed =
        toml::from_str::<PluginConf>(&format!("category = \"admin\"\n{conf}"))
            .unwrap();
    try_admin_from_conf(manager, &parsed).unwrap()
}

pub(super) fn new_admin_on(
    file: &std::path::Path,
    conf: &str,
) -> (AdminServe, Arc<pingap_config::ConfigManager>) {
    let manager = Arc::new(
        pingap_config::new_config_manager(&file.to_string_lossy()).unwrap(),
    );
    let admin = new_admin_with_manager(manager.clone(), conf);
    (admin, manager)
}

pub(super) async fn post(
    admin: &AdminServe,
    path: &str,
    body: &str,
) -> (u16, String) {
    let mut session = new_admin_session(&format!(
        "POST {path} HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    ))
    .await;
    let resp = handle_request_admin(admin, &mut session, &mut Ctx::default())
        .await
        .unwrap()
        .unwrap();
    // The message of an error, or the body as it is.
    let body = String::from_utf8_lossy(&resp.body).into_owned();
    let message = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|value| value.get("message")?.as_str().map(str::to_string))
        .unwrap_or(body);
    (resp.status.as_u16(), message)
}

/// The answer of `admin` to `request`, which came in on `server_addr`.
pub(super) async fn answer(
    admin: &AdminServe,
    server_addr: &str,
    request: &str,
) -> (u16, String) {
    let mut session = new_admin_session(request).await;
    let mut ctx = Ctx::default();
    ctx.conn.server_addr = Some(server_addr.into());
    let resp = handle_request_admin(admin, &mut session, &mut ctx)
        .await
        .unwrap()
        .unwrap();
    (
        resp.status.as_u16(),
        String::from_utf8_lossy(&resp.body).into_owned(),
    )
}

/// The `Authorization` of a login as `user` with `password`, as the
/// page makes it.
pub(super) fn signed(user: &str, password: &str) -> String {
    let ts = pingap_core::now_sec();
    let mut hasher = Sha256::new();
    hasher.update(format!("{user}:{password}:{ts}").as_bytes());
    format!("{}:{ts}", hasher.finalize().encode_hex::<String>())
}

pub(super) fn token_entry(name: &str, token: &str) -> String {
    format!(
        "{name}:{}",
        Sha256::digest(token.as_bytes()).encode_hex::<String>()
    )
}

pub(in crate::plugin) async fn call_with_headers(
    admin: &AdminServe,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> HttpResponse {
    let mut raw =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:3018\r\n");
    for (k, v) in extra_headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    raw.push_str(&format!("\r\n{body}"));
    let mock_io = Builder::new().read(raw.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    match admin
        .handle_request(PluginStep::Request, &mut session, &mut Ctx::default())
        .await
        .unwrap()
    {
        pingap_core::RequestPluginResult::Respond(resp) => resp,
        other => panic!("expected Respond, got {other:?}"),
    }
}
