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

use pingap::{
    Bytes, Ctx, HttpResponse, PingoraResult, Plugin, PluginConf, PluginStep,
    RequestPluginResult, ResponseBodyPluginResult, ResponseHeader, Session,
    async_trait, get_hash_key, get_str_conf, plugin_factory, register_plugin,
    run_with_args,
};
use pretty_assertions::assert_eq;
use std::borrow::Cow;
use std::sync::Arc;

struct CustomBannerPlugin {
    hash_key: String,
    banner: String,
}

#[async_trait]
impl Plugin for CustomBannerPlugin {
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_key)
    }

    async fn handle_request(
        &self,
        _step: PluginStep,
        _session: &mut Session,
        _ctx: &mut Ctx,
    ) -> PingoraResult<RequestPluginResult> {
        Ok(RequestPluginResult::Respond(HttpResponse::text(
            self.banner.clone(),
        )))
    }

    fn handle_response_body(
        &self,
        _session: &mut Session,
        _ctx: &mut Ctx,
        _body: &mut Option<Bytes>,
        _end_of_stream: bool,
    ) -> PingoraResult<ResponseBodyPluginResult> {
        Ok(ResponseBodyPluginResult::Unchanged)
    }
}

#[test]
fn test_compile_time_custom_plugin_registration_and_validation() {
    register_plugin("custom_test_banner", |conf: &PluginConf| {
        let banner = get_str_conf(conf, "banner");
        if banner.is_empty() {
            return Err(pingap::PluginError::Invalid {
                category: "custom_test_banner".to_string(),
                message: "banner is required".to_string(),
            });
        }
        Ok(Arc::new(CustomBannerPlugin {
            hash_key: get_hash_key(conf),
            banner,
        }))
    })
    .expect("custom plugin should register once");

    // Re-registering built-in, binary, or already-registered categories fails safely.
    for reserved in ["mock", "admin", "stats", "health", "custom_test_banner"] {
        assert_eq!(
            true,
            register_plugin(reserved, |_| Err(pingap::PluginError::NotFound {
                category: reserved.to_string()
            }))
            .is_err(),
            "expected duplicate registration error for {reserved}"
        );
    }
    let _header =
        ResponseHeader::build(200, None).expect("build response header");
    let _body_bytes = Bytes::from_static(b"ok");

    let mut valid_conf = PluginConf::new();
    valid_conf.insert("category".to_string(), "custom_test_banner".into());
    valid_conf.insert("banner".to_string(), "hello-from-lib".into());
    let built = plugin_factory()
        .create(&valid_conf)
        .expect("factory should build custom plugin");
    assert_eq!(get_hash_key(&valid_conf), built.config_key().as_ref());

    // Execute the built custom plugin against an HTTP/1 session.
    let rt = tokio::runtime::Runtime::new().expect("create tokio runtime");
    rt.block_on(async {
        let mock_io = tokio_test::io::Builder::new()
            .read(b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.expect("parse mock request");
        let mut ctx = Ctx::default();
        let res = built
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .expect("custom plugin should succeed");
        match res {
            RequestPluginResult::Respond(resp) => {
                assert_eq!(http::StatusCode::OK, resp.status);
                assert_eq!(b"hello-from-lib", resp.body.as_ref());
            },
            other => panic!("unexpected result: {other:?}"),
        }
    });

    // Invalid custom plugin config returns its builder error.
    let mut missing_banner = PluginConf::new();
    missing_banner.insert("category".to_string(), "custom_test_banner".into());
    assert_eq!(true, plugin_factory().create(&missing_banner).is_err());

    // Validate an actual config referencing the custom plugin via `run_with_args("-t")`.
    let temp = tempfile::NamedTempFile::with_suffix(".toml")
        .expect("create temp config");
    std::fs::write(
        temp.path(),
        r#"
[upstreams.backend]
addrs = ["127.0.0.1:9999"]

[plugins.banner_p]
category = "custom_test_banner"
banner = "ok-from-custom-plugin"

[locations.root]
path = "/"
upstream = "backend"
plugins = ["banner_p"]

[servers.web]
addr = "127.0.0.1:0"
locations = ["root"]
"#,
    )
    .expect("write temp config");

    let path = temp.path().to_string_lossy().into_owned();
    run_with_args(["pingap", "-t", "-c", &path])
        .expect("custom plugin config should pass `-t` validation");
}
