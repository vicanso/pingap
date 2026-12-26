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
    RequestPluginResult, ResponseBodyPluginResult, ResponseHeader,
    ResponsePluginResult, Session, async_trait, get_hash_key, get_str_conf,
    plugin_factory, register_plugin, run_with_args,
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

#[test]
fn test_custom_plugin_real_loopback_proxy_request_and_response_body() {
    use pingap_certificate::{
        CertificateProvider, DynamicCertificates, TlsCertificate,
    };
    use pingap_config::{PingapConfig, new_file_config_manager};
    use pingap_core::PluginProvider;
    use pingap_location::{
        Location, LocationProvider, LocationStats, ServerLocationRoute,
    };
    use pingap_proxy::{
        AppContext, Server, ServerLocationsProvider, parse_from_conf,
    };
    use pingap_upstream::{Upstream, UpstreamProvider};
    use pingora::server::configuration;
    use pingora::services::ServiceReadyNotifier;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct LoopbackCustomPlugin {
        hash_key: String,
        state_key: String,
    }

    #[async_trait]
    impl Plugin for LoopbackCustomPlugin {
        fn config_key(&self) -> Cow<'_, str> {
            Cow::Borrowed(&self.hash_key)
        }

        fn handles_response_body(&self) -> bool {
            true
        }

        async fn handle_request(
            &self,
            step: PluginStep,
            session: &mut Session,
            ctx: &mut Ctx,
        ) -> PingoraResult<RequestPluginResult> {
            if step != PluginStep::Request {
                return Ok(RequestPluginResult::Skipped);
            }
            if session.req_header().uri.path() == "/custom-block" {
                return Ok(RequestPluginResult::Respond(HttpResponse::text(
                    "blocked-by-custom-plugin",
                )));
            }
            session
                .req_header_mut()
                .insert_header("x-custom-req", "yes")
                .expect("insert x-custom-req header");
            ctx.set_plugin_value(&self.state_key, Vec::<u8>::new());
            Ok(RequestPluginResult::Continue)
        }

        async fn handle_response(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            upstream_response: &mut ResponseHeader,
        ) -> PingoraResult<ResponsePluginResult> {
            let _ =
                upstream_response.remove_header(&http::header::CONTENT_LENGTH);
            upstream_response
                .insert_header("x-custom-resp", "yes")
                .expect("insert x-custom-resp header");
            Ok(ResponsePluginResult::Modified)
        }

        fn handle_response_body(
            &self,
            _session: &mut Session,
            ctx: &mut Ctx,
            body: &mut Option<Bytes>,
            end_of_stream: bool,
        ) -> PingoraResult<ResponseBodyPluginResult> {
            if let Some(chunk) = body.take()
                && let Some(buf) =
                    ctx.get_plugin_value_mut::<Vec<u8>>(&self.state_key)
            {
                buf.extend_from_slice(&chunk);
            }
            if !end_of_stream {
                return Ok(ResponseBodyPluginResult::PartialReplaced);
            }
            let mut rewritten = b"wrapped:".to_vec();
            if let Some(buf) =
                ctx.get_plugin_value_mut::<Vec<u8>>(&self.state_key)
            {
                rewritten.extend_from_slice(buf);
                buf.clear();
            }
            *body = Some(Bytes::from(rewritten));
            Ok(ResponseBodyPluginResult::FullyReplaced)
        }
    }

    register_plugin("custom_loopback_rw", |conf: &PluginConf| {
        Ok(Arc::new(LoopbackCustomPlugin {
            hash_key: get_hash_key(conf),
            state_key: "custom_loopback_rw_buf".to_string(),
        }))
    })
    .expect("register custom_loopback_rw plugin");

    struct LocalPlugins(ahash::AHashMap<String, Arc<dyn Plugin>>);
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
    struct LocalRoutes(Arc<ServerLocationRoute>);
    impl ServerLocationsProvider for LocalRoutes {
        fn get(&self, _name: &str) -> Option<Arc<ServerLocationRoute>> {
            Some(self.0.clone())
        }
    }
    struct LocalUpstreams(Arc<Upstream>);
    impl UpstreamProvider for LocalUpstreams {
        fn get(&self, _name: &str) -> Option<Arc<Upstream>> {
            Some(self.0.clone())
        }
        fn list(&self) -> Vec<(String, Arc<Upstream>)> {
            vec![("backend".to_string(), self.0.clone())]
        }
    }
    struct NoCerts;
    impl CertificateProvider for NoCerts {
        fn get(&self, _sni: &str) -> Option<Arc<TlsCertificate>> {
            None
        }
        fn list(&self) -> Arc<DynamicCertificates> {
            Arc::new(ahash::AHashMap::new())
        }
        fn store(&self, _data: DynamicCertificates) {}
    }

    let rt = tokio::runtime::Runtime::new().expect("create tokio runtime");
    rt.block_on(async {
        let backend_hits = Arc::new(AtomicUsize::new(0));
        let backend_hits_srv = backend_hits.clone();
        let saw_custom_header = Arc::new(AtomicUsize::new(0));
        let saw_custom_header_srv = saw_custom_header.clone();

        let backend_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind backend");
        let backend_addr =
            backend_listener.local_addr().expect("backend local_addr");
        let backend_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = backend_listener.accept().await {
                backend_hits_srv.fetch_add(1, Ordering::Relaxed);
                let saw = saw_custom_header_srv.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 512];
                    while let Ok(n) = stream.read(&mut tmp).await {
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let req_text =
                        String::from_utf8_lossy(&buf).to_ascii_lowercase();
                    if req_text.contains("x-custom-req: yes") {
                        saw.fetch_add(1, Ordering::Relaxed);
                    }
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\norigin-payload",
                        )
                        .await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let probe =
            std::net::TcpListener::bind("127.0.0.1:0").expect("probe port");
        let proxy_addr = probe.local_addr().expect("proxy probe addr");
        drop(probe);

        let toml_cfg = format!(
            r#"
[upstreams.backend]
addrs = ["{backend_addr}"]

[plugins.custom_rw]
category = "custom_loopback_rw"

[locations.root]
path = "/"
upstream = "backend"
plugins = ["custom_rw"]

[servers.custom_srv]
addr = "{proxy_addr}"
locations = ["root"]
"#
        );
        let pingap_conf = PingapConfig::new(toml_cfg.as_bytes(), false)
            .expect("parse PingapConfig");
        let mut pconf = PluginConf::new();
        pconf.insert("category".to_string(), "custom_loopback_rw".into());
        let built_plugin = plugin_factory()
            .create_named("custom_rw", &pconf)
            .expect("build custom_rw plugin");
        let mut plugins_map = ahash::AHashMap::new();
        plugins_map.insert("custom_rw".to_string(), built_plugin);

        let location = Arc::new(
            Location::new(
                "root",
                pingap_conf.locations.get("root").expect("root location"),
            )
            .expect("build location"),
        );
        let upstream = Arc::new(
            Upstream::new(
                "backend",
                pingap_conf.upstreams.get("backend").expect("backend upstream"),
                None,
            )
            .expect("build upstream"),
        );
        let route = Arc::new(ServerLocationRoute::build(
            vec!["root".to_string()],
            |_| Some(location.clone()),
        ));
        let tmp_cfg = tempfile::NamedTempFile::with_suffix(".toml")
            .expect("create temp toml");
        let sconf = parse_from_conf(pingap_conf)
            .pop()
            .expect("parse server conf");
        let server = Server::new(
            &sconf,
            AppContext {
                logger: None,
                config_manager: Arc::new(
                    new_file_config_manager(&tmp_cfg.path().to_string_lossy())
                        .expect("file config manager"),
                ),
                server_locations_provider: Arc::new(LocalRoutes(route)),
                location_provider: Arc::new(LocalLocations(location)),
                upstream_provider: Arc::new(LocalUpstreams(upstream)),
                plugin_provider: Arc::new(LocalPlugins(plugins_map)),
                certificate_provider: Arc::new(NoCerts),
                listeners: pingap_proxy::ListenerRegistry::new(),
            },
        )
        .expect("create Server");

        let mut services = server
            .run(Arc::new(configuration::ServerConf::default()))
            .expect("Server::run");
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let srv_task = tokio::spawn(async move {
            let (tx, _rx) = tokio::sync::watch::channel(false);
            let notifier = ServiceReadyNotifier::new(tx);
            #[cfg(unix)]
            services
                .lb
                .start_service(None, stop_rx, 1, notifier)
                .await;
            #[cfg(not(unix))]
            services.lb.start_service(stop_rx, 1, notifier).await;
        });

        let send_http = |req: &'static [u8]| async move {
            let mut client = loop {
                match tokio::net::TcpStream::connect(proxy_addr).await {
                    Ok(s) => break s,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::ConnectionRefused =>
                    {
                        tokio::time::sleep(std::time::Duration::from_millis(20))
                            .await;
                    },
                    Err(e) => panic!("connect failed: {e}"),
                }
            };
            client
                .write_all(req)
                .await
                .expect("write request");
            let mut out = Vec::new();
            client
                .read_to_end(&mut out)
                .await
                .expect("read response");
            String::from_utf8_lossy(&out).into_owned()
        };

        // 1. Proxied request runs `handle_request` (header injection), `handle_response`,
        //    and `handle_response_body` (body rewrite) through `pingap_proxy::Server`.
        let resp1 = send_http(
            b"GET /hello HTTP/1.1\r\nHost: custom.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp1.starts_with("HTTP/1.1 200 OK"), "{resp1}");
        assert!(
            resp1.to_ascii_lowercase().contains("x-custom-resp: yes"),
            "{resp1}"
        );
        assert!(resp1.ends_with("wrapped:origin-payload"), "{resp1}");
        assert_eq!(1, backend_hits.load(Ordering::Relaxed));
        assert_eq!(1, saw_custom_header.load(Ordering::Relaxed));

        // 2. Short-circuit in `handle_request` answers without touching backend.
        let resp2 = send_http(
            b"GET /custom-block HTTP/1.1\r\nHost: custom.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp2.starts_with("HTTP/1.1 200 OK"), "{resp2}");
        assert!(resp2.ends_with("blocked-by-custom-plugin"), "{resp2}");
        assert_eq!(1, backend_hits.load(Ordering::Relaxed));

        let _ = stop_tx.send(true);
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            srv_task,
        )
        .await;
        backend_task.abort();
    });
}
