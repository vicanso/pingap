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

use super::super::routing::KeepaliveReuse;
use super::super::runtime::ServerRuntime;
use super::super::{
    AppContext, Server, ServerCounters, can_hot_reload_server_access_log,
};
use super::*;
use crate::ja4::Ja4Store;
use crate::proxy_protocol::ProxyProtocolTlvStore;
use crate::{ListenerRegistry, ServerConf, ServerLocationRoute};
use ahash::AHashMap;
use arc_swap::ArcSwap;
use bytes::BytesMut;
use pingap_certificate::{
    CertificateProvider, DynamicCertificates, TlsAccessError, TlsCertificate,
};
use pingap_config::{PingapConfig, new_file_config_manager};
use pingap_core::Ctx;
use pingap_location::Location;
use pingap_location::LocationStats;
use pingap_upstream::Upstream;
use pingora::proxy::{ProxyHttp, Session};
use pingora::server::configuration;
use pretty_assertions::assert_eq;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio_test::io::Builder;

#[tokio::test]
async fn test_handle_acme_challenge_not_enabled() {
    let server = new_server();

    let mut session = create_session("/");
    session.read_request().await.unwrap();

    let result = server
        .handle_acme_challenge(&mut session, &mut Ctx::default())
        .await;
    assert!(
        result.is_none(),
        "When ACME not enabled, should return None"
    );
}

#[tokio::test]
async fn test_handle_acme_challenge_non_challenge_returns_none() {
    let mut server = new_server();
    server.enable_lets_encrypt();

    let test_paths = ["/", "/api", "/test.html", "/normal/path"];

    for path in test_paths {
        let mut session = create_session(path);
        session.read_request().await.unwrap();

        let result = server
            .handle_acme_challenge(&mut session, &mut Ctx::default())
            .await;
        assert!(
            result.is_none(),
            "Path '{}' should return None to continue processing (bug returns Some(Ok(false)))",
            path
        );
    }
}

#[tokio::test]
async fn test_strict_sni() {
    let server = new_server();
    server.update_runtime_for_test(|rt| rt.strict_sni = true);

    let run = async |server: &Server, sni: Option<&str>, host: &str| {
        let req =
            format!("GET /vicanso/pingap HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let mock_io = Builder::new().read(req.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.conn.tls_version = Some("TLSv1.3".into());
        ctx.conn.tls_server_name = sni.map(Arc::from);
        let res = server.early_request_filter(&mut session, &mut ctx).await;
        (res, ctx)
    };

    // Matching SNI and Host: accepted (including single trailing root dot).
    let (res, ctx) =
        run(&server, Some("a.example.com"), "a.example.com:443").await;
    assert_eq!(true, res.is_ok());
    assert_eq!(true, ctx.upstream.location_instance.is_some());

    let (res, ctx) =
        run(&server, Some("a.example.com"), "a.example.com.").await;
    assert_eq!(true, res.is_ok());
    assert_eq!(true, ctx.upstream.location_instance.is_some());

    let (res, ctx) =
        run(&server, Some("a.example.com"), "a.example.com.:443").await;
    assert_eq!(true, res.is_ok());
    assert_eq!(true, ctx.upstream.location_instance.is_some());

    // Multi-dot trailing Host: rejected with 421 before location matching.
    for bad_host in ["a.example.com..", "a.example.com..:443", "..", "."] {
        let (res, ctx) = run(&server, Some("a.example.com"), bad_host).await;
        let err = res.unwrap_err();
        assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());
        assert_eq!(true, ctx.upstream.location_instance.is_none());
    }
    let (res, ctx) =
        run(&server, Some("a.example.com.."), "a.example.com..").await;
    let err = res.unwrap_err();
    assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());
    assert_eq!(true, ctx.upstream.location_instance.is_none());

    // Mismatched Host: rejected with 421 Misdirected Request before
    // location matching.
    let (res, ctx) = run(&server, Some("a.example.com"), "b.example.com").await;
    let err = res.unwrap_err();
    assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());
    assert_eq!(true, ctx.upstream.location_instance.is_none());

    // Missing SNI on a TLS connection: rejected with 421.
    let (res, _) = run(&server, None, "a.example.com").await;
    let err = res.unwrap_err();
    assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());

    // Without strict_sni: mismatched Host is allowed.
    server.update_runtime_for_test(|rt| rt.strict_sni = false);
    let (res, ctx) = run(&server, Some("a.example.com"), "b.example.com").await;
    assert_eq!(true, res.is_ok());
    assert_eq!(true, ctx.upstream.location_instance.is_some());
}

#[tokio::test]
async fn test_keepalive_reuse_restores_ja4_and_skips_store_lookup() {
    use pingap_core::Ja4Fingerprint;
    use pingap_core::ja4::testing::spec_example_body;
    use pingora::protocols::SocketDigest;

    assert!(std::mem::align_of::<ServerCounters>() >= 128);
    assert!(std::mem::size_of::<ServerCounters>() >= 128);
    assert_eq!(
        std::mem::size_of::<u32>(),
        std::mem::size_of::<KeepaliveReuse>()
    );

    let mut server = new_server();
    server.update_runtime_for_test(|rt| rt.enabled_ja4 = true);
    let store = Arc::new(Ja4Store::default());
    server.ja4 = Some(store.clone());

    let fp = Arc::new(
        Ja4Fingerprint::from_client_hello(&spec_example_body())
            .expect("spec example"),
    );
    #[cfg(unix)]
    let socket_digest = Arc::new(SocketDigest::from_raw_fd(0));
    #[cfg(unix)]
    store.insert(&socket_digest, fp.clone());

    let input_header =
        "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let mut ctx = Ctx::new();
    ctx.conn.ja4 = Some(fp.clone());
    let carried = server
        .persist_connection_context(&session, &ctx)
        .expect("carried marker");

    let mut reused_ctx = Ctx::new();
    server.on_connection_reuse(&mut session, &mut reused_ctx, carried);
    assert_eq!(true, reused_ctx.conn.reused);
    assert_eq!(2, reused_ctx.conn.requests_on_connection);
    assert_eq!(
        Some(fp.ja4()),
        reused_ctx.conn.ja4.as_deref().map(|f| f.ja4())
    );

    // Even if the store no longer holds a matching fingerprint (e.g., if
    // dropped/cleared), `initialize_context` keeps the restored one
    // without calling `store.get`.
    let another_fp = Arc::new(
        Ja4Fingerprint::from_client_hello(&spec_example_body())
            .expect("spec example"),
    );
    reused_ctx.conn.ja4 = Some(another_fp.clone());
    server.initialize_context(&mut session, &mut reused_ctx);
    assert_eq!(
        true,
        Arc::ptr_eq(reused_ctx.conn.ja4.as_ref().unwrap(), &another_fp)
    );
}

#[tokio::test]
async fn test_server_route_cache_versioned_and_unversioned() {
    use pingap_config::LocationConf;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    struct CountingRouteProvider {
        version: AtomicU64,
        get_calls: AtomicUsize,
        route: ArcSwap<Option<Arc<ServerLocationRoute>>>,
    }
    impl ServerLocationsProvider for CountingRouteProvider {
        fn get(&self, _name: &str) -> Option<Arc<ServerLocationRoute>> {
            self.get_calls.fetch_add(1, Ordering::Relaxed);
            self.route.load().as_ref().clone()
        }
        fn version(&self) -> u64 {
            self.version.load(Ordering::Acquire)
        }
    }

    let loc_v1 = Arc::new(
        Location::new(
            "loc_v1",
            &LocationConf {
                path: Some("/v1".to_string()),
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let route_v1 = Arc::new(ServerLocationRoute::build(
        vec!["loc_v1".to_string()],
        |_| Some(loc_v1.clone()),
    ));
    let versioned = Arc::new(CountingRouteProvider {
        version: AtomicU64::new(1),
        get_calls: AtomicUsize::new(0),
        route: ArcSwap::from_pointee(Some(route_v1)),
    });

    let mut server = new_server();
    server.server_locations_provider = versioned.clone();

    for _ in 0..3 {
        let mock_io = Builder::new()
            .read(b"GET /v1 HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::new();
        server
            .find_and_apply_location(&mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!("loc_v1", ctx.upstream.location.as_ref());
    }
    assert_eq!(1, versioned.get_calls.load(Ordering::Relaxed));

    // Bumping version refreshes the per-server cache once.
    let loc_v2 = Arc::new(
        Location::new(
            "loc_v2",
            &LocationConf {
                path: Some("/v2".to_string()),
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let route_v2 = Arc::new(ServerLocationRoute::build(
        vec!["loc_v2".to_string()],
        |_| Some(loc_v2.clone()),
    ));
    versioned.route.store(Arc::new(Some(route_v2)));
    versioned.version.store(2, Ordering::Release);

    let mock_io = Builder::new()
        .read(b"GET /v2 HTTP/1.1\r\nHost: a\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::new();
    server
        .find_and_apply_location(&mut session, &mut ctx)
        .await
        .unwrap();
    assert_eq!("loc_v2", ctx.upstream.location.as_ref());
    assert_eq!(2, versioned.get_calls.load(Ordering::Relaxed));

    // Unversioned provider (version == 0) bypasses the cache.
    let loc_u = Arc::new(
        Location::new(
            "loc_u",
            &LocationConf {
                path: Some("/u".to_string()),
                ..Default::default()
            },
        )
        .unwrap(),
    );
    struct UnversionedProvider {
        calls: AtomicUsize,
        route: Arc<ServerLocationRoute>,
    }
    impl ServerLocationsProvider for UnversionedProvider {
        fn get(&self, _name: &str) -> Option<Arc<ServerLocationRoute>> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Some(self.route.clone())
        }
    }
    let unversioned = Arc::new(UnversionedProvider {
        calls: AtomicUsize::new(0),
        route: Arc::new(ServerLocationRoute::build(
            vec!["loc_u".to_string()],
            |_| Some(loc_u.clone()),
        )),
    });
    let mut unv_server = new_server();
    unv_server.server_locations_provider = unversioned.clone();
    for _ in 0..2 {
        let mock_io = Builder::new()
            .read(b"GET /u HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::new();
        unv_server
            .find_and_apply_location(&mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!("loc_u", ctx.upstream.location.as_ref());
    }
    assert_eq!(2, unversioned.calls.load(Ordering::Relaxed));
}

#[tokio::test]
async fn test_server_runtime_hot_swap_and_access_log_routing() {
    let _access_log_lock = crate::access_log::ACCESS_LOG_TEST_LOCK.lock().await;

    const SERVER_NAME: &str = "runtime-hot-swap-test";
    let listeners = ListenerRegistry::new();

    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join("access.log");
    let initial_access_log =
        format!("{}?rolling=hourly&skip=^/health$ tiny", log_path.display());

    let mut base_conf = ServerConf {
        name: SERVER_NAME.to_string(),
        addr: "127.0.0.1:0".to_string(),
        access_log: Some(initial_access_log.clone()),
        error_template: "<html>{{content}}</html>".to_string(),
        strict_sni: false,
        enable_server_timing: false,
        downstream_read_timeout: Some(Duration::from_secs(5)),
        downstream_write_timeout: Some(Duration::from_secs(6)),
        h1_pipelining: false,
        ..Default::default()
    };

    let (tx, mut rx) = tokio::sync::mpsc::channel::<BytesMut>(8);
    let pingap_conf = PingapConfig::new(TEST_TOML.as_ref(), false).unwrap();
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    let config_manager = Arc::new(
        new_file_config_manager(&file.path().to_string_lossy()).unwrap(),
    );
    let ctx_template = AppContext {
        logger: Some(tx),
        config_manager,
        server_locations_provider: Arc::new({
            struct EmptyServerLocations;
            impl ServerLocationsProvider for EmptyServerLocations {
                fn get(
                    &self,
                    _name: &str,
                ) -> Option<Arc<crate::ServerLocationRoute>> {
                    None
                }
            }
            EmptyServerLocations
        }),
        location_provider: Arc::new({
            struct EmptyLocations;
            impl LocationProvider for EmptyLocations {
                fn get(&self, _name: &str) -> Option<Arc<Location>> {
                    None
                }
                fn stats(&self) -> HashMap<String, LocationStats> {
                    HashMap::new()
                }
            }
            EmptyLocations
        }),
        upstream_provider: Arc::new({
            struct EmptyUpstreams;
            impl UpstreamProvider for EmptyUpstreams {
                fn get(&self, _name: &str) -> Option<Arc<Upstream>> {
                    None
                }
                fn list(&self) -> Vec<(String, Arc<Upstream>)> {
                    vec![]
                }
            }
            EmptyUpstreams
        }),
        plugin_provider: Arc::new({
            struct EmptyPlugins;
            impl PluginProvider for EmptyPlugins {
                fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
                    None
                }
            }
            EmptyPlugins
        }),
        certificate_provider: Arc::new({
            struct EmptyCerts;
            impl CertificateProvider for EmptyCerts {
                fn get(&self, _sni: &str) -> Option<Arc<TlsCertificate>> {
                    None
                }
                fn list(&self) -> Arc<DynamicCertificates> {
                    Arc::new(AHashMap::new())
                }
                fn store(&self, _data: DynamicCertificates) {}
            }
            EmptyCerts
        }),
        listeners: listeners.clone(),
    };
    let _ = pingap_conf;

    let server = Server::new(&base_conf, ctx_template).unwrap();
    let runtime_ref = server.runtime.clone();
    // `check` must NOT register in ListenerRegistry.
    assert_eq!(false, listeners.contains_server(SERVER_NAME));

    let server_for_run = Server::new(
        &base_conf,
        AppContext {
            logger: server.access_logger.load().sender.clone(),
            config_manager: server.config_manager.clone(),
            server_locations_provider: server.server_locations_provider.clone(),
            location_provider: server.location_provider.clone(),
            upstream_provider: server.upstream_provider.clone(),
            plugin_provider: server.plugin_provider.clone(),
            certificate_provider: server.certificate_provider.clone(),
            listeners: listeners.clone(),
        },
    )
    .unwrap();
    let _services = server_for_run
        .run(Arc::new(configuration::ServerConf::default()))
        .unwrap();
    assert_eq!(true, listeners.contains_server(SERVER_NAME));
    // Point `server.runtime` and `server.access_logger` to the registered
    // server's handles so calling `server.logging` / `write_access_log`
    // observes the live swap too.
    let mut live_server = server;
    {
        let entry = listeners.server_entry(SERVER_NAME).unwrap();
        live_server.runtime = entry.runtime;
        live_server.access_logger = entry.access_logger;
    }
    drop(runtime_ref);

    // Compatible filter + format + runtime field updates swap in place
    // and keep the existing startup sender channel.
    let same_sink_new_filter =
        format!("{}?rolling=hourly&min_status=500 json", log_path.display());
    assert_eq!(
        true,
        can_hot_reload_server_access_log(
            SERVER_NAME,
            base_conf.access_log.as_ref(),
            Some(&same_sink_new_filter),
        )
    );
    let file_b_path = dir.path().join("other.log");
    let new_file_sink =
        format!("{}?rolling=hourly tiny", file_b_path.display());
    assert_eq!(
        true,
        can_hot_reload_server_access_log(
            SERVER_NAME,
            base_conf.access_log.as_ref(),
            Some(&new_file_sink),
        )
    );

    base_conf.access_log = Some(same_sink_new_filter.clone());
    base_conf.error_template = r#"{"err":"{{content}}"}"#.to_string();
    base_conf.strict_sni = true;
    base_conf.enable_server_timing = true;
    base_conf.downstream_read_timeout = Some(Duration::from_secs(12));
    base_conf.downstream_write_timeout = Some(Duration::from_secs(15));
    base_conf.h1_pipelining = true;

    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(SERVER_NAME, &base_conf)
            .unwrap()
    );
    {
        let rt = live_server.runtime.load();
        assert_eq!(true, rt.strict_sni);
        assert_eq!(true, rt.enable_server_timing);
        assert_eq!(Some(Duration::from_secs(12)), rt.downstream_read_timeout);
        assert_eq!(Some(Duration::from_secs(15)), rt.downstream_write_timeout);
        assert_eq!(true, rt.h1_pipelining);
        assert_eq!(true, rt.error_template.is_json());
        assert_eq!(false, rt.access_log_to_application);
        assert_eq!(true, rt.log_filter.is_some());
    }
    live_server.write_access_log(
        BytesMut::from("still-startup-rx"),
        live_server.runtime.load().access_log_to_application,
    );
    assert_eq!(BytesMut::from("still-startup-rx"), rx.recv().await.unwrap());

    // Invalid filter fails validation and leaves previous runtime & logger intact.
    let mut bad_conf = ServerConf {
        name: SERVER_NAME.to_string(),
        access_log: Some(format!(
            "{}?rolling=hourly&skip=( tiny",
            log_path.display()
        )),
        ..Default::default()
    };
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(SERVER_NAME, &bad_conf)
            .is_err()
    );
    assert_eq!(true, live_server.runtime.load().strict_sni);

    // Switching to application log swaps away from startup file channel.
    let app_log = "tiny".to_string();
    base_conf.access_log = Some(app_log.clone());
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(SERVER_NAME, &base_conf)
            .unwrap()
    );
    assert_eq!(true, live_server.runtime.load().access_log_to_application);
    assert_eq!(true, live_server.access_logger.load().to_application);
    assert_eq!(true, live_server.access_logger.load().sender.is_some());
    live_server.write_access_log(
        BytesMut::from("to-app-log"),
        live_server.runtime.load().access_log_to_application,
    );
    assert_eq!(true, rx.try_recv().is_err());

    // Helper to read all matching rolled/plain file lines in `dir` by prefix.
    let read_prefix = |prefix: &str| -> String {
        let mut out = String::new();
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(prefix) {
                out.push_str(&std::fs::read_to_string(entry.path()).unwrap());
            }
        }
        out
    };

    // Switching to a new file sink (`file_a`) writes real lines to `file_a`.
    let file_a_path = dir.path().join("live_a.log");
    let file_a_conf = format!("{}?rolling=never tiny", file_a_path.display());
    base_conf.access_log = Some(file_a_conf);
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(SERVER_NAME, &base_conf)
            .unwrap()
    );
    assert_eq!(false, live_server.runtime.load().access_log_to_application);
    live_server.write_access_log(
        BytesMut::from("line-in-file-a\n"),
        live_server.runtime.load().access_log_to_application,
    );

    // Switching from `file_a` -> `file_b` drops `file_a`'s sender (flushing it)
    // and routes subsequent lines to `file_b`.
    base_conf.access_log =
        Some(format!("{}?rolling=never tiny", file_b_path.display()));
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(SERVER_NAME, &base_conf)
            .unwrap()
    );
    live_server.write_access_log(
        BytesMut::from("line-in-file-b\n"),
        live_server.runtime.load().access_log_to_application,
    );

    // An unopenable sink fails cleanly and keeps `file_b` active!
    let blocking_file = dir.path().join("not_a_dir");
    std::fs::write(&blocking_file, b"x").unwrap();
    bad_conf.access_log =
        Some(format!("{}/bad.log tiny", blocking_file.display()));
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(SERVER_NAME, &bad_conf)
            .is_err()
    );
    live_server.write_access_log(
        BytesMut::from("still-in-file-b\n"),
        live_server.runtime.load().access_log_to_application,
    );

    // Disabling `access_log` clears `ActiveAccessLogger` (`sender = None`),
    // dropping `file_b`'s sender so it drains and flushes immediately.
    base_conf.access_log = None;
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(SERVER_NAME, &base_conf)
            .unwrap()
    );
    assert_eq!(true, live_server.access_logger.load().sender.is_none());

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let a = read_prefix("live_a.log");
        let b = read_prefix("other.log");
        if a.contains("line-in-file-a")
            && b.contains("line-in-file-b")
            && b.contains("still-in-file-b")
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for access logs: a={a:?}, b={b:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Unregistered server returns Ok(false).
    assert_eq!(
        false,
        listeners
            .try_reload_server_runtime("unregistered-server", &base_conf)
            .unwrap()
    );
}

#[test]
fn test_server_runtime_ip_acl_and_rate_drain_config() {
    let mut conf = ServerConf {
        name: "acl-rate-test".to_string(),
        allow_ips: Some(vec!["10.0.0.0/8".to_string()]),
        deny_ips: Some(vec!["10.0.0.99".to_string()]),
        min_send_rate: Some(4096),
        total_drain_timeout: Some(Duration::from_secs(9)),
        ..Default::default()
    };
    let rt = ServerRuntime::try_from_conf(&conf).unwrap();
    assert_eq!(true, rt.is_ip_allowed("10.0.0.5".parse().unwrap()));
    assert_eq!(false, rt.is_ip_allowed("10.0.0.99".parse().unwrap()));
    assert_eq!(false, rt.is_ip_allowed("192.168.1.1".parse().unwrap()));
    // IPv4-mapped IPv6 address canonicalizes cleanly.
    assert_eq!(true, rt.is_ip_allowed("::ffff:10.0.0.5".parse().unwrap()));
    assert_eq!(Some(4096), rt.min_send_rate);
    assert_eq!(Some(Duration::from_secs(9)), rt.total_drain_timeout);

    conf.allow_ips = Some(vec!["not-an-ip".to_string()]);
    assert_eq!(true, ServerRuntime::try_from_conf(&conf).is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn test_server_proxy_protocol_tlvs_reuse_and_plain_http_acl_hot_reload() {
    use pingora::protocols::GetSocketDigest;
    use std::os::unix::io::AsRawFd;
    use tokio::net::{TcpListener, TcpStream};

    const SERVER_NAME: &str = "acl-tlv-live-test";
    let listeners = ListenerRegistry::new();

    let dir = tempfile::tempdir().unwrap();
    let toml =
        TEST_TOML.replace("proxy_protocol = false", "proxy_protocol = true");
    let mut server = new_server_from(&toml, None);
    server.name = SERVER_NAME.to_string();
    if server.proxy_protocol_tlvs.is_none() {
        server.proxy_protocol_tlvs =
            Some(Arc::new(ProxyProtocolTlvStore::default()));
    }
    let store = server.proxy_protocol_tlvs.clone().unwrap();

    let _ = dir;
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    let config_manager = Arc::new(
        new_file_config_manager(&file.path().to_string_lossy()).unwrap(),
    );
    let mut base_conf = ServerConf {
        name: SERVER_NAME.to_string(),
        addr: "127.0.0.1:0".to_string(),
        proxy_protocol: true,
        allow_ips: Some(vec!["127.0.0.1".to_string()]),
        min_send_rate: Some(1024),
        total_drain_timeout: Some(Duration::from_secs(4)),
        ..Default::default()
    };
    let run_ctx = AppContext {
        logger: server.access_logger.load().sender.clone(),
        config_manager,
        server_locations_provider: server.server_locations_provider.clone(),
        location_provider: server.location_provider.clone(),
        upstream_provider: server.upstream_provider.clone(),
        plugin_provider: server.plugin_provider.clone(),
        certificate_provider: server.certificate_provider.clone(),
        listeners: listeners.clone(),
    };
    let _services = Server::new(&base_conf, run_ctx)
        .unwrap()
        .run(Arc::new(configuration::ServerConf::default()))
        .unwrap();
    server.runtime = listeners.server_entry(SERVER_NAME).unwrap().runtime;

    // Real connected socket gives Session a SocketDigest without TLS (`ssl_digest = None`).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut client = TcpStream::connect(addr).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(
        &mut client,
        b"GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n",
    )
    .await
    .unwrap();
    let (sock, _) = listener.accept().await.unwrap();
    let mut l4 = pingora::protocols::l4::stream::Stream::from(sock);
    let digest = Arc::new(pingora::protocols::SocketDigest::from_raw_fd(
        l4.as_raw_fd(),
    ));
    l4.set_socket_digest(pingora::protocols::SocketDigest::from_raw_fd(
        l4.as_raw_fd(),
    ));
    let real_digest = l4.get_socket_digest().unwrap();
    drop(digest);
    let expected_tlvs = Arc::new(pingap_core::ProxyProtocolTlvs {
        authority: Some("pp.example.com".to_string()),
        aws_vpce_id: Some("vpce-abc".to_string()),
        ..Default::default()
    });
    store.insert(&real_digest, expected_tlvs.clone());

    let mut session = Session::new_h1(Box::new(l4));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    assert_eq!(
        true,
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .is_ok()
    );
    assert_eq!(Some(expected_tlvs.clone()), ctx.conn.proxy_protocol_tlvs);

    // Verify persist_connection_context + on_connection_reuse carry TLVs across keepalive.
    let persisted = server.persist_connection_context(&session, &ctx).unwrap();
    let mut reused_ctx = Ctx::default();
    server.on_connection_reuse(&mut session, &mut reused_ctx, persisted);
    assert_eq!(true, reused_ctx.conn.reused);
    assert_eq!(Some(expected_tlvs), reused_ctx.conn.proxy_protocol_tlvs);

    // Hot-reload deny_ips to block 127.0.0.1; plain-HTTP early_request_filter rejects cleanly.
    base_conf.deny_ips = Some(vec!["127.0.0.1".to_string()]);
    base_conf.min_send_rate = Some(2048);
    base_conf.total_drain_timeout = Some(Duration::from_secs(7));
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(SERVER_NAME, &base_conf)
            .unwrap()
    );
    assert_eq!(Some(2048), server.runtime.load().min_send_rate);
    assert_eq!(
        Some(Duration::from_secs(7)),
        server.runtime.load().total_drain_timeout
    );

    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let mut client2 = TcpStream::connect(addr2).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(
        &mut client2,
        b"GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n",
    )
    .await
    .unwrap();
    let (sock2, _) = listener2.accept().await.unwrap();
    let mut l4_2 = pingora::protocols::l4::stream::Stream::from(sock2);
    l4_2.set_socket_digest(pingora::protocols::SocketDigest::from_raw_fd(
        l4_2.as_raw_fd(),
    ));
    let mut session2 = Session::new_h1(Box::new(l4_2));
    session2.read_request().await.unwrap();
    let mut ctx2 = Ctx::default();
    let err = server
        .early_request_filter(&mut session2, &mut ctx2)
        .await
        .unwrap_err();
    assert_eq!(pingora::ErrorType::ConnectionClosed, *err.etype());
}

#[cfg(unix)]
fn build_pp2_ssl_header(
    src_ip: [u8; 4],
    src_port: u16,
    sub_tlvs: &[(u8, &[u8])],
) -> Vec<u8> {
    let mut ssl_payload = vec![0x01, 0x00, 0x00, 0x00, 0x00];
    for (sub_type, val) in sub_tlvs {
        ssl_payload.push(*sub_type);
        ssl_payload.extend_from_slice(&(val.len() as u16).to_be_bytes());
        ssl_payload.extend_from_slice(val);
    }
    let mut tlv = vec![pingap_core::PP2_TYPE_SSL];
    tlv.extend_from_slice(&(ssl_payload.len() as u16).to_be_bytes());
    tlv.extend_from_slice(&ssl_payload);

    let mut payload = Vec::with_capacity(12 + tlv.len());
    payload.extend_from_slice(&src_ip);
    payload.extend_from_slice(&[198, 51, 100, 1]);
    payload.extend_from_slice(&src_port.to_be_bytes());
    payload.extend_from_slice(&443u16.to_be_bytes());
    payload.extend_from_slice(&tlv);

    let mut out = Vec::with_capacity(16 + payload.len());
    out.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
    out.push(0x21);
    out.push(0x11);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

#[cfg(unix)]
#[tokio::test]
async fn test_server_proxy_protocol_ssl_sub_tlvs_end_to_end() {
    use pingora::protocols::GetSocketDigest;
    use std::os::unix::io::AsRawFd;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    let toml =
        TEST_TOML.replace("proxy_protocol = false", "proxy_protocol = true");
    let mut server = new_server_from(&toml, None);
    if server.proxy_protocol_tlvs.is_none() {
        server.proxy_protocol_tlvs =
            Some(Arc::new(ProxyProtocolTlvStore::default()));
    }
    let store = server.proxy_protocol_tlvs.clone().unwrap();

    let pp2 = build_pp2_ssl_header(
        [192, 0, 2, 50],
        51234,
        &[
            (pingap_core::PP2_SUBTYPE_SSL_VERSION, b"TLSv1.3"),
            (pingap_core::PP2_SUBTYPE_SSL_CN, b"mtls-client.example"),
            (
                pingap_core::PP2_SUBTYPE_SSL_CIPHER,
                b"TLS_AES_256_GCM_SHA384",
            ),
        ],
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(&pp2).await.unwrap();
    client
        .write_all(
            b"GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\nX-PP-TLS-Ver: TLSv1.0\r\nX-PP-TLS-CN: spoofed.invalid\r\nX-PP-TLS-Cipher: RC4\r\n\r\n",
        )
        .await
        .unwrap();

    let (sock, _) = listener.accept().await.unwrap();
    let mut l4 = pingora::protocols::l4::stream::Stream::from(sock);
    l4.set_socket_digest(pingora::protocols::SocketDigest::from_raw_fd(
        l4.as_raw_fd(),
    ));

    let tlvs = crate::proxy_protocol::accept_with_tlvs(
        &mut l4,
        crate::proxy_protocol::TIMEOUTS,
        |ip| ip.is_loopback(),
    )
    .await
    .unwrap()
    .unwrap();
    let digest = l4.get_socket_digest().unwrap();
    store.insert(&digest, tlvs);

    let mut session = Session::new_h1(Box::new(l4));
    session.read_request().await.unwrap();

    let mut ctx = Ctx::default();
    assert_eq!(
        true,
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .is_ok()
    );
    assert_eq!(Some("192.0.2.50"), ctx.conn.remote_addr.as_deref());

    let location = Arc::new(
        Location::new(
            "pp-ssl-loc",
            &pingap_config::LocationConf {
                proxy_set_headers: Some(vec![
                    "x-pp-tls-ver:$proxy_protocol_tls_version".to_string(),
                    "x-pp-tls-cn:$proxy_protocol_tls_cn".to_string(),
                    "x-pp-tls-cipher:$proxy_protocol_tls_cipher".to_string(),
                ]),
                ..Default::default()
            },
        )
        .unwrap(),
    );
    ctx.upstream.location_instance = Some(location.clone());

    let mut upstream_req = session.req_header().clone();
    server
        .upstream_request_filter(&mut session, &mut upstream_req, &mut ctx)
        .await
        .unwrap();
    assert_eq!(
        "TLSv1.3",
        upstream_req
            .headers
            .get("x-pp-tls-ver")
            .unwrap()
            .to_str()
            .unwrap()
    );
    assert_eq!(
        "mtls-client.example",
        upstream_req
            .headers
            .get("x-pp-tls-cn")
            .unwrap()
            .to_str()
            .unwrap()
    );
    assert_eq!(
        "TLS_AES_256_GCM_SHA384",
        upstream_req
            .headers
            .get("x-pp-tls-cipher")
            .unwrap()
            .to_str()
            .unwrap()
    );

    let persisted = server.persist_connection_context(&session, &ctx).unwrap();
    let mut reused_ctx = Ctx::default();
    server.on_connection_reuse(&mut session, &mut reused_ctx, persisted);
    reused_ctx.upstream.location_instance = Some(location);
    let mut upstream_req2 = session.req_header().clone();
    server
        .upstream_request_filter(
            &mut session,
            &mut upstream_req2,
            &mut reused_ctx,
        )
        .await
        .unwrap();
    assert_eq!(
        "mtls-client.example",
        upstream_req2
            .headers
            .get("x-pp-tls-cn")
            .unwrap()
            .to_str()
            .unwrap()
    );
}

fn make_test_ca_and_crl(
    cn: &str,
    crl_serial: u64,
) -> (String, String, String, String) {
    use pingap_certificate::rcgen;
    let mut ca_params =
        rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer =
        rcgen::Issuer::from_ca_cert_pem(&ca_cert.pem(), &ca_key).unwrap();

    let leaf_params =
        rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

    let t1 = rcgen::date_time_ymd(2026, 1, 1);
    let t2 = rcgen::date_time_ymd(2036, 1, 1);
    let crl = rcgen::CertificateRevocationListParams {
        this_update: t1,
        next_update: t2,
        crl_number: rcgen::SerialNumber::from(crl_serial),
        issuing_distribution_point: None,
        revoked_certs: vec![rcgen::RevokedCertParams {
            serial_number: rcgen::SerialNumber::from(crl_serial),
            revocation_time: t1,
            reason_code: None,
            invalidity_date: None,
        }],
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    }
    .signed_by(&issuer)
    .unwrap();

    (
        ca_cert.pem(),
        crl.pem().unwrap(),
        leaf_cert.pem(),
        leaf_key.serialize_pem(),
    )
}

#[cfg(feature = "openssl")]
#[tokio::test]
async fn test_client_auth_per_sni_coalescing_421_guard() {
    use pingap_certificate::parse_certificates;
    use pingap_config::CertificateConf;

    struct MapCerts(Arc<DynamicCertificates>);
    impl CertificateProvider for MapCerts {
        fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>> {
            self.get_pair(sni).first().cloned()
        }
        fn get_pair(&self, sni: &str) -> pingap_certificate::CertificatePair {
            pingap_certificate::lookup_certificates(&self.0, sni)
        }
        fn list(&self) -> Arc<DynamicCertificates> {
            Arc::clone(&self.0)
        }
        fn store(&self, _data: DynamicCertificates) {}
    }

    let (ca_a, _, cert_a, key_a) = make_test_ca_and_crl("mtls-a.test", 1);
    let (ca_b, _, cert_b, key_b) = make_test_ca_and_crl("mtls-b.test", 2);
    let (_, _, cert_wild, key_wild) = make_test_ca_and_crl("*.wild.test", 3);
    let (_, _, cert_pub, key_pub) = make_test_ca_and_crl("public.test", 4);

    let configs = HashMap::from([
        (
            "mtls-a".to_string(),
            CertificateConf {
                domains: Some("mtls-a.test".to_string()),
                tls_cert: Some(cert_a),
                tls_key: Some(key_a),
                tls_client_ca: Some(ca_a.clone()),
                tls_client_auth: Some("require".to_string()),
                ..Default::default()
            },
        ),
        (
            "mtls-b".to_string(),
            CertificateConf {
                domains: Some("mtls-b.test".to_string()),
                tls_cert: Some(cert_b),
                tls_key: Some(key_b),
                tls_client_ca: Some(ca_b),
                tls_client_auth: Some("require".to_string()),
                ..Default::default()
            },
        ),
        (
            "opt".to_string(),
            CertificateConf {
                domains: Some("opt.test".to_string()),
                tls_cert: Some(cert_pub.clone()),
                tls_key: Some(key_pub.clone()),
                tls_client_ca: Some(ca_a.clone()),
                tls_client_auth: Some("optional".to_string()),
                ..Default::default()
            },
        ),
        (
            "wild".to_string(),
            CertificateConf {
                domains: Some("*.wild.test".to_string()),
                tls_cert: Some(cert_wild),
                tls_key: Some(key_wild),
                tls_client_ca: Some(ca_a),
                tls_client_auth: Some("require".to_string()),
                ..Default::default()
            },
        ),
        (
            "public".to_string(),
            CertificateConf {
                domains: Some("public.test".to_string()),
                tls_cert: Some(cert_pub.clone()),
                tls_key: Some(key_pub.clone()),
                tls_client_auth: Some("none".to_string()),
                ..Default::default()
            },
        ),
        (
            "default".to_string(),
            CertificateConf {
                is_default: Some(true),
                tls_cert: Some(cert_pub),
                tls_key: Some(key_pub),
                tls_client_auth: Some("none".to_string()),
                ..Default::default()
            },
        ),
    ]);
    let (parsed, errors) = parse_certificates(&configs);
    assert_eq!(true, errors.is_empty(), "{errors:?}");
    let mut server = new_server();
    server.certificate_provider = Arc::new(MapCerts(Arc::new(parsed)));
    server.update_runtime_for_test(|rt| rt.strict_sni = false);

    let p_a = server.listener_client_auth.handshake_state_for(
        server.certificate_provider.as_ref(),
        Some("mtls-a.test"),
        true,
    );
    let p_opt = server.listener_client_auth.handshake_state_for(
        server.certificate_provider.as_ref(),
        Some("opt.test"),
        false,
    );
    let p_wild = server.listener_client_auth.handshake_state_for(
        server.certificate_provider.as_ref(),
        Some("a.wild.test"),
        true,
    );
    assert_ne!(pingap_core::TlsHandshakeState::NONE, p_a);
    assert_eq!(p_a, p_wild);

    let run_req =
        async |server: &Server,
               sni: Option<&str>,
               host: &str,
               state: pingap_core::TlsHandshakeState| {
            let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let mock_io = Builder::new().read(req.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            ctx.conn.tls_version = Some("TLSv1.3".into());
            ctx.conn.tls_server_name = sni.map(Arc::from);
            ctx.conn.tls_handshake_state = state;
            server.early_request_filter(&mut session, &mut ctx).await
        };

    // 1. strict_sni = false: public (`NONE`) -> Host mtls-a.test (`require`) => 421.
    let err = run_req(
        &server,
        Some("public.test"),
        "mtls-a.test",
        pingap_core::TlsHandshakeState::NONE,
    )
    .await
    .unwrap_err();
    assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());

    // 2. mtls-a.test (CA-A) -> Host mtls-b.test (CA-B) => 421.
    let err = run_req(&server, Some("mtls-a.test"), "mtls-b.test", p_a)
        .await
        .unwrap_err();
    assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());

    // 3. opt.test (`optional`, no client cert) -> Host mtls-a.test (`require`) => 421.
    let err = run_req(&server, Some("opt.test"), "mtls-a.test", p_opt)
        .await
        .unwrap_err();
    assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());
    // Even with matching commitment without a verified client cert, Require rejects.
    let err = run_req(
        &server,
        Some("opt.test"),
        "mtls-a.test",
        p_a.with_client_cert_verified(false),
    )
    .await
    .unwrap_err();
    assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());

    // 4. Omitted SNI (`None`, `"*"` policy `NONE`) -> Host mtls-a.test => 421.
    let err = run_req(
        &server,
        None,
        "mtls-a.test",
        pingap_core::TlsHandshakeState::NONE,
    )
    .await
    .unwrap_err();
    assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());

    // 5. Same wildcard policy across coalesced hosts => allowed.
    assert_eq!(
        true,
        run_req(&server, Some("a.wild.test"), "b.wild.test:8443", p_wild)
            .await
            .is_ok()
    );
    assert_eq!(
        true,
        run_req(
            &server,
            Some("public.test"),
            "public.test",
            pingap_core::TlsHandshakeState::NONE,
        )
        .await
        .is_ok()
    );

    // 6. Keepalive reuse carries `tls_handshake_state` onto request 2 (both policy and ACME ALPN).
    let req1 = "GET / HTTP/1.1\r\nHost: mtls-a.test\r\n\r\n";
    let mut s1 =
        Session::new_h1(Box::new(Builder::new().read(req1.as_bytes()).build()));
    s1.read_request().await.unwrap();
    let mut ctx1 = Ctx::default();
    ctx1.conn.tls_version = Some("TLSv1.3".into());
    ctx1.conn.tls_handshake_state = p_a;
    let carried = server.persist_connection_context(&s1, &ctx1).unwrap();

    let req2 = "GET / HTTP/1.1\r\nHost: mtls-b.test\r\n\r\n";
    let mut s2 =
        Session::new_h1(Box::new(Builder::new().read(req2.as_bytes()).build()));
    s2.read_request().await.unwrap();
    let mut ctx2 = Ctx::default();
    server.on_connection_reuse(&mut s2, &mut ctx2, carried);
    assert_eq!(p_a, ctx2.conn.tls_handshake_state);
    ctx2.conn.tls_version = Some("TLSv1.3".into());
    let err = server
        .early_request_filter(&mut s2, &mut ctx2)
        .await
        .unwrap_err();
    assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());
}

#[cfg(feature = "openssl")]
#[tokio::test]
async fn test_client_auth_coalescing_and_strict_sni_multi_dot_host_421() {
    use pingap_certificate::{
        ClientAuthPolicy, ListenerClientAuth, parse_certificates,
    };
    use pingap_config::CertificateConf;

    struct MapCerts(Arc<DynamicCertificates>);
    impl CertificateProvider for MapCerts {
        fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>> {
            self.get_pair(sni).first().cloned()
        }
        fn get_pair(&self, sni: &str) -> pingap_certificate::CertificatePair {
            pingap_certificate::lookup_certificates(&self.0, sni)
        }
        fn list(&self) -> Arc<DynamicCertificates> {
            Arc::clone(&self.0)
        }
        fn store(&self, _data: DynamicCertificates) {}
    }

    let (ca_pem, _, cert_pub, key_pub) =
        make_test_ca_and_crl("public.example.com", 21);
    let listener_policy = ClientAuthPolicy::from_listener(
        "web",
        Some(&ca_pem),
        Some("require"),
        None,
    )
    .unwrap();
    let (parsed, errors) = parse_certificates(&HashMap::from([(
        "public".to_string(),
        CertificateConf {
            domains: Some("public.example.com".to_string()),
            tls_cert: Some(cert_pub),
            tls_key: Some(key_pub),
            tls_client_auth: Some("none".to_string()),
            ..Default::default()
        },
    )]));
    assert_eq!(true, errors.is_empty(), "{errors:?}");
    let cert_provider = Arc::new(MapCerts(Arc::new(parsed)));

    let toml_cfg = r#"
[upstreams.u_pub]
addrs = ["127.0.0.1:5000"]

[upstreams.u_catchall]
addrs = ["127.0.0.1:5001"]

[locations.public]
upstream = "u_pub"
host = "public.example.com"
path = "/"

[locations.catch_all]
upstream = "u_catchall"
path = "/"

[servers.web]
addr = "127.0.0.1:0"
locations = ["public", "catch_all"]
"#;
    let (mut server, _, _) = build_multi_route_server(
        toml_cfg,
        vec!["public".to_string(), "catch_all".to_string()],
        Some(cert_provider),
    );
    server.listener_client_auth = ListenerClientAuth::new(listener_policy);

    let run_req = async |server: &Server, sni: Option<&str>, host: &str| {
        let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let mock_io = Builder::new().read(req.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.conn.tls_version = Some("TLSv1.3".into());
        ctx.conn.tls_server_name = sni.map(Arc::from);
        ctx.conn.tls_handshake_state = pingap_core::TlsHandshakeState::NONE;
        let res = server.early_request_filter(&mut session, &mut ctx).await;
        (res, ctx)
    };

    for strict in [false, true] {
        server.update_runtime_for_test(|rt| rt.strict_sni = strict);

        // Single trailing dot stays synchronized across coalescing, strict_sni, and Location routing.
        for ok_host in ["public.example.com.", "public.example.com.:443"] {
            let (res, ctx) =
                run_req(&server, Some("public.example.com"), ok_host).await;
            assert_eq!(true, res.is_ok(), "strict={strict} host={ok_host}");
            assert_eq!(
                Some("public"),
                ctx.upstream
                    .location_instance
                    .as_deref()
                    .map(|loc| loc.name()),
                "strict={strict} host={ok_host}"
            );
        }

        // Multi-dot trailing Host must fail with 421 before reaching `catch_all` location.
        for bad_host in ["public.example.com..", "public.example.com..:443"] {
            let (res, ctx) =
                run_req(&server, Some("public.example.com"), bad_host).await;
            let err = res.unwrap_err();
            assert_eq!(
                pingora::ErrorType::HTTPStatus(421),
                *err.etype(),
                "strict={strict} host={bad_host}"
            );
            assert_eq!(
                true,
                ctx.upstream.location_instance.is_none(),
                "strict={strict} host={bad_host}"
            );
        }
    }
}

#[tokio::test]
async fn test_listener_client_auth_reload_and_coalescing() {
    const SERVER_NAME: &str = "listener-mtls-live-test";
    let listeners = ListenerRegistry::new();

    let dir = tempfile::tempdir().unwrap();
    let (ca_pem, crl1_pem, _, _) = make_test_ca_and_crl("listener.test", 10);
    let (_, crl2_pem, _, _) = make_test_ca_and_crl("listener.test", 11);
    let ca_path = dir.path().join("ca.pem");
    let crl_path = dir.path().join("crl.pem");
    std::fs::write(&ca_path, &ca_pem).unwrap();
    std::fs::write(&crl_path, &crl1_pem).unwrap();

    let base_toml = format!(
        r#"
[upstreams.charts]
addrs = ["127.0.0.1:5000"]

[locations.lo]
upstream = "charts"
path = "/"

[servers.{SERVER_NAME}]
addr = "127.0.0.1:0"
locations = ["lo"]
global_certificates = true
tls_client_ca = "{}"
tls_client_crl = "{}"
"#,
        ca_path.display(),
        crl_path.display()
    );
    let base_pingap_conf =
        PingapConfig::new(base_toml.as_bytes(), false).unwrap();
    let server_probe = new_server_from(&base_toml, None);
    let mut live_conf =
        parse_from_conf(base_pingap_conf.clone()).pop().unwrap();
    let server_for_run = Server::new(
        &live_conf,
        AppContext {
            logger: None,
            config_manager: server_probe.config_manager.clone(),
            server_locations_provider: server_probe
                .server_locations_provider
                .clone(),
            location_provider: server_probe.location_provider.clone(),
            upstream_provider: server_probe.upstream_provider.clone(),
            plugin_provider: server_probe.plugin_provider.clone(),
            certificate_provider: server_probe.certificate_provider.clone(),
            listeners: listeners.clone(),
        },
    )
    .unwrap();
    let _services = server_for_run
        .run(Arc::new(configuration::ServerConf::default()))
        .unwrap();

    let mut server = server_probe;
    server.listener_client_auth =
        listeners.server_entry(SERVER_NAME).unwrap().tls;
    let p_initial = server.listener_client_auth.policy_token();
    assert_ne!(pingap_core::TlsHandshakeState::NONE, p_initial);
    assert_eq!(
        Err(TlsAccessError::ClientAuthRejected),
        server.listener_client_auth.verify_handshake(
            server.certificate_provider.as_ref(),
            p_initial.with_client_cert_verified(false),
            || None,
        )
    );
    assert_eq!(
        Ok(()),
        server.listener_client_auth.verify_handshake(
            server.certificate_provider.as_ref(),
            p_initial.with_client_cert_verified(true),
            || None,
        )
    );

    // 1. Hot-reload runtime from `require` -> `optional`.
    live_conf.tls_client_auth = Some("optional".to_string());
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(SERVER_NAME, &live_conf)
            .unwrap()
    );
    let p_opt = server.listener_client_auth.policy_token();
    assert_ne!(p_initial, p_opt);
    assert_eq!(
        Ok(()),
        server.listener_client_auth.verify_handshake(
            server.certificate_provider.as_ref(),
            p_opt,
            || None,
        )
    );

    // Invalid CA refuses runtime reload without touching live policy.
    let mut bad_conf = live_conf;
    bad_conf.tls_client_ca =
        Some(dir.path().join("missing-ca.pem").to_string_lossy().into());
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(SERVER_NAME, &bad_conf)
            .is_err()
    );
    assert_eq!(p_opt, server.listener_client_auth.policy_token());

    // 2. File-watch reload picks up CRL update on disk and retries cleanly on transient invalid PEM.
    std::fs::write(&crl_path, "corrupt crl").unwrap();
    let (updated, errors) =
        listeners.reload_server_tls_files(&base_pingap_conf.servers);
    assert_eq!(true, updated.is_empty());
    assert_eq!(1, errors.len());
    assert_eq!(p_opt, server.listener_client_auth.policy_token());

    std::fs::write(&crl_path, &crl2_pem).unwrap();
    let (updated, errors) =
        listeners.reload_server_tls_files(&base_pingap_conf.servers);
    assert_eq!(vec![SERVER_NAME.to_string()], updated);
    assert_eq!(true, errors.is_empty());
    let p_reloaded = server.listener_client_auth.policy_token();
    assert_ne!(p_opt, p_reloaded);

    // Unchanged second pass is a no-op.
    let (updated, errors) =
        listeners.reload_server_tls_files(&base_pingap_conf.servers);
    assert_eq!(true, updated.is_empty());
    assert_eq!(true, errors.is_empty());

    // 3. Hot-reloaded listener policy enforces 421 even when `strict_sni = false`.
    let req = "GET / HTTP/1.1\r\nHost: inherit.test\r\n\r\n";
    let mut session =
        Session::new_h1(Box::new(Builder::new().read(req.as_bytes()).build()));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    ctx.conn.tls_version = Some("TLSv1.3".into());
    ctx.conn.tls_handshake_state = pingap_core::TlsHandshakeState::NONE;
    let err = server
        .early_request_filter(&mut session, &mut ctx)
        .await
        .unwrap_err();
    assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());
}

#[tokio::test]
async fn test_loopback_tls_ssl_digest_coalescing_421() {
    use pingap_certificate::parse_certificates;
    use pingap_config::CertificateConf;

    struct Cleanup {
        stop: tokio::sync::watch::Sender<bool>,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.stop.send(true);
        }
    }

    pingap_certificate::install_default_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (ca_pem, ca_der, leaf_pem, leaf_key, _, _, _, _) =
        build_server_test_ca_and_leaf("Loopback CA", &["*.example.com"], 1001);
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca_pem).unwrap();

    let be_hits = Arc::new(AtomicUsize::new(0));
    let be_hits_srv = be_hits.clone();
    let be_addr = spawn_http_test_backend(move |mut stream| {
        let be_hits_srv = be_hits_srv.clone();
        async move {
            use tokio::io::AsyncWriteExt;
            be_hits_srv.fetch_add(1, Ordering::Relaxed);
            let _ = read_http_head_and_body(&mut stream).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await;
        }
    })
    .await;

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = probe.local_addr().unwrap();
    drop(probe);

    let srv_name = format!("tls-loopback-{}", next_test_id());
    let toml_cfg = format!(
        r#"
[upstreams.up]
addrs = ["{be_addr}"]

[locations.lo]
upstream = "up"
path = "/"

[servers.{srv_name}]
addr = "{proxy_addr}"
locations = ["lo"]
global_certificates = true
"#
    );

    let (certs, errs) = parse_certificates(&HashMap::from([(
        "wild".to_string(),
        CertificateConf {
            domains: Some("*.example.com".to_string()),
            tls_cert: Some(leaf_pem),
            tls_key: Some(leaf_key),
            is_default: Some(true),
            ..Default::default()
        },
    )]));
    assert!(errs.is_empty(), "{errs:?}");

    struct StaticCerts(Arc<DynamicCertificates>);
    impl CertificateProvider for StaticCerts {
        fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>> {
            self.get_pair(sni).first().cloned()
        }
        fn get_pair(&self, sni: &str) -> pingap_certificate::CertificatePair {
            pingap_certificate::lookup_certificates(&self.0, sni)
        }
        fn list(&self) -> Arc<DynamicCertificates> {
            self.0.clone()
        }
        fn store(&self, _data: DynamicCertificates) {}
    }

    let (server, server_name, pingap_conf) = build_multi_route_server(
        &toml_cfg,
        vec!["lo".to_string()],
        Some(Arc::new(StaticCerts(Arc::new(certs)))),
    );
    let listeners = server.listeners.clone();
    let mut live_conf = parse_from_conf(pingap_conf).pop().unwrap();
    let mut services = server
        .run(Arc::new(configuration::ServerConf::default()))
        .unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let _cleanup = Cleanup { stop: stop_tx };
    let srv_task = tokio::spawn(async move {
        let (tx, _rx) = tokio::sync::watch::channel(false);
        let notifier = pingora::services::ServiceReadyNotifier::new(tx);
        #[cfg(unix)]
        services.lb.start_service(None, stop_rx, 1, notifier).await;
        #[cfg(not(unix))]
        services.lb.start_service(stop_rx, 1, notifier).await;
    });

    #[cfg(feature = "openssl")]
    {
        use pingora::tls::ssl::{SslConnector, SslMethod, SslVerifyMode};
        use std::io::{ErrorKind, Read, Write};

        let _ = ca_der;
        let srv_name_c = server_name.clone();
        let ca_path_c = ca_path.to_string_lossy().into_owned();
        let listeners_c = listeners.clone();
        tokio::task::spawn_blocking(move || {
            let tcp = loop {
                match std::net::TcpStream::connect_timeout(
                    &proxy_addr,
                    Duration::from_secs(1),
                ) {
                    Ok(s) => break s,
                    Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                        std::thread::sleep(Duration::from_millis(20));
                    },
                    Err(e) => panic!("connect failed: {e}"),
                }
            };
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
            let mut connector =
                SslConnector::builder(SslMethod::tls()).unwrap();
            connector.set_verify(SslVerifyMode::NONE);
            let ssl = connector
                .build()
                .configure()
                .unwrap()
                .into_ssl("a.example.com")
                .unwrap();
            let mut tls = ssl.connect(tcp).unwrap();

            let read_frame = |tls: &mut pingora::tls::ssl::SslStream<
                std::net::TcpStream,
            >|
             -> String {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                let mut content_len: Option<usize> = None;
                let mut head_end = 0usize;
                loop {
                    match tls.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if content_len.is_none()
                                && let Some(pos) =
                                    buf.windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                head_end = pos + 4;
                                let head = String::from_utf8_lossy(&buf[..pos]);
                                content_len = Some(
                                    head.lines()
                                        .find_map(|l| {
                                            let (k, v) = l.split_once(':')?;
                                            k.eq_ignore_ascii_case("content-length")
                                                .then(|| v.trim().parse::<usize>().ok())
                                                .flatten()
                                        })
                                        .unwrap_or(0),
                                );
                            }
                            if let Some(len) = content_len
                                && buf.len() >= head_end + len
                            {
                                break;
                            }
                        },
                    }
                }
                String::from_utf8_lossy(&buf).into_owned()
            };

            // First keepalive request succeeds (200 OK).
            tls.write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
                .unwrap();
            tls.flush().unwrap();
            let r1 = read_frame(&mut tls);
            assert!(r1.starts_with("HTTP/1.1 200 OK"), "{r1}");

            // Enable listener mTLS requirement live; existing connection policy (0)
            // now mismatches expected listener policy -> 421 Misdirected Request.
            live_conf.tls_client_ca = Some(ca_path_c);
            live_conf.tls_client_auth = None;
            assert_eq!(
                true,
                listeners_c
                    .try_reload_server_runtime(&srv_name_c, &live_conf)
                    .unwrap()
            );

            tls.write_all(
                b"GET / HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            tls.flush().unwrap();
            let r2 = read_frame(&mut tls);
            assert!(r2.starts_with("HTTP/1.1 421"), "{r2}");
        })
        .await
        .unwrap();
    }
    #[cfg(feature = "tls-rustls")]
    {
        use pingora::tls::{
            CertificateDer, ClientConfig, RootCertStore, ServerName,
            TlsConnector,
        };
        use std::io::ErrorKind;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tcp = loop {
            match tokio::net::TcpStream::connect(proxy_addr).await {
                Ok(s) => break s,
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                },
                Err(e) => panic!("connect failed: {e}"),
            }
        };
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(ca_der)).unwrap();
        let client_cfg = Arc::new(
            ClientConfig::builder_with_provider(
                pingap_certificate::default_crypto_provider(),
            )
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
        let connector = TlsConnector::from(client_cfg);
        let mut tls = connector
            .connect(ServerName::try_from("a.example.com").unwrap(), tcp)
            .await
            .unwrap();

        async fn read_tls_http_frame(
            tls: &mut pingora::tls::ClientTlsStream<tokio::net::TcpStream>,
        ) -> String {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            let mut content_len: Option<usize> = None;
            let mut head_end = 0usize;
            loop {
                match tokio::time::timeout(
                    Duration::from_secs(2),
                    tls.read(&mut tmp),
                )
                .await
                {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(n)) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if content_len.is_none()
                            && let Some(pos) =
                                buf.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            head_end = pos + 4;
                            let head = String::from_utf8_lossy(&buf[..pos]);
                            content_len = Some(
                                head.lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        k.eq_ignore_ascii_case("content-length")
                                            .then(|| {
                                                v.trim().parse::<usize>().ok()
                                            })
                                            .flatten()
                                    })
                                    .unwrap_or(0),
                            );
                        }
                        if let Some(len) = content_len
                            && buf.len() >= head_end + len
                        {
                            break;
                        }
                    },
                }
            }
            String::from_utf8_lossy(&buf).into_owned()
        }

        tls.write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        tls.flush().await.unwrap();
        let r1 = read_tls_http_frame(&mut tls).await;
        assert!(r1.starts_with("HTTP/1.1 200 OK"), "{r1}");

        live_conf.tls_client_ca = Some(ca_path.to_string_lossy().into_owned());
        live_conf.tls_client_auth = None;
        assert_eq!(
            true,
            listeners
                .try_reload_server_runtime(&server_name, &live_conf)
                .unwrap()
        );

        tls.write_all(
            b"GET / HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();
        let r2 = read_tls_http_frame(&mut tls).await;
        assert!(r2.starts_with("HTTP/1.1 421"), "{r2}");
    }

    drop(_cleanup);
    let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
}

#[cfg(feature = "openssl")]
#[tokio::test]
async fn test_openssl_loopback_tls_per_sni_coalescing_and_acme_421() {
    use pingap_certificate::{
        parse_certificates, remove_acme_alpn_cert, set_acme_alpn_cert,
    };
    use pingap_config::CertificateConf;
    use pingora::tls::pkey::PKey;
    use pingora::tls::ssl::{SslConnector, SslMethod, SslVerifyMode};
    use pingora::tls::x509::X509;
    use std::io::{ErrorKind, Read, Write};

    struct Cleanup {
        acme_domain: String,
        stop: tokio::sync::watch::Sender<bool>,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.stop.send(true);
            remove_acme_alpn_cert(&self.acme_domain);
        }
    }

    let (ca_a, _, leaf_a, key_a, client_a, client_a_key, _, _) =
        build_server_test_ca_and_leaf("CA A", &["a.test"], 101);
    let (ca_b, _, leaf_b, key_b, _, _, _, _) =
        build_server_test_ca_and_leaf("CA B", &["b.test"], 102);
    let (_, _, def_leaf, def_key, _, _, _, _) =
        build_server_test_ca_and_leaf("Def CA", &["def.test"], 103);

    let be_hits = Arc::new(AtomicUsize::new(0));
    let be_hits_srv = be_hits.clone();
    let be_addr = spawn_http_test_backend(move |mut stream| {
        let be_hits_srv = be_hits_srv.clone();
        async move {
            use tokio::io::AsyncWriteExt;
            be_hits_srv.fetch_add(1, Ordering::Relaxed);
            let _ = read_http_head_and_body(&mut stream).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await;
        }
    })
    .await;

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = probe.local_addr().unwrap();
    drop(probe);

    let srv_name = format!("tls-sni-421-{}", next_test_id());
    let acme_domain = format!("acme-421-{}.test", next_test_id());
    let toml_cfg = format!(
        r#"
[upstreams.up]
addrs = ["{be_addr}"]

[locations.lo]
upstream = "up"
path = "/"

[servers.{srv_name}]
addr = "{proxy_addr}"
locations = ["lo"]
global_certificates = true
"#
    );

    let (certs, errs) = parse_certificates(&HashMap::from([
        (
            "a".to_string(),
            CertificateConf {
                domains: Some("a.test".to_string()),
                tls_cert: Some(leaf_a),
                tls_key: Some(key_a),
                tls_client_ca: Some(ca_a),
                tls_client_auth: Some("require".to_string()),
                ..Default::default()
            },
        ),
        (
            "b".to_string(),
            CertificateConf {
                domains: Some("b.test".to_string()),
                tls_cert: Some(leaf_b),
                tls_key: Some(key_b),
                tls_client_ca: Some(ca_b),
                tls_client_auth: Some("require".to_string()),
                ..Default::default()
            },
        ),
        (
            "def".to_string(),
            CertificateConf {
                is_default: Some(true),
                tls_cert: Some(def_leaf.clone()),
                tls_key: Some(def_key.clone()),
                ..Default::default()
            },
        ),
    ]));
    assert!(errs.is_empty(), "{errs:?}");

    struct StaticCerts(Arc<DynamicCertificates>);
    impl CertificateProvider for StaticCerts {
        fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>> {
            self.get_pair(sni).first().cloned()
        }
        fn get_pair(&self, sni: &str) -> pingap_certificate::CertificatePair {
            pingap_certificate::lookup_certificates(&self.0, sni)
        }
        fn list(&self) -> Arc<DynamicCertificates> {
            self.0.clone()
        }
        fn store(&self, _data: DynamicCertificates) {}
        fn has_client_auth_overrides(&self) -> bool {
            self.0.values().any(|c| c.has_client_auth_override())
        }
    }

    set_acme_alpn_cert(&acme_domain, def_leaf.as_bytes(), def_key.as_bytes())
        .unwrap();
    let certs_arc = Arc::new(certs);
    let cert_provider: Arc<dyn CertificateProvider> =
        Arc::new(StaticCerts(Arc::clone(&certs_arc)));
    let (guard_srv, _, _) = build_multi_route_server(
        &toml_cfg,
        vec!["lo".to_string()],
        Some(Arc::clone(&cert_provider)),
    );
    let (server, _, _) = build_multi_route_server(
        &toml_cfg,
        vec!["lo".to_string()],
        Some(Arc::clone(&cert_provider)),
    );
    let mut services = server
        .run(Arc::new(configuration::ServerConf::default()))
        .unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let _cleanup = Cleanup {
        acme_domain: acme_domain.clone(),
        stop: stop_tx,
    };
    let srv_task = tokio::spawn(async move {
        let (tx, _rx) = tokio::sync::watch::channel(false);
        let notifier = pingora::services::ServiceReadyNotifier::new(tx);
        #[cfg(unix)]
        services.lb.start_service(None, stop_rx, 1, notifier).await;
        #[cfg(not(unix))]
        services.lb.start_service(stop_rx, 1, notifier).await;
    });

    let acme_domain_loop = acme_domain.clone();
    tokio::task::spawn_blocking(move || {
        let read_frame = |tls: &mut pingora::tls::ssl::SslStream<
            std::net::TcpStream,
        >|
         -> String {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            let mut content_len: Option<usize> = None;
            let mut head_end = 0usize;
            loop {
                match tls.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if content_len.is_none()
                            && let Some(pos) =
                                buf.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            head_end = pos + 4;
                            let head = String::from_utf8_lossy(&buf[..pos]);
                            content_len = Some(
                                head.lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        k.eq_ignore_ascii_case(
                                            "content-length",
                                        )
                                        .then(|| {
                                            v.trim().parse::<usize>().ok()
                                        })
                                        .flatten()
                                    })
                                    .unwrap_or(0),
                            );
                        }
                        if let Some(len) = content_len
                            && buf.len() >= head_end + len
                        {
                            break;
                        }
                    },
                }
            }
            String::from_utf8_lossy(&buf).into_owned()
        };

        let connect_tcp = || loop {
            match std::net::TcpStream::connect_timeout(
                &proxy_addr,
                Duration::from_secs(1),
            ) {
                Ok(s) => {
                    let _ =
                        s.set_read_timeout(Some(Duration::from_secs(2)));
                    break s;
                },
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                    std::thread::sleep(Duration::from_millis(20));
                },
                Err(e) => panic!("connect failed: {e}"),
            }
        };

        // 1. Handshake as `a.test` with CA-A client cert; coalescing `Host: b.test` -> 421.
        let mut b1 = SslConnector::builder(SslMethod::tls()).unwrap();
        b1.set_verify(SslVerifyMode::NONE);
        let x509 = X509::from_pem(client_a.as_bytes()).unwrap();
        let pkey =
            PKey::private_key_from_pem(client_a_key.as_bytes()).unwrap();
        b1.set_certificate(&x509).unwrap();
        b1.set_private_key(&pkey).unwrap();
        let ssl1 =
            b1.build().configure().unwrap().into_ssl("a.test").unwrap();
        let mut tls1 = ssl1.connect(connect_tcp()).unwrap();

        tls1.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
            .unwrap();
        tls1.flush().unwrap();
        let ok = read_frame(&mut tls1);
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");

        tls1.write_all(
            b"GET / HTTP/1.1\r\nHost: b.test\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        tls1.flush().unwrap();
        let misdirected = read_frame(&mut tls1);
        assert!(misdirected.starts_with("HTTP/1.1 421"), "{misdirected}");

        // 2. ALPN `acme-tls/1` completes TLS handshake on the ticketless ACME context
        //    and closes immediately via Pingora's custom ALPN session handler without
        //    forwarding HTTP application traffic to upstream backends.
        let mut b2 = SslConnector::builder(SslMethod::tls()).unwrap();
        b2.set_verify(SslVerifyMode::NONE);
        let mut ssl2 = b2
            .build()
            .configure()
            .unwrap()
            .into_ssl(&acme_domain_loop)
            .unwrap();
        ssl2.set_alpn_protos(b"\x0aacme-tls/1").unwrap();
        let mut tls2 = ssl2.connect(connect_tcp()).unwrap();
        assert_eq!(
            Some(b"acme-tls/1".as_slice()),
            tls2.ssl().selected_alpn_protocol()
        );
        let _ = tls2.write_all(
            format!(
                "GET / HTTP/1.1\r\nHost: {acme_domain_loop}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        );
        let _ = tls2.flush();
        let acme_resp = read_frame(&mut tls2);
        assert!(acme_resp.is_empty(), "{acme_resp}");
    })
    .await
    .unwrap();
    assert_eq!(1, be_hits.load(Ordering::Relaxed));

    // Defense-in-depth HTTP guard: if an `acme-tls/1` TLS stream ever enters
    // `early_request_filter` -> `check_client_auth_coalescing`, it fails with 421.
    {
        use pingap_certificate::{GlobalCertificate, TlsSettingParams};
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use pingora::protocols::tls::server::handshake_with_callback;
        use pingora::tls::ssl::{
            SslAcceptor, SslConnector, SslMethod, SslVerifyMode,
        };

        let global_cert = GlobalCertificate::new(Arc::clone(&cert_provider));
        let mut tls_settings = global_cert
            .new_tls_settings(&TlsSettingParams {
                server_name: "acme-guard".to_string(),
                ..Default::default()
            })
            .unwrap();
        let acceptor = std::mem::replace(
            &mut *tls_settings,
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap(),
        )
        .build();
        let acme_listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let acme_addr = acme_listener.local_addr().unwrap();
        let acme_host = acme_domain.clone();
        let cli_task = tokio::task::spawn_blocking(move || {
            let tcp = std::net::TcpStream::connect(acme_addr).unwrap();
            let mut b = SslConnector::builder(SslMethod::tls()).unwrap();
            b.set_verify(SslVerifyMode::NONE);
            let mut ssl =
                b.build().configure().unwrap().into_ssl(&acme_host).unwrap();
            ssl.set_alpn_protos(b"\x0aacme-tls/1").unwrap();
            let mut tls = ssl.connect(tcp).unwrap();
            tls.write_all(
                format!("GET / HTTP/1.1\r\nHost: {acme_host}\r\n\r\n")
                    .as_bytes(),
            )
            .unwrap();
            tls.flush().unwrap();
            tls
        });
        let (sock, _) = acme_listener.accept().await.unwrap();
        let tls_stream = handshake_with_callback(
            &acceptor,
            L4Stream::from(sock),
            &global_cert,
        )
        .await
        .unwrap();
        let mut session = Session::new_h1(Box::new(tls_stream));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::new();
        guard_srv.initialize_context(&mut session, &mut ctx);
        assert_eq!(
            pingap_core::TlsHandshakeState::ACME_ALPN,
            ctx.conn.tls_handshake_state
        );
        let err = guard_srv
            .check_client_auth_coalescing(&session, &ctx)
            .unwrap_err();
        assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());
        drop(session);
        let _ = cli_task.await;
    }

    drop(_cleanup);
    let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
}

#[tokio::test]
async fn test_live_server_modules_grpc_web_hot_reload() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct Cleanup(tokio::sync::watch::Sender<bool>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.0.send(true);
        }
    }

    let seen_ct = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
    let seen_ct_srv = seen_ct.clone();
    let be_addr = spawn_http_test_backend(move |mut stream| {
        let seen_ct_srv = seen_ct_srv.clone();
        async move {
            let req = read_http_head_and_body(&mut stream).await;
            let ct = req
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("content-type")
                        .then(|| v.trim().to_string())
                })
                .unwrap_or_default();
            seen_ct_srv.lock().push(ct);
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/grpc+proto\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await;
        }
    })
    .await;

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = probe.local_addr().unwrap();
    drop(probe);

    let srv_name = format!("grpc-web-reload-{}", next_test_id());
    let toml_cfg = format!(
        r#"
[upstreams.up]
addrs = ["{be_addr}"]

[locations.lo]
upstream = "up"
path = "/"
grpc_web = true

[servers.{srv_name}]
addr = "{proxy_addr}"
locations = ["lo"]
"#
    );
    let (server, server_name, pingap_conf) =
        build_multi_route_server(&toml_cfg, vec!["lo".to_string()], None);
    let runtime_handle = server.runtime.clone();
    let listeners = server.listeners.clone();
    let mut live_conf = parse_from_conf(pingap_conf).pop().unwrap();
    let mut services = server
        .run(Arc::new(configuration::ServerConf::default()))
        .unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let _cleanup = Cleanup(stop_tx);
    let srv_task = tokio::spawn(async move {
        let (tx, _rx) = tokio::sync::watch::channel(false);
        let notifier = pingora::services::ServiceReadyNotifier::new(tx);
        #[cfg(unix)]
        services.lb.start_service(None, stop_rx, 1, notifier).await;
        #[cfg(not(unix))]
        services.lb.start_service(stop_rx, 1, notifier).await;
    });

    let send_grpc_web = async || -> String {
        let mut client = loop {
            match tokio::net::TcpStream::connect(proxy_addr).await {
                Ok(s) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                },
                Err(e) => panic!("connect failed: {e}"),
            }
        };
        client
            .write_all(
                b"POST / HTTP/1.1\r\nHost: a\r\nContent-Type: application/grpc-web+proto\r\nContent-Length: 5\r\nConnection: close\r\n\r\n\0\0\0\0\0",
            )
            .await
            .unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    };

    // Initially modules is None -> 500 error.
    assert_eq!(false, runtime_handle.load().enabled_grpc_web);
    let resp = send_grpc_web().await;
    assert_eq!(true, resp.starts_with("HTTP/1.1 500"), "{resp}");
    assert_eq!(0, seen_ct.lock().len());

    // Hot-reload modules = ["grpc-web"] -> bridge activates.
    live_conf.modules = Some(vec!["grpc-web".to_string()]);
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(&server_name, &live_conf)
            .unwrap()
    );
    assert_eq!(true, runtime_handle.load().enabled_grpc_web);
    let resp = send_grpc_web().await;
    assert_eq!(true, resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert_eq!(vec!["application/grpc+proto".to_string()], *seen_ct.lock());

    // Hot-reload modules = None -> returns 500 again.
    live_conf.modules = None;
    assert_eq!(
        true,
        listeners
            .try_reload_server_runtime(&server_name, &live_conf)
            .unwrap()
    );
    assert_eq!(false, runtime_handle.load().enabled_grpc_web);
    let resp = send_grpc_web().await;
    assert_eq!(true, resp.starts_with("HTTP/1.1 500"), "{resp}");

    drop(_cleanup);
    let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
}

#[tokio::test]
async fn test_ja4_hot_reload_allocates_tls_store_and_clears_reused_conn() {
    use pingap_core::Ja4Fingerprint;
    use pingap_core::ja4::testing::spec_example_body;

    // A TLS server (`global_certificates = true`) allocates `Ja4Store`
    // even when `ja4` starts as `false`, whereas a plain HTTP server does not.
    let tls_toml = r#"
[upstreams.up]
addrs = ["127.0.0.1:9999"]
[locations.lo]
upstream = "up"
path = "/"
[servers.tls]
addr = "127.0.0.1:0"
locations = ["lo"]
global_certificates = true
ja4 = false
"#;
    let tls_server = new_server_from(tls_toml, None);
    assert_eq!(true, tls_server.ja4.is_some());
    assert_eq!(false, tls_server.runtime.load().enabled_ja4);

    let plain_server = new_server();
    assert_eq!(false, plain_server.ja4.is_some());

    // Toggling `enabled_ja4` true -> false clears `ctx.conn.ja4` on a
    // reused HTTP/1 keep-alive connection.
    tls_server.update_runtime_for_test(|rt| rt.enabled_ja4 = true);
    let fp = Arc::new(
        Ja4Fingerprint::from_client_hello(&spec_example_body())
            .expect("spec example"),
    );
    let req = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let mock_io = Builder::new().read(req).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let mut ctx = Ctx::new();
    ctx.conn.ja4 = Some(fp.clone());
    let carried = tls_server
        .persist_connection_context(&session, &ctx)
        .expect("carried state");

    let mut reused_enabled = Ctx::new();
    tls_server.on_connection_reuse(&mut session, &mut reused_enabled, carried);
    tls_server.initialize_context(&mut session, &mut reused_enabled);
    assert_eq!(
        Some(fp.ja4()),
        reused_enabled.conn.ja4.as_deref().map(|f| f.ja4())
    );

    let carried = tls_server
        .persist_connection_context(&session, &reused_enabled)
        .expect("carried state");
    tls_server.update_runtime_for_test(|rt| rt.enabled_ja4 = false);
    let mut reused_disabled = Ctx::new();
    tls_server.on_connection_reuse(&mut session, &mut reused_disabled, carried);
    tls_server.initialize_context(&mut session, &mut reused_disabled);
    assert_eq!(true, reused_disabled.conn.ja4.is_none());
}

#[cfg(feature = "openssl")]
#[tokio::test]
async fn test_openssl_loopback_ja4_hot_reload_on_tls_listener() {
    use pingap_certificate::{
        CertificateProvider, DynamicCertificates, TlsCertificate,
        parse_certificates,
    };
    use pingap_config::CertificateConf;
    use pingora::tls::ssl::{SslConnector, SslMethod, SslVerifyMode};
    use std::io::{ErrorKind, Read, Write};
    use std::sync::Mutex;

    struct Cleanup {
        stop: tokio::sync::watch::Sender<bool>,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.stop.send(true);
        }
    }

    let (_, _, leaf_pem, leaf_key, _, _, _, _) =
        build_server_test_ca_and_leaf("JA4 CA", &["*.ja4.test"], 104);

    let seen_ja4: Arc<Mutex<Vec<Option<String>>>> =
        Arc::new(Mutex::new(Vec::new()));
    let seen_ja4_srv = seen_ja4.clone();
    let be_addr = spawn_http_test_backend(move |mut stream| {
        let seen_ja4_srv = seen_ja4_srv.clone();
        async move {
            use tokio::io::AsyncWriteExt;
            loop {
                let req_text = read_http_head_and_body(&mut stream).await;
                if req_text.is_empty() {
                    break;
                }
                let header_val = req_text.lines().find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("x-ja4")
                        .then(|| v.trim().to_string())
                });
                seen_ja4_srv.lock().unwrap().push(header_val);
                if stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                    )
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    })
    .await;

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = probe.local_addr().unwrap();
    drop(probe);

    let srv_name = format!("tls-ja4-reload-{}", next_test_id());
    let toml_cfg = format!(
        r#"
[upstreams.up]
addrs = ["{be_addr}"]

[locations.lo]
upstream = "up"
path = "/"
proxy_set_headers = ["X-Ja4: $ja4"]

[servers.{srv_name}]
addr = "{proxy_addr}"
locations = ["lo"]
global_certificates = true
ja4 = false
"#
    );

    let (certs, errs) = parse_certificates(&HashMap::from([(
        "wild".to_string(),
        CertificateConf {
            domains: Some("*.ja4.test".to_string()),
            tls_cert: Some(leaf_pem),
            tls_key: Some(leaf_key),
            is_default: Some(true),
            ..Default::default()
        },
    )]));
    assert!(errs.is_empty(), "{errs:?}");

    struct StaticCerts(Arc<DynamicCertificates>);
    impl CertificateProvider for StaticCerts {
        fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>> {
            self.get_pair(sni).first().cloned()
        }
        fn get_pair(&self, sni: &str) -> pingap_certificate::CertificatePair {
            pingap_certificate::lookup_certificates(&self.0, sni)
        }
        fn list(&self) -> Arc<DynamicCertificates> {
            self.0.clone()
        }
        fn store(&self, _data: DynamicCertificates) {}
    }

    let (server, server_name, pingap_conf) = build_multi_route_server(
        &toml_cfg,
        vec!["lo".to_string()],
        Some(Arc::new(StaticCerts(Arc::new(certs)))),
    );
    let listeners = server.listeners.clone();
    let mut live_conf = parse_from_conf(pingap_conf).pop().unwrap();
    let mut services = server
        .run(Arc::new(configuration::ServerConf::default()))
        .unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let _cleanup = Cleanup { stop: stop_tx };
    let srv_task = tokio::spawn(async move {
        let (tx, _rx) = tokio::sync::watch::channel(false);
        let notifier = pingora::services::ServiceReadyNotifier::new(tx);
        #[cfg(unix)]
        services.lb.start_service(None, stop_rx, 1, notifier).await;
        #[cfg(not(unix))]
        services.lb.start_service(stop_rx, 1, notifier).await;
    });

    let srv_name_c = server_name.clone();
    let listeners_c = listeners.clone();
    tokio::task::spawn_blocking(move || {
        let connect_tls = || {
            let tcp = loop {
                match std::net::TcpStream::connect_timeout(
                    &proxy_addr,
                    Duration::from_secs(1),
                ) {
                    Ok(s) => break s,
                    Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                        std::thread::sleep(Duration::from_millis(20));
                    },
                    Err(e) => panic!("connect failed: {e}"),
                }
            };
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
            let mut connector =
                SslConnector::builder(SslMethod::tls()).unwrap();
            connector.set_verify(SslVerifyMode::NONE);
            let ssl = connector
                .build()
                .configure()
                .unwrap()
                .into_ssl("a.ja4.test")
                .unwrap();
            ssl.connect(tcp).unwrap()
        };

        let read_frame = |tls: &mut pingora::tls::ssl::SslStream<
            std::net::TcpStream,
        >|
         -> String {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            let mut content_len: Option<usize> = None;
            let mut head_end = 0usize;
            loop {
                match tls.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if content_len.is_none()
                            && let Some(pos) =
                                buf.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            head_end = pos + 4;
                            let head = String::from_utf8_lossy(&buf[..pos]);
                            content_len = Some(
                                head.lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        k.eq_ignore_ascii_case("content-length")
                                            .then(|| {
                                                v.trim().parse::<usize>().ok()
                                            })
                                            .flatten()
                                    })
                                    .unwrap_or(0),
                            );
                        }
                        if let Some(len) = content_len
                            && buf.len() >= head_end + len
                        {
                            break;
                        }
                    },
                }
            }
            String::from_utf8_lossy(&buf).into_owned()
        };

        // Connection 1 with `ja4 = false`: no fingerprint forwarded.
        let mut tls1 = connect_tls();
        tls1.write_all(
            b"GET / HTTP/1.1\r\nHost: a.ja4.test\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        tls1.flush().unwrap();
        let r1 = read_frame(&mut tls1);
        assert!(r1.starts_with("HTTP/1.1 200 OK"), "{r1}");

        // Enable `ja4 = true` live.
        live_conf.ja4 = true;
        assert_eq!(
            true,
            listeners_c
                .try_reload_server_runtime(&srv_name_c, &live_conf)
                .unwrap()
        );

        // New TLS connection picks up JA4 fingerprint on first request.
        let mut tls2 = connect_tls();
        tls2.write_all(b"GET / HTTP/1.1\r\nHost: a.ja4.test\r\n\r\n")
            .unwrap();
        tls2.flush().unwrap();
        let r2 = read_frame(&mut tls2);
        assert!(r2.starts_with("HTTP/1.1 200 OK"), "{r2}");

        // Disable `ja4 = false` live; reused keep-alive connection clears `$ja4`.
        live_conf.ja4 = false;
        assert_eq!(
            true,
            listeners_c
                .try_reload_server_runtime(&srv_name_c, &live_conf)
                .unwrap()
        );
        tls2.write_all(
            b"GET / HTTP/1.1\r\nHost: a.ja4.test\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        tls2.flush().unwrap();
        let r3 = read_frame(&mut tls2);
        assert!(r3.starts_with("HTTP/1.1 200 OK"), "{r3}");
    })
    .await
    .unwrap();

    let recorded = seen_ja4.lock().unwrap().clone();
    assert_eq!(3, recorded.len(), "{recorded:?}");
    assert_eq!(Some("$ja4"), recorded[0].as_deref());
    assert_eq!(
        true,
        recorded[1].as_deref().is_some_and(|v| v.starts_with('t'))
    );
    assert_eq!(Some("$ja4"), recorded[2].as_deref());

    drop(_cleanup);
    let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
}
