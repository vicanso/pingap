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

mod cache_retry;
mod lifecycle;
mod reload_tls;
mod telemetry;

use super::runtime::ServerRuntime;
use super::{AppContext, Server};
use crate::server_conf::parse_from_conf;
use crate::{ListenerRegistry, ServerLocationsProvider};
use ahash::AHashMap;
use pingap_certificate::{
    CertificateProvider, DynamicCertificates, TlsCertificate,
};
use pingap_config::{PingapConfig, new_file_config_manager};
use pingap_core::{
    Ctx, Plugin, PluginProvider, PluginStep, RequestPluginResult,
    ResponseBodyPluginResult,
};
use pingap_location::{Location, LocationProvider, LocationStats};
use pingap_upstream::{Upstream, UpstreamProvider};
use pingora::apps::HttpServerOptions;
use pingora::proxy::{Session, http_proxy};
use pingora::server::configuration;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_test::io::Builder;

pub(super) const TEST_TOML: &str = r###"
[upstreams.charts]
# upstream address list
addrs = ["127.0.0.1:5000"]


[upstreams.diving]
addrs = ["127.0.0.1:5001"]


[locations.lo]
# upstream of location (default none)
upstream = "charts"

# location match path (default none)
path = "/"

# location match host, multiple domain names are separated by commas (default none)
host = ""

# set headers to request (default none)
includes = ["proxySetHeader"]

# add headers to request (default none)
proxy_add_headers = ["name:value"]


# the weigh of location (default none)
weight = 1024


# plugin list for location
plugins = ["pingap:requestId", "stats"]

[servers.test]
# server linsten address, multiple addresses are separated by commas (default none)
addr = "0.0.0.0:6188"

# access log format (default none)
access_log = "tiny"

# the locations for server
locations = ["lo"]

# the threads count for server (default 1)
threads = 1

[plugins.stats]
value = "/stats"
category = "stats"

[storages.authToken]
category = "secret"
secret = "123123"
value = "PLpKJqvfkjTcYTDpauJf+2JnEayP+bm+0Oe60Jk="

[storages.proxySetHeader]
category = "config"
value = 'proxy_set_headers = ["name:value"]'
    "###;

/// Creates a test server from `toml_data` (normally `TEST_TOML`).
/// Pass a plugin provider to exercise the plugin chain; the default one
/// resolves nothing, which is enough for tests that ignore plugins.
pub(super) fn new_server_from(
    toml_data: &str,
    plugin_provider: Option<Arc<dyn PluginProvider>>,
) -> Server {
    let pingap_conf = PingapConfig::new(toml_data.as_ref(), false).unwrap();

    let location = Arc::new(
        Location::new("lo", pingap_conf.locations.get("lo").unwrap()).unwrap(),
    );
    let upstreams: AHashMap<String, Arc<Upstream>> = pingap_conf
        .upstreams
        .iter()
        .map(|(name, conf)| {
            (
                name.clone(),
                Arc::new(Upstream::new(name, conf, None).unwrap()),
            )
        })
        .collect();

    // Every name resolves, to a plugin that does nothing: a name that
    // does not resolve fails the request.
    struct NoopPlugin;
    impl Plugin for NoopPlugin {}
    struct TmpPluginLoader {}
    impl PluginProvider for TmpPluginLoader {
        fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
            Some(Arc::new(NoopPlugin))
        }
    }
    let plugin_provider =
        plugin_provider.unwrap_or_else(|| Arc::new(TmpPluginLoader {}));
    struct TmpLocationLoader {
        location: Arc<Location>,
    }
    impl LocationProvider for TmpLocationLoader {
        fn get(&self, _name: &str) -> Option<Arc<Location>> {
            Some(self.location.clone())
        }
        fn stats(&self) -> HashMap<String, LocationStats> {
            HashMap::new()
        }
    }
    // An upstream of the config by its name, and `charts` for any
    // other name.
    struct TmpUpstreamLoader {
        upstreams: AHashMap<String, Arc<Upstream>>,
    }
    impl UpstreamProvider for TmpUpstreamLoader {
        fn get(&self, name: &str) -> Option<Arc<Upstream>> {
            self.upstreams
                .get(name)
                .or_else(|| self.upstreams.get("charts"))
                .cloned()
        }
        fn list(&self) -> Vec<(String, Arc<Upstream>)> {
            vec![("charts".to_string(), self.upstreams["charts"].clone())]
        }
    }
    struct TmpServerLocationsLoader {
        route: Arc<crate::ServerLocationRoute>,
    }
    impl ServerLocationsProvider for TmpServerLocationsLoader {
        fn get(&self, _name: &str) -> Option<Arc<crate::ServerLocationRoute>> {
            Some(self.route.clone())
        }
    }

    struct TmpCertificateLoader {}
    impl CertificateProvider for TmpCertificateLoader {
        fn get(&self, _sni: &str) -> Option<Arc<TlsCertificate>> {
            None
        }
        fn list(&self) -> Arc<DynamicCertificates> {
            Arc::new(AHashMap::new())
        }
        fn store(&self, _data: DynamicCertificates) {}
    }

    let confs = parse_from_conf(pingap_conf);
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();

    Server::new(
        &confs[0],
        AppContext {
            logger: None,
            config_manager: Arc::new(
                new_file_config_manager(&file.path().to_string_lossy())
                    .unwrap(),
            ),
            server_locations_provider: Arc::new({
                let location_for_index = location.clone();
                let route = crate::ServerLocationRoute::build(
                    vec!["lo".to_string()],
                    move |_| Some(location_for_index.clone()),
                );
                TmpServerLocationsLoader {
                    route: Arc::new(route),
                }
            }),
            location_provider: Arc::new(TmpLocationLoader { location }),
            upstream_provider: Arc::new(TmpUpstreamLoader { upstreams }),
            plugin_provider,
            certificate_provider: Arc::new(TmpCertificateLoader {}),
            listeners: ListenerRegistry::new(),
        },
    )
    .unwrap()
}

pub(super) fn new_server_with(
    plugin_provider: Option<Arc<dyn PluginProvider>>,
) -> Server {
    new_server_from(TEST_TOML, plugin_provider)
}

pub(super) fn new_server() -> Server {
    new_server_with(None)
}

/// The two halves of an in-memory connection carrying `request`, for
/// the paths that write a response. The `tokio_test` mock used
/// elsewhere panics on any write it was not told to expect, which is
/// what the "nothing is written" tests rely on.
pub(super) async fn new_duplex_session(
    request: &str,
) -> (Session, tokio::io::DuplexStream) {
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    client.write_all(request.as_bytes()).await.unwrap();
    let mut session = Session::new_h1(Box::new(server));
    session.read_request().await.unwrap();
    (session, client)
}

/// Everything the server wrote; `session` has to be dropped first so
/// the client sees the end of the stream.
pub(super) async fn read_response(
    mut client: tokio::io::DuplexStream,
) -> String {
    let mut buf = vec![];
    client.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

/// Stands in for a plugin that gates a request, e.g. `basic_auth`. It only
/// counts, so a test can tell "the chain ran" from "the chain was skipped"
/// without the session having to write a response.
#[derive(Default)]
pub(super) struct CountingPlugin {
    pub(super) request_calls: Arc<AtomicUsize>,
    pub(super) body_calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Plugin for CountingPlugin {
    fn handles_response_body(&self) -> bool {
        true
    }

    fn handles_upstream_response_body(&self) -> bool {
        true
    }

    async fn handle_request(
        &self,
        _step: PluginStep,
        _session: &mut Session,
        _ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        self.request_calls.fetch_add(1, Ordering::SeqCst);
        Ok(RequestPluginResult::Continue)
    }

    fn handle_response_body(
        &self,
        _session: &mut Session,
        _ctx: &mut Ctx,
        _body: &mut Option<bytes::Bytes>,
        _end_of_stream: bool,
    ) -> pingora::Result<ResponseBodyPluginResult> {
        self.body_calls.fetch_add(1, Ordering::SeqCst);
        Ok(ResponseBodyPluginResult::Unchanged)
    }

    fn handle_upstream_response_body(
        &self,
        _session: &mut Session,
        _ctx: &mut Ctx,
        _body: &mut Option<bytes::Bytes>,
        _end_of_stream: bool,
    ) -> pingora::Result<ResponseBodyPluginResult> {
        self.body_calls.fetch_add(1, Ordering::SeqCst);
        Ok(ResponseBodyPluginResult::Unchanged)
    }
}

pub(super) struct CountingPluginProvider {
    pub(super) plugin: Arc<dyn Plugin>,
}
impl PluginProvider for CountingPluginProvider {
    fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
        Some(self.plugin.clone())
    }
}

/// Server plus the counters of the single plugin every location resolves to.
pub(super) fn new_server_counting()
-> (Server, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let plugin = CountingPlugin::default();
    let request_calls = plugin.request_calls.clone();
    let body_calls = plugin.body_calls.clone();
    let server = new_server_with(Some(Arc::new(CountingPluginProvider {
        plugin: Arc::new(plugin),
    })));
    (server, request_calls, body_calls)
}

pub(super) fn create_session(path: &str) -> Session {
    let headers = ["Host: example.com"].join("\r\n");
    let input_header = format!("GET {} HTTP/1.1\r\n{headers}\r\n\r\n", path);
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    Session::new_h1(Box::new(mock_io))
}

/// Answers at the EarlyRequest step and counts every call at any step.
pub(super) struct EarlyResponder {
    pub(super) calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Plugin for EarlyResponder {
    fn step(&self) -> PluginStep {
        PluginStep::EarlyRequest
    }

    async fn handle_request(
        &self,
        step: PluginStep,
        _session: &mut Session,
        _ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(if step == PluginStep::EarlyRequest {
            RequestPluginResult::Respond(pingap_core::HttpResponse::text(
                "early",
            ))
        } else {
            RequestPluginResult::Continue
        })
    }
}

impl Server {
    pub(super) fn update_runtime_for_test(
        &self,
        f: impl FnOnce(&mut ServerRuntime),
    ) {
        let current = self.runtime.load();
        assert!(
            current.log_filter.is_none(),
            "test helper requires no AccessLogFilter"
        );
        let mut next = ServerRuntime {
            log_parser: current.log_parser.clone(),
            log_filter: None,
            access_log_to_application: current.access_log_to_application,
            error_template: current.error_template.clone(),
            strict_sni: current.strict_sni,
            enable_server_timing: current.enable_server_timing,
            downstream_read_timeout: current.downstream_read_timeout,
            downstream_write_timeout: current.downstream_write_timeout,
            h1_pipelining: current.h1_pipelining,
            allow_ips: current.allow_ips.clone(),
            deny_ips: current.deny_ips.clone(),
            min_send_rate: current.min_send_rate,
            total_drain_timeout: current.total_drain_timeout,
            keepalive_request_limit: current.keepalive_request_limit,
            enabled_ja4: current.enabled_ja4,
            enabled_grpc_web: current.enabled_grpc_web,
            #[cfg(feature = "tracing")]
            prometheus_pull_path: current.prometheus_pull_path.clone(),
            #[cfg(feature = "tracing")]
            prometheus_push_target: current.prometheus_push_target.clone(),
            #[cfg(feature = "tracing")]
            enabled_otel: current.enabled_otel,
        };
        f(&mut next);
        self.runtime.store(Arc::new(next));
    }
}

pub(super) fn next_test_id() -> u64 {
    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);
    TEST_SEQ.fetch_add(1, Ordering::Relaxed)
}

pub(super) type LoopbackTlsCertBundle = (
    String,
    Vec<u8>,
    String,
    String,
    String,
    String,
    Vec<u8>,
    Vec<u8>,
);

pub(super) fn build_server_test_ca_and_leaf(
    ca_cn: &str,
    leaf_domains: &[&str],
    client_serial: u64,
) -> LoopbackTlsCertBundle {
    use pingap_certificate::rcgen;

    let mut ca_params =
        rcgen::CertificateParams::new(vec![ca_cn.to_string()]).unwrap();
    let mut ca_dn = rcgen::DistinguishedName::new();
    ca_dn.push(rcgen::DnType::CommonName, ca_cn);
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();
    let ca_der = ca_cert.der().to_vec();
    let issuer = rcgen::Issuer::from_ca_cert_pem(&ca_pem, &ca_key).unwrap();

    let mut leaf_params = rcgen::CertificateParams::new(
        leaf_domains
            .iter()
            .map(|s| (*s).to_string())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let mut leaf_dn = rcgen::DistinguishedName::new();
    leaf_dn.push(
        rcgen::DnType::CommonName,
        leaf_domains.first().copied().unwrap_or("leaf.test"),
    );
    leaf_params.distinguished_name = leaf_dn;
    leaf_params.extended_key_usages =
        vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

    let mut client_params =
        rcgen::CertificateParams::new(vec![format!("client-{client_serial}")])
            .unwrap();
    let mut client_dn = rcgen::DistinguishedName::new();
    client_dn
        .push(rcgen::DnType::CommonName, format!("client-{client_serial}"));
    client_params.distinguished_name = client_dn;
    client_params.serial_number =
        Some(rcgen::SerialNumber::from(client_serial));
    client_params.extended_key_usages =
        vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let client_key = rcgen::KeyPair::generate().unwrap();
    let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();

    (
        ca_pem,
        ca_der,
        leaf_cert.pem(),
        leaf_key.serialize_pem(),
        client_cert.pem(),
        client_key.serialize_pem(),
        client_cert.der().to_vec(),
        client_key.serialize_der(),
    )
}

pub(super) fn build_multi_route_server(
    toml_data: &str,
    ordered_locations: Vec<String>,
    cert_provider: Option<Arc<dyn CertificateProvider>>,
) -> (Server, String, PingapConfig) {
    let pingap_conf = PingapConfig::new(toml_data.as_ref(), false).unwrap();
    let mut locations: AHashMap<String, Arc<Location>> = AHashMap::new();
    for (name, conf) in &pingap_conf.locations {
        locations
            .insert(name.clone(), Arc::new(Location::new(name, conf).unwrap()));
    }
    let upstreams: AHashMap<String, Arc<Upstream>> = pingap_conf
        .upstreams
        .iter()
        .map(|(name, conf)| {
            (
                name.clone(),
                Arc::new(Upstream::new(name, conf, None).unwrap()),
            )
        })
        .collect();

    struct NoopPlugin;
    impl Plugin for NoopPlugin {}
    struct EmptyPlugins;
    impl PluginProvider for EmptyPlugins {
        fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
            Some(Arc::new(NoopPlugin))
        }
    }
    struct MapLocations(AHashMap<String, Arc<Location>>);
    impl LocationProvider for MapLocations {
        fn get(&self, name: &str) -> Option<Arc<Location>> {
            self.0.get(name).cloned()
        }
        fn stats(&self) -> HashMap<String, LocationStats> {
            HashMap::new()
        }
    }
    struct MapUpstreams(AHashMap<String, Arc<Upstream>>);
    impl UpstreamProvider for MapUpstreams {
        fn get(&self, name: &str) -> Option<Arc<Upstream>> {
            self.0.get(name).cloned()
        }
        fn list(&self) -> Vec<(String, Arc<Upstream>)> {
            self.0.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        }
    }
    struct StaticRoutes(Arc<crate::ServerLocationRoute>);
    impl ServerLocationsProvider for StaticRoutes {
        fn get(&self, _name: &str) -> Option<Arc<crate::ServerLocationRoute>> {
            Some(self.0.clone())
        }
    }
    struct NoCerts;
    impl CertificateProvider for NoCerts {
        fn get(&self, _sni: &str) -> Option<Arc<TlsCertificate>> {
            None
        }
        fn list(&self) -> Arc<DynamicCertificates> {
            Arc::new(AHashMap::new())
        }
        fn store(&self, _data: DynamicCertificates) {}
    }

    let route = Arc::new(crate::ServerLocationRoute::build(
        ordered_locations,
        |name| locations.get(name).cloned(),
    ));
    let confs = parse_from_conf(pingap_conf.clone());
    let server_name = confs[0].name.clone();
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    let server = Server::new(
        &confs[0],
        AppContext {
            logger: None,
            config_manager: Arc::new(
                new_file_config_manager(&file.path().to_string_lossy())
                    .unwrap(),
            ),
            server_locations_provider: Arc::new(StaticRoutes(route)),
            location_provider: Arc::new(MapLocations(locations)),
            upstream_provider: Arc::new(MapUpstreams(upstreams)),
            plugin_provider: Arc::new(EmptyPlugins),
            certificate_provider: cert_provider
                .unwrap_or_else(|| Arc::new(NoCerts)),
            listeners: ListenerRegistry::new(),
        },
    )
    .unwrap();
    (server, server_name, pingap_conf)
}

pub(super) async fn spawn_http_test_backend<F, Fut>(handler: F) -> String
where
    F: Fn(tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let h = handler.clone();
            tokio::spawn(async move {
                h(stream).await;
            });
        }
    });
    addr
}

pub(super) async fn read_http_head_and_body(
    stream: &mut tokio::net::TcpStream,
) -> String {
    use tokio::io::AsyncReadExt;

    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    let mut body_expected: Option<usize> = None;
    let mut header_end = 0usize;
    loop {
        let n = stream.read(&mut tmp).await.unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if body_expected.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = pos + 4;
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
            body_expected = Some(len);
        }
        if let Some(len) = body_expected
            && buf.len() >= header_end + len
        {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

pub(super) async fn spawn_http_proxy_app(
    server: Server,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use pingora::apps::ServerApp;
    use pingora::protocols::GetSocketDigest;
    use pingora::protocols::l4::stream::Stream as L4Stream;

    let conf = Arc::new(configuration::ServerConf::default());
    let mut http_logic = http_proxy(&conf, server);
    http_logic.server_options = Some(HttpServerOptions::default());
    let app = Arc::new(http_logic);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        while let Ok((accepted, _)) = listener.accept().await {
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
    (proxy_addr, task)
}

pub(super) fn new_multi_server_with_plugin(
    toml_data: &str,
    plugin_provider: Option<Arc<dyn PluginProvider>>,
) -> Server {
    let pingap_conf = PingapConfig::new(toml_data.as_ref(), false).unwrap();
    let locations: AHashMap<String, Arc<Location>> = pingap_conf
        .locations
        .iter()
        .map(|(name, conf)| {
            (name.clone(), Arc::new(Location::new(name, conf).unwrap()))
        })
        .collect();
    let upstreams: AHashMap<String, Arc<Upstream>> = pingap_conf
        .upstreams
        .iter()
        .map(|(name, conf)| {
            (
                name.clone(),
                Arc::new(Upstream::new(name, conf, None).unwrap()),
            )
        })
        .collect();

    struct NoopPlugin;
    impl Plugin for NoopPlugin {}
    struct TmpPluginLoader;
    impl PluginProvider for TmpPluginLoader {
        fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
            Some(Arc::new(NoopPlugin))
        }
    }
    struct MapLocationLoader(AHashMap<String, Arc<Location>>);
    impl LocationProvider for MapLocationLoader {
        fn get(&self, name: &str) -> Option<Arc<Location>> {
            self.0.get(name).cloned()
        }
        fn stats(&self) -> HashMap<String, LocationStats> {
            HashMap::new()
        }
    }
    struct MapUpstreamLoader(AHashMap<String, Arc<Upstream>>);
    impl UpstreamProvider for MapUpstreamLoader {
        fn get(&self, name: &str) -> Option<Arc<Upstream>> {
            self.0.get(name).cloned()
        }
        fn list(&self) -> Vec<(String, Arc<Upstream>)> {
            self.0.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        }
    }
    struct MapServerLocationsLoader(Arc<crate::ServerLocationRoute>);
    impl ServerLocationsProvider for MapServerLocationsLoader {
        fn get(&self, _name: &str) -> Option<Arc<crate::ServerLocationRoute>> {
            Some(self.0.clone())
        }
    }
    struct EmptyCertLoader;
    impl CertificateProvider for EmptyCertLoader {
        fn get(&self, _sni: &str) -> Option<Arc<TlsCertificate>> {
            None
        }
        fn list(&self) -> Arc<DynamicCertificates> {
            Arc::new(AHashMap::new())
        }
        fn store(&self, _data: DynamicCertificates) {}
    }

    let confs = parse_from_conf(pingap_conf);
    let route = Arc::new(crate::ServerLocationRoute::build(
        confs[0].locations.clone(),
        |name| locations.get(name).cloned(),
    ));
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    Server::new(
        &confs[0],
        AppContext {
            logger: None,
            config_manager: Arc::new(
                new_file_config_manager(&file.path().to_string_lossy())
                    .unwrap(),
            ),
            server_locations_provider: Arc::new(MapServerLocationsLoader(
                route,
            )),
            location_provider: Arc::new(MapLocationLoader(locations)),
            upstream_provider: Arc::new(MapUpstreamLoader(upstreams)),
            plugin_provider: plugin_provider
                .unwrap_or_else(|| Arc::new(TmpPluginLoader)),
            certificate_provider: Arc::new(EmptyCertLoader),
            listeners: ListenerRegistry::new(),
        },
    )
    .unwrap()
}

pub(super) fn new_multi_server_from(toml_data: &str) -> Server {
    new_multi_server_with_plugin(toml_data, None)
}
