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

use super::runtime::ServerReloadEntry;
use super::{Error, LOG_TARGET, Result, Server};
use crate::ja4::{Ja4Collector, Ja4Store};
use crate::proxy_protocol::{
    IpAllowCheck, PreTls, ProxyProtocolApp, ProxyProtocolTlvStore,
};
use pingap_certificate::{GlobalCertificate, TlsSettingParams};
#[cfg(feature = "tracing")]
use pingap_performance::PrometheusPushService;
use pingora::apps::HttpServerOptions;
#[cfg(feature = "tracing")]
use pingora::connectors::ConnectorOptions;
#[cfg(unix)]
use pingora::listeners::ListenerConfig;
use pingora::listeners::TcpSocketOptions;
use pingora::protocols::http::v2::server::{H2Options, default_h2_options};
use pingora::proxy::{ProxyServiceBuilder, http_proxy};
use pingora::server::configuration;
use pingora::services::ServiceWithDependents;
use pingora::services::listening::Service;
use std::sync::Arc;
use tracing::{info, warn};

pub struct ServerServices {
    /// The listening service of the server, for
    /// `pingora::server::Server::add_boxed_service`. Boxed because it is
    /// one of two kinds: the HTTP application as pingora makes it, or,
    /// for a listener without TLS that reads the PROXY protocol, that
    /// application behind the reader of the header.
    pub lb: Box<dyn ServiceWithDependents>,
}

/// What the listeners of a server are made of.
pub(super) struct ListenerParams {
    pub(super) name: String,
    pub(super) addr: String,
    pub(super) threads: Option<usize>,
    pub(super) tcp_socket_options: Option<TcpSocketOptions>,
    pub(super) dynamic_cert: Option<GlobalCertificate>,
    pub(super) tls: TlsSettingParams,
    pub(super) ja4: Option<Arc<Ja4Store>>,
    pub(super) ja4_enabled: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    pub(super) proxy_protocol: bool,
    pub(super) proxy_protocol_tlvs: Option<Arc<ProxyProtocolTlvStore>>,
    pub(super) ip_checker: Option<IpAllowCheck>,
}

impl ListenerParams {
    /// Gives `lb` its threads, what it does with a connection before
    /// the TLS handshake, and an endpoint for each address.
    pub(super) fn add_to<A>(
        self,
        lb: &mut Service<A>,
        conf: &Arc<configuration::ServerConf>,
    ) -> Result<()> {
        let Self {
            name,
            addr,
            threads,
            tcp_socket_options,
            dynamic_cert,
            tls,
            ja4,
            ja4_enabled,
            proxy_protocol,
            proxy_protocol_tlvs,
            ip_checker,
        } = self;
        let is_tls = dynamic_cert.is_some();
        lb.threads = threads;
        // pingora has one hook ahead of the handshake, in code its TLS
        // backends share, and it only ever runs on TLS listeners: the
        // PROXY protocol header of a listener without TLS is read by
        // `ProxyProtocolApp`, and config validation rejects `ja4` without
        // TLS. On TLS listeners we attach `PreTls` unconditionally so
        // pre-TLS IP allow/deny rules (including hot-reloaded rules) always
        // run before ClientHello/ServerHello.
        if ja4.is_some() && !is_tls {
            warn!(
                target: LOG_TARGET,
                name,
                "ja4 needs a TLS listener, not collecting it"
            );
        }
        if is_tls {
            lb.endpoints().set_pre_tls_callback(Arc::new(PreTls {
                proxy_protocol,
                proxy_protocol_enabled: None,
                is_trusted: pingap_core::is_trusted_proxy,
                tlvs: proxy_protocol_tlvs,
                ip_checker,
                ja4: ja4.map(Ja4Collector::new),
                ja4_enabled,
            }));
        }
        // support listen multi address
        let addrs = addr.split(',').map(str::trim).filter(|a| !a.is_empty());
        for addr in addrs {
            Self::add_endpoint(
                lb,
                conf,
                addr,
                dynamic_cert.as_ref(),
                &tls,
                tcp_socket_options.as_ref(),
            )?;
        }
        Ok(())
    }

    fn add_endpoint<A>(
        lb: &mut Service<A>,
        conf: &Arc<configuration::ServerConf>,
        addr: &str,
        dynamic_cert: Option<&GlobalCertificate>,
        tls: &TlsSettingParams,
        tcp_socket_options: Option<&TcpSocketOptions>,
    ) -> Result<()> {
        match pingap_core::unix_socket_path(addr) {
            Ok(Some(path)) => {
                Self::add_unix_endpoint(lb, conf, path, dynamic_cert, tls)
            },
            Ok(None) => Self::add_tcp_endpoint(
                lb,
                conf,
                addr,
                dynamic_cert,
                tls,
                tcp_socket_options,
            ),
            Err(message) => Err(Error::Common {
                category: "listen".to_string(),
                message,
            }),
        }
    }

    /// TCP options stay off a unix socket: pingora panics when they are
    /// set on one. TLS uses the same certificate as the TCP addresses.
    #[cfg(unix)]
    fn add_unix_endpoint<A>(
        lb: &mut Service<A>,
        conf: &Arc<configuration::ServerConf>,
        path: &str,
        dynamic_cert: Option<&GlobalCertificate>,
        tls: &TlsSettingParams,
    ) -> Result<()> {
        let mut endpoint = ListenerConfig::uds(path);
        if let Some(dynamic_cert) = dynamic_cert {
            let mut tls_settings =
                dynamic_cert.new_tls_settings(tls).map_err(|e| {
                    Error::Common {
                        category: "tls".to_string(),
                        message: e.to_string(),
                    }
                })?;
            // Handshakes move to the dedicated pools when
            // `basic.downstream_tls_offload_*` asks for them. pingora
            // applies this per listener because every listener owns its
            // TlsSettings, and leaves it off while the pair is unset.
            tls_settings.set_offload_threadpool_from_server_conf(conf);
            endpoint = endpoint.tls(tls_settings);
        }
        lb.add_listener(endpoint);
        Ok(())
    }

    #[cfg(not(unix))]
    fn add_unix_endpoint<A>(
        _lb: &mut Service<A>,
        _conf: &Arc<configuration::ServerConf>,
        _path: &str,
        _dynamic_cert: Option<&GlobalCertificate>,
        _tls: &TlsSettingParams,
    ) -> Result<()> {
        Err(Error::Common {
            category: "listen".to_string(),
            message: "unix sockets are not available on this build".to_string(),
        })
    }

    fn add_tcp_endpoint<A>(
        lb: &mut Service<A>,
        conf: &Arc<configuration::ServerConf>,
        addr: &str,
        dynamic_cert: Option<&GlobalCertificate>,
        tls: &TlsSettingParams,
        tcp_socket_options: Option<&TcpSocketOptions>,
    ) -> Result<()> {
        if let Some(dynamic_cert) = dynamic_cert {
            let mut tls_settings =
                dynamic_cert.new_tls_settings(tls).map_err(|e| {
                    Error::Common {
                        category: "tls".to_string(),
                        message: e.to_string(),
                    }
                })?;
            // Handshakes move to the dedicated pools when
            // `basic.downstream_tls_offload_*` asks for them. pingora
            // applies this per listener because every listener owns its
            // TlsSettings, and leaves it off while the pair is unset.
            tls_settings.set_offload_threadpool_from_server_conf(conf);
            lb.add_tls_with_settings(
                addr,
                tcp_socket_options.cloned(),
                tls_settings,
            );
        } else if let Some(opt) = tcp_socket_options {
            lb.add_tcp_with_settings(addr, opt.clone());
        } else {
            lb.add_tcp(addr);
        }
        Ok(())
    }
}

impl Server {
    /// Downstream HTTP/2 SETTINGS for this listener. `None` when nothing is
    /// configured, so pingora's bounded defaults apply untouched. Otherwise
    /// start from those same defaults - `H2Options::default()` is the bare h2
    /// builder, with no stream cap and a 16 MiB header list, which would undo
    /// the memory-exhaustion mitigation - and override only what is set.
    pub(super) fn new_h2_options(&self) -> Option<H2Options> {
        if self.h2_max_concurrent_streams.is_none()
            && self.h2_max_header_list_size.is_none()
            && self.h2_initial_window_size.is_none()
            && self.h2_initial_connection_window_size.is_none()
        {
            return None;
        }
        let mut options = default_h2_options();
        if let Some(value) = self.h2_max_concurrent_streams {
            options.max_concurrent_streams(value);
        }
        if let Some(value) = self.h2_max_header_list_size {
            options.max_header_list_size(value);
        }
        if let Some(value) = self.h2_initial_window_size {
            options.initial_window_size(value);
        }
        if let Some(value) = self.h2_initial_connection_window_size {
            options.initial_connection_window_size(value);
        }
        Some(options)
    }

    pub(super) fn http_server_options(
        &self,
        is_tls: bool,
    ) -> HttpServerOptions {
        let mut options = HttpServerOptions::default();
        // use h2c if not tls and enable http2
        options.h2c = !is_tls && self.enabled_h2;
        options.h2_idle_timeout = self.h2_idle_timeout;
        // pingora's keepalive_request_limit is passed to
        // set_keepalive_reuses_remaining (reuses *after* the first request).
        options.keepalive_request_limit = self
            .runtime
            .load()
            .keepalive_request_limit
            .map(|n| n.saturating_sub(1));
        options
    }

    /// Lets this server answer ACME http-01 challenges at
    /// `/.well-known/acme-challenge`: for a server on port 80, where a CA
    /// comes for them. Whether a request to that path is a challenge of
    /// this proxy is decided when it arrives, by the certificates of the
    /// configuration that is running then.
    pub fn enable_lets_encrypt(&mut self) {
        self.lets_encrypt_enabled = true;
    }

    /// Builds the dynamic per-server Prometheus push service. Registered for
    /// every server under `tracing` so push URLs can be activated, retargeted,
    /// or stopped on hot reload without restarting.
    #[cfg(feature = "tracing")]
    pub fn prometheus_push_service(&self) -> PrometheusPushService {
        PrometheusPushService::new(
            self.name.clone(),
            self.prometheus.clone(),
            self.prometheus_push.clone(),
        )
    }

    /// Starts the server and sets up TCP/TLS listening endpoints.
    /// - Configures listeners for each address
    /// - Sets up TLS if enabled
    /// - Initializes HTTP/2 support
    /// - Configures thread pool
    pub fn run(
        self,
        conf: Arc<configuration::ServerConf>,
    ) -> Result<ServerServices> {
        let name = self.name.clone();
        let entry = ServerReloadEntry {
            runtime: self.runtime.clone(),
            access_logger: self.access_logger.clone(),
            global_certificates: self.global_certificates,
            tls: self.listener_client_auth.clone(),
            #[cfg(feature = "tracing")]
            prometheus: self.prometheus.clone(),
            #[cfg(feature = "tracing")]
            prometheus_push: self.prometheus_push.clone(),
        };
        let listeners = self.listeners.clone();
        let services = self.build(conf, true)?;
        listeners.insert_server(name, entry);
        Ok(services)
    }

    /// Builds what [`Server::run`] builds and drops it, for a check of the
    /// configuration: the TLS settings of each listener are made, which is
    /// where a cipher list or a protocol version that the TLS library does
    /// not take is found. Nothing is bound: a listener opens its socket
    /// when its service is started, and this one never is.
    pub fn check(self, conf: Arc<configuration::ServerConf>) -> Result<()> {
        self.build(conf, false).map(|_| ())
    }

    pub(super) fn build(
        self,
        conf: Arc<configuration::ServerConf>,
        announce: bool,
    ) -> Result<ServerServices> {
        let addr = self.addr.clone();
        let tcp_socket_options = self.tcp_socket_options.clone();

        let name = self.name.clone();
        let mut dynamic_cert = None;
        // tls
        if self.global_certificates {
            dynamic_cert = Some(
                GlobalCertificate::new(self.certificate_provider.clone())
                    .with_listener_auth(self.listener_client_auth.clone()),
            );
        }

        let is_tls = dynamic_cert.is_some();

        let enabled_h2 = self.enabled_h2;
        let threads = if let Some(threads) = self.threads {
            // use cpus when set threads:0
            let value = if threads == 0 {
                num_cpus::get()
            } else {
                threads
            };
            Some(value)
        } else {
            None
        };

        if announce {
            info!(
                target: LOG_TARGET,
                name,
                addr,
                threads,
                is_tls,
                h2 = enabled_h2,
                tcp_socket_options = format!("{:?}", tcp_socket_options),
                "server is listening"
            );
        }
        let h2_options = self.new_h2_options();
        let http_server_options = self.http_server_options(is_tls);
        let runtime_for_acl = self.runtime.clone();
        let ip_checker: IpAllowCheck =
            Arc::new(move |ip| runtime_for_acl.load().is_ip_allowed(ip));
        let runtime_for_ja4 = self.runtime.clone();
        let listeners = ListenerParams {
            name: name.clone(),
            addr,
            threads,
            tcp_socket_options,
            dynamic_cert,
            tls: TlsSettingParams {
                server_name: name,
                enabled_h2,
                cipher_list: self.tls_cipher_list.clone(),
                cipher_suites: self.tls_ciphersuites.clone(),
                tls_min_version: self.tls_min_version.clone(),
                tls_max_version: self.tls_max_version.clone(),
            },
            ja4: self.ja4.clone(),
            ja4_enabled: Some(Arc::new(move || {
                runtime_for_ja4.load().enabled_ja4
            })),
            proxy_protocol: self.proxy_protocol,
            proxy_protocol_tlvs: self.proxy_protocol_tlvs.clone(),
            ip_checker: Some(ip_checker.clone()),
        };
        const SERVICE_NAME: &str = "Pingora HTTP Proxy Service";
        // A listener without TLS that reads the PROXY protocol: pingora
        // has no place for that ahead of its HTTP application, so the
        // application is made here and put behind the reader of the
        // header. What its builder would add is not there this way, which
        // is the report of how long evicted upstream connections had been
        // idle (see below).
        if self.proxy_protocol && !is_tls {
            let proxy_protocol_tlvs = self.proxy_protocol_tlvs.clone();
            let mut http_logic = http_proxy(&conf, self);
            http_logic.server_options = Some(http_server_options);
            http_logic.h2_options = h2_options;
            let app = ProxyProtocolApp::new(http_logic)
                .with_tlvs(proxy_protocol_tlvs)
                .with_ip_checker(Some(ip_checker));
            let mut lb = Service::new(SERVICE_NAME.to_string(), app);
            listeners.add_to(&mut lb, &conf)?;
            return Ok(ServerServices { lb: Box::new(lb) });
        }
        #[cfg(feature = "tracing")]
        let pool_observer = self.prometheus.clone();
        #[cfg(feature = "tracing")]
        let pool_runtime = self.runtime.clone();
        let builder = ProxyServiceBuilder::new(&conf, self).name(SERVICE_NAME);
        // With metrics enabled, pingora reports every keep-alive pool
        // eviction together with how long the evicted upstream connection
        // had been idle; feed that into this server's registry.
        #[cfg(feature = "tracing")]
        let builder = {
            let mut options = ConnectorOptions::from_server_conf(&conf);
            options.keepalive_pool_callback = Some(Arc::new(move |idle| {
                let rt = pool_runtime.load();
                if (rt.prometheus_push_target.is_some()
                    || rt.prometheus_pull_path.is_some())
                    && let Some(prometheus) = pool_observer.get()
                {
                    prometheus.observe_upstream_pool_eviction(idle);
                }
            }));
            builder.client_options(options)
        };
        let mut lb = builder.build();
        if let Some(http_logic) = lb.app_logic_mut() {
            http_logic.server_options = Some(http_server_options);
            // Applies to every h2 handshake this listener performs, TLS/ALPN
            // and h2c alike. None keeps pingora's bounded defaults.
            http_logic.h2_options = h2_options;
        }
        listeners.add_to(&mut lb, &conf)?;
        Ok(ServerServices { lb: Box::new(lb) })
    }
}
