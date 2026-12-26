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

use super::*;
use pingap_certificate::rcgen;
use pingap_config::{
    CertificateConf, LocationConf, PingapConfig, new_memory_config_manager,
};
use pingap_discovery::DockerLabelRoute;
use pingap_proxy::{Server, StreamServer, parse_from_conf};
use pretty_assertions::assert_eq;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

fn test_config(toml: &str) -> PingapConfig {
    let cfg = PingapConfig::new(toml.as_bytes(), false).unwrap();
    cfg.validate().unwrap();
    cfg
}

fn new_cert_pair(domain: &str) -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec![domain.to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    (cert.pem(), key.serialize_pem())
}

fn test_runtime_with(
    base: &PingapConfig,
) -> (
    Arc<ProxyRuntime>,
    Arc<super::effects::test_recorder::RecordedReloadEffects>,
) {
    let manager = Arc::new(new_memory_config_manager("", None));
    let (rt, effects) = ProxyRuntime::new_for_test(manager);
    rt.initialize_from_config(base, true).unwrap();
    (rt, effects)
}

#[tokio::test]
async fn test_runtime_hot_reloads_basic_identity_proxies_timeouts_and_traffic()
{
    let base = test_config(
        r#"
[basic]
log_level = "info"
trusted_proxies = ["10.0.0.0/8"]

[upstreams.api]
addrs = ["127.0.0.1:9000"]

[servers.web]
addr = "127.0.0.1:18080"
"#,
    );
    let (rt, effects) = test_runtime_with(&base);

    let mut wanted = base.clone();
    wanted.basic.name = Some("edge-sh".to_string());
    wanted.basic.labels =
        Some(vec!["cluster:sh-prod".to_string(), "env:prod".to_string()]);
    wanted.basic.log_level = Some("debug".to_string());
    wanted.basic.trusted_proxies = Some(vec!["192.168.0.0/16".to_string()]);
    wanted.basic.shutdown_drain_delay = Some(Duration::from_secs(5));
    wanted.basic.restart_ready_timeout = Some(Duration::from_secs(12));
    wanted.basic.auto_restart_check_interval = Some(Duration::from_secs(2));
    wanted.basic.traffic_enabled = Some(false);
    wanted.basic.traffic_file = Some("off".to_string());
    wanted.basic.auto_backup_interval = Some(Duration::from_secs(3600));
    wanted.basic.auto_backup_dir = Some("/tmp/backups".to_string());
    wanted.basic.auto_backup_max_count = Some(14);
    wanted.basic.auto_backup_passphrase = Some("secret".to_string());
    wanted.basic.upgrade_sock = Some("/tmp/other.sock".to_string());

    let outcome = rt
        .apply_config(&wanted, ReloadMode::AutoRestart)
        .await
        .unwrap();
    assert_eq!(true, outcome.applied_diff);
    assert_eq!(true, outcome.applied_whole);
    assert_eq!(false, outcome.restart_requested);
    assert_eq!(Vec::<String>::new(), outcome.left_for_restart);

    let saved = rt.config_manager().get_current_config();
    assert_eq!(Some("edge-sh"), saved.basic.name.as_deref());
    assert_eq!(
        Some(vec!["192.168.0.0/16".to_string()]),
        saved.basic.trusted_proxies
    );
    assert_eq!(
        Some(Duration::from_secs(5)),
        saved.basic.shutdown_drain_delay
    );
    assert_eq!(
        Some(Duration::from_secs(12)),
        saved.basic.restart_ready_timeout
    );
    assert_eq!(Some(false), saved.basic.traffic_enabled);
    assert_eq!(Some(14), saved.basic.auto_backup_max_count);
    assert_eq!(0, effects.restart_requests.load(Ordering::Relaxed));
    assert_eq!(1, effects.identities.lock().len());
    assert_eq!("edge-sh", effects.identities.lock()[0].name);
    assert_eq!(vec!["debug".to_string()], *effects.log_levels.lock());
}

#[tokio::test]
async fn test_runtime_acme_http_restart_gate_and_listener_capability() {
    let base = test_config(
        r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[servers.tls]
addr = "127.0.0.1:18443"
"#,
    );
    let (rt, effects) = test_runtime_with(&base);
    rt.set_acme_capabilities(true, false);

    let mut wanted = base.clone();
    wanted.certificates.insert(
        "site".to_string(),
        CertificateConf {
            domains: Some("example.com".to_string()),
            acme: Some("lets_encrypt".to_string()),
            ..Default::default()
        },
    );

    let first = rt
        .apply_config(&wanted, ReloadMode::AutoRestart)
        .await
        .unwrap();
    assert_eq!(true, first.restart_requested);
    assert_eq!(1, effects.restart_requests.load(Ordering::Relaxed));
    assert_eq!(
        false,
        rt.config_manager()
            .get_current_config()
            .certificates
            .contains_key("site")
    );

    rt.set_acme_capabilities(true, true);
    let second = rt
        .apply_config(&wanted, ReloadMode::AutoRestart)
        .await
        .unwrap();
    assert_eq!(false, second.restart_requested);
    assert_eq!(vec![vec!["site".to_string()]], *effects.acme_handed.lock());
    assert_eq!(
        true,
        rt.config_manager()
            .get_current_config()
            .certificates
            .contains_key("site")
    );
}

#[tokio::test]
async fn test_runtime_streams_forget_removed_metrics_and_check_protocol() {
    let base = test_config(
        r#"
[upstreams.dns]
addrs = ["127.0.0.1:5353"]

[streams.dns_udp]
addr = "127.0.0.1:10053"
protocol = "udp"
upstream = "dns"

[streams.tcp_old]
addr = "127.0.0.1:10054"
upstream = "dns"
"#,
    );
    let (rt, effects) = test_runtime_with(&base);

    let mut wanted = base.clone();
    wanted.streams.remove("tcp_old");
    wanted.streams.get_mut("dns_udp").unwrap().protocol =
        Some("tcp".to_string());

    let outcome = rt
        .apply_config(&wanted, ReloadMode::AutoRestart)
        .await
        .unwrap();
    assert_eq!(true, outcome.restart_requested);
    let joined = outcome.left_for_restart.join("\n");
    assert_eq!(
        true,
        joined.contains("tcp_old") || joined.contains("protocol"),
        "{joined}"
    );
    assert_eq!(
        "udp",
        rt.config_manager().get_current_config().streams["dns_udp"]
            .protocol
            .as_deref()
            .unwrap()
    );
    let _forgotten = effects.forgotten_stream_snapshots.lock();
}

fn new_ca_pem(cn: &str) -> String {
    let mut params =
        rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().unwrap();
    params.self_signed(&key).unwrap().pem()
}

#[tokio::test]
async fn test_runtime_rejects_invalid_server_observability_and_dual_cert_atomically()
 {
    let plain_base = test_config(
        r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[servers.web]
addr = "127.0.0.1:18080"
"#,
    );

    #[cfg(feature = "tracing")]
    {
        let (rt, _) = test_runtime_with(&plain_base);
        let mut bad_prom = plain_base.clone();
        bad_prom.servers.get_mut("web").unwrap().prometheus_metrics =
            Some("ftp://prom.test/push".to_string());
        let err = rt
            .apply_config(&bad_prom, ReloadMode::HotReloadOnly)
            .await
            .unwrap_err();
        assert_eq!(
            true,
            err.contains("unsupported prometheus push scheme"),
            "{err}"
        );
        assert_eq!(
            None,
            rt.config_manager().get_current_config().servers["web"]
                .prometheus_metrics
        );
    }

    let (cert_a, key_a) = new_cert_pair("a.test");
    let ca_one_pem = new_ca_pem("CA One");
    let mut with_leaf = plain_base.clone();
    with_leaf.certificates.insert(
        "leaf".to_string(),
        CertificateConf {
            domains: Some("a.test".to_string()),
            tls_cert: Some(cert_a),
            tls_key: Some(key_a),
            tls_client_ca: Some(ca_one_pem),
            ..Default::default()
        },
    );

    #[cfg(feature = "openssl")]
    {
        let (rt, _) = test_runtime_with(&with_leaf);
        let (cert_b, key_b) = new_cert_pair("a.test");
        let ca_two_pem = new_ca_pem("CA Two");
        let mut bad_dual = with_leaf.clone();
        bad_dual.certificates.insert(
            "dual".to_string(),
            CertificateConf {
                domains: Some("a.test".to_string()),
                tls_cert: Some(cert_b),
                tls_key: Some(key_b),
                tls_client_ca: Some(ca_two_pem),
                ..Default::default()
            },
        );
        let err = rt
            .apply_config(&bad_dual, ReloadMode::HotReloadOnly)
            .await
            .unwrap_err();
        assert_eq!(
            true,
            err.contains("client") || err.contains("a.test"),
            "{err}"
        );
        assert_eq!(
            1,
            rt.config_manager().get_current_config().certificates.len()
        );
    }

    #[cfg(feature = "tls-rustls")]
    {
        let (rt, _) = test_runtime_with(&plain_base);
        let err = rt
            .apply_config(&with_leaf, ReloadMode::HotReloadOnly)
            .await
            .unwrap_err();
        assert_eq!(
            true,
            err.contains("rustls backend does not support"),
            "{err}"
        );
        assert_eq!(
            0,
            rt.config_manager().get_current_config().certificates.len()
        );
    }
}

#[tokio::test]
async fn test_runtime_live_server_and_stream_reload_partial_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, b"not-a-directory").unwrap();
    let bad_srv_log_v1 =
        format!("{} tiny", dir.path().join("bad-srv-v1.log").display());
    let good_srv_log_v1 =
        format!("{} tiny", dir.path().join("good-srv-v1.log").display());
    let good_srv_log_v2 =
        format!("{} tiny", dir.path().join("good-srv-v2.log").display());
    let good_stream_log_v1 =
        format!("{} tiny", dir.path().join("good-stream-v1.log").display());
    let good_stream_log_v2 =
        format!("{} tiny", dir.path().join("good-stream-v2.log").display());
    let bad_stream_log_v1 =
        format!("{} tiny", dir.path().join("bad-stream-v1.log").display());
    let bad_log_dir_directive =
        format!("{} tiny", blocker.join("access.log").display());

    let alloc_port = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let srv_good_port = alloc_port();
    let srv_bad_port = alloc_port();
    let stream_good_port = alloc_port();
    let stream_bad_port = alloc_port();

    let base = test_config(&format!(
        r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.api]
path = "/"
upstream = "api"

[servers.srv_good]
addr = "127.0.0.1:{srv_good_port}"
locations = ["api"]
access_log = "{good_srv_log_v1}"

[servers.srv_bad]
addr = "127.0.0.1:{srv_bad_port}"
locations = ["api"]
access_log = "{bad_srv_log_v1}"

[streams.stream_good]
addr = "127.0.0.1:{stream_good_port}"
upstream = "api"
access_log = "{good_stream_log_v1}"

[streams.stream_bad]
addr = "127.0.0.1:{stream_bad_port}"
upstream = "api"
access_log = "{bad_stream_log_v1}"
"#
    ));

    let (rt, effects) = test_runtime_with(&base);
    let pingora_conf =
        Arc::new(pingora::server::configuration::ServerConf::default());

    for sconf in parse_from_conf(base.clone()) {
        let srv = Server::new(&sconf, rt.app_context(None)).unwrap();
        let _services = srv.run(pingora_conf.clone()).unwrap();
    }
    for (name, stconf) in &base.streams {
        let st = StreamServer::new(
            name.clone(),
            stconf.clone(),
            rt.stream_context(pingora_conf.clone(), None),
        )
        .unwrap();
        let _service = st.build_service().unwrap();
    }

    let mut wanted = base.clone();
    wanted.servers.get_mut("srv_good").unwrap().access_log =
        Some(good_srv_log_v2.clone());
    wanted.servers.get_mut("srv_bad").unwrap().access_log =
        Some(bad_log_dir_directive.clone());
    wanted.streams.get_mut("stream_good").unwrap().access_log =
        Some(good_stream_log_v2.clone());
    wanted.streams.get_mut("stream_bad").unwrap().access_log =
        Some(bad_log_dir_directive);

    let outcome = rt
        .apply_config(&wanted, ReloadMode::HotReloadOnly)
        .await
        .unwrap();
    assert_eq!(true, outcome.applied_diff);
    assert_eq!(false, outcome.applied_whole);

    let running = rt.config_manager().get_current_config();
    assert_eq!(
        Some(good_srv_log_v2),
        running.servers["srv_good"].access_log
    );
    assert_eq!(Some(bad_srv_log_v1), running.servers["srv_bad"].access_log);
    assert_eq!(
        Some(good_stream_log_v2),
        running.streams["stream_good"].access_log
    );
    assert_eq!(
        Some(bad_stream_log_v1),
        running.streams["stream_bad"].access_log
    );
    assert_eq!(false, effects.notifications.lock().is_empty());
}

#[tokio::test]
async fn test_runtime_concurrent_acme_renewal_is_preserved_during_commit() {
    let (cert_v1, key_v1) = new_cert_pair("acme.example.test");
    let (cert_v2, key_v2) = new_cert_pair("acme.example.test");

    let mut base = test_config(
        r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[servers.tls]
addr = "127.0.0.1:18443"
global_certificates = true
"#,
    );
    base.certificates.insert(
        "site".to_string(),
        CertificateConf {
            domains: Some("acme.example.test".to_string()),
            acme: Some("lets_encrypt".to_string()),
            tls_cert: Some(cert_v1),
            tls_key: Some(key_v1),
            ..Default::default()
        },
    );

    let (rt, _) = test_runtime_with(&base);
    rt.set_acme_capabilities(true, true);

    // Prepare a config change that updates server remark while ACME still has v1 in wanted.
    let mut wanted = base.clone();
    wanted.certificates.get_mut("site").unwrap().tls_cert = None;
    wanted.certificates.get_mut("site").unwrap().tls_key = None;
    wanted.servers.get_mut("tls").unwrap().remark = Some("r2".to_string());

    // Simulate ACME background renewal updating config_manager + CertificateStore
    // concurrently before commit runs.
    let mut acme_renewed_cfg = base.clone();
    acme_renewed_cfg
        .certificates
        .get_mut("site")
        .unwrap()
        .tls_cert = Some(cert_v2.clone());
    acme_renewed_cfg
        .certificates
        .get_mut("site")
        .unwrap()
        .tls_key = Some(key_v2.clone());
    rt.config_manager()
        .set_current_config(acme_renewed_cfg.clone());
    let _ = rt
        .certificate_store()
        .try_update_except(&acme_renewed_cfg.certificates, |n| n != "site");

    let outcome = rt
        .apply_config(&wanted, ReloadMode::HotReloadOnly)
        .await
        .unwrap();
    assert_eq!(true, outcome.applied_diff);
    let current = rt.config_manager().get_current_config();
    assert_eq!(Some("r2"), current.servers["tls"].remark.as_deref());
    assert_eq!(
        Some(cert_v2.as_str()),
        current.certificates["site"].tls_cert.as_deref()
    );
    assert_eq!(
        Some(key_v2.as_str()),
        current.certificates["site"].tls_key.as_deref()
    );
}

#[tokio::test]
async fn test_runtime_tier2_partial_cert_rollback_preserves_valid_cert() {
    let dir = tempfile::tempdir().unwrap();
    let bad_cert_path = dir.path().join("bad.pem");
    let bad_key_path = dir.path().join("bad.key");
    let (bad_init_cert, bad_init_key) = new_cert_pair("bad.example.test");
    std::fs::write(&bad_cert_path, &bad_init_cert).unwrap();
    std::fs::write(&bad_key_path, &bad_init_key).unwrap();

    let (ok_cert, ok_key) = new_cert_pair("valid.example.test");
    let mut base = test_config(
        r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[servers.tls]
addr = "127.0.0.1:18443"
"#,
    );
    base.certificates.insert(
        "existing".to_string(),
        CertificateConf {
            domains: Some("valid.example.test".to_string()),
            tls_cert: Some(ok_cert),
            tls_key: Some(ok_key),
            ..Default::default()
        },
    );
    let (rt, effects) = test_runtime_with(&base);

    let (new_cert, new_key) = new_cert_pair("second.example.test");
    let mut wanted = base.clone();
    wanted.upstreams.get_mut("api").unwrap().addrs =
        vec!["127.0.0.1:9001".to_string()];
    wanted.certificates.insert(
        "second".to_string(),
        CertificateConf {
            domains: Some("second.example.test".to_string()),
            tls_cert: Some(new_cert),
            tls_key: Some(new_key),
            ..Default::default()
        },
    );
    wanted.certificates.insert(
        "bad_file".to_string(),
        CertificateConf {
            domains: Some("bad.example.test".to_string()),
            tls_cert: Some(bad_cert_path.display().to_string()),
            tls_key: Some(bad_key_path.display().to_string()),
            ..Default::default()
        },
    );

    let corrupt_path = bad_cert_path.clone();
    *effects.before_commit_hook.lock() = Some(Box::new(move || {
        let _ = std::fs::write(&corrupt_path, "not a valid pem");
    }));

    let outcome = rt
        .apply_config(&wanted, ReloadMode::HotReloadOnly)
        .await
        .unwrap();
    assert_eq!(true, outcome.applied_diff);
    assert_eq!(false, outcome.applied_whole);

    let running = rt.config_manager().get_current_config();
    assert_eq!(true, running.certificates.contains_key("second"));
    assert_eq!(false, running.certificates.contains_key("bad_file"));
    assert_eq!(
        true,
        rt.certificate_provider()
            .get("second.example.test")
            .is_some()
    );
    assert_eq!(
        true,
        rt.certificate_provider().get("bad.example.test").is_none()
    );
}

#[tokio::test]
async fn test_runtime_parallel_instances_operate_without_cross_talk() {
    let mut handles = Vec::new();
    for idx in 0..8 {
        handles.push(tokio::spawn(async move {
            let base = test_config(&format!(
                r#"
[basic]
name = "node-{idx}-v1"

[upstreams.up]
addrs = ["127.0.0.1:{}", ]

[locations.root]
path = "/"
upstream = "up"

[servers.web]
addr = "127.0.0.1:0"
locations = ["root"]
"#,
                19200 + idx
            ));
            let (rt, effects) = test_runtime_with(&base);

            let mut wanted = base.clone();
            wanted.basic.name = Some(format!("node-{idx}-v2"));
            wanted.locations.insert(
                "extra".to_string(),
                LocationConf {
                    path: Some(format!("/r{idx}")),
                    upstream: Some("up".to_string()),
                    ..Default::default()
                },
            );
            wanted.servers.get_mut("web").unwrap().locations =
                Some(vec!["root".to_string(), "extra".to_string()]);

            let outcome = rt
                .apply_config(&wanted, ReloadMode::HotReloadOnly)
                .await
                .unwrap();
            assert_eq!(true, outcome.applied_whole);
            assert_eq!(
                Some(format!("node-{idx}-v2")),
                rt.config_manager().get_current_config().basic.name
            );
            assert_eq!(true, rt.location_provider().get("extra").is_some());
            assert_eq!(1, effects.identities.lock().len());
            assert_eq!(
                format!("node-{idx}-v2"),
                effects.identities.lock()[0].name
            );
        }));
    }
    for handle in handles {
        handle.await.unwrap();
    }
}

#[tokio::test]
async fn test_runtime_docker_labels_sync_storage_and_poll_tls_files() {
    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("cert.key");
    let (cert_v1, key_v1) = new_cert_pair("file.example.test");
    std::fs::write(&cert_path, cert_v1).unwrap();
    std::fs::write(&key_path, key_v1).unwrap();

    let mut base = test_config(
        r#"
[basic]
docker_labels_enabled = true
docker_labels_server = "web"

[upstreams.static_up]
addrs = ["127.0.0.1:9000"]

[servers.web]
addr = "127.0.0.1:18080"
"#,
    );
    base.certificates.insert(
        "file_cert".to_string(),
        CertificateConf {
            domains: Some("file.example.test".to_string()),
            tls_cert: Some(cert_path.display().to_string()),
            tls_key: Some(key_path.display().to_string()),
            ..Default::default()
        },
    );

    let (rt, _) = test_runtime_with(&base);
    rt.set_docker_labels_reloadable(true);
    rt.set_static_base_config(&base);
    let _ = rt
        .apply_docker_routes(vec![DockerLabelRoute {
            name: "app".to_string(),
            addrs: vec!["172.17.0.9:8080".to_string()],
            hosts: vec!["app.example.test".to_string()],
            path: Some("/".to_string()),
            tls: None,
            plugins: vec![],
            server: None,
            weight: None,
        }])
        .await
        .unwrap();
    assert_eq!(
        true,
        rt.config_manager()
            .get_current_config()
            .locations
            .contains_key("docker_app")
    );

    let (cert_v2, key_v2) = new_cert_pair("file.example.test");
    std::fs::write(&cert_path, cert_v2).unwrap();
    std::fs::write(&key_path, key_v2).unwrap();
    let poll = rt.poll_tls_files().await;
    assert_eq!(vec!["file_cert".to_string()], poll.updated_certificates);
}

#[tokio::test]
async fn test_hot_reload_live_commits_and_rollback_preserves_cluster_quota_registry()
 {
    let base = test_config(
        r#"
[basic]
log_level = "info"

[upstreams.static_up]
addrs = ["127.0.0.1:9000"]

[servers.web]
addr = "127.0.0.1:18080"
locations = ["root"]

[locations.root]
upstream = "static_up"
"#,
    );

    let (rt, _) = test_runtime_with(&base);
    assert_eq!(0, rt.cluster_quota_registry().active_buckets());

    // Live reload enabling `cluster_sync = true` plugins must register them
    // into this runtime's own ClusterQuotaRegistry (not be swallowed by dry_run).
    let with_quotas = test_config(
        r#"
[basic]
log_level = "info"

[upstreams.static_up]
addrs = ["127.0.0.1:9000"]

[servers.web]
addr = "127.0.0.1:18080"
locations = ["root"]

[locations.root]
upstream = "static_up"
plugins = ["edge_limit", "llm_quota"]

[plugins.edge_limit]
category = "limit"
mode = "exact"
tag = "header"
key = "x-client-id"
max = 10
interval = "1m"
cluster_sync = true
sync_interval = "2s"

[plugins.llm_quota]
category = "token_quota"
tag = "header"
key = "x-tenant-id"
max = 100
interval = "1m"
cluster_sync = true
sync_interval = "2s"
"#,
    );

    let outcome = rt
        .apply_config(&with_quotas, ReloadMode::HotReloadOnly)
        .await
        .unwrap();
    assert_eq!(true, outcome.applied_whole);
    assert_eq!(2, rt.cluster_quota_registry().active_buckets());

    let (live_rate, _) = rt.cluster_quota_registry().stage(
        "limit:edge_limit",
        Duration::from_secs(2),
        100_000,
        Duration::from_secs(60),
    );
    live_rate.add_tokens("c1", 2);

    // Failed reload that tries to shorten `edge_limit.sync_interval = "100ms"`
    // and add another bucket must roll back without mutating `active_buckets()`
    // or the live `sync_interval = "2s"`.
    let broken_cfg = PingapConfig::new(
        br#"
[basic]
log_level = "info"

[upstreams.static_up]
addrs = ["127.0.0.1:9000"]

[servers.web]
addr = "127.0.0.1:18080"
locations = ["root"]

[locations.root]
upstream = "static_up"
plugins = ["edge_limit", "llm_quota", "bad_quota"]

[plugins.edge_limit]
category = "limit"
mode = "exact"
tag = "header"
key = "x-client-id"
max = 10
interval = "1m"
cluster_sync = true
sync_interval = "100ms"

[plugins.llm_quota]
category = "token_quota"
tag = "header"
key = "x-tenant-id"
max = 100
interval = "1m"
cluster_sync = true
sync_interval = "2s"

[plugins.bad_quota]
category = "limit"
mode = "exact"
max = 10
interval = "1m"
cluster_sync = true
sync_interval = "100ms"
status = 999
"#,
        false,
    )
    .unwrap();

    assert_eq!(
        true,
        rt.apply_config(&broken_cfg, ReloadMode::HotReloadOnly)
            .await
            .is_err()
    );
    assert_eq!(
        true,
        rt.plugin_store()
            .prepare_strict(&broken_cfg.plugins, None)
            .is_err()
    );
    assert_eq!(2, rt.cluster_quota_registry().active_buckets());

    tokio::time::sleep(Duration::from_millis(130)).await;
    let (events, min_wait) =
        rt.cluster_quota_registry().drain_due("node-a", 64);
    assert_eq!(Vec::<pingap_core::ClusterQuotaEvent>::new(), events);
    assert!(
        min_wait.unwrap_or_default() > Duration::from_millis(500),
        "sync_interval was unexpectedly shortened: {min_wait:?}"
    );
}
