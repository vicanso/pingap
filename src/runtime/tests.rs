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

use super::execute::ReloadOutcome;
use super::*;
use parking_lot::Mutex;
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

struct InspectingReloadEffects {
    inner: Arc<super::effects::test_recorder::RecordedReloadEffects>,
    runtime: std::sync::OnceLock<Arc<ProxyRuntime>>,
    saw_missing_plugin: std::sync::atomic::AtomicBool,
    yield_on_notify: bool,
    on_webhook_sender: Mutex<Option<Box<dyn FnOnce() + Send + Sync>>>,
}

impl InspectingReloadEffects {
    fn new(yield_on_notify: bool) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(
                super::effects::test_recorder::RecordedReloadEffects::new(),
            ),
            runtime: std::sync::OnceLock::new(),
            saw_missing_plugin: std::sync::atomic::AtomicBool::new(false),
            yield_on_notify,
            on_webhook_sender: Mutex::new(None),
        })
    }

    fn inspect_live_routes(&self) {
        let Some(rt) = self.runtime.get() else {
            return;
        };
        let Some(route) = rt.server_locations_provider().get("web") else {
            return;
        };
        let plugins = rt.plugin_provider();
        for idx in 0..route.ordered.len() {
            let Some(loc) = route.location(idx) else {
                continue;
            };
            if let Some(chain) = loc.plugin_chain_for(plugins.as_ref()) {
                for (name, plugin) in chain.plugins.iter() {
                    if plugins.get(name).is_none()
                        || plugin.config_key().is_empty()
                    {
                        self.saw_missing_plugin.store(true, Ordering::SeqCst);
                    }
                }
            }
        }
    }
}

impl super::effects::ReloadEffects for InspectingReloadEffects {
    fn apply_identity(
        &self,
        name: Option<&str>,
        labels: Option<&[String]>,
    ) -> Result<(), String> {
        self.inner.apply_identity(name, labels)
    }

    fn reload_webhook(
        &self,
        current: &mut pingap_config::BasicConf,
        next: &pingap_config::BasicConf,
    ) -> bool {
        self.inner.reload_webhook(current, next)
    }

    fn webhook_sender(&self) -> Option<Arc<pingap_core::NotificationSender>> {
        let hook = self.on_webhook_sender.lock().take();
        if let Some(hook) = hook {
            hook();
        }
        self.inner.webhook_sender()
    }

    fn apply_trusted_proxies(&self, proxies: Option<&[String]>) {
        self.inner.apply_trusted_proxies(proxies);
    }

    fn apply_process_timeouts(
        &self,
        shutdown_drain_delay: Option<Duration>,
        restart_ready_timeout: Option<Duration>,
    ) {
        self.inner.apply_process_timeouts(
            shutdown_drain_delay,
            restart_ready_timeout,
        );
    }

    fn apply_traffic_config(&self, basic: &pingap_config::BasicConf) {
        self.inner.apply_traffic_config(basic);
    }

    fn reload_log_level(&self, level: Option<&str>) -> Result<bool, String> {
        self.inner.reload_log_level(level)
    }

    fn validate_server_observability(
        &self,
        name: &str,
        conf: &pingap_config::ServerConf,
    ) -> Result<(), String> {
        self.inner.validate_server_observability(name, conf)
    }

    fn reload_server_tracer(
        &self,
        name: &str,
        endpoint: Option<&str>,
    ) -> Result<(), String> {
        self.inner.reload_server_tracer(name, endpoint)
    }

    fn forget_removed_streams(&self, active_names: &[&str]) {
        self.inner.forget_removed_streams(active_names);
    }

    fn hand_over_acme(&self, handed: &[String]) {
        self.inner.hand_over_acme(handed);
    }

    fn record_config_reload(&self, success: bool) {
        self.inner.record_config_reload(success);
    }

    fn notify<'a>(
        &'a self,
        data: pingap_core::NotificationData,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>>
    {
        self.inspect_live_routes();
        let fut = self.inner.notify(data);
        let yield_now = self.yield_on_notify;
        Box::pin(async move {
            if yield_now {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            fut.await;
            self.inspect_live_routes();
        })
    }

    fn request_restart<'a>(
        &'a self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>,
    > {
        self.inner.request_restart()
    }
}

#[tokio::test]
async fn test_runtime_static_upstream_not_mutated_when_reload_fails() {
    let base = test_config(
        r#"
[upstreams.api]
addrs = ["127.0.0.1:9001"]

[locations.root]
path = "/"
upstream = "api"

[servers.web]
addr = "127.0.0.1:18080"
locations = ["root"]
"#,
    );
    let (rt, _) = test_runtime_with(&base);

    let live_addrs = || -> Vec<String> {
        rt.upstream_provider()
            .get("api")
            .unwrap()
            .get_backends()
            .unwrap()
            .get_backend()
            .iter()
            .map(|b| b.addr.to_string())
            .collect()
    };
    assert_eq!(vec!["127.0.0.1:9001".to_string()], live_addrs());

    // Change static upstream `addrs` paired with an invalid plugin config that
    // fails inside `prepare_sync_artifacts` (after `upstreams.prepare`).
    let mut bad_plugin = base.clone();
    bad_plugin.upstreams.get_mut("api").unwrap().addrs =
        vec!["127.0.0.1:9002".to_string()];
    bad_plugin.plugins.insert(
        "bad_limit".to_string(),
        toml::from_str("category = \"limit\"\nmax = \"not_a_number\"\n")
            .unwrap(),
    );
    bad_plugin.locations.get_mut("root").unwrap().plugins =
        Some(vec!["bad_limit".to_string()]);
    assert_eq!(
        true,
        rt.apply_config(&bad_plugin, ReloadMode::HotReloadOnly)
            .await
            .is_err()
    );
    assert_eq!(vec!["127.0.0.1:9001".to_string()], live_addrs());

    // Pair upstream `addrs` change with an invalid location regex as well.
    let mut bad_loc = base.clone();
    bad_loc.upstreams.get_mut("api").unwrap().addrs =
        vec!["127.0.0.1:9002".to_string()];
    bad_loc.locations.get_mut("root").unwrap().path =
        Some("~ ^/unclosed(".to_string());
    assert_eq!(
        true,
        rt.apply_config(&bad_loc, ReloadMode::HotReloadOnly)
            .await
            .is_err()
    );
    assert_eq!(vec!["127.0.0.1:9001".to_string()], live_addrs());

    // Reverting to `base` leaves zero drift and preserves the original backend.
    let revert = rt
        .apply_config(&base, ReloadMode::HotReloadOnly)
        .await
        .unwrap();
    assert_eq!(false, revert.applied_diff);
    assert_eq!(true, revert.applied_whole);
    assert_eq!(vec!["127.0.0.1:9001".to_string()], live_addrs());

    // A subsequent valid `addrs` update activates cleanly.
    let mut valid_next = base.clone();
    valid_next.upstreams.get_mut("api").unwrap().addrs =
        vec!["127.0.0.1:9003".to_string()];
    let applied = rt
        .apply_config(&valid_next, ReloadMode::HotReloadOnly)
        .await
        .unwrap();
    assert_eq!(true, applied.applied_diff);
    assert_eq!(true, applied.applied_whole);
    assert_eq!(vec!["127.0.0.1:9003".to_string()], live_addrs());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_runtime_no_transient_missing_plugin_window_on_plugin_deletion() {
    let (cert_v1, key_v1) = new_cert_pair("site.example.test");
    let (cert_v2, key_v2) = new_cert_pair("site.example.test");
    let mut base = test_config(
        r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[plugins.temp_mock]
category = "mock"
path = "/ok"
data = "ok"

[locations.api]
path = "/"
upstream = "api"
plugins = ["temp_mock"]

[servers.web]
addr = "127.0.0.1:18080"
locations = ["api"]
"#,
    );
    base.certificates.insert(
        "site".to_string(),
        CertificateConf {
            domains: Some("site.example.test".to_string()),
            tls_cert: Some(cert_v1),
            tls_key: Some(key_v1),
            ..Default::default()
        },
    );

    let manager = Arc::new(new_memory_config_manager("", None));
    let effects = InspectingReloadEffects::new(true);
    let rt = ProxyRuntime::with_effects(manager, effects.clone(), None, false);
    let _ = effects.runtime.set(rt.clone());
    rt.initialize_from_config(&base, true).unwrap();

    // Prime the cached plugin chain on the live route location.
    let initial_loc = rt
        .server_locations_provider()
        .get("web")
        .unwrap()
        .location(0)
        .unwrap()
        .clone();
    assert_eq!(
        1,
        initial_loc
            .plugin_chain_for(rt.plugin_provider().as_ref())
            .unwrap()
            .plugins
            .len()
    );

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_reader = stop.clone();
    let rt_reader = rt.clone();
    let reader_saw_missing =
        Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader_flag = reader_saw_missing.clone();
    let reader_task = tokio::spawn(async move {
        while !stop_reader.load(Ordering::Relaxed) {
            if let Some(route) =
                rt_reader.server_locations_provider().get("web")
                && let Some(loc) = route.location(0)
                && let Some(chain) =
                    loc.plugin_chain_for(rt_reader.plugin_provider().as_ref())
            {
                for (name, plugin) in chain.plugins.iter() {
                    if rt_reader.plugin_provider().get(name).is_none()
                        || plugin.config_key().is_empty()
                    {
                        reader_flag.store(true, Ordering::SeqCst);
                    }
                }
            }
            tokio::task::yield_now().await;
        }
    });

    // Delete `temp_mock` from `[plugins]` AND from `[locations.api]`, while
    // also rotating a certificate so `commit_certificates().await` runs.
    let mut wanted = base.clone();
    wanted.plugins.remove("temp_mock");
    wanted.locations.get_mut("api").unwrap().plugins = None;
    wanted.certificates.insert(
        "site".to_string(),
        CertificateConf {
            domains: Some("site.example.test".to_string()),
            tls_cert: Some(cert_v2),
            tls_key: Some(key_v2),
            ..Default::default()
        },
    );

    let outcome = rt
        .apply_config(&wanted, ReloadMode::HotReloadOnly)
        .await
        .unwrap();
    stop.store(true, Ordering::Relaxed);
    reader_task.await.unwrap();

    assert_eq!(true, outcome.applied_whole);
    assert_eq!(false, effects.saw_missing_plugin.load(Ordering::SeqCst));
    assert_eq!(false, reader_saw_missing.load(Ordering::SeqCst));
    assert_eq!(true, rt.plugin_provider().get("temp_mock").is_none());
}

#[tokio::test]
async fn test_runtime_rejects_undefined_plugin_and_strict_unknown_keys_on_reload()
 {
    let base_toml = r#"
[basic]
name = "base"

[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.root]
path = "/"
upstream = "api"

[servers.web]
addr = "127.0.0.1:18080"
locations = ["root"]
"#;
    let base = test_config(base_toml);
    let (rt, _) = test_runtime_with(&base);

    // 1. Undefined plugin reference fails upfront in `validate_wanted_config`.
    let mut bad_plugin_ref = base.clone();
    bad_plugin_ref.locations.get_mut("root").unwrap().plugins =
        Some(vec!["no_such_plugin".to_string()]);
    let err = rt
        .apply_config(&bad_plugin_ref, ReloadMode::HotReloadOnly)
        .await
        .unwrap_err();
    assert!(err.contains("no_such_plugin"), "{err}");
    assert!(err.contains("is not found"), "{err}");

    // 2. `pingap:admin` reference respects `self.admin_addr().is_some()` on the runtime.
    let mut admin_ref = base.clone();
    admin_ref.locations.get_mut("root").unwrap().plugins =
        Some(vec![crate::plugin::ADMIN_SERVER_PLUGIN.to_string()]);
    assert_eq!(
        true,
        rt.apply_config(&admin_ref, ReloadMode::HotReloadOnly)
            .await
            .is_err()
    );

    let admin_mgr = Arc::new(new_memory_config_manager("", None));
    let admin_effects =
        Arc::new(super::effects::test_recorder::RecordedReloadEffects::new());
    let rt_with_admin = ProxyRuntime::with_effects(
        admin_mgr,
        admin_effects,
        Some("127.0.0.1:3018".to_string()),
        false,
    );
    rt_with_admin.initialize_from_config(&base, true).unwrap();
    let outcome = rt_with_admin
        .apply_config(&admin_ref, ReloadMode::HotReloadOnly)
        .await
        .unwrap();
    assert_eq!(true, outcome.applied_whole);

    // 3. `--strict` unknown-key rejection during `sync_storage` reload.
    let dir = tempfile::tempdir().unwrap();
    let conf_path = dir.path().join("pingap.toml");
    std::fs::write(&conf_path, base_toml).unwrap();
    let file_mgr = Arc::new(
        pingap_config::new_file_config_manager(&conf_path.to_string_lossy())
            .unwrap(),
    );
    let (file_rt, file_effects) = ProxyRuntime::new_for_test(file_mgr);
    file_rt.initialize_from_config(&base, true).unwrap();

    // Non-strict mode warns on unknown keys but still applies valid changes.
    file_rt.set_strict_for_test(Some(false));
    let warn_toml = base_toml
        .replace("name = \"base\"", "name = \"warned\"")
        .replace(
            "addrs = [\"127.0.0.1:9000\"]",
            "addrs = [\"127.0.0.1:9000\"]\nbogus_timeout = \"3s\"",
        );
    std::fs::write(&conf_path, warn_toml).unwrap();
    let warn_outcome = file_rt
        .sync_storage(ReloadMode::HotReloadOnly)
        .await
        .unwrap();
    assert_eq!(true, warn_outcome.applied_diff);
    assert_eq!(
        Some("warned"),
        file_rt
            .config_manager()
            .get_current_config()
            .basic
            .name
            .as_deref()
    );

    // Strict mode refuses unknown keys on `sync_storage` and preserves running config.
    file_rt.set_strict_for_test(Some(true));
    let strict_toml = base_toml
        .replace("name = \"base\"", "name = \"rejected\"")
        .replace(
            "addrs = [\"127.0.0.1:9000\"]",
            "addrs = [\"127.0.0.1:9000\"]\nbogus_strict_key = \"5s\"",
        );
    std::fs::write(&conf_path, strict_toml).unwrap();
    let strict_err = file_rt
        .sync_storage(ReloadMode::HotReloadOnly)
        .await
        .unwrap_err();
    assert!(strict_err.contains("--strict"), "{strict_err}");
    assert!(strict_err.contains("bogus_strict_key"), "{strict_err}");
    assert_eq!(
        Some("warned"),
        file_rt
            .config_manager()
            .get_current_config()
            .basic
            .name
            .as_deref()
    );
    assert_eq!(
        true,
        file_effects
            .notifications
            .lock()
            .iter()
            .any(|n| n.category == "reload_config_fail"
                && n.message.contains("bogus_strict_key"))
    );
}

#[tokio::test]
async fn test_runtime_tier2_rollback_diff_and_retry_after_failure() {
    let dir = tempfile::tempdir().unwrap();
    let conf_path = dir.path().join("pingap.toml");
    let cert_path = dir.path().join("site.pem");
    let key_path = dir.path().join("site.key");
    let (cert_ok, key_ok) = new_cert_pair("retry.example.test");
    let (_, key_mismatch) = new_cert_pair("other.example.test");
    std::fs::write(&cert_path, &cert_ok).unwrap();
    std::fs::write(&key_path, &key_mismatch).unwrap();

    let alloc_port = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let srv_port = alloc_port();
    let base_log = format!("{} tiny", dir.path().join("base.log").display());
    let blocker = dir.path().join("log-blocker");
    std::fs::write(&blocker, b"file-not-dir").unwrap();
    let blocked_log = format!("{} tiny", blocker.join("srv.log").display());

    let base_toml = format!(
        r#"
[basic]
threads = 2

[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.root]
path = "/"
upstream = "api"

[servers.web]
addr = "127.0.0.1:{srv_port}"
locations = ["root"]
access_log = "{base_log}"
"#
    );
    std::fs::write(&conf_path, &base_toml).unwrap();
    let base = test_config(&base_toml);

    let file_mgr = Arc::new(
        pingap_config::new_file_config_manager(&conf_path.to_string_lossy())
            .unwrap(),
    );
    let (rt, effects) = ProxyRuntime::new_for_test(file_mgr);
    rt.initialize_from_config(&base, true).unwrap();
    let pingora_conf =
        Arc::new(pingora::server::configuration::ServerConf::default());
    for sconf in parse_from_conf(base.clone()) {
        let srv = Server::new(&sconf, rt.app_context(None)).unwrap();
        let _ = srv.run(pingora_conf.clone()).unwrap();
    }

    // 1. Total Tier-2 rollback (mismatched cert+key PEMs on disk):
    //    `applied_diff` must be `false`, NO `diff_config` emitted, YES `reload_config_fail`.
    let cert_toml = format!(
        r#"{base_toml}
[certificates.site]
domains = "retry.example.test"
tls_cert = "{}"
tls_key = "{}"
"#,
        cert_path.display(),
        key_path.display()
    );
    std::fs::write(&conf_path, &cert_toml).unwrap();
    let first = rt.sync_storage(ReloadMode::HotReloadOnly).await.unwrap();
    assert_eq!(false, first.applied_diff);
    assert_eq!(false, first.applied_whole);
    {
        let notes = effects.notifications.lock();
        assert_eq!(
            false,
            notes.iter().any(|n| n.category == "diff_config"),
            "{notes:?}"
        );
        assert_eq!(
            true,
            notes.iter().any(|n| n.category == "reload_config_fail"),
            "{notes:?}"
        );
    }

    // Immediate re-poll before RETRY_FAILED_AFTER is throttled.
    let throttled = rt.sync_storage(ReloadMode::HotReloadOnly).await.unwrap();
    assert_eq!(ReloadOutcome::default(), throttled);

    // Fix the private key on disk without changing the TOML document; once
    // RETRY_FAILED_AFTER elapses, `sync_storage` retries and commits the cert.
    std::fs::write(&key_path, &key_ok).unwrap();
    rt.expire_failed_doc_for_test();
    effects.notifications.lock().clear();
    let recovered = rt.sync_storage(ReloadMode::HotReloadOnly).await.unwrap();
    assert_eq!(true, recovered.applied_diff);
    assert_eq!(true, recovered.applied_whole);
    assert_eq!(
        true,
        rt.certificate_provider()
            .get("retry.example.test")
            .is_some()
    );
    assert_eq!(
        true,
        effects
            .notifications
            .lock()
            .iter()
            .any(|n| n.category == "diff_config")
    );

    // 2. Partial Tier-2 rollback + restart flag semantics:
    //    Change upstream `addrs` (succeeds), set `threads = 4` (restart-only),
    //    and set `access_log` to blocked path (fails Tier-2).
    //    `diff_config` must list ONLY the upstream change (NOT `access_log`).
    let partial_toml = cert_toml
        .replace("threads = 2", "threads = 4")
        .replace("127.0.0.1:9000", "127.0.0.1:9001")
        .replace(&base_log, &blocked_log);
    std::fs::write(&conf_path, &partial_toml).unwrap();
    effects.notifications.lock().clear();
    let partial = rt.sync_storage(ReloadMode::HotReloadOnly).await.unwrap();
    assert_eq!(true, partial.applied_diff);
    assert_eq!(false, partial.applied_whole);
    assert_eq!(false, partial.restart_requested);
    {
        let notes = effects.notifications.lock();
        let diff_msg = notes
            .iter()
            .find(|n| n.category == "diff_config")
            .map(|n| n.message.as_str())
            .unwrap_or("");
        assert!(diff_msg.contains("9001"), "{diff_msg}");
        assert!(!diff_msg.contains("log-blocker"), "{diff_msg}");
        assert!(
            notes.iter().any(|n| n.category == "reload_config_fail"),
            "{notes:?}"
        );
    }

    // Replace the blocker file with a directory and advance past RETRY_FAILED_AFTER;
    // running with `AutoRestart` retries the same TOML, commits `access_log`, and
    // preserves `restart_requested = true` for `threads = 4`.
    std::fs::remove_file(&blocker).unwrap();
    std::fs::create_dir_all(&blocker).unwrap();
    rt.expire_failed_doc_for_test();
    effects.notifications.lock().clear();
    let retried = rt.sync_storage(ReloadMode::AutoRestart).await.unwrap();
    assert_eq!(true, retried.applied_diff);
    assert_eq!(true, retried.applied_whole);
    assert_eq!(true, retried.restart_requested);
    assert_eq!(
        Some(blocked_log),
        rt.config_manager().get_current_config().servers["web"].access_log
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_runtime_sync_storage_does_not_poison_static_base_and_preserves_docker_routes()
 {
    let dir = tempfile::tempdir().unwrap();
    let conf_path = dir.path().join("pingap.toml");
    let base_toml = r#"
[basic]
name = "static-v1"
docker_labels_enabled = true
docker_labels_server = "web"

[upstreams.static_up]
addrs = ["127.0.0.1:9000"]

[locations.static_loc]
path = "/static"
upstream = "static_up"

[servers.web]
addr = "127.0.0.1:18080"
locations = ["static_loc"]
"#;
    std::fs::write(&conf_path, base_toml).unwrap();
    let base = test_config(base_toml);
    let mgr = Arc::new(
        pingap_config::new_file_config_manager(&conf_path.to_string_lossy())
            .unwrap(),
    );
    let effects = InspectingReloadEffects::new(false);
    let rt = ProxyRuntime::with_effects(mgr, effects.clone(), None, false);
    rt.initialize_from_config(&base, true).unwrap();
    rt.set_docker_labels_reloadable(true);
    rt.set_static_base_config(&base);

    let alloc_closed_addr = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    };
    let docker_addr_1 = alloc_closed_addr();
    let docker_addr_2 = alloc_closed_addr();
    let docker_addr_3 = alloc_closed_addr();

    let route_v1 = DockerLabelRoute {
        name: "app".to_string(),
        addrs: vec![docker_addr_1],
        hosts: vec!["app.example.test".to_string()],
        path: Some("/".to_string()),
        tls: None,
        plugins: vec![],
        server: None,
        weight: None,
    };
    let _ = rt.apply_docker_routes(vec![route_v1]).await.unwrap();

    // 1. Rejected `sync_storage` (undefined plugin reference) must NOT poison `static_base_config`.
    let bad_toml = base_toml.replace(
        "upstream = \"static_up\"",
        "upstream = \"static_up\"\nplugins = [\"missing_plugin\"]",
    );
    std::fs::write(&conf_path, bad_toml).unwrap();
    assert_eq!(
        true,
        rt.sync_storage(ReloadMode::HotReloadOnly).await.is_err()
    );
    let intact_base = rt.static_base_config_for_test().unwrap();
    assert_eq!(Some("static-v1"), intact_base.basic.name.as_deref());
    assert_eq!(None, intact_base.locations["static_loc"].plugins);

    // Subsequent `apply_docker_routes` keeps working cleanly against the intact static base.
    let route_v2 = DockerLabelRoute {
        name: "app".to_string(),
        addrs: vec![docker_addr_2.clone()],
        hosts: vec!["app.example.test".to_string()],
        path: Some("/".to_string()),
        tls: None,
        plugins: vec![],
        server: None,
        weight: None,
    };
    let docker_outcome = rt.apply_docker_routes(vec![route_v2]).await.unwrap();
    assert_eq!(true, docker_outcome.applied_whole);
    assert_eq!(
        vec![docker_addr_2],
        rt.config_manager().get_current_config().upstreams["docker_app"].addrs
    );

    // 2. Concurrent `apply_docker_routes` during `sync_storage` triggers CAS retry and neither
    //    overwrites the other: both `static-v2` and `docker_app_v3` land in running config.
    let v2_toml = base_toml
        .replace("name = \"static-v1\"", "name = \"static-v2\"")
        .replace("127.0.0.1:9000", "127.0.0.1:9001");
    std::fs::write(&conf_path, v2_toml).unwrap();

    let (tx_prep, rx_prep) = std::sync::mpsc::channel::<()>();
    let (tx_docker_done, rx_docker_done) = std::sync::mpsc::channel::<()>();
    let rx_docker_done = Mutex::new(rx_docker_done);
    *effects.on_webhook_sender.lock() = Some(Box::new(move || {
        let _ = tx_prep.send(());
        let _ = rx_docker_done.lock().recv();
    }));

    let rt_docker = rt.clone();
    let docker_task = tokio::spawn(async move {
        let _ = tokio::task::spawn_blocking(move || rx_prep.recv()).await;
        let route_v3 = DockerLabelRoute {
            name: "app_v3".to_string(),
            addrs: vec![docker_addr_3],
            hosts: vec!["v3.example.test".to_string()],
            path: Some("/v3".to_string()),
            tls: None,
            plugins: vec![],
            server: None,
            weight: None,
        };
        let res = rt_docker.apply_docker_routes(vec![route_v3]).await;
        let _ = tx_docker_done.send(());
        res
    });

    let sync_outcome =
        rt.sync_storage(ReloadMode::HotReloadOnly).await.unwrap();
    let docker_res = docker_task.await.unwrap().unwrap();
    assert_eq!(true, sync_outcome.applied_whole);
    assert_eq!(true, docker_res.applied_whole);

    let final_cfg = rt.config_manager().get_current_config();
    assert_eq!(Some("static-v2"), final_cfg.basic.name.as_deref());
    assert_eq!(
        vec!["127.0.0.1:9001".to_string()],
        final_cfg.upstreams["static_up"].addrs
    );
    assert_eq!(true, final_cfg.locations.contains_key("docker_app_v3"));
    assert_eq!(
        Some("static-v2"),
        rt.static_base_config_for_test()
            .unwrap()
            .basic
            .name
            .as_deref()
    );
}

#[tokio::test]
async fn test_runtime_removal_and_listener_tls_poll_notifications() {
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("client_ca.pem");
    std::fs::write(&ca_path, new_ca_pem("Client CA v1")).unwrap();

    let alloc_port = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let srv_port = alloc_port();
    let stream_port = alloc_port();

    let base = test_config(&format!(
        r#"
[upstreams.api]
addrs = ["127.0.0.1:9000"]

[upstreams.unused]
addrs = ["127.0.0.1:9001"]

[locations.root]
path = "/"
upstream = "api"

[locations.extra]
path = "/extra"
upstream = "unused"

[servers.web]
addr = "127.0.0.1:{srv_port}"
locations = ["root", "extra"]
global_certificates = true
tls_client_ca = "{ca}"

[streams.tcp_tls]
addr = "127.0.0.1:{stream_port}"
upstream = "api"
global_certificates = true
tls_client_ca = "{ca}"
"#,
        ca = ca_path.display()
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

    // 1. Removing an upstream + location still notifies `"Upstream is removed"`
    //    and `"Location is removed"`.
    let mut trimmed = base.clone();
    trimmed.upstreams.remove("unused");
    trimmed.locations.remove("extra");
    trimmed.servers.get_mut("web").unwrap().locations =
        Some(vec!["root".to_string()]);
    effects.notifications.lock().clear();

    let outcome = rt
        .apply_config(&trimmed, ReloadMode::HotReloadOnly)
        .await
        .unwrap();
    assert_eq!(true, outcome.applied_whole);
    {
        let msgs: Vec<String> = effects
            .notifications
            .lock()
            .iter()
            .filter(|n| n.category == "reload_config")
            .map(|n| n.message.clone())
            .collect();
        assert!(
            msgs.contains(&"Upstream is removed".to_string()),
            "{msgs:?}"
        );
        assert!(
            msgs.contains(&"Location is removed".to_string()),
            "{msgs:?}"
        );
        assert!(
            msgs.contains(&"Server Location(web) is modified".to_string()),
            "{msgs:?}"
        );
    }

    // 2. Rotating an on-disk server & stream `tls_client_ca` file triggers
    //    both updates and emits `reload_config` notifications.
    std::fs::write(&ca_path, new_ca_pem("Client CA v2")).unwrap();
    effects.notifications.lock().clear();
    let poll = rt.poll_tls_files().await;
    assert_eq!(vec!["web".to_string()], poll.updated_servers);
    assert_eq!(vec!["tcp_tls".to_string()], poll.updated_streams);
    assert_eq!(Vec::<String>::new(), poll.errors);
    {
        let msgs: Vec<String> = effects
            .notifications
            .lock()
            .iter()
            .filter(|n| n.category == "reload_config")
            .map(|n| n.message.clone())
            .collect();
        assert!(
            msgs.contains(&"Server(web) is modified".to_string()),
            "{msgs:?}"
        );
        assert!(
            msgs.contains(&"Stream(tcp_tls) is modified".to_string()),
            "{msgs:?}"
        );
    }
}

#[tokio::test]
async fn test_execute_reload_concurrent_mutation_retries_and_exhausts_max_retries()
 {
    let base = test_config(
        r#"
[basic]
name = "v0"
docker_labels_enabled = true
docker_labels_server = "web"

[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.root]
path = "/"
upstream = "api"

[servers.web]
addr = "127.0.0.1:18080"
locations = ["root"]
"#,
    );

    // 1. Single concurrent mutation of `current_config` between `prepare_reload`
    //    and `try_commit_prepared` triggers CAS retry and converges cleanly.
    let (rt, effects) = test_runtime_with(&base);
    let mut wanted = base.clone();
    wanted.upstreams.get_mut("api").unwrap().addrs =
        vec!["127.0.0.1:9001".to_string()];

    let mut concurrent_cfg = base.clone();
    concurrent_cfg.basic.name = Some("concurrent-1".to_string());
    let mgr_hook = rt.config_manager().clone();
    *effects.before_commit_hook.lock() = Some(Box::new(move || {
        mgr_hook.set_current_config(concurrent_cfg.clone());
    }));

    let outcome = rt
        .apply_config(&wanted, ReloadMode::HotReloadOnly)
        .await
        .unwrap();
    assert_eq!(true, outcome.applied_whole);
    assert_eq!(true, outcome.applied_diff);
    assert_eq!(
        vec!["127.0.0.1:9001".to_string()],
        rt.config_manager().get_current_config().upstreams["api"].addrs
    );

    // 2. Single concurrent mutation of `docker_state` between `prepare_reload`
    //    and `try_commit_prepared` triggers CAS retry and converges.
    let dir = tempfile::tempdir().unwrap();
    let conf_path = dir.path().join("pingap.toml");
    let v1_toml = r#"
[basic]
name = "static-v1"
docker_labels_enabled = true
docker_labels_server = "web"

[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.root]
path = "/"
upstream = "api"

[servers.web]
addr = "127.0.0.1:18080"
locations = ["root"]
"#;
    std::fs::write(&conf_path, v1_toml).unwrap();
    let file_mgr = Arc::new(
        pingap_config::new_file_config_manager(&conf_path.to_string_lossy())
            .unwrap(),
    );
    let (docker_rt, docker_effects) = ProxyRuntime::new_for_test(file_mgr);
    docker_rt.initialize_from_config(&base, true).unwrap();
    docker_rt.set_docker_labels_reloadable(true);
    docker_rt.set_static_base_config(&base);

    let v2_toml = v1_toml.replace("127.0.0.1:9000", "127.0.0.1:9002");
    std::fs::write(&conf_path, v2_toml).unwrap();
    let rt_hook = docker_rt.clone();
    *docker_effects.before_commit_hook.lock() = Some(Box::new(move || {
        rt_hook.set_docker_routes_for_test(vec![DockerLabelRoute {
            name: "sidecar".to_string(),
            addrs: vec!["127.0.0.1:9191".to_string()],
            hosts: vec!["sidecar.example.test".to_string()],
            path: Some("/sidecar".to_string()),
            tls: None,
            plugins: vec![],
            server: None,
            weight: None,
        }]);
    }));

    let docker_outcome = docker_rt
        .sync_storage(ReloadMode::HotReloadOnly)
        .await
        .unwrap();
    assert_eq!(true, docker_outcome.applied_whole);
    let merged_cfg = docker_rt.config_manager().get_current_config();
    assert_eq!(
        vec!["127.0.0.1:9002".to_string()],
        merged_cfg.upstreams["api"].addrs
    );
    assert_eq!(true, merged_cfg.locations.contains_key("docker_sidecar"));

    // 3. Persistent concurrent mutation on every attempt exhausts
    //    `MAX_PREPARE_COMMIT_RETRIES` (3) and returns the conflict error.
    struct ContendingEffects {
        inner: Arc<InspectingReloadEffects>,
        active: std::sync::atomic::AtomicBool,
        attempts: std::sync::atomic::AtomicUsize,
        manager: Arc<pingap_config::ConfigManager>,
        base: PingapConfig,
    }

    impl super::effects::ReloadEffects for ContendingEffects {
        fn apply_identity(
            &self,
            name: Option<&str>,
            labels: Option<&[String]>,
        ) -> Result<(), String> {
            self.inner.apply_identity(name, labels)
        }
        fn reload_webhook(
            &self,
            current: &mut pingap_config::BasicConf,
            next: &pingap_config::BasicConf,
        ) -> bool {
            self.inner.reload_webhook(current, next)
        }
        fn webhook_sender(
            &self,
        ) -> Option<Arc<pingap_core::NotificationSender>> {
            if self.active.load(Ordering::SeqCst) {
                let n = self.attempts.fetch_add(1, Ordering::SeqCst) + 1;
                let mut raced = self.base.clone();
                raced.basic.name = Some(format!("raced-{n}"));
                self.manager.set_current_config(raced);
            }
            None
        }
        fn apply_trusted_proxies(&self, proxies: Option<&[String]>) {
            self.inner.apply_trusted_proxies(proxies);
        }
        fn apply_process_timeouts(
            &self,
            shutdown_drain_delay: Option<Duration>,
            restart_ready_timeout: Option<Duration>,
        ) {
            self.inner.apply_process_timeouts(
                shutdown_drain_delay,
                restart_ready_timeout,
            );
        }
        fn apply_traffic_config(&self, basic: &pingap_config::BasicConf) {
            self.inner.apply_traffic_config(basic);
        }
        fn reload_log_level(
            &self,
            level: Option<&str>,
        ) -> Result<bool, String> {
            self.inner.reload_log_level(level)
        }
        fn validate_server_observability(
            &self,
            name: &str,
            conf: &pingap_config::ServerConf,
        ) -> Result<(), String> {
            self.inner.validate_server_observability(name, conf)
        }
        fn reload_server_tracer(
            &self,
            name: &str,
            endpoint: Option<&str>,
        ) -> Result<(), String> {
            self.inner.reload_server_tracer(name, endpoint)
        }
        fn forget_removed_streams(&self, active_names: &[&str]) {
            self.inner.forget_removed_streams(active_names);
        }
        fn hand_over_acme(&self, handed: &[String]) {
            self.inner.hand_over_acme(handed);
        }
        fn record_config_reload(&self, success: bool) {
            self.inner.record_config_reload(success);
        }
        fn notify<'a>(
            &'a self,
            data: pingap_core::NotificationData,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>>
        {
            self.inner.notify(data)
        }
        fn request_restart<'a>(
            &'a self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<(), String>>
                    + Send
                    + 'a,
            >,
        > {
            self.inner.request_restart()
        }
    }

    let contend_mgr = Arc::new(new_memory_config_manager("", None));
    let contend_effects = Arc::new(ContendingEffects {
        inner: InspectingReloadEffects::new(false),
        active: std::sync::atomic::AtomicBool::new(false),
        attempts: std::sync::atomic::AtomicUsize::new(0),
        manager: contend_mgr.clone(),
        base: base.clone(),
    });
    let contend_rt = ProxyRuntime::with_effects(
        contend_mgr,
        contend_effects.clone(),
        None,
        false,
    );
    contend_rt.initialize_from_config(&base, true).unwrap();
    contend_effects.active.store(true, Ordering::SeqCst);

    let err = contend_rt
        .apply_config(&wanted, ReloadMode::HotReloadOnly)
        .await
        .unwrap_err();
    assert_eq!(
        "concurrent configuration changes prevented reload commit",
        err
    );
    assert_eq!(3, contend_effects.attempts.load(Ordering::SeqCst));
}

#[tokio::test]
async fn test_sync_storage_load_failure_dedup_and_rearm() {
    let dir = tempfile::tempdir().unwrap();
    let conf_path = dir.path().join("pingap.toml");
    // Write invalid TOML so `load_storage_document` (`config_manager.load_all`)
    // fails during storage parsing.
    std::fs::write(&conf_path, b"not valid = [toml").unwrap();
    let mgr = Arc::new(
        pingap_config::new_file_config_manager(&conf_path.to_string_lossy())
            .unwrap(),
    );
    let (rt, effects) = ProxyRuntime::new_for_test(mgr);

    // Consecutive load failures emit only one `reload_config_fail` alert.
    assert_eq!(
        true,
        rt.sync_storage(ReloadMode::HotReloadOnly).await.is_err()
    );
    assert_eq!(
        true,
        rt.sync_storage(ReloadMode::HotReloadOnly).await.is_err()
    );
    assert_eq!(
        1,
        effects
            .notifications
            .lock()
            .iter()
            .filter(|n| n.category == "reload_config_fail")
            .count()
    );

    // A successful load clears `load_failing` (`mark_load_succeeded`).
    std::fs::write(
        &conf_path,
        "[basic]\nname = \"recovered\"\n[upstreams.u]\naddrs = [\"127.0.0.1:9000\"]\n",
    )
    .unwrap();
    let ok = rt.sync_storage(ReloadMode::HotReloadOnly).await.unwrap();
    assert_eq!(true, ok.applied_whole);

    // Corrupting the config again re-arms load failure alerting.
    std::fs::write(&conf_path, b"still broken = [").unwrap();
    assert_eq!(
        true,
        rt.sync_storage(ReloadMode::HotReloadOnly).await.is_err()
    );
    assert_eq!(
        2,
        effects
            .notifications
            .lock()
            .iter()
            .filter(|n| n.category == "reload_config_fail")
            .count()
    );
}

#[tokio::test]
async fn test_sync_storage_mode_upgrade_bypass_triggers_restart() {
    let dir = tempfile::tempdir().unwrap();
    let conf_path = dir.path().join("pingap.toml");
    let base_toml = r#"
[basic]
threads = 2

[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.root]
path = "/"
upstream = "api"

[servers.web]
addr = "127.0.0.1:18080"
locations = ["root"]
"#;
    std::fs::write(&conf_path, base_toml).unwrap();
    let base = test_config(base_toml);
    let mgr = Arc::new(
        pingap_config::new_file_config_manager(&conf_path.to_string_lossy())
            .unwrap(),
    );
    let (rt, effects) = ProxyRuntime::new_for_test(mgr);
    rt.initialize_from_config(&base, true).unwrap();

    // Write a restart-only change (`threads = 4`).
    std::fs::write(&conf_path, base_toml.replace("threads = 2", "threads = 4"))
        .unwrap();

    // First poll under `HotReloadOnly` records hash with `restart_eligible = false`.
    let first = rt.sync_storage(ReloadMode::HotReloadOnly).await.unwrap();
    assert_eq!(true, first.applied_whole);
    assert_eq!(false, first.restart_requested);
    assert_eq!(false, first.left_for_restart.is_empty());
    assert_eq!(0, effects.restart_requests.load(Ordering::Relaxed));

    // Second poll under `HotReloadOnly` skips the unchanged hash.
    let second = rt.sync_storage(ReloadMode::HotReloadOnly).await.unwrap();
    assert_eq!(ReloadOutcome::default(), second);
    assert_eq!(0, effects.restart_requests.load(Ordering::Relaxed));

    // Polling the exact same hash under `AutoRestart` bypasses the skip and
    // triggers `request_restart()`.
    let upgraded = rt.sync_storage(ReloadMode::AutoRestart).await.unwrap();
    assert_eq!(true, upgraded.applied_whole);
    assert_eq!(true, upgraded.restart_requested);
    assert_eq!(1, effects.restart_requests.load(Ordering::Relaxed));
}

#[tokio::test]
async fn test_commit_under_lock_log_level_failure_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let conf_path = dir.path().join("pingap.toml");
    let base_toml = r#"
[basic]
name = "v1"
log_level = "info"
docker_labels_enabled = true
docker_labels_server = "web"

[upstreams.api]
addrs = ["127.0.0.1:9000"]

[locations.root]
path = "/"
upstream = "api"

[servers.web]
addr = "127.0.0.1:18080"
locations = ["root"]
"#;
    std::fs::write(&conf_path, base_toml).unwrap();
    let base = test_config(base_toml);
    let mgr = Arc::new(
        pingap_config::new_file_config_manager(&conf_path.to_string_lossy())
            .unwrap(),
    );
    let (rt, effects) = ProxyRuntime::new_for_test(mgr);
    rt.initialize_from_config(&base, true).unwrap();
    rt.set_docker_labels_reloadable(true);
    rt.set_static_base_config(&base);
    effects.fail_log_level.store(true, Ordering::Relaxed);

    // 1. Log-level-only failure rolls back completely (`applied_diff = false`).
    std::fs::write(
        &conf_path,
        base_toml.replace("log_level = \"info\"", "log_level = \"debug\""),
    )
    .unwrap();
    let only_level = rt.sync_storage(ReloadMode::HotReloadOnly).await.unwrap();
    assert_eq!(false, only_level.applied_diff);
    assert_eq!(false, only_level.applied_whole);
    assert_eq!(
        Some("info"),
        rt.config_manager()
            .get_current_config()
            .basic
            .log_level
            .as_deref()
    );
    assert_eq!(
        Some("info"),
        rt.static_base_config_for_test()
            .unwrap()
            .basic
            .log_level
            .as_deref()
    );
    assert_eq!(
        true,
        effects
            .notifications
            .lock()
            .iter()
            .any(|n| n.category == "reload_config_fail"
                && n.message.contains("log level reload fail"))
    );

    // 2. Partial failure (`name` succeeds while `log_level` fails) rolls back
    //    `log_level` in both `running_config` and `static_base_config`.
    effects.notifications.lock().clear();
    let mixed_toml = base_toml
        .replace("name = \"v1\"", "name = \"v2\"")
        .replace("log_level = \"info\"", "log_level = \"trace\"");
    std::fs::write(&conf_path, mixed_toml).unwrap();
    let partial = rt.sync_storage(ReloadMode::HotReloadOnly).await.unwrap();
    assert_eq!(true, partial.applied_diff);
    assert_eq!(false, partial.applied_whole);
    let running = rt.config_manager().get_current_config();
    assert_eq!(Some("v2"), running.basic.name.as_deref());
    assert_eq!(Some("info"), running.basic.log_level.as_deref());
    let static_base = rt.static_base_config_for_test().unwrap();
    assert_eq!(Some("v2"), static_base.basic.name.as_deref());
    assert_eq!(Some("info"), static_base.basic.log_level.as_deref());
}
