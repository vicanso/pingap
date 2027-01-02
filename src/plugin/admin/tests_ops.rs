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

use super::super::admin_cache::CACHE_PURGE_TEST_LOCK;
use super::AdminServe;
use super::configs_api::BasicInfo;
use super::ops_api::{
    DockerContainersResponse, certificate_infos, circuit_state_name,
    local_ca_cert_response, query_docker_containers_for_config,
};
use super::router::handle_request_admin;
use super::test_support::{
    answer, call_with_headers, new_admin_on, new_admin_session, post, signed,
    try_admin_from_conf,
};
use hex::ToHex;
use pingap_config::PluginConf;
use pingap_core::{Ctx, Plugin, PluginStep};
use pingora::proxy::Session;
use pretty_assertions::assert_eq;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use tokio_test::io::Builder;

/// Regression: `/certificates` wrote out each loaded certificate as it
/// is held, the chain and the private key included.
#[test]
fn test_certificates_are_listed_without_their_keys() {
    let certificate = pingap_certificate::Certificate {
        domains: vec!["example.com".to_string()],
        pem: b"-----BEGIN CERTIFICATE-----".to_vec(),
        key: b"-----BEGIN PRIVATE KEY-----".to_vec(),
        acme: Some("lets_encrypt".to_string()),
        not_after: 1_900_000_000,
        not_before: 1_800_000_000,
        issuer: "C=US, O=Let's Encrypt, CN=E5".to_string(),
    };
    let mut certificates = pingap_certificate::DynamicCertificates::new();
    certificates.insert(
        "example.com".to_string(),
        Arc::new(pingap_certificate::TlsCertificate {
            name: Some("site".to_string()),
            info: Some(certificate),
            ..Default::default()
        }),
    );
    // One that was not parsed has nothing to list.
    certificates.insert(
        "broken.example.com".to_string(),
        Arc::new(pingap_certificate::TlsCertificate::default()),
    );
    // What the handler writes out.
    let listed =
        serde_json::to_value(certificate_infos(&certificates)).unwrap();
    assert_eq!(
        serde_json::json!({
            "site": {
                "domains": ["example.com"],
                "acme": "lets_encrypt",
                "not_after": 1_900_000_000_i64,
                "not_before": 1_800_000_000_i64,
                "issuer": "C=US, O=Let's Encrypt, CN=E5",
                "issuer_cn": "E5",
                "is_ca": false,
                "ocsp_stapling": false,
                "ocsp_stapled": false,
                "chain_count": 0,
                "renewal_days": 14,
            }
        }),
        listed
    );
}

#[test]
fn test_certificate_infos_enriched_telemetry() {
    use pingap_certificate::rcgen::{
        BasicConstraints, CertificateParams, CustomExtension,
        DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    };

    // 1. Issuer CN extraction: CN preferred, fallback to O=, fallback to raw issuer.
    let mut certs = pingap_certificate::DynamicCertificates::new();
    certs.insert(
        "org_only".to_string(),
        Arc::new(pingap_certificate::TlsCertificate {
            name: Some("org_only".to_string()),
            is_ca: true,
            buffer_days: 5,
            info: Some(pingap_certificate::Certificate {
                domains: vec!["ca.example.com".to_string()],
                not_after: 1_900_000_000,
                not_before: 1_800_000_000,
                issuer: "C=US, O=Example Corp".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        }),
    );
    certs.insert(
        "raw_only".to_string(),
        Arc::new(pingap_certificate::TlsCertificate {
            name: Some("raw_only".to_string()),
            info: Some(pingap_certificate::Certificate {
                domains: vec!["raw.example.com".to_string()],
                not_after: 1_900_000_000,
                not_before: 1_800_000_000,
                issuer: "OU=Internal Unit".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        }),
    );

    // 2. Real leaf + CA chain with OCSP AIA extension & active staple.
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params =
        CertificateParams::new(vec!["ca.test".to_string()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::OrganizationName, "Pingap Test CA");
    ca_dn.push(DnType::CommonName, "Pingap Root E1");
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.clone().self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_params =
        CertificateParams::new(vec!["ocsp.example.com".to_string()]).unwrap();
    // AuthorityInfoAccessSyntax: SEQUENCE { SEQUENCE { OID id-ad-ocsp, [6] "http://ocsp.test" } }
    let mut aia_uri = Vec::from([0x86_u8, 16_u8]);
    aia_uri.extend_from_slice(b"http://ocsp.test");
    let mut access_desc = Vec::from([
        0x30_u8,
        (10 + aia_uri.len()) as u8,
        0x06,
        0x08,
        0x2b,
        0x06,
        0x01,
        0x05,
        0x05,
        0x07,
        0x30,
        0x01,
    ]);
    access_desc.extend_from_slice(&aia_uri);
    let mut aia_der = Vec::from([0x30_u8, access_desc.len() as u8]);
    aia_der.extend_from_slice(&access_desc);
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 5, 5, 7, 1, 1],
            aia_der,
        ));
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

    let conf = pingap_config::CertificateConf {
        tls_cert: Some(format!("{}\n{}", leaf_cert.pem(), ca_cert.pem())),
        tls_key: Some(leaf_key.serialize_pem()),
        ocsp_stapling: Some(true),
        buffer_days: Some(7),
        ..Default::default()
    };
    let mut tls_cert =
        pingap_certificate::TlsCertificate::try_from(&conf).unwrap();
    tls_cert.name = Some("ocsp_site".to_string());
    let future = pingap_core::now_sec() as i64 + 3600;
    tls_cert
        .certificate
        .as_ref()
        .unwrap()
        .set_staple(Some((vec![0x30, 0x03, 0x0a, 0x01, 0x00], future)));
    certs.insert("ocsp.example.com".to_string(), Arc::new(tls_cert));

    let listed = serde_json::to_value(certificate_infos(&certs)).unwrap();
    assert_eq!("Example Corp", listed["org_only"]["issuer_cn"]);
    assert_eq!(true, listed["org_only"]["is_ca"]);
    assert_eq!(5, listed["org_only"]["renewal_days"]);
    assert_eq!(false, listed["org_only"]["ocsp_stapling"]);
    assert_eq!(false, listed["org_only"]["ocsp_stapled"]);

    assert_eq!("OU=Internal Unit", listed["raw_only"]["issuer_cn"]);
    assert_eq!(false, listed["raw_only"]["is_ca"]);
    assert_eq!(14, listed["raw_only"]["renewal_days"]);

    assert_eq!("Pingap Root E1", listed["ocsp_site"]["issuer_cn"]);
    assert_eq!(false, listed["ocsp_site"]["is_ca"]);
    assert_eq!(true, listed["ocsp_site"]["ocsp_stapling"]);
    assert_eq!(true, listed["ocsp_site"]["ocsp_stapled"]);
    assert_eq!(1, listed["ocsp_site"]["chain_count"]);
    assert_eq!(7, listed["ocsp_site"]["renewal_days"]);

    // Expired staple flips ocsp_stapled back to false while ocsp_stapling remains true.
    certs["ocsp.example.com"]
        .certificate
        .as_ref()
        .unwrap()
        .set_staple(Some((vec![0x30], pingap_core::now_sec() as i64 - 10)));
    let listed_expired =
        serde_json::to_value(certificate_infos(&certs)).unwrap();
    assert_eq!(true, listed_expired["ocsp_site"]["ocsp_stapling"]);
    assert_eq!(false, listed_expired["ocsp_site"]["ocsp_stapled"]);
}

#[tokio::test]
async fn test_debug_route_match_simulator() {
    let dir = tempfile::tempdir().unwrap();
    let toml = r#"
[upstreams.api_up]
addrs = ["127.0.0.1:9001"]

[locations.api_canary]
upstream = "api_up"
fallback_upstream = "api_up"
host = "api.example.com"
path = "/v1"
match_headers = ["x-canary:yes"]
rewrite = "^/v1/(.*) /$1"
plugins = ["pingap:requestId"]
weight = 2000

[locations.api_default]
upstream = "api_up"
host = "api.example.com"
path = "/v1"
weight = 1000

[servers.edge]
addr = "0.0.0.0:8080"
locations = ["api_canary", "api_default"]
"#;
    let file = dir.path().join("pingap.toml");
    std::fs::write(&file, toml).unwrap();
    let (admin, manager) = new_admin_on(&file, "");
    let cfg = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    manager.set_current_config(cfg.clone());
    let rt = admin.runtime().unwrap();
    rt.location_store().try_init(&cfg.locations).unwrap();
    rt.server_locations_store().try_init(
        &cfg.servers,
        &cfg.locations,
        rt.location_store(),
    );

    let (code, body) = post(
        &admin,
        "/api/debug/route-match",
        &serde_json::json!({
            "server": "edge",
            "method": "GET",
            "host": "api.example.com:443",
            "path": "/v1//users",
            "query": "page=1",
            "headers": {"x-canary": "yes"}
        })
        .to_string(),
    )
    .await;
    assert_eq!(200, code, "{body}");
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!("edge", resp["server"].as_str().unwrap());
    assert_eq!("/v1/users", resp["normalized_path"].as_str().unwrap());
    assert_eq!("api_canary", resp["matched"]["name"].as_str().unwrap());
    // Matching uses the normalized path, while rewrite applies to the raw request URI.
    assert_eq!(
        "//users?page=1",
        resp["matched"]["rewritten_uri"].as_str().unwrap()
    );
    assert_eq!(
        "shadowed_by_higher_priority",
        resp["candidates"][1]["reason"].as_str().unwrap()
    );
}

#[tokio::test]
async fn test_debug_route_match_simulator_method_predicate_tie_breaking() {
    let dir = tempfile::tempdir().unwrap();
    let toml = r#"
[upstreams.writer_up]
addrs = ["127.0.0.1:9001"]

[upstreams.reader_up]
addrs = ["127.0.0.1:9002"]

[locations.items_all]
upstream = "writer_up"
host = "api.example.com"
path = "/v1/items"

[locations.items_read]
upstream = "reader_up"
host = "api.example.com"
path = "/v1/items"
match_methods = ["GET", "HEAD"]

[servers.edge]
addr = "0.0.0.0:8080"
locations = ["items_all", "items_read"]
"#;
    let file = dir.path().join("pingap.toml");
    std::fs::write(&file, toml).unwrap();
    let (admin, manager) = new_admin_on(&file, "");
    let cfg = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    manager.set_current_config(cfg.clone());
    let rt = admin.runtime().unwrap();
    rt.location_store().try_init(&cfg.locations).unwrap();
    rt.server_locations_store().try_init(
        &cfg.servers,
        &cfg.locations,
        rt.location_store(),
    );

    let (code, get_body) = post(
        &admin,
        "/api/debug/route-match",
        &serde_json::json!({
            "server": "edge",
            "method": "GET",
            "host": "api.example.com",
            "path": "/v1/items/42"
        })
        .to_string(),
    )
    .await;
    assert_eq!(200, code, "{get_body}");
    let get_resp: serde_json::Value = serde_json::from_str(&get_body).unwrap();
    assert_eq!("items_read", get_resp["matched"]["name"].as_str().unwrap());
    assert_eq!(
        "shadowed_by_higher_priority",
        get_resp["candidates"][1]["reason"].as_str().unwrap()
    );

    let (code, post_body) = post(
        &admin,
        "/api/debug/route-match",
        &serde_json::json!({
            "server": "edge",
            "method": "POST",
            "host": "api.example.com",
            "path": "/v1/items/42"
        })
        .to_string(),
    )
    .await;
    assert_eq!(200, code, "{post_body}");
    let post_resp: serde_json::Value =
        serde_json::from_str(&post_body).unwrap();
    assert_eq!("items_all", post_resp["matched"]["name"].as_str().unwrap());
    assert_eq!(
        "conditions_mismatch",
        post_resp["candidates"][0]["reason"].as_str().unwrap()
    );
}

#[tokio::test]
async fn test_debug_recent_events_api() {
    let dir = tempfile::tempdir().unwrap();
    let (admin, _) = new_admin_on(dir.path(), "");
    pingap_core::record_recent_event(pingap_core::RecentEvent {
        kind: pingap_core::RecentEventKind::DryRun,
        location: Some("loc_limit".to_string()),
        category: Some("limit".to_string()),
        message: "rate limit dry-run".to_string(),
        ..Default::default()
    });

    let (code, body) = answer(
        &admin,
        "127.0.0.1:3018",
        "GET /api/debug/events?kind=dry_run&limit=10 HTTP/1.1\r\n\r\n",
    )
    .await;
    assert_eq!(200, code, "{body}");
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    let events = resp["events"].as_array().unwrap();
    assert_eq!(false, events.is_empty());
    assert_eq!("dry_run", events[0]["kind"].as_str().unwrap());

    pingap_core::record_recent_event(pingap_core::RecentEvent {
        kind: pingap_core::RecentEventKind::Slow,
        server: Some("web".to_string()),
        category: Some("api".to_string()),
        status: Some(200),
        message: "upstream backend 127.0.0.1:9000 header latency 250ms exceeded threshold 100ms".to_string(),
        ..Default::default()
    });
    let (code, body) = answer(
        &admin,
        "127.0.0.1:3018",
        "GET /api/debug/events?kind=slow&limit=10 HTTP/1.1\r\n\r\n",
    )
    .await;
    assert_eq!(200, code, "{body}");
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!("slow", resp["events"][0]["kind"].as_str().unwrap());

    pingap_core::record_recent_event(pingap_core::RecentEvent {
        kind: pingap_core::RecentEventKind::StreamError,
        server: Some("pg".to_string()),
        category: Some("pg_pool".to_string()),
        message: "stream pg: connect_failed backend=10.0.0.2:5432".to_string(),
        ..Default::default()
    });
    let (code, body) = answer(
        &admin,
        "127.0.0.1:3018",
        "GET /api/debug/events?kind=stream_error&limit=10 HTTP/1.1\r\n\r\n",
    )
    .await;
    assert_eq!(200, code, "{body}");
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!("stream_error", resp["events"][0]["kind"].as_str().unwrap());

    let (bad_code, _) = answer(
        &admin,
        "127.0.0.1:3018",
        "GET /api/debug/events?kind=unknown HTTP/1.1\r\n\r\n",
    )
    .await;
    assert_eq!(400, bad_code);
}

#[tokio::test]
async fn test_convert_config_api() {
    let dir = tempfile::tempdir().unwrap();
    let (admin, _) = new_admin_on(dir.path(), "");

    let (code, body) = post(
        &admin,
        "/api/convert-config",
        &serde_json::json!({
            "format": "nginx",
            "content": "server { listen 80; server_name app.local; location / { proxy_pass http://127.0.0.1:3000; } }"
        })
        .to_string(),
    )
    .await;
    assert_eq!(200, code, "{body}");
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        true,
        resp["toml"].as_str().unwrap().contains("127.0.0.1:3000")
    );

    let (code, body) = post(
        &admin,
        "/api/convert-config",
        &serde_json::json!({
            "format": "nginx",
            "content": "http { include conf.d/*.conf; }",
            "files": {
                "conf.d/site.conf": "server { listen 80; server_name vfs.local; location / { proxy_pass http://127.0.0.1:3001; } }"
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(200, code, "{body}");
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        true,
        resp["toml"].as_str().unwrap().contains("127.0.0.1:3001")
    );

    let (bad_code, _) = post(
        &admin,
        "/api/convert-config",
        &serde_json::json!({
            "format": "haproxy",
            "content": "frontend http-in"
        })
        .to_string(),
    )
    .await;
    assert_eq!(400, bad_code);
}

#[tokio::test]
async fn test_cache_purge_all_selectors_slices_and_memory_errors() {
    let _cache_lock = CACHE_PURGE_TEST_LOCK.lock().await;
    use bytes::Bytes;
    use http::header;
    use pingora::cache::key::CacheHashKey;
    use pingora::cache::{CacheMeta, Storage};
    use pingora::http::{RequestHeader, ResponseHeader};

    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    let b64 = pingap_util::base64_encode;
    let auth_conf = format!("authorizations = [\"{}\"]", b64("alice:pw-a"),);
    let rw_auth = signed("alice", "pw-a");
    let (admin, _mgr) = new_admin_on(file.path(), &auth_conf);

    let cache_dir = tempfile::tempdir().unwrap();
    let dir_str = cache_dir.path().to_string_lossy().to_string();
    let file_cache = pingap_cache::new_cache_backend(&dir_str).unwrap();
    let mem_cache = pingap_cache::new_cache_backend("memory://8m").unwrap();

    async fn put_item(
        backend: &'static pingap_cache::HttpCache,
        url_path: &str,
        ns: &str,
        tag: Option<&str>,
    ) -> pingora::cache::CacheKey {
        let mut req_hdr =
            RequestHeader::build("GET", url_path.as_bytes(), None).unwrap();
        let _ = req_hdr.insert_header(header::HOST, "slice.example");
        let ctx = Ctx {
            cache: Some(Box::new(pingap_core::CacheInfo {
                namespace: (!ns.is_empty()).then(|| ns.to_string()),
                ..Default::default()
            })),
            ..Default::default()
        };
        let k = pingap_core::get_cache_key(&ctx, "GET", &req_hdr);
        let mut resp = ResponseHeader::build(200, None).unwrap();
        if let Some(t) = tag {
            let _ = resp.insert_header("cache-tag", t);
        }
        let meta = CacheMeta::new(
            std::time::SystemTime::now() + Duration::from_secs(60),
            std::time::SystemTime::now(),
            0,
            0,
            resp,
        );
        let span = pingora::cache::trace::Span::inactive().handle();
        let mut miss = Storage::get_miss_handler(backend, &k, &meta, &span)
            .await
            .unwrap();
        miss.write_body(Bytes::from_static(b"cached"), true)
            .await
            .unwrap();
        miss.finish().await.unwrap();
        k
    }

    async fn send_purge(
        admin: &AdminServe,
        method: &str,
        auth: &str,
        body: &str,
    ) -> (u16, String) {
        let mut raw = format!(
            "{method} /api/cache/purge HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nAuthorization: {auth}\r\n"
        );
        if !body.is_empty() {
            raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        raw.push_str(&format!("\r\n{body}"));
        let mut session = new_admin_session(&raw).await;
        let resp =
            handle_request_admin(admin, &mut session, &mut Ctx::default())
                .await
                .unwrap()
                .unwrap();
        (
            resp.status.as_u16(),
            String::from_utf8_lossy(&resp.body).to_string(),
        )
    }

    // Method & validation errors.
    let (get_code, _) = send_purge(&admin, "GET", &rw_auth, "").await;
    assert_eq!(404, get_code);
    for bad in [
        "{}",
        r#"{"key":"k","url":"https://slice.example/a"}"#,
        r#"{"url":"not-a-valid-url"}"#,
    ] {
        let (code, _) = send_purge(&admin, "POST", &rw_auth, bad).await;
        assert_eq!(400, code, "bad body {bad}");
    }

    // 1. Exact `key` selector.
    let k_raw = put_item(file_cache, "/by-key", "ns_a", None).await;
    let (c_key, b_key) = send_purge(
        &admin,
        "POST",
        &rw_auth,
        &json!({ "directory": &dir_str, "namespace": "ns_a", "key": k_raw.combined() })
            .to_string(),
    )
    .await;
    assert_eq!(200, c_key, "{b_key}");
    assert_eq!(
        1,
        serde_json::from_str::<serde_json::Value>(&b_key).unwrap()["removed"]
    );

    // 2. Exact `url` purges both whole entry and slice entries via `purge_resource`.
    let k_slice_base =
        put_item(file_cache, "/video.mp4?part=a", "ns_s", None).await;
    let slice_ks = pingap_core::CacheResourceKeyspace::from_parts(
        Some("ns_s"),
        "slice.example",
        "/video.mp4",
        Some("part=a"),
        None,
        vec![],
        vec![],
    );
    file_cache
        .record_slice_cached(&slice_ks, 100, 0)
        .await
        .unwrap();
    let slice0_key = slice_ks
        .slice_key(pingap_core::SliceSlot::Segment { start: 0, end: 99 })
        .combined();
    let slice0_obj = pingap_cache::CacheObject {
        meta: (Bytes::new(), Bytes::new()),
        body: Bytes::from(vec![b's'; 100]),
    };
    file_cache
        .cache
        .put(&slice0_key, b"ns_s", slice0_obj)
        .await
        .unwrap();
    assert_eq!(true, !k_slice_base.combined().is_empty());

    let (c_slice, b_slice) = send_purge(
        &admin,
        "POST",
        &rw_auth,
        &json!({ "directory": &dir_str, "namespace": "ns_s", "url": "https://slice.example/video.mp4?part=a" })
            .to_string(),
    )
    .await;
    assert_eq!(200, c_slice, "{b_slice}");
    let removed_slice = serde_json::from_str::<serde_json::Value>(&b_slice)
        .unwrap()["removed"]
        .as_u64()
        .unwrap();
    assert_eq!(true, removed_slice >= 2, "{b_slice}");
    assert_eq!(
        true,
        file_cache
            .cache
            .get(&slice0_key, b"ns_s")
            .await
            .unwrap()
            .is_none()
    );

    // 3. Prefix `/*` vs query `*`.
    let k_a1 = put_item(file_cache, "/assets/a.js", "", None).await;
    let _ = put_item(file_cache, "/assets/b.css", "", None).await;
    let k_other = put_item(file_cache, "/other.js", "", None).await;
    let (c_pref, b_pref) = send_purge(
        &admin,
        "POST",
        &rw_auth,
        &json!({ "directory": &dir_str, "url": "https://slice.example/assets/*" })
            .to_string(),
    )
    .await;
    assert_eq!(200, c_pref, "{b_pref}");
    assert_eq!(
        2,
        serde_json::from_str::<serde_json::Value>(&b_pref).unwrap()["removed"]
    );
    assert_eq!(
        true,
        file_cache
            .cache
            .get(&k_a1.combined(), b"")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        true,
        file_cache
            .cache
            .get(&k_other.combined(), b"")
            .await
            .unwrap()
            .is_some()
    );

    let k_q_star = put_item(file_cache, "/search?q=*", "", None).await;
    let k_q_other = put_item(file_cache, "/search?q=other", "", None).await;
    let (c_q, b_q) = send_purge(
        &admin,
        "POST",
        &rw_auth,
        &json!({ "directory": &dir_str, "url": "https://slice.example/search?q=*" })
            .to_string(),
    )
    .await;
    assert_eq!(200, c_q, "{b_q}");
    // FileCache exact URL purge removes only the stored GET entry (`removed == 1`)
    // without treating `*` inside `?q=*` as a wildcard prefix.
    assert_eq!(
        1,
        serde_json::from_str::<serde_json::Value>(&b_q).unwrap()["removed"]
    );
    assert_eq!(
        true,
        file_cache
            .cache
            .get(&k_q_star.combined(), b"")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        true,
        file_cache
            .cache
            .get(&k_q_other.combined(), b"")
            .await
            .unwrap()
            .is_some()
    );

    // 4. Multi-tag `"t1, t2"`.
    let k_t1 = put_item(file_cache, "/tag1", "ns_t", Some("t1")).await;
    let k_t2 = put_item(file_cache, "/tag2", "ns_t", Some("t2")).await;
    let (c_tags, b_tags) = send_purge(
        &admin,
        "POST",
        &rw_auth,
        &json!({ "directory": &dir_str, "namespace": "ns_t", "tag": "t1, t2" })
            .to_string(),
    )
    .await;
    assert_eq!(200, c_tags, "{b_tags}");
    assert_eq!(
        2,
        serde_json::from_str::<serde_json::Value>(&b_tags).unwrap()["removed"]
    );
    assert_eq!(
        true,
        file_cache
            .cache
            .get(&k_t1.combined(), b"ns_t")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        true,
        file_cache
            .cache
            .get(&k_t2.combined(), b"ns_t")
            .await
            .unwrap()
            .is_none()
    );

    // 5. Memory backend supports exact purge, rejects namespace-only purge with 400.
    let k_mem = put_item(mem_cache, "/mem-only", "ns_mem", None).await;
    let (c_mem_ok, b_mem_ok) = send_purge(
        &admin,
        "POST",
        &rw_auth,
        &json!({ "directory": "memory://8m", "namespace": "ns_mem", "url": "https://slice.example/mem-only" })
            .to_string(),
    )
    .await;
    assert_eq!(200, c_mem_ok, "{b_mem_ok}");
    assert_eq!(
        true,
        mem_cache
            .cache
            .get(&k_mem.combined(), b"ns_mem")
            .await
            .unwrap()
            .is_none()
    );

    let (c_mem_ns, b_mem_ns) = send_purge(
        &admin,
        "POST",
        &rw_auth,
        r#"{"directory":"memory://8m","namespace":"ns_mem"}"#,
    )
    .await;
    assert_eq!(400, c_mem_ns, "{b_mem_ns}");
}

#[tokio::test]
async fn test_upstreams_status_circuit_states_stats_extra_addrs_and_method() {
    assert_eq!("closed", circuit_state_name(0));
    assert_eq!("open", circuit_state_name(1));
    assert_eq!("half_open", circuit_state_name(2));
    assert_eq!("closed", circuit_state_name(99));

    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    let b64 = pingap_util::base64_encode;
    let auth_conf = format!(
        "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]",
        b64("alice:pw-a"),
        b64("bob:pw-b"),
    );
    let ro_auth = signed("bob", "pw-b");
    let (admin, _mgr) = new_admin_on(file.path(), &auth_conf);
    let rt = admin.runtime().unwrap();

    let up_conf = pingap_config::UpstreamConf {
        addrs: vec!["127.0.0.1:5100".to_string()],
        enable_backend_stats: Some(true),
        circuit_break_max_consecutive_failures: Some(1),
        circuit_break_open_duration: Some(Duration::from_millis(60)),
        ..Default::default()
    };
    rt.upstream_store()
        .try_init(
            &std::collections::HashMap::from([("cb_up".to_string(), up_conf)]),
            None,
        )
        .unwrap();

    let up = rt.upstream_provider().get("cb_up").unwrap();
    // Record failure for primary backend (trips circuit -> open) AND for an
    // extra address not present in the static backend pool (tests `extra_addrs`).
    up.record_tcp_connect_result("127.0.0.1:5100", false);
    up.record_tcp_connect_result("127.0.0.2:5199", false);

    async fn call_status(
        admin: &AdminServe,
        method: &str,
        auth: &str,
    ) -> (u16, String) {
        let mut session = new_admin_session(&format!(
            "{method} /api/upstreams/status HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nAuthorization: {auth}\r\n\r\n"
        ))
        .await;
        let resp =
            handle_request_admin(admin, &mut session, &mut Ctx::default())
                .await
                .unwrap()
                .unwrap();
        (
            resp.status.as_u16(),
            String::from_utf8_lossy(&resp.body).to_string(),
        )
    }

    let (post_code, _) = call_status(&admin, "POST", &ro_auth).await;
    assert_eq!(404, post_code);

    let (open_code, open_body) = call_status(&admin, "GET", &ro_auth).await;
    assert_eq!(200, open_code, "{open_body}");
    let open_json: serde_json::Value =
        serde_json::from_str(&open_body).unwrap();
    let entry = open_json["upstreams"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["name"] == "cb_up")
        .unwrap();
    assert_eq!(1, entry["total"]);
    let b_main = entry["backends"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["addr"] == "127.0.0.1:5100")
        .unwrap();
    assert_eq!("open", b_main["circuit_state"]);
    assert_eq!(1, b_main["total_requests"]);
    assert_eq!(true, b_main["failure_rate_percent"].as_f64().unwrap() > 0.0);

    let b_extra = entry["backends"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["addr"] == "127.0.0.2:5199")
        .unwrap();
    assert_eq!(false, b_extra["healthy"]);
    assert_eq!("open", b_extra["circuit_state"]);

    // Wait past circuit_break_open_duration (60ms) -> `half_open` on next check.
    tokio::time::sleep(Duration::from_millis(80)).await;
    let _ = up.select_tcp_peer(None, &[], false);
    let (_, half_body) = call_status(&admin, "GET", &ro_auth).await;
    let half_json: serde_json::Value =
        serde_json::from_str(&half_body).unwrap();
    let half_entry = half_json["upstreams"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["name"] == "cb_up")
        .unwrap();
    let b_half = half_entry["backends"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["addr"] == "127.0.0.1:5100")
        .unwrap();
    assert_eq!("half_open", b_half["circuit_state"]);
}

#[tokio::test]
async fn test_admin_cache_status_lookup_and_clear_all() {
    let _cache_lock = CACHE_PURGE_TEST_LOCK.lock().await;
    use bytes::Bytes;
    use http::header;
    use pingap_core::{CacheInfo, CacheQueryRule, get_cache_key};
    use pingora::cache::key::CacheHashKey;
    use pingora::cache::{CacheKey, CacheMeta, CachePhase, Storage};
    use pingora::http::{RequestHeader, ResponseHeader};

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    let cache_dir = tempfile::tempdir().unwrap();
    let dir_str = cache_dir.path().to_string_lossy().to_string();
    let cache_backend_url = format!("{dir_str}?cache_max=0");

    std::fs::write(
        &file,
        format!(
            r#"[locations.main]
path = "/"
plugins = ["site_cache"]

[plugins.site_cache]
category = "cache"
directory = "{cache_backend_url}"
namespace = "webns"
headers = ["accept-encoding"]
ignore_query = ["utm_source"]
"#
        ),
    )
    .unwrap();

    let b64 = pingap_util::base64_encode;
    let auth_conf = format!(
        "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]",
        b64("alice:pw-a"),
        b64("bob:pw-b"),
    );
    let rw_auth = signed("alice", "pw-a");
    let ro_auth = signed("bob", "pw-b");
    let (admin, mgr) = new_admin_on(&file, &auth_conf);
    let cfg = mgr
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(true)
        .unwrap();
    mgr.set_current_config(cfg);

    let file_cache =
        pingap_cache::new_cache_backend(&cache_backend_url).unwrap();
    file_cache.record_phase(CachePhase::Hit);
    file_cache.record_phase(CachePhase::Miss);

    let query_rule = Some(Arc::new(CacheQueryRule::Ignore(vec![
        "utm_source".to_string(),
    ])));
    let key_headers = Some(Arc::new(vec!["accept-encoding".to_string()]));
    let ctx = Ctx {
        cache: Some(Box::new(CacheInfo {
            namespace: Some("webns".to_string()),
            key_headers,
            query_rule,
            ..Default::default()
        })),
        ..Default::default()
    };

    let mut req_base =
        RequestHeader::build("GET", b"/item?id=1", None).unwrap();
    let _ = req_base.insert_header(header::HOST, "cache.example");
    let k_base = get_cache_key(&ctx, "GET", &req_base);

    let mut req_gzip =
        RequestHeader::build("GET", b"/item?id=1", None).unwrap();
    let _ = req_gzip.insert_header(header::HOST, "cache.example");
    let _ = req_gzip.insert_header(header::ACCEPT_ENCODING, "gzip");
    let k_gzip = get_cache_key(&ctx, "GET", &req_gzip);

    let seed_entry = |cache_key: CacheKey| async move {
        let mut resp = ResponseHeader::build(200, None).unwrap();
        let _ = resp.insert_header(header::SET_COOKIE, "sid=topsecret");
        let _ = resp.insert_header("cache-tag", "t-item");
        let meta = CacheMeta::new(
            std::time::SystemTime::now() + Duration::from_secs(60),
            std::time::SystemTime::now(),
            0,
            0,
            resp,
        );
        let span = pingora::cache::trace::Span::inactive().handle();
        let mut miss =
            Storage::get_miss_handler(file_cache, &cache_key, &meta, &span)
                .await
                .unwrap();
        miss.write_body(Bytes::from_static(b"BODY_SHOULD_NEVER_LEAK"), true)
            .await
            .unwrap();
        miss.finish().await.unwrap();
    };
    seed_entry(k_base.clone()).await;
    seed_entry(k_gzip.clone()).await;

    let item_ks = pingap_core::CacheResourceKeyspace::from_parts(
        Some("webns"),
        "cache.example",
        "/item",
        Some("id=1"),
        None,
        vec![],
        vec![],
    );
    file_cache
        .record_slice_cached(&item_ks, 4096, 0)
        .await
        .unwrap();

    async fn call_cache(
        admin: &AdminServe,
        method: &str,
        path: &str,
        auth: &str,
        body: &str,
    ) -> (u16, String) {
        let mut raw = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nAuthorization: {auth}\r\n"
        );
        if !body.is_empty() {
            raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        raw.push_str(&format!("\r\n{body}"));
        let mut session = new_admin_session(&raw).await;
        let resp =
            handle_request_admin(admin, &mut session, &mut Ctx::default())
                .await
                .unwrap()
                .unwrap();
        (
            resp.status.as_u16(),
            String::from_utf8_lossy(&resp.body).into_owned(),
        )
    }

    // 1. Both RO and RW can read `/api/cache/status`.
    for auth in [&ro_auth, &rw_auth] {
        let (code, body) =
            call_cache(&admin, "GET", "/api/cache/status", auth, "").await;
        assert_eq!(200, code, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(false, v["control_panel"]);
        let backend = v["backends"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["directory"] == dir_str)
            .expect("expected file backend in /api/cache/status");
        assert_eq!("file", backend["runtime"]["kind"]);
        assert_eq!(true, backend["phases"]["hits"].as_u64().unwrap() >= 1);
        assert_eq!(
            true,
            backend["runtime"]["current_size_bytes"].as_u64().unwrap() > 0
        );
        let plugin = v["plugins"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == "site_cache")
            .expect("expected site_cache plugin");
        assert_eq!(json!(["main"]), plugin["locations"]);
    }

    // 2. RO lookup sees metadata, gzip variant, disk tier, slices, masked `set-cookie`, zero body leak.
    let lookup_body = json!({
        "plugin": "site_cache",
        "url": "https://cache.example/item?id=1&utm_source=ads",
        "method": "GET"
    })
    .to_string();
    let (ro_code, ro_body) =
        call_cache(&admin, "POST", "/api/cache/lookup", &ro_auth, &lookup_body)
            .await;
    assert_eq!(200, ro_code, "{ro_body}");
    assert_eq!(false, ro_body.contains("sid=topsecret"));
    assert_eq!(false, ro_body.contains("BODY_SHOULD_NEVER_LEAK"));
    let ro_json: serde_json::Value = serde_json::from_str(&ro_body).unwrap();
    assert_eq!(true, ro_json["backend_initialized"]);
    assert_eq!(2, ro_json["entries"].as_array().unwrap().len(), "{ro_body}");
    for entry in ro_json["entries"].as_array().unwrap() {
        assert_eq!("disk", entry["storage_tier"]);
        let set_cookie = entry["headers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|pair| {
                pair[0].as_str().unwrap().eq_ignore_ascii_case("set-cookie")
            })
            .expect("expected set-cookie header");
        assert_eq!("******", set_cookie[1]);
    }
    assert_eq!(1, ro_json["slices"].as_array().unwrap().len());
    assert_eq!(
        json!([0]),
        ro_json["slices"][0]["groups"][0]["cached_indices"]
    );

    // 3. RW lookup sees unmasked `set-cookie` and still never leaks body bytes.
    let (rw_code, rw_body) =
        call_cache(&admin, "POST", "/api/cache/lookup", &rw_auth, &lookup_body)
            .await;
    assert_eq!(200, rw_code, "{rw_body}");
    assert_eq!(true, rw_body.contains("sid=topsecret"));
    assert_eq!(false, rw_body.contains("BODY_SHOULD_NEVER_LEAK"));

    // 4. RO `clear_all` is forbidden (403); RW `clear_all` clears disk backend.
    let clear_plugin =
        json!({ "plugin": "site_cache", "clear_all": true }).to_string();
    let (ro_clear_code, _) =
        call_cache(&admin, "POST", "/api/cache/purge", &ro_auth, &clear_plugin)
            .await;
    assert_eq!(403, ro_clear_code);

    let (rw_clear_code, rw_clear_body) =
        call_cache(&admin, "POST", "/api/cache/purge", &rw_auth, &clear_plugin)
            .await;
    assert_eq!(200, rw_clear_code, "{rw_clear_body}");
    let cleared_json: serde_json::Value =
        serde_json::from_str(&rw_clear_body).unwrap();
    assert_eq!(true, cleared_json["removed"].as_u64().unwrap() >= 2);

    let (after_code, after_body) =
        call_cache(&admin, "POST", "/api/cache/lookup", &rw_auth, &lookup_body)
            .await;
    assert_eq!(200, after_code, "{after_body}");
    let after_json: serde_json::Value =
        serde_json::from_str(&after_body).unwrap();
    assert_eq!(true, after_json["entries"].as_array().unwrap().is_empty());
    assert_eq!(true, after_json["slices"].as_array().unwrap().is_empty());

    // 5. `clear_all` also clears `memory://` backend.
    let mem_cache = pingap_cache::new_cache_backend("memory://8m").unwrap();
    let mem_key = CacheKey::new("mem_clear_key", "");
    let mem_meta = CacheMeta::new(
        std::time::SystemTime::now() + Duration::from_secs(60),
        std::time::SystemTime::now(),
        0,
        0,
        ResponseHeader::build(200, None).unwrap(),
    );
    let span = pingora::cache::trace::Span::inactive().handle();
    let mut mem_miss =
        Storage::get_miss_handler(mem_cache, &mem_key, &mem_meta, &span)
            .await
            .unwrap();
    mem_miss
        .write_body(Bytes::from_static(b"mem-body"), true)
        .await
        .unwrap();
    mem_miss.finish().await.unwrap();

    let (mem_code, mem_clear_body) = call_cache(
        &admin,
        "POST",
        "/api/cache/purge",
        &rw_auth,
        &json!({ "directory": "memory://", "clear_all": true }).to_string(),
    )
    .await;
    assert_eq!(200, mem_code, "{mem_clear_body}");
    assert_eq!(
        true,
        mem_cache
            .cache
            .get(&mem_key.combined(), b"")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn test_admin_traffic_windows_clear_and_toggle() {
    let _traffic_lock = crate::process::TRAFFIC_RUNTIME_TEST_LOCK.lock().await;
    use pingap_core::RequestPluginResult;

    let dir = tempfile::TempDir::new().unwrap();
    let snap_path = dir.path().join("traffic.json");
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    std::fs::write(
        file.path(),
        format!(
            r###"
[basic]
traffic_enabled = true
traffic_file = "{}"
[upstreams.u1]
addrs = ["127.0.0.1:5000"]
"###,
            snap_path.display()
        ),
    )
    .unwrap();
    let (admin, _) = new_admin_on(
        file.path(),
        r###"
authorizations = ["YWRtaW46cGFzc3dvcmQ="]
readonly_authorizations = ["cm86cm9wYXNz"]
"###,
    );
    let rw_auth = signed("admin", "password");
    let ro_auth = signed("ro", "ropass");

    async fn call(
        admin: &AdminServe,
        method: &str,
        path: &str,
        auth: &str,
        body: &str,
    ) -> (u16, String) {
        let mut raw = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nAuthorization: {auth}\r\n"
        );
        if !body.is_empty() {
            raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        raw.push_str(&format!("\r\n{body}"));
        let mock_io = Builder::new().read(raw.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let resp = admin
            .handle_request(
                PluginStep::Request,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        match resp {
            RequestPluginResult::Respond(r) => (
                r.status.as_u16(),
                String::from_utf8_lossy(&r.body).into_owned(),
            ),
            _ => panic!("unexpected result"),
        }
    }

    // 1. Valid windows return 200; invalid window returns 400.
    for window in ["15m", "1h", "24h", "7d"] {
        let (code, body) = call(
            &admin,
            "GET",
            &format!("/api/traffic?window={window}"),
            &ro_auth,
            "",
        )
        .await;
        assert_eq!(200, code, "{window}: {body}");
        let doc: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(window, doc["window"]);
        assert_eq!(true, doc["hosts"].is_object());
        assert_eq!(true, doc["locations"].is_object());
    }
    let (bad_code, _) =
        call(&admin, "GET", "/api/traffic?window=99d", &ro_auth, "").await;
    assert_eq!(400, bad_code);

    // 2. RO cannot clear; RW clears.
    let (ro_clr, _) =
        call(&admin, "POST", "/api/traffic/clear", &ro_auth, "").await;
    assert_eq!(403, ro_clr);
    let (rw_clr, rw_clr_body) =
        call(&admin, "POST", "/api/traffic/clear", &rw_auth, "").await;
    assert_eq!(200, rw_clr, "{rw_clr_body}");
    let clr_doc: serde_json::Value =
        serde_json::from_str(&rw_clr_body).unwrap();
    assert_eq!(true, clr_doc["cleared"]);

    // 3. Updating basic.traffic_enabled = false applies immediately (0ms).
    let (save_off_code, save_off_body) = call(
        &admin,
        "POST",
        "/api/configs/pingap/basic",
        &rw_auth,
        &json!({
            "traffic_enabled": false,
            "traffic_file": snap_path.display().to_string(),
        })
        .to_string(),
    )
    .await;
    assert_eq!(204, save_off_code, "{save_off_body}");
    let (_, disabled_body) =
        call(&admin, "GET", "/api/traffic?window=15m", &ro_auth, "").await;
    let disabled_doc: serde_json::Value =
        serde_json::from_str(&disabled_body).unwrap();
    assert_eq!(false, disabled_doc["enabled"]);
    assert_eq!(0, disabled_doc["memory_bytes"]);

    // Re-enable for clean global state.
    let (save_on_code, _) = call(
        &admin,
        "POST",
        "/api/configs/pingap/basic",
        &rw_auth,
        &json!({
            "traffic_enabled": true,
            "traffic_file": "off",
        })
        .to_string(),
    )
    .await;
    assert_eq!(204, save_on_code);
    pingap_performance::set_traffic_enabled(true);
}

#[tokio::test]
async fn test_webhook_portal_bans_backup_and_sse_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    std::fs::write(
        &file,
        r#"
[basic]
name = "portal-gw"

[locations.pub_loc]
path = "/pub"
portal_show = true
portal_name = "Public Site"

[locations.priv_loc]
path = "/priv"
portal_show = false
"#,
    )
    .unwrap();
    let manager = Arc::new(
        pingap_config::new_file_config_manager(file.to_str().unwrap()).unwrap(),
    );
    let rw_tok = "all-rw-tok";
    let ro_tok = "all-ro-tok";
    let rw_hash = Sha256::digest(rw_tok.as_bytes()).encode_hex::<String>();
    let ro_hash = Sha256::digest(ro_tok.as_bytes()).encode_hex::<String>();
    let conf = toml::from_str::<PluginConf>(&format!(
        r#"
category = "admin"
path = "/"
tokens = ["rw:{rw_hash}"]
readonly_tokens = ["ro:{ro_hash}"]
"#
    ))
    .unwrap();
    let admin = try_admin_from_conf(manager, &conf).unwrap();
    let rw_auth = format!("Bearer {rw_tok}");
    let ro_auth = format!("Bearer {ro_tok}");

    // 1. Backup & restore reject read-only tokens (including GET /api/backup).
    for (method, path, body) in [
        ("GET", "/api/backup", ""),
        ("POST", "/api/backup", "{}"),
        ("POST", "/api/restore?dry_run=1", "{}"),
        ("POST", "/api/notifications/test", "{}"),
        ("POST", "/api/bans", r#"{"ip":"192.0.2.5"}"#),
        ("DELETE", "/api/bans/192.0.2.5", ""),
    ] {
        let resp = call_with_headers(
            &admin,
            method,
            path,
            &[("Authorization", &ro_auth)],
            body,
        )
        .await;
        assert_eq!(403, resp.status.as_u16(), "{method} {path}");
    }

    // 2. Portal endpoint allows RO and supports ?include_all=1.
    let portal_pub = call_with_headers(
        &admin,
        "GET",
        "/api/portal",
        &[("Authorization", &ro_auth)],
        "",
    )
    .await;
    assert_eq!(200, portal_pub.status.as_u16());
    let pub_json: serde_json::Value =
        serde_json::from_slice(&portal_pub.body).unwrap();
    assert_eq!(1, pub_json["sites"].as_array().unwrap().len());
    assert_eq!("Public Site", pub_json["sites"][0]["name"]);

    let portal_all = call_with_headers(
        &admin,
        "GET",
        "/api/portal?include_all=1",
        &[("Authorization", &ro_auth)],
        "",
    )
    .await;
    assert_eq!(200, portal_all.status.as_u16());
    let all_json: serde_json::Value =
        serde_json::from_slice(&portal_all.body).unwrap();
    assert_eq!(2, all_json["sites"].as_array().unwrap().len());

    // 3. Notifications test: 400 on empty URL, 200 on local HTTP listener.
    let empty_wh = call_with_headers(
        &admin,
        "POST",
        "/api/notifications/test",
        &[("Authorization", &rw_auth)],
        r#"{"webhook":""}"#,
    )
    .await;
    assert_eq!(400, empty_wh.status.as_u16());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
            let _ = sock.shutdown().await;
        }
    });
    let ok_wh = call_with_headers(
        &admin,
        "POST",
        "/api/notifications/test",
        &[("Authorization", &rw_auth)],
        &json!({
            "webhook": format!("http://{wh_addr}/hook"),
            "webhook_type": "normal",
        })
        .to_string(),
    )
    .await;
    let _ = server_task.await;
    assert_eq!(200, ok_wh.status.as_u16());
    let ok_wh_json: serde_json::Value =
        serde_json::from_slice(&ok_wh.body).unwrap();
    assert_eq!(true, ok_wh_json["ok"]);

    // 4. Bans: POST -> GET -> DELETE URL-encoded IPv6.
    let ban_resp = call_with_headers(
        &admin,
        "POST",
        "/api/bans",
        &[("Authorization", &rw_auth)],
        r#"{"ip":"2001:db8::99","duration_secs":120}"#,
    )
    .await;
    assert_eq!(200, ban_resp.status.as_u16());
    let list_bans = call_with_headers(
        &admin,
        "GET",
        "/api/bans",
        &[("Authorization", &ro_auth)],
        "",
    )
    .await;
    assert_eq!(200, list_bans.status.as_u16());
    assert!(String::from_utf8_lossy(&list_bans.body).contains("2001:db8::99"));
    let unban_resp = call_with_headers(
        &admin,
        "DELETE",
        "/api/bans/2001%3Adb8%3A%3A99",
        &[("Authorization", &rw_auth)],
        "",
    )
    .await;
    assert_eq!(200, unban_resp.status.as_u16());
    let unban_json: serde_json::Value =
        serde_json::from_slice(&unban_resp.body).unwrap();
    assert_eq!(true, unban_json["removed"]);

    // 5. GET /api/debug/requests + SSE stream over duplex IO dropping subscriber guard on close.
    {
        let _live_lock =
            crate::plugin::admin_live::LIVE_TAIL_TEST_LOCK.lock().await;
        pingap_core::set_live_tail_sample_rate(100);
        pingap_core::touch_live_tail_lease(0);

        let ro_live_snapshot = call_with_headers(
            &admin,
            "GET",
            "/api/debug/requests?limit=10&sample_rate=50&lease_secs=5",
            &[("Authorization", &ro_auth)],
            "",
        )
        .await;
        assert_eq!(200, ro_live_snapshot.status.as_u16());
        let ro_live_json: serde_json::Value =
            serde_json::from_slice(&ro_live_snapshot.body).unwrap();
        assert_eq!(100, ro_live_json["sample_rate"]);

        let rw_live_snapshot = call_with_headers(
            &admin,
            "GET",
            "/api/debug/requests?limit=10&sample_rate=50&lease_secs=5",
            &[("Authorization", &rw_auth)],
            "",
        )
        .await;
        assert_eq!(200, rw_live_snapshot.status.as_u16());
        let rw_live_json: serde_json::Value =
            serde_json::from_slice(&rw_live_snapshot.body).unwrap();
        assert_eq!(50, rw_live_json["sample_rate"]);
        pingap_core::set_live_tail_sample_rate(100);
        pingap_core::touch_live_tail_lease(0);

        let before_subs = pingap_core::live_tail_subscriber_count();
        let (client_io, server_io) = tokio::io::duplex(8192);
        let req_bytes = format!(
            "GET /api/debug/requests/stream?host=sse.example HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nAuthorization: {ro_auth}\r\n\r\n"
        );
        let (mut client_read, mut client_write) = tokio::io::split(client_io);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let _ = client_write.write_all(req_bytes.as_bytes()).await;
            let _ = client_write.flush().await;
            tokio::time::sleep(Duration::from_millis(80)).await;
            // Keep write open briefly until read finishes below.
            drop(client_write);
        });

        let mut sse_session = Session::new_h1(Box::new(server_io));
        sse_session.read_request().await.unwrap();
        let admin_arc = Arc::new(admin);
        let sse_admin = admin_arc.clone();
        let sse_task = tokio::spawn(async move {
            let res = sse_admin
                .handle_request(
                    PluginStep::Request,
                    &mut sse_session,
                    &mut Ctx::default(),
                )
                .await
                .unwrap();
            match res {
                pingap_core::RequestPluginResult::Respond(resp) => {
                    assert_eq!(999, resp.status.as_u16());
                },
                other => panic!("expected Respond(999), got {other:?}"),
            }
        });

        // Wait until SSE header + `: connected` arrives, emit a matching live request,
        // then drop the client reader to verify clean teardown decrements subscriber count.
        use tokio::io::AsyncReadExt;
        let mut received = Vec::new();
        let mut buf = [0u8; 2048];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut emitted = false;
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(
                Duration::from_millis(200),
                client_read.read(&mut buf),
            )
            .await
            {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => {
                    received.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&received);
                    if !emitted && text.contains(": connected") {
                        emitted = true;
                        pingap_core::record_live_request(
                            pingap_core::LiveRequestEntry {
                                id: 0,
                                timestamp: 1_700_000_000_000,
                                server: "web".to_string(),
                                scheme: "https".to_string(),
                                host: "sse.example".to_string(),
                                method: "GET".to_string(),
                                uri: "/ping".to_string(),
                                path: "/ping".to_string(),
                                location: "pub_loc".to_string(),
                                upstream: "u1".to_string(),
                                upstream_addr: "127.0.0.1:4000".to_string(),
                                client_ip: "127.0.0.1".to_string(),
                                status: 200,
                                latency_ms: 2,
                                upstream_latency_ms: Some(1),
                                req_bytes: 0,
                                resp_bytes: 4,
                                request_id: None,
                                proto: "HTTP/1.1".to_string(),
                                tls_version: None,
                            },
                        );
                    }
                    if text.contains("sse.example") {
                        break;
                    }
                },
                Ok(Err(_)) => break,
            }
        }
        let sse_text = String::from_utf8_lossy(&received).to_string();
        assert!(sse_text.contains("text/event-stream"), "{sse_text}");
        assert!(sse_text.contains(": connected"), "{sse_text}");
        assert!(sse_text.contains("sse.example"), "{sse_text}");
        drop(client_read);

        let _ = tokio::time::timeout(Duration::from_secs(2), sse_task).await;
        assert_eq!(before_subs, pingap_core::live_tail_subscriber_count());
        pingap_core::set_live_tail_sample_rate(100);
        pingap_core::touch_live_tail_lease(0);
    }
}

#[tokio::test]
async fn test_ro_live_tail_masking_local_ca_endpoint_and_webhook_env() {
    let mut hdr_file = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut hdr_file, b"X-From-Ref: resolved-ref-ok\n")
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    let ref_toml = format!(
        r#"
[basic]
name = "wh-env"
webhook_secret = "old-secret"
webhook_headers = ["$FILE:{}"]
"#,
        hdr_file.path().to_string_lossy()
    );
    std::fs::write(&file, &ref_toml).unwrap();
    let manager = Arc::new(
        pingap_config::new_file_config_manager(file.to_str().unwrap()).unwrap(),
    );
    let ro_tok = "ro-v020";
    let rw_tok = "rw-v020";
    let conf = toml::from_str::<PluginConf>(&format!(
        r#"
category = "admin"
path = "/"
tokens = ["rw:{}"]
readonly_tokens = ["ro:{}"]
"#,
        Sha256::digest(rw_tok.as_bytes()).encode_hex::<String>(),
        Sha256::digest(ro_tok.as_bytes()).encode_hex::<String>(),
    ))
    .unwrap();
    let admin = try_admin_from_conf(manager, &conf).unwrap();
    let ro_auth = format!("Bearer {ro_tok}");
    let rw_auth = format!("Bearer {rw_tok}");

    // RO live requests mask query secrets and cannot mutate global sample_rate.
    {
        let _live_lock =
            crate::plugin::admin_live::LIVE_TAIL_TEST_LOCK.lock().await;
        pingap_core::set_live_tail_sample_rate(100);
        pingap_core::touch_live_tail_lease(0);
        pingap_core::record_live_request(pingap_core::LiveRequestEntry {
            id: 0,
            timestamp: 1_700_000_000_010,
            server: "web".to_string(),
            scheme: "https".to_string(),
            host: "ro-mask.example".to_string(),
            method: "GET".to_string(),
            uri: "/auth?access_token=topsecret999&safe=ok".to_string(),
            path: "/auth".to_string(),
            location: "l1".to_string(),
            upstream: "u1".to_string(),
            upstream_addr: "127.0.0.1:4000".to_string(),
            client_ip: "127.0.0.1".to_string(),
            status: 200,
            latency_ms: 1,
            upstream_latency_ms: Some(1),
            req_bytes: 0,
            resp_bytes: 2,
            request_id: None,
            proto: "HTTP/1.1".to_string(),
            tls_version: None,
        });
        let ro_live = call_with_headers(
            &admin,
            "GET",
            "/api/debug/requests?host=ro-mask.example&sample_rate=10",
            &[("Authorization", &ro_auth)],
            "",
        )
        .await;
        assert_eq!(200, ro_live.status.as_u16());
        let ro_json: serde_json::Value =
            serde_json::from_slice(&ro_live.body).unwrap();
        assert_eq!(100, ro_json["sample_rate"]);
        let masked_uri = ro_json["requests"][0]["uri"].as_str().unwrap();
        assert!(masked_uri.contains("safe=ok"), "{masked_uri}");
        assert!(!masked_uri.contains("topsecret999"), "{masked_uri}");
        pingap_core::set_live_tail_sample_rate(100);
        pingap_core::touch_live_tail_lease(0);
    }

    // local_ca_cert_response emits PEM + instructions and never private key.
    let ca_dir = tempfile::tempdir().unwrap();
    let ca_resp =
        local_ca_cert_response(Some(ca_dir.path().to_path_buf())).await;
    assert_eq!(200, ca_resp.status.as_u16());
    let ca_json: serde_json::Value =
        serde_json::from_slice(&ca_resp.body).unwrap();
    assert!(
        ca_json["pem"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );
    assert!(!ca_json["pem"].as_str().unwrap().contains("PRIVATE KEY"));
    assert!(ca_json["instructions"].as_str().unwrap().contains("macOS"));

    // Invalid Telegram / URL schemes rejected with 400.
    let bad_tg = call_with_headers(
        &admin,
        "POST",
        "/api/notifications/test",
        &[("Authorization", &rw_auth)],
        r#"{"webhook":"https://api.telegram.org/bot1/sendMessage","webhook_type":"telegram"}"#,
    )
    .await;
    assert_eq!(400, bad_tg.status.as_u16());

    // Missing $ENV: reference is rejected with 400.
    let missing_env = call_with_headers(
        &admin,
        "POST",
        "/api/notifications/test",
        &[("Authorization", &rw_auth)],
        r#"{"webhook":"$ENV:PINGAP_NO_SUCH_REF_99999","webhook_type":"normal"}"#,
    )
    .await;
    assert_eq!(400, missing_env.status.as_u16());

    // Stored $FILE: header is resolved while empty webhook_secret clears stored value.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_addr = listener.local_addr().unwrap();
    let captured = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let n = sock.read(&mut buf).await.unwrap();
        let _ = sock
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await;
        let _ = sock.shutdown().await;
        String::from_utf8_lossy(&buf[..n]).to_string()
    });
    let wh_resp = call_with_headers(
        &admin,
        "POST",
        "/api/notifications/test",
        &[("Authorization", &rw_auth)],
        &json!({
            "webhook": format!("http://{wh_addr}/hook"),
            "webhook_type": "normal",
            "webhook_secret": ""
        })
        .to_string(),
    )
    .await;
    let raw_req = captured.await.unwrap();
    assert_eq!(200, wh_resp.status.as_u16());
    let lower_req = raw_req.to_ascii_lowercase();
    assert!(
        lower_req.contains("x-from-ref: resolved-ref-ok"),
        "{raw_req}"
    );
    assert!(!lower_req.contains("x-signature"), "{raw_req}");
}

#[cfg(unix)]
#[tokio::test]
async fn test_docker_containers_endpoint_matching_and_readonly_labels() {
    use std::collections::BTreeMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tempdir = tempfile::tempdir().unwrap();
    let missing_sock = tempdir.path().join("missing.sock");
    let cfg = pingap_config::PingapTomlConfig::from_toml(
        r#"
[upstreams.web_up]
addrs = ["127.0.0.1:8080 3"]

[upstreams.net_up]
addrs = ["172.18.0.5:3000"]

[upstreams.other_up]
addrs = ["10.9.9.9:9999"]
"#,
    )
    .unwrap()
    .to_running_config(pingap_config::MissingReference::Refuse)
    .unwrap();

    let unavailable = query_docker_containers_for_config(
        Some(missing_sock.to_str().unwrap()),
        &cfg,
        false,
    )
    .await;
    assert_eq!(false, unavailable.available);
    assert!(unavailable.error.is_some());
    assert!(unavailable.containers.is_empty());

    let sock_path = tempdir.path().join("docker.sock");
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let payload = r#"[
  {
    "Id": "abcdef0123456789",
    "Names": ["/api-svc"],
    "Image": "api:latest",
    "State": "running",
    "Status": "Up 1h",
    "Ports": [
      { "PrivatePort": 3000, "PublicPort": 8080, "IP": "0.0.0.0", "Type": "tcp" }
    ],
    "NetworkSettings": {
      "Networks": {
        "appnet": { "IPAddress": "172.18.0.5" }
      }
    },
    "Labels": {
      "pingap.host": "api.example.com",
      "API_TOKEN": "should-be-filtered"
    }
  }
]"#;
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let n = stream.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let rw_res = query_docker_containers_for_config(
        Some(sock_path.to_str().unwrap()),
        &cfg,
        false,
    )
    .await;
    assert_eq!(true, rw_res.available);
    assert_eq!(None, rw_res.error);
    assert_eq!(1, rw_res.containers.len());
    assert_eq!(
        vec!["net_up".to_string(), "web_up".to_string()],
        rw_res.containers[0].matched_upstreams
    );
    assert_eq!(
        Some(BTreeMap::from([(
            "pingap.host".to_string(),
            "api.example.com".to_string()
        )])),
        rw_res.containers[0].labels
    );

    let ro_res = query_docker_containers_for_config(
        Some(sock_path.to_str().unwrap()),
        &cfg,
        true,
    )
    .await;
    srv.abort();
    assert_eq!(true, ro_res.available);
    assert_eq!(None, ro_res.containers[0].labels);
    let ro_json = serde_json::to_value(&ro_res).unwrap();
    assert_eq!(
        false,
        ro_json["containers"][0]
            .as_object()
            .unwrap()
            .contains_key("labels")
    );

    // Verify HTTP handler allowlist allows read_only and returns 200 JSON.
    let cfg_file = tempdir.path().join("pingap.toml");
    std::fs::write(&cfg_file, "[basic]\nname = \"docker-http\"\n").unwrap();
    let rw_tok = "rw-docker-tok";
    let ro_tok = "ro-docker-tok";
    let admin_conf = format!(
        r#"
path = "/"
tokens = ["rw:{}"]
readonly_tokens = ["ro:{}"]
"#,
        Sha256::digest(rw_tok.as_bytes()).encode_hex::<String>(),
        Sha256::digest(ro_tok.as_bytes()).encode_hex::<String>(),
    );
    let (admin, _manager) = new_admin_on(&cfg_file, &admin_conf);

    let ro_http = call_with_headers(
        &admin,
        "GET",
        "/api/docker/containers",
        &[("Authorization", &format!("Bearer {ro_tok}"))],
        "",
    )
    .await;
    assert_eq!(200, ro_http.status.as_u16());
    let parsed: DockerContainersResponse =
        serde_json::from_slice(&ro_http.body).unwrap();
    for c in &parsed.containers {
        assert_eq!(None, c.labels);
    }

    let rw_http = call_with_headers(
        &admin,
        "GET",
        "/api/docker/containers",
        &[("Authorization", &format!("Bearer {rw_tok}"))],
        "",
    )
    .await;
    assert_eq!(200, rw_http.status.as_u16());
}

#[tokio::test]
async fn test_basic_info_includes_builtin_plugins() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    std::fs::write(&file, "[basic]\nname = \"builtin-check\"\n").unwrap();
    let (admin, _manager) = new_admin_on(&file, "path = \"/\"\n");

    let resp = call_with_headers(&admin, "GET", "/api/basic", &[], "").await;
    assert_eq!(200, resp.status.as_u16());
    let basic: BasicInfo = serde_json::from_slice(&resp.body).unwrap();
    let by_name: std::collections::HashMap<String, (String, String)> = basic
        .builtin_plugins
        .into_iter()
        .map(|item| (item.name, (item.category, item.step)))
        .collect();
    assert_eq!(
        Some(&("compression".to_string(), "early_request".to_string())),
        by_name.get("pingap:compression")
    );
    assert_eq!(
        Some(&("compression".to_string(), "early_request".to_string())),
        by_name.get("pingap:compressionUpstream")
    );
    assert_eq!(
        Some(&("ping".to_string(), "request".to_string())),
        by_name.get("pingap:ping")
    );
    assert_eq!(
        Some(&("stats".to_string(), "request".to_string())),
        by_name.get("pingap:stats")
    );
    assert_eq!(
        Some(&("request_id".to_string(), "request".to_string())),
        by_name.get("pingap:requestId")
    );
    assert_eq!(
        Some(&("accept_encoding".to_string(), "early_request".to_string())),
        by_name.get("pingap:acceptEncodingAdjustment")
    );
}
