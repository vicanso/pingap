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

use super::router::{config_error_response, handle_request_admin};
use super::test_support::{
    STORED, answer, call_with_headers, new_admin_on, post, signed, token_entry,
};
use hex::ToHex;
use pingap_core::Ctx;
use pingora::proxy::Session;
use pretty_assertions::assert_eq;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio_test::io::Builder;

/// Regression: a post to a category the admin does not know was stored
/// as the basic config. With the body of another category - a typo,
/// `upstreams/x` for `upstream/x` - that left `[basic]` empty.
#[tokio::test]
async fn test_update_config_knows_its_categories() {
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    std::fs::write(file.path(), STORED).unwrap();
    let (admin, manager) = new_admin_on(file.path(), "");
    let basic = async || {
        let config = manager.load_all().await.unwrap();
        config.to_pingap_config(false).unwrap().basic
    };

    let upstream = r#"{"addrs":["127.0.0.1:5001"]}"#;
    for category in ["upstreams", "unknown", "full"] {
        let (status, body) =
            post(&admin, &format!("/api/configs/{category}/x"), upstream).await;
        assert_eq!(400, status, "{category}: {body}");
        assert_eq!(
            true,
            body.contains(&format!("invalid category: {category}")),
            "{body}"
        );
    }
    assert_eq!(Some("pingap".to_string()), basic().await.name);
    assert_eq!(Some(2), basic().await.threads);

    // The two names the basic config is posted under: the page's, and
    // the one of the category.
    for (category, name) in [("pingap", "first"), ("basic", "second")] {
        let (status, body) = post(
            &admin,
            &format!("/api/configs/{category}/basic"),
            &format!(r#"{{"name":"{name}","threads":2}}"#),
        )
        .await;
        assert_eq!(204, status, "{category}: {body}");
        assert_eq!(Some(name.to_string()), basic().await.name);
    }
    // The right category still works.
    let (status, body) =
        post(&admin, "/api/configs/upstream/x", upstream).await;
    assert_eq!(204, status, "{body}");
}

/// Regression: the admin stored what startup refuses. Only the entry
/// itself was looked at, and only as far as its own `validate` goes: a
/// location with a regex that does not compile, a plugin option of the
/// wrong type and a reference to nothing all went in, and an import
/// was not looked at at all.
#[tokio::test]
async fn test_admin_refuses_what_startup_would() {
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    std::fs::write(file.path(), STORED).unwrap();
    let (admin, _) = new_admin_on(file.path(), "");
    let stored = || std::fs::read_to_string(file.path()).unwrap();

    for (path, body, expected) in [
        (
            "/api/configs/location/bad",
            r#"{"upstream":"u1","path":"~ ^/api/("}"#,
            "location \"bad\" is invalid",
        ),
        (
            "/api/configs/plugin/limiter",
            r#"{"category":"limit","type":"inflight","tag":"ip","max":"100"}"#,
            "plugin \"limiter\" is invalid",
        ),
        (
            "/api/configs/location/lost",
            r#"{"upstream":"u2"}"#,
            "upstream(u2) is not found",
        ),
        (
            "/api/configs/import",
            "[locations.bad]\nupstream = \"u1\"\n",
            "upstream(u1) is not found",
        ),
    ] {
        let (status, message) = post(&admin, path, body).await;
        assert_eq!(400, status, "{path}: {message}");
        assert_eq!(true, message.contains(expected), "{path}: {message}");
        assert_eq!(STORED, stored(), "{path}");
    }

    // An import with nothing pingap reads in it would replace what is
    // stored with nothing.
    for (body, expected) in [
        ("", "the config to import is empty"),
        ("# only a comment\n", "the config to import is empty"),
        (
            "[upstream.u1]\naddrs = [\"127.0.0.1:5000\"]\n",
            "unknown section: upstream",
        ),
    ] {
        let (status, message) = post(&admin, "/api/configs/import", body).await;
        assert_eq!(400, status, "{body}: {message}");
        assert_eq!(true, message.contains(expected), "{message}");
        assert_eq!(STORED, stored());
    }

    // A cache plugin that is refused has made no directory, and one
    // that is stored has not either: that is for the reload.
    let cache_dir = file.path().with_extension("cache");
    for (extra, expected) in [(r#","max_ttl":"oops""#, 400), ("", 204)] {
        let (status, message) = post(
            &admin,
            "/api/configs/plugin/c",
            &format!(
                r#"{{"category":"cache","directory":"{}?inactive=1m"{extra}}}"#,
                cache_dir.display()
            ),
        )
        .await;
        assert_eq!(expected, status, "{message}");
        assert_eq!(false, cache_dir.exists());
    }

    // What is right is stored as before.
    let (status, message) = post(
        &admin,
        "/api/configs/location/good",
        r#"{"upstream":"u1","path":"~ ^/v[0-9]+/"}"#,
    )
    .await;
    assert_eq!(204, status, "{message}");
    let (status, message) = post(&admin, "/api/configs/import", STORED).await;
    assert_eq!(204, status, "{message}");
}

/// A storage that does not pass as it is takes changes: that is the
/// admin being used to repair it.
#[tokio::test]
async fn test_admin_can_repair_a_broken_config() {
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    std::fs::write(
        file.path(),
        format!("{STORED}\n[locations.lost]\nupstream = \"u2\"\n"),
    )
    .unwrap();
    let (admin, manager) = new_admin_on(file.path(), "");

    // Still broken after this one, and taken all the same.
    let (status, message) = post(
        &admin,
        "/api/configs/location/other",
        r#"{"upstream":"u3"}"#,
    )
    .await;
    assert_eq!(204, status, "{message}");
    for (name, upstream) in [("lost", "u1"), ("other", "u1")] {
        let (status, message) = post(
            &admin,
            &format!("/api/configs/location/{name}"),
            &format!(r#"{{"upstream":"{upstream}"}}"#),
        )
        .await;
        assert_eq!(204, status, "{message}");
    }
    // Repaired, and from here on a change has to keep it that way.
    let config = manager.load_all().await.unwrap();
    assert_eq!(true, crate::validate::validate_stored(&config).is_ok());
    let (status, _) = post(
        &admin,
        "/api/configs/location/other",
        r#"{"upstream":"u3"}"#,
    )
    .await;
    assert_eq!(400, status);
}

/// Regression: `/config-history/{category}` without the trailing name used
/// to index past the end of the split url and panic the request task.
#[tokio::test]
async fn test_config_history_without_name() {
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    let (admin, _) = new_admin_on(file.path(), "");

    let mock_io = Builder::new()
        .read(b"GET /api/config-history/upstream HTTP/1.1\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let err = handle_request_admin(&admin, &mut session, &mut Ctx::default())
        .await
        .err()
        .unwrap();
    assert_eq!(
        true,
        err.to_string().contains("Url is invalid(no name)"),
        "unexpected error: {err}"
    );
}

/// The history of an entry where the configuration is one file: the
/// versions of the entry, each once. A version of the file is kept
/// for every change to anything in it, and most of them are changes
/// to something else.
#[tokio::test]
async fn test_config_history_of_a_single_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    let document = |api: u8, web: u8| {
        format!(
            "[upstreams.api]\naddrs = [\"10.0.0.{api}:80\"]\n\n[upstreams.web]\naddrs = [\"10.0.1.{web}:80\"]\n"
        )
    };
    std::fs::write(&file, document(3, 2)).unwrap();
    let url = format!("{}?enable_history=true", file.to_string_lossy());
    let (admin, manager) = new_admin_on(std::path::Path::new(&url), "");
    assert_eq!(true, manager.support_history());
    // What the file was before each of four saves: `web` changed,
    // then `api` twice, then something that is neither.
    let history = dir.path().join("pingap.toml-history");
    for (at, api, web) in [(100, 1, 1), (200, 1, 2), (300, 2, 2), (400, 3, 2)] {
        std::fs::write(
            history.join(format!("pingap.toml-{at}")),
            document(api, web),
        )
        .unwrap();
    }
    let versions = async |name: &str| {
        let (code, body) = answer(
            &admin,
            "127.0.0.1:3018",
            &format!(
                "GET /api/config-history/upstream/{name} HTTP/1.1\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(200, code, "{body}");
        let data: serde_json::Value = serde_json::from_str(&body).unwrap();
        data["history"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                (
                    item["created_at"].as_u64().unwrap(),
                    item["data"]["addrs"][0].as_str().unwrap().to_string(),
                )
            })
            .collect::<Vec<_>>()
    };
    // The newest first, with the time each was replaced at; what the
    // entry is now is not among them.
    assert_eq!(
        vec![
            (300, "10.0.0.2:80".to_string()),
            (200, "10.0.0.1:80".to_string())
        ],
        versions("api").await
    );
    assert_eq!(
        vec![(100, "10.0.1.1:80".to_string())],
        versions("web").await
    );
    // An entry the file never had.
    assert_eq!(true, versions("none").await.is_empty());
}

#[tokio::test]
async fn test_quick_site_creates_entities_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let (admin, manager) = new_admin_on(dir.path(), "");

    let (code, body) = post(
        &admin,
        "/api/configs/quick-site",
        &serde_json::json!({
            "name": "blog",
            "domains": ["blog.example.com"],
            "upstreams": ["127.0.0.1:3000"],
            "addr": "127.0.0.1:18443",
            "tls_mode": "acme",
            "enable_reverse_proxy_headers": true,
            "enable_compression": true,
            "enable_security_headers": true
        })
        .to_string(),
    )
    .await;
    assert_eq!(201, code, "{body}");
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!("blog", resp["server"].as_str().unwrap());
    assert_eq!(true, resp["server_created"].as_bool().unwrap());
    assert_eq!("blog", resp["certificate"].as_str().unwrap());
    assert_eq!(2, resp["plugins"].as_array().unwrap().len());

    let stored = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    assert_eq!(
        vec!["127.0.0.1:3000".to_string()],
        stored.upstreams["blog"].addrs
    );
    assert_eq!(
        Some("blog.example.com".to_string()),
        stored.locations["blog"].host
    );
    assert_eq!(
        Some(true),
        stored.locations["blog"].enable_reverse_proxy_headers
    );
    assert_eq!(
        Some("lets_encrypt".to_string()),
        stored.certificates["blog"].acme
    );
    assert_eq!("127.0.0.1:18443", stored.servers["blog"].addr);
    assert_eq!(Some(true), stored.servers["blog"].global_certificates);
    assert_eq!(Some(true), stored.servers["blog"].enabled_h2);
    assert_eq!(true, stored.plugins.contains_key("blog-compression"));
    assert_eq!(true, stored.plugins.contains_key("blog-security-headers"));
}

#[tokio::test]
async fn test_quick_site_existing_server_and_atomic_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let (admin, manager) = new_admin_on(dir.path(), "");

    let (code, body) = post(
        &admin,
        "/api/configs/quick-site",
        &serde_json::json!({
            "name": "site_a",
            "domains": ["a.example.com"],
            "upstreams": ["127.0.0.1:3001"],
            "addr": "127.0.0.1:18080",
            "tls_mode": "none"
        })
        .to_string(),
    )
    .await;
    assert_eq!(201, code, "{body}");

    // Attach a second site onto the existing server.
    let (code, body) = post(
        &admin,
        "/api/configs/quick-site",
        &serde_json::json!({
            "name": "site_b",
            "domains": ["b.example.com"],
            "upstreams": ["127.0.0.1:3002"],
            "existing_server": "site_a",
            "tls_mode": "none"
        })
        .to_string(),
    )
    .await;
    assert_eq!(201, code, "{body}");
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!("site_a", resp["server"].as_str().unwrap());
    assert_eq!(false, resp["server_created"].as_bool().unwrap());

    // Duplicate name must be refused without mutating stored config.
    let (code, body) = post(
        &admin,
        "/api/configs/quick-site",
        &serde_json::json!({
            "name": "site_b",
            "upstreams": ["127.0.0.1:3003"],
            "addr": "127.0.0.1:18081"
        })
        .to_string(),
    )
    .await;
    assert_eq!(400, code, "{body}");
    assert!(body.contains("already exists"), "{body}");

    // Invalid listen address must fail validation atomically (no partial upstream/location saved).
    let (code, body) = post(
        &admin,
        "/api/configs/quick-site",
        &serde_json::json!({
            "name": "broken",
            "upstreams": ["127.0.0.1:3004"],
            "addr": "not-a-valid-addr"
        })
        .to_string(),
    )
    .await;
    assert_eq!(400, code, "{body}");
    let stored = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    assert_eq!(false, stored.upstreams.contains_key("broken"));
    assert_eq!(false, stored.locations.contains_key("broken"));
    assert_eq!(
        vec!["site_a".to_string(), "site_b".to_string()],
        stored.servers["site_a"].locations.clone().unwrap()
    );
}

#[tokio::test]
async fn test_quick_site_local_ca_success_and_rejections() {
    let dir = tempfile::tempdir().unwrap();
    let (admin, manager) = new_admin_on(dir.path(), "");

    // 1. Valid local_ca quick site -> 201 Created and persists local_ca/global_certificates/enabled_h2/reverse_proxy_headers.
    let payload = serde_json::to_vec(&serde_json::json!({
        "name": "local_vite",
        "domains": ["app.localhost"],
        "upstreams": ["127.0.0.1:5173"],
        "addr": "127.0.0.1:8443",
        "tls_mode": "local_ca"
    }))
    .unwrap();
    let created = admin.create_quick_site_from_bytes(&payload).await.unwrap();
    assert_eq!(201, created.status.as_u16());
    let resp: serde_json::Value =
        serde_json::from_slice(&created.body).unwrap();
    assert_eq!("local_vite", resp["server"].as_str().unwrap());
    assert_eq!("local_vite", resp["certificate"].as_str().unwrap());

    let stored = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    assert_eq!(Some(true), stored.certificates["local_vite"].local_ca);
    assert_eq!(
        Some("app.localhost".to_string()),
        stored.certificates["local_vite"].domains
    );
    assert_eq!("127.0.0.1:8443", stored.servers["local_vite"].addr);
    assert_eq!(Some(true), stored.servers["local_vite"].global_certificates);
    assert_eq!(Some(true), stored.servers["local_vite"].enabled_h2);
    assert_eq!(
        Some(true),
        stored.locations["local_vite"].enable_reverse_proxy_headers
    );
    assert_eq!(
        vec!["127.0.0.1:5173".to_string()],
        stored.upstreams["local_vite"].addrs
    );

    // 2. local_ca with empty domains fails cleanly (400) without mutating stored config.
    let empty_domains_payload = serde_json::to_vec(&serde_json::json!({
        "name": "local_empty",
        "domains": [],
        "upstreams": ["127.0.0.1:5173"],
        "addr": "127.0.0.1:8444",
        "tls_mode": "local_ca"
    }))
    .unwrap();
    let empty_err = admin
        .create_quick_site_from_bytes(&empty_domains_payload)
        .await
        .unwrap_err();
    let empty_http = config_error_response(&empty_err);
    assert_eq!(400, empty_http.status.as_u16());

    // 3. local_ca with public domain fails validate_stored cleanly (400).
    let public_domain_payload = serde_json::to_vec(&serde_json::json!({
        "name": "local_public",
        "domains": ["example.com"],
        "upstreams": ["127.0.0.1:5173"],
        "addr": "127.0.0.1:8445",
        "tls_mode": "local_ca"
    }))
    .unwrap();
    let pub_err = admin
        .create_quick_site_from_bytes(&public_domain_payload)
        .await
        .unwrap_err();
    let pub_http = config_error_response(&pub_err);
    assert_eq!(400, pub_http.status.as_u16());

    // 4. Unknown tls_mode mentions local_ca in the error message.
    let bad_mode_payload = serde_json::to_vec(&serde_json::json!({
        "name": "local_bad_mode",
        "domains": ["app.localhost"],
        "upstreams": ["127.0.0.1:5173"],
        "tls_mode": "bogus"
    }))
    .unwrap();
    let bad_err = admin
        .create_quick_site_from_bytes(&bad_mode_payload)
        .await
        .unwrap_err();
    let bad_http = config_error_response(&bad_err);
    assert_eq!(400, bad_http.status.as_u16());
    assert!(
        String::from_utf8_lossy(&bad_http.body)
            .contains("expected none, acme, local_ca, or custom")
    );

    let after = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    assert_eq!(false, after.certificates.contains_key("local_empty"));
    assert_eq!(false, after.certificates.contains_key("local_public"));
    assert_eq!(false, after.upstreams.contains_key("local_public"));
}

#[tokio::test]
async fn test_apply_plugin_preset_access_list_and_templates() {
    let dir = tempfile::tempdir().unwrap();
    let toml = r#"
[upstreams.app_up]
addrs = ["127.0.0.1:9100"]

[plugins.existing_cors]
category = "cors"
allow_origin = "*"

[locations.admin_panel]
upstream = "app_up"
path = "/admin"
plugins = ["existing_cors"]

[locations.reports]
upstream = "app_up"
path = "/reports"
"#;
    let file = dir.path().join("pingap.toml");
    std::fs::write(&file, toml).unwrap();
    let (admin, manager) = new_admin_on(&file, "");

    // 1. Create an Access List bundle, save as template, and prepend to locations.
    let (code, body) = post(
        &admin,
        "/api/configs/apply-plugin-preset",
        &serde_json::json!({
            "save_preset_name": "corp-acl",
            "save_preset_description": "Internal admin access list",
            "plugins": [
                {
                    "name": "corp-ip-allow",
                    "config": {
                        "category": "ip_restriction",
                        "type": "allow",
                        "ip_list": ["127.0.0.1", "10.0.0.0/8"]
                    }
                },
                {
                    "name": "corp-basic-auth",
                    "config": {
                        "category": "basic_auth",
                        "authorizations": ["YWxpY2U6czNjcmV0"]
                    }
                },
                {
                    "name": "corp-sec-headers",
                    "config": {
                        "category": "response_headers",
                        "preset": "security",
                        "always": true
                    }
                }
            ],
            "locations": ["admin_panel", "reports"],
            "position": "prepend"
        })
        .to_string(),
    )
    .await;
    assert_eq!(200, code, "{body}");
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!("corp-acl", resp["saved_preset"].as_str().unwrap());
    assert_eq!(3, resp["created_plugins"].as_array().unwrap().len());
    assert_eq!(2, resp["updated_locations"].as_array().unwrap().len());

    let stored = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    assert_eq!(
        vec![
            "corp-ip-allow".to_string(),
            "corp-basic-auth".to_string(),
            "corp-sec-headers".to_string(),
            "existing_cors".to_string(),
        ],
        stored.locations["admin_panel"].plugins.clone().unwrap()
    );
    assert_eq!(
        vec![
            "corp-ip-allow".to_string(),
            "corp-basic-auth".to_string(),
            "corp-sec-headers".to_string(),
        ],
        stored.locations["reports"].plugins.clone().unwrap()
    );
    let tpl = &stored.storages["corp-acl"];
    assert_eq!("plugin_preset", tpl.category);
    assert!(tpl.value.contains("corp-ip-allow"));

    // 2. Re-applying with append reuses plugins without duplicating them on admin_panel,
    // and adding a new existing plugin appends in order.
    let (code, body) = post(
        &admin,
        "/api/configs/apply-plugin-preset",
        &serde_json::json!({
            "plugin_names": ["corp-ip-allow", "existing_cors"],
            "locations": ["admin_panel", "reports"],
            "position": "append"
        })
        .to_string(),
    )
    .await;
    assert_eq!(200, code, "{body}");
    let stored = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    assert_eq!(
        vec![
            "corp-ip-allow".to_string(),
            "corp-basic-auth".to_string(),
            "corp-sec-headers".to_string(),
            "existing_cors".to_string(),
        ],
        stored.locations["admin_panel"].plugins.clone().unwrap()
    );
    assert_eq!(
        vec![
            "corp-ip-allow".to_string(),
            "corp-basic-auth".to_string(),
            "corp-sec-headers".to_string(),
            "existing_cors".to_string(),
        ],
        stored.locations["reports"].plugins.clone().unwrap()
    );

    // 3. Invalid plugin config must reject atomically without mutating storage.
    let (bad_code, bad_body) = post(
        &admin,
        "/api/configs/apply-plugin-preset",
        &serde_json::json!({
            "plugins": [
                {
                    "name": "bad-uri-block",
                    "config": {
                        "category": "uri_block",
                        "presets": ["does_not_exist"]
                    }
                }
            ],
            "locations": ["reports"]
        })
        .to_string(),
    )
    .await;
    assert_eq!(400, bad_code, "{bad_body}");
    let stored_after = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    assert_eq!(false, stored_after.plugins.contains_key("bad-uri-block"));

    // 4. Unknown location fails atomically.
    let (missing_loc_code, _) = post(
        &admin,
        "/api/configs/apply-plugin-preset",
        &serde_json::json!({
            "plugin_names": ["existing_cors"],
            "locations": ["no_such_location"]
        })
        .to_string(),
    )
    .await;
    assert_eq!(400, missing_loc_code);
}

#[tokio::test]
async fn test_apply_plugin_preset_readonly_forbidden() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    std::fs::write(
        &file,
        "[upstreams.u]\naddrs = [\"127.0.0.1:8080\"]\n[locations.l]\nupstream = \"u\"\npath = \"/\"\n",
    )
    .unwrap();
    let (admin, _) = new_admin_on(
        &file,
        r#"
authorizations = ["dXNlcjpwYXNz"]
readonly_authorizations = ["cmVhZDpwYXNz"]
"#,
    );
    let now = pingap_core::now_sec();
    let mut hasher = Sha256::new();
    hasher.update(format!("read:pass:{now}").as_bytes());
    let token: String = hasher.finalize().encode_hex();
    let auth = format!("{token}:{now}");
    let body = serde_json::json!({
        "plugins": [{
            "name": "ro-test",
            "config": {"category": "response_headers", "preset": "security"}
        }],
        "locations": ["l"]
    })
    .to_string();
    let req = format!(
        "POST /api/configs/apply-plugin-preset HTTP/1.1\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, _) = answer(&admin, "127.0.0.1:3018", &req).await;
    assert_eq!(403, status);
}

#[tokio::test]
async fn test_admin_stream_crud_and_readonly() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    std::fs::write(
        &file,
        r#"
[upstreams.tcp_up]
addrs = ["127.0.0.1:9001"]

[locations.root]
upstream = "tcp_up"
path = "/"

[servers.web]
addr = "127.0.0.1:18080"
locations = ["root"]
"#,
    )
    .unwrap();
    let (admin, manager) = new_admin_on(&file, "");

    let (code, body) = post(
        &admin,
        "/api/configs/stream/tls_mux",
        &serde_json::json!({
            "addr": "127.0.0.1:19443",
            "upstream": "tcp_up",
            "sni_routes": {
                "alpha.test": "tcp_up",
                "*.beta.test": "tcp_up"
            },
            "idle_timeout": "30s",
            "proxy_protocol": false
        })
        .to_string(),
    )
    .await;
    assert_eq!(
        true,
        (200..300).contains(&code),
        "status={code} body={body}"
    );

    let (get_code, get_body) = answer(
        &admin,
        "127.0.0.1:3018",
        "GET /api/configs/stream HTTP/1.1\r\n\r\n",
    )
    .await;
    assert_eq!(200, get_code, "{get_body}");
    let listed: serde_json::Value = serde_json::from_str(&get_body).unwrap();
    assert_eq!("127.0.0.1:19443", listed["tls_mux"]["addr"]);

    // Reject listen port collision with L7 server.
    let (bad_port, _) = post(
        &admin,
        "/api/configs/stream/bad_port",
        &serde_json::json!({
            "addr": "127.0.0.1:18080",
            "upstream": "tcp_up"
        })
        .to_string(),
    )
    .await;
    assert_eq!(400, bad_port);

    // Reject unknown upstream reference.
    let (bad_up, _) = post(
        &admin,
        "/api/configs/stream/bad_up",
        &serde_json::json!({
            "addr": "127.0.0.1:19444",
            "upstream": "missing_up"
        })
        .to_string(),
    )
    .await;
    assert_eq!(400, bad_up);

    // Reject invalid CIDR in allow_ips.
    let (bad_cidr, _) = post(
        &admin,
        "/api/configs/stream/bad_cidr",
        &serde_json::json!({
            "addr": "127.0.0.1:19445",
            "upstream": "tcp_up",
            "allow_ips": ["not-a-cidr"]
        })
        .to_string(),
    )
    .await;
    assert_eq!(400, bad_cidr);

    // Update existing stream and delete it cleanly.
    let (upd_code, upd_body) = post(
        &admin,
        "/api/configs/stream/tls_mux",
        &serde_json::json!({
            "addr": "127.0.0.1:19443",
            "upstream": "tcp_up",
            "sni_routes": { "alpha.test": "tcp_up" },
            "remark": "updated stream"
        })
        .to_string(),
    )
    .await;
    assert_eq!(true, (200..300).contains(&upd_code), "{upd_body}");
    let stored = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    assert_eq!(
        Some("updated stream"),
        stored.streams["tls_mux"].remark.as_deref()
    );
    assert_eq!(false, stored.streams.contains_key("bad_port"));
    assert_eq!(false, stored.streams.contains_key("bad_up"));
    assert_eq!(false, stored.streams.contains_key("bad_cidr"));

    let (del_code, del_body) = answer(
        &admin,
        "127.0.0.1:3018",
        "DELETE /api/configs/stream/tls_mux HTTP/1.1\r\n\r\n",
    )
    .await;
    assert_eq!(true, (200..300).contains(&del_code), "{del_body}");
    let (after_code, after_body) = answer(
        &admin,
        "127.0.0.1:3018",
        "GET /api/configs/stream HTTP/1.1\r\n\r\n",
    )
    .await;
    assert_eq!(200, after_code);
    let after_json: serde_json::Value =
        serde_json::from_str(&after_body).unwrap();
    assert_eq!(true, after_json.get("tls_mux").is_none());

    // Readonly user is forbidden from creating/updating streams.
    let (ro_admin, _) = new_admin_on(
        &file,
        r#"
authorizations = ["dXNlcjpwYXNz"]
readonly_authorizations = ["cmVhZDpwYXNz"]
"#,
    );
    let now = pingap_core::now_sec();
    let mut hasher = Sha256::new();
    hasher.update(format!("read:pass:{now}").as_bytes());
    let token: String = hasher.finalize().encode_hex();
    let auth = format!("{token}:{now}");
    let ro_body = serde_json::json!({
        "addr": "127.0.0.1:19446",
        "upstream": "tcp_up"
    })
    .to_string();
    let ro_req = format!(
        "POST /api/configs/stream/ro_test HTTP/1.1\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{ro_body}",
        ro_body.len()
    );
    let (ro_status, _) = answer(&ro_admin, "127.0.0.1:3018", &ro_req).await;
    assert_eq!(403, ro_status);
}

#[tokio::test]
async fn test_readonly_masks_configs_and_history_while_rw_stays_raw() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    let make_doc =
        |jwt_sec: &str, frag_sec: &str, wh_sec: &str, env_ref_val: &str| {
            format!(
                r#"
[basic]
name = "pingap"
error_template = "{env_ref_val}"
webhook = "https://hook.test/send?key=wh-url-sec"
webhook_secret = "{wh_sec}"
webhook_headers = ["Authorization: Bearer wh-hdr-tok", "X-Env: prod"]

[upstreams.u1]
addrs = ["127.0.0.1:5000"]
health_check = "http://admin:up-hc-pass@127.0.0.1:5000/ping"
client_cert = "-----BEGIN CERTIFICATE-----\nUPCERT\n-----END CERTIFICATE-----"
client_key = "-----BEGIN PRIVATE KEY-----\nUPKEY\n-----END PRIVATE KEY-----"

[locations.l1]
upstream = "u1"
path = "/api"
proxy_set_headers = ["Authorization: Bearer loc-auth-tok", "X-App: demo"]

[plugins.jwt_auth]
category = "jwt"
secret = "{jwt_sec}"
header = "Authorization"

[certificates.site]
domains = "example.com"
tls_cert = "-----BEGIN CERTIFICATE-----\nSITECERT\n-----END CERTIFICATE-----"
tls_key = "-----BEGIN PRIVATE KEY-----\nSITEKEY\n-----END PRIVATE KEY-----"
acme_eab_hmac = "eab-hmac-raw"

[storages.frag]
category = "config"
value = "read_timeout = \"7s\"\nsecret = \"{frag_sec}\""
secret = "storage-aes-raw"
"#
            )
        };
    std::fs::write(
        &file,
        make_doc(
            "jwt-current",
            "frag-current",
            "wh-secret-raw",
            "resolved-ref-secret",
        ),
    )
    .unwrap();
    let url = format!("{}?enable_history=true", file.to_string_lossy());
    let b64 = pingap_util::base64_encode;
    let (admin, manager) = new_admin_on(
        std::path::Path::new(&url),
        &format!(
            "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]\ntokens = [\"{}\"]\nreadonly_tokens = [\"{}\"]",
            b64("alice:pw-a"),
            b64("bob:pw-b"),
            token_entry("rw", "tok-rw"),
            token_entry("ro", "tok-ro"),
        ),
    );
    let mut current = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(true)
        .unwrap();
    current.referenced.insert("resolved-ref-secret".to_string());
    manager.set_current_config(current);

    let history = dir.path().join("pingap.toml-history");
    std::fs::create_dir_all(&history).unwrap();
    std::fs::write(
        history.join("pingap.toml-100"),
        make_doc(
            "jwt-old-1",
            "frag-old-1",
            "wh-secret-old",
            "resolved-ref-secret",
        ),
    )
    .unwrap();

    let get_with = async |path: &str, auth: &str| {
        let (code, body) = answer(
            &admin,
            "127.0.0.1:3018",
            &format!("GET {path} HTTP/1.1\r\nAuthorization: {auth}\r\n\r\n"),
        )
        .await;
        assert_eq!(200, code, "{path}: {body}");
        body
    };

    let rw_auth = signed("alice", "pw-a");
    let ro_auth = signed("bob", "pw-b");
    let ro_token = "Bearer tok-ro";

    let secrets = [
        "jwt-current",
        "wh-url-sec",
        "wh-secret-raw",
        "wh-hdr-tok",
        "up-hc-pass",
        "UPCERT",
        "UPKEY",
        "loc-auth-tok",
        "SITECERT",
        "SITEKEY",
        "eab-hmac-raw",
        "frag-current",
        "storage-aes-raw",
    ];

    // RW sees raw values across /configs/full, /configs/*, and /config-history/*.
    let rw_full = get_with("/api/configs/full", &rw_auth).await;
    for sec in secrets {
        assert_eq!(true, rw_full.contains(sec), "RW full missing {sec}");
    }
    let rw_toml = get_with("/api/configs/toml", &rw_auth).await;
    assert_eq!(true, rw_toml.contains("jwt-current"));
    assert_eq!(true, rw_toml.contains("frag-current"));
    let rw_hist =
        get_with("/api/config-history/plugin/jwt_auth", &rw_auth).await;
    assert_eq!(true, rw_hist.contains("jwt-old-1"), "{rw_hist}");

    // Read-only (both user and token) sees crc32:... masked values everywhere.
    for ro in [&ro_auth, ro_token] {
        let ro_full_raw = get_with("/api/configs/full", ro).await;
        let ro_full: serde_json::Value =
            serde_json::from_str(&ro_full_raw).unwrap();
        for field in ["full", "original", "hcl", "kdl"] {
            let text = ro_full[field].as_str().unwrap();
            assert_eq!(true, text.contains("crc32:"), "{field}: {text}");
            for sec in secrets {
                assert_eq!(
                    false,
                    text.contains(sec),
                    "{field} leaked {sec}: {text}"
                );
            }
        }
        for path in [
            "/api/configs/plugin",
            "/api/configs/certificate",
            "/api/configs/upstream",
            "/api/configs/location",
            "/api/configs/toml",
        ] {
            let body = get_with(path, ro).await;
            assert_eq!(true, body.contains("crc32:"), "{path}: {body}");
            for sec in secrets {
                assert_eq!(
                    false,
                    body.contains(sec),
                    "{path} leaked {sec}: {body}"
                );
            }
        }

        let ro_hist_plugin =
            get_with("/api/config-history/plugin/jwt_auth", ro).await;
        assert_eq!(false, ro_hist_plugin.contains("jwt-old-1"));
        assert_eq!(true, ro_hist_plugin.contains("crc32:"));

        let ro_hist_storage =
            get_with("/api/config-history/storage/frag", ro).await;
        assert_eq!(false, ro_hist_storage.contains("frag-old-1"));
        assert_eq!(false, ro_hist_storage.contains("storage-aes-raw"));
        assert_eq!(true, ro_hist_storage.contains("read_timeout"));
        assert_eq!(true, ro_hist_storage.contains("crc32:"));

        let ro_hist_basic = get_with("/api/config-history/basic/", ro).await;
        assert_eq!(true, ro_hist_basic.contains("pingap"), "{ro_hist_basic}");
        assert_eq!(
            false,
            ro_hist_basic.contains("resolved-ref-secret"),
            "{ro_hist_basic}"
        );
        assert_eq!(false, ro_hist_basic.contains("wh-secret-old"));
        assert_eq!(false, ro_hist_basic.contains("wh-secret-raw"));
        assert_eq!(true, ro_hist_basic.contains("crc32:"));
    }
}

#[tokio::test]
async fn test_admin_dry_run_and_configs_diff() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    std::fs::write(&file, STORED).unwrap();
    let (admin, _) = new_admin_on(&file, "");
    let stored_before = std::fs::read_to_string(&file).unwrap();

    // 1. Invalid dry_run requests return 400 and leave storage untouched.
    let cache_dir = dir.path().join("dry_run_cache");
    for (path, body) in [
        (
            "/api/configs/location/bad?dry_run=1",
            r#"{"upstream":"u1","path":"~ ^/api/("}"#.to_string(),
        ),
        (
            "/api/configs/location/lost?dry_run=true",
            r#"{"upstream":"missing_up"}"#.to_string(),
        ),
        (
            "/api/configs/plugin/c?dry_run=1",
            format!(
                r#"{{"category":"cache","directory":"{}?inactive=1m","max_ttl":"bad"}}"#,
                cache_dir.display()
            ),
        ),
        (
            "/api/configs/import?dry_run=1",
            "[locations.bad]\nupstream = \"missing_up\"\n".to_string(),
        ),
        (
            "/api/configs/diff",
            "[locations.bad]\nupstream = \"missing_up\"\n".to_string(),
        ),
    ] {
        let (code, message) = post(&admin, path, &body).await;
        assert_eq!(400, code, "{path}: {message}");
        assert_eq!(false, cache_dir.exists(), "{path}");
        assert_eq!(
            stored_before,
            std::fs::read_to_string(&file).unwrap(),
            "{path}"
        );
    }

    // 2. Valid dry_run on POST /configs/:category/:name returns 200 with diff and masked secrets.
    let (code, body) = post(
        &admin,
        "/api/configs/upstream/u2?dry_run=1",
        r#"{"addrs":["127.0.0.1:5002"]}"#,
    )
    .await;
    assert_eq!(200, code, "{body}");
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(true, resp["valid"].as_bool().unwrap());
    assert_eq!(
        vec!["upstream"],
        resp["updated_categories"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>()
    );
    let diff_text = resp["diff"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        true,
        diff_text.contains("++ [ADDED] upstream:u2"),
        "{diff_text}"
    );
    assert!(resp.get("restart_unsupported").is_some());
    assert_eq!(stored_before, std::fs::read_to_string(&file).unwrap());

    // Dry run with a secret plugin must mask the secret in diff.
    let (code, body) = post(
        &admin,
        "/api/configs/plugin/jwt_auth?dry_run=true",
        r#"{"category":"jwt","secret":"super-secret-value","header":"Authorization"}"#,
    )
    .await;
    assert_eq!(200, code, "{body}");
    assert_eq!(false, body.contains("super-secret-value"), "{body}");
    assert_eq!(stored_before, std::fs::read_to_string(&file).unwrap());

    // 3. Valid POST /configs/import?dry_run=1 and POST /configs/diff (TOML, HCL, KDL).
    let candidate_toml = r#"[basic]
name = "pingap"
threads = 4

[upstreams.u1]
addrs = ["127.0.0.1:6000"]

[locations.l1]
upstream = "u1"
path = "/api"
"#;
    for path in ["/api/configs/import?dry_run=1", "/api/configs/diff"] {
        let (code, body) = post(&admin, path, candidate_toml).await;
        assert_eq!(200, code, "{path}: {body}");
        let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(true, resp["valid"].as_bool().unwrap());
        let cats: Vec<&str> = resp["updated_categories"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(vec!["basic", "upstream"], cats);
        let diff_lines = resp["diff"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            true,
            diff_lines.contains("[MODIFIED] basic"),
            "{diff_lines}"
        );
        assert_eq!(
            true,
            diff_lines.contains("[MODIFIED] upstream:u1"),
            "{diff_lines}"
        );
        assert_eq!(stored_before, std::fs::read_to_string(&file).unwrap());
    }

    // HCL payload on POST /configs/diff.
    let candidate_hcl = r#"
basic {
  name = "pingap"
  threads = 2
}

upstream "u1" {
  addrs = ["127.0.0.1:5000"]
}

upstream "u_hcl" {
  addrs = ["127.0.0.1:7000"]
}

location "l1" {
  upstream = "u1"
  path = "/api"
}
"#;
    let (code, body) = post(&admin, "/api/configs/diff", candidate_hcl).await;
    assert_eq!(200, code, "{body}");
    assert_eq!(true, body.contains("upstream:u_hcl"), "{body}");
    assert_eq!(stored_before, std::fs::read_to_string(&file).unwrap());

    // KDL payload on POST /configs/diff.
    let candidate_kdl = r#"
basic {
    name "pingap"
    threads 2
}
upstream "u1" {
    addrs "127.0.0.1:5000"
}
upstream "u_kdl" {
    addrs "127.0.0.1:7001"
}
location "l1" {
    upstream "u1"
    path "/api"
}
"#;
    let (code, body) = post(&admin, "/api/configs/diff", candidate_kdl).await;
    assert_eq!(200, code, "{body}");
    assert_eq!(true, body.contains("upstream:u_kdl"), "{body}");
    assert_eq!(stored_before, std::fs::read_to_string(&file).unwrap());
}

#[tokio::test]
async fn test_admin_diff_reports_restart_required_and_left_for_restart() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    let base = r#"[basic]
name = "pingap"
threads = 2
log_level = "info"

[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[locations.l1]
upstream = "u1"
path = "/api"

[locations.l2]
upstream = "u1"
path = "/v2"

[servers.main]
addr = "127.0.0.1:18080"
locations = ["l1"]
"#;
    std::fs::write(&file, base).unwrap();
    let (admin, _) = new_admin_on(&file, "");

    // 1. Hot-reloadable changes (server.locations + upstream.addrs + log_level):
    // restart_required == false and left_for_restart == [].
    let (code, body) = post(
        &admin,
        "/api/configs/server/main?dry_run=1",
        r#"{"addr":"127.0.0.1:18080","locations":["l1","l2"]}"#,
    )
    .await;
    assert_eq!(200, code, "{body}");
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(false, resp["restart_required"].as_bool().unwrap());
    assert_eq!(
        true,
        resp["left_for_restart"].as_array().unwrap().is_empty()
    );

    let (code, body) = post(
        &admin,
        "/api/configs/upstream/u1?dry_run=1",
        r#"{"addrs":["127.0.0.1:5001"]}"#,
    )
    .await;
    assert_eq!(200, code, "{body}");
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(false, resp["restart_required"].as_bool().unwrap());
    assert_eq!(
        true,
        resp["left_for_restart"].as_array().unwrap().is_empty()
    );

    // 2. Listener addr change via dry_run: restart_required == true.
    let (code, body) = post(
        &admin,
        "/api/configs/server/main?dry_run=1",
        r#"{"addr":"127.0.0.1:18081","locations":["l1"]}"#,
    )
    .await;
    assert_eq!(200, code, "{body}");
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(true, resp["restart_required"].as_bool().unwrap());
    let left = resp["left_for_restart"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(true, left.contains("127.0.0.1:18081"), "{left}");

    // 3. Full diff with threads + basic.sentry secret: restart_required == true
    // and secrets remain masked in both diff and left_for_restart.
    let candidate = r#"[basic]
name = "pingap"
threads = 4
log_level = "debug"
sentry = "https://super-secret-dsn-key@sentry.io/42"

[upstreams.u1]
addrs = ["127.0.0.1:5001"]

[locations.l1]
upstream = "u1"
path = "/api"

[locations.l2]
upstream = "u1"
path = "/v2"

[servers.main]
addr = "127.0.0.1:18082"
locations = ["l1", "l2"]
"#;
    let (code, body) = post(&admin, "/api/configs/diff", candidate).await;
    assert_eq!(200, code, "{body}");
    assert_eq!(false, body.contains("super-secret-dsn-key"), "{body}");
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(true, resp["restart_required"].as_bool().unwrap());
    let left = resp["left_for_restart"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(true, left.contains("threads = 4"), "{left}");
    assert_eq!(true, left.contains("127.0.0.1:18082"), "{left}");
    assert_eq!(false, left.contains("log_level"), "{left}");
    assert_eq!(false, left.contains("upstream:u1"), "{left}");
}

#[tokio::test]
async fn test_configs_batch_atomic_conflict_dry_run_and_crc32_preservation() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    let initial_toml = r#"[basic]
name = "batch-gw"
webhook = "https://hook.test/send?key=wh-url-secret"
webhook_secret = "wh-secret-original"

[upstreams.old_up]
addrs = ["127.0.0.1:5000"]

[locations.api_loc]
upstream = "old_up"
path = "/api"

[plugins.jwt_auth]
category = "jwt"
secret = "jwt-secret-original"
header = "Authorization"

[plugins.console_admin]
category = "admin"
path = "/console"

[storages.frag]
category = "config"
value = "read_timeout = \"7s\"\nsecret = \"frag-secret-original\""
secret = "storage-secret-original"
"#;
    std::fs::write(&file, initial_toml).unwrap();
    let rw_tok = "rw-batch-tok";
    let ro_tok = "ro-batch-tok";
    let rw_hash = Sha256::digest(rw_tok.as_bytes()).encode_hex::<String>();
    let ro_hash = Sha256::digest(ro_tok.as_bytes()).encode_hex::<String>();
    let (admin, manager) = new_admin_on(
        &file,
        &format!(
            "tokens = [\"rw:{rw_hash}\"]\nreadonly_tokens = [\"ro:{ro_hash}\"]"
        ),
    );
    let rw_auth = format!("Bearer {rw_tok}");
    let ro_auth = format!("Bearer {ro_tok}");

    // 1. Read-only account/token receives 403 on batch (and ?dry_run=1).
    for path in ["/api/configs/batch", "/api/configs/batch?dry_run=1"] {
        let resp = call_with_headers(
            &admin,
            "POST",
            path,
            &[("Authorization", &ro_auth)],
            &json!({
                "upserts": [{
                    "category": "upstream",
                    "name": "u_ro",
                    "config": { "addrs": ["127.0.0.1:6000"] }
                }]
            })
            .to_string(),
        )
        .await;
        assert_eq!(403, resp.status.as_u16(), "{path}");
    }

    // 2. Category/name/admin-plugin guards.
    let bad_cat = call_with_headers(
        &admin,
        "POST",
        "/api/configs/batch",
        &[("Authorization", &rw_auth)],
        &json!({
            "upserts": [{
                "category": "unknown_cat",
                "name": "x",
                "config": {}
            }]
        })
        .to_string(),
    )
    .await;
    assert_eq!(400, bad_cat.status.as_u16());

    let empty_name = call_with_headers(
        &admin,
        "POST",
        "/api/configs/batch",
        &[("Authorization", &rw_auth)],
        &json!({
            "upserts": [{
                "category": "upstream",
                "name": "",
                "config": { "addrs": ["127.0.0.1:6000"] }
            }]
        })
        .to_string(),
    )
    .await;
    assert_eq!(400, empty_name.status.as_u16());

    for admin_payload in [
        json!({
            "upserts": [{
                "category": "plugin",
                "name": "new_admin",
                "config": { "category": "admin", "path": "/a" }
            }]
        }),
        json!({
            "upserts": [{
                "category": "plugin",
                "name": "console_admin",
                "config": { "category": "mock", "path": "/m" }
            }]
        }),
        json!({
            "deletes": [{
                "category": "plugin",
                "name": "console_admin"
            }]
        }),
    ] {
        let forbidden = call_with_headers(
            &admin,
            "POST",
            "/api/configs/batch",
            &[("Authorization", &rw_auth)],
            &admin_payload.to_string(),
        )
        .await;
        assert_eq!(403, forbidden.status.as_u16(), "{admin_payload}");
    }

    // 3. Fetch digests & masked secrets via RO GET /api/configs.
    let configs_ro_resp = call_with_headers(
        &admin,
        "GET",
        "/api/configs",
        &[("Authorization", &ro_auth)],
        "",
    )
    .await;
    assert_eq!(200, configs_ro_resp.status.as_u16());
    let ro_json: serde_json::Value =
        serde_json::from_slice(&configs_ro_resp.body).unwrap();

    let configs_rw_resp = call_with_headers(
        &admin,
        "GET",
        "/api/configs",
        &[("Authorization", &rw_auth)],
        "",
    )
    .await;
    let rw_json: serde_json::Value =
        serde_json::from_slice(&configs_rw_resp.body).unwrap();
    let old_up_digest = rw_json["digests"]["upstreams"]["old_up"]
        .as_str()
        .unwrap()
        .to_string();
    let api_loc_digest = rw_json["digests"]["locations"]["api_loc"]
        .as_str()
        .unwrap()
        .to_string();
    let jwt_digest = rw_json["digests"]["plugins"]["jwt_auth"]
        .as_str()
        .unwrap()
        .to_string();

    // 4. expected_digest 409 conflicts: wrong digest, "*" on absent, "" on existing.
    for (req_body, expected_cat, expected_name) in [
        (
            json!({
                "upserts": [{
                    "category": "location",
                    "name": "api_loc",
                    "config": { "upstream": "old_up", "path": "/v2" },
                    "expected_digest": "deadbeef"
                }]
            }),
            "location",
            "api_loc",
        ),
        (
            json!({
                "upserts": [{
                    "category": "location",
                    "name": "api_loc",
                    "config": { "upstream": "old_up", "path": "/v2" },
                    "expected_digest": ""
                }]
            }),
            "location",
            "api_loc",
        ),
        (
            json!({
                "upserts": [{
                    "category": "upstream",
                    "name": "missing_up",
                    "config": { "addrs": ["127.0.0.1:7000"] },
                    "expected_digest": "*"
                }]
            }),
            "upstream",
            "missing_up",
        ),
        (
            json!({
                "deletes": [{
                    "category": "upstream",
                    "name": "old_up",
                    "expected_digest": "deadbeef"
                }]
            }),
            "upstream",
            "old_up",
        ),
    ] {
        let conflict = call_with_headers(
            &admin,
            "POST",
            "/api/configs/batch",
            &[("Authorization", &rw_auth)],
            &req_body.to_string(),
        )
        .await;
        assert_eq!(409, conflict.status.as_u16(), "{req_body}");
        let c_json: serde_json::Value =
            serde_json::from_slice(&conflict.body).unwrap();
        assert_eq!("conflict", c_json["code"]);
        assert_eq!(expected_cat, c_json["category"]);
        assert_eq!(expected_name, c_json["name"]);
    }

    // 5. Validation failure leaves storage completely unchanged (atomic rollback).
    let before_invalid = std::fs::read_to_string(&file).unwrap();
    let invalid_batch = call_with_headers(
        &admin,
        "POST",
        "/api/configs/batch",
        &[("Authorization", &rw_auth)],
        &json!({
            "upserts": [
                {
                    "category": "upstream",
                    "name": "good_up",
                    "config": { "addrs": ["127.0.0.1:7100"] }
                },
                {
                    "category": "location",
                    "name": "broken_loc",
                    "config": { "upstream": "non_existent_up", "path": "/broken" }
                }
            ]
        })
        .to_string(),
    )
    .await;
    assert_eq!(400, invalid_batch.status.as_u16());
    assert_eq!(before_invalid, std::fs::read_to_string(&file).unwrap());

    // 6. ?dry_run=1 validates, masks secrets, computes diff & restart_required without saving.
    let masked_jwt_secret =
        ro_json["plugins"]["jwt_auth"]["secret"].as_str().unwrap();
    assert!(masked_jwt_secret.starts_with("crc32:"));
    let masked_wh_secret = ro_json["basic"]["webhook_secret"].as_str().unwrap();
    assert!(masked_wh_secret.starts_with("crc32:"));
    let masked_wh_url = ro_json["basic"]["webhook"].as_str().unwrap();
    assert!(masked_wh_url.contains("crc32:"));
    let masked_storage_sec =
        ro_json["storages"]["frag"]["secret"].as_str().unwrap();
    assert!(masked_storage_sec.starts_with("crc32:"));

    let batch_payload = json!({
        "remark": "swap-upstream-and-update-secrets",
        "deletes": [
            {
                "category": "upstream",
                "name": "old_up",
                "expected_digest": old_up_digest
            }
        ],
        "upserts": [
            {
                "category": "upstream",
                "name": "new_up",
                "config": { "addrs": ["127.0.0.1:5050"] },
                "expected_digest": ""
            },
            {
                "category": "location",
                "name": "api_loc",
                "config": { "upstream": "new_up", "path": "/api/v2" },
                "expected_digest": api_loc_digest
            },
            {
                "category": "plugin",
                "name": "jwt_auth",
                "config": {
                    "category": "jwt",
                    "secret": masked_jwt_secret,
                    "header": "X-Auth-Token"
                },
                "expected_digest": jwt_digest
            },
            {
                "category": "basic",
                "name": "",
                "config": {
                    "name": "batch-gw-v2",
                    "webhook": masked_wh_url,
                    "webhook_secret": masked_wh_secret
                }
            },
            {
                "category": "storage",
                "name": "frag",
                "config": {
                    "category": "config",
                    "value": ro_json["storages"]["frag"]["value"],
                    "secret": masked_storage_sec
                }
            },
            {
                "category": "server",
                "name": "web",
                "config": {
                    "addr": "127.0.0.1:18090",
                    "locations": ["api_loc"]
                }
            }
        ]
    });

    let dry_resp = call_with_headers(
        &admin,
        "POST",
        "/api/configs/batch?dry_run=1",
        &[("Authorization", &rw_auth)],
        &batch_payload.to_string(),
    )
    .await;
    assert_eq!(200, dry_resp.status.as_u16());
    let dry_body = String::from_utf8_lossy(&dry_resp.body);
    assert!(!dry_body.contains("jwt-secret-original"));
    assert!(!dry_body.contains("wh-secret-original"));
    let dry_json: serde_json::Value =
        serde_json::from_slice(&dry_resp.body).unwrap();
    assert_eq!(true, dry_json["valid"]);
    assert_eq!(true, dry_json["restart_required"]);
    assert!(
        dry_json["updated_categories"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "server")
    );
    assert_eq!(before_invalid, std::fs::read_to_string(&file).unwrap());
    assert!(admin.list_config_snapshots(false).await.is_empty());

    // 7. Atomic commit applies deletes + upserts, preserves crc32: secrets, records 1 before_batch snapshot.
    let commit_resp = call_with_headers(
        &admin,
        "POST",
        "/api/configs/batch",
        &[("Authorization", &rw_auth)],
        &batch_payload.to_string(),
    )
    .await;
    assert_eq!(200, commit_resp.status.as_u16());
    let commit_json: serde_json::Value =
        serde_json::from_slice(&commit_resp.body).unwrap();
    assert_eq!(true, commit_json["valid"]);
    assert_eq!(true, commit_json["restart_required"]);

    let stored_after = manager.load_all().await.unwrap();
    assert!(
        !stored_after
            .upstreams
            .as_ref()
            .unwrap()
            .contains_key("old_up")
    );
    assert!(
        stored_after
            .upstreams
            .as_ref()
            .unwrap()
            .contains_key("new_up")
    );
    let running_after = stored_after.to_pingap_config(false).unwrap();
    assert_eq!("batch-gw-v2", running_after.basic.name.as_deref().unwrap());
    assert_eq!(
        Some("wh-secret-original"),
        running_after.basic.webhook_secret.as_deref()
    );
    assert_eq!(
        Some("https://hook.test/send?key=wh-url-secret"),
        running_after.basic.webhook.as_deref()
    );
    assert_eq!(
        "jwt-secret-original",
        running_after.plugins["jwt_auth"]["secret"]
            .as_str()
            .unwrap()
    );
    assert_eq!(
        "X-Auth-Token",
        running_after.plugins["jwt_auth"]["header"]
            .as_str()
            .unwrap()
    );
    assert_eq!(
        Some("storage-secret-original"),
        running_after.storages["frag"].secret.as_deref()
    );
    assert!(
        running_after.storages["frag"]
            .value
            .contains("frag-secret-original")
    );
    let snapshots = admin.list_config_snapshots(false).await;
    assert_eq!(1, snapshots.len());
    assert_eq!("before_batch", snapshots[0].source);
    assert_eq!("swap-upstream-and-update-secrets", snapshots[0].remark);
}

#[tokio::test]
async fn test_includes_backed_addresses_in_admin_get_and_upsert() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    let initial = r#"
[storages.up_pool]
category = "config"
value = 'addrs = ["127.0.0.1:9001"]'

[storages.srv_addr]
category = "config"
value = 'addr = "127.0.0.1:18080"'

[storages.srv_addr2]
category = "config"
value = 'addr = "127.0.0.1:18081"'

[storages.st_addr]
category = "config"
value = 'addr = "127.0.0.1:19090"'

[storages.st_addr2]
category = "config"
value = 'addr = "127.0.0.1:19091"'

[storages.empty_frag]
category = "config"
value = 'remark = "no address here"'

[upstreams.u_inc]
includes = ["up_pool"]

[locations.l1]
upstream = "u_inc"
path = "/api"

[servers.s_inc]
includes = ["srv_addr"]
locations = ["l1"]

[streams.st_inc]
includes = ["st_addr"]
upstream = "u_inc"
"#;
    std::fs::write(&file, initial).unwrap();
    let (admin, manager) = new_admin_on(&file, "");

    for path in [
        "/api/configs",
        "/api/configs/full",
        "/api/configs/upstream",
        "/api/configs/server",
        "/api/configs/stream",
        "/api/configs/upstream/u_inc",
        "/api/configs/server/s_inc",
        "/api/configs/stream/st_inc",
    ] {
        let resp = call_with_headers(&admin, "GET", path, &[], "").await;
        let body = String::from_utf8_lossy(&resp.body);
        assert_eq!(200, resp.status.as_u16(), "{path}: {body}");
    }

    // Upserts omitting `addrs` / `addr` succeed when `includes` provides them.
    for (path, payload) in [
        (
            "/api/configs/upstream/u_inc2",
            r#"{"includes":["up_pool"]}"#,
        ),
        (
            "/api/configs/server/s_inc2",
            r#"{"includes":["srv_addr2"],"locations":["l1"]}"#,
        ),
        (
            "/api/configs/stream/st_inc2",
            r#"{"includes":["st_addr2"],"upstream":"u_inc"}"#,
        ),
    ] {
        let (code, body) = post(&admin, path, payload).await;
        assert_eq!(204, code, "{path}: {body}");
    }

    // Reject when `includes` does not supply addresses, `includes` is empty,
    // or included address conflicts with another server.
    for (path, payload) in [
        (
            "/api/configs/upstream/u_bad",
            r#"{"includes":["empty_frag"]}"#,
        ),
        ("/api/configs/upstream/u_empty", r#"{"includes":[]}"#),
        (
            "/api/configs/server/s_bad",
            r#"{"includes":["empty_frag"],"locations":["l1"]}"#,
        ),
        (
            "/api/configs/server/s_dup",
            r#"{"includes":["srv_addr"],"locations":["l1"]}"#,
        ),
        (
            "/api/configs/stream/st_bad",
            r#"{"includes":["empty_frag"],"upstream":"u_inc"}"#,
        ),
    ] {
        let (code, body) = post(&admin, path, payload).await;
        assert_eq!(400, code, "{path}: {body}");
    }

    let stored = manager
        .load_all()
        .await
        .unwrap()
        .to_running_config(pingap_config::MissingReference::Refuse)
        .unwrap();
    assert_eq!(
        vec!["127.0.0.1:9001".to_string()],
        stored.upstreams["u_inc2"].addrs
    );
    assert_eq!("127.0.0.1:18081", stored.servers["s_inc2"].addr);
    assert_eq!("127.0.0.1:19091", stored.streams["st_inc2"].addr);
}

#[tokio::test]
async fn test_readonly_masks_referenced_in_get_config_and_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    std::fs::write(
        &file,
        r#"
[basic]
name = "ref-mask-gw"
error_template = "resolved-env-ref-secret"

[upstreams.u1]
addrs = ["127.0.0.1:9001"]
sni = "resolved-env-ref-secret"
"#,
    )
    .unwrap();
    let b64 = pingap_util::base64_encode;
    let (admin, manager) = new_admin_on(
        &file,
        &format!(
            "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]",
            b64("alice:pw-a"),
            b64("bob:pw-b"),
        ),
    );
    let mut current = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(true)
        .unwrap();
    current
        .referenced
        .insert("resolved-env-ref-secret".to_string());
    manager.set_current_config(current);

    let rw_auth = signed("alice", "pw-a");
    let ro_auth = signed("bob", "pw-b");

    let (snap_code, _) = answer(
        &admin,
        "127.0.0.1:3018",
        &format!(
            "POST /api/configs/snapshots HTTP/1.1\r\nAuthorization: {rw_auth}\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    )
    .await;
    assert_eq!(200, snap_code);

    for path in [
        "/api/configs",
        "/api/configs/full",
        "/api/configs/basic/basic",
        "/api/configs/upstream",
        "/api/configs/upstream/u1",
        "/api/configs/snapshots",
    ] {
        let (ro_code, ro_body) = answer(
            &admin,
            "127.0.0.1:3018",
            &format!("GET {path} HTTP/1.1\r\nAuthorization: {ro_auth}\r\n\r\n"),
        )
        .await;
        assert_eq!(200, ro_code, "{path}: {ro_body}");
        assert_eq!(
            false,
            ro_body.contains("resolved-env-ref-secret"),
            "RO leaked referenced secret on {path}: {ro_body}"
        );
        assert_eq!(
            true,
            ro_body.contains("crc32:"),
            "RO missing crc32 mask on {path}: {ro_body}"
        );

        let (rw_code, rw_body) = answer(
            &admin,
            "127.0.0.1:3018",
            &format!("GET {path} HTTP/1.1\r\nAuthorization: {rw_auth}\r\n\r\n"),
        )
        .await;
        assert_eq!(200, rw_code, "{path}: {rw_body}");
        assert_eq!(
            true,
            rw_body.contains("resolved-env-ref-secret"),
            "RW should see raw value on {path}: {rw_body}"
        );
    }
}

#[tokio::test]
async fn test_readonly_scoped_reference_masking_ignores_structural_and_unscoped_entries()
 {
    let dir = tempfile::tempdir().unwrap();
    let write_ref = |name: &str, content: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, content).unwrap();
        p
    };
    let name_ref = write_ref("name.txt", "api");
    let wh_lvl_ref = write_ref("wh_lvl.txt", "info");
    let disc_ref = write_ref("disc.txt", "dns");
    let proto_ref = write_ref("proto.txt", "udp");
    let sec_ref = write_ref("sec.txt", "shared-secret-sni");

    let file = dir.path().join("pingap.toml");
    let raw_toml = format!(
        r#"
[basic]
name = "$FILE:{}"
webhook_min_level = "$FILE:{}"

[upstreams.api]
addrs = ["127.0.0.1:9001"]
discovery = "$FILE:{}"

[upstreams.u_scoped]
addrs = ["127.0.0.1:9002"]
sni = "$FILE:{}"

[upstreams.u_other]
addrs = ["127.0.0.1:9003"]
sni = "shared-secret-sni"
remark = "api dns info udp"

[locations.l_other]
upstream = "api"
path = "/api"
remark = "dns"

[streams.st_ref]
addr = "127.0.0.1:19001"
upstream = "api"
protocol = "$FILE:{}"
"#,
        name_ref.display(),
        wh_lvl_ref.display(),
        disc_ref.display(),
        sec_ref.display(),
        proto_ref.display(),
    );
    std::fs::write(&file, &raw_toml).unwrap();

    let url = format!("{}?enable_history=true", file.to_string_lossy());
    let b64 = pingap_util::base64_encode;
    let (admin, manager) = new_admin_on(
        std::path::Path::new(&url),
        &format!(
            "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]",
            b64("alice:pw-a"),
            b64("bob:pw-b"),
        ),
    );
    let current = manager
        .load_all()
        .await
        .unwrap()
        .to_running_config(pingap_config::MissingReference::Refuse)
        .unwrap();
    assert!(current.referenced.contains("api"));
    assert!(
        current
            .referenced_entries
            .get(&(pingap_config::Category::Basic, String::new()))
            .is_some_and(|s| s.contains("api"))
    );
    assert!(!current.referenced.contains("info"));
    assert!(!current.referenced.contains("dns"));
    assert!(!current.referenced.contains("udp"));
    assert!(current.referenced.contains("shared-secret-sni"));
    manager.set_current_config(current);

    let history = dir.path().join("pingap.toml-history");
    std::fs::create_dir_all(&history).unwrap();
    let hist_doc = r#"
[upstreams.u_scoped]
addrs = ["127.0.0.1:9002"]
sni = "shared-secret-sni"

[upstreams.u_other]
addrs = ["127.0.0.1:9003"]
sni = "shared-secret-sni"
remark = "api dns info udp v1"

[locations.l_other]
upstream = "api"
path = "/api"
remark = "dns"
"#;
    std::fs::write(history.join("pingap.toml-100"), hist_doc).unwrap();

    // Record a snapshot with literal resolved values so `list_snapshots`
    // proves per-entry scoping on `basic.name` and `u_scoped.sni` without
    // corrupting `u_other` or `l_other`.
    let literal_snap_doc = pingap_config::PingapTomlConfig::from_toml(
        r#"
[basic]
name = "api"
webhook_min_level = "info"

[upstreams.api]
addrs = ["127.0.0.1:9001"]
discovery = "dns"

[upstreams.u_scoped]
addrs = ["127.0.0.1:9002"]
sni = "shared-secret-sni"

[upstreams.u_other]
addrs = ["127.0.0.1:9003"]
sni = "shared-secret-sni"
remark = "api dns info udp"

[locations.l_other]
upstream = "api"
path = "/api"
remark = "dns"

[streams.st_ref]
addr = "127.0.0.1:19001"
upstream = "api"
protocol = "udp"
"#,
    )
    .unwrap();
    admin
        .record_snapshot_from_toml(&literal_snap_doc, "manual", "scoped", false)
        .await
        .unwrap();

    let ro_auth = signed("bob", "pw-b");

    // /api/configs/snapshots masks only `basic.name` and `u_scoped.sni`,
    // leaving `u_other` and `l_other` intact.
    let (snap_code, snap_body) = answer(
        &admin,
        "127.0.0.1:3018",
        &format!(
            "GET /api/configs/snapshots HTTP/1.1\r\nAuthorization: {ro_auth}\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(200, snap_code, "{snap_body}");
    let snap_json: serde_json::Value =
        serde_json::from_str(&snap_body).unwrap();
    let snap_toml = snap_json["snapshots"][0]["toml"].as_str().unwrap();
    let snap_tbl: toml::Table = toml::from_str(snap_toml).unwrap();
    assert!(
        snap_tbl["basic"]["name"]
            .as_str()
            .unwrap()
            .starts_with("crc32:"),
        "{snap_toml}"
    );
    assert_eq!(
        Some("info"),
        snap_tbl["basic"]["webhook_min_level"].as_str()
    );
    assert_eq!(
        Some("dns"),
        snap_tbl["upstreams"]["api"]["discovery"].as_str()
    );
    assert_eq!(
        Some("udp"),
        snap_tbl["streams"]["st_ref"]["protocol"].as_str()
    );
    assert!(
        snap_tbl["upstreams"]["u_scoped"]["sni"]
            .as_str()
            .unwrap()
            .starts_with("crc32:"),
        "{snap_toml}"
    );
    assert_eq!(
        Some("shared-secret-sni"),
        snap_tbl["upstreams"]["u_other"]["sni"].as_str()
    );
    assert_eq!(
        Some("api dns info udp"),
        snap_tbl["upstreams"]["u_other"]["remark"].as_str()
    );
    assert_eq!(
        Some("api"),
        snap_tbl["locations"]["l_other"]["upstream"].as_str()
    );
    assert_eq!(
        Some("dns"),
        snap_tbl["locations"]["l_other"]["remark"].as_str()
    );

    // /api/configs/full preserves `$FILE:` references and leaves structural/enum values
    // and u_other's unscoped sni/remark intact.
    let (full_code, full_body) = answer(
        &admin,
        "127.0.0.1:3018",
        &format!(
            "GET /api/configs/full HTTP/1.1\r\nAuthorization: {ro_auth}\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(200, full_code);
    let full_json: serde_json::Value =
        serde_json::from_str(&full_body).unwrap();
    let full_toml = full_json["full"].as_str().unwrap();
    let full_tbl: toml::Table = toml::from_str(full_toml).unwrap();
    let upstreams = full_tbl["upstreams"].as_table().unwrap();
    let locations = full_tbl["locations"].as_table().unwrap();
    assert!(
        full_tbl["basic"]["name"]
            .as_str()
            .unwrap()
            .starts_with("$FILE:"),
        "{full_toml}"
    );
    assert!(
        full_tbl["basic"]["webhook_min_level"]
            .as_str()
            .unwrap()
            .starts_with("$FILE:"),
        "{full_toml}"
    );
    assert!(
        upstreams["u_scoped"]["sni"]
            .as_str()
            .unwrap()
            .starts_with("$FILE:"),
        "{full_toml}"
    );
    assert_eq!(
        Some("shared-secret-sni"),
        upstreams["u_other"]["sni"].as_str()
    );
    assert_eq!(
        Some("api dns info udp"),
        upstreams["u_other"]["remark"].as_str()
    );
    assert_eq!(Some("api"), locations["l_other"]["upstream"].as_str());
    assert_eq!(Some("dns"), locations["l_other"]["remark"].as_str());

    // /api/configs/{location,upstream} & /api/configs do not corrupt u_other or l_other.
    for (path, expected) in [
        ("/api/configs", "shared-secret-sni"),
        ("/api/configs/upstream/u_other", "shared-secret-sni"),
        ("/api/config-history/upstream/u_other", "shared-secret-sni"),
        ("/api/configs/location/l_other", r#""upstream":"api""#),
        ("/api/configs/location/l_other", r#""remark":"dns""#),
    ] {
        let (code, body) = answer(
            &admin,
            "127.0.0.1:3018",
            &format!("GET {path} HTTP/1.1\r\nAuthorization: {ro_auth}\r\n\r\n"),
        )
        .await;
        assert_eq!(200, code, "{path}: {body}");
        assert!(body.contains(expected), "{path} missing {expected}: {body}");
        assert!(
            !body.contains("crc32:"),
            "{path} unexpectedly masked structural/unscoped value: {body}"
        );
    }

    // /api/config-history/upstream/u_scoped DOES mask its own scoped secret.
    let (h_code, h_body) = answer(
        &admin,
        "127.0.0.1:3018",
        &format!(
            "GET /api/config-history/upstream/u_scoped HTTP/1.1\r\nAuthorization: {ro_auth}\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(200, h_code, "{h_body}");
    assert!(!h_body.contains("shared-secret-sni"), "{h_body}");
    assert!(h_body.contains("crc32:"), "{h_body}");
}

#[tokio::test]
async fn test_get_full_config_survives_non_identifier_hcl_key() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    std::fs::write(
        &file,
        r#"
[plugins.custom]
category = "mock"
"foo.bar" = "v"
"#,
    )
    .unwrap();
    let b64 = pingap_util::base64_encode;
    let (admin, _) = new_admin_on(
        &file,
        &format!("authorizations = [\"{}\"]", b64("alice:pw-a")),
    );
    let rw_auth = signed("alice", "pw-a");
    let (code, body) = answer(
        &admin,
        "127.0.0.1:3018",
        &format!(
            "GET /api/configs/full HTTP/1.1\r\nAuthorization: {rw_auth}\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(200, code, "{body}");
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    let hcl = parsed["hcl"].as_str().unwrap();
    assert!(hcl.starts_with("# "), "{hcl}");
    assert!(hcl.contains("foo.bar"), "{hcl}");
    assert!(parsed["full"].as_str().unwrap().contains("foo.bar"));
    assert!(parsed["kdl"].as_str().unwrap().contains("foo.bar"));
}
