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
use super::configs_api::MAX_CONFIG_SNAPSHOTS;
use super::router::handle_request_admin;
use super::test_support::{
    STORED, answer, new_admin_on, new_admin_session, new_admin_with_manager,
    signed, try_admin_from_conf,
};
use pingap_config::PluginConf;
use pingap_core::{Ctx, HttpResponse};
use pretty_assertions::assert_eq;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn test_admin_config_snapshots_lifecycle_dedup_eviction_and_masking() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    std::fs::write(&file, "").unwrap();

    let b64 = pingap_util::base64_encode;
    let (admin, manager) = new_admin_on(
        &file,
        &format!(
            "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]",
            b64("alice:pw-a"),
            b64("bob:pw-b"),
        ),
    );
    let rw_auth = signed("alice", "pw-a");
    let ro_auth = signed("bob", "pw-b");

    let req_with = async |method: &str, path: &str, auth: &str, body: &str| {
        let req = format!(
            "{method} {path} HTTP/1.1\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        answer(&admin, "127.0.0.1:3018", &req).await
    };

    // 1. Empty stored config cannot create a manual snapshot.
    let (code, _) = req_with(
        "POST",
        "/api/configs/snapshots",
        &rw_auth,
        r#"{"remark":"empty"}"#,
    )
    .await;
    assert_eq!(400, code);

    // Write initial config containing a secret so masking can also be verified.
    let initial = r#"[basic]
name = "pingap"
webhook_secret = "wh-snap-secret"

[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[locations.l1]
upstream = "u1"
path = "/api"

[plugins.jwt_auth]
category = "jwt"
secret = "jwt-snap-secret"
header = "Authorization"
"#;
    std::fs::write(&file, initial).unwrap();

    // 2. Manual snapshot with remark + empty-body manual snapshot.
    let (code, body) = req_with(
        "POST",
        "/api/configs/snapshots",
        &rw_auth,
        r#"{"remark":"baseline"}"#,
    )
    .await;
    assert_eq!(200, code, "{body}");
    let snap1: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!("manual", snap1["source"]);
    assert_eq!("baseline", snap1["remark"]);
    assert_eq!(12, snap1["hash"].as_str().unwrap().len());
    assert!(snap1["lines"].as_u64().unwrap() > 0);
    assert!(snap1["toml"].as_str().unwrap().contains("jwt-snap-secret"));

    // Readonly cannot POST /api/configs/snapshots.
    let (ro_post, _) =
        req_with("POST", "/api/configs/snapshots", &ro_auth, "").await;
    assert_eq!(403, ro_post);

    // 3. Invalid update must not record a spurious before_update snapshot.
    let (bad_upd, _) = req_with(
        "POST",
        "/api/configs/location/bad_loc",
        &rw_auth,
        r#"{"upstream":"missing_up"}"#,
    )
    .await;
    assert_eq!(400, bad_upd);

    // Valid update after manual snapshot creates before_update (preserving both).
    let (ok_upd, _) = req_with(
        "POST",
        "/api/configs/upstream/u1",
        &rw_auth,
        r#"{"addrs":["127.0.0.1:5001"]}"#,
    )
    .await;
    assert_eq!(204, ok_upd);

    // Auto-snapshot deduplication: repeating identical update_config (when stored config
    // is unchanged and front is already before_update with identical hash) does not duplicate.
    let (ok_upd2, _) = req_with(
        "POST",
        "/api/configs/upstream/u1",
        &rw_auth,
        r#"{"addrs":["127.0.0.1:5001"]}"#,
    )
    .await;
    assert_eq!(204, ok_upd2);

    let (get_rw_code, get_rw_body) =
        req_with("GET", "/api/configs/snapshots", &rw_auth, "").await;
    assert_eq!(200, get_rw_code, "{get_rw_body}");
    let rw_snaps: serde_json::Value =
        serde_json::from_str(&get_rw_body).unwrap();
    let rw_arr = rw_snaps["snapshots"].as_array().unwrap();
    // Second update saw stored config with u1=5001 (hash H2 != H1), so
    // let's perform one more identical update on u1=5001 to verify front dedup!
    assert_eq!(3, rw_arr.len());
    let (ok_upd3, _) = req_with(
        "POST",
        "/api/configs/upstream/u1",
        &rw_auth,
        r#"{"addrs":["127.0.0.1:5001"]}"#,
    )
    .await;
    assert_eq!(204, ok_upd3);
    let (_, get_rw_body2) =
        req_with("GET", "/api/configs/snapshots", &rw_auth, "").await;
    let rw_snaps2: serde_json::Value =
        serde_json::from_str(&get_rw_body2).unwrap();
    let rw_arr2 = rw_snaps2["snapshots"].as_array().unwrap();
    assert_eq!(3, rw_arr2.len(), "identical auto-snapshot should dedup");
    assert_eq!("before_update", rw_arr2[0]["source"]);
    assert_eq!("upstreams/u1", rw_arr2[0]["remark"]);
    assert_eq!("before_update", rw_arr2[1]["source"]);
    assert_eq!("manual", rw_arr2[2]["source"]);
    assert_eq!("baseline", rw_arr2[2]["remark"]);

    // 4. Readonly GET /api/configs/snapshots masks secrets while RW sees raw.
    let (get_ro_code, get_ro_body) =
        req_with("GET", "/api/configs/snapshots", &ro_auth, "").await;
    assert_eq!(200, get_ro_code, "{get_ro_body}");
    assert_eq!(false, get_ro_body.contains("jwt-snap-secret"));
    assert_eq!(false, get_ro_body.contains("wh-snap-secret"));
    assert_eq!(true, get_ro_body.contains("crc32:"));

    // 5. Auto-snapshots also fire before delete, quick-site, preset, and import.
    // Mutate u1 to 5002 first so the pre-quick-site config differs from front (5001).
    let (code, _) = req_with(
        "POST",
        "/api/configs/upstream/u1",
        &rw_auth,
        r#"{"addrs":["127.0.0.1:5002"]}"#,
    )
    .await;
    assert_eq!(204, code);
    let (code, _) = req_with(
        "POST",
        "/api/configs/quick-site",
        &rw_auth,
        r#"{"name":"qs","upstreams":["127.0.0.1:6001"],"addr":"127.0.0.1:18099"}"#,
    )
    .await;
    assert_eq!(201, code);
    let (code, _) = req_with(
        "POST",
        "/api/configs/apply-plugin-preset",
        &rw_auth,
        r#"{"plugins":[{"name":"sec-hdr","config":{"category":"response_headers","preset":"security"}}],"locations":["l1"]}"#,
    )
    .await;
    assert_eq!(200, code);
    let (code, _) =
        req_with("DELETE", "/api/configs/server/qs", &rw_auth, "").await;
    assert_eq!(204, code);
    let (code, _) = req_with(
        "POST",
        "/api/configs/import",
        &rw_auth,
        snap1["toml"].as_str().unwrap(),
    )
    .await;
    assert_eq!(204, code);
    // Stored config rolled back to initial u1 port 5000.
    let restored = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    assert_eq!(
        vec!["127.0.0.1:5000".to_string()],
        restored.upstreams["u1"].addrs
    );

    let (_, after_ops) =
        req_with("GET", "/api/configs/snapshots", &rw_auth, "").await;
    let after_json: serde_json::Value =
        serde_json::from_str(&after_ops).unwrap();
    let sources: Vec<&str> = after_json["snapshots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["source"].as_str().unwrap())
        .collect();
    assert_eq!(
        vec![
            "before_import",
            "before_delete",
            "before_preset",
            "before_quick_site",
            "before_update",
            "before_update",
            "manual",
        ],
        sources
    );

    // 6. Empty-body manual snapshot succeeds, and ring capacity is bounded at 20.
    let (code, empty_body_snap) =
        req_with("POST", "/api/configs/snapshots", &rw_auth, "").await;
    assert_eq!(200, code, "{empty_body_snap}");
    let empty_snap_json: serde_json::Value =
        serde_json::from_str(&empty_body_snap).unwrap();
    assert_eq!("manual", empty_snap_json["source"]);
    assert_eq!("", empty_snap_json["remark"]);

    for idx in 0..25 {
        let (code, _) = req_with(
            "POST",
            "/api/configs/snapshots",
            &rw_auth,
            &format!(r#"{{"remark":"ring-{idx}"}}"#),
        )
        .await;
        assert_eq!(200, code);
    }
    let (_, ring_body) =
        req_with("GET", "/api/configs/snapshots", &rw_auth, "").await;
    let ring_json: serde_json::Value =
        serde_json::from_str(&ring_body).unwrap();
    let ring_arr = ring_json["snapshots"].as_array().unwrap();
    assert_eq!(MAX_CONFIG_SNAPSHOTS, ring_arr.len());
    assert_eq!("ring-24", ring_arr[0]["remark"]);
    assert_eq!("ring-5", ring_arr[19]["remark"]);
}

#[tokio::test]
async fn test_mask_snapshot_toml_and_list_with_includes_and_partial_fallback() {
    let with_includes = r#"[basic]
name = "pingap"
webhook_secret = "wh-include-secret"

[storages.shared_pool]
category = "config"
value = 'addrs = ["127.0.0.1:9001"]'

[upstreams.u_inc]
includes = ["shared_pool"]

[locations.l1]
upstream = "u_inc"
path = "/api"

[plugins.jwt_auth]
category = "jwt"
secret = "jwt-include-secret"
header = "Authorization"
"#;

    // 1. `mask_snapshot_toml` resolves `includes` when `to_pingap_config(false)`
    //    fails due to `addrs` coming from `[storages.shared_pool]`.
    let masked_inc = pingap_config::mask_snapshot_toml(with_includes);
    assert_eq!(false, masked_inc.is_empty());
    assert_eq!(true, masked_inc.contains("127.0.0.1:9001"), "{masked_inc}");
    assert_eq!(
        false,
        masked_inc.contains("wh-include-secret"),
        "{masked_inc}"
    );
    assert_eq!(
        false,
        masked_inc.contains("jwt-include-secret"),
        "{masked_inc}"
    );
    assert_eq!(true, masked_inc.contains("crc32:"), "{masked_inc}");

    // 2. Partial/broken snapshot where even `to_pingap_config(true)` fails
    //    falls back to table-level secret masking rather than returning "".
    let broken_with_secret = r#"[basic]
webhook_secret = "wh-broken-secret"

[upstreams.broken]
includes = ["missing_storage"]

[plugins.jwt_auth]
category = "jwt"
secret = "jwt-broken-secret"
"#;
    let masked_broken = pingap_config::mask_snapshot_toml(broken_with_secret);
    assert_eq!(false, masked_broken.is_empty());
    assert_eq!(
        false,
        masked_broken.contains("wh-broken-secret"),
        "{masked_broken}"
    );
    assert_eq!(
        false,
        masked_broken.contains("jwt-broken-secret"),
        "{masked_broken}"
    );
    assert_eq!(true, masked_broken.contains("crc32:"), "{masked_broken}");

    // 3. `list_config_snapshots(true)` & `GET /api/configs/snapshots` for read-only
    //    users return non-empty masked TOML for `includes` configs.
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    std::fs::write(&file, with_includes).unwrap();
    let b64 = pingap_util::base64_encode;
    let (admin, _) = new_admin_on(
        &file,
        &format!(
            "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]",
            b64("alice:pw-a"),
            b64("bob:pw-b"),
        ),
    );
    let rw_auth = signed("alice", "pw-a");
    let ro_auth = signed("bob", "pw-b");

    let create_body = r#"{"remark":"includes"}"#;
    let create_req = format!(
        "POST /api/configs/snapshots HTTP/1.1\r\nAuthorization: {rw_auth}\r\nContent-Length: {}\r\n\r\n{create_body}",
        create_body.len()
    );
    let (create_code, _) = answer(&admin, "127.0.0.1:3018", &create_req).await;
    assert_eq!(200, create_code);

    let ro_list = admin.list_config_snapshots(true).await;
    assert_eq!(1, ro_list.len());
    assert_eq!(false, ro_list[0].toml.is_empty());
    assert_eq!(false, ro_list[0].toml.contains("wh-include-secret"));
    assert_eq!(false, ro_list[0].toml.contains("jwt-include-secret"));
    assert_eq!(true, ro_list[0].toml.contains("crc32:"));

    let get_req = format!(
        "GET /api/configs/snapshots HTTP/1.1\r\nAuthorization: {ro_auth}\r\n\r\n"
    );
    let (get_code, get_body) = answer(&admin, "127.0.0.1:3018", &get_req).await;
    assert_eq!(200, get_code, "{get_body}");
    let resp: serde_json::Value = serde_json::from_str(&get_body).unwrap();
    let snap_toml = resp["snapshots"][0]["toml"].as_str().unwrap();
    assert_eq!(false, snap_toml.is_empty());
    assert_eq!(false, snap_toml.contains("wh-include-secret"));
    assert_eq!(false, snap_toml.contains("jwt-include-secret"));
    assert_eq!(true, snap_toml.contains("crc32:"));
}

#[tokio::test]
async fn test_entry_digest_if_match_and_conflict() {
    let dir = tempfile::TempDir::new().unwrap();
    let file = dir.path().join("pingap.toml");
    std::fs::write(&file, STORED).unwrap();
    let b64 = pingap_util::base64_encode;
    let (admin, _) = new_admin_on(
        &file,
        &format!(
            "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]",
            b64("alice:pw-a"),
            b64("bob:pw-b"),
        ),
    );
    let rw_auth = signed("alice", "pw-a");
    let ro_auth = signed("bob", "pw-b");

    let send = async |raw: &str| {
        let mut session = new_admin_session(raw).await;
        handle_request_admin(&admin, &mut session, &mut Ctx::default())
            .await
            .unwrap()
            .unwrap()
    };
    let header_of = |resp: &HttpResponse, key: &str| -> Option<String> {
        resp.headers.as_ref()?.iter().find_map(|(k, v)| {
            k.as_str()
                .eq_ignore_ascii_case(key)
                .then(|| v.to_str().unwrap().to_string())
        })
    };

    // 1. GET /api/configs returns digests; read-only computes digests over masked secrets.
    let rw_resp = send(&format!(
        "GET /api/configs HTTP/1.1\r\nAuthorization: {rw_auth}\r\n\r\n"
    ))
    .await;
    assert_eq!(200, rw_resp.status.as_u16());
    let rw_json: serde_json::Value =
        serde_json::from_slice(&rw_resp.body).unwrap();
    let l1_digest = rw_json["digests"]["locations"]["l1"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(64, l1_digest.len());

    // Single-entry GET returns ETag matching digests map.
    let entry_resp = send(&format!(
        "GET /api/configs/location/l1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\n\r\n"
    ))
    .await;
    assert_eq!(200, entry_resp.status.as_u16());
    assert_eq!(
        Some(format!("\"{l1_digest}\"")),
        header_of(&entry_resp, "etag")
    );

    let missing_resp = send(&format!(
        "GET /api/configs/location/missing HTTP/1.1\r\nAuthorization: {rw_auth}\r\n\r\n"
    ))
    .await;
    assert_eq!(404, missing_resp.status.as_u16());

    // Add a secret plugin so RO vs RW digest isolation is verified.
    let jwt_body = r#"{"category":"jwt","secret":"top-secret-value","header":"Authorization"}"#;
    let create_jwt = send(&format!(
        "POST /api/configs/plugin/jwt1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-None-Match: *\r\nContent-Length: {}\r\n\r\n{jwt_body}",
        jwt_body.len()
    ))
    .await;
    assert_eq!(204, create_jwt.status.as_u16());
    let rw_all: serde_json::Value = serde_json::from_slice(
        &send(&format!(
            "GET /api/configs HTTP/1.1\r\nAuthorization: {rw_auth}\r\n\r\n"
        ))
        .await
        .body,
    )
    .unwrap();
    let ro_all: serde_json::Value = serde_json::from_slice(
        &send(&format!(
            "GET /api/configs HTTP/1.1\r\nAuthorization: {ro_auth}\r\n\r\n"
        ))
        .await
        .body,
    )
    .unwrap();
    assert_ne!(
        rw_all["digests"]["plugins"]["jwt1"],
        ro_all["digests"]["plugins"]["jwt1"]
    );

    // 2. Editing an unrelated upstream must NOT invalidate location l1's digest.
    let u1_body = r#"{"addrs":["127.0.0.1:5009"]}"#;
    let u1_resp = send(&format!(
        "POST /api/configs/upstream/u1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nContent-Length: {}\r\n\r\n{u1_body}",
        u1_body.len()
    ))
    .await;
    assert_eq!(204, u1_resp.status.as_u16());

    // Conditional write to l1 with original l1_digest still succeeds and returns updated ETag.
    let l1_v2 = r#"{"upstream":"u1","path":"/v2"}"#;
    let l1_ok = send(&format!(
        "POST /api/configs/location/l1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: W/\"{l1_digest}\"\r\nContent-Length: {}\r\n\r\n{l1_v2}",
        l1_v2.len()
    ))
    .await;
    assert_eq!(204, l1_ok.status.as_u16());
    let l1_digest_v2 = header_of(&l1_ok, "etag")
        .unwrap()
        .trim_matches('"')
        .to_string();
    assert_ne!(l1_digest, l1_digest_v2);

    // 3. Stale If-Match returns 409 Conflict with structured payload (including ?dry_run=1).
    let l1_v3 = r#"{"upstream":"u1","path":"/v3"}"#;
    for path in [
        "/api/configs/location/l1",
        "/api/configs/location/l1?dry_run=1",
    ] {
        let conflict = send(&format!(
            "POST {path} HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: \"{l1_digest}\"\r\nContent-Length: {}\r\n\r\n{l1_v3}",
            l1_v3.len()
        ))
        .await;
        assert_eq!(409, conflict.status.as_u16(), "{path}");
        let body: serde_json::Value =
            serde_json::from_slice(&conflict.body).unwrap();
        assert_eq!("conflict", body["code"]);
        assert_eq!("location", body["category"]);
        assert_eq!("l1", body["name"]);
        assert_eq!(l1_digest_v2, body["current_digest"]);
        assert_eq!("/v2", body["current_config"]["path"]);
    }

    // 4. Create-only If-None-Match: * fails on existing l1 and succeeds on new l2.
    let dup = send(&format!(
        "POST /api/configs/location/l1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-None-Match: *\r\nContent-Length: {}\r\n\r\n{l1_v3}",
        l1_v3.len()
    ))
    .await;
    assert_eq!(409, dup.status.as_u16());

    let l2_body = r#"{"upstream":"u1","path":"/l2"}"#;
    let create_l2 = send(&format!(
        "POST /api/configs/location/l2 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-None-Match: *\r\nContent-Length: {}\r\n\r\n{l2_body}",
        l2_body.len()
    ))
    .await;
    assert_eq!(204, create_l2.status.as_u16());
    let l2_digest = header_of(&create_l2, "etag").unwrap();

    // 5. Conditional DELETE rejects stale ETag and accepts current ETag.
    let stale_del = send(&format!(
        "DELETE /api/configs/location/l2 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: \"{l1_digest}\"\r\n\r\n"
    ))
    .await;
    assert_eq!(409, stale_del.status.as_u16());

    let ok_del = send(&format!(
        "DELETE /api/configs/location/l2 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: {l2_digest}\r\n\r\n"
    ))
    .await;
    assert_eq!(204, ok_del.status.as_u16());

    // 6. Writing without If-Match remains unconditional (backward compatible).
    let uncond = send(&format!(
        "POST /api/configs/location/l1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nContent-Length: {}\r\n\r\n{l1_v3}",
        l1_v3.len()
    ))
    .await;
    assert_eq!(204, uncond.status.as_u16());
}

#[tokio::test]
async fn test_entry_digest_absent_basic_dry_run_delete_and_bad_headers() {
    let dir = tempfile::TempDir::new().unwrap();
    let file = dir.path().join("pingap.toml");
    std::fs::write(&file, STORED).unwrap();
    let b64 = pingap_util::base64_encode;
    let (admin, _) = new_admin_on(
        &file,
        &format!("authorizations = [\"{}\"]", b64("alice:pw-a"),),
    );
    let rw_auth = signed("alice", "pw-a");

    let send_raw = async |raw: &str| {
        let mut session = new_admin_session(raw).await;
        handle_request_admin(&admin, &mut session, &mut Ctx::default()).await
    };
    let send = async |raw: &str| send_raw(raw).await.unwrap().unwrap();
    let header_of = |resp: &HttpResponse, key: &str| -> Option<String> {
        resp.headers.as_ref()?.iter().find_map(|(k, v)| {
            k.as_str()
                .eq_ignore_ascii_case(key)
                .then(|| v.to_str().unwrap().to_string())
        })
    };

    // 1. `If-Match: *` and stale `If-Match` against an absent entry return 409
    //    with `current_digest: null` and NO `ETag` header.
    let body = r#"{"addrs":["127.0.0.1:5009"]}"#;
    for if_match in ["*", "\"deadbeef\""] {
        let post_absent = send(&format!(
            "POST /api/configs/upstream/absent_up HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: {if_match}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ))
        .await;
        assert_eq!(409, post_absent.status.as_u16(), "{if_match}");
        assert_eq!(None, header_of(&post_absent, "etag"));
        let json: serde_json::Value =
            serde_json::from_slice(&post_absent.body).unwrap();
        assert_eq!("conflict", json["code"]);
        assert_eq!(serde_json::Value::Null, json["current_digest"]);
        assert_eq!(serde_json::Value::Null, json["current_config"]);

        let del_absent = send(&format!(
            "DELETE /api/configs/upstream/absent_up HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: {if_match}\r\n\r\n"
        ))
        .await;
        assert_eq!(409, del_absent.status.as_u16(), "{if_match}");
        assert_eq!(None, header_of(&del_absent, "etag"));
        let json: serde_json::Value =
            serde_json::from_slice(&del_absent.body).unwrap();
        assert_eq!("conflict", json["code"]);
        assert_eq!(serde_json::Value::Null, json["current_digest"]);
    }

    // 2. `DELETE ...?dry_run=1` with stale `If-Match` returns 409 without deleting.
    let l1_get = send(&format!(
        "GET /api/configs/location/l1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\n\r\n"
    ))
    .await;
    assert_eq!(200, l1_get.status.as_u16());
    let l1_digest = header_of(&l1_get, "etag")
        .unwrap()
        .trim_matches('"')
        .to_string();

    let del_dry_conflict = send(&format!(
        "DELETE /api/configs/location/l1?dry_run=1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: \"wrongdigest\"\r\n\r\n"
    ))
    .await;
    assert_eq!(409, del_dry_conflict.status.as_u16());
    let conflict_json: serde_json::Value =
        serde_json::from_slice(&del_dry_conflict.body).unwrap();
    assert_eq!("conflict", conflict_json["code"]);
    assert_eq!(l1_digest, conflict_json["current_digest"]);

    let l1_still_here = send(&format!(
        "GET /api/configs/location/l1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\n\r\n"
    ))
    .await;
    assert_eq!(200, l1_still_here.status.as_u16());

    // 3. `Category::Basic` CAS across GET / POST / DELETE.
    let basic_get = send(&format!(
        "GET /api/configs/basic/basic HTTP/1.1\r\nAuthorization: {rw_auth}\r\n\r\n"
    ))
    .await;
    assert_eq!(200, basic_get.status.as_u16());
    let basic_etag_v1 = header_of(&basic_get, "etag").unwrap();
    let basic_digest_v1 = basic_etag_v1.trim_matches('"').to_string();

    let basic_body = r#"{"log_level":"debug","threads":2}"#;
    let basic_stale = send(&format!(
        "POST /api/configs/basic/basic HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: \"stale\"\r\nContent-Length: {}\r\n\r\n{basic_body}",
        basic_body.len()
    ))
    .await;
    assert_eq!(409, basic_stale.status.as_u16());
    let basic_stale_json: serde_json::Value =
        serde_json::from_slice(&basic_stale.body).unwrap();
    assert_eq!("basic", basic_stale_json["category"]);
    assert_eq!(basic_digest_v1, basic_stale_json["current_digest"]);

    let basic_ok = send(&format!(
        "POST /api/configs/basic/basic HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: W/{basic_etag_v1}\r\nContent-Length: {}\r\n\r\n{basic_body}",
        basic_body.len()
    ))
    .await;
    assert_eq!(204, basic_ok.status.as_u16());
    let basic_etag_v2 = header_of(&basic_ok, "etag").unwrap();
    assert_ne!(basic_etag_v1, basic_etag_v2);

    let basic_del_stale = send(&format!(
        "DELETE /api/configs/basic/basic HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: {basic_etag_v1}\r\n\r\n"
    ))
    .await;
    assert_eq!(409, basic_del_stale.status.as_u16());

    let basic_del_ok = send(&format!(
        "DELETE /api/configs/basic/basic HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: {basic_etag_v2}\r\n\r\n"
    ))
    .await;
    assert_eq!(204, basic_del_ok.status.as_u16());

    // Once `[basic]` is deleted, `If-Match: *` on Category::Basic sees raw_present = false -> 409.
    let basic_del_again = send(&format!(
        "DELETE /api/configs/basic/basic HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: *\r\n\r\n"
    ))
    .await;
    assert_eq!(409, basic_del_again.status.as_u16());

    // 4. Simultaneous If-Match + If-None-Match and malformed quotes return 400.
    let both_resp = send(&format!(
        "POST /api/configs/location/l1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: {l1_digest}\r\nIf-None-Match: *\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    ))
    .await;
    assert_eq!(400, both_resp.status.as_u16());
    assert!(
        String::from_utf8_lossy(&both_resp.body)
            .contains("cannot specify both If-Match and If-None-Match")
    );

    for bad_header in ["If-Match: \"unclosed", "If-Match: \"\""] {
        let post_resp = send(&format!(
            "POST /api/configs/location/l1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\n{bad_header}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ))
        .await;
        assert_eq!(400, post_resp.status.as_u16(), "POST {bad_header}");

        let del_resp = send(&format!(
            "DELETE /api/configs/location/l1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\n{bad_header}\r\n\r\n"
        ))
        .await;
        assert_eq!(400, del_resp.status.as_u16(), "DELETE {bad_header}");
    }
}

#[tokio::test]
async fn test_persistent_file_snapshots_and_day2_cache_purge_and_upstreams_status()
 {
    let _cache_lock = CACHE_PURGE_TEST_LOCK.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    std::fs::write(
        &file,
        r#"[basic]
name = "pingap"
webhook_secret = "wh-persist-secret"

[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[locations.l1]
upstream = "u1"
path = "/api"

[plugins.jwt_auth]
category = "jwt"
secret = "jwt-persist-secret"
header = "Authorization"
"#,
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

    // 1. Create snapshot on first AdminServe instance and verify it persists on a new AdminServe instance.
    let (admin1, _mgr1) = new_admin_on(&file, &auth_conf);
    async fn req_on(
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
            String::from_utf8_lossy(&resp.body).to_string(),
        )
    }

    let (create_code, create_body) = req_on(
        &admin1,
        "POST",
        "/api/configs/snapshots",
        &rw_auth,
        r#"{"remark":"before-restart"}"#,
    )
    .await;
    assert_eq!(200, create_code, "{create_body}");
    drop(admin1);

    // New AdminServe instance picks up persisted snapshots from disk and masks secrets for RO.
    let (admin2, _mgr2) = new_admin_on(&file, &auth_conf);
    let (ro_code, ro_body) =
        req_on(&admin2, "GET", "/api/configs/snapshots", &ro_auth, "").await;
    assert_eq!(200, ro_code, "{ro_body}");
    let ro_json: serde_json::Value = serde_json::from_str(&ro_body).unwrap();
    let ro_snaps = ro_json["snapshots"].as_array().unwrap();
    assert_eq!(1, ro_snaps.len());
    assert_eq!("before-restart", ro_snaps[0]["remark"]);
    let ro_toml = ro_snaps[0]["toml"].as_str().unwrap();
    assert_eq!(false, ro_toml.contains("jwt-persist-secret"));
    assert_eq!(false, ro_toml.contains("wh-persist-secret"));
    assert_eq!(true, ro_toml.contains("crc32:"));

    // 2. GET /api/upstreams/status returns live upstream & backend stats.
    {
        let rt = admin2.runtime().unwrap();
        let up_conf = pingap_config::UpstreamConf {
            addrs: vec!["127.0.0.1:5000".to_string()],
            ..Default::default()
        };
        rt.upstream_store()
            .try_init(
                &std::collections::HashMap::from([(
                    "status_test_up".to_string(),
                    up_conf,
                )]),
                None,
            )
            .unwrap();
        let (up_code, up_body) =
            req_on(&admin2, "GET", "/api/upstreams/status", &ro_auth, "").await;
        assert_eq!(200, up_code, "{up_body}");
        let up_json: serde_json::Value =
            serde_json::from_str(&up_body).unwrap();
        let entry = up_json["upstreams"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["name"] == "status_test_up")
            .unwrap();
        assert_eq!(1, entry["total"]);
        assert_eq!(1, entry["healthy"]);
        let backend = &entry["backends"][0];
        assert_eq!("127.0.0.1:5000", backend["addr"]);
        assert_eq!(true, backend["healthy"]);
        assert_eq!("closed", backend["circuit_state"]);
        assert_eq!(0, backend["total_requests"]);
    }

    // 3. POST /api/cache/purge enforces write auth, purges URL & tag & namespace, and broadcasts cluster purge.
    let (ro_purge_code, _) = req_on(
        &admin2,
        "POST",
        "/api/cache/purge",
        &ro_auth,
        r#"{"url":"https://purge.example/a"}"#,
    )
    .await;
    assert_eq!(403, ro_purge_code);

    let (bad_purge_code, _) =
        req_on(&admin2, "POST", "/api/cache/purge", &rw_auth, "{}").await;
    assert_eq!(400, bad_purge_code);

    let cache_dir = tempfile::tempdir().unwrap();
    let dir_str = cache_dir.path().to_string_lossy().to_string();
    let cache = pingap_cache::new_cache_backend(&dir_str).unwrap();

    use bytes::Bytes;
    use http::header;
    use pingora::cache::CacheMeta;
    use pingora::cache::key::CacheHashKey;
    use pingora::http::{RequestHeader, ResponseHeader};
    let put_tagged = |url_path: &str, ns: &str, tag: &str| {
        let mut req_hdr =
            RequestHeader::build("GET", url_path.as_bytes(), None).unwrap();
        let _ = req_hdr.insert_header(header::HOST, "purge.example");
        let ctx = Ctx {
            cache: Some(Box::new(pingap_core::CacheInfo {
                namespace: (!ns.is_empty()).then(|| ns.to_string()),
                ..Default::default()
            })),
            ..Default::default()
        };
        let k = pingap_core::get_cache_key(&ctx, "GET", &req_hdr);
        let mut resp = ResponseHeader::build(200, None).unwrap();
        let _ = resp.insert_header("cache-tag", tag);
        let meta = CacheMeta::new(
            std::time::SystemTime::now() + Duration::from_secs(60),
            std::time::SystemTime::now(),
            0,
            0,
            resp,
        );
        let internal = meta.serialize().unwrap();
        let obj = pingap_cache::CacheObject {
            meta: (Bytes::from(internal.0), Bytes::from(internal.1)),
            body: Bytes::from_static(b"cached-body"),
        };
        (k, obj)
    };

    let (k_url, obj_url) = put_tagged("/item?v=1", "", "t0");
    cache
        .cache
        .put(&k_url.combined(), b"", obj_url)
        .await
        .unwrap();
    let (k_tag, obj_tag) = put_tagged("/tagged", "ns1", "posts");
    cache
        .cache
        .put(&k_tag.combined(), b"ns1", obj_tag)
        .await
        .unwrap();
    let (k_ns, obj_ns) = put_tagged("/in-ns", "ns1", "other");
    cache
        .cache
        .put(&k_ns.combined(), b"ns1", obj_ns)
        .await
        .unwrap();

    struct BroadcasterRecorder(
        parking_lot::Mutex<Vec<pingap_cache::CachePurgeEvent>>,
    );
    impl pingap_cache::CachePurgeBroadcaster for BroadcasterRecorder {
        fn broadcast(&self, event: pingap_cache::CachePurgeEvent) {
            self.0.lock().push(event);
        }
    }
    struct RestoreBroadcaster;
    impl Drop for RestoreBroadcaster {
        fn drop(&mut self) {
            pingap_cache::set_purge_broadcaster(None);
        }
    }
    let recorder =
        Arc::new(BroadcasterRecorder(parking_lot::Mutex::new(Vec::new())));
    pingap_cache::set_purge_broadcaster(Some(recorder.clone()));
    let _restore = RestoreBroadcaster;

    let (u_code, u_body) = req_on(
        &admin2,
        "POST",
        "/api/cache/purge",
        &rw_auth,
        &serde_json::json!({
            "directory": dir_str,
            "url": "https://purge.example/item?v=1"
        })
        .to_string(),
    )
    .await;
    assert_eq!(200, u_code, "{u_body}");
    let u_json: serde_json::Value = serde_json::from_str(&u_body).unwrap();
    assert!(u_json["removed"].as_u64().unwrap() >= 1);
    assert_eq!(
        true,
        cache
            .cache
            .get(&k_url.combined(), b"")
            .await
            .unwrap()
            .is_none()
    );

    let (t_code, t_body) = req_on(
        &admin2,
        "POST",
        "/api/cache/purge",
        &rw_auth,
        &serde_json::json!({
            "directory": dir_str,
            "namespace": "ns1",
            "tag": "posts"
        })
        .to_string(),
    )
    .await;
    assert_eq!(200, t_code, "{t_body}");
    let t_json: serde_json::Value = serde_json::from_str(&t_body).unwrap();
    assert_eq!(1, t_json["removed"]);
    assert_eq!(
        true,
        cache
            .cache
            .get(&k_tag.combined(), b"ns1")
            .await
            .unwrap()
            .is_none()
    );

    let (n_code, n_body) = req_on(
        &admin2,
        "POST",
        "/api/cache/purge",
        &rw_auth,
        &serde_json::json!({
            "directory": dir_str,
            "namespace": "ns1"
        })
        .to_string(),
    )
    .await;
    assert_eq!(200, n_code, "{n_body}");
    let n_json: serde_json::Value = serde_json::from_str(&n_body).unwrap();
    assert_eq!(1, n_json["removed"]);
    assert_eq!(
        true,
        cache
            .cache
            .get(&k_ns.combined(), b"ns1")
            .await
            .unwrap()
            .is_none()
    );

    assert_eq!(3, recorder.0.lock().len());
    pingap_cache::set_purge_broadcaster(None);
}

#[tokio::test]
async fn test_memory_config_manager_snapshots_fallback_and_restore() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("init.toml");
    std::fs::write(&file, "").unwrap();

    let b64 = pingap_util::base64_encode;
    let auth_body = format!(
        "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]",
        b64("alice:pw-a"),
        b64("bob:pw-b"),
    );
    let auth_conf = format!("category = \"admin\"\n{auth_body}");
    let rw_auth = signed("alice", "pw-a");
    let ro_auth = signed("bob", "pw-b");

    async fn req_on(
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
            String::from_utf8_lossy(&resp.body).to_string(),
        )
    }

    // 1. Empty memory config manager refuses snapshot creation with 400.
    let empty_admin = new_admin_with_manager(
        Arc::new(pingap_config::new_memory_config_manager("", None)),
        &auth_body,
    );
    let (empty_code, _) = req_on(
        &empty_admin,
        "POST",
        "/api/configs/snapshots",
        &rw_auth,
        r#"{"remark":"empty"}"#,
    )
    .await;
    assert_eq!(400, empty_code);

    // 2. Populated memory config manager supports manual snapshot, dedup_auto,
    //    20-entry cap, RO masking, and restore.
    let initial = r#"[basic]
name = "mem-pingap"
webhook_secret = "wh-mem-secret"

[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[locations.l1]
upstream = "u1"
path = "/api"

[plugins.jwt_auth]
category = "jwt"
secret = "jwt-mem-secret"
header = "Authorization"
"#;
    let mem_mgr =
        Arc::new(pingap_config::new_memory_config_manager(initial, None));
    let mem_admin = try_admin_from_conf(
        mem_mgr.clone(),
        &toml::from_str::<PluginConf>(&auth_conf).unwrap(),
    )
    .unwrap();

    let (c_code, c_body) = req_on(
        &mem_admin,
        "POST",
        "/api/configs/snapshots",
        &rw_auth,
        r#"{"remark":"baseline"}"#,
    )
    .await;
    assert_eq!(200, c_code, "{c_body}");
    let base_snap: serde_json::Value = serde_json::from_str(&c_body).unwrap();
    let base_toml = base_snap["toml"].as_str().unwrap().to_string();

    // Auto-snapshot deduplication coalesces identical stored hashes, while
    // creating `l2` followed by two identical updates records `before_update`
    // for baseline (H0) and `before_update` for `l2` (H1) once each.
    let (l2_a, l2_a_body) = req_on(
        &mem_admin,
        "POST",
        "/api/configs/location/l2",
        &rw_auth,
        r#"{"upstream":"u1","path":"/v2a"}"#,
    )
    .await;
    assert_eq!(204, l2_a, "{l2_a_body}");
    let (l2_b, l2_b_body) = req_on(
        &mem_admin,
        "POST",
        "/api/configs/location/l2",
        &rw_auth,
        r#"{"upstream":"u1","path":"/v2b"}"#,
    )
    .await;
    assert_eq!(204, l2_b, "{l2_b_body}");
    let (l2_c, l2_c_body) = req_on(
        &mem_admin,
        "POST",
        "/api/configs/location/l2",
        &rw_auth,
        r#"{"upstream":"u1","path":"/v2b"}"#,
    )
    .await;
    assert_eq!(204, l2_c, "{l2_c_body}");
    // Repeating the identical save sees `front.source != "manual"` with the
    // same pre-mutation hash (`l2` `/v2b`), so `dedup_auto` skips a 4th auto entry.
    let (l2_d, l2_d_body) = req_on(
        &mem_admin,
        "POST",
        "/api/configs/location/l2",
        &rw_auth,
        r#"{"upstream":"u1","path":"/v2b"}"#,
    )
    .await;
    assert_eq!(204, l2_d, "{l2_d_body}");
    assert_eq!(
        true,
        mem_mgr
            .load_all()
            .await
            .unwrap()
            .locations
            .as_ref()
            .is_some_and(|m| m.contains_key("l2"))
    );

    let (_, list_body) =
        req_on(&mem_admin, "GET", "/api/configs/snapshots", &ro_auth, "").await;
    let list_json: serde_json::Value =
        serde_json::from_str(&list_body).unwrap();
    let snaps = list_json["snapshots"].as_array().unwrap();
    assert_eq!(4, snaps.len(), "{list_body}");
    assert_eq!("before_update", snaps[0]["source"]);
    assert_eq!("before_update", snaps[1]["source"]);
    assert_eq!("before_update", snaps[2]["source"]);
    assert_eq!("manual", snaps[3]["source"]);
    let ro_toml = snaps[3]["toml"].as_str().unwrap();
    assert_eq!(false, ro_toml.contains("jwt-mem-secret"));
    assert_eq!(false, ro_toml.contains("wh-mem-secret"));
    assert_eq!(true, ro_toml.contains("crc32:"));

    // Restore via POST /api/configs/import removes `l2` and brings back baseline config.
    let (rest_code, rest_body) = req_on(
        &mem_admin,
        "POST",
        "/api/configs/import",
        &rw_auth,
        &base_toml,
    )
    .await;
    assert_eq!(204, rest_code, "{rest_body}");
    assert_eq!(
        false,
        mem_mgr
            .load_all()
            .await
            .unwrap()
            .locations
            .as_ref()
            .is_some_and(|m| m.contains_key("l2"))
    );

    // Ring buffer caps memory snapshots at MAX_CONFIG_SNAPSHOTS (20).
    for idx in 0..25 {
        let (code, _) = req_on(
            &mem_admin,
            "POST",
            "/api/configs/snapshots",
            &rw_auth,
            &format!(r#"{{"remark":"mem-{idx}"}}"#),
        )
        .await;
        assert_eq!(200, code);
    }
    let (_, cap_body) =
        req_on(&mem_admin, "GET", "/api/configs/snapshots", &rw_auth, "").await;
    let cap_json: serde_json::Value = serde_json::from_str(&cap_body).unwrap();
    let cap_arr = cap_json["snapshots"].as_array().unwrap();
    assert_eq!(MAX_CONFIG_SNAPSHOTS, cap_arr.len());
    assert_eq!("mem-24", cap_arr[0]["remark"]);
    assert_eq!("mem-5", cap_arr[19]["remark"]);

    // 3. When persistent `save_snapshot` fails, snapshot falls back to in-memory
    //    CONFIG_SNAPSHOTS and merges into `GET /api/configs/snapshots`.
    let fb_dir = tempfile::tempdir().unwrap();
    let fb_file = fb_dir.path().join("fb.toml");
    std::fs::write(&fb_file, initial).unwrap();
    std::fs::write(fb_dir.path().join(".snapshots"), b"not-a-dir").unwrap();
    let (fb_admin, _fb_mgr) = new_admin_on(&fb_file, &auth_body);
    let (fb_post, fb_post_body) = req_on(
        &fb_admin,
        "POST",
        "/api/configs/snapshots",
        &rw_auth,
        r#"{"remark":"fallback-mem"}"#,
    )
    .await;
    assert_eq!(200, fb_post, "{fb_post_body}");
    let (_, fb_list) =
        req_on(&fb_admin, "GET", "/api/configs/snapshots", &rw_auth, "").await;
    let fb_json: serde_json::Value = serde_json::from_str(&fb_list).unwrap();
    assert_eq!("fallback-mem", fb_json["snapshots"][0]["remark"]);
}
