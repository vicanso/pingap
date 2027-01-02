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

use super::super::ADMIN_SERVER_PLUGIN;
use super::*;
use pingap_config::{
    Category, EntryCondition, PingapTomlConfig, entry_digest_from_toml,
    mask_pingap_config, new_file_config_manager,
};
use pretty_assertions::assert_eq;
use serde_json::json;

fn setup_manager_with_toml(
    toml_body: &str,
    separation: bool,
) -> (tempfile::TempDir, Arc<ConfigManager>) {
    let dir = tempfile::tempdir().unwrap();
    let url = if separation {
        let root = dir.path().join("conf");
        std::fs::create_dir_all(&root).unwrap();
        let mgr = new_file_config_manager(&format!(
            "{}?separation=true&enable_history=true",
            root.display()
        ))
        .unwrap();
        let parsed = PingapTomlConfig::from_toml(toml_body).unwrap();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current()
                .block_on(mgr.save_all(&parsed))
                .unwrap();
        });
        return (dir, Arc::new(mgr));
    } else {
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, toml_body).unwrap();
        file.to_string_lossy().to_string()
    };
    (dir, Arc::new(new_file_config_manager(&url).unwrap()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_incremental_repair_dry_run_parity_vs_import_validate_stored() {
    let broken_toml = r#"
[upstreams.ok]
addrs = ["127.0.0.1:9001"]

[locations.broken]
path = "/broken"
upstream = "missing_upstream"
"#;
    let (_dir, manager) = setup_manager_with_toml(broken_toml, false);
    let rest = ConfigMutator::rest(&manager);

    // Incremental single-entry dry_run uses check_change: allows repairing/updating items even while stored has another error.
    let dry_upsert = rest
        .upsert_entry(
            "upstream",
            "added",
            &serde_json::to_vec(&json!({ "addrs": ["127.0.0.1:9002"] }))
                .unwrap(),
            None,
            true,
        )
        .await
        .unwrap();
    assert!(matches!(dry_upsert, UpsertOutcome::Preview(d) if d.valid));

    let dry_del = rest
        .delete_entry("location", "broken", None, true)
        .await
        .unwrap();
    assert!(matches!(dry_del, DeleteOutcome::Preview(d) if d.valid));

    // Applying the repair live succeeds and fixes the config.
    let live_del = rest
        .delete_entry("location", "broken", None, false)
        .await
        .unwrap();
    assert!(matches!(live_del, DeleteOutcome::Committed));

    // Full import/diff dry_run uses validate_stored: rejects an invalid candidate even on empty/broken candidates.
    let bad_import = rest
        .import_document(broken_toml.as_bytes(), None, None, true)
        .await
        .unwrap_err();
    assert_eq!(StatusCode::BAD_REQUEST, bad_import.status_code());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_uniform_checksum_unmasking_null_strip_and_rejection() {
    let initial = r#"
[basic]
name = "gw"
webhook_secret = "wh-secret-xyz"

[upstreams.api]
addrs = ["127.0.0.1:9001"]
health_check = "http://user:hc-pass@127.0.0.1:9001/ping"

[plugins.jwt_auth]
category = "jwt"
secret = "jwt-secret-123"
header = "Authorization"

[storages.frag]
category = "config"
value = "read_timeout = \"5s\"\nsecret = \"frag-secret-abc\"\n"
secret = "aes-key-999"
"#;
    let (_dir, manager) = setup_manager_with_toml(initial, false);
    let stored_cfg = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    let masked_cfg = mask_pingap_config(&stored_cfg);
    let masked_toml = PingapTomlConfig::from_pingap_config(&masked_cfg)
        .unwrap()
        .to_toml()
        .unwrap();

    let rest = ConfigMutator::rest(&manager);
    let mcp = ConfigMutator::mcp(&manager);

    // 1. Single-entry MCP & REST upsert unmasks unchanged crc32: secrets and strips JSON nulls.
    let masked_jwt = masked_cfg.plugins["jwt_auth"]["secret"].as_str().unwrap();
    assert!(masked_jwt.starts_with("crc32:"));
    let res = mcp
        .upsert_entry(
            "plugin",
            "jwt_auth",
            &serde_json::to_vec(&json!({
                "category": "jwt",
                "secret": masked_jwt,
                "header": "X-JWT",
                "remark": null
            }))
            .unwrap(),
            None,
            false,
        )
        .await
        .unwrap();
    assert!(matches!(res, UpsertOutcome::Committed { .. }));

    let masked_frag_val = &masked_cfg.storages["frag"].value;
    let masked_frag_sec =
        masked_cfg.storages["frag"].secret.as_deref().unwrap();
    rest.upsert_entry(
        "storage",
        "frag",
        &serde_json::to_vec(&json!({
            "category": "config",
            "value": masked_frag_val,
            "secret": masked_frag_sec
        }))
        .unwrap(),
        None,
        false,
    )
    .await
    .unwrap();

    let loaded_after = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    assert_eq!(
        "jwt-secret-123",
        loaded_after.plugins["jwt_auth"]["secret"].as_str().unwrap()
    );
    assert_eq!(
        "X-JWT",
        loaded_after.plugins["jwt_auth"]["header"].as_str().unwrap()
    );
    assert!(loaded_after.plugins["jwt_auth"].get("remark").is_none());
    assert_eq!(
        Some("aes-key-999"),
        loaded_after.storages["frag"].secret.as_deref()
    );
    assert!(
        loaded_after.storages["frag"]
            .value
            .contains("frag-secret-abc")
    );

    // 2. Full import with masked values unmasks unchanged secrets cleanly.
    let edited_masked_toml = masked_toml.replace("gw", "gw-v2");
    let imp = rest
        .import_document(edited_masked_toml.as_bytes(), None, None, false)
        .await
        .unwrap();
    assert!(matches!(imp, ImportOutcome::Committed));
    let after_import = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    assert_eq!(Some("gw-v2"), after_import.basic.name.as_deref());
    assert_eq!(
        Some("wh-secret-xyz"),
        after_import.basic.webhook_secret.as_deref()
    );
    assert_eq!(
        Some("http://user:hc-pass@127.0.0.1:9001/ping"),
        after_import.upstreams["api"].health_check.as_deref()
    );

    // 3. Unmatched crc32:<hex> in sensitive fields rejects with 400 naming field path across paths.
    let err_single = rest
        .upsert_entry(
            "plugin",
            "jwt_auth",
            &serde_json::to_vec(&json!({
                "category": "jwt",
                "secret": "crc32:DEADBEEF",
                "header": "Authorization"
            }))
            .unwrap(),
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::BAD_REQUEST, err_single.status_code());
    assert!(err_single.message().contains("plugins.jwt_auth.secret"));

    let err_batch = rest
        .apply_batch(
            &serde_json::to_vec(&json!({
                "upserts": [{
                    "category": "upstream",
                    "name": "api",
                    "config": {
                        "addrs": ["127.0.0.1:9001"],
                        "health_check": "http://u:crc32:BAD123@127.0.0.1:9001/ping"
                    }
                }]
            }))
            .unwrap(),
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::BAD_REQUEST, err_batch.status_code());
    assert!(err_batch.message().contains("upstreams.api.health_check"));

    let bad_import = initial.replace("wh-secret-xyz", "crc32:CAFE0001");
    let err_import = rest
        .import_document(bad_import.as_bytes(), None, None, false)
        .await
        .unwrap_err();
    assert_eq!(StatusCode::BAD_REQUEST, err_import.status_code());
    assert!(err_import.message().contains("basic.webhook_secret"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_unified_admin_plugin_policy_boundaries() {
    let initial = r#"
[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[locations.l1]
path = "/"
upstream = "u1"

[plugins.custom_adm]
category = "admin"
path = "/admin"

[plugins.col-compression]
category = "admin"
path = "/col-adm"
"#;
    let (_dir, manager) = setup_manager_with_toml(initial, false);
    let rest = ConfigMutator::rest(&manager);
    let mcp = ConfigMutator::mcp(&manager);

    // 1. Built-in ADMIN_SERVER_PLUGIN ("pingap:admin") forbidden everywhere.
    let rest_builtin = rest
        .upsert_entry(
            "plugin",
            ADMIN_SERVER_PLUGIN,
            &serde_json::to_vec(&json!({ "category": "admin", "path": "/x" }))
                .unwrap(),
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::FORBIDDEN, rest_builtin.status_code());

    let with_builtin = format!(
        "{initial}\n[plugins.\"{ADMIN_SERVER_PLUGIN}\"]\ncategory = \"admin\"\npath = \"/x\"\n"
    );
    let imp_builtin = rest
        .import_document(with_builtin.as_bytes(), None, None, false)
        .await
        .unwrap_err();
    assert_eq!(StatusCode::FORBIDDEN, imp_builtin.status_code());

    let raw_builtin = PingapTomlConfig::from_toml(&with_builtin).unwrap();
    let res_builtin = ConfigMutator::restore_raw_document(
        &manager,
        raw_builtin,
        false,
        |_, _, _| (),
        || async { Ok(()) },
    )
    .await
    .unwrap_err();
    assert_eq!(StatusCode::FORBIDDEN, res_builtin.status_code());

    // 2. REST single-entry & import allow custom `admin`-category plugins.
    let ok_custom = rest
        .upsert_entry(
            "plugin",
            "custom_adm_2",
            &serde_json::to_vec(
                &json!({ "category": "admin", "path": "/adm2" }),
            )
            .unwrap(),
            None,
            false,
        )
        .await
        .unwrap();
    assert!(matches!(ok_custom, UpsertOutcome::Committed { .. }));
    rest.delete_entry("plugin", "custom_adm_2", None, false)
        .await
        .unwrap();

    // 3. REST batch / quick-site / apply-plugin-preset forbid admin plugins (403).
    let err_batch = rest
        .apply_batch(
            &serde_json::to_vec(&json!({
                "upserts": [{
                    "category": "plugin",
                    "name": "bad_adm",
                    "config": { "category": "admin", "path": "/b" }
                }]
            }))
            .unwrap(),
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::FORBIDDEN, err_batch.status_code());

    let err_qs = rest
        .create_quick_site(
            &serde_json::to_vec(&json!({
                "name": "col",
                "upstreams": ["127.0.0.1:6000"],
                "enable_compression": true
            }))
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::FORBIDDEN, err_qs.status_code());

    let err_preset_create = rest
        .apply_plugin_preset(
            &serde_json::to_vec(&json!({
                "plugins": [{
                    "name": "bad_adm",
                    "config": { "category": "admin", "path": "/b" }
                }],
                "locations": ["l1"]
            }))
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::FORBIDDEN, err_preset_create.status_code());

    let err_preset_target = rest
        .apply_plugin_preset(
            &serde_json::to_vec(&json!({
                "plugin_names": ["custom_adm"],
                "locations": ["l1"]
            }))
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::FORBIDDEN, err_preset_target.status_code());

    // 4. MCP forbids custom admin plugins across upsert/delete as well.
    let err_mcp = mcp
        .delete_entry("plugin", "custom_adm", None, false)
        .await
        .unwrap_err();
    assert_eq!(StatusCode::FORBIDDEN, err_mcp.status_code());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_multi_by_item_mutator_does_not_rewrite_untouched_history() {
    let initial = r#"
[basic]
name = "item-gw"

[upstreams.keep_up]
addrs = ["127.0.0.1:9001"]

[upstreams.edit_up]
addrs = ["127.0.0.1:9002"]
"#;
    let (_dir, manager) = setup_manager_with_toml(initial, true);
    let rest = ConfigMutator::rest(&manager);
    rest.upsert_entry(
        "upstream",
        "edit_up",
        &serde_json::to_vec(&json!({ "addrs": ["127.0.0.1:9022"] })).unwrap(),
        None,
        false,
    )
    .await
    .unwrap();

    assert_eq!(
        0,
        manager
            .history(Category::Upstream, "keep_up")
            .await
            .unwrap()
            .unwrap_or_default()
            .len()
    );
    assert_eq!(
        1,
        manager
            .history(Category::Upstream, "edit_up")
            .await
            .unwrap()
            .unwrap_or_default()
            .len()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_multi_by_item_repair_dry_run_enforces_conditions_and_corrupted_items()
 {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("conf");
    std::fs::create_dir_all(&root).unwrap();
    let mgr = Arc::new(
        new_file_config_manager(&format!("{}?separation=true", root.display()))
            .unwrap(),
    );
    let base = PingapTomlConfig::from_toml(
        r#"
[upstreams.good]
addrs = ["127.0.0.1:9001"]

[plugins.custom_adm]
category = "admin"
path = "/adm"
"#,
    )
    .unwrap();
    mgr.save_all(&base).await.unwrap();

    // Corrupt a separate file AND another item file with broken TOML syntax.
    let locations_dir = root.join("locations");
    std::fs::create_dir_all(&locations_dir).unwrap();
    std::fs::write(locations_dir.join("broken.toml"), "invalid = [\n").unwrap();
    let upstreams_dir = root.join("upstreams");
    std::fs::write(
        upstreams_dir.join("corrupted.toml"),
        "[upstreams.corrupted]\naddrs = [\n",
    )
    .unwrap();

    let stored_good = {
        let tx = mgr.begin_write().await.unwrap();
        assert!(!tx.is_stored_healthy());
        tx.fetch_item_entry(&Category::Upstream, "good")
            .await
            .unwrap()
            .unwrap()
    };
    let good_digest =
        entry_digest_from_toml(&Category::Upstream, Some(&stored_good))
            .unwrap();

    let rest = ConfigMutator::rest(&mgr);
    let mcp = ConfigMutator::mcp(&mgr);

    // dry_run upsert with wrong If-Match -> 409 Conflict.
    let wrong_match = EntryCondition::from_expected_digest("deadbeef").unwrap();
    let err_wrong = rest
        .upsert_entry(
            "upstream",
            "good",
            &serde_json::to_vec(&json!({ "addrs": ["127.0.0.1:9002"] }))
                .unwrap(),
            Some(&wrong_match),
            true,
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::CONFLICT, err_wrong.status_code());

    // dry_run upsert with If-None-Match: * on existing -> 409 Conflict.
    let err_absent = rest
        .upsert_entry(
            "upstream",
            "good",
            &serde_json::to_vec(&json!({ "addrs": ["127.0.0.1:9002"] }))
                .unwrap(),
            Some(&EntryCondition::Absent),
            true,
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::CONFLICT, err_absent.status_code());

    // dry_run upsert with matching If-Match -> Preview.
    let ok_match = EntryCondition::from_expected_digest(&good_digest).unwrap();
    let preview = rest
        .upsert_entry(
            "upstream",
            "good",
            &serde_json::to_vec(&json!({ "addrs": ["127.0.0.1:9002"] }))
                .unwrap(),
            Some(&ok_match),
            true,
        )
        .await
        .unwrap();
    assert!(matches!(preview, UpsertOutcome::Preview(d) if d.valid));

    // dry_run delete with wrong If-Match -> 409 Conflict.
    let del_wrong = rest
        .delete_entry("upstream", "good", Some(&wrong_match), true)
        .await
        .unwrap_err();
    assert_eq!(StatusCode::CONFLICT, del_wrong.status_code());

    // dry_run delete with If-Match: * on missing entry -> 409 Conflict.
    let del_missing = rest
        .delete_entry(
            "upstream",
            "absent_up",
            Some(&EntryCondition::AnyExisting),
            true,
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::CONFLICT, del_missing.status_code());

    // dry_run delete with matching If-Match -> Preview.
    let del_ok = rest
        .delete_entry("upstream", "good", Some(&ok_match), true)
        .await
        .unwrap();
    assert!(matches!(del_ok, DeleteOutcome::Preview(d) if d.valid));

    // Admin guards remain active in MultiByItem repair mode.
    let builtin_err = rest
        .upsert_entry(
            "plugin",
            ADMIN_SERVER_PLUGIN,
            &serde_json::to_vec(&json!({ "category": "admin", "path": "/x" }))
                .unwrap(),
            None,
            true,
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::FORBIDDEN, builtin_err.status_code());

    let mcp_adm_err = mcp
        .delete_entry("plugin", "custom_adm", None, true)
        .await
        .unwrap_err();
    assert_eq!(StatusCode::FORBIDDEN, mcp_adm_err.status_code());

    // Corrupted target item syntax can be repaired (overwritten / deleted) cleanly.
    let repair_corrupt = rest
        .upsert_entry(
            "upstream",
            "corrupted",
            &serde_json::to_vec(&json!({ "addrs": ["127.0.0.1:9005"] }))
                .unwrap(),
            None,
            false,
        )
        .await
        .unwrap();
    assert!(matches!(repair_corrupt, UpsertOutcome::Committed { .. }));

    // And corrupted location file can be deleted via repair mode.
    let del_corrupt_loc = rest
        .delete_entry("location", "broken", None, false)
        .await
        .unwrap();
    assert!(matches!(del_corrupt_loc, DeleteOutcome::Committed));
    assert!(mgr.begin_write().await.unwrap().is_stored_healthy());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_apply_plugin_preset_unmasks_all_modes_and_guards_storage_category()
 {
    let initial = r#"
[upstreams.u1]
addrs = ["127.0.0.1:9001"]

[locations.l1]
path = "/"
upstream = "u1"

[plugins.jwt_auth]
category = "jwt"
secret = "preset-jwt-secret"
header = "Authorization"

[storages.cfg_frag]
category = "config"
value = "threads = 2"

[storages.existing_preset]
category = "plugin_preset"
value = "{}"
"#;
    let (_dir, manager) = setup_manager_with_toml(initial, false);
    let stored_cfg = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    let masked_cfg = mask_pingap_config(&stored_cfg);
    let masked_secret = masked_cfg.plugins["jwt_auth"]["secret"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(masked_secret.starts_with("crc32:"));

    let rest = ConfigMutator::rest(&manager);

    // 1. overwrite_plugins = false with valid crc32: unmasks saved preset template and reuses plugin.
    let res_reuse = rest
        .apply_plugin_preset(
            &serde_json::to_vec(&json!({
                "save_preset_name": "tpl_reuse",
                "overwrite_plugins": false,
                "plugins": [{
                    "name": "jwt_auth",
                    "config": {
                        "category": "jwt",
                        "secret": masked_secret,
                        "header": "X-Ignored-When-Reused"
                    }
                }],
                "locations": ["l1"]
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    assert!(res_reuse.created_plugins.is_empty());
    assert_eq!(vec!["jwt_auth".to_string()], res_reuse.reused_plugins);
    assert_eq!(Some("tpl_reuse".to_string()), res_reuse.saved_preset);

    let after_reuse = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    assert_eq!(
        "Authorization",
        after_reuse.plugins["jwt_auth"]["header"].as_str().unwrap()
    );
    let tpl_reuse_val = &after_reuse.storages["tpl_reuse"].value;
    assert!(
        tpl_reuse_val.contains("preset-jwt-secret"),
        "{tpl_reuse_val}"
    );
    assert!(!tpl_reuse_val.contains("crc32:"), "{tpl_reuse_val}");

    // 2. overwrite_plugins = false MUST still reject bogus crc32: placeholders.
    let err_bogus_reuse = rest
        .apply_plugin_preset(
            &serde_json::to_vec(&json!({
                "save_preset_name": "tpl_bad",
                "overwrite_plugins": false,
                "plugins": [{
                    "name": "jwt_auth",
                    "config": {
                        "category": "jwt",
                        "secret": "crc32:DEADBEEF",
                        "header": "Authorization"
                    }
                }],
                "locations": ["l1"]
            }))
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::BAD_REQUEST, err_bogus_reuse.status_code());

    // 3. overwrite_plugins = true unmasks both the updated plugin and the saved preset template.
    let res_overwrite = rest
        .apply_plugin_preset(
            &serde_json::to_vec(&json!({
                "save_preset_name": "existing_preset",
                "overwrite_plugins": true,
                "plugins": [{
                    "name": "jwt_auth",
                    "config": {
                        "category": "jwt",
                        "secret": masked_secret,
                        "header": "X-Updated-Jwt"
                    }
                }],
                "locations": ["l1"]
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(vec!["jwt_auth".to_string()], res_overwrite.created_plugins);
    let after_overwrite = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    assert_eq!(
        "preset-jwt-secret",
        after_overwrite.plugins["jwt_auth"]["secret"]
            .as_str()
            .unwrap()
    );
    assert_eq!(
        "X-Updated-Jwt",
        after_overwrite.plugins["jwt_auth"]["header"]
            .as_str()
            .unwrap()
    );
    let existing_tpl_val = &after_overwrite.storages["existing_preset"].value;
    assert!(
        existing_tpl_val.contains("preset-jwt-secret"),
        "{existing_tpl_val}"
    );
    assert!(!existing_tpl_val.contains("crc32:"), "{existing_tpl_val}");

    // 4. Saving a preset onto an existing non-plugin_preset storage is rejected with 400.
    let err_collision = rest
        .apply_plugin_preset(
            &serde_json::to_vec(&json!({
                "save_preset_name": "cfg_frag",
                "plugin_names": ["jwt_auth"],
                "locations": ["l1"]
            }))
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::BAD_REQUEST, err_collision.status_code());
    assert!(
        err_collision.message().contains("cfg_frag")
            && err_collision.message().contains("config"),
        "{}",
        err_collision.message()
    );
    let after_collision = manager
        .load_all()
        .await
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    assert_eq!("config", after_collision.storages["cfg_frag"].category);
    assert_eq!("threads = 2", after_collision.storages["cfg_frag"].value);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_forbid_all_admin_location_storage_server_invariants() {
    let initial = r#"
[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[plugins.ip_allow]
category = "ip_restriction"
ip_list = ["127.0.0.1"]

[plugins.my_admin]
category = "admin"
path = "/admin"

[locations.adm]
host = "admin.internal"
path = "/admin"
match_methods = ["GET", "POST"]
plugins = ["ip_allow", "my_admin"]

[locations.l1]
upstream = "u1"
path = "/api"

[storages.adm_frag]
category = "config"
value = 'plugins = ["ip_allow", "my_admin"]'

[storages.srv_frag]
category = "config"
value = 'locations = ["adm"]'

[locations.adm_inc]
path = "/adm-inc"
includes = ["adm_frag"]

[servers.adm_srv]
addr = "127.0.0.1:18080"
locations = ["adm", "l1"]

[servers.adm_inc_srv]
addr = "127.0.0.1:18081"
includes = ["srv_frag"]
"#;
    let (_dir, manager) = setup_manager_with_toml(initial, false);
    let rest = ConfigMutator::rest(&manager);
    let mcp = ConfigMutator::mcp(&manager);

    // 1. Batch (ForbidAllAdmin) blocks mounting admin on l1 or stripping ip_allow on adm.
    let batch_mount = rest
        .apply_batch(
            &serde_json::to_vec(&json!({
                "upserts": [{
                    "category": "location",
                    "name": "l1",
                    "config": { "upstream": "u1", "path": "/api", "plugins": ["my_admin"] }
                }]
            }))
            .unwrap(),
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::FORBIDDEN, batch_mount.status_code());

    let batch_strip = rest
        .apply_batch(
            &serde_json::to_vec(&json!({
                "upserts": [{
                    "category": "storage",
                    "name": "adm_frag",
                    "config": { "category": "config", "value": "plugins = [\"my_admin\"]" }
                }]
            }))
            .unwrap(),
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::FORBIDDEN, batch_strip.status_code());

    // 2. MCP upsert/delete blocks server binding removal & storage include tampering.
    let mcp_srv_remove = mcp
        .upsert_entry(
            "server",
            "adm_srv",
            &serde_json::to_vec(&json!({
                "addr": "127.0.0.1:18080",
                "locations": ["l1"]
            }))
            .unwrap(),
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::FORBIDDEN, mcp_srv_remove.status_code());

    let mcp_srv_inc = mcp
        .upsert_entry(
            "storage",
            "srv_frag",
            &serde_json::to_vec(&json!({
                "category": "config",
                "value": "locations = [\"l1\"]"
            }))
            .unwrap(),
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::FORBIDDEN, mcp_srv_inc.status_code());

    let mcp_del_srv = mcp
        .delete_entry("server", "adm_srv", None, false)
        .await
        .unwrap_err();
    assert_eq!(StatusCode::FORBIDDEN, mcp_del_srv.status_code());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_includes_omit_empty_addrs_and_sibling_ref_still_validates() {
    let initial = r#"
[storages.inc_up]
category = "config"
value = 'addrs = ["127.0.0.1:9001"]'

[storages.inc_srv]
category = "config"
value = 'addr = "127.0.0.1:18080"'

[storages.inc_st]
category = "config"
value = 'addr = "127.0.0.1:19090"'
"#;
    let (_dir, manager) = setup_manager_with_toml(initial, false);
    let rest = ConfigMutator::rest(&manager);

    // 1. Sibling `$ENV:` reference without `includes` does not waive required addr/addrs.
    for (cat, name, body) in [
        (
            "upstream",
            "u_sib_ref",
            json!({ "addrs": [], "sni": "$ENV:PINGAP_TEST_SNI" }),
        ),
        (
            "server",
            "s_sib_ref",
            json!({ "addr": "", "tls_cert": "$ENV:PINGAP_TEST_CERT" }),
        ),
        (
            "stream",
            "st_sib_ref",
            json!({ "addr": "", "upstream": "$ENV:PINGAP_TEST_UP" }),
        ),
    ] {
        let err = rest
            .upsert_entry(
                cat,
                name,
                &serde_json::to_vec(&body).unwrap(),
                None,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(
            StatusCode::BAD_REQUEST,
            err.status_code(),
            "{cat}/{name}: {}",
            err.message()
        );
    }

    // 2. Concrete invalid fields still fail on `includes`-backed entries.
    let bad_inc = rest
        .upsert_entry(
            "upstream",
            "u_inc_bad",
            &serde_json::to_vec(&json!({
                "includes": ["inc_up"],
                "health_check": "not a url"
            }))
            .unwrap(),
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::BAD_REQUEST, bad_inc.status_code());

    // 3. Valid `includes`-backed entries succeed and omit `addrs = []` / `addr = ""` in TOML.
    rest.upsert_entry(
        "upstream",
        "u_inc_ok",
        &serde_json::to_vec(&json!({
            "includes": ["inc_up"],
            "addrs": []
        }))
        .unwrap(),
        None,
        false,
    )
    .await
    .unwrap();
    rest.upsert_entry(
        "server",
        "s_inc_ok",
        &serde_json::to_vec(&json!({
            "includes": ["inc_srv"],
            "addr": ""
        }))
        .unwrap(),
        None,
        false,
    )
    .await
    .unwrap();
    rest.upsert_entry(
        "stream",
        "st_inc_ok",
        &serde_json::to_vec(&json!({
            "includes": ["inc_st"],
            "addr": "",
            "upstream": "u_inc_ok"
        }))
        .unwrap(),
        None,
        false,
    )
    .await
    .unwrap();

    let stored_toml = manager.load_all().await.unwrap().to_toml().unwrap();
    assert!(!stored_toml.contains("addrs = []"), "{stored_toml}");
    assert!(!stored_toml.contains("addr = \"\""), "{stored_toml}");

    // 4. MultiByItem repair mode also rejects invalid concrete fields on includes-backed entries.
    let (rep_dir, rep_mgr) = setup_manager_with_toml(initial, true);
    std::fs::create_dir_all(rep_dir.path().join("conf/upstreams")).unwrap();
    std::fs::write(
        rep_dir.path().join("conf/upstreams/broken.toml"),
        "bad = [unclosed",
    )
    .unwrap();
    let rep_rest = ConfigMutator::rest(&rep_mgr);
    let rep_bad = rep_rest
        .upsert_entry(
            "upstream",
            "u_inc_bad",
            &serde_json::to_vec(&json!({
                "includes": ["inc_up"],
                "health_check": "not a url"
            }))
            .unwrap(),
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::BAD_REQUEST, rep_bad.status_code());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_forbid_all_admin_tightened_location_guard_server_and_repair() {
    let initial = r#"
[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[plugins.ip_allow]
category = "ip_restriction"
ip_list = ["127.0.0.1"]

[plugins.inc_guard]
category = "ip_restriction"
ip_list = ["10.0.0.1"]

[plugins.other_plug]
category = "ip_restriction"
ip_list = ["192.168.0.1"]

[plugins.my_admin]
category = "admin"
path = "/admin"

[locations.adm]
host = "admin.internal"
path = "/admin"
plugins = ["ip_allow", "my_admin"]

[locations.l1]
upstream = "u1"
path = "/api"

[locations.l2]
upstream = "u1"
path = "/v2"

[storages.adm_frag]
category = "config"
value = 'plugins = ["inc_guard", "my_admin"]'

[storages.srv_frag]
category = "config"
value = 'locations = ["adm"]'

[locations.adm_inc]
path = "/adm-inc"
includes = ["adm_frag"]

[servers.adm_srv]
addr = "127.0.0.1:18080"
locations = ["adm", "l1"]

[servers.adm_inc_srv]
addr = "127.0.0.1:18081"
includes = ["srv_frag"]
"#;
    let (_dir, manager) = setup_manager_with_toml(initial, false);
    let rest = ConfigMutator::rest(&manager);
    let mcp = ConfigMutator::mcp(&manager);

    // (a) Admin location table is fully frozen (trailing plugins, weight, rewrite, remark, etc.).
    for payload in [
        json!({
            "host": "admin.internal",
            "path": "/admin",
            "plugins": ["ip_allow", "my_admin", "other_plug"]
        }),
        json!({
            "host": "admin.internal",
            "path": "/admin",
            "plugins": ["ip_allow", "my_admin"],
            "weight": 100
        }),
        json!({
            "host": "admin.internal",
            "path": "/admin",
            "plugins": ["ip_allow", "my_admin"],
            "rewrite": "^/admin/(.*)$ /$1"
        }),
        json!({
            "host": "admin.internal",
            "path": "/admin",
            "plugins": ["ip_allow", "my_admin"],
            "remark": "bypass"
        }),
    ] {
        let err = mcp
            .upsert_entry(
                "location",
                "adm",
                &serde_json::to_vec(&payload).unwrap(),
                None,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, err.status_code(), "{payload}");

        let batch_err = rest
            .apply_batch(
                &serde_json::to_vec(&json!({
                    "upserts": [{
                        "category": "location",
                        "name": "adm",
                        "config": payload
                    }]
                }))
                .unwrap(),
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, batch_err.status_code());
    }

    // Trailing plugin via included storage or weight change on adm_inc is also forbidden.
    let frag_trail = mcp
        .upsert_entry(
            "storage",
            "adm_frag",
            &serde_json::to_vec(&json!({
                "category": "config",
                "value": "plugins = [\"inc_guard\", \"my_admin\", \"other_plug\"]"
            }))
            .unwrap(),
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::FORBIDDEN, frag_trail.status_code());

    // (b) Guard plugins referenced on admin locations (direct and via include) are frozen,
    //     while unrelated plugins can still be modified.
    for guard in ["ip_allow", "inc_guard"] {
        let mod_err = mcp
            .upsert_entry(
                "plugin",
                guard,
                &serde_json::to_vec(&json!({
                    "category": "ip_restriction",
                    "ip_list": ["0.0.0.0/0"]
                }))
                .unwrap(),
                None,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, mod_err.status_code(), "{guard}");

        let del_err = mcp
            .delete_entry("plugin", guard, None, false)
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, del_err.status_code(), "{guard}");
    }
    mcp.upsert_entry(
        "plugin",
        "other_plug",
        &serde_json::to_vec(&json!({
            "category": "ip_restriction",
            "ip_list": ["192.168.1.0/24"]
        }))
        .unwrap(),
        None,
        false,
    )
    .await
    .unwrap();

    // (c) Server-level fields on admin-hosting servers are frozen, while non-admin locations
    //     on those servers can still be added/removed.
    for bad_srv in [
        json!({
            "addr": "0.0.0.0:18080",
            "locations": ["adm", "l1"]
        }),
        json!({
            "addr": "127.0.0.1:18080",
            "locations": ["adm", "l1"],
            "allow_ips": ["127.0.0.1"]
        }),
        json!({
            "addr": "127.0.0.1:18080",
            "locations": ["adm", "l1"],
            "deny_ips": ["10.0.0.0/8"]
        }),
        json!({
            "addr": "127.0.0.1:18080",
            "locations": ["adm", "l1"],
            "proxy_protocol": true
        }),
        json!({
            "addr": "127.0.0.1:18080",
            "locations": ["adm", "l1"],
            "global_certificates": true,
            "tls_min_version": "TLSv1.2"
        }),
    ] {
        let err = mcp
            .upsert_entry(
                "server",
                "adm_srv",
                &serde_json::to_vec(&bad_srv).unwrap(),
                None,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(StatusCode::FORBIDDEN, err.status_code(), "{bad_srv}");
    }
    let bad_srv_frag = mcp
        .upsert_entry(
            "storage",
            "srv_frag",
            &serde_json::to_vec(&json!({
                "category": "config",
                "value": "locations = [\"adm\"]\nallow_ips = [\"0.0.0.0/0\"]"
            }))
            .unwrap(),
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(StatusCode::FORBIDDEN, bad_srv_frag.status_code());

    // Adding/removing non-admin location l2 on adm_srv succeeds.
    mcp.upsert_entry(
        "server",
        "adm_srv",
        &serde_json::to_vec(&json!({
            "addr": "127.0.0.1:18080",
            "locations": ["adm", "l1", "l2"]
        }))
        .unwrap(),
        None,
        false,
    )
    .await
    .unwrap();

    // (d) MultiByItem repair mode enforces the same admin location, guard plugin, and server
    //     invariants while still permitting non-admin repair.
    let (rep_dir, rep_mgr) = setup_manager_with_toml(initial, true);
    std::fs::write(
        rep_dir.path().join("conf/upstreams/broken.toml"),
        "bad = [unclosed",
    )
    .unwrap();
    let rep_mcp = ConfigMutator::mcp(&rep_mgr);

    assert_eq!(
        StatusCode::FORBIDDEN,
        rep_mcp
            .upsert_entry(
                "location",
                "adm",
                &serde_json::to_vec(&json!({
                    "host": "admin.internal",
                    "path": "/admin",
                    "plugins": ["ip_allow", "my_admin", "other_plug"]
                }))
                .unwrap(),
                None,
                false,
            )
            .await
            .unwrap_err()
            .status_code()
    );
    assert_eq!(
        StatusCode::FORBIDDEN,
        rep_mcp
            .upsert_entry(
                "plugin",
                "ip_allow",
                &serde_json::to_vec(&json!({
                    "category": "ip_restriction",
                    "ip_list": ["0.0.0.0/0"]
                }))
                .unwrap(),
                None,
                false,
            )
            .await
            .unwrap_err()
            .status_code()
    );
    assert_eq!(
        StatusCode::FORBIDDEN,
        rep_mcp
            .delete_entry("plugin", "inc_guard", None, false)
            .await
            .unwrap_err()
            .status_code()
    );
    assert_eq!(
        StatusCode::FORBIDDEN,
        rep_mcp
            .upsert_entry(
                "server",
                "adm_srv",
                &serde_json::to_vec(&json!({
                    "addr": "0.0.0.0:18080",
                    "locations": ["adm", "l1"]
                }))
                .unwrap(),
                None,
                false,
            )
            .await
            .unwrap_err()
            .status_code()
    );
    rep_mcp
        .upsert_entry(
            "upstream",
            "broken",
            &serde_json::to_vec(&json!({ "addrs": ["127.0.0.1:5001"] }))
                .unwrap(),
            None,
            false,
        )
        .await
        .unwrap();
}
