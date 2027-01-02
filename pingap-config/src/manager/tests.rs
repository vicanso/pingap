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
use crate::CertificateConf;
use nanoid::nanoid;
use pretty_assertions::assert_eq;

fn new_pingap_config() -> PingapTomlConfig {
    let basic_config = r#"auto_restart_check_interval = "1s"
        name = "pingap"
        pid_file = "/tmp/pingap.pid"
        "#;

    let server_config = r#"[server1]
        addr = "127.0.0.1:8080"
        locations = ["location1"]
        threads = 1
        
        [server2]
        addr = "127.0.0.1:8081"
        locations = ["location2"]
        threads = 2
        "#;

    let upstream_config = r#"[upstream1]
        addrs = ["127.0.0.1:7080"]
        
        [upstream2]
        addrs = ["127.0.0.1:7081"]
        "#;

    let location_config = r#"[location1]
        upstream = "upstream1"
        
        [location2]
        upstream = "upstream2"
        "#;

    let plugin_config = r#"[plugin1]
        value = "/plugin1"
        category = "plugin1"
        
        [plugin2]
        value = "/plugin2"
        category = "plugin2"
        "#;

    let certificate_config = r#"[certificate1]
        cert = "/certificate1"
        key = "/key1"
        
        [certificate2]
        cert = "/certificate2"
        key = "/key2"
        "#;
    let storage_config = r#"[storage1]
        value = "/storage1"
        category = "storage1"
        
        [storage2]
        value = "/storage2"
        category = "storage2"
        "#;

    PingapTomlConfig {
        basic: Some(toml::from_str(basic_config).unwrap()),
        servers: Some(toml::from_str(server_config).unwrap()),
        upstreams: Some(toml::from_str(upstream_config).unwrap()),
        locations: Some(toml::from_str(location_config).unwrap()),
        plugins: Some(toml::from_str(plugin_config).unwrap()),
        certificates: Some(toml::from_str(certificate_config).unwrap()),
        storages: Some(toml::from_str(storage_config).unwrap()),
        ..Default::default()
    }
}

async fn test_config_manger(manager: ConfigManager, mode: ConfigMode) {
    assert_eq!(true, mode == manager.mode);

    let config = new_pingap_config();

    manager.save_all(&config).await.unwrap();

    // get all data from file
    let data = manager.storage.fetch("").await.unwrap();
    let new_config = toml::from_str::<PingapTomlConfig>(&data).unwrap();

    assert_eq!(toml::to_string(&config), toml::to_string(&new_config));

    let current_config = manager.load_all().await.unwrap();
    assert_eq!(
        toml::to_string(&config).unwrap(),
        toml::to_string(&current_config).unwrap()
    );

    // ----- basic config test start ----- //
    // get basic config
    let value: Value = manager.get(Category::Basic, "").await.unwrap().unwrap();
    assert_eq!(
        r#"auto_restart_check_interval = "1s"
name = "pingap"
pid_file = "/tmp/pingap.pid"
"#,
        toml::to_string(&value).unwrap()
    );
    // update basic config
    let new_basic_config: Value = toml::from_str(
        r#"auto_restart_check_interval = "2s"
name = "pingap2"
pid_file = "/tmp/pingap2.pid"
"#,
    )
    .unwrap();
    manager
        .update(Category::Basic, "", &new_basic_config)
        .await
        .unwrap();
    // get new basic config
    let value: Value = manager.get(Category::Basic, "").await.unwrap().unwrap();
    assert_eq!(
        toml::to_string(&new_basic_config).unwrap(),
        toml::to_string(&value).unwrap()
    );
    // ----- basic config test end ----- //

    // ----- server config test start ----- //
    // get server config
    let value: Value = manager
        .get(Category::Server, "server1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        r#"addr = "127.0.0.1:8080"
locations = ["location1"]
threads = 1
"#,
        toml::to_string(&value).unwrap()
    );
    // update server config
    let new_server_config: Value = toml::from_str(
        r#"addr = "192.186.1.1:8080"
locations = ["location1"]
threads = 1
"#,
    )
    .unwrap();
    manager
        .update(Category::Server, "server2", &new_server_config)
        .await
        .unwrap();
    // get new server config
    let value: Value = manager
        .get(Category::Server, "server2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        toml::to_string(&new_server_config).unwrap(),
        toml::to_string(&value).unwrap()
    );
    // ----- server config test end ----- //

    // ----- upstream config test start ----- //
    // get upstream config
    let value: Value = manager
        .get(Category::Upstream, "upstream2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        r#"addrs = ["127.0.0.1:7081"]
"#,
        toml::to_string(&value).unwrap()
    );
    // update upstream config
    let new_upstream_config: Value = toml::from_str(
        r#"addrs = ["192.168.1.1:7081"]
"#,
    )
    .unwrap();
    manager
        .update(Category::Upstream, "upstream2", &new_upstream_config)
        .await
        .unwrap();

    // get new upstream config
    let value: Value = manager
        .get(Category::Upstream, "upstream2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        toml::to_string(&new_upstream_config).unwrap(),
        toml::to_string(&value).unwrap()
    );

    // ----- upstream config test end ----- //

    // ----- location config test start ----- //
    // get location config
    let value: Value = manager
        .get(Category::Location, "location2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        r#"upstream = "upstream2"
"#,
        toml::to_string(&value).unwrap()
    );

    // update location config
    let new_location_config: Value = toml::from_str(
        r#"upstream = "upstream22"
"#,
    )
    .unwrap();
    manager
        .update(Category::Location, "location2", &new_location_config)
        .await
        .unwrap();

    // get new location config
    let value: Value = manager
        .get(Category::Location, "location2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        toml::to_string(&new_location_config).unwrap(),
        toml::to_string(&value).unwrap()
    );

    // ----- location config test end ----- //

    // ----- plugin config test start ----- //
    // get plugin config
    let value: Value = manager
        .get(Category::Plugin, "plugin2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        r#"category = "plugin2"
value = "/plugin2"
"#,
        toml::to_string(&value).unwrap()
    );

    // update plugin config
    let new_plugin_config: Value = toml::from_str(
        r#"category = "plugin22"
value = "/plugin22"
"#,
    )
    .unwrap();
    manager
        .update(Category::Plugin, "plugin2", &new_plugin_config)
        .await
        .unwrap();
    // get new plugin config
    let value: Value = manager
        .get(Category::Plugin, "plugin2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        toml::to_string(&new_plugin_config).unwrap(),
        toml::to_string(&value).unwrap()
    );

    // ----- plugin config test end ----- //

    // ----- certificate config test start ----- //
    // get certificate config
    let value: Value = manager
        .get(Category::Certificate, "certificate2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        r#"cert = "/certificate2"
key = "/key2"
"#,
        toml::to_string(&value).unwrap()
    );

    // update certificate config
    let new_certificate_config: Value = toml::from_str(
        r#"cert = "/certificate22"
key = "/key22"
"#,
    )
    .unwrap();
    manager
        .update(
            Category::Certificate,
            "certificate2",
            &new_certificate_config,
        )
        .await
        .unwrap();
    // get new certificate config
    let value: Value = manager
        .get(Category::Certificate, "certificate2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        toml::to_string(&new_certificate_config).unwrap(),
        toml::to_string(&value).unwrap()
    );
    // ----- certificate config test end ----- //

    // ----- storage config test start ----- //
    // get storage config
    let value: Value = manager
        .get(Category::Storage, "storage2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        r#"category = "storage2"
value = "/storage2"
"#,
        toml::to_string(&value).unwrap()
    );
    // update storage config
    let new_storage_config: Value = toml::from_str(
        r#"category = "storage22"
value = "/storage22"
"#,
    )
    .unwrap();
    manager
        .update(Category::Storage, "storage2", &new_storage_config)
        .await
        .unwrap();
    // get new storage config
    let value: Value = manager
        .get(Category::Storage, "storage2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        toml::to_string(&new_storage_config).unwrap(),
        toml::to_string(&value).unwrap()
    );
    // The category on its own: every entry of it, and where the layout
    // keeps the categories apart nothing of the others.
    let stored = manager.load_category(Category::Storage).await.unwrap();
    let mut names: Vec<_> = stored
        .storages
        .iter()
        .flatten()
        .map(|(name, _)| name)
        .collect();
    names.sort();
    assert_eq!(vec!["storage1", "storage2"], names);
    assert_eq!(
        Some(&new_storage_config),
        stored.get(&Category::Storage, "storage2")
    );
    assert_eq!(mode == ConfigMode::Single, stored.upstreams.is_some());
    let basic = manager.load_category(Category::Basic).await.unwrap();
    assert_eq!(true, basic.basic.is_some());
    assert_eq!(mode == ConfigMode::Single, basic.storages.is_some());
    // ----- storage config test end ----- //

    // ----- delete config test start ----- //

    // delete basic config
    manager.delete(Category::Basic, "").await.unwrap();
    let basic_config: Option<Value> =
        manager.get(Category::Basic, "").await.unwrap();
    assert_eq!(None, basic_config);

    // delete server config
    manager.delete(Category::Server, "server1").await.unwrap();
    let server_config: Option<Value> =
        manager.get(Category::Server, "server1").await.unwrap();
    assert_eq!(None, server_config);

    // delete location config: refused while a server in the storage
    // lists it, whatever config this process is running (none, here)
    let err = manager
        .delete(Category::Location, "location1")
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(
        "Invalid error location(location1) is in used by server(server2)",
        err
    );
    let err = manager
        .delete(Category::Upstream, "upstream1")
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(
        "Invalid error upstream(upstream1) is in used by location(location1)",
        err
    );
    let server_config: Value = toml::from_str(
        r#"addr = "192.186.1.1:8080"
locations = ["location2"]
threads = 1
"#,
    )
    .unwrap();
    manager
        .update(Category::Server, "server2", &server_config)
        .await
        .unwrap();
    manager
        .delete(Category::Location, "location1")
        .await
        .unwrap();
    let location_config: Option<Value> =
        manager.get(Category::Location, "location1").await.unwrap();
    assert_eq!(None, location_config);

    // delete upstream config
    manager
        .delete(Category::Upstream, "upstream1")
        .await
        .unwrap();
    let upstream_config: Option<Value> =
        manager.get(Category::Upstream, "upstream1").await.unwrap();
    assert_eq!(None, upstream_config);

    // delete plugin config
    manager.delete(Category::Plugin, "plugin1").await.unwrap();
    let plugin_config: Option<Value> =
        manager.get(Category::Plugin, "plugin1").await.unwrap();
    assert_eq!(None, plugin_config);

    // delete certificate config
    manager
        .delete(Category::Certificate, "certificate1")
        .await
        .unwrap();
    let certificate_config: Option<Value> = manager
        .get(Category::Certificate, "certificate1")
        .await
        .unwrap();
    assert_eq!(None, certificate_config);

    // delete storage config
    manager.delete(Category::Storage, "storage1").await.unwrap();
    let storage_config: Option<Value> =
        manager.get(Category::Storage, "storage1").await.unwrap();
    assert_eq!(None, storage_config);

    let current_config = manager.load_all().await.unwrap();
    assert_eq!(
        r#"[servers.server2]
addr = "192.186.1.1:8080"
locations = ["location2"]
threads = 1

[upstreams.upstream2]
addrs = ["192.168.1.1:7081"]

[locations.location2]
upstream = "upstream22"

[plugins.plugin2]
category = "plugin22"
value = "/plugin22"

[certificates.certificate2]
cert = "/certificate22"
key = "/key22"

[storages.storage2]
category = "storage22"
value = "/storage22"
"#,
        toml::to_string(&current_config).unwrap()
    );

    // ----- delete config test end ----- //
}

/// Regression: whether an entry may be deleted was decided by the
/// config this process runs. A control panel node runs none and let a
/// referenced upstream go, after which the stored config loaded
/// nowhere; a storage named by an `includes` was not looked at at all.
#[tokio::test]
async fn test_delete_goes_by_the_stored_references() {
    let dir = tempfile::TempDir::new().unwrap();
    for path in [
        dir.path().join("pingap.toml").to_string_lossy().to_string(),
        dir.path().to_string_lossy().to_string(),
        format!("{}?separation=true", dir.path().join("items").display()),
    ] {
        if path.contains("items") {
            std::fs::create_dir_all(dir.path().join("items")).unwrap();
        }
        // Never told what config is running: nothing calls
        // `set_current_config` on a control panel node.
        let manager = new_file_config_manager(&path).unwrap();
        let entry = |data: &str| toml::from_str::<Value>(data).unwrap();
        manager
            .update(
                Category::Storage,
                "shared",
                &entry("category = \"config\"\nvalue = 'upstream = \"u2\"'"),
            )
            .await
            .unwrap();
        for name in ["u1", "u2"] {
            manager
                .update(
                    Category::Upstream,
                    name,
                    &entry("addrs = [\"127.0.0.1:9001\"]"),
                )
                .await
                .unwrap();
        }
        manager
            .update(Category::Location, "l1", &entry("upstream = \"u1\""))
            .await
            .unwrap();
        // Its upstream comes out of the fragment.
        manager
            .update(Category::Location, "l2", &entry("includes = [\"shared\"]"))
            .await
            .unwrap();
        // Its addresses do too, and without them it does not read as
        // an upstream: the fragment is still found to be in use.
        manager
                .update(
                    Category::Storage,
                    "pool",
                    &entry("category = \"config\"\nvalue = 'addrs = [\"127.0.0.1:9003\"]'"),
                )
                .await
                .unwrap();
        manager
            .update(Category::Upstream, "u3", &entry("includes = [\"pool\"]"))
            .await
            .unwrap();

        let refused = async |category: Category, name: &str| {
            manager
                .delete(category, name)
                .await
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            "Invalid error upstream(u1) is in used by location(l1)",
            refused(Category::Upstream, "u1").await,
            "{path}"
        );
        assert_eq!(
            "Invalid error upstream(u2) is in used by location(l2)",
            refused(Category::Upstream, "u2").await
        );
        assert_eq!(
            "Invalid error storage(shared) is in used by location(l2)",
            refused(Category::Storage, "shared").await
        );

        assert_eq!(
            "Invalid error storage(pool) is in used by upstream(u3)",
            refused(Category::Storage, "pool").await
        );
        manager.delete(Category::Upstream, "u3").await.unwrap();
        manager.delete(Category::Storage, "pool").await.unwrap();

        // Once nothing refers to them they go.
        manager.delete(Category::Location, "l2").await.unwrap();
        manager.delete(Category::Storage, "shared").await.unwrap();
        manager.delete(Category::Upstream, "u2").await.unwrap();
        manager.delete(Category::Location, "l1").await.unwrap();
        manager.delete(Category::Upstream, "u1").await.unwrap();
        let stored = manager.load_all().await.unwrap();
        assert_eq!(
            true,
            stored.upstreams.unwrap_or_default().is_empty(),
            "{path}"
        );
    }
}

/// `update_checked` shows its check the stored config and the one the
/// change leads to, and writes nothing the check refuses.
#[tokio::test]
async fn test_update_checked() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("items")).unwrap();
    for path in [
        dir.path().join("pingap.toml").to_string_lossy().to_string(),
        format!("{}?separation=true", dir.path().join("items").display()),
    ] {
        let manager = new_file_config_manager(&path).unwrap();
        let entry = |data: &str| toml::from_str::<Value>(data).unwrap();
        manager
            .update(
                Category::Upstream,
                "u1",
                &entry("addrs = [\"127.0.0.1:9001\"]"),
            )
            .await
            .unwrap();

        fn addrs(config: &PingapTomlConfig) -> Option<String> {
            config
                .get(&Category::Upstream, "u1")
                .and_then(|value| value.get("addrs"))
                .map(|value| value.to_string())
        }
        fn refuse(
            stored: &PingapTomlConfig,
            candidate: &PingapTomlConfig,
        ) -> Result<()> {
            Err(Error::Invalid {
                message: format!(
                    "{:?} -> {:?}",
                    addrs(stored),
                    addrs(candidate)
                ),
            })
        }
        let changed = entry("addrs = [\"127.0.0.1:9002\"]");
        let message = manager
            .update_checked(Category::Upstream, "u1", &changed, Some(refuse))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            r#"Invalid error Some("[\"127.0.0.1:9001\"]") -> Some("[\"127.0.0.1:9002\"]")"#,
            message,
            "{path}"
        );
        let stored = manager.load_all().await.unwrap();
        assert_eq!(Some(r#"["127.0.0.1:9001"]"#.to_string()), addrs(&stored));

        fn accept(_: &PingapTomlConfig, _: &PingapTomlConfig) -> Result<()> {
            Ok(())
        }
        manager
            .update_checked(Category::Upstream, "u1", &changed, Some(accept))
            .await
            .unwrap();
        let stored = manager.load_all().await.unwrap();
        assert_eq!(Some(r#"["127.0.0.1:9002"]"#.to_string()), addrs(&stored));
    }
}

#[tokio::test]
async fn test_single_config_manger() {
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();

    let manager =
        new_file_config_manager(&file.path().to_string_lossy()).unwrap();
    test_config_manger(manager, ConfigMode::Single).await;
}

#[tokio::test]
async fn test_multi_by_type_config_manger() {
    let file = tempfile::TempDir::new().unwrap();

    let manager =
        new_file_config_manager(&file.path().to_string_lossy()).unwrap();
    test_config_manger(manager, ConfigMode::MultiByType).await;
}

#[tokio::test]
async fn test_multi_by_item_config_manger() {
    let file = tempfile::TempDir::new().unwrap();

    let manager = new_file_config_manager(&format!(
        "{}?separation",
        file.path().to_string_lossy()
    ))
    .unwrap();
    test_config_manger(manager, ConfigMode::MultiByItem).await;
}

/// The hash of the running configuration is worked out when it is
/// set, not each time somebody asks.
#[test]
fn test_current_config_hash() {
    let dir = tempfile::TempDir::new().unwrap();
    let manager =
        new_file_config_manager(&dir.path().to_string_lossy()).unwrap();
    // Nothing runs yet, as on a control panel node.
    assert_eq!(true, manager.current_config_hash().is_none());

    let config = PingapTomlConfig::from_toml(
        "[upstreams.u1]\naddrs = [\"127.0.0.1:7080\"]\n",
    )
    .unwrap()
    .to_pingap_config(true)
    .unwrap();
    let expected = config.hash().unwrap();
    manager.set_current_config(config);
    assert_eq!(
        Some(expected),
        manager
            .current_config_hash()
            .map(|hash| hash.as_ref().clone())
    );
}

#[tokio::test]
async fn test_etcd_config_manger() {
    let url = format!(
        "etcd://127.0.0.1:2379/{}?timeout=10s&connect_timeout=5s",
        nanoid!(16)
    );
    let manager = new_etcd_config_manager(&url).unwrap();
    test_config_manger(manager, ConfigMode::MultiByItem).await;
}

/// Regression: with one file per item, importing a config kept the
/// items it no longer has. An import is a replacement in every layout.
#[tokio::test]
async fn test_import_removes_dropped_items() {
    for separation in ["?separation", ""] {
        let dir = tempfile::TempDir::new().unwrap();
        let manager = new_file_config_manager(&format!(
            "{}{separation}",
            dir.path().to_string_lossy()
        ))
        .unwrap();
        let before = PingapTomlConfig::from_toml(
            r#"
[upstreams.keep]
addrs = ["127.0.0.1:7080"]

[upstreams.gone]
addrs = ["127.0.0.1:7081"]

[plugins.gone]
category = "ping"
"#,
        )
        .unwrap();
        manager.save_all(&before).await.unwrap();
        let loaded = manager.load_all().await.unwrap();
        assert_eq!(2, loaded.upstreams.unwrap().len(), "{separation}");

        let after = PingapTomlConfig::from_toml(
            r#"
[upstreams.keep]
addrs = ["127.0.0.1:7082"]

[upstreams.added]
addrs = ["127.0.0.1:7083"]
"#,
        )
        .unwrap();
        manager.save_all(&after).await.unwrap();
        let loaded = manager.load_all().await.unwrap();
        let mut names: Vec<String> =
            loaded.upstreams.unwrap().keys().cloned().collect();
        names.sort();
        assert_eq!(vec!["added", "keep"], names, "{separation}");
        assert_eq!(
            true,
            loaded.plugins.is_none_or(|plugins| plugins.is_empty()),
            "{separation}"
        );
    }
}

#[tokio::test]
async fn test_config_name_rejects_path_traversal() {
    let dir = tempfile::TempDir::new().unwrap();
    let manager = new_file_config_manager(&format!(
        "{}?separation",
        dir.path().to_string_lossy()
    ))
    .unwrap();
    let value: toml::Value =
        toml::from_str(r#"addrs = ["127.0.0.1:7080"]"#).unwrap();

    // A name with a path separator (or NUL) must be rejected so it cannot
    // escape the storage directory via traversal.
    for name in ["../../evil", "..\\evil", "a/b", "x\0y"] {
        assert_eq!(
            true,
            manager
                .update(Category::Upstream, name, &value)
                .await
                .is_err(),
            "update must reject {name:?}"
        );
        assert_eq!(
            true,
            manager.delete(Category::Upstream, name).await.is_err(),
            "delete must reject {name:?}"
        );
        assert_eq!(
            true,
            manager
                .get::<toml::Value>(Category::Upstream, name)
                .await
                .is_err(),
            "get must reject {name:?}"
        );
    }

    // Nothing escaped the storage directory.
    assert_eq!(
        false,
        dir.path().parent().unwrap().join("evil.toml").exists()
    );

    // A dotted-but-safe name (e.g. a certificate domain) is still accepted.
    assert_eq!(
        true,
        manager
            .update(Category::Upstream, "example.com", &value)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn test_mode_of_a_path_that_does_not_exist_yet() {
    let dir = tempfile::TempDir::new().unwrap();

    // A directory pingap is asked to manage before it has been created has
    // to be treated as a directory, or the very first run writes a layout
    // no later run would produce.
    for (path, expected) in [
        ("conf", ConfigMode::MultiByType),
        ("nested/conf", ConfigMode::MultiByType),
        // An extension the loader understands means a single config file.
        ("pingap.toml", ConfigMode::Single),
        ("pingap.hcl", ConfigMode::Single),
        ("pingap.kdl", ConfigMode::Single),
    ] {
        let target = dir.path().join(path);
        assert_eq!(false, target.exists(), "{path} must not exist yet");
        let manager =
            new_file_config_manager(&target.to_string_lossy()).unwrap();
        assert_eq!(expected, manager.mode, "{path}");
    }

    // And `separation` is honoured rather than silently dropped.
    let manager = new_file_config_manager(&format!(
        "{}?separation=true",
        dir.path().join("fresh").to_string_lossy()
    ))
    .unwrap();
    assert_eq!(ConfigMode::MultiByItem, manager.mode);
    // Only the exact string `false` turns separation off. `FALSE`,
    // `0` and a bare `separation` are on.
    for (query, expected) in [
        ("separation=false", ConfigMode::MultiByType),
        ("separation=FALSE", ConfigMode::MultiByItem),
        ("separation=0", ConfigMode::MultiByItem),
        ("separation", ConfigMode::MultiByItem),
    ] {
        let manager = new_file_config_manager(&format!(
            "{}?{query}",
            dir.path().join("flags").to_string_lossy()
        ))
        .unwrap();
        assert_eq!(expected, manager.mode, "{query}");
    }

    // Writing it produces the separated layout, not a `pingap.toml` that
    // the next run would then have to migrate away.
    manager.save_all(&new_pingap_config()).await.unwrap();
    assert_eq!(true, dir.path().join("fresh/basic.toml").exists());
    assert_eq!(false, dir.path().join("fresh").join(SINGLE_KEY).exists());
}

#[tokio::test]
async fn test_single_config_file_is_not_created_as_a_directory() {
    let dir = tempfile::TempDir::new().unwrap();
    let target = dir.path().join("pingap.toml");

    let manager = new_file_config_manager(&target.to_string_lossy()).unwrap();
    assert_eq!(ConfigMode::Single, manager.mode);

    // Reading a config file that has not been written yet is empty, not an
    // error.
    let config = manager.load_all().await.unwrap();
    assert_eq!(true, config.basic.is_none());

    manager.save_all(&new_pingap_config()).await.unwrap();

    // The whole point: the key resolves to the file itself. Resolving it
    // underneath the path instead turned `pingap.toml` into a directory
    // holding a second `pingap.toml`.
    assert_eq!(true, target.is_file());
    assert_eq!(false, target.join(SINGLE_KEY).exists());

    let config = manager.load_all().await.unwrap();
    assert_eq!(true, config.basic.is_some());
}

/// Config written by a `Single` mode run, which is what pingap falls back
/// to when the directory it was pointed at did not exist yet.
const SINGLE_LAYOUT: &str = r#"
[basic]
name = "pingap"

[upstreams.demo]
addrs = ["127.0.0.1:7080"]
"#;

#[tokio::test]
async fn test_migrate_single_layout_to_by_item() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join(SINGLE_KEY), SINGLE_LAYOUT).unwrap();

    let manager = new_file_config_manager(&format!(
        "{}?separation=true",
        dir.path().to_string_lossy()
    ))
    .unwrap();

    let retired = manager.migrate_layout().await.unwrap();
    assert_eq!(1, retired.len(), "{retired:?}");
    assert_eq!(true, retired[0].contains(SINGLE_KEY), "{retired:?}");

    // The single file is out of the way and the by item layout replaced it.
    assert_eq!(false, dir.path().join(SINGLE_KEY).exists());
    assert_eq!(true, dir.path().join("basic.toml").exists());
    assert_eq!(true, dir.path().join("upstreams/demo.toml").exists());

    // Without history the bytes stay one rename away.
    assert_eq!(true, dir.path().join("pingap.toml.bak").exists());

    // And the configuration itself survived the move intact.
    let config = manager.load_all().await.unwrap();
    let config = config.to_pingap_config(true).unwrap();
    assert_eq!(Some("pingap".to_string()), config.basic.name);
    assert_eq!(1, config.upstreams.len());

    // Re-running is a no-op, so a restart does not keep rewriting.
    assert_eq!(true, manager.migrate_layout().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_migrate_by_type_layout_to_by_item() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("basic.toml"), "[basic]\n").unwrap();
    std::fs::write(
        dir.path().join("upstreams.toml"),
        "[upstreams.demo]\naddrs = [\"127.0.0.1:7080\"]\n",
    )
    .unwrap();

    let manager = new_file_config_manager(&format!(
        "{}?separation=true",
        dir.path().to_string_lossy()
    ))
    .unwrap();

    let retired = manager.migrate_layout().await.unwrap();
    assert_eq!(1, retired.len(), "{retired:?}");
    assert_eq!(true, retired[0].contains("upstreams.toml"), "{retired:?}");

    // `basic.toml` is shared by both multi modes, so it must be left alone.
    assert_eq!(true, dir.path().join("basic.toml").exists());
    assert_eq!(false, dir.path().join("upstreams.toml").exists());
    assert_eq!(true, dir.path().join("upstreams/demo.toml").exists());
}

#[tokio::test]
async fn test_migrate_by_item_layout_to_by_type() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("upstreams")).unwrap();
    std::fs::write(
        dir.path().join("upstreams/demo.toml"),
        "[upstreams.demo]\naddrs = [\"127.0.0.1:7080\"]\n",
    )
    .unwrap();

    // No `separation`, so this run wants one file per category.
    let manager =
        new_file_config_manager(&dir.path().to_string_lossy()).unwrap();

    let retired = manager.migrate_layout().await.unwrap();
    assert_eq!(1, retired.len(), "{retired:?}");
    assert_eq!(
        true,
        retired[0].contains("upstreams/demo.toml"),
        "{retired:?}"
    );
    assert_eq!(false, dir.path().join("upstreams/demo.toml").exists());
    assert_eq!(true, dir.path().join("upstreams.toml").exists());
}

#[tokio::test]
async fn test_migrate_keeps_retired_config_in_history() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join(SINGLE_KEY), SINGLE_LAYOUT).unwrap();

    let manager = new_file_config_manager(&format!(
        "{}?separation=true&enable_history=true",
        dir.path().to_string_lossy()
    ))
    .unwrap();

    let retired = manager.migrate_layout().await.unwrap();
    assert_eq!(1, retired.len(), "{retired:?}");
    assert_eq!(true, retired[0].contains("history"), "{retired:?}");

    // History holds the bytes, so no `.bak` is needed next to the config.
    assert_eq!(false, dir.path().join("pingap.toml.bak").exists());
    let history =
        std::fs::read_dir(format!("{}-history", dir.path().to_string_lossy()))
            .unwrap()
            .count();
    assert_eq!(1, history);
}

#[tokio::test]
async fn test_migrate_reports_a_directory_that_already_holds_two_layouts() {
    let dir = tempfile::TempDir::new().unwrap();
    // What a directory looks like once an `update` wrote the second layout
    // next to the first: two `[basic]` tables, so the concatenation of
    // every toml file no longer parses.
    std::fs::write(dir.path().join(SINGLE_KEY), SINGLE_LAYOUT).unwrap();
    std::fs::write(dir.path().join("basic.toml"), "[basic]\n").unwrap();

    let manager = new_file_config_manager(&format!(
        "{}?separation=true",
        dir.path().to_string_lossy()
    ))
    .unwrap();

    let message = manager.migrate_layout().await.unwrap_err().to_string();
    // The operator gets the file to look at, not a line number from a
    // buffer that exists only in memory.
    assert_eq!(true, message.contains(SINGLE_KEY), "{message}");
    assert_eq!(true, message.contains("more than one layout"), "{message}");

    // Nothing was touched, so merging by hand is still possible.
    assert_eq!(true, dir.path().join(SINGLE_KEY).exists());
    assert_eq!(true, dir.path().join("basic.toml").exists());
}

/// The layout behind issue #213: a directory holding one combined file
/// with every section in it. The loader globs all toml files so this
/// starts up and serves fine - but `get`/`update` address categories by
/// their canonical files, so an ACME issued certificate was looked up as
/// `certificates.toml`/`certificates/<name>.toml`, found nothing, and was
/// silently dropped; every cycle then re-issued from scratch until the
/// CA's duplicate-certificate rate limit cut it off.
const COMBINED_LAYOUT: &str = r#"
[basic]
name = "pingap"

[certificates.panel]
domains = "example.com"
acme = "lets_encrypt"

[upstreams.demo]
addrs = ["127.0.0.1:7080"]
"#;

#[tokio::test]
async fn test_migrate_normalizes_a_combined_file() {
    for query in ["", "?separation=true"] {
        let dir = tempfile::TempDir::new().unwrap();
        // Any file name that is not a canonical one.
        std::fs::write(dir.path().join("my-proxy.toml"), COMBINED_LAYOUT)
            .unwrap();
        let manager = new_file_config_manager(&format!(
            "{}{query}",
            dir.path().to_string_lossy()
        ))
        .unwrap();

        // Before the migration the certificate cannot be addressed - this
        // miss is what used to lose the issued certificate.
        let cert: Option<toml::Value> =
            manager.get(Category::Certificate, "panel").await.unwrap();
        assert_eq!(true, cert.is_none(), "{query}");

        let retired = manager.migrate_layout().await.unwrap();
        assert_eq!(1, retired.len(), "{query}: {retired:?}");
        assert_eq!(
            true,
            retired[0].contains("my-proxy.toml"),
            "{query}: {retired:?}"
        );

        // Now every write path can find it.
        let cert: Option<toml::Value> =
            manager.get(Category::Certificate, "panel").await.unwrap();
        assert_eq!(true, cert.is_some(), "{query}");

        // And the ACME save itself round-trips: update the certificate,
        // reload, and the stored value is visible to the loader.
        let mut cert = cert.unwrap();
        cert.as_table_mut().unwrap().insert(
            "tls_cert".to_string(),
            toml::Value::String("PEM".to_string()),
        );
        manager
            .update(Category::Certificate, "panel", &cert)
            .await
            .unwrap();
        let config = manager.load_all().await.unwrap();
        let value = config.get(&Category::Certificate, "panel").unwrap();
        assert_eq!(
            "PEM",
            value.get("tls_cert").and_then(|v| v.as_str()).unwrap(),
            "{query}"
        );
        // The rest of the combined file survived the normalization.
        assert_eq!(
            true,
            config.get(&Category::Upstream, "demo").is_some(),
            "{query}"
        );
        assert_eq!(true, config.basic.is_some(), "{query}");

        // Re-running is a no-op.
        assert_eq!(
            true,
            manager.migrate_layout().await.unwrap().is_empty(),
            "{query}"
        );
    }
}

#[tokio::test]
async fn test_migrate_normalizes_a_stray_nested_file() {
    let dir = tempfile::TempDir::new().unwrap();
    // A nested path no mode writes: loaded by the recursive glob, but
    // unreachable for every write.
    std::fs::create_dir_all(dir.path().join("sites")).unwrap();
    std::fs::write(
        dir.path().join("sites/demo.toml"),
        "[upstreams.demo]\naddrs = [\"127.0.0.1:7080\"]\n",
    )
    .unwrap();

    let manager = new_file_config_manager(&format!(
        "{}?separation=true",
        dir.path().to_string_lossy()
    ))
    .unwrap();
    let retired = manager.migrate_layout().await.unwrap();
    assert_eq!(1, retired.len(), "{retired:?}");
    assert_eq!(false, dir.path().join("sites/demo.toml").exists());
    assert_eq!(true, dir.path().join("upstreams/demo.toml").exists());
}

/// The layout check reads the directory the way the loader does. Shown
/// the copies under `..data` of a mounted ConfigMap, it took every
/// start for a layout to migrate, and on a writable copy of such a
/// directory the migration renamed files through one of their paths
/// and left the others dangling.
#[cfg(unix)]
#[tokio::test]
async fn test_migrate_on_a_config_map_layout() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::TempDir::new().unwrap();
    let version = dir.path().join("..2026_10_06_08_00_00.123456789");
    std::fs::create_dir(&version).unwrap();
    // The layout this manager writes itself: nothing to migrate.
    for (name, data) in [
        ("basic.toml", "[basic]\nname = \"pingap\"\n"),
        (
            "upstreams.toml",
            "[upstreams.main]\naddrs = [\"127.0.0.1:9001\"]\n",
        ),
    ] {
        std::fs::write(version.join(name), data).unwrap();
        symlink(format!("..data/{name}"), dir.path().join(name)).unwrap();
    }
    symlink(&version, dir.path().join("..data")).unwrap();

    let manager =
        new_file_config_manager(&dir.path().to_string_lossy()).unwrap();
    assert_eq!(true, manager.migrate_layout().await.unwrap().is_empty());
    let config = manager.load_all().await.unwrap();
    assert_eq!(1, config.upstreams.unwrap_or_default().len());
    // Nothing renamed, nothing left dangling.
    assert_eq!(true, version.join("upstreams.toml").exists());
    assert_eq!(true, dir.path().join("upstreams.toml").exists());
}

#[tokio::test]
async fn test_migrate_is_noop_for_a_clean_directory() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("basic.toml"), "[basic]\n").unwrap();

    let manager = new_file_config_manager(&format!(
        "{}?separation=true",
        dir.path().to_string_lossy()
    ))
    .unwrap();
    assert_eq!(true, manager.migrate_layout().await.unwrap().is_empty());

    // A single config file has no directory to hold a second layout.
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    std::fs::write(file.path(), SINGLE_LAYOUT).unwrap();
    let manager =
        new_file_config_manager(&file.path().to_string_lossy()).unwrap();
    assert_eq!(true, manager.migrate_layout().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_concurrent_update_no_lost_write() {
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    // A plain `.toml` file is Single mode: every upstream lives in one
    // file, so concurrent read-modify-write updates would clobber each
    // other without the manager's write lock.
    let manager = Arc::new(
        new_file_config_manager(&file.path().to_string_lossy()).unwrap(),
    );
    let value: toml::Value =
        toml::from_str(r#"addrs = ["127.0.0.1:7080"]"#).unwrap();

    let mut handles = Vec::new();
    for i in 0..12 {
        let manager = manager.clone();
        let value = value.clone();
        handles.push(tokio::spawn(async move {
            manager
                .update(Category::Upstream, &format!("up{i}"), &value)
                .await
                .unwrap();
        }));
    }
    for handle in handles {
        handle.await.unwrap();
    }

    // Every concurrently-written upstream must have survived.
    let config = manager.load_all().await.unwrap();
    let upstreams = config.upstreams.unwrap_or_default();
    for i in 0..12 {
        assert_eq!(
            true,
            upstreams.contains_key(format!("up{i}").as_str()),
            "upstream up{i} was lost to a concurrent write"
        );
    }
}

/// Regression: a file put beside the files of the layout while the
/// process runs is read like them, and a write of its category wrote
/// what it defines into the file of the layout as well. The write was
/// answered with a success, and the storage did not load any more.
#[tokio::test]
async fn test_write_beside_a_file_of_another_layout() {
    let upstream = |addr: &str| -> toml::Value {
        toml::from_str(&format!("addrs = [\"{addr}\"]")).unwrap()
    };
    let location: toml::Value =
        toml::from_str("upstream = \"a\"\npath = \"/\"").unwrap();
    let refused = |result: Result<()>| {
        let message = result.unwrap_err().to_string();
        assert_eq!(true, message.contains("extra.toml"), "{message}");
        assert_eq!(true, message.contains("upstreams.x"), "{message}");
        message
    };
    for layout in ["by-type", "by-item"] {
        let dir = tempfile::TempDir::new().unwrap();
        let mut url = dir.path().to_string_lossy().to_string();
        if layout == "by-item" {
            url.push_str("?separation=true");
        }
        let manager = new_file_config_manager(&url).unwrap();
        manager
            .update(Category::Upstream, "a", &upstream("127.0.0.1:1"))
            .await
            .unwrap();
        // What somebody puts there by hand, with the process running.
        std::fs::write(
            dir.path().join("extra.toml"),
            "[upstreams.x]\naddrs = [\"127.0.0.1:2\"]\n",
        )
        .unwrap();
        let stored = manager.load_all_raw().await.unwrap();

        // The entry of that file itself, in every layout.
        refused(
            manager
                .update(Category::Upstream, "x", &upstream("127.0.0.1:3"))
                .await,
        );
        refused(manager.delete(Category::Upstream, "x").await);
        // Everything at once.
        let all = manager.load_all().await.unwrap();
        refused(manager.save_all(&all).await);
        // Another entry of its category is written with it where a
        // category is a file, and by itself where an entry is.
        let other = manager
            .update(Category::Upstream, "y", &upstream("127.0.0.1:4"))
            .await;
        let removed = manager.delete(Category::Upstream, "a").await;
        if layout == "by-type" {
            refused(other);
            refused(removed);
            // Nothing was written.
            assert_eq!(stored, manager.load_all_raw().await.unwrap());
        } else {
            other.unwrap();
            removed.unwrap();
        }
        // What the file has nothing of is written as ever.
        manager
            .update(Category::Location, "l", &location)
            .await
            .unwrap();
        let changed = manager
            .modify(Category::Location, "l", |entry: &mut toml::Value| {
                entry
                    .as_table_mut()
                    .unwrap()
                    .insert("path".to_string(), "/l".into());
                true
            })
            .await
            .unwrap();
        assert_eq!(true, changed, "{layout}");

        // And the storage loads, with the entry of the file in it
        // once.
        let config = manager.load_all().await.unwrap();
        assert_eq!(
            true,
            config.upstreams.unwrap().contains_key("x"),
            "{layout}"
        );
        assert_eq!(
            Some("/l"),
            config.locations.unwrap()["l"]
                .get("path")
                .and_then(|v| v.as_str()),
            "{layout}"
        );

        // Merged in, as at a start, it is an entry like any other.
        let retired = manager.migrate_layout().await.unwrap();
        assert_eq!(1, retired.len(), "{layout}: {retired:?}");
        manager
            .update(Category::Upstream, "x", &upstream("127.0.0.1:3"))
            .await
            .unwrap();
        manager.delete(Category::Upstream, "x").await.unwrap();
        let config = manager.load_all().await.unwrap();
        assert_eq!(
            false,
            config.upstreams.unwrap_or_default().contains_key("x"),
            "{layout}"
        );
    }

    // One file for everything has nothing beside it.
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    let manager =
        new_file_config_manager(&file.path().to_string_lossy()).unwrap();
    manager
        .update(Category::Upstream, "a", &upstream("127.0.0.1:1"))
        .await
        .unwrap();
}

/// The same for a table that is in a file of the layout it does not
/// belong in; and a storage that is broken already is not kept from
/// being repaired.
#[tokio::test]
async fn test_write_beside_entries_out_of_place() {
    let upstream = |addr: &str| -> toml::Value {
        toml::from_str(&format!("addrs = [\"{addr}\"]")).unwrap()
    };
    let location: toml::Value =
        toml::from_str("upstream = \"a\"\npath = \"/\"").unwrap();
    let message = |result: Result<()>| result.unwrap_err().to_string();

    // A category to a file: a location in the file of the upstreams.
    let dir = tempfile::TempDir::new().unwrap();
    let manager =
        new_file_config_manager(&dir.path().to_string_lossy()).unwrap();
    manager
        .update(Category::Upstream, "a", &upstream("127.0.0.1:1"))
        .await
        .unwrap();
    manager
        .update(Category::Location, "l", &location)
        .await
        .unwrap();
    let file = dir.path().join("upstreams.toml");
    let mut hand_edited = std::fs::read_to_string(&file).unwrap();
    hand_edited.push_str("\n[locations.x]\nupstream = \"a\"\n");
    std::fs::write(&file, &hand_edited).unwrap();
    let stored = manager.load_all_raw().await.unwrap();
    // The next write of a location would write it a second time.
    let refused =
        message(manager.update(Category::Location, "l", &location).await);
    assert_eq!(
        true,
        refused.contains("upstreams.toml defines locations.x"),
        "{refused}"
    );
    // The next one of an upstream would drop it.
    let refused = message(
        manager
            .update(Category::Upstream, "b", &upstream("127.0.0.1:2"))
            .await,
    );
    assert_eq!(
        true,
        refused.contains("upstreams.toml also holds locations.x"),
        "{refused}"
    );
    let refused = message(
        manager
            .ensure_entry_writable(Category::Location, "new")
            .await,
    );
    assert_eq!(true, refused.contains("locations.x"), "{refused}");
    assert_eq!(stored, manager.load_all_raw().await.unwrap());
    // A category it has nothing to do with is written as ever.
    manager
        .ensure_entry_writable(Category::Certificate, "site")
        .await
        .unwrap();
    // Put where it belongs, by hand.
    std::fs::write(
        &file,
        hand_edited.replace("[locations.x]", "[upstreams.x]"),
    )
    .unwrap();
    manager
        .update(Category::Location, "l", &location)
        .await
        .unwrap();
    manager
        .update(Category::Upstream, "b", &upstream("127.0.0.1:2"))
        .await
        .unwrap();

    // An entry to a file: the file of one entry holds another too.
    let dir = tempfile::TempDir::new().unwrap();
    let url = format!("{}?separation=true", dir.path().to_string_lossy());
    let manager = new_file_config_manager(&url).unwrap();
    manager
        .update(Category::Upstream, "a", &upstream("127.0.0.1:1"))
        .await
        .unwrap();
    let file = dir.path().join("upstreams/a.toml");
    let mut hand_edited = std::fs::read_to_string(&file).unwrap();
    hand_edited.push_str("\n[upstreams.b]\naddrs = [\"127.0.0.1:2\"]\n");
    std::fs::write(&file, &hand_edited).unwrap();
    let refused = message(
        manager
            .update(Category::Upstream, "a", &upstream("127.0.0.1:3"))
            .await,
    );
    assert_eq!(
        true,
        refused.contains("upstreams/a.toml also holds upstreams.b"),
        "{refused}"
    );
    manager
        .update(Category::Upstream, "c", &upstream("127.0.0.1:4"))
        .await
        .unwrap();

    // A directory that does not load as it is - a copy of a category
    // beside it, every entry twice - is repaired through the writes
    // that are otherwise refused.
    let dir = tempfile::TempDir::new().unwrap();
    let url = format!("{}?separation=true", dir.path().to_string_lossy());
    let manager = new_file_config_manager(&url).unwrap();
    manager
        .update(Category::Upstream, "a", &upstream("127.0.0.1:1"))
        .await
        .unwrap();
    std::fs::create_dir(dir.path().join("copy")).unwrap();
    std::fs::copy(
        dir.path().join("upstreams/a.toml"),
        dir.path().join("copy/a.toml"),
    )
    .unwrap();
    assert_eq!(true, manager.load_all().await.is_err());
    manager.delete(Category::Upstream, "a").await.unwrap();
    let config = manager.load_all().await.unwrap();
    assert_eq!(true, config.upstreams.unwrap().contains_key("a"));
}

/// A part of an entry is written into the entry as it is stored, not
/// as it was when somebody last read it; and an entry that is gone is
/// not written back.
#[tokio::test]
async fn test_modify_changes_the_entry_as_it_is_stored() {
    for layout in ["file", "by-type", "by-item"] {
        let dir = tempfile::TempDir::new().unwrap();
        let path = match layout {
            "file" => dir.path().join("pingap.toml"),
            _ => dir.path().to_path_buf(),
        };
        let mut url = path.to_string_lossy().to_string();
        if layout == "by-item" {
            url.push_str("?separation=true");
        }
        let manager = new_file_config_manager(&url).unwrap();
        let conf = |domains: &str| CertificateConf {
            domains: Some(domains.to_string()),
            acme: Some("lets_encrypt".to_string()),
            ..Default::default()
        };
        manager
            .update(Category::Certificate, "site", &conf("a.test"))
            .await
            .unwrap();
        // What is stored beside it stays as it is.
        let upstream: toml::Value =
            toml::from_str(r#"addrs = ["127.0.0.1:7080"]"#).unwrap();
        manager
            .update(Category::Upstream, "app", &upstream)
            .await
            .unwrap();
        manager
            .update(Category::Certificate, "other", &conf("other.test"))
            .await
            .unwrap();
        let beside = manager.load_all().await.unwrap();
        // Read by one, changed by another, and then a part of it is
        // written by the first.
        manager
            .update(Category::Certificate, "site", &conf("a.test,b.test"))
            .await
            .unwrap();
        let changed = manager
            .modify(
                Category::Certificate,
                "site",
                |entry: &mut CertificateConf| {
                    entry.tls_cert = Some("pem".to_string());
                    true
                },
            )
            .await
            .unwrap();
        assert_eq!(true, changed, "{layout}");
        let stored: CertificateConf = manager
            .get(Category::Certificate, "site")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            CertificateConf {
                tls_cert: Some("pem".to_string()),
                ..conf("a.test,b.test")
            },
            stored,
            "{layout}"
        );
        let after = manager.load_all().await.unwrap();
        assert_eq!(beside.upstreams, after.upstreams, "{layout}");
        assert_eq!(
            beside.certificates.as_ref().and_then(|c| c.get("other")),
            after.certificates.as_ref().and_then(|c| c.get("other")),
            "{layout}"
        );
        // Looked at, and nothing to write.
        let changed = manager
            .modify(
                Category::Certificate,
                "site",
                |entry: &mut CertificateConf| {
                    entry.tls_cert = Some("another".to_string());
                    false
                },
            )
            .await
            .unwrap();
        assert_eq!(false, changed, "{layout}");
        let stored: CertificateConf = manager
            .get(Category::Certificate, "site")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(Some("pem".to_string()), stored.tls_cert, "{layout}");

        manager.delete(Category::Certificate, "site").await.unwrap();
        let changed = manager
            .modify(
                Category::Certificate,
                "site",
                |entry: &mut CertificateConf| {
                    entry.tls_cert = Some("pem".to_string());
                    true
                },
            )
            .await
            .unwrap();
        assert_eq!(false, changed, "{layout}");
        assert_eq!(
            None,
            manager
                .get::<CertificateConf>(Category::Certificate, "site")
                .await
                .unwrap(),
            "{layout}"
        );
    }
}

/// `enable_history=true` keeps the versions of every layout. It used
/// to be read and to do nothing where the configuration is one file,
/// or one file to a category.
#[tokio::test]
async fn test_history_in_every_layout() {
    let dir = tempfile::TempDir::new().unwrap();
    // One file for everything.
    let file = dir.path().join("pingap.toml");
    std::fs::write(&file, "[upstreams.api]\naddrs = [\"127.0.0.1:1\"]\n")
        .unwrap();
    // A directory with a file to each category.
    let by_type = dir.path().join("by-type");
    std::fs::create_dir(&by_type).unwrap();
    std::fs::write(
        by_type.join("upstreams.toml"),
        "[upstreams.api]\naddrs = [\"127.0.0.1:1\"]\n",
    )
    .unwrap();
    // And one with a file to each entry.
    let by_item = dir.path().join("by-item");
    std::fs::create_dir_all(by_item.join("upstreams")).unwrap();
    std::fs::write(
        by_item.join("upstreams/api.toml"),
        "[upstreams.api]\naddrs = [\"127.0.0.1:1\"]\n",
    )
    .unwrap();

    for (path, params) in [
        (&file, "?enable_history=true"),
        (&by_type, "?enable_history=true"),
        (&by_item, "?separation=true&enable_history=true"),
    ] {
        let url = format!("{}{params}", path.to_string_lossy());
        let manager = new_file_config_manager(&url).unwrap();
        assert_eq!(true, manager.support_history(), "{url}");
        let conf = crate::UpstreamConf {
            addrs: vec!["127.0.0.1:2".to_string()],
            ..Default::default()
        };
        manager
            .update(Category::Upstream, "api", &conf)
            .await
            .unwrap();
        let history = manager
            .history(Category::Upstream, "api")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(1, history.len(), "{url}");
        // The version from before the change, in a document that has
        // the entry under its category and name.
        assert_eq!(
            true,
            history[0].data.contains("127.0.0.1:1")
                && history[0].data.contains("[upstreams.api]"),
            "{url}: {}",
            history[0].data
        );
        let now = manager.fetch_raw(Category::Upstream, "api").await.unwrap();
        assert_eq!(true, now.contains("127.0.0.1:2"), "{url}: {now}");
    }
    // Not asked for, there is none - in any layout.
    for path in [&file, &by_type] {
        let manager = new_file_config_manager(&path.to_string_lossy()).unwrap();
        assert_eq!(false, manager.support_history());
    }
    // What follows the name of a single file and is not understood is
    // no reason not to start, as before.
    let url = format!("{}?separation=maybe", file.to_string_lossy());
    assert_eq!(true, new_file_config_manager(&url).is_ok());

    // A history that can not be set up - a file is where its
    // directory would be. In the layouts where the parameter did
    // nothing until now the configuration is used without one, as it
    // was; with a file to each entry it is an error, as it was.
    let other = dir.path().join("other.toml");
    std::fs::write(&other, "[basic]\n").unwrap();
    std::fs::write(dir.path().join("other.toml-history"), "taken").unwrap();
    let manager = new_file_config_manager(&format!(
        "{}?enable_history=true",
        other.to_string_lossy()
    ))
    .unwrap();
    assert_eq!(false, manager.support_history());
    let items = dir.path().join("items");
    std::fs::create_dir(&items).unwrap();
    std::fs::write(dir.path().join("items-history"), "taken").unwrap();
    assert_eq!(
        true,
        new_file_config_manager(&format!(
            "{}?separation=true&enable_history=true",
            items.to_string_lossy()
        ))
        .is_err()
    );
}

#[tokio::test]
async fn test_entry_digest_optimistic_concurrency_across_layouts() {
    let up = |addr: &str| crate::UpstreamConf {
        addrs: vec![addr.to_string()],
        ..Default::default()
    };
    let dir = tempfile::TempDir::new().unwrap();
    let file = dir.path().join("pingap.toml");
    let by_type = dir.path().join("by-type");
    let by_item = dir.path().join("by-item");
    std::fs::create_dir(&by_type).unwrap();
    std::fs::create_dir(&by_item).unwrap();

    let managers = vec![
        ("memory", new_memory_config_manager("", None)),
        (
            "file",
            new_file_config_manager(&file.to_string_lossy()).unwrap(),
        ),
        (
            "by-type",
            new_file_config_manager(&by_type.to_string_lossy()).unwrap(),
        ),
        (
            "by-item",
            new_file_config_manager(&format!(
                "{}?separation=true",
                by_item.to_string_lossy()
            ))
            .unwrap(),
        ),
    ];

    for (label, manager) in managers {
        let api_v1 = manager
            .update_checked_with_condition(
                Category::Upstream,
                "api",
                &up("127.0.0.1:8080"),
                None,
                Some(&EntryCondition::Absent),
            )
            .await
            .unwrap_or_else(|e| panic!("{label} create failed: {e}"));

        // Creating again with `Absent` conflicts and returns current state.
        let create_again = manager
            .update_checked_with_condition(
                Category::Upstream,
                "api",
                &up("127.0.0.1:8081"),
                None,
                Some(&EntryCondition::Absent),
            )
            .await;
        match create_again {
            Err(Error::Conflict { detail }) => {
                assert_eq!(
                    Some(api_v1.clone()),
                    detail.current_digest,
                    "{label}"
                );
            },
            other => panic!("{label}: expected conflict, got {other:?}"),
        }

        // Updating a different item does not affect `api`'s digest.
        let _ = manager
            .update_checked_with_condition(
                Category::Upstream,
                "other",
                &up("127.0.0.1:9000"),
                None,
                Some(&EntryCondition::Absent),
            )
            .await
            .unwrap();

        let api_v2 = manager
            .update_checked_with_condition(
                Category::Upstream,
                "api",
                &up("127.0.0.1:8081"),
                None,
                Some(&EntryCondition::Match(vec![api_v1.clone()])),
            )
            .await
            .unwrap();
        assert_ne!(api_v1, api_v2, "{label}");

        // Stale digest update fails cleanly.
        let stale = manager
            .update_checked_with_condition(
                Category::Upstream,
                "api",
                &up("127.0.0.1:8082"),
                None,
                Some(&EntryCondition::Match(vec![api_v1.clone()])),
            )
            .await;
        assert_eq!(true, matches!(stale, Err(Error::Conflict { .. })));

        // Stale digest delete fails cleanly, current digest succeeds.
        let stale_del = manager
            .delete_with_condition(
                Category::Upstream,
                "api",
                Some(&EntryCondition::Match(vec![api_v1])),
            )
            .await;
        assert_eq!(true, matches!(stale_del, Err(Error::Conflict { .. })));
        manager
            .delete_with_condition(
                Category::Upstream,
                "api",
                Some(&EntryCondition::Match(vec![api_v2])),
            )
            .await
            .unwrap();
        assert_eq!(
            true,
            manager
                .get::<crate::UpstreamConf>(Category::Upstream, "api")
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn test_etcd_atomic_revision_cas() {
    let prefix = format!("cas-{}", nanoid!(10));
    let url = format!("etcd://127.0.0.1:2379/{prefix}?timeout=2s");
    let storage_a = EtcdStorage::new(&url).unwrap();
    let storage_b = EtcdStorage::new(&url).unwrap();
    let manager_a = new_etcd_config_manager(&url).unwrap();

    let up = |addr: &str| crate::UpstreamConf {
        addrs: vec![addr.to_string()],
        ..Default::default()
    };

    // 1. High-level ConfigManager CAS works against etcd.
    let d1 = manager_a
        .update_checked_with_condition(
            Category::Upstream,
            "api",
            &up("127.0.0.1:7001"),
            None,
            Some(&EntryCondition::Absent),
        )
        .await
        .unwrap();
    let d2 = manager_a
        .update_checked_with_condition(
            Category::Upstream,
            "api",
            &up("127.0.0.1:7002"),
            None,
            Some(&EntryCondition::Match(vec![d1.clone()])),
        )
        .await
        .unwrap();
    assert_ne!(d1, d2);

    // Stale condition returns Error::Conflict with latest etcd value.
    let conflict = manager_a
        .update_checked_with_condition(
            Category::Upstream,
            "api",
            &up("127.0.0.1:7003"),
            None,
            Some(&EntryCondition::Match(vec![d1])),
        )
        .await;
    match conflict {
        Err(Error::Conflict { detail }) => {
            assert_eq!(Some(d2.clone()), detail.current_digest);
        },
        other => panic!("expected etcd conflict, got {other:?}"),
    }

    // 2. Storage-level atomic revision CAS catches concurrent TOCTOU write.
    let entry_a = storage_a.fetch_entry("upstreams/api.toml").await.unwrap();
    assert_eq!(true, entry_a.revision.is_some_and(|r| r > 0));
    // Concurrent node B writes between node A's fetch and commit.
    storage_b
        .save(
            "upstreams/api.toml",
            "[upstreams.api]\naddrs = [\"127.0.0.1:7999\"]\n",
        )
        .await
        .unwrap();
    // Node A's stale mod_revision Txn must fail without overwriting B!
    let won = storage_a
        .save_if_revision(
            "upstreams/api.toml",
            "[upstreams.api]\naddrs = [\"127.0.0.1:7004\"]\n",
            entry_a.revision,
        )
        .await
        .unwrap();
    assert_eq!(false, won);
    let latest = storage_b.fetch("upstreams/api.toml").await.unwrap();
    assert_eq!(true, latest.contains("127.0.0.1:7999"), "{latest}");

    // Stale delete_if_revision also refuses to delete B's newer write.
    let deleted = storage_a
        .delete_if_revision("upstreams/api.toml", entry_a.revision)
        .await
        .unwrap();
    assert_eq!(false, deleted);

    let entry_latest =
        storage_b.fetch_entry("upstreams/api.toml").await.unwrap();
    assert_eq!(
        true,
        storage_b
            .delete_if_revision("upstreams/api.toml", entry_latest.revision)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn test_manager_cas_race_conflict_modify_and_load_category() {
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct CasRaceStorage {
        entries: Mutex<HashMap<String, String>>,
        fail_cas: Mutex<bool>,
    }

    #[async_trait::async_trait]
    impl Storage for CasRaceStorage {
        async fn fetch(&self, key: &str) -> Result<String> {
            if let Some(val) = self.entries.lock().unwrap().get(key) {
                return Ok(val.clone());
            }
            let mut combined = String::new();
            for (k, v) in self.entries.lock().unwrap().iter() {
                if key.is_empty() || k.starts_with(key) {
                    combined.push_str(v);
                    combined.push('\n');
                }
            }
            Ok(combined)
        }
        async fn save(&self, key: &str, value: &str) -> Result<()> {
            self.entries
                .lock()
                .unwrap()
                .insert(key.to_string(), value.to_string());
            Ok(())
        }
        async fn delete(&self, key: &str) -> Result<()> {
            self.entries.lock().unwrap().remove(key);
            Ok(())
        }
        async fn fetch_entry(&self, key: &str) -> Result<crate::StoredEntry> {
            let data = self.entries.lock().unwrap().get(key).cloned();
            Ok(crate::StoredEntry {
                revision: Some(if data.is_some() { 5 } else { 0 }),
                value: data,
            })
        }
        async fn save_if_revision(
            &self,
            key: &str,
            value: &str,
            _expected_revision: Option<u64>,
        ) -> Result<bool> {
            if *self.fail_cas.lock().unwrap() {
                self.entries.lock().unwrap().insert(
                    key.to_string(),
                    "[upstreams.api]\naddrs = [\"127.0.0.1:9999\"]\n"
                        .to_string(),
                );
                return Ok(false);
            }
            self.save(key, value).await?;
            Ok(true)
        }
        async fn delete_if_revision(
            &self,
            key: &str,
            _expected_revision: Option<u64>,
        ) -> Result<bool> {
            if *self.fail_cas.lock().unwrap() {
                self.entries.lock().unwrap().insert(
                    key.to_string(),
                    "[upstreams.api]\naddrs = [\"127.0.0.1:9998\"]\n"
                        .to_string(),
                );
                return Ok(false);
            }
            self.delete(key).await?;
            Ok(true)
        }
    }

    let storage = Arc::new(CasRaceStorage {
        entries: Mutex::new(HashMap::new()),
        fail_cas: Mutex::new(true),
    });
    let manager = ConfigManager::new(storage.clone(), ConfigMode::MultiByItem);

    // Concurrent save_if_revision failure maps to Error::Conflict with latest stored value.
    let up = crate::UpstreamConf {
        addrs: vec!["127.0.0.1:8080".to_string()],
        ..Default::default()
    };
    let conflict = manager
        .update_checked_with_condition(
            Category::Upstream,
            "api",
            &up,
            None,
            Some(&EntryCondition::Absent),
        )
        .await;
    match conflict {
        Err(Error::Conflict { detail }) => {
            assert_eq!(Category::Upstream, detail.category);
            assert_eq!("api", detail.name);
            assert_eq!(true, detail.current_digest.is_some());
        },
        other => panic!("expected CAS update conflict, got {other:?}"),
    }

    // Concurrent delete_if_revision failure returns Error::Conflict.
    let conflict_del = manager
        .delete_with_condition(
            Category::Upstream,
            "api",
            Some(&EntryCondition::AnyExisting),
        )
        .await;
    assert_eq!(true, matches!(conflict_del, Err(Error::Conflict { .. })));

    // Allow CAS to pass; modify returns false for absent or no-op, true on edit.
    *storage.fail_cas.lock().unwrap() = false;
    assert_eq!(
        false,
        manager
            .modify::<crate::UpstreamConf, _>(
                Category::Upstream,
                "missing",
                |_| true
            )
            .await
            .unwrap()
    );
    assert_eq!(
        false,
        manager
            .modify::<crate::UpstreamConf, _>(Category::Upstream, "api", |_| {
                false
            })
            .await
            .unwrap()
    );
    assert_eq!(
        true,
        manager
            .modify::<crate::UpstreamConf, _>(Category::Upstream, "api", |u| {
                u.addrs = vec!["127.0.0.1:7777".to_string()];
                true
            })
            .await
            .unwrap()
    );
    assert_eq!(
        vec!["127.0.0.1:7777".to_string()],
        manager
            .get::<crate::UpstreamConf>(Category::Upstream, "api")
            .await
            .unwrap()
            .unwrap()
            .addrs
    );

    let cat = manager.load_category(Category::Upstream).await.unwrap();
    assert_eq!(true, cat.get(&Category::Upstream, "api").is_some());
    assert_eq!(
        true,
        manager
            .ensure_entry_writable(Category::Upstream, "api")
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn test_new_file_config_manager_history_dir_conflict_fallback() {
    let dir = tempfile::tempdir().unwrap();

    // Single file mode: when `<file>-history` already exists as a regular
    // file (cannot be created as a history directory), startup warns and
    // keeps going without history instead of failing.
    let single_file = dir.path().join("pingap.toml");
    std::fs::write(&single_file, "[basic]\nname = \"single\"\n").unwrap();
    let single_history = dir.path().join("pingap.toml-history");
    std::fs::write(&single_history, "not a directory").unwrap();

    let single_mgr = new_file_config_manager(&format!(
        "{}?enable_history=true",
        single_file.display()
    ))
    .unwrap();
    assert_eq!(ConfigMode::Single, *single_mgr.mode());
    assert_eq!(false, single_mgr.support_history());

    // MultiByType directory mode: also succeeds with a warning when history
    // path cannot be opened as a directory.
    let dir_conf = dir.path().join("conf");
    std::fs::create_dir_all(&dir_conf).unwrap();
    let dir_history = dir.path().join("conf-history");
    std::fs::write(&dir_history, "not a directory").unwrap();

    let by_type_mgr = new_file_config_manager(&format!(
        "{}?enable_history=true",
        dir_conf.display()
    ))
    .unwrap();
    assert_eq!(ConfigMode::MultiByType, *by_type_mgr.mode());
    assert_eq!(false, by_type_mgr.support_history());

    // MultiByItem directory mode: history creation failure remains an error.
    let err = new_file_config_manager(&format!(
        "{}?separation=true&enable_history=true",
        dir_conf.display()
    ))
    .err()
    .unwrap();
    assert_eq!(true, err.to_string().contains("is not a directory"));
}
