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

use super::cli::Args;
use crate::{plugin, validate};
use crossbeam_channel::Receiver;
use pingap_config::{ConfigManager, ETCD_PROTOCOL, PingapConfig};
use std::collections::HashMap;
use std::error::Error;
use std::sync::Arc;

pub(super) async fn migrate_config_layout(config_manager: &ConfigManager) {
    match config_manager.migrate_layout().await {
        Ok(retired) => {
            for item in retired {
                // use println because log is not init during normal startup
                println!("config layout migrated: {item}");
            }
        },
        Err(e) => {
            println!("config layout migration fail, {e}");
        },
    }
}

/// Loads the config on a runtime of its own. `migrate_layout` is for a
/// process that is going to run with it; a command that only reads the
/// config (`--test`, `--to-hcl`, `--to-kdl`, `--sync`) must leave the
/// storage as it found it.
///
/// Gives the config with every `includes` replaced by what it names and
/// every `$ENV:` or `$FILE:` reference by what it stands for, which is the
/// one to run with, and the document it was read from, which is the one
/// to print (`--to-hcl`, `--to-kdl`). Only the first has to read
/// as a config: an entry may take a required field, the `addrs` of an
/// upstream, from its include.
pub(super) fn get_config(
    config_manager: Arc<ConfigManager>,
    migrate_layout: bool,
    missing: pingap_config::MissingReference,
) -> Receiver<
    Result<
        (PingapConfig, pingap_config::PingapTomlConfig),
        pingap_config::Error,
    >,
> {
    let (s, r) = crossbeam_channel::bounded(0);
    std::thread::spawn(move || {
        let result = tokio::runtime::Runtime::new()
            .map_err(|e| pingap_config::Error::Invalid {
                message: e.to_string(),
            })
            .and_then(|rt| {
                rt.block_on(async move {
                    // Before the first read, and before anything can write:
                    // fold any layout left over from a previous `ConfigMode`
                    // into the current one. Failing here must not be fatal - a
                    // read only config directory holding a single old layout
                    // loads perfectly well, and used to.
                    if migrate_layout {
                        migrate_config_layout(&config_manager).await;
                    }
                    let config = config_manager.load_all().await?;
                    let resolved = config.to_running_config(missing)?;
                    Ok((resolved, config))
                })
            });
        if let Err(e) = s.send(result) {
            // use println because log is not init
            println!("sender fail, {e}");
        }
    });
    r
}

fn has_incomplete_include(config: &PingapConfig) -> bool {
    let has_inc = |includes: &Option<Vec<String>>| {
        includes.as_ref().is_some_and(|list| !list.is_empty())
    };
    config
        .upstreams
        .values()
        .any(|u| u.addrs.is_empty() && has_inc(&u.includes))
        || config
            .servers
            .values()
            .any(|s| s.addr.trim().is_empty() && has_inc(&s.includes))
        || config
            .streams
            .values()
            .any(|s| s.addr.trim().is_empty() && has_inc(&s.includes))
}

/// The config as it is written, includes left in place, for `--to-hcl`
/// and `--to-kdl`. Through the typed config where the document reads as
/// one, which is the form these commands have always printed; an entry
/// that is only complete with its include does not, and then the document
/// is printed as it is stored.
pub(super) fn as_written_toml(
    stored: &pingap_config::PingapTomlConfig,
) -> Result<String, Box<dyn Error>> {
    match stored.to_pingap_config(false) {
        Ok(config) if !has_incomplete_include(&config) => {
            Ok(toml::to_string_pretty(&config)?)
        },
        _ => Ok(stored.to_toml()?),
    }
}

/// The difference between `config` and the configuration at `other`, as
/// [`PingapConfig::diff`] writes it: what `other` adds, removes and
/// changes. Only reads `other`: its layout is left as it is.
pub(super) fn diff_config(
    config: PingapConfig,
    other: String,
) -> Receiver<Result<Vec<String>, pingap_config::Error>> {
    let (s, r) = crossbeam_channel::bounded(0);
    std::thread::spawn(move || {
        let result = tokio::runtime::Runtime::new()
            .map_err(|e| pingap_config::Error::Invalid {
                message: e.to_string(),
            })
            .and_then(|rt| {
                rt.block_on(async {
                    // A path that is not there reads as a configuration
                    // with nothing in it, and the difference to that is
                    // every entry removed.
                    let path = other.split_once('?').map_or(&*other, |v| v.0);
                    if !other.starts_with(ETCD_PROTOCOL)
                        && !std::path::Path::new(&pingap_util::resolve_path(
                            path,
                        ))
                        .exists()
                    {
                        return Err(pingap_config::Error::Invalid {
                            message: format!("{path} does not exist"),
                        });
                    }
                    // A directory is opened without the parameters of
                    // its address: they say how it is written to, and
                    // `enable_history` makes the directory of the
                    // history. Reading takes any layout as it is.
                    let address = if other.starts_with(ETCD_PROTOCOL) {
                        other.as_str()
                    } else {
                        path
                    };
                    let manager = pingap_config::new_config_manager(address)?;
                    let raw = manager.load_all_raw().await?;
                    // An etcd prefix with a slip in it is there, and has
                    // nothing under it.
                    if raw.trim().is_empty() {
                        return Err(pingap_config::Error::Invalid {
                            message: format!(
                                "{path} has no configuration in it"
                            ),
                        });
                    }
                    let other_config =
                        pingap_config::PingapTomlConfig::from_toml(&raw)?
                            .to_running_config(
                                pingap_config::MissingReference::Keep,
                            )?;
                    Ok(config.diff(&other_config).1)
                })
            });
        if let Err(e) = s.send(result) {
            println!("sender fail, {e}");
        }
    });
    r
}

fn location_has_unresolved_route_ref(
    loc: &pingap_config::LocationConf,
) -> bool {
    [
        loc.rewrite.as_deref(),
        loc.path.as_deref(),
        loc.host.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|value| pingap_config::is_reference(value.trim()))
}

pub(super) fn validate_for_sync(
    config: &PingapConfig,
    stored: &pingap_config::PingapTomlConfig,
    strict: bool,
) -> Result<(), Box<dyn Error>> {
    validate::check_unknown_keys_with_strict(stored, strict)?;
    config.validate()?;
    plugin::validate_plugin_names_for_sync(config)?;
    let sync_locations: HashMap<String, pingap_config::LocationConf> = config
        .locations
        .iter()
        .filter(|(_, loc)| !location_has_unresolved_route_ref(loc))
        .map(|(name, loc)| (name.clone(), loc.clone()))
        .collect();
    if !sync_locations.is_empty() {
        let loc_cfg = PingapConfig {
            locations: sync_locations,
            ..Default::default()
        };
        validate::validate_locations(&loc_cfg)?;
    }
    Ok(())
}

pub(super) fn sync_config(
    config_manager: Arc<ConfigManager>,
    path: String,
) -> Receiver<Result<(), pingap_config::Error>> {
    let (s, r) = crossbeam_channel::bounded(0);
    std::thread::spawn(move || {
        let result = tokio::runtime::Runtime::new()
            .map_err(|e| pingap_config::Error::Invalid {
                message: e.to_string(),
            })
            .and_then(|rt| {
                rt.block_on(pingap_config::sync_to_path(config_manager, &path))
            });
        if let Err(e) = s.send(result) {
            // use println because log is not init
            println!("sender fail, {e}");
        }
    });
    r
}

fn format_import_output(
    converted: &pingap_config::import::ImportResult,
    to_hcl: bool,
    to_kdl: bool,
) -> Result<String, Box<dyn Error>> {
    if to_hcl {
        let mut hcl = pingap_config::hcl::convert_toml_to_hcl(&converted.toml)?;
        if !converted.warnings.is_empty() {
            let mut header = String::new();
            for w in &converted.warnings {
                header.push_str(&format!("# TODO: {w}\n"));
            }
            hcl = format!("{header}\n{hcl}");
        }
        return Ok(hcl);
    }
    if to_kdl {
        let mut kdl = pingap_config::kdl::convert_toml_to_kdl(&converted.toml)?;
        if !converted.warnings.is_empty() {
            let mut header = String::new();
            for w in &converted.warnings {
                header.push_str(&format!("// TODO: {w}\n"));
            }
            kdl = format!("{header}\n{kdl}");
        }
        return Ok(kdl);
    }
    Ok(converted.toml.clone())
}

pub(super) fn handle_import_args(args: &Args) -> Result<bool, Box<dyn Error>> {
    let (path, is_nginx) = if let Some(path) = args.from_nginx.as_deref() {
        (path, true)
    } else if let Some(path) = args.from_caddy.as_deref() {
        (path, false)
    } else {
        return Ok(false);
    };
    let target = std::path::Path::new(path);
    let converted = if is_nginx {
        pingap_config::import::convert_nginx_path_to_toml(target)
    } else {
        pingap_config::import::convert_caddy_path_to_toml(target)
    }?;
    for warning in &converted.warnings {
        eprintln!("warning: {warning}");
    }
    let output = format_import_output(&converted, args.to_hcl, args.to_kdl)?;
    print!("{output}");
    Ok(true)
}

fn export_local_ca_to_path(
    ca_dir: &std::path::Path,
    export_path: &std::path::Path,
) -> Result<String, Box<dyn Error>> {
    let written =
        pingap_certificate::export_local_ca_cert(ca_dir, export_path)?;
    Ok(pingap_certificate::local_ca_trust_instructions(&written))
}

pub(super) fn handle_local_ca_export_arg(
    args: &Args,
) -> Result<bool, Box<dyn Error>> {
    let Some(export_path) = args.local_ca_export.as_deref() else {
        return Ok(false);
    };
    let instructions = export_local_ca_to_path(
        &pingap_certificate::default_local_ca_dir(),
        std::path::Path::new(export_path),
    )?;
    print!("{instructions}");
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    /// An entry may take a required field from its include, the `addrs`
    /// of an upstream for one. Such a config only reads as a whole with
    /// the includes put in, which is all a start may ask of it; printed,
    /// it keeps them.
    #[test]
    fn test_config_that_is_complete_only_with_its_include() {
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        std::fs::write(
            file.path(),
            r#"
[upstreams.api]
includes = ["pool"]

[storages.pool]
category = "config"
value = 'addrs = ["127.0.0.1:9001"]'
"#,
        )
        .unwrap();
        let manager = Arc::new(
            pingap_config::new_config_manager(&file.path().to_string_lossy())
                .unwrap(),
        );
        let (config, stored) =
            get_config(manager, false, pingap_config::MissingReference::Refuse)
                .recv()
                .unwrap()
                .unwrap();
        assert_eq!(
            vec!["127.0.0.1:9001".to_string()],
            config.upstreams["api"].addrs
        );
        let unexpanded = stored.to_pingap_config(false).unwrap();
        assert_eq!(true, unexpanded.upstreams["api"].addrs.is_empty());
        assert_eq!(true, unexpanded.validate().is_err());

        let text = as_written_toml(&stored).unwrap();
        assert_eq!(true, text.contains(r#"includes = ["pool"]"#), "{text}");
        assert_eq!(false, text.contains("addrs = []"), "{text}");
        let kdl = pingap_config::kdl::convert_toml_to_kdl(&text).unwrap();
        assert_eq!(true, kdl.contains(r#"includes "pool""#), "{kdl}");
        assert_eq!(false, kdl.contains("addrs \"127"), "{kdl}");
        let hcl = pingap_config::hcl::convert_toml_to_hcl(&text).unwrap();
        assert_eq!(true, hcl.contains("includes"), "{hcl}");
    }

    #[test]
    fn test_local_ca_export_instructions() {
        let ca_dir = tempfile::tempdir().unwrap();
        let out_dir = tempfile::tempdir().unwrap();
        let out_file = out_dir.path().join("pingap-local-ca.pem");
        let instructions =
            export_local_ca_to_path(ca_dir.path(), &out_file).unwrap();
        assert!(out_file.is_file());
        let pem = std::fs::read_to_string(&out_file).unwrap();
        assert!(pem.contains("BEGIN CERTIFICATE"));
        assert!(!pem.contains("PRIVATE KEY"));
        assert!(instructions.contains("pingap-local-ca.pem"));
    }

    #[test]
    fn test_sync_allows_kept_references_and_other_build_settings_while_validating_plugin_names()
     {
        struct ResetTrustedProxies;
        impl Drop for ResetTrustedProxies {
            fn drop(&mut self) {
                pingap_core::set_trusted_proxies(&None);
            }
        }
        let _proxy_lock =
            crate::validate::TRUSTED_PROXIES_TEST_LOCK.blocking_lock();
        let _reset = ResetTrustedProxies;

        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.toml");
        let dst = dir.path().join("dst.toml");
        let src_toml = r#"
[basic]
webhook_min_level = "$ENV:PINGAP_SYNC_WH_LEVEL"
log_compress_algorithm = "$ENV:PINGAP_SYNC_LOG_ALG"
webhook_headers = ["$ENV:PINGAP_SYNC_WH_HDR"]
pyroscope = "http://pyroscope.internal:4040"
sentry = "https://key@sentry.internal/1"

[upstreams.api]
addrs = ["127.0.0.1:9001"]
send_proxy_protocol = "$ENV:PINGAP_SYNC_PP"
h1_upgrade = "$ENV:PINGAP_SYNC_H1"
discovery = "$ENV:PINGAP_SYNC_DISC"

[plugins.opt]
category = "image_optim"

[plugins.rate_sync]
category = "limit"
mode = "exact"
cluster_sync = true
max = 10

[locations.api]
upstream = "api"
path = "/api"
plugins = ["opt", "rate_sync"]

[servers.web]
addr = "127.0.0.1:8443"
global_certificates = true
tls_min_version = "TLSv1.2"
tls_ciphersuites = "TLS_AES_256_GCM_SHA384"
prometheus_metrics = "/metrics"
otlp_exporter = "http://otel.internal:4317"
locations = ["api"]

[certificates.a]
is_default = true
tls_client_auth = "none"

[certificates.b]
is_default = true
"#;
        std::fs::write(&src, src_toml).unwrap();

        super::super::run_with_args([
            "pingap",
            "-c",
            &src.to_string_lossy(),
            "--sync",
            &dst.to_string_lossy(),
        ])
        .unwrap();

        let synced = std::fs::read_to_string(&dst).unwrap();
        assert_eq!(
            true,
            synced.contains("$ENV:PINGAP_SYNC_WH_LEVEL"),
            "{synced}"
        );
        assert_eq!(
            true,
            synced.contains("$ENV:PINGAP_SYNC_LOG_ALG"),
            "{synced}"
        );
        assert_eq!(true, synced.contains("image_optim"), "{synced}");

        let stored =
            pingap_config::PingapTomlConfig::from_toml(src_toml).unwrap();
        let cfg = stored
            .to_running_config(pingap_config::MissingReference::Keep)
            .unwrap();
        validate_for_sync(&cfg, &stored, true).unwrap();

        // Undefined location plugin still fails sync validation.
        let bad_toml = format!(
            "{src_toml}\n[locations.broken]\nupstream = \"api\"\nplugins = [\"no_such_plugin\"]\n"
        );
        let bad_stored =
            pingap_config::PingapTomlConfig::from_toml(&bad_toml).unwrap();
        let bad_cfg = bad_stored
            .to_running_config(pingap_config::MissingReference::Keep)
            .unwrap();
        let err = validate_for_sync(&bad_cfg, &bad_stored, false)
            .unwrap_err()
            .to_string();
        assert_eq!(true, err.contains("no_such_plugin"), "{err}");

        // Unknown keys with `strict = true` still fail sync validation.
        let unknown_toml =
            src_toml.replacen("[basic]\n", "[basic]\nunknown_opt = 1\n", 1);
        let unknown_stored =
            pingap_config::PingapTomlConfig::from_toml(&unknown_toml).unwrap();
        let unknown_cfg = unknown_stored
            .to_running_config(pingap_config::MissingReference::Keep)
            .unwrap();
        assert_eq!(
            true,
            validate_for_sync(&unknown_cfg, &unknown_stored, true).is_err()
        );

        // `validate_for_sync` allows `pingap:admin` and `$ENV:`/`$FILE:` plugin names and
        // unresolved `rewrite`/`path`/`host` refs even without `--admin`, while still
        // validating concrete location routes via `validate_locations`.
        let sync_ref_toml = format!(
            r#"{src_toml}
[locations.admin_loc]
path = "/admin"
plugins = ["pingap:admin", "$ENV:PINGAP_SYNC_PLUGIN"]

[locations.ref_route]
upstream = "api"
path = "$ENV:PINGAP_SYNC_PATH"
host = "$FILE:/tmp/sync-host"
rewrite = "$ENV:PINGAP_SYNC_REWRITE"
"#
        );
        let sync_ref_stored =
            pingap_config::PingapTomlConfig::from_toml(&sync_ref_toml).unwrap();
        let sync_ref_cfg = sync_ref_stored
            .to_running_config(pingap_config::MissingReference::Keep)
            .unwrap();
        validate_for_sync(&sync_ref_cfg, &sync_ref_stored, true).unwrap();

        let bad_loc_toml = format!(
            r#"{src_toml}
[locations.bad_path]
upstream = "api"
path = "~[unclosed"
"#
        );
        let bad_loc_stored =
            pingap_config::PingapTomlConfig::from_toml(&bad_loc_toml).unwrap();
        let bad_loc_cfg = bad_loc_stored
            .to_running_config(pingap_config::MissingReference::Keep)
            .unwrap();
        assert!(
            validate_for_sync(&bad_loc_cfg, &bad_loc_stored, true).is_err()
        );

        let bad_rewrite_toml = format!(
            r#"{src_toml}
[locations.bad_rewrite]
upstream = "api"
path = "/bad"
rewrite = "^([unclosed /$1"
"#
        );
        let bad_rewrite_stored =
            pingap_config::PingapTomlConfig::from_toml(&bad_rewrite_toml)
                .unwrap();
        let bad_rewrite_cfg = bad_rewrite_stored
            .to_running_config(pingap_config::MissingReference::Keep)
            .unwrap();
        assert!(
            validate_for_sync(&bad_rewrite_cfg, &bad_rewrite_stored, true)
                .is_err()
        );
    }

    #[test]
    fn test_handle_import_args_directory_and_formats() {
        let dir = tempfile::tempdir().unwrap();
        let nginx_dir = dir.path().join("nginx");
        std::fs::create_dir_all(nginx_dir.join("conf.d")).unwrap();
        std::fs::write(
            nginx_dir.join("nginx.conf"),
            "http { include conf.d/*.conf; }",
        )
        .unwrap();
        std::fs::write(
            nginx_dir.join("conf.d/app.conf"),
            "server { listen 80; server_name dir.test; location / { proxy_pass http://127.0.0.1:8080; } }",
        )
        .unwrap();

        let args = Args {
            from_nginx: Some(nginx_dir.to_string_lossy().into_owned()),
            ..Default::default()
        };
        assert_eq!(true, handle_import_args(&args).unwrap());

        let converted =
            pingap_config::import::convert_nginx_path_to_toml(&nginx_dir)
                .unwrap();
        let hcl = format_import_output(&converted, true, false).unwrap();
        assert_eq!(true, hcl.contains("dir.test"));
        let kdl = format_import_output(&converted, false, true).unwrap();
        assert_eq!(true, kdl.contains("dir.test"));
    }
}
