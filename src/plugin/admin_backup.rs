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

//! Full Backup & Restore handlers (`/api/backup`, `/api/restore`).

use super::admin::{ErrorResponse, get_request_body, is_dry_run_query};
use super::admin_security::hmac_sha256;
use http::StatusCode;
use pingap_config::{
    ConfigManager, MissingReference, PingapConfig, PingapTomlConfig,
};
use pingap_core::{HttpResponse, now_sec};
use pingap_performance::{
    TrafficPersistedState, export_traffic_persisted_state,
    import_traffic_persisted_state,
};
use pingap_util::{base64_decode, base64_encode, resolve_path, seal, unseal};
use pingora::proxy::Session;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf};
use tracing::{error, warn};

static LOG_TARGET: &str = "main::admin_backup";

const BACKUP_FORMAT_V1: &str = "pingap-backup-v1";
const BACKUP_FORMAT_ENCRYPTED_V1: &str = "pingap-backup-encrypted-v1";
const PBKDF2_ITERATIONS: u32 = 100_000;
const ACME_DIR_DEFAULT: &str = "~/.pingap/acme";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct BackupBundle {
    pub format: String,
    pub version: String,
    pub created_at: u64,
    pub config: serde_json::Value,
    #[serde(default)]
    pub acme_files: BTreeMap<String, String>,
    #[serde(default)]
    pub traffic_snapshot: Option<TrafficPersistedState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct EncryptedBackupBundle {
    pub format: String,
    pub encrypted: bool,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct BackupDryRunSummary {
    pub dry_run: bool,
    pub applied: bool,
    pub categories_changed: Vec<String>,
    pub items_added: usize,
    pub items_updated: usize,
    pub items_unchanged: usize,
    pub acme_files_count: usize,
    pub has_traffic_snapshot: bool,
}

#[derive(Deserialize, Default)]
struct BackupExportRequest {
    passphrase: Option<String>,
}

#[derive(Deserialize)]
struct RestoreRequestEnvelope {
    backup: Option<serde_json::Value>,
    bundle: Option<serde_json::Value>,
    passphrase: Option<String>,
}

fn json_error(status: StatusCode, message: impl Into<String>) -> HttpResponse {
    HttpResponse::try_from_json_status(
        &ErrorResponse {
            message: message.into(),
        },
        status,
    )
    .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail"))
}

pub(super) fn resolve_acme_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("PINGAP_ACME_DIR") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(resolve_path(trimmed));
        }
    }
    PathBuf::from(resolve_path(ACME_DIR_DEFAULT))
}

fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> [u8; 32] {
    let mut initial_input = Vec::with_capacity(salt.len() + 4);
    initial_input.extend_from_slice(salt);
    initial_input.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(password, &initial_input);
    let mut result = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (dst, src) in result.iter_mut().zip(u.iter()) {
            *dst ^= *src;
        }
    }
    result
}

fn random_bytes_from_csprng(domain: &[u8]) -> [u8; 32] {
    let token_a = nanoid::nanoid!(32);
    let token_b = nanoid::nanoid!(32);
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(now_sec().to_be_bytes());
    hasher.update(token_a.as_bytes());
    hasher.update(token_b.as_bytes());
    hasher.finalize().into()
}

fn encrypt_backup_bundle(
    bundle: &BackupBundle,
    passphrase: &str,
) -> Result<EncryptedBackupBundle, String> {
    let plaintext = serde_json::to_vec(bundle).map_err(|e| e.to_string())?;
    let salt_full = random_bytes_from_csprng(b"pingap-backup-salt");
    let nonce_full = random_bytes_from_csprng(b"pingap-backup-nonce");
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&salt_full[..16]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_full[..12]);

    let key =
        pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, PBKDF2_ITERATIONS);
    let ciphertext =
        seal(&key, nonce, &plaintext).map_err(|e| e.to_string())?;
    Ok(EncryptedBackupBundle {
        format: BACKUP_FORMAT_ENCRYPTED_V1.to_string(),
        encrypted: true,
        salt: base64_encode(salt),
        nonce: base64_encode(nonce),
        ciphertext,
    })
}

fn decrypt_backup_bundle(
    envelope: &EncryptedBackupBundle,
    passphrase: Option<&str>,
) -> Result<BackupBundle, String> {
    let passphrase =
        passphrase.filter(|val| !val.is_empty()).ok_or_else(|| {
            "passphrase is required to decrypt backup".to_string()
        })?;
    let salt = base64_decode(&envelope.salt)
        .map_err(|e| format!("invalid backup salt: {e}"))?;
    if salt.is_empty() {
        return Err("invalid backup salt".to_string());
    }
    let key =
        pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, PBKDF2_ITERATIONS);
    let plaintext = unseal(&key, &envelope.ciphertext).ok_or_else(|| {
        "failed to decrypt backup: wrong passphrase or corrupted data"
            .to_string()
    })?;
    serde_json::from_slice(&plaintext)
        .map_err(|e| format!("invalid decrypted backup JSON: {e}"))
}

fn collect_acme_files(
    acme_dir: &Path,
) -> Result<BTreeMap<String, String>, String> {
    let mut files = BTreeMap::new();
    let entries = match std::fs::read_dir(acme_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(files);
        },
        Err(err) => {
            return Err(format!(
                "failed reading ACME directory {}: {err}",
                acme_dir.display()
            ));
        },
    };
    for entry_res in entries {
        let entry = entry_res.map_err(|e| e.to_string())?;
        let path = entry.path();
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        if !meta.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.ends_with(".toml") {
            continue;
        }
        let bytes = std::fs::read(&path).map_err(|e| {
            format!("failed reading ACME file {}: {e}", path.display())
        })?;
        files.insert(name.to_string(), base64_encode(bytes));
    }
    Ok(files)
}

fn validate_acme_filename(name: &str) -> Result<&str, String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', '\0'])
        || name.contains("..")
        || name.starts_with('.')
    {
        return Err(format!("invalid ACME filename: {name:?}"));
    }
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(name),
        _ => Err(format!("unsafe ACME filename: {name:?}")),
    }
}

fn decode_and_validate_acme_files(
    files: &BTreeMap<String, String>,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut decoded = Vec::with_capacity(files.len());
    for (name, encoded) in files {
        validate_acme_filename(name)?;
        let bytes = base64_decode(encoded).map_err(|e| {
            format!("invalid base64 payload for ACME file {name:?}: {e}")
        })?;
        decoded.push((name.clone(), bytes));
    }
    Ok(decoded)
}

fn write_acme_files_secure(
    acme_dir: &Path,
    files: &[(String, Vec<u8>)],
) -> Result<(), String> {
    if files.is_empty() {
        return Ok(());
    }
    std::fs::create_dir_all(acme_dir).map_err(|e| {
        format!("failed creating ACME directory {}: {e}", acme_dir.display())
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(
            acme_dir,
            std::fs::Permissions::from_mode(0o700),
        );
    }
    for (name, bytes) in files {
        let target = acme_dir.join(name);
        std::fs::write(&target, bytes).map_err(|e| {
            format!("failed writing ACME file {}: {e}", target.display())
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                &target,
                std::fs::Permissions::from_mode(0o600),
            )
            .map_err(|e| {
                format!(
                    "failed setting 0600 permissions on {}: {e}",
                    target.display()
                )
            })?;
        }
    }
    Ok(())
}

fn extract_config_toml(value: &serde_json::Value) -> Result<String, String> {
    match value {
        serde_json::Value::String(raw) => Ok(raw.clone()),
        serde_json::Value::Object(_) => {
            toml::to_string_pretty(value).map_err(|e| {
                format!("failed serializing backup config table: {e}")
            })
        },
        _ => Err("backup config must be a TOML string or object".to_string()),
    }
}

fn insert_section_items<T: Serialize>(
    out: &mut HashMap<(&'static str, String), serde_json::Value>,
    category: &'static str,
    map: &HashMap<String, T>,
) {
    for (name, val) in map {
        if let Ok(json_val) = serde_json::to_value(val) {
            out.insert((category, name.clone()), json_val);
        }
    }
}

fn collect_config_items(
    cfg: &PingapConfig,
) -> HashMap<(&'static str, String), serde_json::Value> {
    let mut items = HashMap::new();
    if let Ok(basic_val) = serde_json::to_value(&cfg.basic) {
        items.insert(("basic", "basic".to_string()), basic_val);
    }
    insert_section_items(&mut items, "server", &cfg.servers);
    insert_section_items(&mut items, "stream", &cfg.streams);
    insert_section_items(&mut items, "location", &cfg.locations);
    insert_section_items(&mut items, "upstream", &cfg.upstreams);
    insert_section_items(&mut items, "plugin", &cfg.plugins);
    insert_section_items(&mut items, "certificate", &cfg.certificates);
    insert_section_items(&mut items, "storage", &cfg.storages);
    items
}

fn compute_diff_summary(
    current: &PingapConfig,
    candidate: &PingapConfig,
    acme_files_count: usize,
    has_traffic_snapshot: bool,
    dry_run: bool,
) -> BackupDryRunSummary {
    let current_map = collect_config_items(current);
    let new_map = collect_config_items(candidate);

    let mut categories = BTreeSet::new();
    let mut items_added = 0usize;
    let mut items_updated = 0usize;
    let mut items_unchanged = 0usize;

    for ((cat, name), new_data) in &new_map {
        match current_map.get(&(*cat, name.clone())) {
            None => {
                items_added += 1;
                categories.insert((*cat).to_string());
            },
            Some(old_data) if old_data != new_data => {
                items_updated += 1;
                categories.insert((*cat).to_string());
            },
            Some(_) => {
                items_unchanged += 1;
            },
        }
    }
    for (cat, name) in current_map.keys() {
        if !new_map.contains_key(&(*cat, name.clone())) {
            categories.insert((*cat).to_string());
        }
    }

    BackupDryRunSummary {
        dry_run,
        applied: !dry_run,
        categories_changed: categories.into_iter().collect(),
        items_added,
        items_updated,
        items_unchanged,
        acme_files_count,
        has_traffic_snapshot,
    }
}

fn parse_restore_bundle_from_bytes(
    buf: &[u8],
) -> Result<(serde_json::Value, Option<String>), String> {
    let root: serde_json::Value = serde_json::from_slice(buf)
        .map_err(|e| format!("invalid JSON request body: {e}"))?;
    if let Some(obj) = root.as_object()
        && (obj.contains_key("backup") || obj.contains_key("bundle"))
    {
        let parsed: RestoreRequestEnvelope = serde_json::from_value(root)
            .map_err(|e| format!("invalid restore payload: {e}"))?;
        let raw_backup = parsed
            .backup
            .or(parsed.bundle)
            .ok_or_else(|| "missing backup payload".to_string())?;
        let backup_val = match raw_backup {
            serde_json::Value::String(text) => serde_json::from_str(&text)
                .map_err(|e| format!("invalid backup JSON string: {e}"))?,
            other => other,
        };
        return Ok((backup_val, parsed.passphrase));
    }
    Ok((root, None))
}

fn decode_backup_value(
    backup_val: serde_json::Value,
    passphrase: Option<&str>,
) -> Result<BackupBundle, String> {
    let format = backup_val
        .get("format")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    match format {
        BACKUP_FORMAT_ENCRYPTED_V1 => {
            let encrypted: EncryptedBackupBundle =
                serde_json::from_value(backup_val).map_err(|e| {
                    format!("invalid encrypted backup bundle: {e}")
                })?;
            let inner = decrypt_backup_bundle(&encrypted, passphrase)?;
            if inner.format != BACKUP_FORMAT_V1 {
                return Err(format!(
                    "unsupported inner backup format: {}",
                    inner.format
                ));
            }
            Ok(inner)
        },
        BACKUP_FORMAT_V1 => serde_json::from_value(backup_val)
            .map_err(|e| format!("invalid backup bundle: {e}")),
        other => Err(format!("unsupported backup format: {other}")),
    }
}

pub(super) async fn export_backup_json(
    manager: &ConfigManager,
    acme_dir: &Path,
    passphrase: Option<&str>,
) -> Result<serde_json::Value, String> {
    let raw_toml = manager
        .load_all_raw()
        .await
        .map_err(|e| format!("failed reading stored config: {e}"))?;
    let acme_files = collect_acme_files(acme_dir)?;
    let traffic_snapshot = Some(export_traffic_persisted_state());
    let bundle = BackupBundle {
        format: BACKUP_FORMAT_V1.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        created_at: now_sec(),
        config: serde_json::Value::String(raw_toml),
        acme_files,
        traffic_snapshot,
    };
    if let Some(pass) = passphrase.filter(|val| !val.is_empty()) {
        let encrypted = encrypt_backup_bundle(&bundle, pass)?;
        serde_json::to_value(encrypted).map_err(|e| e.to_string())
    } else {
        serde_json::to_value(bundle).map_err(|e| e.to_string())
    }
}

pub(super) async fn restore_backup_from_bytes(
    manager: &std::sync::Arc<ConfigManager>,
    acme_dir: &Path,
    body: &[u8],
    dry_run: bool,
) -> Result<BackupDryRunSummary, String> {
    let (backup_val, passphrase) = parse_restore_bundle_from_bytes(body)?;
    let bundle = decode_backup_value(backup_val, passphrase.as_deref())?;
    let acme_decoded = decode_and_validate_acme_files(&bundle.acme_files)?;
    let config_toml = extract_config_toml(&bundle.config)?;

    let candidate_toml = PingapTomlConfig::from_toml(&config_toml)
        .map_err(|e| format!("invalid TOML config in backup: {e}"))?;
    let stored_toml = manager.load_all().await.unwrap_or_default();

    let acme_files_count = acme_decoded.len();
    let has_traffic_snapshot = bundle.traffic_snapshot.is_some();

    let (candidate_toml, summary) = tokio::task::spawn_blocking(move || {
        pingap_cache::dry_run(
            || -> Result<(PingapTomlConfig, BackupDryRunSummary), String> {
                let candidate = candidate_toml
                    .to_running_config(MissingReference::Keep)
                    .map_err(|e| e.to_string())?;
                candidate.validate().map_err(|e| e.to_string())?;

                let current = stored_toml
                    .to_running_config(MissingReference::Keep)
                    .unwrap_or_default();
                let summary = compute_diff_summary(
                    &current,
                    &candidate,
                    acme_files_count,
                    has_traffic_snapshot,
                    dry_run,
                );
                Ok((candidate_toml, summary))
            },
        )
    })
    .await
    .map_err(|e| e.to_string())??;

    if dry_run {
        return Ok(summary);
    }

    write_acme_files_secure(acme_dir, &acme_decoded)?;
    manager
        .save_all(&candidate_toml)
        .await
        .map_err(|e| format!("failed saving restored config: {e}"))?;

    if let Some(ref snapshot) = bundle.traffic_snapshot {
        import_traffic_persisted_state(snapshot);
    }

    crate::validate::apply_stored_trusted_proxies(manager).await;
    crate::process::apply_stored_traffic_config(manager).await;
    if crate::process::trigger_hot_reload(manager.clone())
        .await
        .is_none()
    {
        warn!(
            target: LOG_TARGET,
            "hot reload after restore reported no live diff or failed"
        );
    }

    Ok(summary)
}

/// `GET` / `POST /api/backup` handler.
pub(super) async fn handle_backup_request(
    session: &mut Session,
    manager: &ConfigManager,
) -> pingora::Result<HttpResponse> {
    let passphrase = if session.req_header().method == http::Method::POST {
        let body = get_request_body(session).await?;
        if body.is_empty() {
            None
        } else {
            let req: BackupExportRequest = match serde_json::from_slice(&body) {
                Ok(parsed) => parsed,
                Err(err) => {
                    return Ok(json_error(
                        StatusCode::BAD_REQUEST,
                        err.to_string(),
                    ));
                },
            };
            req.passphrase
        }
    } else {
        None
    };

    let acme_dir = resolve_acme_dir();
    match export_backup_json(manager, &acme_dir, passphrase.as_deref()).await {
        Ok(val) => Ok(HttpResponse::try_from_json(&val).unwrap_or_else(|e| {
            json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
        })),
        Err(err) => {
            error!(target: LOG_TARGET, error = err, "backup export fail");
            Ok(json_error(StatusCode::INTERNAL_SERVER_ERROR, err))
        },
    }
}

/// `POST /api/restore` handler.
pub(super) async fn handle_restore_request(
    session: &mut Session,
    manager: &std::sync::Arc<ConfigManager>,
) -> pingora::Result<HttpResponse> {
    let dry_run = is_dry_run_query(session.req_header().uri.query());
    let body = get_request_body(session).await?;
    let acme_dir = resolve_acme_dir();
    match restore_backup_from_bytes(manager, &acme_dir, &body, dry_run).await {
        Ok(summary) => Ok(HttpResponse::try_from_json(&summary)
            .unwrap_or_else(|e| {
                json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
            })),
        Err(err) => {
            error!(target: LOG_TARGET, error = err, "restore backup fail");
            Ok(json_error(StatusCode::BAD_REQUEST, err))
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_config::new_file_config_manager;
    use pretty_assertions::assert_eq;

    const SAMPLE_RAW_TOML: &str = r#"
[basic]
name = "backup-gw"
webhook_secret = "$ENV:PINGAP_BACKUP_TEST_SECRET"

[upstreams.api]
addrs = ["127.0.0.1:4001"]

[locations.api_loc]
path = "/api"
upstream = "api"
"#;

    async fn setup_manager(
        toml: &str,
    ) -> (tempfile::TempDir, std::sync::Arc<ConfigManager>) {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, toml).unwrap();
        let manager = std::sync::Arc::new(
            new_file_config_manager(file.to_str().unwrap()).unwrap(),
        );
        let parsed = manager.load_all().await.unwrap();
        let running = parsed.to_running_config(MissingReference::Keep).unwrap();
        manager.set_current_config(running);
        (dir, manager)
    }

    #[tokio::test]
    async fn test_backup_export_and_restore_preserves_env_and_acme() {
        let _sim_lock = crate::plugin::admin::ROUTE_SIM_TEST_LOCK.lock().await;
        let (_src_dir, src_manager) = setup_manager(SAMPLE_RAW_TOML).await;
        let src_acme = tempfile::tempdir().unwrap();
        let acme_file = src_acme.path().join("example.com.toml");
        std::fs::write(&acme_file, b"cert = \"pem-data\"\n").unwrap();

        let exported = export_backup_json(
            &src_manager,
            src_acme.path(),
            Some("s3cret-pass"),
        )
        .await
        .unwrap();
        assert_eq!("pingap-backup-encrypted-v1", exported["format"]);
        assert_eq!(true, exported["encrypted"]);

        let (_dst_dir, dst_manager) = setup_manager(
            r#"
[basic]
name = "empty-gw"
"#,
        )
        .await;
        let dst_acme = tempfile::tempdir().unwrap();

        // Missing or wrong passphrase rejected cleanly.
        let wrong_req = serde_json::to_vec(&serde_json::json!({
            "backup": exported,
            "passphrase": "wrong",
        }))
        .unwrap();
        let err = restore_backup_from_bytes(
            &dst_manager,
            dst_acme.path(),
            &wrong_req,
            true,
        )
        .await
        .unwrap_err();
        assert!(err.contains("decrypt"), "{err}");

        // Dry run returns accurate summary without mutating destination.
        let ok_req = serde_json::to_vec(&serde_json::json!({
            "backup": exported,
            "passphrase": "s3cret-pass",
        }))
        .unwrap();
        let preview = restore_backup_from_bytes(
            &dst_manager,
            dst_acme.path(),
            &ok_req,
            true,
        )
        .await
        .unwrap();
        assert_eq!(true, preview.dry_run);
        assert_eq!(false, preview.applied);
        assert_eq!(1, preview.acme_files_count);
        assert_eq!(true, preview.has_traffic_snapshot);
        assert_eq!(2, preview.items_added);
        assert_eq!(1, preview.items_updated);
        assert!(!dst_acme.path().join("example.com.toml").exists());

        // Apply restore and verify raw $ENV: preserved and ACME file restored.
        let applied = restore_backup_from_bytes(
            &dst_manager,
            dst_acme.path(),
            &ok_req,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, applied.dry_run);
        assert_eq!(true, applied.applied);
        let raw_after = dst_manager.load_all_raw().await.unwrap();
        assert!(
            raw_after.contains("$ENV:PINGAP_BACKUP_TEST_SECRET"),
            "{raw_after}"
        );
        let restored_acme = dst_acme.path().join("example.com.toml");
        assert!(restored_acme.is_file());
        assert_eq!(
            b"cert = \"pem-data\"\n".to_vec(),
            std::fs::read(&restored_acme).unwrap()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&restored_acme)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(0o600, mode);
        }
    }

    #[tokio::test]
    async fn test_restore_rejects_acme_path_traversal_before_writes() {
        let (_dir, manager) = setup_manager("[basic]\nname = \"old\"\n").await;
        let acme_dir = tempfile::tempdir().unwrap();

        for bad_name in [
            "../escape.toml",
            "sub/a.toml",
            "a\\b.toml",
            "..",
            ".hidden.toml",
        ] {
            let payload = serde_json::to_vec(&serde_json::json!({
                "bundle": {
                    "format": "pingap-backup-v1",
                    "version": "0.18.0",
                    "created_at": 1_700_000_000u64,
                    "config": "[basic]\nname = \"new\"\n",
                    "acme_files": {
                        bad_name: base64_encode(b"secret")
                    },
                    "traffic_snapshot": null
                }
            }))
            .unwrap();
            let err = restore_backup_from_bytes(
                &manager,
                acme_dir.path(),
                &payload,
                false,
            )
            .await
            .unwrap_err();
            assert!(err.contains("ACME filename"), "{bad_name}: {err}");
        }
        let still_old = manager.load_all_raw().await.unwrap();
        assert!(still_old.contains("old"), "{still_old}");
    }
}
