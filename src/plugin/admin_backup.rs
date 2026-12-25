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
use async_trait::async_trait;
use http::StatusCode;
use pingap_certificate::default_local_ca_dir;
use pingap_config::{
    BasicConf, ConfigManager, MissingReference, PingapConfig, PingapTomlConfig,
};
use pingap_core::{BackgroundTask, HttpResponse, now_sec};
use pingap_performance::{
    TrafficPersistedState, export_traffic_persisted_state,
    import_traffic_persisted_state,
};
use pingap_util::{
    base64_decode, base64_encode, format_duration, resolve_path, seal, unseal,
};
use pingora::proxy::Session;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, UNIX_EPOCH};
use tracing::{error, warn};

static LOG_TARGET: &str = "main::admin_backup";

const BACKUP_FORMAT_V1: &str = "pingap-backup-v1";
const BACKUP_FORMAT_ENCRYPTED_V1: &str = "pingap-backup-encrypted-v1";
const PBKDF2_ITERATIONS: u32 = 100_000;
const ACME_DIR_DEFAULT: &str = "~/.pingap/acme";
const LOCAL_CA_CERT_FILENAME: &str = "rootCA.pem";
const LOCAL_CA_KEY_FILENAME: &str = "rootCA-key.pem";
const AUTO_BACKUP_DIR_DEFAULT: &str = "~/.pingap/backups";
const AUTO_BACKUP_DEFAULT_MAX_COUNT: usize = 7;
const AUTO_BACKUP_FILE_PREFIX: &str = "pingap-backup-";
const AUTO_BACKUP_FILE_SUFFIX: &str = ".json";
const AUTO_BACKUP_MAX_MEMORY_DIRS: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct BackupBundle {
    pub format: String,
    pub version: String,
    pub created_at: u64,
    pub config: serde_json::Value,
    #[serde(default)]
    pub acme_files: BTreeMap<String, String>,
    #[serde(default)]
    pub local_ca_files: BTreeMap<String, String>,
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
    #[serde(default)]
    pub items_removed: usize,
    pub items_unchanged: usize,
    pub acme_files_count: usize,
    #[serde(default)]
    pub local_ca_files_count: usize,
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

fn is_safe_single_filename(name: &str) -> bool {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', '\0'])
        || name.contains("..")
        || name.starts_with('.')
    {
        return false;
    }
    let mut components = Path::new(name).components();
    matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(_)), None)
    )
}

fn read_non_symlink_file(
    path: &Path,
    label: &str,
) -> Result<Option<Vec<u8>>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        },
        Err(err) => {
            return Err(format!(
                "failed reading {label} metadata {}: {err}",
                path.display()
            ));
        },
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(None);
    }
    let bytes = std::fs::read(path).map_err(|e| {
        format!("failed reading {label} file {}: {e}", path.display())
    })?;
    Ok(Some(bytes))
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
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.starts_with('.') || !name.ends_with(".toml") {
            continue;
        }
        if let Some(bytes) = read_non_symlink_file(&path, "ACME")? {
            files.insert(name.to_string(), base64_encode(bytes));
        }
    }
    Ok(files)
}

fn collect_local_ca_files(
    ca_dir: &Path,
) -> Result<BTreeMap<String, String>, String> {
    let mut files = BTreeMap::new();
    for name in [LOCAL_CA_CERT_FILENAME, LOCAL_CA_KEY_FILENAME] {
        let path = ca_dir.join(name);
        if let Some(bytes) = read_non_symlink_file(&path, "local CA")? {
            files.insert(name.to_string(), base64_encode(bytes));
        }
    }
    Ok(files)
}

fn validate_acme_filename(name: &str) -> Result<&str, String> {
    if !is_safe_single_filename(name) || !name.ends_with(".toml") {
        return Err(format!("invalid ACME filename: {name:?}"));
    }
    Ok(name)
}

fn local_ca_file_mode(name: &str) -> Result<u32, String> {
    if !is_safe_single_filename(name) {
        return Err(format!("invalid local CA filename: {name:?}"));
    }
    match name {
        LOCAL_CA_CERT_FILENAME => Ok(0o644),
        LOCAL_CA_KEY_FILENAME => Ok(0o600),
        _ => Err(format!("invalid local CA filename: {name:?}")),
    }
}

fn decode_and_validate_acme_files(
    files: &BTreeMap<String, String>,
) -> Result<Vec<(String, Vec<u8>, u32)>, String> {
    let mut decoded = Vec::with_capacity(files.len());
    for (name, encoded) in files {
        validate_acme_filename(name)?;
        let bytes = base64_decode(encoded).map_err(|e| {
            format!("invalid base64 payload for ACME file {name:?}: {e}")
        })?;
        decoded.push((name.clone(), bytes, 0o600));
    }
    Ok(decoded)
}

fn decode_and_validate_local_ca_files(
    files: &BTreeMap<String, String>,
) -> Result<Vec<(String, Vec<u8>, u32)>, String> {
    let mut decoded = Vec::with_capacity(files.len());
    for (name, encoded) in files {
        let mode = local_ca_file_mode(name)?;
        let bytes = base64_decode(encoded).map_err(|e| {
            format!("invalid base64 payload for local CA file {name:?}: {e}")
        })?;
        decoded.push((name.clone(), bytes, mode));
    }
    Ok(decoded)
}

fn write_single_file_atomic(
    dir: &Path,
    name: &str,
    bytes: &[u8],
    mode: u32,
    label: &str,
) -> Result<(), String> {
    let target = dir.join(name);
    if let Ok(meta) = std::fs::symlink_metadata(&target)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to write {label} file through symlink {}",
            target.display()
        ));
    }
    let tmp = dir.join(format!(".{name}.tmp-{}", nanoid::nanoid!(12)));
    let write_res: Result<(), String> = (|| {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&tmp)
                .map_err(|e| {
                    format!(
                        "failed creating temporary {label} file {}: {e}",
                        tmp.display()
                    )
                })?
        };
        #[cfg(not(unix))]
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| {
                format!(
                    "failed creating temporary {label} file {}: {e}",
                    tmp.display()
                )
            })?;
        file.write_all(bytes).map_err(|e| {
            format!("failed writing {label} file {}: {e}", tmp.display())
        })?;
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                &tmp,
                std::fs::Permissions::from_mode(mode),
            )
            .map_err(|e| {
                format!(
                    "failed setting {mode:o} permissions on {}: {e}",
                    tmp.display()
                )
            })?;
        }
        std::fs::rename(&tmp, &target).map_err(|e| {
            format!("failed committing {label} file {}: {e}", target.display())
        })
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_res
}

fn write_dir_files_atomic(
    dir: &Path,
    files: &[(String, Vec<u8>, u32)],
    label: &str,
) -> Result<(), String> {
    if files.is_empty() {
        return Ok(());
    }
    if let Ok(meta) = std::fs::symlink_metadata(dir)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to write {label} files into symlink directory {}",
            dir.display()
        ));
    }
    std::fs::create_dir_all(dir).map_err(|e| {
        format!("failed creating {label} directory {}: {e}", dir.display())
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(
            dir,
            std::fs::Permissions::from_mode(0o700),
        );
    }
    for (name, bytes, mode) in files {
        write_single_file_atomic(dir, name, bytes, *mode, label)?;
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
    local_ca_files_count: usize,
    has_traffic_snapshot: bool,
    dry_run: bool,
) -> BackupDryRunSummary {
    let current_map = collect_config_items(current);
    let new_map = collect_config_items(candidate);

    let mut categories = BTreeSet::new();
    let mut items_added = 0usize;
    let mut items_updated = 0usize;
    let mut items_removed = 0usize;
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
            items_removed += 1;
            categories.insert((*cat).to_string());
        }
    }

    BackupDryRunSummary {
        dry_run,
        applied: !dry_run,
        categories_changed: categories.into_iter().collect(),
        items_added,
        items_updated,
        items_removed,
        items_unchanged,
        acme_files_count,
        local_ca_files_count,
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

struct PreparedRestore {
    candidate_toml: PingapTomlConfig,
    acme_decoded: Vec<(String, Vec<u8>, u32)>,
    local_ca_decoded: Vec<(String, Vec<u8>, u32)>,
    traffic_snapshot: Option<TrafficPersistedState>,
    summary: BackupDryRunSummary,
}

fn prepare_restore_sync(
    body: &[u8],
    passphrase_override: Option<&str>,
    stored_toml: &PingapTomlConfig,
    dry_run: bool,
) -> Result<PreparedRestore, String> {
    let (backup_val, parsed_passphrase) =
        parse_restore_bundle_from_bytes(body)?;
    let effective_passphrase =
        passphrase_override.or(parsed_passphrase.as_deref());
    let bundle = decode_backup_value(backup_val, effective_passphrase)?;
    let acme_decoded = decode_and_validate_acme_files(&bundle.acme_files)?;
    let local_ca_decoded =
        decode_and_validate_local_ca_files(&bundle.local_ca_files)?;
    let config_toml = extract_config_toml(&bundle.config)?;

    let candidate_toml = PingapTomlConfig::from_toml(&config_toml)
        .map_err(|e| format!("invalid TOML config in backup: {e}"))?;
    let acme_files_count = acme_decoded.len();
    let local_ca_files_count = local_ca_decoded.len();
    let has_traffic_snapshot = bundle.traffic_snapshot.is_some();

    let summary =
        pingap_cache::dry_run(|| -> Result<BackupDryRunSummary, String> {
            crate::validate::validate_stored(&candidate_toml)
                .map_err(|e| e.to_string())?;
            let candidate = candidate_toml
                .to_running_config(MissingReference::Keep)
                .map_err(|e| e.to_string())?;
            let current = stored_toml
                .to_running_config(MissingReference::Keep)
                .unwrap_or_default();
            Ok(compute_diff_summary(
                &current,
                &candidate,
                acme_files_count,
                local_ca_files_count,
                has_traffic_snapshot,
                dry_run,
            ))
        })?;

    Ok(PreparedRestore {
        candidate_toml,
        acme_decoded,
        local_ca_decoded,
        traffic_snapshot: bundle.traffic_snapshot,
        summary,
    })
}

pub(super) async fn export_backup_json(
    manager: &ConfigManager,
    acme_dir: &Path,
    local_ca_dir: &Path,
    passphrase: Option<&str>,
) -> Result<serde_json::Value, String> {
    let raw_toml = manager
        .load_all_raw()
        .await
        .map_err(|e| format!("failed reading stored config: {e}"))?;
    let acme_dir = acme_dir.to_path_buf();
    let local_ca_dir = local_ca_dir.to_path_buf();
    let passphrase =
        passphrase.filter(|val| !val.is_empty()).map(str::to_string);
    let traffic_snapshot = Some(export_traffic_persisted_state());

    tokio::task::spawn_blocking(move || {
        let acme_files = collect_acme_files(&acme_dir)?;
        let local_ca_files = collect_local_ca_files(&local_ca_dir)?;
        let bundle = BackupBundle {
            format: BACKUP_FORMAT_V1.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            created_at: now_sec(),
            config: serde_json::Value::String(raw_toml),
            acme_files,
            local_ca_files,
            traffic_snapshot,
        };
        if let Some(pass) = passphrase.as_deref() {
            let encrypted = encrypt_backup_bundle(&bundle, pass)?;
            serde_json::to_value(encrypted).map_err(|e| e.to_string())
        } else {
            serde_json::to_value(bundle).map_err(|e| e.to_string())
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

pub(super) async fn restore_backup_from_bytes(
    manager: &std::sync::Arc<ConfigManager>,
    acme_dir: &Path,
    local_ca_dir: &Path,
    plugin: Option<&super::admin::AdminServe>,
    body: &[u8],
    dry_run: bool,
) -> Result<BackupDryRunSummary, String> {
    restore_backup_from_bytes_with_passphrase(
        manager,
        acme_dir,
        local_ca_dir,
        plugin,
        body,
        None,
        dry_run,
    )
    .await
}

async fn restore_backup_from_bytes_with_passphrase(
    manager: &std::sync::Arc<ConfigManager>,
    acme_dir: &Path,
    local_ca_dir: &Path,
    plugin: Option<&super::admin::AdminServe>,
    body: &[u8],
    passphrase_override: Option<&str>,
    dry_run: bool,
) -> Result<BackupDryRunSummary, String> {
    let stored_toml = manager.load_all().await.unwrap_or_default();
    let body_owned = body.to_vec();
    let passphrase_owned = passphrase_override.map(str::to_string);
    let prepared = tokio::task::spawn_blocking(move || {
        prepare_restore_sync(
            &body_owned,
            passphrase_owned.as_deref(),
            &stored_toml,
            dry_run,
        )
    })
    .await
    .map_err(|e| e.to_string())??;

    if dry_run {
        return Ok(prepared.summary);
    }

    let pre_snapshot = manager.load_all().await.ok();
    manager
        .save_all(&prepared.candidate_toml)
        .await
        .map_err(|e| format!("failed saving restored config: {e}"))?;

    let acme_dir = acme_dir.to_path_buf();
    let local_ca_dir = local_ca_dir.to_path_buf();
    let acme_decoded = prepared.acme_decoded;
    let local_ca_decoded = prepared.local_ca_decoded;
    tokio::task::spawn_blocking(move || {
        write_dir_files_atomic(&acme_dir, &acme_decoded, "ACME")?;
        write_dir_files_atomic(&local_ca_dir, &local_ca_decoded, "local CA")
    })
    .await
    .map_err(|e| e.to_string())??;

    if let (Some(admin), Some(stored)) = (plugin, pre_snapshot) {
        admin
            .record_snapshot_from_toml(
                &stored,
                "before_restore",
                "restore",
                true,
            )
            .await;
    }

    if let Some(ref snapshot) = prepared.traffic_snapshot {
        import_traffic_persisted_state(snapshot);
    }

    crate::validate::apply_stored_trusted_proxies(manager).await;
    crate::process::apply_stored_traffic_config(manager).await;
    if !crate::validate::is_control_panel()
        && crate::process::trigger_hot_reload(manager.clone())
            .await
            .is_none()
    {
        warn!(
            target: LOG_TARGET,
            "hot reload after restore reported no live diff or failed"
        );
    }

    Ok(prepared.summary)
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
    let local_ca_dir = default_local_ca_dir();
    match export_backup_json(
        manager,
        &acme_dir,
        &local_ca_dir,
        passphrase.as_deref(),
    )
    .await
    {
        Ok(val) => Ok(HttpResponse::try_from_json(&val).unwrap_or_else(|e| {
            json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
        })),
        Err(err) => {
            error!(target: LOG_TARGET, error = err, "backup export fail");
            Ok(json_error(StatusCode::INTERNAL_SERVER_ERROR, err))
        },
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct AutoBackupFileInfo {
    pub name: String,
    pub size: u64,
    pub modified_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct AutoBackupStatus {
    pub enabled: bool,
    pub interval: Option<String>,
    pub interval_secs: Option<u64>,
    pub dir: String,
    pub max_count: usize,
    pub encrypted: bool,
    pub last_backup_at: Option<u64>,
    pub last_backup_file: Option<String>,
    pub last_error: Option<String>,
    pub files: Vec<AutoBackupFileInfo>,
}

#[derive(Default, Clone)]
struct AutoBackupDirState {
    last_backup_at: Option<u64>,
    last_backup_file: Option<String>,
    last_error: Option<String>,
}

static AUTO_BACKUP_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

static AUTO_BACKUP_STATE: LazyLock<
    parking_lot::Mutex<HashMap<String, AutoBackupDirState>>,
> = LazyLock::new(|| parking_lot::Mutex::new(HashMap::new()));

fn resolve_auto_backup_dir(configured: Option<&str>) -> PathBuf {
    let raw = configured
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(AUTO_BACKUP_DIR_DEFAULT);
    PathBuf::from(resolve_path(raw))
}

fn effective_auto_backup_max_count(configured: Option<usize>) -> usize {
    configured
        .filter(|count| *count > 0)
        .unwrap_or(AUTO_BACKUP_DEFAULT_MAX_COUNT)
}

fn effective_auto_backup_interval(
    interval: Option<Duration>,
) -> (Option<String>, Option<u64>) {
    let Some(dur) = interval.filter(|d| !d.is_zero()) else {
        return (None, None);
    };
    (
        Some(format_duration(dur).to_string()),
        Some(dur.as_secs().max(1)),
    )
}

fn has_auto_backup_fields(basic: &BasicConf) -> bool {
    basic.auto_backup_interval.is_some()
        || basic.auto_backup_dir.is_some()
        || basic.auto_backup_max_count.is_some()
        || basic.auto_backup_passphrase.is_some()
}

fn resolve_auto_backup_basic_fields(
    basic: Option<toml::Value>,
    missing: MissingReference,
) -> Result<BasicConf, String> {
    let filtered = match basic {
        Some(toml::Value::Table(table)) => {
            let mut sub = toml::map::Map::new();
            for key in [
                "auto_backup_interval",
                "auto_backup_dir",
                "auto_backup_max_count",
                "auto_backup_passphrase",
            ] {
                if let Some(val) = table.get(key) {
                    sub.insert(key.to_string(), val.clone());
                }
            }
            if sub.is_empty() {
                return Ok(BasicConf::default());
            }
            Some(toml::Value::Table(sub))
        },
        Some(_) => basic,
        None => return Ok(BasicConf::default()),
    };
    let backup_only = PingapTomlConfig {
        basic: filtered,
        ..Default::default()
    };
    let resolved = backup_only
        .to_running_config(missing)
        .map_err(|e| e.to_string())?;
    Ok(resolved.basic)
}

async fn load_auto_backup_basic_conf(
    manager: &ConfigManager,
    missing: MissingReference,
) -> Result<BasicConf, String> {
    if let Ok(raw) = manager.load_all_raw().await {
        if raw.trim().is_empty() {
            let current = manager.get_current_config();
            if has_auto_backup_fields(&current.basic) {
                return Ok(current.basic.clone());
            }
        }
        if let Ok(document) = PingapTomlConfig::from_toml(&raw) {
            let basic = document.basic;
            return tokio::task::spawn_blocking(move || {
                resolve_auto_backup_basic_fields(basic, missing)
            })
            .await
            .map_err(|e| e.to_string())?;
        }
    }
    Ok(manager.get_current_config().basic.clone())
}

fn parse_auto_backup_filename(name: &str) -> Option<(u64, u64)> {
    let stem = name
        .strip_prefix(AUTO_BACKUP_FILE_PREFIX)?
        .strip_suffix(AUTO_BACKUP_FILE_SUFFIX)?;
    let digits_only = |part: &str| {
        !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())
    };
    if digits_only(stem) {
        return stem.parse::<u64>().ok().map(|ts| (ts, 0));
    }
    let (ts_str, seq_str) = stem.split_once('-')?;
    if !digits_only(ts_str) || !digits_only(seq_str) {
        return None;
    }
    Some((ts_str.parse().ok()?, seq_str.parse().ok()?))
}

fn modified_unix_secs(meta: &std::fs::Metadata, fallback_ts: u64) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(fallback_ts, |d| d.as_secs())
}

fn validate_auto_backup_dir(dir: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to read auto backup symlink directory {}",
                    dir.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "auto backup path is not a directory: {}",
                    dir.display()
                ));
            }
            Ok(true)
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!(
            "failed reading auto backup directory {}: {err}",
            dir.display()
        )),
    }
}

struct ScannedAutoBackup {
    info: AutoBackupFileInfo,
    order_key: (u64, u64),
}

fn read_auto_backup_entry(path: &Path) -> Option<ScannedAutoBackup> {
    let name = path.file_name()?.to_str()?;
    let order_key = parse_auto_backup_filename(name)?;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let info = AutoBackupFileInfo {
        name: name.to_string(),
        size: meta.len(),
        modified_at: modified_unix_secs(&meta, order_key.0),
    };
    Some(ScannedAutoBackup { info, order_key })
}

fn scan_auto_backup_files(
    dir: &Path,
) -> Result<Vec<ScannedAutoBackup>, String> {
    if !validate_auto_backup_dir(dir)? {
        return Ok(vec![]);
    }
    let entries = std::fs::read_dir(dir).map_err(|err| {
        format!(
            "failed listing auto backup directory {}: {err}",
            dir.display()
        )
    })?;
    let mut found = vec![];
    for entry_res in entries {
        let entry = entry_res.map_err(|e| e.to_string())?;
        if let Some(item) = read_auto_backup_entry(&entry.path()) {
            found.push(item);
        }
    }
    found.sort_by(|a, b| {
        b.order_key
            .cmp(&a.order_key)
            .then_with(|| b.info.modified_at.cmp(&a.info.modified_at))
            .then_with(|| b.info.name.cmp(&a.info.name))
    });
    Ok(found)
}

fn is_missing_path(path: &Path) -> bool {
    matches!(
        std::fs::symlink_metadata(path),
        Err(ref err) if err.kind() == std::io::ErrorKind::NotFound
    )
}

fn choose_auto_backup_filename(dir: &Path, now: u64) -> Result<String, String> {
    let base =
        format!("{AUTO_BACKUP_FILE_PREFIX}{now}{AUTO_BACKUP_FILE_SUFFIX}");
    if is_missing_path(&dir.join(&base)) {
        return Ok(base);
    }
    for suffix in 1..=10_000u64 {
        let candidate = format!(
            "{AUTO_BACKUP_FILE_PREFIX}{now}-{suffix}{AUTO_BACKUP_FILE_SUFFIX}"
        );
        if is_missing_path(&dir.join(&candidate)) {
            return Ok(candidate);
        }
    }
    Err(format!(
        "exhausted auto backup filename disambiguation for timestamp {now}"
    ))
}

fn prune_auto_backups(
    dir: &Path,
    max_count: usize,
) -> Result<Vec<ScannedAutoBackup>, String> {
    let scanned = scan_auto_backup_files(dir)?;
    let keep = max_count.max(1);
    let mut kept = Vec::with_capacity(scanned.len().min(keep));
    for (idx, item) in scanned.into_iter().enumerate() {
        if idx < keep {
            kept.push(item);
            continue;
        }
        let path = dir.join(&item.info.name);
        if let Err(err) = std::fs::remove_file(&path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(format!(
                "failed pruning old auto backup {}: {err}",
                path.display()
            ));
        }
    }
    Ok(kept)
}

fn write_and_prune_auto_backup_sync(
    dir: &Path,
    value: &serde_json::Value,
    now: u64,
    max_count: usize,
) -> Result<(String, Vec<ScannedAutoBackup>), String> {
    let filename = choose_auto_backup_filename(dir, now)?;
    let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    write_dir_files_atomic(
        dir,
        &[(filename.clone(), bytes, 0o600)],
        "auto backup",
    )?;
    let files = prune_auto_backups(dir, max_count)?;
    Ok((filename, files))
}

fn read_dir_memory_state(dir_key: &str) -> AutoBackupDirState {
    AUTO_BACKUP_STATE
        .lock()
        .get(dir_key)
        .cloned()
        .unwrap_or_default()
}

fn update_dir_memory_state(
    dir_key: &str,
    update: impl FnOnce(&mut AutoBackupDirState),
) {
    let mut state = AUTO_BACKUP_STATE.lock();
    if !state.contains_key(dir_key)
        && state.len() >= AUTO_BACKUP_MAX_MEMORY_DIRS
    {
        state.clear();
    }
    let entry = state.entry(dir_key.to_string()).or_default();
    update(entry);
}

fn record_dir_memory_success(dir_key: &str, now: u64, filename: String) {
    update_dir_memory_state(dir_key, |entry| {
        entry.last_backup_at = Some(now);
        entry.last_backup_file = Some(filename);
        entry.last_error = None;
    });
}

fn record_dir_memory_error(dir_key: &str, err: String) {
    update_dir_memory_state(dir_key, |entry| {
        entry.last_error = Some(err);
    });
}

fn build_auto_backup_status(
    basic: &BasicConf,
    dir: &Path,
    files_with_keys: Vec<ScannedAutoBackup>,
    mem: AutoBackupDirState,
    extra_error: Option<String>,
) -> AutoBackupStatus {
    let (interval, interval_secs) =
        effective_auto_backup_interval(basic.auto_backup_interval);
    let (last_backup_at, last_backup_file) =
        if let Some(first) = files_with_keys.first() {
            let at = if mem.last_backup_file.as_deref()
                == Some(first.info.name.as_str())
            {
                mem.last_backup_at.unwrap_or(first.order_key.0)
            } else {
                first.order_key.0
            };
            (Some(at), Some(first.info.name.clone()))
        } else {
            (None, None)
        };
    let files = files_with_keys
        .into_iter()
        .map(|entry| entry.info)
        .collect();
    AutoBackupStatus {
        enabled: interval_secs.is_some(),
        interval,
        interval_secs,
        dir: dir.display().to_string(),
        max_count: effective_auto_backup_max_count(basic.auto_backup_max_count),
        encrypted: basic
            .auto_backup_passphrase
            .as_deref()
            .is_some_and(|val| !val.is_empty()),
        last_backup_at,
        last_backup_file,
        last_error: extra_error.or(mem.last_error),
        files,
    }
}

fn is_auto_backup_due(
    interval_secs: Option<u64>,
    last_backup_at: Option<u64>,
    now: u64,
) -> bool {
    let Some(secs) = interval_secs else {
        return false;
    };
    match last_backup_at {
        None => true,
        Some(last) => now >= last.saturating_add(secs),
    }
}

async fn scan_auto_backup_files_async(
    dir: PathBuf,
) -> Result<Vec<ScannedAutoBackup>, String> {
    tokio::task::spawn_blocking(move || scan_auto_backup_files(&dir))
        .await
        .map_err(|e| e.to_string())?
}

async fn run_auto_backup_with_dirs(
    manager: &ConfigManager,
    acme_dir: &Path,
    local_ca_dir: &Path,
    force: bool,
) -> Result<(AutoBackupStatus, bool), String> {
    let _guard = AUTO_BACKUP_LOCK.lock().await;
    let raw_basic =
        load_auto_backup_basic_conf(manager, MissingReference::Keep).await?;
    let raw_dir = resolve_auto_backup_dir(raw_basic.auto_backup_dir.as_deref());
    let raw_dir_key = raw_dir.display().to_string();

    if !force
        && effective_auto_backup_interval(raw_basic.auto_backup_interval)
            .1
            .is_none()
    {
        let (files, scan_err) =
            match scan_auto_backup_files_async(raw_dir.clone()).await {
                Ok(files) => (files, None),
                Err(err) => (vec![], Some(err)),
            };
        let status = build_auto_backup_status(
            &raw_basic,
            &raw_dir,
            files,
            read_dir_memory_state(&raw_dir_key),
            scan_err,
        );
        return Ok((status, false));
    }

    let basic =
        match load_auto_backup_basic_conf(manager, MissingReference::Refuse)
            .await
        {
            Ok(cfg) => cfg,
            Err(err) => {
                record_dir_memory_error(&raw_dir_key, err.clone());
                return Err(err);
            },
        };
    let dir = resolve_auto_backup_dir(basic.auto_backup_dir.as_deref());
    let dir_key = dir.display().to_string();
    let max_count =
        effective_auto_backup_max_count(basic.auto_backup_max_count);
    let (_, interval_secs) =
        effective_auto_backup_interval(basic.auto_backup_interval);
    let now = now_sec();

    if !force {
        let existing = match scan_auto_backup_files_async(dir.clone()).await {
            Ok(files) => files,
            Err(err) => {
                record_dir_memory_error(&dir_key, err.clone());
                return Err(err);
            },
        };
        let mem = read_dir_memory_state(&dir_key);
        let probe_status =
            build_auto_backup_status(&basic, &dir, existing, mem, None);
        if !is_auto_backup_due(interval_secs, probe_status.last_backup_at, now)
        {
            return Ok((probe_status, false));
        }
    }

    let passphrase = basic
        .auto_backup_passphrase
        .as_deref()
        .filter(|val| !val.is_empty());
    let value =
        match export_backup_json(manager, acme_dir, local_ca_dir, passphrase)
            .await
        {
            Ok(val) => val,
            Err(err) => {
                record_dir_memory_error(&dir_key, err.clone());
                return Err(err);
            },
        };

    let write_dir = dir.clone();
    let write_res = tokio::task::spawn_blocking(move || {
        write_and_prune_auto_backup_sync(&write_dir, &value, now, max_count)
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|res| res);
    let (filename, files) = match write_res {
        Ok(res) => res,
        Err(err) => {
            record_dir_memory_error(&dir_key, err.clone());
            return Err(err);
        },
    };

    record_dir_memory_success(&dir_key, now, filename);
    let status = build_auto_backup_status(
        &basic,
        &dir,
        files,
        read_dir_memory_state(&dir_key),
        None,
    );
    Ok((status, true))
}

/// Runs a scheduled or forced (`POST /api/backup/auto/run`) local backup once.
pub(crate) async fn run_auto_backup_once(
    manager: &ConfigManager,
    force: bool,
) -> Result<AutoBackupStatus, String> {
    let acme_dir = resolve_acme_dir();
    let local_ca_dir = default_local_ca_dir();
    run_auto_backup_with_dirs(manager, &acme_dir, &local_ca_dir, force)
        .await
        .map(|(status, _)| status)
}

/// Returns current scheduled local backup status and retained file inventory.
pub(crate) async fn get_auto_backup_status(
    manager: &ConfigManager,
) -> AutoBackupStatus {
    let (basic, config_err) =
        match load_auto_backup_basic_conf(manager, MissingReference::Refuse)
            .await
        {
            Ok(cfg) => (cfg, None),
            Err(err) => {
                let fallback = load_auto_backup_basic_conf(
                    manager,
                    MissingReference::Keep,
                )
                .await
                .unwrap_or_else(|_| manager.get_current_config().basic.clone());
                (fallback, Some(err))
            },
        };
    let dir = resolve_auto_backup_dir(basic.auto_backup_dir.as_deref());
    let dir_key = dir.display().to_string();
    let (files, scan_err) =
        match scan_auto_backup_files_async(dir.clone()).await {
            Ok(files) => (files, None),
            Err(err) => (vec![], Some(err)),
        };
    build_auto_backup_status(
        &basic,
        &dir,
        files,
        read_dir_memory_state(&dir_key),
        config_err.or(scan_err),
    )
}

struct AutoBackupTask {
    manager: Arc<ConfigManager>,
}

#[async_trait]
impl BackgroundTask for AutoBackupTask {
    async fn execute(&self, _count: u32) -> Result<bool, pingap_core::Error> {
        let acme_dir = resolve_acme_dir();
        let local_ca_dir = default_local_ca_dir();
        match run_auto_backup_with_dirs(
            &self.manager,
            &acme_dir,
            &local_ca_dir,
            false,
        )
        .await
        {
            Ok((_, ran)) => Ok(ran),
            Err(err) => {
                error!(target: LOG_TARGET, error = %err, "auto backup fail");
                pingap_core::send_global_notification(
                    pingap_core::NotificationData {
                        category: "auto_backup_fail".to_string(),
                        level: pingap_core::NotificationLevel::Warn,
                        title: "Auto backup fail".to_string(),
                        message: err,
                    },
                )
                .await;
                Ok(false)
            },
        }
    }
}

/// Periodic 60s background task evaluating and writing scheduled local backups.
pub(crate) fn new_auto_backup_task(
    manager: Arc<ConfigManager>,
) -> Box<dyn BackgroundTask> {
    Box::new(AutoBackupTask { manager })
}

/// `GET /api/backup/auto` handler.
pub(super) async fn handle_auto_backup_status_request(
    manager: &ConfigManager,
) -> HttpResponse {
    let status = get_auto_backup_status(manager).await;
    HttpResponse::try_from_json(&status).unwrap_or_else(|e| {
        json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
    })
}

/// `POST /api/backup/auto/run` handler.
pub(super) async fn handle_auto_backup_run_request(
    manager: &ConfigManager,
) -> HttpResponse {
    match run_auto_backup_once(manager, true).await {
        Ok(status) => {
            HttpResponse::try_from_json(&status).unwrap_or_else(|e| {
                json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
            })
        },
        Err(err) => {
            error!(target: LOG_TARGET, error = err, "manual auto backup fail");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, err)
        },
    }
}

#[derive(Deserialize)]
struct AutoBackupRestoreRequest {
    file: String,
    passphrase: Option<String>,
}

fn validate_auto_backup_target_name(name: &str) -> Result<&str, String> {
    if name.is_empty()
        || name.contains(['/', '\\', '\0'])
        || !is_safe_single_filename(name)
        || parse_auto_backup_filename(name).is_none()
    {
        return Err(format!("invalid auto backup filename: {name:?}"));
    }
    Ok(name)
}

async fn resolve_configured_auto_backup_dir(
    manager: &ConfigManager,
) -> PathBuf {
    let basic =
        match load_auto_backup_basic_conf(manager, MissingReference::Refuse)
            .await
        {
            Ok(cfg) => cfg,
            Err(_) => {
                load_auto_backup_basic_conf(manager, MissingReference::Keep)
                    .await
                    .unwrap_or_else(|_| {
                        manager.get_current_config().basic.clone()
                    })
            },
        };
    resolve_auto_backup_dir(basic.auto_backup_dir.as_deref())
}

fn read_auto_backup_file_sync(
    dir: &Path,
    name: &str,
) -> Result<Vec<u8>, (StatusCode, String)> {
    match validate_auto_backup_dir(dir) {
        Ok(true) => {},
        Ok(false) => {
            return Err((
                StatusCode::NOT_FOUND,
                format!("auto backup file not found: {name}"),
            ));
        },
        Err(err) => return Err((StatusCode::BAD_REQUEST, err)),
    }
    let path = dir.join(name);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err((
                StatusCode::NOT_FOUND,
                format!("auto backup file not found: {name}"),
            ));
        },
        Err(err) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                format!(
                    "failed reading auto backup metadata {}: {err}",
                    path.display()
                ),
            ));
        },
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "refusing to read symlink or non-regular auto backup file: {name}"
            ),
        ));
    }
    std::fs::read(&path).map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!(
                "failed reading auto backup file {}: {err}",
                path.display()
            ),
        )
    })
}

async fn read_validated_auto_backup_file(
    manager: &ConfigManager,
    name: &str,
) -> Result<Vec<u8>, (StatusCode, String)> {
    validate_auto_backup_target_name(name)
        .map_err(|err| (StatusCode::BAD_REQUEST, err))?;
    let dir = resolve_configured_auto_backup_dir(manager).await;
    let name_owned = name.to_string();
    tokio::task::spawn_blocking(move || {
        read_auto_backup_file_sync(&dir, &name_owned)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

/// `GET /api/backup/auto/download?file=<name>` handler.
pub(super) async fn handle_auto_backup_download_request(
    session: &Session,
    manager: &ConfigManager,
    read_only: bool,
) -> HttpResponse {
    if read_only {
        return json_error(
            StatusCode::FORBIDDEN,
            "Forbidden, this account is read-only",
        );
    }
    let Some(file_param) =
        super::admin::query_param(session.req_header().uri.query(), "file")
    else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "missing file query parameter",
        );
    };
    let name = file_param.as_ref();
    let bytes = match read_validated_auto_backup_file(manager, name).await {
        Ok(bytes) => bytes,
        Err((status, message)) => return json_error(status, message),
    };
    let mut headers = vec![(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    )];
    if let Ok(disposition) =
        http::HeaderValue::from_str(&format!("attachment; filename=\"{name}\""))
    {
        headers.push((http::header::CONTENT_DISPOSITION, disposition));
    }
    HttpResponse {
        status: StatusCode::OK,
        body: bytes::Bytes::from(bytes),
        headers: Some(headers),
        ..Default::default()
    }
}

/// `POST /api/backup/auto/restore[?dry_run=1]` handler.
pub(super) async fn handle_auto_backup_restore_request(
    session: &mut Session,
    plugin: &super::admin::AdminServe,
    read_only: bool,
) -> pingora::Result<HttpResponse> {
    if read_only {
        return Ok(json_error(
            StatusCode::FORBIDDEN,
            "Forbidden, this account is read-only",
        ));
    }
    let dry_run = is_dry_run_query(session.req_header().uri.query());
    let body = get_request_body(session).await?;
    let req: AutoBackupRestoreRequest = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return Ok(json_error(StatusCode::BAD_REQUEST, err.to_string()));
        },
    };
    let file_bytes =
        match read_validated_auto_backup_file(&plugin.manager, &req.file).await
        {
            Ok(bytes) => bytes,
            Err((status, message)) => return Ok(json_error(status, message)),
        };
    let acme_dir = resolve_acme_dir();
    let local_ca_dir = default_local_ca_dir();
    match restore_backup_from_bytes_with_passphrase(
        &plugin.manager,
        &acme_dir,
        &local_ca_dir,
        Some(plugin),
        &file_bytes,
        req.passphrase.as_deref(),
        dry_run,
    )
    .await
    {
        Ok(summary) => Ok(HttpResponse::try_from_json(&summary)
            .unwrap_or_else(|e| {
                json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
            })),
        Err(err) => {
            error!(
                target: LOG_TARGET,
                error = err,
                "restore auto backup fail"
            );
            Ok(json_error(StatusCode::BAD_REQUEST, err))
        },
    }
}

/// `POST /api/restore` handler.
pub(super) async fn handle_restore_request(
    session: &mut Session,
    plugin: &super::admin::AdminServe,
) -> pingora::Result<HttpResponse> {
    let dry_run = is_dry_run_query(session.req_header().uri.query());
    let body = get_request_body(session).await?;
    let acme_dir = resolve_acme_dir();
    let local_ca_dir = default_local_ca_dir();
    match restore_backup_from_bytes(
        &plugin.manager,
        &acme_dir,
        &local_ca_dir,
        Some(plugin),
        &body,
        dry_run,
    )
    .await
    {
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

    fn sample_raw_toml(env_name: &str) -> String {
        format!(
            r#"
[basic]
name = "backup-gw"
webhook_secret = "$ENV:{env_name}"

[upstreams.api]
addrs = ["127.0.0.1:4001"]

[locations.api_loc]
path = "/api"
upstream = "api"
"#
        )
    }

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
    async fn test_backup_export_and_restore_preserves_env_acme_local_ca_and_snapshots()
     {
        let _sim_lock = crate::plugin::admin::ROUTE_SIM_TEST_LOCK.lock().await;
        let (env_key, _) = std::env::vars()
            .find(|(k, v)| {
                !v.is_empty()
                    && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            })
            .expect("process has at least one plain env var");
        let env_ref = format!("$ENV:{env_key}");
        let (_src_dir, src_manager) =
            setup_manager(&sample_raw_toml(&env_key)).await;
        let src_acme = tempfile::tempdir().unwrap();
        let acme_file = src_acme.path().join("example.com.toml");
        std::fs::write(&acme_file, b"cert = \"pem-data\"\n").unwrap();
        std::fs::write(src_acme.path().join(".hidden.toml"), b"ignore")
            .unwrap();

        let src_ca = tempfile::tempdir().unwrap();
        std::fs::write(src_ca.path().join("rootCA.pem"), b"ca-cert-pem")
            .unwrap();
        std::fs::write(src_ca.path().join("rootCA-key.pem"), b"ca-key-pem")
            .unwrap();

        let exported = export_backup_json(
            &src_manager,
            src_acme.path(),
            src_ca.path(),
            Some("s3cret-pass"),
        )
        .await
        .unwrap();
        assert_eq!("pingap-backup-encrypted-v1", exported["format"]);
        assert_eq!(true, exported["encrypted"]);

        let (_dst_dir, mut dst_manager) = setup_manager(
            r#"
[basic]
name = "empty-gw"

[upstreams.legacy]
addrs = ["127.0.0.1:4099"]
"#,
        )
        .await;
        let _ = &mut dst_manager;
        let _ = crate::config_manager::try_init_memory_config_manager("", None);
        let admin_conf = toml::from_str::<pingap_config::PluginConf>(
            r#"category = "admin"
path = "/""#,
        )
        .unwrap();
        let mut admin =
            crate::plugin::admin::AdminServe::try_from(&admin_conf).unwrap();
        admin.manager = dst_manager.clone();
        let dst_acme = tempfile::tempdir().unwrap();
        let dst_ca = tempfile::tempdir().unwrap();

        // Missing or wrong passphrase rejected cleanly.
        let wrong_req = serde_json::to_vec(&serde_json::json!({
            "backup": exported,
            "passphrase": "wrong",
        }))
        .unwrap();
        let err = restore_backup_from_bytes(
            &dst_manager,
            dst_acme.path(),
            dst_ca.path(),
            Some(&admin),
            &wrong_req,
            true,
        )
        .await
        .unwrap_err();
        assert!(err.contains("decrypt"), "{err}");

        // Dry run returns accurate summary including removed/local CA counts
        // without mutating destination.
        let ok_req = serde_json::to_vec(&serde_json::json!({
            "backup": exported,
            "passphrase": "s3cret-pass",
        }))
        .unwrap();
        let preview = restore_backup_from_bytes(
            &dst_manager,
            dst_acme.path(),
            dst_ca.path(),
            Some(&admin),
            &ok_req,
            true,
        )
        .await
        .unwrap();
        assert_eq!(true, preview.dry_run);
        assert_eq!(false, preview.applied);
        assert_eq!(1, preview.acme_files_count);
        assert_eq!(2, preview.local_ca_files_count);
        assert_eq!(true, preview.has_traffic_snapshot);
        assert_eq!(2, preview.items_added);
        assert_eq!(1, preview.items_updated);
        assert_eq!(1, preview.items_removed);
        assert!(!dst_acme.path().join("example.com.toml").exists());
        assert!(!dst_ca.path().join("rootCA-key.pem").exists());

        // Apply restore and verify raw $ENV:, ACME, Local CA (0644/0600), and
        // "before_restore" snapshot recording.
        let applied = restore_backup_from_bytes(
            &dst_manager,
            dst_acme.path(),
            dst_ca.path(),
            Some(&admin),
            &ok_req,
            false,
        )
        .await
        .unwrap();
        assert_eq!(false, applied.dry_run);
        assert_eq!(true, applied.applied);
        assert_eq!(1, applied.items_removed);
        assert_eq!(2, applied.local_ca_files_count);
        let raw_after = dst_manager.load_all_raw().await.unwrap();
        assert!(raw_after.contains(&env_ref), "{raw_after}");
        let snapshots = admin.list_config_snapshots(false).await;
        assert!(
            snapshots.iter().any(|snap| snap.source == "before_restore"),
            "{snapshots:?}"
        );

        let restored_acme = dst_acme.path().join("example.com.toml");
        assert!(restored_acme.is_file());
        assert_eq!(
            b"cert = \"pem-data\"\n".to_vec(),
            std::fs::read(&restored_acme).unwrap()
        );
        let restored_ca_cert = dst_ca.path().join("rootCA.pem");
        let restored_ca_key = dst_ca.path().join("rootCA-key.pem");
        assert_eq!(
            b"ca-cert-pem".to_vec(),
            std::fs::read(&restored_ca_cert).unwrap()
        );
        assert_eq!(
            b"ca-key-pem".to_vec(),
            std::fs::read(&restored_ca_key).unwrap()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let acme_mode = std::fs::metadata(&restored_acme)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(0o600, acme_mode);
            let cert_mode = std::fs::metadata(&restored_ca_cert)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(0o644, cert_mode);
            let key_mode = std::fs::metadata(&restored_ca_key)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(0o600, key_mode);
        }
    }

    #[tokio::test]
    async fn test_restore_rejects_broken_plugin_ref_and_unsafe_paths_before_writes()
     {
        let _sim_lock = crate::plugin::admin::ROUTE_SIM_TEST_LOCK.lock().await;
        let (_dir, manager) = setup_manager("[basic]\nname = \"old\"\n").await;
        let acme_dir = tempfile::tempdir().unwrap();
        let ca_dir = tempfile::tempdir().unwrap();

        for bad_name in [
            "../escape.toml",
            "sub/a.toml",
            "a\\b.toml",
            "..",
            ".hidden.toml",
            "not-toml.txt",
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
                ca_dir.path(),
                None,
                &payload,
                false,
            )
            .await
            .unwrap_err();
            assert!(err.contains("ACME filename"), "{bad_name}: {err}");
        }

        // Broken plugin reference in candidate config is rejected before ACME/CA writes.
        let broken_payload = serde_json::to_vec(&serde_json::json!({
            "bundle": {
                "format": "pingap-backup-v1",
                "version": "0.18.0",
                "created_at": 1_700_000_000u64,
                "config": "[basic]\nname = \"broken\"\n\n[upstreams.u1]\naddrs = [\"127.0.0.1:4000\"]\n\n[locations.l1]\npath = \"/\"\nupstream = \"u1\"\nplugins = [\"missing_plugin\"]\n",
                "acme_files": {
                    "good.toml": base64_encode(b"should-not-write")
                },
                "local_ca_files": {
                    "rootCA.pem": base64_encode(b"should-not-write")
                }
            }
        }))
        .unwrap();
        let broken_err = restore_backup_from_bytes(
            &manager,
            acme_dir.path(),
            ca_dir.path(),
            None,
            &broken_payload,
            false,
        )
        .await
        .unwrap_err();
        assert!(broken_err.contains("missing_plugin"), "{broken_err}");
        assert!(!acme_dir.path().join("good.toml").exists());
        assert!(!ca_dir.path().join("rootCA.pem").exists());

        let still_old = manager.load_all_raw().await.unwrap();
        assert!(still_old.contains("old"), "{still_old}");
    }

    #[tokio::test]
    async fn test_auto_backup_atomic_permissions_and_same_second_disambiguation()
     {
        let _sim_lock = crate::plugin::admin::ROUTE_SIM_TEST_LOCK.lock().await;
        let backup_dir = tempfile::tempdir().unwrap();
        let acme_dir = tempfile::tempdir().unwrap();
        let ca_dir = tempfile::tempdir().unwrap();
        let toml = format!(
            r#"
[basic]
name = "auto-atomic"
auto_backup_interval = "1h"
auto_backup_dir = "{}"
"#,
            backup_dir.path().display()
        );
        let (_cfg_dir, manager) = setup_manager(&toml).await;

        let (first, ran_first) = run_auto_backup_with_dirs(
            &manager,
            acme_dir.path(),
            ca_dir.path(),
            true,
        )
        .await
        .unwrap();
        assert_eq!(true, ran_first);
        assert_eq!(true, first.enabled);
        assert_eq!(Some("1h".to_string()), first.interval);
        assert_eq!(Some(3600), first.interval_secs);
        assert_eq!(7, first.max_count);
        assert_eq!(false, first.encrypted);
        assert_eq!(None, first.last_error);
        assert_eq!(1, first.files.len());
        let first_name = first.last_backup_file.clone().unwrap();
        assert!(first_name.starts_with("pingap-backup-"), "{first_name}");

        let (second, ran_second) = run_auto_backup_with_dirs(
            &manager,
            acme_dir.path(),
            ca_dir.path(),
            true,
        )
        .await
        .unwrap();
        assert_eq!(true, ran_second);
        assert_eq!(2, second.files.len());
        let second_name = second.last_backup_file.clone().unwrap();
        assert_ne!(first_name, second_name);

        for name in [&first_name, &second_name] {
            let file_path = backup_dir.path().join(name);
            assert!(file_path.is_file());
            let bundle: BackupBundle =
                serde_json::from_slice(&std::fs::read(&file_path).unwrap())
                    .unwrap();
            assert_eq!(BACKUP_FORMAT_V1, bundle.format);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode =
                    std::fs::metadata(&file_path).unwrap().permissions().mode()
                        & 0o777;
                assert_eq!(0o600, mode);
            }
        }
    }

    #[tokio::test]
    async fn test_auto_backup_encrypted_round_trip_restore() {
        let _sim_lock = crate::plugin::admin::ROUTE_SIM_TEST_LOCK.lock().await;
        let backup_dir = tempfile::tempdir().unwrap();
        let acme_dir = tempfile::tempdir().unwrap();
        let ca_dir = tempfile::tempdir().unwrap();
        let mut pass_file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut pass_file, b"file-ref-secret-pass\n")
            .unwrap();

        let src_toml = format!(
            r#"
[basic]
name = "auto-encrypted-gw"
auto_backup_interval = "24h"
auto_backup_dir = "{}"
auto_backup_max_count = 3
auto_backup_passphrase = "$FILE:{}"

[upstreams.api]
addrs = ["127.0.0.1:4123"]
"#,
            backup_dir.path().display(),
            pass_file.path().display()
        );
        let (_src_dir, src_manager) = setup_manager(&src_toml).await;

        let (status, ran) = run_auto_backup_with_dirs(
            &src_manager,
            acme_dir.path(),
            ca_dir.path(),
            true,
        )
        .await
        .unwrap();
        assert_eq!(true, ran);
        assert_eq!(true, status.encrypted);
        assert_eq!(3, status.max_count);
        let file_name = status.last_backup_file.unwrap();
        let raw_bytes =
            std::fs::read(backup_dir.path().join(&file_name)).unwrap();
        let raw_text = String::from_utf8_lossy(&raw_bytes);
        assert!(!raw_text.contains("auto-encrypted-gw"));
        assert!(!raw_text.contains("file-ref-secret-pass"));
        let encrypted_val: serde_json::Value =
            serde_json::from_slice(&raw_bytes).unwrap();
        assert_eq!(BACKUP_FORMAT_ENCRYPTED_V1, encrypted_val["format"]);
        assert_eq!(true, encrypted_val["encrypted"]);

        let (_dst_dir, dst_manager) =
            setup_manager("[basic]\nname = \"dst-gw\"\n").await;
        let dst_acme = tempfile::tempdir().unwrap();
        let dst_ca = tempfile::tempdir().unwrap();

        let wrong_req = serde_json::to_vec(&serde_json::json!({
            "backup": encrypted_val,
            "passphrase": "wrong-password",
        }))
        .unwrap();
        let wrong_err = restore_backup_from_bytes(
            &dst_manager,
            dst_acme.path(),
            dst_ca.path(),
            None,
            &wrong_req,
            true,
        )
        .await
        .unwrap_err();
        assert!(wrong_err.contains("decrypt"), "{wrong_err}");

        let ok_req = serde_json::to_vec(&serde_json::json!({
            "backup": encrypted_val,
            "passphrase": "file-ref-secret-pass",
        }))
        .unwrap();
        let applied = restore_backup_from_bytes(
            &dst_manager,
            dst_acme.path(),
            dst_ca.path(),
            None,
            &ok_req,
            false,
        )
        .await
        .unwrap();
        assert_eq!(true, applied.applied);
        let restored_raw = dst_manager.load_all_raw().await.unwrap();
        assert!(restored_raw.contains("auto-encrypted-gw"), "{restored_raw}");
        assert!(restored_raw.contains("127.0.0.1:4123"), "{restored_raw}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_auto_backup_refuses_symlink_dir_and_skips_symlink_files() {
        let _sim_lock = crate::plugin::admin::ROUTE_SIM_TEST_LOCK.lock().await;
        let parent = tempfile::tempdir().unwrap();
        let real_target = parent.path().join("real-target");
        std::fs::create_dir_all(&real_target).unwrap();
        let symlink_dir = parent.path().join("symlink-dir");
        std::os::unix::fs::symlink(&real_target, &symlink_dir).unwrap();
        let acme_dir = tempfile::tempdir().unwrap();
        let ca_dir = tempfile::tempdir().unwrap();

        let sym_toml = format!(
            r#"
[basic]
name = "sym-gw"
auto_backup_interval = "1h"
auto_backup_dir = "{}"
"#,
            symlink_dir.display()
        );
        let (_cfg_dir, sym_manager) = setup_manager(&sym_toml).await;
        let err = run_auto_backup_with_dirs(
            &sym_manager,
            acme_dir.path(),
            ca_dir.path(),
            true,
        )
        .await
        .unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        let sym_status = get_auto_backup_status(&sym_manager).await;
        assert!(
            sym_status
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("symlink")),
            "{sym_status:?}"
        );

        // Regular directory with a planted symlink file skips symlink and keeps it untouched.
        let safe_dir = parent.path().join("safe-dir");
        std::fs::create_dir_all(&safe_dir).unwrap();
        let linked_victim = parent.path().join("victim.txt");
        std::fs::write(&linked_victim, b"keep-me").unwrap();
        let planted_link = safe_dir.join("pingap-backup-100.json");
        std::os::unix::fs::symlink(&linked_victim, &planted_link).unwrap();

        let safe_toml = format!(
            r#"
[basic]
name = "safe-gw"
auto_backup_interval = "1h"
auto_backup_dir = "{}"
auto_backup_max_count = 1
"#,
            safe_dir.display()
        );
        let (_safe_cfg_dir, safe_manager) = setup_manager(&safe_toml).await;
        let (ok_status, ran) = run_auto_backup_with_dirs(
            &safe_manager,
            acme_dir.path(),
            ca_dir.path(),
            true,
        )
        .await
        .unwrap();
        assert_eq!(true, ran);
        assert_eq!(1, ok_status.files.len());
        assert_eq!(b"keep-me".to_vec(), std::fs::read(&linked_victim).unwrap());
        assert!(
            std::fs::symlink_metadata(&planted_link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[tokio::test]
    async fn test_auto_backup_retention_pruning_preserves_unrelated_files() {
        let _sim_lock = crate::plugin::admin::ROUTE_SIM_TEST_LOCK.lock().await;
        let backup_dir = tempfile::tempdir().unwrap();
        let acme_dir = tempfile::tempdir().unwrap();
        let ca_dir = tempfile::tempdir().unwrap();

        std::fs::write(backup_dir.path().join("pingap-backup-100.json"), b"a")
            .unwrap();
        std::fs::write(backup_dir.path().join("pingap-backup-200.json"), b"b")
            .unwrap();
        std::fs::write(backup_dir.path().join("notes.txt"), b"keep-note")
            .unwrap();
        std::fs::write(
            backup_dir.path().join("pingap-backup-manual.json"),
            b"keep-manual",
        )
        .unwrap();

        let toml = format!(
            r#"
[basic]
name = "prune-gw"
auto_backup_interval = "1h"
auto_backup_dir = "{}"
auto_backup_max_count = 2
"#,
            backup_dir.path().display()
        );
        let (_cfg_dir, manager) = setup_manager(&toml).await;

        let (status, ran) = run_auto_backup_with_dirs(
            &manager,
            acme_dir.path(),
            ca_dir.path(),
            true,
        )
        .await
        .unwrap();
        assert_eq!(true, ran);
        assert_eq!(2, status.files.len());
        assert_eq!(
            status.last_backup_file.as_deref(),
            Some(status.files[0].name.as_str())
        );
        assert_eq!("pingap-backup-200.json", status.files[1].name);
        assert!(!backup_dir.path().join("pingap-backup-100.json").exists());
        assert!(backup_dir.path().join("pingap-backup-200.json").exists());
        assert_eq!(
            b"keep-note".to_vec(),
            std::fs::read(backup_dir.path().join("notes.txt")).unwrap()
        );
        assert_eq!(
            b"keep-manual".to_vec(),
            std::fs::read(backup_dir.path().join("pingap-backup-manual.json"))
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_auto_backup_task_schedule_and_fail_notification() {
        use pingap_core::{
            Notification, NotificationData, NotificationLevel,
            set_global_notification_sender,
        };

        struct Sink(std::sync::Arc<parking_lot::Mutex<Vec<NotificationData>>>);
        #[async_trait]
        impl Notification for Sink {
            async fn notify(&self, data: NotificationData) {
                self.0.lock().push(data);
            }
        }
        struct ResetNotify;
        impl Drop for ResetNotify {
            fn drop(&mut self) {
                set_global_notification_sender(None);
            }
        }

        let _sim_lock = crate::plugin::admin::ROUTE_SIM_TEST_LOCK.lock().await;
        let captured = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        set_global_notification_sender(Some(Arc::new(Box::new(Sink(
            captured.clone(),
        )))));
        let _reset = ResetNotify;

        let backup_dir = tempfile::tempdir().unwrap();
        let disabled_toml = format!(
            r#"
[basic]
name = "task-gw"
auto_backup_dir = "{}"
"#,
            backup_dir.path().display()
        );
        let (_dir1, disabled_mgr) = setup_manager(&disabled_toml).await;
        let disabled_task = new_auto_backup_task(disabled_mgr);
        assert_eq!(false, disabled_task.execute(0).await.unwrap());

        let enabled_toml = format!(
            r#"
[basic]
name = "task-gw"
auto_backup_interval = "1h"
auto_backup_dir = "{}"
"#,
            backup_dir.path().display()
        );
        let (_dir2, enabled_mgr) = setup_manager(&enabled_toml).await;
        let task = new_auto_backup_task(enabled_mgr.clone());
        // First run executes because no backup exists yet; second immediately skips.
        assert_eq!(true, task.execute(0).await.unwrap());
        assert_eq!(false, task.execute(1).await.unwrap());
        assert!(captured.lock().is_empty());

        // Broken reference triggers error log + auto_backup_fail Warn notification.
        let fail_toml = format!(
            r#"
[basic]
name = "fail-gw"
auto_backup_interval = "1h"
auto_backup_dir = "{}"
auto_backup_passphrase = "$ENV:PINGAP_NO_SUCH_AUTO_BACKUP_PASS_999"
"#,
            backup_dir.path().display()
        );
        let (_dir3, fail_mgr) = setup_manager(&fail_toml).await;
        let fail_task = new_auto_backup_task(fail_mgr);
        assert_eq!(false, fail_task.execute(0).await.unwrap());
        let notes = captured.lock();
        assert_eq!(1, notes.len());
        assert_eq!("auto_backup_fail", notes[0].category);
        assert_eq!(NotificationLevel::Warn, notes[0].level);
    }

    #[tokio::test]
    async fn test_http_auto_backup_status_and_run_rbac_and_no_passphrase_leak()
    {
        let _sim_lock = crate::plugin::admin::ROUTE_SIM_TEST_LOCK.lock().await;
        let backup_dir = tempfile::tempdir().unwrap();
        let rw_tok = "rw-auto-bk-tok";
        let ro_tok = "ro-auto-bk-tok";
        let rw_hash = hex::encode(Sha256::digest(rw_tok.as_bytes()));
        let ro_hash = hex::encode(Sha256::digest(ro_tok.as_bytes()));

        let toml = format!(
            r#"
[basic]
name = "http-auto-bk"
auto_backup_interval = "12h"
auto_backup_dir = "{}"
auto_backup_max_count = 4
auto_backup_passphrase = "ultra-secret-passphrase"
"#,
            backup_dir.path().display()
        );
        let (_cfg_dir, manager) = setup_manager(&toml).await;
        let _ = crate::config_manager::try_init_memory_config_manager("", None);
        let admin_conf = toml::from_str::<pingap_config::PluginConf>(&format!(
            r#"
category = "admin"
path = "/"
tokens = ["rw:{rw_hash}"]
readonly_tokens = ["ro:{ro_hash}"]
"#
        ))
        .unwrap();
        let mut admin =
            crate::plugin::admin::AdminServe::try_from(&admin_conf).unwrap();
        admin.manager = manager;

        let ro_auth = format!("Bearer {ro_tok}");
        let rw_auth = format!("Bearer {rw_tok}");

        // RO token can inspect GET /api/backup/auto and passphrase is never exposed.
        let status_resp = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "GET",
            "/api/backup/auto",
            &[("Authorization", &ro_auth)],
            "",
        )
        .await;
        assert_eq!(200, status_resp.status.as_u16());
        let status_text = String::from_utf8_lossy(&status_resp.body);
        assert!(!status_text.contains("ultra-secret-passphrase"));
        let status_json: AutoBackupStatus =
            serde_json::from_slice(&status_resp.body).unwrap();
        assert_eq!(true, status_json.enabled);
        assert_eq!(Some("12h".to_string()), status_json.interval);
        assert_eq!(Some(12 * 3600), status_json.interval_secs);
        assert_eq!(4, status_json.max_count);
        assert_eq!(true, status_json.encrypted);
        assert!(status_json.files.is_empty());

        // RO token is forbidden from POST /api/backup/auto/run.
        let ro_run = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "POST",
            "/api/backup/auto/run",
            &[("Authorization", &ro_auth)],
            "",
        )
        .await;
        assert_eq!(403, ro_run.status.as_u16());

        // RW token executes POST /api/backup/auto/run and receives updated inventory.
        let rw_run = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "POST",
            "/api/backup/auto/run",
            &[("Authorization", &rw_auth)],
            "",
        )
        .await;
        assert_eq!(200, rw_run.status.as_u16());
        let run_text = String::from_utf8_lossy(&rw_run.body);
        assert!(!run_text.contains("ultra-secret-passphrase"));
        let run_json: AutoBackupStatus =
            serde_json::from_slice(&rw_run.body).unwrap();
        assert_eq!(1, run_json.files.len());
        assert_eq!(true, run_json.encrypted);
        assert!(run_json.last_backup_at.is_some());
        let created = run_json.last_backup_file.unwrap();
        assert!(backup_dir.path().join(&created).is_file());

        // Subsequent GET /api/backup/auto sees the written file.
        let after_resp = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "GET",
            "/api/backup/auto",
            &[("Authorization", &ro_auth)],
            "",
        )
        .await;
        assert_eq!(200, after_resp.status.as_u16());
        let after_json: AutoBackupStatus =
            serde_json::from_slice(&after_resp.body).unwrap();
        assert_eq!(1, after_json.files.len());
        assert_eq!(Some(created), after_json.last_backup_file);
    }

    #[tokio::test]
    async fn test_http_auto_backup_download_and_restore_contract() {
        let _sim_lock = crate::plugin::admin::ROUTE_SIM_TEST_LOCK.lock().await;
        let backup_dir = tempfile::tempdir().unwrap();
        let rw_tok = "rw-auto-dl-tok";
        let ro_tok = "ro-auto-dl-tok";
        let rw_hash = hex::encode(Sha256::digest(rw_tok.as_bytes()));
        let ro_hash = hex::encode(Sha256::digest(ro_tok.as_bytes()));

        let src_toml = format!(
            r#"
[basic]
name = "auto-dl-src"
auto_backup_interval = "12h"
auto_backup_dir = "{}"
auto_backup_passphrase = "dl-secret-passphrase"

[upstreams.src_up]
addrs = ["127.0.0.1:4200"]

[locations.src_loc]
path = "/src"
upstream = "src_up"
"#,
            backup_dir.path().display()
        );
        let (_src_dir, src_manager) = setup_manager(&src_toml).await;
        let src_acme = tempfile::tempdir().unwrap();
        let src_ca = tempfile::tempdir().unwrap();
        let (status, ran) = run_auto_backup_with_dirs(
            &src_manager,
            src_acme.path(),
            src_ca.path(),
            true,
        )
        .await
        .unwrap();
        assert_eq!(true, ran);
        let created_file = status.last_backup_file.unwrap();
        let expected_bytes =
            std::fs::read(backup_dir.path().join(&created_file)).unwrap();

        // Also plant a plain JSON auto-backup and a symlink file inside backup_dir.
        let plain_name = "pingap-backup-1700000001.json";
        let plain_bundle = serde_json::json!({
            "format": BACKUP_FORMAT_V1,
            "version": "0.18.0",
            "created_at": 1_700_000_001u64,
            "config": "[basic]\nname = \"plain-restored\"\n\n[upstreams.p1]\naddrs = [\"127.0.0.1:4300\"]\n",
            "acme_files": {},
            "local_ca_files": {},
            "traffic_snapshot": null
        });
        std::fs::write(
            backup_dir.path().join(plain_name),
            serde_json::to_vec(&plain_bundle).unwrap(),
        )
        .unwrap();

        #[cfg(unix)]
        {
            let target_outside = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(target_outside.path(), b"outside").unwrap();
            std::os::unix::fs::symlink(
                target_outside.path(),
                backup_dir.path().join("pingap-backup-1700000002.json"),
            )
            .unwrap();
        }

        let dst_toml = format!(
            r#"
[basic]
name = "auto-dl-dst"
auto_backup_dir = "{}"

[upstreams.old_up]
addrs = ["127.0.0.1:4999"]
"#,
            backup_dir.path().display()
        );
        let (_dst_dir, dst_manager) = setup_manager(&dst_toml).await;
        let _ = crate::config_manager::try_init_memory_config_manager("", None);
        let admin_conf = toml::from_str::<pingap_config::PluginConf>(&format!(
            r#"
category = "admin"
path = "/"
tokens = ["rw:{rw_hash}"]
readonly_tokens = ["ro:{ro_hash}"]
"#
        ))
        .unwrap();
        let mut admin =
            crate::plugin::admin::AdminServe::try_from(&admin_conf).unwrap();
        admin.manager = dst_manager.clone();

        let ro_auth = format!("Bearer {ro_tok}");
        let rw_auth = format!("Bearer {rw_tok}");

        // 1. RO is forbidden from download and restore.
        let ro_dl = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "GET",
            &format!("/api/backup/auto/download?file={created_file}"),
            &[("Authorization", &ro_auth)],
            "",
        )
        .await;
        assert_eq!(403, ro_dl.status.as_u16());

        let ro_restore = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "POST",
            "/api/backup/auto/restore",
            &[("Authorization", &ro_auth)],
            &serde_json::json!({ "file": plain_name }).to_string(),
        )
        .await;
        assert_eq!(403, ro_restore.status.as_u16());

        // 2. Invalid filenames, path traversal, and missing files are rejected.
        for bad in [
            "../escape.json",
            "sub/pingap-backup-100.json",
            "a\\b.json",
            "notes.txt",
            "pingap-backup-abc.json",
        ] {
            let encoded = urlencoding::encode(bad);
            let bad_dl = crate::plugin::admin::tests::call_with_headers(
                &admin,
                "GET",
                &format!("/api/backup/auto/download?file={encoded}"),
                &[("Authorization", &rw_auth)],
                "",
            )
            .await;
            assert_eq!(400, bad_dl.status.as_u16(), "{bad}");

            let bad_res = crate::plugin::admin::tests::call_with_headers(
                &admin,
                "POST",
                "/api/backup/auto/restore",
                &[("Authorization", &rw_auth)],
                &serde_json::json!({ "file": bad }).to_string(),
            )
            .await;
            assert_eq!(400, bad_res.status.as_u16(), "{bad}");
        }

        let missing_dl = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "GET",
            "/api/backup/auto/download?file=pingap-backup-9999999999.json",
            &[("Authorization", &rw_auth)],
            "",
        )
        .await;
        assert_eq!(404, missing_dl.status.as_u16());

        #[cfg(unix)]
        {
            let sym_dl = crate::plugin::admin::tests::call_with_headers(
                &admin,
                "GET",
                "/api/backup/auto/download?file=pingap-backup-1700000002.json",
                &[("Authorization", &rw_auth)],
                "",
            )
            .await;
            assert_eq!(400, sym_dl.status.as_u16());

            let sym_res = crate::plugin::admin::tests::call_with_headers(
                &admin,
                "POST",
                "/api/backup/auto/restore",
                &[("Authorization", &rw_auth)],
                &serde_json::json!({ "file": "pingap-backup-1700000002.json" })
                    .to_string(),
            )
            .await;
            assert_eq!(400, sym_res.status.as_u16());
        }

        // 3. Valid download returns raw bytes with attachment Content-Disposition.
        let ok_dl = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "GET",
            &format!("/api/backup/auto/download?file={created_file}"),
            &[("Authorization", &rw_auth)],
            "",
        )
        .await;
        assert_eq!(200, ok_dl.status.as_u16());
        assert_eq!(expected_bytes, ok_dl.body.to_vec());
        let hdrs = ok_dl.headers.unwrap_or_default();
        let content_type = hdrs
            .iter()
            .find(|(k, _)| *k == http::header::CONTENT_TYPE)
            .and_then(|(_, v)| v.to_str().ok());
        assert_eq!(Some("application/json"), content_type);
        let disposition = hdrs
            .iter()
            .find(|(k, _)| *k == http::header::CONTENT_DISPOSITION)
            .and_then(|(_, v)| v.to_str().ok());
        assert_eq!(
            Some(format!("attachment; filename=\"{created_file}\"").as_str()),
            disposition
        );

        // 4. Dry-run auto restore previews encrypted backup with passphrase without saving.
        let wrong_pass = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "POST",
            "/api/backup/auto/restore?dry_run=1",
            &[("Authorization", &rw_auth)],
            &serde_json::json!({
                "file": created_file,
                "passphrase": "wrong-passphrase"
            })
            .to_string(),
        )
        .await;
        assert_eq!(400, wrong_pass.status.as_u16());

        let dry_resp = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "POST",
            "/api/backup/auto/restore?dry_run=1",
            &[("Authorization", &rw_auth)],
            &serde_json::json!({
                "file": created_file,
                "passphrase": "dl-secret-passphrase"
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, dry_resp.status.as_u16());
        let dry_summary: BackupDryRunSummary =
            serde_json::from_slice(&dry_resp.body).unwrap();
        assert_eq!(true, dry_summary.dry_run);
        assert_eq!(false, dry_summary.applied);
        assert_eq!(2, dry_summary.items_added);
        assert_eq!(1, dry_summary.items_updated);
        assert_eq!(1, dry_summary.items_removed);
        assert!(
            dst_manager
                .load_all_raw()
                .await
                .unwrap()
                .contains("auto-dl-dst")
        );

        // 5. Non-dry-run auto restore applies config and records pre-restore snapshot.
        let apply_resp = crate::plugin::admin::tests::call_with_headers(
            &admin,
            "POST",
            "/api/backup/auto/restore",
            &[("Authorization", &rw_auth)],
            &serde_json::json!({
                "file": created_file,
                "passphrase": "dl-secret-passphrase"
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, apply_resp.status.as_u16());
        let apply_summary: BackupDryRunSummary =
            serde_json::from_slice(&apply_resp.body).unwrap();
        assert_eq!(false, apply_summary.dry_run);
        assert_eq!(true, apply_summary.applied);
        let raw_after = dst_manager.load_all_raw().await.unwrap();
        assert!(raw_after.contains("auto-dl-src"), "{raw_after}");
        assert!(raw_after.contains("src_up"), "{raw_after}");
        assert!(!raw_after.contains("old_up"), "{raw_after}");
        let snapshots = admin.list_config_snapshots(false).await;
        assert!(
            snapshots.iter().any(|s| s.source == "before_restore"),
            "{snapshots:?}"
        );
    }
}
