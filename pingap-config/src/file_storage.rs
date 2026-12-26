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

use crate::Error;
use crate::hcl::{convert_hcl_to_toml, convert_toml_to_hcl};
use crate::kdl::{convert_kdl_to_toml, convert_toml_to_kdl};
use crate::storage::{ConfigSnapshot, History, Storage};
use crate::{has_config_file, permission_error_message, read_all_config_files};
use async_trait::async_trait;
use glob::glob;
use pingap_core::now_sec;
use pingap_util::resolve_path;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::fs;

type Result<T, E = Error> = std::result::Result<T, E>;

/// Whether `path` names a directory of config files rather than a single one.
///
/// A path that exists answers for itself. One that does not exist yet has to be
/// classified by intent, and guessing wrong is not harmless in either
/// direction: a directory mistaken for a file drops the config manager into
/// [`crate::ConfigMode::Single`], which silently ignores `separation` and
/// leaves every later run - which does find a directory by then - reading a
/// layout it would never have written itself.
pub(crate) fn is_config_dir(path: &Path) -> bool {
    if path.exists() {
        return path.is_dir();
    }
    // A config file always carries one of the extensions the loader knows how
    // to parse. Anything else is a directory that has not been created yet.
    !matches!(
        path.extension().and_then(|ext| ext.to_str()),
        Some("toml") | Some("hcl") | Some("kdl")
    )
}

/// Drops what a config does not tell apart: an empty list and an empty
/// table read like a key that is not there, and the hcl and kdl forms do
/// not keep them apart either.
fn without_empty(value: toml::Value) -> Option<toml::Value> {
    match value {
        toml::Value::Table(table) => {
            let table: toml::Table = table
                .into_iter()
                .filter_map(|(key, value)| Some((key, without_empty(value)?)))
                .collect();
            (!table.is_empty()).then_some(toml::Value::Table(table))
        },
        toml::Value::Array(items) => {
            let items: Vec<toml::Value> =
                items.into_iter().filter_map(without_empty).collect();
            (!items.is_empty()).then_some(toml::Value::Array(items))
        },
        other => Some(other),
    }
}

/// `value`, a toml document, in the format of the `file` it is saved to.
///
/// A config kept in one `.hcl` or `.kdl` file is read by converting it to
/// toml, and used to be saved as that toml, under the same name: after the
/// first change made through the admin or by a certificate renewal the file
/// no longer parsed, and the next start failed.
///
/// What is written is read back and compared before it replaces anything.
/// A config that does not survive the conversion is refused instead of
/// being saved with a part missing.
fn encode_for_file(file: &Path, value: &str) -> Result<String> {
    type Convert = fn(&str) -> Result<String>;
    let (ext, to, from): (&str, Convert, Convert) =
        match file.extension().and_then(|ext| ext.to_str()) {
            Some("hcl") => ("hcl", convert_toml_to_hcl, convert_hcl_to_toml),
            Some("kdl") => ("kdl", convert_toml_to_kdl, convert_kdl_to_toml),
            _ => return Ok(value.to_string()),
        };
    if value.trim().is_empty() {
        return Ok(String::new());
    }
    let parse = |text: &str| {
        toml::from_str::<toml::Value>(text)
            .map(without_empty)
            .map_err(|e| Error::Invalid {
                message: format!("{}: {e}", file.display()),
            })
    };
    let encoded = to(value)?;
    if parse(value)? != parse(&from(&encoded)?)? {
        return Err(Error::Invalid {
            message: format!(
                "{}: the config can not be written as {ext} without losing part of it, nothing was saved; keep the config in toml to change it through pingap",
                file.display()
            ),
        });
    }
    Ok(encoded)
}

fn decode_entry_bytes(ext: &str, data: &[u8]) -> Result<String> {
    let raw = String::from_utf8_lossy(data);
    let converted = match ext {
        "hcl" => convert_hcl_to_toml(&raw),
        "kdl" => convert_kdl_to_toml(&raw),
        _ => return Ok(raw.into_owned()),
    };
    match converted {
        Ok(text) => Ok(text),
        Err(Error::Invalid { .. }) => Ok(raw.into_owned()),
        Err(e) => Err(e),
    }
}

/// Keeps the temporary files of one process apart.
static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Gives `file` the owner and group that `meta` has, when they differ.
#[cfg(unix)]
async fn keep_owner(
    file: &Path,
    meta: &std::fs::Metadata,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let created = fs::metadata(file).await?;
    if created.uid() == meta.uid() && created.gid() == meta.gid() {
        return Ok(());
    }
    std::os::unix::fs::chown(file, Some(meta.uid()), Some(meta.gid()))
}

#[cfg(not(unix))]
async fn keep_owner(
    _file: &Path,
    _meta: &std::fs::Metadata,
) -> std::io::Result<()> {
    Ok(())
}

/// Writes `value` to a file that is created for it, with `mode` as the
/// most it may be open to. A config holds keys and passwords, and a file
/// made with the default mode was readable by every user of the machine
/// until - and unless - it was given the mode of the file it stood in for.
///
/// The mode is given at creation and not set afterwards, so the umask of
/// the process still applies: a file is never opened wider than the
/// process was told to make files.
#[cfg(unix)]
async fn write_new(file: &Path, value: &str, mode: u32) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;

    let mut created = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(file)
        .await?;
    created.write_all(value.as_bytes()).await?;
    created.flush().await
}

#[cfg(not(unix))]
async fn write_new(
    file: &Path,
    value: &str,
    _mode: u32,
) -> std::io::Result<()> {
    fs::write(file, value).await
}

/// The most a file that is new to `dir` may be open to: what the directory
/// allows, less the right to execute. A directory only its owner can enter
/// gets files only its owner can read. Private when the directory cannot be
/// looked at.
/// How many versions of a key the history keeps: the same as in etcd.
const HISTORY_KEEP: usize = 100;

fn mode_of_new_file(dir: Option<&std::fs::Metadata>) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        dir.map_or(0o600, |meta| meta.permissions().mode() & 0o666)
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        0o600
    }
}

/// Gives `file` to the owner of the directory it was created in, where
/// this process may do that: started as root with a config directory that
/// belongs to the user it is going to run as, it would otherwise leave
/// files there that only root can read. Not being allowed to is no error.
async fn give_to_owner_of(file: &Path, dir: Option<&std::fs::Metadata>) {
    if let Some(meta) = dir {
        let _ = keep_owner(file, meta).await;
    }
}

/// Creates `dir` and whatever is missing above it, each no more open than
/// the directory it is created in: the directory of a category in a config
/// directory that only its owner can enter is as closed as that one.
async fn create_dir_like_its_parent(dir: &Path) -> std::io::Result<()> {
    if fs::metadata(dir).await.is_ok() {
        return Ok(());
    }
    let mut missing = vec![dir.to_path_buf()];
    let mut existing = None;
    let mut current = dir;
    while let Some(parent) = current.parent() {
        if let Ok(meta) = fs::metadata(parent).await {
            existing = Some(meta);
            break;
        }
        missing.push(parent.to_path_buf());
        current = parent;
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    if let Some(meta) = &existing {
        use std::os::unix::fs::PermissionsExt;
        builder.mode(meta.permissions().mode() & 0o777);
    }
    builder.create(dir).await?;
    for created in missing {
        give_to_owner_of(&created, existing.as_ref()).await;
    }
    Ok(())
}

/// Writes `value` to `file` so that whoever reads it finds the old content
/// or the new, never part of either.
///
/// The file used to be emptied and then filled. A config is read by the
/// change check every few seconds, and a read in between found a config
/// with its tail missing: if it still parsed, everything defined after the
/// cut was taken to have been removed. A crash at that moment left the
/// file like that for good.
///
/// So the content goes to a temporary file beside it, which then takes its
/// name. The temporary name does not end in an extension the loader looks
/// for. A link is followed, so that the file it points at is replaced and
/// the link stays. Where the name cannot be taken over - a single file
/// mounted into a container - the file is written in place, as before.
async fn write_atomic(file: &Path, value: &str) -> std::io::Result<()> {
    let target = fs::canonicalize(file)
        .await
        .unwrap_or_else(|_| file.to_path_buf());
    let (Some(dir), Some(name)) = (target.parent(), target.file_name()) else {
        return fs::write(&target, value).await;
    };
    let tmp = dir.join(format!(
        ".{}.{}.{}.tmp",
        name.to_string_lossy(),
        std::process::id(),
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed),
    ));
    let replaced = async {
        // With the mode and the owner of the file it replaces: a config
        // readable by its owner alone stays that way, and one that belongs
        // to somebody else - the process runs as root, or writes through
        // its group - stays theirs. Where the owner cannot be kept the
        // file is written in place instead. A file that is new goes by
        // its directory.
        match fs::metadata(&target).await {
            Ok(meta) => {
                write_new(&tmp, value, 0o600).await?;
                fs::set_permissions(&tmp, meta.permissions()).await?;
                keep_owner(&tmp, &meta).await?;
            },
            Err(_) => {
                let dir_meta = fs::metadata(dir).await.ok();
                let mode = mode_of_new_file(dir_meta.as_ref());
                write_new(&tmp, value, mode).await?;
                give_to_owner_of(&tmp, dir_meta.as_ref()).await;
            },
        }
        fs::rename(&tmp, &target).await
    }
    .await;
    if replaced.is_ok() {
        return Ok(());
    }
    let _ = fs::remove_file(&tmp).await;
    fs::write(&target, value).await
}

pub struct FileStorage {
    path: PathBuf,
    /// Whether [`Self::path`] is a directory of config files.
    ///
    /// Decided once, at construction, rather than probed on every access: a
    /// path that does not exist yet is neither `is_file` nor `is_dir`, so
    /// asking the filesystem each time made a single file storage resolve its
    /// keys *underneath* the file, and the first write then created the file
    /// as a directory holding `pingap.toml`.
    is_dir: bool,
    history_path: Option<PathBuf>,
}

impl FileStorage {
    pub fn new(path: &str) -> Result<Self> {
        let filepath = resolve_path(path);
        let path = Path::new(&filepath);
        let is_dir = is_config_dir(path);
        let created = if is_dir { Some(path) } else { path.parent() };
        if let Some(dir) = created {
            std::fs::create_dir_all(dir).map_err(|e| Error::Io {
                source: e,
                file: filepath.clone(),
            })?;
        }
        Ok(Self {
            path: path.to_path_buf(),
            is_dir,
            history_path: None,
        })
    }
    pub fn with_history_path(&mut self, history_path: &str) -> Result<()> {
        let filepath = resolve_path(history_path);
        let path = Path::new(&filepath);
        // It holds copies of the config and stands beside it, not inside:
        // it is made no more open than the config is, and belongs to who
        // the config belongs to. For a directory that is the directory.
        // For a single file it is the file, not the directory the file is
        // in: `/etc/pingap` is root's, the file may be the service
        // user's, and a history only root can write to made every save
        // fail once the process had given up being root.
        let like = if self.is_dir {
            std::fs::metadata(&self.path).ok()
        } else {
            std::fs::metadata(&self.path)
                .ok()
                .filter(|meta| meta.is_file())
                .or_else(|| {
                    self.path
                        .parent()
                        .and_then(|dir| std::fs::metadata(dir).ok())
                })
        };
        if path.exists() && !path.is_dir() {
            return Err(Error::Invalid {
                message: format!(
                    "{filepath} is not a directory: the history of the configuration is kept in one"
                ),
            });
        }
        if !path.exists() {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            if let Some(meta) = &like {
                use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                let mut mode = meta.permissions().mode() & 0o777;
                // Who may read a file may enter the directory of its
                // copies.
                if meta.is_file() {
                    mode |= (mode & 0o444) >> 2;
                }
                builder.mode(mode);
            }
            builder.create(path).map_err(|e| Error::Io {
                source: e,
                file: filepath.clone(),
            })?;
            #[cfg(unix)]
            if let Some(meta) = &like {
                use std::os::unix::fs::MetadataExt;
                let _ = std::os::unix::fs::chown(
                    path,
                    Some(meta.uid()),
                    Some(meta.gid()),
                );
            }
        }
        self.history_path = Some(path.to_path_buf());
        Ok(())
    }
    fn get_target_path(&self, key: &str) -> PathBuf {
        if self.is_dir {
            self.path.join(key)
        } else {
            self.path.clone()
        }
    }
    /// Fails for a directory whose config is kept in hcl or kdl files.
    ///
    /// Such a directory is read as a whole, and its files are laid out as
    /// whoever wrote them saw fit, so there is no file a change to one
    /// entry belongs in. Writing the entry as a toml file - what used to
    /// happen - was worse than not writing at all: toml files take
    /// precedence when the directory is read, so that one file became the
    /// entire config and everything in the hcl files was gone.
    fn ensure_writable(&self) -> Result<()> {
        if !self.is_dir {
            return Ok(());
        }
        let dir = self.path.to_string_lossy();
        if has_config_file(&dir, "toml")? {
            return Ok(());
        }
        for ext in ["hcl", "kdl"] {
            if has_config_file(&dir, ext)? {
                return Err(Error::Invalid {
                    message: format!(
                        "{dir} holds {ext} files, which are read but not written; change the files themselves, or keep the config in toml to change it through pingap"
                    ),
                });
            }
        }
        Ok(())
    }
    fn convert_history_key(&self, key: &str) -> String {
        key.replace("/", "-")
    }
    /// The versions that are kept of `key`, the newest first: the time
    /// each was replaced at and its file.
    ///
    /// Those of this key and of no other: `upstreams-api.toml` is also
    /// what the versions of `upstreams-api.toml2` begin with, and by a
    /// pattern for everything that begins so they were shown as its own.
    async fn history_files(&self, key: &str) -> Result<Vec<(u64, PathBuf)>> {
        let Some(history_path) = &self.history_path else {
            return Ok(vec![]);
        };
        let prefix = format!("{}-", self.convert_history_key(key));
        let io_error = |e: std::io::Error| Error::Io {
            source: e,
            file: history_path.to_string_lossy().to_string(),
        };
        let mut dir = match fs::read_dir(history_path).await {
            Ok(dir) => dir,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(vec![]);
            },
            Err(e) => return Err(io_error(e)),
        };
        let mut files = vec![];
        while let Some(entry) = dir.next_entry().await.map_err(io_error)? {
            let name = entry.file_name();
            let created_at = name
                .to_string_lossy()
                .strip_prefix(&prefix)
                .filter(|rest| {
                    !rest.is_empty()
                        && rest.bytes().all(|byte| byte.is_ascii_digit())
                })
                .and_then(|rest| rest.parse::<u64>().ok());
            if let Some(created_at) = created_at {
                files.push((created_at, entry.path()));
            }
        }
        files.sort_by_key(|file| std::cmp::Reverse(file.0));
        Ok(files)
    }
    async fn read_entry_raw(&self, key: &str) -> Result<Option<String>> {
        let target_path = self.get_target_path(key);
        if self.is_dir
            && (key.is_empty() || key.ends_with('/') || target_path.is_dir())
        {
            let data = self.fetch(key).await?;
            return Ok((!data.is_empty()).then_some(data));
        }
        let data = match fs::read(&target_path).await {
            Ok(data) => data,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(permission_error_message(&target_path, e)),
        };
        let ext = target_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");
        let content = decode_entry_bytes(ext, &data)?;
        let trimmed = content.trim();
        Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
    }

    /// Copies the current value of `key` into the history directory.
    ///
    /// Returns whether the value is recoverable afterwards: `false` only when
    /// history is disabled and there was something to keep. A caller about to
    /// destroy the value uses this to decide whether it still needs a backup
    /// of its own.
    async fn save_history(&self, key: &str) -> Result<bool> {
        self.save_history_at(key, now_sec()).await
    }
    /// [`Self::save_history`] at the time `now`, in unix seconds.
    async fn save_history_at(&self, key: &str, now: u64) -> Result<bool> {
        let Some(history_path) = &self.history_path else {
            return Ok(false);
        };
        let Some(value) = self.read_entry_raw(key).await? else {
            return Ok(true);
        };
        let versions = self.history_files(key).await?;
        let stamp = match versions.first().map(|(at, _)| *at) {
            // A second save within the same second. What is kept for that
            // second is what was there before the first of them: written
            // again, it would be the state of a moment in between, and
            // the one from before both would be gone. With one file for
            // the whole configuration every entry that is saved is a save
            // of that file, and an import is many of them at once.
            Some(newest) if newest == now => return Ok(true),
            // A clock that was put back: the version is the newest there
            // is and is kept as that, after the ones from before. Under
            // an earlier time it would stand among them in the wrong
            // place, and be the first one cleared away.
            Some(newest) if newest > now => newest + 1,
            _ => now,
        };
        let name = format!("{}-{stamp}", self.convert_history_key(key));
        let file = history_path.join(name).clone();
        // A copy of the config is as private as the config - it has the
        // same keys in it - and no more open than the history directory.
        let dir_meta = fs::metadata(history_path).await.ok();
        #[allow(unused_mut)]
        let mut mode = mode_of_new_file(dir_meta.as_ref());
        #[cfg(unix)]
        if let Ok(source) = fs::metadata(self.get_target_path(key)).await
            && source.is_file()
        {
            use std::os::unix::fs::PermissionsExt;
            mode &= source.permissions().mode();
        }
        let written = async {
            write_new(&file, &value, mode).await?;
            give_to_owner_of(&file, dir_meta.as_ref()).await;
            Ok::<(), std::io::Error>(())
        };
        written.await.map_err(|e| Error::Io {
            source: e,
            file: file.to_string_lossy().to_string(),
        })?;
        // The versions beyond the newest `HISTORY_KEEP`, this one
        // included: every save added one and nothing ever took one away.
        // What is written is written: versions that could not be cleared
        // away are no reason to refuse the save they belong to.
        for (_, old) in versions.into_iter().skip(HISTORY_KEEP - 1) {
            if let Err(e) = fs::remove_file(&old).await {
                tracing::warn!(
                    error = %e,
                    file = %old.display(),
                    "remove config history failed"
                );
            }
        }
        Ok(true)
    }

    fn snapshots_dir(&self) -> PathBuf {
        if let Some(ref history_path) = self.history_path {
            return history_path.join("snapshots");
        }
        if self.is_dir {
            return self.path.join(".snapshots");
        }
        let stem = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .unwrap_or("pingap");
        match self.path.parent() {
            Some(parent) => parent.join(format!(".{stem}.snapshots")),
            None => PathBuf::from(format!(".{stem}.snapshots")),
        }
    }

    fn snapshot_mode_and_owner_source(&self) -> Option<std::fs::Metadata> {
        if self.is_dir {
            std::fs::metadata(&self.path).ok()
        } else {
            std::fs::metadata(&self.path)
                .ok()
                .filter(|meta| meta.is_file())
                .or_else(|| {
                    self.path
                        .parent()
                        .and_then(|dir| std::fs::metadata(dir).ok())
                })
        }
    }

    async fn read_snapshot_entries(
        &self,
        dir_path: &Path,
    ) -> Result<Vec<(ConfigSnapshot, PathBuf)>> {
        let io_error = |e: std::io::Error| Error::Io {
            source: e,
            file: dir_path.to_string_lossy().to_string(),
        };
        let mut dir = match fs::read_dir(dir_path).await {
            Ok(dir) => dir,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(io_error(e)),
        };
        let mut entries = Vec::new();
        while let Some(entry) = dir.next_entry().await.map_err(io_error)? {
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&path).await else {
                continue;
            };
            let Ok(snapshot) = serde_json::from_str::<ConfigSnapshot>(&raw)
            else {
                continue;
            };
            entries.push((snapshot, path));
        }
        entries.sort_by(|a, b| {
            crate::storage::cmp_snapshots_newest_first(&a.0, &b.0)
                .then_with(|| a.1.cmp(&b.1))
        });
        Ok(entries)
    }
}

fn sanitize_snapshot_filename(id: &str) -> String {
    let clean: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() {
        format!("{}.json", now_sec())
    } else {
        format!("{clean}.json")
    }
}

#[async_trait]
impl Storage for FileStorage {
    fn support_history(&self) -> bool {
        self.history_path.is_some()
    }
    fn support_snapshots(&self) -> bool {
        true
    }
    fn ensure_writable(&self) -> Result<()> {
        FileStorage::ensure_writable(self)
    }
    async fn fetch_entry(
        &self,
        key: &str,
    ) -> Result<crate::storage::StoredEntry> {
        Ok(crate::storage::StoredEntry {
            value: self.read_entry_raw(key).await?,
            revision: None,
        })
    }

    async fn fetch(&self, key: &str) -> Result<String> {
        let target_path = self.get_target_path(key);
        if target_path.is_file() {
            let data = match fs::read(&target_path).await {
                Ok(data) => Ok(data),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
                Err(e) => Err(permission_error_message(&target_path, e)),
            }?;
            let ext = target_path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("");
            if ext == "hcl" {
                let hcl_str = String::from_utf8_lossy(&data);
                return convert_hcl_to_toml(&hcl_str);
            }
            if ext == "kdl" {
                let kdl_str = String::from_utf8_lossy(&data);
                return convert_kdl_to_toml(&kdl_str);
            }
            let content = String::from_utf8_lossy(&data);
            if !content.trim().is_empty() {
                toml::from_str::<toml::Value>(content.as_ref()).map_err(
                    |e| Error::Invalid {
                        message: format!("{}: {e}", target_path.display()),
                    },
                )?;
            }
            Ok(content.trim().to_string())
        } else if self.is_dir {
            let value =
                read_all_config_files(&target_path.to_string_lossy()).await?;
            Ok(String::from_utf8_lossy(&value).trim().to_string())
        } else {
            // A single config file that has not been written yet. Reading it
            // as a directory would work by accident - the glob matches
            // nothing - but it would also hide the case from anyone reading
            // this.
            Ok(String::new())
        }
    }

    async fn save(&self, key: &str, value: &str) -> Result<()> {
        self.ensure_writable()?;
        let file = self.get_target_path(key);
        // Before the history is written: a config that can not be saved
        // leaves nothing behind.
        let value = &encode_for_file(&file, value)?;
        self.save_history(key).await?;
        if let Some(parent) = file.parent() {
            create_dir_like_its_parent(parent).await.map_err(|e| {
                Error::Io {
                    source: e,
                    file: file.to_string_lossy().to_string(),
                }
            })?;
        }
        write_atomic(&file, value).await.map_err(|e| Error::Io {
            source: e,
            file: file.to_string_lossy().to_string(),
        })?;
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.ensure_writable()?;
        let file = self.get_target_path(key);
        match fs::remove_file(&file).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::Io {
                source: e,
                file: file.to_string_lossy().to_string(),
            }),
        }
    }

    async fn list_keys(&self, prefix: &str) -> Result<Vec<String>> {
        // A single config file holds every category, so it has no keys to
        // enumerate underneath it.
        if !self.is_dir {
            return Ok(vec![]);
        }
        // Recursive on purpose, matching the loader: `fetch("")` globs
        // `**/*.toml`, so a file in any subdirectory is part of the loaded
        // configuration and has to show up here too - a layout check that
        // sees less than the loader would miss exactly the files it exists
        // to find.
        let base = if prefix.is_empty() {
            self.path.clone()
        } else {
            self.path.join(prefix)
        };
        let pattern = format!("{}/**/*.toml", base.to_string_lossy());
        let entries = glob(&pattern).map_err(|e| Error::Pattern {
            source: e,
            path: pattern.clone(),
        })?;
        let mut keys = vec![];
        for entry in entries {
            let file = entry.map_err(|e| Error::Glob { source: e })?;
            // What the loader leaves out is no part of the layout either:
            // seen here, the copies under `..data` of a mounted ConfigMap
            // made every start look like a layout to migrate.
            if crate::is_under_hidden_dir(&base, &file) {
                continue;
            }
            if let Ok(rel) = file.strip_prefix(&self.path) {
                keys.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
        Ok(keys)
    }

    async fn retire(&self, key: &str) -> Result<String> {
        let file = self.get_target_path(key);
        // With history enabled the value survives in the history directory, so
        // the file itself can go.
        if self.save_history(key).await? {
            self.delete(key).await?;
            return Ok(format!("{} (kept in history)", file.display()));
        }
        // Otherwise leave the bytes exactly where they are, under a name the
        // loader ignores: a config directory is read by globbing `*.toml`, so
        // the extra suffix is enough to take the file out of the picture while
        // keeping it one rename away from being restored.
        let backup = file.with_extension("toml.bak");
        fs::rename(&file, &backup).await.map_err(|e| Error::Io {
            source: e,
            file: file.to_string_lossy().to_string(),
        })?;
        Ok(format!(
            "{} (renamed to {})",
            file.display(),
            backup.display()
        ))
    }
    async fn fetch_history(&self, key: &str) -> Result<Option<Vec<History>>> {
        if self.history_path.is_none() {
            return Ok(None);
        }
        // All that is kept, the newest first. A key that is the file of
        // the whole configuration, or of a category, has a version for
        // every change to anything in it: whoever asks for one entry has
        // to look through more than the last few to find its own.
        let mut history = vec![];
        // No more than is kept: a directory from before versions were
        // cleared away may have thousands of them.
        for (created_at, file) in self
            .history_files(key)
            .await?
            .into_iter()
            .take(HISTORY_KEEP)
        {
            let data = match fs::read(&file).await {
                Ok(data) => data,
                // Cleared away by a save since the directory was read.
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(Error::Io {
                        source: e,
                        file: file.to_string_lossy().to_string(),
                    });
                },
            };
            history.push(History {
                created_at,
                data: String::from_utf8_lossy(&data).trim().to_string(),
            });
        }
        Ok(Some(history))
    }

    async fn load_snapshots(&self) -> Result<Vec<ConfigSnapshot>> {
        let dir = self.snapshots_dir();
        let entries = self.read_snapshot_entries(&dir).await?;
        Ok(entries.into_iter().map(|(item, _)| item).collect())
    }

    async fn save_snapshot(
        &self,
        snapshot: &ConfigSnapshot,
        keep: usize,
    ) -> Result<()> {
        let dir = self.snapshots_dir();
        let io_error = |file: &Path, e: std::io::Error| Error::Io {
            source: e,
            file: file.to_string_lossy().to_string(),
        };
        if !dir.exists() {
            let like = self.snapshot_mode_and_owner_source();
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            if let Some(meta) = &like {
                use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                let mut mode = meta.permissions().mode() & 0o777;
                if meta.is_file() {
                    mode |= (mode & 0o444) >> 2;
                }
                builder.mode(mode);
            }
            builder.create(&dir).map_err(|e| io_error(&dir, e))?;
            if let Some(meta) = &like {
                give_to_owner_of(&dir, Some(meta)).await;
            }
        }
        let target = dir.join(sanitize_snapshot_filename(&snapshot.id));
        let payload = serde_json::to_string_pretty(snapshot).map_err(|e| {
            Error::Invalid {
                message: format!("serialize config snapshot failed: {e}"),
            }
        })?;
        let tmp = dir.join(format!(
            ".snapshot.{}.{}.tmp",
            std::process::id(),
            TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let dir_meta = fs::metadata(&dir).await.ok();
        let mut mode = mode_of_new_file(dir_meta.as_ref());
        #[cfg(unix)]
        if !self.is_dir
            && let Ok(source) = fs::metadata(&self.path).await
            && source.is_file()
        {
            use std::os::unix::fs::PermissionsExt;
            mode &= source.permissions().mode();
        }
        let write_res = async {
            write_new(&tmp, &payload, mode).await?;
            give_to_owner_of(&tmp, dir_meta.as_ref()).await;
            fs::rename(&tmp, &target).await
        }
        .await;
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp).await;
            return Err(io_error(&target, e));
        }
        if keep > 0 {
            let existing = self.read_snapshot_entries(&dir).await?;
            for (_, old_path) in existing.into_iter().skip(keep) {
                if let Err(e) = fs::remove_file(&old_path).await {
                    tracing::warn!(
                        error = %e,
                        file = %old_path.display(),
                        "remove old config snapshot failed"
                    );
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::FileStorage;
    use crate::storage::Storage;
    use pretty_assertions::assert_eq;
    use tempfile::tempdir;

    /// Regression: a file that is new - an entry of its own, a copy for
    /// the history, the temporary file a save goes through - was created
    /// with the default mode, readable by every user, whatever the mode of
    /// the config it belongs to.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_new_files_are_as_private_as_the_config() {
        use std::os::unix::fs::PermissionsExt;

        let mode = |file: &std::path::Path| {
            std::fs::metadata(file).unwrap().permissions().mode() & 0o777
        };
        let dir = tempdir().unwrap();
        let conf = dir.path().join("conf");
        std::fs::create_dir(&conf).unwrap();
        std::fs::set_permissions(&conf, std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let mut storage = FileStorage::new(&conf.to_string_lossy()).unwrap();
        storage
            .with_history_path(&dir.path().join("history").to_string_lossy())
            .unwrap();

        // The history stands beside the config and is as closed.
        assert_eq!(0o700, mode(&dir.path().join("history")));

        // New in a directory only its owner can enter: the file, and the
        // directory of its category that was made for it.
        storage
            .save("upstreams/a.toml", "[upstreams.a]")
            .await
            .unwrap();
        assert_eq!(0o600, mode(&conf.join("upstreams/a.toml")));
        assert_eq!(0o700, mode(&conf.join("upstreams")));
        // Saved again: the copy for the history has the mode of the file,
        // and the file keeps its own.
        storage
            .save("upstreams/a.toml", "[upstreams.a]\n")
            .await
            .unwrap();
        assert_eq!(0o600, mode(&conf.join("upstreams/a.toml")));
        let copies: Vec<_> = std::fs::read_dir(dir.path().join("history"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(1, copies.len());
        assert_eq!(0o600, mode(&copies[0]));

        // A directory open to its group gives files open to its group.
        std::fs::set_permissions(&conf, std::fs::Permissions::from_mode(0o750))
            .unwrap();
        storage.save("basic.toml", "[basic]").await.unwrap();
        assert_eq!(0o640, mode(&conf.join("basic.toml")));

        // The mode is asked for when the file is created, so the umask
        // still has its say: a directory open to all does not open a file
        // further than this process makes files (0644 with the usual 022).
        std::fs::set_permissions(&conf, std::fs::Permissions::from_mode(0o777))
            .unwrap();
        storage.save("servers.toml", "[servers]").await.unwrap();
        let probe = dir.path().join("probe");
        std::fs::write(&probe, "").unwrap();
        assert_eq!(mode(&probe), mode(&conf.join("servers.toml")));
    }

    #[tokio::test]
    async fn test_dir_storage() {
        let dir = tempdir().unwrap();
        let storage = FileStorage::new(&dir.path().to_string_lossy()).unwrap();
        // save config (must be valid TOML since fetch validates syntax)
        storage.save("servers.toml", "[servers]").await.unwrap();
        storage.save("locations.toml", "[locations]").await.unwrap();

        let data = storage.fetch("servers.toml").await.unwrap();
        assert_eq!("[servers]", data);

        // fetch all (the files merged into one document)
        let data = storage.fetch("").await.unwrap();
        assert_eq!("[locations]\n\n[servers]", data);

        storage.delete("servers.toml").await.unwrap();
        let data = storage.fetch("servers.toml").await.unwrap();
        assert_eq!("", data);

        let data = storage.fetch("").await.unwrap();
        assert_eq!("[locations]", data);
    }

    /// A syntax error in one file of a directory names that file, not a
    /// line in the concatenated document.
    #[tokio::test]
    async fn test_dir_storage_names_the_broken_file() {
        for (name, content) in [
            ("broken.toml", "[servers"),
            ("broken.hcl", "upstreams \"api\" {"),
        ] {
            let dir = tempdir().unwrap();
            let storage =
                FileStorage::new(&dir.path().to_string_lossy()).unwrap();
            tokio::fs::write(dir.path().join(name), content)
                .await
                .unwrap();
            let err = storage.fetch("").await.unwrap_err().to_string();
            assert!(err.contains(name), "{err}");
        }
    }

    /// Regression: a config kept in one hcl or kdl file was saved as toml
    /// under the same name, and did not load again.
    #[tokio::test]
    async fn test_single_file_keeps_its_format() {
        let config = r#"
[basic]
log_level = "info"
trusted_proxies = ["10.0.0.0/8"]

[locations.app]
plugins = ["deny"]
upstream = "api"

[plugins.deny]
category = "ip_restriction"
ip_list = ["1.2.3.4"]
type = "deny"

[servers.web]
addr = "127.0.0.1:6188"
locations = ["app"]

[upstreams.api]
addrs = ["127.0.0.1:5000"]
"#;
        let expected: toml::Value = toml::from_str(config).unwrap();
        for ext in ["hcl", "kdl", "toml"] {
            let dir = tempdir().unwrap();
            let file = dir.path().join(format!("pingap.{ext}"));
            let storage = FileStorage::new(&file.to_string_lossy()).unwrap();
            storage.save("pingap.toml", config).await.unwrap();

            let written = std::fs::read_to_string(&file).unwrap();
            // toml only in the toml file
            assert_eq!(ext == "toml", written.contains("[basic]"), "{ext}");
            // and what was saved is what loads, the list of one included
            let loaded = storage.fetch("pingap.toml").await.unwrap();
            assert_eq!(
                expected,
                toml::from_str::<toml::Value>(&loaded).unwrap(),
                "{ext}"
            );
            // Saving what was loaded changes nothing (toml is kept as it
            // was given, down to the blank lines, so it is left out here).
            if ext != "toml" {
                storage.save("pingap.toml", &loaded).await.unwrap();
                assert_eq!(written, std::fs::read_to_string(&file).unwrap());
            }
        }
    }

    /// The check before a save must not refuse a config for being a real
    /// one: the sample configs convert to both formats and back unchanged.
    #[test]
    fn test_sample_configs_can_be_saved_in_each_format() {
        use super::encode_for_file;
        use crate::hcl::convert_hcl_to_toml;
        use crate::kdl::convert_kdl_to_toml;
        use std::path::Path;

        let conf = Path::new(env!("CARGO_MANIFEST_DIR")).join("../conf");
        let read =
            |name: &str| std::fs::read_to_string(conf.join(name)).unwrap();
        let samples = [
            ("test.hcl", convert_hcl_to_toml(&read("test.hcl")).unwrap()),
            ("test.kdl", convert_kdl_to_toml(&read("test.kdl")).unwrap()),
            (
                "*.toml",
                [
                    "basic.toml",
                    "certificates.toml",
                    "locations.toml",
                    "plugins.toml",
                    "servers.toml",
                    "upstreams.toml",
                ]
                .map(read)
                .join("\n"),
            ),
        ];
        for (name, config) in samples {
            for target in ["pingap.hcl", "pingap.kdl"] {
                let result = encode_for_file(Path::new(target), &config);
                assert_eq!(
                    true,
                    result.is_ok(),
                    "{name} as {target}: {:?}",
                    result.err().map(|e| e.to_string())
                );
            }
        }
    }

    /// Multi-line values are what a certificate renewal saves. They have
    /// to come back byte for byte, or the check before a save refuses the
    /// config and the new certificate is never stored.
    #[test]
    fn test_multiline_values_can_be_saved_in_each_format() {
        use super::encode_for_file;
        use std::path::Path;

        for value in [
            "-----BEGIN CERTIFICATE-----\nMIIB\nabc=\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\nMIIB\nabc=\n-----END CERTIFICATE-----",
            "two\n\nblank lines between\n\n",
            "  indented first\n    and more\nback\n",
            "\nstarts with a newline",
            "windows\r\nline ends\r\n",
            "tab\tand \"quotes\" and a \\ backslash\n",
            "EOT\nthe heredoc marker as a line\nEOT\n",
            "a ${template} and %{directive}\nin it\n",
        ] {
            let mut table = toml::Table::new();
            table.insert("tls_cert".to_string(), value.into());
            let mut certificates = toml::Table::new();
            certificates.insert("site".to_string(), table.into());
            let mut root = toml::Table::new();
            root.insert("certificates".to_string(), certificates.into());
            let config = toml::to_string(&root).unwrap();
            for target in ["pingap.hcl", "pingap.kdl"] {
                let result = encode_for_file(Path::new(target), &config);
                assert_eq!(
                    true,
                    result.is_ok(),
                    "{value:?} as {target}: {:?}",
                    result.err().map(|e| e.to_string())
                );
            }
        }
    }

    /// A config that does not survive the conversion is not saved.
    #[tokio::test]
    async fn test_single_file_refuses_a_lossy_save() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("pingap.kdl");
        let storage = FileStorage::new(&file.to_string_lossy()).unwrap();
        storage
            .save("pingap.toml", "[basic]\nlog_level = \"info\"")
            .await
            .unwrap();
        let before = std::fs::read_to_string(&file).unwrap();

        // A list of lists has no kdl form here.
        let err = storage
            .save(
                "pingap.toml",
                "[plugins.x]\ncategory = \"mock\"\nmatrix = [[1, 2], [3, 4]]",
            )
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(true, err.contains("without losing part of it"), "{err}");
        assert_eq!(before, std::fs::read_to_string(&file).unwrap());
    }

    /// A save replaces the file in one step and leaves nothing else behind.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_save_replaces_the_file_whole() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, "[basic]\nname = \"a\"\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
            .unwrap();
        let inode = |path: &std::path::Path| {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(path).unwrap().ino()
        };
        let before = inode(&file);

        let storage = FileStorage::new(&file.to_string_lossy()).unwrap();
        storage
            .save("pingap.toml", "[basic]\nname = \"b\"\n")
            .await
            .unwrap();
        assert_eq!(
            "[basic]\nname = \"b\"\n",
            std::fs::read_to_string(&file).unwrap()
        );
        // A new file took the name, with the mode of the old one.
        assert_ne!(before, inode(&file));
        assert_eq!(
            0o600,
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777
        );
        // No temporary file is left, and none that the loader would read.
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into())
            .collect();
        assert_eq!(vec!["pingap.toml"], names);

        // Through a link: the file it points at is replaced, the link stays.
        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let storage = FileStorage::new(&link.to_string_lossy()).unwrap();
        storage
            .save("pingap.toml", "[basic]\nname = \"c\"\n")
            .await
            .unwrap();
        assert_eq!(
            true,
            std::fs::symlink_metadata(&link).unwrap().is_symlink()
        );
        assert_eq!(
            "[basic]\nname = \"c\"\n",
            std::fs::read_to_string(&file).unwrap()
        );
    }

    /// A caller can ask before it has anything to save.
    #[test]
    fn test_ensure_writable() {
        let dir = tempdir().unwrap();
        let storage = FileStorage::new(&dir.path().to_string_lossy()).unwrap();
        assert_eq!(true, Storage::ensure_writable(&storage).is_ok());
        std::fs::write(dir.path().join("main.hcl"), "basic {}\n").unwrap();
        let err = Storage::ensure_writable(&storage).unwrap_err().to_string();
        assert_eq!(true, err.contains("read but not written"), "{err}");
        // toml next to it: that is what gets read, and written.
        std::fs::write(dir.path().join("basic.toml"), "[basic]\n").unwrap();
        assert_eq!(true, Storage::ensure_writable(&storage).is_ok());
    }

    /// Regression: saving one entry into a directory of hcl files wrote a
    /// toml file, and toml files win when the directory is read - that one
    /// entry became the whole config.
    #[tokio::test]
    async fn test_dir_of_hcl_files_is_read_only() {
        for (name, content) in [
            (
                "main.hcl",
                "upstream \"api\" {\n  addrs = [\"127.0.0.1:5000\"]\n}\n",
            ),
            (
                "main.kdl",
                "upstream \"api\" {\n  addrs \"127.0.0.1:5000\"\n}\n",
            ),
        ] {
            let dir = tempdir().unwrap();
            std::fs::write(dir.path().join(name), content).unwrap();
            let storage =
                FileStorage::new(&dir.path().to_string_lossy()).unwrap();
            let before = storage.fetch("").await.unwrap();
            assert_eq!(true, before.contains("127.0.0.1:5000"), "{before}");

            let err = storage
                .save("plugins.toml", "[plugins.x]\ncategory = \"mock\"")
                .await
                .unwrap_err()
                .to_string();
            assert_eq!(true, err.contains("read but not written"), "{err}");
            let err = storage
                .delete("upstreams.toml")
                .await
                .unwrap_err()
                .to_string();
            assert_eq!(true, err.contains("read but not written"), "{err}");

            assert_eq!(false, dir.path().join("plugins.toml").exists());
            assert_eq!(before, storage.fetch("").await.unwrap());
        }
    }

    #[tokio::test]
    async fn test_file_storage() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let storage = FileStorage::new(&file.path().to_string_lossy()).unwrap();
        // must be valid TOML since fetch validates syntax
        storage.save("pingap.toml", "[basic]").await.unwrap();
        let data = storage.fetch("pingap.toml").await.unwrap();
        assert_eq!("[basic]", data);

        storage.delete("pingap.toml").await.unwrap();
        let data = storage.fetch("pingap.toml").await.unwrap();
        assert_eq!("", data);
    }

    /// A write asks whether the directory has any toml file. It listed and
    /// resolved all of them to answer that, before every single write.
    #[test]
    fn test_has_config_file() {
        use crate::has_config_file;
        let dir = tempfile::TempDir::new().unwrap();
        let root = dir.path().to_string_lossy().to_string();
        assert_eq!(false, has_config_file(&root, "toml").unwrap());

        // What a mounted ConfigMap keeps under `..data` is not a file of
        // the config, here as for the loader.
        std::fs::create_dir(dir.path().join("..data")).unwrap();
        std::fs::write(dir.path().join("..data").join("a.toml"), "").unwrap();
        assert_eq!(false, has_config_file(&root, "toml").unwrap());

        std::fs::create_dir(dir.path().join("upstreams")).unwrap();
        std::fs::write(dir.path().join("upstreams").join("u1.toml"), "")
            .unwrap();
        assert_eq!(true, has_config_file(&root, "toml").unwrap());
        assert_eq!(false, has_config_file(&root, "hcl").unwrap());
    }

    /// The versions of a key: its own and no other key's, the newest
    /// first, not written over within a second, and not without end.
    #[tokio::test]
    async fn test_history_of_a_key() {
        let dir = tempdir().unwrap();
        let conf = dir.path().join("conf");
        std::fs::create_dir(&conf).unwrap();
        let history = dir.path().join("history");
        let mut storage = FileStorage::new(&conf.to_string_lossy()).unwrap();
        storage
            .with_history_path(&history.to_string_lossy())
            .unwrap();
        let versions = |key: &'static str| {
            let storage = &storage;
            async move {
                storage
                    .fetch_history(key)
                    .await
                    .unwrap()
                    .unwrap()
                    .into_iter()
                    .map(|item| (item.created_at, item.data))
                    .collect::<Vec<_>>()
            }
        };
        let key = "upstreams/api.toml";
        // What a save does to the history, at a time that is given: the
        // value that is there is copied, then the file is written.
        let save = |value: &'static str, at: u64| {
            let (storage, conf) = (&storage, &conf);
            async move {
                storage.save_history_at(key, at).await.unwrap();
                std::fs::create_dir_all(conf.join("upstreams")).unwrap();
                std::fs::write(conf.join(key), value).unwrap();
            }
        };

        // Nothing is kept of what was not there before.
        save("v = 1", 1000).await;
        assert_eq!(true, versions(key).await.is_empty());
        // Saved again: the one from before is kept, under the time it
        // was replaced at.
        save("v = 2", 1010).await;
        assert_eq!(vec![(1010, "v = 1".to_string())], versions(key).await);
        // And again within the second: what is kept for that second is
        // still the one from before the first of the two saves.
        save("v = 3", 1010).await;
        assert_eq!(vec![(1010, "v = 1".to_string())], versions(key).await);
        // Later: the newest first.
        save("v = 4", 1020).await;
        assert_eq!(
            vec![(1020, "v = 3".to_string()), (1010, "v = 1".to_string())],
            versions(key).await
        );
        // A clock that was put back: the version is still the newest,
        // after the ones there are, and so is the one after it.
        save("v = 5", 900).await;
        save("v = 6", 901).await;
        assert_eq!(
            vec![
                (1022, "v = 5".to_string()),
                (1021, "v = 4".to_string()),
                (1020, "v = 3".to_string()),
                (1010, "v = 1".to_string())
            ],
            versions(key).await
        );
        // Through `save` itself, whatever the time is: the value from
        // before is kept.
        storage.save(key, "v = 7").await.unwrap();
        assert_eq!("v = 6", versions(key).await[0].1);
        assert_eq!("v = 7", storage.fetch(key).await.unwrap());

        // A key that begins like another one has versions of its own.
        std::fs::write(history.join("upstreams-api.toml2-950"), "another")
            .unwrap();
        std::fs::write(history.join("upstreams-api.toml-old"), "no version")
            .unwrap();
        assert_eq!(5, versions(key).await.len());

        // The hundred newest only: what a save leaves behind beyond that
        // is cleared away by it. More than that from before - a history
        // nothing ever cleared - is not read either.
        std::fs::write(conf.join("basic.toml"), "[basic]").unwrap();
        for at in 1..=120u64 {
            std::fs::write(
                history.join(format!("basic.toml-{at}")),
                format!("at = {at}"),
            )
            .unwrap();
        }
        let kept = versions("basic.toml").await;
        assert_eq!(super::HISTORY_KEEP, kept.len());
        assert_eq!((120, "at = 120".to_string()), kept[0]);
        storage.save_history_at("basic.toml", 2000).await.unwrap();
        let kept = versions("basic.toml").await;
        assert_eq!(super::HISTORY_KEEP, kept.len());
        assert_eq!((2000, "[basic]".to_string()), kept[0]);
        assert_eq!((22, "at = 22".to_string()), kept[99]);
        let left = std::fs::read_dir(&history)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("basic.toml-")
            })
            .count();
        assert_eq!(super::HISTORY_KEEP, left);
        // The versions of the other keys are where they were.
        assert_eq!(5, versions(key).await.len());
        assert_eq!(true, history.join("upstreams-api.toml2-950").exists());
    }

    /// The history of a single file belongs to who the file belongs to
    /// and is as closed as the file, not as the directory the file is in;
    /// and what is in its place and is no directory is refused.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_history_of_a_single_file() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &std::path::Path| {
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777
        };
        let dir = tempdir().unwrap();
        std::fs::set_permissions(
            dir.path(),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, "[basic]").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
            .unwrap();
        let history = dir.path().join("pingap.toml-history");
        let mut storage = FileStorage::new(&file.to_string_lossy()).unwrap();
        storage
            .with_history_path(&history.to_string_lossy())
            .unwrap();
        // The file is its owner's alone, in a directory everybody may
        // read: so are the copies of it.
        assert_eq!(0o700, mode(&history));
        storage
            .save("pingap.toml", "[basic]\nname = \"x\"")
            .await
            .unwrap();
        let copies: Vec<_> = std::fs::read_dir(&history)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(1, copies.len());
        assert_eq!(0o600, mode(&copies[0]));

        // A file where the directory is to be.
        let taken = dir.path().join("taken-history");
        std::fs::write(&taken, "something else").unwrap();
        let mut storage = FileStorage::new(&file.to_string_lossy()).unwrap();
        let err = storage
            .with_history_path(&taken.to_string_lossy())
            .unwrap_err();
        assert_eq!(
            true,
            err.to_string().contains("is not a directory"),
            "{err}"
        );
        assert_eq!(false, storage.support_history());
    }

    #[tokio::test]
    async fn test_file_storage_list_keys_retire_and_write_atomic_fallback() {
        let dir = tempdir().unwrap();
        let conf_dir = dir.path().join("conf");
        std::fs::create_dir_all(conf_dir.join("upstreams")).unwrap();
        std::fs::create_dir_all(conf_dir.join("..data")).unwrap();
        std::fs::write(conf_dir.join("..data/ignored.toml"), "[basic]\n")
            .unwrap();
        std::fs::write(
            conf_dir.join("upstreams/api.toml"),
            "[upstreams.api]\naddrs = [\"127.0.0.1:8080\"]\n",
        )
        .unwrap();

        let dir_storage =
            FileStorage::new(&conf_dir.to_string_lossy()).unwrap();
        assert_eq!(
            vec!["upstreams/api.toml".to_string()],
            dir_storage.list_keys("").await.unwrap()
        );
        assert_eq!(
            vec!["upstreams/api.toml".to_string()],
            dir_storage.list_keys("upstreams").await.unwrap()
        );
        assert_eq!(
            true,
            dir_storage
                .fetch_history("upstreams/api.toml")
                .await
                .unwrap()
                .is_none()
        );

        // retire without history renames the file to `.toml.bak`.
        let retired = dir_storage.retire("upstreams/api.toml").await.unwrap();
        assert!(retired.contains("toml.bak"), "{retired}");
        assert_eq!(false, conf_dir.join("upstreams/api.toml").exists());
        assert_eq!(true, conf_dir.join("upstreams/api.toml.bak").exists());

        // retire with history keeps history and deletes the live file.
        let history_dir = dir.path().join("hist");
        std::fs::write(
            conf_dir.join("upstreams/web.toml"),
            "[upstreams.web]\naddrs = [\"127.0.0.1:8081\"]\n",
        )
        .unwrap();
        let mut with_hist =
            FileStorage::new(&conf_dir.to_string_lossy()).unwrap();
        with_hist
            .with_history_path(&history_dir.to_string_lossy())
            .unwrap();
        let retired_hist =
            with_hist.retire("upstreams/web.toml").await.unwrap();
        assert!(retired_hist.contains("kept in history"), "{retired_hist}");
        assert_eq!(false, conf_dir.join("upstreams/web.toml").exists());
        let saved_hist = with_hist
            .fetch_history("upstreams/web.toml")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(1, saved_hist.len());

        // Single-file FileStorage returns empty keys for list_keys.
        let single_file = dir.path().join("single.toml");
        std::fs::write(&single_file, "[basic]\n").unwrap();
        let single_storage =
            FileStorage::new(&single_file.to_string_lossy()).unwrap();
        assert_eq!(
            true,
            single_storage.list_keys("").await.unwrap().is_empty()
        );

        // write_atomic works both on creation and overwrite.
        let target = dir.path().join("atomic.toml");
        super::write_atomic(&target, "[basic]\nname = \"a\"\n")
            .await
            .unwrap();
        super::write_atomic(&target, "[basic]\nname = \"b\"\n")
            .await
            .unwrap();
        assert_eq!(
            "[basic]\nname = \"b\"\n",
            std::fs::read_to_string(&target).unwrap()
        );
    }

    #[tokio::test]
    async fn test_file_storage_snapshots_persist_and_prune() {
        use crate::storage::{ConfigSnapshot, MAX_CONFIG_SNAPSHOTS};

        let dir = tempdir().unwrap();
        let single = dir.path().join("pingap.toml");
        std::fs::write(&single, "[basic]\nname = \"s1\"\n").unwrap();

        let storage = FileStorage::new(&single.to_string_lossy()).unwrap();
        assert_eq!(true, storage.support_snapshots());
        assert_eq!(true, storage.load_snapshots().await.unwrap().is_empty());

        for idx in 0..25u64 {
            let snap = ConfigSnapshot {
                id: format!("1000-{}", idx + 1),
                created_at: 1000 + (idx / 5),
                source: "manual".to_string(),
                remark: format!("r-{idx}"),
                hash: format!("hash-{idx:02}"),
                lines: 2,
                toml: format!("[basic]\nname = \"s-{idx}\"\n"),
            };
            storage
                .save_snapshot(&snap, MAX_CONFIG_SNAPSHOTS)
                .await
                .unwrap();
        }

        // Reopen with a fresh FileStorage instance to confirm disk persistence and cap=20.
        let reopened = FileStorage::new(&single.to_string_lossy()).unwrap();
        let loaded = reopened.load_snapshots().await.unwrap();
        assert_eq!(MAX_CONFIG_SNAPSHOTS, loaded.len());
        assert_eq!("r-24", loaded[0].remark);
        assert_eq!("r-5", loaded[19].remark);

        // With history_path enabled, snapshots live under <history_path>/snapshots.
        let hist_dir = dir.path().join("hist");
        let mut with_hist =
            FileStorage::new(&single.to_string_lossy()).unwrap();
        with_hist
            .with_history_path(&hist_dir.to_string_lossy())
            .unwrap();
        with_hist
            .save_snapshot(
                &ConfigSnapshot {
                    id: "2000-1".to_string(),
                    created_at: 2000,
                    source: "manual".to_string(),
                    remark: "with-hist".to_string(),
                    hash: "h".to_string(),
                    lines: 1,
                    toml: "[basic]\nname = \"h\"\n".to_string(),
                },
                MAX_CONFIG_SNAPSHOTS,
            )
            .await
            .unwrap();
        assert_eq!(true, hist_dir.join("snapshots/2000-1.json").exists());
        assert_eq!(1, with_hist.load_snapshots().await.unwrap().len());

        // Directory mode uses <dir>/.snapshots and is invisible to config loading.
        let conf_dir = dir.path().join("conf");
        std::fs::create_dir_all(&conf_dir).unwrap();
        std::fs::write(conf_dir.join("basic.toml"), "[basic]\nname = \"d\"\n")
            .unwrap();
        let dir_storage =
            FileStorage::new(&conf_dir.to_string_lossy()).unwrap();
        dir_storage
            .save_snapshot(
                &ConfigSnapshot {
                    id: "3000-1".to_string(),
                    created_at: 3000,
                    source: "manual".to_string(),
                    remark: "dir-mode".to_string(),
                    hash: "d".to_string(),
                    lines: 1,
                    toml: "[basic]\nname = \"d\"\n".to_string(),
                },
                MAX_CONFIG_SNAPSHOTS,
            )
            .await
            .unwrap();
        assert_eq!(true, conf_dir.join(".snapshots/3000-1.json").exists());
        assert_eq!(1, dir_storage.load_snapshots().await.unwrap().len());
    }

    #[tokio::test]
    async fn test_file_storage_snapshots_edge_cases_and_permissions() {
        use crate::storage::{ConfigSnapshot, MAX_CONFIG_SNAPSHOTS};

        let dir = tempfile::tempdir().unwrap();
        let single = dir.path().join("restricted.toml");
        std::fs::write(&single, "[basic]\nname = \"sec\"\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                &single,
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }

        let storage = FileStorage::new(&single.to_string_lossy()).unwrap();
        let snap1 = ConfigSnapshot {
            id: "../a/b:1".to_string(),
            created_at: 1000,
            source: "manual".to_string(),
            remark: "sanitized".to_string(),
            hash: "h1".to_string(),
            lines: 1,
            toml: "[basic]\nname = \"sec\"\n".to_string(),
        };
        storage
            .save_snapshot(&snap1, MAX_CONFIG_SNAPSHOTS)
            .await
            .unwrap();
        let snaps_dir = dir.path().join(".restricted.toml.snapshots");
        let sanitized_file = snaps_dir.join("___a_b_1.json");
        assert_eq!(true, sanitized_file.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode =
                std::fs::metadata(&snaps_dir).unwrap().permissions().mode()
                    & 0o777;
            let file_mode = std::fs::metadata(&sanitized_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(0o700, dir_mode);
            assert_eq!(0o600, file_mode);
        }

        // Duplicate equal snapshot across two files does not violate sort ordering.
        std::fs::write(
            snaps_dir.join("dup.json"),
            serde_json::to_string(&snap1).unwrap(),
        )
        .unwrap();
        // Empty id falls back to `<now_sec>.json`.
        let empty_id_snap = ConfigSnapshot {
            id: String::new(),
            created_at: 999,
            source: "manual".to_string(),
            remark: "empty-id".to_string(),
            hash: "h2".to_string(),
            lines: 1,
            toml: "[basic]".to_string(),
        };
        storage.save_snapshot(&empty_id_snap, 0).await.unwrap();

        // Corrupt .json, non-.json, and leftover .tmp files are ignored without failing.
        std::fs::write(snaps_dir.join("corrupt.json"), "{not valid").unwrap();
        std::fs::write(snaps_dir.join("notes.txt"), "ignore").unwrap();
        std::fs::write(snaps_dir.join("leftover.json.tmp"), "{}").unwrap();

        // keep = 0 leaves existing snapshots intact.
        let loaded = storage.load_snapshots().await.unwrap();
        assert_eq!(3, loaded.len());
        assert_eq!(true, sanitized_file.exists());

        // Directory mode ignores `.snapshots/` during fetch("") and list_keys("").
        let conf_dir = dir.path().join("conf");
        std::fs::create_dir_all(&conf_dir).unwrap();
        std::fs::write(conf_dir.join("basic.toml"), "[basic]\nname = \"d\"\n")
            .unwrap();
        let dir_storage =
            FileStorage::new(&conf_dir.to_string_lossy()).unwrap();
        dir_storage
            .save_snapshot(&snap1, MAX_CONFIG_SNAPSHOTS)
            .await
            .unwrap();
        std::fs::write(conf_dir.join(".snapshots/leftover.json.tmp"), "{}")
            .unwrap();
        let keys = dir_storage.list_keys("").await.unwrap();
        assert_eq!(vec!["basic.toml".to_string()], keys);
        let fetched = dir_storage.fetch("").await.unwrap();
        assert_eq!(false, fetched.contains("snaps"));
        assert_eq!(true, fetched.contains("name = \"d\""));

        // Occupied snapshots path returns Error::Io without leaving a `.tmp` file.
        let blocked = dir.path().join("blocked.toml");
        std::fs::write(&blocked, "[basic]").unwrap();
        let occupied = dir.path().join(".blocked.toml.snapshots");
        std::fs::write(&occupied, "not a directory").unwrap();
        let err_storage = FileStorage::new(&blocked.to_string_lossy()).unwrap();
        assert_eq!(
            true,
            matches!(
                err_storage
                    .save_snapshot(&snap1, MAX_CONFIG_SNAPSHOTS)
                    .await,
                Err(crate::Error::Io { .. })
            )
        );
        assert_eq!(
            true,
            matches!(
                err_storage.load_snapshots().await,
                Err(crate::Error::Io { .. })
            )
        );
    }

    #[tokio::test]
    async fn test_file_storage_fetch_entry_and_save_history_tolerate_broken_toml()
     {
        let dir = tempdir().unwrap();
        let conf_dir = dir.path().join("conf");
        let hist_dir = dir.path().join("history");
        std::fs::create_dir_all(conf_dir.join("upstreams")).unwrap();
        let broken_path = conf_dir.join("upstreams/broken.toml");
        std::fs::write(&broken_path, "addrs = [").unwrap();

        let mut storage =
            FileStorage::new(&conf_dir.to_string_lossy()).unwrap();
        storage
            .with_history_path(&hist_dir.to_string_lossy())
            .unwrap();

        // `fetch` continues to reject invalid TOML syntax.
        assert_eq!(true, storage.fetch("upstreams/broken.toml").await.is_err());
        // `fetch_entry` returns the raw unparsed text without failing.
        let entry = storage.fetch_entry("upstreams/broken.toml").await.unwrap();
        assert_eq!(Some("addrs = [".to_string()), entry.value);

        // Missing file returns `None`.
        let missing =
            storage.fetch_entry("upstreams/missing.toml").await.unwrap();
        assert_eq!(None, missing.value);

        // Real storage I/O error (non-directory parent) propagates cleanly.
        std::fs::write(conf_dir.join("not_a_dir"), "x").unwrap();
        assert_eq!(
            true,
            storage.fetch_entry("not_a_dir/item.toml").await.is_err()
        );

        // `save` archives the broken raw text in history and overwrites cleanly.
        let repaired = "[upstreams.broken]\naddrs = [\"127.0.0.1:8080\"]\n";
        storage
            .save("upstreams/broken.toml", repaired)
            .await
            .unwrap();
        assert_eq!(
            repaired.trim(),
            storage.fetch("upstreams/broken.toml").await.unwrap()
        );
        let history = storage
            .fetch_history("upstreams/broken.toml")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(1, history.len());
        assert_eq!("addrs = [", history[0].data);

        // Corrupt again and verify `delete` removes the broken file.
        std::fs::write(&broken_path, "addrs = [").unwrap();
        storage.delete("upstreams/broken.toml").await.unwrap();
        assert_eq!(false, broken_path.exists());
    }
}
