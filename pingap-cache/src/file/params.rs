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

use crate::{Error, Result};
use bytesize::ByteSize;
use path_absolutize::*;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use walkdir::WalkDir;

/// The length of a cache key: the hex form of a 128 bit hash.
const CACHE_KEY_LEN: usize = 32;

/// `levels=1:2`: up to two levels, each 1 to 3 characters of the key. A
/// value outside that is an error rather than silently no levels, which
/// would put every file in one flat directory.
fn split_levels<'de, D>(deserializer: D) -> Result<Vec<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s: String = String::deserialize(deserializer)?;
    let s = s.trim();
    if s.is_empty() {
        return Ok(vec![]);
    }
    let invalid = || {
        serde::de::Error::custom(format!(
            "levels {s:?} is invalid, expected up to two numbers from 1 to 3 such as 1:2"
        ))
    };
    let levels = s
        .split(':')
        .map(|item| item.parse::<u32>().ok().filter(|v| (1..=3).contains(v)))
        .collect::<Option<Vec<u32>>>()
        .ok_or_else(invalid)?;
    if levels.len() > 2 {
        return Err(invalid());
    }
    Ok(levels)
}

/// File cache parameters
#[derive(Debug, PartialEq, Deserialize, Serialize, Default)]
pub(crate) struct FileCacheParams {
    /// Cache directory, resolved: `d`, `./d` and `d?inactive=1h` are one
    /// directory.
    #[serde(default)]
    pub(crate) directory: String,
    /// Inactive duration when cache file will be removed regardless of their freshness.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    pub(super) inactive: Option<Duration>,
    /// Max reading count
    pub(super) reading_max: Option<u32>,
    /// Max writing count
    pub(super) writing_max: Option<u32>,
    /// Hot layer size in pages; 0 disables it
    #[serde(default)]
    pub(super) cache_max: usize,
    /// Largest object (in pages) admitted to the hot layer
    pub(super) cache_file_max_weight: Option<usize>,
    // Cache file path levels
    #[serde(default)]
    #[serde(deserialize_with = "split_levels")]
    pub(super) levels: Vec<u32>,
    /// Max total on-disk cache size (e.g. `max_size=10gb`). 0 / unset = unlimited.
    pub(super) max_size: Option<ByteSize>,
}

impl std::str::FromStr for FileCacheParams {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        let (dir, query) = value.split_once('?').unwrap_or((value, ""));
        let mut params = if query.is_empty() {
            FileCacheParams::default()
        } else {
            serde_qs::from_str(query).map_err(|e| Error::Invalid {
                message: format!("file cache params {value} is invalid: {e}"),
            })?
        };
        params.directory = resolve_path(dir);
        Ok(params)
    }
}

impl TryFrom<&str> for FileCacheParams {
    type Error = Error;
    fn try_from(value: &str) -> Result<Self> {
        <Self as std::str::FromStr>::from_str(value)
    }
}

/// The home directory of the user this process runs as, see
/// `pingap_util::home_dir`: a home that is an empty path is none.
fn home_dir() -> Option<PathBuf> {
    std::env::home_dir().filter(|home| !home.as_os_str().is_empty())
}

/// Resolves a path string to its absolute form.
/// If the path starts with '~', it will be expanded to the user's home directory.
/// Returns an empty string if the input path is empty.
pub(super) fn resolve_path(path_str: &str) -> String {
    if path_str.is_empty() {
        return String::new();
    }
    let path = if let Some(stripped) = path_str.strip_prefix("~/") {
        home_dir()
            .map(|home| home.join(stripped))
            .unwrap_or_else(|| PathBuf::from(path_str))
    } else {
        PathBuf::from(path_str)
    };

    path.absolutize().map_or_else(
        |_| path.to_string_lossy().into_owned(),
        |p| p.to_string_lossy().into_owned(),
    )
}

/// The namespace as a path component. It comes from the cache key's user
/// tag, which is a `&str`, so this only ever fails on a hand-made key.
#[inline]
pub(super) fn namespace_str(namespace: &[u8]) -> &str {
    std::str::from_utf8(namespace).unwrap_or_default()
}

/// One file of a directory walk: what eviction and the inactive sweep need.
pub(super) struct CacheFile {
    pub(super) path: PathBuf,
    pub(super) len: u64,
    pub(super) accessed: SystemTime,
}

/// Whether `name` is the name of a cached object, which is its key as
/// pingora writes it: 32 hex digits in lower case. Nothing looser, so that
/// as little as possible of what else may be in the directory looks like
/// one; `test_cache_file_names` holds this against the keys pingora gives.
pub(super) fn is_cache_key(name: &str) -> bool {
    name.len() == CACHE_KEY_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `name` is the temporary file of a write, `<key>.<pid>.<seq>.tmp`.
pub(super) fn is_cache_tmp_file(name: &str) -> bool {
    let is_number =
        |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    name.strip_suffix(".tmp")
        .and_then(|rest| rest.rsplit_once('.'))
        .and_then(|(rest, seq)| Some((rest.rsplit_once('.')?, seq)))
        .is_some_and(|((key, pid), seq)| {
            is_cache_key(key) && is_number(pid) && is_number(seq)
        })
}

/// Lists the files under `dir` that the cache wrote: the objects, and their
/// temporaries unless `skip_tmp`. The directory is the operator's, and
/// anything else in it is not the cache's to count, evict or sweep - a
/// directory shared with other data used to lose every file that had not
/// been read for `inactive`.
///
/// `skip_tmp` leaves in-flight temporaries to the `put` that owns them; the
/// inactive sweep keeps them, since one older than the inactive window was
/// abandoned by a writer that died.
#[inline]
pub(super) fn is_cache_file(entry: &walkdir::DirEntry, skip_tmp: bool) -> bool {
    if !entry.file_type().is_file() {
        return false;
    }
    let name = entry.file_name().to_string_lossy();
    is_cache_key(&name) || (!skip_tmp && is_cache_tmp_file(&name))
}

pub(super) fn walk_cache_files(dir: &Path, skip_tmp: bool) -> Vec<CacheFile> {
    WalkDir::new(dir)
        .into_iter()
        .filter_map(|item| item.ok())
        .filter(|item| is_cache_file(item, skip_tmp))
        .filter_map(|item| {
            let metadata = item.metadata().ok()?;
            let accessed =
                metadata.accessed().unwrap_or(SystemTime::UNIX_EPOCH);
            // Active streaming `.tmp` writes update mtime via `write()` without
            // advancing atime, so judge `.tmp` liveness by `max(atime, mtime)`.
            let activity =
                if item.file_name().to_str().is_some_and(is_cache_tmp_file) {
                    let modified =
                        metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                    accessed.max(modified)
                } else {
                    accessed
                };
            Some(CacheFile {
                len: metadata.len(),
                accessed: activity,
                path: item.into_path(),
            })
        })
        .collect()
}

pub(super) fn cache_file_path(
    root: &Path,
    levels: &[u32],
    key: &str,
    namespace: &str,
) -> PathBuf {
    let mut path = root.to_path_buf();
    if !namespace.is_empty() {
        path.push(namespace);
    }
    if levels.is_empty() {
        path.push(key);
        return path;
    }
    let mut current_len = key.len().saturating_sub(1);
    for level in levels {
        let level = *level as usize;
        if current_len > level {
            path.push(&key[current_len - level..current_len]);
            current_len -= level;
        }
    }
    path.push(key);
    path
}

pub(super) fn infer_file_namespace(
    root: &Path,
    levels: &[u32],
    file: &Path,
    key: &str,
    scope: Option<&str>,
) -> Option<String> {
    if let Some(ns) = scope {
        return (cache_file_path(root, levels, key, ns) == file)
            .then(|| ns.to_string());
    }
    let rel = file.strip_prefix(root).ok()?;
    let mut parts = Vec::with_capacity(levels.len() + 2);
    for comp in rel.components() {
        let std::path::Component::Normal(name) = comp else {
            return None;
        };
        parts.push(name.to_str()?);
    }
    if parts.len() == levels.len() + 1 {
        return (cache_file_path(root, levels, key, "") == file)
            .then(String::new);
    }
    if parts.len() == levels.len() + 2 {
        let ns = parts[0];
        return (cache_file_path(root, levels, key, ns) == file)
            .then(|| ns.to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    fn key(label: &str) -> String {
        let hex: String = label.bytes().map(|b| format!("{b:02x}")).collect();
        format!("{hex:0<32}")
    }

    /// Tests the `parse_params` function with various query string configurations.
    #[test]
    fn test_parse_params() {
        let params = FileCacheParams::try_from(
            "~/pingap?reading_max=1000&writing_max=500&cache_max=100&inactive=10m&levels=1:2&max_size=10mb",
        )
        .unwrap();
        assert_eq!(params.reading_max, Some(1000));
        assert_eq!(params.writing_max, Some(500));
        assert_eq!(params.cache_max, 100);
        assert_eq!(params.inactive, Some(Duration::from_secs(600)));
        assert_eq!(params.levels, vec![1, 2]);
        assert_eq!(params.max_size, Some(ByteSize::mb(10)));
        assert!(
            params
                .directory
                .starts_with(home_dir().unwrap().to_str().unwrap())
        );
    }

    /// `levels` outside 1..=3 or with more than two entries is an error
    /// rather than silently no levels.
    #[test]
    fn test_split_levels_rejects_invalid() {
        for bad in ["a", "1:2:3", "4", "0", "1:"] {
            let err = FileCacheParams::try_from(
                format!("/tmp/pingap?levels={bad}").as_str(),
            )
            .expect_err(bad)
            .to_string();
            assert!(err.contains("levels"), "{bad}: {err}");
        }
        for (value, expected) in
            [("", vec![]), ("1", vec![1]), ("3:2", vec![3, 2])]
        {
            assert_eq!(
                expected,
                FileCacheParams::try_from(
                    format!("/tmp/pingap?levels={value}").as_str()
                )
                .unwrap()
                .levels,
                "{value}"
            );
        }
    }

    #[test]
    fn test_cache_file_names() {
        // What pingora gives as the key of an object.
        use pingora::cache::key::CacheHashKey;
        let combined = pingora::cache::CacheKey::new("ns", "/path").combined();
        assert_eq!(true, is_cache_key(&combined), "{combined}");
        assert_eq!(true, is_cache_key(&key("a")));
        for name in ["", "notes.txt", "abcdef", &format!("{}.bak", key("a"))] {
            assert_eq!(false, is_cache_key(name), "{name}");
        }
        // 32 characters, but not hex; hex, but not the way it is written
        // or as long as a key is.
        // spellchecker:off
        assert_eq!(false, is_cache_key("0123456789abcdef0123456789abcdeg"));
        // spellchecker:on
        assert_eq!(false, is_cache_key("0123456789ABCDEF0123456789ABCDEF"));
        assert_eq!(false, is_cache_key(&"0123456789abcdef".repeat(4)));

        assert_eq!(true, is_cache_tmp_file(&format!("{combined}.812.3.tmp")));
        for name in [
            "upload.tmp".to_string(),
            format!("{combined}.tmp"),
            format!("{combined}.812.tmp"),
            format!("{combined}.a.3.tmp"),
            format!("{combined}.812.3.tmp.bak"),
            "abcdef.812.3.tmp".to_string(),
        ] {
            assert_eq!(false, is_cache_tmp_file(&name), "{name}");
        }
    }

    #[test]
    fn test_resolve_path() {
        assert_eq!(
            home_dir().unwrap().to_string_lossy().to_string(),
            resolve_path("~/")
        );

        assert_eq!("", resolve_path(""));

        let path = resolve_path("../pingap");
        assert_eq!(true, path.ends_with("/pingap"));
        assert_eq!(false, path.starts_with(".."));
    }

    #[test]
    fn test_infer_file_namespace_levels_mixed() {
        let root = Path::new("/tmp/pingap-cache-test");
        let levels = vec![1, 2];

        let k_root = "0123456789abcdef0123456789abcd01";
        let k_ns_a = "fedcba9876543210fedcba98765432a2";
        let k_ns_b = "abcdef0123456789abcdef01234567b3";

        let root_file = cache_file_path(root, &levels, k_root, "");
        let ns_a_file = cache_file_path(root, &levels, k_ns_a, "site-a");
        let ns_b_file = cache_file_path(root, &levels, k_ns_b, "site-b");

        assert!(root_file.ends_with(format!("0/cd/{k_root}")));
        assert!(ns_a_file.ends_with(format!("site-a/a/32/{k_ns_a}")));
        assert!(ns_b_file.ends_with(format!("site-b/b/67/{k_ns_b}")));

        // Unscoped inference distinguishes unnamespaced vs multiple namespaces.
        assert_eq!(
            Some(String::new()),
            infer_file_namespace(root, &levels, &root_file, k_root, None)
        );
        assert_eq!(
            Some("site-a".to_string()),
            infer_file_namespace(root, &levels, &ns_a_file, k_ns_a, None)
        );
        assert_eq!(
            Some("site-b".to_string()),
            infer_file_namespace(root, &levels, &ns_b_file, k_ns_b, None)
        );

        // Scoped inference enforces exact match against requested namespace.
        assert_eq!(
            Some(String::new()),
            infer_file_namespace(root, &levels, &root_file, k_root, Some(""))
        );
        assert_eq!(
            None,
            infer_file_namespace(
                root,
                &levels,
                &root_file,
                k_root,
                Some("site-a")
            )
        );
        assert_eq!(
            Some("site-a".to_string()),
            infer_file_namespace(
                root,
                &levels,
                &ns_a_file,
                k_ns_a,
                Some("site-a")
            )
        );
        assert_eq!(
            None,
            infer_file_namespace(root, &levels, &ns_a_file, k_ns_a, Some(""))
        );
        assert_eq!(
            None,
            infer_file_namespace(
                root,
                &levels,
                &ns_a_file,
                k_ns_a,
                Some("site-b")
            )
        );

        // Mismatched level directories, flat paths, extra depth, and external
        // roots are rejected.
        let wrong_level = root.join("x").join("cd").join(k_root);
        let flat_path = root.join(k_root);
        let too_deep = root
            .join("site-a")
            .join("extra")
            .join("2")
            .join("32")
            .join(k_ns_a);
        let outside = Path::new("/var/other").join("0").join("cd").join(k_root);
        for (bad_path, key_str) in [
            (wrong_level, k_root),
            (flat_path, k_root),
            (too_deep, k_ns_a),
            (outside, k_root),
        ] {
            assert_eq!(
                None,
                infer_file_namespace(root, &levels, &bad_path, key_str, None),
                "{bad_path:?} must be rejected"
            );
        }
    }
}
