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

//! Filesystem, directory, virtual-file `include`, and `.htpasswd` loaders for
//! Nginx imports.

use super::nginx_parse::{NginxItem, parse_nginx_ast};
use crate::{Error, Result};
use pingap_util::resolve_path;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

const IGNORED_AUX_EXACT: &[&str] = &[
    "mime.types",
    "fastcgi_params",
    "fastcgi.conf",
    "uwsgi_params",
    "scgi_params",
    "koi-utf",
    "koi-win",
    "win-utf",
];

const IGNORED_AUX_SUFFIXES: &[&str] = &[
    "~",
    ".bak",
    ".old",
    ".orig",
    ".swp",
    ".swo",
    ".save",
    ".sample",
    ".default",
    ".dpkg-old",
    ".dpkg-dist",
    ".dpkg-new",
    ".rpmnew",
    ".rpmsave",
    ".rpmorig",
    ".pem",
    ".crt",
    ".cer",
    ".key",
    ".der",
    ".pfx",
    ".p12",
    ".csr",
    ".srl",
    ".crl",
    ".htpasswd",
    ".passwd",
    ".log",
    ".pid",
    ".sock",
    ".html",
    ".htm",
    ".txt",
    ".md",
    ".json",
    ".toml",
    ".hcl",
    ".kdl",
    ".yaml",
    ".yml",
    ".sh",
    ".gz",
    ".zip",
    ".tar",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".svg",
    ".woff",
    ".woff2",
];

/// Returns whether a filename is an auxiliary table, backup, certificate, or
/// unrelated asset that should be skipped when scanning an Nginx directory.
pub(crate) fn is_ignored_nginx_aux_file(name: &str) -> bool {
    if name.is_empty() || name.starts_with('.') {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    IGNORED_AUX_EXACT.contains(&lower.as_str())
        || IGNORED_AUX_SUFFIXES
            .iter()
            .any(|suffix| lower.ends_with(suffix))
}

fn is_ignored_include_pattern(pattern: &str) -> bool {
    let base = pattern
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(pattern)
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "mime.types" | "koi-utf" | "koi-win" | "win-utf"
    )
}

fn has_glob_meta(pattern: &str) -> bool {
    pattern.contains('*') || pattern.contains('?') || pattern.contains('[')
}

fn collect_glob_matches(pattern_str: &str) -> Vec<PathBuf> {
    let Ok(entries) = glob::glob(pattern_str) else {
        return Vec::new();
    };
    let mut matches: Vec<PathBuf> = entries
        .flatten()
        .filter(|p| p.is_file())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_none_or(|name| !is_ignored_nginx_aux_file(name))
        })
        .collect();
    matches.sort();
    matches.dedup();
    matches
}

fn resolve_fs_include_paths(
    pattern: &str,
    current_dir: &Path,
    root_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let pat_path = Path::new(pattern);
    if pat_path.is_absolute() {
        let direct = collect_glob_matches(pattern);
        if !direct.is_empty() {
            return direct;
        }
        if let Some(stripped) = pattern.strip_prefix("/etc/nginx/")
            && let Some(root) = root_dir
        {
            for base in [Some(root), root.parent()].into_iter().flatten() {
                let candidate =
                    base.join(stripped).to_string_lossy().into_owned();
                let found = collect_glob_matches(&candidate);
                if !found.is_empty() {
                    return found;
                }
            }
        }
        return Vec::new();
    }
    let mut bases = vec![current_dir];
    if let Some(root) = root_dir {
        if !bases.contains(&root) {
            bases.push(root);
        }
        if let Some(parent) = root.parent()
            && !bases.contains(&parent)
        {
            bases.push(parent);
        }
    }
    for base in bases {
        let candidate = base.join(pattern).to_string_lossy().into_owned();
        let found = collect_glob_matches(&candidate);
        if !found.is_empty() {
            return found;
        }
    }
    Vec::new()
}

fn expand_fs_items(
    items: Vec<NginxItem>,
    current_dir: &Path,
    root_dir: Option<&Path>,
    active_stack: &mut HashSet<PathBuf>,
    warnings: &mut Vec<String>,
) -> Result<Vec<NginxItem>> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            NginxItem::Directive(args)
                if args.first().map(String::as_str) == Some("include") =>
            {
                let Some(pattern) = args.get(1).map(String::as_str) else {
                    continue;
                };
                if is_ignored_include_pattern(pattern) {
                    continue;
                }
                let matched =
                    resolve_fs_include_paths(pattern, current_dir, root_dir);
                if matched.is_empty() {
                    if !has_glob_meta(pattern) {
                        warnings.push(format!(
                            "nginx include '{pattern}' not found locally; skipped"
                        ));
                    }
                    continue;
                }
                for inc_path in matched {
                    let loaded = load_fs_file(
                        &inc_path,
                        root_dir,
                        active_stack,
                        warnings,
                    )?;
                    out.extend(loaded);
                }
            },
            NginxItem::Block(head, body) => {
                let expanded = expand_fs_items(
                    body,
                    current_dir,
                    root_dir,
                    active_stack,
                    warnings,
                )?;
                out.push(NginxItem::Block(head, expanded));
            },
            other => out.push(other),
        }
    }
    Ok(out)
}

fn load_fs_file(
    path: &Path,
    root_dir: Option<&Path>,
    active_stack: &mut HashSet<PathBuf>,
    warnings: &mut Vec<String>,
) -> Result<Vec<NginxItem>> {
    let canon =
        std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !active_stack.insert(canon.clone()) {
        warnings.push(format!(
            "nginx circular include '{}' skipped",
            path.display()
        ));
        return Ok(Vec::new());
    }
    let res = (|| -> Result<Vec<NginxItem>> {
        let content = std::fs::read_to_string(path).map_err(|e| Error::Io {
            source: e,
            file: path.display().to_string(),
        })?;
        let ast = parse_nginx_ast(&content)?;
        let current_dir = path.parent().unwrap_or_else(|| Path::new("."));
        expand_fs_items(ast, current_dir, root_dir, active_stack, warnings)
    })();
    active_stack.remove(&canon);
    res
}

fn collect_dir_config_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let entries = std::fs::read_dir(dir).map_err(|e| Error::Io {
        source: e,
        file: dir.display().to_string(),
    })?;
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| Error::Io {
            source: e,
            file: dir.display().to_string(),
        })?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_ignored_nginx_aux_file(name) {
            files.push(path);
        }
    }
    files.sort();
    if files.is_empty() {
        return Err(Error::Invalid {
            message: format!(
                "no nginx configuration files found in directory '{}'",
                dir.display()
            ),
        });
    }
    Ok(files)
}

pub(crate) fn load_nginx_from_path(
    path: &Path,
) -> Result<(Vec<NginxItem>, Vec<PathBuf>, Vec<String>)> {
    let resolved_str = resolve_path(&path.to_string_lossy());
    let resolved = PathBuf::from(resolved_str);
    if !resolved.exists() {
        return Err(Error::Invalid {
            message: format!(
                "nginx config path '{}' does not exist",
                resolved.display()
            ),
        });
    }
    let mut warnings = Vec::new();
    let mut active_stack = HashSet::new();

    if resolved.is_file() {
        let root_dir = resolved.parent();
        let ast = load_fs_file(
            &resolved,
            root_dir,
            &mut active_stack,
            &mut warnings,
        )?;
        let mut base_dirs = Vec::new();
        if let Some(parent) = root_dir {
            base_dirs.push(parent.to_path_buf());
        }
        return Ok((ast, base_dirs, warnings));
    }

    let mut base_dirs = vec![resolved.clone()];
    if let Some(parent) = resolved.parent() {
        base_dirs.push(parent.to_path_buf());
    }
    let main_conf = resolved.join("nginx.conf");
    if main_conf.is_file() {
        let ast = load_fs_file(
            &main_conf,
            Some(&resolved),
            &mut active_stack,
            &mut warnings,
        )?;
        return Ok((ast, base_dirs, warnings));
    }

    let files = collect_dir_config_files(&resolved)?;
    let mut combined = Vec::new();
    for file in files {
        let ast = load_fs_file(
            &file,
            Some(&resolved),
            &mut active_stack,
            &mut warnings,
        )?;
        combined.extend(ast);
    }
    Ok((combined, base_dirs, warnings))
}

pub(crate) fn normalize_virtual_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let mut trimmed = replaced.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    trimmed = trimmed.trim_start_matches('/');
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    parts.join("/")
}

fn normalize_virtual_files(
    files: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut normalized = BTreeMap::new();
    for (k, v) in files {
        let key = normalize_virtual_path(k);
        if !key.is_empty() {
            normalized.insert(key, v.clone());
        }
    }
    normalized
}

fn match_virtual_files(
    pattern: &str,
    current_dir: &str,
    files: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut candidates = Vec::new();
    let clean_pat = pattern.replace('\\', "/");
    if !current_dir.is_empty() && !clean_pat.starts_with('/') {
        candidates.push(normalize_virtual_path(&format!(
            "{current_dir}/{clean_pat}"
        )));
    }
    if let Some(stripped) = clean_pat.strip_prefix("/etc/nginx/") {
        candidates.push(normalize_virtual_path(stripped));
    }
    candidates.push(normalize_virtual_path(&clean_pat));

    for cand in candidates {
        if cand.is_empty() {
            continue;
        }
        let Ok(glob_pat) = glob::Pattern::new(&cand) else {
            continue;
        };
        let mut matched: Vec<String> = files
            .keys()
            .filter(|key| {
                let name = key.rsplit('/').next().unwrap_or(key);
                !is_ignored_nginx_aux_file(name) && glob_pat.matches(key)
            })
            .cloned()
            .collect();
        matched.sort();
        if !matched.is_empty() {
            return matched;
        }
    }
    Vec::new()
}

fn expand_virtual_items(
    items: Vec<NginxItem>,
    current_dir: &str,
    files: &BTreeMap<String, String>,
    active_stack: &mut HashSet<String>,
    warnings: &mut Vec<String>,
) -> Result<Vec<NginxItem>> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            NginxItem::Directive(args)
                if args.first().map(String::as_str) == Some("include") =>
            {
                let Some(pattern) = args.get(1).map(String::as_str) else {
                    continue;
                };
                if is_ignored_include_pattern(pattern) {
                    continue;
                }
                let matched = match_virtual_files(pattern, current_dir, files);
                if matched.is_empty() {
                    if !has_glob_meta(pattern) {
                        warnings.push(format!(
                            "nginx include '{pattern}' not found in uploaded files; skipped"
                        ));
                    }
                    continue;
                }
                for key in matched {
                    if !active_stack.insert(key.clone()) {
                        warnings.push(format!(
                            "nginx circular include '{key}' skipped"
                        ));
                        continue;
                    }
                    if let Some(content) = files.get(&key) {
                        let ast = parse_nginx_ast(content)?;
                        let next_dir =
                            key.rsplit_once('/').map_or("", |(d, _)| d);
                        let expanded = expand_virtual_items(
                            ast,
                            next_dir,
                            files,
                            active_stack,
                            warnings,
                        )?;
                        out.extend(expanded);
                    }
                    active_stack.remove(&key);
                }
            },
            NginxItem::Block(head, body) => {
                let expanded = expand_virtual_items(
                    body,
                    current_dir,
                    files,
                    active_stack,
                    warnings,
                )?;
                out.push(NginxItem::Block(head, expanded));
            },
            other => out.push(other),
        }
    }
    Ok(out)
}

pub(crate) struct VirtualNginxLoaded {
    pub items: Vec<NginxItem>,
    pub files: BTreeMap<String, String>,
    pub warnings: Vec<String>,
}

pub(crate) fn load_nginx_from_files(
    input: &str,
    files: &BTreeMap<String, String>,
) -> Result<VirtualNginxLoaded> {
    let normalized = normalize_virtual_files(files);
    let mut warnings = Vec::new();
    let mut active_stack = HashSet::new();
    let ast = parse_nginx_ast(input)?;
    let expanded = expand_virtual_items(
        ast,
        "",
        &normalized,
        &mut active_stack,
        &mut warnings,
    )?;
    Ok(VirtualNginxLoaded {
        items: expanded,
        files: normalized,
        warnings,
    })
}

pub(crate) fn expand_inline_includes(
    items: Vec<NginxItem>,
    warnings: &mut Vec<String>,
) -> Vec<NginxItem> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            NginxItem::Directive(args)
                if args.first().map(String::as_str) == Some("include") =>
            {
                if let Some(pattern) = args.get(1)
                    && !is_ignored_include_pattern(pattern)
                {
                    warnings.push(format!(
                        "nginx include '{pattern}' cannot be expanded from inline text; use 'pingap --from-nginx <file-or-dir>' or load the folder in Web Admin"
                    ));
                }
            },
            NginxItem::Block(head, body) => {
                let expanded = expand_inline_includes(body, warnings);
                out.push(NginxItem::Block(head, expanded));
            },
            other => out.push(other),
        }
    }
    out
}

pub(crate) struct HtpasswdLoadResult {
    pub(crate) entries: Vec<String>,
    pub(crate) warning: Option<String>,
}

fn is_supported_htpasswd_hash(hash: &str) -> bool {
    ["$2a$", "$2b$", "$2x$", "$2y$", "$argon2"]
        .iter()
        .any(|prefix| hash.starts_with(prefix))
}

fn parse_htpasswd_content(raw_path: &str, content: &str) -> HtpasswdLoadResult {
    let mut entries = Vec::new();
    let mut unsupported = 0usize;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((user, hash)) = trimmed.split_once(':')
            && !user.is_empty()
            && is_supported_htpasswd_hash(hash)
        {
            entries.push(trimmed.to_string());
        } else {
            unsupported += 1;
        }
    }
    let warning = if entries.is_empty() && unsupported > 0 {
        Some(format!(
            "nginx auth_basic_user_file '{raw_path}' uses unsupported password hashes (only bcrypt $2y$/$2b$/$2a$ and argon2 are supported by Pingap basic_auth); re-hash with 'htpasswd -B'"
        ))
    } else if unsupported > 0 {
        Some(format!(
            "nginx auth_basic_user_file '{raw_path}': skipped {unsupported} entry(s) with non-bcrypt/argon2 hashes"
        ))
    } else if entries.is_empty() {
        Some(format!(
            "nginx auth_basic_user_file '{raw_path}' contains no accounts; configure basic_auth manually"
        ))
    } else {
        None
    };
    HtpasswdLoadResult { entries, warning }
}

fn read_htpasswd_from_disk(
    raw_path: &str,
    base_dirs: &[PathBuf],
) -> Option<String> {
    let path = Path::new(raw_path);
    if path.is_absolute() && path.is_file() {
        return std::fs::read_to_string(path).ok();
    }
    if let Some(stripped) = raw_path.strip_prefix("/etc/nginx/") {
        for base in base_dirs {
            let candidate = base.join(stripped);
            if candidate.is_file()
                && let Ok(text) = std::fs::read_to_string(&candidate)
            {
                return Some(text);
            }
        }
    }
    for base in base_dirs {
        let candidate = base.join(raw_path);
        if candidate.is_file()
            && let Ok(text) = std::fs::read_to_string(&candidate)
        {
            return Some(text);
        }
    }
    None
}

fn read_htpasswd_from_virtual(
    raw_path: &str,
    files: &BTreeMap<String, String>,
) -> Option<String> {
    let clean = raw_path.replace('\\', "/");
    let candidates = [
        clean
            .strip_prefix("/etc/nginx/")
            .map(normalize_virtual_path)
            .unwrap_or_default(),
        normalize_virtual_path(&clean),
    ];
    for cand in candidates {
        if !cand.is_empty()
            && let Some(content) = files.get(&cand)
        {
            return Some(content.clone());
        }
    }
    None
}

pub(crate) fn load_htpasswd(
    raw_path: &str,
    base_dirs: &[PathBuf],
    files: Option<&BTreeMap<String, String>>,
) -> HtpasswdLoadResult {
    if let Some(vfiles) = files
        && let Some(content) = read_htpasswd_from_virtual(raw_path, vfiles)
    {
        return parse_htpasswd_content(raw_path, &content);
    }
    if !base_dirs.is_empty()
        && let Some(content) = read_htpasswd_from_disk(raw_path, base_dirs)
    {
        return parse_htpasswd_content(raw_path, &content);
    }
    HtpasswdLoadResult {
        entries: Vec::new(),
        warning: Some(format!(
            "nginx auth_basic_user_file '{raw_path}' could not be read; configure [plugins.*.htpasswd] or authorizations manually"
        )),
    }
}
