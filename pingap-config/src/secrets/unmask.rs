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

use super::mask::{mask_category_toml_value, mask_secrets};
use super::{
    UrlSecret, is_secret_header_name, is_secret_key, is_secret_query_param,
    masked, parse_url_parts, url_secret,
};
use crate::Category;
use std::collections::HashSet;
use toml::{Table, Value};

fn contains_crc32_token(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 6 < bytes.len() {
        let boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if boundary && bytes[i..i + 6].eq_ignore_ascii_case(b"crc32:") {
            let hex_start = i + 6;
            let mut j = hex_start;
            while j < bytes.len()
                && bytes[j].is_ascii_hexdigit()
                && j - hex_start < 9
            {
                j += 1;
            }
            let hex_len = j - hex_start;
            let ends_cleanly =
                j == bytes.len() || !bytes[j].is_ascii_alphanumeric();
            if (1..=8).contains(&hex_len) && ends_cleanly {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_masked_crc32_match(cand: &str, stored: &str, masked_val: &str) -> bool {
    contains_crc32_token(cand)
        && cand != stored
        && masked_val != stored
        && (cand == masked_val
            || (cand.starts_with("crc32:")
                && cand.eq_ignore_ascii_case(masked_val)))
}

fn find_matching_table_index(
    candidate: &Value,
    stored_arr: &[Value],
    fallback_idx: usize,
) -> Option<usize> {
    if let Some(tbl) = candidate.as_table() {
        for key in ["app_id", "name"] {
            if let Some(val) = tbl.get(key).and_then(Value::as_str)
                && let Some(pos) = stored_arr.iter().position(|item| {
                    item.get(key).and_then(Value::as_str) == Some(val)
                })
            {
                return Some(pos);
            }
        }
    }
    (fallback_idx < stored_arr.len()).then_some(fallback_idx)
}

fn unmask_url_query_params(cand_q: &str, stored_q: &str) -> Option<String> {
    let stored_params: Vec<(&str, &str)> = stored_q
        .split('&')
        .filter_map(|part| part.split_once('='))
        .collect();
    let mut changed = false;
    let mut out = String::with_capacity(cand_q.len());
    for (idx, part) in cand_q.split('&').enumerate() {
        if idx > 0 {
            out.push('&');
        }
        if let Some((k, v)) = part.split_once('=')
            && is_secret_query_param(k)
            && let Some((_, sv)) = stored_params.iter().find(|(sk, _)| *sk == k)
            && v.eq_ignore_ascii_case(&masked(sv))
            && v != *sv
        {
            out.push_str(k);
            out.push('=');
            out.push_str(sv);
            changed = true;
            continue;
        }
        out.push_str(part);
    }
    changed.then_some(out)
}

fn unmask_url_string(key: &str, cand: &str, stored: &str) -> Option<String> {
    if !contains_crc32_token(cand) {
        return None;
    }
    let c = parse_url_parts(cand)?;
    let s = parse_url_parts(stored)?;
    let secret = url_secret(key);
    let mut changed = false;

    let user_info = match (c.user_info, s.user_info) {
        (Some(cu), Some(su))
            if cu.eq_ignore_ascii_case(&masked(su)) && cu != su =>
        {
            changed = true;
            Some(su)
        },
        _ => c.user_info,
    };

    if secret == UrlSecret::Path
        && (s.path.len() > 1 || s.query.is_some())
        && c.query.is_none()
        && c.frag.is_none()
        && c.path
            .strip_prefix('/')
            .is_some_and(|p| p.eq_ignore_ascii_case(&masked(s.tail)))
        && c.path != s.tail
    {
        let mut out = format!("{}://", c.scheme);
        if let Some(ui) = user_info {
            out.push_str(ui);
            out.push('@');
        }
        out.push_str(c.host);
        out.push_str(s.tail);
        if let Some(suffix) = c.weight_suffix {
            out.push_str(suffix);
        }
        return Some(out);
    }

    let restored_query = match (c.query, s.query) {
        (Some(cq), Some(sq))
            if secret == UrlSecret::Query
                && cq.eq_ignore_ascii_case(&masked(sq))
                && cq != sq =>
        {
            changed = true;
            Some(sq.to_string())
        },
        (Some(cq), Some(sq)) if secret == UrlSecret::UserInfo => {
            if let Some(updated) = unmask_url_query_params(cq, sq) {
                changed = true;
                Some(updated)
            } else {
                Some(cq.to_string())
            }
        },
        (Some(cq), _) => Some(cq.to_string()),
        (None, _) => None,
    };

    if !changed {
        return None;
    }
    let mut out = format!("{}://", c.scheme);
    if let Some(ui) = user_info {
        out.push_str(ui);
        out.push('@');
    }
    out.push_str(c.host);
    out.push_str(c.path);
    if let Some(q) = restored_query {
        out.push('?');
        out.push_str(&q);
    }
    if let Some(f) = c.frag {
        out.push('#');
        out.push_str(f);
    }
    if let Some(suffix) = c.weight_suffix {
        out.push_str(suffix);
    }
    Some(out)
}

fn unmask_header_against_slice(
    cand: &str,
    stored_arr: &[Value],
) -> Option<String> {
    let (cand_name, cand_val) = cand.split_once(':')?;
    if !is_secret_header_name(cand_name) {
        return None;
    }
    let cand_val_trim = cand_val.trim();
    if !contains_crc32_token(cand_val_trim) {
        return None;
    }
    stored_arr.iter().find_map(|item| {
        let st = item.as_str()?;
        let (st_name, st_val) = st.split_once(':')?;
        let matches = st_name.trim().eq_ignore_ascii_case(cand_name.trim())
            && cand_val_trim.eq_ignore_ascii_case(&masked(st_val.trim()));
        matches.then(|| format!("{cand_name}:{st_val}"))
    })
}

fn unmask_allow_header(
    cand: &str,
    stored: &str,
    masked_val: &str,
) -> Option<String> {
    if is_masked_crc32_match(cand, stored, masked_val) {
        return Some(stored.to_string());
    }
    let (cand_name, cand_val) = cand.split_once(':')?;
    let (st_name, st_val) = stored.split_once(':')?;
    let cand_trim = cand_val.trim();
    let matches = st_name.trim().eq_ignore_ascii_case(cand_name.trim())
        && contains_crc32_token(cand_trim)
        && cand_trim.eq_ignore_ascii_case(&masked(st_val.trim()));
    matches.then(|| format!("{cand_name}:{st_val}"))
}

fn unmask_storage_value_field(cand_s: &mut String, st_s: &str, mk_s: &str) {
    if is_masked_crc32_match(cand_s, st_s, mk_s) {
        *cand_s = st_s.to_string();
        return;
    }
    if !contains_crc32_token(cand_s) {
        return;
    }
    let (Ok(cand_sub), Ok(st_sub)) = (
        toml::from_str::<Table>(cand_s),
        toml::from_str::<Table>(st_s),
    ) else {
        return;
    };
    let mk_sub = Value::Table(mask_secrets(&st_sub));
    let mut cand_sub_val = Value::Table(cand_sub.clone());
    unmask_toml_value(
        &Category::Plugin,
        &Value::Table(st_sub),
        &mk_sub,
        &mut cand_sub_val,
        "",
    );
    if let Value::Table(updated) = cand_sub_val
        && updated != cand_sub
        && let Ok(serialized) = toml::to_string(&updated)
    {
        *cand_s = serialized;
    }
}

fn unmask_string_value(key: &str, cand_s: &mut String, st_s: &str, mk_s: &str) {
    if is_masked_crc32_match(cand_s, st_s, mk_s) {
        *cand_s = st_s.to_string();
        return;
    }
    if key == "allow_header" {
        if let Some(restored) = unmask_allow_header(cand_s, st_s, mk_s) {
            *cand_s = restored;
        }
        return;
    }
    if let Some(restored) = unmask_url_string(key, cand_s, st_s) {
        *cand_s = restored;
    }
}

fn unmask_array_string_item(
    key: &str,
    idx: usize,
    cand_s: &mut String,
    st_arr: &[Value],
    mk_arr: &[Value],
) {
    if !contains_crc32_token(cand_s) {
        return;
    }
    if let (Some(Value::String(st_s)), Some(Value::String(mk_s))) =
        (st_arr.get(idx), mk_arr.get(idx))
    {
        if is_masked_crc32_match(cand_s, st_s, mk_s) {
            *cand_s = st_s.clone();
            return;
        }
        if let Some(restored) = unmask_url_string(key, cand_s, st_s) {
            *cand_s = restored;
            return;
        }
    }
    if key.to_ascii_lowercase().contains("headers")
        && let Some(restored) = unmask_header_against_slice(cand_s, st_arr)
    {
        *cand_s = restored;
        return;
    }
    for (st, mk) in st_arr.iter().zip(mk_arr.iter()) {
        let (Value::String(st_s), Value::String(mk_s)) = (st, mk) else {
            continue;
        };
        if is_masked_crc32_match(cand_s, st_s, mk_s) {
            *cand_s = st_s.clone();
            return;
        }
        if let Some(restored) = unmask_url_string(key, cand_s, st_s) {
            *cand_s = restored;
            return;
        }
    }
}

fn unmask_toml_array(
    category: &Category,
    key: &str,
    st_arr: &[Value],
    mk_arr: &[Value],
    cand_arr: &mut [Value],
) {
    for (idx, cand_item) in cand_arr.iter_mut().enumerate() {
        if let Value::String(cand_s) = cand_item {
            unmask_array_string_item(key, idx, cand_s, st_arr, mk_arr);
        } else if cand_item.is_table() {
            let matched_idx = find_matching_table_index(cand_item, st_arr, idx);
            if let (Some(st_item), Some(mk_item)) = (
                matched_idx.and_then(|i| st_arr.get(i)),
                matched_idx.and_then(|i| mk_arr.get(i)),
            ) {
                unmask_toml_value(category, st_item, mk_item, cand_item, key);
            }
        }
    }
}

fn unmask_toml_value(
    category: &Category,
    stored: &Value,
    masked_val: &Value,
    candidate: &mut Value,
    parent_key: &str,
) {
    match (candidate, stored, masked_val) {
        (
            Value::Table(cand_tbl),
            Value::Table(st_tbl),
            Value::Table(mk_tbl),
        ) => {
            for (key, cand_val) in cand_tbl.iter_mut() {
                let (Some(st_val), Some(mk_val)) =
                    (st_tbl.get(key), mk_tbl.get(key))
                else {
                    continue;
                };
                if *category == Category::Storage
                    && key == "value"
                    && let (
                        Value::String(cand_s),
                        Value::String(st_s),
                        Value::String(mk_s),
                    ) = (&mut *cand_val, st_val, mk_val)
                {
                    unmask_storage_value_field(cand_s, st_s, mk_s);
                    continue;
                }
                unmask_toml_value(category, st_val, mk_val, cand_val, key);
            }
        },
        (
            Value::Array(cand_arr),
            Value::Array(st_arr),
            Value::Array(mk_arr),
        ) => unmask_toml_array(category, parent_key, st_arr, mk_arr, cand_arr),
        (Value::String(cand_s), Value::String(st_s), Value::String(mk_s)) => {
            unmask_string_value(parent_key, cand_s, st_s, mk_s);
        },
        _ => {},
    }
}

fn field_target_path(
    category: &Category,
    entry_name: &str,
    field_path: &str,
) -> String {
    if *category == Category::Basic || entry_name.is_empty() {
        format!("{}.{field_path}", crate::format_category(category))
    } else {
        format!(
            "{}.{entry_name}.{field_path}",
            crate::format_category(category)
        )
    }
}

fn unmatched_error(
    category: &Category,
    entry_name: &str,
    field_path: &str,
) -> crate::Error {
    crate::Error::Invalid {
        message: format!(
            "unmatched credential checksum placeholder in {}: submit the plaintext value or keep the unchanged masked token",
            field_target_path(category, entry_name, field_path)
        ),
    }
}

fn string_matches_stored_leaf(cand: &str, stored: Option<&Value>) -> bool {
    match stored {
        Some(Value::String(s)) => s == cand,
        Some(Value::Array(items)) => {
            items.iter().any(|item| item.as_str() == Some(cand))
        },
        _ => false,
    }
}

fn verify_secret_leaf(
    category: &Category,
    entry_name: &str,
    field_path: &str,
    cand: &Value,
    stored: Option<&Value>,
) -> crate::Result<()> {
    match cand {
        Value::String(s) => {
            if contains_crc32_token(s) && !string_matches_stored_leaf(s, stored)
            {
                return Err(unmatched_error(category, entry_name, field_path));
            }
            Ok(())
        },
        Value::Array(items) => {
            let st_arr = stored.and_then(Value::as_array);
            for (idx, item) in items.iter().enumerate() {
                let item_path = format!("{field_path}[{idx}]");
                if item.is_table() {
                    let st_item = st_arr.and_then(|arr| {
                        find_matching_table_index(item, arr, idx)
                            .and_then(|i| arr.get(i))
                    });
                    verify_toml_value(
                        category, entry_name, &item_path, item, st_item,
                    )?;
                } else {
                    verify_secret_leaf(
                        category, entry_name, &item_path, item, stored,
                    )?;
                }
            }
            Ok(())
        },
        Value::Table(_) => {
            verify_toml_value(category, entry_name, field_path, cand, stored)
        },
        _ => Ok(()),
    }
}

fn url_segment_is_unmatched(
    key: &str,
    cand: &str,
    stored: Option<&str>,
) -> bool {
    if !contains_crc32_token(cand) {
        return false;
    }
    let Some(c) = parse_url_parts(cand) else {
        return false;
    };
    let s = stored.and_then(parse_url_parts);
    if let Some(cu) = c.user_info
        && contains_crc32_token(cu)
        && s.and_then(|p| p.user_info) != Some(cu)
    {
        return true;
    }
    match url_secret(key) {
        UrlSecret::Path => {
            (c.path.len() > 1 || c.query.is_some())
                && contains_crc32_token(c.tail)
                && s.map(|p| p.tail) != Some(c.tail)
        },
        UrlSecret::Query => c.query.is_some_and(|cq| {
            contains_crc32_token(cq) && s.and_then(|p| p.query) != Some(cq)
        }),
        UrlSecret::UserInfo => c.query.is_some_and(|cq| {
            cq.split('&').any(|part| {
                part.split_once('=').is_some_and(|(k, v)| {
                    is_secret_query_param(k)
                        && contains_crc32_token(v)
                        && !s.and_then(|p| p.query).is_some_and(|sq| {
                            sq.split('&')
                                .filter_map(|p| p.split_once('='))
                                .any(|(sk, sv)| sk == k && sv == v)
                        })
                })
            })
        }),
    }
}

fn verify_allow_header_field(
    category: &Category,
    entry_name: &str,
    field_path: &str,
    cand_s: &str,
    stored: Option<&Value>,
) -> crate::Result<()> {
    let cand_secret = cand_s.split_once(':').map_or(cand_s, |(_, v)| v.trim());
    let st_secret = stored
        .and_then(Value::as_str)
        .map(|s| s.split_once(':').map_or(s, |(_, v)| v.trim()));
    if contains_crc32_token(cand_secret) && st_secret != Some(cand_secret) {
        return Err(unmatched_error(category, entry_name, field_path));
    }
    Ok(())
}

fn verify_headers_array(
    category: &Category,
    entry_name: &str,
    field_path: &str,
    cand_arr: &[Value],
    stored: Option<&Value>,
) -> crate::Result<()> {
    let st_arr = stored.and_then(Value::as_array);
    for (idx, item) in cand_arr.iter().enumerate() {
        let Some(s) = item.as_str() else {
            continue;
        };
        let Some((hdr_name, hdr_val)) = s.split_once(':') else {
            continue;
        };
        let trimmed = hdr_val.trim();
        if is_secret_header_name(hdr_name) && contains_crc32_token(trimmed) {
            let exact_match = st_arr
                .is_some_and(|arr| arr.iter().any(|st| st.as_str() == Some(s)));
            if !exact_match {
                return Err(unmatched_error(
                    category,
                    entry_name,
                    &format!("{field_path}[{idx}]"),
                ));
            }
        }
    }
    Ok(())
}

fn verify_storage_value_field(
    entry_name: &str,
    field_path: &str,
    cand_s: &str,
    stored: Option<&Value>,
) -> crate::Result<()> {
    if cand_s.is_empty() {
        return Ok(());
    }
    let st_s = stored.and_then(Value::as_str);
    if let Ok(sub_tbl) = toml::from_str::<Table>(cand_s)
        && !sub_tbl.is_empty()
    {
        let st_sub = st_s
            .and_then(|raw| toml::from_str::<Table>(raw).ok())
            .map(Value::Table);
        return verify_toml_value(
            &Category::Storage,
            entry_name,
            field_path,
            &Value::Table(sub_tbl),
            st_sub.as_ref(),
        );
    }
    if contains_crc32_token(cand_s) && st_s != Some(cand_s) {
        return Err(unmatched_error(
            &Category::Storage,
            entry_name,
            field_path,
        ));
    }
    Ok(())
}

fn verify_url_or_array_field(
    category: &Category,
    entry_name: &str,
    key: &str,
    field_path: &str,
    cand: &Value,
    stored: Option<&Value>,
) -> crate::Result<()> {
    match cand {
        Value::String(s) => {
            if url_segment_is_unmatched(key, s, stored.and_then(Value::as_str))
            {
                return Err(unmatched_error(category, entry_name, field_path));
            }
            Ok(())
        },
        Value::Array(items) => {
            let st_arr = stored.and_then(Value::as_array);
            for (idx, item) in items.iter().enumerate() {
                let item_path = format!("{field_path}[{idx}]");
                match item {
                    Value::String(s) => {
                        let ok = !url_segment_is_unmatched(key, s, None)
                            || st_arr.is_some_and(|arr| {
                                arr.iter().any(|st| {
                                    st.as_str().is_some_and(|st_s| {
                                        !url_segment_is_unmatched(
                                            key,
                                            s,
                                            Some(st_s),
                                        )
                                    })
                                })
                            });
                        if !ok {
                            return Err(unmatched_error(
                                category, entry_name, &item_path,
                            ));
                        }
                    },
                    Value::Table(_) => {
                        let st_item = st_arr.and_then(|arr| {
                            find_matching_table_index(item, arr, idx)
                                .and_then(|i| arr.get(i))
                        });
                        verify_toml_value(
                            category, entry_name, &item_path, item, st_item,
                        )?;
                    },
                    _ => {},
                }
            }
            Ok(())
        },
        Value::Table(_) => {
            verify_toml_value(category, entry_name, field_path, cand, stored)
        },
        _ => Ok(()),
    }
}

fn verify_toml_value(
    category: &Category,
    entry_name: &str,
    prefix: &str,
    candidate: &Value,
    stored: Option<&Value>,
) -> crate::Result<()> {
    let Some(cand_tbl) = candidate.as_table() else {
        return Ok(());
    };
    let st_tbl = stored.and_then(Value::as_table);
    let is_limit = matches!(
        cand_tbl.get("category").and_then(Value::as_str),
        Some("limit" | "token_quota")
    );
    for (key, cand_val) in cand_tbl {
        let field_path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        let st_val = st_tbl.and_then(|t| t.get(key));
        if *category == Category::Storage
            && key == "value"
            && let Value::String(cand_s) = cand_val
        {
            verify_storage_value_field(
                entry_name,
                &field_path,
                cand_s,
                st_val,
            )?;
            continue;
        }
        if is_secret_key(key) && !(is_limit && key == "key") {
            verify_secret_leaf(
                category,
                entry_name,
                &field_path,
                cand_val,
                st_val,
            )?;
            continue;
        }
        if key == "allow_header"
            && let Value::String(cand_s) = cand_val
        {
            verify_allow_header_field(
                category,
                entry_name,
                &field_path,
                cand_s,
                st_val,
            )?;
            continue;
        }
        if key.to_ascii_lowercase().contains("headers")
            && let Value::Array(cand_arr) = cand_val
        {
            verify_headers_array(
                category,
                entry_name,
                &field_path,
                cand_arr,
                st_val,
            )?;
            continue;
        }
        verify_url_or_array_field(
            category,
            entry_name,
            key,
            &field_path,
            cand_val,
            st_val,
        )?;
    }
    Ok(())
}

/// Restores unchanged `crc32:` Credential Checksum tokens in `candidate` from
/// `stored_entry` and rejects any remaining unmatched `crc32:<1..8 hex>` token
/// in a sensitive field, URL secret segment, or embedded storage TOML fragment.
pub fn unmask_and_verify_entry_secrets(
    category: &Category,
    name: &str,
    stored_entry: Option<&Value>,
    candidate: &mut Value,
) -> crate::Result<()> {
    if let Some(stored_val) = stored_entry {
        let masked_val = mask_category_toml_value(
            category.clone(),
            stored_val,
            &HashSet::new(),
        );
        unmask_toml_value(category, stored_val, &masked_val, candidate, "");
    }
    verify_toml_value(category, name, "", candidate, stored_entry)
}

/// Applies [`unmask_and_verify_entry_secrets`] across every configuration
/// category and entry of `candidate`.
pub fn unmask_and_verify_document_secrets(
    stored: &crate::PingapTomlConfig,
    candidate: &mut crate::PingapTomlConfig,
) -> crate::Result<()> {
    if let Some(ref mut basic) = candidate.basic {
        unmask_and_verify_entry_secrets(
            &Category::Basic,
            "",
            stored.basic.as_ref(),
            basic,
        )?;
    }
    for (category, stored_sec, cand_sec) in [
        (Category::Server, &stored.servers, &mut candidate.servers),
        (Category::Stream, &stored.streams, &mut candidate.streams),
        (
            Category::Location,
            &stored.locations,
            &mut candidate.locations,
        ),
        (
            Category::Upstream,
            &stored.upstreams,
            &mut candidate.upstreams,
        ),
        (Category::Plugin, &stored.plugins, &mut candidate.plugins),
        (
            Category::Certificate,
            &stored.certificates,
            &mut candidate.certificates,
        ),
        (Category::Storage, &stored.storages, &mut candidate.storages),
    ] {
        let Some(map) = cand_sec.as_mut() else {
            continue;
        };
        for (entry_name, entry_val) in map.iter_mut() {
            let st_entry = stored_sec.as_ref().and_then(|m| m.get(entry_name));
            unmask_and_verify_entry_secrets(
                &category, entry_name, st_entry, entry_val,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::mask_pingap_config;
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_unmask_verify_entry_secrets() {
        let stored: Value = toml::from_str(
            r#"
category = "jwt"
secret = "my-super-secret"
"#,
        )
        .unwrap();
        let masked_secret = mask_category_toml_value(
            Category::Plugin,
            &stored,
            &HashSet::new(),
        )["secret"]
            .as_str()
            .unwrap()
            .to_string();

        // Matching masked secret unmasks cleanly.
        let mut cand_ok: Value = toml::from_str(&format!(
            "category = \"jwt\"\nsecret = \"{masked_secret}\"\n"
        ))
        .unwrap();
        unmask_and_verify_entry_secrets(
            &Category::Plugin,
            "auth",
            Some(&stored),
            &mut cand_ok,
        )
        .unwrap();
        assert_eq!("my-super-secret", cand_ok["secret"].as_str().unwrap());

        // Unmatched crc32:<hex> in secret field fails naming entry & field.
        let mut cand_bad: Value =
            toml::from_str("category = \"jwt\"\nsecret = \"crc32:DEADBEEF\"\n")
                .unwrap();
        let err = unmask_and_verify_entry_secrets(
            &Category::Plugin,
            "auth",
            Some(&stored),
            &mut cand_bad,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("plugins.auth.secret"), "{err}");

        // Brand-new entry with pasted crc32:<hex> fails even without stored entry.
        let mut new_bad: Value = toml::from_str(
            "addrs = [\"127.0.0.1:80\"]\nhealth_check = \"http://user:crc32:1234ABCD@127.0.0.1:80/ping\"\n",
        )
        .unwrap();
        let err = unmask_and_verify_entry_secrets(
            &Category::Upstream,
            "api",
            None,
            &mut new_bad,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("upstreams.api.health_check"), "{err}");

        // Partial URL edit preserves unchanged masked userinfo while rejecting non-secret mock data is fine.
        let st_up: Value = toml::from_str(
            "addrs = [\"http://127.0.0.1:8500/svc?token=tok-1&dc=dc1 2\"]\n",
        )
        .unwrap();
        let tok_mask = masked("tok-1");
        let mut cand_up: Value = toml::from_str(&format!(
            "addrs = [\"http://127.0.0.1:8500/svc?token={tok_mask}&dc=dc2 5\"]\n"
        ))
        .unwrap();
        unmask_and_verify_entry_secrets(
            &Category::Upstream,
            "consul",
            Some(&st_up),
            &mut cand_up,
        )
        .unwrap();
        assert_eq!(
            "http://127.0.0.1:8500/svc?token=tok-1&dc=dc2 5",
            cand_up["addrs"][0].as_str().unwrap()
        );

        // Non-secret field (mock data) containing crc32:<hex> is accepted.
        let mut mock_ok: Value =
            toml::from_str("category = \"mock\"\ndata = \"crc32:DEADBEEF\"\n")
                .unwrap();
        unmask_and_verify_entry_secrets(
            &Category::Plugin,
            "m",
            None,
            &mut mock_ok,
        )
        .unwrap();

        // Literally stored crc32:<hex> secret remains valid.
        let literal_stored: Value =
            toml::from_str("category = \"jwt\"\nsecret = \"crc32:CAFEBABE\"\n")
                .unwrap();
        let mut literal_cand = literal_stored.clone();
        unmask_and_verify_entry_secrets(
            &Category::Plugin,
            "lit",
            Some(&literal_stored),
            &mut literal_cand,
        )
        .unwrap();
    }

    #[test]
    fn test_unmask_and_verify_document_storage_and_arrays() {
        let stored = crate::PingapTomlConfig::from_toml(
            r#"
[basic]
webhook = "https://hooks.slack.com/services/T0/B0/sec-path"
webhook_secret = "wh-sec"

[plugins.combined]
category = "combined_auth"
[[plugins.combined.authorizations]]
app_id = "app1"
secret = "s1"

[storages.frag]
category = "config"
value = "secret = \"inner-sec\"\nread_timeout = \"5s\"\n"
secret = "aes-key"
"#,
        )
        .unwrap();

        let masked_doc =
            mask_pingap_config(&stored.to_pingap_config(false).unwrap());
        let mut candidate =
            crate::PingapTomlConfig::from_pingap_config(&masked_doc).unwrap();
        unmask_and_verify_document_secrets(&stored, &mut candidate).unwrap();
        assert_eq!(
            "https://hooks.slack.com/services/T0/B0/sec-path",
            candidate.basic.as_ref().unwrap()["webhook"]
                .as_str()
                .unwrap()
        );
        assert_eq!(
            "s1",
            candidate.plugins.as_ref().unwrap()["combined"]["authorizations"]
                [0]["secret"]
                .as_str()
                .unwrap()
        );
        assert!(
            candidate.storages.as_ref().unwrap()["frag"]["value"]
                .as_str()
                .unwrap()
                .contains("inner-sec")
        );

        // Unmatched token inside embedded storage TOML fails naming storages.frag.value.secret
        let mut bad_doc = stored.clone();
        bad_doc.storages.as_mut().unwrap().insert(
            "frag".to_string(),
            toml::from_str(
                "category = \"config\"\nvalue = \"secret = \\\"crc32:BADBAD00\\\"\"\n",
            )
            .unwrap(),
        );
        let err = unmask_and_verify_document_secrets(&stored, &mut bad_doc)
            .unwrap_err()
            .to_string();
        assert!(err.contains("storages.frag.value.secret"), "{err}");
    }

    #[test]
    fn test_unmask_reordered_array_of_tables_by_app_id_and_name() {
        let stored_app_id: Value = toml::from_str(
            r#"
category = "combined_auth"
[[authorizations]]
app_id = "alpha"
secret = "secret-alpha"

[[authorizations]]
app_id = "beta"
secret = "secret-beta"
"#,
        )
        .unwrap();

        // Candidate reorders beta before alpha and inserts a new gamma entry.
        let mut cand_app_id: Value = toml::from_str(&format!(
            r#"
category = "combined_auth"
[[authorizations]]
app_id = "gamma"
secret = "secret-gamma"

[[authorizations]]
app_id = "beta"
secret = "{beta}"

[[authorizations]]
app_id = "alpha"
secret = "{alpha}"
"#,
            beta = masked("secret-beta"),
            alpha = masked("secret-alpha"),
        ))
        .unwrap();
        unmask_and_verify_entry_secrets(
            &Category::Plugin,
            "combined",
            Some(&stored_app_id),
            &mut cand_app_id,
        )
        .unwrap();
        let auths = cand_app_id["authorizations"].as_array().unwrap();
        assert_eq!("secret-gamma", auths[0]["secret"].as_str().unwrap());
        assert_eq!("secret-beta", auths[1]["secret"].as_str().unwrap());
        assert_eq!("secret-alpha", auths[2]["secret"].as_str().unwrap());

        // Matching by `name` when entries are reordered.
        let stored_by_name: Value = toml::from_str(
            r#"
category = "custom"
[[credentials]]
name = "first"
token = "tok-1"

[[credentials]]
name = "second"
token = "tok-2"
"#,
        )
        .unwrap();
        let mut cand_by_name: Value = toml::from_str(&format!(
            r#"
category = "custom"
[[credentials]]
name = "second"
token = "{t2}"

[[credentials]]
name = "first"
token = "{t1}"
"#,
            t2 = masked("tok-2"),
            t1 = masked("tok-1"),
        ))
        .unwrap();
        unmask_and_verify_entry_secrets(
            &Category::Plugin,
            "custom",
            Some(&stored_by_name),
            &mut cand_by_name,
        )
        .unwrap();
        let creds = cand_by_name["credentials"].as_array().unwrap();
        assert_eq!("tok-2", creds[0]["token"].as_str().unwrap());
        assert_eq!("tok-1", creds[1]["token"].as_str().unwrap());

        // Mismatched checksum on a reordered entry is rejected.
        let mut cand_bad: Value = toml::from_str(&format!(
            r#"
category = "combined_auth"
[[authorizations]]
app_id = "beta"
secret = "{wrong}"
"#,
            wrong = masked("secret-alpha"),
        ))
        .unwrap();
        let err = unmask_and_verify_entry_secrets(
            &Category::Plugin,
            "combined",
            Some(&stored_app_id),
            &mut cand_bad,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("plugins.combined.authorizations[0].secret"));
    }

    #[test]
    fn test_allow_header_unmask_and_forged_crc32_rejection() {
        let stored: Value = toml::from_str(
            r#"
category = "maintenance"
allow_header = "X-Maintenance-Pass: real-secret"
"#,
        )
        .unwrap();

        // Legitimate masked token restores original value.
        let mut cand_ok: Value = toml::from_str(&format!(
            "category = \"maintenance\"\nallow_header = \"X-Maintenance-Pass:{}\"\n",
            masked("real-secret")
        ))
        .unwrap();
        unmask_and_verify_entry_secrets(
            &Category::Plugin,
            "maint",
            Some(&stored),
            &mut cand_ok,
        )
        .unwrap();
        assert_eq!(
            "X-Maintenance-Pass: real-secret",
            cand_ok["allow_header"].as_str().unwrap()
        );

        // Forged crc32 tokens (with matching header name, wrong header name, or
        // embedded token in the header value) fail.
        for forged in [
            "X-Maintenance-Pass: crc32:DEADBEEF".to_string(),
            format!("X-Wrong-Header: {}", masked("real-secret")),
            "X-Maintenance-Pass: prefix-crc32:DEADBEEF".to_string(),
        ] {
            let mut cand_bad: Value = toml::from_str(&format!(
                "category = \"maintenance\"\nallow_header = \"{forged}\"\n"
            ))
            .unwrap();
            let err = unmask_and_verify_entry_secrets(
                &Category::Plugin,
                "maint",
                Some(&stored),
                &mut cand_bad,
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("plugins.maint.allow_header"),
                "{forged}: {err}"
            );
        }

        // Creating a new entry with a forged crc32 token (no stored entry) also fails.
        let mut cand_new: Value = toml::from_str(
            "category = \"maintenance\"\nallow_header = \"X-Maintenance-Pass: crc32:DEADBEEF\"\n",
        )
        .unwrap();
        let err_new = unmask_and_verify_entry_secrets(
            &Category::Plugin,
            "maint",
            None,
            &mut cand_new,
        )
        .unwrap_err()
        .to_string();
        assert!(err_new.contains("plugins.maint.allow_header"), "{err_new}");
    }

    #[test]
    fn test_url_segment_is_unmatched_with_weight_suffix() {
        assert_eq!(
            true,
            url_segment_is_unmatched(
                "addrs",
                "http://127.0.0.1:8500/svc?token=crc32:DEAD1234&dc=dc1 3",
                None,
            )
        );
        assert_eq!(
            false,
            url_segment_is_unmatched(
                "addrs",
                "http://127.0.0.1:8500/svc?token=crc32:DEAD1234&dc=dc1 3",
                Some("http://127.0.0.1:8500/svc?token=crc32:DEAD1234&dc=dc1 5"),
            )
        );
        assert_eq!(
            true,
            url_segment_is_unmatched(
                "webhook",
                "https://hooks.slack.com/crc32:DEAD1234 2",
                None,
            )
        );
        assert_eq!(
            true,
            url_segment_is_unmatched(
                "addrs",
                "http://crc32:DEAD1234@127.0.0.1:8500/svc 4",
                None,
            )
        );

        // End-to-end entry verification rejects unmatched crc32 with weight suffix.
        let stored_up: Value = toml::from_str(
            "addrs = [\"http://127.0.0.1:8500/svc?token=real-tok&dc=dc1 3\"]\n",
        )
        .unwrap();
        let mut forged_up: Value = toml::from_str(
            "addrs = [\"http://127.0.0.1:8500/svc?token=crc32:BAD0BEEF&dc=dc1 3\"]\n",
        )
        .unwrap();
        let err = unmask_and_verify_entry_secrets(
            &Category::Upstream,
            "consul",
            Some(&stored_up),
            &mut forged_up,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("upstreams.consul.addrs[0]"), "{err}");
    }
}
