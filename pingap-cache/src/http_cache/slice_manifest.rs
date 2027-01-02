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

use super::BinaryMeta;
use crate::purge::CachePurgeEntry;
use crate::{Error, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use pingap_core::{CacheResourceKeyspace, SliceSlot};
use pingora::cache::CacheMeta;
use pingora::cache::key::CacheHashKey;
use std::time::{Duration, SystemTime};

const SLICE_MANIFEST_MAGIC: &[u8; 5] = b"PSLM\x01";
const SLICE_MANIFEST_MAGIC_V2: &[u8; 5] = b"PSLM\x02";
const SLICE_MANIFEST_MAX_GROUPS: usize = 4;
const SLICE_MANIFEST_MAX_INDICES: usize = 65_536;
const SLICE_MANIFEST_MAX_BASE_REST: usize = 64 * 1024;
pub(super) const SLICE_MANIFEST_META_HEADER: &str = "x-pingap-slice-manifest";
pub(super) const MANIFEST_LOCK_SHARDS: usize = 32;

pub(super) fn merge_unique_tags(
    mut existing: Vec<String>,
    incoming: Vec<String>,
) -> (Vec<String>, bool) {
    let mut changed = false;
    for tag in incoming {
        if !existing.iter().any(|t| t == &tag) {
            existing.push(tag);
            changed = true;
        }
    }
    (existing, changed)
}

pub(super) fn build_slice_manifest_meta(tags: &[String]) -> Result<BinaryMeta> {
    let mut resp =
        pingora::http::ResponseHeader::build(200, None).map_err(|e| {
            Error::Invalid {
                message: e.to_string(),
            }
        })?;
    let joined = tags.join(",");
    resp.insert_header("cache-tag", &joined)
        .map_err(|e| Error::Invalid {
            message: e.to_string(),
        })?;
    resp.insert_header(SLICE_MANIFEST_META_HEADER, "1")
        .map_err(|e| Error::Invalid {
            message: e.to_string(),
        })?;
    let now = SystemTime::now();
    let meta = CacheMeta::new(
        now + Duration::from_secs(365 * 24 * 3600),
        now,
        0,
        0,
        resp,
    );
    let (m0, m1) = meta.serialize().map_err(|e| Error::Invalid {
        message: format!("serialize slice manifest meta failed: {e}"),
    })?;
    Ok((Bytes::from(m0), Bytes::from(m1)))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct SliceManifestGroup {
    pub(super) slice_size: u64,
    pub(super) indices: Vec<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct SliceManifest {
    pub(super) base_rest: Option<String>,
    pub(super) groups: Vec<SliceManifestGroup>,
}

fn decode_manifest_groups(
    data: &mut Bytes,
    group_count: usize,
) -> Option<Vec<SliceManifestGroup>> {
    let mut groups = Vec::with_capacity(group_count);
    for _ in 0..group_count {
        if data.remaining() < 12 {
            return None;
        }
        let slice_size = data.get_u64();
        let count = data.get_u32() as usize;
        if slice_size == 0
            || count > SLICE_MANIFEST_MAX_INDICES
            || data.remaining() < count.saturating_mul(4)
        {
            return None;
        }
        let mut indices = Vec::with_capacity(count);
        for _ in 0..count {
            indices.push(data.get_u32());
        }
        groups.push(SliceManifestGroup {
            slice_size,
            indices,
        });
    }
    if data.has_remaining() {
        return None;
    }
    Some(groups)
}

impl SliceManifest {
    pub(super) fn encode(&self) -> Bytes {
        let group_count =
            self.groups.len().min(SLICE_MANIFEST_MAX_GROUPS) as u8;
        let base_bytes = self
            .base_rest
            .as_deref()
            .filter(|s| {
                !s.is_empty() && s.len() <= SLICE_MANIFEST_MAX_BASE_REST
            })
            .map(str::as_bytes);
        let base_extra = base_bytes.map_or(0, |b| 4 + b.len());
        let indices_total: usize = self
            .groups
            .iter()
            .take(usize::from(group_count))
            .map(|g| g.indices.len().min(SLICE_MANIFEST_MAX_INDICES) * 4 + 12)
            .sum();
        let mut buf = BytesMut::with_capacity(6 + base_extra + indices_total);
        if let Some(bytes) = base_bytes {
            buf.put_slice(SLICE_MANIFEST_MAGIC_V2);
            buf.put_u32(bytes.len() as u32);
            buf.put_slice(bytes);
        } else {
            buf.put_slice(SLICE_MANIFEST_MAGIC);
        }
        buf.put_u8(group_count);
        for group in self.groups.iter().take(usize::from(group_count)) {
            let count = group.indices.len().min(SLICE_MANIFEST_MAX_INDICES);
            buf.put_u64(group.slice_size);
            buf.put_u32(count as u32);
            for &idx in group.indices.iter().take(count) {
                buf.put_u32(idx);
            }
        }
        buf.freeze()
    }

    pub(super) fn decode(mut data: Bytes) -> Option<Self> {
        if data.len() < 6 {
            return None;
        }
        let base_rest = match &data[..5] {
            magic if magic == SLICE_MANIFEST_MAGIC => {
                data.advance(5);
                None
            },
            magic if magic == SLICE_MANIFEST_MAGIC_V2 => {
                data.advance(5);
                if data.remaining() < 5 {
                    return None;
                }
                let base_len = data.get_u32() as usize;
                if base_len == 0
                    || base_len > SLICE_MANIFEST_MAX_BASE_REST
                    || data.remaining() < base_len + 1
                {
                    return None;
                }
                let raw = data.split_to(base_len);
                let text = std::str::from_utf8(&raw).ok()?.to_string();
                Some(text)
            },
            _ => return None,
        };
        let group_count = usize::from(data.get_u8());
        if group_count > SLICE_MANIFEST_MAX_GROUPS {
            return None;
        }
        let groups = decode_manifest_groups(&mut data, group_count)?;
        Some(Self { base_rest, groups })
    }

    pub(super) fn set_base_rest(&mut self, base_rest: &str) -> bool {
        if base_rest.is_empty()
            || base_rest.len() > SLICE_MANIFEST_MAX_BASE_REST
        {
            return false;
        }
        if self.base_rest.as_deref() == Some(base_rest) {
            return false;
        }
        self.base_rest = Some(base_rest.to_string());
        true
    }

    pub(super) fn into_candidates(
        self,
        namespace: &str,
        base_rest: &str,
        candidates: &mut Vec<CachePurgeEntry>,
    ) {
        for group in self.groups {
            for idx in group.indices {
                if let Some(slot) =
                    SliceSlot::aligned_segment(group.slice_size, idx)
                {
                    let key = CacheResourceKeyspace::slice_key_from_base_rest(
                        namespace, base_rest, slot,
                    );
                    candidates.push(CachePurgeEntry {
                        key: key.combined(),
                        namespace: namespace.to_string(),
                    });
                }
            }
        }
    }

    pub(super) fn insert(&mut self, slice_size: u64, slice_index: u32) -> bool {
        if slice_size == 0 {
            return false;
        }
        if let Some(group) =
            self.groups.iter_mut().find(|g| g.slice_size == slice_size)
        {
            return match group.indices.binary_search(&slice_index) {
                Ok(_) => false,
                Err(pos) => {
                    if group.indices.len() >= SLICE_MANIFEST_MAX_INDICES {
                        group.indices.remove(0);
                        let adjusted = group
                            .indices
                            .binary_search(&slice_index)
                            .unwrap_or_else(|p| p);
                        group.indices.insert(adjusted, slice_index);
                    } else {
                        group.indices.insert(pos, slice_index);
                    }
                    true
                },
            };
        }
        if self.groups.len() >= SLICE_MANIFEST_MAX_GROUPS {
            self.groups.remove(0);
        }
        self.groups.push(SliceManifestGroup {
            slice_size,
            indices: vec![slice_index],
        });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_slice_helpers_and_manifest_roundtrip() {
        let mut manifest = SliceManifest::default();
        assert!(manifest.insert(1024, 2));
        assert!(manifest.insert(1024, 0));
        assert!(!manifest.insert(1024, 0));
        assert!(manifest.insert(512, 1));
        let encoded = manifest.encode();
        let decoded = SliceManifest::decode(encoded).unwrap();
        assert_eq!(manifest, decoded);
        assert_eq!(vec![0, 2], decoded.groups[0].indices);
        assert!(SliceManifest::decode(Bytes::from_static(b"bad")).is_none());

        let mut v2 = SliceManifest {
            base_rest: Some("GET:a.com/file.bin".to_string()),
            ..Default::default()
        };
        assert!(v2.insert(512, 3));
        let v2_decoded = SliceManifest::decode(v2.encode()).unwrap();
        assert_eq!(v2, v2_decoded);
    }

    #[test]
    fn test_slice_manifest_fifo_eviction_and_decode_validation() {
        // 1. Inserting more than SLICE_MANIFEST_MAX_GROUPS (4) evicts the
        //    oldest group in FIFO order, while updating an existing group
        //    preserves all groups.
        let mut manifest = SliceManifest {
            base_rest: Some("GET:cdn.example/video.mp4".to_string()),
            ..Default::default()
        };
        for size in [100u64, 200, 300, 400] {
            assert_eq!(true, manifest.insert(size, 0));
        }
        assert_eq!(SLICE_MANIFEST_MAX_GROUPS, manifest.groups.len());

        // Adding another slice index to an existing group does not evict.
        assert_eq!(true, manifest.insert(200, 5));
        assert_eq!(
            vec![100, 200, 300, 400],
            manifest
                .groups
                .iter()
                .map(|g| g.slice_size)
                .collect::<Vec<_>>()
        );

        // Inserting a 5th group evicts the first (100).
        assert_eq!(true, manifest.insert(500, 1));
        assert_eq!(
            vec![200, 300, 400, 500],
            manifest
                .groups
                .iter()
                .map(|g| g.slice_size)
                .collect::<Vec<_>>()
        );

        // Inserting a 6th group evicts the next oldest (200).
        assert_eq!(true, manifest.insert(600, 2));
        assert_eq!(
            vec![300, 400, 500, 600],
            manifest
                .groups
                .iter()
                .map(|g| g.slice_size)
                .collect::<Vec<_>>()
        );

        let roundtrip = SliceManifest::decode(manifest.encode()).unwrap();
        assert_eq!(manifest, roundtrip);

        // 2. Truncation at every byte offset of valid V1 and V2 manifests
        //    must be rejected.
        let mut v1 = SliceManifest::default();
        assert_eq!(true, v1.insert(512, 0));
        assert_eq!(true, v1.insert(1024, 3));
        let v1_bytes = v1.encode();
        for len in 0..v1_bytes.len() {
            assert_eq!(
                None,
                SliceManifest::decode(v1_bytes.slice(0..len)),
                "v1 truncated at {len} must fail"
            );
        }

        let v2_bytes = manifest.encode();
        for len in 0..v2_bytes.len() {
            assert_eq!(
                None,
                SliceManifest::decode(v2_bytes.slice(0..len)),
                "v2 truncated at {len} must fail"
            );
        }

        // 3. Trailing extra bytes after valid V1 and V2 payloads are rejected.
        let mut v1_trailing = BytesMut::from(v1_bytes.as_ref());
        v1_trailing.put_u8(0);
        assert_eq!(None, SliceManifest::decode(v1_trailing.freeze()));

        let mut v2_trailing = BytesMut::from(v2_bytes.as_ref());
        v2_trailing.extend_from_slice(b"extra");
        assert_eq!(None, SliceManifest::decode(v2_trailing.freeze()));

        // 4. Malformed headers, invalid counts, and invalid fields are rejected.
        assert_eq!(
            None,
            SliceManifest::decode(Bytes::from_static(b"BAD!\x01\x00"))
        );
        assert_eq!(
            None,
            SliceManifest::decode(Bytes::from_static(b"PSLM\x03\x00"))
        );
        // Group count exceeds SLICE_MANIFEST_MAX_GROUPS.
        let mut too_many_groups =
            BytesMut::from(SLICE_MANIFEST_MAGIC.as_slice());
        too_many_groups.put_u8((SLICE_MANIFEST_MAX_GROUPS + 1) as u8);
        assert_eq!(None, SliceManifest::decode(too_many_groups.freeze()));

        // V2 with zero base_len, oversized base_len, and invalid UTF-8.
        let mut v2_zero_base =
            BytesMut::from(SLICE_MANIFEST_MAGIC_V2.as_slice());
        v2_zero_base.put_u32(0);
        v2_zero_base.put_u8(0);
        assert_eq!(None, SliceManifest::decode(v2_zero_base.freeze()));

        let mut v2_bad_utf8 =
            BytesMut::from(SLICE_MANIFEST_MAGIC_V2.as_slice());
        v2_bad_utf8.put_u32(2);
        v2_bad_utf8.put_slice(&[0xff, 0xfe]);
        v2_bad_utf8.put_u8(0);
        assert_eq!(None, SliceManifest::decode(v2_bad_utf8.freeze()));

        // Group with slice_size == 0.
        let mut zero_slice = BytesMut::from(SLICE_MANIFEST_MAGIC.as_slice());
        zero_slice.put_u8(1);
        zero_slice.put_u64(0);
        zero_slice.put_u32(1);
        zero_slice.put_u32(0);
        assert_eq!(None, SliceManifest::decode(zero_slice.freeze()));

        // Group with index count > SLICE_MANIFEST_MAX_INDICES.
        let mut too_many_idx = BytesMut::from(SLICE_MANIFEST_MAGIC.as_slice());
        too_many_idx.put_u8(1);
        too_many_idx.put_u64(1024);
        too_many_idx.put_u32((SLICE_MANIFEST_MAX_INDICES + 1) as u32);
        assert_eq!(None, SliceManifest::decode(too_many_idx.freeze()));
    }
}
