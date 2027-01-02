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

use crate::ctx::{CacheKeyVariant, Ctx};
use ahash::AHashSet;
use serde::{Deserialize, Serialize};

/// Hard ceiling on expanded variant prefix combinations per resource (`1024`).
pub const MAX_CACHE_VARIANT_COMBINATIONS: usize = 1024;

/// Built-in content codings added to cache keys by upstream-mode `compression`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum CacheCoding {
    /// Zstandard (`"zstd"`).
    Zstd,
    /// Brotli (`"br"`).
    Br,
    /// Gzip (`"gzip"`).
    Gzip,
}

impl CacheCoding {
    /// All built-in codings in canonical priority order (`[Zstd, Br, Gzip]`).
    pub const ALL: [Self; 3] = [Self::Zstd, Self::Br, Self::Gzip];

    /// Collects enabled codings (`level > 0`) in canonical priority order.
    #[must_use]
    pub fn from_levels(
        zstd_level: u32,
        br_level: u32,
        gzip_level: u32,
    ) -> Vec<Self> {
        let mut codings = Vec::with_capacity(3);
        if zstd_level > 0 {
            codings.push(Self::Zstd);
        }
        if br_level > 0 {
            codings.push(Self::Br);
        }
        if gzip_level > 0 {
            codings.push(Self::Gzip);
        }
        codings
    }

    /// Returns the wire token placed in cache-key prefix lists.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Br => "br",
            Self::Gzip => "gzip",
        }
    }
}

/// Built-in output media formats added to cache keys by `image_optim`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum CacheImageFormat {
    /// `"image/avif"`.
    Avif,
    /// `"image/jpeg"`.
    Jpeg,
    /// `"image/png"`.
    Png,
    /// `"image/webp"`.
    Webp,
}

impl CacheImageFormat {
    /// All built-in output image formats in canonical sorted MIME order.
    pub const ALL: [Self; 4] = [Self::Avif, Self::Jpeg, Self::Png, Self::Webp];

    /// Parses `"avif" | "jpeg" | "png" | "webp"` (with or without `"image/"`).
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        let trimmed = token.trim();
        let name = trimmed.strip_prefix("image/").unwrap_or(trimmed);
        match name.to_ascii_lowercase().as_str() {
            "avif" => Some(Self::Avif),
            "jpeg" => Some(Self::Jpeg),
            "png" => Some(Self::Png),
            "webp" => Some(Self::Webp),
            _ => None,
        }
    }

    /// Parses, sorts in MIME order, and deduplicates format tokens.
    #[must_use]
    pub fn parse_list<'a>(
        tokens: impl IntoIterator<Item = &'a str>,
    ) -> Vec<Self> {
        let mut parsed: Vec<Self> =
            tokens.into_iter().filter_map(Self::parse).collect();
        parsed.sort();
        parsed.dedup();
        parsed
    }

    /// Returns the MIME wire token placed in cache-key prefix lists.
    #[must_use]
    pub const fn mime_str(self) -> &'static str {
        match self {
            Self::Avif => "image/avif",
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::Webp => "image/webp",
        }
    }
}

/// One content-negotiation variant dimension in a cache key prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "axis", content = "values", rename_all = "snake_case")]
pub enum VariantAxis {
    /// Identity `[]` plus `[coding.as_str()]` for each enabled coding.
    Coding(Vec<CacheCoding>),
    /// Sorted power-set selections (`[]` first) over enabled image formats.
    ImageFormats(Vec<CacheImageFormat>),
    /// Arbitrary plugin-provided alternative component vectors.
    Custom(Vec<Vec<String>>),
}

impl VariantAxis {
    /// Expands this axis into its ordered list of prefix component vectors
    /// (`[]` first for built-in axes).
    #[must_use]
    pub fn expand(&self) -> Vec<Vec<String>> {
        match self {
            Self::Coding(codings) => {
                let mut out = Vec::with_capacity(codings.len() + 1);
                out.push(Vec::new());
                for coding in codings {
                    out.push(vec![coding.as_str().to_string()]);
                }
                out
            },
            Self::ImageFormats(formats) => expand_image_format_subsets(formats),
            Self::Custom(alts) if alts.is_empty() => vec![Vec::new()],
            Self::Custom(alts) => alts.clone(),
        }
    }
}

fn expand_image_format_subsets(
    formats: &[CacheImageFormat],
) -> Vec<Vec<String>> {
    let mut sorted = formats.to_vec();
    sorted.sort();
    sorted.dedup();
    let total = 1usize << sorted.len();
    let mut out = Vec::with_capacity(total);
    for mask in 0..total {
        let mut selection = Vec::new();
        for (idx, fmt) in sorted.iter().enumerate() {
            if mask & (1 << idx) != 0 {
                selection.push(fmt.mime_str().to_string());
            }
        }
        out.push(selection);
    }
    out
}

/// One element inside an ordered variant prefix pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum PrefixSegmentSpec {
    /// Static custom component included in every representation and slice key.
    Fixed(String),
    /// Negotiated axis expanded into alternative representation keys.
    Axis(VariantAxis),
}

/// Declarative variant-expansion specification for resource lookup and purge.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "pipelines", rename_all = "snake_case")]
pub enum VariantSpec {
    /// Full builtin matrix across `CacheCoding::ALL` and sorted subsets of
    /// `CacheImageFormat::ALL` in both plugin execution orders (109 prefixes).
    #[default]
    BuiltinMatrix,
    /// Explicit ordered pipelines (`Fixed` + `Axis`) derived from a live
    /// [`Ctx`] or known location configuration(s).
    Pipelines(Vec<Vec<PrefixSegmentSpec>>),
}

fn append_ctx_fixed_segments(
    pipeline: &mut Vec<PrefixSegmentSpec>,
    fixed: &[String],
) {
    for item in fixed {
        pipeline.push(PrefixSegmentSpec::Fixed(item.clone()));
    }
}

fn pipeline_combination_count(pipeline: &[PrefixSegmentSpec]) -> Option<usize> {
    pipeline.iter().try_fold(1usize, |count, seg| match seg {
        PrefixSegmentSpec::Fixed(_) => Some(count),
        PrefixSegmentSpec::Axis(axis) => {
            let len = match axis {
                VariantAxis::Coding(c) => c.len() + 1,
                VariantAxis::ImageFormats(f) => {
                    1usize.checked_shl(f.len().min(30) as u32)?
                },
                VariantAxis::Custom(a) => a.len().max(1),
            };
            count.checked_mul(len)
        },
    })
}

fn expand_single_pipeline(pipeline: &[PrefixSegmentSpec]) -> Vec<Vec<String>> {
    let mut lists = vec![Vec::new()];
    for seg in pipeline {
        match seg {
            PrefixSegmentSpec::Fixed(key) => {
                for list in &mut lists {
                    list.push(key.clone());
                }
            },
            PrefixSegmentSpec::Axis(axis) => {
                let choices = axis.expand();
                let mut next = Vec::with_capacity(lists.len() * choices.len());
                for list in lists {
                    for choice in &choices {
                        let mut extended = list.clone();
                        extended.extend_from_slice(choice);
                        next.push(extended);
                    }
                }
                lists = next;
            },
        }
    }
    lists
}

impl VariantSpec {
    /// Builds a single-pipeline [`VariantSpec`] from ordered segments.
    #[must_use]
    pub fn pipeline(segments: Vec<PrefixSegmentSpec>) -> Self {
        Self::Pipelines(vec![segments])
    }

    /// Builds a [`VariantSpec`] covering the plain identity slot (`[]`) only.
    #[must_use]
    pub fn plain_only() -> Self {
        Self::Pipelines(vec![Vec::new()])
    }

    /// Captures the exact [`VariantSpec`] recorded on a live [`Ctx`], falling
    /// back to the active request's `keys` list when total combinations exceed
    /// [`MAX_CACHE_VARIANT_COMBINATIONS`].
    #[must_use]
    pub fn from_ctx(ctx: &Ctx) -> Self {
        let Some(cache_info) = ctx.cache.as_deref() else {
            return Self::plain_only();
        };
        let keys = cache_info.keys.as_deref().unwrap_or_default();
        let variants = cache_info.key_variants.as_deref().unwrap_or_default();
        let mut pipeline = Vec::new();
        let mut cursor = 0;
        for CacheKeyVariant {
            at,
            len,
            alternatives,
        } in variants
        {
            if let Some(fixed) = keys.get(cursor..*at) {
                append_ctx_fixed_segments(&mut pipeline, fixed);
            }
            pipeline.push(PrefixSegmentSpec::Axis(VariantAxis::Custom(
                (**alternatives).clone(),
            )));
            cursor = at.saturating_add(*len).min(keys.len());
        }
        if let Some(tail) = keys.get(cursor..) {
            append_ctx_fixed_segments(&mut pipeline, tail);
        }
        if pipeline_combination_count(&pipeline)
            .is_none_or(|n| n > MAX_CACHE_VARIANT_COMBINATIONS)
        {
            tracing::warn!(
                target: "pingap::core",
                variants = variants.len(),
                "too many cache key alternatives, only the key of this request is used"
            );
            let mut active = Vec::with_capacity(keys.len());
            append_ctx_fixed_segments(&mut active, keys);
            return Self::pipeline(active);
        }
        Self::pipeline(pipeline)
    }

    /// Expands all deduplicated prefix vectors described by this spec (preserving
    /// order and capping at [`MAX_CACHE_VARIANT_COMBINATIONS`]).
    #[must_use]
    pub fn expand_prefixes(&self) -> Vec<Vec<String>> {
        let coding_all = VariantAxis::Coding(CacheCoding::ALL.to_vec());
        let image_all =
            VariantAxis::ImageFormats(CacheImageFormat::ALL.to_vec());
        let builtin_pipelines;
        let pipelines: &[Vec<PrefixSegmentSpec>] = match self {
            Self::BuiltinMatrix => {
                builtin_pipelines = [
                    vec![
                        PrefixSegmentSpec::Axis(coding_all.clone()),
                        PrefixSegmentSpec::Axis(image_all.clone()),
                    ],
                    vec![
                        PrefixSegmentSpec::Axis(image_all),
                        PrefixSegmentSpec::Axis(coding_all),
                    ],
                ];
                &builtin_pipelines
            },
            Self::Pipelines(list) if list.is_empty() => {
                return vec![Vec::new()];
            },
            Self::Pipelines(list) => list,
        };
        let mut seen = AHashSet::new();
        let mut out = Vec::new();
        for pipeline in pipelines {
            if pipeline_combination_count(pipeline)
                .is_none_or(|n| n > MAX_CACHE_VARIANT_COMBINATIONS)
            {
                continue;
            }
            for item in expand_single_pipeline(pipeline) {
                if out.len() >= MAX_CACHE_VARIANT_COMBINATIONS {
                    return out;
                }
                if seen.insert(item.clone()) {
                    out.push(item);
                }
            }
        }
        if out.is_empty() {
            out.push(Vec::new());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use std::sync::Arc;

    #[test]
    fn test_variant_spec_builtin_matrix_includes_png_and_jpeg() {
        let matrix = VariantSpec::BuiltinMatrix.expand_prefixes();
        // 16 image subsets x 4 codings in both orders deduplicated = 109.
        assert_eq!(109, matrix.len());
        assert!(matrix[0].is_empty());
        assert!(matrix.contains(&vec!["image/png".to_string()]));
        assert!(matrix.contains(&vec!["image/jpeg".to_string()]));
        assert!(matrix.contains(&vec![
            "br".to_string(),
            "image/jpeg".to_string(),
            "image/png".to_string(),
        ]));
        assert!(
            matrix.contains(&vec!["image/png".to_string(), "zstd".to_string()])
        );

        let mut unique = AHashSet::new();
        for item in &matrix {
            assert!(unique.insert(item.clone()), "duplicate {item:?}");
        }
    }

    #[test]
    fn test_cache_coding_from_levels_ordering_and_combinations() {
        assert_eq!(
            Vec::<CacheCoding>::new(),
            CacheCoding::from_levels(0, 0, 0)
        );
        assert_eq!(vec![CacheCoding::Zstd], CacheCoding::from_levels(3, 0, 0));
        assert_eq!(vec![CacheCoding::Br], CacheCoding::from_levels(0, 4, 0));
        assert_eq!(vec![CacheCoding::Gzip], CacheCoding::from_levels(0, 0, 6));
        assert_eq!(
            vec![CacheCoding::Zstd, CacheCoding::Br],
            CacheCoding::from_levels(1, 1, 0)
        );
        assert_eq!(
            vec![CacheCoding::Zstd, CacheCoding::Gzip],
            CacheCoding::from_levels(1, 0, 1)
        );
        assert_eq!(
            vec![CacheCoding::Br, CacheCoding::Gzip],
            CacheCoding::from_levels(0, 5, 9)
        );
        let all = CacheCoding::from_levels(3, 4, 6);
        assert_eq!(CacheCoding::ALL.to_vec(), all);
        assert_eq!(
            vec!["zstd", "br", "gzip"],
            all.iter().map(|c| c.as_str()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_cache_image_format_parse_list_dedup_and_rejects_unknown() {
        assert_eq!(
            Vec::<CacheImageFormat>::new(),
            CacheImageFormat::parse_list(["", "gif", "image/svg+xml", "bmp"])
        );
        let parsed = CacheImageFormat::parse_list([
            "WEBP",
            "image/png",
            "unknown",
            " jpeg ",
            "image/AVIF",
            "png",
            "image/webp",
            "image/",
            "IMAGE/AVIF",
        ]);
        assert_eq!(CacheImageFormat::ALL.to_vec(), parsed);
        assert_eq!(
            vec!["image/avif", "image/jpeg", "image/png", "image/webp"],
            parsed.iter().map(|f| f.mime_str()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_variant_spec_from_ctx_and_expand_prefixes_overflow_and_dedup() {
        let alts = |items: &[&str]| {
            items
                .iter()
                .map(|s| vec![s.to_string()])
                .collect::<Vec<_>>()
        };

        // 1. Exact boundary 32 * 32 = 1024 expands all 1,024 combinations.
        let alts_32: Vec<Vec<String>> =
            (0..32).map(|i| vec![format!("a{i}")]).collect();
        let alts_32_b: Vec<Vec<String>> =
            (0..32).map(|i| vec![format!("b{i}")]).collect();
        let mut ctx_boundary = Ctx::default();
        ctx_boundary.push_cache_key("fixed".to_string());
        ctx_boundary
            .push_cache_key_variant(vec!["a0".to_string()], Arc::new(alts_32));
        ctx_boundary.push_cache_key_variant(
            vec!["b0".to_string()],
            Arc::new(alts_32_b),
        );
        let boundary_expanded =
            VariantSpec::from_ctx(&ctx_boundary).expand_prefixes();
        assert_eq!(MAX_CACHE_VARIANT_COMBINATIONS, boundary_expanded.len());
        assert_eq!(
            vec!["fixed".to_string(), "a0".to_string(), "b0".to_string()],
            boundary_expanded[0]
        );

        // 2. Overflow > 1,024 (33 * 32 = 1,056) falls back to the active request's keys.
        let alts_33: Vec<Vec<String>> =
            (0..33).map(|i| vec![format!("x{i}")]).collect();
        let alts_32_c: Vec<Vec<String>> =
            (0..32).map(|i| vec![format!("y{i}")]).collect();
        let mut ctx_overflow = Ctx::default();
        ctx_overflow.push_cache_key("hdr".to_string());
        ctx_overflow
            .push_cache_key_variant(vec!["x7".to_string()], Arc::new(alts_33));
        ctx_overflow.push_cache_key_variant(
            vec!["y2".to_string()],
            Arc::new(alts_32_c),
        );
        ctx_overflow.push_cache_key("tail".to_string());
        assert_eq!(
            vec![vec![
                "hdr".to_string(),
                "x7".to_string(),
                "y2".to_string(),
                "tail".to_string(),
            ]],
            VariantSpec::from_ctx(&ctx_overflow).expand_prefixes()
        );

        // 3. Multi-pipeline deduplication preserves unique cross-orderings and
        //    drops duplicate combinations while skipping overflowing pipelines.
        let p_coding_then_img = vec![
            PrefixSegmentSpec::Axis(VariantAxis::Coding(vec![
                CacheCoding::Gzip,
            ])),
            PrefixSegmentSpec::Axis(VariantAxis::ImageFormats(vec![
                CacheImageFormat::Webp,
            ])),
        ];
        let p_img_then_coding = vec![
            PrefixSegmentSpec::Axis(VariantAxis::ImageFormats(vec![
                CacheImageFormat::Webp,
            ])),
            PrefixSegmentSpec::Axis(VariantAxis::Coding(vec![
                CacheCoding::Gzip,
            ])),
        ];
        let p_overflow = vec![PrefixSegmentSpec::Axis(VariantAxis::Custom(
            (0..=MAX_CACHE_VARIANT_COMBINATIONS)
                .map(|i| vec![format!("over{i}")])
                .collect(),
        ))];
        let spec = VariantSpec::Pipelines(vec![
            p_overflow.clone(),
            p_coding_then_img,
            p_img_then_coding,
        ]);
        let expanded = spec.expand_prefixes();
        // Only 5 unique combinations: [], ["image/webp"], ["gzip"],
        // ["gzip", "image/webp"], ["image/webp", "gzip"].
        assert_eq!(
            vec![
                Vec::<String>::new(),
                vec!["image/webp".to_string()],
                vec!["gzip".to_string()],
                vec!["gzip".to_string(), "image/webp".to_string()],
                vec!["image/webp".to_string(), "gzip".to_string()],
            ],
            expanded
        );

        // If every pipeline overflows, expand_prefixes falls back to `[[]]`.
        assert_eq!(
            vec![Vec::<String>::new()],
            VariantSpec::Pipelines(vec![p_overflow]).expand_prefixes()
        );
        // Empty Pipelines list also yields `[[]]`.
        assert_eq!(
            vec![Vec::<String>::new()],
            VariantSpec::Pipelines(Vec::new()).expand_prefixes()
        );

        // Combined across multiple valid pipelines stops cleanly at 1,024.
        let p_cap_a = vec![PrefixSegmentSpec::Axis(VariantAxis::Custom(
            (0..600).map(|i| vec![format!("pa{i}")]).collect(),
        ))];
        let p_cap_b = vec![PrefixSegmentSpec::Axis(VariantAxis::Custom(
            (0..600).map(|i| vec![format!("pb{i}")]).collect(),
        ))];
        let capped =
            VariantSpec::Pipelines(vec![p_cap_a, p_cap_b]).expand_prefixes();
        assert_eq!(MAX_CACHE_VARIANT_COMBINATIONS, capped.len());
        let _ = alts(&["a"]);
    }
}
