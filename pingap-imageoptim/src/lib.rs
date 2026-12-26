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

use crate::optimizer::{
    ImageError, decode_image, inspect_image, optimize_avif, optimize_jpeg,
    optimize_png, optimize_webp,
};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use pingap_config::PluginConf;
use pingap_core::HTTP_HEADER_TRANSFER_CHUNKED;
use pingap_core::{
    Ctx, Plugin, PluginStep, RequestPluginResult, ResponsePluginResult,
};
use pingap_core::{ModifyResponseBody, ResponseBodyPluginResult};
use pingap_plugin::{
    Error, get_hash_key, get_int_conf, get_plugin_factory, get_str_conf,
};
use pingora::cache::NoCacheReason;
use pingora::http::ResponseHeader;
use pingora::proxy::Session;
use std::borrow::Cow;
use std::collections::HashSet;
use std::convert::TryFrom;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use tracing::{debug, warn};

mod optimizer;
mod quantize;

const PLUGIN_ID: &str = "_image_optimize_";

/// The largest original that is converted, in bytes. A larger one is
/// passed on as it is.
const MAX_IMAGE_SIZE: usize = 20 * 1024 * 1024;
/// Cap initial response buffer pre-allocation from `Content-Length` so headers
/// alone cannot reserve up to `MAX_IMAGE_SIZE` before body bytes arrive.
const INITIAL_BUFFER_CAP: usize = 64 * 1024;
/// Process-wide ceiling on concurrently decoded/encoding image pixels across
/// all `ImageOptim` instances and `OPTIM_POOL` workers (~4 concurrent 8K frames).
const MAX_GLOBAL_INFLIGHT_PIXELS: usize = 160_000_000;

static GLOBAL_INFLIGHT_PIXELS: AtomicUsize = AtomicUsize::new(0);

/// The formats an image can be converted to.
const OUTPUT_FORMATS: &[&str] = &["avif", "webp", "jpeg", "png"];

const NON_CONVERTIBLE_STATIC_EXTENSIONS: &[&str] = &[
    "js", "mjs", "cjs", "css", "map", "html", "htm", "json", "xml", "txt",
    "csv", "wasm", "woff", "woff2", "ttf", "otf", "eot", "svg", "ico", "gif",
    "webp", "avif", "mp4", "m4v", "webm", "mp3", "ogg", "flac", "pdf", "zip",
    "gz", "tgz", "br", "zst",
];

fn path_extension(path: &str) -> Option<&str> {
    let segment = match path.rsplit_once('/') {
        Some((_, tail)) => tail,
        None => path,
    };
    let (stem, ext) = segment.rsplit_once('.')?;
    if stem.is_empty() || ext.is_empty() {
        return None;
    }
    Some(ext)
}

/// Whether `path` has a known static-asset extension that `ImageOptim` never
/// converts (`ImageOptim` converts `image/jpeg` and `image/png` only).
fn has_non_convertible_static_extension(path: &str) -> bool {
    let Some(ext) = path_extension(path) else {
        return false;
    };
    if !(2..=5).contains(&ext.len()) {
        return false;
    }
    NON_CONVERTIBLE_STATIC_EXTENSIONS
        .iter()
        .any(|candidate| ext.eq_ignore_ascii_case(candidate))
}

fn buffer_for_content_length(content_length: Option<usize>) -> BytesMut {
    match content_length {
        Some(cl) => BytesMut::with_capacity(cl.min(INITIAL_BUFFER_CAP)),
        None => BytesMut::new(),
    }
}

struct PixelBudgetGuard {
    counter: &'static AtomicUsize,
    pixels: usize,
}

impl PixelBudgetGuard {
    fn try_acquire(
        counter: &'static AtomicUsize,
        pixels: usize,
        limit: usize,
    ) -> Option<Self> {
        if pixels == 0 {
            return None;
        }
        counter
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                // Never starve a single valid image (<= MAX_PIXELS) when idle;
                // enforce `limit` once at least one image is active.
                if current == 0 {
                    Some(pixels)
                } else {
                    current.checked_add(pixels).filter(|&next| next <= limit)
                }
            })
            .ok()
            .map(|_| Self { counter, pixels })
    }
}

impl Drop for PixelBudgetGuard {
    fn drop(&mut self) {
        if self.pixels > 0 {
            self.counter.fetch_sub(self.pixels, Ordering::Release);
        }
    }
}

type Result<T, E = Error> = std::result::Result<T, E>;

struct InFlightGuard {
    counter: Arc<AtomicUsize>,
}

impl InFlightGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        counter
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < max).then_some(current + 1)
            })
            .ok()
            .map(|_| Self {
                counter: counter.clone(),
            })
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Release);
    }
}

/// Dedicated bounded worker pool for CPU-intensive image decoding, palette
/// quantization, and encoding. Lazily created on the first request (post-fork
/// in daemon mode) so `fork()` never orphans its threads.
static OPTIM_POOL: LazyLock<Option<rayon::ThreadPool>> = LazyLock::new(|| {
    let threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4);
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .thread_name(|idx| format!("pingap-imageoptim-{idx}"))
        .build()
        .ok()
});

struct ImageOptimizer {
    /// The format of the original, `png` or `jpeg`.
    image_type: String,
    png_quality: u8,
    jpeg_quality: u8,
    avif_quality: u8,
    avif_speed: u8,
    webp_quality: u8,
    /// The format to convert to, one of `OUTPUT_FORMATS`.
    format_type: String,
    buffer: BytesMut,
    /// The original turned out too large to convert: what was held back
    /// has been released, and the rest goes through as it comes.
    passthrough: bool,
    /// Processing failed open (size/pixel budget/codec error), so any active
    /// HTTP cache write under the rewritten MIME should be aborted.
    failed_open: bool,
    /// Released once optimization completes, falls back to passthrough, or
    /// the request is dropped.
    in_flight: Option<InFlightGuard>,
    global_pixels: &'static AtomicUsize,
    max_global_pixels: usize,
}

/// Runs `f`, a long computation, inside the bounded `OPTIM_POOL` without
/// holding up the other connections of a multi-thread worker.
fn run_blocking<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    let run = || match OPTIM_POOL.as_ref() {
        Some(pool) => pool.install(f),
        None => f(),
    };
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(run)
        },
        _ => run(),
    }
}

impl ImageOptimizer {
    fn optimize(&self, data: &[u8]) -> Result<Vec<u8>, ImageError> {
        let header = inspect_image(data, &self.image_type)?;
        let _pixel_guard = PixelBudgetGuard::try_acquire(
            self.global_pixels,
            header.pixels,
            self.max_global_pixels,
        )
        .ok_or(ImageError::PixelBudgetExceeded {
            pixels: header.pixels,
            limit: self.max_global_pixels,
        })?;
        let info = decode_image(data, &header)?;
        match self.format_type.as_str() {
            "jpeg" => optimize_jpeg(&info, self.jpeg_quality),
            "avif" => optimize_avif(&info, self.avif_quality, self.avif_speed),
            "webp" => optimize_webp(&info, self.webp_quality),
            _ => optimize_png(info, self.png_quality),
        }
    }
}

/// What goes out for an image that was converted: the conversion, or the
/// original where it was written again in the format it came in and is
/// no smaller for it. An icon, a png that has a palette already, a jpeg
/// of a lower quality than the one configured - what is small has little
/// to give, and a palette alone is a kilobyte.
fn worth_sending(
    original: Bytes,
    converted: Vec<u8>,
    same_format: bool,
) -> Bytes {
    if same_format && converted.len() >= original.len() {
        return original;
    }
    Bytes::from(converted)
}

impl ModifyResponseBody for ImageOptimizer {
    fn handle(
        &mut self,
        _session: &Session,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<()> {
        if self.passthrough {
            return Ok(());
        }
        if let Some(data) = body {
            // Without a `Content-Length` the size is only known once it
            // has been exceeded. The body used to be collected whatever
            // its size.
            if self.buffer.len() + data.len() > MAX_IMAGE_SIZE {
                self.passthrough = true;
                self.failed_open = true;
                self.in_flight = None;
                self.buffer.extend_from_slice(data);
                *data = self.buffer.split().freeze();
                return Ok(());
            }
            self.buffer.extend_from_slice(data);
            data.clear();
        }
        if !end_of_stream {
            return Ok(());
        }
        // No body at all, the answer to a HEAD request for one.
        if self.buffer.is_empty() {
            self.in_flight = None;
            return Ok(());
        }
        let original = self.buffer.split().freeze();
        let optimized = run_blocking(|| self.optimize(&original));
        self.in_flight = None;
        let same_format = self.format_type == self.image_type;
        *body = Some(match optimized {
            Ok(data) => worth_sending(original, data, same_format),
            // The original is what there is to send. A failure used to
            // leave the body empty: a 200 with no image in it.
            Err(e) => {
                warn!(
                    error = %e,
                    image_type = self.image_type,
                    format_type = self.format_type,
                    "optimize image fail, the original is sent"
                );
                self.failed_open = true;
                original
            },
        });
        Ok(())
    }
    fn should_disable_cache(&self) -> bool {
        self.failed_open
    }
    fn name(&self) -> &str {
        "image_optimization"
    }
}

pub struct ImageOptim {
    /// The name this instance keeps its body handler under, see
    /// `new_body_handler_id`.
    handler_id: String,
    /// A unique identifier for this plugin instance.
    /// Used for internal tracking and debugging purposes.
    hash_value: String,
    support_types: HashSet<String>,
    /// The formats to convert to, in order of preference.
    output_types: Vec<String>,
    /// The media type of each of `output_types`, in the same order.
    output_mimes: Vec<String>,
    /// The cache key components a request can have: each selection of
    /// `output_mimes`, sorted, as `Accept` may name any of them.
    key_alternatives: Arc<Vec<Vec<String>>>,
    png_quality: u8,
    jpeg_quality: u8,
    avif_quality: u8,
    avif_speed: u8,
    webp_quality: u8,
    max_concurrent: usize,
    in_flight: Arc<AtomicUsize>,
    global_pixels: &'static AtomicUsize,
    max_global_pixels: usize,
}

/// Every selection of `mimes`, the empty one first, each in sorted order.
fn build_image_key_alternatives(output_types: &[String]) -> Vec<Vec<String>> {
    let formats = pingap_core::CacheImageFormat::parse_list(
        output_types.iter().map(String::as_str),
    );
    pingap_core::VariantAxis::ImageFormats(formats).expand()
}

fn parse_max_concurrent(value: &PluginConf) -> Result<usize> {
    let default_concurrent = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .saturating_mul(2);
    match get_int_conf(value, "max_concurrent") {
        0 => Ok(default_concurrent),
        n if (1..=1024).contains(&n) => Ok(n as usize),
        n => Err(Error::Invalid {
            category: "image_optim".to_string(),
            message: format!(
                "max_concurrent should be between 1 and 1024, got {n}"
            ),
        }),
    }
}

impl TryFrom<&PluginConf> for ImageOptim {
    type Error = Error;
    fn try_from(value: &PluginConf) -> Result<Self> {
        debug!(params = value.to_string(), "new image optimizer plugin");
        let hash_value = get_hash_key(value);

        let output_types: Vec<String> = get_str_conf(value, "output_types")
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();

        // A format that is not known can not be produced. It used to be
        // taken as it was: the response was announced as `image/<format>`
        // and its body encoded as png.
        if let Some(format) = output_types
            .iter()
            .find(|format| !OUTPUT_FORMATS.contains(&format.as_str()))
        {
            return Err(Error::Invalid {
                category: "image_optim".to_string(),
                message: format!(
                    "output type {format} is not supported, expected one of {}",
                    OUTPUT_FORMATS.join(", ")
                ),
            });
        }
        let output_mimes: Vec<String> = output_types
            .iter()
            .map(|format| format!("image/{}", format))
            .collect();

        // Unset, or 0, is the default. Anything else outside the range is
        // an error: cast to a byte as it came, 300 was a quality of 44.
        let level = |key: &str, max: i64, default: u8| -> Result<u8, Error> {
            match get_int_conf(value, key) {
                0 => Ok(default),
                level if (1..=max).contains(&level) => Ok(level as u8),
                level => Err(Error::Invalid {
                    category: "image_optim".to_string(),
                    message: format!(
                        "{key} should be between 1 and {max}, got {level}"
                    ),
                }),
            }
        };
        let png_quality = level("png_quality", 100, 90)?;
        let jpeg_quality = level("jpeg_quality", 100, 80)?;
        let avif_quality = level("avif_quality", 100, 75)?;
        let avif_speed = level("avif_speed", 10, 3)?;
        let webp_quality = level("webp_quality", 100, 80)?;
        let max_concurrent = parse_max_concurrent(value)?;
        Ok(Self {
            hash_value,
            handler_id: pingap_plugin::new_body_handler_id(PLUGIN_ID),
            support_types: HashSet::from([
                "jpeg".to_string(),
                "png".to_string(),
            ]),
            output_mimes,
            key_alternatives: Arc::new(build_image_key_alternatives(
                &output_types,
            )),
            output_types,
            png_quality,
            jpeg_quality,
            avif_quality,
            avif_speed,
            webp_quality,
            max_concurrent,
            in_flight: Arc::new(AtomicUsize::new(0)),
            global_pixels: &GLOBAL_INFLIGHT_PIXELS,
            max_global_pixels: MAX_GLOBAL_INFLIGHT_PIXELS,
        })
    }
}

impl ImageOptim {
    pub fn new(params: &PluginConf) -> Result<Self> {
        Self::try_from(params)
    }

    fn convertible_image(
        &self,
        upstream_response: &ResponseHeader,
    ) -> Option<(String, Option<usize>)> {
        // A partial or an empty response is not an image to convert, and
        // neither are the bytes of a compressed one: decoding those can
        // only fail, after the header has promised the new format.
        if upstream_response.status != http::StatusCode::OK
            || upstream_response
                .headers
                .contains_key(http::header::CONTENT_ENCODING)
        {
            return None;
        }
        let content_type = upstream_response
            .headers
            .get(http::header::CONTENT_TYPE)?
            .to_str()
            .ok()?;
        let media_type = content_type.split(';').next().unwrap_or_default();
        let image_type = media_type.trim().strip_prefix("image/")?;
        if !self.support_types.contains(image_type) {
            return None;
        }
        // Too large an image is left alone, headers included.
        let content_length = upstream_response
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<usize>().ok());
        if content_length.is_some_and(|size| size > MAX_IMAGE_SIZE) {
            return None;
        }
        Some((image_type.to_string(), content_length))
    }
}

#[async_trait]
impl Plugin for ImageOptim {
    /// Returns a unique identifier for this plugin instance
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_value)
    }

    fn step(&self) -> PluginStep {
        PluginStep::EarlyRequest
    }

    fn handles_upstream_response_body(&self) -> bool {
        true
    }
    async fn handle_request(
        &self,
        step: PluginStep,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        // Ahead of the plugins that answer in the request step. The cache
        // plugin answers a `PURGE` there, and has to know by then that the
        // formats are a part of the key and which ones there are: listed
        // after it, this plugin had not run, and the purge removed the
        // entry of a request that accepts no image format and no other.
        if step != PluginStep::EarlyRequest {
            return Ok(RequestPluginResult::Skipped);
        }
        if has_non_convertible_static_extension(session.req_header().uri.path())
        {
            return Ok(RequestPluginResult::Skipped);
        }

        let accept = session
            .get_header(http::header::ACCEPT)
            .and_then(|accept| accept.to_str().ok())
            .unwrap_or_default();
        let mut accept_images: Vec<_> = self
            .output_mimes
            .iter()
            .filter(|mime| accept.contains(*mime))
            .cloned()
            .collect();
        accept_images.sort();
        // As in `selections`: a format listed twice is one format.
        accept_images.dedup();
        ctx.push_cache_key_variant(
            accept_images,
            self.key_alternatives.clone(),
        );
        Ok(RequestPluginResult::Continue)
    }
    fn handle_upstream_response(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<ResponsePluginResult> {
        let Some((image_type, content_length)) =
            self.convertible_image(upstream_response)
        else {
            return Ok(ResponsePluginResult::Unchanged);
        };
        let Some(accept_str) = session
            .get_header(http::header::ACCEPT)
            .and_then(|accept| accept.to_str().ok())
        else {
            return Ok(ResponsePluginResult::Unchanged);
        };

        if self.global_pixels.load(Ordering::Acquire) >= self.max_global_pixels
        {
            if session.cache.enabled() {
                session.cache.disable(NoCacheReason::Deferred);
            }
            return Ok(ResponsePluginResult::Unchanged);
        }
        let Some(guard) =
            InFlightGuard::try_acquire(&self.in_flight, self.max_concurrent)
        else {
            if session.cache.enabled() {
                session.cache.disable(NoCacheReason::Deferred);
            }
            return Ok(ResponsePluginResult::Unchanged);
        };
        // The first of the configured formats the client accepts, else the
        // format the image already has. This is the format's name; the
        // media type, with `image/` in front, used to be kept in its place,
        // so no conversion ever matched it and everything came out as png,
        // announced as avif or webp.
        let format_type = self
            .output_types
            .iter()
            .zip(self.output_mimes.iter())
            .find(|(_, mime)| accept_str.contains(mime.as_str()))
            .map(|(format, _)| format.clone())
            .unwrap_or_else(|| image_type.clone());
        // Remove content-length since we're modifying the body
        upstream_response.remove_header(&http::header::CONTENT_LENGTH);
        // Ranges of the new image are not ranges of the upstream's. The
        // `ETag` stays the upstream's for the cache to revalidate with,
        // and is weakened on the way out, in `handle_response`.
        upstream_response.remove_header(&http::header::ACCEPT_RANGES);
        // Switch to chunked transfer encoding
        let _ = upstream_response.insert_header(
            http::header::TRANSFER_ENCODING,
            HTTP_HEADER_TRANSFER_CHUNKED.1.clone(),
        );
        let _ = upstream_response.insert_header(
            http::header::CONTENT_TYPE,
            format!("image/{format_type}"),
        );

        ctx.add_modify_body_handler(
            &self.handler_id,
            Box::new(ImageOptimizer {
                image_type,
                png_quality: self.png_quality,
                jpeg_quality: self.jpeg_quality,
                avif_quality: self.avif_quality,
                avif_speed: self.avif_speed,
                webp_quality: self.webp_quality,
                format_type,
                buffer: buffer_for_content_length(content_length),
                passthrough: false,
                failed_open: false,
                in_flight: Some(guard),
                global_pixels: self.global_pixels,
                max_global_pixels: self.max_global_pixels,
            }),
        );
        Ok(ResponsePluginResult::Modified)
    }
    /// The upstream's strong `ETag` names the image it sent, and what
    /// goes out is that image encoded anew: the validator is made a weak
    /// one. On the way to the client, for a response from the cache as
    /// well, and not on the response that is stored: the cache
    /// revalidates with the validator as the upstream gave it.
    ///
    /// Every image of a kind this plugin reads or writes gets it, also
    /// one that was left as it came (too large, say): which it was is not
    /// known here, and a weak validator is never wrong.
    async fn handle_response(
        &self,
        _session: &mut Session,
        _ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<ResponsePluginResult> {
        let ours = upstream_response
            .headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .and_then(|value| value.trim().strip_prefix("image/"))
            .is_some_and(|kind| {
                self.support_types.contains(kind)
                    || self.output_types.iter().any(|output| output == kind)
            });
        if ours && pingap_plugin::weaken_etag(upstream_response) {
            return Ok(ResponsePluginResult::Modified);
        }
        Ok(ResponsePluginResult::Unchanged)
    }
    fn handle_upstream_response_body(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<ResponseBodyPluginResult> {
        if let Some(modifier) = ctx.get_modify_body_handler(&self.handler_id) {
            modifier.handle(session, body, end_of_stream)?;
            if modifier.should_disable_cache() && session.cache.enabled() {
                session.cache.disable(NoCacheReason::Deferred);
            }
            let result = if end_of_stream {
                ResponseBodyPluginResult::FullyReplaced
            } else {
                ResponseBodyPluginResult::PartialReplaced
            };
            Ok(result)
        } else {
            Ok(ResponseBodyPluginResult::Unchanged)
        }
    }
}

/// Puts the `image_optim` plugin into the factory of
/// [`get_plugin_factory`]. The `pingap` binary calls it when the factory is
/// first used; a program of its own that uses this crate calls it before it
/// creates the plugin.
pub fn register() {
    debug_assert!(
        pingap_config::builtin_plugin_schema("image_optim").is_some(),
        "missing builtin PluginSchema for image_optim"
    );
    if let Err(err) = get_plugin_factory().register("image_optim", |params| {
        Ok(Arc::new(ImageOptim::new(params)?))
    }) {
        warn!(error = %err, "register image_optim plugin fail");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_config::PluginConf;
    use pingap_core::{Ctx, Plugin};
    use pingora::modules::http::HttpModules;
    use pretty_assertions::assert_eq;
    use tokio_test::io::Builder;

    #[test]
    fn test_new_image_optimize() {
        let optim = ImageOptim::try_from(
            &toml::from_str::<PluginConf>(
                r###"
avif_quality = 75
avif_speed = 3
category = "image_optim"
jpeg_quality = 80
output_types = "avif,webp"
png_quality = 90
"###,
            )
            .unwrap(),
        )
        .unwrap();

        assert_eq!(
            HashSet::from(["jpeg".to_string(), "png".to_string(),]),
            optim.support_types
        );
        assert_eq!(
            vec!["image/avif".to_string(), "image/webp".to_string()],
            optim.output_mimes
        );
        assert_eq!(90, optim.png_quality);
        assert_eq!(80, optim.jpeg_quality);
        assert_eq!(75, optim.avif_quality);
        assert_eq!(3, optim.avif_speed);
        assert_eq!(80, optim.webp_quality);
    }

    /// The validator of an image this plugin may have encoded anew is a
    /// weak one for the client, whatever the cache holds.
    #[tokio::test]
    async fn test_image_validator_is_weak_on_the_way_out() {
        let optim = new_optim("avif,webp");
        let sent = async |content_type: &str| {
            let mut session = new_session("").await;
            let mut resp = ResponseHeader::build(200, None).unwrap();
            resp.insert_header("Content-Type", content_type).unwrap();
            resp.insert_header("ETag", "\"v1\"").unwrap();
            optim
                .handle_response(&mut session, &mut Ctx::default(), &mut resp)
                .await
                .unwrap();
            resp.headers
                .get("ETag")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string()
        };
        assert_eq!("W/\"v1\"", sent("image/webp").await);
        assert_eq!("W/\"v1\"", sent("image/jpeg; q=1").await);
        // Not an image of this plugin's.
        assert_eq!("\"v1\"", sent("image/svg+xml").await);
        assert_eq!("\"v1\"", sent("text/html").await);
    }

    /// Regression: the levels were cast to a byte before they were
    /// checked, so 300 passed as 44 instead of being out of range.
    #[test]
    fn test_levels_out_of_range_are_rejected() {
        let build = |conf: &str| {
            ImageOptim::try_from(&toml::from_str::<PluginConf>(conf).unwrap())
        };
        for conf in [
            "png_quality = 300",
            "png_quality = 101",
            "jpeg_quality = 256",
            "avif_quality = -1",
            "avif_speed = 11",
            "avif_speed = 266",
            "webp_quality = 101",
            "webp_quality = -1",
        ] {
            let message =
                build(conf).err().map(|e| e.to_string()).unwrap_or_default();
            assert_eq!(true, message.contains("should be between"), "{conf}");
        }
        // Unset or 0 is the default, the ends of the range are in it.
        let optim = build("jpeg_quality = 0").unwrap();
        assert_eq!(
            (90, 80, 75, 3, 80),
            (
                optim.png_quality,
                optim.jpeg_quality,
                optim.avif_quality,
                optim.avif_speed,
                optim.webp_quality
            )
        );
        let optim = build(
            "png_quality = 1\njpeg_quality = 100\navif_speed = 10\nwebp_quality = 1",
        )
        .unwrap();
        assert_eq!(
            (1, 100, 10, 1),
            (
                optim.png_quality,
                optim.jpeg_quality,
                optim.avif_speed,
                optim.webp_quality
            )
        );
        let optim = build("webp_quality = 100").unwrap();
        assert_eq!(100, optim.webp_quality);
    }

    #[tokio::test]
    async fn test_image_optimize_handle_request() {
        let optim = ImageOptim::try_from(
            &toml::from_str::<PluginConf>(
                r###"
avif_quality = 75
avif_speed = 3
category = "image_optim"
jpeg_quality = 80
output_types = "avif,webp"
png_quality = 90
"###,
            )
            .unwrap(),
        )
        .unwrap();
        // not accept value
        {
            let headers = [""].join("\r\n");
            let input_header = format!(
                "GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n"
            );
            let mock_io = Builder::new().read(input_header.as_bytes()).build();
            let mut session = Session::new_h1_with_modules(
                Box::new(mock_io),
                &HttpModules::new(),
            );
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();

            let result = optim
                .handle_request(
                    PluginStep::EarlyRequest,
                    &mut session,
                    &mut ctx,
                )
                .await
                .unwrap();

            assert_eq!(true, RequestPluginResult::Continue == result);
            // No format accepted: nothing in the key, and the place of
            // the formats noted with all that could stand there.
            let cache = ctx.cache.unwrap();
            assert_eq!(Some(vec![]), cache.keys);
            let variants = cache.key_variants.unwrap();
            assert_eq!((0, 0), (variants[0].at, variants[0].len));
            assert_eq!(
                vec![
                    vec![],
                    vec!["image/avif".to_string()],
                    vec!["image/webp".to_string()],
                    vec!["image/avif".to_string(), "image/webp".to_string()],
                ],
                *variants[0].alternatives
            );
        }

        // accept avif
        {
            let headers = ["Accept: image/avif"].join("\r\n");
            let input_header = format!(
                "GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n"
            );
            let mock_io = Builder::new().read(input_header.as_bytes()).build();
            let mut session = Session::new_h1_with_modules(
                Box::new(mock_io),
                &HttpModules::new(),
            );
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();

            let result = optim
                .handle_request(
                    PluginStep::EarlyRequest,
                    &mut session,
                    &mut ctx,
                )
                .await
                .unwrap();

            assert_eq!(true, RequestPluginResult::Continue == result);
            assert_eq!(
                vec!["image/avif".to_string()],
                ctx.cache.unwrap().keys.unwrap()
            );
        }

        // accept avif, webp
        {
            let headers = ["Accept: image/webp, image/avif"].join("\r\n");
            let input_header = format!(
                "GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n"
            );
            let mock_io = Builder::new().read(input_header.as_bytes()).build();
            let mut session = Session::new_h1_with_modules(
                Box::new(mock_io),
                &HttpModules::new(),
            );
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();

            let result = optim
                .handle_request(
                    PluginStep::EarlyRequest,
                    &mut session,
                    &mut ctx,
                )
                .await
                .unwrap();

            assert_eq!(true, RequestPluginResult::Continue == result);
            assert_eq!(
                vec!["image/avif".to_string(), "image/webp".to_string()],
                ctx.cache.unwrap().keys.unwrap()
            );
        }
    }

    #[tokio::test]
    async fn test_image_optimize_handle_upstream_response() {
        let optim = ImageOptim::try_from(
            &toml::from_str::<PluginConf>(
                r###"
avif_quality = 75
avif_speed = 3
category = "image_optim"
jpeg_quality = 80
output_types = "avif,webp"
png_quality = 90
"###,
            )
            .unwrap(),
        )
        .unwrap();

        let headers = ["Accept: image/webp, image/avif"].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1_with_modules(
            Box::new(mock_io),
            &HttpModules::new(),
        );
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        let mut upstream_response = ResponseHeader::build(200, None).unwrap();

        // no content type
        let result = optim
            .handle_upstream_response(
                &mut session,
                &mut ctx,
                &mut upstream_response,
            )
            .unwrap();
        assert_eq!(true, ResponsePluginResult::Unchanged == result);

        // content type is not image
        upstream_response
            .append_header("content-type", "application/json")
            .unwrap();
        let result = optim
            .handle_upstream_response(
                &mut session,
                &mut ctx,
                &mut upstream_response,
            )
            .unwrap();
        assert_eq!(true, ResponsePluginResult::Unchanged == result);

        // response image png
        upstream_response
            .insert_header("content-type", "image/png")
            .unwrap();
        let result = optim
            .handle_upstream_response(
                &mut session,
                &mut ctx,
                &mut upstream_response,
            )
            .unwrap();
        assert_eq!(
            "chunked",
            upstream_response.headers.get("transfer-encoding").unwrap()
        );
        assert_eq!(true, ResponsePluginResult::Modified == result);
        assert_eq!(
            true,
            ctx.get_modify_body_handler(&optim.handler_id).is_some()
        );
        // The first configured format the client accepts, as a media type.
        assert_eq!(
            "image/avif",
            upstream_response.headers.get("content-type").unwrap()
        );
    }

    fn new_optim(output_types: &str) -> ImageOptim {
        ImageOptim::try_from(
            &toml::from_str::<PluginConf>(&format!(
                "category = \"image_optim\"\noutput_types = \"{output_types}\""
            ))
            .unwrap(),
        )
        .unwrap()
    }

    async fn new_session(accept: &str) -> Session {
        let input_header =
            format!("GET /a.png HTTP/1.1\r\nAccept: {accept}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1_with_modules(
            Box::new(mock_io),
            &HttpModules::new(),
        );
        session.read_request().await.unwrap();
        session
    }

    /// Regression: an image that is no smaller for being written again in
    /// its own format goes out as it came. It used to go out larger.
    #[test]
    fn test_original_is_sent_when_nothing_is_gained() {
        let original = Bytes::from_static(b"12345678");
        let run = |converted: &[u8], same_format| {
            worth_sending(original.clone(), converted.to_vec(), same_format)
        };
        // the same format: only what is smaller replaces it
        assert_eq!(Bytes::from_static(b"1234567"), run(b"1234567", true));
        assert_eq!(original, run(b"abcdefgh", true));
        assert_eq!(original, run(b"abcdefghi", true));
        // another format is what was asked for, whatever its size
        assert_eq!(Bytes::from_static(b"abcdefghi"), run(b"abcdefghi", false));
    }

    fn sample_png() -> Vec<u8> {
        use image::ImageEncoder;
        let img = image::RgbaImage::from_fn(8, 6, |x, y| {
            image::Rgba([(x * 30) as u8, (y * 40) as u8, 0, 255])
        });
        let mut png = Vec::new();
        image::codecs::png::PngEncoder::new(&mut png)
            .write_image(img.as_raw(), 8, 6, image::ExtendedColorType::Rgba8)
            .unwrap();
        png
    }

    #[test]
    fn test_unknown_output_type_is_rejected() {
        let err = ImageOptim::try_from(
            &toml::from_str::<PluginConf>(
                "category = \"image_optim\"\noutput_types = \"avif,bmp\"",
            )
            .unwrap(),
        )
        .err()
        .unwrap()
        .to_string();
        assert_eq!(
            "Plugin image_optim invalid, message: output type bmp is not supported, expected one of avif, webp, jpeg, png",
            err
        );
    }

    /// Which responses are converted, and what the header says afterwards.
    #[tokio::test]
    async fn test_image_optimize_response_header() {
        let optim = new_optim("avif,webp");
        let run =
            async |accept: &str, status: u16, headers: &[(&str, &str)]| {
                let mut session = new_session(accept).await;
                let mut ctx = Ctx::default();
                let mut resp = ResponseHeader::build(status, None).unwrap();
                for (name, value) in headers {
                    resp.insert_header(name.to_string(), *value).unwrap();
                }
                let result = optim
                    .handle_upstream_response(&mut session, &mut ctx, &mut resp)
                    .unwrap();
                let header = |name: &str| {
                    resp.headers
                        .get(name)
                        .map(|value| value.to_str().unwrap().to_string())
                };
                (
                    result == ResponsePluginResult::Modified,
                    header("content-type"),
                    header("content-length"),
                )
            };
        let text = |value: &str| Some(value.to_string());
        let png = [("content-type", "image/png"), ("content-length", "100")];

        assert_eq!(
            (true, text("image/webp"), None),
            run("image/webp", 200, &png).await
        );
        // Regression: no configured format accepted, so the image keeps its
        // own. The header used to say `png`, which is not a media type.
        assert_eq!(
            (true, text("image/png"), None),
            run("image/*", 200, &png).await
        );
        // Parameters after the media type do not hide it.
        assert_eq!(
            (true, text("image/avif"), None),
            run(
                "image/avif",
                200,
                &[("content-type", "image/jpeg; charset=binary")]
            )
            .await
        );

        // Left alone, header and all: too large to convert,
        let too_large = (MAX_IMAGE_SIZE + 1).to_string();
        assert_eq!(
            (false, text("image/png"), Some(too_large.clone())),
            run(
                "image/webp",
                200,
                &[
                    ("content-type", "image/png"),
                    ("content-length", &too_large)
                ]
            )
            .await
        );
        // part of an image,
        assert_eq!(
            (false, text("image/png"), text("100")),
            run("image/webp", 206, &png).await
        );
        // not a format that is converted,
        assert_eq!(
            (false, text("image/gif"), None),
            run("image/webp", 200, &[("content-type", "image/gif")]).await
        );
        // compressed, so not the bytes of an image.
        assert_eq!(
            (false, text("image/png"), text("100")),
            run(
                "image/webp",
                200,
                &[
                    ("content-type", "image/png"),
                    ("content-length", "100"),
                    ("content-encoding", "gzip")
                ]
            )
            .await
        );
    }

    /// The body that goes out for each target format, and when the
    /// conversion can not be done.
    #[tokio::test]
    async fn test_image_optimize_body() {
        let session = new_session("image/webp").await;
        let new_optimizer = |format_type: &str| ImageOptimizer {
            image_type: "png".to_string(),
            png_quality: 90,
            jpeg_quality: 80,
            avif_quality: 75,
            avif_speed: 10,
            webp_quality: 100,
            format_type: format_type.to_string(),
            buffer: BytesMut::new(),
            passthrough: false,
            failed_open: false,
            in_flight: None,
            global_pixels: Box::leak(Box::new(AtomicUsize::new(0))),
            max_global_pixels: MAX_GLOBAL_INFLIGHT_PIXELS,
        };
        let png = sample_png();

        // Regression: every target used to come out as png, whatever the
        // header announced.
        for (format_type, expected) in [
            ("webp", image::ImageFormat::WebP),
            ("avif", image::ImageFormat::Avif),
            ("jpeg", image::ImageFormat::Jpeg),
            ("png", image::ImageFormat::Png),
        ] {
            let mut optimizer = new_optimizer(format_type);
            // in two chunks: nothing goes out before the last one
            let (head, tail) = png.split_at(png.len() / 2);
            let mut body = Some(Bytes::copy_from_slice(head));
            optimizer.handle(&session, &mut body, false).unwrap();
            assert_eq!(Some(Bytes::new()), body, "{format_type}");
            let mut body = Some(Bytes::copy_from_slice(tail));
            optimizer.handle(&session, &mut body, true).unwrap();
            assert_eq!(
                Some(expected),
                image::guess_format(&body.unwrap()).ok(),
                "{format_type}"
            );
        }

        // Nothing came, as for a HEAD request: nothing is made up.
        let mut optimizer = new_optimizer("webp");
        let mut body = None;
        optimizer.handle(&session, &mut body, true).unwrap();
        assert_eq!(None, body);

        // A png that gets smaller is replaced: grain no png packs well,
        // of a few thousand colours.
        let grainy = image::RgbaImage::from_fn(120, 80, |x, y| {
            let grain = (x * 7919 + y * 104_729) % 61;
            image::Rgba([
                (x + grain) as u8,
                (y * 2 + grain) as u8,
                (90 + grain) as u8,
                255,
            ])
        });
        let mut large = Vec::new();
        use image::ImageEncoder;
        image::codecs::png::PngEncoder::new(&mut large)
            .write_image(
                grainy.as_raw(),
                120,
                80,
                image::ExtendedColorType::Rgba8,
            )
            .unwrap();
        let mut optimizer = new_optimizer("png");
        let mut body = Some(Bytes::from(large.clone()));
        optimizer.handle(&session, &mut body, true).unwrap();
        let small = body.unwrap();
        assert_eq!(true, small.len() < large.len(), "{}", small.len());
        assert_eq!(
            Some(image::ImageFormat::Png),
            image::guess_format(&small).ok()
        );
        // Another format is what was asked for, whatever its size.
        let mut optimizer = new_optimizer("webp");
        let mut body = Some(small.clone());
        optimizer.handle(&session, &mut body, true).unwrap();
        let webp = body.unwrap();
        assert_eq!(
            Some(image::ImageFormat::WebP),
            image::guess_format(&webp).ok()
        );
        assert_eq!(true, webp.len() > small.len());

        // Regression: not an image after all. The body used to be empty.
        let mut optimizer = new_optimizer("webp");
        let mut body = Some(Bytes::from_static(b"not an image"));
        optimizer.handle(&session, &mut body, true).unwrap();
        assert_eq!(Some(Bytes::from_static(b"not an image")), body);

        // Regression: no `Content-Length`, and more than is converted. It
        // goes out as it came, and is not collected any further.
        let mut optimizer = new_optimizer("webp");
        let chunk = Bytes::from(vec![1u8; MAX_IMAGE_SIZE / 2 + 1]);
        let mut body = Some(chunk.clone());
        optimizer.handle(&session, &mut body, false).unwrap();
        assert_eq!(Some(Bytes::new()), body);
        let mut body = Some(chunk.clone());
        optimizer.handle(&session, &mut body, false).unwrap();
        assert_eq!(Some(2 * chunk.len()), body.map(|data| data.len()));
        assert_eq!(0, optimizer.buffer.len());
        let mut body = Some(Bytes::from_static(b"tail"));
        optimizer.handle(&session, &mut body, true).unwrap();
        assert_eq!(Some(Bytes::from_static(b"tail")), body);
    }

    /// On the work-stealing runtime the conversion goes through
    /// `block_in_place`, which is only allowed there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_image_optimize_on_multi_thread_runtime() {
        let png = sample_png();
        let output = tokio::spawn(async move {
            let session = new_session("image/webp").await;
            let mut optimizer = ImageOptimizer {
                image_type: "png".to_string(),
                png_quality: 90,
                jpeg_quality: 80,
                avif_quality: 75,
                avif_speed: 10,
                webp_quality: 100,
                format_type: "webp".to_string(),
                buffer: BytesMut::new(),
                passthrough: false,
                failed_open: false,
                in_flight: None,
                global_pixels: Box::leak(Box::new(AtomicUsize::new(0))),
                max_global_pixels: MAX_GLOBAL_INFLIGHT_PIXELS,
            };
            let mut body = Some(Bytes::from(png));
            optimizer.handle(&session, &mut body, true).unwrap();
            body.unwrap()
        })
        .await
        .unwrap();
        assert_eq!(
            Some(image::ImageFormat::WebP),
            image::guess_format(&output).ok()
        );
    }

    #[test]
    fn test_has_non_convertible_static_extension() {
        for ext in [
            "js", "mjs", "cjs", "css", "map", "html", "htm", "json", "xml",
            "txt", "csv", "wasm", "woff", "woff2", "ttf", "otf", "eot", "svg",
            "ico", "gif", "webp", "avif", "mp4", "m4v", "webm", "mp3", "ogg",
            "flac", "pdf", "zip", "gz", "tgz", "br", "zst",
        ] {
            let lower = format!("/assets/file.{ext}");
            let upper = format!("/ASSETS/FILE.{}", ext.to_ascii_uppercase());
            assert_eq!(
                true,
                has_non_convertible_static_extension(&lower),
                "{lower}"
            );
            assert_eq!(
                true,
                has_non_convertible_static_extension(&upper),
                "{upper}"
            );
        }
        assert_eq!(true, has_non_convertible_static_extension("/app.min.js"));

        for path in [
            "",
            "/",
            "/avatar/42",
            "/images/hero",
            "/photo.png",
            "/PHOTO.PNG",
            "/photo.jpg",
            "/photo.jpeg",
            "/photo.jpe",
            "/render.php",
            "/file.unknown",
            "/dir.css/avatar",
            "/dir.css/",
            "/file.",
            "/.css",
            "/.",
        ] {
            assert_eq!(
                false,
                has_non_convertible_static_extension(path),
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn test_image_optimize_early_request_static_extension_skip() {
        let optim = new_optim("avif,webp");

        for req in [
            "GET /assets/main.css HTTP/1.1\r\nAccept: image/avif, image/webp\r\n\r\n",
            "GET /app.js HTTP/1.1\r\nAccept: image/avif\r\n\r\n",
            "GET /icons/logo.svg HTTP/1.1\r\nAccept: image/webp\r\n\r\n",
            "GET /media/pic.webp HTTP/1.1\r\nAccept: image/avif\r\n\r\n",
            "GET /fonts/inter.woff2 HTTP/1.1\r\nAccept: image/avif\r\n\r\n",
            "PURGE /assets/main.css HTTP/1.1\r\n\r\n",
        ] {
            let mock_io = Builder::new().read(req.as_bytes()).build();
            let mut session = Session::new_h1_with_modules(
                Box::new(mock_io),
                &HttpModules::new(),
            );
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            let result = optim
                .handle_request(
                    PluginStep::EarlyRequest,
                    &mut session,
                    &mut ctx,
                )
                .await
                .unwrap();
            assert_eq!(true, result == RequestPluginResult::Skipped, "{req}");
            assert_eq!(true, ctx.cache.is_none(), "{req}");
        }

        for (req, expected_keys) in [
            (
                "GET /photo.png HTTP/1.1\r\nAccept: image/avif\r\n\r\n",
                vec!["image/avif".to_string()],
            ),
            (
                "GET /photo.jpg HTTP/1.1\r\nAccept: image/webp\r\n\r\n",
                vec!["image/webp".to_string()],
            ),
            (
                "GET /images/hero HTTP/1.1\r\nAccept: image/avif\r\n\r\n",
                vec!["image/avif".to_string()],
            ),
            ("PURGE /images/hero HTTP/1.1\r\n\r\n", vec![]),
            ("PURGE /photo.png HTTP/1.1\r\n\r\n", vec![]),
        ] {
            let mock_io = Builder::new().read(req.as_bytes()).build();
            let mut session = Session::new_h1_with_modules(
                Box::new(mock_io),
                &HttpModules::new(),
            );
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            let result = optim
                .handle_request(
                    PluginStep::EarlyRequest,
                    &mut session,
                    &mut ctx,
                )
                .await
                .unwrap();
            assert_eq!(true, result == RequestPluginResult::Continue, "{req}");
            let cache = ctx.cache.as_ref().unwrap();
            assert_eq!(Some(expected_keys), cache.keys, "{req}");
            let variants = cache.key_variants.as_ref().unwrap();
            assert_eq!(
                *optim.key_alternatives, *variants[0].alternatives,
                "{req}"
            );
        }
    }

    #[tokio::test]
    async fn test_image_optimize_buffer_presized_from_content_length() {
        assert_eq!(0, buffer_for_content_length(None).capacity());
        assert_eq!(
            16 * 1024,
            buffer_for_content_length(Some(16 * 1024)).capacity()
        );
        assert_eq!(
            INITIAL_BUFFER_CAP,
            buffer_for_content_length(Some(2 * 1024 * 1024)).capacity()
        );
        assert_eq!(
            INITIAL_BUFFER_CAP,
            buffer_for_content_length(Some(MAX_IMAGE_SIZE + 128)).capacity()
        );

        let optim = new_optim("webp");
        for content_length in [Some(" 1048576 "), None] {
            let mut session = new_session("image/webp").await;
            let mut ctx = Ctx::default();
            let mut resp = ResponseHeader::build(200, None).unwrap();
            resp.insert_header("content-type", "image/png").unwrap();
            if let Some(len) = content_length {
                resp.insert_header("content-length", len).unwrap();
            }
            let result = optim
                .handle_upstream_response(&mut session, &mut ctx, &mut resp)
                .unwrap();
            assert_eq!(ResponsePluginResult::Modified, result);
            assert_eq!(
                true,
                ctx.get_modify_body_handler(&optim.handler_id).is_some()
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_image_optimize_max_concurrent_storm_and_early_drop() {
        use pingora::cache::{CachePhase, MemCache};
        use std::time::Duration;
        use tokio::sync::Barrier;

        static MEM_CACHE: LazyLock<MemCache> = LazyLock::new(MemCache::new);

        let optim = Arc::new(
            ImageOptim::try_from(
                &toml::from_str::<PluginConf>(
                    r###"
category = "image_optim"
output_types = "webp"
max_concurrent = 2
"###,
                )
                .unwrap(),
            )
            .unwrap(),
        );

        let new_png_resp = || {
            let mut resp = ResponseHeader::build(200, None).unwrap();
            resp.insert_header("content-type", "image/png").unwrap();
            resp.insert_header("content-length", "128").unwrap();
            resp
        };

        // 1. Saturate max_concurrent = 2, verify excess passes through with
        // `NoCacheReason::Deferred`, and confirm early stream drop releases
        // `InFlightGuard`.
        let mut s1 = new_session("image/webp").await;
        s1.cache.enable(&*MEM_CACHE, None, None, None, None);
        let mut ctx1 = Ctx::default();
        let mut r1 = new_png_resp();
        assert_eq!(
            ResponsePluginResult::Modified,
            optim
                .handle_upstream_response(&mut s1, &mut ctx1, &mut r1)
                .unwrap()
        );
        let mut partial_chunk = Some(Bytes::from_static(b"partial-png"));
        assert_eq!(
            ResponseBodyPluginResult::PartialReplaced,
            optim
                .handle_upstream_response_body(
                    &mut s1,
                    &mut ctx1,
                    &mut partial_chunk,
                    false,
                )
                .unwrap()
        );

        let mut s2 = new_session("image/webp").await;
        s2.cache.enable(&*MEM_CACHE, None, None, None, None);
        let mut ctx2 = Ctx::default();
        let mut r2 = new_png_resp();
        assert_eq!(
            ResponsePluginResult::Modified,
            optim
                .handle_upstream_response(&mut s2, &mut ctx2, &mut r2)
                .unwrap()
        );
        assert_eq!(2, optim.in_flight.load(Ordering::Acquire));

        let mut s3 = new_session("image/webp").await;
        s3.cache.enable(&*MEM_CACHE, None, None, None, None);
        let mut ctx3 = Ctx::default();
        let mut r3 = new_png_resp();
        assert_eq!(
            ResponsePluginResult::Unchanged,
            optim
                .handle_upstream_response(&mut s3, &mut ctx3, &mut r3)
                .unwrap()
        );
        assert_eq!(
            CachePhase::Disabled(NoCacheReason::Deferred),
            s3.cache.phase()
        );
        assert_eq!(
            true,
            ctx3.get_modify_body_handler(&optim.handler_id).is_none()
        );
        assert_eq!(
            Some("128"),
            r3.headers
                .get("content-length")
                .and_then(|v| v.to_str().ok())
        );
        let mut passthrough = Some(Bytes::from_static(b"raw-original"));
        assert_eq!(
            ResponseBodyPluginResult::Unchanged,
            optim
                .handle_upstream_response_body(
                    &mut s3,
                    &mut ctx3,
                    &mut passthrough,
                    true,
                )
                .unwrap()
        );
        assert_eq!(Some(Bytes::from_static(b"raw-original")), passthrough);

        // Drop ctx1 early before `end_of_stream = true` -> InFlightGuard releases.
        drop(ctx1);
        assert_eq!(1, optim.in_flight.load(Ordering::Acquire));

        let mut s4 = new_session("image/webp").await;
        s4.cache.enable(&*MEM_CACHE, None, None, None, None);
        let mut ctx4 = Ctx::default();
        let mut r4 = new_png_resp();
        assert_eq!(
            ResponsePluginResult::Modified,
            optim
                .handle_upstream_response(&mut s4, &mut ctx4, &mut r4)
                .unwrap()
        );
        assert_eq!(2, optim.in_flight.load(Ordering::Acquire));

        drop(ctx2);
        drop(ctx4);
        assert_eq!(0, optim.in_flight.load(Ordering::Acquire));

        // 2. Concurrent storm across 16 tasks exceeding max_concurrent = 2.
        let png = Bytes::from(sample_png());
        let storm_size = 16;
        let barrier = Arc::new(Barrier::new(storm_size));
        let max_observed = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(storm_size);

        for _ in 0..storm_size {
            let optim = Arc::clone(&optim);
            let barrier = Arc::clone(&barrier);
            let max_observed = Arc::clone(&max_observed);
            let png = png.clone();
            handles.push(tokio::spawn(async move {
                let mut session = new_session("image/webp").await;
                session.cache.enable(&*MEM_CACHE, None, None, None, None);
                let mut ctx = Ctx::default();
                let mut resp = ResponseHeader::build(200, None).unwrap();
                resp.insert_header("content-type", "image/png").unwrap();
                resp.insert_header("content-length", png.len().to_string())
                    .unwrap();

                barrier.wait().await;
                let res = optim
                    .handle_upstream_response(&mut session, &mut ctx, &mut resp)
                    .unwrap();
                max_observed.fetch_max(
                    optim.in_flight.load(Ordering::Acquire),
                    Ordering::AcqRel,
                );

                match res {
                    ResponsePluginResult::Modified => {
                        tokio::time::sleep(Duration::from_millis(40)).await;
                        let mut body = Some(png);
                        let body_res = optim
                            .handle_upstream_response_body(
                                &mut session,
                                &mut ctx,
                                &mut body,
                                true,
                            )
                            .unwrap();
                        assert_eq!(
                            ResponseBodyPluginResult::FullyReplaced,
                            body_res
                        );
                        assert_eq!(
                            Some(image::ImageFormat::WebP),
                            image::guess_format(&body.unwrap()).ok()
                        );
                        true
                    },
                    ResponsePluginResult::Unchanged => {
                        assert_eq!(
                            CachePhase::Disabled(NoCacheReason::Deferred),
                            session.cache.phase()
                        );
                        let mut body = Some(png.clone());
                        let body_res = optim
                            .handle_upstream_response_body(
                                &mut session,
                                &mut ctx,
                                &mut body,
                                true,
                            )
                            .unwrap();
                        assert_eq!(
                            ResponseBodyPluginResult::Unchanged,
                            body_res
                        );
                        assert_eq!(Some(png), body);
                        false
                    },
                }
            }));
        }

        let mut converted = 0usize;
        let mut deferred = 0usize;
        for handle in handles {
            if handle.await.unwrap() {
                converted += 1;
            } else {
                deferred += 1;
            }
        }
        assert_eq!(true, max_observed.load(Ordering::Acquire) <= 2);
        assert_eq!(true, converted >= 2, "converted={converted}");
        assert_eq!(true, deferred >= 1, "deferred={deferred}");
        assert_eq!(storm_size, converted + deferred);
        assert_eq!(0, optim.in_flight.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn test_image_optimize_global_pixel_budget_and_webp_quality() {
        use pingora::cache::{CachePhase, MemCache};
        static MEM_CACHE: LazyLock<MemCache> = LazyLock::new(MemCache::new);

        // 1. PixelBudgetGuard allows a solitary image even above limit when idle,
        //    rejects concurrent additions over limit, and releases on drop.
        let counter: &'static AtomicUsize =
            Box::leak(Box::new(AtomicUsize::new(0)));
        let solitary = PixelBudgetGuard::try_acquire(counter, 120, 100);
        assert_eq!(true, solitary.is_some());
        assert_eq!(120, counter.load(Ordering::Acquire));
        assert_eq!(
            true,
            PixelBudgetGuard::try_acquire(counter, 1, 100).is_none()
        );
        drop(solitary);
        assert_eq!(0, counter.load(Ordering::Acquire));

        let g1 = PixelBudgetGuard::try_acquire(counter, 60, 100).unwrap();
        assert_eq!(60, counter.load(Ordering::Acquire));
        assert_eq!(
            true,
            PixelBudgetGuard::try_acquire(counter, 50, 100).is_none()
        );
        let g2 = PixelBudgetGuard::try_acquire(counter, 40, 100).unwrap();
        assert_eq!(100, counter.load(Ordering::Acquire));
        drop(g1);
        assert_eq!(40, counter.load(Ordering::Acquire));
        drop(g2);
        assert_eq!(0, counter.load(Ordering::Acquire));

        // 2. When global pixel budget is already saturated, handle_upstream_response
        //    fails open (`Unchanged` + `NoCacheReason::Deferred`) without altering headers.
        let mut optim = ImageOptim::try_from(
            &toml::from_str::<PluginConf>(
                "category = \"image_optim\"\noutput_types = \"webp\"\nwebp_quality = 70",
            )
            .unwrap(),
        )
        .unwrap();
        let plugin_pixels: &'static AtomicUsize =
            Box::leak(Box::new(AtomicUsize::new(0)));
        optim.global_pixels = plugin_pixels;
        optim.max_global_pixels = 64;
        assert_eq!(70, optim.webp_quality);

        let held =
            PixelBudgetGuard::try_acquire(plugin_pixels, 64, 64).unwrap();
        let mut s_sat = new_session("image/webp").await;
        s_sat.cache.enable(&*MEM_CACHE, None, None, None, None);
        let mut ctx_sat = Ctx::default();
        let mut resp_sat = ResponseHeader::build(200, None).unwrap();
        resp_sat.insert_header("content-type", "image/png").unwrap();
        resp_sat.insert_header("content-length", "256").unwrap();
        assert_eq!(
            ResponsePluginResult::Unchanged,
            optim
                .handle_upstream_response(
                    &mut s_sat,
                    &mut ctx_sat,
                    &mut resp_sat
                )
                .unwrap()
        );
        assert_eq!(
            CachePhase::Disabled(NoCacheReason::Deferred),
            s_sat.cache.phase()
        );
        assert_eq!(
            Some("image/png"),
            resp_sat
                .headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
        );

        // 3. Even if `handle_upstream_response` passed while under budget (e.g. 40/64),
        //    an image whose header dimensions (8x6 = 48 pixels -> 40 + 48 > 64) exceed the
        //    remaining pixel budget rejects decoding cleanly and falls back to `original`.
        drop(held);
        let held_partial =
            PixelBudgetGuard::try_acquire(plugin_pixels, 40, 64).unwrap();
        let mut s_mid = new_session("image/webp").await;
        s_mid.cache.enable(&*MEM_CACHE, None, None, None, None);
        let mut ctx_mid = Ctx::default();
        let mut resp_mid = ResponseHeader::build(200, None).unwrap();
        resp_mid.insert_header("content-type", "image/png").unwrap();
        assert_eq!(
            ResponsePluginResult::Modified,
            optim
                .handle_upstream_response(
                    &mut s_mid,
                    &mut ctx_mid,
                    &mut resp_mid
                )
                .unwrap()
        );
        let png = Bytes::from(sample_png());
        let mut body_mid = Some(png.clone());
        assert_eq!(
            ResponseBodyPluginResult::FullyReplaced,
            optim
                .handle_upstream_response_body(
                    &mut s_mid,
                    &mut ctx_mid,
                    &mut body_mid,
                    true,
                )
                .unwrap()
        );
        assert_eq!(Some(png.clone()), body_mid);
        assert_eq!(40, plugin_pixels.load(Ordering::Acquire));
        assert_eq!(
            CachePhase::Disabled(NoCacheReason::Deferred),
            s_mid.cache.phase()
        );

        // Passthrough on > MAX_IMAGE_SIZE also disables active cache write.
        let mut s_big = new_session("image/webp").await;
        s_big.cache.enable(&*MEM_CACHE, None, None, None, None);
        let mut ctx_big = Ctx::default();
        let mut resp_big = ResponseHeader::build(200, None).unwrap();
        resp_big.insert_header("content-type", "image/png").unwrap();
        optim
            .handle_upstream_response(&mut s_big, &mut ctx_big, &mut resp_big)
            .unwrap();
        let mut chunk_big = Some(Bytes::from(vec![0u8; MAX_IMAGE_SIZE + 1]));
        optim
            .handle_upstream_response_body(
                &mut s_big,
                &mut ctx_big,
                &mut chunk_big,
                false,
            )
            .unwrap();
        assert_eq!(
            CachePhase::Disabled(NoCacheReason::Deferred),
            s_big.cache.phase()
        );

        // 4. Releasing the global guard lets the next request encode lossy WebP (`webp_quality = 70`).
        drop(held_partial);
        assert_eq!(0, plugin_pixels.load(Ordering::Acquire));
        let mut s_ok = new_session("image/webp").await;
        let mut ctx_ok = Ctx::default();
        let mut resp_ok = ResponseHeader::build(200, None).unwrap();
        resp_ok.insert_header("content-type", "image/png").unwrap();
        assert_eq!(
            ResponsePluginResult::Modified,
            optim
                .handle_upstream_response(&mut s_ok, &mut ctx_ok, &mut resp_ok)
                .unwrap()
        );
        let mut body_ok = Some(png);
        assert_eq!(
            ResponseBodyPluginResult::FullyReplaced,
            optim
                .handle_upstream_response_body(
                    &mut s_ok,
                    &mut ctx_ok,
                    &mut body_ok,
                    true,
                )
                .unwrap()
        );
        assert_eq!(
            Some(image::ImageFormat::WebP),
            image::guess_format(&body_ok.unwrap()).ok()
        );
        assert_eq!(0, plugin_pixels.load(Ordering::Acquire));
    }
}
