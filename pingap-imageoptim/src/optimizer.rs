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

use crate::quantize::quantize;
use image::ImageEncoder;
use image::codecs::avif;
use image::codecs::webp as image_webp;
use image::{ImageFormat, ImageReader, Limits, RgbaImage};
use lodepng::Bitmap;
use rgb::{ComponentBytes, RGBA8};
use snafu::{ResultExt, Snafu};
use std::{ffi::OsStr, io::Cursor};

/// The longest side of an image that is converted.
pub(crate) const MAX_DIMENSION: u32 = 16_384;
/// Maximum side supported by libwebp.
const WEBP_MAX_DIMENSION: u32 = 16_383;
/// The most pixels of an image that is converted: an 8K frame fits, and
/// decoded it takes 160MB at four bytes a pixel.
pub(crate) const MAX_PIXELS: u64 = 40_000_000;

#[derive(Debug, Snafu)]
pub enum ImageError {
    #[snafu(display("Image format is not supported"))]
    NotSupported,
    #[snafu(display("Image is too large, {width}x{height}"))]
    TooLarge { width: u32, height: u32 },
    #[snafu(display(
        "Global pixel budget exceeded, pixels:{pixels}, limit:{limit}"
    ))]
    PixelBudgetExceeded { pixels: usize, limit: usize },
    #[snafu(display(
        "Handle image fail, category:{category}, message:{source}"
    ))]
    Image {
        category: String,
        source: image::ImageError,
    },
    #[snafu(display("Handle webp encode fail, {code:?}"))]
    Webp { code: ::webp::WebPEncodingError },
    #[snafu(display("Image of {width}x{height} has {pixels} pixels"))]
    Size {
        width: usize,
        height: usize,
        pixels: usize,
    },
    #[snafu(display(
        "Handle image fail, category:{category}, message:{source}"
    ))]
    LodePNG {
        category: String,
        source: lodepng::Error,
    },

    #[snafu(display("Io fail, {source}"))]
    Io { source: std::io::Error },
}

type Result<T, E = ImageError> = std::result::Result<T, E>;

pub struct ImageInfo {
    // rgba像素
    pub buffer: Vec<RGBA8>,
    /// Width in pixels
    pub width: usize,
    /// Height in pixels
    pub height: usize,
}

impl From<Bitmap<RGBA8>> for ImageInfo {
    fn from(info: Bitmap<RGBA8>) -> Self {
        ImageInfo {
            buffer: info.buffer,
            width: info.width,
            height: info.height,
        }
    }
}

impl From<RgbaImage> for ImageInfo {
    fn from(img: RgbaImage) -> Self {
        let width = img.width() as usize;
        let height = img.height() as usize;
        let raw_buffer: Vec<u8> = img.into_raw();
        let buffer: Vec<RGBA8> = bytemuck::cast_vec(raw_buffer);

        ImageInfo {
            buffer,
            width,
            height,
        }
    }
}

/// Parsed image header dimensions validated before allocating a pixel buffer.
pub(crate) struct ImageHeader {
    format: ImageFormat,
    pub(crate) pixels: usize,
}

/// Reads the container header and validates dimensions before decoding pixels.
pub(crate) fn inspect_image(data: &[u8], ext: &str) -> Result<ImageHeader> {
    let format = image::guess_format(data).or_else(|_| {
        ImageFormat::from_extension(OsStr::new(ext))
            .ok_or(ImageError::NotSupported)
    })?;
    let (width, height) = ImageReader::with_format(Cursor::new(data), format)
        .into_dimensions()
        .context(ImageSnafu {
            category: "load_image",
        })?;
    let pixels_u64 = u64::from(width) * u64::from(height);
    if width == 0
        || height == 0
        || width > MAX_DIMENSION
        || height > MAX_DIMENSION
        || pixels_u64 > MAX_PIXELS
    {
        return Err(ImageError::TooLarge { width, height });
    }
    let pixels = usize::try_from(pixels_u64)
        .map_err(|_| ImageError::TooLarge { width, height })?;
    Ok(ImageHeader { format, pixels })
}

/// Decodes `data` into RGBA pixels using a previously validated [`ImageHeader`].
pub(crate) fn decode_image(
    data: &[u8],
    header: &ImageHeader,
) -> Result<ImageInfo> {
    let mut reader = ImageReader::with_format(Cursor::new(data), header.format);
    // The decoder's own working memory, on top of the pixels.
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_DIMENSION);
    limits.max_image_height = Some(MAX_DIMENSION);
    limits.max_alloc = Some(MAX_PIXELS * 8);
    reader.limits(limits);
    let di = reader.decode().context(ImageSnafu {
        category: "load_image",
    })?;
    Ok(di.into_rgba8().into())
}

#[cfg(test)]
pub(crate) fn load_image(data: &[u8], ext: &str) -> Result<ImageInfo> {
    let header = inspect_image(data, ext)?;
    decode_image(data, &header)
}

/// Encodes the image as a png of a palette, 256 colours at most. The
/// pixels are given up for it: they are premultiplied where they are.
pub(crate) fn optimize_png(
    mut info: ImageInfo,
    quality: u8,
) -> Result<Vec<u8>> {
    let width = info.width;
    let height = info.height;
    let (palette, pixels) = quantize(&mut info.buffer, width, height, quality)
        .ok_or(ImageError::Size {
            width,
            height,
            pixels: info.buffer.len(),
        })?;
    // Only the entries are needed from here on.
    drop(info);

    let mut enc = lodepng::Encoder::new();
    enc.set_palette(&palette).context(LodePNGSnafu {
        category: "png_encoder",
    })?;

    let buf = enc.encode(&pixels, width, height).context(LodePNGSnafu {
        category: "png_encode",
    })?;

    Ok(buf)
}

pub(crate) fn optimize_jpeg(info: &ImageInfo, quality: u8) -> Result<Vec<u8>> {
    let mut comp = mozjpeg::Compress::new(mozjpeg::ColorSpace::JCS_EXT_RGBA);
    comp.set_size(info.width, info.height);
    comp.set_quality(quality as f32);
    let mut comp = comp
        .start_compress(Vec::with_capacity(info.buffer.len() * 3 / 4))
        .context(IoSnafu {})?;

    comp.write_scanlines(info.buffer.as_bytes())
        .context(IoSnafu {})?;

    let data = comp.finish().context(IoSnafu {})?;
    Ok(data)
}

pub(crate) fn optimize_avif(
    info: &ImageInfo,
    quality: u8,
    speed: u8,
) -> Result<Vec<u8>> {
    let mut w = Vec::with_capacity(info.buffer.len() / 2);
    let mut sp = speed;
    if sp == 0 {
        sp = 3;
    }

    let img = avif::AvifEncoder::new_with_speed_quality(&mut w, sp, quality);
    img.write_image(
        info.buffer.as_bytes(),
        info.width as u32,
        info.height as u32,
        image::ColorType::Rgba8.into(),
    )
    .context(ImageSnafu {
        category: "avif_encode",
    })?;

    Ok(w)
}

pub(crate) fn optimize_webp(info: &ImageInfo, quality: u8) -> Result<Vec<u8>> {
    let width =
        u32::try_from(info.width).map_err(|_| ImageError::TooLarge {
            width: u32::MAX,
            height: u32::MAX,
        })?;
    let height =
        u32::try_from(info.height).map_err(|_| ImageError::TooLarge {
            width: u32::MAX,
            height: u32::MAX,
        })?;
    if quality >= 100 {
        let mut w = Vec::with_capacity(info.buffer.len() / 2);
        let img = image_webp::WebPEncoder::new_lossless(&mut w);
        img.encode(
            info.buffer.as_bytes(),
            width,
            height,
            image::ColorType::Rgba8.into(),
        )
        .context(ImageSnafu {
            category: "webp_encode",
        })?;
        return Ok(w);
    }
    if width > WEBP_MAX_DIMENSION || height > WEBP_MAX_DIMENSION {
        return Err(ImageError::TooLarge { width, height });
    }
    let encoder =
        ::webp::Encoder::from_rgba(info.buffer.as_bytes(), width, height);
    let encoded = encoder
        .encode_simple(false, f32::from(quality))
        .map_err(|code| ImageError::Webp { code })?;
    Ok(encoded.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageEncoder, RgbaImage};
    use pretty_assertions::assert_eq;

    fn sample() -> RgbaImage {
        RgbaImage::from_fn(4, 3, |x, y| {
            image::Rgba([(x * 60) as u8, (y * 80) as u8, 0, 255])
        })
    }

    /// `image` is pulled with `default-features = false`, so every decoder this
    /// crate needs has to be listed explicitly. Decoding is what breaks if one
    /// is missing, and it breaks at runtime rather than at compile time, so
    /// pin the four formats the plugin accepts.
    #[test]
    fn test_every_supported_format_decodes() {
        let img = sample();

        let mut png = Vec::new();
        image::codecs::png::PngEncoder::new(&mut png)
            .write_image(img.as_raw(), 4, 3, image::ExtendedColorType::Rgba8)
            .unwrap();

        let mut jpeg = Vec::new();
        image::codecs::jpeg::JpegEncoder::new(&mut jpeg)
            .write_image(
                image::DynamicImage::ImageRgba8(img.clone())
                    .to_rgb8()
                    .as_raw(),
                4,
                3,
                image::ExtendedColorType::Rgb8,
            )
            .unwrap();

        let mut webp = Vec::new();
        image::codecs::webp::WebPEncoder::new_lossless(&mut webp)
            .encode(img.as_raw(), 4, 3, image::ExtendedColorType::Rgba8)
            .unwrap();

        for (ext, data) in [("png", &png), ("jpeg", &jpeg), ("webp", &webp)] {
            let info = load_image(data, ext)
                .unwrap_or_else(|e| panic!("{ext} failed to decode: {e}"));
            assert_eq!(4, info.width, "{ext}");
            assert_eq!(3, info.height, "{ext}");
        }
    }

    /// Regression: the size in the header is checked before the pixels are
    /// decoded. A small file describing a huge image used to be decoded in
    /// full.
    #[test]
    fn test_oversized_image_is_refused() {
        // A png that announces 60000x60000 and has next to no data: 14GB
        // of pixels if anything went on to decode it.
        let chunk = |kind: &[u8; 4], data: &[u8]| {
            let mut body = kind.to_vec();
            body.extend_from_slice(data);
            let mut chunk = (data.len() as u32).to_be_bytes().to_vec();
            chunk.extend_from_slice(&body);
            chunk.extend_from_slice(&crc32(&body).to_be_bytes());
            chunk
        };
        let mut ihdr = 60_000u32.to_be_bytes().to_vec();
        ihdr.extend_from_slice(&60_000u32.to_be_bytes());
        // 8 bit rgba, default compression, filter and interlace
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        png.extend(chunk(b"IHDR", &ihdr));
        // an empty zlib stream
        png.extend(chunk(b"IDAT", &[0x78, 0x9c, 0x03, 0, 0, 0, 0, 1]));
        png.extend(chunk(b"IEND", &[]));

        let err = load_image(&png, "png").err().unwrap().to_string();
        assert_eq!("Image is too large, 60000x60000", err);

        // One pixel over the longest side, and a real image this time.
        let width = MAX_DIMENSION + 1;
        let mut png = Vec::new();
        image::codecs::png::PngEncoder::new(&mut png)
            .write_image(
                &vec![0u8; width as usize],
                width,
                1,
                image::ExtendedColorType::L8,
            )
            .unwrap();
        let err = load_image(&png, "png").err().unwrap().to_string();
        assert_eq!(format!("Image is too large, {width}x1"), err);
    }

    /// The crc of a png chunk.
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for byte in data {
            crc ^= *byte as u32;
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    /// The colours of an image that has few of them are the ones it had,
    /// what was clear is clear, and an image of many colours comes out
    /// with a palette.
    #[test]
    fn test_png_is_encoded_from_a_palette() {
        let mut img = sample();
        img.put_pixel(0, 0, image::Rgba([10, 20, 30, 0]));
        img.put_pixel(1, 0, image::Rgba([200, 100, 50, 128]));
        let out = optimize_png(img.clone().into(), 100).unwrap();

        let back = load_image(&out, "png").unwrap();
        assert_eq!((4, 3), (back.width, back.height));
        for (at, (pixel, was)) in
            back.buffer.iter().zip(img.pixels()).enumerate()
        {
            let [r, g, b, a] = was.0;
            match at {
                // nothing of it was seen, so its colour is not kept
                0 => assert_eq!(RGBA8::new(0, 0, 0, 0), *pixel),
                // half seen: as near as its alpha tells colours apart
                1 => assert_eq!(RGBA8::new(199, 100, 50, 128), *pixel),
                _ => assert_eq!(RGBA8::new(r, g, b, a), *pixel, "{at}"),
            }
        }

        // An image of many colours, none of them twice in a row: smaller
        // than with every colour kept, and of the same size.
        let wide = RgbaImage::from_fn(320, 200, |x, y| {
            let grain = (x * 7919 + y * 104_729) % 61;
            image::Rgba([
                (x * 190 / 320 + grain) as u8,
                (y * 190 / 200 + grain) as u8,
                (90 + grain) as u8,
                255,
            ])
        });
        let mut plain = Vec::new();
        image::codecs::png::PngEncoder::new(&mut plain)
            .write_image(
                wide.as_raw(),
                320,
                200,
                image::ExtendedColorType::Rgba8,
            )
            .unwrap();
        let out = optimize_png(wide.into(), 90).unwrap();
        assert_eq!(true, out.len() < plain.len(), "{}", out.len());
        // the colour type of the header: 3 is a palette
        assert_eq!(b"IHDR", &out[12..16]);
        assert_eq!(3, out[25]);
        let back = load_image(&out, "png").unwrap();
        assert_eq!((320, 200), (back.width, back.height));
    }

    /// avif is the encoder that keeps rav1e - and therefore paste
    /// (RUSTSEC-2024-0436) - in the tree, so make sure it is actually used.
    #[test]
    fn test_avif_encodes() {
        let info: ImageInfo = sample().into();
        let out = optimize_avif(&info, 60, 10).unwrap();
        assert!(!out.is_empty());
        assert_eq!(
            Some(image::ImageFormat::Avif),
            image::guess_format(&out).ok()
        );
    }

    #[test]
    fn test_webp_lossy_and_lossless() {
        // Smooth multi-thousand-color image with organic gradients (not a small
        // modulo palette) so lossy WebP achieves clear size reductions over lossless.
        let wide = RgbaImage::from_fn(240, 160, |x, y| {
            let fx = f32::from(x as u16) / 240.0;
            let fy = f32::from(y as u16) / 160.0;
            let wave = ((fx * 12.0).sin() * (fy * 10.0).cos() * 24.0) as i32;
            let r =
                (i32::from(x as u16) * 255 / 240 + wave).clamp(0, 255) as u8;
            let g =
                (i32::from(y as u16) * 255 / 160 - wave).clamp(0, 255) as u8;
            let b = (((i32::from(x as u16) + i32::from(y as u16)) * 255 / 400)
                + wave / 2)
                .clamp(0, 255) as u8;
            image::Rgba([r, g, b, 255])
        });
        let info: ImageInfo = wide.into();
        let lossless = optimize_webp(&info, 100).unwrap();
        let lossy_80 = optimize_webp(&info, 80).unwrap();
        let lossy_30 = optimize_webp(&info, 30).unwrap();
        for encoded in [&lossless, &lossy_80, &lossy_30] {
            assert_eq!(
                Some(image::ImageFormat::WebP),
                image::guess_format(encoded).ok()
            );
            let decoded = load_image(encoded, "webp").unwrap();
            assert_eq!((240, 160), (decoded.width, decoded.height));
        }
        assert!(
            lossy_80.len() < lossless.len(),
            "lossy_80={} lossless={}",
            lossy_80.len(),
            lossless.len()
        );
        assert!(
            lossy_30.len() < lossy_80.len(),
            "lossy_30={} lossy_80={}",
            lossy_30.len(),
            lossy_80.len()
        );

        // WEBP_MAX_DIMENSION (16383): 16384x1 succeeds lossless (VP8L) and fails lossy with TooLarge.
        let edge_rgba =
            RgbaImage::from_raw(16_384, 1, vec![0u8; 16_384 * 4]).unwrap();
        let edge_info: ImageInfo = edge_rgba.into();
        assert_eq!(true, optimize_webp(&edge_info, 100).is_ok());
        assert_eq!(
            true,
            matches!(
                optimize_webp(&edge_info, 80),
                Err(ImageError::TooLarge {
                    width: 16_384,
                    height: 1
                })
            )
        );
    }
}
