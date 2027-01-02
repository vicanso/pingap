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

//! Embedded static Admin UI assets and gzip response compression cache.

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::{HeaderValue, StatusCode, header};
use parking_lot::RwLock;
use pingap_core::HttpResponse;
use rust_embed::{EmbeddedFile, RustEmbed};
use std::borrow::Cow;
use std::collections::HashMap;
use std::io::Write;
use std::sync::LazyLock;
use std::time::Duration;
use substring::Substring;

#[derive(RustEmbed)]
#[folder = "dist/"]
pub(super) struct AdminAsset;

/// A file of the admin UI, how long it may be cached, and whether the
/// client takes gzip.
pub struct EmbeddedStaticFile(pub Option<EmbeddedFile>, pub Duration, pub bool);

/// The gzip form of the embedded files, by the hash of their content, each
/// made the first time it is asked for.
///
/// It used to be made for every request: a few hundred kilobytes of
/// javascript put through gzip at its highest level on a worker thread,
/// each time a browser opened the admin.
static GZIPPED: LazyLock<RwLock<HashMap<[u8; 32], Bytes>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

/// More entries than there are files means the files are changing under a
/// debug build, which reads them from disk: start over.
const GZIPPED_LIMIT: usize = 256;

fn gzipped(file: &EmbeddedFile) -> Option<Bytes> {
    let key = file.metadata.sha256_hash();
    let cached = GZIPPED.read().get(&key).cloned();
    if cached.is_some() {
        return cached;
    }
    let mut encoder = GzEncoder::new(vec![], Compression::best());
    encoder.write_all(&file.data).ok()?;
    let data = Bytes::from(encoder.finish().ok()?);
    let mut cache = GZIPPED.write();
    if cache.len() >= GZIPPED_LIMIT {
        cache.clear();
    }
    cache.insert(key, data.clone());
    Some(data)
}

/// Text is worth compressing; an image or a font is compressed already.
fn is_compressible(mime_type: &str) -> bool {
    mime_type.starts_with("text/")
        || ["javascript", "json", "xml"]
            .iter()
            .any(|kind| mime_type.contains(kind))
}

impl From<EmbeddedStaticFile> for HttpResponse {
    fn from(value: EmbeddedStaticFile) -> Self {
        let Some(file) = value.0 else {
            return HttpResponse::not_found("Not Found");
        };
        // generate content hash
        let str = &hex::encode(file.metadata.sha256_hash())[0..8];
        let mime_type = file.metadata.mimetype();
        // cut hash and file length as etag
        let entity_tag = format!(r#""{:x}-{str}""#, file.data.len());
        // html set no-cache
        let max_age = if mime_type.contains("text/html") {
            0
        } else {
            value.1.as_secs()
        };

        let mut headers = vec![];
        if let Ok(value) = HeaderValue::from_str(mime_type) {
            headers.push((header::CONTENT_TYPE, value));
        }
        if let Ok(value) = HeaderValue::from_str(&entity_tag) {
            headers.push((header::ETAG, value));
        }

        // Compressed for a client that takes gzip - it used to be sent to
        // one that does not as well - and only what gains from it.
        let mut gzip_body = None;
        if file.data.len() > 1024 && is_compressible(mime_type) {
            headers.push((
                header::VARY,
                HeaderValue::from_static("Accept-Encoding"),
            ));
            if value.2 {
                gzip_body = gzipped(&file);
            }
        }
        let body = match gzip_body {
            Some(data) => {
                headers.push((
                    header::CONTENT_ENCODING,
                    HeaderValue::from_static("gzip"),
                ));
                data
            },
            // A release build has the file in the binary: nothing to copy.
            None => match file.data {
                Cow::Borrowed(data) => Bytes::from_static(data),
                Cow::Owned(data) => Bytes::from(data),
            },
        };

        HttpResponse {
            status: StatusCode::OK,
            body,
            max_age: Some(max_age as u32),
            headers: Some(headers),
            ..Default::default()
        }
    }
}

pub(super) fn static_file(path: &str, gzip: bool) -> HttpResponse {
    let mut file = path.substring(1, path.len());
    if file.is_empty() {
        file = "index.html";
    }
    EmbeddedStaticFile(
        AdminAsset::get(file),
        Duration::from_secs(365 * 24 * 3600),
        gzip,
    )
    .into()
}
