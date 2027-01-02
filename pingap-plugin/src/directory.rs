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

mod autoindex;
mod range_cond;
#[cfg(test)]
mod tests;

use super::{
    Error, accepts_encoding, get_bool_conf, get_hash_key, get_step_conf_in,
    get_str_conf, get_str_slice_conf,
};
use async_trait::async_trait;
use autoindex::get_autoindex_html;
use bytesize::ByteSize;
use http::{HeaderValue, StatusCode, header};
use path_absolutize::Absolutize;
use pingap_config::{PluginCategory, PluginConf};
use pingap_core::{Ctx, HTTP_HEADER_CONTENT_TEXT, Plugin, PluginStep};
use pingap_core::{
    HttpChunkResponse, HttpHeader, HttpResponse, RequestPluginResult,
    convert_headers,
};
use pingap_util::parse_duration;
use pingora::proxy::Session;
use range_cond::{
    RangeRequest, etag_matches, http_date, if_range_holds, parse_http_date,
    parse_range_header,
};
use std::borrow::Cow;
use std::fs::Metadata;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::LazyLock;
use std::time::UNIX_EPOCH;
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tracing::debug;
use urlencoding::decode;

type Result<T, E = Error> = std::result::Result<T, E>;

/// The smallest streaming chunk; smaller values only add syscalls.
const MIN_CHUNK_SIZE: u64 = 4096;

/// A coding a file may be kept in next to itself: `app.js.br` beside
/// `app.js`, see `Directory::precompressed`.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Precompressed {
    /// The `Content-Encoding`, as `Accept-Encoding` names it.
    coding: &'static str,
    /// What the name of the encoded file ends in.
    extension: &'static str,
}

impl Precompressed {
    fn from_name(name: &str) -> Option<Self> {
        let (coding, extension) = match name {
            "br" => ("br", "br"),
            "gzip" => ("gzip", "gz"),
            "zstd" => ("zstd", "zst"),
            _ => return None,
        };
        Some(Self { coding, extension })
    }
}

/// When the file was last changed, in seconds since the epoch.
fn modified_secs(meta: &Metadata) -> Option<u64> {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|elapsed| elapsed.as_secs())
        .filter(|secs| *secs > 0)
}

/// Whether `file`, under `root`, is in a place that begins with a dot:
/// `.env`, anything below `.git/`. `.well-known` is not one of them, it is
/// there to be asked for.
fn is_hidden(file: &Path, root: &Path) -> bool {
    file.strip_prefix(root).is_ok_and(|relative| {
        relative.components().any(|component| match component {
            Component::Normal(name) => {
                let name = name.to_string_lossy();
                name.starts_with('.') && name != ".well-known"
            },
            _ => false,
        })
    })
}

/// Makes the `Vary` of `headers` name `Accept-Encoding`: added to the one
/// that is there, or as a header of its own. Of several `Vary` in the
/// list the last is the one that is sent, so that is the one looked at.
fn vary_by_accept_encoding(headers: &mut Vec<HttpHeader>) {
    let Some((_, vary)) = headers
        .iter_mut()
        .rev()
        .find(|(name, _)| *name == header::VARY)
    else {
        headers
            .push((header::VARY, HeaderValue::from_static("Accept-Encoding")));
        return;
    };
    let Ok(current) = vary.to_str() else {
        return;
    };
    let covered = current.split(',').map(str::trim).any(|name| {
        name == "*" || name.eq_ignore_ascii_case("accept-encoding")
    });
    if !covered
        && let Ok(value) =
            HeaderValue::from_str(&format!("{current}, Accept-Encoding"))
    {
        *vary = value;
    }
}

/// Whether the error says that there is no such file, as opposed to one
/// that cannot be read.
fn is_missing(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// The redirect for a directory asked for without its closing slash, from
/// the uri the client used.
///
/// Its index page was served under that address, and every relative link
/// of the page - the entries of a listing included - then resolved one
/// level up. The target is relative, the last segment plus the slash, so
/// it is right as well when a proxy in front has taken a prefix off.
fn redirect_to_directory(uri: &http::Uri) -> HttpResponse {
    let name = uri.path().rsplit('/').next().unwrap_or_default();
    let mut target = format!("./{name}/");
    if let Some(query) = uri.query() {
        target.push('?');
        target.push_str(query);
    }
    match HeaderValue::from_str(&target) {
        Ok(value) => HttpResponse::builder(StatusCode::MOVED_PERMANENTLY)
            .header((header::LOCATION, value))
            .finish(),
        Err(_) => HttpResponse::not_found("Not Found"),
    }
}

#[derive(Default)]
pub struct Directory {
    // Root directory path from which files will be served
    // Can be absolute or relative path
    path: PathBuf,

    // Default index file to serve when requesting directory root
    // Usually "index.html", must start with "/"
    index: String,

    // When true, generates HTML directory listings for folders
    // When false, returns 404 for directory requests (unless index file exists)
    autoindex: bool,

    // Size of chunks when streaming large files
    // If None or 0, defaults to 4096 bytes
    // Files smaller than chunk_size are sent in single response
    chunk_size: Option<usize>,

    // Cache-Control max-age directive in seconds
    // Controls how long browsers should cache the response
    max_age: Option<u32>,

    // When true, adds "private" to Cache-Control header
    // Prevents caching by shared caches (e.g., CDNs)
    cache_private: Option<bool>,

    // Character set for text/* content types
    // e.g., "utf-8", appended to Content-Type header
    charset: Option<String>,

    // Plugin execution phase (request or proxy_upstream)
    plugin_step: PluginStep,

    // Additional HTTP headers to include in responses
    headers: Option<Vec<HttpHeader>>,

    // When true, adds Content-Disposition: attachment
    // Forces browser to download rather than display inline
    download: bool,

    // When false, a resolved file must still live under `path` after symlinks
    // are followed. Defaults to true, which is the historical behaviour and
    // what release-symlink layouts rely on.
    follow_symlinks: bool,

    // The file a request for something that does not exist is answered
    // with, as a 200: the page of a single page application, which has
    // routes of its own under the directory. Only for a path whose last
    // segment has no extension, so that a missing script or image is still
    // a 404 and not the page.
    fallback: Option<PathBuf>,

    // The codings a file may be kept in next to itself (`app.js.br`), in
    // the order they are preferred. A client that accepts one is sent that
    // file as it is.
    precompressed: Vec<Precompressed>,

    // Whether what begins with a dot is served: `.env`, anything below
    // `.git/`. Off unless set; `.well-known` is served either way.
    hidden: bool,

    // Unique identifier for this plugin instance
    hash_value: String,
}

/// Opens a file and reads its metadata in a single blocking task.
///
/// # Arguments
/// * `file` - Path pointing to the file to be read
///
/// # Returns
/// * `Ok((Metadata, File))` - Tuple containing file metadata and opened file handle
/// * `Err` - IO error if file cannot be opened or is a directory
///
/// # Notes
/// - Returns NotFound error if path points to a directory
/// - File is opened in read-only mode
async fn get_data(
    file: &Path,
) -> std::io::Result<(std::fs::Metadata, fs::File)> {
    let path = file.to_path_buf();
    let (meta, f) = tokio::task::spawn_blocking(move || {
        let f = std::fs::File::open(&path)?;
        let meta = f.metadata()?;
        // Don't serve directories directly
        if meta.is_dir() {
            return Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        }
        Ok((meta, f))
    })
    .await
    .map_err(std::io::Error::other)??;

    Ok((meta, fs::File::from_std(f)))
}

/// The response for a file system error: a missing file is a 404, the
/// rest (permissions, a name the file system rejects) a 500 that does not
/// echo the error.
fn io_error_response(err: &std::io::Error) -> HttpResponse {
    if err.kind() == std::io::ErrorKind::NotFound {
        HttpResponse::not_found("Not Found")
    } else {
        HttpResponse::unknown_error("File access error")
    }
}

/// Seeks to `start` on a range file, mapping any I/O failure to a sanitized
/// [`io_error_response`].
async fn seek_range_start(
    reader: &mut (impl tokio::io::AsyncSeek + Unpin),
    start: u64,
) -> std::result::Result<(), HttpResponse> {
    reader
        .seek(std::io::SeekFrom::Start(start))
        .await
        .map(|_| ())
        .map_err(|e| io_error_response(&e))
}

/// Reads a file body expected to fit in `size` bytes, mapping any I/O failure
/// to a sanitized [`io_error_response`].
async fn read_small_body(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    size: usize,
) -> std::result::Result<bytes::Bytes, HttpResponse> {
    let mut buffer = vec![0; size];
    reader
        .read_exact(&mut buffer)
        .await
        .map(|_| buffer.into())
        .map_err(|e| io_error_response(&e))
}

/// Generates response headers and determines caching behavior based on file metadata
///
/// # Arguments
/// * `file` - PathBuf of the file being served
/// * `meta` - File metadata for size and modification time
/// * `charset` - Optional character set to append to text/* content types
/// * `support_range` - Whether to add Accept-Ranges header
///
/// # Returns
/// * `(bool, usize, Vec<HttpHeader>)` where:
///   - bool: whether file is cacheable (false for HTML files)
///   - usize: file size in bytes
///   - Vec<HttpHeader>: generated headers including Content-Type and ETag
///
/// `file` is the file that was asked for and `meta` that of the file that
/// is sent, which with `coding` is the same content in that coding: the
/// type is the one of the former, the size and the validators those of the
/// latter.
fn get_cacheable_and_headers_from_meta(
    file: &PathBuf,
    meta: &Metadata,
    charset: Option<&str>,
    support_range: bool,
    coding: Option<&'static str>,
) -> (bool, usize, Vec<HttpHeader>) {
    // Guess MIME type from file extension
    let result = mime_guess::from_path(file);
    let binding = result.first_or_octet_stream();
    let mut value = binding.to_string();

    // Add charset for text/* content types
    if let Some(charset) = charset
        && value.starts_with("text/")
    {
        value = format!("{value}; charset={charset}");
    }

    // HTML files are not cacheable to ensure fresh content
    let cacheable = !value.contains("text/html");

    // Build basic headers (Content-Type)
    let mut headers = if let Ok(value) = HeaderValue::from_str(&value) {
        vec![(header::CONTENT_TYPE, value)]
    } else {
        vec![]
    };

    let size = meta.len() as usize;

    // Generate ETag based on file size and modification time. The coding
    // is part of it: the same file in another coding is another answer,
    // and a cache must not take one for the other.
    if let Some(value) = modified_secs(meta) {
        let etag = match coding {
            Some(coding) => format!(r###"W/"{size:x}-{value:x}-{coding}""###),
            None => format!(r###"W/"{size:x}-{value:x}""###),
        };
        if let Ok(value) = HeaderValue::from_str(&etag) {
            headers.push((header::ETAG, value));
        }
        // For the clients and caches that go by the date: there was only
        // the entity tag.
        if let Some(value) =
            http_date(value).and_then(|date| HeaderValue::from_str(&date).ok())
        {
            headers.push((header::LAST_MODIFIED, value));
        }
    }
    if let Some(coding) = coding {
        headers
            .push((header::CONTENT_ENCODING, HeaderValue::from_static(coding)));
    }

    // Add Accept-Ranges header to indicate support for range requests. Not
    // on a file sent in a coding: a range is answered from the file as it
    // is, which is another representation than this one.
    if support_range && coding.is_none() {
        headers
            .push((header::ACCEPT_RANGES, HeaderValue::from_static("bytes")));
    }

    (cacheable, size, headers)
}

impl TryFrom<&PluginConf> for Directory {
    type Error = Error;

    /// Attempts to create Directory instance from plugin configuration
    ///
    /// # Arguments
    /// * `value` - Raw plugin configuration
    ///
    /// # Returns
    /// * `Result<Directory>` - Configured instance or validation error
    ///
    /// # Notes
    /// - Validates execution step (must be request or proxy_upstream)
    /// - Converts and validates all configuration parameters
    /// - Sets appropriate defaults
    fn try_from(value: &PluginConf) -> Result<Self> {
        let hash_value = get_hash_key(value);
        let category = PluginCategory::Directory.to_string();
        let invalid = |message: String| Error::Invalid {
            category: category.clone(),
            message,
        };
        let step = get_step_conf_in(
            value,
            &category,
            PluginStep::Request,
            &[PluginStep::Request, PluginStep::ProxyUpstream],
        )?;

        // A size string (`64kb`) or a plain byte count. Either used to be
        // taken as the default when it did not parse, an integer included.
        let chunk_size = match value.get("chunk_size") {
            None => MIN_CHUNK_SIZE,
            Some(raw) => match (raw.as_integer(), raw.as_str()) {
                (Some(n), _) if n >= 0 => n as u64,
                (_, Some(s)) => {
                    ByteSize::from_str(s)
                        .map_err(|e| {
                            invalid(format!("invalid chunk_size: {e}"))
                        })?
                        .0
                },
                _ => {
                    return Err(invalid(
                        "chunk_size must be a size or a byte count".to_string(),
                    ));
                },
            },
        };
        let chunk_size = Some(chunk_size.max(MIN_CHUNK_SIZE) as usize);
        let max_age = get_str_conf(value, "max_age");
        let max_age = if !max_age.is_empty() {
            Some(
                parse_duration(&max_age)
                    .map_err(|e| invalid(format!("invalid max_age: {e}")))?
                    .as_secs() as u32,
            )
        } else {
            None
        };
        let charset = get_str_conf(value, "charset");
        let charset = if !charset.is_empty() {
            Some(charset)
        } else {
            None
        };
        let headers = convert_headers(&get_str_slice_conf(value, "headers"))
            .map_err(|e| invalid(e.to_string()))?;

        let cache_private = get_bool_conf(value, "private");
        let cache_private = if cache_private { Some(true) } else { None };
        let mut index = get_str_conf(value, "index");
        if index.is_empty() {
            index = "index.html".to_string();
        }
        if !index.starts_with("/") {
            index = format!("/{index}");
        }
        let path = get_str_conf(value, "path");
        // An empty root is the prefix of every path, so the check that a
        // file is under the root passed for anything: the plugin served the
        // working directory, and `/../` whatever lies above it.
        if path.is_empty() {
            return Err(invalid("path is required".to_string()));
        }
        let path = Path::new(&pingap_util::resolve_path(&path)).to_path_buf();
        // Resolve the root once so the per-request check compares two canonical
        // paths and therefore sees through symlinks. A root that does not exist
        // yet keeps its literal path; the lexical check still applies.
        let path = std::fs::canonicalize(&path).unwrap_or(path);

        // `follow_symlinks` defaults to true so an existing deployment that
        // symlinks content into the served tree keeps working.
        let follow_symlinks = !value.contains_key("follow_symlinks")
            || get_bool_conf(value, "follow_symlinks");

        // A file of the directory, named from its root like a request
        // names one.
        let fallback = get_str_conf(value, "fallback");
        let fallback = if fallback.is_empty() {
            None
        } else {
            let file = path
                .join(fallback.trim_start_matches('/'))
                .absolutize()
                .map(|file| file.to_path_buf())
                .map_err(|e| invalid(format!("invalid fallback: {e}")))?;
            if !file.starts_with(&path) || file == path {
                return Err(invalid(
                    "fallback must be a file inside path".to_string(),
                ));
            }
            Some(file)
        };
        let precompressed = get_str_slice_conf(value, "precompressed")
            .iter()
            .map(|name| {
                Precompressed::from_name(name.trim()).ok_or_else(|| {
                    invalid(format!(
                        "invalid precompressed({name}), expect br, gzip or zstd"
                    ))
                })
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(Self {
            hash_value,
            autoindex: get_bool_conf(value, "autoindex"),
            index,
            path,
            chunk_size,
            max_age,
            charset,
            cache_private,
            plugin_step: step,
            download: get_bool_conf(value, "download"),
            follow_symlinks,
            headers: Some(headers),
            fallback,
            precompressed,
            hidden: get_bool_conf(value, "hidden"),
        })
    }
}

struct StreamOptions {
    headers: Vec<HttpHeader>,
    status: StatusCode,
    cacheable: bool,
    chunk_size: usize,
}

impl Directory {
    /// Creates a new Directory plugin instance from configuration
    ///
    /// # Arguments
    /// * `params` - Plugin configuration parameters
    ///
    /// # Returns
    /// * `Result<Directory>` - Configured plugin instance or error
    ///
    /// # Notes
    /// - Validates configuration parameters
    /// - Sets default values for optional parameters
    /// - Resolves relative paths to absolute
    pub fn new(params: &PluginConf) -> Result<Self> {
        debug!(
            params = pingap_config::masked_toml(params),
            "new serve static file plugin"
        );
        Self::try_from(params)
    }

    fn apply_custom_headers(&self, file: &Path, headers: &mut Vec<HttpHeader>) {
        if self.download
            && let Some(filename) =
                file.file_name().map(|item| item.to_string_lossy())
            && let Ok(val) = HeaderValue::from_str(&format!(
                r#"attachment; filename="{filename}""#
            ))
        {
            headers.push((header::CONTENT_DISPOSITION, val));
        }
        if let Some(arr) = &self.headers {
            headers.extend(arr.clone());
        }
    }
    /// Whether `file` resolves to somewhere outside the root. Only looked
    /// at when `follow_symlinks` is off; a path that does not resolve
    /// cannot lead anywhere.
    async fn escapes_root(&self, file: &Path) -> bool {
        !self.follow_symlinks
            && fs::canonicalize(file)
                .await
                .is_ok_and(|resolved| !resolved.starts_with(&self.path))
    }
    /// The file to answer with in place of one that is not there: the
    /// `fallback`, when the request is for a path whose last segment has
    /// no extension. `/app/users/1` is a route of the page, `/app/main.js`
    /// a file that is missing.
    fn fallback_for(
        &self,
        requested: &str,
        err: &std::io::Error,
    ) -> Option<&PathBuf> {
        // A path that ends in a slash names a directory, whatever its
        // last segment looks like: `/v1.2/` is a route.
        self.fallback.as_ref().filter(|_| {
            is_missing(err)
                && (requested.ends_with('/')
                    || Path::new(requested).extension().is_none())
        })
    }
    /// The file `file` is kept as in a coding the client accepts, opened:
    /// the first of `precompressed`, in its order, that is acceptable and
    /// there. None for a request with a `Range`, which is for bytes of the
    /// file as it is.
    async fn precompressed_for(
        &self,
        session: &Session,
        file: &Path,
    ) -> Option<(&'static str, (Metadata, fs::File))> {
        if self.precompressed.is_empty() {
            return None;
        }
        let headers = &session.req_header().headers;
        if headers.contains_key(header::RANGE) {
            return None;
        }
        let accept_encoding = headers
            .get(header::ACCEPT_ENCODING)
            .and_then(|value| value.to_str().ok())?;
        for precompressed in self.precompressed.iter() {
            if !accepts_encoding(accept_encoding, precompressed.coding) {
                continue;
            }
            let mut name = file.as_os_str().to_os_string();
            name.push(".");
            name.push(precompressed.extension);
            let encoded = PathBuf::from(name);
            if self.escapes_root(&encoded).await {
                continue;
            }
            if let Ok(data) = get_data(&encoded).await {
                return Some((precompressed.coding, data));
            }
        }
        None
    }
    /// The answer to a HEAD: the headers the GET would have, `length` as
    /// the size of the body it would send, and no body. `cache` is whether
    /// the file may be cached, or `None` for an answer the GET sends
    /// without the plugin's cache headers.
    fn head_response(
        &self,
        status: StatusCode,
        mut headers: Vec<HttpHeader>,
        length: usize,
        cache: Option<bool>,
    ) -> HttpResponse {
        headers.push((header::CONTENT_LENGTH, HeaderValue::from(length)));
        HttpResponse {
            status,
            max_age: if cache == Some(true) {
                self.max_age
            } else {
                None
            },
            cache_private: cache.and(self.cache_private),
            headers: Some(headers),
            ..Default::default()
        }
    }
    async fn send_streaming_response(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        mut reader: impl tokio::io::AsyncRead + Unpin,
        opt: StreamOptions,
    ) -> pingora::Result<RequestPluginResult> {
        let mut resp = HttpChunkResponse::new(&mut reader);
        resp.chunk_size = opt.chunk_size;
        // The status goes on the wire, not only into the access log: a
        // range larger than one chunk used to be answered `200 OK` with a
        // `Content-Range`, which a client takes for the whole file.
        resp.status = opt.status;

        if opt.cacheable {
            resp.max_age = self.max_age;
        }
        resp.cache_private = self.cache_private;
        resp.headers = Some(opt.headers);
        // A `bandwidth_limit` ahead of this plugin says how fast: the
        // proxy, which keeps the pace of what an upstream sends, never
        // sees this body.
        resp.pace = ctx
            .features
            .as_mut()
            .and_then(|features| features.body_pace.take());

        ctx.state.status = Some(opt.status);
        // The proxy never sees this response, so the plugins that set
        // headers on what other plugins answer (`cors`) are asked here.
        let mut header = resp.get_response_header()?;
        pingap_core::decorate_plugin_response(session, ctx, &mut header)
            .await?;
        resp.send_with_header(session, header).await?;
        Ok(RequestPluginResult::Respond(IGNORE_RESPONSE.clone()))
    }
}

static IGNORE_RESPONSE: LazyLock<HttpResponse> =
    LazyLock::new(|| HttpResponse {
        status: StatusCode::from_u16(999).unwrap_or(StatusCode::OK),
        ..Default::default()
    });

#[async_trait]
impl Plugin for Directory {
    /// Returns unique identifier for this plugin instance
    #[inline]
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_value)
    }

    #[inline]
    fn step(&self) -> PluginStep {
        self.plugin_step
    }

    /// Handles incoming HTTP requests by serving static files
    ///
    /// # Arguments
    /// * `step` - Current execution step
    /// * `session` - HTTP session containing request details
    /// * `ctx` - Plugin context for storing state
    ///
    /// # Returns
    /// * `Result<Option<HttpResponse>>` where Some contains the response
    ///    or None if request should be handled by next plugin
    ///
    /// # Notes
    /// - Handles directory listings if autoindex enabled
    /// - Streams large files in chunks
    /// - Adds appropriate caching headers
    /// - Forces downloads if configured
    async fn handle_request(
        &self,
        step: PluginStep,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        if step != self.plugin_step {
            return Ok(RequestPluginResult::Skipped);
        }
        // Files are read, nothing else: a POST or a DELETE used to be
        // answered like a GET, with a 200 and the file. An OPTIONS is told
        // so, with a 2xx: answered by this plugin, it may be the preflight
        // of a `cors` plugin listed after it, which adds its headers to
        // the answer and needs it to be a success.
        let method = &session.req_header().method;
        if method != http::Method::GET && method != http::Method::HEAD {
            let allow = (
                header::ALLOW,
                HeaderValue::from_static("GET, HEAD, OPTIONS"),
            );
            let resp = if method == http::Method::OPTIONS {
                HttpResponse::builder(StatusCode::NO_CONTENT)
                    .header(allow)
                    .finish()
            } else {
                HttpResponse::builder(StatusCode::METHOD_NOT_ALLOWED)
                    .header(allow)
                    .header(HTTP_HEADER_CONTENT_TEXT.clone())
                    .body("Method Not Allowed")
                    .no_store()
                    .finish()
            };
            return Ok(RequestPluginResult::Respond(resp));
        }
        let path_str = session.req_header().uri.path();

        let decoded = decode(path_str).unwrap_or(Cow::Borrowed(path_str));
        let relative_path = decoded.trim_start_matches(['/', '\\']);

        let file = match self.path.join(relative_path).absolutize() {
            Ok(file) => file.to_path_buf(),
            Err(e) => {
                return Ok(RequestPluginResult::Respond(
                    HttpResponse::unknown_error(e.to_string()),
                ));
            },
        };
        let forbidden = || {
            let message = format!(
                "You do not have permission to access this resource, file: {path_str}"
            );
            HttpResponse::builder(StatusCode::FORBIDDEN)
                .body(message)
                .header(HTTP_HEADER_CONTENT_TEXT.clone())
                .no_store()
                .finish()
        };
        if !file.starts_with(&self.path) {
            return Ok(RequestPluginResult::Respond(forbidden()));
        }
        // As if it were not there: a `403` would say that it is, which is
        // why this comes before the check on where it leads.
        if !self.hidden && is_hidden(&file, &self.path) {
            return Ok(RequestPluginResult::Respond(HttpResponse::not_found(
                "Not Found",
            )));
        }
        // `absolutize` above is lexical, so it cannot see a symlink inside the
        // root that points outside it. Only enforce when the path resolves; a
        // path that does not exist cannot escape anywhere and is handled as a
        // 404 further down.
        if self.escapes_root(&file).await {
            return Ok(RequestPluginResult::Respond(forbidden()));
        }

        debug!(file = format!("{file:?}"), "static file serve");

        // One stat decides what the path is. A directory gets its listing
        // when `autoindex` is on, otherwise its `index` file: that used to
        // work for `/` alone, and `/docs/` was a 404 even with
        // `docs/index.html` in place.
        let resolved = match fs::metadata(&file).await {
            Ok(meta) if meta.is_dir() => {
                // By the address the client used, which is the one its
                // links resolve against: after a rewrite the path here is
                // another, and `/static` rewritten to `/assets` was sent
                // to `./assets/`, out of the location.
                let client_uri = ctx
                    .features
                    .as_ref()
                    .and_then(|features| features.original_uri.as_ref())
                    .unwrap_or(&session.req_header().uri);
                if !client_uri.path().ends_with('/') {
                    return Ok(RequestPluginResult::Respond(
                        redirect_to_directory(client_uri),
                    ));
                }
                if self.autoindex {
                    let resp =
                        match get_autoindex_html(&file, self.hidden).await {
                            Ok(html) => HttpResponse::html(html),
                            Err(err) => io_error_response(&err),
                        };
                    return Ok(RequestPluginResult::Respond(resp));
                }
                // The index file is a path of its own and is checked like
                // one. The check above saw the directory only, so an
                // `index.html` linking out of the root was served through
                // `/dir/` while `/dir/index.html` was refused.
                let index = file.join(self.index.trim_start_matches('/'));
                if self.escapes_root(&index).await {
                    return Ok(RequestPluginResult::Respond(forbidden()));
                }
                Ok(index)
            },
            Ok(_) => Ok(file),
            Err(err) => Err(err),
        };
        let opened = match resolved {
            Ok(file) => get_data(&file).await.map(|data| (file, data)),
            Err(err) => Err(err),
        };
        // Nothing there, a directory without its index included: the
        // fallback, where the path is one a page would route.
        let (file, (meta, f)) = match opened {
            Ok(opened) => opened,
            Err(err) => {
                let Some(fallback) = self.fallback_for(relative_path, &err)
                else {
                    return Ok(RequestPluginResult::Respond(
                        io_error_response(&err),
                    ));
                };
                if self.escapes_root(fallback).await {
                    return Ok(RequestPluginResult::Respond(forbidden()));
                }
                match get_data(fallback).await {
                    Ok(data) => (fallback.clone(), data),
                    Err(err) => {
                        return Ok(RequestPluginResult::Respond(
                            io_error_response(&err),
                        ));
                    },
                }
            },
        };
        // The same file in a coding the client takes, kept next to it.
        let (coding, meta, mut f) =
            match self.precompressed_for(session, &file).await {
                Some((coding, (meta, f))) => (Some(coding), meta, f),
                None => (None, meta, f),
            };

        // generate response headers
        let (cacheable, size, mut headers) =
            get_cacheable_and_headers_from_meta(
                &file,
                &meta,
                self.charset.as_deref(),
                true,
                coding,
            );
        self.apply_custom_headers(&file, &mut headers);
        // Which of them is sent goes by what the request accepts, whether
        // or not this one got a coded file. After the configured headers:
        // a `Vary` among them is the one that is sent, and it has to say
        // this too.
        if !self.precompressed.is_empty() {
            vary_by_accept_encoding(&mut headers);
        }

        // A client revalidating with the ETag it was given gets a 304 and
        // no body; without this every conditional request re-sent the file.
        let validator = |wanted: header::HeaderName| {
            headers
                .iter()
                .find(|(name, _)| *name == wanted)
                .and_then(|(_, value)| value.to_str().ok())
        };
        let etag = validator(header::ETAG);
        let last_modified = validator(header::LAST_MODIFIED);
        let req_headers = &session.req_header().headers;
        let if_none_match = req_headers.get(header::IF_NONE_MATCH);
        // The entity tag where the client sent one, and only without it
        // the date: a copy no older than the file is current.
        let not_modified = match (if_none_match, etag) {
            (Some(if_none_match), Some(etag)) => if_none_match
                .to_str()
                .is_ok_and(|if_none_match| etag_matches(if_none_match, etag)),
            (Some(_), None) => false,
            (None, _) => req_headers
                .get(header::IF_MODIFIED_SINCE)
                .and_then(parse_http_date)
                .zip(modified_secs(&meta))
                .is_some_and(|(since, modified)| modified <= since),
        };
        if not_modified {
            return Ok(RequestPluginResult::Respond(HttpResponse {
                status: StatusCode::NOT_MODIFIED,
                max_age: if cacheable { self.max_age } else { None },
                cache_private: self.cache_private,
                headers: Some(headers),
                ..Default::default()
            }));
        }

        let range = match req_headers
            .get(header::RANGE)
            .and_then(|v| v.to_str().ok())
        {
            Some(value)
                if if_range_holds(
                    req_headers.get(header::IF_RANGE),
                    etag,
                    last_modified,
                ) =>
            {
                parse_range_header(value, size as u64)
            },
            _ => RangeRequest::Ignored,
        };
        let chunk_size = self.chunk_size.unwrap_or(MIN_CHUNK_SIZE as usize);
        // A HEAD is answered from the metadata. It used to go the way of
        // the GET, reading the file - all of it, chunk by chunk, for a
        // large one - for a body that is never sent.
        let is_head = session.req_header().method == http::Method::HEAD;

        // handle range request
        if let RangeRequest::Unsatisfiable = range {
            if let Ok(val) = HeaderValue::from_str(&format!("bytes */{size}")) {
                headers.push((header::CONTENT_RANGE, val));
            }
            return Ok(RequestPluginResult::Respond(HttpResponse {
                status: StatusCode::RANGE_NOT_SATISFIABLE,
                headers: Some(headers),
                ..Default::default()
            }));
        }
        if let RangeRequest::Satisfiable(range) = range {
            let range_len = range.len() as usize;
            if let Ok(val) = HeaderValue::from_str(&format!(
                "bytes {}-{}/{}",
                range.start, range.end, size
            )) {
                headers.push((header::CONTENT_RANGE, val));
            }
            if is_head {
                return Ok(RequestPluginResult::Respond(self.head_response(
                    StatusCode::PARTIAL_CONTENT,
                    headers,
                    range_len,
                    Some(cacheable),
                )));
            }
            if let Err(resp) = seek_range_start(&mut f, range.start).await {
                return Ok(RequestPluginResult::Respond(resp));
            }

            if range_len <= chunk_size {
                return match read_small_body(&mut f, range_len).await {
                    // With the cache headers of the file, like the range
                    // that is streamed: a short one came without them.
                    Ok(body) => {
                        Ok(RequestPluginResult::Respond(HttpResponse {
                            status: StatusCode::PARTIAL_CONTENT,
                            max_age: if cacheable {
                                self.max_age
                            } else {
                                None
                            },
                            cache_private: self.cache_private,
                            headers: Some(headers),
                            body,
                            ..Default::default()
                        }))
                    },
                    Err(resp) => Ok(RequestPluginResult::Respond(resp)),
                };
            }
            headers
                .push((header::CONTENT_LENGTH, HeaderValue::from(range_len)));
            let limited_reader = f.take(range.len());
            return self
                .send_streaming_response(
                    session,
                    ctx,
                    limited_reader,
                    StreamOptions {
                        headers,
                        status: StatusCode::PARTIAL_CONTENT,
                        cacheable,
                        chunk_size,
                    },
                )
                .await;
        }

        if is_head {
            return Ok(RequestPluginResult::Respond(self.head_response(
                StatusCode::OK,
                headers,
                size,
                Some(cacheable),
            )));
        }

        // handle normal request
        if size <= chunk_size {
            match read_small_body(&mut f, size).await {
                // Only for what may be cached: an html page read in one piece
                // used to get the `max-age` that a streamed one, and the
                // documentation, leave out.
                Ok(body) => Ok(RequestPluginResult::Respond(HttpResponse {
                    status: StatusCode::OK,
                    max_age: if cacheable { self.max_age } else { None },
                    cache_private: self.cache_private,
                    headers: Some(headers),
                    body,
                    ..Default::default()
                })),
                Err(resp) => Ok(RequestPluginResult::Respond(resp)),
            }
        } else {
            // stream response
            headers.push((header::CONTENT_LENGTH, HeaderValue::from(size)));
            self.send_streaming_response(
                session,
                ctx,
                f,
                StreamOptions {
                    headers,
                    status: StatusCode::OK,
                    cacheable,
                    chunk_size,
                },
            )
            .await
        }
    }
}

register_plugin!("directory", Directory);
