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

use super::range::{
    MAX_SLICES_PER_REQUEST, filter_single_range_chunk, trim_slice_chunk,
    validate_slice_range,
};
use super::runtime::{
    ServerSliceRuntime, SliceRequestTemplate, apply_slice_cache_headers,
};
use super::*;
use crate::Server;
use async_trait::async_trait;
use bytes::Bytes;
use http::{StatusCode, header};
use parking_lot::Mutex;
use pingap_cache::{HttpCache, ResourcePurgeSpec, new_cache_backend};
use pingap_certificate::{DynamicCertificates, TlsCertificate};
use pingap_config::{PingapConfig, new_file_config_manager};
use pingap_core::{
    CacheResourceKeyspace, CacheSliceConfig, CacheTargetUri, Ctx, HttpResponse,
    Plugin, PluginProvider, PluginStep, RequestPluginResult, SliceSlot,
    VariantSpec,
};
use pingap_location::{Location, LocationProvider, LocationStats};
use pingap_upstream::{Upstream, UpstreamProvider};
use pingora::apps::{HttpServerOptions, ServerApp};
use pingora::cache::CachePhase;
use pingora::cache::key::CacheHashKey;
use pingora::cache::lock::{CacheKeyLock, CacheLock};
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::protocols::GetSocketDigest;
use pingora::protocols::l4::stream::Stream as L4Stream;
use pingora::proxy::{RangeType, Session, http_proxy};
use pingora::server::configuration;
use pretty_assertions::assert_eq;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn test_client_byte_range_parse_and_resolve() {
    let mut req = RequestHeader::build("GET", b"/file", None).unwrap();
    assert_eq!(ClientByteRange::None, ClientByteRange::parse(&req));

    req.insert_header("Range", "items=0-5").unwrap();
    assert_eq!(ClientByteRange::None, ClientByteRange::parse(&req));

    req.insert_header("Range", "bytes=0-3, 5-7").unwrap();
    assert_eq!(ClientByteRange::Unsatisfiable, ClientByteRange::parse(&req));

    req.insert_header("Range", "bytes=5-2").unwrap();
    assert_eq!(ClientByteRange::Unsatisfiable, ClientByteRange::parse(&req));

    req.insert_header("Range", "bytes=-0").unwrap();
    assert_eq!(ClientByteRange::Unsatisfiable, ClientByteRange::parse(&req));

    req.insert_header("Range", "bytes=2-99").unwrap();
    assert_eq!(ClientByteRange::FromTo(2, 99), ClientByteRange::parse(&req));
    assert_eq!(Ok(Some((2, 9))), ClientByteRange::FromTo(2, 99).resolve(10));
    assert_eq!(Err(()), ClientByteRange::FromTo(10, 12).resolve(10));
    assert_eq!(Err(()), ClientByteRange::FromTo(0, 0).resolve(0));

    req.insert_header("Range", "bytes=7-").unwrap();
    assert_eq!(ClientByteRange::From(7), ClientByteRange::parse(&req));
    assert_eq!(Ok(Some((7, 9))), ClientByteRange::From(7).resolve(10));
    assert_eq!(Err(()), ClientByteRange::From(10).resolve(10));

    req.insert_header("Range", "bytes=-4").unwrap();
    assert_eq!(ClientByteRange::Suffix(4), ClientByteRange::parse(&req));
    assert_eq!(Ok(Some((6, 9))), ClientByteRange::Suffix(4).resolve(10));
    assert_eq!(Ok(Some((0, 9))), ClientByteRange::Suffix(50).resolve(10));
    assert_eq!(Err(()), ClientByteRange::Suffix(4).resolve(0));
}

#[test]
fn test_parsed_content_range_and_slice_validator() {
    let mut resp = ResponseHeader::build(206, None).unwrap();
    resp.insert_header("Content-Range", "bytes 4-7/10").unwrap();
    assert_eq!(
        Some(ParsedContentRange::Bytes {
            start: 4,
            end: 7,
            total_len: 10,
        }),
        ParsedContentRange::parse(&resp)
    );

    resp.insert_header("Content-Range", "bytes */0").unwrap();
    assert_eq!(
        Some(ParsedContentRange::Unsatisfied { total_len: 0 }),
        ParsedContentRange::parse(&resp)
    );

    // Weak ETag alone is rejected; adding Last-Modified permits validation via Last-Modified.
    let mut resp = ResponseHeader::build(206, None).unwrap();
    resp.insert_header("Content-Range", "bytes 0-3/10").unwrap();
    resp.insert_header("Content-Length", "4").unwrap();
    resp.insert_header("ETag", r#"W/"weak""#).unwrap();
    assert!(SliceValidator::from_slice_response(&resp, 0, 4).is_none());

    resp.insert_header("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT")
        .unwrap();
    let (v_lm, s, e) =
        SliceValidator::from_slice_response(&resp, 0, 4).unwrap();
    assert_eq!((0, 3), (s, e));
    assert_eq!(None, v_lm.etag);
    assert!(v_lm.last_modified.is_some());

    // Strong ETag validates; non-identity Content-Encoding or mismatched length is rejected.
    let mut resp_strong = ResponseHeader::build(206, None).unwrap();
    resp_strong
        .insert_header("Content-Range", "bytes 8-9/10")
        .unwrap();
    resp_strong.insert_header("Content-Length", "2").unwrap();
    resp_strong.insert_header("ETag", r#""abc""#).unwrap();
    let (v_etag, s, e) =
        SliceValidator::from_slice_response(&resp_strong, 8, 4).unwrap();
    assert_eq!((8, 9), (s, e));
    assert!(!v_etag.matches(&v_lm));

    resp_strong
        .insert_header("Content-Encoding", "gzip")
        .unwrap();
    assert!(SliceValidator::from_slice_response(&resp_strong, 8, 4).is_none());
}

#[test]
fn test_if_range_and_chunk_trimming() {
    let mut slice_resp = ResponseHeader::build(206, None).unwrap();
    slice_resp.insert_header("ETag", r#""strong-1""#).unwrap();
    slice_resp
        .insert_header("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT")
        .unwrap();

    let mut req = RequestHeader::build("GET", b"/f", None).unwrap();
    assert!(if_range_matches(&req, &slice_resp));

    req.insert_header("If-Range", r#""strong-1""#).unwrap();
    assert!(if_range_matches(&req, &slice_resp));

    req.insert_header("If-Range", r#""strong-2""#).unwrap();
    assert!(!if_range_matches(&req, &slice_resp));

    req.insert_header("If-Range", r#"W/"strong-1""#).unwrap();
    assert!(!if_range_matches(&req, &slice_resp));

    req.insert_header("If-Range", "Wed, 21 Oct 2015 07:28:00 GMT")
        .unwrap();
    assert!(if_range_matches(&req, &slice_resp));

    let trimmed = trim_slice_chunk(Bytes::from_static(b"0123456789"), 2, 4, 8);
    assert_eq!(Some(Bytes::from_static(b"2345")), trimmed);
    assert_eq!(
        Some(Bytes::from_static(b"cd")),
        filter_single_range_chunk(
            Some(&(2..4)),
            0,
            Bytes::from_static(b"abcdef"),
        )
    );
}

#[derive(Clone, Debug)]
struct RecordedOriginReq {
    method: String,
    target: String,
    headers: HashMap<String, String>,
}

#[derive(Clone)]
enum OriginBehavior {
    Ranged {
        payload: Bytes,
        etag: Option<String>,
        last_modified: Option<String>,
        cache_control: Option<String>,
        cache_tag: Option<String>,
        rotate_after_slice0: Option<(Bytes, String)>,
    },
    RangedWithContentType {
        payload: Bytes,
        etag: Option<String>,
        last_modified: Option<String>,
        content_type: String,
    },
    RangedRotateLm {
        payload: Bytes,
        last_modified: String,
        cache_control: Option<String>,
        next_after_slice0: Option<(Bytes, String)>,
    },
    GrowOnReprobe {
        initial_416_total: usize,
        trigger_range: String,
        next_payload: Bytes,
        next_etag: String,
    },
    FixedStatus {
        status: u16,
        reason: &'static str,
        body: Bytes,
    },
    Compressed206 {
        slice_body: Bytes,
        range_body: Bytes,
        full_body: Bytes,
        etag: String,
    },
    TruncateSlice0 {
        payload: Bytes,
        etag: String,
        send_bytes: usize,
    },
    Force200 {
        payload: Bytes,
        etag: Option<String>,
    },
    Unvalidated206 {
        payload: Bytes,
        weak_etag: Option<String>,
    },
}

type OriginOverrideFn =
    Box<dyn FnMut(&RecordedOriginReq) -> Option<Vec<u8>> + Send + Sync>;

struct MockOrigin {
    behavior: Mutex<OriginBehavior>,
    requests: Mutex<Vec<RecordedOriginReq>>,
    custom_override: Mutex<Option<OriginOverrideFn>>,
}

impl MockOrigin {
    fn new_ranged(payload: &[u8], etag: &str) -> Arc<Self> {
        Arc::new(Self {
            behavior: Mutex::new(OriginBehavior::Ranged {
                payload: Bytes::copy_from_slice(payload),
                etag: Some(etag.to_string()),
                last_modified: Some(
                    "Wed, 21 Oct 2015 07:28:00 GMT".to_string(),
                ),
                cache_control: Some("max-age=60".to_string()),
                cache_tag: None,
                rotate_after_slice0: None,
            }),
            requests: Mutex::new(Vec::new()),
            custom_override: Mutex::new(None),
        })
    }

    fn set_behavior(&self, next: OriginBehavior) {
        *self.behavior.lock() = next;
    }

    fn set_custom_override(&self, handler: Option<OriginOverrideFn>) {
        *self.custom_override.lock() = handler;
    }

    fn take_requests(&self) -> Vec<RecordedOriginReq> {
        std::mem::take(&mut *self.requests.lock())
    }

    fn build_response(&self, req: &RecordedOriginReq) -> Vec<u8> {
        if let Some(handler) = self.custom_override.lock().as_mut()
            && let Some(resp) = handler(req)
        {
            return resp;
        }
        let range = req.headers.get("range").map(String::as_str);
        let mut state = self.behavior.lock();
        match &mut *state {
            OriginBehavior::Ranged {
                payload,
                etag,
                last_modified,
                cache_control,
                cache_tag,
                rotate_after_slice0,
            } => {
                let out = format_ranged_response(
                    payload,
                    range,
                    etag.as_deref(),
                    last_modified.as_deref(),
                    cache_control.as_deref(),
                    cache_tag.as_deref(),
                    None,
                    req.method == "HEAD",
                );
                if range == Some("bytes=0-3")
                    && let Some((next_payload, next_etag)) =
                        rotate_after_slice0.take()
                {
                    *payload = next_payload;
                    *etag = Some(next_etag);
                }
                out
            },
            OriginBehavior::RangedWithContentType {
                payload,
                etag,
                last_modified,
                content_type,
            } => format_ranged_response(
                payload,
                range,
                etag.as_deref(),
                last_modified.as_deref(),
                Some("max-age=60"),
                None,
                Some(content_type.as_str()),
                req.method == "HEAD",
            ),
            OriginBehavior::RangedRotateLm {
                payload,
                last_modified,
                cache_control,
                next_after_slice0,
            } => {
                let out = format_ranged_response(
                    payload,
                    range,
                    None,
                    Some(last_modified.as_str()),
                    cache_control.as_deref(),
                    None,
                    None,
                    req.method == "HEAD",
                );
                if range == Some("bytes=0-3")
                    && let Some((next_payload, next_lm)) =
                        next_after_slice0.take()
                {
                    *payload = next_payload;
                    *last_modified = next_lm;
                }
                out
            },
            OriginBehavior::GrowOnReprobe {
                initial_416_total,
                trigger_range,
                next_payload,
                next_etag,
            } => {
                if range == Some(trigger_range.as_str()) {
                    let out = format!(
                        "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{initial_416_total}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .into_bytes();
                    let payload = next_payload.clone();
                    let etag = next_etag.clone();
                    *state = OriginBehavior::Ranged {
                        payload,
                        etag: Some(etag),
                        last_modified: None,
                        cache_control: Some("max-age=60".to_string()),
                        cache_tag: None,
                        rotate_after_slice0: None,
                    };
                    out
                } else {
                    format_ranged_response(
                        next_payload,
                        range,
                        Some(next_etag.as_str()),
                        None,
                        Some("max-age=60"),
                        None,
                        None,
                        req.method == "HEAD",
                    )
                }
            },
            OriginBehavior::FixedStatus {
                status,
                reason,
                body,
            } => {
                let head = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nCache-Control: max-age=60\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let mut out = head.into_bytes();
                if req.method != "HEAD" {
                    out.extend_from_slice(body);
                }
                out
            },
            OriginBehavior::Compressed206 {
                slice_body,
                range_body,
                full_body,
                etag,
            } => {
                let is_head = req.method == "HEAD";
                if range == Some("bytes=0-3") {
                    let mut head = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-3/10\r\nContent-Length: {}\r\nContent-Encoding: gzip\r\nConnection: close\r\n",
                        slice_body.len()
                    );
                    append_common_headers(
                        &mut head,
                        Some(etag.as_str()),
                        None,
                        Some("max-age=60"),
                        None,
                        None,
                    );
                    head.push_str("\r\n");
                    let mut out = head.into_bytes();
                    if !is_head {
                        out.extend_from_slice(slice_body);
                    }
                    out
                } else if let Ok(Some((start, end))) =
                    parse_single_range_header(range, 10)
                {
                    let mut head = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/10\r\nContent-Length: {}\r\nContent-Encoding: gzip\r\nConnection: close\r\n",
                        range_body.len()
                    );
                    append_common_headers(
                        &mut head,
                        Some(etag.as_str()),
                        None,
                        Some("max-age=60"),
                        None,
                        None,
                    );
                    head.push_str("\r\n");
                    let mut out = head.into_bytes();
                    if !is_head {
                        out.extend_from_slice(range_body);
                    }
                    out
                } else {
                    let mut head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Encoding: gzip\r\nConnection: close\r\n",
                        full_body.len()
                    );
                    append_common_headers(
                        &mut head,
                        Some(etag.as_str()),
                        None,
                        Some("max-age=60"),
                        None,
                        None,
                    );
                    head.push_str("\r\n");
                    let mut out = head.into_bytes();
                    if !is_head {
                        out.extend_from_slice(full_body);
                    }
                    out
                }
            },
            OriginBehavior::TruncateSlice0 {
                payload,
                etag,
                send_bytes,
            } => {
                if range == Some("bytes=0-3") {
                    let end = 3.min(payload.len().saturating_sub(1));
                    let declared_len = end + 1;
                    let actual = (*send_bytes).min(declared_len);
                    let mut head = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-{end}/{}\r\nContent-Length: {declared_len}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n",
                        payload.len()
                    );
                    append_common_headers(
                        &mut head,
                        Some(etag.as_str()),
                        None,
                        Some("max-age=60"),
                        None,
                        None,
                    );
                    head.push_str("\r\n");
                    let mut out = head.into_bytes();
                    if req.method != "HEAD" {
                        out.extend_from_slice(&payload[..actual]);
                    }
                    out
                } else {
                    format_ranged_response(
                        payload,
                        range,
                        Some(etag.as_str()),
                        None,
                        Some("max-age=60"),
                        None,
                        None,
                        req.method == "HEAD",
                    )
                }
            },
            OriginBehavior::Force200 { payload, etag } => {
                format_full_200_response(
                    payload,
                    etag.as_deref(),
                    req.method == "HEAD",
                )
            },
            OriginBehavior::Unvalidated206 { payload, weak_etag } => {
                if let Some(raw_range) = range
                    && raw_range.starts_with("bytes=0-")
                {
                    let end = (3).min(payload.len().saturating_sub(1));
                    let mut head = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-{end}/{}\r\nContent-Length: {}\r\nCache-Control: max-age=60\r\nConnection: close\r\n",
                        payload.len(),
                        end + 1
                    );
                    if let Some(we) = weak_etag {
                        head.push_str(&format!("ETag: {we}\r\n"));
                    }
                    head.push_str("\r\n");
                    let mut bytes = head.into_bytes();
                    if req.method != "HEAD" {
                        bytes.extend_from_slice(&payload[..=end]);
                    }
                    return bytes;
                }
                format_full_200_response(
                    payload,
                    weak_etag.as_deref(),
                    req.method == "HEAD",
                )
            },
        }
    }
}

fn parse_single_range_header(
    range: Option<&str>,
    total: usize,
) -> Result<Option<(usize, usize)>, ()> {
    let Some(raw) = range else {
        return Ok(None);
    };
    let Some(spec) = raw.strip_prefix("bytes=") else {
        return Ok(None);
    };
    let Some((l, r)) = spec.split_once('-') else {
        return Err(());
    };
    if total == 0 {
        return Err(());
    }
    let start = l.parse::<usize>().map_err(|_| ())?;
    if start >= total {
        return Err(());
    }
    let end = if r.is_empty() {
        total - 1
    } else {
        r.parse::<usize>().map_err(|_| ())?.min(total - 1)
    };
    (start <= end).then_some(Some((start, end))).ok_or(())
}

fn append_common_headers(
    head: &mut String,
    etag: Option<&str>,
    last_modified: Option<&str>,
    cache_control: Option<&str>,
    cache_tag: Option<&str>,
    content_type: Option<&str>,
) {
    if let Some(v) = etag {
        head.push_str(&format!("ETag: {v}\r\n"));
    }
    if let Some(v) = last_modified {
        head.push_str(&format!("Last-Modified: {v}\r\n"));
    }
    if let Some(v) = cache_control {
        head.push_str(&format!("Cache-Control: {v}\r\n"));
    }
    if let Some(v) = cache_tag {
        head.push_str(&format!("Cache-Tag: {v}\r\n"));
    }
    if let Some(v) = content_type {
        head.push_str(&format!("Content-Type: {v}\r\n"));
    }
}

#[allow(clippy::too_many_arguments)]
fn format_ranged_response(
    payload: &Bytes,
    range: Option<&str>,
    etag: Option<&str>,
    last_modified: Option<&str>,
    cache_control: Option<&str>,
    cache_tag: Option<&str>,
    content_type: Option<&str>,
    is_head: bool,
) -> Vec<u8> {
    let total = payload.len();
    match parse_single_range_header(range, total) {
        Ok(Some((start, end))) => {
            let slice = &payload[start..=end];
            let mut head = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n",
                slice.len()
            );
            append_common_headers(
                &mut head,
                etag,
                last_modified,
                cache_control,
                cache_tag,
                content_type,
            );
            head.push_str("\r\n");
            let mut out = head.into_bytes();
            if !is_head {
                out.extend_from_slice(slice);
            }
            out
        },
        Ok(None) => {
            let mut head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n"
            );
            append_common_headers(
                &mut head,
                etag,
                last_modified,
                cache_control,
                cache_tag,
                content_type,
            );
            head.push_str("\r\n");
            let mut out = head.into_bytes();
            if !is_head {
                out.extend_from_slice(payload);
            }
            out
        },
        Err(()) => format!(
            "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{total}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .into_bytes(),
    }
}

fn format_full_200_response(
    payload: &Bytes,
    etag: Option<&str>,
    is_head: bool,
) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    append_common_headers(
        &mut head,
        etag,
        None,
        Some("max-age=60"),
        None,
        None,
    );
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    if !is_head {
        out.extend_from_slice(payload);
    }
    out
}

fn parse_recorded_request(raw: &[u8]) -> Option<RecordedOriginReq> {
    let head = std::str::from_utf8(raw).ok()?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Some(RecordedOriginReq {
        method,
        target,
        headers,
    })
}

async fn read_head_bytes(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    buf
}

async fn spawn_mock_origin(
    origin: Arc<MockOrigin>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let origin = origin.clone();
            tokio::spawn(async move {
                let raw = read_head_bytes(&mut stream).await;
                let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                else {
                    return;
                };
                let Some(req) = parse_recorded_request(&raw[..pos]) else {
                    return;
                };
                origin.requests.lock().push(req.clone());
                let resp = origin.build_response(&req);
                let _ = stream.write_all(&resp).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, task)
}

struct SliceTestPlugin {
    hash: String,
    http_cache: &'static HttpCache,
    lock: Option<&'static (dyn CacheKeyLock + Send + Sync)>,
    slice_size: usize,
    namespace: Option<String>,
    default_ttl: Option<Duration>,
}

#[async_trait]
impl Plugin for SliceTestPlugin {
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash)
    }

    async fn handle_request(
        &self,
        step: PluginStep,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        if step != PluginStep::Request {
            return Ok(RequestPluginResult::Skipped);
        }
        let req_header = session.req_header().clone();
        let method = req_header.method.as_str();
        if method == "PURGE" {
            let cache_info = ctx.cache.get_or_insert_default();
            cache_info.namespace = self.namespace.clone();
            let ns = self.namespace.as_deref().unwrap_or("");
            if let Some(tag_val) = req_header.headers.get("cache-tag") {
                let tags: Vec<String> = tag_val
                    .to_str()
                    .unwrap_or("")
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                let _ = self.http_cache.purge_by_tags(Some(ns), &tags).await;
                return Ok(RequestPluginResult::Respond(
                    HttpResponse::no_content(),
                ));
            }
            let path = req_header.uri.path();
            if path.len() > 2 && path.ends_with('*') {
                let prefix = &path[..path.len() - 1];
                let host_and_prefix =
                    CacheTargetUri::from_request_prefix(&req_header, prefix);
                let _ =
                    self.http_cache.purge_by_prefix(ns, &host_and_prefix).await;
                return Ok(RequestPluginResult::Respond(
                    HttpResponse::no_content(),
                ));
            }
            if let Some(ks) = CacheResourceKeyspace::from_ctx(ctx, &req_header)
            {
                let spec =
                    ResourcePurgeSpec::scoped(ks, VariantSpec::plain_only());
                let _ = self.http_cache.purge_resource(&spec).await;
            }
            return Ok(
                RequestPluginResult::Respond(HttpResponse::no_content()),
            );
        }
        if method != "GET" && method != "HEAD" {
            return Ok(RequestPluginResult::Skipped);
        }
        let cache_info = ctx.cache.get_or_insert_default();
        cache_info.namespace = self.namespace.clone();
        cache_info.default_ttl = self.default_ttl;
        cache_info.slice = Some(CacheSliceConfig {
            slice_size: self.slice_size,
            max_file_size: 1024 * 1024,
            storage: self.http_cache,
            eviction: None,
            lock: self.lock,
            lock_retries: None,
            lock_timeout: None,
        });
        if req_header.headers.contains_key(header::RANGE) {
            ctx.keep_response_body_plain(None);
        }
        Ok(RequestPluginResult::Continue)
    }
}

struct Harness {
    _cache_dir: TempDir,
    http_cache: &'static HttpCache,
    upstream: Arc<Upstream>,
    proxy_addr: std::net::SocketAddr,
    origin: Arc<MockOrigin>,
    origin_task: tokio::task::JoinHandle<()>,
    proxy_task: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.origin_task.abort();
        self.proxy_task.abort();
    }
}

async fn spawn_slice_harness(
    slice_size: usize,
    payload: &[u8],
    etag: &str,
) -> Harness {
    spawn_slice_harness_with(
        slice_size,
        payload,
        etag,
        Vec::new(),
        None,
        None,
        false,
    )
    .await
}

async fn spawn_slice_harness_with(
    slice_size: usize,
    payload: &[u8],
    etag: &str,
    extra_plugins: Vec<(&'static str, Arc<dyn Plugin>)>,
    access_log: Option<&str>,
    logger: Option<tokio::sync::mpsc::Sender<bytes::BytesMut>>,
    populate_config_manager: bool,
) -> Harness {
    let cache_dir = TempDir::new().unwrap();
    let http_cache =
        new_cache_backend(&cache_dir.path().to_string_lossy()).unwrap();
    let lock: &'static (dyn CacheKeyLock + Send + Sync) =
        Box::leak(Box::new(CacheLock::new(Duration::from_secs(1))));
    let origin = MockOrigin::new_ranged(payload, etag);
    let (origin_addr, origin_task) = spawn_mock_origin(origin.clone()).await;

    let plugin = Arc::new(SliceTestPlugin {
        hash: format!("slice-test-{}", cache_dir.path().display()),
        http_cache,
        lock: Some(lock),
        slice_size,
        namespace: Some("ns".to_string()),
        default_ttl: Some(Duration::from_secs(30)),
    });

    let mut plugin_names = vec!["\"sliceCache\"".to_string()];
    let mut extra_plugin_toml = String::new();
    for (name, _) in &extra_plugins {
        plugin_names.push(format!("\"{name}\""));
        let category = if name.contains("cred") {
            "credential_pool"
        } else if name.contains("quota") {
            "token_quota"
        } else {
            "response_headers"
        };
        extra_plugin_toml.push_str(&format!(
            "\n[plugins.{name}]\ncategory = \"{category}\"\n"
        ));
        if category == "credential_pool" {
            extra_plugin_toml.push_str("credentials = [\"dummy\"]\n");
        } else if category == "token_quota" {
            extra_plugin_toml.push_str("max = 100\n");
        }
    }
    let access_log_line = access_log
        .map(|fmt| format!("access_log = \"{fmt}\"\n"))
        .unwrap_or_default();

    let toml_conf = format!(
        r#"
[upstreams.origin]
addrs = ["{origin_addr}"]

[locations.lo]
upstream = "origin"
path = "/"
plugins = [{}]

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
threads = 1
{access_log_line}
[plugins.sliceCache]
category = "cache"
{extra_plugin_toml}
"#,
        plugin_names.join(", "),
    );
    let pingap_conf = PingapConfig::new(toml_conf.as_bytes(), false).unwrap();
    let location = Arc::new(
        Location::new("lo", pingap_conf.locations.get("lo").unwrap()).unwrap(),
    );
    let upstream = Arc::new(
        Upstream::new(
            "origin",
            pingap_conf.upstreams.get("origin").unwrap(),
            None,
        )
        .unwrap(),
    );

    struct MapPlugins(Vec<(&'static str, Arc<dyn Plugin>)>);
    impl PluginProvider for MapPlugins {
        fn get(&self, name: &str) -> Option<Arc<dyn Plugin>> {
            self.0
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.clone())
        }
    }
    let mut all_plugins: Vec<(&'static str, Arc<dyn Plugin>)> =
        vec![("sliceCache", plugin)];
    all_plugins.extend(extra_plugins);

    struct OneLocation(Arc<Location>);
    impl LocationProvider for OneLocation {
        fn get(&self, _name: &str) -> Option<Arc<Location>> {
            Some(self.0.clone())
        }
        fn stats(&self) -> HashMap<String, LocationStats> {
            HashMap::new()
        }
    }
    struct OneUpstream(Arc<Upstream>);
    impl UpstreamProvider for OneUpstream {
        fn get(&self, _name: &str) -> Option<Arc<Upstream>> {
            Some(self.0.clone())
        }
        fn list(&self) -> Vec<(String, Arc<Upstream>)> {
            vec![("origin".to_string(), self.0.clone())]
        }
    }
    struct OneRoutes(Arc<crate::ServerLocationRoute>);
    impl crate::ServerLocationsProvider for OneRoutes {
        fn get(&self, _name: &str) -> Option<Arc<crate::ServerLocationRoute>> {
            Some(self.0.clone())
        }
    }
    struct EmptyCerts;
    impl pingap_certificate::CertificateProvider for EmptyCerts {
        fn get(&self, _sni: &str) -> Option<Arc<TlsCertificate>> {
            None
        }
        fn list(&self) -> Arc<DynamicCertificates> {
            Arc::new(ahash::AHashMap::new())
        }
        fn store(&self, _data: DynamicCertificates) {}
    }

    let confs = crate::server_conf::parse_from_conf(pingap_conf.clone());
    let conf_file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    let config_manager = Arc::new(
        new_file_config_manager(&conf_file.path().to_string_lossy()).unwrap(),
    );
    if populate_config_manager {
        config_manager.set_current_config(pingap_conf);
    }
    let route_loc = location.clone();
    let route = Arc::new(crate::ServerLocationRoute::build(
        vec!["lo".to_string()],
        move |_| Some(route_loc.clone()),
    ));
    let server = Server::new(
        &confs[0],
        crate::AppContext {
            logger,
            config_manager,
            server_locations_provider: Arc::new(OneRoutes(route)),
            location_provider: Arc::new(OneLocation(location)),
            upstream_provider: Arc::new(OneUpstream(upstream.clone())),
            plugin_provider: Arc::new(MapPlugins(all_plugins)),
            certificate_provider: Arc::new(EmptyCerts),
            listeners: crate::ListenerRegistry::new(),
        },
    )
    .unwrap();

    let conf = Arc::new(configuration::ServerConf::default());
    let mut http_logic = http_proxy(&conf, server);
    http_logic.server_options = Some(HttpServerOptions::default());
    let app = Arc::new(http_logic);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let proxy_task = tokio::spawn(async move {
        while let Ok((accepted, _)) = listener.accept().await {
            let app = app.clone();
            let rx = rx.clone();
            tokio::spawn(async move {
                let mut stream = L4Stream::from(accepted);
                #[cfg(unix)]
                {
                    use std::os::unix::io::AsRawFd;
                    let fd = stream.as_raw_fd();
                    stream.set_socket_digest(
                        pingora::protocols::SocketDigest::from_raw_fd(fd),
                    );
                }
                let _ = app.process_new(Box::new(stream), &rx).await;
            });
        }
    });

    Harness {
        _cache_dir: cache_dir,
        http_cache,
        upstream,
        proxy_addr,
        origin,
        origin_task,
        proxy_task,
    }
}

struct HttpResp {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = raw;
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&rest[..pos])
            .unwrap_or("0")
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let size = usize::from_str_radix(size_str, 16).unwrap_or(0);
        rest = &rest[pos + 2..];
        if size == 0 || rest.len() < size + 2 {
            break;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
    out
}

async fn send_http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> HttpResp {
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: slice.test\r\nConnection: close\r\n"
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    let mut client = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    .unwrap()
    .unwrap();
    client.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n =
            tokio::time::timeout(Duration::from_secs(5), client.read(&mut tmp))
                .await
                .unwrap()
                .unwrap();
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
    }
    let pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response missing CRLFCRLF");
    let head = std::str::from_utf8(&raw[..pos]).unwrap();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let raw_body = &raw[pos + 4..];
    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
    let body = if is_chunked {
        decode_chunked_body(raw_body)
    } else {
        raw_body.to_vec()
    };
    HttpResp {
        status,
        headers,
        body,
    }
}

#[tokio::test]
async fn test_slice_full_get_miss_then_hit_and_unaligned_ranges() {
    let h = spawn_slice_harness(4, b"0123456789", r#""v1""#).await;

    // 1. Full GET miss stitches 3 aligned subrequests and strips Accept-Encoding.
    let r1 = send_http(
        h.proxy_addr,
        "GET",
        "/asset.bin",
        &[("Accept-Encoding", "gzip, br")],
    )
    .await;
    assert_eq!(200, r1.status);
    assert_eq!(b"0123456789", r1.body.as_slice());
    assert_eq!(
        Some("10"),
        r1.headers.get("content-length").map(String::as_str)
    );
    assert_eq!(
        Some("bytes"),
        r1.headers.get("accept-ranges").map(String::as_str)
    );
    assert_eq!(
        Some("miss"),
        r1.headers.get("x-cache-status").map(String::as_str)
    );
    let reqs1 = h.origin.take_requests();
    assert_eq!(3, reqs1.len());
    assert!(reqs1.iter().all(|r| r.target == "/asset.bin"));
    assert_eq!(
        vec!["bytes=0-3", "bytes=4-7", "bytes=8-11"],
        reqs1
            .iter()
            .map(|r| r.headers["range"].as_str())
            .collect::<Vec<_>>()
    );
    assert!(
        reqs1
            .iter()
            .all(|r| !r.headers.contains_key("accept-encoding"))
    );

    // 2. Full GET warm hit serves all slices with 0 origin calls.
    let r2 = send_http(h.proxy_addr, "GET", "/asset.bin", &[]).await;
    assert_eq!(200, r2.status);
    assert_eq!(b"0123456789", r2.body.as_slice());
    assert_eq!(
        Some("hit"),
        r2.headers.get("x-cache-status").map(String::as_str)
    );
    assert!(h.origin.take_requests().is_empty());

    // 3. Unaligned single-range, open-ended, suffix, and out-of-bounds 416 all serve cleanly.
    let r_mid =
        send_http(h.proxy_addr, "GET", "/asset.bin", &[("Range", "bytes=2-6")])
            .await;
    assert_eq!(206, r_mid.status);
    assert_eq!(b"23456", r_mid.body.as_slice());
    assert_eq!(
        Some("bytes 2-6/10"),
        r_mid.headers.get("content-range").map(String::as_str)
    );
    assert_eq!(
        Some("5"),
        r_mid.headers.get("content-length").map(String::as_str)
    );

    let r_open =
        send_http(h.proxy_addr, "GET", "/asset.bin", &[("Range", "bytes=7-")])
            .await;
    assert_eq!(206, r_open.status);
    assert_eq!(b"789", r_open.body.as_slice());
    assert_eq!(
        Some("bytes 7-9/10"),
        r_open.headers.get("content-range").map(String::as_str)
    );

    let r_suffix =
        send_http(h.proxy_addr, "GET", "/asset.bin", &[("Range", "bytes=-3")])
            .await;
    assert_eq!(206, r_suffix.status);
    assert_eq!(b"789", r_suffix.body.as_slice());
    assert_eq!(
        Some("bytes 7-9/10"),
        r_suffix.headers.get("content-range").map(String::as_str)
    );
    assert!(h.origin.take_requests().is_empty());

    let r_416_cached = send_http(
        h.proxy_addr,
        "GET",
        "/asset.bin",
        &[("Range", "bytes=10-12")],
    )
    .await;
    assert_eq!(416, r_416_cached.status);
    assert!(r_416_cached.body.is_empty());
    assert_eq!(
        Some("bytes */10"),
        r_416_cached
            .headers
            .get("content-range")
            .map(String::as_str)
    );
    assert!(h.origin.take_requests().is_empty());

    let r_416 = send_http(
        h.proxy_addr,
        "GET",
        "/asset.bin",
        &[("Range", "bytes=20-30")],
    )
    .await;
    assert_eq!(416, r_416.status);
    assert!(r_416.body.is_empty());
    assert_eq!(
        Some("bytes */10"),
        r_416.headers.get("content-range").map(String::as_str)
    );
    let reqs_416 = h.origin.take_requests();
    assert_eq!(1, reqs_416.len());
    assert_eq!("bytes=20-23", reqs_416[0].headers["range"]);
}

#[tokio::test]
async fn test_slice_partial_miss_head_and_conditionals() {
    let h = spawn_slice_harness(4, b"0123456789", r#""etag-1""#).await;

    // Cold range hits slice 1..2 only; slice 0 is not fetched yet.
    let r_range = send_http(
        h.proxy_addr,
        "GET",
        "/partial.bin",
        &[("Range", "bytes=5-9")],
    )
    .await;
    assert_eq!(206, r_range.status);
    assert_eq!(b"56789", r_range.body.as_slice());
    let reqs = h.origin.take_requests();
    assert_eq!(
        vec!["bytes=4-7", "bytes=8-11"],
        reqs.iter()
            .map(|r| r.headers["range"].as_str())
            .collect::<Vec<_>>()
    );

    // Cold HEAD fetches slice 0 only, reports total Content-Length: 10 and empty body.
    let r_head_miss = send_http(h.proxy_addr, "HEAD", "/head.bin", &[]).await;
    assert_eq!(200, r_head_miss.status);
    assert!(r_head_miss.body.is_empty());
    assert_eq!(
        Some("10"),
        r_head_miss
            .headers
            .get("content-length")
            .map(String::as_str)
    );
    let head_reqs = h.origin.take_requests();
    assert_eq!(1, head_reqs.len());
    assert_eq!("bytes=0-3", head_reqs[0].headers["range"]);

    // Warm HEAD uses cached slice 0 with 0 origin calls.
    let r_head_hit = send_http(h.proxy_addr, "HEAD", "/head.bin", &[]).await;
    assert_eq!(200, r_head_hit.status);
    assert!(r_head_hit.body.is_empty());
    assert!(h.origin.take_requests().is_empty());

    // If-None-Match -> 304; matching If-Range -> 206; mismatched If-Range -> 200 full body.
    let r_304 = send_http(
        h.proxy_addr,
        "GET",
        "/head.bin",
        &[("If-None-Match", r#""etag-1""#)],
    )
    .await;
    assert_eq!(304, r_304.status);
    assert!(r_304.body.is_empty());

    let r_ir_ok = send_http(
        h.proxy_addr,
        "GET",
        "/partial.bin",
        &[("Range", "bytes=5-7"), ("If-Range", r#""etag-1""#)],
    )
    .await;
    assert_eq!(206, r_ir_ok.status);
    assert_eq!(b"567", r_ir_ok.body.as_slice());

    let r_ir_mismatch = send_http(
        h.proxy_addr,
        "GET",
        "/partial.bin",
        &[("Range", "bytes=5-7"), ("If-Range", r#""other""#)],
    )
    .await;
    assert_eq!(200, r_ir_mismatch.status);
    assert_eq!(b"0123456789", r_ir_mismatch.body.as_slice());
}

#[tokio::test]
async fn test_slice_validator_self_healing_and_rotation_abort() {
    // 1. Stale cached slice self-healing: slice 1 holds v1 while origin rotated to v2 and slice 0 is uncached.
    let h1 = spawn_slice_harness(4, b"OLD0OLD1OLD2", r#""v1""#).await;
    let warm = send_http(h1.proxy_addr, "GET", "/heal.bin", &[]).await;
    assert_eq!(b"OLD0OLD1OLD2", warm.body.as_slice());
    h1.origin.take_requests();

    h1.origin.set_behavior(OriginBehavior::Ranged {
        payload: Bytes::from_static(b"NEW0NEW1NEW2"),
        etag: Some(r#""v2""#.to_string()),
        last_modified: None,
        cache_control: Some("max-age=60".to_string()),
        cache_tag: None,
        rotate_after_slice0: None,
    });
    let s0_key = make_slice_cache_key(
        "/heal.bin",
        Some(SliceSlot::Segment { start: 0, end: 3 }),
    );
    h1.http_cache
        .remove(&s0_key.combined(), s0_key.user_tag())
        .await
        .unwrap();

    let healed = send_http(h1.proxy_addr, "GET", "/heal.bin", &[]).await;
    assert_eq!(200, healed.status);
    assert_eq!(b"NEW0NEW1NEW2", healed.body.as_slice());
    let cached_after = send_http(h1.proxy_addr, "GET", "/heal.bin", &[]).await;
    assert_eq!(b"NEW0NEW1NEW2", cached_after.body.as_slice());

    // 2. Mid-transfer origin rotation on uncached miss aborts stream & purges stale slices.
    let h2 = spawn_slice_harness(4, b"OLD0OLD1OLD2", r#""v1""#).await;
    h2.origin.set_behavior(OriginBehavior::Ranged {
        payload: Bytes::from_static(b"OLD0OLD1OLD2"),
        etag: Some(r#""v1""#.to_string()),
        last_modified: None,
        cache_control: Some("max-age=60".to_string()),
        cache_tag: None,
        rotate_after_slice0: Some((
            Bytes::from_static(b"NEW0NEW1NEW2"),
            r#""v2""#.to_string(),
        )),
    });
    let aborted = send_http(h2.proxy_addr, "GET", "/rot.bin", &[]).await;
    assert!(
        aborted.body.len() < 12,
        "expected aborted transfer, got {:?}",
        aborted.body
    );

    let clean = send_http(h2.proxy_addr, "GET", "/rot.bin", &[]).await;
    assert_eq!(200, clean.status);
    assert_eq!(b"NEW0NEW1NEW2", clean.body.as_slice());
}

#[tokio::test]
async fn test_slice_fallbacks_and_linked_purge() {
    // 1. Non-Range 200 OK origin fallback (full 200 and client-ranged 206).
    let h = spawn_slice_harness(4, b"0123456789", r#""ok""#).await;
    h.origin.set_behavior(OriginBehavior::Force200 {
        payload: Bytes::from_static(b"0123456789"),
        etag: Some(r#""f200""#.to_string()),
    });
    let r200 = send_http(h.proxy_addr, "GET", "/plain", &[]).await;
    assert_eq!(200, r200.status);
    assert_eq!(b"0123456789", r200.body.as_slice());
    let r206 =
        send_http(h.proxy_addr, "GET", "/plain", &[("Range", "bytes=3-6")])
            .await;
    assert_eq!(206, r206.status);
    assert_eq!(b"3456", r206.body.as_slice());

    // 2. Unvalidated 206 (weak ETag without Last-Modified) falls back uncached cleanly.
    h.origin.set_behavior(OriginBehavior::Unvalidated206 {
        payload: Bytes::from_static(b"abcdefghij"),
        weak_etag: Some(r#"W/"weak""#.to_string()),
    });
    let r_unval =
        send_http(h.proxy_addr, "GET", "/unval", &[("Range", "bytes=0-3")])
            .await;
    assert_eq!(206, r_unval.status);
    assert_eq!(b"abcd", r_unval.body.as_slice());

    // 3. Zero-length origin (416 */0 on slice probe) falls back uncached to empty 200 OK.
    h.origin.set_behavior(OriginBehavior::Ranged {
        payload: Bytes::new(),
        etag: Some(r#""empty""#.to_string()),
        last_modified: None,
        cache_control: Some("max-age=60".to_string()),
        cache_tag: None,
        rotate_after_slice0: None,
    });
    let r_zero = send_http(h.proxy_addr, "GET", "/zero", &[]).await;
    assert_eq!(200, r_zero.status);
    assert!(r_zero.body.is_empty());

    // 4. Linked PURGE: exact, prefix, and Cache-Tag all invalidate cached slices.
    h.origin.set_behavior(OriginBehavior::Ranged {
        payload: Bytes::from_static(b"0123456789"),
        etag: Some(r#""tag-v1""#.to_string()),
        last_modified: None,
        cache_control: Some("max-age=60".to_string()),
        cache_tag: Some("media".to_string()),
        rotate_after_slice0: None,
    });
    assert_eq!(
        200,
        send_http(h.proxy_addr, "GET", "/dir/a.bin", &[])
            .await
            .status
    );
    assert_eq!(
        200,
        send_http(h.proxy_addr, "GET", "/dir/b.bin", &[])
            .await
            .status
    );
    h.origin.take_requests();

    assert_eq!(
        204,
        send_http(h.proxy_addr, "PURGE", "/dir/a.bin", &[])
            .await
            .status
    );
    assert_eq!(
        Some("miss"),
        send_http(h.proxy_addr, "GET", "/dir/a.bin", &[])
            .await
            .headers
            .get("x-cache-status")
            .map(String::as_str)
    );

    assert_eq!(
        204,
        send_http(h.proxy_addr, "PURGE", "/dir/*", &[]).await.status
    );
    assert_eq!(
        Some("miss"),
        send_http(h.proxy_addr, "GET", "/dir/b.bin", &[])
            .await
            .headers
            .get("x-cache-status")
            .map(String::as_str)
    );

    assert_eq!(
        204,
        send_http(h.proxy_addr, "PURGE", "/", &[("Cache-Tag", "media")])
            .await
            .status
    );
    assert_eq!(
        Some("miss"),
        send_http(h.proxy_addr, "GET", "/dir/a.bin", &[])
            .await
            .headers
            .get("x-cache-status")
            .map(String::as_str)
    );
}

fn make_slice_cache_key(
    path: &str,
    slot: Option<SliceSlot>,
) -> pingora::cache::CacheKey {
    let ks = CacheResourceKeyspace::from_parts(
        Some("ns"),
        "slice.test",
        path,
        None,
        None,
        vec![],
        vec![],
    );
    match slot {
        Some(s) => ks.slice_key(s),
        None => ks.plain_representation_key("GET"),
    }
}

#[tokio::test]
async fn test_slice_head_to_get_and_head_ranges() {
    let h = spawn_slice_harness(4, b"0123456789", r#""h2g-1""#).await;

    // Cold HEAD fetches slice 0 via GET (`force_get = true`) and returns
    // Content-Length: 10 with empty body (`send_http` reads until EOF, so
    // non-zero Content-Length on HEAD does not block).
    let r_head = send_http(h.proxy_addr, "HEAD", "/head-to-get.bin", &[]).await;
    assert_eq!(200, r_head.status);
    assert!(r_head.body.is_empty());
    assert_eq!(
        Some("10"),
        r_head.headers.get("content-length").map(String::as_str)
    );
    let reqs_after_head = h.origin.take_requests();
    assert_eq!(1, reqs_after_head.len());
    assert_eq!("GET", reqs_after_head[0].method);
    assert_eq!("bytes=0-3", reqs_after_head[0].headers["range"]);

    // Immediate plain GET must return full 10-byte body (slice 0 cached as GET).
    let r_get = send_http(h.proxy_addr, "GET", "/head-to-get.bin", &[]).await;
    assert_eq!(200, r_get.status);
    assert_eq!(b"0123456789", r_get.body.as_slice());
    assert_eq!(
        Some("10"),
        r_get.headers.get("content-length").map(String::as_str)
    );
    h.origin.take_requests();

    // GET with Range: bytes=0-3 serves cached slice 0 cleanly.
    let r_get_range = send_http(
        h.proxy_addr,
        "GET",
        "/head-to-get.bin",
        &[("Range", "bytes=0-3")],
    )
    .await;
    assert_eq!(206, r_get_range.status);
    assert_eq!(b"0123", r_get_range.body.as_slice());
    assert_eq!(
        Some("hit"),
        r_get_range
            .headers
            .get("x-cache-status")
            .map(String::as_str)
    );
    assert!(h.origin.take_requests().is_empty());

    // HEAD with satisfiable Range returns 206 with Content-Range & Content-Length: 5, empty body.
    let r_head_range = send_http(
        h.proxy_addr,
        "HEAD",
        "/head-to-get.bin",
        &[("Range", "bytes=2-6")],
    )
    .await;
    assert_eq!(206, r_head_range.status);
    assert!(r_head_range.body.is_empty());
    assert_eq!(
        Some("bytes 2-6/10"),
        r_head_range
            .headers
            .get("content-range")
            .map(String::as_str)
    );
    assert_eq!(
        Some("5"),
        r_head_range
            .headers
            .get("content-length")
            .map(String::as_str)
    );

    // Cold HEAD with Range: bytes=2-6 also returns 206 and leaves slice 0 usable for GET.
    let r_cold_head_range = send_http(
        h.proxy_addr,
        "HEAD",
        "/head-range-cold.bin",
        &[("Range", "bytes=2-6")],
    )
    .await;
    assert_eq!(206, r_cold_head_range.status);
    assert!(r_cold_head_range.body.is_empty());
    assert_eq!(
        Some("bytes 2-6/10"),
        r_cold_head_range
            .headers
            .get("content-range")
            .map(String::as_str)
    );
    assert_eq!(
        Some("5"),
        r_cold_head_range
            .headers
            .get("content-length")
            .map(String::as_str)
    );
    let r_cold_follow = send_http(
        h.proxy_addr,
        "GET",
        "/head-range-cold.bin",
        &[("Range", "bytes=0-3")],
    )
    .await;
    assert_eq!(206, r_cold_follow.status);
    assert_eq!(b"0123", r_cold_follow.body.as_slice());

    // HEAD with out-of-bounds Range returns 416 with Content-Range: bytes */10, Content-Length: 0, empty body.
    let r_head_416 = send_http(
        h.proxy_addr,
        "HEAD",
        "/head-to-get.bin",
        &[("Range", "bytes=20-30")],
    )
    .await;
    assert_eq!(416, r_head_416.status);
    assert!(r_head_416.body.is_empty());
    assert_eq!(
        Some("bytes */10"),
        r_head_416.headers.get("content-range").map(String::as_str)
    );
    assert_eq!(
        Some("0"),
        r_head_416.headers.get("content-length").map(String::as_str)
    );
}

#[tokio::test]
async fn test_slice_if_range_weak_etag_and_http_date() {
    let h = spawn_slice_harness(4, b"0123456789", r#""etag-1""#).await;

    // Weak ETag in If-Range must be rejected per RFC 9110 §13.1.5 -> 200 full body.
    let r_weak = send_http(
        h.proxy_addr,
        "GET",
        "/ir.bin",
        &[("Range", "bytes=2-5"), ("If-Range", r#"W/"etag-1""#)],
    )
    .await;
    assert_eq!(200, r_weak.status);
    assert_eq!(b"0123456789", r_weak.body.as_slice());
    assert_eq!(
        Some("10"),
        r_weak.headers.get("content-length").map(String::as_str)
    );
    assert!(!r_weak.headers.contains_key("content-range"));

    // Matching HTTP-date Last-Modified -> 206 partial body.
    let r_date_ok = send_http(
        h.proxy_addr,
        "GET",
        "/ir.bin",
        &[
            ("Range", "bytes=2-5"),
            ("If-Range", "Wed, 21 Oct 2015 07:28:00 GMT"),
        ],
    )
    .await;
    assert_eq!(206, r_date_ok.status);
    assert_eq!(b"2345", r_date_ok.body.as_slice());
    assert_eq!(
        Some("bytes 2-5/10"),
        r_date_ok.headers.get("content-range").map(String::as_str)
    );

    // Mismatched HTTP-date -> 200 full body.
    let r_date_miss = send_http(
        h.proxy_addr,
        "GET",
        "/ir.bin",
        &[
            ("Range", "bytes=2-5"),
            ("If-Range", "Thu, 22 Oct 2015 07:28:00 GMT"),
        ],
    )
    .await;
    assert_eq!(200, r_date_miss.status);
    assert_eq!(b"0123456789", r_date_miss.body.as_slice());
    assert!(!r_date_miss.headers.contains_key("content-range"));
}

#[tokio::test]
async fn test_slice_malformed_ranges_unknown_unit_and_growth_reprobe() {
    let h = spawn_slice_harness(4, b"0123456789", r#""mal-1""#).await;
    h.origin
        .set_behavior(OriginBehavior::RangedWithContentType {
            payload: Bytes::from_static(b"0123456789"),
            etag: Some(r#""mal-1""#.to_string()),
            last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".to_string()),
            content_type: "application/octet-stream".to_string(),
        });

    for bad_range in ["bytes=5-2", "bytes=-0", "bytes=abc"] {
        let r_416 = send_http(
            h.proxy_addr,
            "GET",
            "/malformed.bin",
            &[("Range", bad_range)],
        )
        .await;
        assert_eq!(416, r_416.status, "{bad_range}");
        assert!(r_416.body.is_empty(), "{bad_range}");
        assert_eq!(
            Some("bytes */10"),
            r_416.headers.get("content-range").map(String::as_str),
            "{bad_range}"
        );
        assert_eq!(
            Some("0"),
            r_416.headers.get("content-length").map(String::as_str),
            "{bad_range}"
        );
        assert!(!r_416.headers.contains_key("content-type"), "{bad_range}");
        assert!(!r_416.headers.contains_key("accept-ranges"), "{bad_range}");
    }

    // Unknown range unit (`items=0-5`) is ignored -> 200 OK full body.
    let r_unknown_unit = send_http(
        h.proxy_addr,
        "GET",
        "/malformed.bin",
        &[("Range", "items=0-5")],
    )
    .await;
    assert_eq!(200, r_unknown_unit.status);
    assert_eq!(b"0123456789", r_unknown_unit.body.as_slice());
    assert_eq!(
        Some("application/octet-stream"),
        r_unknown_unit
            .headers
            .get("content-type")
            .map(String::as_str)
    );
    assert_eq!(
        Some("10"),
        r_unknown_unit
            .headers
            .get("content-length")
            .map(String::as_str)
    );

    // `initial_idx > 0` receives 416 with total_len covering requested offset:
    // re-probes slice 0 and returns 206.
    h.origin.take_requests();
    h.origin.set_behavior(OriginBehavior::GrowOnReprobe {
        initial_416_total: 10,
        trigger_range: "bytes=8-11".to_string(),
        next_payload: Bytes::from_static(b"0123456789"),
        next_etag: r#""grown-1""#.to_string(),
    });
    let r_grown =
        send_http(h.proxy_addr, "GET", "/grow.bin", &[("Range", "bytes=8-9")])
            .await;
    assert_eq!(206, r_grown.status);
    assert_eq!(b"89", r_grown.body.as_slice());
    assert_eq!(
        Some("bytes 8-9/10"),
        r_grown.headers.get("content-range").map(String::as_str)
    );
    let reqs = h.origin.take_requests();
    assert_eq!(
        vec!["bytes=8-11", "bytes=0-3", "bytes=8-11"],
        reqs.iter()
            .map(|r| r.headers["range"].as_str())
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn test_slice_non_206_errors_and_compressed_206_fallback() {
    use pingora::cache::Storage;

    let h = spawn_slice_harness(4, b"0123456789", r#""ok""#).await;
    let span = pingora::cache::trace::Span::inactive().handle();

    // 1. Force200 is never cached into slice 0; conditionals, HEAD, and 416 work.
    h.origin.set_behavior(OriginBehavior::Force200 {
        payload: Bytes::from_static(b"0123456789"),
        etag: Some(r#""f200""#.to_string()),
    });
    let r1 = send_http(h.proxy_addr, "GET", "/plain200", &[]).await;
    assert_eq!(200, r1.status);
    assert_eq!(b"0123456789", r1.body.as_slice());
    assert_eq!(1, h.origin.take_requests().len());

    let r2 = send_http(h.proxy_addr, "GET", "/plain200", &[]).await;
    assert_eq!(200, r2.status);
    assert_eq!(b"0123456789", r2.body.as_slice());
    assert_eq!(1, h.origin.take_requests().len());

    let s0_plain = make_slice_cache_key(
        "/plain200",
        Some(SliceSlot::Segment { start: 0, end: 3 }),
    );
    assert!(
        h.http_cache
            .lookup(&s0_plain, &span)
            .await
            .unwrap()
            .is_none()
    );

    let r_304 = send_http(
        h.proxy_addr,
        "GET",
        "/plain200",
        &[("If-None-Match", r#""f200""#)],
    )
    .await;
    assert_eq!(304, r_304.status);
    assert!(r_304.body.is_empty());

    let r_head = send_http(h.proxy_addr, "HEAD", "/plain200", &[]).await;
    assert_eq!(200, r_head.status);
    assert!(r_head.body.is_empty());
    assert_eq!(
        Some("10"),
        r_head.headers.get("content-length").map(String::as_str)
    );

    let r_416 = send_http(
        h.proxy_addr,
        "GET",
        "/plain200",
        &[("Range", "bytes=20-30")],
    )
    .await;
    assert_eq!(416, r_416.status);
    assert!(r_416.body.is_empty());
    assert_eq!(
        Some("bytes */10"),
        r_416.headers.get("content-range").map(String::as_str)
    );
    h.origin.take_requests();

    // 2. Origin 404 and 500 with bodies forward status & body uncached.
    for (status, reason, path, body) in [
        (
            404_u16,
            "Not Found",
            "/err404",
            b"missing payload".as_slice(),
        ),
        (
            500_u16,
            "Internal Server Error",
            "/err500",
            b"upstream failed".as_slice(),
        ),
    ] {
        h.origin.set_behavior(OriginBehavior::FixedStatus {
            status,
            reason,
            body: Bytes::copy_from_slice(body),
        });
        for _ in 0..2 {
            let r = send_http(h.proxy_addr, "GET", path, &[]).await;
            assert_eq!(status, r.status);
            assert_eq!(body, r.body.as_slice());
            assert_eq!(1, h.origin.take_requests().len());
        }
    }

    // 3. Compressed 206 (`Content-Encoding: gzip`) triggers `FallbackUncached`
    // without caching or stitching compressed bytes.
    h.origin.set_behavior(OriginBehavior::Compressed206 {
        slice_body: Bytes::from_static(b"\x1f\x8b01"),
        range_body: Bytes::from_static(b"\x1f\x8bgzip"),
        full_body: Bytes::from_static(b"\x1f\x8bfullgzip"),
        etag: r#""gz-1""#.to_string(),
    });
    for _ in 0..2 {
        let r_gz_range = send_http(
            h.proxy_addr,
            "GET",
            "/gz.bin",
            &[("Range", "bytes=0-5"), ("Accept-Encoding", "gzip")],
        )
        .await;
        assert_eq!(206, r_gz_range.status);
        assert_eq!(
            Some("gzip"),
            r_gz_range
                .headers
                .get("content-encoding")
                .map(String::as_str)
        );
        assert_eq!(b"\x1f\x8bgzip", r_gz_range.body.as_slice());
        assert!(!r_gz_range.headers.contains_key("x-cache-status"));
        let reqs = h.origin.take_requests();
        assert_eq!(
            vec!["bytes=0-3", "bytes=0-5"],
            reqs.iter()
                .map(|r| r.headers["range"].as_str())
                .collect::<Vec<_>>()
        );
    }
    let s0_gz = make_slice_cache_key(
        "/gz.bin",
        Some(SliceSlot::Segment { start: 0, end: 3 }),
    );
    assert!(h.http_cache.lookup(&s0_gz, &span).await.unwrap().is_none());

    let r_gz_full = send_http(
        h.proxy_addr,
        "GET",
        "/gz-full.bin",
        &[("Accept-Encoding", "gzip")],
    )
    .await;
    assert_eq!(200, r_gz_full.status);
    assert_eq!(
        Some("gzip"),
        r_gz_full
            .headers
            .get("content-encoding")
            .map(String::as_str)
    );
    assert_eq!(b"\x1f\x8bfullgzip", r_gz_full.body.as_slice());
    assert!(!r_gz_full.headers.contains_key("x-cache-status"));
    assert_eq!(2, h.origin.take_requests().len());
}

#[tokio::test]
async fn test_slice_last_modified_and_total_len_rotation_no_etag() {
    // 1. Stale cached slice self-heals when validated solely by Last-Modified + total_len.
    let h1 = spawn_slice_harness(4, b"OLD0OLD1OLD2", r#""unused""#).await;
    h1.origin.set_behavior(OriginBehavior::Ranged {
        payload: Bytes::from_static(b"OLD0OLD1OLD2"),
        etag: None,
        last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".to_string()),
        cache_control: Some("max-age=60".to_string()),
        cache_tag: None,
        rotate_after_slice0: None,
    });
    let warm = send_http(h1.proxy_addr, "GET", "/lm-heal.bin", &[]).await;
    assert_eq!(200, warm.status);
    assert_eq!(b"OLD0OLD1OLD2", warm.body.as_slice());
    h1.origin.take_requests();

    h1.origin.set_behavior(OriginBehavior::Ranged {
        payload: Bytes::from_static(b"NEW0NEW1NEW2"),
        etag: None,
        last_modified: Some("Thu, 22 Oct 2015 07:28:00 GMT".to_string()),
        cache_control: Some("max-age=60".to_string()),
        cache_tag: None,
        rotate_after_slice0: None,
    });
    let s0_key = make_slice_cache_key(
        "/lm-heal.bin",
        Some(SliceSlot::Segment { start: 0, end: 3 }),
    );
    h1.http_cache
        .remove(&s0_key.combined(), s0_key.user_tag())
        .await
        .unwrap();

    let healed = send_http(h1.proxy_addr, "GET", "/lm-heal.bin", &[]).await;
    assert_eq!(200, healed.status);
    assert_eq!(b"NEW0NEW1NEW2", healed.body.as_slice());
    assert_eq!(3, h1.origin.take_requests().len());
    let cached = send_http(h1.proxy_addr, "GET", "/lm-heal.bin", &[]).await;
    assert_eq!(200, cached.status);
    assert_eq!(b"NEW0NEW1NEW2", cached.body.as_slice());
    assert_eq!(
        Some("hit"),
        cached.headers.get("x-cache-status").map(String::as_str)
    );
    assert!(h1.origin.take_requests().is_empty());

    // 2. Live mid-transfer Last-Modified rotation (no ETag) aborts & purges slice 0.
    let h2 = spawn_slice_harness(4, b"OLD0OLD1OLD2", r#""unused""#).await;
    h2.origin.set_behavior(OriginBehavior::RangedRotateLm {
        payload: Bytes::from_static(b"OLD0OLD1OLD2"),
        last_modified: "Wed, 21 Oct 2015 07:28:00 GMT".to_string(),
        cache_control: Some("max-age=60".to_string()),
        next_after_slice0: Some((
            Bytes::from_static(b"NEW0NEW1NEW2"),
            "Thu, 22 Oct 2015 07:28:00 GMT".to_string(),
        )),
    });
    let aborted_lm = send_http(h2.proxy_addr, "GET", "/lm-rot.bin", &[]).await;
    assert!(aborted_lm.body.len() < 12);
    let clean_lm = send_http(h2.proxy_addr, "GET", "/lm-rot.bin", &[]).await;
    assert_eq!(200, clean_lm.status);
    assert_eq!(b"NEW0NEW1NEW2", clean_lm.body.as_slice());

    // 3. Live mid-transfer total_len change with identical Last-Modified & no ETag aborts & purges.
    h2.origin.set_behavior(OriginBehavior::RangedRotateLm {
        payload: Bytes::from_static(b"OLD0OLD1OLD2"),
        last_modified: "Wed, 21 Oct 2015 07:28:00 GMT".to_string(),
        cache_control: Some("max-age=60".to_string()),
        next_after_slice0: Some((
            Bytes::from_static(b"OLD0OLD1OLD2NEW3"),
            "Wed, 21 Oct 2015 07:28:00 GMT".to_string(),
        )),
    });
    let aborted_len =
        send_http(h2.proxy_addr, "GET", "/len-rot.bin", &[]).await;
    assert!(aborted_len.body.len() < 12);
    let clean_len = send_http(h2.proxy_addr, "GET", "/len-rot.bin", &[]).await;
    assert_eq!(200, clean_len.status);
    assert_eq!(b"OLD0OLD1OLD2NEW3", clean_len.body.as_slice());
}

#[tokio::test]
async fn test_slice_mid_slice_truncation_fails_cleanly_without_caching() {
    use pingora::cache::Storage;

    let h = spawn_slice_harness(4, b"0123456789", r#""trunc""#).await;
    h.origin.set_behavior(OriginBehavior::TruncateSlice0 {
        payload: Bytes::from_static(b"0123456789"),
        etag: r#""trunc""#.to_string(),
        send_bytes: 2,
    });

    let truncated = send_http(h.proxy_addr, "GET", "/trunc.bin", &[]).await;
    assert!(
        truncated.body.len() < 10,
        "expected truncated transfer, got {:?}",
        truncated.body
    );

    let span = pingora::cache::trace::Span::inactive().handle();
    let s0_key = make_slice_cache_key(
        "/trunc.bin",
        Some(SliceSlot::Segment { start: 0, end: 3 }),
    );
    assert!(h.http_cache.lookup(&s0_key, &span).await.unwrap().is_none());

    // Restoring complete origin responses succeeds cleanly without serving truncated bytes.
    h.origin.set_behavior(OriginBehavior::Ranged {
        payload: Bytes::from_static(b"0123456789"),
        etag: Some(r#""trunc""#.to_string()),
        last_modified: None,
        cache_control: Some("max-age=60".to_string()),
        cache_tag: None,
        rotate_after_slice0: None,
    });
    let recovered = send_http(h.proxy_addr, "GET", "/trunc.bin", &[]).await;
    assert_eq!(200, recovered.status);
    assert_eq!(b"0123456789", recovered.body.as_slice());
    assert_eq!(
        Some("miss"),
        recovered.headers.get("x-cache-status").map(String::as_str)
    );
}

#[derive(Clone)]
struct FakeSliceEntry {
    header: ResponseHeader,
    meta: SliceResponseMeta,
    chunks: Vec<Bytes>,
}

struct FakeSliceStream {
    entry: FakeSliceEntry,
    cursor: usize,
    drained_counter: Arc<std::sync::atomic::AtomicUsize>,
    aborted_counter: Arc<std::sync::atomic::AtomicUsize>,
}

impl SliceSubrequestStream for FakeSliceStream {
    fn response_header(&self) -> &ResponseHeader {
        &self.entry.header
    }

    fn meta(&self) -> SliceResponseMeta {
        self.entry.meta.clone()
    }

    async fn next_body_chunk(&mut self) -> pingora::Result<Option<Bytes>> {
        if self.cursor >= self.entry.chunks.len() {
            return Ok(None);
        }
        let chunk = self.entry.chunks[self.cursor].clone();
        self.cursor += 1;
        Ok(Some(chunk))
    }

    fn take_proxy_error(&mut self) -> Option<pingora::BError> {
        None
    }

    async fn finish_drained(self) {
        self.drained_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    fn drain(self) {
        self.drained_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    async fn abort(self) {
        self.aborted_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

type FakeOpenedSlice = (u32, Option<(usize, usize)>, bool);

struct FakeSliceRuntime {
    req: RequestHeader,
    slice_size: usize,
    script: HashMap<(u32, bool), std::collections::VecDeque<FakeSliceEntry>>,
    opened: Vec<FakeOpenedSlice>,
    evicted: Vec<SliceSlot>,
    purged_all: usize,
    sent_header: Option<(ResponseHeader, bool)>,
    downstream_body: Vec<u8>,
    finished_body: bool,
    keepalive_disabled: bool,
    fail_send_header: bool,
    fail_write: bool,
    drained_counter: Arc<std::sync::atomic::AtomicUsize>,
    aborted_counter: Arc<std::sync::atomic::AtomicUsize>,
}

impl FakeSliceRuntime {
    fn new(req: RequestHeader, slice_size: usize) -> Self {
        Self {
            req,
            slice_size,
            script: HashMap::new(),
            opened: Vec::new(),
            evicted: Vec::new(),
            purged_all: 0,
            sent_header: None,
            downstream_body: Vec::new(),
            finished_body: false,
            keepalive_disabled: false,
            fail_send_header: false,
            fail_write: false,
            drained_counter: Arc::new(Default::default()),
            aborted_counter: Arc::new(Default::default()),
        }
    }

    fn with_status_slice(
        mut self,
        idx: u32,
        force_expired: bool,
        status: u16,
        body: &[u8],
    ) -> Self {
        let mut hdr = ResponseHeader::build(status, None).unwrap();
        hdr.insert_header(header::CONTENT_LENGTH, body.len().to_string())
            .unwrap();
        self.script
            .entry((idx, force_expired))
            .or_default()
            .push_back(FakeSliceEntry {
                header: hdr,
                meta: SliceResponseMeta {
                    slice_index: idx,
                    slice_start: u64::from(idx) * (self.slice_size as u64),
                    cache_phase: Some(CachePhase::Miss),
                    stale_cache_evictable: false,
                    ..Default::default()
                },
                chunks: if body.is_empty() {
                    Vec::new()
                } else {
                    vec![Bytes::copy_from_slice(body)]
                },
            });
        self
    }

    fn with_206_slice(
        mut self,
        idx: u32,
        force_expired: bool,
        total_len: u64,
        etag: &str,
        body: &[u8],
        phase: CachePhase,
    ) -> Self {
        let start = u64::from(idx) * (self.slice_size as u64);
        let end = start + (body.len() as u64) - 1;
        let mut hdr = ResponseHeader::build(206, None).unwrap();
        hdr.insert_header(
            header::CONTENT_RANGE,
            format!("bytes {start}-{end}/{total_len}"),
        )
        .unwrap();
        hdr.insert_header(header::CONTENT_LENGTH, body.len().to_string())
            .unwrap();
        hdr.insert_header(header::ETAG, etag).unwrap();
        let stale_evictable = matches!(
            phase,
            CachePhase::Hit | CachePhase::Stale | CachePhase::StaleUpdating
        );
        let mid = body.len() / 2;
        let chunks = if mid > 0 && mid < body.len() {
            vec![
                Bytes::copy_from_slice(&body[..mid]),
                Bytes::copy_from_slice(&body[mid..]),
            ]
        } else {
            vec![Bytes::copy_from_slice(body)]
        };
        self.script
            .entry((idx, force_expired))
            .or_default()
            .push_back(FakeSliceEntry {
                header: hdr,
                meta: SliceResponseMeta {
                    slice_index: idx,
                    slice_start: start,
                    cache_phase: Some(phase),
                    stale_cache_evictable: stale_evictable,
                    ..Default::default()
                },
                chunks,
            });
        self
    }

    fn with_416(
        mut self,
        idx: u32,
        total_len: u64,
        etag: Option<&str>,
    ) -> Self {
        let mut hdr = ResponseHeader::build(416, None).unwrap();
        hdr.insert_header(
            header::CONTENT_RANGE,
            format!("bytes */{total_len}"),
        )
        .unwrap();
        if let Some(tag) = etag {
            hdr.insert_header(header::ETAG, tag).unwrap();
        }
        self.script.entry((idx, false)).or_default().push_back(
            FakeSliceEntry {
                header: hdr,
                meta: SliceResponseMeta {
                    slice_index: idx,
                    slice_start: u64::from(idx) * (self.slice_size as u64),
                    cache_phase: Some(CachePhase::Bypass),
                    ..Default::default()
                },
                chunks: Vec::new(),
            },
        );
        self
    }
}

impl SliceRuntime for FakeSliceRuntime {
    type Sub = FakeSliceStream;

    fn req_header(&self) -> &RequestHeader {
        &self.req
    }

    fn slice_size(&self) -> usize {
        self.slice_size
    }

    async fn open_slice(
        &mut self,
        slice_index: u32,
        sub_range: Option<(usize, usize)>,
        force_expired: bool,
    ) -> pingora::Result<Self::Sub> {
        self.opened.push((slice_index, sub_range, force_expired));
        let mut entry = self
            .script
            .get_mut(&(slice_index, force_expired))
            .and_then(|q| q.pop_front())
            .ok_or_else(|| {
                pingora::Error::explain(
                    pingora::ErrorType::ReadError,
                    "missing scripted fake slice",
                )
            })?;
        if let Some((rs, re)) = sub_range {
            let mut combined = Vec::new();
            for c in &entry.chunks {
                combined.extend_from_slice(c);
            }
            let actual_start = rs.min(combined.len());
            let actual_end = re.min(combined.len());
            entry.chunks = vec![Bytes::copy_from_slice(
                &combined[actual_start..actual_end],
            )];
            entry.meta.sub_range_applied = true;
        }
        Ok(FakeSliceStream {
            entry,
            cursor: 0,
            drained_counter: self.drained_counter.clone(),
            aborted_counter: self.aborted_counter.clone(),
        })
    }

    async fn evict_slice_slot(&mut self, slot: SliceSlot) {
        self.evicted.push(slot);
    }

    async fn purge_all_slices(&mut self) {
        self.purged_all += 1;
    }

    fn record_upstream_from_meta(
        &self,
        _meta: &SliceResponseMeta,
        ctx: &mut Ctx,
    ) {
        ctx.upstream.address = "fake-upstream".into();
    }

    async fn send_downstream_header(
        &mut self,
        ctx: &mut Ctx,
        meta: &SliceResponseMeta,
        mut header: ResponseHeader,
        end_of_stream: bool,
    ) -> pingora::Result<()> {
        if self.fail_send_header {
            return Err(pingora::Error::new_down(
                pingora::ErrorType::WriteError,
            ));
        }
        self.record_upstream_from_meta(meta, ctx);
        apply_slice_cache_headers(meta, &mut header, ctx);
        self.sent_header = Some((header, end_of_stream));
        Ok(())
    }

    async fn write_downstream_chunk(
        &mut self,
        _ctx: &mut Ctx,
        chunk: Bytes,
    ) -> pingora::Result<()> {
        if self.fail_write {
            return Err(pingora::Error::new_down(
                pingora::ErrorType::WriteError,
            ));
        }
        self.downstream_body.extend_from_slice(&chunk);
        Ok(())
    }

    async fn finish_downstream_body(
        &mut self,
        _ctx: &mut Ctx,
    ) -> pingora::Result<()> {
        self.finished_body = true;
        Ok(())
    }

    fn disable_keepalive(&mut self) {
        self.keepalive_disabled = true;
    }
}

#[tokio::test]
async fn test_fake_slice_runtime_stitches_and_trims_subrange() {
    let mut req = RequestHeader::build("GET", b"/asset.bin", None).unwrap();
    req.insert_header(header::HOST, "example.test").unwrap();
    req.insert_header(header::RANGE, "bytes=2-9").unwrap();
    let mut rt = FakeSliceRuntime::new(req, 4)
        .with_206_slice(0, false, 12, "\"v1\"", b"0123", CachePhase::Hit)
        .with_206_slice(1, false, 12, "\"v1\"", b"4567", CachePhase::Miss)
        .with_206_slice(2, false, 12, "\"v1\"", b"89AB", CachePhase::Hit);
    let mut ctx = Ctx::default();
    let action = execute_cache_slices(&mut rt, &mut ctx).await.unwrap();
    assert_eq!(SliceAction::Handled, action);
    assert_eq!(b"23456789", rt.downstream_body.as_slice());
    assert!(rt.finished_body);
    assert!(!rt.keepalive_disabled);
    let (hdr, eos) = rt.sent_header.unwrap();
    assert!(!eos);
    assert_eq!(StatusCode::PARTIAL_CONTENT, hdr.status);
    assert_eq!(
        Some("bytes 2-9/12"),
        hdr.headers
            .get(header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
    );
    assert_eq!(
        Some("8"),
        hdr.headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
    );
    assert_eq!(
        vec![(0, None, false), (1, None, false), (2, Some((0, 2)), false)],
        rt.opened
    );
}

#[tokio::test]
async fn test_fake_slice_runtime_heals_stale_and_purges_origin_change() {
    // 1. Stale cached slice 1 triggers `evict_slice_slot` + `force_expired` retry.
    let mut req = RequestHeader::build("GET", b"/heal.bin", None).unwrap();
    req.insert_header(header::HOST, "example.test").unwrap();
    let mut rt = FakeSliceRuntime::new(req.clone(), 4)
        .with_206_slice(0, false, 8, "\"new\"", b"NEW0", CachePhase::Miss)
        .with_206_slice(1, false, 8, "\"old\"", b"OLD1", CachePhase::Hit)
        .with_206_slice(1, true, 8, "\"new\"", b"NEW1", CachePhase::Miss);
    let mut ctx = Ctx::default();
    let action = execute_cache_slices(&mut rt, &mut ctx).await.unwrap();
    assert_eq!(SliceAction::Handled, action);
    assert_eq!(vec![SliceSlot::Segment { start: 4, end: 7 }], rt.evicted);
    assert_eq!(0, rt.purged_all);
    assert_eq!(b"NEW0NEW1", rt.downstream_body.as_slice());

    // 2. Persistent validator mismatch triggers `purge_all_slices` & disables keepalive.
    let mut rt_err = FakeSliceRuntime::new(req, 4)
        .with_206_slice(0, false, 8, "\"v1\"", b"AAA0", CachePhase::Miss)
        .with_206_slice(1, false, 8, "\"v2\"", b"BBB1", CachePhase::Miss);
    let err = execute_cache_slices(&mut rt_err, &mut Ctx::default())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("validator changed"));
    assert_eq!(1, rt_err.purged_all);
    assert!(rt_err.keepalive_disabled);
}

#[tokio::test]
async fn test_fake_slice_runtime_416_short_circuit_and_reprobe() {
    // 1. Out-of-range initial probe answers 416 without touching slice 0.
    let mut req_416 = RequestHeader::build("GET", b"/r.bin", None).unwrap();
    req_416.insert_header(header::HOST, "example.test").unwrap();
    req_416.insert_header(header::RANGE, "bytes=12-15").unwrap();
    let mut rt_416 =
        FakeSliceRuntime::new(req_416, 4).with_416(3, 10, Some("\"v1\""));
    let action = execute_cache_slices(&mut rt_416, &mut Ctx::default())
        .await
        .unwrap();
    assert_eq!(SliceAction::Handled, action);
    assert_eq!(vec![(3, None, false)], rt_416.opened);
    let (hdr, eos) = rt_416.sent_header.unwrap();
    assert!(eos);
    assert_eq!(StatusCode::RANGE_NOT_SATISFIABLE, hdr.status);
    assert_eq!(
        Some("bytes */10"),
        hdr.headers
            .get(header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
    );

    // 2. Origin grew so slice 2 returns `416 */12` while client asks
    // `bytes=8-11`; orchestrator re-probes slice 0 and completes slice 2.
    let mut req_reprobe = RequestHeader::build("GET", b"/r.bin", None).unwrap();
    req_reprobe
        .insert_header(header::HOST, "example.test")
        .unwrap();
    req_reprobe
        .insert_header(header::RANGE, "bytes=8-11")
        .unwrap();
    let mut rt_re = FakeSliceRuntime::new(req_reprobe, 4)
        .with_416(2, 12, None)
        .with_206_slice(0, false, 12, "\"v2\"", b"0123", CachePhase::Miss)
        .with_206_slice(2, false, 12, "\"v2\"", b"89AB", CachePhase::Miss);
    let a2 = execute_cache_slices(&mut rt_re, &mut Ctx::default())
        .await
        .unwrap();
    assert_eq!(SliceAction::Handled, a2);
    assert_eq!(b"89AB", rt_re.downstream_body.as_slice());
    assert_eq!(
        vec![(2, None, false), (0, None, false), (2, None, false)],
        rt_re.opened
    );
}

#[tokio::test]
async fn test_slice_abort_paths_release_upstream_processing() {
    let h = spawn_slice_harness(4, b"0123456789", r#""p1""#).await;

    // 1. HEAD against 200 full-body with a 512 KiB payload must abort the
    //    upstream GET subrequest and drop processing back to 0 immediately.
    let large_body = Bytes::from(vec![b'X'; 512 * 1024]);
    h.origin.set_behavior(OriginBehavior::Force200 {
        payload: large_body,
        etag: Some(r#""big-200""#.to_string()),
    });
    let r_head_200 = send_http(h.proxy_addr, "HEAD", "/big-200.bin", &[]).await;
    assert_eq!(200, r_head_200.status);
    assert!(r_head_200.body.is_empty());
    assert_eq!(
        Some("524288"),
        r_head_200.headers.get("content-length").map(String::as_str)
    );
    assert_eq!(0, h.upstream.stats().processing);

    // 2. 200 full-body with invalid Range -> 416 abort path.
    let r_200_416 = send_http(
        h.proxy_addr,
        "GET",
        "/big-200.bin",
        &[("Range", "bytes=999999-1000000")],
    )
    .await;
    assert_eq!(416, r_200_416.status);
    assert_eq!(0, h.upstream.stats().processing);

    // 3. 200 full-body with If-None-Match -> 304 abort path.
    let r_200_304 = send_http(
        h.proxy_addr,
        "GET",
        "/big-200.bin",
        &[("If-None-Match", r#""big-200""#)],
    )
    .await;
    assert_eq!(304, r_200_304.status);
    assert_eq!(0, h.upstream.stats().processing);

    // 4. 200 full-body with multi-range -> RangeType::Multi abort + uncached fallback.
    h.origin.set_behavior(OriginBehavior::Force200 {
        payload: Bytes::from_static(b"0123456789"),
        etag: Some(r#""small-200""#.to_string()),
    });
    h.origin.take_requests();
    let r_multi = send_http(
        h.proxy_addr,
        "GET",
        "/small-200.bin",
        &[("Range", "bytes=0-1, 4-5")],
    )
    .await;
    assert_eq!(200, r_multi.status);
    assert_eq!(b"0123456789", r_multi.body.as_slice());
    assert_eq!(2, h.origin.take_requests().len());
    assert_eq!(0, h.upstream.stats().processing);

    // 5. HEAD and GET against 404 with non-empty body.
    h.origin.set_behavior(OriginBehavior::FixedStatus {
        status: 404,
        reason: "Not Found",
        body: Bytes::from_static(b"<html>not found payload</html>"),
    });
    let r_head_404 =
        send_http(h.proxy_addr, "HEAD", "/missing.html", &[]).await;
    assert_eq!(404, r_head_404.status);
    assert!(r_head_404.body.is_empty());
    assert_eq!(0, h.upstream.stats().processing);

    let r_get_404 = send_http(h.proxy_addr, "GET", "/missing.html", &[]).await;
    assert_eq!(404, r_get_404.status);
    assert_eq!(b"<html>not found payload</html>", r_get_404.body.as_slice());
    assert_eq!(0, h.upstream.stats().processing);

    // 6. Ranged 206 origin returning 416 on out-of-bounds probe.
    h.origin.set_behavior(OriginBehavior::Ranged {
        payload: Bytes::from_static(b"0123456789"),
        etag: Some(r#""r416""#.to_string()),
        last_modified: None,
        cache_control: Some("max-age=60".to_string()),
        cache_tag: None,
        rotate_after_slice0: None,
    });
    let r_416 = send_http(
        h.proxy_addr,
        "GET",
        "/r416.bin",
        &[("Range", "bytes=50-60")],
    )
    .await;
    assert_eq!(416, r_416.status);
    assert_eq!(0, h.upstream.stats().processing);
}

#[tokio::test]
async fn test_slice_credential_pool_injects_and_rotates_on_429() {
    use pingap_core::{UpstreamAttemptAction, UpstreamAttemptHook};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct MockAuthAndHidePlugin {
        calls: AtomicUsize,
    }
    #[async_trait]
    impl Plugin for MockAuthAndHidePlugin {
        fn step(&self) -> PluginStep {
            PluginStep::Request
        }
        async fn handle_request(
            &self,
            step: PluginStep,
            session: &mut Session,
            _ctx: &mut Ctx,
        ) -> pingora::Result<RequestPluginResult> {
            if step != PluginStep::Request {
                return Ok(RequestPluginResult::Skipped);
            }
            self.calls.fetch_add(1, Ordering::Relaxed);
            let ok = session
                .req_header()
                .headers
                .get("x-client-key")
                .and_then(|v| v.to_str().ok())
                == Some("client-secret");
            if !ok {
                return Ok(RequestPluginResult::Respond(HttpResponse {
                    status: StatusCode::UNAUTHORIZED,
                    ..Default::default()
                }));
            }
            session.req_header_mut().remove_header("x-client-key");
            Ok(RequestPluginResult::Continue)
        }
    }

    struct MockProxyUpstreamHeaderPlugin {
        calls: AtomicUsize,
    }
    #[async_trait]
    impl Plugin for MockProxyUpstreamHeaderPlugin {
        fn step(&self) -> PluginStep {
            PluginStep::ProxyUpstream
        }
        async fn handle_request(
            &self,
            step: PluginStep,
            session: &mut Session,
            _ctx: &mut Ctx,
        ) -> pingora::Result<RequestPluginResult> {
            if step != PluginStep::ProxyUpstream {
                return Ok(RequestPluginResult::Skipped);
            }
            self.calls.fetch_add(1, Ordering::Relaxed);
            let _ =
                session.req_header_mut().append_header("x-proxy-once", "v1");
            Ok(RequestPluginResult::Continue)
        }
    }

    struct PoolState {
        key1_cooled: AtomicBool,
    }
    struct MockCredHook {
        pool: Arc<PoolState>,
        current_key: Option<&'static str>,
    }
    impl UpstreamAttemptHook for MockCredHook {
        fn prepare_upstream_request(
            &mut self,
            _upstream_name: &str,
            upstream_request: &mut RequestHeader,
        ) -> pingora::Result<()> {
            let key = if !self.pool.key1_cooled.load(Ordering::Relaxed) {
                "Bearer key-1"
            } else {
                "Bearer key-2"
            };
            self.current_key = Some(key);
            let _ = upstream_request.insert_header(header::AUTHORIZATION, key);
            Ok(())
        }
        fn on_upstream_status(
            &mut self,
            _upstream_name: &str,
            status: StatusCode,
        ) -> UpstreamAttemptAction {
            if status == StatusCode::TOO_MANY_REQUESTS
                && self.current_key == Some("Bearer key-1")
            {
                self.pool.key1_cooled.store(true, Ordering::Relaxed);
                UpstreamAttemptAction::RetryWithFreshCredential
            } else {
                UpstreamAttemptAction::None
            }
        }
    }
    struct MockCredPoolPlugin {
        step: PluginStep,
        pool: Arc<PoolState>,
    }
    #[async_trait]
    impl Plugin for MockCredPoolPlugin {
        fn step(&self) -> PluginStep {
            self.step
        }
        async fn handle_request(
            &self,
            step: PluginStep,
            _session: &mut Session,
            ctx: &mut Ctx,
        ) -> pingora::Result<RequestPluginResult> {
            if step != self.step {
                return Ok(RequestPluginResult::Skipped);
            }
            ctx.push_upstream_attempt_hook(Box::new(MockCredHook {
                pool: Arc::clone(&self.pool),
                current_key: None,
            }));
            Ok(RequestPluginResult::Continue)
        }
    }

    async fn run_cred_test(
        h: Harness,
        auth: Arc<MockAuthAndHidePlugin>,
        proxy_hdr: Arc<MockProxyUpstreamHeaderPlugin>,
        step: PluginStep,
    ) {
        // Origin enforces Authorization and rate-limits `Bearer key-1` on slice 1 (`bytes=4-7`).
        h.origin.set_custom_override(Some(Box::new(|req| {
            let auth_hdr =
                req.headers.get("authorization").map(String::as_str);
            let range = req.headers.get("range").map(String::as_str);
            match auth_hdr {
                Some("Bearer key-1") if range == Some("bytes=4-7") => Some(
                    b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec(),
                ),
                Some("Bearer key-1") | Some("Bearer key-2") => None,
                _ => Some(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec(),
                ),
            }
        })));

        let resp = send_http(
            h.proxy_addr,
            "GET",
            "/secured.bin",
            &[("x-client-key", "client-secret")],
        )
        .await;
        assert_eq!(200, resp.status, "step={step:?}");
        assert_eq!(b"0123456789", resp.body.as_slice(), "step={step:?}");
        assert_eq!(
            Some("miss"),
            resp.headers.get("x-cache-status").map(String::as_str)
        );
        assert_eq!(0, h.upstream.stats().processing);

        // Downstream Request auth & ProxyUpstream header plugins ran ONLY on main request.
        assert_eq!(1, auth.calls.load(Ordering::Relaxed));
        assert_eq!(1, proxy_hdr.calls.load(Ordering::Relaxed));

        let origin_reqs = h.origin.take_requests();
        assert_eq!(4, origin_reqs.len(), "{origin_reqs:?}");
        assert_eq!(
            Some("Bearer key-1"),
            origin_reqs[0]
                .headers
                .get("authorization")
                .map(String::as_str)
        );
        assert_eq!(
            Some("Bearer key-1"),
            origin_reqs[1]
                .headers
                .get("authorization")
                .map(String::as_str)
        );
        assert_eq!(
            Some("Bearer key-2"),
            origin_reqs[2]
                .headers
                .get("authorization")
                .map(String::as_str)
        );
        assert_eq!(
            Some("Bearer key-2"),
            origin_reqs[3]
                .headers
                .get("authorization")
                .map(String::as_str)
        );
        assert!(origin_reqs.iter().all(|r| {
            !r.headers.contains_key("x-client-key")
                && r.headers.get("x-proxy-once").map(String::as_str)
                    == Some("v1")
        }));

        // Second GET is served 100% from cache with 0 origin calls.
        let resp_hit = send_http(
            h.proxy_addr,
            "GET",
            "/secured.bin",
            &[("x-client-key", "client-secret")],
        )
        .await;
        assert_eq!(200, resp_hit.status);
        assert_eq!(b"0123456789", resp_hit.body.as_slice());
        assert_eq!(
            Some("hit"),
            resp_hit.headers.get("x-cache-status").map(String::as_str)
        );
        assert!(h.origin.take_requests().is_empty());
    }

    for (step, populate_cfg) in [
        (PluginStep::Request, false),
        (PluginStep::ProxyUpstream, true),
    ] {
        let auth = Arc::new(MockAuthAndHidePlugin {
            calls: AtomicUsize::new(0),
        });
        let proxy_hdr = Arc::new(MockProxyUpstreamHeaderPlugin {
            calls: AtomicUsize::new(0),
        });
        let cred_pool = Arc::new(MockCredPoolPlugin {
            step,
            pool: Arc::new(PoolState {
                key1_cooled: AtomicBool::new(false),
            }),
        });

        if populate_cfg {
            struct MockQuotaPlugin {
                calls: AtomicUsize,
            }
            #[async_trait]
            impl Plugin for MockQuotaPlugin {
                fn step(&self) -> PluginStep {
                    PluginStep::Request
                }
                async fn handle_request(
                    &self,
                    step: PluginStep,
                    _session: &mut Session,
                    ctx: &mut Ctx,
                ) -> pingora::Result<RequestPluginResult> {
                    if step != PluginStep::Request {
                        return Ok(RequestPluginResult::Skipped);
                    }
                    self.calls.fetch_add(1, Ordering::Relaxed);
                    struct NoopHook;
                    impl UpstreamAttemptHook for NoopHook {
                        fn prepare_upstream_request(
                            &mut self,
                            _upstream_name: &str,
                            _upstream_request: &mut RequestHeader,
                        ) -> pingora::Result<()> {
                            Ok(())
                        }
                    }
                    ctx.push_upstream_attempt_hook(Box::new(NoopHook));
                    Ok(RequestPluginResult::Continue)
                }
            }
            let quota = Arc::new(MockQuotaPlugin {
                calls: AtomicUsize::new(0),
            });
            let h = spawn_slice_harness_with(
                4,
                b"0123456789",
                r#""cp-v1""#,
                vec![
                    ("auth", auth.clone()),
                    ("quota", quota.clone()),
                    ("reqHdr", proxy_hdr.clone()),
                    ("credPool", cred_pool),
                ],
                None,
                None,
                true,
            )
            .await;
            run_cred_test(h, auth, proxy_hdr, step).await;
            // Ran once per main client request (miss + hit), never on slice subrequests.
            assert_eq!(2, quota.calls.load(Ordering::Relaxed));
        } else {
            let h = spawn_slice_harness_with(
                4,
                b"0123456789",
                r#""cp-v1""#,
                vec![
                    ("auth", auth.clone()),
                    ("reqHdr", proxy_hdr.clone()),
                    ("credPool", cred_pool),
                ],
                None,
                None,
                false,
            )
            .await;
            run_cred_test(h, auth, proxy_hdr, step).await;
        }
    }
}

#[tokio::test]
async fn test_slice_upstream_response_headers_strips_set_cookie_before_cache() {
    use pingap_core::ResponsePluginResult;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockRespHeadersPlugin {
        upstream_calls: AtomicUsize,
        downstream_calls: AtomicUsize,
    }
    #[async_trait]
    impl Plugin for MockRespHeadersPlugin {
        fn handle_upstream_response(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            upstream_response: &mut ResponseHeader,
        ) -> pingora::Result<ResponsePluginResult> {
            self.upstream_calls.fetch_add(1, Ordering::Relaxed);
            upstream_response.remove_header(&header::SET_COOKIE);
            let _ = upstream_response.insert_header("cache-tag", "media-slice");
            Ok(ResponsePluginResult::Modified)
        }
        async fn handle_response(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            upstream_response: &mut ResponseHeader,
        ) -> pingora::Result<ResponsePluginResult> {
            self.downstream_calls.fetch_add(1, Ordering::Relaxed);
            let _ = upstream_response.append_header("x-downstream-once", "1");
            Ok(ResponsePluginResult::Modified)
        }
    }

    let resp_hdrs = Arc::new(MockRespHeadersPlugin {
        upstream_calls: AtomicUsize::new(0),
        downstream_calls: AtomicUsize::new(0),
    });
    let h = spawn_slice_harness_with(
        4,
        b"0123456789",
        r#""rh-v1""#,
        vec![("respHeaders", resp_hdrs.clone())],
        None,
        None,
        false,
    )
    .await;

    // Origin includes `Set-Cookie` on every 206 slice; without upstream-mode
    // header stripping before `response_cache_filter`, nothing would cache.
    h.origin.set_custom_override(Some(Box::new(|req| {
        let range = req.headers.get("range").map(String::as_str);
        let mut raw = format_ranged_response(
            &Bytes::from_static(b"0123456789"),
            range,
            Some(r#""rh-v1""#),
            None,
            Some("max-age=60"),
            None,
            None,
            req.method == "HEAD",
        );
        let marker = b"\r\n\r\n";
        let pos = raw.windows(4).position(|w| w == marker).unwrap();
        let mut injected = raw[..pos].to_vec();
        injected.extend_from_slice(b"\r\nSet-Cookie: sid=secret");
        injected.extend_from_slice(&raw[pos..]);
        raw = injected;
        Some(raw)
    })));

    let r1 = send_http(h.proxy_addr, "GET", "/cookie.bin", &[]).await;
    assert_eq!(200, r1.status);
    assert_eq!(b"0123456789", r1.body.as_slice());
    assert_eq!(
        Some("miss"),
        r1.headers.get("x-cache-status").map(String::as_str)
    );
    assert!(!r1.headers.contains_key("set-cookie"));
    assert_eq!(
        Some("media-slice"),
        r1.headers.get("cache-tag").map(String::as_str)
    );
    assert_eq!(
        Some("1"),
        r1.headers.get("x-downstream-once").map(String::as_str)
    );
    assert_eq!(3, h.origin.take_requests().len());
    assert_eq!(3, resp_hdrs.upstream_calls.load(Ordering::Relaxed));
    assert_eq!(1, resp_hdrs.downstream_calls.load(Ordering::Relaxed));
    assert_eq!(0, h.upstream.stats().processing);

    // Second request must hit cached slices cleanly.
    let r2 = send_http(h.proxy_addr, "GET", "/cookie.bin", &[]).await;
    assert_eq!(200, r2.status);
    assert_eq!(b"0123456789", r2.body.as_slice());
    assert_eq!(
        Some("hit"),
        r2.headers.get("x-cache-status").map(String::as_str)
    );
    assert!(!r2.headers.contains_key("set-cookie"));
    assert_eq!(
        Some("media-slice"),
        r2.headers.get("cache-tag").map(String::as_str)
    );
    assert!(h.origin.take_requests().is_empty());
    assert_eq!(2, resp_hdrs.downstream_calls.load(Ordering::Relaxed));

    // Tag added by `UpstreamResponse` plugin also participates in tag purge.
    let r_purge =
        send_http(h.proxy_addr, "PURGE", "/", &[("Cache-Tag", "media-slice")])
            .await;
    assert_eq!(204, r_purge.status);
    let r3 = send_http(h.proxy_addr, "GET", "/cookie.bin", &[]).await;
    assert_eq!(
        Some("miss"),
        r3.headers.get("x-cache-status").map(String::as_str)
    );
}

#[tokio::test]
async fn test_slice_upstream_meta_and_timing_miss_vs_hit() {
    use pingap_core::ResponsePluginResult;

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Snapshot {
        upstream_name: String,
        upstream_addr: String,
        upstream_response: Option<i32>,
    }
    struct SnapshotPlugin {
        snapshots: Mutex<Vec<Snapshot>>,
    }
    #[async_trait]
    impl Plugin for SnapshotPlugin {
        async fn handle_response(
            &self,
            _session: &mut Session,
            ctx: &mut Ctx,
            _upstream_response: &mut ResponseHeader,
        ) -> pingora::Result<ResponsePluginResult> {
            self.snapshots.lock().push(Snapshot {
                upstream_name: ctx.upstream.name.to_string(),
                upstream_addr: ctx.upstream.address.to_string(),
                upstream_response: ctx.timing.upstream_response,
            });
            Ok(ResponsePluginResult::Unchanged)
        }
    }

    let snap = Arc::new(SnapshotPlugin {
        snapshots: Mutex::new(Vec::new()),
    });
    let (log_tx, mut log_rx) = tokio::sync::mpsc::channel::<bytes::BytesMut>(8);
    let h = spawn_slice_harness_with(
        4,
        b"0123456789",
        r#""meta-v1""#,
        vec![("snap", snap.clone())],
        Some("{:upstream_name}|{:upstream_addr}|{:upstream_response_time}"),
        Some(log_tx),
        false,
    )
    .await;

    let expected_addr = h
        .upstream
        .stats()
        .backend_stats
        .keys()
        .next()
        .cloned()
        .unwrap_or_default();

    // 1. Multi-chunk cache miss sets `ctx.upstream.name`, `ctx.upstream.address`,
    //    and `ctx.timing.upstream_response` BEFORE body streaming finishes.
    let r_miss = send_http(h.proxy_addr, "GET", "/meta.bin", &[]).await;
    assert_eq!(200, r_miss.status);
    assert_eq!(b"0123456789", r_miss.body.as_slice());
    assert_eq!(3, h.origin.take_requests().len());

    let log_miss = tokio::time::timeout(Duration::from_secs(2), log_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let log_miss_str = std::str::from_utf8(&log_miss).unwrap().to_string();
    let miss_parts: Vec<&str> = log_miss_str.split('|').collect();
    assert_eq!(3, miss_parts.len(), "{log_miss_str:?}");
    assert_eq!("origin", miss_parts[0]);
    assert!(!miss_parts[1].is_empty(), "{log_miss_str:?}");
    if !expected_addr.is_empty() {
        assert_eq!(expected_addr, miss_parts[1]);
    }
    assert!(miss_parts[2].parse::<u32>().is_ok(), "{log_miss_str:?}");

    // 2. 100% cache hit leaves `ctx.upstream.address` empty and `ctx.timing.upstream_response` `None`.
    let r_hit = send_http(h.proxy_addr, "GET", "/meta.bin", &[]).await;
    assert_eq!(200, r_hit.status);
    assert_eq!(b"0123456789", r_hit.body.as_slice());
    assert_eq!(
        Some("hit"),
        r_hit.headers.get("x-cache-status").map(String::as_str)
    );
    assert!(h.origin.take_requests().is_empty());

    let log_hit = tokio::time::timeout(Duration::from_secs(2), log_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let log_hit_str = std::str::from_utf8(&log_hit).unwrap().to_string();
    let hit_parts: Vec<&str> = log_hit_str.split('|').collect();
    assert_eq!(3, hit_parts.len(), "{log_hit_str:?}");
    assert_eq!("", hit_parts[0], "{log_hit_str:?}");
    assert_eq!("", hit_parts[1], "{log_hit_str:?}");
    assert_eq!("", hit_parts[2], "{log_hit_str:?}");

    let snaps = snap.snapshots.lock().clone();
    assert_eq!(2, snaps.len());
    assert_eq!("origin", snaps[0].upstream_name);
    assert!(!snaps[0].upstream_addr.is_empty());
    assert!(snaps[0].upstream_response.is_some());

    assert_eq!("", snaps[1].upstream_name);
    assert_eq!("", snaps[1].upstream_addr);
    assert_eq!(None, snaps[1].upstream_response);

    // 3. Mixed partial hit (slice 0 cached, slices 1..2 miss) sets upstream name/addr/timing.
    let r_part =
        send_http(h.proxy_addr, "GET", "/mixed.bin", &[("Range", "bytes=0-3")])
            .await;
    assert_eq!(206, r_part.status);
    let _ = log_rx.recv().await.unwrap();
    h.origin.take_requests();

    let r_mixed = send_http(h.proxy_addr, "GET", "/mixed.bin", &[]).await;
    assert_eq!(200, r_mixed.status);
    assert_eq!(b"0123456789", r_mixed.body.as_slice());
    assert_eq!(2, h.origin.take_requests().len());
    let log_mixed = tokio::time::timeout(Duration::from_secs(2), log_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let log_mixed_str = std::str::from_utf8(&log_mixed).unwrap().to_string();
    let mixed_parts: Vec<&str> = log_mixed_str.split('|').collect();
    assert_eq!("origin", mixed_parts[0], "{log_mixed_str:?}");
    assert!(!mixed_parts[1].is_empty(), "{log_mixed_str:?}");
    assert!(mixed_parts[2].parse::<u32>().is_ok(), "{log_mixed_str:?}");
}

#[tokio::test]
async fn test_fake_slice_runtime_preserves_cache_on_transient_5xx_and_429() {
    let mut req = RequestHeader::build("GET", b"/asset.bin", None).unwrap();
    req.insert_header(header::HOST, "example.test").unwrap();

    // 1. Transient 503 on slice 1 must NOT purge cached slices.
    let mut rt_503 = FakeSliceRuntime::new(req.clone(), 4)
        .with_206_slice(0, false, 8, "\"v1\"", b"AAA0", CachePhase::Miss)
        .with_status_slice(1, false, 503, b"unavailable");
    let err_503 = execute_cache_slices(&mut rt_503, &mut Ctx::default())
        .await
        .unwrap_err();
    assert!(err_503.to_string().contains("503"), "{err_503}");
    assert_eq!(0, rt_503.purged_all);
    assert!(rt_503.keepalive_disabled);

    // 2. Transient 429 on slice 1 after evicting stale slice 1 must NOT purge all slices.
    let mut rt_429 = FakeSliceRuntime::new(req.clone(), 4)
        .with_206_slice(0, false, 8, "\"v2\"", b"BBB0", CachePhase::Hit)
        .with_206_slice(1, false, 8, "\"v1\"", b"OLD1", CachePhase::Hit)
        .with_status_slice(1, true, 429, b"rate limited");
    let err_429 = execute_cache_slices(&mut rt_429, &mut Ctx::default())
        .await
        .unwrap_err();
    assert!(err_429.to_string().contains("429"), "{err_429}");
    assert_eq!(
        vec![SliceSlot::Segment { start: 4, end: 7 }],
        rt_429.evicted
    );
    assert_eq!(0, rt_429.purged_all);
    assert!(rt_429.keepalive_disabled);

    // 3. Genuine origin representation changes (200 OK or 416) DO purge slices.
    let mut rt_200 = FakeSliceRuntime::new(req.clone(), 4)
        .with_206_slice(0, false, 8, "\"v1\"", b"AAA0", CachePhase::Miss)
        .with_status_slice(1, false, 200, b"fullbody");
    let _ = execute_cache_slices(&mut rt_200, &mut Ctx::default())
        .await
        .unwrap_err();
    assert_eq!(1, rt_200.purged_all);

    let mut rt_416 = FakeSliceRuntime::new(req, 4)
        .with_206_slice(0, false, 8, "\"v1\"", b"AAA0", CachePhase::Miss)
        .with_416(1, 4, None);
    let _ = execute_cache_slices(&mut rt_416, &mut Ctx::default())
        .await
        .unwrap_err();
    assert_eq!(1, rt_416.purged_all);
}

#[tokio::test]
async fn test_fake_slice_runtime_u32_overflow_rejected_before_header() {
    // 1. Both start and end beyond u32::MAX (slice_size = 1) must return 500
    //    BEFORE writing downstream headers.
    let mut req_beyond =
        RequestHeader::build("GET", b"/huge.bin", None).unwrap();
    req_beyond
        .insert_header(header::HOST, "example.test")
        .unwrap();
    req_beyond
        .insert_header(header::RANGE, "bytes=5000000000-5000000001")
        .unwrap();
    let total = 5_000_000_010u64;
    let mut rt_beyond = FakeSliceRuntime::new(req_beyond, 1).with_206_slice(
        0,
        false,
        total,
        "\"huge\"",
        b"X",
        CachePhase::Miss,
    );
    let err = execute_cache_slices(&mut rt_beyond, &mut Ctx::default())
        .await
        .unwrap_err();
    assert_eq!(pingora::ErrorType::HTTPStatus(500), *err.etype());
    assert!(rt_beyond.sent_header.is_none());
    assert_eq!(
        1,
        rt_beyond
            .drained_counter
            .load(std::sync::atomic::Ordering::Relaxed)
    );

    // 2. Range 0..=u32::MAX must not overflow u32 `last_idx - first_idx + 1`.
    let mut req_wrap = RequestHeader::build("GET", b"/huge.bin", None).unwrap();
    req_wrap
        .insert_header(header::HOST, "example.test")
        .unwrap();
    req_wrap
        .insert_header(header::RANGE, format!("bytes=0-{}", u32::MAX))
        .unwrap();
    let mut rt_wrap = FakeSliceRuntime::new(req_wrap, 1).with_206_slice(
        0,
        false,
        total,
        "\"huge\"",
        b"X",
        CachePhase::Miss,
    );
    let err_wrap = execute_cache_slices(&mut rt_wrap, &mut Ctx::default())
        .await
        .unwrap_err();
    assert_eq!(pingora::ErrorType::HTTPStatus(500), *err_wrap.etype());
    assert!(rt_wrap.sent_header.is_none());

    // 3. Range beyond u32::MAX against a small file still answers 416.
    let mut req_416 = RequestHeader::build("GET", b"/small.bin", None).unwrap();
    req_416.insert_header(header::HOST, "example.test").unwrap();
    req_416
        .insert_header(header::RANGE, "bytes=5000000000-5000000001")
        .unwrap();
    let mut rt_416 = FakeSliceRuntime::new(req_416, 1).with_206_slice(
        0,
        false,
        10,
        "\"small\"",
        b"0",
        CachePhase::Miss,
    );
    let action = execute_cache_slices(&mut rt_416, &mut Ctx::default())
        .await
        .unwrap();
    assert_eq!(SliceAction::Handled, action);
    assert_eq!(
        Some(StatusCode::RANGE_NOT_SATISFIABLE),
        rt_416.sent_header.map(|(h, _)| h.status)
    );
}

#[tokio::test]
async fn test_fake_slice_runtime_write_error_drains_and_disables_keepalive() {
    let mut req = RequestHeader::build("GET", b"/drop.bin", None).unwrap();
    req.insert_header(header::HOST, "example.test").unwrap();
    let mut rt = FakeSliceRuntime::new(req, 4)
        .with_206_slice(0, false, 8, "\"v1\"", b"0123", CachePhase::Miss)
        .with_206_slice(1, false, 8, "\"v1\"", b"4567", CachePhase::Miss);
    rt.fail_write = true;

    let err = execute_cache_slices(&mut rt, &mut Ctx::default())
        .await
        .unwrap_err();
    assert_eq!(&pingora::ErrorSource::Downstream, err.esource());
    assert!(rt.keepalive_disabled);
    assert_eq!(
        1,
        rt.drained_counter
            .load(std::sync::atomic::Ordering::Relaxed)
    );
}

#[tokio::test]
async fn test_server_slice_runtime_maps_downstream_disconnect_to_499_and_subrequest_error()
 {
    // 1. Downstream write failure inside ServerSliceRuntime converts via
    //    `.into_down()` so `Server` classifies it as 499 instead of 500.
    let make_duplex_session = || async {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        client
            .write_all(b"GET /asset.bin HTTP/1.1\r\nHost: example.test\r\n\r\n")
            .await
            .unwrap();
        let mut session = Session::new_h1(Box::new(server));
        session.read_request().await.unwrap();
        (session, client)
    };

    let cache_dir = TempDir::new().unwrap();
    let http_cache =
        new_cache_backend(&cache_dir.path().to_string_lossy()).unwrap();
    let pingap_conf = PingapConfig::new(
        br#"
[upstreams.origin]
addrs = ["127.0.0.1:1"]
[locations.lo]
upstream = "origin"
path = "/"
[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#,
        false,
    )
    .unwrap();
    let location =
        Arc::new(Location::new("lo", &pingap_conf.locations["lo"]).unwrap());
    let confs = crate::server_conf::parse_from_conf(pingap_conf);
    let server = Arc::new(
        crate::Server::new(
            &confs[0],
            crate::AppContext {
                logger: None,
                config_manager: Arc::new(
                    new_file_config_manager(
                        &cache_dir.path().join("cfg.toml").to_string_lossy(),
                    )
                    .unwrap(),
                ),
                server_locations_provider: Arc::new({
                    struct EmptyRoutes;
                    impl crate::ServerLocationsProvider for EmptyRoutes {
                        fn get(
                            &self,
                            _name: &str,
                        ) -> Option<Arc<crate::ServerLocationRoute>>
                        {
                            None
                        }
                    }
                    EmptyRoutes
                }),
                location_provider: Arc::new({
                    struct OneLoc(Arc<Location>);
                    impl LocationProvider for OneLoc {
                        fn get(&self, _name: &str) -> Option<Arc<Location>> {
                            Some(self.0.clone())
                        }
                        fn stats(&self) -> HashMap<String, LocationStats> {
                            HashMap::new()
                        }
                    }
                    OneLoc(location.clone())
                }),
                upstream_provider: Arc::new({
                    struct EmptyUp;
                    impl UpstreamProvider for EmptyUp {
                        fn get(&self, _name: &str) -> Option<Arc<Upstream>> {
                            None
                        }
                        fn list(&self) -> Vec<(String, Arc<Upstream>)> {
                            Vec::new()
                        }
                    }
                    EmptyUp
                }),
                plugin_provider: Arc::new({
                    struct EmptyPlugins;
                    impl PluginProvider for EmptyPlugins {
                        fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
                            None
                        }
                    }
                    EmptyPlugins
                }),
                certificate_provider: Arc::new({
                    struct EmptyCerts;
                    impl pingap_certificate::CertificateProvider
                        for EmptyCerts
                    {
                        fn get(
                            &self,
                            _sni: &str,
                        ) -> Option<Arc<TlsCertificate>> {
                            None
                        }
                        fn list(&self) -> Arc<DynamicCertificates> {
                            Arc::new(ahash::AHashMap::new())
                        }
                        fn store(&self, _data: DynamicCertificates) {}
                    }
                    EmptyCerts
                }),
                listeners: crate::ListenerRegistry::new(),
            },
        )
        .unwrap(),
    );

    let mut ctx = Ctx::default();
    ctx.upstream.location_instance = Some(location);
    ctx.cache.get_or_insert_default().slice = Some(CacheSliceConfig {
        slice_size: 4,
        max_file_size: 1024,
        storage: http_cache,
        eviction: None,
        lock: None,
        lock_retries: None,
        lock_timeout: None,
    });

    let (mut s_hdr, client_hdr) = make_duplex_session().await;
    drop(client_hdr);
    let tpl_hdr =
        SliceRequestTemplate::from_main(s_hdr.req_header(), &ctx, None)
            .unwrap();
    let mut rt_hdr = ServerSliceRuntime {
        server: &server,
        session: &mut s_hdr,
        tpl: tpl_hdr,
        header_sent: false,
    };
    let hdr = ResponseHeader::build(200, None).unwrap();
    let err_hdr = rt_hdr
        .send_downstream_header(
            &mut ctx,
            &SliceResponseMeta::default(),
            hdr,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(&pingora::ErrorSource::Downstream, err_hdr.esource());

    let (mut s_chunk, client_chunk) = make_duplex_session().await;
    let tpl_chunk =
        SliceRequestTemplate::from_main(s_chunk.req_header(), &ctx, None)
            .unwrap();
    let mut rt_chunk = ServerSliceRuntime {
        server: &server,
        session: &mut s_chunk,
        tpl: tpl_chunk,
        header_sent: false,
    };
    let mut hdr_chunk = ResponseHeader::build(200, None).unwrap();
    hdr_chunk
        .insert_header(header::CONTENT_LENGTH, "8")
        .unwrap();
    rt_chunk
        .send_downstream_header(
            &mut ctx,
            &SliceResponseMeta::default(),
            hdr_chunk,
            false,
        )
        .await
        .unwrap();
    drop(client_chunk);
    let err_chunk = rt_chunk
        .write_downstream_chunk(&mut ctx, Bytes::from_static(b"data"))
        .await
        .unwrap_err();
    assert_eq!(&pingora::ErrorSource::Downstream, err_chunk.esource());

    let (mut s_fin, client_fin) = make_duplex_session().await;
    let tpl_fin =
        SliceRequestTemplate::from_main(s_fin.req_header(), &ctx, None)
            .unwrap();
    let mut rt_fin = ServerSliceRuntime {
        server: &server,
        session: &mut s_fin,
        tpl: tpl_fin,
        header_sent: false,
    };
    let mut hdr_fin = ResponseHeader::build(200, None).unwrap();
    hdr_fin
        .insert_header(header::TRANSFER_ENCODING, "chunked")
        .unwrap();
    rt_fin
        .send_downstream_header(
            &mut ctx,
            &SliceResponseMeta::default(),
            hdr_fin,
            false,
        )
        .await
        .unwrap();
    drop(client_fin);
    let err_fin = rt_fin.finish_downstream_body(&mut ctx).await.unwrap_err();
    assert_eq!(&pingora::ErrorSource::Downstream, err_fin.esource());

    // 2. End-to-end dead backend: subrequest short-circuits `fail_to_proxy`
    //    without emitting synthetic HTML as slice data, so client gets 502.
    let h = spawn_slice_harness(4, b"0123456789", r#""p1""#).await;
    h.origin_task.abort();
    let _ = h.upstream.run_health_check().await;
    let resp = send_http(h.proxy_addr, "GET", "/dead.bin", &[]).await;
    assert!(matches!(resp.status, 502 | 503), "status={}", resp.status);
}

#[tokio::test]
async fn test_fake_slice_runtime_drains_subrequest_when_send_header_fails() {
    use std::sync::atomic::Ordering;

    // 1. `forward_non_206_response`: `send_downstream_header` failure drains `sub`.
    let mut req_200 = RequestHeader::build("GET", b"/200.bin", None).unwrap();
    req_200.insert_header(header::HOST, "example.test").unwrap();
    let mut rt_200 = FakeSliceRuntime::new(req_200, 4)
        .with_status_slice(0, false, 200, b"body");
    rt_200.fail_send_header = true;
    let err_200 = execute_cache_slices(&mut rt_200, &mut Ctx::default())
        .await
        .unwrap_err();
    assert_eq!(&pingora::ErrorSource::Downstream, err_200.esource());
    assert_eq!(1, rt_200.drained_counter.load(Ordering::Relaxed));
    assert_eq!(0, rt_200.aborted_counter.load(Ordering::Relaxed));

    // 2. `handle_validated_206_probe`: `send_downstream_header` failure drains `sub`.
    let mut req_206 = RequestHeader::build("GET", b"/206.bin", None).unwrap();
    req_206.insert_header(header::HOST, "example.test").unwrap();
    let mut rt_206 = FakeSliceRuntime::new(req_206, 4).with_206_slice(
        0,
        false,
        8,
        "\"v1\"",
        b"0123",
        CachePhase::Miss,
    );
    rt_206.fail_send_header = true;
    let err_206 = execute_cache_slices(&mut rt_206, &mut Ctx::default())
        .await
        .unwrap_err();
    assert_eq!(&pingora::ErrorSource::Downstream, err_206.esource());
    assert_eq!(1, rt_206.drained_counter.load(Ordering::Relaxed));
    assert_eq!(0, rt_206.aborted_counter.load(Ordering::Relaxed));
}

#[test]
fn test_validate_slice_range_max_slices_boundary() {
    let slice_size = 4u64;
    // Exactly `MAX_SLICES_PER_REQUEST` (1_000_000) slices: indices 0..=999_999.
    let ok_end = MAX_SLICES_PER_REQUEST * slice_size - 1;
    assert_eq!(
        (0, 999_999),
        validate_slice_range(0, ok_end, slice_size).unwrap()
    );

    // One slice over (`1_000_001` slices): indices 0..=1_000_000 -> 500 error.
    let err_end = (MAX_SLICES_PER_REQUEST + 1) * slice_size - 1;
    let err = validate_slice_range(0, err_end, slice_size).unwrap_err();
    assert_eq!(pingora::ErrorType::HTTPStatus(500), *err.etype());

    // Shifted window starting past 0 at exact `1_000_000` ok vs `1_000_001` err.
    let base_start = 500 * slice_size;
    let shifted_ok_end = (500 + MAX_SLICES_PER_REQUEST) * slice_size - 1;
    assert_eq!(
        (500, 1_000_499),
        validate_slice_range(base_start, shifted_ok_end, slice_size).unwrap()
    );
    let shifted_err_end = (500 + MAX_SLICES_PER_REQUEST + 1) * slice_size - 1;
    assert_eq!(
        true,
        validate_slice_range(base_start, shifted_err_end, slice_size).is_err()
    );
}

#[tokio::test]
async fn test_slice_range_header_filter_out_of_bounds_keeps_sub_range_applied_false()
 {
    use super::subrequest::SliceCacheTemplate;
    use pingap_core::CacheInfo;
    use tokio_test::io::Builder;

    let cache_dir = TempDir::new().unwrap();
    let http_cache =
        new_cache_backend(&cache_dir.path().to_string_lossy()).unwrap();
    let pingap_conf = PingapConfig::new(
        br#"
[upstreams.origin]
addrs = ["127.0.0.1:1"]
[locations.lo]
upstream = "origin"
path = "/"
[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#,
        false,
    )
    .unwrap();
    let location =
        Arc::new(Location::new("lo", &pingap_conf.locations["lo"]).unwrap());

    let req = RequestHeader::build("GET", b"/slice.bin", None).unwrap();
    let keyspace = CacheResourceKeyspace::from_parts(
        Some("ns"),
        "slice.test",
        "/slice.bin",
        None,
        None,
        vec![],
        vec![],
    );
    let cache_info = CacheInfo::default();
    let mut spec = SliceSubrequestSpec {
        slice_index: 0,
        slice_start: 0,
        slice_end: 3,
        sub_range: Some((10, 12)),
        force_expired: false,
        req_header: req,
        location_name: Arc::from("lo"),
        location_instance: location,
        upstream_name: Arc::from("origin"),
        max_retries: None,
        max_retry_window: None,
        client_ip: None,
        remote_addr: None,
        remote_port: None,
        server_addr: None,
        server_port: None,
        variables: None,
        plugins: None,
        plugin_flags: pingap_core::PluginChainFlags::EMPTY,
        attempt_hook_plugins: None,
        keyspace,
        cache_template: SliceCacheTemplate::from_cache_info(&cache_info),
        slice_cfg: CacheSliceConfig {
            slice_size: 4,
            max_file_size: 1024,
            storage: http_cache,
            eviction: None,
            lock: None,
            lock_retries: None,
            lock_timeout: None,
        },
        raw_header: Mutex::new(None),
        outcome: Mutex::new(SliceResponseMeta::default()),
    };

    let make_session = || async {
        let mock_io = Builder::new()
            .read(b"GET /slice.bin HTTP/1.1\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        session
    };

    let mut resp = ResponseHeader::build(206, None).unwrap();
    resp.insert_header("Content-Range", "bytes 0-3/10").unwrap();
    resp.insert_header("Content-Length", "4").unwrap();
    resp.insert_header("ETag", r#""v1""#).unwrap();

    // Out-of-bounds `sub_range` (10..12 on a 4-byte slice) clamps to (4, 4),
    // returns `RangeType::None`, leaves `Content-Length: 4`, and leaves
    // `sub_range_applied == false`.
    let mut session_oob = make_session().await;
    let ctx = Ctx::default();
    let rt_oob =
        slice_range_header_filter(&spec, &mut session_oob, &mut resp, &ctx);
    assert_eq!(true, matches!(rt_oob, RangeType::None));
    assert_eq!(false, spec.outcome.lock().sub_range_applied);
    assert_eq!(
        Some("4"),
        resp.headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
    );

    // Equal start/end (`sub_range: Some((2, 2))`) also yields `RangeType::None`
    // without setting `sub_range_applied`.
    spec.sub_range = Some((2, 2));
    let mut session_empty = make_session().await;
    let rt_empty =
        slice_range_header_filter(&spec, &mut session_empty, &mut resp, &ctx);
    assert_eq!(true, matches!(rt_empty, RangeType::None));
    assert_eq!(false, spec.outcome.lock().sub_range_applied);

    // In-bounds `sub_range: Some((1, 3))` returns `RangeType::Single(1..3)` and
    // sets `sub_range_applied = true`.
    spec.sub_range = Some((1, 3));
    let mut session_ok = make_session().await;
    let rt_ok =
        slice_range_header_filter(&spec, &mut session_ok, &mut resp, &ctx);
    assert_eq!(
        true,
        matches!(rt_ok, RangeType::Single(ref r) if *r == (1..3))
    );
    assert_eq!(true, spec.outcome.lock().sub_range_applied);
    assert_eq!(
        Some("2"),
        resp.headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
    );
}
