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

// Import necessary modules and types from supervisors and external crates.
use super::{AddrStr, Ctx, get_hostname};
use bytes::BytesMut;
use http::header;
use http::{HeaderName, HeaderValue};
use pingora::http::RequestHeader;
use pingora::proxy::Session;
use snafu::{ResultExt, Snafu};
use std::str::FromStr;

mod path_query;
mod trusted_proxy;

pub use path_query::*;
pub use trusted_proxy::*;

// Define string constants for commonly used HTTP header names.
pub(super) const HTTP_HEADER_X_FORWARDED_FOR: &str = "x-forwarded-for";

// Define byte slice constants for special variable tags used in header value processing.
// These are matched against the raw bytes of a header value.
/// The `$hostname` tag of a header value: the name of the host pingap
/// runs on.
pub const HOST_NAME_TAG: &[u8] = b"$hostname";
const HOST_TAG: &[u8] = b"$host";
const SCHEME_TAG: &[u8] = b"$scheme";
const REMOTE_ADDR_TAG: &[u8] = b"$remote_addr";
const REMOTE_PORT_TAG: &[u8] = b"$remote_port";
const SERVER_ADDR_TAG: &[u8] = b"$server_addr";
const SERVER_PORT_TAG: &[u8] = b"$server_port";
const PROXY_ADD_FORWARDED_TAG: &[u8] = b"$proxy_add_x_forwarded_for";
const UPSTREAM_ADDR_TAG: &[u8] = b"$upstream_addr";
const JA4_TAG: &[u8] = b"$ja4";
const CLIENT_IP_TAG: &[u8] = b"$client_ip";
const FORWARDED_PROTO_TAG: &[u8] = b"$forwarded_proto";
const FORWARDED_HOST_TAG: &[u8] = b"$forwarded_host";
const FORWARDED_PORT_TAG: &[u8] = b"$forwarded_port";
const TLS_SERVER_NAME_TAG: &[u8] = b"$tls_server_name";
const TLS_CLIENT_SUBJECT_TAG: &[u8] = b"$tls_client_subject";
const TLS_CLIENT_FINGERPRINT_TAG: &[u8] = b"$tls_client_fingerprint";
const TLS_CLIENT_SERIAL_TAG: &[u8] = b"$tls_client_serial";
const TLS_CLIENT_VERIFIED_TAG: &[u8] = b"$tls_client_verified";
const PROXY_PROTOCOL_ALPN_TAG: &[u8] = b"$proxy_protocol_alpn";
const PROXY_PROTOCOL_AUTHORITY_TAG: &[u8] = b"$proxy_protocol_authority";
const PROXY_PROTOCOL_UNIQUE_ID_TAG: &[u8] = b"$proxy_protocol_unique_id";
const PROXY_PROTOCOL_NETNS_TAG: &[u8] = b"$proxy_protocol_netns";
const PROXY_PROTOCOL_TLS_VERSION_TAG: &[u8] = b"$proxy_protocol_tls_version";
const PROXY_PROTOCOL_TLS_CN_TAG: &[u8] = b"$proxy_protocol_tls_cn";
const PROXY_PROTOCOL_TLS_CIPHER_TAG: &[u8] = b"$proxy_protocol_tls_cipher";
const PROXY_PROTOCOL_AWS_VPCE_ID_TAG: &[u8] = b"$proxy_protocol_aws_vpce_id";
const PROXY_PROTOCOL_TLV_PREFIX: &[u8] = b"$proxy_protocol_tlv_";
const LLM_MODEL_TAG: &[u8] = b"$llm_model";

// Define static HeaderValues for HTTP and HTTPS schemes to avoid re-creation.
static SCHEME_HTTPS: HeaderValue = HeaderValue::from_static("https");
static SCHEME_HTTP: HeaderValue = HeaderValue::from_static("http");

/// Defines the custom error types for this module using the snafu crate.
#[derive(Debug, Snafu)]
pub enum Error {
    /// Error for when a string cannot be parsed into a valid HeaderValue.
    #[snafu(display("invalid header value: {value} - {source}"))]
    InvalidHeaderValue {
        value: String,
        source: header::InvalidHeaderValue,
    },
    /// Error for when a string cannot be parsed into a valid HeaderName.
    #[snafu(display("invalid header name: {value} - {source}"))]
    InvalidHeaderName {
        value: String,
        source: header::InvalidHeaderName,
    },
}
/// A convenient type alias for `Result` with the module's `Error` type.
type Result<T, E = Error> = std::result::Result<T, E>;

/// A type alias for a tuple representing an HTTP header.
pub type HttpHeader = (HeaderName, HeaderValue);

/// Gets the request host by checking the URI first, then falling back to the "Host" header.
///
/// This function follows the common practice of prioritizing the host from the absolute URI
/// (e.g., in `GET http://example.com/path HTTP/1.1`) over the `Host` header field.
pub fn get_host(header: &RequestHeader) -> Option<&str> {
    get_request_host(header).map(strip_root_label)
}

/// The host of the request as it was sent, less its port: what
/// [`get_host`] gives before it drops the root label.
///
/// The cache key is made of this one. The request goes to the upstream
/// with the `Host` it came with, and an upstream that answers
/// `example.com.` differently from `example.com` - it does not know the
/// name, or writes it into a redirect - must not have that answer stored
/// as the answer for the other.
pub fn get_request_host(header: &RequestHeader) -> Option<&str> {
    // First, try to get the host directly from the parsed URI.
    // http2 will always have a host in the uri
    match header.uri.host() {
        Some(host) => Some(host),
        // If not in the URI, fall back to the "Host" header.
        None => header
            .headers
            .get(http::header::HOST)
            // Convert the header value to a string slice.
            .and_then(|value| value.to_str().ok())
            .map(strip_port),
    }
}

/// `example.com.` is `example.com` with the root label written out, and
/// names the same host. Matched as it came, it missed every location
/// configured for the host and fell through to the catch-all, past the
/// plugins that guard the host, while the upstream served it as that host.
#[inline]
pub fn strip_root_label(host: &str) -> &str {
    match host.strip_suffix('.') {
        Some(name) if !name.is_empty() => name,
        _ => host,
    }
}

/// Puts the cookies of a request into one `Cookie` field.
///
/// HTTP/2 lets a client send them as several fields (RFC 9113 8.2.3), and
/// everything that reads a cookie reads the first field: a token in the
/// second was not found by `jwt`, a sticky cookie not by the traffic
/// split, a `{~name}` not by the access log. An HTTP/1.1 upstream is owed
/// the single field anyway. A request with one field, or none, is left as
/// it is.
pub fn merge_cookie_headers(header: &mut RequestHeader) {
    let mut values = header.headers.get_all(http::header::COOKIE).iter();
    let (Some(first), Some(second)) = (values.next(), values.next()) else {
        return;
    };
    let mut merged = BytesMut::with_capacity(
        first.len() + second.len() + 2 + values.size_hint().0 * 16,
    );
    merged.extend_from_slice(first.as_bytes());
    for value in std::iter::once(second).chain(values) {
        merged.extend_from_slice(b"; ");
        merged.extend_from_slice(value.as_bytes());
    }
    if let Ok(value) = HeaderValue::from_maybe_shared(merged.freeze()) {
        let _ = header.insert_header(http::header::COOKIE, value);
    }
}

/// Drops the `:port` suffix of a `Host` value. An IPv6 literal keeps its
/// brackets, and the colons inside them are not a port separator:
/// `[::1]:8080` is `[::1]`, the same form `Uri::host` reports.
pub(crate) fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        return match host.find(']') {
            Some(end) => &host[..=end],
            None => host,
        };
    }
    host.split(':').next().unwrap_or(host)
}

/// Converts a single string in "name: value" format into an `HttpHeader` tuple.
///
/// This is a utility function for parsing header configurations. It trims whitespace
/// from both the name and the value.
pub fn convert_header(value: &str) -> Result<Option<HttpHeader>> {
    // `split_once` is an efficient way to split the string into two parts at the first colon.
    value
        .split_once(':')
        // If a colon exists, map the key and value parts.
        .map(|(k, v)| {
            // Parse the trimmed key into a HeaderName, wrapping errors.
            let name = HeaderName::from_str(k.trim())
                .context(InvalidHeaderNameSnafu { value: k })?;
            // Parse the trimmed value into a HeaderValue, wrapping errors.
            let value = HeaderValue::from_str(v.trim())
                .context(InvalidHeaderValueSnafu { value: v })?;
            // If both parsing steps succeed, return the header tuple.
            Ok(Some((name, value)))
        })
        // If `split_once` returns None (no colon), default to `Ok(None)`.
        .unwrap_or(Ok(None))
}

/// Converts a slice of strings into a `Vec` of `HttpHeader`s.
///
/// This function iterates over a list of header strings and uses `convert_header`
/// on each, collecting the valid results into a vector.
pub fn convert_headers(header_values: &[String]) -> Result<Vec<HttpHeader>> {
    header_values
        .iter()
        // `filter_map` is used to iterate, convert, and filter out `None` results elegantly.
        // `transpose` flips `Option<Result<T>>` to `Result<Option<T>>`, which is what `filter_map` expects.
        .filter_map(|item| convert_header(item).transpose())
        // `collect` gathers the `Result<HttpHeader>` items. If any item is an `Err`, `collect` will return that `Err`.
        .collect()
}

// Define common, pre-built HTTP headers as static constants for reuse and performance.
/// `Cache-Control: private, no-store`.
pub static HTTP_HEADER_NO_STORE: HttpHeader = (
    header::CACHE_CONTROL,
    HeaderValue::from_static("private, no-store"),
);
/// `Cache-Control: private, no-cache`.
pub static HTTP_HEADER_NO_CACHE: HttpHeader = (
    header::CACHE_CONTROL,
    HeaderValue::from_static("private, no-cache"),
);
/// `Content-Type: application/json; charset=utf-8`.
pub static HTTP_HEADER_CONTENT_JSON: HttpHeader = (
    header::CONTENT_TYPE,
    HeaderValue::from_static("application/json; charset=utf-8"),
);
/// `Content-Type: text/html; charset=utf-8`.
pub static HTTP_HEADER_CONTENT_HTML: HttpHeader = (
    header::CONTENT_TYPE,
    HeaderValue::from_static("text/html; charset=utf-8"),
);
/// `Content-Type: text/plain; charset=utf-8`.
pub static HTTP_HEADER_CONTENT_TEXT: HttpHeader = (
    header::CONTENT_TYPE,
    HeaderValue::from_static("text/plain; charset=utf-8"),
);
/// `Transfer-Encoding: chunked`.
pub static HTTP_HEADER_TRANSFER_CHUNKED: HttpHeader = (
    header::TRANSFER_ENCODING,
    HeaderValue::from_static("chunked"),
);
/// The header name `X-Request-Id`.
pub static HTTP_HEADER_NAME_X_REQUEST_ID: HeaderName =
    HeaderName::from_static("x-request-id");

/// Resolves a header value that cannot change for the life of the process -
/// `$hostname` and `$<ENV_VAR>` - so it can be stored as a plain value when
/// the configuration is loaded instead of being looked up on every request
/// (`std::env::var` takes a process-wide lock and allocates each time).
/// Values that depend on the request (`$host`, `$http_*`, `:key`, ...) and
/// plain values come back unchanged, as does a `$NAME` whose variable is not
/// set, so the request path treats it exactly as before.
pub fn resolve_static_header_value(value: HeaderValue) -> HeaderValue {
    let buf = value.as_bytes();
    if buf.first() != Some(&b'$') {
        return value;
    }
    if buf == HOST_NAME_TAG {
        return HeaderValue::from_str(get_hostname()).unwrap_or(value);
    }
    let request_tags: [&[u8]; 27] = [
        HOST_TAG,
        SCHEME_TAG,
        REMOTE_ADDR_TAG,
        REMOTE_PORT_TAG,
        SERVER_ADDR_TAG,
        SERVER_PORT_TAG,
        PROXY_ADD_FORWARDED_TAG,
        UPSTREAM_ADDR_TAG,
        JA4_TAG,
        CLIENT_IP_TAG,
        FORWARDED_PROTO_TAG,
        FORWARDED_HOST_TAG,
        FORWARDED_PORT_TAG,
        TLS_SERVER_NAME_TAG,
        TLS_CLIENT_SUBJECT_TAG,
        TLS_CLIENT_FINGERPRINT_TAG,
        TLS_CLIENT_SERIAL_TAG,
        TLS_CLIENT_VERIFIED_TAG,
        PROXY_PROTOCOL_ALPN_TAG,
        PROXY_PROTOCOL_AUTHORITY_TAG,
        PROXY_PROTOCOL_UNIQUE_ID_TAG,
        PROXY_PROTOCOL_NETNS_TAG,
        PROXY_PROTOCOL_TLS_VERSION_TAG,
        PROXY_PROTOCOL_TLS_CN_TAG,
        PROXY_PROTOCOL_TLS_CIPHER_TAG,
        PROXY_PROTOCOL_AWS_VPCE_ID_TAG,
        LLM_MODEL_TAG,
    ];
    if request_tags.contains(&buf)
        || buf.starts_with(b"$http_")
        || buf.starts_with(PROXY_PROTOCOL_TLV_PREFIX)
    {
        return value;
    }
    let Ok(name) = std::str::from_utf8(&buf[1..]) else {
        return value;
    };
    match std::env::var(name) {
        Ok(env_value) => HeaderValue::from_str(&env_value).unwrap_or(value),
        Err(_) => value,
    }
}

/// One field of the client's certificate as a header value: empty when
/// the client showed none, or the field can not be a header value.
fn tls_client_value(
    ctx: &Ctx,
    field: impl Fn(&crate::TlsClientCert) -> &str,
) -> HeaderValue {
    ctx.conn
        .tls_client_cert
        .as_deref()
        .and_then(|cert| HeaderValue::from_str(field(cert)).ok())
        .unwrap_or_else(|| HeaderValue::from_static(""))
}

/// One field of the inbound PROXY protocol v2 TLVs as a header value: empty
/// when absent or invalid as a header value so client-spoofed headers never pass.
fn proxy_protocol_value<'a>(
    ctx: &'a Ctx,
    field: impl FnOnce(&'a crate::ProxyProtocolTlvs) -> Option<&'a str>,
) -> HeaderValue {
    ctx.conn
        .proxy_protocol_tlvs
        .as_deref()
        .and_then(field)
        .and_then(|val| HeaderValue::from_str(val).ok())
        .unwrap_or_else(|| HeaderValue::from_static(""))
}

fn parse_tlv_type_bytes(suffix: &[u8]) -> Option<u8> {
    let text = std::str::from_utf8(suffix).ok()?;
    if let Some(hex) =
        text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))
    {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        return u8::from_str_radix(hex, 16).ok();
    }
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u8>().ok()
}

/// Processes a `HeaderValue` that may contain a special dynamic variable (e.g., `$host`).
/// It replaces the variable with its corresponding runtime value.
#[inline]
pub fn convert_header_value(
    value: &HeaderValue,
    session: &Session,
    ctx: &Ctx,
) -> Option<HeaderValue> {
    // Work with the raw byte representation of the header value for efficient matching.
    let buf = value.as_bytes();

    // Perform a quick check for the special variable prefix ('$' or ':') to exit early
    // for normal header values, which is the most common case.
    if buf.is_empty() || !(buf[0] == b'$' || buf[0] == b':') {
        return None;
    }

    // A helper closure to reduce boilerplate when converting a string slice to a HeaderValue.
    let to_header_value = |s: &str| HeaderValue::from_str(s).ok();

    // Match the entire byte slice against the predefined variable tags.
    match buf {
        HOST_TAG => get_host(session.req_header()).and_then(to_header_value),
        SCHEME_TAG => Some(if ctx.conn.tls_version.is_some() {
            SCHEME_HTTPS.clone()
        } else {
            SCHEME_HTTP.clone()
        }),
        HOST_NAME_TAG => to_header_value(get_hostname()),
        REMOTE_ADDR_TAG => {
            ctx.conn.remote_addr.as_deref().and_then(to_header_value)
        },
        REMOTE_PORT_TAG => ctx.conn.remote_port.and_then(|p| {
            // Use `itoa` to format the integer directly into a valid header value
            // without creating an intermediate `String`.
            HeaderValue::from_str(itoa::Buffer::new().format(p)).ok()
        }),
        SERVER_ADDR_TAG => {
            ctx.conn.server_addr.as_deref().and_then(to_header_value)
        },
        SERVER_PORT_TAG => ctx.conn.server_port.and_then(|p| {
            HeaderValue::from_str(itoa::Buffer::new().format(p)).ok()
        }),
        UPSTREAM_ADDR_TAG => {
            if !ctx.upstream.address.is_empty() {
                to_header_value(&ctx.upstream.address)
            } else {
                None
            }
        },
        JA4_TAG => ctx
            .conn
            .ja4
            .as_deref()
            .and_then(|fingerprint| to_header_value(fingerprint.ja4())),
        // The address of the client, as far as it can be vouched for:
        // what a trusted proxy says of it, and the peer's own where there
        // is none - or no list of them, in which case a forwarded header
        // is only what the request claims.
        CLIENT_IP_TAG => {
            if has_trusted_proxies() {
                match ctx.conn.client_ip.as_deref() {
                    Some(client_ip) => to_header_value(client_ip),
                    None => {
                        let client_ip = resolve_client_ip_str(
                            session,
                            ctx.conn.remote_addr.as_deref(),
                        );
                        to_header_value(&client_ip)
                    },
                }
            } else {
                ctx.conn.remote_addr.as_deref().and_then(to_header_value)
            }
        },
        // The scheme and the host the client used, which behind a proxy
        // that ends TLS are not the ones this connection has: what a
        // trusted proxy says of them, and this connection's otherwise.
        FORWARDED_PROTO_TAG => Some(if client_used_https(session, ctx) {
            SCHEME_HTTPS.clone()
        } else {
            SCHEME_HTTP.clone()
        }),
        // Only what reads as the name of a host, with or without a port:
        // it goes into a header the upstream may build links from.
        FORWARDED_HOST_TAG => trusted_proxy::forwarded_by_trusted_proxy(
            session,
            &trusted_proxy::HTTP_HEADER_X_FORWARDED_HOST,
        )
        .filter(|host| trusted_proxy::is_host_name(host))
        .and_then(to_header_value)
        .or_else(|| get_host(session.req_header()).and_then(to_header_value)),
        // The server name (SNI) the client sent in the handshake, and the
        // certificate it showed on a server that asks for one. Without a
        // value it is empty and not missing: the header is set all the
        // same, and what the client sent under that name does not reach
        // the upstream as if the proxy had vouched for it.
        TLS_SERVER_NAME_TAG => Some(
            ctx.conn
                .tls_server_name
                .as_deref()
                .and_then(to_header_value)
                .unwrap_or_else(|| HeaderValue::from_static("")),
        ),
        TLS_CLIENT_SUBJECT_TAG => {
            Some(tls_client_value(ctx, |cert| cert.subject.as_str()))
        },
        TLS_CLIENT_FINGERPRINT_TAG => {
            Some(tls_client_value(ctx, |cert| cert.fingerprint.as_str()))
        },
        TLS_CLIENT_SERIAL_TAG => {
            Some(tls_client_value(ctx, |cert| cert.serial.as_str()))
        },
        TLS_CLIENT_VERIFIED_TAG => Some(HeaderValue::from_static(
            if ctx.conn.tls_client_cert.is_some() {
                "true"
            } else {
                "false"
            },
        )),
        PROXY_PROTOCOL_ALPN_TAG => {
            Some(proxy_protocol_value(ctx, |tlvs| tlvs.alpn.as_deref()))
        },
        PROXY_PROTOCOL_AUTHORITY_TAG => {
            Some(proxy_protocol_value(ctx, |tlvs| tlvs.authority.as_deref()))
        },
        PROXY_PROTOCOL_UNIQUE_ID_TAG => {
            Some(proxy_protocol_value(ctx, |tlvs| tlvs.unique_id.as_deref()))
        },
        PROXY_PROTOCOL_NETNS_TAG => {
            Some(proxy_protocol_value(ctx, |tlvs| tlvs.netns.as_deref()))
        },
        PROXY_PROTOCOL_TLS_VERSION_TAG => {
            Some(proxy_protocol_value(ctx, |tlvs| {
                tlvs.tls_version.as_deref()
            }))
        },
        PROXY_PROTOCOL_TLS_CN_TAG => {
            Some(proxy_protocol_value(ctx, |tlvs| tlvs.tls_cn.as_deref()))
        },
        PROXY_PROTOCOL_TLS_CIPHER_TAG => {
            Some(proxy_protocol_value(ctx, |tlvs| tlvs.tls_cipher.as_deref()))
        },
        PROXY_PROTOCOL_AWS_VPCE_ID_TAG => {
            Some(proxy_protocol_value(ctx, |tlvs| {
                tlvs.aws_vpce_id.as_deref()
            }))
        },
        LLM_MODEL_TAG => ctx
            .features
            .as_ref()
            .and_then(|f| f.llm_model.as_deref())
            .and_then(to_header_value),
        // The port that goes with the scheme above: the one the proxy
        // names, or the default of the scheme it names. Without either it
        // is the port of this listener, as it has always been.
        FORWARDED_PORT_TAG => {
            let forwarded = trusted_proxy::forwarded_by_trusted_proxy(
                session,
                &trusted_proxy::HTTP_HEADER_X_FORWARDED_PORT,
            )
            .and_then(|port| port.parse::<u16>().ok())
            .filter(|port| *port > 0)
            .or_else(|| {
                trusted_proxy::forwarded_scheme(session)
                    .map(|https| if https { 443 } else { 80 })
            })
            .or(ctx.conn.server_port);
            forwarded.and_then(|port| {
                HeaderValue::from_str(itoa::Buffer::new().format(port)).ok()
            })
        },
        PROXY_ADD_FORWARDED_TAG => {
            ctx.conn.remote_addr.as_deref().and_then(|remote_addr| {
                // Build the new `x-forwarded-for` value efficiently using `BytesMut` to avoid `format!`.
                // Every line of the request goes in, in order: a proxy in
                // front may add its entry as a line of its own, and with
                // only the first line kept that entry - the client's real
                // address - was lost, leaving what the client wrote.
                let existing = session
                    .req_header()
                    .headers
                    .get_all(HTTP_HEADER_X_FORWARDED_FOR);
                if existing.iter().all(|v| v.is_empty()) {
                    return HeaderValue::from_str(remote_addr).ok();
                }
                let capacity = existing
                    .iter()
                    .filter(|v| !v.is_empty())
                    .map(|v| v.as_bytes().len() + 2)
                    .sum::<usize>()
                    + remote_addr.len();
                let mut value_buf = BytesMut::with_capacity(capacity);
                for value in existing.iter() {
                    if value.is_empty() {
                        continue;
                    }
                    value_buf.extend_from_slice(value.as_bytes());
                    value_buf.extend_from_slice(b", ");
                }
                value_buf.extend_from_slice(remote_addr.as_bytes());
                HeaderValue::from_maybe_shared(value_buf.freeze()).ok()
            })
        },
        // If no predefined tag matches, it might be a different type of variable (e.g., `$http_...`).
        _ => handle_special_headers(buf, session, ctx),
    }
}

/// Looks up a `$http_<name>` request header variable, mapping `_` to `-` on
/// the stack for header names up to 128 bytes.
#[inline]
fn lookup_http_header_var<'a>(
    header: &'a RequestHeader,
    key: &str,
) -> Option<&'a HeaderValue> {
    let bytes = key.as_bytes();
    if !bytes.contains(&b'_') {
        return header.headers.get(key);
    }
    if bytes.len() <= 128 {
        let mut buf = [0u8; 128];
        for (dst, &src) in buf.iter_mut().zip(bytes.iter()) {
            *dst = if src == b'_' { b'-' } else { src };
        }
        return HeaderName::from_bytes(&buf[..bytes.len()])
            .ok()
            .and_then(|name| header.headers.get(&name));
    }
    let normalized = key.replace('_', "-");
    header.headers.get(normalized.as_str())
}

/// A helper function to handle more complex or less common special header variables.
/// This function is called as a fallback from `convert_header_value`.
#[inline]
fn handle_special_headers(
    buf: &[u8],
    session: &Session,
    ctx: &Ctx,
) -> Option<HeaderValue> {
    // Handle variables that reference request headers, like `$http_user_agent`.
    if let Some(name) = buf.strip_prefix(b"$http_") {
        let key = std::str::from_utf8(name).ok()?;
        // nginx spelling: `$http_user_agent` names `User-Agent`. Header names
        // never contain underscores, so mapping them is unambiguous.
        return lookup_http_header_var(session.req_header(), key).cloned();
    }
    // Handle arbitrary PROXY protocol v2 TLV lookups (`$proxy_protocol_tlv_0xEA` / `_234`).
    if let Some(suffix) = buf.strip_prefix(PROXY_PROTOCOL_TLV_PREFIX) {
        let value = parse_tlv_type_bytes(suffix)
            .and_then(|tlv_type| {
                ctx.conn
                    .proxy_protocol_tlvs
                    .as_deref()
                    .and_then(|tlvs| tlvs.get_tlv_string(tlv_type))
            })
            .and_then(|val| HeaderValue::from_str(val.as_ref()).ok())
            .unwrap_or_else(|| HeaderValue::from_static(""));
        return Some(value);
    }
    // Handle variables that reference environment variables, like `$PATH`.
    if buf.starts_with(b"$") {
        let var_name = std::str::from_utf8(&buf[1..]).ok()?;
        // Look up the environment variable and convert its value to a HeaderValue.
        return std::env::var(var_name)
            .ok()
            .and_then(|v| HeaderValue::from_str(&v).ok());
    }
    // Handle variables that reference fields in the `Ctx` struct, like `:connection_id`.
    if buf.starts_with(b":") {
        let key = std::str::from_utf8(&buf[1..]).ok()?;
        // Use `append_log_value` to get the string representation of the context field.
        let mut value = BytesMut::with_capacity(20);
        ctx.append_log_value(&mut value, key);
        if !value.is_empty() {
            // Convert the resulting bytes to a HeaderValue.
            return HeaderValue::from_bytes(&value).ok();
        }
    }
    // If no pattern matches, return None.
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ConnectionInfo, TlsClientCert, UpstreamInfo, new_test_session,
    };
    use pretty_assertions::assert_eq;
    use std::sync::Arc;

    #[test]
    fn test_convert_headers() {
        let headers = convert_headers(&[
            "Content-Type: application/octet-stream".to_string(),
            "X-Server: $hostname".to_string(),
            "X-User: $USER".to_string(),
        ])
        .unwrap();
        assert_eq!(3, headers.len());
        assert_eq!("content-type", headers[0].0.to_string());
        assert_eq!("application/octet-stream", headers[0].1.to_str().unwrap());
        assert_eq!("x-server", headers[1].0.to_string());
        assert_eq!(false, headers[1].1.to_str().unwrap().is_empty());
        assert_eq!("x-user", headers[2].0.to_string());
        assert_eq!(false, headers[2].1.to_str().unwrap().is_empty());
    }

    #[test]
    fn test_static_value() {
        assert_eq!(
            "cache-control: private, no-store",
            format!(
                "{}: {}",
                HTTP_HEADER_NO_STORE.0.to_string(),
                HTTP_HEADER_NO_STORE.1.to_str().unwrap_or_default()
            )
        );

        assert_eq!(
            "cache-control: private, no-cache",
            format!(
                "{}: {}",
                HTTP_HEADER_NO_CACHE.0.to_string(),
                HTTP_HEADER_NO_CACHE.1.to_str().unwrap_or_default()
            )
        );

        assert_eq!(
            "content-type: application/json; charset=utf-8",
            format!(
                "{}: {}",
                HTTP_HEADER_CONTENT_JSON.0.to_string(),
                HTTP_HEADER_CONTENT_JSON.1.to_str().unwrap_or_default()
            )
        );

        assert_eq!(
            "content-type: text/html; charset=utf-8",
            format!(
                "{}: {}",
                HTTP_HEADER_CONTENT_HTML.0.to_string(),
                HTTP_HEADER_CONTENT_HTML.1.to_str().unwrap_or_default()
            )
        );

        assert_eq!(
            "transfer-encoding: chunked",
            format!(
                "{}: {}",
                HTTP_HEADER_TRANSFER_CHUNKED.0.to_string(),
                HTTP_HEADER_TRANSFER_CHUNKED.1.to_str().unwrap_or_default()
            )
        );

        assert_eq!("x-request-id", HTTP_HEADER_NAME_X_REQUEST_ID.to_string());

        assert_eq!(
            "content-type: text/plain; charset=utf-8",
            format!(
                "{}: {}",
                HTTP_HEADER_CONTENT_TEXT.0.to_string(),
                HTTP_HEADER_CONTENT_TEXT.1.to_str().unwrap_or_default()
            )
        );
    }

    /// The certificate of a client as header values: its fields with one,
    /// and empty - not left as the variable is written - without.
    #[tokio::test]
    async fn test_tls_client_header_values() {
        let session = new_test_session(&["Host: pingap.io"], "/").await;
        let value = |ctx: &Ctx, tag: &str| {
            convert_header_value(
                &HeaderValue::from_str(tag).unwrap(),
                &session,
                ctx,
            )
            .map(|value| value.to_str().unwrap().to_string())
        };
        let mut ctx = Ctx::default();
        for tag in [
            "$tls_server_name",
            "$tls_client_subject",
            "$tls_client_fingerprint",
            "$tls_client_serial",
        ] {
            assert_eq!(Some("".to_string()), value(&ctx, tag), "{tag}");
        }
        assert_eq!(
            Some("false".to_string()),
            value(&ctx, "$tls_client_verified")
        );

        ctx.conn.tls_server_name = Some(Arc::from("a.example.com"));
        ctx.conn.tls_client_cert = Some(Arc::new(TlsClientCert {
            subject: "O=Example, CN=device-42".to_string(),
            fingerprint: "b545db7a".to_string(),
            serial: "3429".to_string(),
        }));
        assert_eq!(
            Some("a.example.com".to_string()),
            value(&ctx, "$tls_server_name")
        );
        assert_eq!(
            Some("a.example.com".to_string()),
            value(&ctx, ":tls_server_name")
        );
        assert_eq!(
            Some("O=Example, CN=device-42".to_string()),
            value(&ctx, "$tls_client_subject")
        );
        assert_eq!(
            Some("b545db7a".to_string()),
            value(&ctx, "$tls_client_fingerprint")
        );
        assert_eq!(Some("3429".to_string()), value(&ctx, "$tls_client_serial"));
        assert_eq!(
            Some("true".to_string()),
            value(&ctx, "$tls_client_verified")
        );
        // Not an environment variable to look up when the configuration
        // is read: it is the request's.
        for tag in [
            HeaderValue::from_static("$tls_server_name"),
            HeaderValue::from_static("$tls_client_subject"),
        ] {
            assert_eq!(tag.clone(), resolve_static_header_value(tag));
        }
    }

    #[tokio::test]
    async fn test_convert_header_value() {
        let session =
            new_test_session(&["Host: pingap.io"], "/vicanso/pingap?size=1")
                .await;
        let default_state = Ctx {
            upstream: UpstreamInfo {
                address: "10.1.1.3:4123".into(),
                ..Default::default()
            },
            conn: ConnectionInfo {
                id: 102,
                remote_addr: Some("10.1.1.1".into()),
                remote_port: Some(6000),
                server_addr: Some("10.1.1.2".into()),
                server_port: Some(6001),
                tls_version: Some("tls1.3".into()),
                ..Default::default()
            },
            ..Default::default()
        };

        let value = convert_header_value(
            &HeaderValue::from_str("$host").unwrap(),
            &session,
            &Ctx {
                ..Default::default()
            },
        );
        assert_eq!(true, value.is_some());
        assert_eq!("pingap.io", value.unwrap().to_str().unwrap());

        let value = convert_header_value(
            &HeaderValue::from_str("$scheme").unwrap(),
            &session,
            &Ctx {
                ..Default::default()
            },
        );
        assert_eq!(true, value.is_some());
        assert_eq!("http", value.unwrap().to_str().unwrap());
        let value = convert_header_value(
            &HeaderValue::from_str("$scheme").unwrap(),
            &session,
            &default_state,
        );
        assert_eq!(true, value.is_some());
        assert_eq!("https", value.unwrap().to_str().unwrap());

        let value = convert_header_value(
            &HeaderValue::from_str("$remote_addr").unwrap(),
            &session,
            &default_state,
        );
        assert_eq!(true, value.is_some());
        assert_eq!("10.1.1.1", value.unwrap().to_str().unwrap());

        let value = convert_header_value(
            &HeaderValue::from_str("$remote_port").unwrap(),
            &session,
            &default_state,
        );
        assert_eq!(true, value.is_some());
        assert_eq!("6000", value.unwrap().to_str().unwrap());

        let value = convert_header_value(
            &HeaderValue::from_str("$server_addr").unwrap(),
            &session,
            &default_state,
        );
        assert_eq!(true, value.is_some());
        assert_eq!("10.1.1.2", value.unwrap().to_str().unwrap());

        let value = convert_header_value(
            &HeaderValue::from_str("$server_port").unwrap(),
            &session,
            &default_state,
        );
        assert_eq!(true, value.is_some());
        assert_eq!("6001", value.unwrap().to_str().unwrap());

        let value = convert_header_value(
            &HeaderValue::from_str("$upstream_addr").unwrap(),
            &session,
            &default_state,
        );
        assert_eq!(true, value.is_some());
        assert_eq!("10.1.1.3:4123", value.unwrap().to_str().unwrap());

        let value = convert_header_value(
            &HeaderValue::from_str(":connection_id").unwrap(),
            &session,
            &default_state,
        );
        assert_eq!(true, value.is_some());
        assert_eq!("102", value.unwrap().to_str().unwrap());

        let session = new_test_session(
            &["X-Forwarded-For: 1.1.1.1, 2.2.2.2"],
            "/vicanso/pingap?size=1",
        )
        .await;
        let value = convert_header_value(
            &HeaderValue::from_str("$proxy_add_x_forwarded_for").unwrap(),
            &session,
            &Ctx {
                conn: ConnectionInfo {
                    remote_addr: Some("10.1.1.1".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        assert_eq!(true, value.is_some());
        assert_eq!(
            "1.1.1.1, 2.2.2.2, 10.1.1.1",
            value.unwrap().to_str().unwrap()
        );

        let session = new_test_session(&[""], "/vicanso/pingap?size=1").await;
        let value = convert_header_value(
            &HeaderValue::from_str("$proxy_add_x_forwarded_for").unwrap(),
            &session,
            &Ctx {
                conn: ConnectionInfo {
                    remote_addr: Some("10.1.1.1".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        assert_eq!(true, value.is_some());
        assert_eq!("10.1.1.1", value.unwrap().to_str().unwrap());

        let session = new_test_session(&[""], "/vicanso/pingap?size=1").await;
        let value = convert_header_value(
            &HeaderValue::from_str("$upstream_addr").unwrap(),
            &session,
            &Ctx {
                upstream: UpstreamInfo {
                    address: "10.1.1.1:8001".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        assert_eq!(true, value.is_some());
        assert_eq!("10.1.1.1:8001", value.unwrap().to_str().unwrap());

        // `$ja4` and the log-field form `:ja4` read the connection's
        // fingerprint; without one there is nothing to set.
        let session = new_test_session(&[""], "/vicanso/pingap?size=1").await;
        let mut ctx = Ctx::default();
        for tag in ["$ja4", ":ja4"] {
            let value = convert_header_value(
                &HeaderValue::from_str(tag).unwrap(),
                &session,
                &ctx,
            );
            assert_eq!(true, value.is_none(), "{tag}");
        }
        ctx.conn.ja4 = Some(Arc::new(
            crate::Ja4Fingerprint::from_client_hello(
                &crate::ja4::testing::spec_example_body(),
            )
            .unwrap(),
        ));
        for tag in ["$ja4", ":ja4"] {
            let value = convert_header_value(
                &HeaderValue::from_str(tag).unwrap(),
                &session,
                &ctx,
            );
            assert_eq!(
                "t13d1516h2_8daaf6152771_e5627efa2ab1",
                value.unwrap().to_str().unwrap(),
                "{tag}"
            );
        }
        // Never resolved as an environment variable at load time.
        assert_eq!(
            "$ja4",
            resolve_static_header_value(HeaderValue::from_static("$ja4"))
        );

        let session = new_test_session(
            &["Origin: https://github.com"],
            "/vicanso/pingap?size=1",
        )
        .await;
        let value = convert_header_value(
            &HeaderValue::from_str("$http_origin").unwrap(),
            &session,
            &Ctx::default(),
        );
        assert_eq!(true, value.is_some());
        assert_eq!("https://github.com", value.unwrap().to_str().unwrap());

        let session = new_test_session(
            &["Origin: https://github.com"],
            "/vicanso/pingap?size=1",
        )
        .await;
        let value = convert_header_value(
            &HeaderValue::from_str("$hostname").unwrap(),
            &session,
            &Ctx::default(),
        );
        assert_eq!(true, value.is_some());

        let session = new_test_session(
            &["Origin: https://github.com"],
            "/vicanso/pingap?size=1",
        )
        .await;
        let value = convert_header_value(
            &HeaderValue::from_str("$HOME").unwrap(),
            &session,
            &Ctx::default(),
        );
        assert_eq!(true, value.is_some());

        let session = new_test_session(
            &["Origin: https://github.com"],
            "/vicanso/pingap?size=1",
        )
        .await;
        let value = convert_header_value(
            &HeaderValue::from_str("UUID").unwrap(),
            &session,
            &Ctx::default(),
        );
        assert_eq!(false, value.is_some());
    }

    #[tokio::test]
    async fn test_get_host() {
        let session =
            new_test_session(&["Host: pingap.io"], "/vicanso/pingap?size=1")
                .await;
        assert_eq!(get_host(session.req_header()), Some("pingap.io"));
    }

    /// Tests `convert_header` with edge cases like empty strings,
    /// strings without colons, and invalid header names/values.
    #[test]
    fn test_convert_header_edge_cases() {
        // Empty string should result in Ok(None).
        assert!(convert_header("").unwrap().is_none());
        // String without a colon should result in Ok(None).
        assert!(convert_header("no-colon").unwrap().is_none());
        // Invalid header name should result in an error.
        assert!(convert_header("Invalid Name: value").is_err());
        // Invalid header value (with newline) should result in an error.
        assert!(convert_header("Valid-Name: invalid\r\nvalue").is_err());
    }

    /// Tests `get_host` logic with different request formats.
    #[test]
    fn test_get_host_variants() {
        // Case 1: Host is in the URI authority.
        let uri_string = "http://user:pass@authority.com/path";

        let uri = http::Uri::from_str(uri_string).unwrap();
        let mut req_with_authority =
            RequestHeader::build("GET", b"/path", None).unwrap();
        req_with_authority.set_uri(uri);
        assert_eq!(get_host(&req_with_authority), Some("authority.com"));

        // Case 2: Host is in the "Host" header.
        let mut req_with_host_header =
            RequestHeader::build("GET", b"/path", None).unwrap();
        req_with_host_header
            .insert_header("Host", "header-host.com:8080")
            .unwrap();
        assert_eq!(get_host(&req_with_host_header), Some("header-host.com"));

        // Case 3: No host information available.
        let req_no_host = RequestHeader::build("GET", b"/path", None).unwrap();
        assert_eq!(get_host(&req_no_host), None);

        // Case 4: IPv6 literals keep their brackets and lose only the port.
        for (host, expected) in [
            ("[::1]:8080", "[::1]"),
            ("[::1]", "[::1]"),
            ("[2001:db8::1]:443", "[2001:db8::1]"),
            ("example.com", "example.com"),
            ("example.com:8080", "example.com"),
        ] {
            let mut req = RequestHeader::build("GET", b"/path", None).unwrap();
            req.insert_header("Host", host).unwrap();
            assert_eq!(get_host(&req), Some(expected), "{host}");
        }
    }

    /// Regression: `example.com.` is `example.com` with the root label
    /// written out. Matched as it came it missed the locations of the host
    /// and went to the catch-all, past the plugins guarding the host.
    #[test]
    fn test_get_host_drops_the_root_label() {
        for (host, expected) in [
            ("admin.example.com.", "admin.example.com"),
            ("admin.example.com.:8443", "admin.example.com"),
            ("Admin.Example.com.", "Admin.Example.com"),
            ("admin.example.com", "admin.example.com"),
            // Only the one label: this is another, odd, name.
            ("admin.example.com..", "admin.example.com."),
            (".", "."),
        ] {
            let mut req = RequestHeader::build("GET", b"/path", None).unwrap();
            req.insert_header("Host", host).unwrap();
            assert_eq!(get_host(&req), Some(expected), "{host}");
        }
        // The `:authority` of HTTP/2 as well.
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.set_uri(http::Uri::from_static("https://admin.example.com./a"));
        assert_eq!(get_host(&req), Some("admin.example.com"));
        // As it was sent, which is what the cache key is made of.
        assert_eq!(get_request_host(&req), Some("admin.example.com."));
    }

    /// The request is routed as `example.com` and goes to the upstream as
    /// `example.com.`. What the upstream answers to that name is not
    /// stored as the answer for the other.
    #[test]
    fn test_cache_key_keeps_the_host_as_sent() {
        let key = |host: &str| {
            let mut req = RequestHeader::build("GET", b"/a", None).unwrap();
            req.insert_header("Host", host).unwrap();
            let ctx = Ctx {
                cache: Some(Default::default()),
                ..Default::default()
            };
            format!("{:?}", crate::get_cache_key(&ctx, "GET", &req))
        };
        assert_ne!(key("example.com"), key("example.com."));
        assert_eq!(key("example.com"), key("EXAMPLE.com:8080"));
    }

    /// Regression: HTTP/2 lets a client send its cookies as several
    /// fields, and every reader of a cookie looked at the first.
    #[test]
    fn test_merge_cookie_headers() {
        let cookies = |values: &[&str]| {
            let mut req = RequestHeader::build("GET", b"/", None).unwrap();
            for value in values {
                req.append_header("cookie", *value).unwrap();
            }
            merge_cookie_headers(&mut req);
            let merged: Vec<String> = req
                .headers
                .get_all(http::header::COOKIE)
                .iter()
                .map(|value| value.to_str().unwrap().to_string())
                .collect();
            let c = get_cookie_value(&req, "c").map(|v| v.to_string());
            (merged, c)
        };
        assert_eq!(
            (vec!["a=1; b=2; c=3".to_string()], Some("3".to_string())),
            cookies(&["a=1", "b=2", "c=3"])
        );
        assert_eq!(
            (vec!["a=1; b=2; c=3".to_string()], Some("3".to_string())),
            cookies(&["a=1; b=2", "c=3"])
        );
        // One field, or none, is left as it is.
        assert_eq!(
            (vec!["a=1; c=3".to_string()], Some("3".to_string())),
            cookies(&["a=1; c=3"])
        );
        assert_eq!((vec![], None), cookies(&[]));
    }

    /// Regression: only the first `X-Forwarded-For` line was carried over.
    /// A proxy in front that adds its entry as a line of its own - the
    /// address it saw the client at - lost that entry, and what was left
    /// was the line the client had written itself.
    #[tokio::test]
    async fn test_proxy_add_x_forwarded_for_keeps_every_line() {
        let session = new_test_session(
            &["X-Forwarded-For: 6.6.6.6", "X-Forwarded-For: 10.0.0.9"],
            "/",
        )
        .await;
        let ctx = Ctx {
            conn: ConnectionInfo {
                remote_addr: Some("10.0.0.1".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let value = convert_header_value(
            &HeaderValue::from_str("$proxy_add_x_forwarded_for").unwrap(),
            &session,
            &ctx,
        );
        assert_eq!(
            "6.6.6.6, 10.0.0.9, 10.0.0.1",
            value.unwrap().to_str().unwrap()
        );

        // Absent or empty `X-Forwarded-For` uses `remote_addr` directly.
        for headers in [&[][..], &["X-Forwarded-For: "][..]] {
            let session = new_test_session(headers, "/").await;
            let value = convert_header_value(
                &HeaderValue::from_static("$proxy_add_x_forwarded_for"),
                &session,
                &ctx,
            );
            assert_eq!("10.0.0.1", value.unwrap().to_str().unwrap());
        }
    }

    #[test]
    fn test_resolve_static_header_value() {
        let resolve = |value: &str| {
            resolve_static_header_value(HeaderValue::from_str(value).unwrap())
        };
        assert_eq!(get_hostname(), resolve("$hostname").to_str().unwrap());
        let home = std::env::var("HOME").unwrap();
        assert_eq!(home, resolve("$HOME").to_str().unwrap());
        // Request-time variables, plain values and unset variables are left
        // for the request path.
        for value in [
            "$host",
            "$remote_addr",
            "$proxy_add_x_forwarded_for",
            "$http_origin",
            ":connection_id",
            "plain",
            "$PINGAP_TEST_UNSET_VARIABLE",
        ] {
            assert_eq!(value, resolve(value).to_str().unwrap());
        }
    }

    /// `$http_<name>` accepts the nginx spelling with underscores.
    #[tokio::test]
    async fn test_http_variable_with_underscores() {
        let exact_128_hyphen = format!("x-{}", "a".repeat(126));
        let exact_128_underscore = format!("$http_x_{}", "a".repeat(126));
        let over_128_hyphen = format!("x-{}", "b".repeat(130));
        let over_128_underscore = format!("$http_x_{}", "b".repeat(130));
        let h_exact = format!("{exact_128_hyphen}: stack-fit");
        let h_over = format!("{over_128_hyphen}: heap-fallback");

        let session = new_test_session(
            &[
                "User-Agent: pingap/1",
                "X-Env-Name: prod",
                &h_exact,
                &h_over,
            ],
            "/",
        )
        .await;
        for (variable, expected) in [
            ("$http_user_agent", Some("pingap/1")),
            ("$http_user-agent", Some("pingap/1")),
            ("$http_x_env_name", Some("prod")),
            ("$http_missing_header", None),
            (exact_128_underscore.as_str(), Some("stack-fit")),
            (over_128_underscore.as_str(), Some("heap-fallback")),
        ] {
            let value = convert_header_value(
                &HeaderValue::from_str(variable).unwrap(),
                &session,
                &Ctx::default(),
            );
            assert_eq!(
                expected,
                value.as_ref().and_then(|v| v.to_str().ok()),
                "{variable}"
            );
        }
    }

    #[tokio::test]
    async fn test_proxy_protocol_header_values() {
        let session = new_test_session(&["Host: pingap.io"], "/").await;
        let value = |ctx: &Ctx, tag: &str| {
            convert_header_value(
                &HeaderValue::from_str(tag).unwrap(),
                &session,
                ctx,
            )
            .map(|v| v.to_str().unwrap().to_string())
        };

        let mut ctx = Ctx::default();
        for tag in [
            "$proxy_protocol_alpn",
            "$proxy_protocol_authority",
            "$proxy_protocol_unique_id",
            "$proxy_protocol_netns",
            "$proxy_protocol_tls_version",
            "$proxy_protocol_tls_cn",
            "$proxy_protocol_tls_cipher",
            "$proxy_protocol_aws_vpce_id",
            "$proxy_protocol_tlv_0xe1",
            "$proxy_protocol_tlv_226",
            "$proxy_protocol_tlv_invalid",
        ] {
            assert_eq!(Some("".to_string()), value(&ctx, tag), "{tag}");
            assert_eq!(
                tag,
                resolve_static_header_value(
                    HeaderValue::from_str(tag).unwrap()
                )
                .to_str()
                .unwrap(),
                "{tag}"
            );
        }

        ctx.conn.proxy_protocol_tlvs =
            Some(Arc::new(crate::ProxyProtocolTlvs {
                alpn: Some("h2".to_string()),
                authority: Some("app.example.com".to_string()),
                unique_id: Some("uid-99".to_string()),
                netns: Some("blue".to_string()),
                tls_version: Some("TLSv1.3".to_string()),
                tls_cn: Some("device-1".to_string()),
                tls_cipher: Some("TLS_AES_128_GCM_SHA256".to_string()),
                aws_vpce_id: Some("vpce-abc123".to_string()),
                custom: vec![
                    (0xE1, b"ascii-val".to_vec()),
                    (0xE2, vec![0x01, 0xFE]),
                    (0xE3, b"bad\nval".to_vec()),
                ],
            }));

        assert_eq!(Some("h2".to_string()), value(&ctx, "$proxy_protocol_alpn"));
        assert_eq!(
            Some("app.example.com".to_string()),
            value(&ctx, "$proxy_protocol_authority")
        );
        assert_eq!(
            Some("uid-99".to_string()),
            value(&ctx, "$proxy_protocol_unique_id")
        );
        assert_eq!(
            Some("blue".to_string()),
            value(&ctx, "$proxy_protocol_netns")
        );
        assert_eq!(
            Some("TLSv1.3".to_string()),
            value(&ctx, "$proxy_protocol_tls_version")
        );
        assert_eq!(
            Some("device-1".to_string()),
            value(&ctx, "$proxy_protocol_tls_cn")
        );
        assert_eq!(
            Some("TLS_AES_128_GCM_SHA256".to_string()),
            value(&ctx, "$proxy_protocol_tls_cipher")
        );
        assert_eq!(
            Some("vpce-abc123".to_string()),
            value(&ctx, "$proxy_protocol_aws_vpce_id")
        );
        assert_eq!(
            Some("ascii-val".to_string()),
            value(&ctx, "$proxy_protocol_tlv_0xe1")
        );
        assert_eq!(
            Some("ascii-val".to_string()),
            value(&ctx, "$proxy_protocol_tlv_225")
        );
        assert_eq!(
            Some("0x01fe".to_string()),
            value(&ctx, "$proxy_protocol_tlv_0xE2")
        );
        assert_eq!(
            Some("0x01fe".to_string()),
            value(&ctx, "$proxy_protocol_tlv_226")
        );
        assert_eq!(
            Some("0x6261640a76616c".to_string()),
            value(&ctx, "$proxy_protocol_tlv_0xe3")
        );
        assert_eq!(
            Some("vpce-abc123".to_string()),
            value(&ctx, "$proxy_protocol_tlv_0xEA")
        );
        assert_eq!(
            Some("vpce-abc123".to_string()),
            value(&ctx, ":proxy_protocol_aws_vpce_id")
        );

        // Invalid HeaderValue bytes in a decoded UTF-8 TLV coerce to `""`.
        ctx.conn.proxy_protocol_tlvs =
            Some(Arc::new(crate::ProxyProtocolTlvs {
                alpn: Some("bad\nval".to_string()),
                ..Default::default()
            }));
        assert_eq!(Some("".to_string()), value(&ctx, "$proxy_protocol_alpn"));
        assert_eq!(
            Some("".to_string()),
            value(&ctx, "$proxy_protocol_tlv_0x01")
        );
    }

    #[tokio::test]
    async fn test_llm_model_header_variable() {
        let session = new_test_session(&[], "/").await;
        let unresolved = HeaderValue::from_static("$llm_model");
        assert_eq!(
            unresolved.as_bytes(),
            resolve_static_header_value(unresolved.clone()).as_bytes()
        );

        let mut ctx = Ctx::default();
        assert_eq!(None, convert_header_value(&unresolved, &session, &ctx));
        ctx.features.get_or_insert_default().llm_model =
            Some(Arc::from("claude-3-7-sonnet"));
        assert_eq!(
            Some(HeaderValue::from_static("claude-3-7-sonnet")),
            convert_header_value(&unresolved, &session, &ctx)
        );
        let log_var = HeaderValue::from_static(":llm_model");
        assert_eq!(
            Some(HeaderValue::from_static("claude-3-7-sonnet")),
            convert_header_value(&log_var, &session, &ctx)
        );
    }
}
