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

use super::{
    get_bool_conf, get_hash_key, get_int_conf, get_str_conf, get_str_slice_conf,
};
use crate::certificates::new_certificate_provider;
use crate::config_manager::get_config_manager;
use crate::locations::new_location_provider;
use crate::process::{
    Mark, abnormal_exit, get_start_time, no_restart, restart_now,
};
use crate::server_locations::new_server_locations_provider;
use crate::upstreams::{get_upstream_provider, new_upstream_provider};
use ahash::AHashMap;
use async_trait::async_trait;
use bytes::Bytes;
use bytes::{BufMut, BytesMut};
use flate2::Compression;
use flate2::write::GzEncoder;
use hex::ToHex;
use hex::encode;
use http::Method;
use http::{HeaderName, HeaderValue, StatusCode, header};
use parking_lot::RwLock;
use pingap_config::hcl::convert_toml_to_hcl;
use pingap_config::kdl::convert_toml_to_kdl;
use pingap_config::{
    BasicConf, CATEGORY_BASIC, CATEGORY_CERTIFICATE, CATEGORY_STORAGE,
    CATEGORY_STREAM, Category, CertificateConf, ConfigManager, LocationConf,
    PluginCategory, PluginConf, ServerConf, StorageConf, StreamConf,
    UpstreamConf, Validate, format_category,
};
use pingap_config::{
    CATEGORY_LOCATION, CATEGORY_PLUGIN, CATEGORY_SERVER, CATEGORY_UPSTREAM,
    PingapConfig, PingapTomlConfig,
};
use pingap_core::{
    Ctx, HttpResponse, LocationInstance, Plugin, PluginStep, RecentEventKind,
    RequestPluginResult, TtlLruLimit, get_host, normalize_path, recent_events,
};
use pingap_location::{Location, ServerLocationRoute};
use pingap_performance::get_process_system_info;
use pingap_performance::get_processing_accepted;
use pingap_plugin::{Error, get_plugin_factory};
use pingap_upstream::UpstreamHealthyStatus;
use pingap_util::{base64_decode, parse_duration};
use pingora::http::RequestHeader;
use pingora::proxy::Session;
use rust_embed::EmbeddedFile;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Weak};
use std::time::Duration;
use substring::Substring;
use tracing::{debug, error, info, warn};
use urlencoding::decode;

type Result<T> = std::result::Result<T, Error>;

static LOG_TARGET: &str = "main::admin";

#[derive(RustEmbed)]
#[folder = "dist/"]
struct AdminAsset;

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
        let str = &encode(file.metadata.sha256_hash())[0..8];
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

pub struct AdminServe {
    pub path: String,
    pub authorizations: Vec<(String, String)>,
    /// Accounts that may look and not change: `readonly_authorizations`.
    readonly_authorizations: Vec<(String, String)>,
    /// Tokens for what is not a person at the login page: `tokens` and
    /// `readonly_tokens`.
    tokens: Vec<ApiToken>,
    pub plugin_step: PluginStep,
    pub(super) manager: Arc<ConfigManager>,
    max_age: Duration,
    hash_value: String,
    ip_fail_limit: TtlLruLimit,
    pub(super) enable_mcp: bool,
    totp_secret: Option<Vec<u8>>,
}

const ADMIN_KNOWN_KEYS: [&str; 12] = [
    "category",
    "step",
    "remark",
    "path",
    "max_age",
    "ip_fail_limit",
    "enable_mcp",
    "authorizations",
    "readonly_authorizations",
    "tokens",
    "readonly_tokens",
    "totp_secret",
];

/// Returns unrecognized keys configured on an `admin` plugin.
pub(super) fn unread_keys(value: &PluginConf) -> Vec<String> {
    let known: HashSet<&str> = ADMIN_KNOWN_KEYS.into_iter().collect();
    let mut found: Vec<String> = value
        .keys()
        .filter(|key| !known.contains(key.as_str()))
        .map(|key| format!("unknown key \"{key}\""))
        .collect();
    found.sort();
    found
}

/// A token of the API, as the configuration keeps it: by a name to tell
/// it by, and the SHA-256 of the token itself. Whoever reads the
/// configuration can not use it, and it is revoked by taking its line
/// out.
struct ApiToken {
    name: String,
    hash: [u8; 32],
    read_only: bool,
}

/// Who a request to the API comes from.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Identity {
    /// The user of an account, `token:<name>` for a token, and
    /// `anonymous` on an admin that has no credentials at all.
    pub(super) name: String,
    /// May look and not change.
    pub(super) read_only: bool,
}

/// `user:password` in base64, as `authorizations` has its entries.
fn parse_accounts(
    value: &PluginConf,
    key: &str,
) -> Result<Vec<(String, String)>> {
    let mut accounts = vec![];
    for item in get_str_slice_conf(value, key).iter() {
        if item.is_empty() {
            continue;
        }
        let data = base64_decode(item).map_err(|e| Error::Base64Decode {
            category: PluginCategory::BasicAuth.to_string(),
            source: e,
        })?;
        // An entry that is not `user:password` used to be dropped, and
        // an empty list means no authentication at all: a typo in the
        // only entry silently opened the admin to everyone.
        let text = std::string::String::from_utf8_lossy(&data);
        let Some((user, pass)) = text.split_once(':') else {
            return Err(Error::Invalid {
                category: "admin".to_string(),
                message: "authorization should be base64 of user:password"
                    .to_string(),
            });
        };
        if user.is_empty() || pass.is_empty() {
            return Err(Error::Invalid {
                category: "admin".to_string(),
                message: "authorization user and password can not be empty"
                    .to_string(),
            });
        }
        accounts.push((user.to_string(), pass.to_string()));
    }
    Ok(accounts)
}

/// `name:<sha256 of the token, in hex>`, as `tokens` has its entries.
fn parse_tokens(
    value: &PluginConf,
    key: &str,
    read_only: bool,
) -> Result<Vec<ApiToken>> {
    let invalid = |message: String| Error::Invalid {
        category: "admin".to_string(),
        message,
    };
    let mut tokens = vec![];
    for item in get_str_slice_conf(value, key).iter() {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let parsed = item.split_once(':').and_then(|(name, digest)| {
            let name = name.trim();
            let mut hash = [0u8; 32];
            hex::decode_to_slice(digest.trim(), &mut hash).ok()?;
            (!name.is_empty()).then(|| (name.to_string(), hash))
        });
        // Not the entry itself in the message: a token put there in
        // place of its digest would be written to the log.
        let Some((name, hash)) = parsed else {
            return Err(invalid(format!(
                "{key}: an entry should be name:<sha256 of the token in hex>"
            )));
        };
        tokens.push(ApiToken {
            name,
            hash,
            read_only,
        });
    }
    Ok(tokens)
}

#[derive(Serialize, Deserialize)]
pub(super) struct ErrorResponse {
    pub(super) message: String,
}

#[derive(Serialize, Deserialize)]
struct BuiltinPluginInfo {
    name: String,
    category: String,
    step: String,
}

#[derive(Serialize, Deserialize)]
struct BasicInfo {
    start_time: u64,
    version: String,
    rustc_version: String,
    kernel: String,
    config_hash: String,
    pid: String,
    user: String,
    group: String,
    threads: i64,
    processing: i32,
    accepted: u64,
    memory_mb: usize,
    memory: String,
    arch: String,
    cpus: usize,
    physical_cpus: usize,
    total_memory: String,
    used_memory: String,
    features: Vec<String>,
    fd_count: usize,
    tcp_count: usize,
    tcp6_count: usize,
    supported_plugins: Vec<String>,
    builtin_plugins: Vec<BuiltinPluginInfo>,
    upstream_healthy_status: HashMap<String, UpstreamHealthyStatus>,
    support_history: bool,
    /// Whether who is asking may look and not change: for the page, which
    /// leaves out what such an account can not do. What it can not do is
    /// settled where a request that changes something is refused, not by
    /// what the page shows.
    read_only: bool,
    /// Why this process cannot be restarted from here, where it cannot:
    /// `container`, `foreground` or `platform`, for the page to say
    /// instead of offering it. Nothing where it can.
    restart_unsupported: String,
    mcp_enabled: bool,
    totp_enabled: bool,
    admin_auth_enabled: bool,
    admin_insecure_http: bool,
    git_hash: String,
    now: u64,
    /// The run before this one, where it did not end cleanly: it crashed,
    /// panicked or was killed, and was started again.
    abnormal_exit: Option<Mark>,
}

#[derive(Serialize, Deserialize)]
struct FullConfigJson {
    pub hcl: String,
    pub kdl: String,
    pub full: String,
    pub original: String,
    pub digests: pingap_config::ConfigDigests,
}

#[derive(Serialize)]
struct ConfigsResponse<'a> {
    #[serde(flatten)]
    config: &'a PingapConfig,
    digests: pingap_config::ConfigDigests,
}

#[derive(Serialize)]
struct ConflictResponse {
    code: &'static str,
    message: String,
    category: String,
    name: String,
    expected_digest: String,
    current_digest: Option<String>,
    current_config: Option<serde_json::Value>,
}

fn with_etag(mut resp: HttpResponse, digest: &str) -> HttpResponse {
    if let Ok(val) = HeaderValue::from_str(&format!("\"{digest}\"")) {
        resp.headers
            .get_or_insert_default()
            .push((header::ETAG, val));
    }
    resp
}

pub(super) fn conflict_http_response(
    detail: &pingap_config::ConflictDetail,
) -> HttpResponse {
    let name = if detail.category == Category::Basic && detail.name.is_empty() {
        "basic".to_string()
    } else {
        detail.name.clone()
    };
    let payload = ConflictResponse {
        code: "conflict",
        message: detail.to_string(),
        category: detail.category.to_string(),
        name,
        expected_digest: detail.expected_digest.clone(),
        current_digest: detail.current_digest.clone(),
        current_config: pingap_config::normalize_entry_json(
            &detail.category,
            detail.current_value.as_ref(),
        ),
    };
    let resp =
        HttpResponse::try_from_json_status(&payload, StatusCode::CONFLICT)
            .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail"));
    match &detail.current_digest {
        Some(current) => with_etag(resp, current),
        None => resp,
    }
}

fn parse_request_entry_condition(
    req_header: &RequestHeader,
) -> pingora::Result<Option<pingap_config::EntryCondition>> {
    let if_match = pingap_core::get_req_header_value(req_header, "if-match")
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let if_none_match =
        pingap_core::get_req_header_value(req_header, "if-none-match")
            .map(str::trim)
            .filter(|v| !v.is_empty());
    match (if_match, if_none_match) {
        (Some(_), Some(_)) => Err(pingap_core::new_internal_error(
            400,
            "cannot specify both If-Match and If-None-Match",
        )),
        (Some(val), None) => pingap_config::EntryCondition::parse_if_match(val)
            .map(Some)
            .map_err(|e| pingap_core::new_internal_error(400, e)),
        (None, Some(val)) => {
            pingap_config::EntryCondition::parse_if_none_match(val)
                .map(Some)
                .map_err(|e| pingap_core::new_internal_error(400, e))
        },
        (None, None) => Ok(None),
    }
}

impl TryFrom<&PluginConf> for AdminServe {
    type Error = Error;
    fn try_from(value: &PluginConf) -> Result<Self> {
        let hash_value = get_hash_key(value);
        let authorizations = parse_accounts(value, "authorizations")?;
        let readonly_authorizations =
            parse_accounts(value, "readonly_authorizations")?;
        let mut tokens = parse_tokens(value, "tokens", false)?;
        tokens.extend(parse_tokens(value, "readonly_tokens", true)?);
        // A user that may write by one list and not by the other is
        // neither. Twice in one list is as it has always been taken: two
        // passwords for one account, while one of them is being replaced.
        if let Some((user, _)) =
            readonly_authorizations.iter().find(|(user, _)| {
                authorizations.iter().any(|(writer, _)| writer == user)
            })
        {
            return Err(Error::Invalid {
                category: "admin".to_string(),
                message: format!(
                    "user {user} is in authorizations and in readonly_authorizations"
                ),
            });
        }
        // The name of a token is what the audit log has of it.
        let mut names: Vec<&str> =
            tokens.iter().map(|token| token.name.as_str()).collect();
        names.sort_unstable();
        if let Some(pair) = names.windows(2).find(|pair| pair[0] == pair[1]) {
            return Err(Error::Invalid {
                category: "admin".to_string(),
                message: format!("token {} is there more than once", pair[0]),
            });
        }
        // Who may only look is told from who may not get in at all by a
        // login: with no account that may write, nobody could change
        // anything, and an admin of that kind is a slip.
        if authorizations.is_empty()
            && tokens.iter().all(|token| token.read_only)
            && (!readonly_authorizations.is_empty() || !tokens.is_empty())
        {
            return Err(Error::Invalid {
                category: "admin".to_string(),
                message: "there are read-only accounts or tokens and none that may write: add one to authorizations or tokens".to_string(),
            });
        }
        let mut ip_fail_limit = get_int_conf(value, "ip_fail_limit");
        if ip_fail_limit <= 0 {
            ip_fail_limit = 10;
        }
        let max_age_value = &get_str_conf(value, "max_age");
        let mut max_age = Duration::from_secs(2 * 24 * 3600);
        if !max_age_value.is_empty() {
            max_age = parse_duration(max_age_value).map_err(|e| {
                Error::ParseDuration {
                    category: "admin".to_string(),
                    source: e,
                }
            })?;
        }
        let mut path = get_str_conf(value, "path");
        if path.len() > 1 && path.ends_with("/") {
            path = path.substring(0, path.len() - 1).to_string();
        }

        let enable_mcp = get_bool_conf(value, "enable_mcp");
        let raw_totp_secret = match value.get("totp_secret") {
            None => String::new(),
            Some(toml::Value::String(val)) => val.clone(),
            Some(_) => {
                return Err(Error::Invalid {
                    category: "admin".to_string(),
                    message: "totp_secret must be a base32 string".to_string(),
                });
            },
        };
        let env_totp_secret = std::env::var("PINGAP_ADMIN_TOTP_SECRET").ok();
        let totp_secret = super::admin_security::resolve_totp_secret(
            &raw_totp_secret,
            env_totp_secret.as_deref(),
        )
        .map_err(|message| Error::Invalid {
            category: "admin".to_string(),
            message,
        })?;

        let params = AdminServe {
            hash_value,
            max_age,
            plugin_step: PluginStep::Request,
            path,
            ip_fail_limit: TtlLruLimit::new_compact(
                512,
                Duration::from_secs(5 * 60),
                ip_fail_limit as usize,
            ),
            manager: get_config_manager().map_err(|e| Error::Invalid {
                category: "config_manager".to_string(),
                message: e.to_string(),
            })?,
            authorizations,
            readonly_authorizations,
            tokens,
            enable_mcp,
            totp_secret,
        };

        Ok(params)
    }
}

#[derive(Serialize, Deserialize, Debug)]
struct AesParams {
    category: String,
    key: String,
    data: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct AesResp {
    value: String,
}

/// The largest request body the API reads. A whole configuration with its
/// certificates and keys inline is far below it; without a limit a request
/// was read into memory for as long as it kept coming.
const MAX_BODY_SIZE: usize = 8 * 1024 * 1024;

pub(super) async fn get_request_body(
    session: &mut Session,
) -> pingora::Result<BytesMut> {
    let too_large = || {
        pingap_core::new_internal_error(
            413,
            format!("the request body is larger than {MAX_BODY_SIZE} bytes"),
        )
    };
    // What says so itself is turned away before any of it is read.
    let declared = session
        .req_header()
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    if declared.is_some_and(|len| len > MAX_BODY_SIZE) {
        return Err(too_large());
    }
    let mut buf = BytesMut::with_capacity(4096);
    while let Some(value) = session.read_request_body().await? {
        if buf.len() + value.len() > MAX_BODY_SIZE {
            return Err(too_large());
        }
        buf.put(value.as_ref());
    }
    Ok(buf)
}

/// The authority a request names: the one of its target (HTTP/2, or an
/// absolute form), or else its `Host`.
fn request_authority(header: &RequestHeader) -> String {
    header
        .uri
        .authority()
        .map(|authority| authority.as_str())
        .or_else(|| {
            header
                .headers
                .get(header::HOST)
                .and_then(|value| value.to_str().ok())
        })
        .unwrap_or_default()
        .to_string()
}

/// The host of an authority, without the port and the brackets of an ipv6
/// address.
fn authority_host(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split_once(']').map_or(rest, |(host, _)| host);
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    }
}

/// Whether a browser sent this request from a page of another origin.
///
/// Browsers say so themselves in `Sec-Fetch-Site`; where they do not (it is
/// only sent to https and to localhost) the `Origin` they add to a request
/// that changes something has to be the host the request is for. A client
/// that sends neither is not a browser, and nobody's page.
fn is_cross_site(header: &RequestHeader, authority: &str) -> bool {
    if let Some(site) = header.headers.get("sec-fetch-site") {
        return !matches!(site.as_bytes(), b"same-origin" | b"none");
    }
    let Some(origin) = header.headers.get(header::ORIGIN) else {
        return false;
    };
    // `null`, or anything else that names no host, is nobody's origin.
    origin
        .to_str()
        .ok()
        .and_then(|origin| origin.split_once("://"))
        .is_none_or(|(_, origin)| !origin.eq_ignore_ascii_case(authority))
}

/// Whether `host` is a name that only ever means this machine or the
/// address that was dialled: an ip address, `localhost`, or a name under
/// `.localhost`. No DNS answer can make any other name's page a page of
/// these.
fn is_literal_host(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
        || host.eq_ignore_ascii_case("localhost")
        || host
            .len()
            .checked_sub(".localhost".len())
            .and_then(|at| host.get(at..))
            .is_some_and(|tail| tail.eq_ignore_ascii_case(".localhost"))
}

/// Why an API request to an admin without credentials is refused, if it
/// is. Such an admin takes whatever reaches it, and a browser on the same
/// machine reaches it for any page the user has open:
///
/// - a page of another site can send a request that changes something
///   (a form, or a `fetch` in `no-cors` mode) without being able to read
///   the answer, which is all a new config or a restart needs;
/// - a page under a name its owner then points at 127.0.0.1 (DNS
///   rebinding) is, to the browser, the admin's own page, and reads the
///   configuration with its keys as well.
///
/// With credentials neither gets anywhere: the token every request needs
/// is a header the first cannot add and a secret the second does not have.
fn refuse_without_credentials(
    header: &RequestHeader,
    authority: &str,
    server_addr: Option<&str>,
) -> Option<&'static str> {
    let reads = matches!(header.method, Method::GET | Method::HEAD);
    if !reads && is_cross_site(header, authority) {
        return Some(
            "Forbidden, a request from another site to an admin without credentials",
        );
    }
    // Only where the connection came to a loopback address, which is where
    // the name is `localhost` or the address for everyone but a rebound
    // page. An admin on another address is reached by whatever name its
    // network gives it.
    //
    // A listener on `[::]` takes ipv4 connections as well, and names their
    // addresses `::ffff:127.0.0.1`, which is not what `::1` is.
    let loopback = server_addr
        .and_then(|addr| addr.parse::<std::net::IpAddr>().ok())
        .is_some_and(|addr| addr.to_canonical().is_loopback());
    let host = authority_host(authority);
    if loopback && !host.is_empty() && !is_literal_host(host) {
        return Some(
            "Forbidden, an admin without credentials is reached on this machine by localhost or its address only",
        );
    }
    None
}

/// What `/certificates` says of a loaded certificate.
///
/// The certificate itself was written out, its chain and its private key
/// among the fields: a key that the configuration only names the file of
/// was read from that file and handed to whoever asked.
#[derive(Serialize)]
struct CertificateInfo<'a> {
    domains: &'a [String],
    acme: Option<&'a str>,
    not_after: i64,
    not_before: i64,
    issuer: &'a str,
    issuer_cn: String,
    is_ca: bool,
    ocsp_stapling: bool,
    ocsp_stapled: bool,
    chain_count: usize,
    renewal_days: i64,
}

fn extract_issuer_cn(info: &pingap_certificate::Certificate) -> String {
    let cn = info.get_issuer_common_name();
    if !cn.is_empty() {
        return cn;
    }
    if let Some(org) = info.issuer.split(',').find_map(|part| {
        part.trim().strip_prefix("O=").filter(|v| !v.is_empty())
    }) {
        return org.to_string();
    }
    info.issuer.clone()
}

/// How many versions of an entry the history shows.
const MAX_HISTORY_VERSIONS: usize = 20;

/// How many full-config snapshots are kept per config manager (persisted when
/// backed by file/etcd storage, or kept in-memory for memory storage).
const MAX_CONFIG_SNAPSHOTS: usize = pingap_config::MAX_CONFIG_SNAPSHOTS;
const MAX_SNAPSHOT_MANAGERS: usize = 64;
static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

pub(super) type ConfigSnapshotItem = pingap_config::ConfigSnapshot;

struct SnapshotBucket {
    owner: Weak<ConfigManager>,
    items: VecDeque<ConfigSnapshotItem>,
}

static CONFIG_SNAPSHOTS: LazyLock<RwLock<HashMap<usize, SnapshotBucket>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

#[derive(Serialize)]
struct SnapshotsResponse {
    snapshots: Vec<ConfigSnapshotItem>,
}

#[derive(Deserialize, Default)]
struct CreateSnapshotRequest {
    remark: Option<String>,
}

fn render_pretty_toml(conf: &PingapTomlConfig) -> Option<String> {
    let raw = toml::to_string_pretty(conf).ok()?;
    Some(pingap_util::toml_omit_empty_value(&raw).unwrap_or(raw))
}

fn mask_snapshot_toml(raw_toml: &str) -> String {
    if let Ok(parsed) = PingapTomlConfig::from_toml(raw_toml)
        && let Ok(conf) = parsed
            .to_pingap_config(false)
            .or_else(|_| parsed.to_pingap_config(true))
    {
        let masked = pingap_config::mask_pingap_config(&conf);
        if let Ok(raw) = toml::to_string_pretty(&masked) {
            return pingap_util::toml_omit_empty_value(&raw).unwrap_or(raw);
        }
    }
    let Ok(table) = toml::from_str::<toml::Table>(raw_toml) else {
        return String::new();
    };
    pingap_config::masked_toml(&table)
}

fn snapshot_bucket_mut<'a>(
    guard: &'a mut HashMap<usize, SnapshotBucket>,
    manager: &Arc<ConfigManager>,
) -> &'a mut SnapshotBucket {
    guard.retain(|_, bucket| bucket.owner.strong_count() > 0);
    let manager_key = Arc::as_ptr(manager) as usize;
    if !guard.contains_key(&manager_key)
        && guard.len() >= MAX_SNAPSHOT_MANAGERS
        && let Some(&evict_key) = guard.keys().next()
    {
        guard.remove(&evict_key);
    }
    guard.entry(manager_key).or_insert_with(|| SnapshotBucket {
        owner: Arc::downgrade(manager),
        items: VecDeque::new(),
    })
}

/// What `/certificates` answers with: the loaded certificates by name.
fn certificate_infos(
    certificates: &pingap_certificate::DynamicCertificates,
) -> HashMap<&String, CertificateInfo<'_>> {
    let now = pingap_core::now_sec() as i64;
    certificates
        .iter()
        .filter_map(|(name, certificate)| {
            let info = certificate.info.as_ref()?;
            let name = certificate.name.as_ref().unwrap_or(name);
            let ocsp_stapled = certificate
                .certificate
                .as_ref()
                .is_some_and(|loaded| loaded.has_staple(now));
            Some((
                name,
                CertificateInfo {
                    domains: &info.domains,
                    acme: info.acme.as_deref(),
                    not_after: info.not_after,
                    not_before: info.not_before,
                    issuer: &info.issuer,
                    issuer_cn: extract_issuer_cn(info),
                    is_ca: certificate.is_ca,
                    ocsp_stapling: certificate.ocsp.is_some(),
                    ocsp_stapled,
                    chain_count: certificate.chain_certificates.len(),
                    renewal_days: info.renewal_margin(certificate.buffer_days)
                        / 86_400,
                },
            ))
        })
        .collect()
}

/// How far ahead of this clock the time in a token may be: what the clock
/// of a browser may be off by. A time further ahead is not one a login
/// made now would carry, and a token made with it would outlive `max_age`
/// by as much.
const TOKEN_CLOCK_SKEW: Duration = Duration::from_secs(5 * 60);

/// Whether a token that says it was made at `issued_at` is one to look at
/// further, at `now`: no older than `max_age`, and from no further in the
/// future than [`TOKEN_CLOCK_SKEW`] - or `max_age`, where that is less.
fn token_time_is_current(now: u64, issued_at: &str, max_age: Duration) -> bool {
    // Nothing but digits: `parse` takes a sign as well, and `+5` and `5`
    // would be two tokens for one moment.
    if issued_at.is_empty() || !issued_at.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(issued_at) = issued_at.parse::<u64>() else {
        return false;
    };
    let max_age = max_age.as_secs();
    if issued_at > now {
        issued_at - now <= max_age.min(TOKEN_CLOCK_SKEW.as_secs())
    } else {
        now - issued_at <= max_age
    }
}

/// Why a request to the API was turned away.
#[derive(Debug, PartialEq, Clone, Copy)]
enum TokenRejection {
    /// No `Authorization` at all: a page asking before the login.
    Missing,
    /// Not `token:time`.
    Malformed,
    /// A time that is too old, or ahead of this clock: see
    /// [`token_time_is_current`]. The token itself was not looked at.
    Time,
    /// The token is not the one of any of the accounts for that time.
    Mismatch,
}

impl TokenRejection {
    /// Whether this was a try at the credentials, to be counted against
    /// the address it came from. A request without credentials is not one
    /// (see where this is used), and neither is one refused for its time:
    /// nothing was compared, so nothing was guessed - and it is what a
    /// correct password gets while the two clocks disagree, which ten
    /// tries later would have locked its owner out.
    fn counts_as_a_failed_login(self) -> bool {
        matches!(self, Self::Malformed | Self::Mismatch)
    }
    /// What the client is told. Only the time gets an explanation: it is
    /// the one refusal that the right credentials do not fix, and it says
    /// nothing the client did not send itself.
    fn message(self) -> &'static [u8] {
        match self {
            Self::Time => {
                b"The time of this login is too old or ahead of the server's clock: check the clock of this device and the server's, then log in again"
            },
            _ => b"",
        }
    }
}

/// How a request authenticated against the admin API.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum AuthMethod {
    Anonymous,
    Bearer,
    Account,
}

impl AdminServe {
    pub fn new(params: &PluginConf) -> Result<Self> {
        debug!(target: LOG_TARGET, params = pingap_config::masked_toml(params), "new admin server plugin");
        let serve = AdminServe::try_from(params)?;

        Ok(serve)
    }
    /// Checks the signed token of an API request. Only API routes come
    /// here: what is served without a token is decided by [`api_route`], in
    /// one place, so the exemption and the router cannot drift apart.
    /// Whether the admin asks who is there at all.
    fn has_credentials(&self) -> bool {
        !self.authorizations.is_empty()
            || !self.readonly_authorizations.is_empty()
            || !self.tokens.is_empty()
    }

    #[cfg(test)]
    fn auth_validate(
        &self,
        req_header: &RequestHeader,
    ) -> std::result::Result<Identity, TokenRejection> {
        self.auth_validate_with_method(req_header)
            .map(|(identity, _, _)| identity)
    }

    fn auth_validate_with_method(
        &self,
        req_header: &RequestHeader,
    ) -> std::result::Result<(Identity, AuthMethod, String), TokenRejection>
    {
        if !self.has_credentials() {
            return Ok((
                Identity {
                    name: "anonymous".to_string(),
                    read_only: false,
                },
                AuthMethod::Anonymous,
                String::new(),
            ));
        }
        let path = req_header.uri.path();
        let value =
            pingap_core::get_req_header_value(req_header, "Authorization")
                .unwrap_or_default();
        if value.is_empty() {
            error!(target: LOG_TARGET, path, "auth validate fail: missing authorization header");
            return Err(TokenRejection::Missing);
        }
        // A token of the API: what a script sends, which has no login
        // page to make the signed kind with. Compared by its digest,
        // which is all the configuration has of it.
        if let Some(token) = value
            .strip_prefix("Bearer ")
            .or_else(|| value.strip_prefix("bearer "))
        {
            let digest = Sha256::digest(token.trim().as_bytes());
            // Every one of them is looked at: how long it takes does
            // not say which was the one.
            let mut found = None;
            for item in self.tokens.iter() {
                if pingap_core::constant_time_eq(&item.hash, &digest) {
                    found = Some(item);
                }
            }
            return match found {
                Some(item) => Ok((
                    Identity {
                        name: format!("token:{}", item.name),
                        read_only: item.read_only,
                    },
                    AuthMethod::Bearer,
                    String::new(),
                )),
                None => {
                    error!(target: LOG_TARGET, path, "auth validate fail: unknown api token");
                    Err(TokenRejection::Mismatch)
                },
            };
        }
        let Some((token, ts)) = value.split_once(':') else {
            error!(target: LOG_TARGET, path, "auth validate fail: malformed authorization, expect token:ts");
            return Err(TokenRejection::Malformed);
        };
        let now = pingap_core::now_sec();
        if !token_time_is_current(now, ts, self.max_age) {
            error!(
                target: LOG_TARGET,
                path,
                ts,
                now,
                max_age = self.max_age.as_secs(),
                max_ahead = TOKEN_CLOCK_SKEW.as_secs(),
                "auth validate fail: timestamp is older than max_age, or ahead of this clock"
            );
            return Err(TokenRejection::Time);
        }

        let accounts = self
            .authorizations
            .iter()
            .map(|account| (account, false))
            .chain(
                self.readonly_authorizations
                    .iter()
                    .map(|account| (account, true)),
            );
        for ((user, pass), read_only) in accounts {
            let mut hasher = Sha256::new();
            hasher.update(format!("{user}:{pass}:{ts}").as_bytes());
            let hash256 = hasher.finalize();
            if pingap_core::constant_time_eq(
                hash256.encode_hex::<String>().as_bytes(),
                token.as_bytes(),
            ) {
                return Ok((
                    Identity {
                        name: user.clone(),
                        read_only,
                    },
                    AuthMethod::Account,
                    pass.clone(),
                ));
            }
        }
        error!(
            target: LOG_TARGET,
            path,
            ts,
            authorizations =
                self.authorizations.len() + self.readonly_authorizations.len(),
            "auth validate fail: token hash mismatch"
        );
        Err(TokenRejection::Mismatch)
    }
    async fn load_config(
        &self,
        replace_include: bool,
    ) -> pingora::Result<PingapConfig> {
        let config = self.manager.load_all().await.map_err(|e| {
            error!(target: LOG_TARGET, "failed to load config: {e}");
            pingap_core::new_internal_error(400, e)
        })?;
        let config = config.to_pingap_config(replace_include).map_err(|e| {
            error!(target: LOG_TARGET, "failed to convert config: {e}");
            pingap_core::new_internal_error(400, e)
        })?;
        Ok(config)
    }
    pub(super) async fn record_snapshot_from_toml(
        &self,
        stored: &PingapTomlConfig,
        source: &str,
        remark: &str,
        dedup_auto: bool,
    ) -> Option<ConfigSnapshotItem> {
        if stored_toml_is_empty(stored) {
            return None;
        }
        let canonical_toml = render_pretty_toml(stored)?;
        let lines = canonical_toml.lines().count();
        let digest =
            Sha256::digest(canonical_toml.as_bytes()).encode_hex::<String>();
        let hash = digest.get(..12).unwrap_or(&digest).to_string();

        if self.manager.support_snapshots() {
            let existing =
                self.manager.load_snapshots().await.unwrap_or_else(|e| {
                    warn!(
                        target: LOG_TARGET,
                        error = %e,
                        "load persisted snapshots fail"
                    );
                    Vec::new()
                });
            if dedup_auto
                && let Some(front) = existing.first()
                && front.source != "manual"
                && front.hash == hash
            {
                return Some(front.clone());
            }
            let created_at = pingap_core::now_sec();
            let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
            let item = ConfigSnapshotItem {
                id: format!("{created_at}-{seq}"),
                created_at,
                source: source.to_string(),
                remark: remark.to_string(),
                hash: hash.clone(),
                lines,
                toml: canonical_toml.clone(),
            };
            if let Err(e) = self
                .manager
                .save_snapshot(&item, MAX_CONFIG_SNAPSHOTS)
                .await
            {
                warn!(
                    target: LOG_TARGET,
                    error = %e,
                    "save config snapshot fail, falling back to in-memory ring"
                );
            } else {
                return Some(item);
            }
        }

        let mut guard = CONFIG_SNAPSHOTS.write();
        let bucket = snapshot_bucket_mut(&mut guard, &self.manager);
        if dedup_auto
            && let Some(front) = bucket.items.front()
            && front.source != "manual"
            && front.hash == hash
        {
            return Some(front.clone());
        }
        let created_at = pingap_core::now_sec();
        let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
        let item = ConfigSnapshotItem {
            id: format!("{created_at}-{seq}"),
            created_at,
            source: source.to_string(),
            remark: remark.to_string(),
            hash,
            lines,
            toml: canonical_toml,
        };
        bucket.items.push_front(item.clone());
        bucket.items.truncate(MAX_CONFIG_SNAPSHOTS);
        Some(item)
    }

    pub(super) async fn record_config_snapshot(
        &self,
        source: &str,
        remark: &str,
        dedup_auto: bool,
    ) -> Option<ConfigSnapshotItem> {
        let stored = self.manager.load_all().await.ok()?;
        self.record_snapshot_from_toml(&stored, source, remark, dedup_auto)
            .await
    }

    pub(super) async fn list_config_snapshots(
        &self,
        read_only: bool,
    ) -> Vec<ConfigSnapshotItem> {
        let fallback_items: Vec<ConfigSnapshotItem> = {
            let manager_key = Arc::as_ptr(&self.manager) as usize;
            let guard = CONFIG_SNAPSHOTS.read();
            match guard.get(&manager_key) {
                Some(bucket) if bucket.owner.strong_count() > 0 => {
                    bucket.items.iter().cloned().collect()
                },
                _ => Vec::new(),
            }
        };
        let items = if self.manager.support_snapshots() {
            let mut persisted = match self.manager.load_snapshots().await {
                Ok(list) => list,
                Err(e) => {
                    warn!(
                        target: LOG_TARGET,
                        error = %e,
                        "load persisted snapshots fail"
                    );
                    Vec::new()
                },
            };
            if !fallback_items.is_empty() {
                fn id_seq(id: &str) -> u64 {
                    id.rsplit_once('-')
                        .and_then(|(_, seq)| seq.parse::<u64>().ok())
                        .unwrap_or(0)
                }
                let mut seen: HashSet<String> =
                    persisted.iter().map(|item| item.id.clone()).collect();
                for item in fallback_items {
                    if seen.insert(item.id.clone()) {
                        persisted.push(item);
                    }
                }
                persisted.sort_by(|a, b| {
                    b.created_at
                        .cmp(&a.created_at)
                        .then_with(|| id_seq(&b.id).cmp(&id_seq(&a.id)))
                        .then_with(|| b.id.cmp(&a.id))
                });
                persisted.truncate(MAX_CONFIG_SNAPSHOTS);
            }
            persisted
        } else {
            fallback_items
        };
        items
            .into_iter()
            .map(|item| {
                if read_only {
                    ConfigSnapshotItem {
                        toml: mask_snapshot_toml(&item.toml),
                        ..item
                    }
                } else {
                    item
                }
            })
            .collect()
    }

    pub(super) async fn get_snapshot_by_id(
        &self,
        id: &str,
    ) -> Option<ConfigSnapshotItem> {
        if self.manager.support_snapshots()
            && let Ok(items) = self.manager.load_snapshots().await
            && let Some(found) = items.into_iter().find(|item| item.id == id)
        {
            return Some(found);
        }
        let manager_key = Arc::as_ptr(&self.manager) as usize;
        let guard = CONFIG_SNAPSHOTS.read();
        let bucket = guard.get(&manager_key)?;
        if bucket.owner.strong_count() == 0 {
            return None;
        }
        bucket.items.iter().find(|item| item.id == id).cloned()
    }

    async fn create_snapshot(
        &self,
        session: &mut Session,
    ) -> pingora::Result<HttpResponse> {
        let buf = get_request_body(session).await?;
        let req: CreateSnapshotRequest =
            if buf.iter().all(u8::is_ascii_whitespace) {
                CreateSnapshotRequest::default()
            } else {
                serde_json::from_slice(&buf)
                    .map_err(|e| pingap_core::new_internal_error(400, e))?
            };
        let remark = req.remark.as_deref().map(str::trim).unwrap_or("");
        let Some(item) =
            self.record_config_snapshot("manual", remark, false).await
        else {
            return Err(pingap_core::new_internal_error(
                400,
                "no stored configuration available for snapshot",
            ));
        };
        HttpResponse::try_from_json(&item)
    }

    pub(super) async fn get_config(
        &self,
        category: &str,
        read_only: bool,
    ) -> pingora::Result<HttpResponse> {
        if category == "snapshots" {
            return HttpResponse::try_from_json(&SnapshotsResponse {
                snapshots: self.list_config_snapshots(read_only).await,
            });
        }
        let conf = self.load_config(false).await?;
        let conf = if read_only {
            pingap_config::mask_pingap_config(&conf)
        } else {
            conf
        };
        let digests = pingap_config::ConfigDigests::from_pingap_config(&conf);
        if category == "full" {
            let full_conf = self.load_config(true).await?;
            let full_conf = if read_only {
                pingap_config::mask_pingap_config(&full_conf)
            } else {
                full_conf
            };
            let mut full_toml = toml::to_string_pretty(&full_conf)
                .map_err(|e| pingap_core::new_internal_error(400, e))?;
            if let Ok(value) = pingap_util::toml_omit_empty_value(&full_toml) {
                full_toml = value;
            };
            let hcl = convert_toml_to_hcl(&full_toml)
                .map_err(|e| pingap_core::new_internal_error(400, e))?;
            let kdl = convert_toml_to_kdl(&full_toml)
                .map_err(|e| pingap_core::new_internal_error(400, e))?;
            let mut original_toml = toml::to_string_pretty(&conf)
                .map_err(|e| pingap_core::new_internal_error(400, e))?;
            if let Ok(value) =
                pingap_util::toml_omit_empty_value(&original_toml)
            {
                original_toml = value;
            };
            return HttpResponse::try_from_json(&FullConfigJson {
                hcl,
                kdl,
                full: full_toml,
                original: original_toml,
                digests,
            });
        }
        let resp = match category {
            CATEGORY_UPSTREAM => HttpResponse::try_from_json(&conf.upstreams)?,
            CATEGORY_LOCATION => HttpResponse::try_from_json(&conf.locations)?,
            CATEGORY_SERVER => HttpResponse::try_from_json(&conf.servers)?,
            CATEGORY_STREAM => HttpResponse::try_from_json(&conf.streams)?,
            CATEGORY_PLUGIN => HttpResponse::try_from_json(&conf.plugins)?,
            CATEGORY_CERTIFICATE => {
                HttpResponse::try_from_json(&conf.certificates)?
            },
            _ => HttpResponse::try_from_json(&ConfigsResponse {
                config: &conf,
                digests,
            })?,
        };
        Ok(resp)
    }

    pub(super) async fn get_config_entry(
        &self,
        category: &str,
        name: &str,
        read_only: bool,
    ) -> pingora::Result<HttpResponse> {
        let cat = if matches!(category, CATEGORY_BASIC | "pingap") {
            Category::Basic
        } else if let Ok(cat) = Category::from_str(category) {
            cat
        } else {
            return Ok(HttpResponse::not_found("Not Found"));
        };
        let conf = self.load_config(false).await?;
        let conf = if read_only {
            pingap_config::mask_pingap_config(&conf)
        } else {
            conf
        };
        let digests = pingap_config::ConfigDigests::from_pingap_config(&conf);
        let entry = match &cat {
            Category::Basic => serde_json::to_value(&conf.basic).ok(),
            Category::Server => conf
                .servers
                .get(name)
                .and_then(|v| serde_json::to_value(v).ok()),
            Category::Stream => conf
                .streams
                .get(name)
                .and_then(|v| serde_json::to_value(v).ok()),
            Category::Location => conf
                .locations
                .get(name)
                .and_then(|v| serde_json::to_value(v).ok()),
            Category::Upstream => conf
                .upstreams
                .get(name)
                .and_then(|v| serde_json::to_value(v).ok()),
            Category::Plugin => conf
                .plugins
                .get(name)
                .and_then(|v| serde_json::to_value(v).ok()),
            Category::Certificate => conf
                .certificates
                .get(name)
                .and_then(|v| serde_json::to_value(v).ok()),
            Category::Storage => conf
                .storages
                .get(name)
                .and_then(|v| serde_json::to_value(v).ok()),
        };
        let Some(entry) = entry else {
            return Ok(HttpResponse::not_found("Not Found"));
        };
        let resp = HttpResponse::try_from_json(&entry)?;
        Ok(match digests.get(&cat, name) {
            Some(digest) => with_etag(resp, digest),
            None => resp,
        })
    }

    async fn preview_delete_diff(
        &self,
        category: &Category,
        name: &str,
        condition: Option<&pingap_config::EntryCondition>,
    ) -> pingora::Result<HttpResponse> {
        let stored = self.manager.load_all().await.map_err(|e| {
            error!(target: LOG_TARGET, error = e.to_string(), "load config fail");
            pingap_core::new_internal_error(400, e)
        })?;
        if let Some(cond) = condition
            && let Err(pingap_config::Error::Conflict { detail }) =
                pingap_config::check_entry_condition(
                    &stored, category, name, cond,
                )
        {
            return Ok(conflict_http_response(&detail));
        }
        check_delete_references(&stored, category, name)?;
        let mut candidate = stored.clone();
        candidate.delete(category, name);
        self.preview_config_diff(stored, candidate).await
    }

    pub(super) async fn remove_config_with_condition(
        &self,
        category: &str,
        name: &str,
        dry_run: bool,
        condition: Option<&pingap_config::EntryCondition>,
    ) -> pingora::Result<HttpResponse> {
        let category = Category::from_str(category)
            .map_err(|e| pingap_core::new_internal_error(400, e))?;
        if name.contains('/') || name.contains('\\') || name.contains('\0') {
            return Err(pingap_core::new_internal_error(
                400,
                format!("invalid config name: {name:?}"),
            ));
        }
        let basic = category == Category::Basic;
        let effective_name = if basic { "" } else { name };
        if dry_run {
            return self
                .preview_delete_diff(&category, effective_name, condition)
                .await;
        }
        let cat_section = format_category(&category).to_string();
        let pre_snapshot = self.manager.load_all().await.ok();
        match self
            .manager
            .delete_with_condition(category, effective_name, condition)
            .await
        {
            Ok(()) => {},
            Err(pingap_config::Error::Conflict { detail }) => {
                return Ok(conflict_http_response(&detail));
            },
            Err(e) => {
                error!(target: LOG_TARGET, error = e.to_string(), "delete config fail");
                return Err(pingap_core::new_internal_error(400, e));
            },
        }
        if let Some(stored) = pre_snapshot {
            let remark = if effective_name.is_empty() {
                cat_section
            } else {
                format!("{cat_section}/{effective_name}")
            };
            self.record_snapshot_from_toml(
                &stored,
                "before_delete",
                &remark,
                true,
            )
            .await;
        }
        if basic {
            crate::validate::apply_stored_trusted_proxies(&self.manager).await;
            crate::process::apply_stored_traffic_config(&self.manager).await;
        }
        Ok(HttpResponse::no_content())
    }
    async fn handle_update_config<T>(
        &self,
        name: &str,
        buf: &[u8],
        category: Category,
        dry_run: bool,
        condition: Option<&pingap_config::EntryCondition>,
    ) -> pingora::Result<Option<HttpResponse>>
    where
        T: DeserializeOwned + Serialize + Send + Sync + Validate,
    {
        let conf: T = serde_json::from_slice(buf).map_err(|e| {
            error!(
                target: LOG_TARGET,
                error = e.to_string(),
                "parse {} config fail",
                category.to_string()
            );
            pingap_core::new_internal_error(400, e)
        })?;
        // An entry with a `$ENV:` or `$FILE:` reference is not what runs:
        // an address written as one is only an address once it is
        // replaced. It is checked below, in the configuration it leads
        // to, where the references are replaced as a start replaces them.
        // A storage is not looked at for references, only what includes
        // it is.
        if category == Category::Storage
            || !pingap_config::entry_has_reference(&conf)
        {
            conf.validate().map_err(|e| {
                error!(target: LOG_TARGET, error = e.to_string(), "validate config fail");
                pingap_core::new_internal_error(400, e)
            })?;
        }

        if dry_run {
            let stored = self.manager.load_all().await.map_err(|e| {
                error!(target: LOG_TARGET, error = e.to_string(), "load config fail");
                pingap_core::new_internal_error(400, e)
            })?;
            if let Some(cond) = condition
                && let Err(pingap_config::Error::Conflict { detail }) =
                    pingap_config::check_entry_condition(
                        &stored, &category, name, cond,
                    )
            {
                return Ok(Some(conflict_http_response(&detail)));
            }
            let value = toml::Value::try_from(&conf)
                .map_err(|e| pingap_core::new_internal_error(400, e))?;
            let mut candidate = stored.clone();
            overlay_toml_entry(&mut candidate, &category, name, value);
            let resp = self.preview_config_diff(stored, candidate).await?;
            return Ok(Some(resp));
        }

        // Not only the entry: the configuration the storage would hold
        // with it, checked the way `--test` checks one. A location with a
        // regex that does not compile, or a plugin option of the wrong
        // type, used to be stored; every reload after that failed, and so
        // did the next start.
        let pre_snapshot = self.manager.load_all().await.ok();
        let remark = if name.is_empty() {
            category.to_string()
        } else {
            format!("{}/{}", format_category(&category), name)
        };
        let digest = match self
            .manager
            .update_checked_with_condition(
                category,
                name,
                &conf,
                Some(crate::validate::check_change),
                condition,
            )
            .await
        {
            Ok(digest) => digest,
            Err(pingap_config::Error::Conflict { detail }) => {
                return Ok(Some(conflict_http_response(&detail)));
            },
            Err(e) => {
                error!(target: LOG_TARGET, error = e.to_string(), "update config fail");
                return Err(pingap_core::new_internal_error(400, e));
            },
        };
        if let Some(stored) = pre_snapshot {
            self.record_snapshot_from_toml(
                &stored,
                "before_update",
                &remark,
                true,
            )
            .await;
        }

        Ok(Some(with_etag(HttpResponse::no_content(), &digest)))
    }

    async fn preview_config_diff(
        &self,
        stored_toml: PingapTomlConfig,
        candidate_toml: PingapTomlConfig,
    ) -> pingora::Result<HttpResponse> {
        struct DiffPreview {
            updated_categories: Vec<String>,
            diff: Vec<String>,
            left_for_restart: Vec<String>,
        }
        let fallback_current = self.manager.get_current_config();
        let has_running = self.manager.current_config_hash().is_some();
        let mut preview = tokio::task::spawn_blocking(
            move || -> std::result::Result<DiffPreview, String> {
                pingap_cache::dry_run(|| {
                    crate::validate::validate_stored(&candidate_toml)
                        .map_err(|e| e.to_string())?;
                    let candidate = toml_to_running_config(&candidate_toml)?;
                    let current =
                        if stored_toml_is_empty(&stored_toml) && has_running {
                            fallback_current.as_ref().clone()
                        } else {
                            toml_to_running_config(&stored_toml)
                                .or_else(|_| {
                                    stored_toml
                                        .to_pingap_config(true)
                                        .map_err(|e| e.to_string())
                                })
                                .unwrap_or_else(|_| {
                                    fallback_current.as_ref().clone()
                                })
                        };
                    let (updated_categories, diff) = current.diff(&candidate);
                    let left_for_restart =
                        crate::process::preview_left_for_restart(
                            &current, &candidate,
                        );
                    Ok(DiffPreview {
                        updated_categories,
                        diff,
                        left_for_restart,
                    })
                })
            },
        )
        .await
        .map_err(|e| pingap_core::new_internal_error(400, e))?
        .map_err(|e| pingap_core::new_internal_error(400, e))?;

        let restart_required = !preview.left_for_restart.is_empty();
        preview.updated_categories.sort();
        let restart_unsupported = no_restart()
            .map(|obstacle| obstacle.code().to_string())
            .unwrap_or_default();

        HttpResponse::try_from_json(&ConfigDiffResponse {
            valid: true,
            updated_categories: preview.updated_categories,
            diff: preview.diff,
            restart_required,
            left_for_restart: preview.left_for_restart,
            restart_unsupported,
        })
    }

    pub(super) async fn update_config_from_bytes_with_condition(
        &self,
        category: &str,
        name: &str,
        buf: &[u8],
        dry_run: bool,
        condition: Option<&pingap_config::EntryCondition>,
    ) -> pingora::Result<HttpResponse> {
        if name.is_empty() && !matches!(category, CATEGORY_BASIC | "pingap") {
            return Err(pingap_core::new_internal_error(
                400,
                "name is empty".to_string(),
            ));
        }

        let preview = match category {
            CATEGORY_UPSTREAM => {
                self.handle_update_config::<UpstreamConf>(
                    name,
                    buf,
                    Category::Upstream,
                    dry_run,
                    condition,
                )
                .await?
            },
            CATEGORY_LOCATION => {
                self.handle_update_config::<LocationConf>(
                    name,
                    buf,
                    Category::Location,
                    dry_run,
                    condition,
                )
                .await?
            },
            CATEGORY_SERVER => {
                self.handle_update_config::<ServerConf>(
                    name,
                    buf,
                    Category::Server,
                    dry_run,
                    condition,
                )
                .await?
            },
            CATEGORY_STREAM => {
                self.handle_update_config::<StreamConf>(
                    name,
                    buf,
                    Category::Stream,
                    dry_run,
                    condition,
                )
                .await?
            },
            CATEGORY_PLUGIN => {
                self.handle_update_config::<PluginConf>(
                    name,
                    buf,
                    Category::Plugin,
                    dry_run,
                    condition,
                )
                .await?
            },
            CATEGORY_CERTIFICATE => {
                self.handle_update_config::<CertificateConf>(
                    name,
                    buf,
                    Category::Certificate,
                    dry_run,
                    condition,
                )
                .await?
            },
            CATEGORY_STORAGE => {
                self.handle_update_config::<StorageConf>(
                    name,
                    buf,
                    Category::Storage,
                    dry_run,
                    condition,
                )
                .await?
            },
            // `pingap` is what the admin page posts the basic config as.
            CATEGORY_BASIC | "pingap" => {
                let preview = self
                    .handle_update_config::<BasicConf>(
                        "",
                        buf,
                        Category::Basic,
                        dry_run,
                        condition,
                    )
                    .await?;
                if preview
                    .as_ref()
                    .is_none_or(|resp| resp.status == StatusCode::NO_CONTENT)
                {
                    // A control panel node runs with this one setting of
                    // what it stores.
                    crate::validate::apply_stored_trusted_proxies(
                        &self.manager,
                    )
                    .await;
                    crate::process::apply_stored_traffic_config(&self.manager)
                        .await;
                }
                preview
            },
            // Anything else used to be stored as the basic config, which a
            // body meant for another category - `upstreams/x` for
            // `upstream/x` - then replaced with an empty one.
            _ => {
                return Err(pingap_core::new_internal_error(
                    400,
                    format!("invalid category: {category}"),
                ));
            },
        };

        Ok(preview.unwrap_or_else(HttpResponse::no_content))
    }

    async fn update_config(
        &self,
        session: &mut Session,
        category: &str,
        name: &str,
    ) -> pingora::Result<HttpResponse> {
        if name.is_empty() {
            return Err(pingap_core::new_internal_error(
                400,
                "name is empty".to_string(),
            ));
        }
        let condition = parse_request_entry_condition(session.req_header())?;
        let dry_run = is_dry_run_query(session.req_header().uri.query());
        let buf = get_request_body(session).await?;
        self.update_config_from_bytes_with_condition(
            category,
            name,
            &buf,
            dry_run,
            condition.as_ref(),
        )
        .await
    }

    pub(super) async fn import_config_from_toml(
        &self,
        raw_toml: &str,
        dry_run: bool,
    ) -> pingora::Result<HttpResponse> {
        self.import_config_from_bytes(raw_toml.as_bytes(), None, None, dry_run)
            .await
    }

    async fn import_config_from_bytes(
        &self,
        buf: &[u8],
        format_hint: Option<&str>,
        content_type: Option<&str>,
        dry_run: bool,
    ) -> pingora::Result<HttpResponse> {
        let refuse = |message: String| {
            error!(target: LOG_TARGET, error = message, "import config fail");
            pingap_core::new_internal_error(400, message)
        };
        let table = parse_import_table(buf, format_hint, content_type)
            .map_err(refuse)?;
        // An import replaces what is stored. One with nothing in it, or
        // with its sections under names pingap does not read
        // (`[upstream.x]` for `[upstreams.x]`), reads as an empty
        // configuration and would replace everything with nothing.
        if table.is_empty() {
            return Err(refuse("the config to import is empty".to_string()));
        }
        if let Some(key) = table
            .keys()
            .find(|key| !IMPORT_SECTIONS.contains(&key.as_str()))
        {
            return Err(refuse(format!(
                "unknown section: {key}, expect one of {}",
                IMPORT_SECTIONS.join(", ")
            )));
        }
        let config: PingapTomlConfig = toml::Value::Table(table)
            .try_into()
            .map_err(|e: toml::de::Error| refuse(e.to_string()))?;
        if dry_run {
            let stored = self.manager.load_all().await.unwrap_or_default();
            return self.preview_config_diff(stored, config).await;
        }
        // And it has to stand on its own, checked the way `--test` checks
        // a configuration. It used to be written as it came.
        let config = tokio::task::spawn_blocking(move || {
            pingap_cache::dry_run(|| {
                crate::validate::validate_stored(&config)
                    .map(|_| config)
                    .map_err(|e| e.to_string())
            })
        })
        .await
        .map_err(|e| refuse(e.to_string()))?
        .map_err(refuse)?;
        let pre_snapshot = self.manager.load_all().await.ok();
        self.manager.save_all(&config).await.map_err(|e| {
            error!(target: LOG_TARGET, error = e.to_string(), "import config fail");
            pingap_core::new_internal_error(400, e)
        })?;
        if let Some(stored) = pre_snapshot {
            self.record_snapshot_from_toml(
                &stored,
                "before_import",
                "import",
                true,
            )
            .await;
        }
        crate::validate::apply_stored_trusted_proxies(&self.manager).await;
        crate::process::apply_stored_traffic_config(&self.manager).await;

        Ok(HttpResponse::no_content())
    }

    async fn import_config(
        &self,
        session: &mut Session,
        force_diff: bool,
    ) -> pingora::Result<HttpResponse> {
        let query = session.req_header().uri.query().map(str::to_string);
        let dry_run = force_diff || is_dry_run_query(query.as_deref());
        let format_hint =
            query_param(query.as_deref(), "format").map(|v| v.into_owned());
        let content_type = pingap_core::get_req_header_value(
            session.req_header(),
            "content-type",
        )
        .map(str::to_string);
        let buf = get_request_body(session).await?;
        self.import_config_from_bytes(
            &buf,
            format_hint.as_deref(),
            content_type.as_deref(),
            dry_run,
        )
        .await
    }

    pub(super) async fn batch_config_from_bytes(
        &self,
        buf: &[u8],
        dry_run: bool,
    ) -> pingora::Result<HttpResponse> {
        let req: BatchConfigRequest = serde_json::from_slice(buf)
            .map_err(|e| pingap_core::new_internal_error(400, e))?;
        let deletes = parse_batch_deletes(&req.deletes)?;
        let upserts = parse_batch_upserts(&req.upserts)?;

        if let Some(resp) = check_request_admin_plugin_guard(&upserts, &deletes)
        {
            return Ok(resp);
        }

        let stored = self.manager.load_all().await.map_err(|e| {
            error!(target: LOG_TARGET, error = e.to_string(), "load config fail");
            pingap_core::new_internal_error(400, e)
        })?;

        if let Some(resp) =
            check_stored_admin_plugin_guard(&stored, &upserts, &deletes)
        {
            return Ok(resp);
        }

        if let Some(conflict) =
            check_batch_conditions(&stored, &deletes, &upserts)
        {
            return Ok(conflict);
        }

        let mut candidate = stored.clone();
        for delete in &deletes {
            candidate.delete(&delete.category, &delete.effective_name);
        }
        for upsert in &upserts {
            let stored_entry = toml_config_entry(
                &stored,
                &upsert.category,
                &upsert.effective_name,
            );
            let value = prepare_batch_upsert_value(
                &upsert.category,
                stored_entry,
                upsert.config.clone(),
            )?;
            overlay_toml_entry(
                &mut candidate,
                &upsert.category,
                &upsert.effective_name,
                value,
            );
        }

        let diff_resp = self
            .validate_and_diff_batch(stored.clone(), candidate.clone())
            .await?;

        if dry_run {
            return HttpResponse::try_from_json(&diff_resp);
        }

        if !deletes.is_empty() || !upserts.is_empty() {
            self.manager.save_all(&candidate).await.map_err(|e| {
                error!(target: LOG_TARGET, error = e.to_string(), "batch save config fail");
                pingap_core::new_internal_error(400, e)
            })?;
            let snapshot_remark = req
                .remark
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("batch");
            self.record_snapshot_from_toml(
                &stored,
                "before_batch",
                snapshot_remark,
                true,
            )
            .await;
            crate::validate::apply_stored_trusted_proxies(&self.manager).await;
            crate::process::apply_stored_traffic_config(&self.manager).await;
        }

        HttpResponse::try_from_json(&diff_resp)
    }

    async fn validate_and_diff_batch(
        &self,
        stored_toml: PingapTomlConfig,
        candidate_toml: PingapTomlConfig,
    ) -> pingora::Result<ConfigDiffResponse> {
        struct DiffPreview {
            updated_categories: Vec<String>,
            diff: Vec<String>,
            left_for_restart: Vec<String>,
        }
        let fallback_current = self.manager.get_current_config();
        let has_running = self.manager.current_config_hash().is_some();
        let mut preview = tokio::task::spawn_blocking(
            move || -> std::result::Result<DiffPreview, String> {
                pingap_cache::dry_run(|| {
                    crate::validate::check_change(
                        &stored_toml,
                        &candidate_toml,
                    )
                    .map_err(|e| e.to_string())?;
                    let candidate = toml_to_running_config(&candidate_toml)?;
                    let current =
                        if stored_toml_is_empty(&stored_toml) && has_running {
                            fallback_current.as_ref().clone()
                        } else {
                            toml_to_running_config(&stored_toml)
                                .or_else(|_| {
                                    stored_toml
                                        .to_pingap_config(true)
                                        .map_err(|e| e.to_string())
                                })
                                .unwrap_or_else(|_| {
                                    fallback_current.as_ref().clone()
                                })
                        };
                    let (updated_categories, diff) = current.diff(&candidate);
                    let left_for_restart =
                        crate::process::preview_left_for_restart(
                            &current, &candidate,
                        );
                    Ok(DiffPreview {
                        updated_categories,
                        diff,
                        left_for_restart,
                    })
                })
            },
        )
        .await
        .map_err(|e| pingap_core::new_internal_error(400, e))?
        .map_err(|e| pingap_core::new_internal_error(400, e))?;

        let restart_required = !preview.left_for_restart.is_empty();
        preview.updated_categories.sort();
        let restart_unsupported = no_restart()
            .map(|obstacle| obstacle.code().to_string())
            .unwrap_or_default();

        Ok(ConfigDiffResponse {
            valid: true,
            updated_categories: preview.updated_categories,
            diff: preview.diff,
            restart_required,
            left_for_restart: preview.left_for_restart,
            restart_unsupported,
        })
    }

    async fn batch_config(
        &self,
        session: &mut Session,
    ) -> pingora::Result<HttpResponse> {
        let dry_run = is_dry_run_query(session.req_header().uri.query());
        let buf = get_request_body(session).await?;
        self.batch_config_from_bytes(&buf, dry_run).await
    }

    pub(super) async fn create_quick_site_from_bytes(
        &self,
        buf: &[u8],
    ) -> pingora::Result<HttpResponse> {
        let refuse = |message: String| {
            error!(
                target: LOG_TARGET,
                error = message,
                "quick site create fail"
            );
            pingap_core::new_internal_error(400, message)
        };
        let req: QuickSiteRequest =
            serde_json::from_slice(buf).map_err(|e| refuse(e.to_string()))?;
        let mut config = self
            .manager
            .load_all()
            .await
            .map_err(|e| refuse(e.to_string()))?;
        let pre_snapshot = config.clone();
        let resp = apply_quick_site(&mut config, &req).map_err(refuse)?;
        let config = tokio::task::spawn_blocking(move || {
            crate::validate::validate_stored(&config)
                .map(|_| config)
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| refuse(e.to_string()))?
        .map_err(refuse)?;
        self.manager.save_all(&config).await.map_err(|e| {
            error!(
                target: LOG_TARGET,
                error = e.to_string(),
                "quick site save fail"
            );
            pingap_core::new_internal_error(400, e)
        })?;
        let remark = format!("quick-site/{}", req.name);
        self.record_snapshot_from_toml(
            &pre_snapshot,
            "before_quick_site",
            &remark,
            true,
        )
        .await;
        crate::validate::apply_stored_trusted_proxies(&self.manager).await;

        HttpResponse::try_from_json_status(&resp, StatusCode::CREATED)
            .map_err(|e| pingap_core::new_internal_error(500, e))
    }

    async fn create_quick_site(
        &self,
        session: &mut Session,
    ) -> pingora::Result<HttpResponse> {
        let buf = get_request_body(session).await?;
        self.create_quick_site_from_bytes(&buf).await
    }

    pub(super) async fn apply_plugin_preset_from_bytes(
        &self,
        buf: &[u8],
    ) -> pingora::Result<HttpResponse> {
        let refuse = |message: String| {
            error!(
                target: LOG_TARGET,
                error = message,
                "apply plugin preset fail"
            );
            pingap_core::new_internal_error(400, message)
        };
        let req: ApplyPluginPresetRequest =
            serde_json::from_slice(buf).map_err(|e| refuse(e.to_string()))?;
        let mut config = self
            .manager
            .load_all()
            .await
            .map_err(|e| refuse(e.to_string()))?;
        let pre_snapshot = config.clone();
        let resp = apply_plugin_preset(&mut config, &req).map_err(refuse)?;
        let config = tokio::task::spawn_blocking(move || {
            crate::validate::validate_stored(&config)
                .map(|_| config)
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| refuse(e.to_string()))?
        .map_err(refuse)?;
        self.manager.save_all(&config).await.map_err(|e| {
            error!(
                target: LOG_TARGET,
                error = e.to_string(),
                "apply plugin preset save fail"
            );
            pingap_core::new_internal_error(400, e)
        })?;
        self.record_snapshot_from_toml(
            &pre_snapshot,
            "before_preset",
            "plugin-preset",
            true,
        )
        .await;
        crate::validate::apply_stored_trusted_proxies(&self.manager).await;

        HttpResponse::try_from_json_status(&resp, StatusCode::OK)
            .map_err(|e| pingap_core::new_internal_error(500, e))
    }

    async fn apply_plugin_preset(
        &self,
        session: &mut Session,
    ) -> pingora::Result<HttpResponse> {
        let buf = get_request_body(session).await?;
        self.apply_plugin_preset_from_bytes(&buf).await
    }

    pub(super) async fn basic_info_json(
        &self,
        read_only: bool,
    ) -> pingora::Result<serde_json::Value> {
        let (current_config, config_hash) =
            match self.manager.current_config_hash() {
                Some(hash) => {
                    (self.manager.get_current_config(), hash.as_ref().clone())
                },
                None => {
                    let stored = Arc::new(self.load_config(true).await?);
                    let hash = self
                        .manager
                        .get_current_config()
                        .hash()
                        .unwrap_or_default();
                    (stored, hash)
                },
            };
        let info = get_process_system_info();
        let (processing, accepted) = get_processing_accepted();

        let mut basic_info = BasicInfo {
            start_time: get_start_time(),
            version: pingap_util::get_pkg_version().to_string(),
            rustc_version: pingap_util::get_rustc_version().to_string(),
            config_hash,
            user: current_config.basic.user.clone().unwrap_or_default(),
            group: current_config.basic.group.clone().unwrap_or_default(),
            pid: info.pid.to_string(),
            threads: info.threads,
            accepted,
            processing,
            kernel: info.kernel,
            memory_mb: info.memory_mb,
            memory: info.memory,
            arch: info.arch,
            cpus: info.cpus,
            physical_cpus: info.physical_cpus,
            total_memory: info.total_memory,
            used_memory: info.used_memory,
            features: vec![],
            fd_count: info.fd_count,
            tcp_count: info.tcp_count,
            tcp6_count: info.tcp6_count,
            supported_plugins: super::plugin_factory().supported_plugins(),
            builtin_plugins: builtin_plugin_infos(),
            upstream_healthy_status: new_upstream_provider().healthy_status(),
            support_history: self.manager.support_history(),
            read_only,
            restart_unsupported: no_restart()
                .map(|obstacle| obstacle.code().to_string())
                .unwrap_or_default(),
            mcp_enabled: self.enable_mcp,
            totp_enabled: self.totp_secret.is_some()
                && (!self.authorizations.is_empty()
                    || !self.readonly_authorizations.is_empty()),
            admin_auth_enabled: self.has_credentials(),
            admin_insecure_http: super::admin_security::is_admin_insecure_http(
            ),
            git_hash: crate::git_hash().to_string(),
            now: pingap_core::now_sec(),
            abnormal_exit: abnormal_exit(),
        };
        basic_info.features.push("default".to_string());
        basic_info
            .features
            .push(pingap_certificate::TLS_BACKEND.to_string());

        cfg_if::cfg_if! {
            if #[cfg(feature = "tracing")] {
                basic_info.features.push("tracing".to_string());
            }
        }
        cfg_if::cfg_if! {
            if #[cfg(feature = "full")] {
                basic_info.features.push("full".to_string());
            }
        }
        cfg_if::cfg_if! {
            if #[cfg(feature = "pyro")] {
                basic_info.features.push("pyroscope".to_string());
            }
        }

        serde_json::to_value(&basic_info)
            .map_err(|e| pingap_core::new_internal_error(500, e))
    }

    pub(super) async fn config_history_json(
        &self,
        category: &str,
        name: &str,
        read_only: bool,
    ) -> pingora::Result<serde_json::Value> {
        let category = Category::from_str(category).map_err(|e| {
            error!(target: LOG_TARGET, error = e.to_string(), "get config category fail");
            pingap_core::new_internal_error(400, e)
        })?;
        let arr = self
            .manager
            .history(category.clone(), name)
            .await
            .map_err(|e| {
                error!(target: LOG_TARGET, error = e.to_string(), "get config history fail");
                pingap_core::new_internal_error(400, e)
            })?
            .unwrap_or_default();

        let key = format_category(&category);
        let entry_of = |text: &str| -> Option<toml::Value> {
            let data: toml::Table = toml::from_str(text).ok()?;
            let data = data.get(key)?;
            if name.is_empty() {
                Some(data.clone())
            } else {
                data.get(name).cloned()
            }
        };
        let current_referenced = if read_only {
            self.manager.get_current_config().referenced.clone()
        } else {
            HashSet::new()
        };
        let mut last = self
            .manager
            .fetch_raw(category.clone(), name)
            .await
            .ok()
            .and_then(|text| entry_of(&text));
        let mut history = vec![];
        for item in arr {
            let Some(data) = entry_of(&item.data) else {
                continue;
            };
            if last.as_ref() == Some(&data) {
                continue;
            }
            let out_data = if read_only {
                pingap_config::mask_category_toml_value(
                    category.clone(),
                    &data,
                    &current_referenced,
                )
            } else {
                data.clone()
            };
            history.push(json!({
                "created_at": item.created_at,
                "data": out_data,
            }));
            if history.len() >= MAX_HISTORY_VERSIONS {
                break;
            }
            last = Some(data);
        }
        Ok(json!({
            "history": history,
        }))
    }
}

fn check_delete_references(
    stored: &PingapTomlConfig,
    category: &Category,
    name: &str,
) -> pingora::Result<()> {
    if *category == Category::Storage
        && let Some((kind, by)) = stored.including(name)
    {
        return Err(pingap_core::new_internal_error(
            400,
            format!("storage({name}) is in used by {kind}({by})"),
        ));
    }
    let cat_name = category.to_string();
    for replace_include in [true, false] {
        if let Ok(cfg) = stored.to_pingap_config(replace_include) {
            cfg.check_removable(&cat_name, name)
                .map_err(|e| pingap_core::new_internal_error(400, e))?;
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub(super) struct PresetPluginDef {
    pub(super) name: String,
    pub(super) config: toml::map::Map<String, toml::Value>,
}

#[derive(Debug, Deserialize)]
pub(super) struct ApplyPluginPresetRequest {
    save_preset_name: Option<String>,
    save_preset_description: Option<String>,
    #[serde(default)]
    pub(super) plugins: Vec<PresetPluginDef>,
    #[serde(default)]
    pub(super) plugin_names: Vec<String>,
    #[serde(default)]
    locations: Vec<String>,
    position: Option<String>,
    #[serde(default)]
    overwrite_plugins: bool,
}

#[derive(Debug, Serialize)]
struct ApplyPluginPresetResponse {
    created_plugins: Vec<String>,
    reused_plugins: Vec<String>,
    updated_locations: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    saved_preset: Option<String>,
}

#[derive(Debug, Serialize)]
struct SavedPluginPreset {
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    plugin_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    plugins: Vec<PresetPluginDef>,
}

#[derive(Debug, Deserialize)]
pub(super) struct QuickSiteRequest {
    pub(super) name: String,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    upstreams: Vec<String>,
    path: Option<String>,
    addr: Option<String>,
    existing_server: Option<String>,
    tls_mode: Option<String>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    enable_reverse_proxy_headers: Option<bool>,
    pub(super) enable_compression: Option<bool>,
    pub(super) enable_security_headers: Option<bool>,
}

#[derive(Debug, Serialize)]
struct QuickSiteResponse {
    server: String,
    server_created: bool,
    location: String,
    upstream: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate: Option<String>,
    plugins: Vec<String>,
}

fn clean_list(items: &[String]) -> Vec<String> {
    items
        .iter()
        .map(|item| item.trim())
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

fn validate_quick_site_name(name: &str) -> std::result::Result<&str, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("site name should not be empty".to_string());
    }
    if trimmed == "."
        || trimmed == ".."
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(
            "site name may only contain letters, digits, '.', '-' and '_'"
                .to_string(),
        );
    }
    Ok(trimmed)
}

fn toml_value_of<T: Serialize>(
    value: &T,
) -> std::result::Result<toml::Value, String> {
    toml::Value::try_from(value).map_err(|e| e.to_string())
}

fn insert_unique_entry(
    section: &mut Option<toml::map::Map<String, toml::Value>>,
    category: &str,
    name: &str,
    value: toml::Value,
) -> std::result::Result<(), String> {
    let map = section.get_or_insert_with(toml::map::Map::new);
    if map.contains_key(name) {
        return Err(format!("{category} '{name}' already exists"));
    }
    map.insert(name.to_string(), value);
    Ok(())
}

fn build_quick_site_certificate(
    req: &QuickSiteRequest,
    domains: &[String],
) -> std::result::Result<Option<CertificateConf>, String> {
    let mode = req
        .tls_mode
        .as_deref()
        .map(str::trim)
        .unwrap_or("none")
        .to_ascii_lowercase();
    match mode.as_str() {
        "" | "none" => Ok(None),
        "acme" => {
            if domains.is_empty() {
                return Err(
                    "domains are required when tls_mode is acme".to_string()
                );
            }
            Ok(Some(CertificateConf {
                domains: Some(domains.join(",")),
                acme: Some("lets_encrypt".to_string()),
                ..Default::default()
            }))
        },
        "local_ca" => {
            if domains.is_empty() {
                return Err("domains are required when tls_mode is local_ca"
                    .to_string());
            }
            Ok(Some(CertificateConf {
                domains: Some(domains.join(",")),
                local_ca: Some(true),
                ..Default::default()
            }))
        },
        "custom" => {
            let cert = req
                .tls_cert
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    "tls_cert is required when tls_mode is custom".to_string()
                })?;
            let key = req
                .tls_key
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    "tls_key is required when tls_mode is custom".to_string()
                })?;
            Ok(Some(CertificateConf {
                domains: (!domains.is_empty()).then(|| domains.join(",")),
                tls_cert: Some(cert.to_string()),
                tls_key: Some(key.to_string()),
                ..Default::default()
            }))
        },
        other => Err(format!(
            "invalid tls_mode: {other} (expected none, acme, local_ca, or custom)"
        )),
    }
}

fn insert_quick_site_plugins(
    plugins_section: &mut Option<toml::map::Map<String, toml::Value>>,
    req: &QuickSiteRequest,
    name: &str,
) -> std::result::Result<Vec<String>, String> {
    let mut created = Vec::new();
    if req.enable_compression.unwrap_or(false) {
        let plugin_name = format!("{name}-compression");
        let mut table = toml::map::Map::new();
        table.insert(
            "category".to_string(),
            toml::Value::String("compression".to_string()),
        );
        table.insert("gzip_level".to_string(), toml::Value::Integer(6));
        table.insert("br_level".to_string(), toml::Value::Integer(6));
        table.insert("zstd_level".to_string(), toml::Value::Integer(3));
        insert_unique_entry(
            plugins_section,
            CATEGORY_PLUGIN,
            &plugin_name,
            toml::Value::Table(table),
        )?;
        created.push(plugin_name);
    }
    if req.enable_security_headers.unwrap_or(false) {
        let plugin_name = format!("{name}-security-headers");
        let mut table = toml::map::Map::new();
        table.insert(
            "category".to_string(),
            toml::Value::String("response_headers".to_string()),
        );
        table.insert(
            "preset".to_string(),
            toml::Value::String("security".to_string()),
        );
        insert_unique_entry(
            plugins_section,
            CATEGORY_PLUGIN,
            &plugin_name,
            toml::Value::Table(table),
        )?;
        created.push(plugin_name);
    }
    Ok(created)
}

fn attach_location_to_server(
    servers_section: &mut Option<toml::map::Map<String, toml::Value>>,
    req: &QuickSiteRequest,
    name: &str,
    has_tls: bool,
) -> std::result::Result<(String, bool), String> {
    if let Some(existing) = req
        .existing_server
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        let map = servers_section
            .as_mut()
            .ok_or_else(|| format!("server '{existing}' does not exist"))?;
        let entry = map
            .get_mut(existing)
            .ok_or_else(|| format!("server '{existing}' does not exist"))?;
        let table = entry
            .as_table_mut()
            .ok_or_else(|| format!("server '{existing}' is not a table"))?;
        let locations = table
            .entry("locations".to_string())
            .or_insert_with(|| toml::Value::Array(Vec::new()));
        let list = locations.as_array_mut().ok_or_else(|| {
            format!("server '{existing}' locations is not an array")
        })?;
        let loc_value = toml::Value::String(name.to_string());
        if !list.contains(&loc_value) {
            list.push(loc_value);
        }
        if has_tls {
            if !table.contains_key("global_certificates") {
                table.insert(
                    "global_certificates".to_string(),
                    toml::Value::Boolean(true),
                );
            }
            if !table.contains_key("enabled_h2") {
                table.insert(
                    "enabled_h2".to_string(),
                    toml::Value::Boolean(true),
                );
            }
        }
        return Ok((existing.to_string(), false));
    }

    let addr = req
        .addr
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if has_tls {
                "0.0.0.0:443".to_string()
            } else {
                "0.0.0.0:80".to_string()
            }
        });
    let server = ServerConf {
        addr,
        access_log: Some("combined".to_string()),
        locations: Some(vec![name.to_string()]),
        global_certificates: has_tls.then_some(true),
        enabled_h2: has_tls.then_some(true),
        ..Default::default()
    };
    insert_unique_entry(
        servers_section,
        CATEGORY_SERVER,
        name,
        toml_value_of(&server)?,
    )?;
    Ok((name.to_string(), true))
}

fn apply_quick_site(
    config: &mut PingapTomlConfig,
    req: &QuickSiteRequest,
) -> std::result::Result<QuickSiteResponse, String> {
    let name = validate_quick_site_name(&req.name)?;
    let upstreams = clean_list(&req.upstreams);
    if upstreams.is_empty() {
        return Err("at least one upstream address is required".to_string());
    }
    let domains = clean_list(&req.domains);
    let cert = build_quick_site_certificate(req, &domains)?;
    let has_tls = cert.is_some();

    let upstream = UpstreamConf {
        addrs: upstreams,
        ..Default::default()
    };
    insert_unique_entry(
        &mut config.upstreams,
        CATEGORY_UPSTREAM,
        name,
        toml_value_of(&upstream)?,
    )?;

    let plugins = insert_quick_site_plugins(&mut config.plugins, req, name)?;

    let path = req
        .path
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("/")
        .to_string();
    let location = LocationConf {
        path: Some(path),
        host: (!domains.is_empty()).then(|| domains.join(",")),
        upstream: Some(name.to_string()),
        enable_reverse_proxy_headers: req
            .enable_reverse_proxy_headers
            .unwrap_or(true)
            .then_some(true),
        plugins: (!plugins.is_empty()).then(|| plugins.clone()),
        ..Default::default()
    };
    insert_unique_entry(
        &mut config.locations,
        CATEGORY_LOCATION,
        name,
        toml_value_of(&location)?,
    )?;

    let certificate = if let Some(cert_conf) = cert {
        insert_unique_entry(
            &mut config.certificates,
            CATEGORY_CERTIFICATE,
            name,
            toml_value_of(&cert_conf)?,
        )?;
        Some(name.to_string())
    } else {
        None
    };

    let (server, server_created) =
        attach_location_to_server(&mut config.servers, req, name, has_tls)?;

    Ok(QuickSiteResponse {
        server,
        server_created,
        location: name.to_string(),
        upstream: name.to_string(),
        certificate,
        plugins,
    })
}

fn parse_preset_position(
    position: Option<&str>,
) -> std::result::Result<bool, String> {
    let normalized = position
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("prepend")
        .to_ascii_lowercase();
    match normalized.as_str() {
        "prepend" => Ok(true),
        "append" => Ok(false),
        other => Err(format!(
            "invalid position: {other} (expected prepend or append)"
        )),
    }
}

struct AppliedPresetPlugins {
    created: Vec<String>,
    reused: Vec<String>,
    def_names: Vec<String>,
}

fn apply_preset_plugins(
    plugins_section: &mut Option<toml::map::Map<String, toml::Value>>,
    defs: &[PresetPluginDef],
    overwrite: bool,
) -> std::result::Result<AppliedPresetPlugins, String> {
    let mut created = Vec::new();
    let mut reused = Vec::new();
    let mut def_names = Vec::new();
    for def in defs {
        let name = validate_quick_site_name(&def.name)?.to_string();
        let has_category = def
            .config
            .get("category")
            .and_then(|v| v.as_str())
            .is_some_and(|v| !v.trim().is_empty());
        if !has_category {
            return Err(format!("plugin '{name}' requires a category"));
        }
        let map = plugins_section.get_or_insert_with(toml::map::Map::new);
        if map.contains_key(&name) && !overwrite {
            reused.push(name.clone());
        } else {
            map.insert(name.clone(), toml::Value::Table(def.config.clone()));
            created.push(name.clone());
        }
        if !def_names.contains(&name) {
            def_names.push(name);
        }
    }
    Ok(AppliedPresetPlugins {
        created,
        reused,
        def_names,
    })
}

fn resolve_preset_plugin_names(
    plugins_section: Option<&toml::map::Map<String, toml::Value>>,
    explicit_names: &[String],
    def_names: Vec<String>,
) -> std::result::Result<Vec<String>, String> {
    let candidates = if explicit_names.is_empty() {
        def_names
    } else {
        clean_list(explicit_names)
    };
    let mut ordered = Vec::with_capacity(candidates.len());
    for name in candidates {
        let exists = name.starts_with("pingap:")
            || plugins_section.is_some_and(|map| map.contains_key(&name));
        if !exists {
            return Err(format!("plugin '{name}' does not exist"));
        }
        if !ordered.contains(&name) {
            ordered.push(name);
        }
    }
    Ok(ordered)
}

fn save_plugin_preset_template(
    storages_section: &mut Option<toml::map::Map<String, toml::Value>>,
    req: &ApplyPluginPresetRequest,
    plugin_names: &[String],
) -> std::result::Result<Option<String>, String> {
    let Some(raw_name) = req
        .save_preset_name
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    else {
        return Ok(None);
    };
    let preset_name = validate_quick_site_name(raw_name)?.to_string();
    if plugin_names.is_empty() {
        return Err(
            "saving a plugin preset requires at least one plugin".to_string()
        );
    }
    let description = req
        .save_preset_description
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    let doc = SavedPluginPreset {
        description: description.clone(),
        plugin_names: plugin_names.to_vec(),
        plugins: req.plugins.clone(),
    };
    let value =
        serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    let storage = StorageConf {
        category: "plugin_preset".to_string(),
        value,
        secret: None,
        remark: description,
        created_at: Some(pingap_core::now_sec()),
    };
    storages_section
        .get_or_insert_with(toml::map::Map::new)
        .insert(preset_name.clone(), toml_value_of(&storage)?);
    Ok(Some(preset_name))
}

fn mount_plugins_to_locations(
    locations_section: &mut Option<toml::map::Map<String, toml::Value>>,
    location_names: &[String],
    attach_plugins: &[String],
    prepend: bool,
) -> std::result::Result<Vec<String>, String> {
    let targets = clean_list(location_names);
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    if attach_plugins.is_empty() {
        return Err("at least one plugin is required to mount onto locations"
            .to_string());
    }
    let map = locations_section
        .as_mut()
        .ok_or_else(|| "no locations are configured".to_string())?;
    let mut updated = Vec::new();
    for loc_name in targets {
        if updated.contains(&loc_name) {
            continue;
        }
        let entry = map
            .get_mut(&loc_name)
            .ok_or_else(|| format!("location '{loc_name}' does not exist"))?;
        let table = entry
            .as_table_mut()
            .ok_or_else(|| format!("location '{loc_name}' is not a table"))?;
        let existing: Vec<toml::Value> = match table.get("plugins") {
            Some(toml::Value::Array(items)) => items.clone(),
            Some(_) => {
                return Err(format!(
                    "location '{loc_name}' plugins is not an array"
                ));
            },
            None => Vec::new(),
        };
        let to_add: Vec<toml::Value> = attach_plugins
            .iter()
            .map(|name| toml::Value::String(name.clone()))
            .filter(|val| !existing.contains(val))
            .collect();
        let merged = if prepend {
            let mut list = to_add;
            list.extend(existing);
            list
        } else {
            let mut list = existing;
            list.extend(to_add);
            list
        };
        table.insert("plugins".to_string(), toml::Value::Array(merged));
        updated.push(loc_name);
    }
    Ok(updated)
}

fn apply_plugin_preset(
    config: &mut PingapTomlConfig,
    req: &ApplyPluginPresetRequest,
) -> std::result::Result<ApplyPluginPresetResponse, String> {
    let prepend = parse_preset_position(req.position.as_deref())?;
    let AppliedPresetPlugins {
        created: created_plugins,
        reused: reused_plugins,
        def_names,
    } = apply_preset_plugins(
        &mut config.plugins,
        &req.plugins,
        req.overwrite_plugins,
    )?;
    let attach_plugins = resolve_preset_plugin_names(
        config.plugins.as_ref(),
        &req.plugin_names,
        def_names,
    )?;
    let saved_preset = save_plugin_preset_template(
        &mut config.storages,
        req,
        &attach_plugins,
    )?;
    let updated_locations = mount_plugins_to_locations(
        &mut config.locations,
        &req.locations,
        &attach_plugins,
        prepend,
    )?;
    if created_plugins.is_empty()
        && saved_preset.is_none()
        && updated_locations.is_empty()
    {
        return Err(
            "specify plugins to create, a template to save, or locations to update"
                .to_string(),
        );
    }
    Ok(ApplyPluginPresetResponse {
        created_plugins,
        reused_plugins,
        updated_locations,
        saved_preset,
    })
}

/// The answer to a config request that failed: the status the error was
/// made with, and its message.
///
/// Every failure used to be a 500 - a body that is not JSON, a config that
/// does not validate - and the message was the error as pingora prints it,
/// `HTTPStatus context: ... cause:  InternalError`.
/// The top level sections of a configuration, which an import may have.
const IMPORT_SECTIONS: [&str; 8] = [
    "basic",
    "servers",
    "streams",
    "upstreams",
    "locations",
    "plugins",
    "certificates",
    "storages",
];

#[derive(Serialize)]
struct ConfigDiffResponse {
    valid: bool,
    updated_categories: Vec<String>,
    diff: Vec<String>,
    restart_required: bool,
    left_for_restart: Vec<String>,
    restart_unsupported: String,
}

fn builtin_plugin_infos() -> Vec<BuiltinPluginInfo> {
    static BUILTIN_INFOS: LazyLock<Vec<(String, String, String)>> =
        LazyLock::new(|| {
            let factory = super::plugin_factory();
            super::get_builtin_proxy_plugins()
                .into_iter()
                .map(|(name, conf)| {
                    let category = super::get_str_conf(&conf, "category");
                    let step = factory
                        .create(&conf)
                        .map(|plugin| plugin.step())
                        .unwrap_or_else(|_| {
                            super::get_step_conf(&conf, PluginStep::Request)
                        })
                        .to_string();
                    (name, category, step)
                })
                .collect()
        });
    BUILTIN_INFOS
        .iter()
        .map(|(name, category, step)| BuiltinPluginInfo {
            name: name.clone(),
            category: category.clone(),
            step: step.clone(),
        })
        .collect()
}

fn deserialize_null_default<'de, D, T>(
    deserializer: D,
) -> std::result::Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

#[derive(Debug, Deserialize)]
struct BatchUpsertEntry {
    category: String,
    #[serde(default)]
    name: String,
    config: serde_json::Value,
    expected_digest: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BatchDeleteEntry {
    category: String,
    #[serde(default)]
    name: String,
    expected_digest: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BatchConfigRequest {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    upserts: Vec<BatchUpsertEntry>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    deletes: Vec<BatchDeleteEntry>,
    remark: Option<String>,
}

struct ParsedBatchDelete {
    category: Category,
    effective_name: String,
    condition: Option<pingap_config::EntryCondition>,
}

struct ParsedBatchUpsert {
    category: Category,
    effective_name: String,
    config: serde_json::Value,
    condition: Option<pingap_config::EntryCondition>,
}

fn parse_batch_entry_meta(
    category_raw: &str,
    name_raw: &str,
    expected_digest: Option<&str>,
) -> pingora::Result<(Category, String, Option<pingap_config::EntryCondition>)>
{
    let category = Category::from_str(category_raw.trim())
        .map_err(|e| pingap_core::new_internal_error(400, e))?;
    let trimmed = name_raw.trim();
    if category != Category::Basic && trimmed.is_empty() {
        return Err(pingap_core::new_internal_error(
            400,
            "name is empty".to_string(),
        ));
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains('\0')
    {
        return Err(pingap_core::new_internal_error(
            400,
            format!("invalid config name: {trimmed:?}"),
        ));
    }
    let effective_name = if category == Category::Basic {
        String::new()
    } else {
        trimmed.to_string()
    };
    let condition = match expected_digest {
        Some(raw) => Some(
            pingap_config::EntryCondition::from_expected_digest(raw)
                .map_err(|e| pingap_core::new_internal_error(400, e))?,
        ),
        None => None,
    };
    Ok((category, effective_name, condition))
}

fn parse_batch_deletes(
    items: &[BatchDeleteEntry],
) -> pingora::Result<Vec<ParsedBatchDelete>> {
    let mut parsed = Vec::with_capacity(items.len());
    for item in items {
        let (category, effective_name, condition) = parse_batch_entry_meta(
            &item.category,
            &item.name,
            item.expected_digest.as_deref(),
        )?;
        parsed.push(ParsedBatchDelete {
            category,
            effective_name,
            condition,
        });
    }
    Ok(parsed)
}

fn parse_batch_upserts(
    items: &[BatchUpsertEntry],
) -> pingora::Result<Vec<ParsedBatchUpsert>> {
    let mut parsed = Vec::with_capacity(items.len());
    for item in items {
        let (category, effective_name, condition) = parse_batch_entry_meta(
            &item.category,
            &item.name,
            item.expected_digest.as_deref(),
        )?;
        if !item.config.is_object() {
            return Err(pingap_core::new_internal_error(
                400,
                "config must be a JSON object".to_string(),
            ));
        }
        parsed.push(ParsedBatchUpsert {
            category,
            effective_name,
            config: item.config.clone(),
            condition,
        });
    }
    Ok(parsed)
}

fn is_admin_plugin_json_entry(name: &str, config: &serde_json::Value) -> bool {
    name == super::ADMIN_SERVER_PLUGIN
        || config
            .get("category")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|c| c.trim().eq_ignore_ascii_case("admin"))
}

fn is_stored_admin_plugin(stored: &PingapTomlConfig, name: &str) -> bool {
    name == super::ADMIN_SERVER_PLUGIN
        || stored
            .plugins
            .as_ref()
            .and_then(|map| map.get(name))
            .and_then(|val| val.get("category"))
            .and_then(toml::Value::as_str)
            .is_some_and(|c| c.trim().eq_ignore_ascii_case("admin"))
}

fn forbidden_admin_plugin_response() -> HttpResponse {
    HttpResponse::try_from_json_status(
        &ErrorResponse {
            message: "Forbidden: admin plugins cannot be created, modified, or deleted".to_string(),
        },
        StatusCode::FORBIDDEN,
    )
    .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail"))
}

fn check_request_admin_plugin_guard(
    upserts: &[ParsedBatchUpsert],
    deletes: &[ParsedBatchDelete],
) -> Option<HttpResponse> {
    let touches_admin = upserts.iter().any(|u| {
        u.category == Category::Plugin
            && is_admin_plugin_json_entry(&u.effective_name, &u.config)
    }) || deletes.iter().any(|d| {
        d.category == Category::Plugin
            && d.effective_name == super::ADMIN_SERVER_PLUGIN
    });
    touches_admin.then(forbidden_admin_plugin_response)
}

fn check_stored_admin_plugin_guard(
    stored: &PingapTomlConfig,
    upserts: &[ParsedBatchUpsert],
    deletes: &[ParsedBatchDelete],
) -> Option<HttpResponse> {
    let touches_admin = upserts.iter().any(|u| {
        u.category == Category::Plugin
            && is_stored_admin_plugin(stored, &u.effective_name)
    }) || deletes.iter().any(|d| {
        d.category == Category::Plugin
            && is_stored_admin_plugin(stored, &d.effective_name)
    });
    touches_admin.then(forbidden_admin_plugin_response)
}

fn check_batch_conditions(
    stored: &PingapTomlConfig,
    deletes: &[ParsedBatchDelete],
    upserts: &[ParsedBatchUpsert],
) -> Option<HttpResponse> {
    for delete in deletes {
        if let Some(cond) = &delete.condition
            && let Err(pingap_config::Error::Conflict { detail }) =
                pingap_config::check_entry_condition(
                    stored,
                    &delete.category,
                    &delete.effective_name,
                    cond,
                )
        {
            return Some(conflict_http_response(&detail));
        }
    }
    for upsert in upserts {
        if let Some(cond) = &upsert.condition
            && let Err(pingap_config::Error::Conflict { detail }) =
                pingap_config::check_entry_condition(
                    stored,
                    &upsert.category,
                    &upsert.effective_name,
                    cond,
                )
        {
            return Some(conflict_http_response(&detail));
        }
    }
    None
}

fn is_masked_crc32_match(cand: &str, stored: &str, masked: &str) -> bool {
    cand.contains("crc32:")
        && cand != stored
        && masked != stored
        && (cand == masked
            || (cand.starts_with("crc32:")
                && cand.eq_ignore_ascii_case(masked)))
}

fn find_matching_table_index(
    candidate: &toml::Value,
    stored_arr: &[toml::Value],
    fallback_idx: usize,
) -> Option<usize> {
    if let Some(tbl) = candidate.as_table() {
        for key in ["app_id", "name"] {
            if let Some(val) = tbl.get(key).and_then(toml::Value::as_str)
                && let Some(pos) = stored_arr.iter().position(|item| {
                    item.get(key).and_then(toml::Value::as_str) == Some(val)
                })
            {
                return Some(pos);
            }
        }
    }
    (fallback_idx < stored_arr.len()).then_some(fallback_idx)
}

fn unmask_storage_value_field(cand_s: &mut String, st_s: &str, mk_s: &str) {
    if is_masked_crc32_match(cand_s, st_s, mk_s) {
        *cand_s = st_s.to_string();
        return;
    }
    if !cand_s.contains("crc32:") {
        return;
    }
    let (Ok(cand_sub), Ok(st_sub)) = (
        toml::from_str::<toml::Table>(cand_s),
        toml::from_str::<toml::Table>(st_s),
    ) else {
        return;
    };
    let mk_sub = toml::Value::Table(pingap_config::mask_secrets(&st_sub));
    let mut cand_sub_val = toml::Value::Table(cand_sub.clone());
    unmask_toml_value(
        &Category::Plugin,
        &toml::Value::Table(st_sub),
        &mk_sub,
        &mut cand_sub_val,
    );
    if let toml::Value::Table(updated) = cand_sub_val
        && updated != cand_sub
        && let Ok(serialized) = toml::to_string(&updated)
    {
        *cand_s = serialized;
    }
}

fn unmask_toml_array(
    category: &Category,
    st_arr: &[toml::Value],
    mk_arr: &[toml::Value],
    cand_arr: &mut [toml::Value],
) {
    for (idx, cand_item) in cand_arr.iter_mut().enumerate() {
        if let toml::Value::String(cand_s) = cand_item {
            if !cand_s.contains("crc32:") {
                continue;
            }
            if let (
                Some(toml::Value::String(st_s)),
                Some(toml::Value::String(mk_s)),
            ) = (st_arr.get(idx), mk_arr.get(idx))
                && is_masked_crc32_match(cand_s, st_s, mk_s)
            {
                *cand_s = st_s.clone();
                continue;
            }
            if let Some(st_s) =
                st_arr.iter().zip(mk_arr.iter()).find_map(|(st, mk)| {
                    match (st, mk) {
                        (
                            toml::Value::String(st_s),
                            toml::Value::String(mk_s),
                        ) if is_masked_crc32_match(cand_s, st_s, mk_s) => {
                            Some(st_s)
                        },
                        _ => None,
                    }
                })
            {
                *cand_s = st_s.clone();
            }
        } else if cand_item.is_table() {
            let matched_idx = find_matching_table_index(cand_item, st_arr, idx);
            if let (Some(st_item), Some(mk_item)) = (
                matched_idx.and_then(|i| st_arr.get(i)),
                matched_idx.and_then(|i| mk_arr.get(i)),
            ) {
                unmask_toml_value(category, st_item, mk_item, cand_item);
            }
        }
    }
}

fn toml_config_entry<'a>(
    stored: &'a PingapTomlConfig,
    category: &Category,
    name: &str,
) -> Option<&'a toml::Value> {
    let section = match category {
        Category::Basic => return stored.basic.as_ref(),
        Category::Server => &stored.servers,
        Category::Stream => &stored.streams,
        Category::Location => &stored.locations,
        Category::Upstream => &stored.upstreams,
        Category::Plugin => &stored.plugins,
        Category::Certificate => &stored.certificates,
        Category::Storage => &stored.storages,
    };
    section.as_ref()?.get(name)
}

fn unmask_toml_value(
    category: &Category,
    stored: &toml::Value,
    masked: &toml::Value,
    candidate: &mut toml::Value,
) {
    match (candidate, stored, masked) {
        (
            toml::Value::Table(cand_tbl),
            toml::Value::Table(st_tbl),
            toml::Value::Table(mk_tbl),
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
                        toml::Value::String(cand_s),
                        toml::Value::String(st_s),
                        toml::Value::String(mk_s),
                    ) = (&mut *cand_val, st_val, mk_val)
                {
                    unmask_storage_value_field(cand_s, st_s, mk_s);
                    continue;
                }
                unmask_toml_value(category, st_val, mk_val, cand_val);
            }
        },
        (
            toml::Value::Array(cand_arr),
            toml::Value::Array(st_arr),
            toml::Value::Array(mk_arr),
        ) => unmask_toml_array(category, st_arr, mk_arr, cand_arr),
        (
            toml::Value::String(cand_s),
            toml::Value::String(st_s),
            toml::Value::String(mk_s),
        ) if is_masked_crc32_match(cand_s, st_s, mk_s) => {
            *cand_s = st_s.clone();
        },
        _ => {},
    }
}

fn unmask_crc32_secrets(
    category: &Category,
    stored_entry: Option<&toml::Value>,
    candidate: &mut toml::Value,
) {
    let Some(stored_val) = stored_entry else {
        return;
    };
    let masked_val = pingap_config::mask_category_toml_value(
        category.clone(),
        stored_val,
        &HashSet::new(),
    );
    unmask_toml_value(category, stored_val, &masked_val, candidate);
}

fn strip_json_object_nulls(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let filtered = map
                .into_iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k, strip_json_object_nulls(v)))
                .collect();
            serde_json::Value::Object(filtered)
        },
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items.into_iter().map(strip_json_object_nulls).collect(),
        ),
        other => other,
    }
}

fn prepare_typed_upsert<T>(
    category: &Category,
    stored_entry: Option<&toml::Value>,
    config: serde_json::Value,
) -> pingora::Result<toml::Value>
where
    T: DeserializeOwned + Serialize + Validate,
{
    let conf: T = serde_json::from_value(config)
        .map_err(|e| pingap_core::new_internal_error(400, e))?;
    let mut value = toml::Value::try_from(&conf)
        .map_err(|e| pingap_core::new_internal_error(400, e))?;
    unmask_crc32_secrets(category, stored_entry, &mut value);
    let unmasked: T = value
        .clone()
        .try_into()
        .map_err(|e| pingap_core::new_internal_error(400, e))?;
    if *category == Category::Storage
        || !pingap_config::entry_has_reference(&unmasked)
    {
        unmasked
            .validate()
            .map_err(|e| pingap_core::new_internal_error(400, e))?;
    }
    toml::Value::try_from(&unmasked)
        .map_err(|e| pingap_core::new_internal_error(400, e))
}

fn prepare_batch_upsert_value(
    category: &Category,
    stored_entry: Option<&toml::Value>,
    config: serde_json::Value,
) -> pingora::Result<toml::Value> {
    match category {
        Category::Upstream => {
            prepare_typed_upsert::<UpstreamConf>(category, stored_entry, config)
        },
        Category::Location => {
            prepare_typed_upsert::<LocationConf>(category, stored_entry, config)
        },
        Category::Server => {
            prepare_typed_upsert::<ServerConf>(category, stored_entry, config)
        },
        Category::Stream => {
            prepare_typed_upsert::<StreamConf>(category, stored_entry, config)
        },
        Category::Plugin => prepare_typed_upsert::<PluginConf>(
            category,
            stored_entry,
            strip_json_object_nulls(config),
        ),
        Category::Certificate => prepare_typed_upsert::<CertificateConf>(
            category,
            stored_entry,
            config,
        ),
        Category::Storage => {
            prepare_typed_upsert::<StorageConf>(category, stored_entry, config)
        },
        Category::Basic => {
            prepare_typed_upsert::<BasicConf>(category, stored_entry, config)
        },
    }
}

pub(super) fn query_param<'a>(
    query: Option<&'a str>,
    key: &str,
) -> Option<Cow<'a, str>> {
    query.unwrap_or_default().split('&').find_map(|pair| {
        if pair.is_empty() {
            return None;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        (k == key).then(|| decode(v).unwrap_or(Cow::Borrowed(v)))
    })
}

pub(super) fn is_dry_run_query(query: Option<&str>) -> bool {
    query_param(query, "dry_run").is_some_and(|val| {
        let trimmed = val.trim();
        trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
    })
}

fn parse_import_table(
    buf: &[u8],
    format_hint: Option<&str>,
    content_type: Option<&str>,
) -> std::result::Result<toml::Table, String> {
    let text = std::str::from_utf8(buf).map_err(|e| e.to_string())?;
    let hint = format_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .or_else(|| {
            let ct = content_type?.to_ascii_lowercase();
            if ct.contains("hcl") {
                Some("hcl".to_string())
            } else if ct.contains("kdl") {
                Some("kdl".to_string())
            } else if ct.contains("toml") {
                Some("toml".to_string())
            } else {
                None
            }
        });
    let toml_text = match hint.as_deref() {
        Some("toml") => Cow::Borrowed(text),
        Some("hcl") => Cow::Owned(
            pingap_config::hcl::convert_hcl_to_toml(text)
                .map_err(|e| e.to_string())?,
        ),
        Some("kdl") => Cow::Owned(
            pingap_config::kdl::convert_kdl_to_toml(text)
                .map_err(|e| e.to_string())?,
        ),
        Some(other) => {
            return Err(format!(
                "unsupported config format: {other} (expected toml, hcl, or kdl)"
            ));
        },
        None => match toml::from_str::<toml::Table>(text) {
            Ok(table) => return Ok(table),
            Err(toml_err) => {
                if let Ok(hcl_toml) =
                    pingap_config::hcl::convert_hcl_to_toml(text)
                {
                    Cow::Owned(hcl_toml)
                } else if let Ok(kdl_toml) =
                    pingap_config::kdl::convert_kdl_to_toml(text)
                {
                    Cow::Owned(kdl_toml)
                } else {
                    return Err(toml_err.to_string());
                }
            },
        },
    };
    toml::from_str::<toml::Table>(toml_text.as_ref()).map_err(|e| e.to_string())
}

fn overlay_toml_entry(
    config: &mut PingapTomlConfig,
    category: &Category,
    name: &str,
    value: toml::Value,
) {
    let name = name.to_string();
    match category {
        Category::Basic => config.basic = Some(value),
        Category::Server => {
            config.servers.get_or_insert_default().insert(name, value);
        },
        Category::Stream => {
            config.streams.get_or_insert_default().insert(name, value);
        },
        Category::Location => {
            config.locations.get_or_insert_default().insert(name, value);
        },
        Category::Upstream => {
            config.upstreams.get_or_insert_default().insert(name, value);
        },
        Category::Plugin => {
            config.plugins.get_or_insert_default().insert(name, value);
        },
        Category::Certificate => {
            config
                .certificates
                .get_or_insert_default()
                .insert(name, value);
        },
        Category::Storage => {
            config.storages.get_or_insert_default().insert(name, value);
        },
    }
}

fn stored_toml_is_empty(conf: &PingapTomlConfig) -> bool {
    conf.basic.is_none()
        && conf.servers.as_ref().is_none_or(toml::map::Map::is_empty)
        && conf.streams.as_ref().is_none_or(toml::map::Map::is_empty)
        && conf.upstreams.as_ref().is_none_or(toml::map::Map::is_empty)
        && conf.locations.as_ref().is_none_or(toml::map::Map::is_empty)
        && conf.plugins.as_ref().is_none_or(toml::map::Map::is_empty)
        && conf
            .certificates
            .as_ref()
            .is_none_or(toml::map::Map::is_empty)
        && conf.storages.as_ref().is_none_or(toml::map::Map::is_empty)
}

fn toml_to_running_config(
    toml_conf: &PingapTomlConfig,
) -> std::result::Result<PingapConfig, String> {
    match toml_conf.to_running_config(pingap_config::MissingReference::Refuse) {
        Ok(cfg) => Ok(cfg),
        Err(_) => toml_conf
            .to_running_config(pingap_config::MissingReference::Keep)
            .map_err(|e| e.to_string()),
    }
}

pub(super) fn config_error_response(err: &pingora::Error) -> HttpResponse {
    let status = match err.etype() {
        pingora::ErrorType::HTTPStatus(code) => StatusCode::from_u16(*code)
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let message = match &err.context {
        Some(context) => context.as_str().to_string(),
        None => err.to_string(),
    };
    HttpResponse::try_from_json_status(&ErrorResponse { message }, status)
        .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
}

/// The API route of an admin path (prefix already removed): `/api/basic`
/// gives `/basic`. `None` for everything else, which is a static file.
///
/// Both the authentication and the router go by this one answer. They used
/// to decide separately - the router also took `/configs/...` without the
/// `/api` prefix, authentication exempted any non-`/api` path ending in
/// `.js`, `.css` or `.png` - so `GET /configs/x.js` returned the whole
/// configuration to anyone.
fn api_route(path: &str) -> Option<&str> {
    let route = path.strip_prefix("/api")?;
    (route.is_empty() || route.starts_with('/')).then_some(route)
}

fn static_file(path: &str, gzip: bool) -> HttpResponse {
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

fn get_method_path(session: &Session) -> (Method, String) {
    let req_header = session.req_header();
    let method = req_header.method.clone();
    let path = req_header.uri.path();
    (method, path.to_string())
}

async fn handle_mcp_route(
    plugin: &AdminServe,
    session: &mut Session,
    identity: &Identity,
    ip: &str,
    method: &Method,
) -> pingora::Result<HttpResponse> {
    if !plugin.enable_mcp {
        return Ok(HttpResponse::not_found("MCP endpoint is not enabled"));
    }
    if *method != Method::POST {
        return Ok(HttpResponse {
            status: StatusCode::METHOD_NOT_ALLOWED,
            headers: Some(vec![(
                header::ALLOW,
                HeaderValue::from_static("POST"),
            )]),
            body: Bytes::from_static(b"Method Not Allowed"),
            ..Default::default()
        });
    }
    super::admin_mcp::handle_mcp_request(plugin, session, identity, ip).await
}

pub(super) async fn handle_request_admin(
    plugin: &AdminServe,
    session: &mut Session,
    ctx: &mut Ctx,
) -> pingora::Result<Option<HttpResponse>> {
    let header = session.req_header_mut();
    // Before the target is rewritten below, which leaves only the path.
    let authority = request_authority(header);
    let path = header.uri.path();
    // What is left always starts with `/`. Cutting `plugin.path` by length
    // took the leading `/` along when the admin is mounted at `/`, and let
    // `/pingapfoo` through for a prefix of `/pingap`.
    let prefix = plugin.path.trim_end_matches('/');
    let Some(rest) = path
        .strip_prefix(prefix)
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
    else {
        // Not under the prefix, so not the admin's to answer: on a server
        // shared with an application, `/pingapple` belongs to that.
        return Ok(None);
    };
    let mut new_path = rest.to_string();
    if !prefix.is_empty() && new_path.is_empty() {
        new_path = format!("{path}/");
        if let Some(query) = header.uri.query() {
            new_path = format!("{new_path}?{query}");
        }
        let resp = HttpResponse::redirect(&new_path)?;
        return Ok(Some(resp));
    }
    if let Some(query) = header.uri.query() {
        new_path = format!("{new_path}?{query}");
    }
    // ignore parse error
    if let Ok(uri) = new_path.parse::<http::Uri>() {
        header.set_uri(uri);
    }
    let (method, path) = get_method_path(session);
    // Everything outside `/api` is an embedded file of the UI: public, and
    // needed before the user can log in.
    let Some(route) = api_route(&path) else {
        let gzip = session
            .req_header()
            .headers
            .get(header::ACCEPT_ENCODING)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                pingap_plugin::accepts_encoding(value, "gzip")
            });
        return Ok(Some(static_file(&path, gzip)));
    };
    if method == Method::POST && route == "/logout" {
        let headers = super::admin_security::build_totp_logout_headers(
            &super::admin_security::admin_cookie_path(&plugin.path),
            ctx.conn.tls_version.is_some(),
        );
        return Ok(Some(HttpResponse {
            status: StatusCode::NO_CONTENT,
            headers: Some(headers),
            ..Default::default()
        }));
    }
    if !plugin.has_credentials()
        && let Some(reason) = refuse_without_credentials(
            session.req_header(),
            &authority,
            ctx.conn.server_addr.as_deref(),
        )
    {
        warn!(
            target: LOG_TARGET,
            path,
            host = authority,
            origin = pingap_core::get_req_header_value(
                session.req_header(),
                "origin"
            ),
            "{reason}"
        );
        return Ok(Some(HttpResponse {
            status: StatusCode::FORBIDDEN,
            body: Bytes::from_static(reason.as_bytes()),
            ..Default::default()
        }));
    }
    // Failed logins are counted by an address the client cannot choose:
    // the client ip behind trusted proxies, the peer's own without them.
    // The client ip alone is, without trusted proxies, whatever
    // `X-Forwarded-For` says, and a new address with every guess was never
    // locked out.
    //
    // The lock stands in front of the API only. Checked ahead of the
    // routing it also took the pages of the UI away, and on a server
    // shared with an application the paths that are not the admin's.
    let ip = pingap_core::ensure_verified_client_ip(session, ctx).to_string();
    let ip = ip.as_str();
    if !plugin.ip_fail_limit.validate(ip) {
        return Ok(Some(HttpResponse {
            status: StatusCode::FORBIDDEN,
            body: Bytes::from_static(b"Forbidden, too many failures"),
            ..Default::default()
        }));
    }
    let (identity, auth_method, account_secret) =
        match plugin.auth_validate_with_method(session.req_header()) {
            Ok(result) => result,
            Err(rejection) => {
                // A failed login is one that was tried. A request without
                // credentials - the page polling before the login, or after
                // its token ran out - is turned away and not counted: ten of
                // those locked the administrator out, and anyone who could
                // make their browser send ten requests could do it for them.
                if rejection.counts_as_a_failed_login() {
                    plugin.ip_fail_limit.inc(ip);
                }
                return Ok(Some(HttpResponse {
                    status: StatusCode::UNAUTHORIZED,
                    body: Bytes::from_static(rejection.message()),
                    ..Default::default()
                }));
            },
        };
    let totp_headers = match verify_totp_for_request(
        plugin,
        session.req_header(),
        &identity,
        auth_method,
        &account_secret,
        ctx.conn.tls_version.is_some(),
        ip,
    ) {
        Ok(headers) => headers,
        Err(resp) => return Ok(Some(resp)),
    };
    let path = route.to_string();
    // What changes something: the configuration, or the process. Each of
    // these leaves a line in the log that says who it was.
    let is_write = is_write_request(&method, &path);
    if is_write && identity.read_only {
        audit(&identity, ip, &method, &path, StatusCode::FORBIDDEN);
        let mut resp = HttpResponse {
            status: StatusCode::FORBIDDEN,
            body: Bytes::from_static(b"Forbidden, this account is read-only"),
            ..Default::default()
        };
        attach_totp_headers(&mut resp, totp_headers);
        return Ok(Some(resp));
    }
    if path == "/mcp" {
        let mut resp =
            handle_mcp_route(plugin, session, &identity, ip, &method).await?;
        attach_totp_headers(&mut resp, totp_headers);
        return Ok(Some(resp));
    }
    let params: Vec<String> = path
        .split('/')
        .map(|item| decode(item).unwrap_or_default().to_string())
        .collect();
    let mut category = "";
    if params.len() >= 3 {
        category = &params[2];
    }
    let resp = if path.starts_with("/configs") {
        match method {
            Method::POST => {
                if category == "import" {
                    plugin.import_config(session, false).await
                } else if category == "diff" {
                    plugin.import_config(session, true).await
                } else if category == "batch" && params.len() == 3 {
                    plugin.batch_config(session).await
                } else if category == "quick-site" {
                    plugin.create_quick_site(session).await
                } else if category == "apply-plugin-preset" {
                    plugin.apply_plugin_preset(session).await
                } else if category == "snapshots" {
                    plugin.create_snapshot(session).await
                } else if params.len() < 4 {
                    Err(pingap_core::new_internal_error(
                        400,
                        "Url is invalid(no name)",
                    ))
                } else {
                    plugin.update_config(session, category, &params[3]).await
                }
            },
            Method::DELETE => {
                if params.len() < 4 {
                    Err(pingap_core::new_internal_error(
                        400,
                        "Url is invalid(no name)",
                    ))
                } else {
                    match parse_request_entry_condition(session.req_header()) {
                        Ok(condition) => {
                            let dry_run = is_dry_run_query(
                                session.req_header().uri.query(),
                            );
                            plugin
                                .remove_config_with_condition(
                                    category,
                                    &params[3],
                                    dry_run,
                                    condition.as_ref(),
                                )
                                .await
                        },
                        Err(e) => Err(e),
                    }
                }
            },
            _ => {
                if params.len() >= 4
                    && (!params[3].is_empty()
                        || matches!(category, CATEGORY_BASIC | "pingap"))
                {
                    plugin
                        .get_config_entry(
                            category,
                            &params[3],
                            identity.read_only,
                        )
                        .await
                } else {
                    plugin.get_config(category, identity.read_only).await
                }
            },
        }
        .unwrap_or_else(|err| config_error_response(&err))
    } else if path.starts_with("/config-history") {
        // The name segment is optional in the url but not in the code below,
        // so reject a short url instead of indexing past the end of `params`.
        let Some(name) = params.get(3).cloned() else {
            return Err(pingap_core::new_internal_error(
                400,
                "Url is invalid(no name)",
            ));
        };
        let val = plugin
            .config_history_json(category, &name, identity.read_only)
            .await?;
        HttpResponse::try_from_json(&val)
            .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
    } else if path == "/basic" {
        let basic_info = plugin.basic_info_json(identity.read_only).await?;
        HttpResponse::try_from_json(&basic_info)
            .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
    } else if path == "/traffic" {
        let raw_window =
            query_param(session.req_header().uri.query(), "window");
        let Some(window) =
            pingap_performance::TrafficWindow::parse(raw_window.as_deref())
        else {
            return Ok(Some(HttpResponse::bad_request(
                "invalid window, expected 15m, 1h, 24h or 7d",
            )));
        };
        HttpResponse::try_from_json(&admin_traffic_snapshot(window))
            .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
    } else if path == "/traffic/clear" && method == Method::POST {
        clear_traffic_response()
    } else if path == "/restart" && method == Method::POST {
        if let Err(e) = restart_now().await {
            error!(target: LOG_TARGET, error = e.to_string(), "Restart fail");
            HttpResponse::bad_request(e.to_string())
        } else {
            HttpResponse::no_content()
        }
    } else if path == "/aes" {
        let buf = get_request_body(session).await?;
        let params: AesParams = serde_json::from_slice(buf.as_ref())
            .map_err(|e| pingap_core::new_internal_error(400, e))?;
        let value = if params.category == "encrypt" {
            pingap_util::aes_encrypt(&params.key, &params.data)
        } else {
            pingap_util::aes_decrypt(&params.key, &params.data)
        }
        .map_err(|e| pingap_core::new_internal_error(400, e))?;
        HttpResponse::try_from_json(&AesResp { value })
            .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
    } else if path == "/certificates" {
        HttpResponse::try_from_json(&certificates_json())
            .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
    } else if path == "/certificates/local-ca" && method == Method::GET {
        local_ca_cert_response(None).await
    } else if path == "/certificates/preflight" && method == Method::POST {
        super::admin_cert_preflight::handle_cert_preflight_request(
            session,
            &plugin.manager,
        )
        .await?
    } else if path == "/docker/containers" && method == Method::GET {
        docker_containers_response(&plugin.manager, identity.read_only).await
    } else if path == "/upstreams/status" && method == Method::GET {
        HttpResponse::try_from_json(&upstreams_status_json())
            .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
    } else if path == "/cache/status" && method == Method::GET {
        HttpResponse::try_from_json(&super::admin_cache::cache_status_json(
            &plugin.manager,
        ))
        .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
    } else if path == "/cache/lookup" && method == Method::POST {
        lookup_cache_response(&plugin.manager, session, identity.read_only)
            .await
            .unwrap_or_else(|err| config_error_response(&err))
    } else if path == "/cache/purge" && method == Method::POST {
        purge_cache_response(&plugin.manager, session)
            .await
            .unwrap_or_else(|err| config_error_response(&err))
    } else if path == "/debug/route-match" && method == Method::POST {
        plugin
            .simulate_route_match(session)
            .await
            .unwrap_or_else(|err| config_error_response(&err))
    } else if path == "/debug/events" && method == Method::GET {
        recent_events_response(session)
            .unwrap_or_else(|err| config_error_response(&err))
    } else if path == "/debug/requests" && method == Method::GET {
        super::admin_live::handle_get_requests(
            session.req_header().uri.query(),
            identity.read_only,
        )
    } else if path == "/debug/requests/stream" && method == Method::GET {
        super::admin_live::handle_requests_stream(
            session,
            ctx,
            identity.read_only,
            &totp_headers,
        )
        .await?
    } else if path == "/bans" && method == Method::GET {
        super::admin_live::handle_get_bans()
    } else if path == "/bans" && method == Method::POST {
        super::admin_live::handle_post_ban(session).await?
    } else if path.starts_with("/bans/") && method == Method::DELETE {
        super::admin_live::handle_delete_ban(
            path.strip_prefix("/bans/").unwrap_or_default(),
        )
    } else if path == "/notifications/test" && method == Method::POST {
        test_webhook_response(plugin, session).await
    } else if path == "/portal" && method == Method::GET {
        portal_response(&plugin.manager, session).await
    } else if path == "/backup" && matches!(method, Method::GET | Method::POST)
    {
        super::admin_backup::handle_backup_request(session, &plugin.manager)
            .await?
    } else if path == "/backup/auto" && method == Method::GET {
        super::admin_backup::handle_auto_backup_status_request(&plugin.manager)
            .await
    } else if path == "/backup/auto/run" && method == Method::POST {
        super::admin_backup::handle_auto_backup_run_request(&plugin.manager)
            .await
    } else if path == "/backup/auto/download" && method == Method::GET {
        super::admin_backup::handle_auto_backup_download_request(
            session,
            &plugin.manager,
            identity.read_only,
        )
        .await
    } else if path == "/backup/auto/restore" && method == Method::POST {
        super::admin_backup::handle_auto_backup_restore_request(
            session,
            plugin,
            identity.read_only,
        )
        .await?
    } else if path == "/restore" && method == Method::POST {
        super::admin_backup::handle_restore_request(session, plugin).await?
    } else if path == "/convert-config" && method == Method::POST {
        convert_config_response(session)
            .await
            .unwrap_or_else(|err| config_error_response(&err))
    } else {
        HttpResponse::not_found("Not Found")
    };
    let mut resp = resp;
    attach_totp_headers(&mut resp, totp_headers);
    if is_write {
        let log_status = if resp.status.as_u16() >= 900 {
            ctx.state.status.unwrap_or(StatusCode::OK)
        } else {
            resp.status
        };
        audit(&identity, ip, &method, &path, log_status);
    }
    Ok(Some(resp))
}

fn attach_totp_headers(
    resp: &mut HttpResponse,
    totp_headers: Vec<(HeaderName, HeaderValue)>,
) {
    if !totp_headers.is_empty() && resp.status.as_u16() < 900 {
        resp.headers.get_or_insert_default().extend(totp_headers);
    }
}

fn verify_totp_for_request(
    plugin: &AdminServe,
    req_header: &RequestHeader,
    identity: &Identity,
    auth_method: AuthMethod,
    account_secret: &str,
    is_tls: bool,
    ip: &str,
) -> std::result::Result<Vec<(HeaderName, HeaderValue)>, HttpResponse> {
    if auth_method != AuthMethod::Account {
        return Ok(Vec::new());
    }
    let Some(secret) = plugin.totp_secret.as_deref() else {
        return Ok(Vec::new());
    };
    let now = pingap_core::now_sec();
    let interactive = pingap_core::get_req_header_value(
        req_header,
        "x-pingap-totp-interactive",
    )
    .is_some_and(|val| {
        let trimmed = val.trim();
        trimmed.eq_ignore_ascii_case("true") || trimmed == "1"
    });
    let account_bytes = account_secret.as_bytes();
    let has_valid_session = !interactive
        && (pingap_core::get_req_header_value(
            req_header,
            "x-pingap-totp-session",
        )
        .is_some_and(|tok| {
            super::admin_security::verify_totp_session(
                secret,
                tok,
                &identity.name,
                account_bytes,
                now,
            )
        }) || super::admin_security::extract_totp_cookie(req_header)
            .is_some_and(|tok| {
                super::admin_security::verify_totp_session(
                    secret,
                    &tok,
                    &identity.name,
                    account_bytes,
                    now,
                )
            }));
    if has_valid_session {
        return Ok(Vec::new());
    }
    let code = pingap_core::get_req_header_value(req_header, "x-pingap-totp")
        .map(str::trim)
        .filter(|val| !val.is_empty());
    let Some(code) = code else {
        return Err(super::admin_security::totp_required_response(false));
    };
    if !super::admin_security::verify_and_consume_totp_code(
        secret,
        &identity.name,
        code,
        now,
    ) {
        plugin.ip_fail_limit.inc(ip);
        return Err(super::admin_security::totp_required_response(true));
    }
    let token = super::admin_security::issue_totp_session(
        secret,
        &identity.name,
        account_bytes,
        plugin.max_age.as_secs(),
        now,
    );
    let cookie_path = super::admin_security::admin_cookie_path(&plugin.path);
    Ok(super::admin_security::build_totp_session_headers(
        &token,
        &cookie_path,
        is_tls,
    ))
}

#[derive(Deserialize, Default)]
struct TestWebhookRequest {
    webhook: Option<String>,
    webhook_type: Option<String>,
    webhook_headers: Option<Vec<String>>,
    webhook_secret: Option<String>,
    webhook_template: Option<String>,
}

fn webhook_test_error_status(err: &str) -> StatusCode {
    let lower = err.to_ascii_lowercase();
    if lower.contains("empty")
        || lower.contains("invalid")
        || lower.contains("header")
        || lower.contains("template")
        || lower.contains("secret")
        || lower.contains("missing chat_id")
    {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::BAD_GATEWAY
    }
}

fn normalize_optional_str(raw: String) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn normalize_optional_vec(values: Vec<String>) -> Option<Vec<String>> {
    let cleaned: Vec<String> = values
        .into_iter()
        .map(|val| val.trim().to_string())
        .filter(|val| !val.is_empty())
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

fn set_toml_opt_str(
    table: &mut toml::map::Map<String, toml::Value>,
    key: &str,
    val: Option<String>,
) {
    if let Some(raw) = val {
        if let Some(clean) = normalize_optional_str(raw) {
            table.insert(key.to_string(), toml::Value::String(clean));
        } else {
            table.remove(key);
        }
    }
}

fn apply_webhook_test_overrides(
    toml_cfg: &mut PingapTomlConfig,
    req: TestWebhookRequest,
) {
    let basic_val = toml_cfg
        .basic
        .get_or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    let Some(table) = basic_val.as_table_mut() else {
        return;
    };
    set_toml_opt_str(table, "webhook", req.webhook);
    set_toml_opt_str(table, "webhook_type", req.webhook_type);
    if let Some(values) = req.webhook_headers {
        if let Some(cleaned) = normalize_optional_vec(values) {
            table.insert(
                "webhook_headers".to_string(),
                toml::Value::Array(
                    cleaned.into_iter().map(toml::Value::String).collect(),
                ),
            );
        } else {
            table.remove("webhook_headers");
        }
    }
    set_toml_opt_str(table, "webhook_secret", req.webhook_secret);
    set_toml_opt_str(table, "webhook_template", req.webhook_template);
}

fn validate_telegram_test_url(
    parsed: &url::Url,
) -> std::result::Result<(), String> {
    let mut has_chat_id = false;
    for (key, value) in parsed.query_pairs() {
        let trimmed = value.trim();
        if key == "chat_id" && !trimmed.is_empty() {
            has_chat_id = true;
        } else if key == "message_thread_id" && !trimmed.is_empty() {
            trimmed.parse::<i64>().map_err(|_| {
                "invalid telegram message_thread_id".to_string()
            })?;
        }
    }
    if !has_chat_id {
        return Err("invalid telegram webhook url: missing chat_id".to_string());
    }
    Ok(())
}

fn validate_webhook_test_target(
    basic: &BasicConf,
) -> std::result::Result<(), String> {
    let raw_url = basic.webhook.as_deref().map(str::trim).unwrap_or("");
    if raw_url.is_empty() {
        return Err("webhook url is empty".to_string());
    }
    let parsed = url::Url::parse(raw_url)
        .map_err(|_| "invalid webhook url".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none_or(str::is_empty)
    {
        return Err(
            "invalid webhook url: expected http or https host".to_string()
        );
    }
    let kind = basic
        .webhook_type
        .as_deref()
        .map(str::trim)
        .unwrap_or_default();
    if kind.eq_ignore_ascii_case("telegram") {
        validate_telegram_test_url(&parsed)?;
    } else if pingap_core::is_ntfy_notification(kind) {
        let _ = pingap_core::parse_ntfy_url(raw_url)?;
    }
    Ok(())
}

fn prepare_webhook_test_basic(
    mut toml_cfg: PingapTomlConfig,
    req: TestWebhookRequest,
) -> std::result::Result<BasicConf, String> {
    apply_webhook_test_overrides(&mut toml_cfg, req);
    let basic_only = PingapTomlConfig {
        basic: toml_cfg.basic,
        ..Default::default()
    };
    let running = basic_only
        .to_running_config(pingap_config::MissingReference::Refuse)
        .map_err(|e| format!("invalid webhook configuration reference: {e}"))?;
    validate_webhook_test_target(&running.basic)?;
    let _ = crate::webhook::build_test_sender(&running.basic)?;
    Ok(running.basic)
}

async fn test_webhook_response(
    plugin: &AdminServe,
    session: &mut Session,
) -> HttpResponse {
    let body = match get_request_body(session).await {
        Ok(buf) => buf,
        Err(err) => return config_error_response(&err),
    };
    let req: TestWebhookRequest = if body.is_empty() {
        TestWebhookRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return HttpResponse::try_from_json_status(
                    &ErrorResponse {
                        message: err.to_string(),
                    },
                    StatusCode::BAD_REQUEST,
                )
                .unwrap_or_else(|_| {
                    HttpResponse::unknown_error("Json serde fail")
                });
            },
        }
    };
    let toml_cfg = plugin.manager.load_all().await.unwrap_or_default();
    let basic = match tokio::task::spawn_blocking(move || {
        prepare_webhook_test_basic(toml_cfg, req)
    })
    .await
    {
        Ok(Ok(basic)) => basic,
        Ok(Err(message)) => {
            return HttpResponse::try_from_json_status(
                &ErrorResponse { message },
                StatusCode::BAD_REQUEST,
            )
            .unwrap_or_else(|_| {
                HttpResponse::unknown_error("Json serde fail")
            });
        },
        Err(err) => {
            return HttpResponse::unknown_error(err.to_string());
        },
    };
    match crate::webhook::send_test_webhook(Some(&basic)).await {
        Ok(()) => HttpResponse::try_from_json(&json!({ "ok": true }))
            .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail")),
        Err(err) => HttpResponse::try_from_json_status(
            &ErrorResponse {
                message: err.clone(),
            },
            webhook_test_error_status(&err),
        )
        .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail")),
    }
}

async fn local_ca_cert_response(
    ca_dir: Option<std::path::PathBuf>,
) -> HttpResponse {
    let res = tokio::task::spawn_blocking(move || {
        let dir =
            ca_dir.unwrap_or_else(pingap_certificate::default_local_ca_dir);
        let (pem, _key_pem) = pingap_certificate::ensure_local_ca(&dir)?;
        let instructions = pingap_certificate::local_ca_trust_instructions(
            &dir.join("rootCA.pem"),
        );
        Ok::<_, pingap_certificate::Error>((pem, instructions))
    })
    .await;
    match res {
        Ok(Ok((pem, instructions))) => HttpResponse::try_from_json(&json!({
            "pem": pem,
            "instructions": instructions,
        }))
        .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail")),
        Ok(Err(err)) => HttpResponse::unknown_error(err.to_string()),
        Err(err) => HttpResponse::unknown_error(err.to_string()),
    }
}

async fn portal_response(
    manager: &ConfigManager,
    session: &Session,
) -> HttpResponse {
    let include_all =
        query_param(session.req_header().uri.query(), "include_all")
            .is_some_and(|val| {
                let trimmed = val.trim();
                trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
            });
    match super::status_page::build_portal_sites_for_manager(
        manager,
        include_all,
    )
    .await
    {
        Ok(sites) => HttpResponse::try_from_json(&json!({ "sites": sites }))
            .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail")),
        Err(message) => HttpResponse::try_from_json_status(
            &ErrorResponse { message },
            StatusCode::INTERNAL_SERVER_ERROR,
        )
        .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail")),
    }
}

#[derive(Serialize)]
struct BackendStatusDetail {
    addr: String,
    healthy: bool,
    circuit_state: &'static str,
    failure_rate_percent: f64,
    rps: f64,
    total_requests: u64,
}

#[derive(Serialize)]
struct UpstreamStatusEntry {
    name: String,
    healthy: u32,
    total: u32,
    processing: i32,
    connected: Option<i32>,
    backends: Vec<BackendStatusDetail>,
}

#[derive(Serialize)]
struct UpstreamsStatusResponse {
    control_panel: bool,
    upstreams: Vec<UpstreamStatusEntry>,
}

pub(super) fn admin_traffic_snapshot(
    window: pingap_performance::TrafficWindow,
) -> pingap_performance::TrafficSnapshot {
    let mut snap = pingap_performance::traffic_snapshot_for(window);
    snap.control_panel = crate::validate::is_control_panel();
    let (persistence_enabled, persisted_path) =
        crate::process::traffic_persistence_meta();
    snap.persistence_enabled = persistence_enabled;
    snap.persisted_path = persisted_path;
    snap
}

fn clear_traffic_response() -> HttpResponse {
    match crate::process::clear_traffic_all() {
        Ok(()) => HttpResponse::try_from_json(&json!({
            "cleared": true,
            "memory_bytes": pingap_performance::traffic_memory_bytes(),
        }))
        .unwrap_or(HttpResponse::unknown_error("Json serde fail")),
        Err(err) => HttpResponse::unknown_error(err),
    }
}

fn circuit_state_name(code: u8) -> &'static str {
    match code {
        1 => "open",
        2 => "half_open",
        _ => "closed",
    }
}

fn build_upstream_status(
    name: String,
    upstream: &pingap_upstream::Upstream,
) -> UpstreamStatusEntry {
    let stats = upstream.stats();
    let mut healthy = 0u32;
    let mut total = 0u32;
    let mut seen = HashSet::new();
    let mut backends = Vec::new();

    if let Some(pool) = upstream.get_backends() {
        for backend in pool.get_backend().iter() {
            let addr = backend.addr.to_string();
            seen.insert(addr.clone());
            let is_healthy = pool.ready(backend);
            total += 1;
            if is_healthy {
                healthy += 1;
            }
            let state_code =
                stats.circuit_states.get(&addr).copied().unwrap_or(0);
            let window =
                stats.backend_stats.get(&addr).copied().unwrap_or_default();
            backends.push(BackendStatusDetail {
                addr,
                healthy: is_healthy,
                circuit_state: circuit_state_name(state_code),
                failure_rate_percent: window.failure_rate_percent,
                rps: window.rps,
                total_requests: window.total_requests,
            });
        }
    }

    let mut extra_addrs: Vec<String> = stats
        .circuit_states
        .keys()
        .chain(stats.backend_stats.keys())
        .filter(|addr| !seen.contains(addr.as_str()))
        .cloned()
        .collect();
    extra_addrs.sort();
    extra_addrs.dedup();
    for addr in extra_addrs {
        let state_code = stats.circuit_states.get(&addr).copied().unwrap_or(0);
        let window =
            stats.backend_stats.get(&addr).copied().unwrap_or_default();
        backends.push(BackendStatusDetail {
            addr,
            healthy: false,
            circuit_state: circuit_state_name(state_code),
            failure_rate_percent: window.failure_rate_percent,
            rps: window.rps,
            total_requests: window.total_requests,
        });
    }

    UpstreamStatusEntry {
        name,
        healthy,
        total,
        processing: stats.processing,
        connected: stats.connected,
        backends,
    }
}

pub(super) fn upstreams_status_json() -> serde_json::Value {
    let mut list = get_upstream_provider().list();
    list.sort_by(|(a, _), (b, _)| a.cmp(b));
    let upstreams = list
        .into_iter()
        .map(|(name, upstream)| build_upstream_status(name, &upstream))
        .collect();
    serde_json::to_value(&UpstreamsStatusResponse {
        control_panel: crate::validate::is_control_panel(),
        upstreams,
    })
    .unwrap_or_else(|_| json!({ "control_panel": false, "upstreams": [] }))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct AdminDockerContainer {
    id: String,
    name: String,
    image: String,
    state: String,
    status: String,
    ports: Vec<pingap_discovery::LocalDockerPort>,
    network_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    labels: Option<std::collections::BTreeMap<String, String>>,
    suggested_upstream: Option<String>,
    matched_upstreams: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct DockerContainersResponse {
    available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    containers: Vec<AdminDockerContainer>,
}

fn format_docker_endpoint(host: &str, port: u16) -> String {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return std::net::SocketAddr::new(ip, port).to_string();
    }
    format!("{host}:{port}")
}

fn container_candidate_endpoints(
    container: &pingap_discovery::LocalDockerContainer,
) -> std::collections::HashSet<String> {
    let mut endpoints = std::collections::HashSet::new();
    if let Some(suggested) = &container.suggested_upstream {
        endpoints.insert(suggested.clone());
    }
    for port in &container.ports {
        if let Some(public_port) = port.public_port.filter(|p| *p > 0) {
            endpoints.insert(format!("127.0.0.1:{public_port}"));
            if let Some(ip) = port.ip.as_deref().map(str::trim).filter(|ip| {
                !ip.is_empty() && !matches!(*ip, "0.0.0.0" | "::" | "[::]")
            }) {
                endpoints.insert(format_docker_endpoint(ip, public_port));
            }
        }
        if port.private_port > 0 {
            for net_ip in &container.network_ips {
                endpoints
                    .insert(format_docker_endpoint(net_ip, port.private_port));
            }
        }
    }
    endpoints
}

fn strip_upstream_addr_weight(raw: &str) -> Option<&str> {
    raw.split_whitespace()
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn find_matched_upstreams(
    container: &pingap_discovery::LocalDockerContainer,
    config: &PingapConfig,
) -> Vec<String> {
    let candidates = container_candidate_endpoints(container);
    if candidates.is_empty() {
        return vec![];
    }
    let mut matched: Vec<String> = config
        .upstreams
        .iter()
        .filter(|(_, upstream)| {
            upstream.addrs.iter().any(|addr| {
                strip_upstream_addr_weight(addr)
                    .is_some_and(|endpoint| candidates.contains(endpoint))
            })
        })
        .map(|(name, _)| name.clone())
        .collect();
    matched.sort();
    matched
}

async fn query_docker_containers_for_config(
    socket_override: Option<&str>,
    config: &PingapConfig,
    read_only: bool,
) -> DockerContainersResponse {
    match pingap_discovery::list_local_docker_containers(socket_override).await
    {
        Ok(list) => {
            let containers = list
                .into_iter()
                .map(|container| {
                    let matched_upstreams =
                        find_matched_upstreams(&container, config);
                    AdminDockerContainer {
                        id: container.id,
                        name: container.name,
                        image: container.image,
                        state: container.state,
                        status: container.status,
                        ports: container.ports,
                        network_ips: container.network_ips,
                        labels: (!read_only).then_some(container.labels),
                        suggested_upstream: container.suggested_upstream,
                        matched_upstreams,
                    }
                })
                .collect();
            DockerContainersResponse {
                available: true,
                error: None,
                containers,
            }
        },
        Err(err) => DockerContainersResponse {
            available: false,
            error: Some(err.to_string()),
            containers: vec![],
        },
    }
}

async fn docker_containers_response(
    manager: &ConfigManager,
    read_only: bool,
) -> HttpResponse {
    let stored_config = match manager.load_all().await {
        Ok(doc) if !doc.upstreams.as_ref().is_none_or(|map| map.is_empty()) => {
            tokio::task::spawn_blocking(move || {
                doc.to_running_config(pingap_config::MissingReference::Keep)
            })
            .await
            .ok()
            .and_then(|res| res.ok())
        },
        _ => None,
    };
    let current = manager.get_current_config();
    let config_ref = stored_config.as_ref().unwrap_or(current.as_ref());
    let payload =
        query_docker_containers_for_config(None, config_ref, read_only).await;
    HttpResponse::try_from_json(&payload)
        .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
}

async fn lookup_cache_response(
    manager: &ConfigManager,
    session: &mut Session,
    read_only: bool,
) -> pingora::Result<HttpResponse> {
    let buf = get_request_body(session).await?;
    let req: super::admin_cache::CacheLookupRequest =
        if buf.iter().all(u8::is_ascii_whitespace) {
            super::admin_cache::CacheLookupRequest::default()
        } else {
            serde_json::from_slice(&buf)
                .map_err(|e| pingap_core::new_internal_error(400, e))?
        };
    let val = super::admin_cache::execute_cache_lookup(manager, req, read_only)
        .await
        .map_err(|e| pingap_core::new_internal_error(400, e))?;
    HttpResponse::try_from_json(&val)
}

async fn purge_cache_response(
    manager: &ConfigManager,
    session: &mut Session,
) -> pingora::Result<HttpResponse> {
    let buf = get_request_body(session).await?;
    let req: super::admin_cache::CachePurgeRequest =
        if buf.iter().all(u8::is_ascii_whitespace) {
            super::admin_cache::CachePurgeRequest::default()
        } else {
            serde_json::from_slice(&buf)
                .map_err(|e| pingap_core::new_internal_error(400, e))?
        };
    let val = super::admin_cache::execute_cache_purge(manager, req)
        .await
        .map_err(|e| pingap_core::new_internal_error(400, e))?;
    HttpResponse::try_from_json(&val)
}

#[derive(Deserialize, Default)]
struct RouteMatchRequest {
    server: Option<String>,
    method: Option<String>,
    host: Option<String>,
    path: String,
    query: Option<String>,
    #[serde(alias = "cookies")]
    cookie: Option<String>,
    headers: Option<HashMap<String, String>>,
}

#[derive(Serialize)]
struct MatchedRouteDetail {
    name: String,
    weight: u16,
    upstream: String,
    fallback_upstream: String,
    plugins: Vec<String>,
    rewritten_uri: Option<String>,
}

#[derive(Serialize)]
struct RouteCandidateResult {
    name: String,
    weight: u16,
    matched: bool,
    host_path_matched: bool,
    conditions_matched: bool,
    reason: &'static str,
    upstream: String,
    plugins: Vec<String>,
}

#[derive(Serialize)]
struct RouteMatchResponse {
    server: String,
    normalized_path: String,
    matched: Option<MatchedRouteDetail>,
    candidates: Vec<RouteCandidateResult>,
}

#[derive(Deserialize)]
struct ConvertConfigRequest {
    format: String,
    content: String,
}

#[derive(Serialize)]
struct ConvertConfigResponse {
    toml: String,
    warnings: Vec<String>,
}

fn resolve_simulation_server(
    config: &PingapConfig,
    requested: Option<&str>,
) -> std::result::Result<String, pingora::BError> {
    if let Some(name) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        if config.servers.contains_key(name) {
            return Ok(name.to_string());
        }
        return Err(pingap_core::new_internal_error(
            400,
            format!("Server \"{name}\" not found"),
        ));
    }
    let mut names: Vec<&String> = config.servers.keys().collect();
    names.sort();
    names.first().map(|s| (*s).clone()).ok_or_else(|| {
        pingap_core::new_internal_error(400, "No server configured")
    })
}

fn build_fallback_route(
    server_name: &str,
    config: &PingapConfig,
) -> Option<ServerLocationRoute> {
    let server = config.servers.get(server_name)?;
    let raw_items = server.locations.as_deref().unwrap_or_default();
    let items = crate::server_locations::order_location_names(
        raw_items,
        &config.locations,
    );
    Some(ServerLocationRoute::build(items, |loc_name| {
        let conf = config.locations.get(loc_name)?;
        Location::new(loc_name, conf).ok().map(Arc::new)
    }))
}

fn build_synthetic_request(
    req: &RouteMatchRequest,
) -> std::result::Result<(RequestHeader, String), pingora::BError> {
    let method = req
        .method
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .unwrap_or("GET")
        .to_ascii_uppercase();
    let raw_path = req.path.trim();
    let path_with_slash = if raw_path.is_empty() {
        "/".to_string()
    } else if raw_path.starts_with('/') {
        raw_path.to_string()
    } else {
        format!("/{raw_path}")
    };
    let normalized = normalize_path(&path_with_slash).into_owned();
    let query = req
        .query
        .as_deref()
        .map(str::trim)
        .map(|q| q.trim_start_matches('?'))
        .filter(|q| !q.is_empty());
    let uri = match query {
        Some(q) => format!("{path_with_slash}?{q}"),
        None => path_with_slash,
    };
    let mut header =
        RequestHeader::build(method.as_bytes(), uri.as_bytes(), None)
            .map_err(|e| pingap_core::new_internal_error(400, e))?;
    if let Some(host) =
        req.host.as_deref().map(str::trim).filter(|h| !h.is_empty())
    {
        let _ = header.insert_header(header::HOST, host);
    }
    if let Some(cookie) = req
        .cookie
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
    {
        let _ = header.insert_header(header::COOKIE, cookie);
    }
    if let Some(extra) = &req.headers {
        for (k, v) in extra {
            if let Ok(name) =
                http::header::HeaderName::from_bytes(k.trim().as_bytes())
            {
                let _ = header.insert_header(name, v.trim());
            }
        }
    }
    Ok((header, normalized))
}

struct RouteProbe<'a> {
    host: &'a str,
    normalized_path: &'a str,
    req_header: &'a RequestHeader,
}

fn evaluate_candidate(
    name: &str,
    location: Option<&Arc<Location>>,
    weight: u16,
    indexed: bool,
    probe: &RouteProbe<'_>,
    already_matched: bool,
) -> (RouteCandidateResult, Option<MatchedRouteDetail>) {
    let Some(loc) = location else {
        return (
            RouteCandidateResult {
                name: name.to_string(),
                weight,
                matched: false,
                host_path_matched: false,
                conditions_matched: false,
                reason: "location_not_loaded",
                upstream: String::new(),
                plugins: Vec::new(),
            },
            None,
        );
    };
    let plugins: Vec<String> = loc
        .plugins
        .as_ref()
        .map(|list| list.iter().map(|s| s.to_string()).collect())
        .unwrap_or_default();
    let (host_path_matched, captures) =
        loc.match_host_path(probe.host, probe.normalized_path);
    let conditions_matched = if host_path_matched {
        loc.match_conditions(probe.req_header)
    } else {
        false
    };
    let would_match = indexed && host_path_matched && conditions_matched;
    let is_winner = would_match && !already_matched;
    let reason = if is_winner {
        "matched"
    } else if would_match {
        "shadowed_by_higher_priority"
    } else if !indexed {
        "host_not_indexed"
    } else if !host_path_matched {
        "host_or_path_mismatch"
    } else {
        "conditions_mismatch"
    };

    let matched_detail = if is_winner {
        let mut cloned = probe.req_header.clone();
        let mut vars: Option<AHashMap<String, String>> = captures;
        let rewritten_uri = match loc.rewrite(&mut cloned, &mut vars) {
            Ok(true) => Some(cloned.uri.to_string()),
            _ => None,
        };
        Some(MatchedRouteDetail {
            name: loc.name().to_string(),
            weight,
            upstream: loc.upstream().to_string(),
            fallback_upstream: loc.fallback_upstream().to_string(),
            plugins: plugins.clone(),
            rewritten_uri,
        })
    } else {
        None
    };

    (
        RouteCandidateResult {
            name: name.to_string(),
            weight,
            matched: is_winner,
            host_path_matched,
            conditions_matched,
            reason,
            upstream: loc.upstream().to_string(),
            plugins,
        },
        matched_detail,
    )
}

impl AdminServe {
    async fn active_config_for_debug(
        &self,
    ) -> std::result::Result<PingapConfig, pingora::BError> {
        let current = self.manager.get_current_config();
        if !current.servers.is_empty() {
            return Ok(current.as_ref().clone());
        }
        self.load_config(true).await
    }

    pub(super) async fn simulate_route_match_from_bytes(
        &self,
        buf: &[u8],
    ) -> std::result::Result<HttpResponse, pingora::BError> {
        let params: RouteMatchRequest = serde_json::from_slice(buf)
            .map_err(|e| pingap_core::new_internal_error(400, e))?;
        let config = self.active_config_for_debug().await?;
        let server =
            resolve_simulation_server(&config, params.server.as_deref())?;
        let (req_header, normalized_path) = build_synthetic_request(&params)?;
        let host = get_host(&req_header).unwrap_or_default().to_string();

        let route = new_server_locations_provider()
            .get(&server)
            .or_else(|| build_fallback_route(&server, &config).map(Arc::new));
        let location_provider = new_location_provider();
        let mut matched = None;
        let mut candidates = Vec::new();
        if let Some(route) = route {
            let indexed: HashSet<usize> = route
                .host_index
                .candidate_indices(&host)
                .into_iter()
                .collect();
            for (idx, name) in route.ordered.iter().enumerate() {
                let looked_up;
                let location = match route.location(idx) {
                    Some(loc) => Some(loc),
                    None => {
                        looked_up = location_provider.get(name);
                        looked_up.as_ref()
                    },
                };
                let weight = config
                    .locations
                    .get(name.as_str())
                    .map(LocationConf::get_weight)
                    .unwrap_or_default();
                let probe = RouteProbe {
                    host: &host,
                    normalized_path: &normalized_path,
                    req_header: &req_header,
                };
                let (candidate, detail) = evaluate_candidate(
                    name,
                    location,
                    weight,
                    indexed.contains(&idx),
                    &probe,
                    matched.is_some(),
                );
                if matched.is_none() {
                    matched = detail;
                }
                candidates.push(candidate);
            }
        }

        Ok(HttpResponse::try_from_json(&RouteMatchResponse {
            server,
            normalized_path,
            matched,
            candidates,
        })
        .unwrap_or(HttpResponse::unknown_error("Json serde fail")))
    }

    async fn simulate_route_match(
        &self,
        session: &mut Session,
    ) -> std::result::Result<HttpResponse, pingora::BError> {
        let buf = get_request_body(session).await?;
        self.simulate_route_match_from_bytes(&buf).await
    }
}

pub(super) fn certificates_json() -> serde_json::Value {
    let certificates = new_certificate_provider().list();
    serde_json::to_value(certificate_infos(&certificates))
        .unwrap_or_else(|_| json!({}))
}

fn parse_event_kind(
    raw: &str,
) -> std::result::Result<Option<RecentEventKind>, pingora::BError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "all" => Ok(None),
        "5xx" => Ok(Some(RecentEventKind::Status5xx)),
        "slow" => Ok(Some(RecentEventKind::Slow)),
        "stream_error" => Ok(Some(RecentEventKind::StreamError)),
        "dry_run" => Ok(Some(RecentEventKind::DryRun)),
        "reload_fail" => Ok(Some(RecentEventKind::ReloadFail)),
        _ => Err(pingap_core::new_internal_error(
            400,
            format!("Invalid event kind: {raw}"),
        )),
    }
}

fn parse_events_query(
    query: Option<&str>,
) -> std::result::Result<(Option<RecentEventKind>, usize), pingora::BError> {
    let mut kind = None;
    let mut limit = 100usize;
    for pair in query.unwrap_or_default().split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let val = decode(v).unwrap_or_default();
        if k == "kind" {
            kind = parse_event_kind(val.as_ref())?;
        } else if k == "limit" && !val.is_empty() {
            let parsed = val.parse::<usize>().map_err(|_| {
                pingap_core::new_internal_error(400, "Invalid limit")
            })?;
            limit = parsed.clamp(1, pingap_core::MAX_RECENT_EVENTS);
        }
    }
    Ok((kind, limit))
}

fn recent_events_json(
    kind: Option<RecentEventKind>,
    limit: usize,
) -> HttpResponse {
    let events =
        recent_events(kind, limit.clamp(1, pingap_core::MAX_RECENT_EVENTS));
    HttpResponse::try_from_json(&json!({ "events": events }))
        .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
}

pub(super) fn recent_events_from_params(
    kind: Option<&str>,
    limit: Option<usize>,
) -> std::result::Result<HttpResponse, pingora::BError> {
    let parsed_kind = match kind {
        Some(raw) => parse_event_kind(raw)?,
        None => None,
    };
    Ok(recent_events_json(parsed_kind, limit.unwrap_or(100)))
}

fn recent_events_response(
    session: &Session,
) -> std::result::Result<HttpResponse, pingora::BError> {
    let (kind, limit) = parse_events_query(session.req_header().uri.query())?;
    Ok(recent_events_json(kind, limit))
}

pub(super) fn convert_config_from_bytes(
    buf: &[u8],
) -> std::result::Result<HttpResponse, pingora::BError> {
    let params: ConvertConfigRequest = serde_json::from_slice(buf)
        .map_err(|e| pingap_core::new_internal_error(400, e))?;
    let format = params.format.trim().to_ascii_lowercase();
    let converted = match format.as_str() {
        "nginx" => {
            pingap_config::import::convert_nginx_to_toml(&params.content)
        },
        "caddy" | "caddyfile" => {
            pingap_config::import::convert_caddy_to_toml(&params.content)
        },
        _ => {
            return Err(pingap_core::new_internal_error(
                400,
                format!("Unsupported import format: {}", params.format),
            ));
        },
    }
    .map_err(|e| pingap_core::new_internal_error(400, e))?;

    Ok(HttpResponse::try_from_json(&ConvertConfigResponse {
        toml: converted.toml,
        warnings: converted.warnings,
    })
    .unwrap_or(HttpResponse::unknown_error("Json serde fail")))
}

async fn convert_config_response(
    session: &mut Session,
) -> std::result::Result<HttpResponse, pingora::BError> {
    let buf = get_request_body(session).await?;
    convert_config_from_bytes(&buf)
}

/// Whether a request to the API changes something: an entry of the
/// configuration, all of it (an import), or the process (a restart).
/// `/aes` is a `POST` that only computes.
fn is_write_request(method: &Method, route: &str) -> bool {
    if *method == Method::GET
        && matches!(route, "/backup" | "/backup/auto/download")
    {
        return true;
    }
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
        && (route.starts_with("/configs")
            || route == "/restart"
            || route == "/cache/purge"
            || route == "/traffic/clear"
            || route == "/notifications/test"
            || route == "/bans"
            || route.starts_with("/bans/")
            || route == "/backup"
            || route == "/backup/auto/run"
            || route == "/backup/auto/restore"
            || route == "/restore")
}

/// One line for one change through the admin: who, from where, what, and
/// how it ended. A change that was refused is one too.
pub(super) fn audit(
    identity: &Identity,
    ip: &str,
    method: &Method,
    route: &str,
    status: StatusCode,
) {
    info!(
        target: LOG_TARGET,
        user = identity.name,
        ip,
        method = method.as_str(),
        path = route,
        status = status.as_u16(),
        "admin audit"
    );
}

/// What goes with every answer of the admin, pages and API alike. None
/// of it is for another site to show in a frame, where a click on that
/// site's page can be made a click on a button here; a file is what its
/// type says and nothing a browser guesses; and the address of a page,
/// which names entries of the configuration, is not told to the sites it
/// links to.
pub(super) fn security_headers() -> Vec<pingap_core::HttpHeader> {
    [
        ("x-frame-options", "DENY"),
        ("content-security-policy", "frame-ancestors 'none'"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
    ]
    .into_iter()
    .map(|(name, value)| {
        (
            http::HeaderName::from_static(name),
            http::HeaderValue::from_static(value),
        )
    })
    .collect()
}

#[async_trait]
impl Plugin for AdminServe {
    #[inline]
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_value)
    }
    async fn handle_request(
        &self,
        step: PluginStep,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        if self.plugin_step != step {
            return Ok(RequestPluginResult::Skipped);
        }
        if !session.req_header().uri.path().starts_with(&self.path) {
            return Ok(RequestPluginResult::Skipped);
        }
        let resp = handle_request_admin(self, session, ctx).await?;
        if let Some(mut resp) = resp {
            ctx.state.admin = true;
            if resp.status.as_u16() < 900 {
                resp.headers
                    .get_or_insert_default()
                    .extend(security_headers());
            }
            return Ok(RequestPluginResult::Respond(resp));
        }
        Ok(RequestPluginResult::Continue)
    }
}

/// Puts the `admin` plugin into the plugin factory: see
/// [`super::plugin_factory`].
pub(super) fn register() {
    if let Err(err) = get_plugin_factory()
        .register("admin", |params| Ok(Arc::new(AdminServe::new(params)?)))
    {
        warn!(target: LOG_TARGET, error = %err, "register builtin plugin fail");
    }
}

#[cfg(test)]
pub(super) static ROUTE_SIM_TEST_LOCK: LazyLock<tokio::sync::Mutex<()>> =
    LazyLock::new(|| tokio::sync::Mutex::new(()));

#[cfg(test)]
pub(super) mod tests {
    use super::{
        AdminAsset, AdminServe, EmbeddedStaticFile, api_route,
        certificate_infos, handle_request_admin, local_ca_cert_response,
        token_time_is_current,
    };
    use crate::config_manager::try_init_config_manager;
    use hex::ToHex;
    use http::header;
    use pingap_config::PluginConf;
    use pingap_core::{Ctx, HttpResponse, Plugin, PluginStep};
    use pingora::proxy::Session;
    use pretty_assertions::assert_eq;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio_test::io::Builder;

    #[test]
    fn test_admin_params() {
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        try_init_config_manager(&file.path().to_string_lossy()).unwrap();
        // spellchecker:off
        let params = AdminServe::try_from(
            &toml::from_str::<PluginConf>(
                r#"
    category = "admin"
    path = "/"
    authorizations = [
        "YWRtaW46MTIzMTIz",
        "cGluZ2FwOjEyMzEyMw=="
    ]
    "#,
            )
            .unwrap(),
        )
        .unwrap();
        // spellchecker:on
        assert_eq!(
            "admin:123123,pingap:123123",
            params
                .authorizations
                .iter()
                .map(|item| format!("{}:{}", item.0, item.1))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert_eq!("request", params.plugin_step.to_string());
        assert_eq!("/", params.path);

        let result = AdminServe::try_from(
            &toml::from_str::<PluginConf>(
                r#"
    category = "admin"
    path = "/"
    authorizations = [
        "123",
    ]
    "#,
            )
            .unwrap(),
        );

        assert_eq!(
            "Plugin basic_auth, base64 decode error Invalid padding",
            result.err().unwrap().to_string()
        );
    }

    #[test]
    fn test_embedded_static_file() {
        let file = AdminAsset::get("index.html").unwrap();
        let resp: HttpResponse =
            EmbeddedStaticFile(Some(file), Duration::from_secs(60), false)
                .into();
        assert_eq!(true, !resp.body.is_empty());
        assert_eq!(200, resp.status.as_u16());
        assert_eq!(0, resp.max_age.unwrap_or_default());
        assert_eq!(
            r#"("content-type", "text/html")"#,
            format!("{:?}", resp.headers.unwrap_or_default()[0])
        );

        let resp: HttpResponse =
            EmbeddedStaticFile(None, Duration::from_secs(60), false).into();
        assert_eq!(404, resp.status.as_u16())
    }

    /// Regression: every request put the file through gzip again, and
    /// answered with gzip whether the client took it or not.
    #[test]
    fn test_embedded_static_file_gzip() {
        let script = AdminAsset::iter()
            .find(|name| name.ends_with(".js"))
            .expect("the admin ui has a script");
        let get = |gzip: bool| -> HttpResponse {
            EmbeddedStaticFile(
                AdminAsset::get(&script),
                Duration::from_secs(60),
                gzip,
            )
            .into()
        };
        let header = |resp: &HttpResponse, name: &str| {
            resp.headers
                .iter()
                .flatten()
                .find(|(key, _)| key.as_str() == name)
                .map(|(_, value)| value.to_str().unwrap().to_string())
        };
        let plain = get(false);
        assert_eq!(None, header(&plain, "content-encoding"));
        assert_eq!(Some("Accept-Encoding".to_string()), header(&plain, "vary"));

        let first = get(true);
        assert_eq!(
            Some("gzip".to_string()),
            header(&first, "content-encoding")
        );
        assert_eq!(true, first.body.len() < plain.body.len());
        // The same bytes the second time, not another run of gzip.
        let second = get(true);
        assert_eq!(first.body.as_ptr(), second.body.as_ptr());

        // An image is sent as it is, to whoever asks.
        let image: HttpResponse = EmbeddedStaticFile(
            AdminAsset::get("pingap.png"),
            Duration::from_secs(60),
            true,
        )
        .into();
        assert_eq!(None, header(&image, "content-encoding"));
        assert_eq!(None, header(&image, "vary"));
    }

    #[test]
    fn test_config_error_response() {
        let message = |resp: &pingap_core::HttpResponse| {
            serde_json::from_slice::<serde_json::Value>(&resp.body).unwrap()
                ["message"]
                .as_str()
                .unwrap()
                .to_string()
        };
        // Regression: a bad request was answered 500, with the error as
        // pingora prints it for a message.
        let bad_json =
            serde_json::from_str::<serde_json::Value>("{").unwrap_err();
        let expected = bad_json.to_string();
        let resp = super::config_error_response(
            &pingap_core::new_internal_error(400, bad_json),
        );
        assert_eq!(400, resp.status.as_u16());
        assert_eq!(expected, message(&resp));

        // Not one of ours: a 500, and whatever it says.
        let resp = super::config_error_response(&pingora::Error::new_str(
            "disk on fire",
        ));
        assert_eq!(500, resp.status.as_u16());
        assert_eq!(true, message(&resp).contains("disk on fire"));
    }

    #[test]
    fn test_api_route() {
        // Static files of the UI: served without a token.
        assert_eq!(None, api_route("/"));
        assert_eq!(None, api_route("/assets/index.js"));
        assert_eq!(None, api_route("/pingap.png"));
        // Not the api: these used to reach the config handlers.
        assert_eq!(None, api_route("/configs/x.js"));
        assert_eq!(None, api_route("/configs/import/x.js"));
        assert_eq!(None, api_route("/apix/configs"));

        assert_eq!(Some(""), api_route("/api"));
        assert_eq!(Some("/basic"), api_route("/api/basic"));
        assert_eq!(Some("/configs/x.js"), api_route("/api/configs/x.js"));
    }

    async fn new_admin_session(req: &str) -> Session {
        let mock_io = Builder::new().read(req.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        session
    }

    /// Regression: with a password set, `/configs/...` without the `/api`
    /// prefix was routed to the config handlers, and a `.js` suffix skipped
    /// authentication.
    #[tokio::test]
    async fn test_admin_requires_auth_for_api_only() {
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        try_init_config_manager(&file.path().to_string_lossy()).unwrap();
        // spellchecker:off
        let admin = AdminServe::try_from(
            &toml::from_str::<PluginConf>(
                r#"
    category = "admin"
    path = "/"
    authorizations = ["YWRtaW46MTIzMTIz"]
    "#,
            )
            .unwrap(),
        )
        .unwrap();
        // spellchecker:on

        let status = async |req: &str| {
            let mut session = new_admin_session(req).await;
            handle_request_admin(&admin, &mut session, &mut Ctx::default())
                .await
                .unwrap()
                .unwrap()
                .status
                .as_u16()
        };

        // The UI loads without a token.
        assert_eq!(200, status("GET / HTTP/1.1\r\n\r\n").await);
        assert_eq!(200, status("GET /pingap.png HTTP/1.1\r\n\r\n").await);
        // Not a file of the UI and not the api: nothing to serve.
        assert_eq!(404, status("GET /configs/x.js HTTP/1.1\r\n\r\n").await);
        assert_eq!(
            404,
            status("POST /configs/import/x.js HTTP/1.1\r\n\r\n").await
        );
        // The api always asks for the token, whatever the suffix.
        for path in [
            "/api/configs",
            "/api/configs/x.js",
            "/api/configs/upstream/x.css",
            "/api/certificates.png",
            "/api/basic",
            "/api",
        ] {
            assert_eq!(
                401,
                status(&format!("GET {path} HTTP/1.1\r\n\r\n")).await,
                "{path}"
            );
        }
    }

    /// Regression: the time in a token could be as far ahead of the clock
    /// as `max_age` allows it to be behind, so a token made with a time two
    /// days from now was good for four.
    #[test]
    fn test_token_time_is_current() {
        let now = 1_800_000_000_u64;
        let day = Duration::from_secs(24 * 3600);
        let at = |offset: i64, max_age: Duration| {
            let issued_at = now as i64 + offset;
            token_time_is_current(now, &issued_at.to_string(), max_age)
        };
        assert_eq!(true, at(0, day));
        // No older than `max_age`.
        assert_eq!(true, at(-24 * 3600, day));
        assert_eq!(false, at(-24 * 3600 - 1, day));
        // Ahead by what a clock may be off by, and no more.
        assert_eq!(true, at(5 * 60, day));
        assert_eq!(false, at(5 * 60 + 1, day));
        assert_eq!(false, at(24 * 3600, day));
        // A `max_age` below that bounds both sides.
        let minute = Duration::from_secs(60);
        assert_eq!(true, at(60, minute));
        assert_eq!(false, at(61, minute));
        assert_eq!(false, at(-61, minute));

        // Not a time, or a second way to write one.
        for issued_at in [
            "",
            "soon",
            "+1800000000",
            "-1",
            "1800000000.5",
            " 1800000000",
            "99999999999999999999999999",
            "-9223372036854775808",
        ] {
            assert_eq!(
                false,
                token_time_is_current(now, issued_at, day),
                "{issued_at}"
            );
        }
    }

    /// The same through the API: a token for a time an hour from now is
    /// refused, one for now is taken. The refusal says why, and is not
    /// counted as a failed login: it is what the right password gets while
    /// the two clocks disagree, and nothing was guessed.
    #[tokio::test]
    async fn test_admin_refuses_a_token_from_the_future() {
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        try_init_config_manager(&file.path().to_string_lossy()).unwrap();
        // spellchecker:off
        let admin = AdminServe::try_from(
            &toml::from_str::<PluginConf>(
                r#"
    category = "admin"
    path = "/"
    authorizations = ["YWRtaW46MTIzMTIz"]
    ip_fail_limit = 2
    "#,
            )
            .unwrap(),
        )
        .unwrap();
        // spellchecker:on
        let request = async |password: &str, issued_at: u64| {
            let mut hasher = Sha256::new();
            hasher.update(format!("admin:{password}:{issued_at}").as_bytes());
            let token = hasher.finalize().encode_hex::<String>();
            let mut session = new_admin_session(&format!(
                "GET /api/certificates HTTP/1.1\r\nAuthorization: {token}:{issued_at}\r\n\r\n"
            ))
            .await;
            let resp =
                handle_request_admin(&admin, &mut session, &mut Ctx::default())
                    .await
                    .unwrap()
                    .unwrap();
            (
                resp.status.as_u16(),
                String::from_utf8_lossy(&resp.body).to_string(),
            )
        };
        let now = pingap_core::now_sec();
        assert_eq!(200, request("123123", now).await.0);
        assert_eq!(200, request("123123", now - 3600).await.0);
        // More of them than `ip_fail_limit` allows of failed logins.
        for _ in 0..5 {
            let (status, body) = request("123123", now + 3600).await;
            assert_eq!(401, status);
            assert_eq!(true, body.contains("ahead of the server's clock"));
        }
        // Too old is the other side of it, and told the same.
        let (status, body) = request("123123", now - 3 * 24 * 3600).await;
        assert_eq!(401, status);
        assert_eq!(true, body.contains("too old"), "{body}");
        assert_eq!(200, request("123123", now).await.0);

        // A wrong password is a failed login: no explanation, and counted.
        assert_eq!((401, String::new()), request("guess", now).await);
        assert_eq!((401, String::new()), request("guess", now).await);
        assert_eq!(403, request("guess", now).await.0);
        assert_eq!(403, request("123123", now).await.0);
    }

    /// Regression: `/certificates` wrote out each loaded certificate as it
    /// is held, the chain and the private key included.
    #[test]
    fn test_certificates_are_listed_without_their_keys() {
        let certificate = pingap_certificate::Certificate {
            domains: vec!["example.com".to_string()],
            pem: b"-----BEGIN CERTIFICATE-----".to_vec(),
            key: b"-----BEGIN PRIVATE KEY-----".to_vec(),
            acme: Some("lets_encrypt".to_string()),
            not_after: 1_900_000_000,
            not_before: 1_800_000_000,
            issuer: "C=US, O=Let's Encrypt, CN=E5".to_string(),
        };
        let mut certificates = pingap_certificate::DynamicCertificates::new();
        certificates.insert(
            "example.com".to_string(),
            Arc::new(pingap_certificate::TlsCertificate {
                name: Some("site".to_string()),
                info: Some(certificate),
                ..Default::default()
            }),
        );
        // One that was not parsed has nothing to list.
        certificates.insert(
            "broken.example.com".to_string(),
            Arc::new(pingap_certificate::TlsCertificate::default()),
        );
        // What the handler writes out.
        let listed =
            serde_json::to_value(certificate_infos(&certificates)).unwrap();
        assert_eq!(
            serde_json::json!({
                "site": {
                    "domains": ["example.com"],
                    "acme": "lets_encrypt",
                    "not_after": 1_900_000_000_i64,
                    "not_before": 1_800_000_000_i64,
                    "issuer": "C=US, O=Let's Encrypt, CN=E5",
                    "issuer_cn": "E5",
                    "is_ca": false,
                    "ocsp_stapling": false,
                    "ocsp_stapled": false,
                    "chain_count": 0,
                    "renewal_days": 14,
                }
            }),
            listed
        );
    }

    #[test]
    fn test_certificate_infos_enriched_telemetry() {
        use pingap_certificate::rcgen::{
            BasicConstraints, CertificateParams, CustomExtension,
            DistinguishedName, DnType, IsCa, Issuer, KeyPair,
        };

        // 1. Issuer CN extraction: CN preferred, fallback to O=, fallback to raw issuer.
        let mut certs = pingap_certificate::DynamicCertificates::new();
        certs.insert(
            "org_only".to_string(),
            Arc::new(pingap_certificate::TlsCertificate {
                name: Some("org_only".to_string()),
                is_ca: true,
                buffer_days: 5,
                info: Some(pingap_certificate::Certificate {
                    domains: vec!["ca.example.com".to_string()],
                    not_after: 1_900_000_000,
                    not_before: 1_800_000_000,
                    issuer: "C=US, O=Example Corp".to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        );
        certs.insert(
            "raw_only".to_string(),
            Arc::new(pingap_certificate::TlsCertificate {
                name: Some("raw_only".to_string()),
                info: Some(pingap_certificate::Certificate {
                    domains: vec!["raw.example.com".to_string()],
                    not_after: 1_900_000_000,
                    not_before: 1_800_000_000,
                    issuer: "OU=Internal Unit".to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        );

        // 2. Real leaf + CA chain with OCSP AIA extension & active staple.
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params =
            CertificateParams::new(vec!["ca.test".to_string()]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::OrganizationName, "Pingap Test CA");
        ca_dn.push(DnType::CommonName, "Pingap Root E1");
        ca_params.distinguished_name = ca_dn;
        let ca_cert = ca_params.clone().self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params =
            CertificateParams::new(vec!["ocsp.example.com".to_string()])
                .unwrap();
        // AuthorityInfoAccessSyntax: SEQUENCE { SEQUENCE { OID id-ad-ocsp, [6] "http://ocsp.test" } }
        let mut aia_uri = Vec::from([0x86_u8, 16_u8]);
        aia_uri.extend_from_slice(b"http://ocsp.test");
        let mut access_desc = Vec::from([
            0x30_u8,
            (10 + aia_uri.len()) as u8,
            0x06,
            0x08,
            0x2b,
            0x06,
            0x01,
            0x05,
            0x05,
            0x07,
            0x30,
            0x01,
        ]);
        access_desc.extend_from_slice(&aia_uri);
        let mut aia_der = Vec::from([0x30_u8, access_desc.len() as u8]);
        aia_der.extend_from_slice(&access_desc);
        leaf_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 5, 5, 7, 1, 1],
                aia_der,
            ));
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let conf = pingap_config::CertificateConf {
            tls_cert: Some(format!("{}\n{}", leaf_cert.pem(), ca_cert.pem())),
            tls_key: Some(leaf_key.serialize_pem()),
            ocsp_stapling: Some(true),
            buffer_days: Some(7),
            ..Default::default()
        };
        let mut tls_cert =
            pingap_certificate::TlsCertificate::try_from(&conf).unwrap();
        tls_cert.name = Some("ocsp_site".to_string());
        let future = pingap_core::now_sec() as i64 + 3600;
        tls_cert
            .certificate
            .as_ref()
            .unwrap()
            .set_staple(Some((vec![0x30, 0x03, 0x0a, 0x01, 0x00], future)));
        certs.insert("ocsp.example.com".to_string(), Arc::new(tls_cert));

        let listed = serde_json::to_value(certificate_infos(&certs)).unwrap();
        assert_eq!("Example Corp", listed["org_only"]["issuer_cn"]);
        assert_eq!(true, listed["org_only"]["is_ca"]);
        assert_eq!(5, listed["org_only"]["renewal_days"]);
        assert_eq!(false, listed["org_only"]["ocsp_stapling"]);
        assert_eq!(false, listed["org_only"]["ocsp_stapled"]);

        assert_eq!("OU=Internal Unit", listed["raw_only"]["issuer_cn"]);
        assert_eq!(false, listed["raw_only"]["is_ca"]);
        assert_eq!(14, listed["raw_only"]["renewal_days"]);

        assert_eq!("Pingap Root E1", listed["ocsp_site"]["issuer_cn"]);
        assert_eq!(false, listed["ocsp_site"]["is_ca"]);
        assert_eq!(true, listed["ocsp_site"]["ocsp_stapling"]);
        assert_eq!(true, listed["ocsp_site"]["ocsp_stapled"]);
        assert_eq!(1, listed["ocsp_site"]["chain_count"]);
        assert_eq!(7, listed["ocsp_site"]["renewal_days"]);

        // Expired staple flips ocsp_stapled back to false while ocsp_stapling remains true.
        certs["ocsp.example.com"]
            .certificate
            .as_ref()
            .unwrap()
            .set_staple(Some((vec![0x30], pingap_core::now_sec() as i64 - 10)));
        let listed_expired =
            serde_json::to_value(certificate_infos(&certs)).unwrap();
        assert_eq!(true, listed_expired["ocsp_site"]["ocsp_stapling"]);
        assert_eq!(false, listed_expired["ocsp_site"]["ocsp_stapled"]);
    }

    /// Mounted under a prefix: the prefix is removed on a segment boundary.
    #[tokio::test]
    async fn test_admin_path_prefix() {
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        try_init_config_manager(&file.path().to_string_lossy()).unwrap();
        // spellchecker:off
        let admin = AdminServe::try_from(
            &toml::from_str::<PluginConf>(
                r#"
    category = "admin"
    path = "/pingap/"
    authorizations = ["YWRtaW46MTIzMTIz"]
    "#,
            )
            .unwrap(),
        )
        .unwrap();
        // spellchecker:on
        let status = async |path: &str| {
            let mut session =
                new_admin_session(&format!("GET {path} HTTP/1.1\r\n\r\n"))
                    .await;
            handle_request_admin(&admin, &mut session, &mut Ctx::default())
                .await
                .unwrap()
                .map(|resp| resp.status.as_u16())
        };
        assert_eq!(Some(307), status("/pingap").await);
        assert_eq!(Some(200), status("/pingap/").await);
        assert_eq!(Some(401), status("/pingap/api/configs").await);
        assert_eq!(Some(404), status("/pingap/configs/x.js").await);
        // Shares the first characters only: not under the prefix, and left
        // to whatever else the server has for it.
        assert_eq!(None, status("/pingapapi/configs").await);
        assert_eq!(None, status("/pingapple").await);
    }

    #[test]
    fn test_admin_rejects_malformed_authorization() {
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        try_init_config_manager(&file.path().to_string_lossy()).unwrap();
        let new_admin = |authorization: &str| {
            AdminServe::try_from(
                &toml::from_str::<PluginConf>(&format!(
                    "category = \"admin\"\nauthorizations = [\"{authorization}\"]"
                ))
                .unwrap(),
            )
            .map(|admin| admin.authorizations.len())
            .map_err(|e| e.to_string())
        };
        // spellchecker:off
        // "root": valid base64, but not `user:password`. It used to be
        // dropped, leaving no credentials and so no authentication.
        assert_eq!(
            "Plugin admin invalid, message: authorization should be base64 of user:password",
            new_admin("root").unwrap_err()
        );
        // "root:"
        assert_eq!(
            "Plugin admin invalid, message: authorization user and password can not be empty",
            new_admin("cm9vdDo=").unwrap_err()
        );
        assert_eq!(Ok(1), new_admin("YWRtaW46MTIzMTIz"));
        // spellchecker:on
        // No entry at all is the documented way to run without a password.
        assert_eq!(Ok(0), new_admin(""));
    }

    /// An admin without credentials on a config file of its own. The
    /// manager the plugin is built with is the one of the process, shared
    /// by every test; a test that writes gets its own.
    fn new_admin_on(
        file: &std::path::Path,
        conf: &str,
    ) -> (AdminServe, Arc<pingap_config::ConfigManager>) {
        try_init_config_manager(&file.to_string_lossy()).unwrap();
        let mut admin = AdminServe::try_from(
            &toml::from_str::<PluginConf>(&format!(
                "category = \"admin\"\n{conf}"
            ))
            .unwrap(),
        )
        .unwrap();
        let manager = Arc::new(
            pingap_config::new_config_manager(&file.to_string_lossy()).unwrap(),
        );
        admin.manager = manager.clone();
        (admin, manager)
    }

    async fn post(admin: &AdminServe, path: &str, body: &str) -> (u16, String) {
        let mut session = new_admin_session(&format!(
            "POST {path} HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ))
        .await;
        let resp =
            handle_request_admin(admin, &mut session, &mut Ctx::default())
                .await
                .unwrap()
                .unwrap();
        // The message of an error, or the body as it is.
        let body = String::from_utf8_lossy(&resp.body).into_owned();
        let message = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|value| {
                value.get("message")?.as_str().map(str::to_string)
            })
            .unwrap_or(body);
        (resp.status.as_u16(), message)
    }

    /// The answer of `admin` to `request`, which came in on `server_addr`.
    async fn answer(
        admin: &AdminServe,
        server_addr: &str,
        request: &str,
    ) -> (u16, String) {
        let mut session = new_admin_session(request).await;
        let mut ctx = Ctx::default();
        ctx.conn.server_addr = Some(server_addr.into());
        let resp = handle_request_admin(admin, &mut session, &mut ctx)
            .await
            .unwrap()
            .unwrap();
        (
            resp.status.as_u16(),
            String::from_utf8_lossy(&resp.body).into_owned(),
        )
    }

    /// The `Authorization` of a login as `user` with `password`, as the
    /// page makes it.
    fn signed(user: &str, password: &str) -> String {
        let ts = pingap_core::now_sec();
        let mut hasher = Sha256::new();
        hasher.update(format!("{user}:{password}:{ts}").as_bytes());
        format!("{}:{ts}", hasher.finalize().encode_hex::<String>())
    }

    fn token_entry(name: &str, token: &str) -> String {
        format!(
            "{name}:{}",
            Sha256::digest(token.as_bytes()).encode_hex::<String>()
        )
    }

    /// Who may change something and who may only look: accounts of two
    /// kinds, and tokens of two kinds for what is no person at a page.
    #[tokio::test]
    async fn test_admin_roles_and_tokens() {
        use pingap_core::{Plugin, PluginStep, RequestPluginResult};
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        let b64 = pingap_util::base64_encode;
        let (admin, _manager) = new_admin_on(
            file.path(),
            &format!(
                "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]\ntokens = [\"{}\"]\nreadonly_tokens = [\"{}\"]",
                b64("alice:pw-a"),
                b64("bob:pw-b"),
                token_entry("ci", "tok-ci"),
                token_entry("monitor", "tok-monitor"),
            ),
        );
        let request = |method: &str, path: &str, authorization: &str| {
            let body = "addrs = [\"127.0.0.1:8001\"]";
            format!(
                "{method} {path} HTTP/1.1\r\nAuthorization: {authorization}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let status = async |method: &str, path: &str, authorization: &str| {
            answer(
                &admin,
                "127.0.0.1:3018",
                &request(method, path, authorization),
            )
            .await
        };
        let read_only = "Forbidden, this account is read-only";
        let writes = [
            ("POST", "/api/configs/upstream/charts"),
            ("DELETE", "/api/configs/upstream/charts"),
            ("POST", "/api/configs/import"),
            ("POST", "/api/restart"),
        ];
        for (who, authorization, may_write) in [
            ("alice", signed("alice", "pw-a"), true),
            ("bob", signed("bob", "pw-b"), false),
            ("ci", "Bearer tok-ci".to_string(), true),
            ("monitor", "Bearer tok-monitor".to_string(), false),
        ] {
            // Everyone who gets in may look.
            let (code, _) =
                status("GET", "/api/configs/upstream", &authorization).await;
            assert_eq!(200, code, "{who}");
            // And is told which kind of account it is, for the page to
            // leave out what it can not do.
            let (code, body) =
                status("GET", "/api/basic", &authorization).await;
            assert_eq!(200, code, "{who}");
            let info: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(Some(!may_write), info["read_only"].as_bool(), "{who}");
            for (method, path) in writes {
                // The restart itself is not tried in a test.
                if may_write && path == "/api/restart" {
                    continue;
                }
                let (code, body) = status(method, path, &authorization).await;
                assert_eq!(
                    may_write,
                    !(code == 403 && body == read_only),
                    "{who} {method} {path}: {code} {body}"
                );
            }
        }

        // A token nobody was given, a password that is not the account's.
        for authorization in [
            "Bearer tok-none".to_string(),
            "Bearer ".to_string(),
            signed("alice", "pw-b"),
            signed("bob", "pw-a"),
            // the digest is what the configuration has, not what gets in
            format!(
                "Bearer {}",
                Sha256::digest(b"tok-ci").encode_hex::<String>()
            ),
        ] {
            let (code, _) = status("GET", "/api/basic", &authorization).await;
            assert_eq!(401, code, "{authorization}");
        }

        // Who it was, for the line a change leaves in the log.
        let identity = |authorization: &str| {
            let mut header =
                pingora::http::RequestHeader::build("GET", b"/api/basic", None)
                    .unwrap();
            header
                .insert_header("Authorization", authorization)
                .unwrap();
            admin
                .auth_validate(&header)
                .map(|who| (who.name, who.read_only))
        };
        assert_eq!(
            Ok(("alice".to_string(), false)),
            identity(&signed("alice", "pw-a"))
        );
        assert_eq!(
            Ok(("bob".to_string(), true)),
            identity(&signed("bob", "pw-b"))
        );
        assert_eq!(
            Ok(("token:ci".to_string(), false)),
            identity("Bearer tok-ci")
        );
        assert_eq!(
            Ok(("token:monitor".to_string(), true)),
            identity("bearer tok-monitor")
        );

        // Every answer says that it is not to be shown in a frame.
        for request in [
            "GET / HTTP/1.1\r\n\r\n".to_string(),
            request("GET", "/api/basic", "Bearer tok-ci"),
            request("GET", "/api/basic", "Bearer tok-none"),
        ] {
            let mut session = new_admin_session(&request).await;
            let result = admin
                .handle_request(
                    PluginStep::Request,
                    &mut session,
                    &mut Ctx::default(),
                )
                .await
                .unwrap();
            let RequestPluginResult::Respond(resp) = result else {
                panic!("no response to {request}");
            };
            let header = |name: &str| {
                resp.headers
                    .iter()
                    .flatten()
                    .find(|(key, _)| key.as_str() == name)
                    .map(|(_, value)| value.to_str().unwrap().to_string())
            };
            assert_eq!(Some("DENY".to_string()), header("x-frame-options"));
            assert_eq!(
                Some("frame-ancestors 'none'".to_string()),
                header("content-security-policy")
            );
            assert_eq!(
                Some("nosniff".to_string()),
                header("x-content-type-options")
            );
            assert_eq!(
                Some("no-referrer".to_string()),
                header("referrer-policy")
            );
        }
    }

    #[test]
    fn test_admin_roles_and_tokens_params() {
        use super::is_write_request;
        use http::Method;
        // An admin is built over the config manager. The test did not set
        // one up and passed when another had: run alone, or ahead of the
        // others, it failed.
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        try_init_config_manager(&file.path().to_string_lossy()).unwrap();
        let new = |conf: &str| {
            AdminServe::try_from(
                &toml::from_str::<PluginConf>(&format!(
                    "category = \"admin\"\n{conf}"
                ))
                .unwrap(),
            )
            .map(|admin| admin.has_credentials())
            .map_err(|e| e.to_string())
        };
        let b64 = pingap_util::base64_encode;
        let token = token_entry("ci", "tok-ci");
        assert_eq!(Ok(false), new(""));
        assert_eq!(Ok(true), new(&format!("tokens = [\"{token}\"]")));
        assert_eq!(
            Ok(true),
            new(&format!(
                "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]\nreadonly_tokens = [\" {token} \"]",
                b64("alice:pw"),
                b64("bob:pw")
            ))
        );
        let error = |conf: &str| new(conf).unwrap_err();
        // Only who may look: nobody could change a thing.
        for conf in [
            format!("readonly_authorizations = [\"{}\"]", b64("bob:pw")),
            format!("readonly_tokens = [\"{token}\"]"),
        ] {
            assert_eq!(
                true,
                error(&conf).contains("none that may write"),
                "{conf}"
            );
        }
        // One user, two answers to what it may do.
        assert_eq!(
            true,
            error(&format!(
                "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]",
                b64("alice:pw"),
                b64("alice:other")
            ))
            .contains(
                "user alice is in authorizations and in readonly_authorizations"
            )
        );
        // Regression: twice in the one list is two passwords for one
        // account, which is how a password is replaced without a moment
        // in which neither works. The check for the above refused it.
        assert_eq!(
            Ok(true),
            new(&format!(
                "authorizations = [\"{}\", \"{}\"]",
                b64("alice:old"),
                b64("alice:new")
            ))
        );
        // A token is told by its name in the audit log.
        assert_eq!(
            true,
            error(&format!(
                "tokens = [\"{token}\"]\nreadonly_tokens = [\"{}\"]",
                token_entry("ci", "another")
            ))
            .contains("token ci is there more than once")
        );
        // An entry that is no digest - the token itself, say - is not
        // repeated in what is said of it.
        for entry in ["ci:tok-ci-secret", "ci", ":abcd", "ci:abcd"] {
            let message = error(&format!("tokens = [\"{entry}\"]"));
            assert_eq!(
                true,
                message.contains(
                    "tokens: an entry should be name:<sha256 of the token in hex>"
                ),
                "{message}"
            );
            assert_eq!(false, message.contains("secret"), "{message}");
        }

        for (method, route, expected) in [
            (Method::GET, "/configs/upstream", false),
            (Method::POST, "/configs/upstream/a", true),
            (Method::DELETE, "/configs/upstream/a", true),
            (Method::POST, "/configs/import", true),
            (Method::POST, "/restart", true),
            (Method::GET, "/restart", false),
            (Method::POST, "/cache/purge", true),
            (Method::GET, "/cache/purge", false),
            (Method::POST, "/traffic/clear", true),
            (Method::GET, "/traffic", false),
            (Method::GET, "/upstreams/status", false),
            (Method::POST, "/aes", false),
            (Method::GET, "/basic", false),
        ] {
            assert_eq!(
                expected,
                is_write_request(&method, route),
                "{method} {route}"
            );
        }
    }

    /// Regression: an admin without credentials took a write from any page
    /// the user had open - `fetch(url, {method: "POST", mode: "no-cors"})`
    /// stored a config - and answered a page whose name had been pointed at
    /// 127.0.0.1 as if it were its own.
    #[tokio::test]
    async fn test_admin_without_credentials_refuses_other_sites() {
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        std::fs::write(file.path(), STORED).unwrap();
        let (admin, manager) = new_admin_on(file.path(), "");
        let upstream = r#"{"addrs":["127.0.0.1:5001"]}"#;
        let write = |headers: &str| {
            format!(
                "POST /api/configs/upstream/x HTTP/1.1\r\nHost: 127.0.0.1:3018\r\n{headers}Content-Length: {}\r\n\r\n{upstream}",
                upstream.len()
            )
        };
        let stored = async || {
            let config = manager.load_all().await.unwrap();
            config
                .to_pingap_config(false)
                .unwrap()
                .upstreams
                .contains_key("x")
        };

        // What a page of another site can send without a preflight.
        for headers in [
            "Origin: https://evil.test\r\nContent-Type: text/plain\r\n",
            "Origin: null\r\n",
            // Another port of the same host is another origin.
            "Origin: http://127.0.0.1:8080\r\n",
            "Sec-Fetch-Site: cross-site\r\nOrigin: https://evil.test\r\n",
            "Sec-Fetch-Site: same-site\r\nOrigin: http://127.0.0.1:8080\r\n",
            // The browser's word counts where it gives it, not the origin.
            "Sec-Fetch-Site: cross-site\r\nOrigin: http://127.0.0.1:3018\r\n",
        ] {
            let (status, body) =
                answer(&admin, "127.0.0.1", &write(headers)).await;
            assert_eq!(403, status, "{headers}: {body}");
            assert_eq!(true, body.contains("another site"), "{body}");
            assert_eq!(false, stored().await, "{headers}");
        }
        let (status, _) = answer(
            &admin,
            "127.0.0.1",
            "POST /api/restart HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nOrigin: https://evil.test\r\n\r\n",
        )
        .await;
        assert_eq!(403, status);
        let (status, _) = answer(
            &admin,
            "127.0.0.1",
            "DELETE /api/configs/upstream/u1 HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nOrigin: https://evil.test\r\n\r\n",
        )
        .await;
        assert_eq!(403, status);

        // A read from another site has nothing to show for it: the browser
        // keeps the answer from the page.
        let (status, _) = answer(
            &admin,
            "127.0.0.1",
            "GET /api/configs/toml HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nSec-Fetch-Site: cross-site\r\n\r\n",
        )
        .await;
        assert_eq!(200, status);

        // The admin's own page, and a client that is not a browser.
        for headers in [
            "Origin: http://127.0.0.1:3018\r\n",
            "Sec-Fetch-Site: same-origin\r\nOrigin: http://127.0.0.1:3018\r\n",
            "",
        ] {
            let (status, body) =
                answer(&admin, "127.0.0.1", &write(headers)).await;
            assert_eq!(204, status, "{headers}: {body}");
        }
        assert_eq!(true, stored().await);

        // DNS rebinding: to the browser the page and the admin are one
        // origin, and what gives it away is the name.
        let read = |host: &str| {
            format!("GET /api/configs/toml HTTP/1.1\r\nHost: {host}\r\n\r\n")
        };
        for host in ["evil.test:3018", "evil.test", "localhost.evil.test"] {
            let (status, body) = answer(&admin, "127.0.0.1", &read(host)).await;
            assert_eq!(403, status, "{host}");
            assert_eq!(true, body.contains("localhost"), "{body}");
            for server_addr in ["::1", "::ffff:127.0.0.1"] {
                let (status, _) =
                    answer(&admin, server_addr, &read(host)).await;
                assert_eq!(403, status, "{host} on {server_addr}");
            }
        }
        for host in [
            "127.0.0.1:3018",
            "localhost:3018",
            "LOCALHOST",
            "admin.localhost:3018",
            "[::1]:3018",
            "192.168.1.5:3018",
        ] {
            let (status, _) = answer(&admin, "127.0.0.1", &read(host)).await;
            assert_eq!(200, status, "{host}");
        }
        // The pages themselves are public, under any name.
        let (status, _) = answer(
            &admin,
            "127.0.0.1",
            "GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n",
        )
        .await;
        assert_eq!(200, status);
        // On an address of the network the admin is reached by the names
        // that network has for it.
        let (status, _) =
            answer(&admin, "192.168.1.5", &read("pingap.internal:3018")).await;
        assert_eq!(200, status);
    }

    /// With credentials the token is what keeps another site out, and a
    /// request that has it is not asked where it comes from.
    #[tokio::test]
    async fn test_admin_with_credentials_goes_by_the_token() {
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        std::fs::write(file.path(), STORED).unwrap();
        // spellchecker:off
        let (admin, _) = new_admin_on(
            file.path(),
            r#"authorizations = ["YWRtaW46MTIzMTIz"]"#,
        );
        // spellchecker:on
        let ts = pingap_core::now_sec();
        let mut hasher = Sha256::new();
        hasher.update(format!("admin:123123:{ts}").as_bytes());
        let token = hasher.finalize().encode_hex::<String>();
        let request = |authorization: &str| {
            format!(
                "GET /api/configs/toml HTTP/1.1\r\nHost: admin.example.com\r\nOrigin: https://other.example.com\r\n{authorization}\r\n"
            )
        };
        let (status, _) = answer(&admin, "127.0.0.1", &request("")).await;
        assert_eq!(401, status);
        let (status, _) = answer(
            &admin,
            "127.0.0.1",
            &request(&format!("Authorization: {token}:{ts}\r\n")),
        )
        .await;
        assert_eq!(200, status);
    }

    /// Regression: the body of a request was read into memory however
    /// large it was.
    #[tokio::test]
    async fn test_request_body_has_a_limit() {
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        std::fs::write(file.path(), STORED).unwrap();
        let (admin, _) = new_admin_on(file.path(), "");

        // Says so itself: refused before any of it is read.
        let (status, body) = answer(
            &admin,
            "192.168.1.5",
            &format!(
                "POST /api/configs/import HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
                super::MAX_BODY_SIZE + 1
            ),
        )
        .await;
        assert_eq!(413, status, "{body}");

        // Does not say: refused once it has grown past the limit, with
        // the rest of it still on its way.
        let chunk = "a".repeat(64 * 1024);
        let mut request = String::from(
            "POST /api/configs/import HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        for _ in 0..=super::MAX_BODY_SIZE / chunk.len() {
            request.push_str(&format!("{:x}\r\n{chunk}\r\n", chunk.len()));
        }
        request.push_str("0\r\n\r\n");
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let _ = client.write_all(request.as_bytes()).await;
        });
        let mut session = Session::new_h1(Box::new(server));
        session.read_request().await.unwrap();
        let resp =
            handle_request_admin(&admin, &mut session, &mut Ctx::default())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(413, resp.status.as_u16());
    }

    const STORED: &str = r#"[basic]
name = "pingap"
threads = 2

[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[locations.l1]
upstream = "u1"
path = "/api"
"#;

    /// Regression: a post to a category the admin does not know was stored
    /// as the basic config. With the body of another category - a typo,
    /// `upstreams/x` for `upstream/x` - that left `[basic]` empty.
    #[tokio::test]
    async fn test_update_config_knows_its_categories() {
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        std::fs::write(file.path(), STORED).unwrap();
        let (admin, manager) = new_admin_on(file.path(), "");
        let basic = async || {
            let config = manager.load_all().await.unwrap();
            config.to_pingap_config(false).unwrap().basic
        };

        let upstream = r#"{"addrs":["127.0.0.1:5001"]}"#;
        for category in ["upstreams", "unknown", "full"] {
            let (status, body) =
                post(&admin, &format!("/api/configs/{category}/x"), upstream)
                    .await;
            assert_eq!(400, status, "{category}: {body}");
            assert_eq!(
                true,
                body.contains(&format!("invalid category: {category}")),
                "{body}"
            );
        }
        assert_eq!(Some("pingap".to_string()), basic().await.name);
        assert_eq!(Some(2), basic().await.threads);

        // The two names the basic config is posted under: the page's, and
        // the one of the category.
        for (category, name) in [("pingap", "first"), ("basic", "second")] {
            let (status, body) = post(
                &admin,
                &format!("/api/configs/{category}/basic"),
                &format!(r#"{{"name":"{name}","threads":2}}"#),
            )
            .await;
            assert_eq!(204, status, "{category}: {body}");
            assert_eq!(Some(name.to_string()), basic().await.name);
        }
        // The right category still works.
        let (status, body) =
            post(&admin, "/api/configs/upstream/x", upstream).await;
        assert_eq!(204, status, "{body}");
    }

    /// Regression: the admin stored what startup refuses. Only the entry
    /// itself was looked at, and only as far as its own `validate` goes: a
    /// location with a regex that does not compile, a plugin option of the
    /// wrong type and a reference to nothing all went in, and an import
    /// was not looked at at all.
    #[tokio::test]
    async fn test_admin_refuses_what_startup_would() {
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        std::fs::write(file.path(), STORED).unwrap();
        let (admin, _) = new_admin_on(file.path(), "");
        let stored = || std::fs::read_to_string(file.path()).unwrap();

        for (path, body, expected) in [
            (
                "/api/configs/location/bad",
                r#"{"upstream":"u1","path":"~ ^/api/("}"#,
                "location \"bad\" is invalid",
            ),
            (
                "/api/configs/plugin/limiter",
                r#"{"category":"limit","type":"inflight","tag":"ip","max":"100"}"#,
                "plugin \"limiter\" is invalid",
            ),
            (
                "/api/configs/location/lost",
                r#"{"upstream":"u2"}"#,
                "upstream(u2) is not found",
            ),
            (
                "/api/configs/import",
                "[locations.bad]\nupstream = \"u1\"\n",
                "upstream(u1) is not found",
            ),
        ] {
            let (status, message) = post(&admin, path, body).await;
            assert_eq!(400, status, "{path}: {message}");
            assert_eq!(true, message.contains(expected), "{path}: {message}");
            assert_eq!(STORED, stored(), "{path}");
        }

        // An import with nothing pingap reads in it would replace what is
        // stored with nothing.
        for (body, expected) in [
            ("", "the config to import is empty"),
            ("# only a comment\n", "the config to import is empty"),
            (
                "[upstream.u1]\naddrs = [\"127.0.0.1:5000\"]\n",
                "unknown section: upstream",
            ),
        ] {
            let (status, message) =
                post(&admin, "/api/configs/import", body).await;
            assert_eq!(400, status, "{body}: {message}");
            assert_eq!(true, message.contains(expected), "{message}");
            assert_eq!(STORED, stored());
        }

        // A cache plugin that is refused has made no directory, and one
        // that is stored has not either: that is for the reload.
        let cache_dir = file.path().with_extension("cache");
        for (extra, expected) in [(r#","max_ttl":"oops""#, 400), ("", 204)] {
            let (status, message) = post(
                &admin,
                "/api/configs/plugin/c",
                &format!(
                    r#"{{"category":"cache","directory":"{}?inactive=1m"{extra}}}"#,
                    cache_dir.display()
                ),
            )
            .await;
            assert_eq!(expected, status, "{message}");
            assert_eq!(false, cache_dir.exists());
        }

        // What is right is stored as before.
        let (status, message) = post(
            &admin,
            "/api/configs/location/good",
            r#"{"upstream":"u1","path":"~ ^/v[0-9]+/"}"#,
        )
        .await;
        assert_eq!(204, status, "{message}");
        let (status, message) =
            post(&admin, "/api/configs/import", STORED).await;
        assert_eq!(204, status, "{message}");
    }

    /// A storage that does not pass as it is takes changes: that is the
    /// admin being used to repair it.
    #[tokio::test]
    async fn test_admin_can_repair_a_broken_config() {
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        std::fs::write(
            file.path(),
            format!("{STORED}\n[locations.lost]\nupstream = \"u2\"\n"),
        )
        .unwrap();
        let (admin, manager) = new_admin_on(file.path(), "");

        // Still broken after this one, and taken all the same.
        let (status, message) = post(
            &admin,
            "/api/configs/location/other",
            r#"{"upstream":"u3"}"#,
        )
        .await;
        assert_eq!(204, status, "{message}");
        for (name, upstream) in [("lost", "u1"), ("other", "u1")] {
            let (status, message) = post(
                &admin,
                &format!("/api/configs/location/{name}"),
                &format!(r#"{{"upstream":"{upstream}"}}"#),
            )
            .await;
            assert_eq!(204, status, "{message}");
        }
        // Repaired, and from here on a change has to keep it that way.
        let config = manager.load_all().await.unwrap();
        assert_eq!(true, crate::validate::validate_stored(&config).is_ok());
        let (status, _) = post(
            &admin,
            "/api/configs/location/other",
            r#"{"upstream":"u3"}"#,
        )
        .await;
        assert_eq!(400, status);
    }

    /// Regression: a request without credentials counted as a failed
    /// login, and the lock was looked at before anything else. Ten of them
    /// - the page polling after its token ran out - locked the address out
    /// of the admin, the pages of the UI included.
    #[tokio::test]
    async fn test_admin_lock_counts_failed_logins_only() {
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        // spellchecker:off
        let (admin, _) = new_admin_on(
            file.path(),
            "path = \"/admin/\"\nauthorizations = [\"YWRtaW46MTIzMTIz\"]",
        );
        // spellchecker:on
        let status = async |path: &str, authorization: Option<&str>| {
            let header = authorization
                .map(|value| format!("Authorization: {value}\r\n"))
                .unwrap_or_default();
            let mut session = new_admin_session(&format!(
                "GET {path} HTTP/1.1\r\n{header}\r\n"
            ))
            .await;
            let mut ctx = Ctx::default();
            ctx.conn.remote_addr = Some("192.0.2.7".into());
            handle_request_admin(&admin, &mut session, &mut ctx)
                .await
                .unwrap()
                .map(|resp| resp.status.as_u16())
        };
        let token = || {
            let ts = pingap_core::now_sec();
            let mut hasher = Sha256::new();
            hasher.update(format!("admin:123123:{ts}").as_bytes());
            format!("{}:{ts}", hasher.finalize().encode_hex::<String>())
        };

        // Not logins: turned away, and not held against the address.
        for _ in 0..30 {
            assert_eq!(Some(401), status("/admin/api/basic", None).await);
        }
        assert_eq!(Some(200), status("/admin/api/basic", Some(&token())).await);

        // Failed logins are, up to the limit of ten.
        let wrong = format!("{}:{}", "0".repeat(64), pingap_core::now_sec());
        for _ in 0..10 {
            assert_eq!(
                Some(401),
                status("/admin/api/basic", Some(&wrong)).await
            );
        }
        assert_eq!(Some(403), status("/admin/api/basic", Some(&wrong)).await);
        assert_eq!(Some(403), status("/admin/api/basic", Some(&token())).await);
        // The lock is on the API. The pages still load, and what is not
        // under the admin's prefix was never its to refuse.
        assert_eq!(Some(200), status("/admin/", None).await);
        assert_eq!(None, status("/app/orders", None).await);
    }

    /// Regression: `/config-history/{category}` without the trailing name used
    /// to index past the end of the split url and panic the request task.
    #[tokio::test]
    async fn test_config_history_without_name() {
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        try_init_config_manager(&file.path().to_string_lossy()).unwrap();
        let admin = AdminServe::try_from(
            &toml::from_str::<PluginConf>(r#"category = "admin""#).unwrap(),
        )
        .unwrap();

        let mock_io = Builder::new()
            .read(b"GET /api/config-history/upstream HTTP/1.1\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let err =
            handle_request_admin(&admin, &mut session, &mut Ctx::default())
                .await
                .err()
                .unwrap();
        assert_eq!(
            true,
            err.to_string().contains("Url is invalid(no name)"),
            "unexpected error: {err}"
        );
    }

    /// The history of an entry where the configuration is one file: the
    /// versions of the entry, each once. A version of the file is kept
    /// for every change to anything in it, and most of them are changes
    /// to something else.
    #[tokio::test]
    async fn test_config_history_of_a_single_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        let document = |api: u8, web: u8| {
            format!(
                "[upstreams.api]\naddrs = [\"10.0.0.{api}:80\"]\n\n[upstreams.web]\naddrs = [\"10.0.1.{web}:80\"]\n"
            )
        };
        std::fs::write(&file, document(3, 2)).unwrap();
        let url = format!("{}?enable_history=true", file.to_string_lossy());
        let (admin, manager) = new_admin_on(std::path::Path::new(&url), "");
        assert_eq!(true, manager.support_history());
        // What the file was before each of four saves: `web` changed,
        // then `api` twice, then something that is neither.
        let history = dir.path().join("pingap.toml-history");
        for (at, api, web) in
            [(100, 1, 1), (200, 1, 2), (300, 2, 2), (400, 3, 2)]
        {
            std::fs::write(
                history.join(format!("pingap.toml-{at}")),
                document(api, web),
            )
            .unwrap();
        }
        let versions = async |name: &str| {
            let (code, body) = answer(
                &admin,
                "127.0.0.1:3018",
                &format!(
                    "GET /api/config-history/upstream/{name} HTTP/1.1\r\n\r\n"
                ),
            )
            .await;
            assert_eq!(200, code, "{body}");
            let data: serde_json::Value = serde_json::from_str(&body).unwrap();
            data["history"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| {
                    (
                        item["created_at"].as_u64().unwrap(),
                        item["data"]["addrs"][0].as_str().unwrap().to_string(),
                    )
                })
                .collect::<Vec<_>>()
        };
        // The newest first, with the time each was replaced at; what the
        // entry is now is not among them.
        assert_eq!(
            vec![
                (300, "10.0.0.2:80".to_string()),
                (200, "10.0.0.1:80".to_string())
            ],
            versions("api").await
        );
        assert_eq!(
            vec![(100, "10.0.1.1:80".to_string())],
            versions("web").await
        );
        // An entry the file never had.
        assert_eq!(true, versions("none").await.is_empty());
    }

    #[tokio::test]
    async fn test_quick_site_creates_entities_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let (admin, manager) = new_admin_on(dir.path(), "");

        let (code, body) = post(
            &admin,
            "/api/configs/quick-site",
            &serde_json::json!({
                "name": "blog",
                "domains": ["blog.example.com"],
                "upstreams": ["127.0.0.1:3000"],
                "addr": "127.0.0.1:18443",
                "tls_mode": "acme",
                "enable_reverse_proxy_headers": true,
                "enable_compression": true,
                "enable_security_headers": true
            })
            .to_string(),
        )
        .await;
        assert_eq!(201, code, "{body}");
        let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!("blog", resp["server"].as_str().unwrap());
        assert_eq!(true, resp["server_created"].as_bool().unwrap());
        assert_eq!("blog", resp["certificate"].as_str().unwrap());
        assert_eq!(2, resp["plugins"].as_array().unwrap().len());

        let stored = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        assert_eq!(
            vec!["127.0.0.1:3000".to_string()],
            stored.upstreams["blog"].addrs
        );
        assert_eq!(
            Some("blog.example.com".to_string()),
            stored.locations["blog"].host
        );
        assert_eq!(
            Some(true),
            stored.locations["blog"].enable_reverse_proxy_headers
        );
        assert_eq!(
            Some("lets_encrypt".to_string()),
            stored.certificates["blog"].acme
        );
        assert_eq!("127.0.0.1:18443", stored.servers["blog"].addr);
        assert_eq!(Some(true), stored.servers["blog"].global_certificates);
        assert_eq!(Some(true), stored.servers["blog"].enabled_h2);
        assert_eq!(true, stored.plugins.contains_key("blog-compression"));
        assert_eq!(true, stored.plugins.contains_key("blog-security-headers"));
    }

    #[tokio::test]
    async fn test_quick_site_existing_server_and_atomic_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let (admin, manager) = new_admin_on(dir.path(), "");

        let (code, body) = post(
            &admin,
            "/api/configs/quick-site",
            &serde_json::json!({
                "name": "site_a",
                "domains": ["a.example.com"],
                "upstreams": ["127.0.0.1:3001"],
                "addr": "127.0.0.1:18080",
                "tls_mode": "none"
            })
            .to_string(),
        )
        .await;
        assert_eq!(201, code, "{body}");

        // Attach a second site onto the existing server.
        let (code, body) = post(
            &admin,
            "/api/configs/quick-site",
            &serde_json::json!({
                "name": "site_b",
                "domains": ["b.example.com"],
                "upstreams": ["127.0.0.1:3002"],
                "existing_server": "site_a",
                "tls_mode": "none"
            })
            .to_string(),
        )
        .await;
        assert_eq!(201, code, "{body}");
        let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!("site_a", resp["server"].as_str().unwrap());
        assert_eq!(false, resp["server_created"].as_bool().unwrap());

        // Duplicate name must be refused without mutating stored config.
        let (code, body) = post(
            &admin,
            "/api/configs/quick-site",
            &serde_json::json!({
                "name": "site_b",
                "upstreams": ["127.0.0.1:3003"],
                "addr": "127.0.0.1:18081"
            })
            .to_string(),
        )
        .await;
        assert_eq!(400, code, "{body}");
        assert!(body.contains("already exists"), "{body}");

        // Invalid listen address must fail validation atomically (no partial upstream/location saved).
        let (code, body) = post(
            &admin,
            "/api/configs/quick-site",
            &serde_json::json!({
                "name": "broken",
                "upstreams": ["127.0.0.1:3004"],
                "addr": "not-a-valid-addr"
            })
            .to_string(),
        )
        .await;
        assert_eq!(400, code, "{body}");
        let stored = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        assert_eq!(false, stored.upstreams.contains_key("broken"));
        assert_eq!(false, stored.locations.contains_key("broken"));
        assert_eq!(
            vec!["site_a".to_string(), "site_b".to_string()],
            stored.servers["site_a"].locations.clone().unwrap()
        );
    }

    #[tokio::test]
    async fn test_quick_site_local_ca_success_and_rejections() {
        let dir = tempfile::tempdir().unwrap();
        let (admin, manager) = new_admin_on(dir.path(), "");

        // 1. Valid local_ca quick site -> 201 Created and persists local_ca/global_certificates/enabled_h2/reverse_proxy_headers.
        let payload = serde_json::to_vec(&serde_json::json!({
            "name": "local_vite",
            "domains": ["app.localhost"],
            "upstreams": ["127.0.0.1:5173"],
            "addr": "127.0.0.1:8443",
            "tls_mode": "local_ca"
        }))
        .unwrap();
        let created =
            admin.create_quick_site_from_bytes(&payload).await.unwrap();
        assert_eq!(201, created.status.as_u16());
        let resp: serde_json::Value =
            serde_json::from_slice(&created.body).unwrap();
        assert_eq!("local_vite", resp["server"].as_str().unwrap());
        assert_eq!("local_vite", resp["certificate"].as_str().unwrap());

        let stored = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        assert_eq!(Some(true), stored.certificates["local_vite"].local_ca);
        assert_eq!(
            Some("app.localhost".to_string()),
            stored.certificates["local_vite"].domains
        );
        assert_eq!("127.0.0.1:8443", stored.servers["local_vite"].addr);
        assert_eq!(
            Some(true),
            stored.servers["local_vite"].global_certificates
        );
        assert_eq!(Some(true), stored.servers["local_vite"].enabled_h2);
        assert_eq!(
            Some(true),
            stored.locations["local_vite"].enable_reverse_proxy_headers
        );
        assert_eq!(
            vec!["127.0.0.1:5173".to_string()],
            stored.upstreams["local_vite"].addrs
        );

        // 2. local_ca with empty domains fails cleanly (400) without mutating stored config.
        let empty_domains_payload = serde_json::to_vec(&serde_json::json!({
            "name": "local_empty",
            "domains": [],
            "upstreams": ["127.0.0.1:5173"],
            "addr": "127.0.0.1:8444",
            "tls_mode": "local_ca"
        }))
        .unwrap();
        let empty_err = admin
            .create_quick_site_from_bytes(&empty_domains_payload)
            .await
            .unwrap_err();
        let empty_http = super::config_error_response(&empty_err);
        assert_eq!(400, empty_http.status.as_u16());

        // 3. local_ca with public domain fails validate_stored cleanly (400).
        let public_domain_payload = serde_json::to_vec(&serde_json::json!({
            "name": "local_public",
            "domains": ["example.com"],
            "upstreams": ["127.0.0.1:5173"],
            "addr": "127.0.0.1:8445",
            "tls_mode": "local_ca"
        }))
        .unwrap();
        let pub_err = admin
            .create_quick_site_from_bytes(&public_domain_payload)
            .await
            .unwrap_err();
        let pub_http = super::config_error_response(&pub_err);
        assert_eq!(400, pub_http.status.as_u16());

        // 4. Unknown tls_mode mentions local_ca in the error message.
        let bad_mode_payload = serde_json::to_vec(&serde_json::json!({
            "name": "local_bad_mode",
            "domains": ["app.localhost"],
            "upstreams": ["127.0.0.1:5173"],
            "tls_mode": "bogus"
        }))
        .unwrap();
        let bad_err = admin
            .create_quick_site_from_bytes(&bad_mode_payload)
            .await
            .unwrap_err();
        let bad_http = super::config_error_response(&bad_err);
        assert_eq!(400, bad_http.status.as_u16());
        assert!(
            String::from_utf8_lossy(&bad_http.body)
                .contains("expected none, acme, local_ca, or custom")
        );

        let after = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        assert_eq!(false, after.certificates.contains_key("local_empty"));
        assert_eq!(false, after.certificates.contains_key("local_public"));
        assert_eq!(false, after.upstreams.contains_key("local_public"));
    }

    #[tokio::test]
    async fn test_debug_route_match_simulator() {
        let dir = tempfile::tempdir().unwrap();
        let toml = r#"
[upstreams.api_up]
addrs = ["127.0.0.1:9001"]

[locations.api_canary]
upstream = "api_up"
fallback_upstream = "api_up"
host = "api.example.com"
path = "/v1"
match_headers = ["x-canary:yes"]
rewrite = "^/v1/(.*) /$1"
plugins = ["pingap:requestId"]
weight = 2000

[locations.api_default]
upstream = "api_up"
host = "api.example.com"
path = "/v1"
weight = 1000

[servers.edge]
addr = "0.0.0.0:8080"
locations = ["api_canary", "api_default"]
"#;
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, toml).unwrap();
        let (admin, manager) = new_admin_on(&file, "");
        let cfg = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        manager.set_current_config(cfg.clone());
        let _sim_lock = super::ROUTE_SIM_TEST_LOCK.lock().await;
        crate::locations::try_init_locations(&cfg.locations).unwrap();
        crate::server_locations::try_init_server_locations(
            &cfg.servers,
            &cfg.locations,
        )
        .unwrap();

        let (code, body) = post(
            &admin,
            "/api/debug/route-match",
            &serde_json::json!({
                "server": "edge",
                "method": "GET",
                "host": "api.example.com:443",
                "path": "/v1//users",
                "query": "page=1",
                "headers": {"x-canary": "yes"}
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, code, "{body}");
        let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!("edge", resp["server"].as_str().unwrap());
        assert_eq!("/v1/users", resp["normalized_path"].as_str().unwrap());
        assert_eq!("api_canary", resp["matched"]["name"].as_str().unwrap());
        // Matching uses the normalized path, while rewrite applies to the raw request URI.
        assert_eq!(
            "//users?page=1",
            resp["matched"]["rewritten_uri"].as_str().unwrap()
        );
        assert_eq!(
            "shadowed_by_higher_priority",
            resp["candidates"][1]["reason"].as_str().unwrap()
        );
    }

    #[tokio::test]
    async fn test_debug_route_match_simulator_method_predicate_tie_breaking() {
        let dir = tempfile::tempdir().unwrap();
        let toml = r#"
[upstreams.writer_up]
addrs = ["127.0.0.1:9001"]

[upstreams.reader_up]
addrs = ["127.0.0.1:9002"]

[locations.items_all]
upstream = "writer_up"
host = "api.example.com"
path = "/v1/items"

[locations.items_read]
upstream = "reader_up"
host = "api.example.com"
path = "/v1/items"
match_methods = ["GET", "HEAD"]

[servers.edge]
addr = "0.0.0.0:8080"
locations = ["items_all", "items_read"]
"#;
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, toml).unwrap();
        let (admin, manager) = new_admin_on(&file, "");
        let cfg = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        manager.set_current_config(cfg.clone());
        let _sim_lock = super::ROUTE_SIM_TEST_LOCK.lock().await;
        crate::locations::try_init_locations(&cfg.locations).unwrap();
        crate::server_locations::try_init_server_locations(
            &cfg.servers,
            &cfg.locations,
        )
        .unwrap();

        let (code, get_body) = post(
            &admin,
            "/api/debug/route-match",
            &serde_json::json!({
                "server": "edge",
                "method": "GET",
                "host": "api.example.com",
                "path": "/v1/items/42"
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, code, "{get_body}");
        let get_resp: serde_json::Value =
            serde_json::from_str(&get_body).unwrap();
        assert_eq!("items_read", get_resp["matched"]["name"].as_str().unwrap());
        assert_eq!(
            "shadowed_by_higher_priority",
            get_resp["candidates"][1]["reason"].as_str().unwrap()
        );

        let (code, post_body) = post(
            &admin,
            "/api/debug/route-match",
            &serde_json::json!({
                "server": "edge",
                "method": "POST",
                "host": "api.example.com",
                "path": "/v1/items/42"
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, code, "{post_body}");
        let post_resp: serde_json::Value =
            serde_json::from_str(&post_body).unwrap();
        assert_eq!("items_all", post_resp["matched"]["name"].as_str().unwrap());
        assert_eq!(
            "conditions_mismatch",
            post_resp["candidates"][0]["reason"].as_str().unwrap()
        );
    }

    #[tokio::test]
    async fn test_debug_recent_events_api() {
        let dir = tempfile::tempdir().unwrap();
        let (admin, _) = new_admin_on(dir.path(), "");
        pingap_core::record_recent_event(pingap_core::RecentEvent {
            kind: pingap_core::RecentEventKind::DryRun,
            location: Some("loc_limit".to_string()),
            category: Some("limit".to_string()),
            message: "rate limit dry-run".to_string(),
            ..Default::default()
        });

        let (code, body) = answer(
            &admin,
            "127.0.0.1:3018",
            "GET /api/debug/events?kind=dry_run&limit=10 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(200, code, "{body}");
        let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
        let events = resp["events"].as_array().unwrap();
        assert_eq!(false, events.is_empty());
        assert_eq!("dry_run", events[0]["kind"].as_str().unwrap());

        pingap_core::record_recent_event(pingap_core::RecentEvent {
            kind: pingap_core::RecentEventKind::Slow,
            server: Some("web".to_string()),
            category: Some("api".to_string()),
            status: Some(200),
            message: "upstream backend 127.0.0.1:9000 header latency 250ms exceeded threshold 100ms".to_string(),
            ..Default::default()
        });
        let (code, body) = answer(
            &admin,
            "127.0.0.1:3018",
            "GET /api/debug/events?kind=slow&limit=10 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(200, code, "{body}");
        let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!("slow", resp["events"][0]["kind"].as_str().unwrap());

        pingap_core::record_recent_event(pingap_core::RecentEvent {
            kind: pingap_core::RecentEventKind::StreamError,
            server: Some("pg".to_string()),
            category: Some("pg_pool".to_string()),
            message: "stream pg: connect_failed backend=10.0.0.2:5432"
                .to_string(),
            ..Default::default()
        });
        let (code, body) = answer(
            &admin,
            "127.0.0.1:3018",
            "GET /api/debug/events?kind=stream_error&limit=10 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(200, code, "{body}");
        let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!("stream_error", resp["events"][0]["kind"].as_str().unwrap());

        let (bad_code, _) = answer(
            &admin,
            "127.0.0.1:3018",
            "GET /api/debug/events?kind=unknown HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(400, bad_code);
    }

    #[tokio::test]
    async fn test_convert_config_api() {
        let dir = tempfile::tempdir().unwrap();
        let (admin, _) = new_admin_on(dir.path(), "");

        let (code, body) = post(
            &admin,
            "/api/convert-config",
            &serde_json::json!({
                "format": "nginx",
                "content": "server { listen 80; server_name app.local; location / { proxy_pass http://127.0.0.1:3000; } }"
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, code, "{body}");
        let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            true,
            resp["toml"].as_str().unwrap().contains("127.0.0.1:3000")
        );

        let (bad_code, _) = post(
            &admin,
            "/api/convert-config",
            &serde_json::json!({
                "format": "haproxy",
                "content": "frontend http-in"
            })
            .to_string(),
        )
        .await;
        assert_eq!(400, bad_code);
    }

    #[tokio::test]
    async fn test_apply_plugin_preset_access_list_and_templates() {
        let dir = tempfile::tempdir().unwrap();
        let toml = r#"
[upstreams.app_up]
addrs = ["127.0.0.1:9100"]

[plugins.existing_cors]
category = "cors"
allow_origin = "*"

[locations.admin_panel]
upstream = "app_up"
path = "/admin"
plugins = ["existing_cors"]

[locations.reports]
upstream = "app_up"
path = "/reports"
"#;
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, toml).unwrap();
        let (admin, manager) = new_admin_on(&file, "");

        // 1. Create an Access List bundle, save as template, and prepend to locations.
        let (code, body) = post(
            &admin,
            "/api/configs/apply-plugin-preset",
            &serde_json::json!({
                "save_preset_name": "corp-acl",
                "save_preset_description": "Internal admin access list",
                "plugins": [
                    {
                        "name": "corp-ip-allow",
                        "config": {
                            "category": "ip_restriction",
                            "type": "allow",
                            "ip_list": ["127.0.0.1", "10.0.0.0/8"]
                        }
                    },
                    {
                        "name": "corp-basic-auth",
                        "config": {
                            "category": "basic_auth",
                            "authorizations": ["YWxpY2U6czNjcmV0"]
                        }
                    },
                    {
                        "name": "corp-sec-headers",
                        "config": {
                            "category": "response_headers",
                            "preset": "security",
                            "always": true
                        }
                    }
                ],
                "locations": ["admin_panel", "reports"],
                "position": "prepend"
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, code, "{body}");
        let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!("corp-acl", resp["saved_preset"].as_str().unwrap());
        assert_eq!(3, resp["created_plugins"].as_array().unwrap().len());
        assert_eq!(2, resp["updated_locations"].as_array().unwrap().len());

        let stored = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        assert_eq!(
            vec![
                "corp-ip-allow".to_string(),
                "corp-basic-auth".to_string(),
                "corp-sec-headers".to_string(),
                "existing_cors".to_string(),
            ],
            stored.locations["admin_panel"].plugins.clone().unwrap()
        );
        assert_eq!(
            vec![
                "corp-ip-allow".to_string(),
                "corp-basic-auth".to_string(),
                "corp-sec-headers".to_string(),
            ],
            stored.locations["reports"].plugins.clone().unwrap()
        );
        let tpl = &stored.storages["corp-acl"];
        assert_eq!("plugin_preset", tpl.category);
        assert!(tpl.value.contains("corp-ip-allow"));

        // 2. Re-applying with append reuses plugins without duplicating them on admin_panel,
        // and adding a new existing plugin appends in order.
        let (code, body) = post(
            &admin,
            "/api/configs/apply-plugin-preset",
            &serde_json::json!({
                "plugin_names": ["corp-ip-allow", "existing_cors"],
                "locations": ["admin_panel", "reports"],
                "position": "append"
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, code, "{body}");
        let stored = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        assert_eq!(
            vec![
                "corp-ip-allow".to_string(),
                "corp-basic-auth".to_string(),
                "corp-sec-headers".to_string(),
                "existing_cors".to_string(),
            ],
            stored.locations["admin_panel"].plugins.clone().unwrap()
        );
        assert_eq!(
            vec![
                "corp-ip-allow".to_string(),
                "corp-basic-auth".to_string(),
                "corp-sec-headers".to_string(),
                "existing_cors".to_string(),
            ],
            stored.locations["reports"].plugins.clone().unwrap()
        );

        // 3. Invalid plugin config must reject atomically without mutating storage.
        let (bad_code, bad_body) = post(
            &admin,
            "/api/configs/apply-plugin-preset",
            &serde_json::json!({
                "plugins": [
                    {
                        "name": "bad-uri-block",
                        "config": {
                            "category": "uri_block",
                            "presets": ["does_not_exist"]
                        }
                    }
                ],
                "locations": ["reports"]
            })
            .to_string(),
        )
        .await;
        assert_eq!(400, bad_code, "{bad_body}");
        let stored_after = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        assert_eq!(false, stored_after.plugins.contains_key("bad-uri-block"));

        // 4. Unknown location fails atomically.
        let (missing_loc_code, _) = post(
            &admin,
            "/api/configs/apply-plugin-preset",
            &serde_json::json!({
                "plugin_names": ["existing_cors"],
                "locations": ["no_such_location"]
            })
            .to_string(),
        )
        .await;
        assert_eq!(400, missing_loc_code);
    }

    #[tokio::test]
    async fn test_apply_plugin_preset_readonly_forbidden() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(
            &file,
            "[upstreams.u]\naddrs = [\"127.0.0.1:8080\"]\n[locations.l]\nupstream = \"u\"\npath = \"/\"\n",
        )
        .unwrap();
        let (admin, _) = new_admin_on(
            &file,
            r#"
authorizations = ["dXNlcjpwYXNz"]
readonly_authorizations = ["cmVhZDpwYXNz"]
"#,
        );
        let now = pingap_core::now_sec();
        let mut hasher = Sha256::new();
        hasher.update(format!("read:pass:{now}").as_bytes());
        let token: String = hasher.finalize().encode_hex();
        let auth = format!("{token}:{now}");
        let body = serde_json::json!({
            "plugins": [{
                "name": "ro-test",
                "config": {"category": "response_headers", "preset": "security"}
            }],
            "locations": ["l"]
        })
        .to_string();
        let req = format!(
            "POST /api/configs/apply-plugin-preset HTTP/1.1\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (status, _) = answer(&admin, "127.0.0.1:3018", &req).await;
        assert_eq!(403, status);
    }

    #[tokio::test]
    async fn test_admin_stream_crud_and_readonly() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(
            &file,
            r#"
[upstreams.tcp_up]
addrs = ["127.0.0.1:9001"]

[locations.root]
upstream = "tcp_up"
path = "/"

[servers.web]
addr = "127.0.0.1:18080"
locations = ["root"]
"#,
        )
        .unwrap();
        let (admin, manager) = new_admin_on(&file, "");

        let (code, body) = post(
            &admin,
            "/api/configs/stream/tls_mux",
            &serde_json::json!({
                "addr": "127.0.0.1:19443",
                "upstream": "tcp_up",
                "sni_routes": {
                    "alpha.test": "tcp_up",
                    "*.beta.test": "tcp_up"
                },
                "idle_timeout": "30s",
                "proxy_protocol": false
            })
            .to_string(),
        )
        .await;
        assert_eq!(
            true,
            (200..300).contains(&code),
            "status={code} body={body}"
        );

        let (get_code, get_body) = answer(
            &admin,
            "127.0.0.1:3018",
            "GET /api/configs/stream HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(200, get_code, "{get_body}");
        let listed: serde_json::Value =
            serde_json::from_str(&get_body).unwrap();
        assert_eq!("127.0.0.1:19443", listed["tls_mux"]["addr"]);

        // Reject listen port collision with L7 server.
        let (bad_port, _) = post(
            &admin,
            "/api/configs/stream/bad_port",
            &serde_json::json!({
                "addr": "127.0.0.1:18080",
                "upstream": "tcp_up"
            })
            .to_string(),
        )
        .await;
        assert_eq!(400, bad_port);

        // Reject unknown upstream reference.
        let (bad_up, _) = post(
            &admin,
            "/api/configs/stream/bad_up",
            &serde_json::json!({
                "addr": "127.0.0.1:19444",
                "upstream": "missing_up"
            })
            .to_string(),
        )
        .await;
        assert_eq!(400, bad_up);

        // Reject invalid CIDR in allow_ips.
        let (bad_cidr, _) = post(
            &admin,
            "/api/configs/stream/bad_cidr",
            &serde_json::json!({
                "addr": "127.0.0.1:19445",
                "upstream": "tcp_up",
                "allow_ips": ["not-a-cidr"]
            })
            .to_string(),
        )
        .await;
        assert_eq!(400, bad_cidr);

        // Update existing stream and delete it cleanly.
        let (upd_code, upd_body) = post(
            &admin,
            "/api/configs/stream/tls_mux",
            &serde_json::json!({
                "addr": "127.0.0.1:19443",
                "upstream": "tcp_up",
                "sni_routes": { "alpha.test": "tcp_up" },
                "remark": "updated stream"
            })
            .to_string(),
        )
        .await;
        assert_eq!(true, (200..300).contains(&upd_code), "{upd_body}");
        let stored = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        assert_eq!(
            Some("updated stream"),
            stored.streams["tls_mux"].remark.as_deref()
        );
        assert_eq!(false, stored.streams.contains_key("bad_port"));
        assert_eq!(false, stored.streams.contains_key("bad_up"));
        assert_eq!(false, stored.streams.contains_key("bad_cidr"));

        let (del_code, del_body) = answer(
            &admin,
            "127.0.0.1:3018",
            "DELETE /api/configs/stream/tls_mux HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(true, (200..300).contains(&del_code), "{del_body}");
        let (after_code, after_body) = answer(
            &admin,
            "127.0.0.1:3018",
            "GET /api/configs/stream HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(200, after_code);
        let after_json: serde_json::Value =
            serde_json::from_str(&after_body).unwrap();
        assert_eq!(true, after_json.get("tls_mux").is_none());

        // Readonly user is forbidden from creating/updating streams.
        let (ro_admin, _) = new_admin_on(
            &file,
            r#"
authorizations = ["dXNlcjpwYXNz"]
readonly_authorizations = ["cmVhZDpwYXNz"]
"#,
        );
        let now = pingap_core::now_sec();
        let mut hasher = Sha256::new();
        hasher.update(format!("read:pass:{now}").as_bytes());
        let token: String = hasher.finalize().encode_hex();
        let auth = format!("{token}:{now}");
        let ro_body = serde_json::json!({
            "addr": "127.0.0.1:19446",
            "upstream": "tcp_up"
        })
        .to_string();
        let ro_req = format!(
            "POST /api/configs/stream/ro_test HTTP/1.1\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{ro_body}",
            ro_body.len()
        );
        let (ro_status, _) = answer(&ro_admin, "127.0.0.1:3018", &ro_req).await;
        assert_eq!(403, ro_status);
    }

    #[tokio::test]
    async fn test_readonly_masks_configs_and_history_while_rw_stays_raw() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        let make_doc =
            |jwt_sec: &str, frag_sec: &str, wh_sec: &str, env_ref_val: &str| {
                format!(
                    r#"
[basic]
name = "pingap"
error_template = "{env_ref_val}"
webhook = "https://hook.test/send?key=wh-url-sec"
webhook_secret = "{wh_sec}"
webhook_headers = ["Authorization: Bearer wh-hdr-tok", "X-Env: prod"]

[upstreams.u1]
addrs = ["127.0.0.1:5000"]
health_check = "http://admin:up-hc-pass@127.0.0.1:5000/ping"
client_cert = "-----BEGIN CERTIFICATE-----\nUPCERT\n-----END CERTIFICATE-----"
client_key = "-----BEGIN PRIVATE KEY-----\nUPKEY\n-----END PRIVATE KEY-----"

[locations.l1]
upstream = "u1"
path = "/api"
proxy_set_headers = ["Authorization: Bearer loc-auth-tok", "X-App: demo"]

[plugins.jwt_auth]
category = "jwt"
secret = "{jwt_sec}"
header = "Authorization"

[certificates.site]
domains = "example.com"
tls_cert = "-----BEGIN CERTIFICATE-----\nSITECERT\n-----END CERTIFICATE-----"
tls_key = "-----BEGIN PRIVATE KEY-----\nSITEKEY\n-----END PRIVATE KEY-----"
acme_eab_hmac = "eab-hmac-raw"

[storages.frag]
category = "config"
value = "read_timeout = \"7s\"\nsecret = \"{frag_sec}\""
secret = "storage-aes-raw"
"#
                )
            };
        std::fs::write(
            &file,
            make_doc(
                "jwt-current",
                "frag-current",
                "wh-secret-raw",
                "resolved-ref-secret",
            ),
        )
        .unwrap();
        let url = format!("{}?enable_history=true", file.to_string_lossy());
        let b64 = pingap_util::base64_encode;
        let (admin, manager) = new_admin_on(
            std::path::Path::new(&url),
            &format!(
                "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]\ntokens = [\"{}\"]\nreadonly_tokens = [\"{}\"]",
                b64("alice:pw-a"),
                b64("bob:pw-b"),
                token_entry("rw", "tok-rw"),
                token_entry("ro", "tok-ro"),
            ),
        );
        let mut current = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(true)
            .unwrap();
        current.referenced.insert("resolved-ref-secret".to_string());
        manager.set_current_config(current);

        let history = dir.path().join("pingap.toml-history");
        std::fs::create_dir_all(&history).unwrap();
        std::fs::write(
            history.join("pingap.toml-100"),
            make_doc(
                "jwt-old-1",
                "frag-old-1",
                "wh-secret-old",
                "resolved-ref-secret",
            ),
        )
        .unwrap();

        let get_with = async |path: &str, auth: &str| {
            let (code, body) = answer(
                &admin,
                "127.0.0.1:3018",
                &format!(
                    "GET {path} HTTP/1.1\r\nAuthorization: {auth}\r\n\r\n"
                ),
            )
            .await;
            assert_eq!(200, code, "{path}: {body}");
            body
        };

        let rw_auth = signed("alice", "pw-a");
        let ro_auth = signed("bob", "pw-b");
        let ro_token = "Bearer tok-ro";

        let secrets = [
            "jwt-current",
            "wh-url-sec",
            "wh-secret-raw",
            "wh-hdr-tok",
            "up-hc-pass",
            "UPCERT",
            "UPKEY",
            "loc-auth-tok",
            "SITECERT",
            "SITEKEY",
            "eab-hmac-raw",
            "frag-current",
            "storage-aes-raw",
        ];

        // RW sees raw values across /configs/full, /configs/*, and /config-history/*.
        let rw_full = get_with("/api/configs/full", &rw_auth).await;
        for sec in secrets {
            assert_eq!(true, rw_full.contains(sec), "RW full missing {sec}");
        }
        let rw_toml = get_with("/api/configs/toml", &rw_auth).await;
        assert_eq!(true, rw_toml.contains("jwt-current"));
        assert_eq!(true, rw_toml.contains("frag-current"));
        let rw_hist =
            get_with("/api/config-history/plugin/jwt_auth", &rw_auth).await;
        assert_eq!(true, rw_hist.contains("jwt-old-1"), "{rw_hist}");

        // Read-only (both user and token) sees crc32:... masked values everywhere.
        for ro in [&ro_auth, ro_token] {
            let ro_full_raw = get_with("/api/configs/full", ro).await;
            let ro_full: serde_json::Value =
                serde_json::from_str(&ro_full_raw).unwrap();
            for field in ["full", "original", "hcl", "kdl"] {
                let text = ro_full[field].as_str().unwrap();
                assert_eq!(true, text.contains("crc32:"), "{field}: {text}");
                for sec in secrets {
                    assert_eq!(
                        false,
                        text.contains(sec),
                        "{field} leaked {sec}: {text}"
                    );
                }
            }
            for path in [
                "/api/configs/plugin",
                "/api/configs/certificate",
                "/api/configs/upstream",
                "/api/configs/location",
                "/api/configs/toml",
            ] {
                let body = get_with(path, ro).await;
                assert_eq!(true, body.contains("crc32:"), "{path}: {body}");
                for sec in secrets {
                    assert_eq!(
                        false,
                        body.contains(sec),
                        "{path} leaked {sec}: {body}"
                    );
                }
            }

            let ro_hist_plugin =
                get_with("/api/config-history/plugin/jwt_auth", ro).await;
            assert_eq!(false, ro_hist_plugin.contains("jwt-old-1"));
            assert_eq!(true, ro_hist_plugin.contains("crc32:"));

            let ro_hist_storage =
                get_with("/api/config-history/storage/frag", ro).await;
            assert_eq!(false, ro_hist_storage.contains("frag-old-1"));
            assert_eq!(false, ro_hist_storage.contains("storage-aes-raw"));
            assert_eq!(true, ro_hist_storage.contains("read_timeout"));
            assert_eq!(true, ro_hist_storage.contains("crc32:"));

            let ro_hist_basic =
                get_with("/api/config-history/basic/", ro).await;
            assert_eq!(
                true,
                ro_hist_basic.contains("pingap"),
                "{ro_hist_basic}"
            );
            assert_eq!(
                false,
                ro_hist_basic.contains("resolved-ref-secret"),
                "{ro_hist_basic}"
            );
            assert_eq!(false, ro_hist_basic.contains("wh-secret-old"));
            assert_eq!(false, ro_hist_basic.contains("wh-secret-raw"));
            assert_eq!(true, ro_hist_basic.contains("crc32:"));
        }
    }

    #[tokio::test]
    async fn test_admin_dry_run_and_configs_diff() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, STORED).unwrap();
        let (admin, _) = new_admin_on(&file, "");
        let stored_before = std::fs::read_to_string(&file).unwrap();

        // 1. Invalid dry_run requests return 400 and leave storage untouched.
        let cache_dir = dir.path().join("dry_run_cache");
        for (path, body) in [
            (
                "/api/configs/location/bad?dry_run=1",
                r#"{"upstream":"u1","path":"~ ^/api/("}"#.to_string(),
            ),
            (
                "/api/configs/location/lost?dry_run=true",
                r#"{"upstream":"missing_up"}"#.to_string(),
            ),
            (
                "/api/configs/plugin/c?dry_run=1",
                format!(
                    r#"{{"category":"cache","directory":"{}?inactive=1m","max_ttl":"bad"}}"#,
                    cache_dir.display()
                ),
            ),
            (
                "/api/configs/import?dry_run=1",
                "[locations.bad]\nupstream = \"missing_up\"\n".to_string(),
            ),
            (
                "/api/configs/diff",
                "[locations.bad]\nupstream = \"missing_up\"\n".to_string(),
            ),
        ] {
            let (code, message) = post(&admin, path, &body).await;
            assert_eq!(400, code, "{path}: {message}");
            assert_eq!(false, cache_dir.exists(), "{path}");
            assert_eq!(
                stored_before,
                std::fs::read_to_string(&file).unwrap(),
                "{path}"
            );
        }

        // 2. Valid dry_run on POST /configs/:category/:name returns 200 with diff and masked secrets.
        let (code, body) = post(
            &admin,
            "/api/configs/upstream/u2?dry_run=1",
            r#"{"addrs":["127.0.0.1:5002"]}"#,
        )
        .await;
        assert_eq!(200, code, "{body}");
        let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(true, resp["valid"].as_bool().unwrap());
        assert_eq!(
            vec!["upstream"],
            resp["updated_categories"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect::<Vec<_>>()
        );
        let diff_text = resp["diff"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            true,
            diff_text.contains("++ [ADDED] upstream:u2"),
            "{diff_text}"
        );
        assert!(resp.get("restart_unsupported").is_some());
        assert_eq!(stored_before, std::fs::read_to_string(&file).unwrap());

        // Dry run with a secret plugin must mask the secret in diff.
        let (code, body) = post(
            &admin,
            "/api/configs/plugin/jwt_auth?dry_run=true",
            r#"{"category":"jwt","secret":"super-secret-value","header":"Authorization"}"#,
        )
        .await;
        assert_eq!(200, code, "{body}");
        assert_eq!(false, body.contains("super-secret-value"), "{body}");
        assert_eq!(stored_before, std::fs::read_to_string(&file).unwrap());

        // 3. Valid POST /configs/import?dry_run=1 and POST /configs/diff (TOML, HCL, KDL).
        let candidate_toml = r#"[basic]
name = "pingap"
threads = 4

[upstreams.u1]
addrs = ["127.0.0.1:6000"]

[locations.l1]
upstream = "u1"
path = "/api"
"#;
        for path in ["/api/configs/import?dry_run=1", "/api/configs/diff"] {
            let (code, body) = post(&admin, path, candidate_toml).await;
            assert_eq!(200, code, "{path}: {body}");
            let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(true, resp["valid"].as_bool().unwrap());
            let cats: Vec<&str> = resp["updated_categories"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            assert_eq!(vec!["basic", "upstream"], cats);
            let diff_lines = resp["diff"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect::<Vec<_>>()
                .join("\n");
            assert_eq!(
                true,
                diff_lines.contains("[MODIFIED] basic"),
                "{diff_lines}"
            );
            assert_eq!(
                true,
                diff_lines.contains("[MODIFIED] upstream:u1"),
                "{diff_lines}"
            );
            assert_eq!(stored_before, std::fs::read_to_string(&file).unwrap());
        }

        // HCL payload on POST /configs/diff.
        let candidate_hcl = r#"
basic {
  name = "pingap"
  threads = 2
}

upstream "u1" {
  addrs = ["127.0.0.1:5000"]
}

upstream "u_hcl" {
  addrs = ["127.0.0.1:7000"]
}

location "l1" {
  upstream = "u1"
  path = "/api"
}
"#;
        let (code, body) =
            post(&admin, "/api/configs/diff", candidate_hcl).await;
        assert_eq!(200, code, "{body}");
        assert_eq!(true, body.contains("upstream:u_hcl"), "{body}");
        assert_eq!(stored_before, std::fs::read_to_string(&file).unwrap());

        // KDL payload on POST /configs/diff.
        let candidate_kdl = r#"
basic {
    name "pingap"
    threads 2
}
upstream "u1" {
    addrs "127.0.0.1:5000"
}
upstream "u_kdl" {
    addrs "127.0.0.1:7001"
}
location "l1" {
    upstream "u1"
    path "/api"
}
"#;
        let (code, body) =
            post(&admin, "/api/configs/diff", candidate_kdl).await;
        assert_eq!(200, code, "{body}");
        assert_eq!(true, body.contains("upstream:u_kdl"), "{body}");
        assert_eq!(stored_before, std::fs::read_to_string(&file).unwrap());
    }

    #[tokio::test]
    async fn test_admin_diff_reports_restart_required_and_left_for_restart() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        let base = r#"[basic]
name = "pingap"
threads = 2
log_level = "info"

[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[locations.l1]
upstream = "u1"
path = "/api"

[locations.l2]
upstream = "u1"
path = "/v2"

[servers.main]
addr = "127.0.0.1:18080"
locations = ["l1"]
"#;
        std::fs::write(&file, base).unwrap();
        let (admin, _) = new_admin_on(&file, "");

        // 1. Hot-reloadable changes (server.locations + upstream.addrs + log_level):
        // restart_required == false and left_for_restart == [].
        let (code, body) = post(
            &admin,
            "/api/configs/server/main?dry_run=1",
            r#"{"addr":"127.0.0.1:18080","locations":["l1","l2"]}"#,
        )
        .await;
        assert_eq!(200, code, "{body}");
        let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(false, resp["restart_required"].as_bool().unwrap());
        assert_eq!(
            true,
            resp["left_for_restart"].as_array().unwrap().is_empty()
        );

        let (code, body) = post(
            &admin,
            "/api/configs/upstream/u1?dry_run=1",
            r#"{"addrs":["127.0.0.1:5001"]}"#,
        )
        .await;
        assert_eq!(200, code, "{body}");
        let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(false, resp["restart_required"].as_bool().unwrap());
        assert_eq!(
            true,
            resp["left_for_restart"].as_array().unwrap().is_empty()
        );

        // 2. Listener addr change via dry_run: restart_required == true.
        let (code, body) = post(
            &admin,
            "/api/configs/server/main?dry_run=1",
            r#"{"addr":"127.0.0.1:18081","locations":["l1"]}"#,
        )
        .await;
        assert_eq!(200, code, "{body}");
        let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(true, resp["restart_required"].as_bool().unwrap());
        let left = resp["left_for_restart"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(true, left.contains("127.0.0.1:18081"), "{left}");

        // 3. Full diff with threads + basic.sentry secret: restart_required == true
        // and secrets remain masked in both diff and left_for_restart.
        let candidate = r#"[basic]
name = "pingap"
threads = 4
log_level = "debug"
sentry = "https://super-secret-dsn-key@sentry.io/42"

[upstreams.u1]
addrs = ["127.0.0.1:5001"]

[locations.l1]
upstream = "u1"
path = "/api"

[locations.l2]
upstream = "u1"
path = "/v2"

[servers.main]
addr = "127.0.0.1:18082"
locations = ["l1", "l2"]
"#;
        let (code, body) = post(&admin, "/api/configs/diff", candidate).await;
        assert_eq!(200, code, "{body}");
        assert_eq!(false, body.contains("super-secret-dsn-key"), "{body}");
        let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(true, resp["restart_required"].as_bool().unwrap());
        let left = resp["left_for_restart"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(true, left.contains("threads = 4"), "{left}");
        assert_eq!(true, left.contains("127.0.0.1:18082"), "{left}");
        assert_eq!(false, left.contains("log_level"), "{left}");
        assert_eq!(false, left.contains("upstream:u1"), "{left}");
    }

    #[tokio::test]
    async fn test_admin_config_snapshots_lifecycle_dedup_eviction_and_masking()
    {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, "").unwrap();

        let b64 = pingap_util::base64_encode;
        let (admin, manager) = new_admin_on(
            &file,
            &format!(
                "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]",
                b64("alice:pw-a"),
                b64("bob:pw-b"),
            ),
        );
        let rw_auth = signed("alice", "pw-a");
        let ro_auth = signed("bob", "pw-b");

        let req_with = async |method: &str,
                              path: &str,
                              auth: &str,
                              body: &str| {
            let req = format!(
                "{method} {path} HTTP/1.1\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            answer(&admin, "127.0.0.1:3018", &req).await
        };

        // 1. Empty stored config cannot create a manual snapshot.
        let (code, _) = req_with(
            "POST",
            "/api/configs/snapshots",
            &rw_auth,
            r#"{"remark":"empty"}"#,
        )
        .await;
        assert_eq!(400, code);

        // Write initial config containing a secret so masking can also be verified.
        let initial = r#"[basic]
name = "pingap"
webhook_secret = "wh-snap-secret"

[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[locations.l1]
upstream = "u1"
path = "/api"

[plugins.jwt_auth]
category = "jwt"
secret = "jwt-snap-secret"
header = "Authorization"
"#;
        std::fs::write(&file, initial).unwrap();

        // 2. Manual snapshot with remark + empty-body manual snapshot.
        let (code, body) = req_with(
            "POST",
            "/api/configs/snapshots",
            &rw_auth,
            r#"{"remark":"baseline"}"#,
        )
        .await;
        assert_eq!(200, code, "{body}");
        let snap1: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!("manual", snap1["source"]);
        assert_eq!("baseline", snap1["remark"]);
        assert_eq!(12, snap1["hash"].as_str().unwrap().len());
        assert!(snap1["lines"].as_u64().unwrap() > 0);
        assert!(snap1["toml"].as_str().unwrap().contains("jwt-snap-secret"));

        // Readonly cannot POST /api/configs/snapshots.
        let (ro_post, _) =
            req_with("POST", "/api/configs/snapshots", &ro_auth, "").await;
        assert_eq!(403, ro_post);

        // 3. Invalid update must not record a spurious before_update snapshot.
        let (bad_upd, _) = req_with(
            "POST",
            "/api/configs/location/bad_loc",
            &rw_auth,
            r#"{"upstream":"missing_up"}"#,
        )
        .await;
        assert_eq!(400, bad_upd);

        // Valid update after manual snapshot creates before_update (preserving both).
        let (ok_upd, _) = req_with(
            "POST",
            "/api/configs/upstream/u1",
            &rw_auth,
            r#"{"addrs":["127.0.0.1:5001"]}"#,
        )
        .await;
        assert_eq!(204, ok_upd);

        // Auto-snapshot deduplication: repeating identical update_config (when stored config
        // is unchanged and front is already before_update with identical hash) does not duplicate.
        let (ok_upd2, _) = req_with(
            "POST",
            "/api/configs/upstream/u1",
            &rw_auth,
            r#"{"addrs":["127.0.0.1:5001"]}"#,
        )
        .await;
        assert_eq!(204, ok_upd2);

        let (get_rw_code, get_rw_body) =
            req_with("GET", "/api/configs/snapshots", &rw_auth, "").await;
        assert_eq!(200, get_rw_code, "{get_rw_body}");
        let rw_snaps: serde_json::Value =
            serde_json::from_str(&get_rw_body).unwrap();
        let rw_arr = rw_snaps["snapshots"].as_array().unwrap();
        // Second update saw stored config with u1=5001 (hash H2 != H1), so
        // let's perform one more identical update on u1=5001 to verify front dedup!
        assert_eq!(3, rw_arr.len());
        let (ok_upd3, _) = req_with(
            "POST",
            "/api/configs/upstream/u1",
            &rw_auth,
            r#"{"addrs":["127.0.0.1:5001"]}"#,
        )
        .await;
        assert_eq!(204, ok_upd3);
        let (_, get_rw_body2) =
            req_with("GET", "/api/configs/snapshots", &rw_auth, "").await;
        let rw_snaps2: serde_json::Value =
            serde_json::from_str(&get_rw_body2).unwrap();
        let rw_arr2 = rw_snaps2["snapshots"].as_array().unwrap();
        assert_eq!(3, rw_arr2.len(), "identical auto-snapshot should dedup");
        assert_eq!("before_update", rw_arr2[0]["source"]);
        assert_eq!("upstreams/u1", rw_arr2[0]["remark"]);
        assert_eq!("before_update", rw_arr2[1]["source"]);
        assert_eq!("manual", rw_arr2[2]["source"]);
        assert_eq!("baseline", rw_arr2[2]["remark"]);

        // 4. Readonly GET /api/configs/snapshots masks secrets while RW sees raw.
        let (get_ro_code, get_ro_body) =
            req_with("GET", "/api/configs/snapshots", &ro_auth, "").await;
        assert_eq!(200, get_ro_code, "{get_ro_body}");
        assert_eq!(false, get_ro_body.contains("jwt-snap-secret"));
        assert_eq!(false, get_ro_body.contains("wh-snap-secret"));
        assert_eq!(true, get_ro_body.contains("crc32:"));

        // 5. Auto-snapshots also fire before delete, quick-site, preset, and import.
        // Mutate u1 to 5002 first so the pre-quick-site config differs from front (5001).
        let (code, _) = req_with(
            "POST",
            "/api/configs/upstream/u1",
            &rw_auth,
            r#"{"addrs":["127.0.0.1:5002"]}"#,
        )
        .await;
        assert_eq!(204, code);
        let (code, _) = req_with(
            "POST",
            "/api/configs/quick-site",
            &rw_auth,
            r#"{"name":"qs","upstreams":["127.0.0.1:6001"],"addr":"127.0.0.1:18099"}"#,
        )
        .await;
        assert_eq!(201, code);
        let (code, _) = req_with(
            "POST",
            "/api/configs/apply-plugin-preset",
            &rw_auth,
            r#"{"plugins":[{"name":"sec-hdr","config":{"category":"response_headers","preset":"security"}}],"locations":["l1"]}"#,
        )
        .await;
        assert_eq!(200, code);
        let (code, _) =
            req_with("DELETE", "/api/configs/server/qs", &rw_auth, "").await;
        assert_eq!(204, code);
        let (code, _) = req_with(
            "POST",
            "/api/configs/import",
            &rw_auth,
            snap1["toml"].as_str().unwrap(),
        )
        .await;
        assert_eq!(204, code);
        // Stored config rolled back to initial u1 port 5000.
        let restored = manager
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        assert_eq!(
            vec!["127.0.0.1:5000".to_string()],
            restored.upstreams["u1"].addrs
        );

        let (_, after_ops) =
            req_with("GET", "/api/configs/snapshots", &rw_auth, "").await;
        let after_json: serde_json::Value =
            serde_json::from_str(&after_ops).unwrap();
        let sources: Vec<&str> = after_json["snapshots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["source"].as_str().unwrap())
            .collect();
        assert_eq!(
            vec![
                "before_import",
                "before_delete",
                "before_preset",
                "before_quick_site",
                "before_update",
                "before_update",
                "manual",
            ],
            sources
        );

        // 6. Empty-body manual snapshot succeeds, and ring capacity is bounded at 20.
        let (code, empty_body_snap) =
            req_with("POST", "/api/configs/snapshots", &rw_auth, "").await;
        assert_eq!(200, code, "{empty_body_snap}");
        let empty_snap_json: serde_json::Value =
            serde_json::from_str(&empty_body_snap).unwrap();
        assert_eq!("manual", empty_snap_json["source"]);
        assert_eq!("", empty_snap_json["remark"]);

        for idx in 0..25 {
            let (code, _) = req_with(
                "POST",
                "/api/configs/snapshots",
                &rw_auth,
                &format!(r#"{{"remark":"ring-{idx}"}}"#),
            )
            .await;
            assert_eq!(200, code);
        }
        let (_, ring_body) =
            req_with("GET", "/api/configs/snapshots", &rw_auth, "").await;
        let ring_json: serde_json::Value =
            serde_json::from_str(&ring_body).unwrap();
        let ring_arr = ring_json["snapshots"].as_array().unwrap();
        assert_eq!(super::MAX_CONFIG_SNAPSHOTS, ring_arr.len());
        assert_eq!("ring-24", ring_arr[0]["remark"]);
        assert_eq!("ring-5", ring_arr[19]["remark"]);
    }

    #[tokio::test]
    async fn test_mask_snapshot_toml_and_list_with_includes_and_partial_fallback()
     {
        let with_includes = r#"[basic]
name = "pingap"
webhook_secret = "wh-include-secret"

[storages.shared_pool]
category = "config"
value = 'addrs = ["127.0.0.1:9001"]'

[upstreams.u_inc]
includes = ["shared_pool"]

[locations.l1]
upstream = "u_inc"
path = "/api"

[plugins.jwt_auth]
category = "jwt"
secret = "jwt-include-secret"
header = "Authorization"
"#;

        // 1. `mask_snapshot_toml` resolves `includes` when `to_pingap_config(false)`
        //    fails due to `addrs` coming from `[storages.shared_pool]`.
        let masked_inc = super::mask_snapshot_toml(with_includes);
        assert_eq!(false, masked_inc.is_empty());
        assert_eq!(true, masked_inc.contains("127.0.0.1:9001"), "{masked_inc}");
        assert_eq!(
            false,
            masked_inc.contains("wh-include-secret"),
            "{masked_inc}"
        );
        assert_eq!(
            false,
            masked_inc.contains("jwt-include-secret"),
            "{masked_inc}"
        );
        assert_eq!(true, masked_inc.contains("crc32:"), "{masked_inc}");

        // 2. Partial/broken snapshot where even `to_pingap_config(true)` fails
        //    falls back to table-level secret masking rather than returning "".
        let broken_with_secret = r#"[basic]
webhook_secret = "wh-broken-secret"

[upstreams.broken]
includes = ["missing_storage"]

[plugins.jwt_auth]
category = "jwt"
secret = "jwt-broken-secret"
"#;
        let masked_broken = super::mask_snapshot_toml(broken_with_secret);
        assert_eq!(false, masked_broken.is_empty());
        assert_eq!(
            false,
            masked_broken.contains("wh-broken-secret"),
            "{masked_broken}"
        );
        assert_eq!(
            false,
            masked_broken.contains("jwt-broken-secret"),
            "{masked_broken}"
        );
        assert_eq!(true, masked_broken.contains("crc32:"), "{masked_broken}");

        // 3. `list_config_snapshots(true)` & `GET /api/configs/snapshots` for read-only
        //    users return non-empty masked TOML for `includes` configs.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, with_includes).unwrap();
        let b64 = pingap_util::base64_encode;
        let (admin, _) = new_admin_on(
            &file,
            &format!(
                "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]",
                b64("alice:pw-a"),
                b64("bob:pw-b"),
            ),
        );
        let rw_auth = signed("alice", "pw-a");
        let ro_auth = signed("bob", "pw-b");

        let create_body = r#"{"remark":"includes"}"#;
        let create_req = format!(
            "POST /api/configs/snapshots HTTP/1.1\r\nAuthorization: {rw_auth}\r\nContent-Length: {}\r\n\r\n{create_body}",
            create_body.len()
        );
        let (create_code, _) =
            answer(&admin, "127.0.0.1:3018", &create_req).await;
        assert_eq!(200, create_code);

        let ro_list = admin.list_config_snapshots(true).await;
        assert_eq!(1, ro_list.len());
        assert_eq!(false, ro_list[0].toml.is_empty());
        assert_eq!(false, ro_list[0].toml.contains("wh-include-secret"));
        assert_eq!(false, ro_list[0].toml.contains("jwt-include-secret"));
        assert_eq!(true, ro_list[0].toml.contains("crc32:"));

        let get_req = format!(
            "GET /api/configs/snapshots HTTP/1.1\r\nAuthorization: {ro_auth}\r\n\r\n"
        );
        let (get_code, get_body) =
            answer(&admin, "127.0.0.1:3018", &get_req).await;
        assert_eq!(200, get_code, "{get_body}");
        let resp: serde_json::Value = serde_json::from_str(&get_body).unwrap();
        let snap_toml = resp["snapshots"][0]["toml"].as_str().unwrap();
        assert_eq!(false, snap_toml.is_empty());
        assert_eq!(false, snap_toml.contains("wh-include-secret"));
        assert_eq!(false, snap_toml.contains("jwt-include-secret"));
        assert_eq!(true, snap_toml.contains("crc32:"));
    }

    #[tokio::test]
    async fn test_entry_digest_if_match_and_conflict() {
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, STORED).unwrap();
        let b64 = pingap_util::base64_encode;
        let (admin, _) = new_admin_on(
            &file,
            &format!(
                "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]",
                b64("alice:pw-a"),
                b64("bob:pw-b"),
            ),
        );
        let rw_auth = signed("alice", "pw-a");
        let ro_auth = signed("bob", "pw-b");

        let send = async |raw: &str| {
            let mut session = new_admin_session(raw).await;
            handle_request_admin(&admin, &mut session, &mut Ctx::default())
                .await
                .unwrap()
                .unwrap()
        };
        let header_of = |resp: &HttpResponse, key: &str| -> Option<String> {
            resp.headers.as_ref()?.iter().find_map(|(k, v)| {
                k.as_str()
                    .eq_ignore_ascii_case(key)
                    .then(|| v.to_str().unwrap().to_string())
            })
        };

        // 1. GET /api/configs returns digests; read-only computes digests over masked secrets.
        let rw_resp = send(&format!(
            "GET /api/configs HTTP/1.1\r\nAuthorization: {rw_auth}\r\n\r\n"
        ))
        .await;
        assert_eq!(200, rw_resp.status.as_u16());
        let rw_json: serde_json::Value =
            serde_json::from_slice(&rw_resp.body).unwrap();
        let l1_digest = rw_json["digests"]["locations"]["l1"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(64, l1_digest.len());

        // Single-entry GET returns ETag matching digests map.
        let entry_resp = send(&format!(
            "GET /api/configs/location/l1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\n\r\n"
        ))
        .await;
        assert_eq!(200, entry_resp.status.as_u16());
        assert_eq!(
            Some(format!("\"{l1_digest}\"")),
            header_of(&entry_resp, "etag")
        );

        let missing_resp = send(&format!(
            "GET /api/configs/location/missing HTTP/1.1\r\nAuthorization: {rw_auth}\r\n\r\n"
        ))
        .await;
        assert_eq!(404, missing_resp.status.as_u16());

        // Add a secret plugin so RO vs RW digest isolation is verified.
        let jwt_body = r#"{"category":"jwt","secret":"top-secret-value","header":"Authorization"}"#;
        let create_jwt = send(&format!(
            "POST /api/configs/plugin/jwt1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-None-Match: *\r\nContent-Length: {}\r\n\r\n{jwt_body}",
            jwt_body.len()
        ))
        .await;
        assert_eq!(204, create_jwt.status.as_u16());
        let rw_all: serde_json::Value = serde_json::from_slice(
            &send(&format!(
                "GET /api/configs HTTP/1.1\r\nAuthorization: {rw_auth}\r\n\r\n"
            ))
            .await
            .body,
        )
        .unwrap();
        let ro_all: serde_json::Value = serde_json::from_slice(
            &send(&format!(
                "GET /api/configs HTTP/1.1\r\nAuthorization: {ro_auth}\r\n\r\n"
            ))
            .await
            .body,
        )
        .unwrap();
        assert_ne!(
            rw_all["digests"]["plugins"]["jwt1"],
            ro_all["digests"]["plugins"]["jwt1"]
        );

        // 2. Editing an unrelated upstream must NOT invalidate location l1's digest.
        let u1_body = r#"{"addrs":["127.0.0.1:5009"]}"#;
        let u1_resp = send(&format!(
            "POST /api/configs/upstream/u1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nContent-Length: {}\r\n\r\n{u1_body}",
            u1_body.len()
        ))
        .await;
        assert_eq!(204, u1_resp.status.as_u16());

        // Conditional write to l1 with original l1_digest still succeeds and returns updated ETag.
        let l1_v2 = r#"{"upstream":"u1","path":"/v2"}"#;
        let l1_ok = send(&format!(
            "POST /api/configs/location/l1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: W/\"{l1_digest}\"\r\nContent-Length: {}\r\n\r\n{l1_v2}",
            l1_v2.len()
        ))
        .await;
        assert_eq!(204, l1_ok.status.as_u16());
        let l1_digest_v2 = header_of(&l1_ok, "etag")
            .unwrap()
            .trim_matches('"')
            .to_string();
        assert_ne!(l1_digest, l1_digest_v2);

        // 3. Stale If-Match returns 409 Conflict with structured payload (including ?dry_run=1).
        let l1_v3 = r#"{"upstream":"u1","path":"/v3"}"#;
        for path in [
            "/api/configs/location/l1",
            "/api/configs/location/l1?dry_run=1",
        ] {
            let conflict = send(&format!(
                "POST {path} HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: \"{l1_digest}\"\r\nContent-Length: {}\r\n\r\n{l1_v3}",
                l1_v3.len()
            ))
            .await;
            assert_eq!(409, conflict.status.as_u16(), "{path}");
            let body: serde_json::Value =
                serde_json::from_slice(&conflict.body).unwrap();
            assert_eq!("conflict", body["code"]);
            assert_eq!("location", body["category"]);
            assert_eq!("l1", body["name"]);
            assert_eq!(l1_digest_v2, body["current_digest"]);
            assert_eq!("/v2", body["current_config"]["path"]);
        }

        // 4. Create-only If-None-Match: * fails on existing l1 and succeeds on new l2.
        let dup = send(&format!(
            "POST /api/configs/location/l1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-None-Match: *\r\nContent-Length: {}\r\n\r\n{l1_v3}",
            l1_v3.len()
        ))
        .await;
        assert_eq!(409, dup.status.as_u16());

        let l2_body = r#"{"upstream":"u1","path":"/l2"}"#;
        let create_l2 = send(&format!(
            "POST /api/configs/location/l2 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-None-Match: *\r\nContent-Length: {}\r\n\r\n{l2_body}",
            l2_body.len()
        ))
        .await;
        assert_eq!(204, create_l2.status.as_u16());
        let l2_digest = header_of(&create_l2, "etag").unwrap();

        // 5. Conditional DELETE rejects stale ETag and accepts current ETag.
        let stale_del = send(&format!(
            "DELETE /api/configs/location/l2 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: \"{l1_digest}\"\r\n\r\n"
        ))
        .await;
        assert_eq!(409, stale_del.status.as_u16());

        let ok_del = send(&format!(
            "DELETE /api/configs/location/l2 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: {l2_digest}\r\n\r\n"
        ))
        .await;
        assert_eq!(204, ok_del.status.as_u16());

        // 6. Writing without If-Match remains unconditional (backward compatible).
        let uncond = send(&format!(
            "POST /api/configs/location/l1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nContent-Length: {}\r\n\r\n{l1_v3}",
            l1_v3.len()
        ))
        .await;
        assert_eq!(204, uncond.status.as_u16());
    }

    #[tokio::test]
    async fn test_entry_digest_absent_basic_dry_run_delete_and_bad_headers() {
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, STORED).unwrap();
        let b64 = pingap_util::base64_encode;
        let (admin, _) = new_admin_on(
            &file,
            &format!("authorizations = [\"{}\"]", b64("alice:pw-a"),),
        );
        let rw_auth = signed("alice", "pw-a");

        let send_raw = async |raw: &str| {
            let mut session = new_admin_session(raw).await;
            handle_request_admin(&admin, &mut session, &mut Ctx::default())
                .await
        };
        let send = async |raw: &str| send_raw(raw).await.unwrap().unwrap();
        let header_of = |resp: &HttpResponse, key: &str| -> Option<String> {
            resp.headers.as_ref()?.iter().find_map(|(k, v)| {
                k.as_str()
                    .eq_ignore_ascii_case(key)
                    .then(|| v.to_str().unwrap().to_string())
            })
        };

        // 1. `If-Match: *` and stale `If-Match` against an absent entry return 409
        //    with `current_digest: null` and NO `ETag` header.
        let body = r#"{"addrs":["127.0.0.1:5009"]}"#;
        for if_match in ["*", "\"deadbeef\""] {
            let post_absent = send(&format!(
                "POST /api/configs/upstream/absent_up HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: {if_match}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ))
            .await;
            assert_eq!(409, post_absent.status.as_u16(), "{if_match}");
            assert_eq!(None, header_of(&post_absent, "etag"));
            let json: serde_json::Value =
                serde_json::from_slice(&post_absent.body).unwrap();
            assert_eq!("conflict", json["code"]);
            assert_eq!(serde_json::Value::Null, json["current_digest"]);
            assert_eq!(serde_json::Value::Null, json["current_config"]);

            let del_absent = send(&format!(
                "DELETE /api/configs/upstream/absent_up HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: {if_match}\r\n\r\n"
            ))
            .await;
            assert_eq!(409, del_absent.status.as_u16(), "{if_match}");
            assert_eq!(None, header_of(&del_absent, "etag"));
            let json: serde_json::Value =
                serde_json::from_slice(&del_absent.body).unwrap();
            assert_eq!("conflict", json["code"]);
            assert_eq!(serde_json::Value::Null, json["current_digest"]);
        }

        // 2. `DELETE ...?dry_run=1` with stale `If-Match` returns 409 without deleting.
        let l1_get = send(&format!(
            "GET /api/configs/location/l1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\n\r\n"
        ))
        .await;
        assert_eq!(200, l1_get.status.as_u16());
        let l1_digest = header_of(&l1_get, "etag")
            .unwrap()
            .trim_matches('"')
            .to_string();

        let del_dry_conflict = send(&format!(
            "DELETE /api/configs/location/l1?dry_run=1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: \"wrongdigest\"\r\n\r\n"
        ))
        .await;
        assert_eq!(409, del_dry_conflict.status.as_u16());
        let conflict_json: serde_json::Value =
            serde_json::from_slice(&del_dry_conflict.body).unwrap();
        assert_eq!("conflict", conflict_json["code"]);
        assert_eq!(l1_digest, conflict_json["current_digest"]);

        let l1_still_here = send(&format!(
            "GET /api/configs/location/l1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\n\r\n"
        ))
        .await;
        assert_eq!(200, l1_still_here.status.as_u16());

        // 3. `Category::Basic` CAS across GET / POST / DELETE.
        let basic_get = send(&format!(
            "GET /api/configs/basic/basic HTTP/1.1\r\nAuthorization: {rw_auth}\r\n\r\n"
        ))
        .await;
        assert_eq!(200, basic_get.status.as_u16());
        let basic_etag_v1 = header_of(&basic_get, "etag").unwrap();
        let basic_digest_v1 = basic_etag_v1.trim_matches('"').to_string();

        let basic_body = r#"{"log_level":"debug","threads":2}"#;
        let basic_stale = send(&format!(
            "POST /api/configs/basic/basic HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: \"stale\"\r\nContent-Length: {}\r\n\r\n{basic_body}",
            basic_body.len()
        ))
        .await;
        assert_eq!(409, basic_stale.status.as_u16());
        let basic_stale_json: serde_json::Value =
            serde_json::from_slice(&basic_stale.body).unwrap();
        assert_eq!("basic", basic_stale_json["category"]);
        assert_eq!(basic_digest_v1, basic_stale_json["current_digest"]);

        let basic_ok = send(&format!(
            "POST /api/configs/basic/basic HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: W/{basic_etag_v1}\r\nContent-Length: {}\r\n\r\n{basic_body}",
            basic_body.len()
        ))
        .await;
        assert_eq!(204, basic_ok.status.as_u16());
        let basic_etag_v2 = header_of(&basic_ok, "etag").unwrap();
        assert_ne!(basic_etag_v1, basic_etag_v2);

        let basic_del_stale = send(&format!(
            "DELETE /api/configs/basic/basic HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: {basic_etag_v1}\r\n\r\n"
        ))
        .await;
        assert_eq!(409, basic_del_stale.status.as_u16());

        let basic_del_ok = send(&format!(
            "DELETE /api/configs/basic/basic HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: {basic_etag_v2}\r\n\r\n"
        ))
        .await;
        assert_eq!(204, basic_del_ok.status.as_u16());

        // Once `[basic]` is deleted, `If-Match: *` on Category::Basic sees raw_present = false -> 409.
        let basic_del_again = send(&format!(
            "DELETE /api/configs/basic/basic HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: *\r\n\r\n"
        ))
        .await;
        assert_eq!(409, basic_del_again.status.as_u16());

        // 4. Simultaneous If-Match + If-None-Match and malformed quotes return 400.
        let both_resp = send(&format!(
            "POST /api/configs/location/l1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\nIf-Match: {l1_digest}\r\nIf-None-Match: *\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ))
        .await;
        assert_eq!(400, both_resp.status.as_u16());
        assert!(
            String::from_utf8_lossy(&both_resp.body)
                .contains("cannot specify both If-Match and If-None-Match")
        );

        for bad_header in ["If-Match: \"unclosed", "If-Match: \"\""] {
            let post_resp = send(&format!(
                "POST /api/configs/location/l1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\n{bad_header}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ))
            .await;
            assert_eq!(400, post_resp.status.as_u16(), "POST {bad_header}");

            let del_resp = send(&format!(
                "DELETE /api/configs/location/l1 HTTP/1.1\r\nAuthorization: {rw_auth}\r\n{bad_header}\r\n\r\n"
            ))
            .await;
            assert_eq!(400, del_resp.status.as_u16(), "DELETE {bad_header}");
        }
    }

    static CACHE_PURGE_TEST_LOCK: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn test_persistent_file_snapshots_and_day2_cache_purge_and_upstreams_status()
     {
        let _cache_lock = CACHE_PURGE_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(
            &file,
            r#"[basic]
name = "pingap"
webhook_secret = "wh-persist-secret"

[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[locations.l1]
upstream = "u1"
path = "/api"

[plugins.jwt_auth]
category = "jwt"
secret = "jwt-persist-secret"
header = "Authorization"
"#,
        )
        .unwrap();

        let b64 = pingap_util::base64_encode;
        let auth_conf = format!(
            "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]",
            b64("alice:pw-a"),
            b64("bob:pw-b"),
        );
        let rw_auth = signed("alice", "pw-a");
        let ro_auth = signed("bob", "pw-b");

        // 1. Create snapshot on first AdminServe instance and verify it persists on a new AdminServe instance.
        let (admin1, _mgr1) = new_admin_on(&file, &auth_conf);
        async fn req_on(
            admin: &AdminServe,
            method: &str,
            path: &str,
            auth: &str,
            body: &str,
        ) -> (u16, String) {
            let mut raw = format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nAuthorization: {auth}\r\n"
            );
            if !body.is_empty() {
                raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
            }
            raw.push_str(&format!("\r\n{body}"));
            let mut session = new_admin_session(&raw).await;
            let resp =
                handle_request_admin(admin, &mut session, &mut Ctx::default())
                    .await
                    .unwrap()
                    .unwrap();
            (
                resp.status.as_u16(),
                String::from_utf8_lossy(&resp.body).to_string(),
            )
        }

        let (create_code, create_body) = req_on(
            &admin1,
            "POST",
            "/api/configs/snapshots",
            &rw_auth,
            r#"{"remark":"before-restart"}"#,
        )
        .await;
        assert_eq!(200, create_code, "{create_body}");
        drop(admin1);

        // New AdminServe instance picks up persisted snapshots from disk and masks secrets for RO.
        let (admin2, _mgr2) = new_admin_on(&file, &auth_conf);
        let (ro_code, ro_body) =
            req_on(&admin2, "GET", "/api/configs/snapshots", &ro_auth, "")
                .await;
        assert_eq!(200, ro_code, "{ro_body}");
        let ro_json: serde_json::Value =
            serde_json::from_str(&ro_body).unwrap();
        let ro_snaps = ro_json["snapshots"].as_array().unwrap();
        assert_eq!(1, ro_snaps.len());
        assert_eq!("before-restart", ro_snaps[0]["remark"]);
        let ro_toml = ro_snaps[0]["toml"].as_str().unwrap();
        assert_eq!(false, ro_toml.contains("jwt-persist-secret"));
        assert_eq!(false, ro_toml.contains("wh-persist-secret"));
        assert_eq!(true, ro_toml.contains("crc32:"));

        // 2. GET /api/upstreams/status returns live upstream & backend stats.
        {
            let _upstream_lock =
                crate::upstreams::UPSTREAM_PROVIDER_TEST_LOCK.lock().await;
            let up_conf = pingap_config::UpstreamConf {
                addrs: vec!["127.0.0.1:5000".to_string()],
                ..Default::default()
            };
            crate::upstreams::try_init_upstreams(
                &std::collections::HashMap::from([(
                    "status_test_up".to_string(),
                    up_conf,
                )]),
                None,
            )
            .unwrap();
            let (up_code, up_body) =
                req_on(&admin2, "GET", "/api/upstreams/status", &ro_auth, "")
                    .await;
            assert_eq!(200, up_code, "{up_body}");
            let up_json: serde_json::Value =
                serde_json::from_str(&up_body).unwrap();
            let entry = up_json["upstreams"]
                .as_array()
                .unwrap()
                .iter()
                .find(|u| u["name"] == "status_test_up")
                .unwrap();
            assert_eq!(1, entry["total"]);
            assert_eq!(1, entry["healthy"]);
            let backend = &entry["backends"][0];
            assert_eq!("127.0.0.1:5000", backend["addr"]);
            assert_eq!(true, backend["healthy"]);
            assert_eq!("closed", backend["circuit_state"]);
            assert_eq!(0, backend["total_requests"]);
        }

        // 3. POST /api/cache/purge enforces write auth, purges URL & tag & namespace, and broadcasts cluster purge.
        let (ro_purge_code, _) = req_on(
            &admin2,
            "POST",
            "/api/cache/purge",
            &ro_auth,
            r#"{"url":"https://purge.example/a"}"#,
        )
        .await;
        assert_eq!(403, ro_purge_code);

        let (bad_purge_code, _) =
            req_on(&admin2, "POST", "/api/cache/purge", &rw_auth, "{}").await;
        assert_eq!(400, bad_purge_code);

        let cache_dir = tempfile::tempdir().unwrap();
        let dir_str = cache_dir.path().to_string_lossy().to_string();
        let cache = pingap_cache::new_cache_backend(&dir_str).unwrap();

        use bytes::Bytes;
        use http::header;
        use pingora::cache::CacheMeta;
        use pingora::cache::key::CacheHashKey;
        use pingora::http::{RequestHeader, ResponseHeader};
        let put_tagged = |url_path: &str, ns: &str, tag: &str| {
            let mut req_hdr =
                RequestHeader::build("GET", url_path.as_bytes(), None).unwrap();
            let _ = req_hdr.insert_header(header::HOST, "purge.example");
            let ctx = Ctx {
                cache: Some(Box::new(pingap_core::CacheInfo {
                    namespace: (!ns.is_empty()).then(|| ns.to_string()),
                    ..Default::default()
                })),
                ..Default::default()
            };
            let k = pingap_core::get_cache_key(&ctx, "GET", &req_hdr);
            let mut resp = ResponseHeader::build(200, None).unwrap();
            let _ = resp.insert_header("cache-tag", tag);
            let meta = CacheMeta::new(
                std::time::SystemTime::now() + Duration::from_secs(60),
                std::time::SystemTime::now(),
                0,
                0,
                resp,
            );
            let internal = meta.serialize().unwrap();
            let obj = pingap_cache::CacheObject {
                meta: (Bytes::from(internal.0), Bytes::from(internal.1)),
                body: Bytes::from_static(b"cached-body"),
            };
            (k, obj)
        };

        let (k_url, obj_url) = put_tagged("/item?v=1", "", "t0");
        cache
            .cache
            .put(&k_url.combined(), b"", obj_url)
            .await
            .unwrap();
        let (k_tag, obj_tag) = put_tagged("/tagged", "ns1", "posts");
        cache
            .cache
            .put(&k_tag.combined(), b"ns1", obj_tag)
            .await
            .unwrap();
        let (k_ns, obj_ns) = put_tagged("/in-ns", "ns1", "other");
        cache
            .cache
            .put(&k_ns.combined(), b"ns1", obj_ns)
            .await
            .unwrap();

        struct BroadcasterRecorder(
            parking_lot::Mutex<Vec<pingap_cache::CachePurgeEvent>>,
        );
        impl pingap_cache::CachePurgeBroadcaster for BroadcasterRecorder {
            fn broadcast(&self, event: pingap_cache::CachePurgeEvent) {
                self.0.lock().push(event);
            }
        }
        struct RestoreBroadcaster;
        impl Drop for RestoreBroadcaster {
            fn drop(&mut self) {
                pingap_cache::set_purge_broadcaster(None);
            }
        }
        let recorder =
            Arc::new(BroadcasterRecorder(parking_lot::Mutex::new(Vec::new())));
        pingap_cache::set_purge_broadcaster(Some(recorder.clone()));
        let _restore = RestoreBroadcaster;

        let (u_code, u_body) = req_on(
            &admin2,
            "POST",
            "/api/cache/purge",
            &rw_auth,
            &serde_json::json!({
                "directory": dir_str,
                "url": "https://purge.example/item?v=1"
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, u_code, "{u_body}");
        let u_json: serde_json::Value = serde_json::from_str(&u_body).unwrap();
        assert!(u_json["removed"].as_u64().unwrap() >= 1);
        assert_eq!(
            true,
            cache
                .cache
                .get(&k_url.combined(), b"")
                .await
                .unwrap()
                .is_none()
        );

        let (t_code, t_body) = req_on(
            &admin2,
            "POST",
            "/api/cache/purge",
            &rw_auth,
            &serde_json::json!({
                "directory": dir_str,
                "namespace": "ns1",
                "tag": "posts"
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, t_code, "{t_body}");
        let t_json: serde_json::Value = serde_json::from_str(&t_body).unwrap();
        assert_eq!(1, t_json["removed"]);
        assert_eq!(
            true,
            cache
                .cache
                .get(&k_tag.combined(), b"ns1")
                .await
                .unwrap()
                .is_none()
        );

        let (n_code, n_body) = req_on(
            &admin2,
            "POST",
            "/api/cache/purge",
            &rw_auth,
            &serde_json::json!({
                "directory": dir_str,
                "namespace": "ns1"
            })
            .to_string(),
        )
        .await;
        assert_eq!(200, n_code, "{n_body}");
        let n_json: serde_json::Value = serde_json::from_str(&n_body).unwrap();
        assert_eq!(1, n_json["removed"]);
        assert_eq!(
            true,
            cache
                .cache
                .get(&k_ns.combined(), b"ns1")
                .await
                .unwrap()
                .is_none()
        );

        assert_eq!(3, recorder.0.lock().len());
        pingap_cache::set_purge_broadcaster(None);
    }

    #[tokio::test]
    async fn test_memory_config_manager_snapshots_fallback_and_restore() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("init.toml");
        std::fs::write(&file, "").unwrap();
        try_init_config_manager(&file.to_string_lossy()).unwrap();

        let b64 = pingap_util::base64_encode;
        let auth_body = format!(
            "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]",
            b64("alice:pw-a"),
            b64("bob:pw-b"),
        );
        let auth_conf = format!("category = \"admin\"\n{auth_body}");
        let rw_auth = signed("alice", "pw-a");
        let ro_auth = signed("bob", "pw-b");

        async fn req_on(
            admin: &AdminServe,
            method: &str,
            path: &str,
            auth: &str,
            body: &str,
        ) -> (u16, String) {
            let mut raw = format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nAuthorization: {auth}\r\n"
            );
            if !body.is_empty() {
                raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
            }
            raw.push_str(&format!("\r\n{body}"));
            let mut session = new_admin_session(&raw).await;
            let resp =
                handle_request_admin(admin, &mut session, &mut Ctx::default())
                    .await
                    .unwrap()
                    .unwrap();
            (
                resp.status.as_u16(),
                String::from_utf8_lossy(&resp.body).to_string(),
            )
        }

        // 1. Empty memory config manager refuses snapshot creation with 400.
        let mut empty_admin = AdminServe::try_from(
            &toml::from_str::<PluginConf>(&auth_conf).unwrap(),
        )
        .unwrap();
        empty_admin.manager =
            Arc::new(pingap_config::new_memory_config_manager("", None));
        let (empty_code, _) = req_on(
            &empty_admin,
            "POST",
            "/api/configs/snapshots",
            &rw_auth,
            r#"{"remark":"empty"}"#,
        )
        .await;
        assert_eq!(400, empty_code);

        // 2. Populated memory config manager supports manual snapshot, dedup_auto,
        //    20-entry cap, RO masking, and restore.
        let initial = r#"[basic]
name = "mem-pingap"
webhook_secret = "wh-mem-secret"

[upstreams.u1]
addrs = ["127.0.0.1:5000"]

[locations.l1]
upstream = "u1"
path = "/api"

[plugins.jwt_auth]
category = "jwt"
secret = "jwt-mem-secret"
header = "Authorization"
"#;
        let mut mem_admin = AdminServe::try_from(
            &toml::from_str::<PluginConf>(&auth_conf).unwrap(),
        )
        .unwrap();
        let mem_mgr =
            Arc::new(pingap_config::new_memory_config_manager(initial, None));
        mem_admin.manager = mem_mgr.clone();

        let (c_code, c_body) = req_on(
            &mem_admin,
            "POST",
            "/api/configs/snapshots",
            &rw_auth,
            r#"{"remark":"baseline"}"#,
        )
        .await;
        assert_eq!(200, c_code, "{c_body}");
        let base_snap: serde_json::Value =
            serde_json::from_str(&c_body).unwrap();
        let base_toml = base_snap["toml"].as_str().unwrap().to_string();

        // Auto-snapshot deduplication coalesces identical stored hashes, while
        // creating `l2` followed by two identical updates records `before_update`
        // for baseline (H0) and `before_update` for `l2` (H1) once each.
        let (l2_a, l2_a_body) = req_on(
            &mem_admin,
            "POST",
            "/api/configs/location/l2",
            &rw_auth,
            r#"{"upstream":"u1","path":"/v2a"}"#,
        )
        .await;
        assert_eq!(204, l2_a, "{l2_a_body}");
        let (l2_b, l2_b_body) = req_on(
            &mem_admin,
            "POST",
            "/api/configs/location/l2",
            &rw_auth,
            r#"{"upstream":"u1","path":"/v2b"}"#,
        )
        .await;
        assert_eq!(204, l2_b, "{l2_b_body}");
        let (l2_c, l2_c_body) = req_on(
            &mem_admin,
            "POST",
            "/api/configs/location/l2",
            &rw_auth,
            r#"{"upstream":"u1","path":"/v2b"}"#,
        )
        .await;
        assert_eq!(204, l2_c, "{l2_c_body}");
        // Repeating the identical save sees `front.source != "manual"` with the
        // same pre-mutation hash (`l2` `/v2b`), so `dedup_auto` skips a 4th auto entry.
        let (l2_d, l2_d_body) = req_on(
            &mem_admin,
            "POST",
            "/api/configs/location/l2",
            &rw_auth,
            r#"{"upstream":"u1","path":"/v2b"}"#,
        )
        .await;
        assert_eq!(204, l2_d, "{l2_d_body}");
        assert_eq!(
            true,
            mem_mgr
                .load_all()
                .await
                .unwrap()
                .locations
                .as_ref()
                .is_some_and(|m| m.contains_key("l2"))
        );

        let (_, list_body) =
            req_on(&mem_admin, "GET", "/api/configs/snapshots", &ro_auth, "")
                .await;
        let list_json: serde_json::Value =
            serde_json::from_str(&list_body).unwrap();
        let snaps = list_json["snapshots"].as_array().unwrap();
        assert_eq!(4, snaps.len(), "{list_body}");
        assert_eq!("before_update", snaps[0]["source"]);
        assert_eq!("before_update", snaps[1]["source"]);
        assert_eq!("before_update", snaps[2]["source"]);
        assert_eq!("manual", snaps[3]["source"]);
        let ro_toml = snaps[3]["toml"].as_str().unwrap();
        assert_eq!(false, ro_toml.contains("jwt-mem-secret"));
        assert_eq!(false, ro_toml.contains("wh-mem-secret"));
        assert_eq!(true, ro_toml.contains("crc32:"));

        // Restore via POST /api/configs/import removes `l2` and brings back baseline config.
        let (rest_code, rest_body) = req_on(
            &mem_admin,
            "POST",
            "/api/configs/import",
            &rw_auth,
            &base_toml,
        )
        .await;
        assert_eq!(204, rest_code, "{rest_body}");
        assert_eq!(
            false,
            mem_mgr
                .load_all()
                .await
                .unwrap()
                .locations
                .as_ref()
                .is_some_and(|m| m.contains_key("l2"))
        );

        // Ring buffer caps memory snapshots at MAX_CONFIG_SNAPSHOTS (20).
        for idx in 0..25 {
            let (code, _) = req_on(
                &mem_admin,
                "POST",
                "/api/configs/snapshots",
                &rw_auth,
                &format!(r#"{{"remark":"mem-{idx}"}}"#),
            )
            .await;
            assert_eq!(200, code);
        }
        let (_, cap_body) =
            req_on(&mem_admin, "GET", "/api/configs/snapshots", &rw_auth, "")
                .await;
        let cap_json: serde_json::Value =
            serde_json::from_str(&cap_body).unwrap();
        let cap_arr = cap_json["snapshots"].as_array().unwrap();
        assert_eq!(super::MAX_CONFIG_SNAPSHOTS, cap_arr.len());
        assert_eq!("mem-24", cap_arr[0]["remark"]);
        assert_eq!("mem-5", cap_arr[19]["remark"]);

        // 3. When persistent `save_snapshot` fails, snapshot falls back to in-memory
        //    CONFIG_SNAPSHOTS and merges into `GET /api/configs/snapshots`.
        let fb_dir = tempfile::tempdir().unwrap();
        let fb_file = fb_dir.path().join("fb.toml");
        std::fs::write(&fb_file, initial).unwrap();
        std::fs::write(fb_dir.path().join(".snapshots"), b"not-a-dir").unwrap();
        let (fb_admin, _fb_mgr) = new_admin_on(&fb_file, &auth_body);
        let (fb_post, fb_post_body) = req_on(
            &fb_admin,
            "POST",
            "/api/configs/snapshots",
            &rw_auth,
            r#"{"remark":"fallback-mem"}"#,
        )
        .await;
        assert_eq!(200, fb_post, "{fb_post_body}");
        let (_, fb_list) =
            req_on(&fb_admin, "GET", "/api/configs/snapshots", &rw_auth, "")
                .await;
        let fb_json: serde_json::Value =
            serde_json::from_str(&fb_list).unwrap();
        assert_eq!("fallback-mem", fb_json["snapshots"][0]["remark"]);
    }

    #[tokio::test]
    async fn test_cache_purge_all_selectors_slices_and_memory_errors() {
        let _cache_lock = CACHE_PURGE_TEST_LOCK.lock().await;
        use bytes::Bytes;
        use http::header;
        use pingora::cache::key::CacheHashKey;
        use pingora::cache::{CacheMeta, Storage};
        use pingora::http::{RequestHeader, ResponseHeader};
        use serde_json::json;

        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        let b64 = pingap_util::base64_encode;
        let auth_conf =
            format!("authorizations = [\"{}\"]", b64("alice:pw-a"),);
        let rw_auth = signed("alice", "pw-a");
        let (admin, _mgr) = new_admin_on(file.path(), &auth_conf);

        let cache_dir = tempfile::tempdir().unwrap();
        let dir_str = cache_dir.path().to_string_lossy().to_string();
        let file_cache = pingap_cache::new_cache_backend(&dir_str).unwrap();
        let mem_cache = pingap_cache::new_cache_backend("memory://8m").unwrap();

        async fn put_item(
            backend: &'static pingap_cache::HttpCache,
            url_path: &str,
            ns: &str,
            tag: Option<&str>,
        ) -> pingora::cache::CacheKey {
            let mut req_hdr =
                RequestHeader::build("GET", url_path.as_bytes(), None).unwrap();
            let _ = req_hdr.insert_header(header::HOST, "slice.example");
            let ctx = Ctx {
                cache: Some(Box::new(pingap_core::CacheInfo {
                    namespace: (!ns.is_empty()).then(|| ns.to_string()),
                    ..Default::default()
                })),
                ..Default::default()
            };
            let k = pingap_core::get_cache_key(&ctx, "GET", &req_hdr);
            let mut resp = ResponseHeader::build(200, None).unwrap();
            if let Some(t) = tag {
                let _ = resp.insert_header("cache-tag", t);
            }
            let meta = CacheMeta::new(
                std::time::SystemTime::now() + Duration::from_secs(60),
                std::time::SystemTime::now(),
                0,
                0,
                resp,
            );
            let span = pingora::cache::trace::Span::inactive().handle();
            let mut miss = Storage::get_miss_handler(backend, &k, &meta, &span)
                .await
                .unwrap();
            miss.write_body(Bytes::from_static(b"cached"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
            k
        }

        async fn send_purge(
            admin: &AdminServe,
            method: &str,
            auth: &str,
            body: &str,
        ) -> (u16, String) {
            let mut raw = format!(
                "{method} /api/cache/purge HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nAuthorization: {auth}\r\n"
            );
            if !body.is_empty() {
                raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
            }
            raw.push_str(&format!("\r\n{body}"));
            let mut session = new_admin_session(&raw).await;
            let resp =
                handle_request_admin(admin, &mut session, &mut Ctx::default())
                    .await
                    .unwrap()
                    .unwrap();
            (
                resp.status.as_u16(),
                String::from_utf8_lossy(&resp.body).to_string(),
            )
        }

        // Method & validation errors.
        let (get_code, _) = send_purge(&admin, "GET", &rw_auth, "").await;
        assert_eq!(404, get_code);
        for bad in [
            "{}",
            r#"{"key":"k","url":"https://slice.example/a"}"#,
            r#"{"url":"not-a-valid-url"}"#,
        ] {
            let (code, _) = send_purge(&admin, "POST", &rw_auth, bad).await;
            assert_eq!(400, code, "bad body {bad}");
        }

        // 1. Exact `key` selector.
        let k_raw = put_item(file_cache, "/by-key", "ns_a", None).await;
        let (c_key, b_key) = send_purge(
            &admin,
            "POST",
            &rw_auth,
            &json!({ "directory": &dir_str, "namespace": "ns_a", "key": k_raw.combined() })
                .to_string(),
        )
        .await;
        assert_eq!(200, c_key, "{b_key}");
        assert_eq!(
            1,
            serde_json::from_str::<serde_json::Value>(&b_key).unwrap()["removed"]
        );

        // 2. Exact `url` purges both whole entry and slice entries via `purge_slices_for_base`.
        let k_slice_base =
            put_item(file_cache, "/video.mp4?part=a", "ns_s", None).await;
        let base_primary = k_slice_base.primary_key_str().unwrap_or_default();
        let base_rest =
            base_primary.strip_prefix("ns_s").unwrap_or(base_primary);
        let manifest_primary =
            format!("ns_s{}:{base_rest}", pingap_cache::SLICE_META_SLOT);
        let manifest_key =
            pingora::cache::CacheKey::new(manifest_primary.as_str(), "ns_s")
                .combined();
        file_cache
            .record_slice_cached(
                &manifest_key,
                "ns_s",
                &manifest_primary,
                100,
                0,
            )
            .await
            .unwrap();
        let slot0 = pingap_cache::format_slice_slot(0, 99);
        let slice0_key = pingora::cache::CacheKey::new(
            format!("ns_s{slot0}:{base_rest}"),
            "ns_s",
        )
        .combined();
        let slice0_obj = pingap_cache::CacheObject {
            meta: (Bytes::new(), Bytes::new()),
            body: Bytes::from(vec![b's'; 100]),
        };
        file_cache
            .cache
            .put(&slice0_key, b"ns_s", slice0_obj)
            .await
            .unwrap();

        let (c_slice, b_slice) = send_purge(
            &admin,
            "POST",
            &rw_auth,
            &json!({ "directory": &dir_str, "namespace": "ns_s", "url": "https://slice.example/video.mp4?part=a" })
                .to_string(),
        )
        .await;
        assert_eq!(200, c_slice, "{b_slice}");
        let removed_slice = serde_json::from_str::<serde_json::Value>(&b_slice)
            .unwrap()["removed"]
            .as_u64()
            .unwrap();
        assert_eq!(true, removed_slice >= 2, "{b_slice}");
        assert_eq!(
            true,
            file_cache
                .cache
                .get(&slice0_key, b"ns_s")
                .await
                .unwrap()
                .is_none()
        );

        // 3. Prefix `/*` vs query `*`.
        let k_a1 = put_item(file_cache, "/assets/a.js", "", None).await;
        let _ = put_item(file_cache, "/assets/b.css", "", None).await;
        let k_other = put_item(file_cache, "/other.js", "", None).await;
        let (c_pref, b_pref) = send_purge(
            &admin,
            "POST",
            &rw_auth,
            &json!({ "directory": &dir_str, "url": "https://slice.example/assets/*" })
                .to_string(),
        )
        .await;
        assert_eq!(200, c_pref, "{b_pref}");
        assert_eq!(
            2,
            serde_json::from_str::<serde_json::Value>(&b_pref).unwrap()["removed"]
        );
        assert_eq!(
            true,
            file_cache
                .cache
                .get(&k_a1.combined(), b"")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            true,
            file_cache
                .cache
                .get(&k_other.combined(), b"")
                .await
                .unwrap()
                .is_some()
        );

        let k_q_star = put_item(file_cache, "/search?q=*", "", None).await;
        let k_q_other = put_item(file_cache, "/search?q=other", "", None).await;
        let (c_q, b_q) = send_purge(
            &admin,
            "POST",
            &rw_auth,
            &json!({ "directory": &dir_str, "url": "https://slice.example/search?q=*" })
                .to_string(),
        )
        .await;
        assert_eq!(200, c_q, "{b_q}");
        // FileCache exact URL purge unlinks GET + HEAD candidates (`removed == 2`)
        // without treating `*` inside `?q=*` as a wildcard prefix.
        assert_eq!(
            2,
            serde_json::from_str::<serde_json::Value>(&b_q).unwrap()["removed"]
        );
        assert_eq!(
            true,
            file_cache
                .cache
                .get(&k_q_star.combined(), b"")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            true,
            file_cache
                .cache
                .get(&k_q_other.combined(), b"")
                .await
                .unwrap()
                .is_some()
        );

        // 4. Multi-tag `"t1, t2"`.
        let k_t1 = put_item(file_cache, "/tag1", "ns_t", Some("t1")).await;
        let k_t2 = put_item(file_cache, "/tag2", "ns_t", Some("t2")).await;
        let (c_tags, b_tags) = send_purge(
            &admin,
            "POST",
            &rw_auth,
            &json!({ "directory": &dir_str, "namespace": "ns_t", "tag": "t1, t2" })
                .to_string(),
        )
        .await;
        assert_eq!(200, c_tags, "{b_tags}");
        assert_eq!(
            2,
            serde_json::from_str::<serde_json::Value>(&b_tags).unwrap()["removed"]
        );
        assert_eq!(
            true,
            file_cache
                .cache
                .get(&k_t1.combined(), b"ns_t")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            true,
            file_cache
                .cache
                .get(&k_t2.combined(), b"ns_t")
                .await
                .unwrap()
                .is_none()
        );

        // 5. Memory backend supports exact purge, rejects namespace-only purge with 400.
        let k_mem = put_item(mem_cache, "/mem-only", "ns_mem", None).await;
        let (c_mem_ok, b_mem_ok) = send_purge(
            &admin,
            "POST",
            &rw_auth,
            &json!({ "directory": "memory://8m", "namespace": "ns_mem", "url": "https://slice.example/mem-only" })
                .to_string(),
        )
        .await;
        assert_eq!(200, c_mem_ok, "{b_mem_ok}");
        assert_eq!(
            true,
            mem_cache
                .cache
                .get(&k_mem.combined(), b"ns_mem")
                .await
                .unwrap()
                .is_none()
        );

        let (c_mem_ns, b_mem_ns) = send_purge(
            &admin,
            "POST",
            &rw_auth,
            r#"{"directory":"memory://8m","namespace":"ns_mem"}"#,
        )
        .await;
        assert_eq!(400, c_mem_ns, "{b_mem_ns}");
    }

    #[tokio::test]
    async fn test_upstreams_status_circuit_states_stats_extra_addrs_and_method()
    {
        let _upstream_lock =
            crate::upstreams::UPSTREAM_PROVIDER_TEST_LOCK.lock().await;

        assert_eq!("closed", super::circuit_state_name(0));
        assert_eq!("open", super::circuit_state_name(1));
        assert_eq!("half_open", super::circuit_state_name(2));
        assert_eq!("closed", super::circuit_state_name(99));

        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        let b64 = pingap_util::base64_encode;
        let auth_conf = format!(
            "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]",
            b64("alice:pw-a"),
            b64("bob:pw-b"),
        );
        let ro_auth = signed("bob", "pw-b");
        let (admin, _mgr) = new_admin_on(file.path(), &auth_conf);

        let up_conf = pingap_config::UpstreamConf {
            addrs: vec!["127.0.0.1:5100".to_string()],
            enable_backend_stats: Some(true),
            circuit_break_max_consecutive_failures: Some(1),
            circuit_break_open_duration: Some(Duration::from_millis(60)),
            ..Default::default()
        };
        crate::upstreams::try_init_upstreams(
            &std::collections::HashMap::from([("cb_up".to_string(), up_conf)]),
            None,
        )
        .unwrap();

        let up = crate::upstreams::get_upstream_provider()
            .get("cb_up")
            .unwrap();
        // Record failure for primary backend (trips circuit -> open) AND for an
        // extra address not present in the static backend pool (tests `extra_addrs`).
        up.record_tcp_connect_result("127.0.0.1:5100", false);
        up.record_tcp_connect_result("127.0.0.2:5199", false);

        async fn call_status(
            admin: &AdminServe,
            method: &str,
            auth: &str,
        ) -> (u16, String) {
            let mut session = new_admin_session(&format!(
                "{method} /api/upstreams/status HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nAuthorization: {auth}\r\n\r\n"
            ))
            .await;
            let resp =
                handle_request_admin(admin, &mut session, &mut Ctx::default())
                    .await
                    .unwrap()
                    .unwrap();
            (
                resp.status.as_u16(),
                String::from_utf8_lossy(&resp.body).to_string(),
            )
        }

        let (post_code, _) = call_status(&admin, "POST", &ro_auth).await;
        assert_eq!(404, post_code);

        let (open_code, open_body) = call_status(&admin, "GET", &ro_auth).await;
        assert_eq!(200, open_code, "{open_body}");
        let open_json: serde_json::Value =
            serde_json::from_str(&open_body).unwrap();
        let entry = open_json["upstreams"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["name"] == "cb_up")
            .unwrap();
        assert_eq!(1, entry["total"]);
        let b_main = entry["backends"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["addr"] == "127.0.0.1:5100")
            .unwrap();
        assert_eq!("open", b_main["circuit_state"]);
        assert_eq!(1, b_main["total_requests"]);
        assert_eq!(
            true,
            b_main["failure_rate_percent"].as_f64().unwrap() > 0.0
        );

        let b_extra = entry["backends"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["addr"] == "127.0.0.2:5199")
            .unwrap();
        assert_eq!(false, b_extra["healthy"]);
        assert_eq!("open", b_extra["circuit_state"]);

        // Wait past circuit_break_open_duration (60ms) -> `half_open` on next check.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = up.select_tcp_peer(None, &[], false);
        let (_, half_body) = call_status(&admin, "GET", &ro_auth).await;
        let half_json: serde_json::Value =
            serde_json::from_str(&half_body).unwrap();
        let half_entry = half_json["upstreams"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["name"] == "cb_up")
            .unwrap();
        let b_half = half_entry["backends"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["addr"] == "127.0.0.1:5100")
            .unwrap();
        assert_eq!("half_open", b_half["circuit_state"]);
    }

    #[tokio::test]
    async fn test_admin_cache_status_lookup_and_clear_all() {
        let _cache_lock = CACHE_PURGE_TEST_LOCK.lock().await;
        use bytes::Bytes;
        use http::header;
        use pingap_core::{CacheInfo, CacheQueryRule, get_cache_key};
        use pingora::cache::key::CacheHashKey;
        use pingora::cache::{CacheKey, CacheMeta, CachePhase, Storage};
        use pingora::http::{RequestHeader, ResponseHeader};
        use serde_json::json;

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        let cache_dir = tempfile::tempdir().unwrap();
        let dir_str = cache_dir.path().to_string_lossy().to_string();
        let cache_backend_url = format!("{dir_str}?cache_max=0");

        std::fs::write(
            &file,
            format!(
                r#"[locations.main]
path = "/"
plugins = ["site_cache"]

[plugins.site_cache]
category = "cache"
directory = "{cache_backend_url}"
namespace = "webns"
headers = ["accept-encoding"]
ignore_query = ["utm_source"]
"#
            ),
        )
        .unwrap();

        let b64 = pingap_util::base64_encode;
        let auth_conf = format!(
            "authorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]",
            b64("alice:pw-a"),
            b64("bob:pw-b"),
        );
        let rw_auth = signed("alice", "pw-a");
        let ro_auth = signed("bob", "pw-b");
        let (admin, mgr) = new_admin_on(&file, &auth_conf);
        let cfg = mgr
            .load_all()
            .await
            .unwrap()
            .to_pingap_config(true)
            .unwrap();
        mgr.set_current_config(cfg);

        let file_cache =
            pingap_cache::new_cache_backend(&cache_backend_url).unwrap();
        file_cache.record_phase(CachePhase::Hit);
        file_cache.record_phase(CachePhase::Miss);

        let query_rule = Some(Arc::new(CacheQueryRule::Ignore(vec![
            "utm_source".to_string(),
        ])));
        let key_headers = Some(Arc::new(vec!["accept-encoding".to_string()]));
        let ctx = Ctx {
            cache: Some(Box::new(CacheInfo {
                namespace: Some("webns".to_string()),
                key_headers,
                query_rule,
                ..Default::default()
            })),
            ..Default::default()
        };

        let mut req_base =
            RequestHeader::build("GET", b"/item?id=1", None).unwrap();
        let _ = req_base.insert_header(header::HOST, "cache.example");
        let k_base = get_cache_key(&ctx, "GET", &req_base);

        let mut req_gzip =
            RequestHeader::build("GET", b"/item?id=1", None).unwrap();
        let _ = req_gzip.insert_header(header::HOST, "cache.example");
        let _ = req_gzip.insert_header(header::ACCEPT_ENCODING, "gzip");
        let k_gzip = get_cache_key(&ctx, "GET", &req_gzip);

        let seed_entry = |cache_key: CacheKey| async move {
            let mut resp = ResponseHeader::build(200, None).unwrap();
            let _ = resp.insert_header(header::SET_COOKIE, "sid=topsecret");
            let _ = resp.insert_header("cache-tag", "t-item");
            let meta = CacheMeta::new(
                std::time::SystemTime::now() + Duration::from_secs(60),
                std::time::SystemTime::now(),
                0,
                0,
                resp,
            );
            let span = pingora::cache::trace::Span::inactive().handle();
            let mut miss =
                Storage::get_miss_handler(file_cache, &cache_key, &meta, &span)
                    .await
                    .unwrap();
            miss.write_body(
                Bytes::from_static(b"BODY_SHOULD_NEVER_LEAK"),
                true,
            )
            .await
            .unwrap();
            miss.finish().await.unwrap();
        };
        seed_entry(k_base.clone()).await;
        seed_entry(k_gzip.clone()).await;

        let manifest_primary = "webnsslice=meta:GET:cache.example/item?id=1";
        let manifest_key = CacheKey::new(manifest_primary, "webns").combined();
        file_cache
            .record_slice_cached(
                &manifest_key,
                "webns",
                manifest_primary,
                4096,
                0,
            )
            .await
            .unwrap();

        async fn call_cache(
            admin: &AdminServe,
            method: &str,
            path: &str,
            auth: &str,
            body: &str,
        ) -> (u16, String) {
            let mut raw = format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nAuthorization: {auth}\r\n"
            );
            if !body.is_empty() {
                raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
            }
            raw.push_str(&format!("\r\n{body}"));
            let mut session = new_admin_session(&raw).await;
            let resp =
                handle_request_admin(admin, &mut session, &mut Ctx::default())
                    .await
                    .unwrap()
                    .unwrap();
            (
                resp.status.as_u16(),
                String::from_utf8_lossy(&resp.body).into_owned(),
            )
        }

        // 1. Both RO and RW can read `/api/cache/status`.
        for auth in [&ro_auth, &rw_auth] {
            let (code, body) =
                call_cache(&admin, "GET", "/api/cache/status", auth, "").await;
            assert_eq!(200, code, "{body}");
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(false, v["control_panel"]);
            let backend = v["backends"]
                .as_array()
                .unwrap()
                .iter()
                .find(|b| b["directory"] == dir_str)
                .expect("expected file backend in /api/cache/status");
            assert_eq!("file", backend["runtime"]["kind"]);
            assert_eq!(true, backend["phases"]["hits"].as_u64().unwrap() >= 1);
            assert_eq!(
                true,
                backend["runtime"]["current_size_bytes"].as_u64().unwrap() > 0
            );
            let plugin = v["plugins"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["name"] == "site_cache")
                .expect("expected site_cache plugin");
            assert_eq!(json!(["main"]), plugin["locations"]);
        }

        // 2. RO lookup sees metadata, gzip variant, disk tier, slices, masked `set-cookie`, zero body leak.
        let lookup_body = json!({
            "plugin": "site_cache",
            "url": "https://cache.example/item?id=1&utm_source=ads",
            "method": "GET"
        })
        .to_string();
        let (ro_code, ro_body) = call_cache(
            &admin,
            "POST",
            "/api/cache/lookup",
            &ro_auth,
            &lookup_body,
        )
        .await;
        assert_eq!(200, ro_code, "{ro_body}");
        assert_eq!(false, ro_body.contains("sid=topsecret"));
        assert_eq!(false, ro_body.contains("BODY_SHOULD_NEVER_LEAK"));
        let ro_json: serde_json::Value =
            serde_json::from_str(&ro_body).unwrap();
        assert_eq!(true, ro_json["backend_initialized"]);
        assert_eq!(
            2,
            ro_json["entries"].as_array().unwrap().len(),
            "{ro_body}"
        );
        for entry in ro_json["entries"].as_array().unwrap() {
            assert_eq!("disk", entry["storage_tier"]);
            let set_cookie = entry["headers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|pair| {
                    pair[0].as_str().unwrap().eq_ignore_ascii_case("set-cookie")
                })
                .expect("expected set-cookie header");
            assert_eq!("******", set_cookie[1]);
        }
        assert_eq!(1, ro_json["slices"].as_array().unwrap().len());
        assert_eq!(
            json!([0]),
            ro_json["slices"][0]["groups"][0]["cached_indices"]
        );

        // 3. RW lookup sees unmasked `set-cookie` and still never leaks body bytes.
        let (rw_code, rw_body) = call_cache(
            &admin,
            "POST",
            "/api/cache/lookup",
            &rw_auth,
            &lookup_body,
        )
        .await;
        assert_eq!(200, rw_code, "{rw_body}");
        assert_eq!(true, rw_body.contains("sid=topsecret"));
        assert_eq!(false, rw_body.contains("BODY_SHOULD_NEVER_LEAK"));

        // 4. RO `clear_all` is forbidden (403); RW `clear_all` clears disk backend.
        let clear_plugin =
            json!({ "plugin": "site_cache", "clear_all": true }).to_string();
        let (ro_clear_code, _) = call_cache(
            &admin,
            "POST",
            "/api/cache/purge",
            &ro_auth,
            &clear_plugin,
        )
        .await;
        assert_eq!(403, ro_clear_code);

        let (rw_clear_code, rw_clear_body) = call_cache(
            &admin,
            "POST",
            "/api/cache/purge",
            &rw_auth,
            &clear_plugin,
        )
        .await;
        assert_eq!(200, rw_clear_code, "{rw_clear_body}");
        let cleared_json: serde_json::Value =
            serde_json::from_str(&rw_clear_body).unwrap();
        assert_eq!(true, cleared_json["removed"].as_u64().unwrap() >= 2);

        let (after_code, after_body) = call_cache(
            &admin,
            "POST",
            "/api/cache/lookup",
            &rw_auth,
            &lookup_body,
        )
        .await;
        assert_eq!(200, after_code, "{after_body}");
        let after_json: serde_json::Value =
            serde_json::from_str(&after_body).unwrap();
        assert_eq!(true, after_json["entries"].as_array().unwrap().is_empty());
        assert_eq!(true, after_json["slices"].as_array().unwrap().is_empty());

        // 5. `clear_all` also clears `memory://` backend.
        let mem_cache = pingap_cache::new_cache_backend("memory://8m").unwrap();
        let mem_key = CacheKey::new("mem_clear_key", "");
        let mem_meta = CacheMeta::new(
            std::time::SystemTime::now() + Duration::from_secs(60),
            std::time::SystemTime::now(),
            0,
            0,
            ResponseHeader::build(200, None).unwrap(),
        );
        let span = pingora::cache::trace::Span::inactive().handle();
        let mut mem_miss =
            Storage::get_miss_handler(mem_cache, &mem_key, &mem_meta, &span)
                .await
                .unwrap();
        mem_miss
            .write_body(Bytes::from_static(b"mem-body"), true)
            .await
            .unwrap();
        mem_miss.finish().await.unwrap();

        let (mem_code, mem_clear_body) = call_cache(
            &admin,
            "POST",
            "/api/cache/purge",
            &rw_auth,
            &json!({ "directory": "memory://", "clear_all": true }).to_string(),
        )
        .await;
        assert_eq!(200, mem_code, "{mem_clear_body}");
        assert_eq!(
            true,
            mem_cache
                .cache
                .get(&mem_key.combined(), b"")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_admin_traffic_windows_clear_and_toggle() {
        let _traffic_lock =
            crate::process::TRAFFIC_RUNTIME_TEST_LOCK.lock().await;
        use pingap_core::{Plugin, PluginStep, RequestPluginResult};
        use serde_json::json;

        let dir = tempfile::TempDir::new().unwrap();
        let snap_path = dir.path().join("traffic.json");
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        std::fs::write(
            file.path(),
            format!(
                r###"
[basic]
traffic_enabled = true
traffic_file = "{}"
[upstreams.u1]
addrs = ["127.0.0.1:5000"]
"###,
                snap_path.display()
            ),
        )
        .unwrap();
        let (admin, _) = new_admin_on(
            file.path(),
            r###"
authorizations = ["YWRtaW46cGFzc3dvcmQ="]
readonly_authorizations = ["cm86cm9wYXNz"]
"###,
        );
        let rw_auth = signed("admin", "password");
        let ro_auth = signed("ro", "ropass");

        async fn call(
            admin: &AdminServe,
            method: &str,
            path: &str,
            auth: &str,
            body: &str,
        ) -> (u16, String) {
            let mut raw = format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nAuthorization: {auth}\r\n"
            );
            if !body.is_empty() {
                raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
            }
            raw.push_str(&format!("\r\n{body}"));
            let mock_io = Builder::new().read(raw.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let resp = admin
                .handle_request(
                    PluginStep::Request,
                    &mut session,
                    &mut Ctx::default(),
                )
                .await
                .unwrap();
            match resp {
                RequestPluginResult::Respond(r) => (
                    r.status.as_u16(),
                    String::from_utf8_lossy(&r.body).into_owned(),
                ),
                _ => panic!("unexpected result"),
            }
        }

        // 1. Valid windows return 200; invalid window returns 400.
        for window in ["15m", "1h", "24h", "7d"] {
            let (code, body) = call(
                &admin,
                "GET",
                &format!("/api/traffic?window={window}"),
                &ro_auth,
                "",
            )
            .await;
            assert_eq!(200, code, "{window}: {body}");
            let doc: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(window, doc["window"]);
            assert_eq!(true, doc["hosts"].is_object());
            assert_eq!(true, doc["locations"].is_object());
        }
        let (bad_code, _) =
            call(&admin, "GET", "/api/traffic?window=99d", &ro_auth, "").await;
        assert_eq!(400, bad_code);

        // 2. RO cannot clear; RW clears.
        let (ro_clr, _) =
            call(&admin, "POST", "/api/traffic/clear", &ro_auth, "").await;
        assert_eq!(403, ro_clr);
        let (rw_clr, rw_clr_body) =
            call(&admin, "POST", "/api/traffic/clear", &rw_auth, "").await;
        assert_eq!(200, rw_clr, "{rw_clr_body}");
        let clr_doc: serde_json::Value =
            serde_json::from_str(&rw_clr_body).unwrap();
        assert_eq!(true, clr_doc["cleared"]);

        // 3. Updating basic.traffic_enabled = false applies immediately (0ms).
        let (save_off_code, save_off_body) = call(
            &admin,
            "POST",
            "/api/configs/pingap/basic",
            &rw_auth,
            &json!({
                "traffic_enabled": false,
                "traffic_file": snap_path.display().to_string(),
            })
            .to_string(),
        )
        .await;
        assert_eq!(204, save_off_code, "{save_off_body}");
        let (_, disabled_body) =
            call(&admin, "GET", "/api/traffic?window=15m", &ro_auth, "").await;
        let disabled_doc: serde_json::Value =
            serde_json::from_str(&disabled_body).unwrap();
        assert_eq!(false, disabled_doc["enabled"]);
        assert_eq!(0, disabled_doc["memory_bytes"]);

        // Re-enable for clean global state.
        let (save_on_code, _) = call(
            &admin,
            "POST",
            "/api/configs/pingap/basic",
            &rw_auth,
            &json!({
                "traffic_enabled": true,
                "traffic_file": "off",
            })
            .to_string(),
        )
        .await;
        assert_eq!(204, save_on_code);
        pingap_performance::set_traffic_enabled(true);
    }

    pub(in crate::plugin) async fn call_with_headers(
        admin: &AdminServe,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: &str,
    ) -> HttpResponse {
        let mut raw =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:3018\r\n");
        for (k, v) in extra_headers {
            raw.push_str(&format!("{k}: {v}\r\n"));
        }
        if !body.is_empty() {
            raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        raw.push_str(&format!("\r\n{body}"));
        let mock_io = Builder::new().read(raw.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        match admin
            .handle_request(
                PluginStep::Request,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap()
        {
            pingap_core::RequestPluginResult::Respond(resp) => resp,
            other => panic!("expected Respond, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_totp_auth_contract_lockout_and_bearer_exemption() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, "[basic]\nname = \"totp-gw\"\n").unwrap();
        let manager = Arc::new(
            pingap_config::new_file_config_manager(file.to_str().unwrap())
                .unwrap(),
        );
        // spellchecker:off
        let raw_secret = "MZXW6YTBOI======";
        // spellchecker:on
        let decoded_secret =
            crate::plugin::admin_security::decode_base32(raw_secret).unwrap();
        let rw_tok = "totp-rw-token";
        let rw_hash = Sha256::digest(rw_tok.as_bytes()).encode_hex::<String>();

        let mut conf = toml::from_str::<PluginConf>(&format!(
            r#"
category = "admin"
path = "/"
ip_fail_limit = 3
totp_secret = "{raw_secret}"
authorizations = ["{}"]
tokens = ["rw:{rw_hash}"]
"#,
            pingap_util::base64_encode("admin:secret123"),
        ))
        .unwrap();
        let mut admin = AdminServe::try_from(&conf).unwrap();
        admin.manager = manager;

        // Invalid Base32 totp_secret fails config construction.
        conf.insert("totp_secret".to_string(), "111!".into());
        assert!(AdminServe::try_from(&conf).is_err());

        let now = pingap_core::now_sec();
        let ts = now.to_string();
        let login_hash =
            Sha256::digest(format!("admin:secret123:{ts}").as_bytes())
                .encode_hex::<String>();
        let auth = format!("{login_hash}:{ts}");

        // 1. Bearer token stays exempt from TOTP and sees totp_enabled: true.
        let bearer_resp = call_with_headers(
            &admin,
            "GET",
            "/api/basic",
            &[("Authorization", &format!("Bearer {rw_tok}"))],
            "",
        )
        .await;
        assert_eq!(200, bearer_resp.status.as_u16());
        let basic_doc: serde_json::Value =
            serde_json::from_slice(&bearer_resp.body).unwrap();
        assert_eq!(true, basic_doc["totp_enabled"]);

        // 2. Missing X-Pingap-Totp returns 401 + X-Pingap-Totp-Required: true
        // and does NOT count against failed-login lockout.
        for _ in 0..4 {
            let missing = call_with_headers(
                &admin,
                "GET",
                "/api/basic",
                &[("Authorization", &auth)],
                "",
            )
            .await;
            assert_eq!(401, missing.status.as_u16());
            let has_req_header = missing.headers.as_ref().is_some_and(|hdrs| {
                hdrs.iter().any(|(k, v)| {
                    k.as_str() == "x-pingap-totp-required"
                        && v.to_str().ok() == Some("true")
                })
            });
            assert_eq!(true, has_req_header);
        }

        // 3. Valid X-Pingap-Totp succeeds and sets BOTH X-Pingap-Totp-Session
        // and Set-Cookie: pingap_totp=...; HttpOnly; SameSite=Strict; Path=/.
        let code = crate::plugin::admin_security::generate_totp_at_step(
            &decoded_secret,
            now / 30,
        );
        let ok_resp = call_with_headers(
            &admin,
            "GET",
            "/api/basic",
            &[("Authorization", &auth), ("X-Pingap-Totp", &code)],
            "",
        )
        .await;
        assert_eq!(200, ok_resp.status.as_u16());
        let hdrs = ok_resp.headers.unwrap_or_default();
        let session_tok = hdrs
            .iter()
            .find(|(k, _)| k.as_str() == "x-pingap-totp-session")
            .and_then(|(_, v)| v.to_str().ok())
            .expect("X-Pingap-Totp-Session must be returned")
            .to_string();
        let set_cookie = hdrs
            .iter()
            .find(|(k, _)| k == header::SET_COOKIE)
            .and_then(|(_, v)| v.to_str().ok())
            .expect("Set-Cookie must be returned")
            .to_string();
        assert!(
            set_cookie.starts_with(&format!(
                "pingap_totp={session_tok}; HttpOnly; SameSite=Strict; Path=/"
            )),
            "{set_cookie}"
        );

        // 4. Subsequent request using X-Pingap-Totp-Session OR pingap_totp cookie succeeds.
        let by_header = call_with_headers(
            &admin,
            "GET",
            "/api/basic",
            &[
                ("Authorization", &auth),
                ("X-Pingap-Totp-Session", &session_tok),
            ],
            "",
        )
        .await;
        assert_eq!(200, by_header.status.as_u16());

        let by_cookie = call_with_headers(
            &admin,
            "GET",
            "/api/basic",
            &[
                ("Authorization", &auth),
                ("Cookie", &format!("pingap_totp={session_tok}")),
            ],
            "",
        )
        .await;
        assert_eq!(200, by_cookie.status.as_u16());

        // 5. Invalid non-empty X-Pingap-Totp counts toward lockout (limit = 3).
        for attempt in 0..3 {
            let bad = call_with_headers(
                &admin,
                "GET",
                "/api/basic",
                &[("Authorization", &auth), ("X-Pingap-Totp", "000000")],
                "",
            )
            .await;
            assert_eq!(401, bad.status.as_u16(), "attempt {attempt}");
        }
        let locked = call_with_headers(
            &admin,
            "GET",
            "/api/basic",
            &[("Authorization", &auth), ("X-Pingap-Totp", &code)],
            "",
        )
        .await;
        assert_eq!(403, locked.status.as_u16());
    }

    #[tokio::test]
    async fn test_webhook_portal_bans_backup_and_sse_endpoints() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(
            &file,
            r#"
[basic]
name = "portal-gw"

[locations.pub_loc]
path = "/pub"
portal_show = true
portal_name = "Public Site"

[locations.priv_loc]
path = "/priv"
portal_show = false
"#,
        )
        .unwrap();
        let manager = Arc::new(
            pingap_config::new_file_config_manager(file.to_str().unwrap())
                .unwrap(),
        );
        let rw_tok = "all-rw-tok";
        let ro_tok = "all-ro-tok";
        let rw_hash = Sha256::digest(rw_tok.as_bytes()).encode_hex::<String>();
        let ro_hash = Sha256::digest(ro_tok.as_bytes()).encode_hex::<String>();
        let conf = toml::from_str::<PluginConf>(&format!(
            r#"
category = "admin"
path = "/"
tokens = ["rw:{rw_hash}"]
readonly_tokens = ["ro:{ro_hash}"]
"#
        ))
        .unwrap();
        let mut admin = AdminServe::try_from(&conf).unwrap();
        admin.manager = manager;
        let rw_auth = format!("Bearer {rw_tok}");
        let ro_auth = format!("Bearer {ro_tok}");

        // 1. Backup & restore reject read-only tokens (including GET /api/backup).
        for (method, path, body) in [
            ("GET", "/api/backup", ""),
            ("POST", "/api/backup", "{}"),
            ("POST", "/api/restore?dry_run=1", "{}"),
            ("POST", "/api/notifications/test", "{}"),
            ("POST", "/api/bans", r#"{"ip":"192.0.2.5"}"#),
            ("DELETE", "/api/bans/192.0.2.5", ""),
        ] {
            let resp = call_with_headers(
                &admin,
                method,
                path,
                &[("Authorization", &ro_auth)],
                body,
            )
            .await;
            assert_eq!(403, resp.status.as_u16(), "{method} {path}");
        }

        // 2. Portal endpoint allows RO and supports ?include_all=1.
        let portal_pub = call_with_headers(
            &admin,
            "GET",
            "/api/portal",
            &[("Authorization", &ro_auth)],
            "",
        )
        .await;
        assert_eq!(200, portal_pub.status.as_u16());
        let pub_json: serde_json::Value =
            serde_json::from_slice(&portal_pub.body).unwrap();
        assert_eq!(1, pub_json["sites"].as_array().unwrap().len());
        assert_eq!("Public Site", pub_json["sites"][0]["name"]);

        let portal_all = call_with_headers(
            &admin,
            "GET",
            "/api/portal?include_all=1",
            &[("Authorization", &ro_auth)],
            "",
        )
        .await;
        assert_eq!(200, portal_all.status.as_u16());
        let all_json: serde_json::Value =
            serde_json::from_slice(&portal_all.body).unwrap();
        assert_eq!(2, all_json["sites"].as_array().unwrap().len());

        // 3. Notifications test: 400 on empty URL, 200 on local HTTP listener.
        let empty_wh = call_with_headers(
            &admin,
            "POST",
            "/api/notifications/test",
            &[("Authorization", &rw_auth)],
            r#"{"webhook":""}"#,
        )
        .await;
        assert_eq!(400, empty_wh.status.as_u16());

        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wh_addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                    )
                    .await;
                let _ = sock.shutdown().await;
            }
        });
        let ok_wh = call_with_headers(
            &admin,
            "POST",
            "/api/notifications/test",
            &[("Authorization", &rw_auth)],
            &json!({
                "webhook": format!("http://{wh_addr}/hook"),
                "webhook_type": "normal",
            })
            .to_string(),
        )
        .await;
        let _ = server_task.await;
        assert_eq!(200, ok_wh.status.as_u16());
        let ok_wh_json: serde_json::Value =
            serde_json::from_slice(&ok_wh.body).unwrap();
        assert_eq!(true, ok_wh_json["ok"]);

        // 4. Bans: POST -> GET -> DELETE URL-encoded IPv6.
        let ban_resp = call_with_headers(
            &admin,
            "POST",
            "/api/bans",
            &[("Authorization", &rw_auth)],
            r#"{"ip":"2001:db8::99","duration_secs":120}"#,
        )
        .await;
        assert_eq!(200, ban_resp.status.as_u16());
        let list_bans = call_with_headers(
            &admin,
            "GET",
            "/api/bans",
            &[("Authorization", &ro_auth)],
            "",
        )
        .await;
        assert_eq!(200, list_bans.status.as_u16());
        assert!(
            String::from_utf8_lossy(&list_bans.body).contains("2001:db8::99")
        );
        let unban_resp = call_with_headers(
            &admin,
            "DELETE",
            "/api/bans/2001%3Adb8%3A%3A99",
            &[("Authorization", &rw_auth)],
            "",
        )
        .await;
        assert_eq!(200, unban_resp.status.as_u16());
        let unban_json: serde_json::Value =
            serde_json::from_slice(&unban_resp.body).unwrap();
        assert_eq!(true, unban_json["removed"]);

        // 5. GET /api/debug/requests + SSE stream over duplex IO dropping subscriber guard on close.
        let ro_live_snapshot = call_with_headers(
            &admin,
            "GET",
            "/api/debug/requests?limit=10&sample_rate=50&lease_secs=5",
            &[("Authorization", &ro_auth)],
            "",
        )
        .await;
        assert_eq!(200, ro_live_snapshot.status.as_u16());
        let ro_live_json: serde_json::Value =
            serde_json::from_slice(&ro_live_snapshot.body).unwrap();
        assert_eq!(100, ro_live_json["sample_rate"]);

        let rw_live_snapshot = call_with_headers(
            &admin,
            "GET",
            "/api/debug/requests?limit=10&sample_rate=50&lease_secs=5",
            &[("Authorization", &rw_auth)],
            "",
        )
        .await;
        assert_eq!(200, rw_live_snapshot.status.as_u16());
        let rw_live_json: serde_json::Value =
            serde_json::from_slice(&rw_live_snapshot.body).unwrap();
        assert_eq!(50, rw_live_json["sample_rate"]);
        pingap_core::set_live_tail_sample_rate(100);
        pingap_core::touch_live_tail_lease(0);

        let before_subs = pingap_core::live_tail_subscriber_count();
        let (client_io, server_io) = tokio::io::duplex(8192);
        let req_bytes = format!(
            "GET /api/debug/requests/stream?host=sse.example HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nAuthorization: {ro_auth}\r\n\r\n"
        );
        let (mut client_read, mut client_write) = tokio::io::split(client_io);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let _ = client_write.write_all(req_bytes.as_bytes()).await;
            let _ = client_write.flush().await;
            tokio::time::sleep(Duration::from_millis(80)).await;
            // Keep write open briefly until read finishes below.
            drop(client_write);
        });

        let mut sse_session = Session::new_h1(Box::new(server_io));
        sse_session.read_request().await.unwrap();
        let admin_arc = Arc::new(admin);
        let sse_admin = admin_arc.clone();
        let sse_task = tokio::spawn(async move {
            let res = sse_admin
                .handle_request(
                    PluginStep::Request,
                    &mut sse_session,
                    &mut Ctx::default(),
                )
                .await
                .unwrap();
            match res {
                pingap_core::RequestPluginResult::Respond(resp) => {
                    assert_eq!(999, resp.status.as_u16());
                },
                other => panic!("expected Respond(999), got {other:?}"),
            }
        });

        // Wait until SSE header + `: connected` arrives, emit a matching live request,
        // then drop the client reader to verify clean teardown decrements subscriber count.
        use tokio::io::AsyncReadExt;
        let mut received = Vec::new();
        let mut buf = [0u8; 2048];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut emitted = false;
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(
                Duration::from_millis(200),
                client_read.read(&mut buf),
            )
            .await
            {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => {
                    received.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&received);
                    if !emitted && text.contains(": connected") {
                        emitted = true;
                        pingap_core::record_live_request(
                            pingap_core::LiveRequestEntry {
                                id: 0,
                                timestamp: 1_700_000_000_000,
                                server: "web".to_string(),
                                scheme: "https".to_string(),
                                host: "sse.example".to_string(),
                                method: "GET".to_string(),
                                uri: "/ping".to_string(),
                                path: "/ping".to_string(),
                                location: "pub_loc".to_string(),
                                upstream: "u1".to_string(),
                                upstream_addr: "127.0.0.1:4000".to_string(),
                                client_ip: "127.0.0.1".to_string(),
                                status: 200,
                                latency_ms: 2,
                                upstream_latency_ms: Some(1),
                                req_bytes: 0,
                                resp_bytes: 4,
                                request_id: None,
                                proto: "HTTP/1.1".to_string(),
                                tls_version: None,
                            },
                        );
                    }
                    if text.contains("sse.example") {
                        break;
                    }
                },
                Ok(Err(_)) => break,
            }
        }
        let sse_text = String::from_utf8_lossy(&received).to_string();
        assert!(sse_text.contains("text/event-stream"), "{sse_text}");
        assert!(sse_text.contains(": connected"), "{sse_text}");
        assert!(sse_text.contains("sse.example"), "{sse_text}");
        drop(client_read);

        let _ = tokio::time::timeout(Duration::from_secs(2), sse_task).await;
        assert_eq!(before_subs, pingap_core::live_tail_subscriber_count());
    }

    #[tokio::test]
    async fn test_totp_replay_interactive_logout_subpath_and_token_only_flags()
    {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, "[basic]\nname = \"totp-v020\"\n").unwrap();
        let manager = Arc::new(
            pingap_config::new_file_config_manager(file.to_str().unwrap())
                .unwrap(),
        );
        // spellchecker:off
        let raw_secret = "MZXW6YTBOI======";
        // spellchecker:on
        let decoded_secret =
            crate::plugin::admin_security::decode_base32(raw_secret).unwrap();

        // Token-only config reports totp_enabled: false despite totp_secret.
        let tok_hash = Sha256::digest(b"tok").encode_hex::<String>();
        let tok_conf = toml::from_str::<PluginConf>(&format!(
            r#"
category = "admin"
path = "/admin"
totp_secret = "{raw_secret}"
tokens = ["rw:{tok_hash}"]
"#
        ))
        .unwrap();
        let mut tok_admin = AdminServe::try_from(&tok_conf).unwrap();
        tok_admin.manager = manager.clone();
        let tok_basic = call_with_headers(
            &tok_admin,
            "GET",
            "/admin/api/basic",
            &[("Authorization", "Bearer tok")],
            "",
        )
        .await;
        let tok_json: serde_json::Value =
            serde_json::from_slice(&tok_basic.body).unwrap();
        assert_eq!(false, tok_json["totp_enabled"]);

        let conf = toml::from_str::<PluginConf>(&format!(
            r#"
category = "admin"
path = "/admin"
totp_secret = "{raw_secret}"
authorizations = ["{}"]
"#,
            pingap_util::base64_encode("totp_replay_user:pw-old"),
        ))
        .unwrap();
        let mut admin = AdminServe::try_from(&conf).unwrap();
        admin.manager = manager.clone();

        let now = pingap_core::now_sec();
        let ts = now.to_string();
        let login_hash =
            Sha256::digest(format!("totp_replay_user:pw-old:{ts}").as_bytes())
                .encode_hex::<String>();
        let auth = format!("{login_hash}:{ts}");

        // First use of code succeeds and scopes cookie to Path=/admin + Secure under TLS.
        let code = crate::plugin::admin_security::generate_totp_at_step(
            &decoded_secret,
            now / 30,
        );
        let mut tls_ctx = Ctx::default();
        tls_ctx.conn.tls_version = Some("TLSv1.3".into());
        let raw_tls_req = format!(
            "GET /admin/api/basic HTTP/1.1\r\nHost: 127.0.0.1:3018\r\nAuthorization: {auth}\r\nX-Pingap-Totp: {code}\r\n\r\n"
        );
        let mock_io = Builder::new().read(raw_tls_req.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let result = admin
            .handle_request(PluginStep::Request, &mut session, &mut tls_ctx)
            .await
            .unwrap();
        assert_eq!(true, tls_ctx.state.admin);
        let ok_resp = match result {
            pingap_core::RequestPluginResult::Respond(resp) => resp,
            other => panic!("expected Respond, got {other:?}"),
        };
        assert_eq!(200, ok_resp.status.as_u16());
        let hdrs = ok_resp.headers.unwrap_or_default();
        let session_tok = hdrs
            .iter()
            .find(|(k, _)| k.as_str() == "x-pingap-totp-session")
            .unwrap()
            .1
            .to_str()
            .unwrap()
            .to_string();
        let cookie_hdr = hdrs
            .iter()
            .find(|(k, _)| k == header::SET_COOKIE)
            .unwrap()
            .1
            .to_str()
            .unwrap()
            .to_string();
        assert!(cookie_hdr.contains("Path=/admin"), "{cookie_hdr}");
        assert!(cookie_hdr.contains("; Secure"), "{cookie_hdr}");

        // Replay of the same 6-digit code fails even without valid session.
        let replay = call_with_headers(
            &admin,
            "GET",
            "/admin/api/basic",
            &[("Authorization", &auth), ("X-Pingap-Totp", &code)],
            "",
        )
        .await;
        assert_eq!(401, replay.status.as_u16());

        // Valid cookie fails when X-Pingap-Totp-Interactive: true is present.
        let interactive = call_with_headers(
            &admin,
            "GET",
            "/admin/api/basic",
            &[
                ("Authorization", &auth),
                ("Cookie", &format!("pingap_totp={session_tok}")),
                ("X-Pingap-Totp-Interactive", "true"),
            ],
            "",
        )
        .await;
        assert_eq!(401, interactive.status.as_u16());

        // Password change invalidates existing session token for same username.
        let rotated_conf = toml::from_str::<PluginConf>(&format!(
            r#"
category = "admin"
path = "/admin"
totp_secret = "{raw_secret}"
authorizations = ["{}"]
"#,
            pingap_util::base64_encode("totp_replay_user:pw-new"),
        ))
        .unwrap();
        let mut rotated_admin = AdminServe::try_from(&rotated_conf).unwrap();
        rotated_admin.manager = manager;
        let new_hash =
            Sha256::digest(format!("totp_replay_user:pw-new:{ts}").as_bytes())
                .encode_hex::<String>();
        let stale = call_with_headers(
            &rotated_admin,
            "GET",
            "/admin/api/basic",
            &[
                ("Authorization", &format!("{new_hash}:{ts}")),
                ("Cookie", &format!("pingap_totp={session_tok}")),
            ],
            "",
        )
        .await;
        assert_eq!(401, stale.status.as_u16());

        // POST /admin/api/logout returns 204 and clears cookie on /admin and /.
        let logout =
            call_with_headers(&admin, "POST", "/admin/api/logout", &[], "")
                .await;
        assert_eq!(204, logout.status.as_u16());
        let clear_cookies: Vec<String> = logout
            .headers
            .unwrap_or_default()
            .into_iter()
            .filter(|(k, _)| *k == header::SET_COOKIE)
            .map(|(_, v)| v.to_str().unwrap().to_string())
            .collect();
        assert!(
            clear_cookies
                .iter()
                .any(|c| c.contains("Path=/admin") && c.contains("Max-Age=0"))
        );
        assert!(
            clear_cookies
                .iter()
                .any(|c| c.contains("Path=/") && c.contains("Max-Age=0"))
        );
    }

    #[tokio::test]
    async fn test_ro_live_tail_masking_local_ca_endpoint_and_webhook_env() {
        let mut hdr_file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(
            &mut hdr_file,
            b"X-From-Ref: resolved-ref-ok\n",
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        let ref_toml = format!(
            r#"
[basic]
name = "wh-env"
webhook_secret = "old-secret"
webhook_headers = ["$FILE:{}"]
"#,
            hdr_file.path().to_string_lossy()
        );
        std::fs::write(&file, &ref_toml).unwrap();
        let manager = Arc::new(
            pingap_config::new_file_config_manager(file.to_str().unwrap())
                .unwrap(),
        );
        let ro_tok = "ro-v020";
        let rw_tok = "rw-v020";
        let conf = toml::from_str::<PluginConf>(&format!(
            r#"
category = "admin"
path = "/"
tokens = ["rw:{}"]
readonly_tokens = ["ro:{}"]
"#,
            Sha256::digest(rw_tok.as_bytes()).encode_hex::<String>(),
            Sha256::digest(ro_tok.as_bytes()).encode_hex::<String>(),
        ))
        .unwrap();
        let mut admin = AdminServe::try_from(&conf).unwrap();
        admin.manager = manager;
        let ro_auth = format!("Bearer {ro_tok}");
        let rw_auth = format!("Bearer {rw_tok}");

        // RO live requests mask query secrets and cannot mutate global sample_rate.
        pingap_core::set_live_tail_sample_rate(100);
        pingap_core::record_live_request(pingap_core::LiveRequestEntry {
            id: 0,
            timestamp: 1_700_000_000_010,
            server: "web".to_string(),
            scheme: "https".to_string(),
            host: "ro-mask.example".to_string(),
            method: "GET".to_string(),
            uri: "/auth?access_token=topsecret999&safe=ok".to_string(),
            path: "/auth".to_string(),
            location: "l1".to_string(),
            upstream: "u1".to_string(),
            upstream_addr: "127.0.0.1:4000".to_string(),
            client_ip: "127.0.0.1".to_string(),
            status: 200,
            latency_ms: 1,
            upstream_latency_ms: Some(1),
            req_bytes: 0,
            resp_bytes: 2,
            request_id: None,
            proto: "HTTP/1.1".to_string(),
            tls_version: None,
        });
        let ro_live = call_with_headers(
            &admin,
            "GET",
            "/api/debug/requests?host=ro-mask.example&sample_rate=10",
            &[("Authorization", &ro_auth)],
            "",
        )
        .await;
        assert_eq!(200, ro_live.status.as_u16());
        let ro_json: serde_json::Value =
            serde_json::from_slice(&ro_live.body).unwrap();
        assert_eq!(100, ro_json["sample_rate"]);
        let masked_uri = ro_json["requests"][0]["uri"].as_str().unwrap();
        assert!(masked_uri.contains("safe=ok"), "{masked_uri}");
        assert!(!masked_uri.contains("topsecret999"), "{masked_uri}");

        // local_ca_cert_response emits PEM + instructions and never private key.
        let ca_dir = tempfile::tempdir().unwrap();
        let ca_resp =
            local_ca_cert_response(Some(ca_dir.path().to_path_buf())).await;
        assert_eq!(200, ca_resp.status.as_u16());
        let ca_json: serde_json::Value =
            serde_json::from_slice(&ca_resp.body).unwrap();
        assert!(
            ca_json["pem"]
                .as_str()
                .unwrap()
                .contains("BEGIN CERTIFICATE")
        );
        assert!(!ca_json["pem"].as_str().unwrap().contains("PRIVATE KEY"));
        assert!(ca_json["instructions"].as_str().unwrap().contains("macOS"));

        // Invalid Telegram / URL schemes rejected with 400.
        let bad_tg = call_with_headers(
            &admin,
            "POST",
            "/api/notifications/test",
            &[("Authorization", &rw_auth)],
            r#"{"webhook":"https://api.telegram.org/bot1/sendMessage","webhook_type":"telegram"}"#,
        )
        .await;
        assert_eq!(400, bad_tg.status.as_u16());

        // Missing $ENV: reference is rejected with 400.
        let missing_env = call_with_headers(
            &admin,
            "POST",
            "/api/notifications/test",
            &[("Authorization", &rw_auth)],
            r#"{"webhook":"$ENV:PINGAP_NO_SUCH_REF_99999","webhook_type":"normal"}"#,
        )
        .await;
        assert_eq!(400, missing_env.status.as_u16());

        // Stored $FILE: header is resolved while empty webhook_secret clears stored value.
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wh_addr = listener.local_addr().unwrap();
        let captured = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
            let _ = sock.shutdown().await;
            String::from_utf8_lossy(&buf[..n]).to_string()
        });
        let wh_resp = call_with_headers(
            &admin,
            "POST",
            "/api/notifications/test",
            &[("Authorization", &rw_auth)],
            &json!({
                "webhook": format!("http://{wh_addr}/hook"),
                "webhook_type": "normal",
                "webhook_secret": ""
            })
            .to_string(),
        )
        .await;
        let raw_req = captured.await.unwrap();
        assert_eq!(200, wh_resp.status.as_u16());
        let lower_req = raw_req.to_ascii_lowercase();
        assert!(
            lower_req.contains("x-from-ref: resolved-ref-ok"),
            "{raw_req}"
        );
        assert!(!lower_req.contains("x-signature"), "{raw_req}");
    }

    #[tokio::test]
    async fn test_admin_auth_enabled_in_basic_info_json() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, "[basic]\nname = \"auth-flag\"\n").unwrap();
        try_init_config_manager(&file.to_string_lossy()).unwrap();
        let manager = Arc::new(
            pingap_config::new_file_config_manager(file.to_str().unwrap())
                .unwrap(),
        );

        let build_admin = |body: &str| {
            let conf = toml::from_str::<PluginConf>(body).unwrap();
            let mut admin = AdminServe::try_from(&conf).unwrap();
            admin.manager = manager.clone();
            admin
        };

        // Unauthenticated admin reports admin_auth_enabled: false.
        let open_admin = build_admin("category = \"admin\"\npath = \"/\"\n");
        let open_json = open_admin.basic_info_json(false).await.unwrap();
        assert_eq!(false, open_json["admin_auth_enabled"]);

        // Basic authorization reports admin_auth_enabled: true.
        let auth_admin = build_admin(&format!(
            "category = \"admin\"\npath = \"/\"\nauthorizations = [\"{}\"]\n",
            pingap_util::base64_encode("rw:pw"),
        ));
        let auth_json = auth_admin.basic_info_json(false).await.unwrap();
        assert_eq!(true, auth_json["admin_auth_enabled"]);

        // Bearer tokens (rw and ro) report admin_auth_enabled: true.
        let rw_tok = Sha256::digest(b"rw-tok").encode_hex::<String>();
        let ro_tok = Sha256::digest(b"ro-tok").encode_hex::<String>();
        let tok_admin = build_admin(&format!(
            "category = \"admin\"\npath = \"/\"\ntokens = [\"rw:{rw_tok}\"]\nreadonly_tokens = [\"ro:{ro_tok}\"]\n",
        ));
        let tok_json = tok_admin.basic_info_json(false).await.unwrap();
        assert_eq!(true, tok_json["admin_auth_enabled"]);

        // Also cover readonly_authorizations and readonly_tokens independently.
        let mut ro_auth_admin = build_admin(&format!(
            "category = \"admin\"\npath = \"/\"\nauthorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]\n",
            pingap_util::base64_encode("rw:pw"),
            pingap_util::base64_encode("ro:pw"),
        ));
        ro_auth_admin.authorizations.clear();
        let ro_auth_json = ro_auth_admin.basic_info_json(true).await.unwrap();
        assert_eq!(true, ro_auth_json["admin_auth_enabled"]);

        let mut ro_tok_admin = tok_admin;
        ro_tok_admin.tokens.retain(|token| token.read_only);
        assert_eq!(1, ro_tok_admin.tokens.len());
        let ro_tok_json = ro_tok_admin.basic_info_json(true).await.unwrap();
        assert_eq!(true, ro_tok_json["admin_auth_enabled"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_docker_containers_endpoint_matching_and_readonly_labels() {
        use std::collections::BTreeMap;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tempdir = tempfile::tempdir().unwrap();
        let missing_sock = tempdir.path().join("missing.sock");
        let cfg = pingap_config::PingapTomlConfig::from_toml(
            r#"
[upstreams.web_up]
addrs = ["127.0.0.1:8080 3"]

[upstreams.net_up]
addrs = ["172.18.0.5:3000"]

[upstreams.other_up]
addrs = ["10.9.9.9:9999"]
"#,
        )
        .unwrap()
        .to_running_config(pingap_config::MissingReference::Refuse)
        .unwrap();

        let unavailable = super::query_docker_containers_for_config(
            Some(missing_sock.to_str().unwrap()),
            &cfg,
            false,
        )
        .await;
        assert_eq!(false, unavailable.available);
        assert!(unavailable.error.is_some());
        assert!(unavailable.containers.is_empty());

        let sock_path = tempdir.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let payload = r#"[
  {
    "Id": "abcdef0123456789",
    "Names": ["/api-svc"],
    "Image": "api:latest",
    "State": "running",
    "Status": "Up 1h",
    "Ports": [
      { "PrivatePort": 3000, "PublicPort": 8080, "IP": "0.0.0.0", "Type": "tcp" }
    ],
    "NetworkSettings": {
      "Networks": {
        "appnet": { "IPAddress": "172.18.0.5" }
      }
    },
    "Labels": {
      "pingap.host": "api.example.com",
      "API_TOKEN": "should-be-filtered"
    }
  }
]"#;
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    loop {
                        let n = stream.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let rw_res = super::query_docker_containers_for_config(
            Some(sock_path.to_str().unwrap()),
            &cfg,
            false,
        )
        .await;
        assert_eq!(true, rw_res.available);
        assert_eq!(None, rw_res.error);
        assert_eq!(1, rw_res.containers.len());
        assert_eq!(
            vec!["net_up".to_string(), "web_up".to_string()],
            rw_res.containers[0].matched_upstreams
        );
        assert_eq!(
            Some(BTreeMap::from([(
                "pingap.host".to_string(),
                "api.example.com".to_string()
            )])),
            rw_res.containers[0].labels
        );

        let ro_res = super::query_docker_containers_for_config(
            Some(sock_path.to_str().unwrap()),
            &cfg,
            true,
        )
        .await;
        srv.abort();
        assert_eq!(true, ro_res.available);
        assert_eq!(None, ro_res.containers[0].labels);
        let ro_json = serde_json::to_value(&ro_res).unwrap();
        assert_eq!(
            false,
            ro_json["containers"][0]
                .as_object()
                .unwrap()
                .contains_key("labels")
        );

        // Verify HTTP handler allowlist allows read_only and returns 200 JSON.
        let cfg_file = tempdir.path().join("pingap.toml");
        std::fs::write(&cfg_file, "[basic]\nname = \"docker-http\"\n").unwrap();
        try_init_config_manager(&cfg_file.to_string_lossy()).unwrap();
        let manager = Arc::new(
            pingap_config::new_file_config_manager(cfg_file.to_str().unwrap())
                .unwrap(),
        );
        let rw_tok = "rw-docker-tok";
        let ro_tok = "ro-docker-tok";
        let admin_conf = toml::from_str::<PluginConf>(&format!(
            r#"
category = "admin"
path = "/"
tokens = ["rw:{}"]
readonly_tokens = ["ro:{}"]
"#,
            Sha256::digest(rw_tok.as_bytes()).encode_hex::<String>(),
            Sha256::digest(ro_tok.as_bytes()).encode_hex::<String>(),
        ))
        .unwrap();
        let mut admin = AdminServe::try_from(&admin_conf).unwrap();
        admin.manager = manager;

        let ro_http = call_with_headers(
            &admin,
            "GET",
            "/api/docker/containers",
            &[("Authorization", &format!("Bearer {ro_tok}"))],
            "",
        )
        .await;
        assert_eq!(200, ro_http.status.as_u16());
        let parsed: super::DockerContainersResponse =
            serde_json::from_slice(&ro_http.body).unwrap();
        for c in &parsed.containers {
            assert_eq!(None, c.labels);
        }

        let rw_http = call_with_headers(
            &admin,
            "GET",
            "/api/docker/containers",
            &[("Authorization", &format!("Bearer {rw_tok}"))],
            "",
        )
        .await;
        assert_eq!(200, rw_http.status.as_u16());
    }

    #[tokio::test]
    async fn test_basic_info_includes_builtin_plugins() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, "[basic]\nname = \"builtin-check\"\n").unwrap();
        try_init_config_manager(&file.to_string_lossy()).unwrap();
        let manager = Arc::new(
            pingap_config::new_file_config_manager(file.to_str().unwrap())
                .unwrap(),
        );
        let conf = toml::from_str::<PluginConf>(
            "category = \"admin\"\npath = \"/\"\n",
        )
        .unwrap();
        let mut admin = AdminServe::try_from(&conf).unwrap();
        admin.manager = manager;

        let resp =
            call_with_headers(&admin, "GET", "/api/basic", &[], "").await;
        assert_eq!(200, resp.status.as_u16());
        let basic: super::BasicInfo =
            serde_json::from_slice(&resp.body).unwrap();
        let by_name: std::collections::HashMap<String, (String, String)> =
            basic
                .builtin_plugins
                .into_iter()
                .map(|item| (item.name, (item.category, item.step)))
                .collect();
        assert_eq!(
            Some(&("compression".to_string(), "early_request".to_string())),
            by_name.get("pingap:compression")
        );
        assert_eq!(
            Some(&("compression".to_string(), "early_request".to_string())),
            by_name.get("pingap:compressionUpstream")
        );
        assert_eq!(
            Some(&("ping".to_string(), "request".to_string())),
            by_name.get("pingap:ping")
        );
        assert_eq!(
            Some(&("stats".to_string(), "request".to_string())),
            by_name.get("pingap:stats")
        );
        assert_eq!(
            Some(&("request_id".to_string(), "request".to_string())),
            by_name.get("pingap:requestId")
        );
        assert_eq!(
            Some(&("accept_encoding".to_string(), "early_request".to_string())),
            by_name.get("pingap:acceptEncodingAdjustment")
        );
    }

    #[tokio::test]
    async fn test_configs_batch_atomic_conflict_dry_run_and_crc32_preservation()
    {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        let initial_toml = r#"[basic]
name = "batch-gw"
webhook = "https://hook.test/send?key=wh-url-secret"
webhook_secret = "wh-secret-original"

[upstreams.old_up]
addrs = ["127.0.0.1:5000"]

[locations.api_loc]
upstream = "old_up"
path = "/api"

[plugins.jwt_auth]
category = "jwt"
secret = "jwt-secret-original"
header = "Authorization"

[plugins.console_admin]
category = "admin"
path = "/console"

[storages.frag]
category = "config"
value = "read_timeout = \"7s\"\nsecret = \"frag-secret-original\""
secret = "storage-secret-original"
"#;
        std::fs::write(&file, initial_toml).unwrap();
        let rw_tok = "rw-batch-tok";
        let ro_tok = "ro-batch-tok";
        let rw_hash = Sha256::digest(rw_tok.as_bytes()).encode_hex::<String>();
        let ro_hash = Sha256::digest(ro_tok.as_bytes()).encode_hex::<String>();
        let (admin, manager) = new_admin_on(
            &file,
            &format!(
                "tokens = [\"rw:{rw_hash}\"]\nreadonly_tokens = [\"ro:{ro_hash}\"]"
            ),
        );
        let rw_auth = format!("Bearer {rw_tok}");
        let ro_auth = format!("Bearer {ro_tok}");

        // 1. Read-only account/token receives 403 on batch (and ?dry_run=1).
        for path in ["/api/configs/batch", "/api/configs/batch?dry_run=1"] {
            let resp = call_with_headers(
                &admin,
                "POST",
                path,
                &[("Authorization", &ro_auth)],
                &json!({
                    "upserts": [{
                        "category": "upstream",
                        "name": "u_ro",
                        "config": { "addrs": ["127.0.0.1:6000"] }
                    }]
                })
                .to_string(),
            )
            .await;
            assert_eq!(403, resp.status.as_u16(), "{path}");
        }

        // 2. Category/name/admin-plugin guards.
        let bad_cat = call_with_headers(
            &admin,
            "POST",
            "/api/configs/batch",
            &[("Authorization", &rw_auth)],
            &json!({
                "upserts": [{
                    "category": "unknown_cat",
                    "name": "x",
                    "config": {}
                }]
            })
            .to_string(),
        )
        .await;
        assert_eq!(400, bad_cat.status.as_u16());

        let empty_name = call_with_headers(
            &admin,
            "POST",
            "/api/configs/batch",
            &[("Authorization", &rw_auth)],
            &json!({
                "upserts": [{
                    "category": "upstream",
                    "name": "",
                    "config": { "addrs": ["127.0.0.1:6000"] }
                }]
            })
            .to_string(),
        )
        .await;
        assert_eq!(400, empty_name.status.as_u16());

        for admin_payload in [
            json!({
                "upserts": [{
                    "category": "plugin",
                    "name": "new_admin",
                    "config": { "category": "admin", "path": "/a" }
                }]
            }),
            json!({
                "upserts": [{
                    "category": "plugin",
                    "name": "console_admin",
                    "config": { "category": "mock", "path": "/m" }
                }]
            }),
            json!({
                "deletes": [{
                    "category": "plugin",
                    "name": "console_admin"
                }]
            }),
        ] {
            let forbidden = call_with_headers(
                &admin,
                "POST",
                "/api/configs/batch",
                &[("Authorization", &rw_auth)],
                &admin_payload.to_string(),
            )
            .await;
            assert_eq!(403, forbidden.status.as_u16(), "{admin_payload}");
        }

        // 3. Fetch digests & masked secrets via RO GET /api/configs.
        let configs_ro_resp = call_with_headers(
            &admin,
            "GET",
            "/api/configs",
            &[("Authorization", &ro_auth)],
            "",
        )
        .await;
        assert_eq!(200, configs_ro_resp.status.as_u16());
        let ro_json: serde_json::Value =
            serde_json::from_slice(&configs_ro_resp.body).unwrap();

        let configs_rw_resp = call_with_headers(
            &admin,
            "GET",
            "/api/configs",
            &[("Authorization", &rw_auth)],
            "",
        )
        .await;
        let rw_json: serde_json::Value =
            serde_json::from_slice(&configs_rw_resp.body).unwrap();
        let old_up_digest = rw_json["digests"]["upstreams"]["old_up"]
            .as_str()
            .unwrap()
            .to_string();
        let api_loc_digest = rw_json["digests"]["locations"]["api_loc"]
            .as_str()
            .unwrap()
            .to_string();
        let jwt_digest = rw_json["digests"]["plugins"]["jwt_auth"]
            .as_str()
            .unwrap()
            .to_string();

        // 4. expected_digest 409 conflicts: wrong digest, "*" on absent, "" on existing.
        for (req_body, expected_cat, expected_name) in [
            (
                json!({
                    "upserts": [{
                        "category": "location",
                        "name": "api_loc",
                        "config": { "upstream": "old_up", "path": "/v2" },
                        "expected_digest": "deadbeef"
                    }]
                }),
                "location",
                "api_loc",
            ),
            (
                json!({
                    "upserts": [{
                        "category": "location",
                        "name": "api_loc",
                        "config": { "upstream": "old_up", "path": "/v2" },
                        "expected_digest": ""
                    }]
                }),
                "location",
                "api_loc",
            ),
            (
                json!({
                    "upserts": [{
                        "category": "upstream",
                        "name": "missing_up",
                        "config": { "addrs": ["127.0.0.1:7000"] },
                        "expected_digest": "*"
                    }]
                }),
                "upstream",
                "missing_up",
            ),
            (
                json!({
                    "deletes": [{
                        "category": "upstream",
                        "name": "old_up",
                        "expected_digest": "deadbeef"
                    }]
                }),
                "upstream",
                "old_up",
            ),
        ] {
            let conflict = call_with_headers(
                &admin,
                "POST",
                "/api/configs/batch",
                &[("Authorization", &rw_auth)],
                &req_body.to_string(),
            )
            .await;
            assert_eq!(409, conflict.status.as_u16(), "{req_body}");
            let c_json: serde_json::Value =
                serde_json::from_slice(&conflict.body).unwrap();
            assert_eq!("conflict", c_json["code"]);
            assert_eq!(expected_cat, c_json["category"]);
            assert_eq!(expected_name, c_json["name"]);
        }

        // 5. Validation failure leaves storage completely unchanged (atomic rollback).
        let before_invalid = std::fs::read_to_string(&file).unwrap();
        let invalid_batch = call_with_headers(
            &admin,
            "POST",
            "/api/configs/batch",
            &[("Authorization", &rw_auth)],
            &json!({
                "upserts": [
                    {
                        "category": "upstream",
                        "name": "good_up",
                        "config": { "addrs": ["127.0.0.1:7100"] }
                    },
                    {
                        "category": "location",
                        "name": "broken_loc",
                        "config": { "upstream": "non_existent_up", "path": "/broken" }
                    }
                ]
            })
            .to_string(),
        )
        .await;
        assert_eq!(400, invalid_batch.status.as_u16());
        assert_eq!(before_invalid, std::fs::read_to_string(&file).unwrap());

        // 6. ?dry_run=1 validates, masks secrets, computes diff & restart_required without saving.
        let masked_jwt_secret =
            ro_json["plugins"]["jwt_auth"]["secret"].as_str().unwrap();
        assert!(masked_jwt_secret.starts_with("crc32:"));
        let masked_wh_secret =
            ro_json["basic"]["webhook_secret"].as_str().unwrap();
        assert!(masked_wh_secret.starts_with("crc32:"));
        let masked_wh_url = ro_json["basic"]["webhook"].as_str().unwrap();
        assert!(masked_wh_url.contains("crc32:"));
        let masked_storage_sec =
            ro_json["storages"]["frag"]["secret"].as_str().unwrap();
        assert!(masked_storage_sec.starts_with("crc32:"));

        let batch_payload = json!({
            "remark": "swap-upstream-and-update-secrets",
            "deletes": [
                {
                    "category": "upstream",
                    "name": "old_up",
                    "expected_digest": old_up_digest
                }
            ],
            "upserts": [
                {
                    "category": "upstream",
                    "name": "new_up",
                    "config": { "addrs": ["127.0.0.1:5050"] },
                    "expected_digest": ""
                },
                {
                    "category": "location",
                    "name": "api_loc",
                    "config": { "upstream": "new_up", "path": "/api/v2" },
                    "expected_digest": api_loc_digest
                },
                {
                    "category": "plugin",
                    "name": "jwt_auth",
                    "config": {
                        "category": "jwt",
                        "secret": masked_jwt_secret,
                        "header": "X-Auth-Token"
                    },
                    "expected_digest": jwt_digest
                },
                {
                    "category": "basic",
                    "name": "",
                    "config": {
                        "name": "batch-gw-v2",
                        "webhook": masked_wh_url,
                        "webhook_secret": masked_wh_secret
                    }
                },
                {
                    "category": "storage",
                    "name": "frag",
                    "config": {
                        "category": "config",
                        "value": ro_json["storages"]["frag"]["value"],
                        "secret": masked_storage_sec
                    }
                },
                {
                    "category": "server",
                    "name": "web",
                    "config": {
                        "addr": "127.0.0.1:18090",
                        "locations": ["api_loc"]
                    }
                }
            ]
        });

        let dry_resp = call_with_headers(
            &admin,
            "POST",
            "/api/configs/batch?dry_run=1",
            &[("Authorization", &rw_auth)],
            &batch_payload.to_string(),
        )
        .await;
        assert_eq!(200, dry_resp.status.as_u16());
        let dry_body = String::from_utf8_lossy(&dry_resp.body);
        assert!(!dry_body.contains("jwt-secret-original"));
        assert!(!dry_body.contains("wh-secret-original"));
        let dry_json: serde_json::Value =
            serde_json::from_slice(&dry_resp.body).unwrap();
        assert_eq!(true, dry_json["valid"]);
        assert_eq!(true, dry_json["restart_required"]);
        assert!(
            dry_json["updated_categories"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == "server")
        );
        assert_eq!(before_invalid, std::fs::read_to_string(&file).unwrap());
        assert!(admin.list_config_snapshots(false).await.is_empty());

        // 7. Atomic commit applies deletes + upserts, preserves crc32: secrets, records 1 before_batch snapshot.
        let commit_resp = call_with_headers(
            &admin,
            "POST",
            "/api/configs/batch",
            &[("Authorization", &rw_auth)],
            &batch_payload.to_string(),
        )
        .await;
        assert_eq!(200, commit_resp.status.as_u16());
        let commit_json: serde_json::Value =
            serde_json::from_slice(&commit_resp.body).unwrap();
        assert_eq!(true, commit_json["valid"]);
        assert_eq!(true, commit_json["restart_required"]);

        let stored_after = manager.load_all().await.unwrap();
        assert!(
            !stored_after
                .upstreams
                .as_ref()
                .unwrap()
                .contains_key("old_up")
        );
        assert!(
            stored_after
                .upstreams
                .as_ref()
                .unwrap()
                .contains_key("new_up")
        );
        let running_after = stored_after.to_pingap_config(false).unwrap();
        assert_eq!("batch-gw-v2", running_after.basic.name.as_deref().unwrap());
        assert_eq!(
            Some("wh-secret-original"),
            running_after.basic.webhook_secret.as_deref()
        );
        assert_eq!(
            Some("https://hook.test/send?key=wh-url-secret"),
            running_after.basic.webhook.as_deref()
        );
        assert_eq!(
            "jwt-secret-original",
            running_after.plugins["jwt_auth"]["secret"]
                .as_str()
                .unwrap()
        );
        assert_eq!(
            "X-Auth-Token",
            running_after.plugins["jwt_auth"]["header"]
                .as_str()
                .unwrap()
        );
        assert_eq!(
            Some("storage-secret-original"),
            running_after.storages["frag"].secret.as_deref()
        );
        assert!(
            running_after.storages["frag"]
                .value
                .contains("frag-secret-original")
        );

        let snapshots = admin.list_config_snapshots(false).await;
        assert_eq!(1, snapshots.len());
        assert_eq!("before_batch", snapshots[0].source);
        assert_eq!("swap-upstream-and-update-secrets", snapshots[0].remark);
    }
}
