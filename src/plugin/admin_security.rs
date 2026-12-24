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

//! Security helpers for the admin server: non-loopback plaintext HTTP detection
//! and RFC 6238 TOTP 2FA verification / signed session tokens.

use bytes::Bytes;
use http::StatusCode;
use http::header::{self, HeaderName, HeaderValue};
use parking_lot::Mutex;
use pingap_core::{HttpResponse, constant_time_eq};
use pingora::http::RequestHeader;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};

const TOTP_PERIOD_SECS: u64 = 30;
const TOTP_MIN_SESSION_TTL_SECS: u64 = 60;
const TOTP_REPLAY_TTL_SECS: u64 = 90;
const TOTP_REPLAY_MAX_ENTRIES: usize = 1024;
const TOTP_SESSION_HEADER: HeaderName =
    HeaderName::from_static("x-pingap-totp-session");
const TOTP_REQUIRED_HEADER: HeaderName =
    HeaderName::from_static("x-pingap-totp-required");

type TotpReplayEntry = ([u8; 32], u64);

static ADMIN_INSECURE_HTTP: AtomicBool = AtomicBool::new(false);
static USED_TOTP_CODES: LazyLock<Mutex<VecDeque<TotpReplayEntry>>> =
    LazyLock::new(|| Mutex::new(VecDeque::new()));

/// Returns whether any running admin server was detected listening over
/// plaintext HTTP on a non-loopback IP address.
pub(crate) fn is_admin_insecure_http() -> bool {
    ADMIN_INSECURE_HTTP.load(Ordering::Relaxed)
}

/// Records the admin plaintext non-loopback HTTP status for `/api/basic`.
pub(crate) fn set_admin_insecure_http(insecure: bool) {
    ADMIN_INSECURE_HTTP.store(insecure, Ordering::Relaxed);
}

fn is_unix_listener(addr: &str) -> bool {
    addr.starts_with("unix:")
}

fn extract_host_from_listener(entry: &str) -> &str {
    if let Some(rest) = entry.strip_prefix('[')
        && let Some((host, _)) = rest.split_once(']')
    {
        return host;
    }
    if entry.parse::<IpAddr>().is_ok() {
        return entry;
    }
    if let Some((host, port)) = entry.rsplit_once(':')
        && port.parse::<u16>().is_ok()
    {
        return host;
    }
    entry
}

fn host_is_loopback(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Returns `true` when `addr` (comma-separated listeners) contains at least one
/// non-unix listener whose IP is not loopback (e.g. `0.0.0.0`, `::`, LAN IP).
pub(crate) fn addr_has_non_loopback_ip(addr: &str) -> bool {
    for raw in addr.split(',') {
        let entry = raw.trim();
        if entry.is_empty() || is_unix_listener(entry) {
            continue;
        }
        let host = extract_host_from_listener(entry);
        if !host_is_loopback(host) {
            return true;
        }
    }
    false
}

/// Evaluates admin servers (`(addr, global_certificates)`) for plaintext HTTP
/// on non-loopback addresses, stores the global indicator, and returns the
/// insecure listener strings.
pub(crate) fn check_and_record_admin_insecure_http<'a>(
    admin_servers: impl IntoIterator<Item = (&'a str, bool)>,
) -> Vec<String> {
    let mut insecure_addrs = Vec::new();
    for (addr, has_tls) in admin_servers {
        if !has_tls && addr_has_non_loopback_ip(addr) {
            insecure_addrs.push(addr.to_string());
        }
    }
    set_admin_insecure_http(!insecure_addrs.is_empty());
    insecure_addrs
}

/// Computes an RFC 3174 SHA-1 digest.
pub(crate) fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9 + 63) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        sha1_compress(&mut state, block);
    }

    let mut out = [0u8; 20];
    for (idx, word) in state.iter().enumerate() {
        let bytes = word.to_be_bytes();
        let offset = idx * 4;
        out[offset..offset + 4].copy_from_slice(&bytes);
    }
    out
}

fn sha1_compress(state: &mut [u32; 5], block: &[u8]) {
    let mut w = [0u32; 80];
    for (idx, word) in w.iter_mut().take(16).enumerate() {
        let offset = idx * 4;
        *word = u32::from_be_bytes([
            block[offset],
            block[offset + 1],
            block[offset + 2],
            block[offset + 3],
        ]);
    }
    for idx in 16..80 {
        w[idx] = (w[idx - 3] ^ w[idx - 8] ^ w[idx - 14] ^ w[idx - 16])
            .rotate_left(1);
    }

    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for (idx, word) in w.iter().enumerate() {
        let (f, k) = sha1_round_const(idx, b, c, d);
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(*word);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

fn sha1_round_const(idx: usize, b: u32, c: u32, d: u32) -> (u32, u32) {
    match idx {
        0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
        20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
        40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
        _ => (b ^ c ^ d, 0xCA62_C1D6),
    }
}

/// Computes RFC 2104 HMAC-SHA1.
pub(crate) fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut normalized = [0u8; 64];
    if key.len() > 64 {
        let digest = sha1_digest(key);
        normalized[..20].copy_from_slice(&digest);
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for idx in 0..64 {
        ipad[idx] ^= normalized[idx];
        opad[idx] ^= normalized[idx];
    }

    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = sha1_digest(&inner);

    let mut outer = [0u8; 64 + 20];
    outer[..64].copy_from_slice(&opad);
    outer[64..].copy_from_slice(&inner_hash);
    sha1_digest(&outer)
}

/// Computes RFC 2104 HMAC-SHA256 using `sha2::Sha256`.
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut normalized = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        normalized[..32].copy_from_slice(&digest);
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for idx in 0..64 {
        ipad[idx] ^= normalized[idx];
        opad[idx] ^= normalized[idx];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn base32_value(ch: u8) -> Option<u32> {
    match ch {
        b'A'..=b'Z' => Some((ch - b'A') as u32),
        b'a'..=b'z' => Some((ch - b'a') as u32),
        b'2'..=b'7' => Some((ch - b'2' + 26) as u32),
        _ => None,
    }
}

/// Decodes a Base32 TOTP secret (RFC 4648), ignoring ASCII spaces, `=`, and case.
pub(crate) fn decode_base32(
    input: &str,
) -> std::result::Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for byte in input.bytes() {
        if byte.is_ascii_whitespace() || byte == b'=' {
            continue;
        }
        let val = base32_value(byte).ok_or_else(|| {
            format!("invalid base32 character '{}'", char::from(byte))
        })?;
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }
    if out.is_empty() {
        return Err("totp_secret cannot be empty".to_string());
    }
    Ok(out)
}

/// Resolves the active Base32-decoded TOTP secret from config (`totp_secret`)
/// or fallback env value (`PINGAP_ADMIN_TOTP_SECRET`).
pub(crate) fn resolve_totp_secret(
    config_secret: &str,
    env_secret: Option<&str>,
) -> std::result::Result<Option<Vec<u8>>, String> {
    let trimmed_config = config_secret.trim();
    if !trimmed_config.is_empty() {
        return decode_base32(trimmed_config).map(Some);
    }
    if let Some(raw_env) = env_secret.map(str::trim).filter(|s| !s.is_empty()) {
        return decode_base32(raw_env).map(Some);
    }
    Ok(None)
}

/// Computes a 6-digit RFC 6238 TOTP value at time step `step`.
pub(crate) fn generate_totp_at_step(secret: &[u8], step: u64) -> String {
    let digest = hmac_sha1(secret, &step.to_be_bytes());
    let offset = (digest[19] & 0x0f) as usize;
    let bin_code = (((digest[offset] & 0x7f) as u32) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    format!("{:06}", bin_code % 1_000_000)
}

/// Verifies a 6-digit RFC 6238 TOTP code allowing `+-1` 30s time step skew.
pub(crate) fn verify_totp_code(
    secret: &[u8],
    code: &str,
    now_secs: u64,
) -> bool {
    let trimmed = code.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let counter = now_secs / TOTP_PERIOD_SECS;
    let mut matched = false;
    for candidate in [
        counter.checked_sub(1),
        Some(counter),
        counter.checked_add(1),
    ]
    .into_iter()
    .flatten()
    {
        let expected = generate_totp_at_step(secret, candidate);
        if constant_time_eq(expected.as_bytes(), trimmed.as_bytes()) {
            matched = true;
        }
    }
    matched
}

/// Verifies a 6-digit RFC 6238 TOTP code and enforces one-time consumption per
/// `(secret, username, code)` within a 90s replay window covering `+-1` steps.
pub(crate) fn verify_and_consume_totp_code(
    secret: &[u8],
    username: &str,
    code: &str,
    now_secs: u64,
) -> bool {
    if !verify_totp_code(secret, code, now_secs) {
        return false;
    }
    let trimmed = code.trim();
    let mut hasher = Sha256::new();
    hasher.update(b"pingap-totp-used-v1");
    hasher.update([0]);
    hasher.update(secret);
    hasher.update([0]);
    hasher.update(username.as_bytes());
    hasher.update([0]);
    hasher.update(trimmed.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();

    let mut cache = USED_TOTP_CODES.lock();
    cache.retain(|(_, expiry)| *expiry > now_secs);
    if cache
        .iter()
        .any(|(seen, _)| constant_time_eq(seen, &digest))
    {
        return false;
    }
    while cache.len() >= TOTP_REPLAY_MAX_ENTRIES {
        cache.pop_front();
    }
    cache.push_back((digest, now_secs.saturating_add(TOTP_REPLAY_TTL_SECS)));
    true
}

fn account_secret_digest_hex(account_secret: &[u8]) -> String {
    hex::encode(Sha256::digest(account_secret))
}

/// Issues an HMAC-SHA256 signed TOTP session token bound to
/// `(username, account_secret, expiry)`.
pub(crate) fn issue_totp_session(
    secret: &[u8],
    username: &str,
    account_secret: &[u8],
    ttl_secs: u64,
    now_secs: u64,
) -> String {
    let expiry =
        now_secs.saturating_add(ttl_secs.max(TOTP_MIN_SESSION_TTL_SECS));
    let user_hex = hex::encode(username.as_bytes());
    let pass_hash = account_secret_digest_hex(account_secret);
    let payload =
        format!("pingap-totp-session-v1:{expiry}:{user_hex}:{pass_hash}");
    let mac = hmac_sha256(secret, payload.as_bytes());
    format!("{user_hex}.{expiry}.{}", hex::encode(mac))
}

/// Verifies an `X-Pingap-Totp-Session` or `pingap_totp` token for
/// `(username, account_secret)`.
pub(crate) fn verify_totp_session(
    secret: &[u8],
    token: &str,
    username: &str,
    account_secret: &[u8],
    now_secs: u64,
) -> bool {
    let mut parts = token.trim().split('.');
    let (Some(user_hex), Some(expiry_str), Some(sig_hex), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Ok(decoded_user) = hex::decode(user_hex) else {
        return false;
    };
    if !constant_time_eq(&decoded_user, username.as_bytes()) {
        return false;
    }
    let Ok(expiry) = expiry_str.parse::<u64>() else {
        return false;
    };
    if expiry <= now_secs {
        return false;
    }
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    if sig_bytes.len() != 32 {
        return false;
    }
    let expected_user_hex = hex::encode(username.as_bytes());
    let pass_hash = account_secret_digest_hex(account_secret);
    let payload = format!(
        "pingap-totp-session-v1:{expiry}:{expected_user_hex}:{pass_hash}"
    );
    let expected = hmac_sha256(secret, payload.as_bytes());
    constant_time_eq(&sig_bytes, &expected)
}

/// Extracts `pingap_totp` from `Cookie` request headers.
pub(crate) fn extract_totp_cookie(
    req_header: &RequestHeader,
) -> Option<String> {
    for raw_header in req_header.headers.get_all(header::COOKIE) {
        let Ok(cookie_str) = raw_header.to_str() else {
            continue;
        };
        for pair in cookie_str.split(';') {
            let Some((name, val)) = pair.trim().split_once('=') else {
                continue;
            };
            if name.trim() == "pingap_totp" {
                let cleaned = val.trim().trim_matches('"');
                if !cleaned.is_empty() {
                    return Some(cleaned.to_string());
                }
            }
        }
    }
    None
}

/// Normalizes an admin plugin mount path into an HTTP cookie `Path` value.
pub(crate) fn admin_cookie_path(plugin_path: &str) -> String {
    let trimmed = plugin_path.trim().trim_end_matches('/');
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

fn format_totp_cookie(
    value: &str,
    cookie_path: &str,
    is_tls: bool,
    clear: bool,
) -> String {
    let path = admin_cookie_path(cookie_path);
    let mut cookie = if clear {
        format!(
            "pingap_totp=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Strict; Path={path}"
        )
    } else {
        format!("pingap_totp={value}; HttpOnly; SameSite=Strict; Path={path}")
    };
    if is_tls {
        cookie.push_str("; Secure");
    }
    cookie
}

/// Builds `X-Pingap-Totp-Session` and `Set-Cookie: pingap_totp=...` response headers.
pub(crate) fn build_totp_session_headers(
    token: &str,
    cookie_path: &str,
    is_tls: bool,
) -> Vec<(HeaderName, HeaderValue)> {
    let mut headers = Vec::with_capacity(2);
    if let Ok(val) = HeaderValue::from_str(token) {
        headers.push((TOTP_SESSION_HEADER, val));
    }
    let cookie = format_totp_cookie(token, cookie_path, is_tls, false);
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        headers.push((header::SET_COOKIE, val));
    }
    headers
}

/// Builds `Set-Cookie` headers clearing `pingap_totp` on `cookie_path`
/// (and `/` when mounted under a sub-path).
pub(crate) fn build_totp_logout_headers(
    cookie_path: &str,
    is_tls: bool,
) -> Vec<(HeaderName, HeaderValue)> {
    let normalized = admin_cookie_path(cookie_path);
    let mut headers = Vec::with_capacity(2);
    if let Ok(val) = HeaderValue::from_str(&format_totp_cookie(
        "",
        &normalized,
        is_tls,
        true,
    )) {
        headers.push((header::SET_COOKIE, val));
    }
    if normalized != "/"
        && let Ok(val) =
            HeaderValue::from_str(&format_totp_cookie("", "/", is_tls, true))
    {
        headers.push((header::SET_COOKIE, val));
    }
    headers
}

/// Builds the 401 response prompting the client for a TOTP code.
pub(crate) fn totp_required_response(invalid_code: bool) -> HttpResponse {
    let msg = if invalid_code {
        r#"{"message":"Invalid TOTP verification code"}"#
    } else {
        r#"{"message":"TOTP verification required"}"#
    };
    let mut resp = HttpResponse {
        status: StatusCode::UNAUTHORIZED,
        body: Bytes::from_static(msg.as_bytes()),
        ..Default::default()
    };
    resp.headers.get_or_insert_default().extend([
        (
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        ),
        (TOTP_REQUIRED_HEADER, HeaderValue::from_static("true")),
    ]);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_addr_has_non_loopback_ip() {
        assert_eq!(false, addr_has_non_loopback_ip("127.0.0.1:3018"));
        assert_eq!(false, addr_has_non_loopback_ip("127.0.0.2:3018"));
        assert_eq!(false, addr_has_non_loopback_ip("[::1]:3018"));
        assert_eq!(false, addr_has_non_loopback_ip("localhost:3018"));
        assert_eq!(false, addr_has_non_loopback_ip("unix:/tmp/admin.sock"));
        assert_eq!(
            false,
            addr_has_non_loopback_ip("127.0.0.1:3018,[::1]:3019")
        );

        assert_eq!(true, addr_has_non_loopback_ip("0.0.0.0:3018"));
        assert_eq!(true, addr_has_non_loopback_ip("[::]:3018"));
        assert_eq!(true, addr_has_non_loopback_ip("192.168.1.50:3018"));
        assert_eq!(
            true,
            addr_has_non_loopback_ip("127.0.0.1:3018,0.0.0.0:3019")
        );

        assert_eq!(
            Vec::<String>::new(),
            check_and_record_admin_insecure_http([("0.0.0.0:3018", true)])
        );
        assert_eq!(false, is_admin_insecure_http());
        assert_eq!(
            vec!["0.0.0.0:3018".to_string()],
            check_and_record_admin_insecure_http([("0.0.0.0:3018", false)])
        );
        assert_eq!(true, is_admin_insecure_http());
        assert_eq!(
            Vec::<String>::new(),
            check_and_record_admin_insecure_http([("127.0.0.1:3018", false)])
        );
        assert_eq!(false, is_admin_insecure_http());
    }

    #[test]
    fn test_sha1_and_hmac_sha1_vectors() {
        // FIPS 180-4 / RFC 3174 vectors
        assert_eq!(
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            hex::encode(sha1_digest(b""))
        );
        assert_eq!(
            "a9993e364706816aba3e25717850c26c9cd0d89d",
            hex::encode(sha1_digest(b"abc"))
        );
        // spellchecker:off
        assert_eq!(
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
            hex::encode(sha1_digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            ))
        );
        // spellchecker:on

        // RFC 2202 HMAC-SHA1 test cases
        assert_eq!(
            "b617318655057264e28bc0b6fb378c8ef146be00",
            hex::encode(hmac_sha1(&[0x0bu8; 20], b"Hi There"))
        );
        assert_eq!(
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
            hex::encode(hmac_sha1(b"Jefe", b"what do ya want for nothing?"))
        );
        assert_eq!(
            "aa4ae5e15272d00e95705637ce8a3b55ed402112",
            hex::encode(hmac_sha1(
                &[0xaau8; 80],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ))
        );
    }

    #[test]
    fn test_decode_base32_vectors() {
        // spellchecker:off
        assert_eq!(b"f".to_vec(), decode_base32("MY======").unwrap());
        assert_eq!(b"fo".to_vec(), decode_base32("MZXQ====").unwrap());
        assert_eq!(b"foo".to_vec(), decode_base32("MZXW6===").unwrap());
        assert_eq!(b"foob".to_vec(), decode_base32("MZXW6YQ=").unwrap());
        assert_eq!(b"fooba".to_vec(), decode_base32("MZXW6YTB").unwrap());
        assert_eq!(
            b"foobar".to_vec(),
            decode_base32("mzxw 6ytb oi======").unwrap()
        );
        // spellchecker:on
        assert!(decode_base32("").is_err());
        assert!(decode_base32("   ===").is_err());
        assert!(decode_base32("INVALID1").is_err());
    }

    #[test]
    fn test_totp_rfc6238_and_skew() {
        // RFC 6238 Appendix B SHA-1 test seed (20 bytes ASCII "12345678901234567890")
        let secret = b"12345678901234567890";
        assert_eq!("287082", generate_totp_at_step(secret, 59 / 30));
        assert_eq!("081804", generate_totp_at_step(secret, 1_111_111_109 / 30));
        assert_eq!("050471", generate_totp_at_step(secret, 1_111_111_111 / 30));
        assert_eq!("005924", generate_totp_at_step(secret, 1_234_567_890 / 30));
        assert_eq!("279037", generate_totp_at_step(secret, 2_000_000_000 / 30));

        let now = 1_234_567_890;
        let current = generate_totp_at_step(secret, now / 30);
        let prev = generate_totp_at_step(secret, now / 30 - 1);
        let next = generate_totp_at_step(secret, now / 30 + 1);
        let two_ahead = generate_totp_at_step(secret, now / 30 + 2);

        assert_eq!(true, verify_totp_code(secret, &current, now));
        assert_eq!(true, verify_totp_code(secret, &prev, now));
        assert_eq!(true, verify_totp_code(secret, &next, now));
        assert_eq!(false, verify_totp_code(secret, &two_ahead, now));
        assert_eq!(false, verify_totp_code(secret, "12345", now));
        assert_eq!(false, verify_totp_code(secret, "abcdef", now));
    }

    #[test]
    fn test_totp_session_binding_and_expiry() {
        let secret = decode_base32("JBSWY3DPEHPK3PXP").unwrap();
        let now = 1_700_000_000;
        let pass = b"secret-1";
        let token = issue_totp_session(&secret, "alice:ops", pass, 300, now);

        assert_eq!(
            true,
            verify_totp_session(&secret, &token, "alice:ops", pass, now + 10)
        );
        assert_eq!(
            false,
            verify_totp_session(&secret, &token, "bob", pass, now + 10)
        );
        assert_eq!(
            false,
            verify_totp_session(
                &secret,
                &token,
                "alice:ops",
                b"secret-2",
                now + 10
            )
        );
        assert_eq!(
            false,
            verify_totp_session(&secret, &token, "alice:ops", pass, now + 300)
        );

        let tampered = format!("{token}0");
        assert_eq!(
            false,
            verify_totp_session(
                &secret,
                &tampered,
                "alice:ops",
                pass,
                now + 10
            )
        );

        let wrong_secret = decode_base32("MZXW6YTBOI======").unwrap();
        assert_eq!(
            false,
            verify_totp_session(
                &wrong_secret,
                &token,
                "alice:ops",
                pass,
                now + 10
            )
        );
    }

    #[test]
    fn test_totp_replay_protection_and_cookie_attributes() {
        let secret = decode_base32("JBSWY3DPEHPK3PXP").unwrap();
        let now = 1_700_001_200;
        let code = generate_totp_at_step(&secret, now / 30);

        // Wrong code must not burn a valid code.
        assert_eq!(
            false,
            verify_and_consume_totp_code(&secret, "alice", "000000", now)
        );
        assert_eq!(
            true,
            verify_and_consume_totp_code(&secret, "alice", &code, now)
        );
        // Second use within the 90s replay window fails, while a distinct account
        // or timestamp past the replay window behaves independently.
        assert_eq!(
            false,
            verify_and_consume_totp_code(&secret, "alice", &code, now + 15)
        );
        assert_eq!(
            true,
            verify_and_consume_totp_code(&secret, "bob", &code, now + 15)
        );

        assert_eq!("/", admin_cookie_path(""));
        assert_eq!("/", admin_cookie_path("/"));
        assert_eq!("/admin", admin_cookie_path("/admin/"));

        let tls_hdrs = build_totp_session_headers("tok123", "/admin/", true);
        let tls_cookie = tls_hdrs
            .iter()
            .find(|(k, _)| *k == header::SET_COOKIE)
            .unwrap()
            .1
            .to_str()
            .unwrap();
        assert_eq!(
            "pingap_totp=tok123; HttpOnly; SameSite=Strict; Path=/admin; Secure",
            tls_cookie
        );

        let logout_hdrs = build_totp_logout_headers("/admin", true);
        assert_eq!(2, logout_hdrs.len());
        assert!(
            logout_hdrs[0]
                .1
                .to_str()
                .unwrap()
                .contains("Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Strict; Path=/admin; Secure")
        );
        assert!(
            logout_hdrs[1]
                .1
                .to_str()
                .unwrap()
                .contains("Path=/; Secure")
        );
    }

    #[test]
    fn test_extract_totp_cookie() {
        let mut req = RequestHeader::build("GET", b"/api/basic", None).unwrap();
        req.insert_header(
            header::COOKIE,
            "foo=bar; pingap_totp=abc.123.def; theme=dark",
        )
        .unwrap();
        assert_eq!(Some("abc.123.def".to_string()), extract_totp_cookie(&req));
    }
}
