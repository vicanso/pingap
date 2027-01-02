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

//! Admin authentication (accounts, bearer API tokens, TOTP verification,
//! cross-site / DNS-rebinding guards).

use super::super::get_str_slice_conf;
use super::{AdminServe, LOG_TARGET, Result};
use hex::ToHex;
use http::{HeaderName, HeaderValue, Method, header};
use pingap_config::{PluginCategory, PluginConf};
use pingap_core::HttpResponse;
use pingap_plugin::Error;
use pingap_util::base64_decode;
use pingora::http::RequestHeader;
use sha2::{Digest, Sha256};
use std::time::Duration;
use tracing::error;

/// A token of the API, as the configuration keeps it: by a name to tell
/// it by, and the SHA-256 of the token itself. Whoever reads the
/// configuration can not use it, and it is revoked by taking its line
/// out.
pub(super) struct ApiToken {
    pub(super) name: String,
    pub(super) hash: [u8; 32],
    pub(super) read_only: bool,
}

/// Who a request to the API comes from.
#[derive(Debug, Clone, PartialEq)]
pub(in crate::plugin) struct Identity {
    /// The user of an account, `token:<name>` for a token, and
    /// `anonymous` on an admin that has no credentials at all.
    pub(in crate::plugin) name: String,
    /// May look and not change.
    pub(in crate::plugin) read_only: bool,
}

/// `user:password` in base64, as `authorizations` has its entries.
pub(super) fn parse_accounts(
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
pub(super) fn parse_tokens(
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

/// The authority a request names: the one of its target (HTTP/2, or an
/// absolute form), or else its `Host`.
pub(super) fn request_authority(header: &RequestHeader) -> String {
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
pub(super) fn refuse_without_credentials(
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

/// How far ahead of this clock the time in a token may be: what the clock
/// of a browser may be off by. A time further ahead is not one a login
/// made now would carry, and a token made with it would outlive `max_age`
/// by as much.
const TOKEN_CLOCK_SKEW: Duration = Duration::from_secs(5 * 60);

/// Whether a token that says it was made at `issued_at` is one to look at
/// further, at `now`: no older than `max_age`, and from no further in the
/// future than [`TOKEN_CLOCK_SKEW`] - or `max_age`, where that is less.
pub(super) fn token_time_is_current(
    now: u64,
    issued_at: &str,
    max_age: Duration,
) -> bool {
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
pub(super) enum TokenRejection {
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
    pub(super) fn counts_as_a_failed_login(self) -> bool {
        matches!(self, Self::Malformed | Self::Mismatch)
    }
    /// What the client is told. Only the time gets an explanation: it is
    /// the one refusal that the right credentials do not fix, and it says
    /// nothing the client did not send itself.
    pub(super) fn message(self) -> &'static [u8] {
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
pub(super) enum AuthMethod {
    Anonymous,
    Bearer,
    Account,
}

impl AdminServe {
    /// Checks the signed token of an API request. Only API routes come
    /// here: what is served without a token is decided by `api_route`, in
    /// one place, so the exemption and the router cannot drift apart.
    /// Whether the admin asks who is there at all.
    pub(super) fn has_credentials(&self) -> bool {
        !self.authorizations.is_empty()
            || !self.readonly_authorizations.is_empty()
            || !self.tokens.is_empty()
    }

    #[cfg(test)]
    pub(super) fn auth_validate(
        &self,
        req_header: &RequestHeader,
    ) -> std::result::Result<Identity, TokenRejection> {
        self.auth_validate_with_method(req_header)
            .map(|(identity, _, _)| identity)
    }

    pub(super) fn auth_validate_with_method(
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
}

pub(super) fn attach_totp_headers(
    resp: &mut HttpResponse,
    totp_headers: Vec<(HeaderName, HeaderValue)>,
) {
    if !totp_headers.is_empty() && resp.status.as_u16() < 900 {
        resp.headers.get_or_insert_default().extend(totp_headers);
    }
}

pub(super) fn verify_totp_for_request(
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
            super::super::admin_security::verify_totp_session(
                secret,
                tok,
                &identity.name,
                account_bytes,
                now,
            )
        }) || super::super::admin_security::extract_totp_cookie(
            req_header,
        )
        .is_some_and(|tok| {
            super::super::admin_security::verify_totp_session(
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
        return Err(super::super::admin_security::totp_required_response(
            false,
        ));
    };
    if !super::super::admin_security::verify_and_consume_totp_code(
        secret,
        &identity.name,
        code,
        now,
    ) {
        plugin.ip_fail_limit.inc(ip);
        return Err(super::super::admin_security::totp_required_response(true));
    }
    let token = super::super::admin_security::issue_totp_session(
        secret,
        &identity.name,
        account_bytes,
        plugin.max_age.as_secs(),
        now,
    );
    let cookie_path =
        super::super::admin_security::admin_cookie_path(&plugin.path);
    Ok(super::super::admin_security::build_totp_session_headers(
        &token,
        &cookie_path,
        is_tls,
    ))
}
