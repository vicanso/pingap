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

//! What every other pingap crate builds on: the context of a request
//! ([`Ctx`]), the plugin traits ([`Plugin`], the [`PluginStep`] a plugin
//! runs at and the results it returns), the response a plugin answers
//! with ([`HttpResponse`]), header helpers, background tasks
//! ([`BackgroundTaskService`]), notifications and who the process is
//! ([`Identity`]).
//!
//! A plugin that answers a request itself builds an [`HttpResponse`]:
//!
//! ```
//! use http::StatusCode;
//! use pingap_core::{HTTP_HEADER_NO_STORE, HttpResponse};
//!
//! let resp = HttpResponse::builder(StatusCode::FORBIDDEN)
//!     .header(HTTP_HEADER_NO_STORE.clone())
//!     .body("not allowed")
//!     .finish();
//! assert_eq!(StatusCode::FORBIDDEN, resp.status);
//! assert_eq!(resp.body, "not allowed");
//! ```

#![warn(missing_docs)]

use snafu::Snafu;

static LOG_TARGET: &str = "pingap::core";

/// The errors of this crate.
#[derive(Debug, Snafu)]
pub enum Error {
    /// A value that cannot be used, and why.
    #[snafu(display("invalid error, {message}"))]
    Invalid {
        /// What is wrong with it.
        message: String,
    },
    /// Something of `category` that was asked for is not there.
    #[snafu(display("{category} not found"))]
    NotFound {
        /// The kind of thing that was asked for.
        category: String,
    },
}

/// Creates a new internal error
pub fn new_internal_error(
    status: u16,
    message: impl ToString,
) -> pingora::BError {
    pingora::Error::because(
        pingora::ErrorType::HTTPStatus(status),
        message.to_string(),
        pingora::Error::new(pingora::ErrorType::InternalError),
    )
}

/// The cause of an error that stands for a response of the upstream, see
/// [`new_upstream_status_error`].
const UPSTREAM_STATUS: pingora::ErrorType =
    pingora::ErrorType::Custom("UpstreamStatus");

/// The error a plugin stops a response of the upstream with, for the
/// proxy to answer `status` itself - with the error page of the location -
/// in place of what the upstream sent (`error_page` with `intercept`).
///
/// It is the answer of the upstream and no failure of the proxy, which
/// [`is_upstream_status_error`] tells apart: it is not retried, not
/// answered with a stale response of the cache, and not logged as an
/// error.
pub fn new_upstream_status_error(status: http::StatusCode) -> pingora::BError {
    pingora::Error::because(
        pingora::ErrorType::HTTPStatus(status.as_u16()),
        status.canonical_reason().unwrap_or("Unknown Error"),
        pingora::Error::new(UPSTREAM_STATUS),
    )
}

/// Whether `e` is an error of [`new_upstream_status_error`].
pub fn is_upstream_status_error(e: &pingora::Error) -> bool {
    matches!(e.etype(), pingora::ErrorType::HTTPStatus(_))
        && e.root_etype() == &UPSTREAM_STATUS
}

/// The names `access_log` accepts in place of a format. Here, and not with
/// the formats themselves in `pingap-logger`, so that the config validation
/// knows a preset from a word that is none.
pub const ACCESS_LOG_PRESETS: [&str; 5] =
    ["combined", "common", "short", "tiny", "json"];

mod attempt;
mod auto_ban_store;
mod cache_key;
mod cluster_quota;
mod compression;
mod credential_pool_metrics;
mod ctx;
mod http_header;
mod http_response;
mod identity;
pub mod ja4;
mod live_requests;
mod notification;
mod plugin;
mod proxy_protocol;
mod recent_events;
mod service;
mod ttl_lru_limit;
mod unix_addr;
mod util;

pub use attempt::*;
pub use auto_ban_store::*;
pub use cache_key::*;
pub use cluster_quota::*;
pub use compression::{
    BrotliTail, ResponseCompression, ResponseCompressionBuilder,
    brotli_needs_tail,
};
pub use credential_pool_metrics::*;
pub use ctx::*;
pub use http_header::*;
pub use http_response::*;
pub use identity::*;
pub use ja4::{Ja4Fingerprint, is_grease};
pub use live_requests::*;
pub use notification::*;
pub use pingora_limits::inflight::{Guard, Inflight};
pub use pingora_limits::rate::Rate;
pub use plugin::*;
pub use proxy_protocol::*;
pub use recent_events::*;
pub use service::*;
pub use tinyufo::TinyUfo;
pub use ttl_lru_limit::*;
pub use unix_addr::unix_socket_path;
pub use util::*;

/// Builds an HTTP/1 session that has read `GET <url>` with `headers`, for
/// tests that need a real `Session` without a socket.
#[cfg(test)]
pub(crate) async fn new_test_session(
    headers: &[&str],
    url: &str,
) -> pingora::proxy::Session {
    let headers = headers.join("\r\n");
    let input_header = format!("GET {url} HTTP/1.1\r\n{headers}\r\n\r\n");
    let mock_io = tokio_test::io::Builder::new()
        .read(input_header.as_bytes())
        .build();
    let mut session = pingora::proxy::Session::new_h1(Box::new(mock_io));
    session
        .read_request()
        .await
        .expect("the test request must parse");
    session
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let err = Error::Invalid {
            message: "nope".to_string(),
        };
        assert_eq!("invalid error, nope", err.to_string());
        let err = Error::NotFound {
            category: "widget".to_string(),
        };
        assert_eq!("widget not found", err.to_string());
    }

    #[test]
    fn test_new_internal_error() {
        let err = new_internal_error(500, "Internal Server Error");
        assert_eq!(
            err.to_string().trim(),
            "HTTPStatus context: Internal Server Error cause:  InternalError"
        );
    }

    /// The error that stands for a response of the upstream is told from
    /// one the proxy raised, also from under what it is wrapped in.
    #[test]
    fn test_upstream_status_error() {
        let err = new_upstream_status_error(http::StatusCode::NOT_FOUND);
        assert_eq!(&pingora::ErrorType::HTTPStatus(404), err.etype());
        assert_eq!(
            err.to_string().trim(),
            "HTTPStatus context: Not Found cause:  UpstreamStatus"
        );
        assert!(is_upstream_status_error(&err));
        assert!(!err.retry());
        assert!(is_upstream_status_error(&err.more_context("Peer: a")));

        assert!(!is_upstream_status_error(&new_internal_error(404, "x")));
        assert!(!is_upstream_status_error(&pingora::Error::new(
            pingora::ErrorType::ConnectRefused
        )));
        // a status that has no name
        let err =
            new_upstream_status_error(http::StatusCode::from_u16(499).unwrap());
        assert!(err.to_string().contains("Unknown Error"));
    }

    #[test]
    fn test_cache_use_stale_reexport() {
        let stale = CacheUseStale::parse_tokens(["error", "503"])
            .unwrap()
            .unwrap();
        assert!(stale.allows_error());
        assert!(stale.allows_status(503));
    }

    #[tokio::test]
    async fn test_new_test_session() {
        let session = new_test_session(
            &["Host: github.com", "user-agent: pingap/0.1.1"],
            "/",
        )
        .await;
        assert_eq!(
            b"pingap/0.1.1",
            session.get_header("user-agent").unwrap().as_bytes()
        );
        assert_eq!("/", session.req_header().uri.path());
    }
}
