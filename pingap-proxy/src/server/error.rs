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

use ahash::AHashMap;
use http::StatusCode;
use pingora::http::ResponseHeader;
use pingora::protocols::http::error_resp;
use std::sync::LazyLock;

/// Error response headers for the statuses pingap raises itself, built
/// once; any other status is generated on demand the way pingora does it.
static ERROR_RESPONSES: LazyLock<AHashMap<u16, ResponseHeader>> =
    LazyLock::new(|| {
        [400, 404, 408, 413, 421, 429, 500, 502, 503, 504]
            .into_iter()
            .map(|code| (code, error_resp::gen_error_response(code)))
            .collect()
    });

/// The bare response header (status, server, date placeholder, cache
/// control) for an error status, cloned from a prebuilt one when there is
/// one.
pub fn error_response_header(code: u16) -> ResponseHeader {
    ERROR_RESPONSES
        .get(&code)
        .cloned()
        .unwrap_or_else(|| error_resp::gen_error_response(code))
}

/// The status to answer a proxy failure with, and whether the client is
/// gone, so that nothing can be sent to it.
///
/// pingora's own default writes nothing for a downstream read error, write
/// error or closed connection; a write that timed out is treated the same
/// here, since another write would only wait it out again. The `499` is
/// nginx's code for a client that went away, kept for the access log and
/// the metrics. A downstream read timeout is the client failing to send
/// its request or body in time, which is `408` (it used to fall through to
/// `500`).
pub(super) fn classify_proxy_error(e: &pingora::Error) -> (u16, bool) {
    use pingora::ErrorType::*;
    match e.etype() {
        HTTPStatus(code) => (*code, false),
        // spellchecker:off
        _ => {
            match e.esource() {
                // An upstream that did not answer in time is a 504, one
                // that failed any other way a 502: they are different
                // things to be woken up for, and used to be one status.
                pingora::ErrorSource::Upstream => match e.etype() {
                    ConnectTimedout | ReadTimedout | WriteTimedout
                    | TLSHandshakeTimedout => (504, false),
                    t if *t
                        == pingora::protocols::http::v2::client::PING_TIMEDOUT =>
                    {
                        (504, false)
                    },
                    _ => (502, false),
                },
                pingora::ErrorSource::Downstream => match e.etype() {
                    // `H2Error` is what a write to a stream the client
                    // has reset comes back with: over HTTP/2 that is the
                    // client going away, where over HTTP/1.1 it is a
                    // write error. It was a `500` at error level for
                    // every download a browser cancelled.
                    ConnectionClosed | ReadError | WriteError
                    | WriteTimedout | H2Error => (499, true),
                    ReadTimedout | ConnectTimedout => (408, false),
                    // The request itself is malformed - e.g. `Connection`
                    // nominating Host, which the upstream request policy
                    // rejects. pingora's own default answers 400 here; 500
                    // would file a client mistake under server errors.
                    InvalidHTTPHeader => (400, false),
                    _ => (500, false),
                },
                pingora::ErrorSource::Internal
                | pingora::ErrorSource::Unset => (500, false),
            }
        },
        // spellchecker:on
    }
}

/// What the error page tells the client about a failure answered with
/// `code`.
///
/// A 4xx that pingap or a plugin raised carries a message written for the
/// client: which route did not match, which limit was exceeded. Every other
/// error describes the inside of the deployment - an upstream's address, a
/// file path, a pingora error chain - so the page only names the status,
/// and the error itself stays in the log line `fail_to_proxy` writes.
pub(super) fn client_error_message(e: &pingora::Error, code: u16) -> &str {
    let is_status = |e: &pingora::Error| {
        matches!(e.etype(), pingora::ErrorType::HTTPStatus(_))
    };
    if (400..500).contains(&code) && is_status(e) {
        // The error as it was raised. One of a request that is being
        // proxied comes wrapped (`error_while_proxy`) in an error of the
        // same type whose context names the peer: that one is for the
        // log, and showed the address of the upstream on the page.
        let mut raised = e;
        while let Some(cause) = raised
            .cause
            .as_ref()
            .and_then(|cause| cause.downcast_ref::<pingora::BError>())
            && is_status(cause)
        {
            raised = cause;
        }
        if let Some(context) = &raised.context {
            return context.as_str();
        }
    }
    StatusCode::from_u16(code)
        .ok()
        .and_then(|status| status.canonical_reason())
        .unwrap_or("Unknown Error")
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingora::protocols::http::v2::client::PING_TIMEDOUT;
    use pingora::{ErrorSource, ErrorType};
    use pretty_assertions::assert_eq;

    #[test]
    fn test_classify_proxy_error_table() {
        let cases = [
            (
                ErrorSource::Upstream,
                PING_TIMEDOUT,
                (504, false),
                "upstream h2 ping timeout",
            ),
            (
                ErrorSource::Upstream,
                ErrorType::ConnectTimedout,
                (504, false),
                "upstream connect timeout",
            ),
            (
                ErrorSource::Upstream,
                ErrorType::ReadTimedout,
                (504, false),
                "upstream read timeout",
            ),
            (
                ErrorSource::Upstream,
                ErrorType::WriteTimedout,
                (504, false),
                "upstream write timeout",
            ),
            (
                ErrorSource::Upstream,
                ErrorType::TLSHandshakeTimedout,
                (504, false),
                "upstream tls timeout",
            ),
            (
                ErrorSource::Upstream,
                ErrorType::H2Error,
                (502, false),
                "upstream h2 error",
            ),
            (
                ErrorSource::Upstream,
                ErrorType::ConnectRefused,
                (502, false),
                "upstream connect refused",
            ),
            (
                ErrorSource::Downstream,
                ErrorType::H2Error,
                (499, true),
                "downstream h2 reset",
            ),
            (
                ErrorSource::Downstream,
                ErrorType::ConnectionClosed,
                (499, true),
                "downstream closed",
            ),
            (
                ErrorSource::Downstream,
                ErrorType::ReadError,
                (499, true),
                "downstream read error",
            ),
            (
                ErrorSource::Downstream,
                ErrorType::WriteError,
                (499, true),
                "downstream write error",
            ),
            (
                ErrorSource::Downstream,
                ErrorType::WriteTimedout,
                (499, true),
                "downstream write timeout",
            ),
            (
                ErrorSource::Downstream,
                ErrorType::ReadTimedout,
                (408, false),
                "downstream read timeout",
            ),
            (
                ErrorSource::Downstream,
                ErrorType::ConnectTimedout,
                (408, false),
                "downstream connect timeout",
            ),
            (
                ErrorSource::Downstream,
                ErrorType::InvalidHTTPHeader,
                (400, false),
                "downstream invalid header",
            ),
            (
                ErrorSource::Downstream,
                ErrorType::InternalError,
                (500, false),
                "downstream internal error",
            ),
            (
                ErrorSource::Internal,
                ErrorType::ConnectRefused,
                (500, false),
                "internal error",
            ),
            (
                ErrorSource::Unset,
                ErrorType::ReadError,
                (500, false),
                "unset source error",
            ),
            (
                ErrorSource::Upstream,
                ErrorType::HTTPStatus(503),
                (503, false),
                "http status 503",
            ),
            (
                ErrorSource::Internal,
                ErrorType::HTTPStatus(429),
                (429, false),
                "http status 429",
            ),
        ];

        for (source, etype, expected, label) in cases {
            let err = pingora::Error::create(etype, source, None, None);
            assert_eq!(expected, classify_proxy_error(&err), "{label}");
        }
    }

    #[test]
    fn test_client_error_message_nesting_and_privacy() {
        // Nested 4xx HTTPStatus: unwraps inner HTTPStatus cause's client message
        // while hiding outer wrapper context that mentions an upstream peer.
        let inner_404 = pingora::Error::explain(
            pingora::ErrorType::HTTPStatus(404),
            "route /secret not configured",
        );
        let wrapped_404 = inner_404.more_context("Peer: 10.0.0.12:8080");
        assert_eq!(
            "route /secret not configured",
            client_error_message(&wrapped_404, 404)
        );

        // If a non-HTTPStatus cause sits beneath an outer HTTPStatus(404), unwrapping
        // stops at the HTTPStatus level so internal socket details stay hidden.
        let inner_io = pingora::Error::explain(
            pingora::ErrorType::ReadError,
            "10.0.0.12:8080 reset",
        );
        let outer_404 = pingora::Error::create(
            pingora::ErrorType::HTTPStatus(404),
            pingora::ErrorSource::Internal,
            Some(pingora::ImmutStr::Static("missing location")),
            Some(Box::new(inner_io)),
        );
        assert_eq!("missing location", client_error_message(&outer_404, 404));

        // 5xx HTTPStatus hides both outer and inner peer/internal messages.
        let inner_502 = pingora::Error::explain(
            pingora::ErrorType::HTTPStatus(502),
            "dial 192.168.10.5:9000 refused",
        );
        let wrapped_502 =
            inner_502.more_context("while proxying 192.168.10.5:9000");
        assert_eq!("Bad Gateway", client_error_message(&wrapped_502, 502));

        // Non-HTTPStatus error answered with 408/400/502 omits internal context.
        let timeout_err = pingora::Error::create(
            pingora::ErrorType::ReadTimedout,
            pingora::ErrorSource::Downstream,
            Some(pingora::ImmutStr::Static("fd=42 internal buffer detail")),
            None,
        );
        assert_eq!("Request Timeout", client_error_message(&timeout_err, 408));

        let non_standard =
            pingora::Error::new_in(pingora::ErrorType::ReadError);
        assert_eq!("Unknown Error", client_error_message(&non_standard, 999));
    }
}
