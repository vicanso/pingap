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

use pingap_core::{
    AddrStr, get_cookie_value, get_query_value, get_req_header_value,
    resolve_client_ip_str,
};
use pingora::proxy::Session;
use std::borrow::Cow;

/// A pre-parsed, efficient representation of the hash strategy.
#[derive(PartialEq)]
pub enum HashStrategy {
    Url,
    Ip,
    Header(String),
    Cookie(String),
    Query(String),
    Path, // Default
}

impl HashStrategy {
    /// Gets the value to use for consistent hashing.
    /// This is optimized to avoid allocations where possible.
    ///
    /// When the strategy is [`HashStrategy::Ip`] and `client_ip` is empty, the
    /// resolved IP is written back so later callers can reuse it.
    pub fn get_value<'a>(
        &self,
        session: &'a Session,
        client_ip: &'a mut Option<AddrStr>,
    ) -> Cow<'a, str> {
        match self {
            HashStrategy::Url => {
                // The path and query, whatever form the request line has.
                // An HTTP/2 request carries its scheme and host in the uri,
                // and with those hashed in, the same url went to another
                // backend than it did over HTTP/1.1.
                let uri = &session.req_header().uri;
                Cow::Borrowed(
                    uri.path_and_query()
                        .map_or(uri.path(), |value| value.as_str()),
                )
            },
            HashStrategy::Ip => {
                if client_ip.is_none() {
                    let resolved = resolve_client_ip_str(session, None);
                    *client_ip = Some(AddrStr::from(resolved.as_ref()));
                }
                Cow::Borrowed(client_ip.as_deref().unwrap_or_default())
            },
            HashStrategy::Header(key) => {
                get_req_header_value(session.req_header(), key)
                    .map(Cow::Borrowed)
                    .unwrap_or(Cow::Borrowed(""))
            },
            HashStrategy::Cookie(key) => {
                get_cookie_value(session.req_header(), key)
                    .map(Cow::Borrowed)
                    .unwrap_or(Cow::Borrowed(""))
            },
            HashStrategy::Query(key) => {
                get_query_value(session.req_header(), key)
                    .map(Cow::Borrowed)
                    .unwrap_or(Cow::Borrowed(""))
            },
            HashStrategy::Path => {
                Cow::Borrowed(session.req_header().uri.path())
            },
        }
    }
}

impl HashStrategy {
    /// The strategy named by `hash:<hash_type>[:<key>]`; `None` for a
    /// name that is not one.
    pub fn parse(hash_type: &str, key: &str) -> Option<Self> {
        Some(match hash_type {
            "url" => HashStrategy::Url,
            "ip" => HashStrategy::Ip,
            "header" => HashStrategy::Header(key.to_string()),
            "cookie" => HashStrategy::Cookie(key.to_string()),
            "query" => HashStrategy::Query(key.to_string()),
            "" | "path" => HashStrategy::Path,
            _ => return None,
        })
    }
}

impl From<(&str, &str)> for HashStrategy {
    fn from(tuple: (&str, &str)) -> Self {
        Self::parse(tuple.0, tuple.1).unwrap_or(HashStrategy::Path)
    }
}

#[cfg(test)]
mod tests {
    use super::HashStrategy;
    use pingora::proxy::Session;
    use pretty_assertions::assert_eq;
    use tokio_test::io::Builder;

    #[test]
    fn test_new_hash_strategy() {
        assert!(HashStrategy::Url == HashStrategy::from(("url", "")));
        assert!(HashStrategy::Ip == HashStrategy::from(("ip", "")));
        assert!(
            HashStrategy::Header("User-Agent".to_string())
                == HashStrategy::from(("header", "User-Agent"))
        );
        assert!(
            HashStrategy::Cookie("deviceId".to_string())
                == HashStrategy::from(("cookie", "deviceId"))
        );
        assert!(
            HashStrategy::Query("id".to_string())
                == HashStrategy::from(("query", "id"))
        );
        assert!(HashStrategy::Path == HashStrategy::from(("", "")));
        assert!(HashStrategy::Path == HashStrategy::from(("path", "")));
        assert_eq!(true, HashStrategy::parse("nope", "").is_none());
    }

    #[tokio::test]
    async fn test_get_hash_key_value() {
        let headers = [
            "Host: github.com",
            "Referer: https://github.com/",
            "User-Agent: pingap/0.1.1",
            "Cookie: deviceId=abc",
            "Accept: application/json",
            "X-Forwarded-For: 1.1.1.1",
        ]
        .join("\r\n");
        let input_header = format!(
            "GET /vicanso/pingap?id=1234 HTTP/1.1\r\n{headers}\r\n\r\n"
        );
        let mock_io = Builder::new().read(input_header.as_bytes()).build();

        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let mut none = None;
        assert_eq!(
            "/vicanso/pingap?id=1234",
            HashStrategy::Url.get_value(&session, &mut none)
        );

        // Regression: an HTTP/2 request has its scheme and host in the uri,
        // and they were hashed too.
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut h2 = Session::new_h1(Box::new(mock_io));
        h2.read_request().await.unwrap();
        h2.req_header_mut().set_uri(http::Uri::from_static(
            "https://github.com/vicanso/pingap?id=1234",
        ));
        assert_eq!(
            "/vicanso/pingap?id=1234",
            HashStrategy::Url.get_value(&h2, &mut None)
        );

        let mut none = None;
        assert_eq!("1.1.1.1", HashStrategy::Ip.get_value(&session, &mut none));
        // Ip strategy writes the resolved address back for reuse.
        assert_eq!(none.as_deref(), Some("1.1.1.1"));
        let mut cached = Some("2.2.2.2".into());
        assert_eq!(
            "2.2.2.2",
            HashStrategy::Ip.get_value(&session, &mut cached)
        );

        let mut none = None;
        assert_eq!(
            "pingap/0.1.1",
            HashStrategy::Header("User-Agent".to_string())
                .get_value(&session, &mut none)
        );

        let mut none = None;
        assert_eq!(
            "abc",
            HashStrategy::Cookie("deviceId".to_string())
                .get_value(&session, &mut none)
        );
        let mut none = None;
        assert_eq!(
            "1234",
            HashStrategy::Query("id".to_string())
                .get_value(&session, &mut none)
        );
        let mut none = None;
        assert_eq!(
            "/vicanso/pingap",
            HashStrategy::Path.get_value(&session, &mut none)
        );

        // Missing header, cookie, and query fall back to an empty string.
        assert_eq!(
            "",
            HashStrategy::Header("X-Missing".to_string())
                .get_value(&session, &mut none)
        );
        assert_eq!(
            "",
            HashStrategy::Cookie("missing_cookie".to_string())
                .get_value(&session, &mut none)
        );
        assert_eq!(
            "",
            HashStrategy::Query("missing_q".to_string())
                .get_value(&session, &mut none)
        );
    }
}
