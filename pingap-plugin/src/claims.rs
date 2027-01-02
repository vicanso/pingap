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

use super::{Error, get_str_slice_conf};
use http::{HeaderName, HeaderValue};
use pingap_config::PluginConf;
use pingora::http::RequestHeader;
use smallvec::SmallVec;

type Result<T, E = Error> = std::result::Result<T, E>;

/// Every claim of a token, for the rules that are about more than its
/// times.
pub(crate) type ClaimMap = serde_json::Map<String, serde_json::Value>;

/// A claim as the value of a header: text as it is, a number or a boolean
/// as it is written, a list of those joined by commas. `None` for what has
/// no such form - an object, a list of objects - and for text a header
/// cannot carry, a line break in it above all.
pub(crate) fn claim_header_value(
    value: &serde_json::Value,
) -> Option<HeaderValue> {
    use serde_json::Value;
    let scalar = |value: &Value| match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    };
    let text = match value {
        Value::Array(items) => items
            .iter()
            .map(scalar)
            .collect::<Option<Vec<_>>>()?
            .join(","),
        other => scalar(other)?,
    };
    HeaderValue::from_bytes(text.as_bytes()).ok()
}

#[inline]
fn eq_folded_header(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes().zip(b.bytes()).all(|(lhs, rhs)| {
        let fold = |byte: u8| match byte {
            b'_' => b'-',
            other => other.to_ascii_lowercase(),
        };
        fold(lhs) == fold(rhs)
    })
}

/// Removes from a request every header that is one of `own` to an
/// upstream: the names themselves, and what folds to them when `_` is
/// read as `-`.
pub(crate) fn strip_claim_headers(
    header: &mut RequestHeader,
    own: &[HeaderName],
) {
    if own.is_empty() {
        return;
    }
    let sent: SmallVec<[HeaderName; 4]> = header
        .headers
        .keys()
        .filter(|name| {
            own.iter()
                .any(|claim| eq_folded_header(name.as_str(), claim.as_str()))
        })
        .cloned()
        .collect();
    for name in sent {
        header.remove_header(&name);
    }
}

/// The `claims_to_headers` of a plugin: `claim:Header-Name` entries.
/// `invalid` makes the error of the plugin out of a message.
pub(crate) fn parse_claims_to_headers(
    value: &PluginConf,
    invalid: &dyn Fn(String) -> Error,
) -> Result<Vec<(String, HeaderName)>> {
    get_str_slice_conf(value, "claims_to_headers")
        .iter()
        .map(|item| {
            // At the last colon: a header name has none, and the name of
            // a claim may - the namespaced ones are urls
            // (`https://example.com/roles`).
            let (claim, header) = item
                .rsplit_once(':')
                .map(|(claim, header)| (claim.trim(), header.trim()))
                .filter(|(claim, _)| !claim.is_empty())
                .ok_or_else(|| {
                    invalid(format!(
                        "claims_to_headers: {item:?} should be claim:Header-Name"
                    ))
                })?;
            let name =
                HeaderName::from_bytes(header.as_bytes()).map_err(|_| {
                    invalid(format!(
                        "claims_to_headers: {header:?} is not a header name"
                    ))
                })?;
            // What frames the body or names the upstream is not a place
            // for something a token says.
            if [
                http::header::CONTENT_LENGTH,
                http::header::TRANSFER_ENCODING,
                http::header::HOST,
                http::header::CONNECTION,
            ]
            .contains(&name)
            {
                return Err(invalid(format!(
                    "claims_to_headers: {name} is not a header for a claim"
                )));
            }
            Ok((claim.to_string(), name))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        claim_header_value, eq_folded_header, parse_claims_to_headers,
        strip_claim_headers,
    };
    use crate::Error;
    use http::{HeaderName, HeaderValue};
    use pingap_config::PluginConf;
    use pingora::http::RequestHeader;
    use pretty_assertions::assert_eq;
    use serde_json::json;

    #[test]
    fn test_strip_claim_headers_folding() {
        assert_eq!(true, eq_folded_header("X-User-Id", "x_user_id"));
        assert_eq!(true, eq_folded_header("X_USER_ID", "x-user-id"));
        assert_eq!(false, eq_folded_header("X-User-Id", "x-user-ids"));
        assert_eq!(false, eq_folded_header("X-User-Id", "x-role-id"));

        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("X-User-Id", "1").unwrap();
        req.insert_header("X_User_Id", "2").unwrap();
        req.insert_header("x-tenant_name", "acme").unwrap();
        req.insert_header("X-Other_Header", "keep").unwrap();
        let own = [
            HeaderName::from_static("x-user-id"),
            HeaderName::from_static("x-tenant-name"),
        ];
        strip_claim_headers(&mut req, &own);
        assert_eq!(false, req.headers.contains_key("x-user-id"));
        assert_eq!(false, req.headers.contains_key("x_user_id"));
        assert_eq!(false, req.headers.contains_key("x-tenant_name"));
        assert_eq!(true, req.headers.contains_key("x-other_header"));
    }

    #[test]
    fn test_claim_header_value() {
        assert_eq!(
            Some(HeaderValue::from_static("alice")),
            claim_header_value(&json!("alice"))
        );
        assert_eq!(
            Some(HeaderValue::from_static("42")),
            claim_header_value(&json!(42))
        );
        assert_eq!(
            Some(HeaderValue::from_static("true")),
            claim_header_value(&json!(true))
        );
        assert_eq!(
            Some(HeaderValue::from_static("admin,1,false")),
            claim_header_value(&json!(["admin", 1, false]))
        );
        assert_eq!(None, claim_header_value(&json!(null)));
        assert_eq!(None, claim_header_value(&json!({"nested": 1})));
        assert_eq!(None, claim_header_value(&json!(["ok", {"nested": 1}])));
        assert_eq!(None, claim_header_value(&json!("bad\r\nvalue")));
    }

    #[test]
    fn test_parse_claims_to_headers() {
        let invalid = |message: String| Error::Invalid {
            category: "claims_test".to_string(),
            message,
        };
        let parse = |conf: &str| {
            parse_claims_to_headers(
                &toml::from_str::<PluginConf>(conf).unwrap(),
                &invalid,
            )
            .map_err(|e| e.to_string())
        };

        assert_eq!(
            Ok(vec![
                (
                    "https://example.com/roles".to_string(),
                    HeaderName::from_static("x-roles")
                ),
                ("sub".to_string(), HeaderName::from_static("x-user-id")),
            ]),
            parse(
                r#"claims_to_headers = ["https://example.com/roles:X-Roles", "sub: X-User-Id"]"#
            )
        );

        for (conf, expected) in [
            (
                r#"claims_to_headers = ["sub"]"#,
                r#"claims_to_headers: "sub" should be claim:Header-Name"#,
            ),
            (
                r#"claims_to_headers = [":X-User"]"#,
                r#"claims_to_headers: ":X-User" should be claim:Header-Name"#,
            ),
            (
                r#"claims_to_headers = ["sub:X User"]"#,
                r#"claims_to_headers: "X User" is not a header name"#,
            ),
            (
                r#"claims_to_headers = ["sub:Host"]"#,
                "claims_to_headers: host is not a header for a claim",
            ),
            (
                r#"claims_to_headers = ["sub:Connection"]"#,
                "claims_to_headers: connection is not a header for a claim",
            ),
        ] {
            let err = parse(conf).unwrap_err();
            assert_eq!(true, err.contains(expected), "{conf}: {err}");
        }
    }
}
