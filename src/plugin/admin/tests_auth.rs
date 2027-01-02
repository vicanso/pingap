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

use super::AdminServe;
use super::assets::{AdminAsset, EmbeddedStaticFile};
use super::auth::token_time_is_current;
use super::router::{
    MAX_BODY_SIZE, api_route, config_error_response, handle_request_admin,
    is_write_request,
};
use super::test_support::{
    STORED, answer, call_with_headers, new_admin_on, new_admin_session,
    new_admin_with_manager, signed, token_entry, try_admin_from_conf,
};
use crate::runtime::ProxyRuntime;
use hex::ToHex;
use http::header;
use pingap_config::PluginConf;
use pingap_core::{Ctx, HttpResponse, Plugin, PluginStep};
use pingora::proxy::Session;
use pretty_assertions::assert_eq;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use tokio_test::io::Builder;

#[test]
fn test_admin_params() {
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    // spellchecker:off
    let (params, _manager) = new_admin_on(
        file.path(),
        r#"
    path = "/"
    authorizations = [
        "YWRtaW46MTIzMTIz",
        "cGluZ2FwOjEyMzEyMw=="
    ]
    "#,
    );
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

    let rt = params.runtime().unwrap();
    let result = rt.with_plugin_scope(|| {
        AdminServe::try_from(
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
        )
    });

    assert_eq!(
        "Plugin basic_auth, base64 decode error Invalid padding",
        result.err().unwrap().to_string()
    );
}

#[test]
fn test_embedded_static_file() {
    let file = AdminAsset::get("index.html").unwrap();
    let resp: HttpResponse =
        EmbeddedStaticFile(Some(file), Duration::from_secs(60), false).into();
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
    assert_eq!(Some("gzip".to_string()), header(&first, "content-encoding"));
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
    let bad_json = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
    let expected = bad_json.to_string();
    let resp =
        config_error_response(&pingap_core::new_internal_error(400, bad_json));
    assert_eq!(400, resp.status.as_u16());
    assert_eq!(expected, message(&resp));

    // Not one of ours: a 500, and whatever it says.
    let resp = config_error_response(&pingora::Error::new_str("disk on fire"));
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

/// Regression: with a password set, `/configs/...` without the `/api`
/// prefix was routed to the config handlers, and a `.js` suffix skipped
/// authentication.
#[tokio::test]
async fn test_admin_requires_auth_for_api_only() {
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    // spellchecker:off
    let (admin, _) = new_admin_on(
        file.path(),
        r#"
    path = "/"
    authorizations = ["YWRtaW46MTIzMTIz"]
    "#,
    );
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
    // spellchecker:off
    let (admin, _) = new_admin_on(
        file.path(),
        r#"
    path = "/"
    authorizations = ["YWRtaW46MTIzMTIz"]
    ip_fail_limit = 2
    "#,
    );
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

/// Mounted under a prefix: the prefix is removed on a segment boundary.
#[tokio::test]
async fn test_admin_path_prefix() {
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    // spellchecker:off
    let (admin, _) = new_admin_on(
        file.path(),
        r#"
    path = "/pingap/"
    authorizations = ["YWRtaW46MTIzMTIz"]
    "#,
    );
    // spellchecker:on
    let status = async |path: &str| {
        let mut session =
            new_admin_session(&format!("GET {path} HTTP/1.1\r\n\r\n")).await;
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
    let manager = Arc::new(
        pingap_config::new_config_manager(&file.path().to_string_lossy())
            .unwrap(),
    );
    let rt = ProxyRuntime::new(manager, None, None, false);
    let new_admin = |authorization: &str| {
        rt.with_plugin_scope(|| {
            AdminServe::try_from(
                &toml::from_str::<PluginConf>(&format!(
                    "category = \"admin\"\nauthorizations = [\"{authorization}\"]"
                ))
                .unwrap(),
            )
        })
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
        let (code, body) = status("GET", "/api/basic", &authorization).await;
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
        assert_eq!(Some("no-referrer".to_string()), header("referrer-policy"));
    }
}

#[test]
fn test_admin_roles_and_tokens_params() {
    use http::Method;
    // An admin is built over the config manager. The test did not set
    // one up and passed when another had: run alone, or ahead of the
    // others, it failed.
    let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    let manager = Arc::new(
        pingap_config::new_config_manager(&file.path().to_string_lossy())
            .unwrap(),
    );
    let rt = ProxyRuntime::new(manager, None, None, false);
    let new = |conf: &str| {
        rt.with_plugin_scope(|| {
            AdminServe::try_from(
                &toml::from_str::<PluginConf>(&format!(
                    "category = \"admin\"\n{conf}"
                ))
                .unwrap(),
            )
        })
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
        let (status, body) = answer(&admin, "127.0.0.1", &write(headers)).await;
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
        let (status, body) = answer(&admin, "127.0.0.1", &write(headers)).await;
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
            let (status, _) = answer(&admin, server_addr, &read(host)).await;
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
    let (admin, _) =
        new_admin_on(file.path(), r#"authorizations = ["YWRtaW46MTIzMTIz"]"#);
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
            MAX_BODY_SIZE + 1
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
    for _ in 0..=MAX_BODY_SIZE / chunk.len() {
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
    let resp = handle_request_admin(&admin, &mut session, &mut Ctx::default())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(413, resp.status.as_u16());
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
        let mut session =
            new_admin_session(&format!("GET {path} HTTP/1.1\r\n{header}\r\n"))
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
        assert_eq!(Some(401), status("/admin/api/basic", Some(&wrong)).await);
    }
    assert_eq!(Some(403), status("/admin/api/basic", Some(&wrong)).await);
    assert_eq!(Some(403), status("/admin/api/basic", Some(&token())).await);
    // The lock is on the API. The pages still load, and what is not
    // under the admin's prefix was never its to refuse.
    assert_eq!(Some(200), status("/admin/", None).await);
    assert_eq!(None, status("/app/orders", None).await);
}

#[tokio::test]
async fn test_totp_auth_contract_lockout_and_bearer_exemption() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    std::fs::write(&file, "[basic]\nname = \"totp-gw\"\n").unwrap();
    let manager = Arc::new(
        pingap_config::new_file_config_manager(file.to_str().unwrap()).unwrap(),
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
    let admin = try_admin_from_conf(manager.clone(), &conf).unwrap();

    // Invalid Base32 totp_secret fails config construction.
    conf.insert("totp_secret".to_string(), "111!".into());
    assert!(try_admin_from_conf(manager, &conf).is_err());

    let now = pingap_core::now_sec();
    let ts = now.to_string();
    let login_hash = Sha256::digest(format!("admin:secret123:{ts}").as_bytes())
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
async fn test_totp_replay_interactive_logout_subpath_and_token_only_flags() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    std::fs::write(&file, "[basic]\nname = \"totp-v020\"\n").unwrap();
    let manager = Arc::new(
        pingap_config::new_file_config_manager(file.to_str().unwrap()).unwrap(),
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
    let tok_admin = try_admin_from_conf(manager.clone(), &tok_conf).unwrap();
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
    let admin = try_admin_from_conf(manager.clone(), &conf).unwrap();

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
    let rotated_admin = try_admin_from_conf(manager, &rotated_conf).unwrap();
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
        call_with_headers(&admin, "POST", "/admin/api/logout", &[], "").await;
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
async fn test_admin_auth_enabled_in_basic_info_json() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pingap.toml");
    std::fs::write(&file, "[basic]\nname = \"auth-flag\"\n").unwrap();
    let manager = Arc::new(
        pingap_config::new_file_config_manager(file.to_str().unwrap()).unwrap(),
    );

    let build_admin =
        |body: &str| new_admin_with_manager(manager.clone(), body);

    // Unauthenticated admin reports admin_auth_enabled: false.
    let open_admin = build_admin("path = \"/\"\n");
    let open_json = open_admin.basic_info_json(false).await.unwrap();
    assert_eq!(false, open_json["admin_auth_enabled"]);

    // Basic authorization reports admin_auth_enabled: true.
    let auth_admin = build_admin(&format!(
        "path = \"/\"\nauthorizations = [\"{}\"]\n",
        pingap_util::base64_encode("rw:pw"),
    ));
    let auth_json = auth_admin.basic_info_json(false).await.unwrap();
    assert_eq!(true, auth_json["admin_auth_enabled"]);

    // Bearer tokens (rw and ro) report admin_auth_enabled: true.
    let rw_tok = Sha256::digest(b"rw-tok").encode_hex::<String>();
    let ro_tok = Sha256::digest(b"ro-tok").encode_hex::<String>();
    let tok_admin = build_admin(&format!(
        "path = \"/\"\ntokens = [\"rw:{rw_tok}\"]\nreadonly_tokens = [\"ro:{ro_tok}\"]\n",
    ));
    let tok_json = tok_admin.basic_info_json(false).await.unwrap();
    assert_eq!(true, tok_json["admin_auth_enabled"]);

    // Also cover readonly_authorizations and readonly_tokens independently.
    let mut ro_auth_admin = build_admin(&format!(
        "path = \"/\"\nauthorizations = [\"{}\"]\nreadonly_authorizations = [\"{}\"]\n",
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
