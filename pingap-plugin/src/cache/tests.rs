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

use super::*;
use bytes::Bytes;
use http::StatusCode;
use pingap_config::PluginConf;
use pingap_core::{
    CacheResourceKeyspace, Ctx, HttpResponse, PluginStep, SliceSlot,
    get_cache_key,
};
use pingora::cache::Storage;
use pingora::http::RequestHeader;
use pingora::proxy::Session;
use pretty_assertions::assert_eq;
use tokio_test::io::Builder;

pub(super) static BROADCASTER_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());
pub(super) static MEMORY_BACKEND_TEST_LOCK: tokio::sync::RwLock<()> =
    tokio::sync::RwLock::const_new(());

pub(super) async fn purge(cache: &Cache, path: &str) -> HttpResponse {
    let input_header = format!("PURGE {path} HTTP/1.1\r\n\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    // The mock io has no peer address; the proxy records it here when
    // the request comes in.
    ctx.conn.remote_addr = Some("127.0.0.1".into());
    let result = cache
        .handle_request(PluginStep::Request, &mut session, &mut ctx)
        .await
        .unwrap();
    let RequestPluginResult::Respond(resp) = result else {
        panic!("purge must respond, got a pass-through");
    };
    resp
}

pub(super) async fn purge_with_headers(
    cache: &Cache,
    path: &str,
    headers: &str,
) -> HttpResponse {
    let input_header = format!("PURGE {path} HTTP/1.1\r\n{headers}\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    ctx.conn.remote_addr = Some("127.0.0.1".into());
    let result = cache
        .handle_request(PluginStep::Request, &mut session, &mut ctx)
        .await
        .unwrap();
    let RequestPluginResult::Respond(resp) = result else {
        panic!("purge must respond");
    };
    resp
}

pub(super) fn header_value(resp: &HttpResponse, name: &str) -> Option<String> {
    resp.headers.as_ref().and_then(|list| {
        list.iter()
            .find(|(k, _)| k.as_str() == name)
            .and_then(|(_, v)| v.to_str().ok())
            .map(str::to_string)
    })
}

#[test]
fn test_cache_params() {
    let _mem_guard = MEMORY_BACKEND_TEST_LOCK.blocking_read();
    let params = Cache::try_from(
        &toml::from_str::<PluginConf>(
            r###"
eviction = true
headers = ["Accept-Encoding"]
lock = "2s"
lock_retries = 5
max_file_size = "100kb"
predictor = true
max_ttl = "1m"
vary_headers = ["Accept-Encoding", " accept "]
"###,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        Some(vec!["accept-encoding".to_string(), "accept".to_string()]),
        params.vary_headers.as_deref().cloned()
    );
    assert_eq!(Some(5), params.lock_retries);
    assert_eq!(
        Some(5),
        params.cache_option_overrides().unwrap().max_lock_retries
    );
    assert_eq!(true, params.eviction.is_some());
    assert_eq!(
        r#"Some(["Accept-Encoding"])"#,
        format!("{:?}", params.headers)
    );
    assert_eq!(true, params.lock.is_some());
    assert_eq!(100 * 1000, params.max_file_size);
    assert_eq!(60, params.max_ttl.unwrap().as_secs());
    assert_eq!(true, params.predictor.is_some());

    // Unset leaves pingora's defaults alone; negatives are rejected.
    let params = Cache::try_from(
        &toml::from_str::<PluginConf>(r###"lock = "1s""###).unwrap(),
    )
    .unwrap();
    assert_eq!(None, params.lock_retries);
    assert_eq!(true, params.cache_option_overrides().is_none());
    let err = Cache::try_from(
        &toml::from_str::<PluginConf>("lock_retries = -1").unwrap(),
    )
    .err()
    .unwrap()
    .to_string();
    assert_eq!(true, err.contains("lock_retries"), "{err}");
}

/// Regression: `eviction` and `predictor` were on whenever the key was
/// there, so `false` - what the admin form saves for "No" - enabled
/// them.
#[test]
fn test_cache_flags_are_read_by_their_value() {
    let _mem_guard = MEMORY_BACKEND_TEST_LOCK.blocking_read();
    let cache = |conf: &str| {
        Cache::try_from(&toml::from_str::<PluginConf>(conf).unwrap()).unwrap()
    };
    let off = cache("eviction = false\npredictor = false");
    assert_eq!(true, off.eviction.is_none());
    assert_eq!(true, off.predictor.is_none());
    let unset = cache("");
    assert_eq!(true, unset.eviction.is_none());
    assert_eq!(true, unset.predictor.is_none());
    let on = cache("eviction = true\npredictor = true");
    assert_eq!(true, on.eviction.is_some());
    assert_eq!(true, on.predictor.is_some());
}

/// Regression: the values of the configured headers went into the key
/// without their place, the empty ones left out, so `X-A: 1` alone and
/// `X-B: 1` alone shared an entry.
#[tokio::test]
async fn test_cache_key_keeps_a_slot_per_header() {
    let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
    let cache = Cache::try_from(
        &toml::from_str::<PluginConf>("headers = [\"X-A\", \"X-B\"]").unwrap(),
    )
    .unwrap();
    // What the key has in front of the method and the url, for a
    // request with `headers`, to which a plugin after the cache then
    // does `later`.
    let key_with = async |headers: &str, later: &dyn Fn(&mut RequestHeader)| {
        let input = format!("GET /a HTTP/1.1\r\n{headers}\r\n");
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        cache
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        later(session.req_header_mut());
        let key = get_cache_key(&ctx, "GET", session.req_header());
        key.primary_key_str()
            .unwrap_or_default()
            .strip_suffix("GET:/a")
            .unwrap()
            .to_string()
    };
    let key_of = async |headers: &str| key_with(headers, &|_| {}).await;
    assert_eq!("1::", key_of("X-A: 1\r\n").await);
    assert_eq!(":1:", key_of("X-B: 1\r\n").await);
    assert_eq!("1:2:", key_of("X-A: 1\r\nX-B: 2\r\n").await);
    // None of them: nothing is added, as before.
    assert_eq!("", key_of("").await);
    // A `:` in a value cannot move the border between two of them.
    let split = key_of("X-A: https://a.com\r\n").await;
    let shifted = key_of("X-A: https\r\nX-B: //a.com:\r\n").await;
    assert_eq!("https%3A//a.com::", split);
    assert_eq!("https://a.com%3A:", shifted);
    assert_eq!("50%25::", key_of("X-A: 50%\r\n").await);

    // Regression: the headers were read when the cache plugin ran. One
    // that a plugin listed after it sets - `jwt` passing a claim on -
    // was not in the key, and the page of one user was the next
    // one's. They are read when the key is made.
    let set = |value: &'static str| {
        move |header: &mut RequestHeader| {
            header.insert_header("X-A", value).unwrap();
        }
    };
    let alice = key_with("", &set("alice")).await;
    let bob = key_with("", &set("bob")).await;
    assert_eq!("alice::", alice);
    assert_ne!(alice, bob);
    // What the client itself sent under the name does not stand in
    // for what the plugin put there: the key is of what the upstream
    // is asked with.
    assert_eq!("alice::", key_with("X-A: bob\r\n", &set("alice")).await);
    // And a purge that names the variant by sending the header finds
    // the entry such a request made.
    assert_eq!(alice, key_of("X-A: alice\r\n").await);
    // Every line of a header, as the upstream gets them.
    let append = |header: &mut RequestHeader| {
        header.append_header("X-A", "more").unwrap();
    };
    assert_eq!("one, more::", key_with("X-A: one\r\n", &append).await);
    assert_eq!("one, two::", key_of("X-A: one\r\nX-A: two\r\n").await);
}

/// A request that asks for another protocol on its connection is not
/// answered from the cache and what it gets is not kept. Regression:
/// the key of a WebSocket handshake is the one of a plain `GET` of
/// its path, and with the answer to that one kept every handshake
/// got it.
#[tokio::test]
async fn test_cache_leaves_upgrade_requests() {
    let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
    let cache =
        Cache::try_from(&toml::from_str::<PluginConf>("").unwrap()).unwrap();
    for (headers, cached) in [
        ("", true),
        ("Connection: Upgrade\r\nUpgrade: websocket\r\n", false),
    ] {
        let input = format!("GET /cable HTTP/1.1\r\n{headers}\r\n");
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        cache
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!(cached, session.cache.enabled(), "{headers}");
    }
}

#[test]
fn test_key_query() {
    let ignore = CacheQueryRule::Ignore(vec![
        "utm_source".to_string(),
        "fbclid".to_string(),
    ]);
    // In the order of the names, whatever order they came in.
    assert_eq!("a=1&b=2", ignore.key_query("b=2&a=1"));
    assert_eq!("a=1&b=2", ignore.key_query("a=1&b=2"));
    // What is ignored is gone, wherever it stands.
    assert_eq!("a=1&b=2", ignore.key_query("utm_source=x&b=2&fbclid=y&a=1"));
    assert_eq!("", ignore.key_query("utm_source=x"));
    assert_eq!("", ignore.key_query(""));
    // The same name twice keeps its order: it may mean something.
    assert_eq!("a=1&id=2&id=1", ignore.key_query("id=2&id=1&a=1"));
    // A name is the whole name, and a parameter may have no value.
    assert_eq!(
        "debug&utm_source2=x",
        ignore.key_query("utm_source2=x&&debug")
    );

    let allow =
        CacheQueryRule::Allow(vec!["page".to_string(), "size".to_string()]);
    assert_eq!("page=2&size=10", allow.key_query("size=10&x=1&page=2"));
    assert_eq!("", allow.key_query("x=1&y=2"));
}

#[test]
fn test_cache_control_params() {
    let _mem_guard = MEMORY_BACKEND_TEST_LOCK.blocking_read();
    let new = |conf: &str| {
        Cache::try_from(&toml::from_str::<PluginConf>(conf).unwrap())
    };
    let cache = new(
        "default_ttl = \"30s\"\nstatus_ttl = [\"404:10s\", \" 301 : 1h \", \"500:0s\"]\nbypass_headers = [\"X-Preview\"]\nbypass_cookies = [\"session\"]\nignore_query = [\"utm_source\"]\nrespect_client_no_cache = true",
    )
    .unwrap();
    assert_eq!(Some(Duration::from_secs(30)), cache.default_ttl);
    assert_eq!(
        Some(Arc::new(vec![
            (404, Duration::from_secs(10)),
            (301, Duration::from_secs(3600)),
            (500, Duration::ZERO),
        ])),
        cache.status_ttl
    );
    assert_eq!(vec!["x-preview"], cache.bypass_headers);
    assert_eq!(vec!["session"], cache.bypass_cookies);
    assert_eq!(
        Some(Arc::new(CacheQueryRule::Ignore(vec![
            "utm_source".to_string()
        ]))),
        cache.query_rule
    );
    assert_eq!(true, cache.respect_client_no_cache);
    // None of it unless it is asked for.
    let plain = new("").unwrap();
    assert_eq!(None, plain.default_ttl);
    assert_eq!(None, plain.status_ttl);
    assert_eq!(None, plain.query_rule);
    assert_eq!(false, plain.respect_client_no_cache);

    let error = |conf: &str| new(conf).err().unwrap().to_string();
    let prefix = "Plugin cache invalid, message: ";
    for (conf, message) in [
        (
            "status_ttl = [\"404\"]",
            r#"status_ttl: "404" should be status:duration, like 404:10s"#,
        ),
        (
            "status_ttl = [\"abc:10s\"]",
            r#"status_ttl: "abc:10s" should be status:duration, like 404:10s"#,
        ),
        (
            "status_ttl = [\"99:10s\"]",
            r#"status_ttl: "99:10s" should be status:duration, like 404:10s"#,
        ),
        (
            "status_ttl = [\"404:soon\"]",
            r#"status_ttl: "404:soon" should be status:duration, like 404:10s"#,
        ),
        (
            "status_ttl = [\"404:1s\", \"404:2s\"]",
            "status_ttl: 404 is there twice",
        ),
        (
            "status_ttl = [\"304:1m\"]",
            "status_ttl: 304 renews a stored 200 and has no lifetime of its own, set the one of 200",
        ),
        (
            "bypass_headers = [\"X Preview\"]",
            r#"bypass_headers: "X Preview" is not a header name"#,
        ),
        (
            "bypass_cookies = [\" \"]",
            "bypass_cookies: an entry is empty",
        ),
        (
            "ignore_query = [\"a\"]\nquery_allow = [\"b\"]",
            "ignore_query and query_allow can not both be set",
        ),
    ] {
        assert_eq!(format!("{prefix}{message}"), error(conf), "{conf}");
    }
    assert_eq!(
        true,
        error("default_ttl = \"soon\"")
            .starts_with(&format!("{prefix}default_ttl: "))
    );
}

/// Regression: the query of the key was taken when the cache plugin
/// ran, and the upstream asked with it. A `key_auth` listed after the
/// cache takes its credential out of the query (`hide_credentials`)
/// - and the upstream got it all the same, and each holder of a key
/// an entry of their own.
#[tokio::test]
async fn test_key_query_is_of_the_request_the_plugins_leave() {
    let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
    let cache = Cache::try_from(
        &toml::from_str::<PluginConf>("ignore_query = [\"utm_source\"]")
            .unwrap(),
    )
    .unwrap();
    let auth = crate::key_auth::KeyAuth::new(
        &toml::from_str::<PluginConf>(
            "query = \"apikey\"\nkeys = [\"S\"]\nhide_credentials = true",
        )
        .unwrap(),
    )
    .unwrap();
    let mock_io = Builder::new()
        .read(b"GET /x?apikey=S&utm_source=mail&a=1 HTTP/1.1\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    for plugin in [&cache as &dyn Plugin, &auth] {
        let result = plugin
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!(true, result == RequestPluginResult::Continue);
    }
    // What the proxy does from here: the key, then the upstream.
    let info = ctx.cache.as_mut().unwrap();
    info.settle_key_query(session.req_header());
    let mut upstream_request = session.req_header().clone();
    assert_eq!(true, info.ask_with_key_query(&mut upstream_request));
    assert_eq!("/x?a=1", upstream_request.uri.to_string());
    let key = pingap_core::get_cache_key(&ctx, "GET", session.req_header());
    assert_eq!(Some("GET:/x?a=1"), key.primary_key_str());
}

/// What the plugin tells the proxy about a request: whether the cache
/// is asked at all, what the key is made of, and whether the client
/// gets its copy checked.
#[tokio::test]
async fn test_cache_control_of_a_request() {
    let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
    let cache = Cache::try_from(
        &toml::from_str::<PluginConf>(
            "bypass_headers = [\"X-Preview\"]\nbypass_cookies = [\"session\"]\nignore_query = [\"utm_source\"]\nrespect_client_no_cache = true\ndefault_ttl = \"30s\"",
        )
        .unwrap(),
    )
    .unwrap();
    let handle = async |cache: &Cache, target: &str, headers: &str| {
        let input = format!("GET {target} HTTP/1.1\r\n{headers}\r\n");
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        let result = cache
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        // As the proxy does when it makes the key.
        if let Some(info) = ctx.cache.as_mut() {
            info.settle_key_query(session.req_header());
        }
        let key = pingap_core::get_cache_key(&ctx, "GET", session.req_header());
        // What the upstream is asked with, which the proxy makes of
        // the request once it goes there, and the request itself.
        let mut upstream_request = session.req_header().clone();
        if let Some(info) = &ctx.cache {
            assert_eq!(true, info.ask_with_key_query(&mut upstream_request));
        }
        let sent = upstream_request.uri.to_string();
        let asked = session.req_header().uri.to_string();
        (
            result == RequestPluginResult::Continue && session.cache.enabled(),
            key.primary_key_str().unwrap_or_default().to_string(),
            ctx.cache.unwrap_or_default(),
            (sent, asked),
        )
    };

    // The key has the parameters in order and none that is ignored,
    // and the upstream is asked with the same.
    let (cached, key, info, (sent, asked)) =
        handle(&cache, "/list?b=2&utm_source=mail&a=1", "").await;
    assert_eq!(true, cached);
    assert_eq!("GET:/list?a=1&b=2", key);
    assert_eq!("/list?a=1&b=2", sent);
    // The request is left as the client sent it: that is what the
    // access log and the plugins after this one see.
    assert_eq!("/list?b=2&utm_source=mail&a=1", asked);
    assert_eq!(Some(Duration::from_secs(30)), info.default_ttl);
    assert_eq!(false, info.revalidate);
    let (_, same, _, (sent, asked)) = handle(&cache, "/list?a=1&b=2", "").await;
    assert_eq!(key, same);
    // As it came: nothing to put in its place.
    assert_eq!(("/list?a=1&b=2", "/list?a=1&b=2"), (&*sent, &*asked));
    // Nothing left of the query is no query.
    let (_, bare, _, (sent, _)) =
        handle(&cache, "/list?utm_source=mail", "").await;
    assert_eq!("GET:/list", bare);
    assert_eq!("/list", sent);

    // Regression: the key was made of the parameters the rule names
    // and the upstream was asked with all of them. Spelled so that
    // the rule does not know it and the upstream does, a parameter
    // was out of the key and in the response: page 2, stored as the
    // page without a number.
    let allow = Cache::try_from(
        &toml::from_str::<PluginConf>("query_allow = [\"page\"]").unwrap(),
    )
    .unwrap();
    for target in [
        "/list?p%61ge=2",
        "/list?Page=2",
        "/list?x=1;page=2",
        "/list?x=1&p%61ge=2",
    ] {
        let (_, key, _, (sent, _)) = handle(&allow, target, "").await;
        assert_eq!(
            ("GET:/list", "/list"),
            (key.as_str(), sent.as_str()),
            "{target}"
        );
    }
    let (_, key, _, (sent, _)) = handle(&allow, "/list?x=1&page=2", "").await;
    assert_eq!(
        ("GET:/list?page=2", "/list?page=2"),
        (key.as_str(), sent.as_str())
    );
    // The same with a list of what is left out: what hides behind
    // the name of a parameter that is ignored goes with it.
    let (_, key, _, (sent, _)) =
        handle(&cache, "/list?utm_source=x;page=2&a=1", "").await;
    assert_eq!(
        ("GET:/list?a=1", "/list?a=1"),
        (key.as_str(), sent.as_str())
    );

    // Somebody's own request: the cache is not asked. Also with a
    // cookie next to it that is not ASCII, which browsers send as it
    // is and which used to hide every cookie of the header.
    for headers in [
        "X-Preview: 1\r\n",
        "Cookie: theme=dark; session=abc\r\n",
        "Cookie: session=abc\r\n",
        "Cookie: name=张三; session=abc\r\n",
        "Cookie: theme=dark\r\nCookie: session=abc\r\n",
    ] {
        let (cached, ..) = handle(&cache, "/list", headers).await;
        assert_eq!(false, cached, "{headers}");
    }
    // Another cookie is not, nor one that only starts or ends the
    // same.
    for headers in [
        "Cookie: theme=dark\r\n",
        "Cookie: session2=abc; my_session=abc\r\n",
        "Cookie: name=session\r\n",
    ] {
        let (cached, ..) = handle(&cache, "/list", headers).await;
        assert_eq!(true, cached, "{headers}");
    }

    // A reload asks for a checked copy, and gets one where the plugin
    // says clients may.
    for headers in [
        "Cache-Control: no-cache\r\n",
        "Cache-Control: max-age=0\r\n",
        "Cache-Control: no-store, No-Cache\r\n",
        "Pragma: no-cache\r\n",
    ] {
        let (cached, _, info, _) = handle(&cache, "/list", headers).await;
        assert_eq!(true, cached, "{headers}");
        assert_eq!(true, info.revalidate, "{headers}");
    }
    let (_, _, info, _) =
        handle(&cache, "/list", "Cache-Control: max-age=60\r\n").await;
    assert_eq!(false, info.revalidate);

    // Without the options the key is the query as it came, and a
    // client's `no-cache` is not gone by.
    let plain =
        Cache::try_from(&toml::from_str::<PluginConf>("").unwrap()).unwrap();
    let (cached, key, info, (sent, asked)) = handle(
        &plain,
        "/list?b=2&a=1",
        "Cache-Control: no-cache\r\nCookie: session=abc\r\n",
    )
    .await;
    assert_eq!(true, cached);
    assert_eq!("GET:/list?b=2&a=1", key);
    assert_eq!(("/list?b=2&a=1", "/list?b=2&a=1"), (&*sent, &*asked));
    assert_eq!(false, info.revalidate);
    assert_eq!(None, info.key_query);
}

/// The backend is made once the rest of the configuration is known to
/// be good. Made first, a configuration that was then refused had
/// created its directory already - and, on a reload, replaced the
/// backend of the plugin that stayed in use.
#[test]
fn test_cache_backend_is_made_last() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("cache");
    let build = |extra: &str| {
        crate::build_plugin("cache", || {
            Cache::try_from(
                &toml::from_str::<PluginConf>(&format!(
                    "directory = \"{}\"\n{extra}",
                    dir.display()
                ))
                .unwrap(),
            )
        })
    };
    for extra in [
        "max_ttl = \"oops\"",
        "skip = \"(\"",
        "purge_ip_list = [\"nope\"]",
        // of the wrong type, which is only reported after the build
        "eviction = \"yes\"",
        "check_cache_control = \"yes\"",
    ] {
        assert_eq!(true, build(extra).is_err(), "{extra}");
        assert_eq!(false, dir.exists(), "{extra}");
    }
    assert_eq!(true, build("").is_ok());
    assert_eq!(true, dir.exists());
}

/// Regression: only 1, 2 and 3 second locks used to be honoured, every
/// other value silently disabled locking altogether.
#[test]
fn test_cache_lock_any_duration() {
    let _mem_guard = MEMORY_BACKEND_TEST_LOCK.blocking_read();
    let lock_of = |lock: &str| {
        Cache::try_from(
            &toml::from_str::<PluginConf>(&format!(r###"lock = "{lock}""###))
                .unwrap(),
        )
        .unwrap()
        .lock
        .is_some()
    };

    for lock in ["1s", "2s", "3s", "5s", "30s", "500ms", "1m"] {
        assert_eq!(true, lock_of(lock), "lock({lock}) was disabled");
    }
    // Zero explicitly means "no lock".
    assert_eq!(false, lock_of("0s"));
}

#[tokio::test]
async fn test_cache() {
    let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
    let cache = Cache::try_from(
        &toml::from_str::<PluginConf>(
            r###"
namespace = "pingap"
eviction = true
headers = ["Accept-Encoding"]
purge_ip_list = ["127.0.0.1"]
lock = "2s"
max_file_size = "100kb"
predictor = true
max_ttl = "1m"
"###,
        )
        .unwrap(),
    )
    .unwrap();

    let headers = ["Accept-Encoding: gzip"].join("\r\n");
    let input_header =
        format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    cache
        .handle_request(PluginStep::Request, &mut session, &mut ctx)
        .await
        .unwrap();
    assert_eq!(
        "pingap",
        ctx.cache.as_ref().unwrap().namespace.as_ref().unwrap()
    );
    assert_eq!(
        Some("pingapgzip:GET:/vicanso/pingap?size=1"),
        get_cache_key(&ctx, "GET", session.req_header()).primary_key_str()
    );
    assert_eq!(true, session.cache.enabled());
    assert_eq!(100 * 1000, cache.max_file_size);
}

/// Regression: `skip` was matched against the path as it was sent,
/// while the location - and the upstream - go by the path as it is
/// read. Whatever `skip = "^/api/"` was to keep out of the cache got
/// in with a second slash in front of it.
#[tokio::test]
async fn test_skip_goes_by_the_path_as_it_is_read_too() {
    let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
    let cache = Cache::try_from(
        &toml::from_str::<PluginConf>(
            "skip = \"^/api/|[?&]preview=\"\nmax_ttl = \"1m\"\n",
        )
        .unwrap(),
    )
    .unwrap();
    let skipped = async |path: &str| {
        let input_header = format!("GET {path} HTTP/1.1\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let result = cache
            .handle_request(
                PluginStep::Request,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            matches!(result, RequestPluginResult::Skipped),
            !session.cache.enabled(),
            "{path}"
        );
        !session.cache.enabled()
    };
    for path in [
        "/api/me",
        "//api/me",
        "/./api/me",
        "/x/../api/me",
        "/%61pi/me",
        "/api//me?a=1",
        // The query is a part of what is matched, as it is sent.
        "/page?preview=1",
        "//page?a=1&preview=1",
    ] {
        assert_eq!(true, skipped(path).await, "{path}");
    }
    for path in ["/page", "//page", "/apis/me", "/x/api/me", "/page?a=1"] {
        assert_eq!(false, skipped(path).await, "{path}");
    }

    // What a pattern matches of the path as it is sent, it still does.
    let pattern = Regex::new("^//internal/|%2e").unwrap();
    for (path, expected) in [
        ("//internal/x", true),
        ("/internal/x", false),
        ("/a/%2e%2e/b", true),
        ("/b", false),
    ] {
        let uri: http::Uri = path.parse().unwrap();
        assert_eq!(expected, is_skipped(&pattern, &uri), "{path}");
    }
}

#[tokio::test]
async fn test_cache_new_stale_lock_and_min_uses_options() {
    let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("no-create");
    for bad in [
        "lock_age = \"0s\"",
        "lock_timeout = \"0s\"",
        "stale_if_error = \"soon\"",
        "stale_while_revalidate = \"soon\"",
        "use_stale = [\"error\", \"bogus\"]",
        "min_uses = 0",
        "min_uses = -1",
        "min_uses = 1001",
        "min_uses = \"2\"",
    ] {
        let err = Cache::try_from(
            &toml::from_str::<PluginConf>(&format!(
                "directory = \"{}\"\n{bad}",
                dir.display()
            ))
            .unwrap(),
        );
        assert!(err.is_err(), "{bad} should fail");
        assert!(!dir.exists(), "{bad} should fail before directory init");
    }

    // Unset keeps all defaults intact.
    let defaults =
        Cache::try_from(&toml::from_str::<PluginConf>("").unwrap()).unwrap();
    assert!(defaults.cache_option_overrides().is_none());
    assert!(defaults.stale_if_error.is_none());
    assert!(defaults.stale_while_revalidate.is_none());
    assert!(defaults.use_stale.is_none());
    assert!(defaults.min_uses.is_none());

    // lock = "0s" with lock_age unset disables lock; lock_age overrides lock.
    let no_lock = Cache::try_from(
        &toml::from_str::<PluginConf>("lock = \"0s\"").unwrap(),
    )
    .unwrap();
    assert!(no_lock.lock.is_none());

    let configured = Cache::try_from(
        &toml::from_str::<PluginConf>(
            r###"
lock = "0s"
lock_age = "5s"
lock_timeout = "2s"
stale_if_error = "1m"
stale_while_revalidate = "30s"
use_stale = ["error", "timeout", "updating", "http_502", "503"]
min_uses = 1
"###,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(configured.lock.is_some());
    let overrides = configured.cache_option_overrides().unwrap();
    assert_eq!(Some(Duration::from_secs(2)), overrides.wait_timeout);
    assert_eq!(None, overrides.max_lock_retries);
    assert_eq!(Some(Duration::from_secs(60)), configured.stale_if_error);
    assert_eq!(
        Some(Duration::from_secs(30)),
        configured.stale_while_revalidate
    );
    let expected_stale = CacheUseStale::ERROR
        | CacheUseStale::TIMEOUT
        | CacheUseStale::UPDATING
        | CacheUseStale::HTTP_502
        | CacheUseStale::HTTP_503;
    assert_eq!(Some(expected_stale), configured.use_stale);
    assert_eq!(Some(1), configured.min_uses);

    // Single-string use_stale also works, and handle_request populates Ctx.
    let str_stale = Cache::try_from(
        &toml::from_str::<PluginConf>(
            "use_stale = \"error, 404\"\nstale_if_error = \"15s\"\nstale_while_revalidate = \"5s\"",
        )
        .unwrap(),
    )
    .unwrap();
    let mock_io = Builder::new().read(b"GET /x HTTP/1.1\r\n\r\n").build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let mut ctx = Ctx::default();
    str_stale
        .handle_request(PluginStep::Request, &mut session, &mut ctx)
        .await
        .unwrap();
    let info = ctx.cache.unwrap();
    assert_eq!(Some(Duration::from_secs(15)), info.stale_if_error);
    assert_eq!(Some(Duration::from_secs(5)), info.stale_while_revalidate);
    assert_eq!(
        Some(CacheUseStale::ERROR | CacheUseStale::HTTP_404),
        info.use_stale
    );
    assert!(!info.min_uses_blocked);
}

#[tokio::test]
async fn test_min_uses_tracker_and_query_settlement() {
    let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
    let cache = Cache::try_from(
        &toml::from_str::<PluginConf>(
            r###"
namespace = "min-uses-ns"
ignore_query = ["utm_source"]
min_uses = 3
purge_ip_list = ["127.0.0.1"]
"###,
        )
        .unwrap(),
    )
    .unwrap();

    let hit = async |target: &str, host: &str| {
        let input = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        cache
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        ctx.cache.unwrap().min_uses_blocked
    };

    // Host case/port and ignored query parameters normalize into one counter.
    assert_eq!(
        true,
        hit("/item?a=1&utm_source=x", "Example.COM:8080").await
    );
    assert_eq!(true, hit("/item?utm_source=y&a=1", "example.com").await);
    assert_eq!(false, hit("/item?a=1", "example.com").await);
    assert_eq!(false, hit("/item?a=1", "example.com").await);

    // Different path starts its own counter at 1 (< 3).
    assert_eq!(true, hit("/other?a=1", "example.com").await);

    // PURGE does not increment MinUsesTracker.
    let resp =
        purge_with_headers(&cache, "/new-item", "Host: example.com\r\n").await;
    assert_eq!(StatusCode::NO_CONTENT, resp.status);
    assert_eq!(true, hit("/new-item", "example.com").await);
}

#[tokio::test]
async fn test_eviction_managers_hot_reload_resize_and_dry_run_isolation() {
    let _mem_guard = MEMORY_BACKEND_TEST_LOCK.write().await;
    let size_a = 1_114_112u64;
    let size_b = 2_228_224u64;
    let size_dry = 3_342_336u64;

    let build = |max_size: u64, lock_secs: u64| {
        let conf = format!(
            r###"
directory = "memory://?max_size={max_size}b"
eviction = true
lock = "{lock_secs}s"
"###
        );
        Cache::try_from(&toml::from_str::<PluginConf>(&conf).unwrap()).unwrap()
    };

    // 1. `dry_run` before any resize does not allocate an EvictionManager or
    // CacheLock for unseen sizes/durations.
    assert_eq!(
        true,
        pingap_cache::dry_run(|| get_eviction_manager(size_dry)).is_none()
    );
    let dry_before = pingap_cache::dry_run(|| build(size_dry, 17));
    assert_ne!(size_dry, dry_before.http_cache.max_size);
    assert_eq!(
        false,
        EVICTION_MANAGERS.lock().unwrap().contains_key(&size_dry)
    );
    assert_eq!(
        false,
        CACHE_LOCKS
            .lock()
            .unwrap()
            .contains_key(&Duration::from_secs(17))
    );

    // 2. Real build A allocates a Manager for size_a.
    let cache_a = build(size_a, 1);
    assert_eq!(size_a, cache_a.http_cache.max_size);
    let mgr_a = *EVICTION_MANAGERS
        .lock()
        .unwrap()
        .get(&size_a)
        .expect("size_a manager should be registered");
    let ptr_a = cache_a.eviction.unwrap() as *const _ as *const ();
    assert_eq!(mgr_a as *const _ as *const (), ptr_a);

    // 3. Hot-reload resize A -> B creates a distinct Manager for size_b and
    // reuses it on repeated reloads of size_b.
    let cache_b = build(size_b, 1);
    assert_eq!(size_b, cache_b.http_cache.max_size);
    let mgr_b = *EVICTION_MANAGERS
        .lock()
        .unwrap()
        .get(&size_b)
        .expect("size_b manager should be registered");
    let ptr_b = cache_b.eviction.unwrap() as *const _ as *const ();
    assert_eq!(mgr_b as *const _ as *const (), ptr_b);
    assert_eq!(false, std::ptr::eq(ptr_a, ptr_b));

    let cache_b_again = build(size_b, 1);
    let ptr_b_again = cache_b_again.eviction.unwrap() as *const _ as *const ();
    assert_eq!(true, std::ptr::eq(ptr_b, ptr_b_again));

    // 4. `dry_run` after A -> B still returns existing `mgr_b` for `size_b`,
    // never mutates `MEMORY_BACKEND` to `size_dry`, and never inserts
    // `size_dry` into `EVICTION_MANAGERS` or `19s` into `CACHE_LOCKS`.
    let dry_existing = pingap_cache::dry_run(|| get_eviction_manager(size_b));
    assert_eq!(
        Some(ptr_b),
        dry_existing.map(|m| m as *const _ as *const ())
    );
    let dry_after = pingap_cache::dry_run(|| build(size_dry, 19));
    assert_eq!(size_b, dry_after.http_cache.max_size);
    assert_eq!(
        false,
        EVICTION_MANAGERS.lock().unwrap().contains_key(&size_dry)
    );
    assert_eq!(
        false,
        CACHE_LOCKS
            .lock()
            .unwrap()
            .contains_key(&Duration::from_secs(19))
    );

    // Restore default memory backend so sibling tests see an active store.
    let _ = Cache::try_from(&toml::from_str::<PluginConf>("").unwrap());
}

#[tokio::test]
async fn test_bypass_range_and_slice_size_options_and_purge() {
    use pingap_cache::{
        CachePurgeAction, CachePurgeBroadcaster, CachePurgeEvent,
        apply_purge_event, set_purge_broadcaster,
    };
    use pingora::cache::CacheMeta;
    use std::time::SystemTime;

    let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
    let parse = |conf: &str| {
        Cache::try_from(&toml::from_str::<PluginConf>(conf).unwrap())
    };

    // 1. Validation rules.
    assert_eq!(false, parse("").unwrap().bypass_range);
    assert_eq!(None, parse("").unwrap().slice_size);
    for (conf, substr) in [
        ("slice_size = \"0\"", "greater than 0"),
        ("slice_size = \"oops\"", "slice_size:"),
        (
            "bypass_range = true\nslice_size = \"64kb\"",
            "can not both be set",
        ),
        (
            "slice_size = \"2mb\"\nmax_file_size = \"1mb\"",
            "can not exceed max_file_size",
        ),
    ] {
        let err = parse(conf).err().unwrap().to_string();
        assert!(err.contains(substr), "conf={conf} err={err}");
    }

    // Unset max_file_size defaults up to slice_size (including 1mib > 1mb).
    let mib = parse("slice_size = \"1mib\"").unwrap();
    assert_eq!(Some(1024 * 1024), mib.slice_size);
    assert_eq!(1024 * 1024, mib.max_file_size);
    let unlimited =
        parse("slice_size = \"2mb\"\nmax_file_size = \"0b\"").unwrap();
    assert_eq!(Some(2 * 1000 * 1000), unlimited.slice_size);
    assert_eq!(0, unlimited.max_file_size);

    // 2. bypass_range skips Range GET/HEAD while caching plain GET and allowing PURGE.
    let bypass =
        parse("bypass_range = true\npurge_ip_list = [\"127.0.0.1\"]").unwrap();
    let run_req = async |plugin: &Cache, raw: &str| {
        let mock_io = Builder::new().read(raw.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        let res = plugin
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        (res, session.cache.enabled(), ctx)
    };
    let (res, enabled, _) = run_req(
        &bypass,
        "GET /f HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-9\r\n\r\n",
    )
    .await;
    assert!(matches!(res, RequestPluginResult::Skipped));
    assert!(!enabled);
    let (res, enabled, _) =
        run_req(&bypass, "GET /f HTTP/1.1\r\nHost: a.com\r\n\r\n").await;
    assert!(matches!(res, RequestPluginResult::Continue));
    assert!(enabled);
    let (res, _, _) = run_req(
        &bypass,
        "PURGE /f HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-9\r\n\r\n",
    )
    .await;
    assert!(matches!(res, RequestPluginResult::Respond(_)));

    // 3. slice_size enables CacheSliceConfig (leaving Pingora cache off on main session)
    // and passes multi-part ranges straight through.
    let sliced = parse(
        "slice_size = \"64kb\"\nnamespace = \"s-ns\"\npurge_ip_list = [\"127.0.0.1\"]",
    )
    .unwrap();
    let (res, enabled, _) = run_req(
        &sliced,
        "GET /big HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-10,20-30\r\n\r\n",
    )
    .await;
    assert!(matches!(res, RequestPluginResult::Skipped));
    assert!(!enabled);

    let (res, enabled, ctx) = run_req(
        &sliced,
        "GET /big HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-10\r\n\r\n",
    )
    .await;
    assert!(matches!(res, RequestPluginResult::Continue));
    assert!(!enabled);
    assert_eq!(
        Some(64_000),
        ctx.cache
            .as_ref()
            .and_then(|c| c.slice.as_ref())
            .map(|s| s.slice_size)
    );
    assert!(ctx.response_body_stays_plain(|_| false));

    // 4. Linked exact PURGE clears sibling slices + manifest and broadcasts cluster_purge.
    let _lock = BROADCASTER_TEST_LOCK.lock().await;
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            set_purge_broadcaster(None);
        }
    }
    let _reset = Reset;
    struct Recorder {
        directory: Option<String>,
        events: std::sync::Mutex<Vec<CachePurgeEvent>>,
    }
    impl CachePurgeBroadcaster for Recorder {
        fn broadcast(&self, event: CachePurgeEvent) {
            if event.directory == self.directory
                && let Ok(mut guard) = self.events.lock()
            {
                guard.push(event);
            }
        }
    }
    let dir = tempfile::TempDir::new().unwrap();
    let file_sliced = parse(&format!(
        "directory = \"{}\"\nnamespace = \"s-ns\"\nslice_size = \"100b\"\npurge_ip_list = [\"127.0.0.1\"]",
        dir.path().to_string_lossy()
    ))
    .unwrap();
    let recorder = Arc::new(Recorder {
        directory: file_sliced.http_cache.directory.clone(),
        events: std::sync::Mutex::new(Vec::new()),
    });
    set_purge_broadcaster(Some(recorder.clone()));

    let span = pingora::cache::trace::Span::inactive().handle();
    let now = SystemTime::now();
    let ks = CacheResourceKeyspace::from_parts(
        Some("s-ns"),
        "a.com",
        "/big.bin",
        None,
        None,
        vec![],
        vec![],
    );
    let seed = async |cache: &Cache, idx: u32| {
        let slot = SliceSlot::aligned_segment(100, idx).unwrap();
        let key = ks.slice_key(slot);
        let meta = CacheMeta::new(
            now + Duration::from_secs(60),
            now,
            0,
            0,
            pingora::http::ResponseHeader::build(206, None).unwrap(),
        );
        let mut miss = cache
            .http_cache
            .get_miss_handler(&key, &meta, &span)
            .await
            .unwrap();
        miss.write_body(Bytes::from_static(b"slice"), true)
            .await
            .unwrap();
        miss.finish().await.unwrap();
        cache
            .http_cache
            .record_slice_cached(&ks, 100, idx)
            .await
            .unwrap();
        key
    };
    let k0 = seed(&file_sliced, 0).await;
    let k1 = seed(&file_sliced, 1).await;

    let peer_dir = tempfile::TempDir::new().unwrap();
    let peer_sliced = parse(&format!(
        "directory = \"{}\"\nnamespace = \"s-ns\"\nslice_size = \"100b\"",
        peer_dir.path().to_string_lossy()
    ))
    .unwrap();
    let k2_peer = seed(&peer_sliced, 2).await;

    let resp =
        purge_with_headers(&file_sliced, "/big.bin", "Host: a.com\r\n").await;
    assert_eq!(StatusCode::NO_CONTENT, resp.status);
    assert!(
        file_sliced
            .http_cache
            .lookup(&k0, &span)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        file_sliced
            .http_cache
            .lookup(&k1, &span)
            .await
            .unwrap()
            .is_none()
    );

    let peer_event = {
        let events = recorder.events.lock().unwrap();
        assert_eq!(1, events.len());
        assert!(matches!(
            &events[0].action,
            CachePurgeAction::Resource { .. }
        ));
        let mut ev = events[0].clone();
        ev.directory = peer_sliced.http_cache.directory.clone();
        ev
    };
    assert_eq!(2, apply_purge_event(&peer_event).await.unwrap());
    assert!(
        peer_sliced
            .http_cache
            .lookup(&k2_peer, &span)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn test_bypass_range_method_and_range_matrix() {
    let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
    let bypass = Cache::try_from(
        &toml::from_str::<PluginConf>(
            "bypass_range = true\npurge_ip_list = [\"127.0.0.1\"]",
        )
        .unwrap(),
    )
    .unwrap();

    for (raw, expect_continue, expect_cached) in [
        ("GET /f HTTP/1.1\r\nHost: a.com\r\n\r\n", true, true),
        (
            "GET /f HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-9\r\n\r\n",
            false,
            false,
        ),
        ("HEAD /f HTTP/1.1\r\nHost: a.com\r\n\r\n", true, true),
        (
            "HEAD /f HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-9\r\n\r\n",
            false,
            false,
        ),
        ("POST /f HTTP/1.1\r\nHost: a.com\r\n\r\n", false, false),
        (
            "POST /f HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-9\r\n\r\n",
            false,
            false,
        ),
        ("PUT /f HTTP/1.1\r\nHost: a.com\r\n\r\n", false, false),
        (
            "PUT /f HTTP/1.1\r\nHost: a.com\r\nRange: bytes=0-9\r\n\r\n",
            false,
            false,
        ),
    ] {
        let mock_io = Builder::new().read(raw.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        let res = bypass
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!(
            expect_continue,
            matches!(res, RequestPluginResult::Continue),
            "{raw}"
        );
        assert_eq!(
            !expect_continue,
            matches!(res, RequestPluginResult::Skipped),
            "{raw}"
        );
        assert_eq!(expect_cached, session.cache.enabled(), "{raw}");
    }

    let purge_resp = purge_with_headers(
        &bypass,
        "/f",
        "Host: a.com\r\nRange: bytes=0-9\r\n",
    )
    .await;
    assert_eq!(StatusCode::NO_CONTENT, purge_resp.status);
}
