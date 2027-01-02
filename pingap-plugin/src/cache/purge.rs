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

use super::Cache;
use bytes::Bytes;
use http::{HeaderName, HeaderValue, StatusCode};
use pingap_cache::{
    CachePurgeEvent, ResourcePurgeSpec, broadcast_purge,
    parse_cache_tag_headers,
};
use pingap_core::{
    CacheResourceKeyspace, CacheTargetUri, Ctx, HttpResponse, VariantSpec,
    ensure_verified_client_ip,
};
use pingora::http::RequestHeader;
use pingora::proxy::Session;

static HEADER_CACHE_TAG: HeaderName = HeaderName::from_static("cache-tag");
static HEADER_X_CACHE_TAG: HeaderName = HeaderName::from_static("x-cache-tag");
static HEADER_X_PURGED_COUNT: HeaderName =
    HeaderName::from_static("x-purged-count");

pub(super) fn purge_count_response(count: usize) -> HttpResponse {
    let mut resp = HttpResponse::no_content();
    resp.headers
        .get_or_insert_with(Vec::new)
        .push((HEADER_X_PURGED_COUNT.clone(), HeaderValue::from(count)));
    resp
}

impl Cache {
    async fn handle_tag_purge(
        &self,
        tags: &[String],
    ) -> pingora::Result<HttpResponse> {
        let ns = self.namespace.as_deref().unwrap_or("");
        let purged = self.http_cache.purge_by_tags(Some(ns), tags).await?;
        let count = purged.len();
        if self.cluster_purge && !tags.is_empty() {
            broadcast_purge(CachePurgeEvent::tags(
                self.http_cache.directory.clone(),
                Some(ns.to_string()),
                tags.to_vec(),
            ));
        }
        Ok(purge_count_response(count))
    }

    async fn handle_namespace_purge(&self) -> pingora::Result<HttpResponse> {
        let Some(namespace) = &self.namespace else {
            return Ok(HttpResponse {
                status: StatusCode::NOT_IMPLEMENTED,
                body: Bytes::from_static(
                    b"namespace purge requires the namespace option",
                ),
                ..Default::default()
            });
        };
        let result = self.http_cache.purge_namespace(namespace).await?;
        let Some(stats) = result else {
            return Ok(HttpResponse {
                status: StatusCode::NOT_IMPLEMENTED,
                body: Bytes::from_static(
                    b"namespace purge is not supported by the memory cache backend",
                ),
                ..Default::default()
            });
        };
        if self.cluster_purge {
            broadcast_purge(CachePurgeEvent::namespace(
                self.http_cache.directory.clone(),
                namespace.clone(),
            ));
        }
        Ok(HttpResponse::text(format!(
            "purged: {}, fail: {}",
            stats.success, stats.fail
        )))
    }

    async fn handle_prefix_purge(
        &self,
        req_header: &RequestHeader,
        path: &str,
    ) -> pingora::Result<HttpResponse> {
        let prefix = &path[..path.len() - 1];
        let host_and_prefix =
            CacheTargetUri::from_request_prefix(req_header, prefix);
        let ns = self.namespace.as_deref().unwrap_or("");
        let purged = self
            .http_cache
            .purge_by_prefix(ns, &host_and_prefix)
            .await?;
        let count = purged.len();
        if self.cluster_purge {
            broadcast_purge(CachePurgeEvent::prefix(
                self.http_cache.directory.clone(),
                ns.to_string(),
                host_and_prefix,
            ));
        }
        Ok(purge_count_response(count))
    }

    async fn handle_exact_purge(
        &self,
        session: &Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<HttpResponse> {
        // Cached GET/HEAD representations, negotiated coding/format variants,
        // `slice=meta`, and all worker-local `Cache Slice` segments belong to
        // one `Cache Keyspace`; let `HttpCache::purge_resource` and cluster
        // peers cascade-invalidate all of them within the request's scope.
        if let Some(cache) = ctx.cache.as_mut() {
            cache.settle_key_query(session.req_header());
        }
        let Some(keyspace) =
            CacheResourceKeyspace::from_ctx(ctx, session.req_header())
        else {
            return Ok(HttpResponse::no_content());
        };
        let spec =
            ResourcePurgeSpec::scoped(keyspace, VariantSpec::from_ctx(ctx));
        self.http_cache.purge_resource(&spec).await?;
        if self.cluster_purge {
            broadcast_purge(CachePurgeEvent::resource(
                self.http_cache.directory.clone(),
                spec,
            ));
        }
        Ok(HttpResponse::no_content())
    }

    pub(super) async fn handle_purge_request(
        &self,
        session: &Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<HttpResponse> {
        // Not the plain client ip: without trusted proxies that is
        // whatever `X-Forwarded-For` says.
        let ip = ensure_verified_client_ip(session, ctx);
        let found = match self.purge_ip_rules.is_match(ip) {
            Ok(matched) => matched,
            Err(e) => return Ok(HttpResponse::bad_request(e.to_string())),
        };
        if !found {
            return Ok(HttpResponse {
                status: StatusCode::FORBIDDEN,
                body: Bytes::from_static(b"Forbidden, ip is not allowed"),
                ..Default::default()
            });
        }

        let req_header = session.req_header();
        let has_tag_header = req_header.headers.contains_key(&HEADER_CACHE_TAG)
            || req_header.headers.contains_key(&HEADER_X_CACHE_TAG);
        if has_tag_header {
            let tags = parse_cache_tag_headers(
                req_header.headers.get_all(&HEADER_CACHE_TAG).iter().chain(
                    req_header.headers.get_all(&HEADER_X_CACHE_TAG).iter(),
                ),
            );
            return self.handle_tag_purge(&tags).await;
        }

        let path = req_header.uri.path();
        if path == "/*" {
            return self.handle_namespace_purge().await;
        }
        if path.len() > 2 && path.ends_with('*') {
            return self.handle_prefix_purge(req_header, path).await;
        }
        self.handle_exact_purge(session, ctx).await
    }
}

#[cfg(test)]
mod tests {
    use super::super::Cache;
    use super::super::tests::{
        BROADCASTER_TEST_LOCK, MEMORY_BACKEND_TEST_LOCK, header_value, purge,
        purge_with_headers,
    };
    use super::purge_count_response;
    use bytes::Bytes;
    use http::StatusCode;
    use pingap_cache::CachePurgeEvent;
    use pingap_config::PluginConf;
    use pingap_core::{
        CacheResourceKeyspace, Ctx, Plugin, PluginStep, RequestPluginResult,
        SliceSlot, get_cache_key,
    };
    use pingora::cache::key::CacheHashKey;
    use pingora::proxy::Session;
    use pretty_assertions::assert_eq;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio_test::io::Builder;

    #[test]
    fn test_purge_count_response() {
        let resp = purge_count_response(7);
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        assert_eq!(
            Some("7".to_string()),
            header_value(&resp, "x-purged-count")
        );
    }

    /// Regression: a purge removed the entry under its own key. With a
    /// plugin that makes the coding a part of the key that is the entry of
    /// a request that accepts none, and the compressed ones stayed.
    #[tokio::test]
    async fn test_purge_removes_every_key_variant() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
        let cache = Cache::try_from(
            &toml::from_str::<PluginConf>(
                r###"
namespace = "purge-variants"
purge_ip_list = ["127.0.0.1"]
"###,
            )
            .unwrap(),
        )
        .unwrap();
        let alternatives = Arc::new(vec![
            vec![],
            vec!["zstd".to_string()],
            vec!["gzip".to_string()],
        ]);
        // What the compression plugin leaves in the context of a request
        // that takes `coding`.
        let request = async |method: &str, coding: Option<&str>| {
            let input = format!("{method} /x HTTP/1.1\r\nHost: a.test\r\n\r\n");
            let mock_io = Builder::new().read(input.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            ctx.conn.remote_addr = Some("127.0.0.1".into());
            ctx.push_cache_key_variant(
                coding
                    .map(|coding| coding.to_string())
                    .into_iter()
                    .collect(),
                alternatives.clone(),
            );
            (session, ctx)
        };
        let obj = pingap_cache::CacheObject {
            meta: (Bytes::from_static(b"m"), Bytes::from_static(b"h")),
            body: Bytes::from_static(b"body"),
        };
        let key_of = async |method: &str, coding: Option<&str>| {
            let (session, mut ctx) = request("GET", coding).await;
            ctx.cache.as_mut().unwrap().namespace =
                Some("purge-variants".to_string());
            get_cache_key(&ctx, method, session.req_header())
        };
        let stored = async |method: &str, coding: Option<&str>| {
            let key = key_of(method, coding).await;
            cache
                .http_cache
                .cache
                .get(&key.combined(), key.user_tag().as_bytes())
                .await
                .unwrap()
                .is_some()
        };
        let entries = [
            ("GET", None),
            ("GET", Some("gzip")),
            ("HEAD", Some("gzip")),
            ("GET", Some("zstd")),
        ];
        for (method, coding) in entries {
            let key = key_of(method, coding).await;
            cache
                .http_cache
                .cache
                .put(&key.combined(), key.user_tag().as_bytes(), obj.clone())
                .await
                .unwrap();
            assert_eq!(true, stored(method, coding).await);
        }

        // A purge that names no coding, as `curl -X PURGE` sends it.
        let (mut session, mut ctx) = request("PURGE", None).await;
        let result = cache
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        let RequestPluginResult::Respond(resp) = result else {
            panic!("purge must respond");
        };
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        for (method, coding) in entries {
            assert_eq!(
                false,
                stored(method, coding).await,
                "{method} {coding:?} is still there"
            );
        }
    }

    #[tokio::test]
    async fn test_purge_namespace_memory_backend_unsupported() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
        // No directory -> memory backend, which cannot enumerate entries.
        let cache = Cache::try_from(
            &toml::from_str::<PluginConf>(
                r###"
namespace = "purge-mem"
purge_ip_list = ["127.0.0.1"]
"###,
            )
            .unwrap(),
        )
        .unwrap();
        let resp = purge(&cache, "/*").await;
        assert_eq!(StatusCode::NOT_IMPLEMENTED, resp.status);
    }

    #[tokio::test]
    async fn test_purge_namespace_file_backend() {
        // Keys of the shape pingora gives: a namespace purge only takes
        // files named like them for the cache's own.
        const PURGE_KEY: &str = "00000000000000000000000000000001";
        const OTHER_KEY: &str = "00000000000000000000000000000002";
        let dir = tempfile::TempDir::new().unwrap();
        let cache = Cache::try_from(
            &toml::from_str::<PluginConf>(&format!(
                r###"
directory = "{}"
namespace = "purge-ns"
purge_ip_list = ["127.0.0.1"]
"###,
                dir.path().to_string_lossy()
            ))
            .unwrap(),
        )
        .unwrap();

        // Seed one object in the plugin's namespace and one outside it.
        let obj = pingap_cache::CacheObject {
            meta: (Bytes::from_static(b"meta0"), Bytes::from_static(b"meta1")),
            body: Bytes::from_static(b"cached body"),
        };
        cache
            .http_cache
            .cache
            .put(PURGE_KEY, b"purge-ns", obj.clone())
            .await
            .unwrap();
        cache
            .http_cache
            .cache
            .put(OTHER_KEY, b"other-ns", obj)
            .await
            .unwrap();

        let resp = purge(&cache, "/*").await;
        assert_eq!(StatusCode::OK, resp.status);
        assert_eq!(
            "purged: 1, fail: 0",
            std::str::from_utf8(&resp.body).unwrap()
        );

        // The namespace is empty, the other one is untouched.
        let purged = cache
            .http_cache
            .cache
            .get(PURGE_KEY, b"purge-ns")
            .await
            .unwrap();
        assert_eq!(true, purged.is_none());
        let kept = cache
            .http_cache
            .cache
            .get(OTHER_KEY, b"other-ns")
            .await
            .unwrap();
        assert_eq!(true, kept.is_some());

        // An exact purge responds 204 whether or not the entry existed.
        let resp = purge(&cache, "/vicanso/pingap").await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
    }

    /// Regression: without trusted proxies the address of a `PURGE` is the
    /// peer's. It used to be the client ip, which is then the first entry
    /// of `X-Forwarded-For`: sending the header was enough to purge.
    #[tokio::test]
    async fn test_purge_ignores_forged_forwarded_for() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
        let cache = Cache::try_from(
            &toml::from_str::<PluginConf>(
                r###"
namespace = "purge-forged"
purge_ip_list = ["127.0.0.1"]
"###,
            )
            .unwrap(),
        )
        .unwrap();
        let status = async |remote_addr: &str, headers: &str| {
            let input_header =
                format!("PURGE /vicanso/pingap HTTP/1.1\r\n{headers}\r\n");
            let mock_io = Builder::new().read(input_header.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            ctx.conn.remote_addr = Some(remote_addr.into());
            let result = cache
                .handle_request(PluginStep::Request, &mut session, &mut ctx)
                .await
                .unwrap();
            let RequestPluginResult::Respond(resp) = result else {
                panic!("purge must respond, got a pass-through");
            };
            resp.status
        };
        let forged = "X-Forwarded-For: 127.0.0.1\r\nX-Real-IP: 127.0.0.1\r\n";
        assert_eq!(StatusCode::FORBIDDEN, status("9.9.9.9", forged).await);
        assert_eq!(StatusCode::FORBIDDEN, status("9.9.9.9", "").await);
        // From the allowed address, with or without the headers.
        assert_eq!(StatusCode::NO_CONTENT, status("127.0.0.1", "").await);
        assert_eq!(
            StatusCode::NO_CONTENT,
            status("127.0.0.1", "X-Forwarded-For: 9.9.9.9\r\n").await
        );
    }

    #[tokio::test]
    async fn test_purge_forbidden_ip() {
        let _mem_guard = MEMORY_BACKEND_TEST_LOCK.read().await;
        let cache = Cache::try_from(
            &toml::from_str::<PluginConf>(
                r###"
namespace = "purge-deny"
purge_ip_list = ["192.168.1.1"]
"###,
            )
            .unwrap(),
        )
        .unwrap();
        let resp = purge(&cache, "/*").await;
        assert_eq!(StatusCode::FORBIDDEN, resp.status);
    }

    #[tokio::test]
    async fn test_purge_cluster_broadcast() {
        use pingap_cache::{
            CachePurgeAction, CachePurgeBroadcaster, set_purge_broadcaster,
        };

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
                if event.directory != self.directory {
                    return;
                }
                if let Ok(mut guard) = self.events.lock() {
                    guard.push(event);
                }
            }
        }

        let dir = tempfile::TempDir::new().unwrap();
        let file_conf = format!(
            r###"
directory = "{}"
namespace = "cluster-ns"
purge_ip_list = ["127.0.0.1"]
"###,
            dir.path().to_string_lossy()
        );
        let cache =
            Cache::try_from(&toml::from_str::<PluginConf>(&file_conf).unwrap())
                .unwrap();
        assert_eq!(true, cache.cluster_purge);
        assert_eq!(true, cache.http_cache.directory.is_some());

        let recorder = Arc::new(Recorder {
            directory: cache.http_cache.directory.clone(),
            events: std::sync::Mutex::new(Vec::new()),
        });
        set_purge_broadcaster(Some(recorder.clone()));

        // Single URL purge broadcasts GET + HEAD variants and the file directory.
        let resp = purge(&cache, "/assets/app.js").await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);

        // Namespace purge broadcasts Namespace action.
        let resp = purge(&cache, "/*").await;
        assert_eq!(StatusCode::OK, resp.status);

        // Explicitly disabling cluster_purge suppresses broadcasts.
        let local_only = Cache::try_from(
            &toml::from_str::<PluginConf>(&format!(
                "{file_conf}\ncluster_purge = false\n"
            ))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(false, local_only.cluster_purge);
        let resp = purge(&local_only, "/assets/local.js").await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        let resp = purge(&local_only, "/*").await;
        assert_eq!(StatusCode::OK, resp.status);

        let events = recorder.events.lock().unwrap();
        assert_eq!(2, events.len());
        assert_eq!(cache.http_cache.directory, events[0].directory);
        match &events[0].action {
            CachePurgeAction::Resource { spec } => {
                assert_eq!("cluster-ns", spec.keyspace.namespace());
                assert_eq!("/assets/app.js", spec.keyspace.target().as_str());
            },
            other => panic!("expected Resource, got {other:?}"),
        }
        assert_eq!(
            CachePurgeAction::Namespace {
                namespace: "cluster-ns".to_string()
            },
            events[1].action
        );
    }

    #[tokio::test]
    async fn test_purge_prefix_and_cache_tag_with_cluster_broadcast() {
        use pingap_cache::{
            CachePurgeAction, CachePurgeBroadcaster, set_purge_broadcaster,
        };
        use pingora::cache::{CacheKey, CacheMeta, Storage};
        use std::time::SystemTime;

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
                if event.directory != self.directory {
                    return;
                }
                if let Ok(mut guard) = self.events.lock() {
                    guard.push(event);
                }
            }
        }

        let dir = tempfile::TempDir::new().unwrap();
        let conf = format!(
            r###"
directory = "{}"
namespace = "p-ns"
purge_ip_list = ["127.0.0.1"]
"###,
            dir.path().to_string_lossy()
        );
        let cache =
            Cache::try_from(&toml::from_str::<PluginConf>(&conf).unwrap())
                .unwrap();

        let recorder = Arc::new(Recorder {
            directory: cache.http_cache.directory.clone(),
            events: std::sync::Mutex::new(Vec::new()),
        });
        set_purge_broadcaster(Some(recorder.clone()));

        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();
        let seed_miss = async |primary: &str, ns: &str, tag: Option<&str>| {
            let key = CacheKey::new(primary, ns);
            let mut resp =
                pingora::http::ResponseHeader::build(200, None).unwrap();
            if let Some(tag) = tag {
                resp.insert_header("cache-tag", tag).unwrap();
            }
            let meta =
                CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
            let mut miss = cache
                .http_cache
                .get_miss_handler(&key, &meta, &span)
                .await
                .unwrap();
            miss.write_body(Bytes::from_static(b"cached-body"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
            key
        };

        let k_blog_1 =
            seed_miss("p-nsGET:a.com/blog/1", "p-ns", Some("news, home")).await;
        let k_blog_gz =
            seed_miss("p-nsgzip:GET:a.com/blog/2", "p-ns", Some("news")).await;
        let k_sub_host =
            seed_miss("p-nsGET:sub.a.com/blog/1", "p-ns", Some("news")).await;
        let k_other_host =
            seed_miss("p-nsGET:b.com/blog/1", "p-ns", Some("other-tag")).await;
        let k_static =
            seed_miss("p-nsGET:a.com/static/app.js", "p-ns", Some("assets"))
                .await;

        // Cold pre-restart file on disk (written directly to FileCache, absent from meta_index).
        let k_cold = CacheKey::new("p-nsGET:a.com/cold/item", "p-ns");
        let mut cold_resp =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        cold_resp.insert_header("cache-tag", "cold-tag").unwrap();
        let cold_meta =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, cold_resp);
        let (cm0, cm1) = cold_meta.serialize().unwrap();
        cache
            .http_cache
            .cache
            .put(
                &k_cold.combined(),
                b"p-ns",
                pingap_cache::CacheObject {
                    meta: (Bytes::from(cm0), Bytes::from(cm1)),
                    body: Bytes::from(vec![9u8; 80_000]),
                },
            )
            .await
            .unwrap();

        // 1. Prefix purge isolates hosts.
        let resp =
            purge_with_headers(&cache, "/blog/*", "Host: A.COM:8443\r\n").await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        assert_eq!(
            Some("2".to_string()),
            header_value(&resp, "x-purged-count")
        );
        assert!(
            cache
                .http_cache
                .lookup(&k_blog_1, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            cache
                .http_cache
                .lookup(&k_blog_gz, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            cache
                .http_cache
                .lookup(&k_sub_host, &span)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            cache
                .http_cache
                .lookup(&k_other_host, &span)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            cache
                .http_cache
                .lookup(&k_static, &span)
                .await
                .unwrap()
                .is_some()
        );

        // 2. Empty Cache-Tag header does NOT fall through to `PURGE /*`.
        let resp = purge_with_headers(&cache, "/*", "Cache-Tag:  , \r\n").await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        assert_eq!(
            Some("0".to_string()),
            header_value(&resp, "x-purged-count")
        );
        assert!(
            cache
                .http_cache
                .lookup(&k_static, &span)
                .await
                .unwrap()
                .is_some()
        );

        // 3. Cache-Tag & X-Cache-Tag purge both indexed and cold disk entries.
        let resp = purge_with_headers(
            &cache,
            "/",
            "Cache-Tag: assets\r\nX-Cache-Tag: cold-tag\r\n",
        )
        .await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        assert_eq!(
            Some("2".to_string()),
            header_value(&resp, "x-purged-count")
        );
        assert!(
            cache
                .http_cache
                .lookup(&k_static, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            cache
                .http_cache
                .cache
                .get(&k_cold.combined(), b"p-ns")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            cache
                .http_cache
                .lookup(&k_sub_host, &span)
                .await
                .unwrap()
                .is_some()
        );

        // 4. `PURGE /*` without tag header remains a full namespace purge.
        let resp = purge(&cache, "/*").await;
        assert_eq!(StatusCode::OK, resp.status);
        assert!(
            cache
                .http_cache
                .lookup(&k_sub_host, &span)
                .await
                .unwrap()
                .is_none()
        );

        let events = recorder.events.lock().unwrap();
        assert_eq!(3, events.len());
        assert_eq!(
            CachePurgeAction::Prefix {
                namespace: "p-ns".to_string(),
                host_and_prefix: "a.com/blog/".to_string(),
            },
            events[0].action
        );
        assert_eq!(
            CachePurgeAction::Tags {
                namespace: Some("p-ns".to_string()),
                tags: vec!["assets".to_string(), "cold-tag".to_string()],
            },
            events[1].action
        );
        assert_eq!(
            CachePurgeAction::Namespace {
                namespace: "p-ns".to_string()
            },
            events[2].action
        );
    }

    #[tokio::test]
    async fn test_purge_prefix_and_tag_broadcast_with_zero_local_hits() {
        use pingap_cache::{
            CachePurgeAction, CachePurgeBroadcaster, apply_purge_event,
            set_purge_broadcaster,
        };
        use pingora::cache::{CacheKey, CacheMeta, Storage};
        use std::time::SystemTime;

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
                if event.directory != self.directory {
                    return;
                }
                if let Ok(mut guard) = self.events.lock() {
                    guard.push(event);
                }
            }
        }

        let dir_a = tempfile::TempDir::new().unwrap();
        let dir_b = tempfile::TempDir::new().unwrap();
        let conf_a = format!(
            "directory = \"{}\"\nnamespace = \"zero-ns\"\npurge_ip_list = [\"127.0.0.1\"]",
            dir_a.path().to_string_lossy()
        );
        let conf_b = format!(
            "directory = \"{}\"\nnamespace = \"zero-ns\"\npurge_ip_list = [\"127.0.0.1\"]",
            dir_b.path().to_string_lossy()
        );
        let node_a =
            Cache::try_from(&toml::from_str::<PluginConf>(&conf_a).unwrap())
                .unwrap();
        let node_b =
            Cache::try_from(&toml::from_str::<PluginConf>(&conf_b).unwrap())
                .unwrap();

        let recorder = Arc::new(Recorder {
            directory: node_a.http_cache.directory.clone(),
            events: std::sync::Mutex::new(Vec::new()),
        });
        set_purge_broadcaster(Some(recorder.clone()));

        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();
        let seed_b = async |primary: &str, tag: &str| {
            let key = CacheKey::new(primary, "zero-ns");
            let mut resp =
                pingora::http::ResponseHeader::build(200, None).unwrap();
            resp.insert_header("cache-tag", tag).unwrap();
            let meta =
                CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
            let mut miss = node_b
                .http_cache
                .get_miss_handler(&key, &meta, &span)
                .await
                .unwrap();
            miss.write_body(Bytes::from_static(b"peer-body"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
            key
        };
        let b_prefix = seed_b("zero-nsGET:a.com/only-peer/1", "keep").await;
        let b_tag = seed_b("zero-nsGET:a.com/other/2", "peer-tag").await;

        // Node A holds 0 entries, yet both prefix and tag PURGE broadcast events.
        let p_resp =
            purge_with_headers(&node_a, "/only-peer/*", "Host: a.com\r\n")
                .await;
        assert_eq!(StatusCode::NO_CONTENT, p_resp.status);
        assert_eq!(
            Some("0".to_string()),
            header_value(&p_resp, "x-purged-count")
        );

        let t_resp =
            purge_with_headers(&node_a, "/", "Cache-Tag: peer-tag\r\n").await;
        assert_eq!(StatusCode::NO_CONTENT, t_resp.status);
        assert_eq!(
            Some("0".to_string()),
            header_value(&t_resp, "x-purged-count")
        );

        // cluster_purge = false suppresses broadcasts even when local matches = 0.
        let local_only = Cache::try_from(
            &toml::from_str::<PluginConf>(&format!(
                "{conf_a}\ncluster_purge = false\n"
            ))
            .unwrap(),
        )
        .unwrap();
        let _ =
            purge_with_headers(&local_only, "/only-peer/*", "Host: a.com\r\n")
                .await;
        let _ = purge_with_headers(&local_only, "/", "Cache-Tag: peer-tag\r\n")
            .await;

        let events = {
            let guard = recorder.events.lock().unwrap();
            assert_eq!(2, guard.len());
            guard.clone()
        };
        assert_eq!(
            CachePurgeAction::Prefix {
                namespace: "zero-ns".to_string(),
                host_and_prefix: "a.com/only-peer/".to_string(),
            },
            events[0].action
        );
        assert_eq!(
            CachePurgeAction::Tags {
                namespace: Some("zero-ns".to_string()),
                tags: vec!["peer-tag".to_string()],
            },
            events[1].action
        );

        for mut ev in events {
            ev.directory = node_b.http_cache.directory.clone();
            assert_eq!(1, apply_purge_event(&ev).await.unwrap());
        }
        assert!(
            node_b
                .http_cache
                .lookup(&b_prefix, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            node_b
                .http_cache
                .lookup(&b_tag, &span)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_slice_prefix_tag_and_cold_disk_purges() {
        use pingap_cache::{
            CachePurgeAction, CachePurgeBroadcaster, CachePurgeEvent,
            set_purge_broadcaster,
        };
        use pingora::cache::{CacheMeta, Storage};
        use std::time::SystemTime;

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

        let parse = |conf: &str| {
            Cache::try_from(&toml::from_str::<PluginConf>(conf).unwrap())
                .unwrap()
        };
        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();

        let seed_slice = async |cache: &Cache,
                                ns: &str,
                                host: &str,
                                path: &str,
                                idx: u32,
                                tag: Option<&str>| {
            let ks = CacheResourceKeyspace::from_parts(
                Some(ns),
                host,
                path,
                None,
                None,
                vec![],
                vec![],
            );
            let slot = SliceSlot::aligned_segment(100, idx).unwrap();
            let key = ks.slice_key(slot);
            let mut resp =
                pingora::http::ResponseHeader::build(206, None).unwrap();
            if let Some(tag) = tag {
                resp.insert_header("cache-tag", tag).unwrap();
            }
            let meta =
                CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
            let mut miss = cache
                .http_cache
                .get_miss_handler(&key, &meta, &span)
                .await
                .unwrap();
            miss.write_body(Bytes::from_static(b"slice-data"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
            cache
                .http_cache
                .record_slice_cached(&ks, 100, idx)
                .await
                .unwrap();
            let manifest_key = ks.slice_key(SliceSlot::Manifest).combined();
            (key, manifest_key)
        };

        // 1. Prefix `PURGE /dir/*` removes both `slice=<start>-<end>` and `slice=meta`
        // manifests for matching host/prefix, sets `X-Purged-Count`, and emits `Prefix`.
        let dir_prefix = tempfile::TempDir::new().unwrap();
        let prefix_cache = parse(&format!(
            "directory = \"{}\"\nnamespace = \"sp-ns\"\nslice_size = \"100b\"\npurge_ip_list = [\"127.0.0.1\"]",
            dir_prefix.path().to_string_lossy()
        ));
        let recorder = Arc::new(Recorder {
            directory: prefix_cache.http_cache.directory.clone(),
            events: std::sync::Mutex::new(Vec::new()),
        });
        set_purge_broadcaster(Some(recorder.clone()));

        let (k_a0, m_a) =
            seed_slice(&prefix_cache, "sp-ns", "a.com", "/dir/a.bin", 0, None)
                .await;
        let (k_a1, _) =
            seed_slice(&prefix_cache, "sp-ns", "a.com", "/dir/a.bin", 1, None)
                .await;
        let (k_b0, m_b) =
            seed_slice(&prefix_cache, "sp-ns", "a.com", "/dir/b.bin", 0, None)
                .await;
        let (k_other_host, m_other_host) =
            seed_slice(&prefix_cache, "sp-ns", "b.com", "/dir/c.bin", 0, None)
                .await;
        let (k_other_dir, m_other_dir) = seed_slice(
            &prefix_cache,
            "sp-ns",
            "a.com",
            "/other/d.bin",
            0,
            None,
        )
        .await;

        let resp =
            purge_with_headers(&prefix_cache, "/dir/*", "Host: a.com\r\n")
                .await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        assert_eq!(
            Some("5".to_string()),
            header_value(&resp, "x-purged-count")
        );
        for key in [&k_a0, &k_a1, &k_b0] {
            assert!(
                prefix_cache
                    .http_cache
                    .lookup(key, &span)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        for manifest_key in [&m_a, &m_b] {
            assert!(
                prefix_cache
                    .http_cache
                    .cache
                    .get(manifest_key, b"sp-ns")
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            prefix_cache
                .http_cache
                .lookup(&k_other_host, &span)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            prefix_cache
                .http_cache
                .cache
                .get(&m_other_host, b"sp-ns")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            prefix_cache
                .http_cache
                .lookup(&k_other_dir, &span)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            prefix_cache
                .http_cache
                .cache
                .get(&m_other_dir, b"sp-ns")
                .await
                .unwrap()
                .is_some()
        );
        {
            let events = recorder.events.lock().unwrap();
            assert_eq!(1, events.len());
            assert_eq!(
                CachePurgeAction::Prefix {
                    namespace: "sp-ns".to_string(),
                    host_and_prefix: "a.com/dir/".to_string(),
                },
                events[0].action
            );
        }
        set_purge_broadcaster(None);

        // 2. `Cache-Tag` / `X-Cache-Tag` PURGE removes tagged slice entries on both
        // warm memory index and cold-disk restart (fresh `Cache` on same directory).
        let dir_tags = tempfile::TempDir::new().unwrap();
        let warm_tag_cache = parse(&format!(
            "directory = \"{}?inactive=1h\"\nnamespace = \"st-ns\"\nslice_size = \"100b\"\npurge_ip_list = [\"127.0.0.1\"]",
            dir_tags.path().to_string_lossy()
        ));
        let (kw0, m_warm) = seed_slice(
            &warm_tag_cache,
            "st-ns",
            "a.com",
            "/warm.bin",
            0,
            Some("warm-tag, shared"),
        )
        .await;
        let (kw1, _) = seed_slice(
            &warm_tag_cache,
            "st-ns",
            "a.com",
            "/warm.bin",
            1,
            Some("warm-tag, shared"),
        )
        .await;
        let (kc_a0, m_cold_a) = seed_slice(
            &warm_tag_cache,
            "st-ns",
            "a.com",
            "/cold-a.bin",
            0,
            Some("cold-tag"),
        )
        .await;
        let (kc_a1, _) = seed_slice(
            &warm_tag_cache,
            "st-ns",
            "a.com",
            "/cold-a.bin",
            1,
            Some("cold-tag"),
        )
        .await;
        let (kc_b0, m_cold_b) = seed_slice(
            &warm_tag_cache,
            "st-ns",
            "a.com",
            "/cold-b.bin",
            0,
            Some("x-cold"),
        )
        .await;
        let (kc_b1, _) = seed_slice(
            &warm_tag_cache,
            "st-ns",
            "a.com",
            "/cold-b.bin",
            1,
            Some("x-cold"),
        )
        .await;
        let (k_keep, m_keep) = seed_slice(
            &warm_tag_cache,
            "st-ns",
            "a.com",
            "/keep.bin",
            0,
            Some("keep-tag"),
        )
        .await;

        let resp =
            purge_with_headers(&warm_tag_cache, "/", "Cache-Tag: warm-tag\r\n")
                .await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        assert_eq!(
            Some("3".to_string()),
            header_value(&resp, "x-purged-count")
        );
        assert!(
            warm_tag_cache
                .http_cache
                .lookup(&kw0, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            warm_tag_cache
                .http_cache
                .lookup(&kw1, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            warm_tag_cache
                .http_cache
                .cache
                .get(&m_warm, b"st-ns")
                .await
                .unwrap()
                .is_none()
        );

        // Fresh Cache instance on same directory (`inactive=2h` creates new HttpCache with empty meta_index).
        let cold_tag_cache = parse(&format!(
            "directory = \"{}?inactive=2h\"\nnamespace = \"st-ns\"\nslice_size = \"100b\"\npurge_ip_list = [\"127.0.0.1\"]",
            dir_tags.path().to_string_lossy()
        ));
        assert!(!std::ptr::eq(
            warm_tag_cache.http_cache,
            cold_tag_cache.http_cache
        ));
        assert!(
            cold_tag_cache
                .http_cache
                .cache
                .get(&kc_a0.combined(), b"st-ns")
                .await
                .unwrap()
                .is_some()
        );

        let resp = purge_with_headers(
            &cold_tag_cache,
            "/",
            "Cache-Tag: cold-tag\r\nX-Cache-Tag: x-cold\r\n",
        )
        .await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        assert_eq!(
            Some("6".to_string()),
            header_value(&resp, "x-purged-count")
        );
        for key in [&kc_a0, &kc_a1, &kc_b0, &kc_b1] {
            assert!(
                cold_tag_cache
                    .http_cache
                    .cache
                    .get(&key.combined(), b"st-ns")
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        for manifest_key in [&m_cold_a, &m_cold_b] {
            assert!(
                cold_tag_cache
                    .http_cache
                    .cache
                    .get(manifest_key, b"st-ns")
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            cold_tag_cache
                .http_cache
                .cache
                .get(&k_keep.combined(), b"st-ns")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            cold_tag_cache
                .http_cache
                .cache
                .get(&m_keep, b"st-ns")
                .await
                .unwrap()
                .is_some()
        );

        // 3. Exact `PURGE /big.bin` on a fresh Cache instance after cold-disk restart
        // removes all slices via persisted `slice=meta`.
        let dir_exact = tempfile::TempDir::new().unwrap();
        let warm_exact_cache = parse(&format!(
            "directory = \"{}?inactive=1h\"\nnamespace = \"se-ns\"\nslice_size = \"100b\"\npurge_ip_list = [\"127.0.0.1\"]",
            dir_exact.path().to_string_lossy()
        ));
        let (ke0, m_big) = seed_slice(
            &warm_exact_cache,
            "se-ns",
            "a.com",
            "/big.bin",
            0,
            None,
        )
        .await;
        let (ke1, _) = seed_slice(
            &warm_exact_cache,
            "se-ns",
            "a.com",
            "/big.bin",
            1,
            None,
        )
        .await;
        let (ke2, _) = seed_slice(
            &warm_exact_cache,
            "se-ns",
            "a.com",
            "/big.bin",
            2,
            None,
        )
        .await;
        let (k_other, m_other) = seed_slice(
            &warm_exact_cache,
            "se-ns",
            "a.com",
            "/other.bin",
            0,
            None,
        )
        .await;

        let cold_exact_cache = parse(&format!(
            "directory = \"{}?inactive=2h\"\nnamespace = \"se-ns\"\nslice_size = \"100b\"\npurge_ip_list = [\"127.0.0.1\"]",
            dir_exact.path().to_string_lossy()
        ));
        assert!(!std::ptr::eq(
            warm_exact_cache.http_cache,
            cold_exact_cache.http_cache
        ));
        assert!(
            cold_exact_cache
                .http_cache
                .cache
                .get(&m_big, b"se-ns")
                .await
                .unwrap()
                .is_some()
        );

        let resp = purge_with_headers(
            &cold_exact_cache,
            "/big.bin",
            "Host: a.com\r\n",
        )
        .await;
        assert_eq!(StatusCode::NO_CONTENT, resp.status);
        for key in [&ke0, &ke1, &ke2] {
            assert!(
                cold_exact_cache
                    .http_cache
                    .cache
                    .get(&key.combined(), b"se-ns")
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            cold_exact_cache
                .http_cache
                .cache
                .get(&m_big, b"se-ns")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            cold_exact_cache
                .http_cache
                .cache
                .get(&k_other.combined(), b"se-ns")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            cold_exact_cache
                .http_cache
                .cache
                .get(&m_other, b"se-ns")
                .await
                .unwrap()
                .is_some()
        );
    }
}
