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
use pingap_config::PluginConf;
use pingap_core::{Ctx, PluginStep, RequestPluginResult};
use pingora::proxy::Session;
use pretty_assertions::{assert_eq, assert_ne};
use std::path::Path;
use tokio_test::io::Builder;

async fn request(dir: &Directory, request: &str) -> HttpResponse {
    let mock_io = Builder::new().read(request.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let result = dir
        .handle_request(PluginStep::Request, &mut session, &mut Ctx::default())
        .await
        .unwrap();
    let RequestPluginResult::Respond(resp) = result else {
        panic!("result is not Respond");
    };
    resp
}

fn new_directory(root: &Path, extra: &str) -> Directory {
    Directory::new(
        &toml::from_str::<PluginConf>(&format!(
            "path = \"{}\"\n{extra}",
            root.to_string_lossy()
        ))
        .unwrap(),
    )
    .unwrap()
}

/// Regression: `max_age` is for what may be cached. A small html file,
/// read in one piece, used to get it too.
#[tokio::test]
async fn test_directory_html_has_no_max_age() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "<html></html>").unwrap();
    std::fs::write(root.path().join("app.js"), "let a = 1;").unwrap();
    let dir = new_directory(root.path(), "max_age = \"1h\"");

    let resp = request(&dir, "GET /index.html HTTP/1.1\r\n\r\n").await;
    assert_eq!(200, resp.status.as_u16());
    assert_eq!(None, resp.max_age);
    let resp = request(&dir, "GET / HTTP/1.1\r\n\r\n").await;
    assert_eq!(200, resp.status.as_u16());
    assert_eq!(None, resp.max_age);

    let resp = request(&dir, "GET /app.js HTTP/1.1\r\n\r\n").await;
    assert_eq!(200, resp.status.as_u16());
    assert_eq!(Some(3600), resp.max_age);
}

/// A conditional request with the ETag it was given is answered 304.
#[tokio::test]
async fn test_directory_not_modified() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("a.txt"), "hello").unwrap();
    let dir = new_directory(root.path(), "max_age = \"1h\"");

    let resp = request(&dir, "GET /a.txt HTTP/1.1\r\n\r\n").await;
    assert_eq!(200, resp.status.as_u16());
    let etag = resp
        .headers
        .as_ref()
        .unwrap()
        .iter()
        .find(|(name, _)| *name == header::ETAG)
        .map(|(_, value)| value.to_str().unwrap().to_string())
        .expect("an etag");
    assert_eq!(true, etag.starts_with("W/\""), "{etag}");

    let resp = request(
        &dir,
        &format!("GET /a.txt HTTP/1.1\r\nIf-None-Match: {etag}\r\n\r\n"),
    )
    .await;
    assert_eq!(304, resp.status.as_u16());
    assert_eq!(true, resp.body.is_empty());
    assert_eq!(Some(3600), resp.max_age);

    let resp = request(
        &dir,
        "GET /a.txt HTTP/1.1\r\nIf-None-Match: \"other\"\r\n\r\n",
    )
    .await;
    assert_eq!(200, resp.status.as_u16());
}

/// A directory serves its index file at any depth when `autoindex` is
/// off, and a listing when it is on; listings escape and encode names.
#[tokio::test]
async fn test_directory_index_and_listing() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("docs")).unwrap();
    std::fs::write(root.path().join("docs/index.html"), "<h1>docs</h1>")
        .unwrap();
    std::fs::write(root.path().join("docs/b c.txt"), "b").unwrap();
    std::fs::write(root.path().join("docs/<a>.txt"), "a").unwrap();
    std::fs::write(root.path().join("docs/.hidden"), "h").unwrap();

    let dir = new_directory(root.path(), "");
    let resp = request(&dir, "GET /docs/ HTTP/1.1\r\n\r\n").await;
    assert_eq!(200, resp.status.as_u16());
    assert_eq!(b"<h1>docs</h1>".as_ref(), resp.body.as_ref());
    let resp = request(&dir, "GET /missing/ HTTP/1.1\r\n\r\n").await;
    assert_eq!(404, resp.status.as_u16());

    let dir = new_directory(root.path(), "autoindex = true");
    let resp = request(&dir, "GET /docs/ HTTP/1.1\r\n\r\n").await;
    assert_eq!(200, resp.status.as_u16());
    let html = String::from_utf8(resp.body.to_vec()).unwrap();
    // Sorted, escaped, percent-encoded, dotfiles left out.
    let a = html.find("&lt;a&gt;.txt").expect("escaped name");
    let b = html.find("b c.txt").expect("plain name");
    assert_eq!(true, a < b, "{html}");
    assert_eq!(true, html.contains("href=\"./b%20c.txt\""), "{html}");
    assert_eq!(true, html.contains("href=\"./%3Ca%3E.txt\""), "{html}");
    assert_eq!(false, html.contains("<a>.txt"), "{html}");
    assert_eq!(false, html.contains(".hidden"), "{html}");
    assert_eq!(true, html.contains("</thead>"), "{html}");
    assert_eq!(true, html.contains("</tbody>"), "{html}");
    assert_eq!(false, html.contains("</thread>"), "{html}");
    assert_eq!(false, html.contains("</tobdy>"), "{html}");
}

#[test]
fn test_directory_invalid_params() {
    for (conf, expect) in [
        ("chunk_size = \"lots\"", "invalid chunk_size"),
        ("chunk_size = true", "chunk_size must be"),
        ("max_age = \"soon\"", "invalid max_age"),
        ("step = \"response\"", "Invalid step(response)"),
    ] {
        let err = Directory::try_from(
            &toml::from_str::<PluginConf>(&format!("path = \"./\"\n{conf}"))
                .unwrap(),
        )
        .err()
        .unwrap()
        .to_string();
        assert_eq!(true, err.contains(expect), "{conf}: {err}");
    }
    // Regression: without a root every path counted as inside it.
    for conf in ["", "path = \"\""] {
        let err =
            Directory::try_from(&toml::from_str::<PluginConf>(conf).unwrap())
                .err()
                .unwrap()
                .to_string();
        assert_eq!(true, err.contains("path is required"), "{conf}: {err}");
    }
    // Both spellings of a size are accepted, and floored.
    for conf in ["chunk_size = 1024", "chunk_size = \"1kb\""] {
        let params = Directory::try_from(
            &toml::from_str::<PluginConf>(&format!("path = \"./\"\n{conf}"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(Some(4096), params.chunk_size, "{conf}");
    }
    let params = Directory::try_from(
        &toml::from_str::<PluginConf>("path = \"./\"\nchunk_size = \"64kb\"")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(Some(64_000), params.chunk_size);
}

#[test]
fn test_directory_params() {
    let params = Directory::try_from(
        &toml::from_str::<PluginConf>(
            r###"
step = "proxy_upstream"
path = "~/Downloads"
index = "/index.html"
autoindex = true
chunk_size = 1024
max_age = "10m"
private = true
charset = "utf8"
download = true
"###,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!("proxy_upstream", params.plugin_step.to_string());
    assert_eq!(true, params.path.to_str().unwrap().ends_with("/Downloads"));
    assert_eq!("/index.html", params.index);
    assert_eq!(true, params.autoindex);
    assert_eq!(4096, params.chunk_size.unwrap_or_default());
    assert_eq!(600, params.max_age.unwrap_or_default());
    assert_eq!(true, params.cache_private.unwrap_or_default());
    assert_eq!(true, params.cache_private.unwrap_or_default());
    assert_eq!("utf8", params.charset.unwrap_or_default());
    assert_eq!(true, params.download);

    let result = Directory::try_from(
        &toml::from_str::<PluginConf>(
            r###"
step = "response"
path = "~/Downloads"
index = "/index.html"
autoindex = true
chunk_size = 1024
max_age = "10m"
private = true
charset = "utf8"
download = true
"###,
        )
        .unwrap(),
    );
    assert_eq!(
        "Plugin directory invalid, message: Invalid step(response), expect one of: request, proxy_upstream",
        result.err().unwrap().to_string()
    );
}

#[tokio::test]
async fn test_new_directory() {
    let dir = Directory::new(
        &toml::from_str::<PluginConf>(
            r###"
path = "./"
chunk_size = 1024
max_age = "1h"
private = true
index = "/index.html"
autoindex = true
download = true
    "###,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(4096, dir.chunk_size.unwrap_or_default());
    assert_eq!(3600, dir.max_age.unwrap_or_default());
    assert_eq!(true, dir.cache_private.unwrap_or_default());
    assert_eq!("/index.html", dir.index);

    let headers = ["Accept-Encoding: gzip"].join("\r\n");
    let input_header =
        format!("GET /index.html?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let result = dir
        .handle_request(PluginStep::Request, &mut session, &mut Ctx::default())
        .await
        .unwrap();
    let RequestPluginResult::Respond(resp) = result else {
        panic!("result is not Respond");
    };
    assert_eq!(200, resp.status.as_u16());
    let headers = resp.headers.unwrap();
    assert_eq!(
        r#"("content-type", "text/html")"#,
        format!("{:?}", headers[0])
    );
    // The entity tag and the date of the file come in between.
    assert_eq!("etag", headers[1].0.as_str());
    assert_eq!("last-modified", headers[2].0.as_str());
    assert_eq!(r#"("accept-ranges", "bytes")"#, format!("{:?}", headers[3]));
    assert_eq!(
        r#"("content-disposition", "attachment; filename=\"index.html\"")"#,
        format!("{:?}", headers[4])
    );
    assert_eq!(true, !resp.body.is_empty());

    let headers = ["Accept-Encoding: gzip"].join("\r\n");
    let input_header = format!("GET / HTTP/1.1\r\n{headers}\r\n\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let result = dir
        .handle_request(PluginStep::Request, &mut session, &mut Ctx::default())
        .await
        .unwrap();
    let RequestPluginResult::Respond(resp) = result else {
        panic!("result is not Respond");
    };
    assert_eq!(200, resp.status.as_u16());
    assert_eq!(
        r#"("content-type", "text/html; charset=utf-8")"#,
        format!("{:?}", resp.headers.unwrap()[0])
    );
    assert_eq!(
        true,
        std::string::String::from_utf8_lossy(resp.body.as_ref())
            .contains("Cargo.toml")
    );
}

/// A symlink inside the served root that points outside it is not caught by
/// the lexical `absolutize` check, so `follow_symlinks = false` has to
/// resolve the real path.
#[cfg(unix)]
#[tokio::test]
async fn test_directory_symlink_escape() {
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.txt"), "secret").unwrap();

    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("public.txt"), "public").unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("secret.txt"),
        root.path().join("escape.txt"),
    )
    .unwrap();
    // The index file of a directory inside the root, linking out.
    std::fs::create_dir(root.path().join("sub")).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("secret.txt"),
        root.path().join("sub/index.html"),
    )
    .unwrap();

    let request = async |dir: &Directory, path: &str| {
        let input_header = format!("GET {path} HTTP/1.1\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let result = dir
            .handle_request(
                PluginStep::Request,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        let RequestPluginResult::Respond(resp) = result else {
            panic!("result is not Respond");
        };
        resp
    };

    let new_directory = |follow_symlinks: bool| {
        Directory::new(
            &toml::from_str::<PluginConf>(&format!(
                r###"
path = "{}"
follow_symlinks = {follow_symlinks}
"###,
                root.path().to_string_lossy()
            ))
            .unwrap(),
        )
        .unwrap()
    };

    // The default keeps following symlinks, so an existing deployment that
    // links content into the tree is unaffected.
    let dir = new_directory(true);
    assert_eq!(200, request(&dir, "/escape.txt").await.status.as_u16());
    assert_eq!(200, request(&dir, "/sub/").await.status.as_u16());

    let dir = new_directory(false);
    assert_eq!(200, request(&dir, "/public.txt").await.status.as_u16());
    assert_eq!(403, request(&dir, "/escape.txt").await.status.as_u16());
    // Regression: the directory is inside the root, its index file is
    // not. Asking for the directory used to serve it.
    assert_eq!(403, request(&dir, "/sub/index.html").await.status.as_u16());
    assert_eq!(403, request(&dir, "/sub/").await.status.as_u16());
    // Without the slash it is sent to the address above, no further.
    assert_eq!(301, request(&dir, "/sub").await.status.as_u16());
}

/// Regression: a HEAD went the way of the GET and read the file, the
/// whole of a large one, for a body that is not sent. It is answered
/// from the metadata, with the length the GET would send.
#[tokio::test]
async fn test_directory_head_does_not_read_the_file() {
    let root = tempfile::tempdir().unwrap();
    let size = 3 * MIN_CHUNK_SIZE as usize;
    std::fs::write(root.path().join("big.bin"), vec![b'a'; size]).unwrap();
    std::fs::write(root.path().join("small.txt"), "hello").unwrap();
    let dir = new_directory(root.path(), "max_age = \"1h\"");

    let head = async |path: &str, headers: &str| {
        let resp =
            request(&dir, &format!("HEAD {path} HTTP/1.1\r\n{headers}\r\n"))
                .await;
        assert_eq!(true, resp.body.is_empty(), "{path}");
        let header = resp.new_response_header().unwrap();
        let value = |name: &str| {
            header
                .headers
                .get(name)
                .map(|value| value.to_str().unwrap().to_string())
                .unwrap_or_default()
        };
        (
            resp.status.as_u16(),
            value("content-length"),
            value("content-range"),
            value("cache-control"),
        )
    };

    // A streamed response used to report the status 999 here: it had
    // been written to the connection, chunk by chunk.
    let (status, length, _, cache) = head("/big.bin", "").await;
    assert_eq!(200, status);
    assert_eq!(size.to_string(), length);
    assert_eq!("public, max-age=3600", cache);

    let (status, length, _, cache) = head("/small.txt", "").await;
    assert_eq!(200, status);
    assert_eq!("5", length);
    assert_eq!("public, max-age=3600", cache);

    let (status, length, range, _) =
        head("/big.bin", "Range: bytes=0-99\r\n").await;
    assert_eq!(206, status);
    assert_eq!("100", length);
    assert_eq!(format!("bytes 0-99/{size}"), range);

    // The suffix is longer than the file: all of it.
    let (status, length, range, _) =
        head("/small.txt", "Range: bytes=-100\r\n").await;
    assert_eq!(206, status);
    assert_eq!("5", length);
    assert_eq!("bytes 0-4/5", range);
}

/// Regression: a response too large for one chunk is streamed, and the
/// streamed header was always `200 OK` with `Transfer-Encoding: chunked`
/// on top of the `Content-Length` - for a range too, which a client
/// then takes for the whole file.
#[tokio::test]
async fn test_directory_streamed_response_header() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let root = tempfile::tempdir().unwrap();
    // Three chunks of the smallest chunk size.
    let size = 3 * MIN_CHUNK_SIZE as usize;
    std::fs::write(root.path().join("big.bin"), vec![b'a'; size]).unwrap();
    let dir = new_directory(root.path(), "");

    let fetch = async |headers: &str| {
        let (mut client, server) = tokio::io::duplex(1024 * 1024);
        client
            .write_all(
                format!("GET /big.bin HTTP/1.1\r\n{headers}\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let mut session = Session::new_h1(Box::new(server));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        dir.handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        drop(session);
        let mut buf = vec![];
        client.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        (head.to_ascii_lowercase(), body.len())
    };

    let range = 2 * MIN_CHUNK_SIZE as usize;
    let (head, body) =
        fetch(&format!("Range: bytes=0-{}\r\n", range - 1)).await;
    assert_eq!(true, head.starts_with("http/1.1 206 "), "{head}");
    assert_eq!(
        true,
        head.contains(&format!("content-range: bytes 0-{}/{size}", range - 1)),
        "{head}"
    );
    assert_eq!(
        true,
        head.contains(&format!("content-length: {range}")),
        "{head}"
    );
    assert_eq!(false, head.contains("transfer-encoding"), "{head}");
    assert_eq!(range, body);

    // The whole file: 200, and one framing as well.
    let (head, body) = fetch("").await;
    assert_eq!(true, head.starts_with("http/1.1 200 "), "{head}");
    assert_eq!(
        true,
        head.contains(&format!("content-length: {size}")),
        "{head}"
    );
    assert_eq!(false, head.contains("transfer-encoding"), "{head}");
    assert_eq!(size, body);
}

#[tokio::test]
async fn test_get_data() {
    let file = Path::new("./index.html").to_path_buf();
    let (meta, _) = get_data(&file).await.unwrap();

    assert_ne!(0, meta.len());

    let dir_err = get_data(Path::new(".")).await.err().unwrap();
    assert_eq!(std::io::ErrorKind::NotFound, dir_err.kind());

    let missing_err = get_data(Path::new("./definitely_missing_file_for_test"))
        .await
        .err()
        .unwrap();
    assert_eq!(std::io::ErrorKind::NotFound, missing_err.kind());

    let (cacheable, _, headers) = get_cacheable_and_headers_from_meta(
        &file,
        &meta,
        Some("utf-8"),
        false,
        None,
    );
    assert_eq!(false, cacheable);
    assert_eq!(
        true,
        format!("{headers:?}")
            .contains(r###"("content-type", "text/html; charset=utf-8")"###)
    );
}

fn header_of(resp: &HttpResponse, name: header::HeaderName) -> String {
    resp.headers
        .iter()
        .flatten()
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_str().unwrap().to_string())
        .unwrap_or_default()
}

/// `fallback`: what is not there is answered with the page, where the
/// path is one a page would route - and a file that is missing is
/// still missing.
#[tokio::test]
async fn test_directory_fallback() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "<p>app</p>").unwrap();
    std::fs::write(root.path().join("main.js"), "let a = 1;").unwrap();
    std::fs::create_dir(root.path().join("empty")).unwrap();
    let get = async |dir: &Directory, path: &str| {
        let resp = request(dir, &format!("GET {path} HTTP/1.1\r\n\r\n")).await;
        (
            resp.status.as_u16(),
            String::from_utf8_lossy(&resp.body).to_string(),
        )
    };

    let app = new_directory(root.path(), "fallback = \"/index.html\"");
    let page = (200, "<p>app</p>".to_string());
    // Routes of the page, however deep, and a directory with no index.
    for path in [
        "/users",
        "/users/1",
        "/users/1/",
        "/v1.2/users",
        "/v1.2/",
        "/empty/",
    ] {
        assert_eq!(page, get(&app, path).await, "{path}");
    }
    // What is there is served as it is.
    assert_eq!((200, "let a = 1;".to_string()), get(&app, "/main.js").await);
    // A file that is missing is a 404, not the page under its name.
    for path in ["/missing.js", "/assets/logo.png", "/users/1.json"] {
        assert_eq!(404, get(&app, path).await.0, "{path}");
    }
    // The page is html: sent as such, and not for caches to keep.
    let resp = request(&app, "GET /users HTTP/1.1\r\n\r\n").await;
    assert_eq!("text/html", header_of(&resp, header::CONTENT_TYPE));
    assert_eq!(None, resp.max_age);
    let head = request(&app, "HEAD /users HTTP/1.1\r\n\r\n").await;
    assert_eq!(StatusCode::OK, head.status);
    assert_eq!("10", header_of(&head, header::CONTENT_LENGTH));

    // Without it, as before.
    let plain = new_directory(root.path(), "");
    assert_eq!(404, get(&plain, "/users").await.0);
    // A fallback that is not there leaves the 404.
    let gone = new_directory(root.path(), "fallback = \"/app.html\"");
    assert_eq!(404, get(&gone, "/users").await.0);

    // It is a file of the directory.
    for fallback in ["/../index.html", "/", ""] {
        let conf = format!(
            "path = \"{}\"\nfallback = \"{fallback}\"",
            root.path().display()
        );
        let result =
            Directory::new(&toml::from_str::<PluginConf>(&conf).unwrap());
        assert_eq!(
            fallback.is_empty(),
            result.is_ok(),
            "{fallback:?}: {:?}",
            result.err().map(|e| e.to_string())
        );
    }
}

/// `precompressed`: a file kept in a coding next to itself is sent in
/// that coding to a client that accepts it.
#[tokio::test]
async fn test_directory_precompressed() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("app.js"), "let answer = 42;").unwrap();
    std::fs::write(root.path().join("app.js.br"), "br-bytes").unwrap();
    std::fs::write(root.path().join("app.js.gz"), "gzip-data!").unwrap();
    std::fs::write(root.path().join("plain.css"), "a{}").unwrap();
    let dir = new_directory(
        root.path(),
        "precompressed = [\"br\", \"gzip\", \"zstd\"]",
    );
    let get = async |path: &str, headers: &str| {
        request(&dir, &format!("GET {path} HTTP/1.1\r\n{headers}\r\n")).await
    };

    // The first of the list the client accepts, with the type of the
    // file that was asked for and the length of the one that is sent.
    let br = get("/app.js", "Accept-Encoding: gzip, br\r\n").await;
    assert_eq!(StatusCode::OK, br.status);
    assert_eq!("br-bytes", String::from_utf8_lossy(&br.body));
    assert_eq!("br", header_of(&br, header::CONTENT_ENCODING));
    assert_eq!("Accept-Encoding", header_of(&br, header::VARY));
    assert_eq!(
        true,
        header_of(&br, header::CONTENT_TYPE).contains("javascript")
    );
    // Ranges are of the file as it is: not offered on this one.
    assert_eq!("", header_of(&br, header::ACCEPT_RANGES));

    let gzip = get("/app.js", "Accept-Encoding: gzip, br;q=0\r\n").await;
    assert_eq!("gzip-data!", String::from_utf8_lossy(&gzip.body));
    assert_eq!("gzip", header_of(&gzip, header::CONTENT_ENCODING));

    // Not accepted, or no such file (zstd): the file as it is, and
    // still told apart by what the request accepts.
    for headers in [
        "",
        "Accept-Encoding: zstd\r\n",
        "Accept-Encoding: identity\r\n",
    ] {
        let plain = get("/app.js", headers).await;
        assert_eq!(
            "let answer = 42;",
            String::from_utf8_lossy(&plain.body),
            "{headers}"
        );
        assert_eq!("", header_of(&plain, header::CONTENT_ENCODING));
        assert_eq!("Accept-Encoding", header_of(&plain, header::VARY));
        assert_eq!("bytes", header_of(&plain, header::ACCEPT_RANGES));
    }
    let css = get("/plain.css", "Accept-Encoding: br\r\n").await;
    assert_eq!("a{}", String::from_utf8_lossy(&css.body));

    // Each coding is an answer of its own to a cache.
    let etags: Vec<String> = [&br, &gzip, &get("/app.js", "").await]
        .iter()
        .map(|resp| header_of(resp, header::ETAG))
        .collect();
    assert_eq!(true, etags[0].ends_with(r#"-br""#), "{etags:?}");
    assert_eq!(true, etags[1].ends_with(r#"-gzip""#), "{etags:?}");
    assert_ne!(etags[0], etags[2]);
    // Revalidating the coded file answers for the coded file.
    let fresh = get(
        "/app.js",
        &format!("Accept-Encoding: br\r\nIf-None-Match: {}\r\n", etags[0]),
    )
    .await;
    assert_eq!(StatusCode::NOT_MODIFIED, fresh.status);

    // A range is for bytes of the file itself.
    let range =
        get("/app.js", "Accept-Encoding: br\r\nRange: bytes=0-2\r\n").await;
    assert_eq!(StatusCode::PARTIAL_CONTENT, range.status);
    assert_eq!("let", String::from_utf8_lossy(&range.body));
    assert_eq!("", header_of(&range, header::CONTENT_ENCODING));

    // A HEAD says what the GET would send.
    let head =
        request(&dir, "HEAD /app.js HTTP/1.1\r\nAccept-Encoding: br\r\n\r\n")
            .await;
    assert_eq!("8", header_of(&head, header::CONTENT_LENGTH));
    assert_eq!("br", header_of(&head, header::CONTENT_ENCODING));

    // A `Vary` of the configuration is kept, and says this as well.
    for (configured, sent) in [
        ("Vary: Origin", "Origin, Accept-Encoding"),
        ("Vary: accept-encoding, Origin", "accept-encoding, Origin"),
        ("Vary: *", "*"),
    ] {
        let dir = new_directory(
            root.path(),
            &format!("precompressed = [\"br\"]\nheaders = [\"{configured}\"]"),
        );
        for headers in ["", "Accept-Encoding: br\r\n"] {
            let resp = request(
                &dir,
                &format!("GET /app.js HTTP/1.1\r\n{headers}\r\n"),
            )
            .await;
            // Of the headers of the response the last of a name is
            // the one that goes out.
            let vary = resp
                .headers
                .iter()
                .flatten()
                .rfind(|(name, _)| *name == header::VARY)
                .map(|(_, value)| value.to_str().unwrap().to_string());
            assert_eq!(Some(sent.to_string()), vary, "{configured}");
        }
    }

    // Not set: the coded file is never looked for, and a request for
    // it by name gets it like any file.
    let plain = new_directory(root.path(), "");
    let resp = request(
        &plain,
        "GET /app.js HTTP/1.1\r\nAccept-Encoding: br\r\n\r\n",
    )
    .await;
    assert_eq!("let answer = 42;", String::from_utf8_lossy(&resp.body));
    assert_eq!("", header_of(&resp, header::VARY));

    let conf = format!(
        "path = \"{}\"\nprecompressed = [\"br\", \"deflate\"]",
        root.path().display()
    );
    assert_eq!(
        "Plugin directory invalid, message: invalid precompressed(deflate), expect br, gzip or zstd",
        Directory::new(&toml::from_str::<PluginConf>(&conf).unwrap())
            .err()
            .unwrap()
            .to_string()
    );
}

/// What begins with a dot is not served unless `hidden` says so.
#[tokio::test]
async fn test_directory_hidden_files() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join(".env"), "SECRET=1").unwrap();
    std::fs::create_dir_all(root.path().join(".git")).unwrap();
    std::fs::write(root.path().join(".git/config"), "[core]").unwrap();
    std::fs::create_dir_all(root.path().join("a/.cache")).unwrap();
    std::fs::write(root.path().join("a/.cache/x.txt"), "x").unwrap();
    std::fs::create_dir_all(root.path().join(".well-known")).unwrap();
    std::fs::write(root.path().join(".well-known/security.txt"), "ok").unwrap();
    std::fs::write(root.path().join("a/file.txt"), "file").unwrap();
    let status = async |dir: &Directory, path: &str| {
        request(dir, &format!("GET {path} HTTP/1.1\r\n\r\n"))
            .await
            .status
            .as_u16()
    };
    let hidden = [
        "/.env",
        "/.git/config",
        "/a/.cache/x.txt",
        "/a/../.env",
        "/%2eenv",
    ];

    let dir = new_directory(root.path(), "");
    for path in hidden {
        assert_eq!(404, status(&dir, path).await, "{path}");
    }
    assert_eq!(200, status(&dir, "/.well-known/security.txt").await);
    assert_eq!(200, status(&dir, "/a/file.txt").await);

    let open = new_directory(root.path(), "hidden = true");
    for path in hidden {
        assert_eq!(200, status(&open, path).await, "{path}");
    }
    // Listed where they are served, and only there.
    let listing = async |extra: &str| {
        let dir = new_directory(root.path(), extra);
        let resp = request(&dir, "GET / HTTP/1.1\r\n\r\n").await;
        String::from_utf8_lossy(&resp.body).contains(".env")
    };
    assert_eq!(false, listing("autoindex = true").await);
    assert_eq!(true, listing("autoindex = true\nhidden = true").await);
}

/// The date of a file is sent, and a client that has a copy no older
/// is told so.
#[tokio::test]
async fn test_directory_last_modified() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("a.txt");
    std::fs::write(&file, "hello").unwrap();
    let modified = modified_secs(&std::fs::metadata(&file).unwrap()).unwrap();
    let dir = new_directory(root.path(), "");
    let get = async |headers: &str| {
        request(&dir, &format!("GET /a.txt HTTP/1.1\r\n{headers}\r\n")).await
    };

    let resp = get("").await;
    let last_modified = header_of(&resp, header::LAST_MODIFIED);
    assert_eq!(http_date(modified).unwrap(), last_modified);
    assert_eq!(true, last_modified.ends_with(" GMT"), "{last_modified}");
    assert_eq!(
        Some(modified),
        parse_http_date(&HeaderValue::from_str(&last_modified).unwrap())
    );

    let since = |secs: u64| {
        format!("If-Modified-Since: {}\r\n", http_date(secs).unwrap())
    };
    // The copy is as new as the file, or newer.
    for secs in [modified, modified + 3600] {
        let resp = get(&since(secs)).await;
        assert_eq!(StatusCode::NOT_MODIFIED, resp.status);
        assert_eq!(true, resp.body.is_empty());
    }
    // Older, or not a date.
    assert_eq!(StatusCode::OK, get(&since(modified - 1)).await.status);
    assert_eq!(
        StatusCode::OK,
        get("If-Modified-Since: yesterday\r\n").await.status
    );
    // An entity tag, where there is one, is what counts.
    let stale = format!("If-None-Match: \"other\"\r\n{}", since(modified));
    assert_eq!(StatusCode::OK, get(&stale).await.status);

    // A range holds for the copy the date is of, to the letter.
    let range = |if_range: &str| {
        format!("Range: bytes=0-1\r\nIf-Range: {if_range}\r\n")
    };
    assert_eq!(
        StatusCode::PARTIAL_CONTENT,
        get(&range(&last_modified)).await.status
    );
    assert_eq!(
        StatusCode::OK,
        get(&range(&http_date(modified - 1).unwrap())).await.status
    );
}

/// Regression: a directory asked for without its closing slash got its
/// index page under that address, and the relative links of the page -
/// every entry of a listing among them - pointed one level up.
#[tokio::test]
async fn test_directory_redirects_to_closing_slash() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("docs")).unwrap();
    std::fs::write(root.path().join("docs/index.html"), "<h1>docs</h1>")
        .unwrap();

    for extra in ["", "autoindex = true"] {
        let dir = new_directory(root.path(), extra);
        let resp = request(&dir, "GET /docs HTTP/1.1\r\n\r\n").await;
        assert_eq!(301, resp.status.as_u16(), "{extra}");
        assert_eq!("./docs/", header_of(&resp, header::LOCATION));
        assert_eq!(true, resp.body.is_empty());

        let resp = request(&dir, "GET /docs?a=1&b=2 HTTP/1.1\r\n\r\n").await;
        assert_eq!(301, resp.status.as_u16());
        assert_eq!("./docs/?a=1&b=2", header_of(&resp, header::LOCATION));

        let resp = request(&dir, "GET /docs/ HTTP/1.1\r\n\r\n").await;
        assert_eq!(200, resp.status.as_u16());
    }
    // A file has no slash to add.
    let dir = new_directory(root.path(), "");
    let resp = request(&dir, "GET /docs/index.html HTTP/1.1\r\n\r\n").await;
    assert_eq!(200, resp.status.as_u16());

    // After a rewrite the redirect goes by what the client asked for,
    // path and query: `/static` served from `/docs` is sent to
    // `./static/`, not to `./docs/`, which is outside the location.
    let rewritten = async |original: &'static str| {
        let mock_io = Builder::new()
            .read(b"GET /docs?added=1 HTTP/1.1\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.features.get_or_insert_default().original_uri =
            Some(http::Uri::from_static(original));
        let result = dir
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        let RequestPluginResult::Respond(resp) = result else {
            panic!("result is not Respond");
        };
        (resp.status.as_u16(), header_of(&resp, header::LOCATION))
    };
    assert_eq!(
        (301, "./static/?v=2".to_string()),
        rewritten("/static?v=2").await
    );
    // Asked for with the slash: nothing to add, whatever the path
    // became.
    assert_eq!((200, String::new()), rewritten("/static/").await);
}

/// Regression: every method was answered like a GET, a POST or a
/// DELETE with a 200 and the file.
#[tokio::test]
async fn test_directory_allows_get_and_head_only() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("a.txt"), "hello").unwrap();
    let dir = new_directory(root.path(), "");

    for method in ["POST", "PUT", "DELETE", "PATCH"] {
        let resp = request(
            &dir,
            &format!("{method} /a.txt HTTP/1.1\r\nContent-Length: 0\r\n\r\n"),
        )
        .await;
        assert_eq!(405, resp.status.as_u16(), "{method}");
        assert_eq!("GET, HEAD, OPTIONS", header_of(&resp, header::ALLOW));
        assert_ne!(b"hello".as_ref(), resp.body.as_ref());
    }
    // An OPTIONS is answered, not refused: it may be a preflight that
    // a `cors` plugin after this one completes.
    let resp = request(&dir, "OPTIONS /a.txt HTTP/1.1\r\n\r\n").await;
    assert_eq!(204, resp.status.as_u16());
    assert_eq!("GET, HEAD, OPTIONS", header_of(&resp, header::ALLOW));
    assert_eq!(true, resp.body.is_empty());
    let resp = request(&dir, "GET /a.txt HTTP/1.1\r\n\r\n").await;
    assert_eq!(200, resp.status.as_u16());
    assert_eq!(b"hello".as_ref(), resp.body.as_ref());
    let resp = request(&dir, "HEAD /a.txt HTTP/1.1\r\n\r\n").await;
    assert_eq!(200, resp.status.as_u16());
    assert_eq!(true, resp.body.is_empty());
}

/// Regression: a `Range` that is no byte range was a 416, where RFC
/// 9110 has it ignored; `If-Range` was not looked at; and a range short
/// enough to be read in one piece came without the cache headers.
#[tokio::test]
async fn test_directory_range_semantics() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("a.txt"), "0123456789").unwrap();
    let dir = new_directory(root.path(), "max_age = \"1h\"");
    let get = async |headers: &str| {
        request(&dir, &format!("GET /a.txt HTTP/1.1\r\n{headers}\r\n")).await
    };

    let resp = get("Range: bytes=2-5\r\n").await;
    assert_eq!(206, resp.status.as_u16());
    assert_eq!(b"2345".as_ref(), resp.body.as_ref());
    assert_eq!("bytes 2-5/10", header_of(&resp, header::CONTENT_RANGE));
    assert_eq!(Some(3600), resp.max_age);
    let etag = header_of(&resp, header::ETAG);

    // Not a range, so the whole file.
    for range in ["bytes=5-2", "items=0-1", "bytes=a-b", "bytes=-x"] {
        let resp = get(&format!("Range: {range}\r\n")).await;
        assert_eq!(200, resp.status.as_u16(), "{range}");
        assert_eq!(b"0123456789".as_ref(), resp.body.as_ref());
        assert_eq!("", header_of(&resp, header::CONTENT_RANGE));
    }
    // A range, but not of this file.
    for range in ["bytes=10-", "bytes=20-30", "bytes=-0"] {
        let resp = get(&format!("Range: {range}\r\n")).await;
        assert_eq!(416, resp.status.as_u16(), "{range}");
        assert_eq!("bytes */10", header_of(&resp, header::CONTENT_RANGE));
    }

    // `If-Range` with the tag of the file as it is: the range.
    let resp = get(&format!("Range: bytes=2-5\r\nIf-Range: {etag}\r\n")).await;
    assert_eq!(206, resp.status.as_u16());
    // With the tag of another version, or a date: the file.
    for if_range in ["W/\"1-1\"", "Wed, 21 Oct 2015 07:28:00 GMT"] {
        let resp =
            get(&format!("Range: bytes=2-5\r\nIf-Range: {if_range}\r\n")).await;
        assert_eq!(200, resp.status.as_u16(), "{if_range}");
        assert_eq!(b"0123456789".as_ref(), resp.body.as_ref());
    }

    // The HEAD of a short range carries the cache headers as well.
    let resp =
        request(&dir, "HEAD /a.txt HTTP/1.1\r\nRange: bytes=2-5\r\n\r\n").await;
    assert_eq!(206, resp.status.as_u16());
    assert_eq!(Some(3600), resp.max_age);
}

/// Regression: a file larger than a chunk is written by the plugin
/// itself and never passed the proxy, which is where `cors` sets its
/// headers on what other plugins answer. A small file had them, a
/// large one did not.
#[tokio::test]
async fn test_directory_streamed_response_is_decorated() {
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let root = tempfile::tempdir().unwrap();
    let size = 3 * MIN_CHUNK_SIZE as usize;
    std::fs::write(root.path().join("big.bin"), vec![b'a'; size]).unwrap();
    let dir = new_directory(root.path(), "");
    let cors: Arc<dyn Plugin> = Arc::new(
        crate::cors::Cors::new(
            &toml::from_str::<PluginConf>("allow_origin = \"https://a.io\"")
                .unwrap(),
        )
        .unwrap(),
    );

    let (mut client, server) = tokio::io::duplex(1024 * 1024);
    client
        .write_all(b"GET /big.bin HTTP/1.1\r\nOrigin: https://a.io\r\n\r\n")
        .await
        .unwrap();
    let mut session = Session::new_h1(Box::new(server));
    session.read_request().await.unwrap();
    // What the proxy leaves in the context while the request plugins
    // of a location with such a plugin run.
    let mut ctx = Ctx {
        response_plugins: Some(Arc::from(vec![(Arc::from("cors"), cors)])),
        ..Default::default()
    };
    dir.handle_request(PluginStep::Request, &mut session, &mut ctx)
        .await
        .unwrap();
    drop(session);
    let mut buf = vec![];
    client.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let head = head.to_ascii_lowercase();
    assert_eq!(
        true,
        head.contains("access-control-allow-origin: https://a.io"),
        "{head}"
    );
    assert_eq!(size, body.len());
    // The list is back where the next response finds it.
    assert_eq!(true, ctx.response_plugins.is_some());
}

#[tokio::test]
async fn test_directory_leading_slashes_and_prefix_oracle() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "<h1>home</h1>").unwrap();
    std::fs::create_dir_all(root.path().join("sub")).unwrap();
    std::fs::write(root.path().join("sub/a.txt"), "a").unwrap();
    std::fs::write(root.path().join(".env"), "SECRET=1").unwrap();

    let dir = new_directory(root.path(), "");

    for path in [
        "//index.html",
        "/%2findex.html",
        "/%5cindex.html",
        "///index.html",
    ] {
        let resp = request(&dir, &format!("GET {path} HTTP/1.1\r\n\r\n")).await;
        assert_eq!(200, resp.status.as_u16(), "{path}");
        assert_eq!(b"<h1>home</h1>".as_ref(), resp.body.as_ref(), "{path}");
    }

    let resp = request(&dir, "GET //sub/a.txt HTTP/1.1\r\n\r\n").await;
    assert_eq!(200, resp.status.as_u16());
    assert_eq!(b"a".as_ref(), resp.body.as_ref());

    // Host path-prefix probe must return 404 consistently rather than
    // distinguishing a matching root prefix (404) from non-matching (403).
    let host_prefix = dir.path.to_string_lossy();
    let stripped_prefix = host_prefix.trim_start_matches('/');
    for path in [
        format!("//{stripped_prefix}/missing"),
        format!("/%2f{stripped_prefix}/missing"),
        "//nonexistent-host-prefix/missing".to_string(),
        "//etc/passwd".to_string(),
        "//.env".to_string(),
        "/%2f.env".to_string(),
    ] {
        let resp = request(&dir, &format!("GET {path} HTTP/1.1\r\n\r\n")).await;
        assert_eq!(404, resp.status.as_u16(), "{path}");
    }

    // Traversal via `..` must still return 403.
    for path in ["//../etc/passwd", "/%2f..%2fetc/passwd"] {
        let resp = request(&dir, &format!("GET {path} HTTP/1.1\r\n\r\n")).await;
        assert_eq!(403, resp.status.as_u16(), "{path}");
    }
}

#[tokio::test]
async fn test_directory_sanitized_small_file_io_error() {
    let mut short_reader = Builder::new().read(b"abc").build();
    let err_resp = read_small_body(&mut short_reader, 10)
        .await
        .expect_err("truncated read must fail");
    assert_eq!(500, err_resp.status.as_u16());
    assert_eq!(b"File access error".as_ref(), err_resp.body.as_ref());

    let mut perm_reader = Builder::new()
        .read_error(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "/secret/internal/path permission denied",
        ))
        .build();
    let err_resp = read_small_body(&mut perm_reader, 10)
        .await
        .expect_err("permission error must fail");
    assert_eq!(500, err_resp.status.as_u16());
    assert_eq!(b"File access error".as_ref(), err_resp.body.as_ref());

    let mut missing_reader = Builder::new()
        .read_error(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "/secret/internal/path missing",
        ))
        .build();
    let err_resp = read_small_body(&mut missing_reader, 10)
        .await
        .expect_err("not found error must fail");
    assert_eq!(404, err_resp.status.as_u16());
    assert_eq!(b"Not Found".as_ref(), err_resp.body.as_ref());

    let mut ok_reader = Builder::new().read(b"hello").build();
    let body = read_small_body(&mut ok_reader, 5).await.unwrap();
    assert_eq!(b"hello".as_ref(), body.as_ref());
}

#[tokio::test]
async fn test_directory_sanitized_small_range_io_error() {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct MockSeek {
        error_kind: Option<std::io::ErrorKind>,
        error_msg: &'static str,
    }

    impl tokio::io::AsyncSeek for MockSeek {
        fn start_seek(
            self: Pin<&mut Self>,
            _position: std::io::SeekFrom,
        ) -> std::io::Result<()> {
            if let Some(kind) = self.error_kind {
                return Err(std::io::Error::new(kind, self.error_msg));
            }
            Ok(())
        }

        fn poll_complete(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<u64>> {
            Poll::Ready(Ok(0))
        }
    }

    let mut perm_seek = MockSeek {
        error_kind: Some(std::io::ErrorKind::PermissionDenied),
        error_msg: "/secret/internal/range.bin permission denied",
    };
    let err_resp = seek_range_start(&mut perm_seek, 4)
        .await
        .expect_err("permission error on seek must fail");
    assert_eq!(500, err_resp.status.as_u16());
    assert_eq!(b"File access error".as_ref(), err_resp.body.as_ref());

    let mut missing_seek = MockSeek {
        error_kind: Some(std::io::ErrorKind::NotFound),
        error_msg: "/secret/internal/range.bin missing",
    };
    let err_resp = seek_range_start(&mut missing_seek, 4)
        .await
        .expect_err("not found error on seek must fail");
    assert_eq!(404, err_resp.status.as_u16());
    assert_eq!(b"Not Found".as_ref(), err_resp.body.as_ref());

    let mut ok_seek = MockSeek {
        error_kind: None,
        error_msg: "",
    };
    seek_range_start(&mut ok_seek, 4).await.unwrap();

    // Small-range `read_exact` routes through `read_small_body`, sanitizing
    // truncated / I/O errors without leaking raw `std::io::Error` strings.
    let mut short_range_reader = Builder::new().read(b"ab").build();
    let err_resp = read_small_body(&mut short_range_reader, 8)
        .await
        .expect_err("truncated range read must fail");
    assert_eq!(500, err_resp.status.as_u16());
    assert_eq!(b"File access error".as_ref(), err_resp.body.as_ref());
}
