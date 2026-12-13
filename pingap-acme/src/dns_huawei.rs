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

use super::{AcmeDnsTask, Error};
use async_trait::async_trait;
use hmac::{Hmac, KeyInit, Mac};
use reqwest::header::{CONTENT_TYPE, HOST, HeaderMap, HeaderName};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::str::FromStr;
use tokio::sync::Mutex;
use url::Url;

type Result<T, E = Error> = std::result::Result<T, E>;

fn new_error(err: impl ToString) -> Error {
    Error::Fail {
        category: "huawei".to_string(),
        message: err.to_string(),
    }
}

#[derive(Deserialize, Debug)]
struct Zone {
    id: String,
    name: String,
}
#[derive(Deserialize, Debug)]
struct ZonesResponse {
    zones: Vec<Zone>,
}
#[derive(Deserialize, Debug)]
struct Recordset {
    id: String,
}
fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

struct HuaweiAuthParams {
    host: String,
    endpoint: String,
    access_key_id: String,
    access_key_secret: String,
}

/// One signed request to the Huawei Cloud DNS API (SDK-HMAC-SHA256).
///
/// `sign_uri` is the path as it goes into the canonical request; Huawei
/// signs collection paths with a trailing slash (`/v2/zones/`) while the
/// request itself goes without, and a single resource (`.../recordsets/<id>`)
/// is signed as requested. The three calls below used to each carry their
/// own copy of this signing code.
async fn huawei_cloud_api_request(
    client: &reqwest::Client,
    params: &HuaweiAuthParams,
    method: reqwest::Method,
    uri: &str,
    sign_uri: &str,
    query: &str,
    payload_str: &str,
) -> Result<String> {
    let host = params.host.as_str();
    let now = time::OffsetDateTime::now_utc();
    let timestamp = format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    let with_body =
        method == reqwest::Method::POST || method == reqwest::Method::PUT;
    let content_type = "application/json";
    let mut headers_to_sign = BTreeMap::new();
    headers_to_sign.insert("host", host);
    headers_to_sign.insert("x-sdk-date", &timestamp);
    if with_body {
        headers_to_sign.insert("content-type", content_type);
    }
    let canonical_headers = headers_to_sign
        .iter()
        .map(|(k, v)| format!("{}:{}\n", k, v.trim()))
        .collect::<String>();
    let signed_headers = headers_to_sign
        .keys()
        .copied()
        .collect::<Vec<&str>>()
        .join(";");
    let hashed_payload = sha256_hex(payload_str.as_bytes());
    let canonical_request = format!(
        "{}\n{sign_uri}\n{query}\n{canonical_headers}\n{signed_headers}\n{hashed_payload}",
        method.as_str()
    );
    let algorithm = "SDK-HMAC-SHA256";
    let string_to_sign = format!(
        "{algorithm}\n{timestamp}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let mut mac =
        Hmac::<Sha256>::new_from_slice(params.access_key_secret.as_bytes())
            .map_err(new_error)?;
    mac.update(string_to_sign.as_bytes());
    let signature = hex::encode(mac.finalize().into_bytes());
    let authorization = format!(
        "{algorithm} Access={}, SignedHeaders={signed_headers}, Signature={signature}",
        params.access_key_id
    );

    let mut headers = HeaderMap::new();
    headers.insert(HOST, host.parse().map_err(new_error)?);
    headers.insert("X-Sdk-Date", timestamp.parse().map_err(new_error)?);
    headers.insert(
        HeaderName::from_str("Authorization").map_err(new_error)?,
        authorization.parse().map_err(new_error)?,
    );
    if with_body {
        headers.insert(CONTENT_TYPE, content_type.parse().map_err(new_error)?);
    }
    let mut full_url = format!("{}{uri}", params.endpoint);
    if !query.is_empty() {
        full_url.push('?');
        full_url.push_str(query);
    }
    let response = client
        .request(method, &full_url)
        .headers(headers)
        .body(payload_str.to_string())
        .send()
        .await
        .map_err(new_error)?;
    let status = response.status();
    let body = response.text().await.map_err(new_error)?;
    if status.is_success() {
        Ok(body)
    } else {
        Err(new_error(format!("API Error: {status} - {body}")))
    }
}

async fn get_huawei_zone_id(
    client: &reqwest::Client,
    params: &HuaweiAuthParams,
    root_domain: &str,
) -> Result<String> {
    let body = huawei_cloud_api_request(
        client,
        params,
        reqwest::Method::GET,
        "/v2/zones",
        "/v2/zones/",
        &format!("name={root_domain}"),
        "",
    )
    .await?;
    let resp: ZonesResponse = serde_json::from_str(&body).map_err(new_error)?;
    resp.zones
        .into_iter()
        .find(|z| z.name == format!("{root_domain}."))
        .map(|z| z.id)
        .ok_or_else(|| new_error(format!("zone for {root_domain} not found")))
}

async fn add_huawei_dns_record(
    client: &reqwest::Client,
    params: &HuaweiAuthParams,
    zone_id: &str,
    full_record_name: &str,
    value: &str,
) -> Result<String> {
    let payload = json!({
        "name": full_record_name,
        "type": "TXT",
        "ttl": 300,
        "records": [format!("\"{value}\"")]
    });
    let body = huawei_cloud_api_request(
        client,
        params,
        reqwest::Method::POST,
        &format!("/v2/zones/{zone_id}/recordsets"),
        &format!("/v2/zones/{zone_id}/recordsets/"),
        "",
        &payload.to_string(),
    )
    .await?;
    let resp: Recordset = serde_json::from_str(&body).map_err(new_error)?;
    Ok(resp.id)
}

async fn delete_huawei_dns_record(
    client: &reqwest::Client,
    params: &HuaweiAuthParams,
    zone_id: &str,
    recordset_id: &str,
) -> Result<String> {
    let uri = format!("/v2/zones/{zone_id}/recordsets/{recordset_id}");
    huawei_cloud_api_request(
        client,
        params,
        reqwest::Method::DELETE,
        &uri,
        &uri,
        "",
        "",
    )
    .await
}

/// The registrable domain that names the zone: `example.co.uk` for
/// `_acme-challenge.sub.example.co.uk`, resolved against the public suffix
/// list. Taking the last two labels, as before, named `co.uk`.
fn extract_root_domain(full_domain: &str) -> Result<String> {
    let name = full_domain.trim_end_matches('.');
    psl::domain_str(name)
        .filter(|domain| domain.contains('.'))
        .map(str::to_string)
        .ok_or_else(|| new_error(format!("Invalid domain: {full_domain}")))
}

#[derive(Default)]
struct TxtRecordInfo {
    zone_id: String,
    record_id: String,
}
pub(crate) struct HuaweiDnsTask {
    /// One client for the task: the calls share its connection pool.
    client: reqwest::Client,
    params: HuaweiAuthParams,
    txt_record_info: Mutex<TxtRecordInfo>,
}
impl HuaweiDnsTask {
    pub fn new(url: &str) -> Result<Self> {
        let info = Url::parse(url).map_err(new_error)?;
        let endpoint = info.origin().ascii_serialization();
        let host = info
            .host()
            .map(|host| host.to_string())
            .ok_or(new_error("host is required"))?;
        let mut access_key_id = "".to_string();
        let mut access_key_secret = "".to_string();
        for (k, v) in info.query_pairs() {
            match k.as_ref() {
                "access_key_id" => {
                    access_key_id = v.to_string();
                },
                "access_key_secret" => {
                    access_key_secret = v.to_string();
                },
                _ => {},
            }
        }
        if access_key_id.is_empty() || access_key_secret.is_empty() {
            return Err(new_error(
                "access_key_id and access_key_secret are required",
            ));
        }
        Ok(Self {
            client: reqwest::Client::new(),
            params: HuaweiAuthParams {
                host,
                endpoint,
                access_key_id,
                access_key_secret,
            },
            txt_record_info: Mutex::new(TxtRecordInfo::default()),
        })
    }
}
#[async_trait]
impl AcmeDnsTask for HuaweiDnsTask {
    async fn add_txt_record(&self, domain: &str, value: &str) -> Result<()> {
        let root_domain = extract_root_domain(domain)?;
        let zone_id =
            get_huawei_zone_id(&self.client, &self.params, &root_domain)
                .await?;
        let full_record_name = format!("{domain}.");
        let record_id = add_huawei_dns_record(
            &self.client,
            &self.params,
            &zone_id,
            &full_record_name,
            value,
        )
        .await?;
        let mut info = self.txt_record_info.lock().await;
        info.zone_id = zone_id;
        info.record_id = record_id;
        Ok(())
    }
    async fn done(&self) -> Result<()> {
        let mut info = self.txt_record_info.lock().await;
        if info.record_id.is_empty() {
            return Ok(());
        }
        delete_huawei_dns_record(
            &self.client,
            &self.params,
            &info.zone_id,
            &info.record_id,
        )
        .await?;
        info.zone_id.clear();
        info.record_id.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::extract_root_domain;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_extract_root_domain() {
        assert_eq!(
            "example.com",
            extract_root_domain("_acme-challenge.sub.example.com").unwrap()
        );
        assert_eq!(
            "example.co.uk",
            extract_root_domain("_acme-challenge.example.co.uk.").unwrap()
        );
        assert_eq!("example.com", extract_root_domain("example.com").unwrap());
        assert_eq!(true, extract_root_domain("com").is_err());
        assert_eq!(true, extract_root_domain("localhost").is_err());
    }

    fn refused(url: &str) -> String {
        match super::HuaweiDnsTask::new(url) {
            Err(err) => err.to_string(),
            Ok(_) => panic!("{url} was accepted"),
        }
    }

    #[test]
    fn test_huawei_dns_url() {
        let bad = refused("not a url");
        assert_eq!(true, bad.contains("category: huawei"), "{bad}");
        for url in [
            "https://dns.myhuaweicloud.com",
            "https://dns.myhuaweicloud.com?access_key_id=id",
            "https://dns.myhuaweicloud.com?access_key_secret=secret",
        ] {
            let err = refused(url);
            assert_eq!(
                true,
                err.contains(
                    "access_key_id and access_key_secret are required"
                ),
                "{url}: {err}"
            );
        }
        let task = match super::HuaweiDnsTask::new(
            "https://dns.myhuaweicloud.com/?access_key_id=id&access_key_secret=secret",
        ) {
            Ok(task) => task,
            Err(err) => panic!("{err}"),
        };
        assert_eq!("dns.myhuaweicloud.com", task.params.host);
        assert_eq!("https://dns.myhuaweicloud.com", task.params.endpoint);
        assert_eq!("id", task.params.access_key_id);
        assert_eq!("secret", task.params.access_key_secret);
    }

    /// Cleanup with no record does not call the API. A name with no
    /// registrable domain is refused before that.
    #[tokio::test]
    async fn test_huawei_dns_stops_before_a_request() {
        use super::AcmeDnsTask;
        let task = match super::HuaweiDnsTask::new(
            "https://dns.myhuaweicloud.com?access_key_id=id&access_key_secret=secret",
        ) {
            Ok(task) => task,
            Err(err) => panic!("{err}"),
        };
        match task.done().await {
            Ok(()) => {},
            Err(err) => panic!("done with no record: {err}"),
        }
        let err = match task.add_txt_record("localhost", "v").await {
            Err(err) => err.to_string(),
            Ok(()) => panic!("localhost was accepted"),
        };
        assert_eq!(true, err.contains("Invalid domain"), "{err}");
        let err = refused("file:///tmp/path");
        assert_eq!(true, err.contains("host is required"), "{err}");
    }

    #[derive(Clone, Debug)]
    struct HuaweiRecordedRequest {
        method: String,
        path: String,
        query: String,
        headers: std::collections::HashMap<String, String>,
        body: String,
    }

    fn verify_huawei_signature(req: &HuaweiRecordedRequest, sign_uri: &str) {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        use std::collections::BTreeMap;

        let host = req.headers.get("host").unwrap();
        let x_sdk_date = req.headers.get("x-sdk-date").unwrap();
        let with_body = req.method == "POST" || req.method == "PUT";
        let mut to_sign = BTreeMap::new();
        to_sign.insert("host", host.as_str());
        to_sign.insert("x-sdk-date", x_sdk_date.as_str());
        if with_body {
            let ct = req.headers.get("content-type").unwrap();
            assert_eq!("application/json", ct);
            to_sign.insert("content-type", ct.as_str());
        } else {
            assert_eq!(false, req.headers.contains_key("content-type"));
        }
        let canonical_headers = to_sign
            .iter()
            .map(|(k, v)| format!("{k}:{}\n", v.trim()))
            .collect::<String>();
        let signed_headers =
            to_sign.keys().copied().collect::<Vec<&str>>().join(";");
        let hashed_payload = super::sha256_hex(req.body.as_bytes());
        let canonical_request = format!(
            "{}\n{sign_uri}\n{}\n{canonical_headers}\n{signed_headers}\n{hashed_payload}",
            req.method, req.query
        );
        let string_to_sign = format!(
            "SDK-HMAC-SHA256\n{x_sdk_date}\n{}",
            super::sha256_hex(canonical_request.as_bytes())
        );
        let mut mac = Hmac::<Sha256>::new_from_slice(b"hw-secret").unwrap();
        mac.update(string_to_sign.as_bytes());
        let expected_sig = hex::encode(mac.finalize().into_bytes());
        let expected_auth = format!(
            "SDK-HMAC-SHA256 Access=hw-key, SignedHeaders={signed_headers}, Signature={expected_sig}"
        );
        assert_eq!(expected_auth, req.headers["authorization"]);
    }

    async fn read_huawei_request(
        stream: &mut tokio::net::TcpStream,
    ) -> HuaweiRecordedRequest {
        use tokio::io::AsyncReadExt;

        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 2048];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let header_text =
            String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut lines = header_text.split("\r\n");
        let request_line = lines.next().unwrap_or_default();
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or_default().to_string();
        let target = parts.next().unwrap_or_default();
        let (path, query) = target
            .split_once('?')
            .map_or((target.to_string(), String::new()), |(p, q)| {
                (p.to_string(), q.to_string())
            });
        let mut headers = std::collections::HashMap::new();
        let mut content_length = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let lower = k.to_ascii_lowercase();
                if lower == "content-length" {
                    content_length = v.trim().parse().unwrap_or(0);
                }
                headers.insert(lower, v.trim().to_string());
            }
        }
        let body_start = header_end + 4;
        while buf.len() < body_start + content_length {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&tmp[..n]);
        }
        let body = String::from_utf8_lossy(
            &buf[body_start..body_start + content_length],
        )
        .to_string();
        HuaweiRecordedRequest {
            method,
            path,
            query,
            headers,
            body,
        }
    }

    async fn spawn_huawei_server<F>(
        handler: F,
    ) -> (
        String,
        std::sync::Arc<tokio::sync::Mutex<Vec<HuaweiRecordedRequest>>>,
    )
    where
        F: Fn(&HuaweiRecordedRequest) -> (&'static str, String)
            + Send
            + Sync
            + 'static,
    {
        use std::sync::Arc;
        use tokio::io::AsyncWriteExt;
        use tokio::sync::Mutex;

        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let recorded_bg = recorded.clone();
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let recorded_bg = recorded_bg.clone();
                let handler = handler.clone();
                tokio::spawn(async move {
                    let req = read_huawei_request(&mut stream).await;
                    let (status, body) = handler(&req);
                    recorded_bg.lock().await.push(req);
                    let reply = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                });
            }
        });
        (base_url, recorded)
    }

    fn new_huawei_task(base_url: &str) -> super::HuaweiDnsTask {
        let mut task = super::HuaweiDnsTask::new(&format!(
            "{base_url}?access_key_id=hw-key&access_key_secret=hw-secret"
        ))
        .unwrap();
        task.client = reqwest::Client::builder().no_proxy().build().unwrap();
        task
    }

    #[tokio::test]
    async fn test_huawei_dns_signed_lifecycle() {
        use super::AcmeDnsTask;

        let (base_url, requests) = spawn_huawei_server(|req| {
            match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/v2/zones") => (
                    "200 OK",
                    r#"{"zones":[{"id":"ignored","name":"example.co.uk"},{"id":"hw-z1","name":"example.co.uk."}]}"#.to_string(),
                ),
                ("POST", "/v2/zones/hw-z1/recordsets") => (
                    "200 OK",
                    r#"{"id":"hw-rs1"}"#.to_string(),
                ),
                ("DELETE", "/v2/zones/hw-z1/recordsets/hw-rs1") => (
                    "202 Accepted",
                    "{}".to_string(),
                ),
                _ => ("404 Not Found", "{}".to_string()),
            }
        })
        .await;

        let task = new_huawei_task(&base_url);
        task.add_txt_record("_acme-challenge.sub.example.co.uk", "tok-abc")
            .await
            .unwrap();
        task.done().await.unwrap();
        // Repeat done() is a no-op once cleared.
        task.done().await.unwrap();

        let captured = requests.lock().await;
        assert_eq!(3, captured.len());
        verify_huawei_signature(&captured[0], "/v2/zones/");
        assert_eq!("name=example.co.uk", captured[0].query);
        verify_huawei_signature(&captured[1], "/v2/zones/hw-z1/recordsets/");
        let posted: serde_json::Value =
            serde_json::from_str(&captured[1].body).unwrap();
        assert_eq!(
            serde_json::json!({
                "name": "_acme-challenge.sub.example.co.uk.",
                "type": "TXT",
                "ttl": 300,
                "records": ["\"tok-abc\""]
            }),
            posted
        );
        verify_huawei_signature(
            &captured[2],
            "/v2/zones/hw-z1/recordsets/hw-rs1",
        );
    }

    #[tokio::test]
    async fn test_huawei_dns_error_and_retry_branches() {
        use super::AcmeDnsTask;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // HTTP 500
        let (base_url, _) = spawn_huawei_server(|_| {
            ("500 Internal Server Error", "err".to_string())
        })
        .await;
        let err = new_huawei_task(&base_url)
            .add_txt_record("_acme-challenge.example.com", "v")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("API Error: 500"), "{err}");

        // Bad JSON from zone lookup
        let (base_url, _) =
            spawn_huawei_server(|_| ("200 OK", "bad-json".to_string())).await;
        assert_eq!(
            true,
            new_huawei_task(&base_url)
                .add_txt_record("_acme-challenge.example.com", "v")
                .await
                .is_err()
        );

        // Missing zone with trailing dot
        let (base_url, _) = spawn_huawei_server(|_| {
            (
                "200 OK",
                r#"{"zones":[{"id":"z0","name":"other.com."}]}"#.to_string(),
            )
        })
        .await;
        let err = new_huawei_task(&base_url)
            .add_txt_record("_acme-challenge.example.com", "v")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("zone for example.com not found"), "{err}");

        // Bad JSON on recordset POST
        let (base_url, _) = spawn_huawei_server(|req| {
            if req.method == "GET" {
                (
                    "200 OK",
                    r#"{"zones":[{"id":"z1","name":"example.com."}]}"#
                        .to_string(),
                )
            } else {
                ("200 OK", "not-json".to_string())
            }
        })
        .await;
        assert_eq!(
            true,
            new_huawei_task(&base_url)
                .add_txt_record("_acme-challenge.example.com", "v")
                .await
                .is_err()
        );

        // DELETE error preserves record id so retry succeeds
        let delete_calls = std::sync::Arc::new(AtomicUsize::new(0));
        let delete_calls_srv = delete_calls.clone();
        let (base_url, _) =
            spawn_huawei_server(move |req| match req.method.as_str() {
                "GET" => (
                    "200 OK",
                    r#"{"zones":[{"id":"z1","name":"example.com."}]}"#
                        .to_string(),
                ),
                "POST" => ("200 OK", r#"{"id":"rs-9"}"#.to_string()),
                "DELETE" => {
                    if delete_calls_srv.fetch_add(1, Ordering::SeqCst) == 0 {
                        ("502 Bad Gateway", "retry".to_string())
                    } else {
                        ("200 OK", "{}".to_string())
                    }
                },
                _ => ("404 Not Found", "{}".to_string()),
            })
            .await;
        let task = new_huawei_task(&base_url);
        task.add_txt_record("_acme-challenge.example.com", "v")
            .await
            .unwrap();
        let err = task.done().await.unwrap_err().to_string();
        assert!(err.contains("API Error: 502"), "{err}");
        task.done().await.unwrap();
        task.done().await.unwrap();
        assert_eq!(2, delete_calls.load(Ordering::SeqCst));
    }
}
