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

use super::{AcmeDnsTask, Error, split_record_name};
use async_trait::async_trait;
use hmac::{Hmac, KeyInit, Mac};
use reqwest::header::{CONTENT_TYPE, HOST};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use url::Url;

type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Deserialize, Debug)]
struct TencentError {
    #[serde(rename = "Code")]
    code: String,
    #[serde(rename = "Message")]
    message: String,
}

#[derive(Deserialize, Debug)]
struct TencentResponse<T> {
    #[serde(rename = "Response")]
    response: TencentResponseInner<T>,
}

#[derive(Deserialize, Debug)]
struct TencentResponseInner<T> {
    #[serde(rename = "Error")]
    error: Option<TencentError>,
    #[serde(flatten)]
    data: Option<T>,
}
#[derive(Deserialize, Debug)]
struct CreateRecordResponse {
    #[serde(rename = "RecordId")]
    record_id: u64,
}

const SERVICE: &str = "dnspod";
const API_VERSION: &str = "2021-03-23";

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|e| new_error(format!("invalid HMAC key: {e}")))?;
    mac.update(msg);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn new_error(err: impl ToString) -> Error {
    Error::Fail {
        category: "tencent".to_string(),
        message: err.to_string(),
    }
}

async fn tencent_cloud_api_request(
    client: &reqwest::Client,
    host: &str,
    endpoint: &str,
    secret_id: &str,
    secret_key: &str,
    action: &str,
    payload_str: &str,
) -> Result<String> {
    // One clock reading for both: taken separately, a request straddling
    // midnight signed with one day and stamped with the next.
    let now = time::OffsetDateTime::now_utc();
    let timestamp = now.unix_timestamp();
    let date = format!(
        "{:04}-{:02}-{:02}",
        now.year(),
        u8::from(now.month()),
        now.day()
    );

    // canonical request
    let http_request_method = "POST";
    let canonical_uri = "/";
    let canonical_query_string = "";
    let hashed_request_payload = sha256_hex(payload_str.as_bytes());

    let canonical_headers =
        format!("content-type:application/json; charset=utf-8\nhost:{host}\n",);
    let signed_headers = "content-type;host";

    let canonical_request = format!(
        "{http_request_method}\n{canonical_uri}\n{canonical_query_string}\n{canonical_headers}\n{signed_headers}\n{hashed_request_payload}",
    );

    let algorithm = "TC3-HMAC-SHA256";
    let credential_scope = format!("{date}/{SERVICE}/tc3_request");
    let hashed_canonical_request = sha256_hex(canonical_request.as_bytes());

    let string_to_sign = format!(
        "{algorithm}\n{timestamp}\n{credential_scope}\n{hashed_canonical_request}",
    );

    let secret_date =
        hmac_sha256(format!("TC3{secret_key}").as_bytes(), date.as_bytes())?;
    let secret_service = hmac_sha256(&secret_date, SERVICE.as_bytes())?;
    let secret_signing =
        hmac_sha256(&secret_service, "tc3_request".as_bytes())?;
    let signature =
        hex::encode(hmac_sha256(&secret_signing, string_to_sign.as_bytes())?);

    // authorization header
    let authorization = format!(
        "{algorithm} Credential={secret_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
    );

    let response = client
        .post(endpoint)
        .header(HOST, host)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .header("X-TC-Action", action)
        .header("X-TC-Version", API_VERSION)
        .header("X-TC-Timestamp", timestamp.to_string())
        .header("Authorization", authorization)
        .body(payload_str.to_string())
        .send()
        .await
        .map_err(new_error)?;

    let status = response.status();
    if status.is_success() {
        let body = response.text().await.map_err(new_error)?;
        // check error
        let parsed_resp: TencentResponse<serde_json::Value> =
            serde_json::from_str(&body).map_err(new_error)?;
        if let Some(error) = parsed_resp.response.error {
            return Err(new_error(format!(
                "Tencent API Error: {} - {}",
                error.code, error.message
            )));
        }
        Ok(body)
    } else {
        let body = response.text().await.map_err(new_error)?;
        Err(new_error(format!("HTTP Error: {status} - {body}")))
    }
}

async fn add_tencent_dns_record(
    client: &reqwest::Client,
    host: &str,
    endpoint: &str,
    access_key_id: &str,
    access_key_secret: &str,
    domain: &str,
    value: &str,
) -> Result<u64> {
    let (rr, domain_name) = split_record_name(domain)?;

    let payload = serde_json::json!({
        "Domain": domain_name,
        "SubDomain": rr,
        "RecordType": "TXT",
        "RecordLine": "默认",
        "Value": value,
        "TTL": 600
    });
    let body = tencent_cloud_api_request(
        client,
        host,
        endpoint,
        access_key_id,
        access_key_secret,
        "CreateRecord",
        &payload.to_string(),
    )
    .await
    .map_err(new_error)?;
    let resp: TencentResponse<CreateRecordResponse> =
        serde_json::from_str(&body).map_err(new_error)?;
    if let Some(data) = resp.response.data {
        return Ok(data.record_id);
    }
    Err(new_error("add dns fail, response is invalid"))
}

async fn delete_tencent_dns_record(
    client: &reqwest::Client,
    host: &str,
    endpoint: &str,
    access_key_id: &str,
    access_key_secret: &str,
    domain: &str,
    record_id: u64,
) -> Result<()> {
    let (_, domain_name) = split_record_name(domain)?;
    let payload = serde_json::json!({
        "Domain": domain_name,
        "RecordId": record_id
    });
    tencent_cloud_api_request(
        client,
        host,
        endpoint,
        access_key_id,
        access_key_secret,
        "DeleteRecord",
        &payload.to_string(),
    )
    .await?;
    Ok(())
}

pub(crate) struct TencentDnsTask {
    /// One client for the task: the calls share its connection pool.
    client: reqwest::Client,
    host: String,
    endpoint: String,
    access_key_id: String,
    access_key_secret: String,
    domain: Mutex<String>,
    record: Mutex<u64>,
}

impl TencentDnsTask {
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
            host,
            endpoint,
            access_key_id,
            access_key_secret,
            domain: Mutex::new(String::new()),
            record: Mutex::new(0),
        })
    }
}

#[async_trait]
impl AcmeDnsTask for TencentDnsTask {
    async fn add_txt_record(&self, domain: &str, value: &str) -> Result<()> {
        let record_id = add_tencent_dns_record(
            &self.client,
            &self.host,
            &self.endpoint,
            &self.access_key_id,
            &self.access_key_secret,
            domain,
            value,
        )
        .await?;
        let mut acme_domain = self.domain.lock().await;
        *acme_domain = domain.to_string();
        let mut record = self.record.lock().await;
        *record = record_id;
        Ok(())
    }
    async fn done(&self) -> Result<()> {
        let mut domain = self.domain.lock().await;
        let mut record = self.record.lock().await;
        if *record == 0 {
            return Ok(());
        }
        delete_tencent_dns_record(
            &self.client,
            &self.host,
            &self.endpoint,
            &self.access_key_id,
            &self.access_key_secret,
            &domain,
            *record,
        )
        .await?;
        *domain = String::new();
        *record = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{AcmeDnsTask, TencentDnsTask, hmac_sha256, sha256_hex};
    use pretty_assertions::assert_eq;

    fn refused(url: &str) -> String {
        match TencentDnsTask::new(url) {
            Err(err) => err.to_string(),
            Ok(_) => panic!("{url} was accepted"),
        }
    }

    #[test]
    fn test_tencent_dns_url() {
        let bad = refused("not a url");
        assert_eq!(true, bad.contains("category: tencent"), "{bad}");
        for url in [
            "https://dnspod.tencentcloudapi.com",
            "https://dnspod.tencentcloudapi.com?access_key_id=id",
            "https://dnspod.tencentcloudapi.com?access_key_secret=secret",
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
        let task = match TencentDnsTask::new(
            "https://dnspod.tencentcloudapi.com/?access_key_id=id&access_key_secret=secret",
        ) {
            Ok(task) => task,
            Err(err) => panic!("{err}"),
        };
        assert_eq!("dnspod.tencentcloudapi.com", task.host);
        assert_eq!("https://dnspod.tencentcloudapi.com", task.endpoint);
        assert_eq!("id", task.access_key_id);
        assert_eq!("secret", task.access_key_secret);
    }

    /// The two helpers the TC3 signature is built from.
    #[test]
    fn test_tencent_dns_signing() {
        assert_eq!(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            sha256_hex(b"")
        );
        assert_eq!(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            sha256_hex(b"abc")
        );
        // RFC 4231, test case 1.
        let key = [0x0bu8; 20];
        assert_eq!(
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            hex::encode(hmac_sha256(&key, b"Hi There").unwrap())
        );
    }

    /// A record id of 0 means nothing was added, so cleanup does not call
    /// the API. A name that is not a record fails before that too.
    #[tokio::test]
    async fn test_tencent_dns_stops_before_a_request() {
        let task = match TencentDnsTask::new(
            "https://dnspod.tencentcloudapi.com?access_key_id=id&access_key_secret=secret",
        ) {
            Ok(task) => task,
            Err(err) => panic!("{err}"),
        };
        match task.done().await {
            Ok(()) => {},
            Err(err) => panic!("done with no record: {err}"),
        }
        let err = match task.add_txt_record("example.com", "v").await {
            Err(err) => err.to_string(),
            Ok(()) => panic!("a name that is only a zone was accepted"),
        };
        assert_eq!(true, err.contains("invalid record name"), "{err}");
        let err = refused("file:///tmp/path");
        assert_eq!(true, err.contains("host is required"), "{err}");
    }

    #[derive(Clone, Debug)]
    struct TencentRecordedRequest {
        method: String,
        path: String,
        headers: std::collections::HashMap<String, String>,
        body: String,
    }

    fn verify_tencent_signature(
        req: &TencentRecordedRequest,
        expected_action: &str,
    ) {
        assert_eq!("POST", req.method);
        assert_eq!("/", req.path);
        assert_eq!(expected_action, req.headers["x-tc-action"]);
        assert_eq!(super::API_VERSION, req.headers["x-tc-version"]);
        assert_eq!(
            "application/json; charset=utf-8",
            req.headers["content-type"]
        );

        let ts: i64 = req.headers["x-tc-timestamp"].parse().unwrap();
        let dt = time::OffsetDateTime::from_unix_timestamp(ts).unwrap();
        let date = format!(
            "{:04}-{:02}-{:02}",
            dt.year(),
            u8::from(dt.month()),
            dt.day()
        );
        let host = &req.headers["host"];
        let canonical_headers = format!(
            "content-type:application/json; charset=utf-8\nhost:{host}\n"
        );
        let signed_headers = "content-type;host";
        let canonical_request = format!(
            "POST\n/\n\n{canonical_headers}\n{signed_headers}\n{}",
            sha256_hex(req.body.as_bytes())
        );
        let credential_scope = format!("{date}/dnspod/tc3_request");
        let string_to_sign = format!(
            "TC3-HMAC-SHA256\n{ts}\n{credential_scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );
        let secret_date =
            hmac_sha256(b"TC3tc-secret", date.as_bytes()).unwrap();
        let secret_service = hmac_sha256(&secret_date, b"dnspod").unwrap();
        let secret_signing =
            hmac_sha256(&secret_service, b"tc3_request").unwrap();
        let sig = hex::encode(
            hmac_sha256(&secret_signing, string_to_sign.as_bytes()).unwrap(),
        );
        let expected_auth = format!(
            "TC3-HMAC-SHA256 Credential=tc-id/{credential_scope}, SignedHeaders={signed_headers}, Signature={sig}"
        );
        assert_eq!(expected_auth, req.headers["authorization"]);
    }

    async fn read_tencent_request(
        stream: &mut tokio::net::TcpStream,
    ) -> TencentRecordedRequest {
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
        let path = parts.next().unwrap_or_default().to_string();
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
        TencentRecordedRequest {
            method,
            path,
            headers,
            body,
        }
    }

    async fn spawn_tencent_server<F>(
        handler: F,
    ) -> (
        String,
        std::sync::Arc<tokio::sync::Mutex<Vec<TencentRecordedRequest>>>,
    )
    where
        F: Fn(&TencentRecordedRequest) -> (&'static str, String)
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
                    let req = read_tencent_request(&mut stream).await;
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

    fn new_tencent_task(base_url: &str) -> TencentDnsTask {
        let mut task = TencentDnsTask::new(&format!(
            "{base_url}?access_key_id=tc-id&access_key_secret=tc-secret"
        ))
        .unwrap();
        task.client = reqwest::Client::builder().no_proxy().build().unwrap();
        task
    }

    #[tokio::test]
    async fn test_tencent_dns_signed_lifecycle() {
        let (base_url, requests) = spawn_tencent_server(|req| {
            match req.headers.get("x-tc-action").map(String::as_str) {
                Some("CreateRecord") => (
                    "200 OK",
                    r#"{"Response":{"RecordId":4242,"RequestId":"r1"}}"#
                        .to_string(),
                ),
                Some("DeleteRecord") => {
                    ("200 OK", r#"{"Response":{"RequestId":"r2"}}"#.to_string())
                },
                _ => ("400 Bad Request", "{}".to_string()),
            }
        })
        .await;

        let task = new_tencent_task(&base_url);
        task.add_txt_record("_acme-challenge.sub.example.com", "val-tc")
            .await
            .unwrap();
        task.done().await.unwrap();
        task.done().await.unwrap();

        let captured = requests.lock().await;
        assert_eq!(2, captured.len());
        verify_tencent_signature(&captured[0], "CreateRecord");
        let create_body: serde_json::Value =
            serde_json::from_str(&captured[0].body).unwrap();
        assert_eq!("example.com", create_body["Domain"]);
        assert_eq!("_acme-challenge.sub", create_body["SubDomain"]);
        assert_eq!("TXT", create_body["RecordType"]);
        assert_eq!("val-tc", create_body["Value"]);

        verify_tencent_signature(&captured[1], "DeleteRecord");
        let delete_body: serde_json::Value =
            serde_json::from_str(&captured[1].body).unwrap();
        assert_eq!("example.com", delete_body["Domain"]);
        assert_eq!(4242, delete_body["RecordId"]);
    }

    #[tokio::test]
    async fn test_tencent_dns_error_and_retry_branches() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // HTTP 500
        let (base_url, _) = spawn_tencent_server(|_| {
            ("500 Internal Server Error", "down".to_string())
        })
        .await;
        let err = new_tencent_task(&base_url)
            .add_txt_record("_acme-challenge.example.com", "v")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("HTTP Error: 500"), "{err}");

        // Response.Error
        let (base_url, _) = spawn_tencent_server(|_| {
            (
                "200 OK",
                r#"{"Response":{"Error":{"Code":"AuthFailure","Message":"bad key"}}}"#
                    .to_string(),
            )
        })
        .await;
        let err = new_tencent_task(&base_url)
            .add_txt_record("_acme-challenge.example.com", "v")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("Tencent API Error: AuthFailure - bad key"),
            "{err}"
        );

        // Missing RecordId
        let (base_url, _) = spawn_tencent_server(|_| {
            ("200 OK", r#"{"Response":{}}"#.to_string())
        })
        .await;
        let err = new_tencent_task(&base_url)
            .add_txt_record("_acme-challenge.example.com", "v")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("add dns fail, response is invalid"), "{err}");

        // Malformed JSON
        let (base_url, _) =
            spawn_tencent_server(|_| ("200 OK", "not-json".to_string())).await;
        assert_eq!(
            true,
            new_tencent_task(&base_url)
                .add_txt_record("_acme-challenge.example.com", "v")
                .await
                .is_err()
        );

        // Delete failure retains domain & record id for retry
        let delete_calls = std::sync::Arc::new(AtomicUsize::new(0));
        let delete_calls_srv = delete_calls.clone();
        let (base_url, _) = spawn_tencent_server(move |req| {
            match req.headers.get("x-tc-action").map(String::as_str) {
                Some("CreateRecord") => (
                    "200 OK",
                    r#"{"Response":{"RecordId":77}}"#.to_string(),
                ),
                Some("DeleteRecord") => {
                    if delete_calls_srv.fetch_add(1, Ordering::SeqCst) == 0 {
                        (
                            "200 OK",
                            r#"{"Response":{"Error":{"Code":"InternalError","Message":"retry"}}}"#
                                .to_string(),
                        )
                    } else {
                        ("200 OK", r#"{"Response":{}}"#.to_string())
                    }
                },
                _ => ("400 Bad Request", "{}".to_string()),
            }
        })
        .await;
        let task = new_tencent_task(&base_url);
        task.add_txt_record("_acme-challenge.example.com", "v")
            .await
            .unwrap();
        let err = task.done().await.unwrap_err().to_string();
        assert!(err.contains("InternalError"), "{err}");
        task.done().await.unwrap();
        task.done().await.unwrap();
        assert_eq!(2, delete_calls.load(Ordering::SeqCst));
    }
}
