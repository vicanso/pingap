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
use serde::Deserialize;
use tokio::sync::Mutex;
use url::Url;

type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Deserialize, Debug)]
struct ApiResponse<T> {
    success: bool,
    result: T,
    errors: Vec<serde_json::Value>,
}
#[derive(Deserialize, Debug)]
struct Zone {
    id: String,
    name: String,
}
#[derive(Deserialize, Debug)]
struct DnsRecord {
    id: String,
}

fn new_error(err: impl ToString) -> Error {
    Error::Fail {
        category: "cf".to_string(),
        message: err.to_string(),
    }
}

/// Get the zone id of the domain
async fn get_zone_id(
    client: &reqwest::Client,
    endpoint: &str,
    api_token: &str,
    domain_name: &str,
) -> Result<String> {
    // The registrable domain ("example.co.uk" for "sub.example.co.uk") names
    // the Cloudflare zone. `psl` resolves it against the compiled-in public
    // suffix list; a name with no registrable part falls back to the input
    // unchanged, matching the previous behaviour.
    let domain = psl::domain_str(domain_name)
        .unwrap_or(domain_name)
        .to_string();
    let url = format!("{endpoint}/client/v4/zones");

    let response = client
        .get(url)
        .query(&[("name", &domain)])
        .bearer_auth(api_token)
        .send()
        .await
        .map_err(new_error)?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.map_err(new_error)?;
        return Err(new_error(format!("API Error: {status} - {body}")));
    }

    let api_response: ApiResponse<Vec<Zone>> =
        response.json().await.map_err(new_error)?;

    if !api_response.success {
        return Err(new_error(format!(
            "API returned failure: {:?}",
            api_response.errors
        )));
    }

    // get the zone id of the domain
    api_response
        .result
        .into_iter()
        .find(|zone| zone.name == domain)
        .map(|zone| zone.id)
        .ok_or(new_error(format!(
            "not found zone id for domain '{domain_name}'"
        )))
}

async fn add_cf_dns_record(
    client: &reqwest::Client,
    endpoint: &str,
    api_token: &str,
    zone_id: &str,
    record_name: &str,
    content: &str,
) -> Result<String> {
    let url = format!("{endpoint}/client/v4/zones/{zone_id}/dns_records");

    // create a txt record
    let body = serde_json::json!({
        "type": "TXT",
        "name": record_name,
        "content": content,
        "ttl": 120
    });

    let response = client
        .post(url)
        .bearer_auth(api_token)
        .json(&body)
        .send()
        .await
        .map_err(new_error)?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.map_err(new_error)?;
        return Err(new_error(format!("API Error: {status} - {body}")));
    }

    let api_response: ApiResponse<DnsRecord> =
        response.json().await.map_err(new_error)?;

    if !api_response.success {
        return Err(new_error(format!(
            "API returned failure: {:?}",
            api_response.errors
        )));
    }

    Ok(api_response.result.id)
}

async fn delete_cf_dns_record(
    client: &reqwest::Client,
    endpoint: &str,
    api_token: &str,
    zone_id: &str,
    record_id: &str,
) -> Result<()> {
    let url =
        format!("{endpoint}/client/v4/zones/{zone_id}/dns_records/{record_id}");

    let response = client
        .delete(url)
        .bearer_auth(api_token)
        .send()
        .await
        .map_err(new_error)?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.map_err(new_error)?;
        return Err(new_error(format!("API Error: {status} - {body}")));
    }

    let api_response: ApiResponse<serde_json::Value> =
        response.json().await.map_err(new_error)?;

    if !api_response.success {
        return Err(new_error(format!(
            "API returned failure: {:?}",
            api_response.errors
        )));
    }

    Ok(())
}

pub(crate) struct CfDnsTask {
    /// One client for the task: the calls share its connection pool.
    client: reqwest::Client,
    endpoint: String,
    api_token: String,
    zone: Mutex<String>,
    record: Mutex<String>,
}

impl CfDnsTask {
    pub fn new(url: &str) -> Result<Self> {
        let info = Url::parse(url).map_err(new_error)?;
        let endpoint = info.origin().ascii_serialization();
        let mut token = "".to_string();
        for (k, v) in info.query_pairs() {
            if k == "token" {
                token = v.to_string();
            }
        }
        if token.is_empty() {
            return Err(new_error("token is required"));
        }
        Ok(Self {
            client: reqwest::Client::new(),
            endpoint,
            api_token: token,
            zone: Mutex::new(String::new()),
            record: Mutex::new(String::new()),
        })
    }
}

#[async_trait]
impl AcmeDnsTask for CfDnsTask {
    async fn add_txt_record(&self, domain: &str, value: &str) -> Result<()> {
        let (_, domain_name) = domain
            .split_once(".")
            .ok_or(new_error(format!("invalid domain '{domain}'")))?;
        let zone_id = get_zone_id(
            &self.client,
            &self.endpoint,
            &self.api_token,
            domain_name,
        )
        .await?;
        let mut zone = self.zone.lock().await;
        *zone = zone_id.clone();
        let record_id = add_cf_dns_record(
            &self.client,
            &self.endpoint,
            &self.api_token,
            &zone_id,
            domain,
            value,
        )
        .await?;
        let mut record = self.record.lock().await;
        *record = record_id;
        Ok(())
    }
    async fn done(&self) -> Result<()> {
        let mut zone = self.zone.lock().await;
        let mut record = self.record.lock().await;
        if record.is_empty() {
            return Ok(());
        }
        delete_cf_dns_record(
            &self.client,
            &self.endpoint,
            &self.api_token,
            &zone,
            &record,
        )
        .await?;
        *zone = String::new();
        *record = String::new();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{AcmeDnsTask, CfDnsTask};
    use pretty_assertions::assert_eq;

    fn refused(url: &str) -> String {
        match CfDnsTask::new(url) {
            Err(err) => err.to_string(),
            Ok(_) => panic!("{url} was accepted"),
        }
    }

    #[test]
    fn test_cf_dns_url() {
        let bad = refused("not a url");
        assert_eq!(true, bad.contains("category: cf"), "{bad}");
        let missing = refused("https://api.cloudflare.com/client/v4");
        assert_eq!(true, missing.contains("token is required"), "{missing}");
        let empty = refused("https://api.cloudflare.com/client/v4?token=");
        assert_eq!(true, empty.contains("token is required"), "{empty}");

        let task = match CfDnsTask::new(
            "https://api.cloudflare.com/client/v4/zones?token=abc%2B&x=1",
        ) {
            Ok(task) => task,
            Err(err) => panic!("{err}"),
        };
        assert_eq!("https://api.cloudflare.com", task.endpoint);
        assert_eq!("abc+", task.api_token);
    }

    /// Nothing is asked of Cloudflare until a record has been added.
    /// A name with no dot is refused before any request.
    #[tokio::test]
    async fn test_cf_dns_stops_before_a_request() {
        let task = match CfDnsTask::new("https://api.cloudflare.com?token=abc")
        {
            Ok(task) => task,
            Err(err) => panic!("{err}"),
        };
        match task.done().await {
            Ok(()) => {},
            Err(err) => panic!("done with no record: {err}"),
        }
        let err = match task.add_txt_record("nodot", "v").await {
            Err(err) => err.to_string(),
            Ok(()) => panic!("a name with no dot was accepted"),
        };
        assert_eq!(true, err.contains("invalid domain"), "{err}");
    }

    #[derive(Clone, Debug)]
    struct RecordedRequest {
        method: String,
        target: String,
        auth: String,
        body: String,
    }

    async fn read_http_request(
        stream: &mut tokio::net::TcpStream,
    ) -> RecordedRequest {
        use tokio::io::AsyncReadExt;

        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 2048];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF reading request headers");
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
        let target = parts.next().unwrap_or_default().to_string();
        let mut auth = String::new();
        let mut content_length = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("authorization") {
                    auth = v.trim().to_string();
                } else if k.eq_ignore_ascii_case("content-length") {
                    content_length = v.trim().parse().unwrap_or(0);
                }
            }
        }
        let body_start = header_end + 4;
        while buf.len() < body_start + content_length {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF reading request body");
            buf.extend_from_slice(&tmp[..n]);
        }
        let body = String::from_utf8_lossy(
            &buf[body_start..body_start + content_length],
        )
        .to_string();
        RecordedRequest {
            method,
            target,
            auth,
            body,
        }
    }

    async fn spawn_cf_server<F>(
        handler: F,
    ) -> (
        String,
        std::sync::Arc<tokio::sync::Mutex<Vec<RecordedRequest>>>,
    )
    where
        F: Fn(&RecordedRequest) -> (&'static str, String)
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
                    let req = read_http_request(&mut stream).await;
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

    fn new_mock_task(base_url: &str) -> CfDnsTask {
        let mut task =
            CfDnsTask::new(&format!("{base_url}?token=secret-tok")).unwrap();
        task.client = reqwest::Client::builder().no_proxy().build().unwrap();
        task
    }

    #[tokio::test]
    async fn test_cf_dns_add_and_done_lifecycle() {
        let (base_url, requests) = spawn_cf_server(|req| {
            match (req.method.as_str(), req.target.as_str()) {
                ("GET", "/client/v4/zones?name=example.co.uk") => (
                    "200 OK",
                    r#"{"success":true,"result":[{"id":"other","name":"nope.com"},{"id":"zone-1","name":"example.co.uk"}],"errors":[]}"#.to_string(),
                ),
                ("POST", "/client/v4/zones/zone-1/dns_records") => (
                    "200 OK",
                    r#"{"success":true,"result":{"id":"rec-1"},"errors":[]}"#
                        .to_string(),
                ),
                ("DELETE", "/client/v4/zones/zone-1/dns_records/rec-1") => (
                    "200 OK",
                    r#"{"success":true,"result":{"id":"rec-1"},"errors":[]}"#
                        .to_string(),
                ),
                _ => ("404 Not Found", "{}".to_string()),
            }
        })
        .await;

        let task = new_mock_task(&base_url);
        task.add_txt_record("_acme-challenge.sub.example.co.uk", "val-123")
            .await
            .unwrap();
        task.done().await.unwrap();
        // Second call has no record id left and makes no HTTP request.
        task.done().await.unwrap();

        let captured = requests.lock().await;
        assert_eq!(3, captured.len());
        for req in captured.iter() {
            assert_eq!("Bearer secret-tok", req.auth);
        }
        assert_eq!("GET", captured[0].method);
        assert_eq!("/client/v4/zones?name=example.co.uk", captured[0].target);
        assert_eq!("POST", captured[1].method);
        let posted: serde_json::Value =
            serde_json::from_str(&captured[1].body).unwrap();
        assert_eq!(
            serde_json::json!({
                "type": "TXT",
                "name": "_acme-challenge.sub.example.co.uk",
                "content": "val-123",
                "ttl": 120
            }),
            posted
        );
        assert_eq!("DELETE", captured[2].method);
    }

    #[tokio::test]
    async fn test_cf_dns_zone_and_add_error_branches() {
        // Non-2xx status on zone lookup
        let (base_url, _) = spawn_cf_server(|_| {
            ("500 Internal Server Error", "boom".to_string())
        })
        .await;
        let err = new_mock_task(&base_url)
            .add_txt_record("_acme-challenge.example.com", "v")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("API Error: 500"), "{err}");

        // success: false on zone lookup
        let (base_url, _) = spawn_cf_server(|_| {
            (
                "200 OK",
                r#"{"success":false,"result":[],"errors":[{"code":99}]}"#
                    .to_string(),
            )
        })
        .await;
        let err = new_mock_task(&base_url)
            .add_txt_record("_acme-challenge.example.com", "v")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("API returned failure"), "{err}");

        // Malformed JSON
        let (base_url, _) =
            spawn_cf_server(|_| ("200 OK", "not-json".to_string())).await;
        assert_eq!(
            true,
            new_mock_task(&base_url)
                .add_txt_record("_acme-challenge.example.com", "v")
                .await
                .is_err()
        );

        // Missing matching zone in result list
        let (base_url, _) = spawn_cf_server(|_| {
            (
                "200 OK",
                r#"{"success":true,"result":[{"id":"z2","name":"other.com"}],"errors":[]}"#.to_string(),
            )
        })
        .await;
        let err = new_mock_task(&base_url)
            .add_txt_record("_acme-challenge.example.com", "v")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("not found zone id for domain 'example.com'"),
            "{err}"
        );

        // POST error (403 Forbidden) and POST success: false
        let (base_url, _) = spawn_cf_server(|req| {
            if req.method == "GET" {
                (
                    "200 OK",
                    r#"{"success":true,"result":[{"id":"z1","name":"example.com"}],"errors":[]}"#.to_string(),
                )
            } else {
                ("403 Forbidden", "denied".to_string())
            }
        })
        .await;
        let err = new_mock_task(&base_url)
            .add_txt_record("_acme-challenge.example.com", "v")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("API Error: 403"), "{err}");

        let (base_url, _) = spawn_cf_server(|req| {
            if req.method == "GET" {
                (
                    "200 OK",
                    r#"{"success":true,"result":[{"id":"z1","name":"example.com"}],"errors":[]}"#.to_string(),
                )
            } else {
                (
                    "200 OK",
                    r#"{"success":false,"result":{"id":""},"errors":["bad"]}"#
                        .to_string(),
                )
            }
        })
        .await;
        let err = new_mock_task(&base_url)
            .add_txt_record("_acme-challenge.example.com", "v")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("API returned failure"), "{err}");
    }

    #[tokio::test]
    async fn test_cf_dns_delete_error_preserves_record_until_retry() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let delete_attempts = std::sync::Arc::new(AtomicUsize::new(0));
        let delete_attempts_srv = delete_attempts.clone();
        let (base_url, requests) = spawn_cf_server(move |req| {
            match req.method.as_str() {
                "GET" => (
                    "200 OK",
                    r#"{"success":true,"result":[{"id":"z1","name":"example.com"}],"errors":[]}"#.to_string(),
                ),
                "POST" => (
                    "200 OK",
                    r#"{"success":true,"result":{"id":"rec-9"},"errors":[]}"#
                        .to_string(),
                ),
                "DELETE" => {
                    let n = delete_attempts_srv.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        ("500 Internal Server Error", "delete failed".to_string())
                    } else if n == 1 {
                        (
                            "200 OK",
                            r#"{"success":false,"result":{},"errors":["busy"]}"#
                                .to_string(),
                        )
                    } else {
                        ("200 OK", r#"{"success":true,"result":{},"errors":[]}"#.to_string())
                    }
                },
                _ => ("404 Not Found", "{}".to_string()),
            }
        })
        .await;

        let task = new_mock_task(&base_url);
        task.add_txt_record("_acme-challenge.example.com", "v")
            .await
            .unwrap();

        let err1 = task.done().await.unwrap_err().to_string();
        assert!(err1.contains("API Error: 500"), "{err1}");

        // Record id is still stored, so the second done() retries DELETE.
        let err2 = task.done().await.unwrap_err().to_string();
        assert!(err2.contains("API returned failure"), "{err2}");

        // Third attempt succeeds and clears state; fourth is a no-op.
        task.done().await.unwrap();
        task.done().await.unwrap();
        assert_eq!(3, delete_attempts.load(Ordering::SeqCst));
        assert_eq!(5, requests.lock().await.len());
    }

    #[tokio::test]
    async fn test_cf_dns_malformed_json_on_add_and_done() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Malformed JSON on POST add_cf_dns_record.
        let (base_url, _) = spawn_cf_server(|req| {
            if req.method == "GET" {
                (
                    "200 OK",
                    r#"{"success":true,"result":[{"id":"z1","name":"example.com"}],"errors":[]}"#
                        .to_string(),
                )
            } else {
                ("200 OK", "{not-json".to_string())
            }
        })
        .await;
        let err = new_mock_task(&base_url)
            .add_txt_record("_acme-challenge.example.com", "v")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("category: cf"), "{err}");

        // Malformed JSON on DELETE in done() fails and retains record id.
        let delete_attempts = std::sync::Arc::new(AtomicUsize::new(0));
        let delete_attempts_srv = delete_attempts.clone();
        let (base_url, _) = spawn_cf_server(move |req| {
            match req.method.as_str() {
                "GET" => (
                    "200 OK",
                    r#"{"success":true,"result":[{"id":"z1","name":"example.com"}],"errors":[]}"#
                        .to_string(),
                ),
                "POST" => (
                    "200 OK",
                    r#"{"success":true,"result":{"id":"rec-bad-json"},"errors":[]}"#
                        .to_string(),
                ),
                "DELETE" => {
                    if delete_attempts_srv.fetch_add(1, Ordering::SeqCst) == 0 {
                        ("200 OK", "not-valid-json".to_string())
                    } else {
                        (
                            "200 OK",
                            r#"{"success":true,"result":{},"errors":[]}"#
                                .to_string(),
                        )
                    }
                },
                _ => ("404 Not Found", "{}".to_string()),
            }
        })
        .await;
        let task = new_mock_task(&base_url);
        task.add_txt_record("_acme-challenge.example.com", "v")
            .await
            .unwrap();
        let err = task.done().await.unwrap_err().to_string();
        assert!(err.contains("category: cf"), "{err}");
        task.done().await.unwrap();
        assert_eq!(2, delete_attempts.load(Ordering::SeqCst));
    }
}
