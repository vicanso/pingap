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

use super::{
    DEFAULT_CHECK_FREQUENCY, DEFAULT_CONNECTION_TIMEOUT,
    DEFAULT_CONSECUTIVE_FAILURE, DEFAULT_CONSECUTIVE_SUCCESS,
    DEFAULT_READ_TIMEOUT, Error, HealthCheckSchema, LOG_TARGET,
    update_peer_options,
};
use async_trait::async_trait;
use pingap_util::parse_duration;
use pingora::connectors::http::Connector;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::lb::Backend;
use pingora::lb::health_check::{
    HealthCheck, HealthObserveCallback, HttpHealthCheck,
};
use pingora::upstreams::peer::Peer;
use std::time::Duration;
use tracing::error;
use url::Url;

type Result<T, E = Error> = std::result::Result<T, E>;

/// Returns the TLS SNI server name for `host`, stripping `[` `]` brackets from
/// IPv6 literals so both `tls-rustls` and `openssl` peers accept it while the
/// `Host` header keeps the bracketed form.
pub(crate) fn peer_sni(host: &str, tls: bool) -> String {
    if !tls {
        return String::new();
    }
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .to_string()
}

pub(crate) fn new_http_health_check(
    name: &str,
    conf: &HealthCheckConf,
    health_changed_callback: Option<HealthObserveCallback>,
) -> HttpHealthCheck {
    let tls = conf.schema == HealthCheckSchema::Https;
    let mut check = HttpHealthCheck::new(&conf.host, tls);
    check.peer_template.sni = peer_sni(&conf.host, tls);
    check.peer_template.options =
        update_peer_options(conf, check.peer_template.options.clone());

    check.consecutive_success = conf.consecutive_success;
    check.consecutive_failure = conf.consecutive_failure;
    check.reuse_connection = conf.reuse_connection;
    check.health_changed_callback = health_changed_callback;
    // Where the check is answered on another port than the service.
    check.port_override = conf.check_port;
    // Which statuses say that the backend is fine. Without this it is
    // `200` and nothing else, which is pingora's own rule.
    if !conf.expect_status.is_empty() {
        let expected = conf.expect_status.clone();
        check.validator = Some(Box::new(move |resp: &ResponseHeader| {
            let status = resp.status.as_u16();
            if expected
                .iter()
                .any(|(from, to)| (*from..=*to).contains(&status))
            {
                return Ok(());
            }
            pingora::Error::e_explain(
                pingora::ErrorType::CustomCode("unexpected status", status),
                "during http healthcheck",
            )
        }));
    }
    let upstream_name = name.to_string();
    check.backend_summary_callback = Some(Box::new(move |backend| {
        format!("{upstream_name}: {}", backend.addr)
    }));
    // create http get request
    match RequestHeader::build("GET", conf.path.as_bytes(), None) {
        Ok(mut req) => {
            // 忽略append header fail
            if let Err(e) = req.append_header("Host", &conf.host) {
                error!(
                    target: LOG_TARGET,
                    name,
                    error = e.to_string(),
                    host = conf.host,
                    "http health check append host fail"
                );
            }
            check.req = req;
        },
        Err(e) => error!(
            target: LOG_TARGET,
            error = e.to_string(),
            "http health check fail"
        ),
    };

    check
}

/// How much of a response an HTTP check reads for `expect_body`.
const MAX_CHECK_BODY: usize = 64 * 1024;

/// An HTTP check that looks at the body of the answer as well as at its
/// status (`expect_body`).
///
/// pingora's check hands the response header to its validator and
/// nothing else, so this one makes the request itself. It is the same
/// request to the same place, by the settings of the check it is made
/// from; that one is kept for those and never run.
pub(crate) struct HttpBodyHealthCheck {
    settings: HttpHealthCheck,
    connector: Connector,
    expect_body: Vec<u8>,
}

impl HttpBodyHealthCheck {
    pub(crate) fn new(settings: HttpHealthCheck, expect_body: &str) -> Self {
        Self {
            settings,
            connector: Connector::new(None),
            expect_body: expect_body.as_bytes().to_vec(),
        }
    }
}

fn unhealthy<T>(reason: &'static str, status: u16) -> pingora::Result<T> {
    pingora::Error::e_explain(
        pingora::ErrorType::CustomCode(reason, status),
        "during http healthcheck",
    )
}

#[async_trait]
impl HealthCheck for HttpBodyHealthCheck {
    async fn check(&self, target: &Backend) -> pingora::Result<()> {
        let settings = &self.settings;
        let mut peer = settings.peer_template.clone();
        peer._address = target.addr.clone();
        if let Some(port) = settings.port_override {
            peer._address.set_port(port);
        }
        let (mut session, _) = self.connector.get_http_session(&peer).await?;
        session.set_write_timeout(peer.options.write_timeout);
        session
            .write_request_header(Box::new(settings.req.clone()))
            .await?;
        session.finish_request_body().await?;
        if let Some(read_timeout) = peer.options.read_timeout {
            session.set_read_timeout(Some(read_timeout));
        }
        session.read_response_header().await?;
        let Some(resp) = session.response_header() else {
            return unhealthy("no response", 0);
        };
        let status = resp.status.as_u16();
        match &settings.validator {
            Some(validator) => validator(resp)?,
            None if status != 200 => return unhealthy("non 200 code", status),
            None => {},
        }
        // The body, as far as it is looked at: its first `MAX_CHECK_BODY`
        // bytes and not one more, however they come in - a piece that
        // goes across the limit is looked at up to it. What comes after
        // the text was found is read and dropped, for the connection to
        // be one that can be used again; a body that goes on beyond the
        // limit is left where it is, and its connection with it.
        let mut body = Vec::new();
        let mut read = 0;
        let mut found = self.expect_body.is_empty();
        let mut whole = true;
        while let Some(chunk) = session.read_response_body().await? {
            read += chunk.len();
            if !found && body.len() < MAX_CHECK_BODY {
                let take = chunk.len().min(MAX_CHECK_BODY - body.len());
                body.extend_from_slice(&chunk[..take]);
                found = body
                    .windows(self.expect_body.len())
                    .any(|window| window == self.expect_body);
            }
            if read > MAX_CHECK_BODY {
                whole = false;
                break;
            }
        }
        if !found {
            return unhealthy("unexpected body", status);
        }
        if settings.reuse_connection && whole {
            let idle_timeout = peer.idle_timeout();
            self.connector
                .release_http_session(session, &peer, idle_timeout)
                .await;
        }
        Ok(())
    }

    async fn health_status_change(&self, target: &Backend, healthy: bool) {
        self.settings.health_status_change(target, healthy).await;
    }

    fn backend_summary(&self, target: &Backend) -> String {
        self.settings.backend_summary(target)
    }

    fn health_threshold(&self, success: bool) -> usize {
        self.settings.health_threshold(success)
    }
}

#[derive(Debug, Default)]
pub struct HealthCheckConf {
    pub schema: HealthCheckSchema,
    pub host: String,
    pub path: String,
    pub connection_timeout: Duration,
    pub read_timeout: Duration,
    pub check_frequency: Duration,
    pub reuse_connection: bool,
    pub consecutive_success: usize,
    pub consecutive_failure: usize,
    pub service: String,
    pub tls: bool,
    pub parallel_check: bool,
    /// The statuses an HTTP check takes for healthy, as ranges with both
    /// ends included. Empty stands for `200` alone.
    pub expect_status: Vec<(u16, u16)>,
    /// The port an HTTP check goes to, where it is not the backend's own.
    pub check_port: Option<u16>,
    /// What the body of the answer to an HTTP check has to have in it.
    pub expect_body: Option<String>,
    /// Optional datagram payload sent on a `udp://` probe.
    pub udp_send: Vec<u8>,
    /// Optional expected response prefix on a `udp://` probe.
    pub udp_expect: Option<Vec<u8>>,
}

fn validate_health_check_schema_params(
    schema: &HealthCheckSchema,
    has_http_only: bool,
    has_udp_only: bool,
) -> Result<()> {
    if has_http_only
        && !matches!(schema, HealthCheckSchema::Http | HealthCheckSchema::Https)
    {
        return Err(Error::InvalidParam {
            key: "http".to_string(),
            value: String::new(),
            message: "expect_status/check_port/expect_body are for http and https checks only"
                .to_string(),
        });
    }
    if has_udp_only && !matches!(schema, HealthCheckSchema::Udp) {
        return Err(Error::InvalidParam {
            key: "udp".to_string(),
            value: String::new(),
            message: "send/expect parameters are for udp checks only"
                .to_string(),
        });
    }
    Ok(())
}

/// `200-399,401` as ranges, both ends included.
fn parse_expect_status(
    value: &str,
) -> std::result::Result<Vec<(u16, u16)>, String> {
    let status = |text: &str| {
        text.trim()
            .parse::<u16>()
            .ok()
            .filter(|status| (100..600).contains(status))
            .ok_or_else(|| format!("{text:?} is not a status"))
    };
    let ranges = value
        .split(',')
        .map(|part| {
            let (from, to) = match part.split_once('-') {
                Some((from, to)) => (status(from)?, status(to)?),
                None => {
                    let single = status(part)?;
                    (single, single)
                },
            };
            if from > to {
                return Err(format!("{part:?} ends before it begins"));
            }
            Ok((from, to))
        })
        .collect::<std::result::Result<Vec<_>, String>>()?;
    Ok(ranges)
}

impl std::str::FromStr for HealthCheckConf {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        let trimmed = value.trim();
        if trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("off")
        {
            return Ok(HealthCheckConf {
                schema: HealthCheckSchema::None,
                connection_timeout: DEFAULT_CONNECTION_TIMEOUT,
                read_timeout: DEFAULT_READ_TIMEOUT,
                check_frequency: DEFAULT_CHECK_FREQUENCY,
                consecutive_success: DEFAULT_CONSECUTIVE_SUCCESS,
                consecutive_failure: DEFAULT_CONSECUTIVE_FAILURE,
                ..Default::default()
            });
        }
        let value = Url::parse(trimmed).map_err(|e| Error::UrlParse {
            source: e,
            url: value.to_string(),
        })?;

        let mut connection_timeout = DEFAULT_CONNECTION_TIMEOUT;
        let mut read_timeout = DEFAULT_READ_TIMEOUT;
        let mut check_frequency = DEFAULT_CHECK_FREQUENCY;
        let mut consecutive_success = DEFAULT_CONSECUTIVE_SUCCESS;
        let mut consecutive_failure = DEFAULT_CONSECUTIVE_FAILURE;
        let mut query_serializer =
            url::form_urlencoded::Serializer::new(String::new());
        let mut has_query = false;
        let mut reuse_connection = false;
        let mut tls = false;
        let mut parallel_check = false;
        let mut service = "".to_string();
        let mut expect_status = vec![];
        let mut check_port = None;
        let mut expect_body = None;
        let mut udp_send = Vec::new();
        let mut has_udp_send = false;
        let mut udp_expect = None;
        // A value that does not parse is an error, not the default: with a
        // silent fallback `failure=three` or `check_frequency=5` (no unit)
        // ran the check with settings the operator never asked for.
        let invalid =
            |key: &str, value: &str, message: String| Error::InvalidParam {
                key: key.to_string(),
                value: value.to_string(),
                message,
            };
        let duration = |key: &str, value: &str| -> Result<Duration> {
            let d = parse_duration(value)
                .map_err(|e| invalid(key, value, e.to_string()))?;
            if d.is_zero() {
                return Err(invalid(
                    key,
                    value,
                    "must be greater than zero".to_string(),
                ));
            }
            Ok(d)
        };
        let count = |key: &str, value: &str| -> Result<usize> {
            match value.parse::<usize>() {
                Ok(0) => {
                    Err(invalid(key, value, "must be at least 1".to_string()))
                },
                Ok(v) => Ok(v),
                Err(e) => Err(invalid(key, value, e.to_string())),
            }
        };
        for (key, value) in value.query_pairs().into_iter() {
            match key.as_ref() {
                "connection_timeout" => {
                    connection_timeout = duration(&key, &value)?;
                },
                "read_timeout" => {
                    read_timeout = duration(&key, &value)?;
                },
                "check_frequency" => {
                    check_frequency = duration(&key, &value)?;
                },
                "success" => {
                    consecutive_success = count(&key, &value)?;
                },
                "failure" => {
                    consecutive_failure = count(&key, &value)?;
                },
                "reuse" => {
                    reuse_connection = true;
                },
                "tls" => {
                    tls = true;
                },
                "service" => {
                    service = value.to_string();
                },
                "parallel" => {
                    parallel_check = true;
                },
                "expect_status" => {
                    expect_status = parse_expect_status(&value)
                        .map_err(|message| invalid(&key, &value, message))?;
                },
                "check_port" => {
                    check_port = Some(
                        value
                            .parse::<u16>()
                            .ok()
                            .filter(|port| *port > 0)
                            .ok_or_else(|| {
                                invalid(
                                    &key,
                                    &value,
                                    "is not a port".to_string(),
                                )
                            })?,
                    );
                },
                "expect_body" => {
                    if value.is_empty() {
                        return Err(invalid(
                            &key,
                            &value,
                            "is empty: every body has nothing in it"
                                .to_string(),
                        ));
                    }
                    expect_body = Some(value.to_string());
                },
                "send" => {
                    has_udp_send = true;
                    udp_send = value.into_owned().into_bytes();
                },
                "expect" => {
                    if value.is_empty() {
                        return Err(invalid(
                            &key,
                            &value,
                            "is empty: every expectation has nothing in it"
                                .to_string(),
                        ));
                    }
                    udp_expect = Some(value.into_owned().into_bytes());
                },
                _ => {
                    has_query = true;
                    if value.is_empty() {
                        query_serializer.append_key_only(&key);
                    } else {
                        query_serializer.append_pair(&key, &value);
                    }
                },
            };
        }
        let host = if let Some(host) = value.host() {
            host.to_string()
        } else {
            "".to_string()
        };
        let mut path = value.path().to_string();
        if has_query {
            let encoded_query = query_serializer.finish();
            if !encoded_query.is_empty() {
                path.push('?');
                path.push_str(&encoded_query);
            }
        }
        let schema =
            HealthCheckSchema::try_from(value.scheme()).map_err(|e| {
                Error::InvalidSchema {
                    schema: value.scheme().to_string(),
                    message: e.to_string(),
                }
            })?;
        if matches!(
            schema,
            HealthCheckSchema::Http
                | HealthCheckSchema::Https
                | HealthCheckSchema::Ws
                | HealthCheckSchema::Wss
        ) {
            let target = if path.is_empty() { "/" } else { path.as_str() };
            RequestHeader::build("GET", target.as_bytes(), None).map_err(
                |e| Error::InvalidParam {
                    key: "path".to_string(),
                    value: path.clone(),
                    message: e.to_string(),
                },
            )?;
        }
        let has_http_only = !expect_status.is_empty()
            || check_port.is_some()
            || expect_body.is_some();
        let has_udp_only = has_udp_send || udp_expect.is_some();
        validate_health_check_schema_params(
            &schema,
            has_http_only,
            has_udp_only,
        )?;
        Ok(HealthCheckConf {
            schema,
            host,
            path,
            read_timeout,
            reuse_connection,
            connection_timeout,
            check_frequency,
            consecutive_success,
            consecutive_failure,
            tls,
            service,
            parallel_check,
            expect_status,
            check_port,
            expect_body,
            udp_send,
            udp_expect,
        })
    }
}

impl TryFrom<&str> for HealthCheckConf {
    type Error = Error;
    fn try_from(value: &str) -> Result<Self> {
        <Self as std::str::FromStr>::from_str(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use pretty_assertions::assert_eq;
    use std::time::Duration;
    #[test]
    fn test_http_health_check_conf() {
        let http_check: HealthCheckConf = "https://upstreamname/ping?connection_timeout=3s&read_timeout=1s&success=2&failure=1&check_frequency=10s&from=nginx&reuse&tls&service=grpc".try_into().unwrap();
        assert_eq!(
            r###"HealthCheckConf { schema: Https, host: "upstreamname", path: "/ping?from=nginx", connection_timeout: 3s, read_timeout: 1s, check_frequency: 10s, reuse_connection: true, consecutive_success: 2, consecutive_failure: 1, service: "grpc", tls: true, parallel_check: false, expect_status: [], check_port: None, expect_body: None, udp_send: [], udp_expect: None }"###,
            format!("{http_check:?}")
        );
        let http_check = new_http_health_check("", &http_check, None);
        assert_eq!(1, http_check.consecutive_failure);
        assert_eq!(2, http_check.consecutive_success);
        assert_eq!(true, http_check.reuse_connection);
        assert_eq!(
            Duration::from_secs(3),
            http_check.peer_template.options.connection_timeout.unwrap()
        );
        assert_eq!(
            Duration::from_secs(1),
            http_check.peer_template.options.read_timeout.unwrap()
        );
        // Not zero: that evicted a released connection at once.
        assert_eq!(None, http_check.peer_template.options.idle_timeout);
    }

    #[test]
    fn test_invalid_params_are_rejected() {
        for (url, expect) in [
            (
                "http://h/p?connection_timeout=abc",
                "connection_timeout=abc",
            ),
            ("http://h/p?check_frequency=5", "check_frequency=5"),
            ("http://h/p?read_timeout=0s", "must be greater than zero"),
            ("http://h/p?success=two", "success=two"),
            ("http://h/p?failure=0", "must be at least 1"),
        ] {
            let err = HealthCheckConf::try_from(url).unwrap_err();
            assert_eq!(true, err.to_string().contains(expect), "{url}: {err}");
        }
    }

    /// `expect_status` says which statuses are a healthy answer, in place
    /// of `200` alone, and `check_port` where the check is answered.
    #[tokio::test]
    async fn test_expect_status_and_check_port() {
        use pingora::lb::Backend;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        assert_eq!(
            Ok(vec![(200, 399), (401, 401)]),
            parse_expect_status("200-399, 401")
        );
        for (value, expect) in [
            ("ok", "is not a status"),
            ("99", "is not a status"),
            ("200-600", "is not a status"),
            ("399-200", "ends before it begins"),
            ("200,", "is not a status"),
        ] {
            let err = parse_expect_status(value).unwrap_err();
            assert_eq!(true, err.contains(expect), "{value}: {err}");
        }
        for (url, expect) in [
            ("http://h/p?expect_status=abc", "expect_status=abc"),
            ("http://h/p?check_port=0", "is not a port"),
            ("http://h/p?check_port=70000", "is not a port"),
            // Read by the HTTP check alone.
            ("tcp://h?check_port=8081", "http and https checks only"),
            ("grpc://h?expect_status=200", "http and https checks only"),
        ] {
            let err = HealthCheckConf::try_from(url).unwrap_err();
            assert_eq!(true, err.to_string().contains(expect), "{url}: {err}");
        }
        // Not given, the check is as it was.
        let plain = HealthCheckConf::try_from("http://h/p").unwrap();
        assert_eq!(true, plain.expect_status.is_empty());
        let check = new_http_health_check("", &plain, None);
        assert_eq!(true, check.validator.is_none());
        assert_eq!(None, check.port_override);

        // A server that answers with the status its path names.
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]).to_string();
                    let status = head
                        .split_whitespace()
                        .nth(1)
                        .and_then(|path| {
                            path.trim_start_matches('/').parse().ok()
                        })
                        .unwrap_or(500u16);
                    let _ = stream
                        .write_all(
                            format!(
                                "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            )
                            .as_bytes(),
                        )
                        .await;
                });
            }
        });
        let healthy = async |backend: &str, path_and_query: &str| {
            let (_, check) = crate::new_health_check(
                "http",
                &format!(
                    "http://health.test{path_and_query}connection_timeout=1s&read_timeout=1s"
                ),
                None,
            )
            .unwrap();
            check.check(&Backend::new(backend).unwrap()).await.is_ok()
        };
        let backend = format!("127.0.0.1:{port}");
        // `200` alone unless said otherwise.
        assert_eq!(true, healthy(&backend, "/200?").await);
        assert_eq!(false, healthy(&backend, "/204?").await);
        assert_eq!(false, healthy(&backend, "/302?").await);
        // What is listed, and nothing else.
        let expect = "expect_status=200-399,401&";
        for (status, expected) in [
            (200, true),
            (204, true),
            (302, true),
            (399, true),
            (401, true),
            (400, false),
            (404, false),
            (503, false),
        ] {
            assert_eq!(
                expected,
                healthy(&backend, &format!("/{status}?{expect}")).await,
                "{status}"
            );
        }
        // The check goes to the port it is told, on the backend's address:
        // the backend itself listens somewhere nothing answers.
        let elsewhere = "127.0.0.1:1";
        assert_eq!(false, healthy(elsewhere, "/200?").await);
        assert_eq!(
            true,
            healthy(elsewhere, &format!("/200?check_port={port}&")).await
        );
    }

    /// `expect_body`: a backend that answers `200` and says in the body
    /// that it is not ready is not healthy.
    #[tokio::test]
    async fn test_expect_body() {
        use pingora::lb::Backend;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for (url, expect) in [
            ("http://h/p?expect_body=", "is empty"),
            ("tcp://h?expect_body=ok", "http and https checks only"),
            ("ws://h/p?expect_body=ok", "http and https checks only"),
        ] {
            let err = HealthCheckConf::try_from(url).unwrap_err();
            assert_eq!(true, err.to_string().contains(expect), "{url}: {err}");
        }
        // Read as it is written in a url, and not sent to the backend.
        let conf = HealthCheckConf::try_from(
            "http://h/p?a=1&expect_body=%22status%22%3A%22ok%22",
        )
        .unwrap();
        assert_eq!(Some("\"status\":\"ok\"".to_string()), conf.expect_body);
        assert_eq!("/p?a=1", conf.path);
        assert_eq!(
            None,
            HealthCheckConf::try_from("http://h/p").unwrap().expect_body
        );

        // A server whose answer is named by the path: its status, and
        // what is in the body.
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = head.split_whitespace().nth(1).unwrap_or("/");
                    let path = path.split('?').next().unwrap_or("/");
                    let response = match path {
                        "/ok" => "HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}".to_string(),
                        "/degraded" => "HTTP/1.1 200 OK\r\nContent-Length: 21\r\nConnection: close\r\n\r\n{\"status\":\"degraded\"}".to_string(),
                        "/empty" => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                        "/down" => "HTTP/1.1 503 Down\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}".to_string(),
                        // In two pieces, with the text across them.
                        "/chunked" => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n9\r\n{\"status\"\r\n6\r\n:\"ok\"}\r\n0\r\n\r\n".to_string(),
                        // The text - thirteen bytes of it - as the last
                        // of what is read of a body, and one byte on.
                        "/last" => format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}{}{}",
                            MAX_CHECK_BODY + 4096,
                            "x".repeat(MAX_CHECK_BODY - 13),
                            "\"status\":\"ok\"",
                            "x".repeat(4096)
                        ),
                        "/late" => format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}{}",
                            MAX_CHECK_BODY + 1,
                            "x".repeat(MAX_CHECK_BODY - 12),
                            "\"status\":\"ok\""
                        ),
                        _ => "HTTP/1.1 404 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                    };
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        let backend = Backend::new(&format!("127.0.0.1:{port}")).unwrap();
        let healthy = async |path: &str, params: &str| {
            let (_, check) = crate::new_health_check(
                "http",
                &format!(
                    "http://health.test{path}?{params}connection_timeout=1s&read_timeout=1s"
                ),
                None,
            )
            .unwrap();
            check.check(&backend).await.is_ok()
        };
        let expect = "expect_body=%22status%22%3A%22ok%22&";
        // Without it the two are as healthy as each other.
        assert_eq!(true, healthy("/ok", "").await);
        assert_eq!(true, healthy("/degraded", "").await);
        // With it, the one that says so.
        assert_eq!(true, healthy("/ok", expect).await);
        assert_eq!(false, healthy("/degraded", expect).await);
        assert_eq!(false, healthy("/empty", expect).await);
        assert_eq!(true, healthy("/chunked", expect).await);
        // As far as a body is read and no further, however it comes in:
        // the text that ends with the last byte that is read is found,
        // the same text one byte on is not.
        assert_eq!(true, healthy("/last", expect).await);
        assert_eq!(false, healthy("/late", expect).await);
        // The status counts as before: `200` alone, or what is listed.
        assert_eq!(false, healthy("/down", expect).await);
        assert_eq!(
            true,
            healthy("/down", &format!("expect_status=503&{expect}")).await
        );
        assert_eq!(
            false,
            healthy("/degraded", &format!("expect_status=200-299&{expect}"))
                .await
        );
        // To the port it is told, as the check without a body.
        let elsewhere = Backend::new("127.0.0.1:1").unwrap();
        let (_, check) = crate::new_health_check(
            "http",
            &format!(
                "http://health.test/ok?check_port={port}&{expect}connection_timeout=1s&read_timeout=1s"
            ),
            None,
        )
        .unwrap();
        assert_eq!(true, check.check(&elsewhere).await.is_ok());
        assert_eq!(1, check.health_threshold(true));
        assert_eq!(2, check.health_threshold(false));
    }

    /// With `reuse` the second check rides the first one's connection;
    /// without it every check connects afresh.
    #[tokio::test]
    async fn test_reuse_keeps_the_connection() {
        use pingora::lb::Backend;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // A keep-alive HTTP server that counts the connections it accepts.
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let connections = Arc::new(AtomicUsize::new(0));
        let counter = connections.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let mut pending = Vec::new();
                    loop {
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        pending.extend_from_slice(&buf[..n]);
                        // One response per complete request, and only then.
                        while let Some(end) = pending
                            .windows(4)
                            .position(|window| window == b"\r\n\r\n")
                        {
                            pending.drain(..end + 4);
                            if stream
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                                )
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                });
            }
        });

        let run = |query: &'static str| {
            let addr = addr.clone();
            async move {
                let (_, hc) = crate::new_health_check(
                    "http",
                    &format!(
                        "http://{addr}/ping?connection_timeout=1s&read_timeout=1s{query}"
                    ),
                    None,
                )
                .unwrap();
                let backend = Backend::new(&addr).unwrap();
                hc.check(&backend).await.unwrap();
                hc.check(&backend).await.unwrap();
            }
        };
        run("&reuse").await;
        assert_eq!(
            1,
            connections.load(Ordering::SeqCst),
            "reuse must not reconnect"
        );
        run("").await;
        assert_eq!(3, connections.load(Ordering::SeqCst));
    }

    fn must_parse(url: &str) -> HealthCheckConf {
        match HealthCheckConf::try_from(url) {
            Ok(conf) => conf,
            Err(err) => panic!("{url}: {err}"),
        }
    }

    #[test]
    fn test_health_check_url_edges() {
        match HealthCheckConf::try_from(":::") {
            Err(err) => assert_eq!(
                "Url parse error relative URL without a base, :::",
                err.to_string()
            ),
            Ok(_) => panic!("::: accepted"),
        }
        match HealthCheckConf::try_from("ftp://h") {
            Err(err) => assert_eq!(
                "Invalid health check schema: ftp, Matching variant not found",
                err.to_string()
            ),
            Ok(_) => panic!("ftp accepted"),
        }
        match HealthCheckConf::try_from("http://h/p?failure=0") {
            Err(err) => assert_eq!(
                "Invalid health check parameter failure=0: must be at least 1",
                err.to_string()
            ),
            Ok(_) => panic!("failure=0 accepted"),
        }
        for (url, expect) in [
            ("wss://h/p?check_port=443", "http and https checks only"),
            ("ws://h/p?expect_status=101", "http and https checks only"),
        ] {
            let err = match HealthCheckConf::try_from(url) {
                Err(err) => err,
                Ok(_) => panic!("{url} accepted"),
            };
            assert_eq!(true, err.to_string().contains(expect), "{url}: {err}");
        }
        assert_eq!(
            Ok(vec![(100, 100), (599, 599), (200, 399)]),
            parse_expect_status("100,599,200 - 399")
        );

        let plain = must_parse("http://h");
        assert_eq!("h", plain.host);
        assert_eq!("/", plain.path);
        assert_eq!(DEFAULT_CONNECTION_TIMEOUT, plain.connection_timeout);
        assert_eq!(DEFAULT_READ_TIMEOUT, plain.read_timeout);
        assert_eq!(DEFAULT_CHECK_FREQUENCY, plain.check_frequency);
        assert_eq!(DEFAULT_CONSECUTIVE_SUCCESS, plain.consecutive_success);
        assert_eq!(DEFAULT_CONSECUTIVE_FAILURE, plain.consecutive_failure);
        assert_eq!("/?flag", must_parse("http://h?flag").path);

        // The port and the user info are not part of the host. The scheme
        // is read in any case; a special-scheme host is lowercased.
        let addressed =
            must_parse("http://user:secret@api.example:8080/health");
        assert_eq!("api.example", addressed.host);
        assert_eq!("/health", addressed.path);
        let upper = must_parse("HTTPS://API.Example/Health");
        assert_eq!(HealthCheckSchema::Https, upper.schema);
        assert_eq!("api.example", upper.host);
        assert_eq!("/Health", upper.path);
        let tcp = must_parse("TCP://Upstream");
        assert_eq!(HealthCheckSchema::Tcp, tcp.schema);
        assert_eq!("Upstream", tcp.host);

        // `+` is a space, `%2B` is a plus. A flag's value is ignored:
        // the parameter counts as present.
        assert_eq!(
            Some("a b".to_string()),
            must_parse("http://h/p?expect_body=a+b").expect_body
        );
        assert_eq!(
            Some("a+b".to_string()),
            must_parse("http://h/p?expect_body=a%2Bb").expect_body
        );
        assert_eq!(true, must_parse("http://h/p?reuse=0").reuse_connection);
        assert_eq!(true, must_parse("http://h/p?tls").tls);
        assert_eq!(false, must_parse("https://h/p").tls);
        assert_eq!(true, must_parse("tcp://h?parallel").parallel_check);
        assert_eq!(
            Some(65535),
            must_parse("http://h/p?check_port=65535").check_port
        );

        let conf = must_parse(
            "http://[::1]/ping?flag&from=nginx&connection_timeout=100ms&read_timeout=100ms&success=4&failure=1&parallel&reuse=0&check_port=65535",
        );
        assert_eq!("[::1]", conf.host);
        assert_eq!("/ping?flag&from=nginx", conf.path);
        assert_eq!(Duration::from_millis(100), conf.connection_timeout);
        assert_eq!(4, conf.consecutive_success);
        assert_eq!(1, conf.consecutive_failure);
        assert_eq!(true, conf.parallel_check);
        assert_eq!(true, conf.reuse_connection);
        let check = new_http_health_check("up", &conf, None);
        assert_eq!(b"/ping?flag&from=nginx", check.req.raw_path());
        assert_eq!(http::Method::GET, check.req.method);
        assert_eq!(
            Some("[::1]"),
            check
                .req
                .headers
                .get("host")
                .and_then(|value| value.to_str().ok())
        );
        assert_eq!(Some(65535), check.port_override);
        assert_eq!(false, check.peer_template.is_tls());
        assert_eq!("", check.peer_template.sni);
        assert_eq!(false, check.peer_template.options.verify_cert);
        assert_eq!(false, check.peer_template.options.verify_hostname);
        assert_eq!(
            Some(Duration::from_millis(100)),
            check.peer_template.options.write_timeout
        );

        // `?tls` is stored and does not turn an HTTP check into TLS.
        // `https://` does, and the host is the SNI.
        let flagged = new_http_health_check(
            "up",
            &must_parse("http://api.example/health?tls"),
            None,
        );
        assert_eq!(false, flagged.peer_template.is_tls());
        assert_eq!("", flagged.peer_template.sni);
        let https = new_http_health_check(
            "up",
            &must_parse("https://api.example/health"),
            None,
        );
        assert_eq!(true, https.peer_template.is_tls());
        assert_eq!("api.example", https.peer_template.sni);
    }

    #[test]
    fn test_query_reencoding_path_validation_and_ipv6_sni() {
        // Non-reserved query parameters with spaces, `+`, and `%26` are
        // re-encoded cleanly so `RequestHeader::build` never corrupts or
        // falls back to `GET /`.
        let conf = must_parse(concat!(
            "http://example.com/health",
            "?q=hello%20world&plus=a%2Bb&amp=c%26d&flag",
        ));
        assert_eq!(
            "/health?q=hello+world&plus=a%2Bb&amp=c%26d&flag",
            conf.path
        );
        let check = new_http_health_check("up", &conf, None);
        assert_eq!(
            b"/health?q=hello+world&plus=a%2Bb&amp=c%26d&flag",
            check.req.raw_path()
        );

        let raw_space =
            must_parse("http://example.com/health?q=hello world&flag");
        assert_eq!("/health?q=hello+world&flag", raw_space.path);

        // Oversized or otherwise invalid HTTP/WS request targets fail at parse
        // time instead of degrading silently to `GET /`.
        for scheme in ["http", "https", "ws", "wss"] {
            let too_long =
                format!("{scheme}://example.com/{}", "a".repeat(70_000));
            let err = HealthCheckConf::try_from(too_long.as_str()).unwrap_err();
            assert_eq!(
                true,
                err.to_string().contains("path="),
                "{scheme}: {err}"
            );
        }

        // IPv6 HTTPS check strips `[` `]` for `peer_template.sni` while
        // preserving `[::1]` in the `Host` header.
        let v6 = must_parse("https://[::1]/healthz");
        assert_eq!("[::1]", v6.host);
        let check = new_http_health_check("v6", &v6, None);
        assert_eq!(true, check.peer_template.is_tls());
        assert_eq!("::1", check.peer_template.sni);
        assert_eq!(
            Some("[::1]"),
            check
                .req
                .headers
                .get("host")
                .and_then(|value| value.to_str().ok())
        );
    }
}
