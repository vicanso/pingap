// Copyright 2024-2026 Tree xie.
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

use super::{HealthCheckConf, new_internal_error};
use async_trait::async_trait;
use pingora::lb::Backend;
use pingora::lb::health_check::{HealthCheck, HealthObserveCallback};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::UdpSocket;

/// Active UDP datagram health checker (`udp://`).
///
/// Sends `send` (empty 0-byte datagram by default) to a connected UDP socket.
/// When `expect` is set, waits up to `read_timeout` for a matching prefix;
/// when omitted, waits briefly for ICMP Port Unreachable and treats silence
/// as healthy.
pub struct UdpHealthCheck {
    name: String,
    read_timeout: Duration,
    consecutive_success: usize,
    consecutive_failure: usize,
    send_payload: Vec<u8>,
    expect_payload: Option<Vec<u8>>,
    health_changed_callback: Option<HealthObserveCallback>,
}

impl UdpHealthCheck {
    /// Creates a UDP health checker from `conf`.
    pub fn new(
        name: &str,
        conf: &HealthCheckConf,
        health_changed_callback: Option<HealthObserveCallback>,
    ) -> Self {
        Self {
            name: name.to_string(),
            read_timeout: conf.read_timeout,
            consecutive_success: conf.consecutive_success,
            consecutive_failure: conf.consecutive_failure,
            send_payload: conf.udp_send.clone(),
            expect_payload: conf.udp_expect.clone(),
            health_changed_callback,
        }
    }

    async fn verify_reply(&self, sock: &UdpSocket) -> pingora::Result<()> {
        if let Some(expected) = &self.expect_payload {
            let mut buf = vec![0u8; expected.len().max(512)];
            let n = sock.recv(&mut buf).await.map_err(|e| {
                new_internal_error(
                    502,
                    format!("udp health check recv fail: {e}"),
                )
            })?;
            if !buf[..n].starts_with(expected) {
                return Err(new_internal_error(
                    500,
                    "udp health check unexpected response",
                ));
            }
            return Ok(());
        }
        let wait = self.read_timeout.min(Duration::from_millis(50));
        let mut buf = [0u8; 64];
        match tokio::time::timeout(wait, sock.recv(&mut buf)).await {
            Ok(Ok(_)) | Err(_) => Ok(()),
            Ok(Err(e)) => Err(new_internal_error(
                502,
                format!("udp health check icmp error: {e}"),
            )),
        }
    }
}

#[async_trait]
impl HealthCheck for UdpHealthCheck {
    async fn check(&self, target: &Backend) -> pingora::Result<()> {
        let Some(inet_addr) = target.addr.as_inet() else {
            return Err(new_internal_error(
                500,
                "udp health check only supports IPv4/IPv6 backends",
            ));
        };
        let bind_addr: SocketAddr = if inet_addr.is_ipv4() {
            "0.0.0.0:0".parse().expect("valid IPv4 bind address")
        } else {
            "[::]:0".parse().expect("valid IPv6 bind address")
        };
        let sock = UdpSocket::bind(bind_addr).await.map_err(|e| {
            new_internal_error(500, format!("udp health check bind fail: {e}"))
        })?;
        sock.connect(inet_addr).await.map_err(|e| {
            new_internal_error(
                500,
                format!("udp health check connect fail: {e}"),
            )
        })?;
        let probe = async {
            sock.send(&self.send_payload).await.map_err(|e| {
                new_internal_error(
                    500,
                    format!("udp health check send fail: {e}"),
                )
            })?;
            self.verify_reply(&sock).await
        };
        match tokio::time::timeout(self.read_timeout, probe).await {
            Ok(res) => res,
            Err(_) => Err(new_internal_error(504, "udp health check timeout")),
        }
    }

    async fn health_status_change(&self, target: &Backend, healthy: bool) {
        if let Some(callback) = &self.health_changed_callback {
            callback.observe(target, healthy).await;
        }
    }

    fn backend_summary(&self, target: &Backend) -> String {
        format!("{}: {}", self.name, target.addr)
    }

    fn health_threshold(&self, success: bool) -> usize {
        if success {
            self.consecutive_success
        } else {
            self.consecutive_failure
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[tokio::test]
    async fn test_udp_health_check_silent_socket_timeout_504() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = silent.local_addr().unwrap();
        let conf = HealthCheckConf::try_from(
            "udp://udp_silent?expect=pong&read_timeout=60ms",
        )
        .unwrap();
        let check = UdpHealthCheck::new("udp_silent", &conf, None);
        let backend = Backend::new(&addr.to_string()).unwrap();
        let err = check.check(&backend).await.unwrap_err();
        assert_eq!(&pingora::ErrorType::HTTPStatus(504), err.etype());
        assert_eq!(true, err.to_string().contains("timeout"), "{err}");
    }

    #[tokio::test]
    async fn test_udp_health_check_ipv6_responder() {
        let responder = UdpSocket::bind("[::1]:0").await.unwrap();
        let resp_addr = responder.local_addr().unwrap();
        let resp_task = tokio::spawn(async move {
            let mut buf = [0u8; 32];
            let (n, peer) = responder.recv_from(&mut buf).await.unwrap();
            assert_eq!(b"ping", &buf[..n]);
            responder.send_to(b"pong", peer).await.unwrap();
        });

        let conf = HealthCheckConf::try_from(
            "udp://udp_v6?send=ping&expect=pong&read_timeout=300ms",
        )
        .unwrap();
        let check = UdpHealthCheck::new("udp_v6", &conf, None);
        let backend = Backend::new(&resp_addr.to_string()).unwrap();
        assert_eq!(
            Ok(()),
            check.check(&backend).await.map_err(|e| e.to_string())
        );
        resp_task.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_udp_health_check_unix_backend_returns_500() {
        let unix = std::os::unix::net::SocketAddr::from_pathname(
            "/tmp/pingap-udp-hc-test.sock",
        )
        .unwrap();
        let backend = Backend {
            addr: pingora::protocols::l4::socket::SocketAddr::Unix(unix),
            weight: 1,
            ext: http::Extensions::new(),
        };
        let conf =
            HealthCheckConf::try_from("udp://udp_unix?read_timeout=60ms")
                .unwrap();
        let check = UdpHealthCheck::new("udp_unix", &conf, None);
        let err = check.check(&backend).await.unwrap_err();
        assert_eq!(&pingora::ErrorType::HTTPStatus(500), err.etype());
    }

    #[tokio::test]
    async fn test_udp_health_check_mismatch_silent_no_expect_and_callbacks() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        // Reply payload that does not start with expected prefix -> 500 error.
        let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resp_addr = responder.local_addr().unwrap();
        let resp_task = tokio::spawn(async move {
            let mut buf = [0u8; 32];
            let (_, peer) = responder.recv_from(&mut buf).await.unwrap();
            responder.send_to(b"nope", peer).await.unwrap();
        });
        let mismatch_conf = HealthCheckConf::try_from(
            "udp://udp_mismatch?send=ping&expect=pong&read_timeout=200ms&success=3&failure=4",
        )
        .unwrap();
        let observed = Arc::new(AtomicBool::new(false));
        struct Flag(Arc<AtomicBool>);
        #[async_trait]
        impl pingora::lb::health_check::HealthObserve for Flag {
            async fn observe(&self, _: &Backend, healthy: bool) {
                if !healthy {
                    self.0.store(true, Ordering::SeqCst);
                }
            }
        }
        let check = UdpHealthCheck::new(
            "udp_mismatch",
            &mismatch_conf,
            Some(Box::new(Flag(observed.clone()))),
        );
        let backend = Backend::new(&resp_addr.to_string()).unwrap();
        assert_eq!(
            format!("udp_mismatch: {resp_addr}"),
            check.backend_summary(&backend)
        );
        assert_eq!(3, check.health_threshold(true));
        assert_eq!(4, check.health_threshold(false));
        let err = check.check(&backend).await.unwrap_err();
        assert_eq!(
            true,
            err.to_string().contains("unexpected response"),
            "{err}"
        );
        check.health_status_change(&backend, false).await;
        assert_eq!(true, observed.load(Ordering::SeqCst));
        resp_task.await.unwrap();

        // Without `expect`, silence within read_timeout is treated as healthy.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let silent_conf =
            HealthCheckConf::try_from("udp://udp_ok?read_timeout=30ms")
                .unwrap();
        let silent_check = UdpHealthCheck::new("udp_ok", &silent_conf, None);
        let silent_backend = Backend::new(&silent_addr.to_string()).unwrap();
        assert_eq!(
            Ok(()),
            silent_check
                .check(&silent_backend)
                .await
                .map_err(|e| e.to_string())
        );
    }
}
