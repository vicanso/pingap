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
