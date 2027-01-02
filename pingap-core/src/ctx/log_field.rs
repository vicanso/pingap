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

use super::format_duration;
use crate::ProxyProtocolTlvs;
use bytes::BytesMut;
use std::fmt::Write;
use strum::EnumString;

/// A `Ctx` value the access log can print. The `{:name}` in a log format
/// parses into one of these once, when the format is read, so writing a
/// log line dispatches on an enum instead of comparing the name against
/// every key on every request.
///
/// Each is written in a format as its name in snake case
/// (`{:upstream_addr}`). Times are milliseconds, and every `*Time` has a
/// `*TimeHuman` twin that prints the same time readably.
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumString, strum::Display)]
#[strum(serialize_all = "snake_case")]
pub enum CtxLogField {
    /// `connection_id`: the id of the downstream connection.
    ConnectionId,
    /// `upstream_reused`: `true` when the upstream connection came from
    /// the keep-alive pool.
    UpstreamReused,
    /// `upstream_status`: the status the upstream answered with, `-` when
    /// there was none.
    UpstreamStatus,
    /// `upstream_addr`: the address of the upstream backend.
    UpstreamAddr,
    /// `upstream_name`: the name of the upstream the request went to.
    UpstreamName,
    /// `processing`: the requests the server was processing when this one
    /// arrived, itself included.
    Processing,
    /// `upstream_connected`: the open connections to the upstream; needs
    /// `enable_tracer` on it.
    UpstreamConnected,
    /// `upstream_connect_time`: getting an upstream connection, pooled or
    /// new.
    UpstreamConnectTime,
    /// [`Self::UpstreamConnectTime`], readably.
    UpstreamConnectTimeHuman,
    /// `upstream_processing_time`: from the upstream connection to the
    /// upstream's response header.
    UpstreamProcessingTime,
    /// [`Self::UpstreamProcessingTime`], readably.
    UpstreamProcessingTimeHuman,
    /// `upstream_response_time`: from the upstream's response header to the
    /// end of its body.
    UpstreamResponseTime,
    /// [`Self::UpstreamResponseTime`], readably.
    UpstreamResponseTimeHuman,
    /// `upstream_first_body_time`: from the upstream connection to the first
    /// chunk of its response body.
    UpstreamFirstBodyTime,
    /// [`Self::UpstreamFirstBodyTime`], readably.
    UpstreamFirstBodyTimeHuman,
    /// `upstream_tcp_connect_time`: the TCP connect to the upstream.
    UpstreamTcpConnectTime,
    /// [`Self::UpstreamTcpConnectTime`], readably.
    UpstreamTcpConnectTimeHuman,
    /// `upstream_tls_handshake_time`: the TLS handshake with the upstream.
    UpstreamTlsHandshakeTime,
    /// [`Self::UpstreamTlsHandshakeTime`], readably.
    UpstreamTlsHandshakeTimeHuman,
    /// `upstream_connect_offload_wait_time`: the wait for an offload thread
    /// before connecting.
    UpstreamConnectOffloadWaitTime,
    /// [`Self::UpstreamConnectOffloadWaitTime`], readably.
    UpstreamConnectOffloadWaitTimeHuman,
    /// `upstream_connection_time`: the age of the upstream connection.
    UpstreamConnectionTime,
    /// [`Self::UpstreamConnectionTime`], readably.
    UpstreamConnectionTimeHuman,
    /// `connection_time`: the age of the downstream connection.
    ConnectionTime,
    /// [`Self::ConnectionTime`], readably.
    ConnectionTimeHuman,
    /// `location`: the name of the matched location.
    Location,
    /// `connection_reused`: `true` when the downstream connection already
    /// served an earlier request.
    ConnectionReused,
    /// `tls_version`: the downstream TLS version.
    TlsVersion,
    /// `tls_cipher`: the downstream TLS cipher.
    TlsCipher,
    /// `tls_server_name`: the server name (SNI) the client sent in the
    /// TLS handshake.
    TlsServerName,
    /// `tls_client_subject`: the subject of the certificate the client
    /// showed.
    TlsClientSubject,
    /// `tls_client_fingerprint`: the SHA-256 of the certificate the client
    /// showed.
    TlsClientFingerprint,
    /// `tls_client_serial`: the serial number of the certificate the client
    /// showed.
    TlsClientSerial,
    /// `tls_client_verified`: `true` or `false`, whether the client showed a
    /// certificate.
    TlsClientVerified,
    /// `ja4`: the client's JA4 fingerprint.
    Ja4,
    /// `ja4_r`: JA4_r, the sorted cipher and extension lists instead of
    /// their hashes.
    #[strum(serialize = "ja4_r")]
    Ja4R,
    /// `ja4_o`: JA4_o, hashed over the lists in the order the client sent
    /// them.
    #[strum(serialize = "ja4_o")]
    Ja4O,
    /// `ja4_ro`: JA4_ro, the lists in the order sent, unhashed.
    #[strum(serialize = "ja4_ro")]
    Ja4Ro,
    /// `tls_handshake_time`: the downstream TLS handshake, on the first
    /// request of a connection.
    TlsHandshakeTime,
    /// [`Self::TlsHandshakeTime`], readably.
    TlsHandshakeTimeHuman,
    /// `compression_time`: the time spent compressing the response.
    CompressionTime,
    /// [`Self::CompressionTime`], readably.
    CompressionTimeHuman,
    /// `compression_ratio`: input bytes over output bytes, one decimal.
    CompressionRatio,
    /// `cache_lookup_time`: the cache lookup.
    CacheLookupTime,
    /// [`Self::CacheLookupTime`], readably.
    CacheLookupTimeHuman,
    /// `cache_lock_time`: the wait for a cache lock.
    CacheLockTime,
    /// [`Self::CacheLockTime`], readably.
    CacheLockTimeHuman,
    /// `service_time`: from the start of the request to the log line.
    ServiceTime,
    /// [`Self::ServiceTime`], readably.
    ServiceTimeHuman,
    /// `proxy_protocol_alpn`: ALPN from inbound PROXY protocol v2 TLV.
    ProxyProtocolAlpn,
    /// `proxy_protocol_authority`: authority/SNI from inbound PROXY protocol v2 TLV.
    ProxyProtocolAuthority,
    /// `proxy_protocol_unique_id`: unique connection ID from inbound PROXY protocol v2 TLV.
    ProxyProtocolUniqueId,
    /// `proxy_protocol_netns`: network namespace from inbound PROXY protocol v2 TLV.
    ProxyProtocolNetns,
    /// `proxy_protocol_tls_version`: TLS version from inbound PROXY protocol v2 SSL sub-TLV.
    ProxyProtocolTlsVersion,
    /// `proxy_protocol_tls_cn`: client certificate CN from inbound PROXY protocol v2 SSL sub-TLV.
    ProxyProtocolTlsCn,
    /// `proxy_protocol_tls_cipher`: TLS cipher from inbound PROXY protocol v2 SSL sub-TLV.
    ProxyProtocolTlsCipher,
    /// `proxy_protocol_aws_vpce_id`: AWS VPC Endpoint ID from inbound PROXY protocol v2 AWS TLV.
    ProxyProtocolAwsVpceId,
    /// `llm_model`: requested LLM model extracted from the request.
    LlmModel,
    /// `llm_prompt_tokens`: prompt/input tokens reported by an upstream LLM.
    LlmPromptTokens,
    /// `llm_completion_tokens`: completion/output tokens reported by an upstream LLM.
    LlmCompletionTokens,
    /// `llm_total_tokens`: total tokens reported by an upstream LLM.
    LlmTotalTokens,
}

impl super::Ctx {
    /// Appends a formatted value to the provided log buffer based on the given key.
    /// Handles various metrics including connection info, timing data, and TLS details.
    ///
    /// Resolves `key` on every call; a caller that knows the key ahead of
    /// time (the access log format) should parse it into a [`CtxLogField`]
    /// once and use [`Ctx::append_log_field`](super::Ctx::append_log_field).
    ///
    /// # Arguments
    /// * `buf` - The BytesMut buffer to append the value to.
    /// * `key` - The key identifying which state value to format and append.
    #[inline]
    pub fn append_log_value(&self, buf: &mut BytesMut, key: &str) {
        // Unknown keys append nothing.
        if let Ok(field) = key.parse::<CtxLogField>() {
            self.append_log_field(buf, field);
        }
    }

    /// Appends the value of `field` to the log buffer.
    pub fn append_log_field(&self, buf: &mut BytesMut, field: CtxLogField) {
        fn append_pp_tlv<'a>(
            buf: &mut BytesMut,
            tlvs: Option<&'a ProxyProtocolTlvs>,
            pick: impl FnOnce(&'a ProxyProtocolTlvs) -> Option<&'a str>,
        ) {
            if let Some(value) = tlvs.and_then(pick) {
                buf.extend_from_slice(value.as_bytes());
            }
        }
        // A macro to simplify formatting and appending optional time values.
        macro_rules! append_time {
            // Append raw milliseconds.
            ($val:expr) => {
                if let Some(ms) = $val {
                    buf.extend(itoa::Buffer::new().format(ms).as_bytes());
                }
            };
            // Append human-readable formatted time.
            ($val:expr, human) => {
                if let Some(ms) = $val {
                    format_duration(buf, ms as u64);
                }
            };
        }

        match field {
            CtxLogField::ConnectionId => {
                buf.extend(itoa::Buffer::new().format(self.conn.id).as_bytes());
            },
            CtxLogField::UpstreamReused => {
                if self.upstream.reused {
                    buf.extend(b"true");
                } else {
                    buf.extend(b"false");
                }
            },
            CtxLogField::UpstreamStatus => {
                if let Some(status) = &self.upstream.status {
                    buf.extend_from_slice(status.as_str().as_bytes());
                } else {
                    buf.extend_from_slice(b"-");
                }
            },
            CtxLogField::UpstreamAddr => {
                buf.extend(self.upstream.address.as_bytes())
            },
            CtxLogField::UpstreamName => {
                buf.extend(self.upstream.name.as_bytes())
            },
            CtxLogField::Processing => buf.extend(
                itoa::Buffer::new()
                    .format(self.state.processing_count)
                    .as_bytes(),
            ),
            CtxLogField::UpstreamConnected => {
                if let Some(value) = self.upstream.connected_count {
                    buf.extend(itoa::Buffer::new().format(value).as_bytes());
                }
            },

            // Timing fields
            CtxLogField::UpstreamConnectTime => {
                append_time!(self.get_upstream_connect_time())
            },
            CtxLogField::UpstreamConnectTimeHuman => {
                append_time!(self.get_upstream_connect_time(), human)
            },

            CtxLogField::UpstreamProcessingTime => {
                append_time!(self.get_upstream_processing_time())
            },
            CtxLogField::UpstreamProcessingTimeHuman => {
                append_time!(self.get_upstream_processing_time(), human)
            },
            CtxLogField::UpstreamResponseTime => {
                append_time!(self.get_upstream_response_time())
            },
            CtxLogField::UpstreamResponseTimeHuman => {
                append_time!(self.get_upstream_response_time(), human)
            },
            CtxLogField::UpstreamFirstBodyTime => {
                append_time!(self.get_upstream_first_body_time())
            },
            CtxLogField::UpstreamFirstBodyTimeHuman => {
                append_time!(self.get_upstream_first_body_time(), human)
            },
            CtxLogField::UpstreamTcpConnectTime => {
                append_time!(self.timing.upstream_tcp_connect)
            },
            CtxLogField::UpstreamTcpConnectTimeHuman => {
                append_time!(self.timing.upstream_tcp_connect, human)
            },
            CtxLogField::UpstreamTlsHandshakeTime => {
                append_time!(self.timing.upstream_tls_handshake)
            },
            CtxLogField::UpstreamTlsHandshakeTimeHuman => {
                append_time!(self.timing.upstream_tls_handshake, human)
            },
            CtxLogField::UpstreamConnectOffloadWaitTime => {
                append_time!(self.timing.upstream_connect_offload_wait)
            },
            CtxLogField::UpstreamConnectOffloadWaitTimeHuman => {
                append_time!(self.timing.upstream_connect_offload_wait, human)
            },
            CtxLogField::UpstreamConnectionTime => {
                append_time!(self.timing.upstream_connection_duration)
            },
            CtxLogField::UpstreamConnectionTimeHuman => {
                append_time!(self.timing.upstream_connection_duration, human)
            },
            CtxLogField::ConnectionTime => {
                append_time!(Some(self.timing.resolved_connection_duration()))
            },
            CtxLogField::ConnectionTimeHuman => {
                append_time!(
                    Some(self.timing.resolved_connection_duration()),
                    human
                )
            },

            // Other fields
            CtxLogField::Location => {
                if !self.upstream.location.is_empty() {
                    buf.extend(self.upstream.location.as_bytes())
                }
            },
            CtxLogField::ConnectionReused => {
                if self.conn.reused {
                    buf.extend(b"true");
                } else {
                    buf.extend(b"false");
                }
            },
            CtxLogField::TlsVersion => {
                if let Some(value) = &self.conn.tls_version {
                    buf.extend(value.as_bytes());
                }
            },
            CtxLogField::TlsCipher => {
                if let Some(value) = &self.conn.tls_cipher {
                    buf.extend(value.as_bytes());
                }
            },
            CtxLogField::TlsServerName => {
                if let Some(value) = &self.conn.tls_server_name {
                    buf.extend(value.as_bytes());
                }
            },
            CtxLogField::TlsClientSubject => {
                if let Some(cert) = &self.conn.tls_client_cert {
                    buf.extend(cert.subject.as_bytes());
                }
            },
            CtxLogField::TlsClientFingerprint => {
                if let Some(cert) = &self.conn.tls_client_cert {
                    buf.extend(cert.fingerprint.as_bytes());
                }
            },
            CtxLogField::TlsClientSerial => {
                if let Some(cert) = &self.conn.tls_client_cert {
                    buf.extend(cert.serial.as_bytes());
                }
            },
            CtxLogField::TlsClientVerified => {
                if self.conn.tls_client_cert.is_some() {
                    buf.extend(b"true");
                } else {
                    buf.extend(b"false");
                }
            },
            CtxLogField::Ja4 => {
                if let Some(fingerprint) = &self.conn.ja4 {
                    buf.extend(fingerprint.ja4().as_bytes());
                }
            },
            CtxLogField::Ja4R => {
                if let Some(fingerprint) = &self.conn.ja4 {
                    buf.extend(fingerprint.ja4_r().as_bytes());
                }
            },
            CtxLogField::Ja4O => {
                if let Some(fingerprint) = &self.conn.ja4 {
                    buf.extend(fingerprint.ja4_o().as_bytes());
                }
            },
            CtxLogField::Ja4Ro => {
                if let Some(fingerprint) = &self.conn.ja4 {
                    buf.extend(fingerprint.ja4_ro().as_bytes());
                }
            },
            CtxLogField::TlsHandshakeTime => {
                append_time!(self.timing.tls_handshake)
            },
            CtxLogField::TlsHandshakeTimeHuman => {
                append_time!(self.timing.tls_handshake, human)
            },
            CtxLogField::CompressionTime => {
                if let Some(feature) = &self.features
                    && let Some(value) = &feature.compression_stat
                {
                    append_time!(Some(value.duration.as_millis() as u64))
                }
            },
            CtxLogField::CompressionTimeHuman => {
                if let Some(feature) = &self.features
                    && let Some(value) = &feature.compression_stat
                {
                    append_time!(Some(value.duration.as_millis() as u64), human)
                }
            },
            CtxLogField::CompressionRatio => {
                if let Some(feature) = &self.features
                    && let Some(value) = &feature.compression_stat
                {
                    // One decimal place without allocating via `format!`.
                    let tenths = (value.ratio() * 10.0).round() as u64;
                    buf.extend(
                        itoa::Buffer::new().format(tenths / 10).as_bytes(),
                    );
                    buf.extend_from_slice(b".");
                    buf.extend(
                        itoa::Buffer::new().format(tenths % 10).as_bytes(),
                    );
                }
            },
            CtxLogField::CacheLookupTime => {
                append_time!(self.timing.cache_lookup)
            },
            CtxLogField::CacheLookupTimeHuman => {
                append_time!(self.timing.cache_lookup, human)
            },
            CtxLogField::CacheLockTime => {
                append_time!(self.timing.cache_lock)
            },
            CtxLogField::CacheLockTimeHuman => {
                append_time!(self.timing.cache_lock, human)
            },
            CtxLogField::ServiceTime => {
                append_time!(Some(self.timing.elapsed().as_millis()))
            },
            CtxLogField::ServiceTimeHuman => {
                append_time!(Some(self.timing.elapsed().as_millis()), human)
            },
            CtxLogField::ProxyProtocolAlpn => append_pp_tlv(
                buf,
                self.conn.proxy_protocol_tlvs.as_deref(),
                |tlvs| tlvs.alpn.as_deref(),
            ),
            CtxLogField::ProxyProtocolAuthority => append_pp_tlv(
                buf,
                self.conn.proxy_protocol_tlvs.as_deref(),
                |tlvs| tlvs.authority.as_deref(),
            ),
            CtxLogField::ProxyProtocolUniqueId => append_pp_tlv(
                buf,
                self.conn.proxy_protocol_tlvs.as_deref(),
                |tlvs| tlvs.unique_id.as_deref(),
            ),
            CtxLogField::ProxyProtocolNetns => append_pp_tlv(
                buf,
                self.conn.proxy_protocol_tlvs.as_deref(),
                |tlvs| tlvs.netns.as_deref(),
            ),
            CtxLogField::ProxyProtocolTlsVersion => append_pp_tlv(
                buf,
                self.conn.proxy_protocol_tlvs.as_deref(),
                |tlvs| tlvs.tls_version.as_deref(),
            ),
            CtxLogField::ProxyProtocolTlsCn => append_pp_tlv(
                buf,
                self.conn.proxy_protocol_tlvs.as_deref(),
                |tlvs| tlvs.tls_cn.as_deref(),
            ),
            CtxLogField::ProxyProtocolTlsCipher => append_pp_tlv(
                buf,
                self.conn.proxy_protocol_tlvs.as_deref(),
                |tlvs| tlvs.tls_cipher.as_deref(),
            ),
            CtxLogField::ProxyProtocolAwsVpceId => append_pp_tlv(
                buf,
                self.conn.proxy_protocol_tlvs.as_deref(),
                |tlvs| tlvs.aws_vpce_id.as_deref(),
            ),
            CtxLogField::LlmModel => {
                if let Some(model) =
                    self.features.as_ref().and_then(|f| f.llm_model.as_deref())
                {
                    buf.extend(model.as_bytes());
                }
            },
            CtxLogField::LlmPromptTokens => {
                if let Some(v) = self
                    .features
                    .as_ref()
                    .and_then(|f| f.llm_usage)
                    .and_then(|u| u.prompt_tokens)
                {
                    buf.extend(itoa::Buffer::new().format(v).as_bytes());
                }
            },
            CtxLogField::LlmCompletionTokens => {
                if let Some(v) = self
                    .features
                    .as_ref()
                    .and_then(|f| f.llm_usage)
                    .and_then(|u| u.completion_tokens)
                {
                    buf.extend(itoa::Buffer::new().format(v).as_bytes());
                }
            },
            CtxLogField::LlmTotalTokens => {
                if let Some(v) = self
                    .features
                    .as_ref()
                    .and_then(|f| f.llm_usage)
                    .and_then(|u| u.total_tokens)
                {
                    buf.extend(itoa::Buffer::new().format(v).as_bytes());
                }
            },
        }
    }

    /// Generates a Server-Timing header value based on the context's timing metrics.
    ///
    /// The Server-Timing header allows servers to communicate performance metrics
    /// about the request-response cycle to the client. This implementation includes
    /// various timing metrics like connection time, processing time, and cache operations.
    ///
    /// Returns a String containing the formatted Server-Timing header value.
    pub fn generate_server_timing(&self) -> String {
        let mut timing_str = String::with_capacity(200);
        // Flag to track if this is the first timing entry, to handle commas correctly.
        let mut first = true;

        // Macro to add a timing entry to the string.
        macro_rules! add_timing {
            ($name:expr, $dur:expr) => {
                if !first {
                    timing_str.push_str(", ");
                }
                // Ignore the write! result as it's unlikely to fail with a String.
                let _ = write!(&mut timing_str, "{};dur={}", $name, $dur);
                first = false;
            };
        }

        // Aggregate and add upstream timings.
        let mut upstream_time = 0;
        if let Some(time) = self.get_upstream_connect_time() {
            upstream_time += time;
            add_timing!("upstream.connect", time);
        }
        if let Some(time) = self.get_upstream_processing_time() {
            upstream_time += time;
            add_timing!("upstream.processing", time);
        }
        if upstream_time > 0 {
            add_timing!("upstream", upstream_time);
        }

        // Aggregate and add cache timings.
        let mut cache_time = 0;
        if let Some(time) = self.timing.cache_lookup {
            cache_time += time;
            add_timing!("cache.lookup", time);
        }
        if let Some(time) = self.timing.cache_lock {
            cache_time += time;
            add_timing!("cache.lock", time);
        }
        if cache_time > 0 {
            add_timing!("cache", cache_time);
        }

        // Aggregate and add plugin timings.
        if let Some(features) = &self.features
            && let Some(times) = &features.plugin_processing_times
        {
            let mut plugin_time: u32 = 0;
            for (name, time) in times {
                if *time == 0 {
                    continue;
                }
                plugin_time += time;
                // Write directly into the shared buffer — avoid a per-plugin
                // temporary `"plugin." + name` String.
                if !first {
                    timing_str.push_str(", ");
                }
                let _ = write!(&mut timing_str, "plugin.{name};dur={time}");
                first = false;
            }
            if plugin_time > 0 {
                add_timing!("plugin", plugin_time);
            }
        }

        // Add the total service time, which is always present.
        let service_time = self.timing.elapsed().as_millis();
        // Add a separator if other timings were already added.
        if !first {
            timing_str.push_str(", ");
        }
        // Write the final timing directly.
        let _ = write!(&mut timing_str, "total;dur={}", service_time);

        timing_str
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Ja4Fingerprint;
    use crate::ctx::{CompressionStat, Ctx, TlsClientCert};
    use http::StatusCode;
    use pretty_assertions::assert_eq;
    use std::sync::Arc;
    use std::time::Duration;

    /// The certificate of a client in the access log, and that there is
    /// nothing to print without one.
    #[test]
    fn test_tls_client_cert_log_fields() {
        let mut ctx = Ctx::new();
        let print = |ctx: &Ctx, key: &str| {
            let mut buf = BytesMut::new();
            ctx.append_log_value(&mut buf, key);
            String::from_utf8_lossy(&buf).to_string()
        };
        assert_eq!("", print(&ctx, "tls_server_name"));
        assert_eq!("", print(&ctx, "tls_client_subject"));
        assert_eq!("false", print(&ctx, "tls_client_verified"));
        ctx.conn.tls_server_name = Some(Arc::from("a.example.com"));
        ctx.conn.tls_client_cert = Some(Arc::new(TlsClientCert {
            subject: "O=Example, CN=device-42".to_string(),
            fingerprint: "b545db7a".to_string(),
            serial: "3429".to_string(),
        }));
        assert_eq!("a.example.com", print(&ctx, "tls_server_name"));
        assert_eq!(
            "O=Example, CN=device-42",
            print(&ctx, "tls_client_subject")
        );
        assert_eq!("b545db7a", print(&ctx, "tls_client_fingerprint"));
        assert_eq!("3429", print(&ctx, "tls_client_serial"));
        assert_eq!("true", print(&ctx, "tls_client_verified"));
    }

    /// Every log field name round-trips through the enum, and the two
    /// entry points agree.
    #[test]
    fn test_ctx_log_field_names() {
        for (name, field) in [
            ("connection_id", CtxLogField::ConnectionId),
            (
                "upstream_tcp_connect_time_human",
                CtxLogField::UpstreamTcpConnectTimeHuman,
            ),
            (
                "upstream_connect_offload_wait_time",
                CtxLogField::UpstreamConnectOffloadWaitTime,
            ),
            ("tls_version", CtxLogField::TlsVersion),
            ("tls_server_name", CtxLogField::TlsServerName),
            ("tls_client_subject", CtxLogField::TlsClientSubject),
            ("tls_client_fingerprint", CtxLogField::TlsClientFingerprint),
            ("tls_client_serial", CtxLogField::TlsClientSerial),
            ("tls_client_verified", CtxLogField::TlsClientVerified),
            ("ja4", CtxLogField::Ja4),
            ("ja4_r", CtxLogField::Ja4R),
            ("ja4_o", CtxLogField::Ja4O),
            ("ja4_ro", CtxLogField::Ja4Ro),
            ("compression_ratio", CtxLogField::CompressionRatio),
            ("service_time_human", CtxLogField::ServiceTimeHuman),
            ("proxy_protocol_alpn", CtxLogField::ProxyProtocolAlpn),
            (
                "proxy_protocol_authority",
                CtxLogField::ProxyProtocolAuthority,
            ),
            (
                "proxy_protocol_unique_id",
                CtxLogField::ProxyProtocolUniqueId,
            ),
            ("proxy_protocol_netns", CtxLogField::ProxyProtocolNetns),
            (
                "proxy_protocol_tls_version",
                CtxLogField::ProxyProtocolTlsVersion,
            ),
            ("proxy_protocol_tls_cn", CtxLogField::ProxyProtocolTlsCn),
            (
                "proxy_protocol_tls_cipher",
                CtxLogField::ProxyProtocolTlsCipher,
            ),
            (
                "proxy_protocol_aws_vpce_id",
                CtxLogField::ProxyProtocolAwsVpceId,
            ),
        ] {
            assert_eq!(Ok(field), name.parse::<CtxLogField>(), "{name}");
            assert_eq!(name, field.to_string());
        }
        assert_eq!(true, "unknown_key".parse::<CtxLogField>().is_err());

        let mut ctx = Ctx::new();
        ctx.conn.id = 7;
        let mut by_name = BytesMut::new();
        ctx.append_log_value(&mut by_name, "connection_id");
        let mut by_field = BytesMut::new();
        ctx.append_log_field(&mut by_field, CtxLogField::ConnectionId);
        assert_eq!(b"7", by_name.as_ref());
        assert_eq!(by_name, by_field);
    }

    /// The JA4 fields print the connection's fingerprint in each form,
    /// and nothing when there is none.
    #[test]
    fn test_ja4_log_fields() {
        let mut ctx = Ctx::new();
        let value = |ctx: &Ctx, key: &str| {
            let mut buf = BytesMut::new();
            ctx.append_log_value(&mut buf, key);
            String::from_utf8(buf.to_vec()).unwrap()
        };
        assert_eq!("", value(&ctx, "ja4"));
        let fingerprint = Ja4Fingerprint::from_client_hello(
            &crate::ja4::testing::spec_example_body(),
        )
        .unwrap();
        ctx.conn.ja4 = Some(Arc::new(fingerprint.clone()));
        assert_eq!("t13d1516h2_8daaf6152771_e5627efa2ab1", value(&ctx, "ja4"));
        assert_eq!(fingerprint.ja4_r(), value(&ctx, "ja4_r"));
        assert_eq!(fingerprint.ja4_o(), value(&ctx, "ja4_o"));
        assert_eq!(fingerprint.ja4_ro(), value(&ctx, "ja4_ro"));
    }

    /// Tests the `append_log_value` function with a wider range of keys and edge cases.
    #[test]
    fn test_append_log_value_coverage() {
        let mut ctx = Ctx::new();
        // Test an unknown key, should do nothing.
        let mut buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "unknown_key");
        assert!(buf.is_empty(), "Unknown key should not append anything");

        // Test boolean values
        buf = BytesMut::new();
        ctx.conn.reused = true;
        ctx.append_log_value(&mut buf, "connection_reused");
        assert_eq!(&buf[..], b"true");

        // Test optional string values
        ctx.conn.tls_version = Some("TLSv1.3".into());
        buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "tls_version");
        assert_eq!(&buf[..], b"TLSv1.3");

        // Test service_time calculation
        std::thread::sleep(Duration::from_millis(25));
        buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "service_time");
        let service_time: u64 =
            std::str::from_utf8(&buf[..]).unwrap().parse().unwrap();
        assert!(service_time >= 10, "Service time should be at least 10ms");
    }

    /// The original `test_generate_server_timing` is good, but this version
    /// is slightly more robust to minor timing variations.
    #[test]
    fn test_generate_server_timing() {
        let mut ctx = Ctx::new();
        ctx.timing.upstream_connect = Some(1);
        ctx.timing.upstream_processing = Some(2);
        ctx.timing.cache_lookup = Some(6);
        ctx.timing.cache_lock = Some(7);
        ctx.add_plugin_processing_time(&Arc::from("plugin1"), 100);

        let timing_header = ctx.generate_server_timing();

        // Check for the presence of each expected component.
        assert!(timing_header.contains("upstream.connect;dur=1"));
        assert!(timing_header.contains("upstream.processing;dur=2"));
        assert!(timing_header.contains("upstream;dur=3"));
        assert!(timing_header.contains("cache.lookup;dur=6"));
        assert!(timing_header.contains("cache.lock;dur=7"));
        assert!(timing_header.contains("cache;dur=13"));
        assert!(timing_header.contains("plugin.plugin1;dur=100"));
        assert!(timing_header.contains("plugin;dur=100"));
        assert!(timing_header.contains("total;dur="));
    }

    #[test]
    fn test_state() {
        let mut ctx = Ctx::new();

        let mut buf = BytesMut::new();
        ctx.conn.id = 10;
        ctx.append_log_value(&mut buf, "connection_id");
        assert_eq!(b"10", buf.as_ref());

        buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "upstream_reused");
        assert_eq!(b"false", buf.as_ref());

        buf = BytesMut::new();
        ctx.upstream.reused = true;
        ctx.append_log_value(&mut buf, "upstream_reused");
        assert_eq!(b"true", buf.as_ref());

        buf = BytesMut::new();
        ctx.upstream.address = "192.168.1.1:80".into();
        ctx.append_log_value(&mut buf, "upstream_addr");
        assert_eq!(b"192.168.1.1:80", buf.as_ref());

        let first_default = Ctx::default();
        let second_default = Ctx::default();
        assert_eq!(
            true,
            Arc::ptr_eq(
                &first_default.upstream.address,
                &second_default.upstream.address
            )
        );
        assert_eq!(
            true,
            Arc::ptr_eq(
                &first_default.upstream.location,
                &first_default.upstream.name
            )
        );

        buf = BytesMut::new();
        ctx.upstream.name = "standby".into();
        ctx.append_log_value(&mut buf, "upstream_name");
        assert_eq!(b"standby", buf.as_ref());

        buf = BytesMut::new();
        ctx.upstream.status = Some(StatusCode::CREATED);
        ctx.append_log_value(&mut buf, "upstream_status");
        assert_eq!(b"201", buf.as_ref());

        buf = BytesMut::new();
        ctx.state.processing_count = 10;
        ctx.append_log_value(&mut buf, "processing");
        assert_eq!(b"10", buf.as_ref());

        buf = BytesMut::new();
        ctx.timing.upstream_connect = Some(1);
        ctx.append_log_value(&mut buf, "upstream_connect_time");
        assert_eq!(b"1", buf.as_ref());

        buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "upstream_connect_time_human");
        assert_eq!(b"1ms", buf.as_ref());

        buf = BytesMut::new();
        ctx.upstream.connected_count = Some(30);
        ctx.append_log_value(&mut buf, "upstream_connected");
        assert_eq!(b"30", buf.as_ref());

        buf = BytesMut::new();
        ctx.timing.upstream_processing = Some(2);
        ctx.append_log_value(&mut buf, "upstream_processing_time");
        assert_eq!(b"2", buf.as_ref());

        buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "upstream_processing_time_human");
        assert_eq!(b"2ms", buf.as_ref());

        buf = BytesMut::new();
        ctx.timing.upstream_response = Some(3);
        ctx.append_log_value(&mut buf, "upstream_response_time");
        assert_eq!(b"3", buf.as_ref());

        buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "upstream_response_time_human");
        assert_eq!(b"3ms", buf.as_ref());

        // never measured, or only begun (the start marker): no value
        buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "upstream_first_body_time");
        assert_eq!(b"", buf.as_ref());
        buf = BytesMut::new();
        ctx.timing.upstream_first_body = Some(-5);
        ctx.append_log_value(&mut buf, "upstream_first_body_time");
        assert_eq!(b"", buf.as_ref());

        buf = BytesMut::new();
        ctx.timing.upstream_first_body = Some(1250);
        ctx.append_log_value(&mut buf, "upstream_first_body_time");
        assert_eq!(b"1250", buf.as_ref());

        buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "upstream_first_body_time_human");
        assert_eq!(b"1.2s", buf.as_ref());

        buf = BytesMut::new();
        ctx.timing.upstream_tcp_connect = Some(100);
        ctx.append_log_value(&mut buf, "upstream_tcp_connect_time");
        assert_eq!(b"100", buf.as_ref());

        buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "upstream_tcp_connect_time_human");
        assert_eq!(b"100ms", buf.as_ref());

        buf = BytesMut::new();
        ctx.timing.upstream_tls_handshake = Some(110);
        ctx.append_log_value(&mut buf, "upstream_tls_handshake_time");
        assert_eq!(b"110", buf.as_ref());

        buf = BytesMut::new();
        ctx.timing.upstream_connect_offload_wait = Some(3);
        ctx.append_log_value(&mut buf, "upstream_connect_offload_wait_time");
        assert_eq!(b"3", buf.as_ref());
        buf = BytesMut::new();
        ctx.append_log_value(
            &mut buf,
            "upstream_connect_offload_wait_time_human",
        );
        assert_eq!(b"3ms", buf.as_ref());

        buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "upstream_tls_handshake_time_human");
        assert_eq!(b"110ms", buf.as_ref());

        buf = BytesMut::new();
        ctx.timing.upstream_connection_duration = Some(120);
        ctx.append_log_value(&mut buf, "upstream_connection_time");
        assert_eq!(b"120", buf.as_ref());

        buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "upstream_connection_time_human");
        assert_eq!(b"120ms", buf.as_ref());

        buf = BytesMut::new();
        ctx.upstream.location = "pingap".to_string().into();
        ctx.append_log_value(&mut buf, "location");
        assert_eq!(b"pingap", buf.as_ref());

        buf = BytesMut::new();
        ctx.timing.connection_duration = 4;
        ctx.append_log_value(&mut buf, "connection_time");
        assert_eq!(b"4", buf.as_ref());

        buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "connection_time_human");
        assert_eq!(b"4ms", buf.as_ref());

        buf = BytesMut::new();
        ctx.conn.reused = false;
        ctx.append_log_value(&mut buf, "connection_reused");
        assert_eq!(b"false", buf.as_ref());

        buf = BytesMut::new();
        ctx.conn.reused = true;
        ctx.append_log_value(&mut buf, "connection_reused");
        assert_eq!(b"true", buf.as_ref());

        buf = BytesMut::new();
        ctx.conn.tls_version = Some("TLSv1.3".into());
        ctx.append_log_value(&mut buf, "tls_version");
        assert_eq!(b"TLSv1.3", buf.as_ref());

        buf = BytesMut::new();
        ctx.conn.tls_cipher =
            Some("ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".into());
        ctx.append_log_value(&mut buf, "tls_cipher");
        assert_eq!(b"ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", buf.as_ref());

        buf = BytesMut::new();
        ctx.timing.tls_handshake = Some(101);
        ctx.append_log_value(&mut buf, "tls_handshake_time");
        assert_eq!(b"101", buf.as_ref());

        buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "tls_handshake_time_human");
        assert_eq!(b"101ms", buf.as_ref());

        {
            let features = ctx.features.get_or_insert_default();
            features.compression_stat = Some(CompressionStat {
                in_bytes: 1024,
                out_bytes: 500,
                duration: Duration::from_millis(5),
                ..Default::default()
            })
        }

        buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "compression_time");
        assert_eq!(b"5", buf.as_ref());

        buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "compression_time_human");
        assert_eq!(b"5ms", buf.as_ref());

        buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "compression_ratio");
        assert_eq!(b"2.0", buf.as_ref());

        buf = BytesMut::new();
        ctx.timing.cache_lookup = Some(6);
        ctx.append_log_value(&mut buf, "cache_lookup_time");
        assert_eq!(b"6", buf.as_ref());

        buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "cache_lookup_time_human");
        assert_eq!(b"6ms", buf.as_ref());

        buf = BytesMut::new();
        ctx.timing.cache_lock = Some(7);
        ctx.append_log_value(&mut buf, "cache_lock_time");
        assert_eq!(b"7", buf.as_ref());

        buf = BytesMut::new();
        ctx.append_log_value(&mut buf, "cache_lock_time_human");
        assert_eq!(b"7ms", buf.as_ref());
    }

    #[test]
    fn test_proxy_protocol_tlv_log_fields() {
        let mut ctx = Ctx::new();
        let print = |ctx: &Ctx, key: &str| {
            let mut buf = BytesMut::new();
            ctx.append_log_value(&mut buf, key);
            String::from_utf8_lossy(&buf).to_string()
        };
        for key in [
            "proxy_protocol_alpn",
            "proxy_protocol_authority",
            "proxy_protocol_unique_id",
            "proxy_protocol_netns",
            "proxy_protocol_tls_version",
            "proxy_protocol_tls_cn",
            "proxy_protocol_tls_cipher",
            "proxy_protocol_aws_vpce_id",
        ] {
            assert_eq!("", print(&ctx, key), "{key}");
        }

        ctx.conn.proxy_protocol_tlvs =
            Some(Arc::new(crate::ProxyProtocolTlvs {
                alpn: Some("h2".to_string()),
                authority: Some("app.example.com".to_string()),
                unique_id: Some("conn-42".to_string()),
                netns: Some("prod".to_string()),
                tls_version: Some("TLSv1.3".to_string()),
                tls_cn: Some("client.example".to_string()),
                tls_cipher: Some("TLS_AES_256_GCM_SHA384".to_string()),
                aws_vpce_id: Some("vpce-1234".to_string()),
                custom: vec![],
            }));
        assert_eq!("h2", print(&ctx, "proxy_protocol_alpn"));
        assert_eq!("app.example.com", print(&ctx, "proxy_protocol_authority"));
        assert_eq!("conn-42", print(&ctx, "proxy_protocol_unique_id"));
        assert_eq!("prod", print(&ctx, "proxy_protocol_netns"));
        assert_eq!("TLSv1.3", print(&ctx, "proxy_protocol_tls_version"));
        assert_eq!("client.example", print(&ctx, "proxy_protocol_tls_cn"));
        assert_eq!(
            "TLS_AES_256_GCM_SHA384",
            print(&ctx, "proxy_protocol_tls_cipher")
        );
        assert_eq!("vpce-1234", print(&ctx, "proxy_protocol_aws_vpce_id"));
    }
}
