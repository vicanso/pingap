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

//! Outbound and inbound PROXY protocol v1/v2 wire codecs plus shared Layer 4
//! TCP and Unix socket-option connectors.
//!
//! A backend that reads the header (`listen ... proxy_protocol` of nginx,
//! `accept-proxy` of HAProxy) is told by it which client a connection is
//! made for, at the level of the connection: there is no HTTP header to
//! trust or to forge. On HTTP upstreams pingora lets a peer bring its own
//! [`Connect`](pingora::connectors::l4::Connect) (`PeerOptions::custom_l4`),
//! which [`ProxyProtocolConnector`] implements by delegating to
//! [`connect_l4_stream`].
//!
//! Pure inbound header wire parsing ([`parse_proxy_header`] and
//! [`read_proxy_header`]) lives here alongside outbound encoding so both
//! directions share constants and round-trip tests, while Pingora listener
//! hooks (`PreTls`, `ProxyProtocolApp`, `ProxyProtocolTlvStore`) remain in
//! `pingap-proxy`.

mod connector;
mod encode;
mod parse;
mod tlv;

pub use {connector::*, encode::*, parse::*, tlv::*};
