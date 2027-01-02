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

use super::encode::ProxyProtocolHeader;
use async_trait::async_trait;
use pingora::connectors::l4::Connect;
#[cfg(unix)]
use pingora::protocols::l4::ext::connect_uds;
use pingora::protocols::l4::ext::{
    TcpKeepalive, set_recv_buf, set_tcp_fastopen_connect, set_tcp_keepalive,
};
use pingora::protocols::l4::socket::SocketAddr as PeerAddr;
use pingora::protocols::l4::stream::Stream;
use pingora::{Error, ErrorType, OrErr, Result};
use std::io::{ErrorKind, IoSlice};
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::net::{TcpSocket, TcpStream};

/// Connected TCP or Unix domain stream returned by [`connect_l4_stream`],
/// preserving native `into_split()` for Layer 4 relays as well as conversion to
/// Pingora's [`Stream`].
#[derive(Debug)]
pub enum ConnectedL4Stream {
    /// Connected IPv4/IPv6 TCP stream with configured socket options applied.
    Tcp(TcpStream),
    /// Connected pathname Unix domain stream socket.
    #[cfg(unix)]
    Unix(UnixStream),
}

impl From<ConnectedL4Stream> for Stream {
    fn from(value: ConnectedL4Stream) -> Self {
        match value {
            ConnectedL4Stream::Tcp(stream) => stream.into(),
            #[cfg(unix)]
            ConnectedL4Stream::Unix(stream) => stream.into(),
        }
    }
}

/// Pre-connect and post-connect socket options for [`connect_l4_stream`].
#[derive(Debug, Default, Clone, Copy)]
pub struct L4ConnectOptions<'a> {
    /// Total deadline covering connect, option configuration, and initial writes.
    pub connection_timeout: Option<Duration>,
    /// Pre-connect receive buffer size (`SO_RCVBUF`) on `TcpSocket`.
    pub tcp_recv_buf: Option<usize>,
    /// Pre-connect TCP Fast Open (`TCP_FASTOPEN_CONNECT`) when initial bytes are written.
    pub tcp_fast_open: bool,
    /// Post-connect `TCP_NODELAY` setting on the connected `TcpStream`.
    pub tcp_nodelay: bool,
    /// Post-connect TCP keepalive parameters (`set_tcp_keepalive`) on `TcpStream`.
    pub tcp_keepalive: Option<&'a TcpKeepalive>,
}

impl From<ProxyProtocolConnectOptions> for L4ConnectOptions<'static> {
    fn from(value: ProxyProtocolConnectOptions) -> Self {
        Self {
            connection_timeout: value.connection_timeout,
            tcp_recv_buf: value.tcp_recv_buf,
            tcp_fast_open: value.tcp_fast_open,
            tcp_nodelay: false,
            tcp_keepalive: None,
        }
    }
}

/// What pingora's own connector takes from the peer for the socket it
/// opens. A connector that stands in for it is given the address and
/// nothing else, so these come with it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ProxyProtocolConnectOptions {
    /// How long connecting and sending the header may take.
    pub connection_timeout: Option<Duration>,
    /// The size of the receive buffer of the socket (`SO_RCVBUF`), where
    /// one is set.
    pub tcp_recv_buf: Option<usize>,
    /// Whether the connection is opened with TCP Fast Open.
    pub tcp_fast_open: bool,
}

/// Connects to a backend and writes a PROXY protocol header as the first
/// bytes of the connection.
#[derive(Debug)]
pub struct ProxyProtocolConnector {
    header: ProxyProtocolHeader,
    options: ProxyProtocolConnectOptions,
}

/// The failure of a connection attempt as pingora has it, which is what
/// says whether the request may go to another backend and what the client
/// is answered.
fn new_connect_error(e: std::io::Error, addr: &PeerAddr) -> Box<Error> {
    let etype = match e.kind() {
        ErrorKind::ConnectionRefused => ErrorType::ConnectRefused,
        ErrorKind::TimedOut => ErrorType::ConnectTimedout,
        ErrorKind::AddrNotAvailable
        | ErrorKind::PermissionDenied
        | ErrorKind::AddrInUse => ErrorType::InternalError,
        ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable => {
            ErrorType::ConnectNoRoute
        },
        _ => ErrorType::ConnectError,
    };
    Error::because(etype, format!("Fail to connect to {addr}"), e)
}

fn apply_pre_connect_tcp_options(
    socket: &TcpSocket,
    options: L4ConnectOptions<'_>,
    has_initial_bytes: bool,
) -> Result<()> {
    #[cfg(unix)]
    let raw = socket.as_raw_fd();
    #[cfg(windows)]
    let raw = socket.as_raw_socket();
    // On Linux `TCP_FASTOPEN_CONNECT` defers the SYN until the first `write()`.
    // Enabling it with an empty initial write would return early from `connect()`
    // on dead backends and stall server-speaks-first protocols.
    if options.tcp_fast_open && has_initial_bytes {
        set_tcp_fastopen_connect(raw)?;
    }
    if let Some(size) = options.tcp_recv_buf {
        set_recv_buf(raw, size)?;
    }
    Ok(())
}

fn apply_post_connect_tcp_options(
    stream: &TcpStream,
    options: L4ConnectOptions<'_>,
    addr: &PeerAddr,
) -> Result<()> {
    if options.tcp_nodelay {
        stream.set_nodelay(true).map_err(|e| {
            Error::because(
                ErrorType::ConnectError,
                format!("Fail to set nodelay on {addr}"),
                e,
            )
        })?;
    }
    if let Some(ka) = options.tcp_keepalive {
        set_tcp_keepalive(stream, ka).map_err(|e| {
            e.more_context(format!("Fail to set tcp keepalive on {addr}"))
        })?;
    }
    Ok(())
}

async fn write_all_vectored<W: AsyncWrite + Unpin>(
    writer: &mut W,
    segments: &[&[u8]],
) -> std::io::Result<()> {
    let mut idx = 0usize;
    while idx < segments.len() {
        let mut count = 0usize;
        let mut iov = [IoSlice::new(&[]); 4];
        while idx < segments.len() && count < iov.len() {
            if !segments[idx].is_empty() {
                iov[count] = IoSlice::new(segments[idx]);
                count += 1;
            }
            idx += 1;
        }
        let mut pending = &mut iov[..count];
        while !pending.is_empty() {
            let written = writer.write_vectored(pending).await?;
            if written == 0 {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "failed to write whole vectored buffer",
                ));
            }
            IoSlice::advance_slices(&mut pending, written);
        }
    }
    Ok(())
}

async fn connect_tcp_l4(
    inet: SocketAddr,
    addr: &PeerAddr,
    options: L4ConnectOptions<'_>,
    has_initial_bytes: bool,
) -> Result<TcpStream> {
    let socket = if inet.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .or_err(ErrorType::SocketError, "failed to create socket")
    .map_err(|e| {
        Error::because(
            ErrorType::InternalError,
            format!("Fail to connect to {addr}"),
            e,
        )
    })?;
    apply_pre_connect_tcp_options(&socket, options, has_initial_bytes)
        .map_err(|e| e.more_context(format!("Fail to connect to {addr}")))?;
    let stream = socket
        .connect(inet)
        .await
        .map_err(|e| new_connect_error(e, addr))?;
    apply_post_connect_tcp_options(&stream, options, addr)?;
    Ok(stream)
}

async fn connect_and_write_inner(
    addr: &PeerAddr,
    options: L4ConnectOptions<'_>,
    initial_writes: &[&[u8]],
) -> Result<ConnectedL4Stream> {
    let has_initial_bytes = initial_writes.iter().any(|s| !s.is_empty());
    let not_sent = |e: std::io::Error| {
        Error::because(
            ErrorType::ConnectError,
            format!("Fail to send initial bytes to {addr}"),
            e,
        )
    };
    match addr {
        PeerAddr::Inet(inet) => {
            let mut stream =
                connect_tcp_l4(*inet, addr, options, has_initial_bytes).await?;
            if has_initial_bytes {
                write_all_vectored(&mut stream, initial_writes)
                    .await
                    .map_err(not_sent)?;
            }
            Ok(ConnectedL4Stream::Tcp(stream))
        },
        #[cfg(unix)]
        PeerAddr::Unix(unix) => {
            let Some(path) = unix.as_pathname() else {
                return Error::e_explain(
                    ErrorType::InternalError,
                    format!("{addr} is not the path of a socket"),
                );
            };
            let mut stream = connect_uds(path).await?;
            if has_initial_bytes {
                write_all_vectored(&mut stream, initial_writes)
                    .await
                    .map_err(not_sent)?;
            }
            Ok(ConnectedL4Stream::Unix(stream))
        },
    }
}

/// Connects a TCP or Unix stream to `addr`, applies `options` before and after
/// `connect`, and writes all non-empty slices in `initial_writes` using vectored
/// I/O within `options.connection_timeout`.
pub async fn connect_l4_stream(
    addr: &PeerAddr,
    options: L4ConnectOptions<'_>,
    initial_writes: &[&[u8]],
) -> Result<ConnectedL4Stream> {
    within(
        options.connection_timeout,
        addr,
        connect_and_write_inner(addr, options, initial_writes),
    )
    .await
}

impl ProxyProtocolConnector {
    /// A connector that starts every connection with `header`.
    pub fn new(
        header: ProxyProtocolHeader,
        options: ProxyProtocolConnectOptions,
    ) -> Self {
        Self { header, options }
    }

    /// The header every connection of this connector starts with.
    pub fn header(&self) -> &[u8] {
        self.header.as_slice()
    }
}

/// `connecting` to `addr`, given up after `limit` where there is one.
async fn within<T>(
    limit: Option<Duration>,
    addr: &PeerAddr,
    connecting: impl Future<Output = Result<T>>,
) -> Result<T> {
    let Some(limit) = limit else {
        return connecting.await;
    };
    tokio::time::timeout(limit, connecting).await.map_err(|e| {
        Error::because(
            ErrorType::ConnectTimedout,
            format!("timeout {limit:?} connecting to server {addr}"),
            e,
        )
    })?
}

#[async_trait]
impl Connect for ProxyProtocolConnector {
    async fn connect(&self, addr: &PeerAddr) -> Result<Stream> {
        connect_l4_stream(
            addr,
            L4ConnectOptions::from(self.options),
            &[self.header.as_slice()],
        )
        .await
        .map(Stream::from)
    }
}

#[cfg(test)]
mod tests {
    use super::super::encode::{
        ProxyProtocolVersion, new_proxy_protocol_header,
    };
    use super::*;
    use pretty_assertions::assert_eq;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    fn addr(value: &str) -> SocketAddr {
        value.parse().unwrap()
    }

    /// The header is on the connection before anything the caller writes,
    /// and all of it.
    #[tokio::test]
    async fn test_connector_sends_the_header_first() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        for (version, tcp_fast_open) in [
            (ProxyProtocolVersion::V1, false),
            (ProxyProtocolVersion::V2, false),
            (ProxyProtocolVersion::V2, true),
        ] {
            let header = new_proxy_protocol_header(
                version,
                Some((addr("192.0.2.1:56324"), addr("198.51.100.1:443"))),
            );
            let connector = ProxyProtocolConnector::new(
                header,
                ProxyProtocolConnectOptions {
                    connection_timeout: Some(Duration::from_secs(5)),
                    tcp_recv_buf: Some(64 * 1024),
                    tcp_fast_open,
                },
            );
            assert_eq!(header, connector.header());
            let mut stream =
                match connector.connect(&PeerAddr::Inet(local)).await {
                    Ok(stream) => stream,
                    // A kernel that has fast open switched off for its
                    // clients refuses the option, to pingora's own
                    // connector as well: there is nothing to see here.
                    Err(e)
                        if tcp_fast_open
                            && e.to_string()
                                .contains("TCP_FASTOPEN_CONNECT") =>
                    {
                        continue;
                    },
                    Err(e) => panic!("{e}"),
                };
            stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            stream.flush().await.unwrap();
            drop(stream);

            let (mut accepted, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            accepted.read_to_end(&mut received).await.unwrap();
            let mut expected = header.to_vec();
            expected.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
            assert_eq!(expected, received);
        }
    }

    /// A backend that is not there is one that refused, as it is for
    /// pingora's own connector: the type of the error is what a retry and
    /// the answer to the client go by.
    #[tokio::test]
    async fn test_connector_errors() {
        // an address nothing listens on: bound, and given up again
        let unused = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap()
        };
        let connector = ProxyProtocolConnector::new(
            new_proxy_protocol_header(ProxyProtocolVersion::V2, None),
            ProxyProtocolConnectOptions::default(),
        );
        let error = connector
            .connect(&PeerAddr::Inet(unused))
            .await
            .err()
            .unwrap();
        assert_eq!(ErrorType::ConnectRefused, error.etype);
        assert_eq!(
            true,
            error.to_string().contains(&unused.to_string()),
            "{error}"
        );

        // A backend that does not answer in the time it is given: one
        // that timed out, and without a limit one that is waited for.
        let silent = PeerAddr::Inet(unused);
        let error = within(
            Some(Duration::from_millis(20)),
            &silent,
            std::future::pending::<Result<()>>(),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(ErrorType::ConnectTimedout, error.etype);
        assert_eq!(true, error.to_string().contains("timeout 20ms"), "{error}");
        assert_eq!(7, within(None, &silent, async { Ok(7) }).await.unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_connector_unix_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("backend.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let header = new_proxy_protocol_header(
            ProxyProtocolVersion::V1,
            Some((addr("192.0.2.1:56324"), addr("198.51.100.1:443"))),
        );
        let connector = ProxyProtocolConnector::new(
            header,
            ProxyProtocolConnectOptions::default(),
        );
        let addr: PeerAddr =
            format!("unix:{}", path.display()).parse().unwrap();
        let stream = connector.connect(&addr).await.unwrap();
        drop(stream);
        let (mut accepted, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        accepted.read_to_end(&mut received).await.unwrap();
        assert_eq!(header, received);
    }

    #[tokio::test]
    async fn test_connect_l4_stream_applies_socket_options_and_vectored_writes()
    {
        use crate::new_tcp_keepalive;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let keepalive = new_tcp_keepalive(
            Some(Duration::from_secs(30)),
            Some(Duration::from_secs(10)),
            Some(4),
            None,
        );
        let options = L4ConnectOptions {
            connection_timeout: Some(Duration::from_secs(5)),
            tcp_recv_buf: Some(32 * 1024),
            tcp_fast_open: true,
            tcp_nodelay: true,
            tcp_keepalive: keepalive.as_ref(),
        };

        let header = new_proxy_protocol_header(
            ProxyProtocolVersion::V2,
            Some((addr("192.0.2.1:56324"), addr("198.51.100.1:443"))),
        );
        let peeked = b"\x16\x03\x01hello";
        let conn = match connect_l4_stream(
            &PeerAddr::Inet(local),
            options,
            &[header.as_slice(), peeked],
        )
        .await
        {
            Ok(conn) => conn,
            Err(e) if e.to_string().contains("TCP_FASTOPEN_CONNECT") => {
                let mut fallback_opts = options;
                fallback_opts.tcp_fast_open = false;
                connect_l4_stream(
                    &PeerAddr::Inet(local),
                    fallback_opts,
                    &[header.as_slice(), peeked],
                )
                .await
                .unwrap()
            },
            Err(e) => panic!("{e}"),
        };
        let ConnectedL4Stream::Tcp(tcp) = conn else {
            panic!("expected TCP stream");
        };
        assert_eq!(true, tcp.nodelay().unwrap());
        drop(tcp);

        let (mut accepted, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        accepted.read_to_end(&mut received).await.unwrap();
        let mut expected = header.to_vec();
        expected.extend_from_slice(peeked);
        assert_eq!(expected, received);

        // With empty `initial_writes`, even `tcp_fast_open: true` must perform a
        // real handshake instead of deferring SYN and fail against a closed port.
        let closed_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let err = connect_l4_stream(&PeerAddr::Inet(closed_port), options, &[])
            .await
            .err()
            .unwrap();
        assert_eq!(ErrorType::ConnectRefused, err.etype);
    }
}
