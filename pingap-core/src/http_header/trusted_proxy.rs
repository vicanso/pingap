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

use super::{AddrStr, Ctx, HTTP_HEADER_X_FORWARDED_FOR};
use ahash::AHashSet;
use arc_swap::ArcSwapOption;
use http::{HeaderName, HeaderValue};
use ipnet::{IpNet, Ipv4Net};
use pingora::proxy::Session;
use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const HTTP_HEADER_X_REAL_IP: &str = "x-real-ip";

pub(super) static HTTP_HEADER_X_FORWARDED_PROTO: HeaderName =
    HeaderName::from_static("x-forwarded-proto");
pub(super) static HTTP_HEADER_X_FORWARDED_HOST: HeaderName =
    HeaderName::from_static("x-forwarded-host");
pub(super) static HTTP_HEADER_X_FORWARDED_PORT: HeaderName =
    HeaderName::from_static("x-forwarded-port");

/// Gets the remote address (IP and port) from the session.
///
/// An IPv4 client of a dual-stack listener (`[::]:80`) has the address
/// `::ffff:1.2.3.4`. It is reported as `1.2.3.4`: left in the mapped form
/// it matched no IPv4 entry of an allow or deny list, no IPv4 trusted
/// proxy, and no country.
pub fn get_remote_addr(session: &Session) -> Option<(String, u16)> {
    session
        .client_addr()
        // Ensure the address is an IP address (v4 or v6).
        .and_then(|addr| addr.as_inet())
        // Map it to a tuple of (String, u16).
        .map(|addr| (addr.ip().to_canonical().to_string(), addr.port()))
}

/// Returns the canonical peer IP address as an inline [`AddrStr`] and port,
/// without heap allocation.
pub fn get_remote_addr_str(session: &Session) -> Option<(AddrStr, u16)> {
    session
        .client_addr()
        .and_then(|addr| addr.as_inet())
        .map(|addr| (AddrStr::from(addr.ip().to_canonical()), addr.port()))
}

/// An IPv4-mapped prefix is the IPv4 network it stands for.
/// `::ffff:192.168.1.0/120` is `192.168.1.0/24`. A lookup goes through
/// `IpAddr::to_canonical`, and `IpNet::contains` does not match across
/// the two families, so the prefix has to be stored in that form. A
/// prefix shorter than 96 also holds addresses that are not mapped, and
/// stays IPv6. An IPv4 network is returned as it was written.
fn canonical_net(net: IpNet) -> IpNet {
    let IpNet::V6(v6) = net else {
        return net;
    };
    if v6.prefix_len() < 96 {
        return net;
    }
    let Some(addr) = v6.network().to_ipv4_mapped() else {
        return net;
    };
    // 96..=128 minus 96 is 0..=32, which an IPv4 prefix accepts.
    Ipv4Net::new(addr, v6.prefix_len() - 96).map_or(net, IpNet::V4)
}

/// Parsed trusted downstream proxy addresses: individual IPs plus CIDR
/// networks. Kept small and local since it is only used by `get_client_ip`.
struct TrustedProxies {
    nets: Vec<IpNet>,
    ips: AHashSet<IpAddr>,
}

impl TrustedProxies {
    /// Parses a list of IPs / CIDR ranges. Invalid entries are ignored (a
    /// mistyped proxy simply fails closed: its forwarded headers are dropped).
    fn parse(values: &[String]) -> Self {
        let mut nets = Vec::new();
        let mut ips = AHashSet::new();
        for item in values {
            if let Ok(net) = IpNet::from_str(item) {
                nets.push(canonical_net(net));
            } else if let Ok(ip) = IpAddr::from_str(item) {
                ips.insert(ip.to_canonical());
            }
        }
        Self { nets, ips }
    }

    /// Returns true if `peer` is one of the trusted proxies.
    fn contains(&self, peer: IpAddr) -> bool {
        let peer = peer.to_canonical();
        self.ips.contains(&peer)
            || self.nets.iter().any(|net| net.contains(&peer))
    }
}

// Trusted downstream proxies. When configured, the forwarded client-IP headers
// (`X-Forwarded-For` / `X-Real-IP`) are only honoured for connections whose
// direct TCP peer is one of these addresses; a client connecting directly must
// not be able to spoof its IP for IP-based access control, rate limiting, etc.
// A cheap atomic flag keeps the common "not configured" path to one load;
// the configured path reads the list through an `ArcSwap`, so a reload never
// makes a request wait on a lock.
static TRUSTED_PROXIES_ENABLED: AtomicBool = AtomicBool::new(false);
static TRUSTED_PROXIES: ArcSwapOption<TrustedProxies> =
    ArcSwapOption::const_empty();

/// Whether the connection of the request comes from one of the trusted
/// proxies. Never without a list of them: there is then nobody whose word
/// about a client could be taken.
pub fn peer_is_trusted_proxy(session: &Session) -> bool {
    if !has_trusted_proxies() {
        return false;
    }
    let Some(peer) = session
        .client_addr()
        .and_then(|addr| addr.as_inet())
        .map(|addr| addr.ip())
    else {
        return false;
    };
    TRUSTED_PROXIES
        .load()
        .as_ref()
        .is_some_and(|trusted| trusted.contains(peer))
}

/// The first entry of a forwarded header, over all of its lines: the
/// one the proxy nearest to the client wrote, in a chain of proxies that
/// each add theirs. `https, http` is a client on https and a hop inside
/// the chain on plain http.
fn first_forwarded_entry<'a>(
    values: impl Iterator<Item = &'a HeaderValue>,
) -> Option<&'a str> {
    values
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .find(|entry| !entry.is_empty())
}

/// What a trusted proxy says under `name`: the first entry of the header,
/// when the request came through one and has it. From anyone else the
/// header is something the client wrote.
///
/// The proxy has to write the header itself and not pass on what it was
/// sent: one that only appends, or leaves the client's in place, hands on
/// the client's word under its own name.
pub(super) fn forwarded_by_trusted_proxy<'a>(
    session: &'a Session,
    name: &HeaderName,
) -> Option<&'a str> {
    let entry = first_forwarded_entry(
        session.req_header().headers.get_all(name).iter(),
    )?;
    peer_is_trusted_proxy(session).then_some(entry)
}

/// The scheme a trusted proxy says the client used: `Some(true)` for
/// https, `Some(false)` for http, `None` when there is no proxy to say or
/// it says something else.
pub(super) fn forwarded_scheme(session: &Session) -> Option<bool> {
    let scheme =
        forwarded_by_trusted_proxy(session, &HTTP_HEADER_X_FORWARDED_PROTO)?;
    if scheme.eq_ignore_ascii_case("https") {
        Some(true)
    } else if scheme.eq_ignore_ascii_case("http") {
        Some(false)
    } else {
        None
    }
}

/// Whether the client reached the site over https, as far as that can be
/// vouched for: what a trusted proxy says of it, and otherwise whether
/// this connection is one.
pub fn client_used_https(session: &Session, ctx: &Ctx) -> bool {
    forwarded_scheme(session).unwrap_or(ctx.conn.tls_version.is_some())
}

/// Whether `value` reads as a host, with or without a port, and nothing
/// more: no user in front of it, no path behind it.
pub(super) fn is_host_name(value: &str) -> bool {
    value
        .parse::<http::uri::Authority>()
        .is_ok_and(|authority| {
            !authority.host().is_empty() && !authority.as_str().contains('@')
        })
}

/// Sets the trusted downstream proxy addresses (individual IPs or CIDR ranges).
///
/// When a non-empty list is configured, forwarded headers are only trusted for
/// connections coming directly from one of these addresses. Passing `None` or
/// an empty list restores the default behaviour of trusting forwarded headers
/// unconditionally (backwards compatible). Safe to call repeatedly on reload.
pub fn set_trusted_proxies(proxies: &Option<Vec<String>>) {
    let parsed = match proxies {
        Some(list) if !list.is_empty() => Some(TrustedProxies::parse(list)),
        _ => None,
    };
    let enabled = parsed.is_some();
    TRUSTED_PROXIES.store(parsed.map(Arc::new));
    // Set last: a request that sees the flag also sees the list.
    TRUSTED_PROXIES_ENABLED.store(enabled, Ordering::Relaxed);
}

/// An `X-Forwarded-For` entry as an address. Besides the plain form some
/// proxies write `ip:port` or `[v6]:port`.
fn parse_forwarded_ip(value: &str) -> Option<IpAddr> {
    let ip = if let Ok(ip) = IpAddr::from_str(value) {
        ip
    } else if let Ok(addr) = SocketAddr::from_str(value) {
        addr.ip()
    } else {
        value
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .and_then(|value| IpAddr::from_str(value).ok())?
    };
    // `::ffff:1.2.3.4` is `1.2.3.4`, see `get_remote_addr`.
    Some(ip.to_canonical())
}

/// The client address out of the `X-Forwarded-For` lines of a request that
/// came through a trusted proxy.
///
/// Each proxy appends the address it received the request from, so the list
/// is read from the right: entries that are trusted proxies themselves are
/// skipped, and the first one that is not is the client. Everything further
/// left was written by that client and proves nothing - taking the first
/// entry, as this used to, let `X-Forwarded-For: 6.6.6.6` through a trusted
/// proxy pick the address the access rules saw.
///
/// When every entry is a trusted proxy the request started at one of them,
/// and the left-most is returned.
fn forwarded_client_ip<'a>(
    values: impl DoubleEndedIterator<Item = &'a HeaderValue>,
    trusted: &TrustedProxies,
) -> Option<Cow<'a, str>> {
    let mut first_proxy = None;
    for value in values.rev() {
        // Entry by entry on the bytes, never the line as text. A line is
        // text only when all of it is, and its left end is the client's to
        // write: one byte there that is not ASCII would discard the line,
        // and with it the address the proxy appended on the right.
        for item in value.as_bytes().rsplit(|b| *b == b',') {
            let item = item.trim_ascii();
            if item.is_empty() {
                continue;
            }
            // Not text, so not an address and not a trusted proxy.
            let Ok(item) = std::str::from_utf8(item) else {
                return Some(Cow::Owned(
                    String::from_utf8_lossy(item).into_owned(),
                ));
            };
            match parse_forwarded_ip(item) {
                Some(ip) if trusted.contains(ip) => first_proxy = Some(ip),
                Some(ip) => {
                    if IpAddr::from_str(item).is_ok_and(|raw| raw == ip) {
                        return Some(Cow::Borrowed(item));
                    }
                    return Some(Cow::Owned(ip.to_string()));
                },
                None => return Some(Cow::Borrowed(item)),
            }
        }
    }
    first_proxy.map(|ip| Cow::Owned(ip.to_string()))
}

/// Whether `basic.trusted_proxies` is set.
#[inline]
pub fn has_trusted_proxies() -> bool {
    TRUSTED_PROXIES_ENABLED.load(Ordering::Relaxed)
}

/// Whether `ip` is one of `basic.trusted_proxies`: an address whose word
/// about a client is taken, before there is a request to ask it of (the
/// PROXY protocol header of a connection). Never without a list.
pub fn is_trusted_proxy(ip: IpAddr) -> bool {
    if !has_trusted_proxies() {
        return false;
    }
    TRUSTED_PROXIES
        .load()
        .as_ref()
        .is_some_and(|trusted| trusted.contains(ip.to_canonical()))
}

/// The address to check a request by when the check grants something to the
/// few, such as the allow list of the cache's `PURGE`.
///
/// With trusted proxies configured this is the client ip, which a client
/// can not choose then. Without them the forwarded headers are simply what
/// the request says, so the address is the peer's own: a list that allows
/// `127.0.0.1` used to let in anyone who sent `X-Forwarded-For: 127.0.0.1`.
#[inline]
pub fn ensure_verified_client_ip<'a>(
    session: &Session,
    ctx: &'a mut Ctx,
) -> &'a str {
    if has_trusted_proxies() {
        return ensure_client_ip(session, ctx);
    }
    ctx.conn.remote_addr.as_deref().unwrap_or_default()
}

/// Ensures `ctx.conn.client_ip` is populated and returns a borrowed reference.
///
/// Prefer this on the request path over calling [`get_client_ip`] repeatedly —
/// IPv4 and IPv6 addresses are cached inline inside `ConnectionInfo::client_ip`
/// (`AddrStr`) without heap allocation, and subsequent callers reuse them.
#[inline]
pub fn ensure_client_ip<'a>(session: &Session, ctx: &'a mut Ctx) -> &'a str {
    if ctx.conn.client_ip.is_none() {
        let ip =
            resolve_client_ip_str(session, ctx.conn.remote_addr.as_deref());
        ctx.conn.client_ip = Some(AddrStr::from(ip.as_ref()));
    }
    // Just inserted or already present — never None after the block above.
    ctx.conn.client_ip.as_deref().unwrap_or_default()
}

#[inline]
fn borrow_or_format_peer<'a>(
    peer: IpAddr,
    remote_addr: Option<&'a str>,
) -> Cow<'a, str> {
    if let Some(addr) =
        remote_addr.filter(|addr| *addr == AddrStr::from(peer).as_str())
    {
        return Cow::Borrowed(addr);
    }
    Cow::Owned(peer.to_string())
}

fn resolve_trusted_client_ip<'a>(
    session: &'a Session,
    remote_addr: Option<&'a str>,
) -> Cow<'a, str> {
    // Compare the address itself; formatting it only to parse it back
    // would cost an allocation per request.
    let Some(peer) = session
        .client_addr()
        .and_then(|addr| addr.as_inet())
        .map(|addr| addr.ip().to_canonical())
    else {
        return Cow::Borrowed("");
    };
    let trusted = TRUSTED_PROXIES.load();
    let Some(trusted) =
        trusted.as_ref().filter(|trusted| trusted.contains(peer))
    else {
        return borrow_or_format_peer(peer, remote_addr);
    };
    let headers = &session.req_header().headers;
    if let Some(ip) = forwarded_client_ip(
        headers.get_all(HTTP_HEADER_X_FORWARDED_FOR).iter(),
        trusted,
    ) {
        return ip;
    }
    if let Some(ip) = headers
        .get(HTTP_HEADER_X_REAL_IP)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return Cow::Borrowed(ip);
    }
    borrow_or_format_peer(peer, remote_addr)
}

/// Resolves the client's IP address as a [`Cow<'a, str>`], borrowing directly
/// from `X-Forwarded-For`, `X-Real-IP`, or `remote_addr` whenever possible to
/// avoid per-request heap allocations.
///
/// Honouring of forwarded headers follows the same [`set_trusted_proxies`] rules
/// as [`get_client_ip`].
pub fn resolve_client_ip_str<'a>(
    session: &'a Session,
    remote_addr: Option<&'a str>,
) -> Cow<'a, str> {
    // When trusted proxies are configured, a direct (untrusted) peer's
    // forwarded headers must be ignored to prevent client-IP spoofing.
    if TRUSTED_PROXIES_ENABLED.load(Ordering::Relaxed) {
        return resolve_trusted_client_ip(session, remote_addr);
    }
    // 1. Check `X-Forwarded-For`.
    if let Some(value) = session.get_header(HTTP_HEADER_X_FORWARDED_FOR)
        // Efficiently take the first IP without creating an intermediate Vec.
        && let Ok(s) = value.to_str()
        && let Some(trimmed_ip) =
            s.split(',').next().map(str::trim).filter(|ip| !ip.is_empty())
    {
        return Cow::Borrowed(trimmed_ip);
    }
    // 2. Check `X-Real-IP`.
    if let Some(value) = session.get_header(HTTP_HEADER_X_REAL_IP) {
        return Cow::Borrowed(value.to_str().unwrap_or_default());
    }
    // 3. Fall back to the direct connection's remote address.
    if let Some(addr) = remote_addr {
        return Cow::Borrowed(addr);
    }
    if let Some((addr, _)) = get_remote_addr(session) {
        return Cow::Owned(addr);
    }
    // If all checks fail, return an empty string.
    Cow::Borrowed("")
}

/// Gets the client's IP address.
///
/// When trusted proxies are configured, `X-Forwarded-For` / `X-Real-IP` are
/// only honoured if the direct TCP peer is a trusted proxy; otherwise the
/// peer's own address is returned. Through a trusted proxy the address is
/// the right-most `X-Forwarded-For` entry that is not a trusted proxy (see
/// [`forwarded_client_ip`]), then `X-Real-IP`, then the peer.
///
/// When no trusted proxies are configured the lookup order is:
/// 1. `X-Forwarded-For` (taking the first IP in the list)
/// 2. `X-Real-IP`
/// 3. The remote address of the direct TCP connection
pub fn get_client_ip(session: &Session) -> String {
    resolve_client_ip_str(session, None).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_header::{
        convert_header_value, resolve_static_header_value,
    };
    use crate::new_test_session;
    use pretty_assertions::assert_eq;

    static TRUSTED_PROXIES_TEST_LOCK: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());

    struct RestoreTrustedProxies;
    impl Drop for RestoreTrustedProxies {
        fn drop(&mut self) {
            set_trusted_proxies(&None);
        }
    }

    async fn new_tcp_test_session(req_raw: &[u8]) -> Session {
        use pingora::protocols::GetSocketDigest;
        use pingora::protocols::SocketDigest;
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use tokio::io::AsyncWriteExt;

        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        client.write_all(req_raw).await.unwrap();
        client.shutdown().await.unwrap();
        let mut l4 = L4Stream::from(server);
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            l4.set_socket_digest(SocketDigest::from_raw_fd(l4.as_raw_fd()));
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            l4.set_socket_digest(SocketDigest::from_raw_socket(
                l4.as_raw_socket(),
            ));
        }
        let mut s = Session::new_h1(Box::new(l4));
        s.read_request().await.unwrap();
        s
    }

    #[tokio::test]
    async fn test_get_client_ip() {
        let _guard = TRUSTED_PROXIES_TEST_LOCK.lock().await;
        let _restore = RestoreTrustedProxies;

        let session = new_test_session(
            &["X-Forwarded-For:192.168.1.1"],
            "/vicanso/pingap?size=1",
        )
        .await;
        assert_eq!(get_client_ip(&session), "192.168.1.1");

        let session = new_test_session(
            &["X-Real-Ip:192.168.1.2"],
            "/vicanso/pingap?size=1",
        )
        .await;
        assert_eq!(get_client_ip(&session), "192.168.1.2");

        // What is passed on about the client is what can be vouched for.
        // Without trusted proxies that is this connection: its peer, its
        // scheme and the host it asked for, whatever the request claims
        // in the headers a proxy would set.
        let claims = [
            "Host: pingap.io",
            "X-Forwarded-For: 192.168.1.1",
            "X-Forwarded-Proto: https",
            "X-Forwarded-Host: other.example",
        ];
        let session = new_test_session(&claims, "/").await;
        let mut ctx = Ctx::default();
        ctx.conn.remote_addr = Some("10.1.1.1".into());
        let resolve = |name: &'static str, session: &Session, ctx: &Ctx| {
            convert_header_value(&HeaderValue::from_static(name), session, ctx)
                .map(|value| value.to_str().unwrap().to_string())
        };
        assert_eq!(false, peer_is_trusted_proxy(&session));
        ctx.conn.server_port = Some(8080);
        for (name, expected) in [
            ("$client_ip", "10.1.1.1"),
            ("$forwarded_proto", "http"),
            ("$forwarded_host", "pingap.io"),
            ("$forwarded_port", "8080"),
        ] {
            assert_eq!(
                Some(expected.to_string()),
                resolve(name, &session, &ctx),
                "{name}"
            );
        }
        ctx.conn.tls_version = Some(Cow::Borrowed("TLSv1.3"));
        assert_eq!(
            Some("https".to_string()),
            resolve("$forwarded_proto", &session, &ctx)
        );
        // They are of the request, not of the environment: left for the
        // request path when the configuration is loaded.
        for name in [
            "$client_ip",
            "$forwarded_proto",
            "$forwarded_host",
            "$forwarded_port",
        ] {
            assert_eq!(
                name,
                resolve_static_header_value(HeaderValue::from_static(name))
            );
        }

        // Of a header a chain of proxies each added to, the first entry
        // is the client's end of it, whether they wrote one line or
        // several.
        let entry = |lines: &[&'static str]| {
            let values: Vec<HeaderValue> = lines
                .iter()
                .map(|line| HeaderValue::from_static(line))
                .collect();
            first_forwarded_entry(values.iter()).map(str::to_string)
        };
        assert_eq!(Some("https".to_string()), entry(&["https, http"]));
        assert_eq!(Some("https".to_string()), entry(&[" , https", "http"]));
        assert_eq!(Some("https".to_string()), entry(&["https", "http"]));
        assert_eq!(None, entry(&[]));
        assert_eq!(None, entry(&[" , "]));
        // What is passed on as a host has to read as one.
        for host in ["shop.example.com", "shop.example.com:8443", "[::1]:80"] {
            assert_eq!(true, is_host_name(host), "{host}");
        }
        for host in [
            "",
            "user@shop.example.com",
            "shop.example.com/path",
            "shop example.com",
            "evil.example\r\nx: 1",
        ] {
            assert_eq!(false, is_host_name(host), "{host}");
        }

        // With trusted proxies configured, a forwarded header from an untrusted
        // direct peer (the mock session has no trusted peer address) must be
        // ignored instead of being taken at face value.
        set_trusted_proxies(&Some(vec!["10.0.0.0/8".to_string()]));
        let session = new_test_session(&claims, "/").await;
        assert_eq!(false, peer_is_trusted_proxy(&session));
        ctx.conn.tls_version = None;
        assert_eq!(
            Some("http".to_string()),
            resolve("$forwarded_proto", &session, &ctx)
        );
        assert_eq!(
            Some("pingap.io".to_string()),
            resolve("$forwarded_host", &session, &ctx)
        );
        // The client ip that was worked out for the request is the one.
        ctx.conn.client_ip = Some("203.0.113.9".into());
        assert_eq!(
            Some("203.0.113.9".to_string()),
            resolve("$client_ip", &session, &ctx)
        );
        let session = new_test_session(
            &["X-Forwarded-For:192.168.1.1"],
            "/vicanso/pingap?size=1",
        )
        .await;
        assert_ne!(get_client_ip(&session), "192.168.1.1");

        // Restoring the default trusts forwarded headers again.
        set_trusted_proxies(&None);
        let session = new_test_session(
            &["X-Forwarded-For:192.168.1.1"],
            "/vicanso/pingap?size=1",
        )
        .await;
        assert_eq!(get_client_ip(&session), "192.168.1.1");
    }

    #[test]
    fn test_forwarded_client_ip() {
        let trusted = TrustedProxies::parse(&[
            "10.0.0.0/8".to_string(),
            "192.168.1.1".to_string(),
            "fd00::/8".to_string(),
        ]);
        let client_ip = |lines: &[&str]| {
            let values: Vec<HeaderValue> = lines
                .iter()
                .map(|line| HeaderValue::from_str(line).unwrap())
                .collect();
            forwarded_client_ip(values.iter(), &trusted).map(Cow::into_owned)
        };
        let ip = |value: &str| Some(value.to_string());

        assert_eq!(ip("9.9.9.9"), client_ip(&["9.9.9.9"]));
        // Regression: what the client wrote comes first, the address the
        // trusted proxy saw comes last. The first one used to win.
        assert_eq!(ip("9.9.9.9"), client_ip(&["6.6.6.6, 9.9.9.9"]));
        assert_eq!(ip("9.9.9.9"), client_ip(&["6.6.6.6,10.1.1.1 , 9.9.9.9"]));
        // A chain of trusted proxies is skipped from the right.
        assert_eq!(
            ip("9.9.9.9"),
            client_ip(&["6.6.6.6, 9.9.9.9, 10.0.0.2, 192.168.1.1"])
        );
        assert_eq!(ip("2001:db8::1"), client_ip(&["2001:db8::1, fd00::2"]));
        // Several header lines read as one list.
        assert_eq!(
            ip("9.9.9.9"),
            client_ip(&["6.6.6.6", "9.9.9.9", "10.0.0.2"])
        );
        assert_eq!(ip("9.9.9.9"), client_ip(&["6.6.6.6, 9.9.9.9", "10.0.0.2"]));
        // The request started at a trusted proxy: the left-most of them.
        assert_eq!(ip("10.0.0.3"), client_ip(&["10.0.0.3, 10.0.0.2"]));
        // With a port, as some proxies write it.
        assert_eq!(ip("9.9.9.9"), client_ip(&["9.9.9.9:4321, 10.0.0.2:80"]));
        assert_eq!(
            ip("2001:db8::1"),
            client_ip(&["[2001:db8::1]:4321, [fd00::2]"])
        );
        // Not an address: not a trusted proxy either, so that is the answer
        // and nothing to its left is looked at.
        assert_eq!(ip("unknown"), client_ip(&["6.6.6.6, unknown, 10.0.0.2"]));
        assert_eq!(None, client_ip(&[]));
        assert_eq!(None, client_ip(&[" , "]));

        // Regression: the IPv4-mapped form is the IPv4 address, as a
        // trusted proxy and as a client.
        assert_eq!(
            ip("9.9.9.9"),
            client_ip(&["6.6.6.6, ::ffff:9.9.9.9, ::ffff:10.0.0.2"])
        );
        assert_eq!(true, trusted.contains("::ffff:10.1.2.3".parse().unwrap()));
        assert_eq!(
            true,
            trusted.contains("::ffff:192.168.1.1".parse().unwrap())
        );
        assert_eq!(false, trusted.contains("::ffff:9.9.9.9".parse().unwrap()));
        let mapped = TrustedProxies::parse(&["::ffff:172.16.0.1".to_string()]);
        assert_eq!(true, mapped.contains("172.16.0.1".parse().unwrap()));

        // Regression: a byte that is not ASCII, written by the client at
        // the front of the line the proxy appends to. The whole line used
        // to be dropped, leaving the client's own `X-Real-IP` or the
        // proxy's address as the answer.
        let line = HeaderValue::from_bytes(b"\xff\xfe, 9.9.9.9").unwrap();
        assert_eq!(
            ip("9.9.9.9"),
            forwarded_client_ip([&line].into_iter(), &trusted)
                .map(Cow::into_owned)
        );
        let line = HeaderValue::from_bytes(b"6.6.6.6, \xff, 9.9.9.9, 10.0.0.2")
            .unwrap();
        assert_eq!(
            ip("9.9.9.9"),
            forwarded_client_ip([&line].into_iter(), &trusted)
                .map(Cow::into_owned)
        );
    }

    #[test]
    fn test_trusted_proxy_network_edges() {
        let parse = |value: &str| match value.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(message) => panic!("{value}: {message}"),
        };
        // Host bits in the written prefix still cover the network, and a
        // mapped query is the IPv4 address.
        let trusted = TrustedProxies::parse(&["192.168.1.5/24".to_string()]);
        assert_eq!(true, trusted.contains(parse("192.168.1.7")));
        assert_eq!(true, trusted.contains(parse("::ffff:192.168.1.7")));
        assert_eq!(false, trusted.contains(parse("192.168.2.1")));

        // The same network written as a mapped prefix.
        let trusted =
            TrustedProxies::parse(&["::ffff:192.168.1.0/120".to_string()]);
        assert_eq!(true, trusted.contains(parse("192.168.1.7")));
        assert_eq!(true, trusted.contains(parse("::ffff:192.168.1.7")));
        assert_eq!(false, trusted.contains(parse("192.168.2.1")));
        assert_eq!(false, trusted.contains(parse("2001:db8::1")));
        let values = [HeaderValue::from_static("9.9.9.9, ::ffff:192.168.1.7")];
        assert_eq!(
            Some("9.9.9.9".to_string()),
            forwarded_client_ip(values.iter(), &trusted).map(Cow::into_owned)
        );

        // `::/0` is still every IPv6 address and no IPv4 address.
        let v6_all = TrustedProxies::parse(&["::/0".to_string()]);
        assert_eq!(true, v6_all.contains(parse("fe80::1")));
        assert_eq!(false, v6_all.contains(parse("8.8.8.8")));
        assert_eq!(false, v6_all.contains(parse("::ffff:8.8.8.8")));

        // A mistyped entry is ignored; the rest of the list still applies.
        let trusted = TrustedProxies::parse(&[
            "not-an-ip".to_string(),
            "10.1.1.1".to_string(),
        ]);
        assert_eq!(true, trusted.contains(parse("10.1.1.1")));
        assert_eq!(false, trusted.contains(parse("10.1.1.2")));
    }

    #[test]
    fn test_set_trusted_proxies_toggle_and_empty_list() {
        let _guard = TRUSTED_PROXIES_TEST_LOCK.blocking_lock();
        let _restore = RestoreTrustedProxies;

        set_trusted_proxies(&Some(vec!["127.0.0.1".to_string()]));
        assert_eq!(true, has_trusted_proxies());

        // Passing an empty list disables trusted-proxy mode.
        set_trusted_proxies(&Some(vec![]));
        assert_eq!(false, has_trusted_proxies());

        // Only invalid entries still enable the filter (fail closed).
        set_trusted_proxies(&Some(vec!["not-valid".to_string()]));
        assert_eq!(true, has_trusted_proxies());
        let parsed = TRUSTED_PROXIES.load();
        assert_eq!(
            false,
            parsed
                .as_ref()
                .unwrap()
                .contains("127.0.0.1".parse().unwrap())
        );

        set_trusted_proxies(&None);
        assert_eq!(false, has_trusted_proxies());
    }

    #[tokio::test]
    async fn test_resolve_client_ip_str_borrowing_and_addr_str() {
        let _guard = TRUSTED_PROXIES_TEST_LOCK.lock().await;
        let _restore = RestoreTrustedProxies;
        set_trusted_proxies(&None);

        let xff_session =
            new_test_session(&["X-Forwarded-For: 198.51.100.7, 10.0.0.1"], "/")
                .await;
        let borrowed_xff =
            resolve_client_ip_str(&xff_session, Some("127.0.0.1"));
        assert_eq!(true, matches!(borrowed_xff, Cow::Borrowed("198.51.100.7")));

        let xri_session =
            new_test_session(&["X-Real-IP: 2001:db8::42"], "/").await;
        let borrowed_xri =
            resolve_client_ip_str(&xri_session, Some("127.0.0.1"));
        assert_eq!(true, matches!(borrowed_xri, Cow::Borrowed("2001:db8::42")));

        let plain_session = new_test_session(&[], "/").await;
        let borrowed_remote =
            resolve_client_ip_str(&plain_session, Some("192.0.2.99"));
        assert_eq!(
            true,
            matches!(borrowed_remote, Cow::Borrowed("192.0.2.99"))
        );

        let mut ctx = Ctx::default();
        ctx.conn.remote_addr = Some("192.0.2.99".into());
        assert_eq!("198.51.100.7", ensure_client_ip(&xff_session, &mut ctx));
        assert_eq!(Some("198.51.100.7"), ctx.conn.client_ip.as_deref());

        // With trusted_proxies enabled:
        // - `client_addr() == None` fails closed to "";
        // - untrusted peer (127.0.0.1 vs 10.0.0.0/8) ignores XFF/XRI and borrows remote_addr;
        // - trusted peer (127.0.0.1 in trusted_proxies) resolves XFF / X-Real-IP.
        set_trusted_proxies(&Some(vec!["10.0.0.0/8".to_string()]));

        let synthetic_untrusted =
            resolve_client_ip_str(&xff_session, Some("192.0.2.50"));
        assert_eq!(true, matches!(synthetic_untrusted, Cow::Borrowed("")));

        let tcp_xff = new_tcp_test_session(
            b"GET / HTTP/1.1\r\nX-Forwarded-For: 198.51.100.7, 127.0.0.1\r\n\r\n",
        )
        .await;
        let tcp_xri = new_tcp_test_session(
            b"GET / HTTP/1.1\r\nX-Real-IP: 2001:db8::42\r\n\r\n",
        )
        .await;

        let untrusted_borrowed =
            resolve_client_ip_str(&tcp_xff, Some("127.0.0.1"));
        assert_eq!(
            true,
            matches!(untrusted_borrowed, Cow::Borrowed("127.0.0.1"))
        );
        let untrusted_owned = resolve_client_ip_str(&tcp_xff, None);
        assert_eq!("127.0.0.1", untrusted_owned.as_ref());

        set_trusted_proxies(&Some(vec!["127.0.0.1".to_string()]));
        let trusted_xff = resolve_client_ip_str(&tcp_xff, Some("127.0.0.1"));
        assert_eq!("198.51.100.7", trusted_xff.as_ref());

        let trusted_xri = resolve_client_ip_str(&tcp_xri, Some("127.0.0.1"));
        assert_eq!(true, matches!(trusted_xri, Cow::Borrowed("2001:db8::42")));
    }

    #[tokio::test]
    async fn test_client_used_https_multi_hop_forwarded_proto() {
        let _guard = TRUSTED_PROXIES_TEST_LOCK.lock().await;
        let _restore = RestoreTrustedProxies;

        let plain_ctx = Ctx::default();
        let mut tls_ctx = Ctx::default();
        tls_ctx.conn.tls_version = Some(Cow::Borrowed("TLSv1.3"));

        // 1. Untrusted peer (127.0.0.1 not in 10.0.0.0/8) ignores multi-hop XFP.
        set_trusted_proxies(&Some(vec!["10.0.0.0/8".to_string()]));
        let untrusted = new_tcp_test_session(
            b"GET / HTTP/1.1\r\nX-Forwarded-Proto: https, http\r\n\r\n",
        )
        .await;
        assert_eq!(false, client_used_https(&untrusted, &plain_ctx));
        assert_eq!(true, client_used_https(&untrusted, &tls_ctx));

        // 2. Trusted peer honors the first (client-nearest) X-Forwarded-Proto entry
        //    across comma-separated hops and multiple header lines.
        set_trusted_proxies(&Some(vec!["127.0.0.1".to_string()]));

        let https_then_http = new_tcp_test_session(
            b"GET / HTTP/1.1\r\nX-Forwarded-Proto: HTTPS, http\r\n\r\n",
        )
        .await;
        assert_eq!(true, client_used_https(&https_then_http, &plain_ctx));

        let http_then_https = new_tcp_test_session(
            b"GET / HTTP/1.1\r\nX-Forwarded-Proto: http, https\r\n\r\n",
        )
        .await;
        assert_eq!(false, client_used_https(&http_then_https, &tls_ctx));

        let multi_line_https = new_tcp_test_session(
            b"GET / HTTP/1.1\r\nX-Forwarded-Proto:  ,\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Proto: http\r\n\r\n",
        )
        .await;
        assert_eq!(true, client_used_https(&multi_line_https, &plain_ctx));

        let multi_line_http = new_tcp_test_session(
            b"GET / HTTP/1.1\r\nX-Forwarded-Proto: HTTP\r\nX-Forwarded-Proto: https\r\n\r\n",
        )
        .await;
        assert_eq!(false, client_used_https(&multi_line_http, &tls_ctx));

        // Unrecognized first scheme falls back to the connection's TLS state.
        let invalid_proto = new_tcp_test_session(
            b"GET / HTTP/1.1\r\nX-Forwarded-Proto: ftp, https\r\n\r\n",
        )
        .await;
        assert_eq!(false, client_used_https(&invalid_proto, &plain_ctx));
        assert_eq!(true, client_used_https(&invalid_proto, &tls_ctx));
    }
}
