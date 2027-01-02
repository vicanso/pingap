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

use pingap_config::PingapConfig;
use std::io;
use std::path::PathBuf;
use std::sync::OnceLock;

#[cfg(unix)]
use std::collections::HashSet;
#[cfg(unix)]
use std::net::{SocketAddr, ToSocketAddrs};
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use tracing::warn;

#[cfg(unix)]
static LOG_TARGET: &str = "main::process";

/// Transport protocol for a [`ListenAddress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ListenProtocol {
    #[default]
    Tcp,
    Udp,
}

/// An address a server listens on, as pingora is given it, and what
/// decides whether its socket can be bound.
#[derive(Debug, Clone, PartialEq)]
pub struct ListenAddress {
    pub protocol: ListenProtocol,
    pub addr: String,
    /// `SO_REUSEPORT`, as the listener sets it.
    pub reuse_port: Option<bool>,
}

/// Works out what a process on a configuration listens on.
pub type PlannedListenAddresses =
    fn(&PingapConfig) -> Result<Vec<ListenAddress>, Box<dyn std::error::Error>>;

/// What this process listens on, and how the same is worked out for the
/// configuration its replacement would be started on.
#[cfg(unix)]
struct Listening {
    held: Vec<ListenAddress>,
    planned: PlannedListenAddresses,
}

#[cfg(unix)]
static LISTENING: OnceLock<Listening> = OnceLock::new();

/// Notes what this process listens on. Once, when its servers are made.
/// For a restart to go by, which there is none of elsewhere.
pub fn set_listen_addresses(
    held: Vec<ListenAddress>,
    planned: PlannedListenAddresses,
) {
    #[cfg(unix)]
    LISTENING.get_or_init(|| Listening { held, planned });
    #[cfg(not(unix))]
    let _ = (held, planned);
}

/// Binds a socket to `addr` the way pingora does for a listener, and
/// lets go of it at once. It never listens, so no connection reaches it.
#[cfg(unix)]
fn try_bind(addr: SocketAddr, reuse_port: Option<bool>) -> io::Result<()> {
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()
    } else {
        tokio::net::TcpSocket::new_v6()
    }?;
    socket.set_reuseaddr(true)?;
    if let Some(reuse_port) = reuse_port {
        socket.set_reuseport(reuse_port)?;
    }
    socket.bind(addr)
}

#[cfg(unix)]
fn try_bind_udp(
    addr: SocketAddr,
    reuse_port: Option<bool>,
    ipv6_only: bool,
) -> io::Result<()> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if reuse_port.unwrap_or(true) {
        socket.set_reuse_address(true)?;
        socket.set_reuse_port(true)?;
    }
    if addr.is_ipv6() && ipv6_only {
        socket.set_only_v6(true)?;
    }
    socket.bind(&addr.into())
}

/// Whether a socket on `released` can be what keeps `wanted` from being
/// bound: the same port, and the same address or all of them on one side.
#[cfg(unix)]
fn overlaps(released: &SocketAddr, wanted: &SocketAddr) -> bool {
    let (ours, theirs) =
        (released.ip().to_canonical(), wanted.ip().to_canonical());
    released.port() == wanted.port()
        && (ours == theirs || ours.is_unspecified() || theirs.is_unspecified())
}

/// Binds `path` and removes the socket file that bind created. An
/// address already in use is left as it is: that file is not ours.
#[cfg(unix)]
fn try_bind_unix(path: &str) -> io::Result<()> {
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    drop(listener);
    std::fs::remove_file(path)
}

/// `Some` when `name` is a unix socket address, with the result of
/// probing it. `None` when it is a TCP address, including `unix:80`
/// (the host `unix`).
#[cfg(unix)]
fn probe_unix(name: &str) -> Option<io::Result<()>> {
    match pingap_core::unix_socket_path(name.trim()) {
        Ok(Some(path)) => Some(try_bind_unix(path)),
        Ok(None) => None,
        Err(message) => {
            Some(Err(io::Error::new(io::ErrorKind::InvalidInput, message)))
        },
    }
}

/// Resolves the ports bound by IPv4 UDP listeners in `items`.
#[cfg(unix)]
fn collect_udp_v4_ports<F>(items: &[ListenAddress], resolve: &F) -> HashSet<u16>
where
    F: Fn(&str) -> io::Result<Option<SocketAddr>>,
{
    items
        .iter()
        .filter(|item| item.protocol == ListenProtocol::Udp)
        .filter_map(|item| resolve(&item.addr).ok().flatten())
        .filter(|addr| addr.is_ipv4())
        .map(|addr| addr.port())
        .collect()
}

/// Resolves the `(addr, ipv6_only)` set of UDP listeners this process already
/// holds with `SO_REUSEPORT` enabled.
#[cfg(unix)]
fn held_reuseport_udp_set<F>(
    held: &[ListenAddress],
    resolve: &F,
) -> HashSet<(SocketAddr, bool)>
where
    F: Fn(&str) -> io::Result<Option<SocketAddr>>,
{
    let v4_ports = collect_udp_v4_ports(held, resolve);
    held.iter()
        .filter(|item| {
            item.protocol == ListenProtocol::Udp
                && item.reuse_port.unwrap_or(true)
        })
        .filter_map(|item| {
            let addr = resolve(&item.addr).ok().flatten()?;
            Some((addr, addr.is_ipv6() && v4_ports.contains(&addr.port())))
        })
        .collect()
}

/// Probes whether `addr` can be bound by the replacement process.
#[cfg(unix)]
fn probe_listen_socket(
    listen: &ListenAddress,
    addr: SocketAddr,
    wanted_udp_v4_ports: &HashSet<u16>,
    held_reuse_udp: &HashSet<(SocketAddr, bool)>,
) -> io::Result<()> {
    match listen.protocol {
        ListenProtocol::Tcp => try_bind(addr, listen.reuse_port),
        ListenProtocol::Udp => {
            let ipv6_only =
                addr.is_ipv6() && wanted_udp_v4_ports.contains(&addr.port());
            // Avoid probing a UDP address this process already holds with
            // SO_REUSEPORT and matching socket options: UDP has no separate
            // `listen()` step, so a probe socket joins the live SO_REUSEPORT
            // fan-out group until dropped and could black-hole a datagram.
            if listen.reuse_port.unwrap_or(true)
                && held_reuse_udp.contains(&(addr, ipv6_only))
            {
                return Ok(());
            }
            try_bind_udp(addr, listen.reuse_port, ipv6_only)
        },
    }
}

#[cfg(unix)]
fn probe_wanted_listen<F>(
    listen: &ListenAddress,
    released: &[(ListenProtocol, SocketAddr)],
    wanted_udp_v4_ports: &HashSet<u16>,
    held_reuse_udp: &HashSet<(SocketAddr, bool)>,
    resolve: &F,
) -> Option<String>
where
    F: Fn(&str) -> io::Result<Option<SocketAddr>>,
{
    let name = listen.addr.as_str();
    if listen.protocol == ListenProtocol::Tcp
        && let Some(probed) = probe_unix(name)
    {
        return probed.err().map(|e| format!("{name} ({e})"));
    }
    let addr = match resolve(name) {
        Ok(Some(addr)) => addr,
        Ok(None) => return Some(format!("{name} (resolves to no address)")),
        Err(e) => return Some(format!("{name} ({e})")),
    };
    let Err(e) =
        probe_listen_socket(listen, addr, wanted_udp_v4_ports, held_reuse_udp)
    else {
        return None;
    };
    // Only TCP sockets are transferred across upgrade_sock; UDP listeners
    // rebind from scratch and must not be excused by a releasing overlap.
    let ours = listen.protocol == ListenProtocol::Tcp
        && e.kind() == io::ErrorKind::AddrInUse
        && released.iter().any(|(r_proto, r_addr)| {
            *r_proto == listen.protocol && overlaps(r_addr, &addr)
        });
    (!ours).then(|| format!("{name} ({e})"))
}

/// The addresses among `wanted` that a replacement of the process which
/// listens on `held` could not listen on, each with the reason.
///
/// An address this process has is handed over, by the text it is written
/// as, and is not bound again. Every other one is bound by the
/// replacement, which can be tried from here: the same socket options,
/// the same user. One exception: an address that is in use where this
/// process gives one up with the restart, on the same port and an address
/// that overlaps. That may be this process itself, under another spelling
/// of the address, and it lets go of its sockets before the replacement
/// stops trying. What somebody else holds there as well is not seen.
///
/// A `unix:` path is not resolved. One this process already listens on is
/// handed over with the rest. A new one is bound and, when that succeeds,
/// the socket file the probe created is removed.
#[cfg(unix)]
fn unbindable(held: &[ListenAddress], wanted: &[ListenAddress]) -> Vec<String> {
    // The first one a name resolves to, which is the one pingora binds.
    let resolve =
        |name: &str| name.to_socket_addrs().map(|mut addrs| addrs.next());
    let kept = |protocol: ListenProtocol, addr: &str| {
        wanted
            .iter()
            .any(|item| item.protocol == protocol && item.addr == addr)
    };
    // A unix path is not a name. `to_socket_addrs` must not see it.
    let inet = |addr: &str| {
        pingap_core::unix_socket_path(addr.trim())
            .ok()
            .flatten()
            .is_none()
    };
    let released: Vec<(ListenProtocol, SocketAddr)> = held
        .iter()
        .filter(|item| !kept(item.protocol, &item.addr))
        .filter(|item| item.protocol == ListenProtocol::Udp || inet(&item.addr))
        .filter_map(|item| {
            resolve(&item.addr)
                .ok()
                .flatten()
                .map(|addr| (item.protocol, addr))
        })
        .collect();
    let wanted_udp_v4_ports = collect_udp_v4_ports(wanted, &resolve);
    let held_reuse_udp = held_reuseport_udp_set(held, &resolve);
    let mut tried: Vec<(ListenProtocol, &str)> = vec![];
    let mut failed = vec![];
    for listen in wanted {
        let name = listen.addr.as_str();
        // TCP listeners matched by name are handed over via `upgrade_sock`;
        // UDP listeners are resolved first and skip `try_bind_udp` only when
        // already held with `SO_REUSEPORT` and matching `ipv6_only`.
        let tcp_handed_over = listen.protocol == ListenProtocol::Tcp
            && held.iter().any(|item| {
                item.protocol == ListenProtocol::Tcp && item.addr == name
            });
        if tcp_handed_over || tried.contains(&(listen.protocol, name)) {
            continue;
        }
        tried.push((listen.protocol, name));
        if let Some(reason) = probe_wanted_listen(
            listen,
            &released,
            &wanted_udp_v4_ports,
            &held_reuse_udp,
            &resolve,
        ) {
            failed.push(reason);
        }
    }
    failed
}

/// Loads the stored configuration, resolves references, and runs `map` on a
/// blocking thread (since `$FILE:` reads and `get_pid_file` probing hit disk).
#[cfg(unix)]
async fn with_stored_running_config<T, F>(map: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce(&PingapConfig) -> Result<T, String> + Send + 'static,
{
    let manager = crate::runtime::ProxyRuntime::try_process_default()
        .ok_or_else(|| "config manager not initialized".to_string())?
        .config_manager()
        .clone();
    let document = manager.load_all().await.map_err(|e| e.to_string())?;
    // Off this thread: a `$FILE:` reference is read from disk.
    tokio::task::spawn_blocking(move || {
        let config = document
            .to_running_config(pingap_config::MissingReference::Refuse)
            .map_err(|e| e.to_string())?;
        map(&config)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// What the stored configuration listens on: the configuration a
/// replacement would be started on.
#[cfg(unix)]
async fn stored_listen_addresses(
    planned: PlannedListenAddresses,
) -> Result<Vec<ListenAddress>, String> {
    with_stored_running_config(move |config| {
        planned(config).map_err(|e| e.to_string())
    })
    .await
}

/// Resolves a replacement process's `pid_file` against `current_dir` when
/// relative, because a running daemon's cwd is `/` while the replacement is
/// spawned in `cmd.current_dir`.
#[cfg(unix)]
pub(super) fn resolve_restart_pid_file(
    pid_file: &str,
    current_dir: Option<&Path>,
) -> PathBuf {
    let path = Path::new(pid_file);
    if path.is_absolute() {
        return path.to_path_buf();
    }
    if let Some(dir) = current_dir.filter(|d| d.is_dir()) {
        return dir.join(path);
    }
    path.to_path_buf()
}

/// Returns `basic.pid_file` from the stored configuration that the
/// replacement will load, falling back to `fallback` if loading fails.
#[cfg(unix)]
pub(super) async fn stored_restart_pid_file(fallback: &str) -> String {
    match with_stored_running_config(|config| Ok(config.basic.get_pid_file()))
        .await
    {
        Ok(pid_file) => pid_file,
        Err(error) => {
            warn!(
                target: LOG_TARGET,
                error,
                "unable to read stored basic.pid_file, falling back to running pid_file"
            );
            fallback.to_string()
        },
    }
}

/// Refuses a restart whose replacement could not listen on an address the
/// stored configuration adds: a port another program has, an address this
/// machine does not have, a port this user may not bind.
///
/// The replacement only finds out when it builds its listeners, and that
/// is after it has reported ready: this process had signalled itself by
/// then and closed its own listeners a few seconds later, while the
/// replacement gave up and exited. Nobody was left to serve, for one new
/// `addr` that could not be had.
///
/// It is a check ahead of time, not a reservation: what takes the port
/// between here and the replacement's own bind is still not seen.
#[cfg(unix)]
pub(super) async fn check_listen_addresses() -> io::Result<()> {
    let Some(listening) = LISTENING.get() else {
        return Ok(());
    };
    let wanted = match stored_listen_addresses(listening.planned).await {
        Ok(wanted) => wanted,
        // The replacement reads the same and says what is wrong with it,
        // before it reports ready.
        Err(error) => {
            warn!(
                target: LOG_TARGET,
                error,
                "unable to read what the stored configuration listens on, restarting without that check"
            );
            return Ok(());
        },
    };
    let held = listening.held.clone();
    // Off this thread as well: an address given by name is looked up.
    let failed =
        tokio::task::spawn_blocking(move || unbindable(&held, &wanted))
            .await
            .map_err(io::Error::other)?;
    if failed.is_empty() {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        format!(
            "the stored configuration listens on {}, which cannot be bound here",
            failed.join(", ")
        ),
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    /// Short on purpose: AF_UNIX paths are capped at about 100 bytes and a
    /// TMPDIR can eat most of that.
    fn sock_path(tag: &str) -> PathBuf {
        PathBuf::from(format!(
            "/tmp/pingap-listen-{}-{tag}.sock",
            std::process::id()
        ))
    }

    /// Regression: a replacement that could not listen on a new address
    /// was only found out after the running process had given up its own.
    #[test]
    fn test_unbindable() {
        let listen = |addr: &str| ListenAddress {
            protocol: ListenProtocol::Tcp,
            addr: addr.to_string(),
            reuse_port: None,
        };
        let none = Vec::<String>::new();
        // Somebody else has this one.
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = taken.local_addr().unwrap().port();
        let taken_addr = format!("127.0.0.1:{port}");
        // And any port is one that is free.
        let free_addr = "127.0.0.1:0";

        let held = [listen("127.0.0.1:6118")];
        // What is handed over is not bound, in use as it is.
        assert_eq!(
            none,
            unbindable(&[listen(&taken_addr)], &[listen(&taken_addr)])
        );
        assert_eq!(
            none,
            unbindable(&held, &[listen("127.0.0.1:6118"), listen(free_addr)])
        );
        // A port another program listens on, named once however often
        // it is asked for.
        let failed = unbindable(
            &held,
            &[listen(&taken_addr), listen(free_addr), listen(&taken_addr)],
        );
        assert_eq!(1, failed.len(), "{failed:?}");
        assert_eq!(true, failed[0].starts_with(&taken_addr), "{failed:?}");
        // An address this machine does not have (TEST-NET-1), and one
        // that is none.
        let failed =
            unbindable(&held, &[listen("192.0.2.1:6200"), listen("nowhere")]);
        assert_eq!(2, failed.len(), "{failed:?}");

        // In use where this process gives an address up, all of them on
        // that port here: that may be this process under another name,
        // which lets go of it.
        let every = listen(&format!("0.0.0.0:{port}"));
        assert_eq!(
            none,
            unbindable(std::slice::from_ref(&every), &[listen(&taken_addr)])
        );
        // Not so when that address is kept: the socket stays as it is,
        // and the new one next to it cannot be had.
        let failed = unbindable(
            std::slice::from_ref(&every),
            &[every.clone(), listen(&taken_addr)],
        );
        assert_eq!(1, failed.len(), "{failed:?}");
        // Nor when what is given up is another address on that port:
        // it is not what is in the way.
        let failed = unbindable(
            &[listen(&format!("127.0.0.2:{port}"))],
            &[listen(&taken_addr)],
        );
        assert_eq!(1, failed.len(), "{failed:?}");
        // Nor for an address that fails another way on that port.
        let failed = unbindable(
            std::slice::from_ref(&every),
            &[listen(&format!("192.0.2.1:{port}"))],
        );
        assert_eq!(1, failed.len(), "{failed:?}");
    }

    /// A new unix path is bound and the socket file removed. One that is
    /// already listening is reported and its file is left in place. A
    /// path this process holds is handed over and not probed.
    #[test]
    fn test_unbindable_unix() {
        struct DeleteFile(PathBuf);
        impl Drop for DeleteFile {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let path = sock_path("bind");
        let _gone = DeleteFile(path.clone());
        let listen = |addr: &str| ListenAddress {
            protocol: ListenProtocol::Tcp,
            addr: addr.to_string(),
            reuse_port: None,
        };
        let addr = format!("unix:{}", path.display());
        let none = Vec::<String>::new();
        assert_eq!(none, unbindable(&[], &[listen(&addr)]));
        assert!(!path.exists());

        let live = match std::os::unix::net::UnixListener::bind(&path) {
            Ok(listener) => listener,
            Err(err) => panic!("bind {path:?}: {err}"),
        };
        let failed = unbindable(&[], &[listen(&addr)]);
        assert_eq!(1, failed.len(), "{failed:?}");
        assert!(path.exists());
        // Held by this process: not probed, so the live socket stays.
        assert_eq!(none, unbindable(&[listen(&addr)], &[listen(&addr)]));
        assert!(path.exists());
        drop(live);
    }

    #[test]
    fn test_unbindable_udp_and_shared_tcp_port() {
        let listen_tcp = |addr: &str| ListenAddress {
            protocol: ListenProtocol::Tcp,
            addr: addr.to_string(),
            reuse_port: None,
        };
        let listen_udp = |addr: &str, reuse_port: Option<bool>| ListenAddress {
            protocol: ListenProtocol::Udp,
            addr: addr.to_string(),
            reuse_port,
        };
        let none = Vec::<String>::new();

        // A TCP listener on a port does not block a UDP stream on the same port.
        let tcp_taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_addr = tcp_taken.local_addr().unwrap().to_string();
        assert_eq!(
            none,
            unbindable(
                &[listen_tcp(&tcp_addr)],
                &[listen_tcp(&tcp_addr), listen_udp(&tcp_addr, Some(true))],
            )
        );

        // An occupied non-reuseport UDP socket rejects a concurrent bind.
        let udp_no_reuse = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_busy_addr = udp_no_reuse.local_addr().unwrap().to_string();
        let failed =
            unbindable(&[], &[listen_udp(&udp_busy_addr, Some(false))]);
        assert_eq!(1, failed.len(), "{failed:?}");

        // A held SO_REUSEPORT UDP socket allows the replacement to bind concurrently.
        let reuse_sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        reuse_sock.set_reuse_address(true).unwrap();
        reuse_sock.set_reuse_port(true).unwrap();
        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        reuse_sock.bind(&bind_addr.into()).unwrap();
        let reuse_addr = reuse_sock.local_addr().unwrap().as_socket().unwrap();
        let reuse_str = reuse_addr.to_string();
        assert_eq!(
            none,
            unbindable(&[], &[listen_udp(&reuse_str, Some(true))])
        );
        assert_eq!(
            none,
            unbindable(
                &[listen_udp(&reuse_str, Some(true))],
                &[listen_udp(&reuse_str, Some(true))],
            )
        );
    }

    #[test]
    fn test_unbindable_skips_probe_for_already_held_reuseport_udp() {
        let listen_udp = |addr: &str, reuse_port: Option<bool>| ListenAddress {
            protocol: ListenProtocol::Udp,
            addr: addr.to_string(),
            reuse_port,
        };
        let none = Vec::<String>::new();

        // Non-reuseport socket: a real try_bind_udp probe would fail AddrInUse,
        // so returning empty proves the probe is skipped when held & wanted
        // both use SO_REUSEPORT.
        let busy_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let busy_addr = busy_sock.local_addr().unwrap().to_string();
        assert_eq!(
            none,
            unbindable(
                &[listen_udp(&busy_addr, Some(true))],
                &[listen_udp(&busy_addr, Some(true))],
            )
        );

        // Flipping reuse_port from false -> true still probes and fails.
        let failed = unbindable(
            &[listen_udp(&busy_addr, Some(false))],
            &[listen_udp(&busy_addr, Some(true))],
        );
        assert_eq!(1, failed.len(), "{failed:?}");

        // Flipping reuse_port from true -> false still probes and fails against
        // a live SO_REUSEPORT socket.
        let reuse_sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        reuse_sock.set_reuse_address(true).unwrap();
        reuse_sock.set_reuse_port(true).unwrap();
        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        reuse_sock.bind(&bind_addr.into()).unwrap();
        let reuse_addr = reuse_sock.local_addr().unwrap().as_socket().unwrap();
        let reuse_str = reuse_addr.to_string();
        let failed_disable = unbindable(
            &[listen_udp(&reuse_str, Some(true))],
            &[listen_udp(&reuse_str, Some(false))],
        );
        assert_eq!(1, failed_disable.len(), "{failed_disable:?}");
    }

    #[test]
    fn test_overlaps() {
        let addr = |text: &str| text.parse::<SocketAddr>().unwrap();
        let overlap = |a: &str, b: &str| overlaps(&addr(a), &addr(b));
        assert_eq!(true, overlap("127.0.0.1:80", "127.0.0.1:80"));
        assert_eq!(true, overlap("0.0.0.0:80", "127.0.0.1:80"));
        assert_eq!(true, overlap("127.0.0.1:80", "[::]:80"));
        assert_eq!(true, overlap("[::ffff:127.0.0.1]:80", "127.0.0.1:80"));
        assert_eq!(false, overlap("127.0.0.1:80", "127.0.0.2:80"));
        assert_eq!(false, overlap("127.0.0.1:80", "[::1]:80"));
        assert_eq!(false, overlap("0.0.0.0:80", "127.0.0.1:81"));
    }

    #[test]
    fn test_unbindable_udp_released_overlap_is_refused() {
        let listen_udp = |addr: &str, reuse_port: Option<bool>| ListenAddress {
            protocol: ListenProtocol::Udp,
            addr: addr.to_string(),
            reuse_port,
        };
        let held_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = held_sock.local_addr().unwrap().port();
        let failed = unbindable(
            &[listen_udp(&format!("0.0.0.0:{port}"), Some(false))],
            &[listen_udp(&format!("127.0.0.1:{port}"), Some(false))],
        );
        assert_eq!(
            1,
            failed.len(),
            "UDP does not hand over sockets, so released overlap must not excuse AddrInUse"
        );
    }

    #[test]
    fn test_resolve_restart_pid_file() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            PathBuf::from("/var/run/pingap.pid"),
            resolve_restart_pid_file("/var/run/pingap.pid", Some(dir.path()))
        );
        assert_eq!(
            PathBuf::from("/var/run/pingap.pid"),
            resolve_restart_pid_file("/var/run/pingap.pid", None)
        );
        assert_eq!(
            dir.path().join("run/pingap.pid"),
            resolve_restart_pid_file("run/pingap.pid", Some(dir.path()))
        );
        let missing = dir.path().join("missing");
        assert_eq!(
            PathBuf::from("run/pingap.pid"),
            resolve_restart_pid_file("run/pingap.pid", Some(&missing))
        );
        assert_eq!(
            PathBuf::from("run/pingap.pid"),
            resolve_restart_pid_file("run/pingap.pid", None)
        );
    }
}
