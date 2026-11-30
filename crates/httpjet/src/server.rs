//! Listening-socket adoption for the io_uring transport.
//!
//! The process runs as `nobody` and cannot self-bind privileged `:80`/`:443`, so in
//! production systemd socket activation (`httpjet.socket`) binds the sockets as root and
//! passes them as inherited fds; [`listeners_from_plan`] adopts them. The accept loops
//! themselves live in [`crate::uring`] (one pinned-core monoio io_uring runtime per
//! inherited `SO_REUSEPORT` socket); this module only adopts the inherited sockets and
//! hands them on. Alt-port / manual runs (no socket activation) self-bind inside `uring`.

use std::io;
use std::os::fd::FromRawFd;

use socket2::{Socket, Type};
#[cfg(test)]
use tokio::net::TcpListener;

pub(crate) fn set_cloexec(fd: &impl std::os::fd::AsFd) -> io::Result<()> {
    let flags =
        rustix::io::fcntl_getfd(fd).map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
    rustix::io::fcntl_setfd(fd, flags | rustix::io::FdFlags::CLOEXEC)
        .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))
}

/// Systemd socket-activation fds addressed to THIS process (`LISTEN_PID` ==
/// getpid), as the raw range `3..3 + LISTEN_FDS`.
fn activation_fd_range() -> Option<std::ops::Range<i32>> {
    let pid = std::env::var("LISTEN_PID").ok()?.parse::<u32>().ok()?;
    let n = std::env::var("LISTEN_FDS").ok()?.parse::<i32>().ok()?;
    (pid == std::process::id() && n > 0).then(|| 3..3i32.saturating_add(n))
}

/// Mark every inherited activation fd close-on-exec. Must run before anything
/// forks/execs (the in-process lsphp pool): systemd passes them without
/// CLOEXEC, and [`listeners_from_plan`] adopts them only late in startup, so a
/// child spawned in between would hold the public listeners and could
/// `accept()` web connections (#945).
pub(crate) fn cloexec_activation_fds() {
    let Some(range) = activation_fd_range() else {
        return;
    };
    for fd in range {
        // SAFETY: borrowed only for the duration of the fcntl calls; ownership
        // is taken later by `listeners_from_plan`. A closed fd just fails EBADF.
        let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
        if let Err(error) = set_cloexec(&borrowed) {
            tracing::warn!(fd, %error, "socket activation: could not set FD_CLOEXEC");
        }
    }
}

pub(crate) struct PlannedInheritedListeners {
    pub(crate) tcp: std::collections::HashMap<
        crate::uring::worker_group::TcpListenerId,
        Vec<std::net::TcpListener>,
    >,
    pub(crate) quic: std::collections::HashMap<std::sync::Arc<str>, Vec<std::net::UdpSocket>>,
    pub(crate) unix:
        std::collections::HashMap<std::path::PathBuf, std::os::unix::net::UnixListener>,
}

/// Adopt exactly the endpoints in the launch plan. All descriptors become owned
/// before validation, so any failure closes the entire unactivated candidate set.
pub(crate) fn listeners_from_plan(
    plan: &crate::listener_plan::TcpPlan<'_>,
    mode: crate::listener_plan::ListenerMode,
    quic_enabled: bool,
) -> io::Result<Option<PlannedInheritedListeners>> {
    let Some(range) = activation_fd_range() else {
        return Ok(None);
    };
    // SAFETY: systemd transferred these descriptors to this process. This entry
    // point is called exactly once after CLOEXEC was set before spawning PHP.
    let sockets: Vec<_> = range.map(|fd| unsafe { Socket::from_raw_fd(fd) }).collect();
    adopt_planned_sockets(sockets, plan, mode, quic_enabled).map(Some)
}

fn adopt_planned_sockets(
    sockets: Vec<Socket>,
    plan: &crate::listener_plan::TcpPlan<'_>,
    mode: crate::listener_plan::ListenerMode,
    quic_enabled: bool,
) -> io::Result<PlannedInheritedListeners> {
    use std::collections::HashMap;

    let mut inherited = PlannedInheritedListeners {
        tcp: HashMap::new(),
        quic: HashMap::new(),
        unix: HashMap::new(),
    };
    for socket in sockets {
        set_cloexec(&socket)?;
        socket.set_nonblocking(true)?;
        let kind = socket.r#type()?;
        let local = socket.local_addr()?;
        if local.is_unix() {
            let path = local
                .as_pathname()
                .ok_or_else(|| io::Error::other("unnamed inherited Unix listener"))?;
            if kind != Type::STREAM || !plan.unix.iter().any(|target| target.path == path) {
                return Err(io::Error::other(format!(
                    "unexpected inherited Unix socket {}",
                    path.display()
                )));
            }
            use std::os::unix::fs::PermissionsExt;
            if std::fs::symlink_metadata(path)?.permissions().mode() & 0o002 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "inherited Unix socket is world-writable",
                ));
            }
            let path = path.to_path_buf();
            let owned: std::os::fd::OwnedFd = socket.into();
            if inherited
                .unix
                .insert(path, std::os::unix::net::UnixListener::from(owned))
                .is_some()
            {
                return Err(io::Error::other(
                    "duplicate inherited Unix socket descriptor",
                ));
            }
            continue;
        }
        let address = local
            .as_socket()
            .ok_or_else(|| io::Error::other("unsupported inherited socket family"))?;
        let mut matches = plan.targets.iter().filter(|target| {
            let transport_matches = kind == Type::STREAM
                || (kind == Type::DGRAM && target.identity.tls && quic_enabled);
            transport_matches
                && (target.address == address
                    || mode == crate::listener_plan::ListenerMode::Legacy
                        && target.address.port() == address.port()
                        && plan
                            .targets
                            .iter()
                            .filter(|other| other.address.port() == address.port())
                            .count()
                            == 1)
        });
        let target = matches
            .next()
            .ok_or_else(|| io::Error::other(format!("unexpected inherited socket {address}")))?;
        if matches.next().is_some() {
            return Err(io::Error::other(format!(
                "ambiguous inherited socket {address}"
            )));
        }
        if mode == crate::listener_plan::ListenerMode::Xml
            && address.is_ipv6()
            && !socket.only_v6()?
        {
            return Err(io::Error::other(
                "XML IPv6 socket activation requires BindIPv6Only=ipv6-only",
            ));
        }
        if kind == Type::STREAM {
            inherited
                .tcp
                .entry(target.identity.clone())
                .or_default()
                .push(socket.into());
        } else {
            inherited
                .quic
                .entry(target.identity.name.clone())
                .or_default()
                .push(socket.into());
        }
    }
    for target in &plan.targets {
        if !inherited.tcp.contains_key(&target.identity)
            || quic_enabled
                && target.identity.tls
                && !inherited.quic.contains_key(&target.identity.name)
        {
            return Err(io::Error::other(format!(
                "socket activation omitted listener {}",
                target.identity.name
            )));
        }
    }
    if plan
        .unix
        .iter()
        .any(|target| !inherited.unix.contains_key(&target.path))
    {
        return Err(io::Error::other(
            "socket activation omitted a configured Unix listener",
        ));
    }
    Ok(inherited)
}

/// Adopt sockets passed by systemd socket activation (`sd_listen_fds`). Returns
/// `Ok(None)` when not socket-activated (no `LISTEN_FDS`) — the caller then
/// self-binds (alt-port test instances are unaffected). Classifies each inherited
/// fd by introspection (`getsockname`/`SO_TYPE`), NOT by `LISTEN_FDNAMES` (systemd
/// collapses duplicate names), so fd order does not matter. Does NOT re-bind/re-listen.

/// One inherited activation fd, classified by family/type/address.
#[cfg(test)]
#[allow(dead_code)]
enum Adopted {
    Http(tokio::net::TcpListener),
    Https(tokio::net::TcpListener),
    Quic(std::net::UdpSocket),
    Unix(std::os::unix::net::UnixListener),
    /// Nothing httpjet serves on — the caller closes the fd (loud in the logs).
    Unknown,
}

/// (Tier 2) Classify ONE socket-activated fd by family/type/address: TCP STREAM
/// (http/https) and UDP DGRAM (quic) against the configured addresses, and AF_UNIX
/// STREAM by exact pathname match against the configured UDS path. Everything else
/// is `Unknown` and gets closed.
///
/// The two roles normally use different ports, and then the port alone decides, so a
/// `.socket` unit may bind any address for it (wildcard, dual-stack, one interface).
/// When both roles share a port only the full address can tell them apart: matching
/// on the port there adopted the TLS listener's fds as plain HTTP.
#[cfg(test)]
fn classify_activated(
    sock: Socket,
    http: std::net::SocketAddr,
    https: std::net::SocketAddr,
    uds_path: Option<&std::path::Path>,
) -> io::Result<Adopted> {
    let ty = sock.r#type()?;
    let local = sock.local_addr()?;
    if local.is_unix() {
        // Adopt only the EXACT configured path; an unmatched AF_UNIX fd is a
        // misconfigured .socket unit — close it rather than serve on a mystery socket.
        if ty == Type::STREAM && local.as_pathname().is_some_and(|p| Some(p) == uds_path) {
            // Every peer of this listener is trusted as loopback (purge and ready
            // endpoints, mTLS exemption), so the socket file's mode is the access
            // boundary. systemd's default SocketMode is 0666: refuse to serve on it.
            if let Some(path) = local.as_pathname() {
                use std::os::unix::fs::PermissionsExt;
                if std::fs::symlink_metadata(path)?.permissions().mode() & 0o002 != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "inherited unix listener {} is world-writable; set SocketMode=0660 (its peers are trusted as loopback)",
                            path.display()
                        ),
                    ));
                }
            }
            // socket2 hands the fd over as an OwnedFd; std adopts it by value.
            let owned: std::os::fd::OwnedFd = sock.into();
            return Ok(Adopted::Unix(std::os::unix::net::UnixListener::from(owned)));
        }
        return Ok(Adopted::Unknown);
    }
    let Some(local) = local.as_socket() else {
        return Ok(Adopted::Unknown);
    };
    let serves = |role: std::net::SocketAddr| {
        if http.port() == https.port() {
            local == role
        } else {
            local.port() == role.port()
        }
    };
    if ty == Type::STREAM && serves(http) {
        return Ok(Adopted::Http(TcpListener::from_std(sock.into())?));
    }
    if ty == Type::STREAM && serves(https) {
        return Ok(Adopted::Https(TcpListener::from_std(sock.into())?));
    }
    if ty == Type::DGRAM && serves(https) {
        return Ok(Adopted::Quic(sock.into()));
    }
    Ok(Adopted::Unknown)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adopted_socket_is_marked_close_on_exec() {
        let socket = Socket::new(socket2::Domain::UNIX, Type::STREAM, None).unwrap();
        rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::empty()).unwrap();

        set_cloexec(&socket).unwrap();

        assert!(
            rustix::io::fcntl_getfd(&socket)
                .unwrap()
                .contains(rustix::io::FdFlags::CLOEXEC)
        );
    }
}

#[cfg(test)]
mod classify_tests {
    use super::*;
    use socket2::{Domain, Protocol as S2Protocol};

    fn tcp() -> Socket {
        let s = Socket::new(Domain::IPV4, Type::STREAM, Some(S2Protocol::TCP)).unwrap();
        s.bind(
            &"127.0.0.1:0"
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .into(),
        )
        .unwrap();
        s.set_nonblocking(true).unwrap();
        s.listen(8).unwrap();
        s
    }

    fn udp(port: u16) -> Socket {
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(S2Protocol::UDP)).unwrap();
        s.bind(
            &format!("127.0.0.1:{port}")
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .into(),
        )
        .unwrap();
        s.set_nonblocking(true).unwrap();
        s
    }

    fn unix(path: &std::path::Path) -> Socket {
        // Dropping a bound UnixListener does NOT unlink its file — clear any
        // leftover from an earlier bind in this test.
        let _ = std::fs::remove_file(path);
        let s = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        s.bind(&socket2::SockAddr::unix(path).unwrap()).unwrap();
        s.set_nonblocking(true).unwrap();
        s.listen(8).unwrap();
        s
    }

    fn port_of(s: &Socket) -> u16 {
        s.local_addr().unwrap().as_socket().unwrap().port()
    }

    /// The configured address of a role: the wildcard, as the shipped units pass it.
    fn at(port: u16) -> std::net::SocketAddr {
        std::net::SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), port)
    }

    fn tcp_on(address: &str) -> Socket {
        let s = Socket::new(Domain::IPV4, Type::STREAM, Some(S2Protocol::TCP)).unwrap();
        s.set_reuse_address(true).unwrap();
        s.bind(&address.parse::<std::net::SocketAddr>().unwrap().into())
            .unwrap();
        s.set_nonblocking(true).unwrap();
        s.listen(8).unwrap();
        s
    }

    fn target(
        name: &str,
        address: std::net::SocketAddr,
        tls: bool,
    ) -> crate::listener_plan::TcpTarget<'static> {
        crate::listener_plan::TcpTarget {
            identity: crate::uring::worker_group::TcpListenerId {
                name: name.into(),
                tls,
            },
            address,
            listener: None,
        }
    }

    #[test]
    fn planned_activation_adopts_every_tcp_and_quic_listener() {
        use crate::listener_plan::{ListenerMode, TcpPlan};
        let one = tcp();
        let two = tcp();
        let secure = tcp();
        let a = one.local_addr().unwrap().as_socket().unwrap();
        let b = two.local_addr().unwrap().as_socket().unwrap();
        let c = secure.local_addr().unwrap().as_socket().unwrap();
        let datagram = udp(c.port());
        let plan = TcpPlan {
            targets: vec![
                target("first", a, false),
                target("second", b, false),
                target("secure", c, true),
            ],
            unix: vec![],
        };
        let adopted = adopt_planned_sockets(
            vec![secure, one, datagram, two],
            &plan,
            ListenerMode::Xml,
            true,
        )
        .unwrap();
        assert_eq!(adopted.tcp.len(), 3);
        assert_eq!(adopted.quic.len(), 1);
        for endpoint in &plan.targets {
            assert_eq!(
                adopted.tcp[&endpoint.identity][0].local_addr().unwrap(),
                endpoint.address
            );
        }
    }

    #[test]
    fn planned_activation_rejects_missing_or_unexpected_endpoints() {
        use crate::listener_plan::{ListenerMode, TcpPlan};
        let one = tcp();
        let two = tcp();
        let a = one.local_addr().unwrap().as_socket().unwrap();
        let b = two.local_addr().unwrap().as_socket().unwrap();
        let plan = TcpPlan {
            targets: vec![target("first", a, false), target("second", b, false)],
            unix: vec![],
        };
        assert!(adopt_planned_sockets(vec![one], &plan, ListenerMode::Xml, false).is_err());
        let empty = TcpPlan {
            targets: vec![],
            unix: vec![],
        };
        assert!(adopt_planned_sockets(vec![two], &empty, ListenerMode::Xml, false).is_err());
    }

    #[test]
    fn planned_activation_keeps_legacy_unique_port_fallback_explicit() {
        use crate::listener_plan::{ListenerMode, TcpPlan};
        let one = tcp();
        let port = port_of(&one);
        let plan = TcpPlan {
            targets: vec![target("first", at(port), false)],
            unix: vec![],
        };
        assert!(
            adopt_planned_sockets(
                vec![one.try_clone().unwrap()],
                &plan,
                ListenerMode::Xml,
                false
            )
            .is_err()
        );
        assert!(adopt_planned_sockets(vec![one], &plan, ListenerMode::Legacy, false).is_ok());
    }

    /// (#1198) Two roles on one port: the port cannot tell the TLS listener's fd from
    /// the plain one, so each is matched by its full address.
    #[tokio::test]
    async fn roles_sharing_a_port_classify_by_full_address() {
        let plain = tcp();
        let port = port_of(&plain);
        let http: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let https: std::net::SocketAddr = format!("127.0.0.2:{port}").parse().unwrap();
        let secure = tcp_on(&https.to_string());
        let other = tcp_on(&format!("127.0.0.3:{port}"));

        assert!(matches!(
            classify_activated(secure, http, https, None).unwrap(),
            Adopted::Https(_)
        ));
        assert!(matches!(
            classify_activated(plain, http, https, None).unwrap(),
            Adopted::Http(_)
        ));
        assert!(matches!(
            classify_activated(other, http, https, None).unwrap(),
            Adopted::Unknown
        ));
    }

    #[tokio::test]
    async fn tcp_and_udp_fds_classify_by_port_and_type() {
        let http = tcp();
        let http_port = port_of(&http);
        let https = tcp();
        let https_port = port_of(&https);

        match classify_activated(http, at(http_port), at(https_port), None).unwrap() {
            Adopted::Http(_) => {}
            _ => panic!("a TCP stream on the http port must classify as Http"),
        }
        match classify_activated(https, at(http_port), at(https_port), None).unwrap() {
            Adopted::Https(_) => {}
            _ => panic!("a TCP stream on the https port must classify as Https"),
        }
        // A UDP socket on the https port is the QUIC listener — but a UDP fd on
        // some third port is Unknown, not a listener we serve.
        let quic = udp(https_port);
        match classify_activated(quic, at(http_port), at(https_port), None).unwrap() {
            Adopted::Quic(_) => {}
            _ => panic!("UDP on the https port must classify as Quic"),
        }
        let stray_udp = udp(0);
        let stray_port = port_of(&stray_udp);
        assert!(matches!(
            classify_activated(stray_udp, at(http_port), at(https_port), None).unwrap(),
            Adopted::Unknown
        ));
        let _ = stray_port;
    }

    #[tokio::test]
    async fn unix_fds_adopt_only_on_exact_path_match() {
        let dir = std::env::temp_dir().join(format!(
            "hj-classify-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let configured = dir.join("http.sock");
        let other = dir.join("other.sock");

        // Exact pathname match adopts.
        let mine = unix(&configured);
        match classify_activated(mine, at(80), at(443), Some(&configured)).unwrap() {
            Adopted::Unix(_) => {}
            _ => panic!("the configured UDS path must classify as Unix"),
        }
        // The configured path with a world-writable socket file is refused.
        let open_path = dir.join("open.sock");
        let open = unix(&open_path);
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&open_path, std::fs::Permissions::from_mode(0o666)).unwrap();
        }
        assert!(classify_activated(open, at(80), at(443), Some(&open_path)).is_err());
        // A DIFFERENT unix path is Unknown even when a UDS path is configured.
        let stranger = unix(&other);
        assert!(matches!(
            classify_activated(stranger, at(80), at(443), Some(&configured)).unwrap(),
            Adopted::Unknown
        ));
        // No UDS configured at all: every AF_UNIX fd is Unknown.
        let unconfigured = unix(&configured);
        assert!(matches!(
            classify_activated(unconfigured, at(80), at(443), None).unwrap(),
            Adopted::Unknown
        ));

        std::fs::remove_dir_all(&dir).ok();
    }
}
