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

    fn port_of(s: &Socket) -> u16 {
        s.local_addr().unwrap().as_socket().unwrap().port()
    }

    /// The configured address of a role: the wildcard, as the shipped units pass it.
    fn at(port: u16) -> std::net::SocketAddr {
        std::net::SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), port)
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
}
