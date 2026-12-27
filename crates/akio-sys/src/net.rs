use crate::ffi;
use std::io;
use std::mem;
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener, TcpStream,
};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::sync::Mutex;

pub(crate) fn cvt(r: ffi::c_int) -> io::Result<ffi::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

pub(crate) fn sockaddr(addr: &SocketAddr) -> (ffi::sockaddr_storage, ffi::socklen_t) {
    // SAFETY: sockaddr_storage is plain-old-data; all-zero is a valid value.
    let mut ss: ffi::sockaddr_storage = unsafe { mem::zeroed() };
    let len = match addr {
        SocketAddr::V4(a) => {
            // SAFETY: sockaddr_in fits in sockaddr_storage and shares its alignment.
            let sin = unsafe { &mut *(&raw mut ss).cast::<ffi::sockaddr_in>() };
            sin.sin_family = ffi::AF_INET as ffi::sa_family_t;
            sin.sin_port = a.port().to_be();
            sin.sin_addr = ffi::in_addr {
                s_addr: u32::from_ne_bytes(a.ip().octets()),
            };
            #[cfg(target_os = "macos")]
            {
                sin.sin_len = size_of::<ffi::sockaddr_in>() as u8;
            }
            size_of::<ffi::sockaddr_in>()
        }
        SocketAddr::V6(a) => {
            // SAFETY: as above for sockaddr_in6.
            let sin6 = unsafe { &mut *(&raw mut ss).cast::<ffi::sockaddr_in6>() };
            sin6.sin6_family = ffi::AF_INET6 as ffi::sa_family_t;
            sin6.sin6_port = a.port().to_be();
            sin6.sin6_flowinfo = a.flowinfo();
            sin6.sin6_addr = ffi::in6_addr {
                s6_addr: a.ip().octets(),
            };
            sin6.sin6_scope_id = a.scope_id();
            #[cfg(target_os = "macos")]
            {
                sin6.sin6_len = size_of::<ffi::sockaddr_in6>() as u8;
            }
            size_of::<ffi::sockaddr_in6>()
        }
    };
    (ss, len as ffi::socklen_t)
}

/// The address the kernel stored in `ss`, IPv4-mapped IPv6 reported as IPv4.
pub(crate) fn parse_addr(ss: &ffi::sockaddr_storage) -> Option<SocketAddr> {
    match ffi::c_int::from(ss.ss_family) {
        ffi::AF_INET => {
            // SAFETY: the family says the kernel stored a sockaddr_in here.
            let a = unsafe { &*std::ptr::from_ref(ss).cast::<ffi::sockaddr_in>() };
            Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(a.sin_port),
            )))
        }
        ffi::AF_INET6 => {
            // SAFETY: the family says the kernel stored a sockaddr_in6 here.
            let a = unsafe { &*std::ptr::from_ref(ss).cast::<ffi::sockaddr_in6>() };
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(a.sin6_addr.s6_addr),
                u16::from_be(a.sin6_port),
                a.sin6_flowinfo,
                a.sin6_scope_id,
            )))
        }
        _ => None,
    }
    .map(|a| match a.ip() {
        // Report IPv4-mapped IPv6 peers as plain IPv4 so they match `SocketAddr`s users compare.
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), a.port()),
            None => a,
        },
        _ => a,
    })
}

/// Creates a non-blocking, close-on-exec TCP socket of the family of `addr`.
fn socket(addr: &SocketAddr) -> io::Result<OwnedFd> {
    socket_of(addr, ffi::SOCK_STREAM)
}

/// As [`socket`], with an explicit socket type (`SOCK_STREAM` / `SOCK_DGRAM`).
fn socket_of(addr: &SocketAddr, ty: ffi::c_int) -> io::Result<OwnedFd> {
    let domain = if addr.is_ipv4() {
        ffi::AF_INET
    } else {
        ffi::AF_INET6
    };
    #[cfg(target_os = "linux")]
    let fd = {
        // SAFETY: plain syscall with valid constant arguments.
        let fd =
            cvt(unsafe { ffi::socket(domain, ty | ffi::SOCK_NONBLOCK | ffi::SOCK_CLOEXEC, 0) })?;
        // SAFETY: `fd` was just created by socket(2) and is owned by no one else.
        unsafe { OwnedFd::from_raw_fd(fd) }
    };
    #[cfg(not(target_os = "linux"))]
    let fd = {
        // SAFETY: plain syscall with valid constant arguments.
        let fd = cvt(unsafe { ffi::socket(domain, ty, 0) })?;
        // SAFETY: `fd` was just created by socket(2) and is owned by no one else. Owning it
        // before the fcntl calls closes it if they fail.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        crate::poller::set_nonblock_cloexec(std::os::fd::AsRawFd::as_raw_fd(&fd))?;
        fd
    };
    Ok(fd)
}

pub(crate) fn setsockopt_int(
    fd: RawFd,
    level: ffi::c_int,
    name: ffi::c_int,
    v: ffi::c_int,
) -> io::Result<()> {
    // SAFETY: `v` outlives the call and the length matches its type.
    cvt(unsafe {
        ffi::setsockopt(
            fd,
            level,
            name,
            (&raw const v).cast::<ffi::c_void>(),
            size_of::<ffi::c_int>() as ffi::socklen_t,
        )
    })
    .map(drop)
}

/// Binds and listens on `addr` with `SO_REUSEADDR`, and `SO_REUSEPORT` when `reuseport` is set.
/// The returned listener is non-blocking.
pub fn listen(addr: SocketAddr, reuseport: bool, backlog: i32) -> io::Result<TcpListener> {
    listen_with_options(addr, reuseport, backlog, None, None, None)
}

/// Like [`listen`], additionally applying optional socket buffer sizes (`SO_SNDBUF`,
/// `SO_RCVBUF`) and `TCP_USER_TIMEOUT` (Linux) before `listen(2)` so accepted connections
/// inherit them without giving up `SO_REUSEPORT`.
pub fn listen_with_options(
    addr: SocketAddr,
    reuseport: bool,
    backlog: i32,
    send_buf: Option<usize>,
    recv_buf: Option<usize>,
    tcp_user_timeout: Option<std::time::Duration>,
) -> io::Result<TcpListener> {
    let fd = socket(&addr)?;
    let raw = std::os::fd::AsRawFd::as_raw_fd(&fd);
    setsockopt_int(raw, ffi::SOL_SOCKET, ffi::SO_REUSEADDR, 1)?;
    if reuseport {
        setsockopt_int(raw, ffi::SOL_SOCKET, ffi::SO_REUSEPORT, 1)?;
    }
    if let SocketAddr::V6(_) = addr {
        setsockopt_int(raw, ffi::IPPROTO_IPV6, ffi::IPV6_V6ONLY, 0).ok();
    }
    if send_buf.is_some() || recv_buf.is_some() {
        set_buffer_sizes(&fd, send_buf, recv_buf)?;
    }
    if let Some(t) = tcp_user_timeout {
        set_tcp_user_timeout(&fd, t)?;
    }
    let (ss, len) = sockaddr(&addr);
    // SAFETY: `ss` is a valid sockaddr of `len` bytes.
    cvt(unsafe { ffi::bind(raw, (&raw const ss).cast::<ffi::sockaddr>(), len) })?;
    // SAFETY: plain syscall on an owned fd.
    cvt(unsafe { ffi::listen(raw, backlog) })?;
    Ok(TcpListener::from(fd))
}

/// Sets `TCP_USER_TIMEOUT` on `socket` (Linux; returns `Unsupported` elsewhere): how long
/// transmitted data may remain unacknowledged (or a connection stay stalled in `FIN-WAIT-1`)
/// before the kernel forcibly closes it. Set on a listening socket, Linux inherits it on
/// accepted connections.
pub fn set_tcp_user_timeout(
    socket: &impl std::os::fd::AsFd,
    timeout: std::time::Duration,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let fd = std::os::fd::AsRawFd::as_raw_fd(&socket.as_fd());
        let ms = ffi::c_int::try_from(timeout.as_millis()).unwrap_or(ffi::c_int::MAX);
        setsockopt_int(fd, ffi::IPPROTO_TCP, ffi::TCP_USER_TIMEOUT, ms)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, timeout);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TCP_USER_TIMEOUT is only supported on Linux",
        ))
    }
}

/// Calls `listen(2)` again on a listening socket with a new `backlog`: Linux and macOS update
/// the queue limit of the live socket in place (connections already queued stay queued). The
/// kernel caps the value (`net.core.somaxconn`, `kern.ipc.somaxconn`).
pub fn set_backlog(listener: &TcpListener, backlog: i32) -> io::Result<()> {
    let raw = std::os::fd::AsRawFd::as_raw_fd(listener);
    // SAFETY: plain syscall on a descriptor `listener` keeps open.
    cvt(unsafe { ffi::listen(raw, backlog) }).map(drop)
}

/// Stops a listening socket listening now, whatever else still holds it open (an io_uring
/// accept in flight, a clone): `shutdown(SHUT_RD)`, which on Linux takes it out of its
/// `SO_REUSEPORT` group at once, so new connections go to the group's other sockets, and resets
/// the connections queued on it, as closing it would. Not for a socket other processes share.
pub fn stop_listening(listener: &TcpListener) -> io::Result<()> {
    let raw = std::os::fd::AsRawFd::as_raw_fd(listener);
    // SAFETY: plain syscall on a descriptor `listener` keeps open.
    cvt(unsafe { ffi::shutdown(raw, ffi::SHUT_RD) }).map(drop)
}

/// Makes the close of `stream` reset the connection instead of ending it with a FIN:
/// `SO_LINGER` on with a zero timeout, so the kernel sends an RST and drops what is still
/// unsent when the socket's last descriptor (or other reference) goes. For a connection given
/// up with input it never read, as closing a socket with input still queued does on Linux
/// (akit's A302). On a Unix-domain socket the option is accepted and has no effect.
pub fn reset_on_close(stream: &TcpStream) -> io::Result<()> {
    let raw = std::os::fd::AsRawFd::as_raw_fd(stream);
    let v = ffi::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `v` outlives the call and the length matches its type.
    cvt(unsafe {
        ffi::setsockopt(
            raw,
            ffi::SOL_SOCKET,
            ffi::SO_LINGER,
            (&raw const v).cast::<ffi::c_void>(),
            size_of::<ffi::linger>() as ffi::socklen_t,
        )
    })
    .map(drop)
}

/// The accept-queue limit the kernel applies to a listening socket (Linux: `tcpi_sacked` of
/// `TCP_INFO`, which holds `sk_max_ack_backlog` for listeners). For tests.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub fn listen_backlog(listener: &TcpListener) -> io::Result<u32> {
    let raw = std::os::fd::AsRawFd::as_raw_fd(listener);
    // `struct tcp_info`: 8 bytes of u8 fields, then u32s: rto, ato, snd_mss, rcv_mss, unacked,
    // sacked, ...; 104 bytes cover every kernel since 2.6.
    let mut buf = [0u8; 104];
    let mut len = buf.len() as ffi::socklen_t;
    // SAFETY: `buf` is valid for `len` bytes of writes; the kernel writes at most `len`.
    cvt(unsafe {
        ffi::getsockopt(
            raw,
            ffi::IPPROTO_TCP,
            ffi::TCP_INFO,
            buf.as_mut_ptr().cast(),
            &raw mut len,
        )
    })?;
    if (len as usize) < 32 {
        return Err(io::Error::other("short tcp_info"));
    }
    Ok(u32::from_ne_bytes([buf[28], buf[29], buf[30], buf[31]]))
}

/// Binds a non-blocking UDP socket on `addr` with `SO_REUSEADDR`, and `SO_REUSEPORT` when
/// `reuseport` is set (on Linux the kernel then spreads peers over the sockets by 4-tuple hash).
pub fn listen_udp(addr: SocketAddr, reuseport: bool) -> io::Result<std::net::UdpSocket> {
    let fd = socket_of(&addr, ffi::SOCK_DGRAM)?;
    let raw = std::os::fd::AsRawFd::as_raw_fd(&fd);
    setsockopt_int(raw, ffi::SOL_SOCKET, ffi::SO_REUSEADDR, 1)?;
    if reuseport {
        setsockopt_int(raw, ffi::SOL_SOCKET, ffi::SO_REUSEPORT, 1)?;
    }
    if let SocketAddr::V6(_) = addr {
        setsockopt_int(raw, ffi::IPPROTO_IPV6, ffi::IPV6_V6ONLY, 0).ok();
    }
    let (ss, len) = sockaddr(&addr);
    // SAFETY: `ss` is a valid sockaddr of `len` bytes.
    cvt(unsafe { ffi::bind(raw, (&raw const ss).cast::<ffi::sockaddr>(), len) })?;
    Ok(std::net::UdpSocket::from(fd))
}

/// Sets the hop limit of the IPv6 multicast datagrams `socket` sends (`IPV6_MULTICAST_HOPS`):
/// the IPv6 counterpart of `UdpSocket::set_multicast_ttl_v4`, which std lacks. 0 to 255; the
/// kernel's default is 1 (the link). mDNS sends with 255 (RFC 6762 §11), as some responders
/// check it on reception.
pub fn set_multicast_hops_v6(socket: &std::net::UdpSocket, hops: u32) -> io::Result<()> {
    set_hops_v6(socket, ffi::IPV6_MULTICAST_HOPS, hops)
}

/// The hop limit of the IPv6 multicast datagrams `socket` sends (see
/// [`set_multicast_hops_v6`]).
pub fn multicast_hops_v6(socket: &std::net::UdpSocket) -> io::Result<u32> {
    hops_v6(socket, ffi::IPV6_MULTICAST_HOPS)
}

/// Sets the hop limit of the IPv6 unicast datagrams `socket` sends (`IPV6_UNICAST_HOPS`):
/// the IPv6 counterpart of `UdpSocket::set_ttl`, which std lacks. 0 to 255; the kernel's
/// default is the route's (usually 64). mDNS sends its unicast responses with 255 too (RFC
/// 6762 §11).
pub fn set_unicast_hops_v6(socket: &std::net::UdpSocket, hops: u32) -> io::Result<()> {
    set_hops_v6(socket, ffi::IPV6_UNICAST_HOPS, hops)
}

/// Sets the sizes of `socket`'s send and receive buffers (`SO_SNDBUF`, `SO_RCVBUF`), each when
/// given (akit's A314). A size set is fixed: Linux stops autotuning that buffer, which otherwise
/// grows a TCP socket's buffers up to `tcp_wmem[2]` and `tcp_rmem[2]` (16 MiB on some hosts). The
/// kernel may round, cap (`wmem_max`, `rmem_max`) and, on Linux, double the value for its own
/// bookkeeping: [`buffer_sizes`] reads what it took. On Linux, sizes set on a listener are
/// inherited by the connections it accepts (macOS keeps its own receive size for them: set it on
/// the accepted socket). Values past `c_int::MAX` are capped to it.
pub fn set_buffer_sizes(
    socket: &impl std::os::fd::AsFd,
    send: Option<usize>,
    recv: Option<usize>,
) -> io::Result<()> {
    let fd = std::os::fd::AsRawFd::as_raw_fd(&socket.as_fd());
    let int = |n: usize| ffi::c_int::try_from(n).unwrap_or(ffi::c_int::MAX);
    if let Some(n) = send {
        setsockopt_int(fd, ffi::SOL_SOCKET, ffi::SO_SNDBUF, int(n))?;
    }
    if let Some(n) = recv {
        setsockopt_int(fd, ffi::SOL_SOCKET, ffi::SO_RCVBUF, int(n))?;
    }
    Ok(())
}

/// The sizes of `socket`'s send and receive buffers as the kernel reports them (`SO_SNDBUF`,
/// `SO_RCVBUF`): what [`set_buffer_sizes`] made of a size, or where autotuning has grown them.
pub fn buffer_sizes(socket: &impl std::os::fd::AsFd) -> io::Result<(usize, usize)> {
    let fd = std::os::fd::AsRawFd::as_raw_fd(&socket.as_fd());
    let get = |name| -> io::Result<usize> {
        let mut v: ffi::c_int = 0;
        let mut len = size_of::<ffi::c_int>() as ffi::socklen_t;
        // SAFETY: `v` is valid for `len` bytes of writes; the kernel writes at most `len`.
        cvt(unsafe {
            ffi::getsockopt(
                fd,
                ffi::SOL_SOCKET,
                name,
                (&raw mut v).cast::<ffi::c_void>(),
                &raw mut len,
            )
        })?;
        Ok(usize::try_from(v).unwrap_or(0))
    };
    Ok((get(ffi::SO_SNDBUF)?, get(ffi::SO_RCVBUF)?))
}

/// Sets the boolean socket options `v4` and `v6` (level, name) to 1 on `fd`: an IPv4 socket
/// refuses the IPv6 one; an IPv6 one takes both (the IPv4 one covers IPv4-mapped peers).
/// Whether either was set.
pub(crate) fn set_both(
    fd: RawFd,
    v4: (ffi::c_int, ffi::c_int),
    v6: (ffi::c_int, ffi::c_int),
) -> bool {
    let a = setsockopt_int(fd, v4.0, v4.1, 1).is_ok();
    let b = setsockopt_int(fd, v6.0, v6.1, 1).is_ok();
    a || b
}

/// What the kernel reported about a received datagram besides its data and sender, each 0
/// when not reported: the traffic class byte (IPv4 TOS / IPv6 traffic class: DSCP and ECN), the
/// TTL / hop limit (asked for with `enable_recv_ttl`), and the index of the interface it
/// arrived on (asked for with [`enable_recv_interface`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecvInfo {
    /// The traffic class byte (DSCP in the upper six bits, ECN in the low two).
    pub tos: u8,
    /// The TTL (IPv4) or hop limit (IPv6).
    pub ttl: u8,
    /// The index of the interface the datagram arrived on (as [`interfaces`](crate::interfaces)
    /// lists them).
    pub interface: u32,
}

impl RecvInfo {
    /// The fields of a datagram (for tests and userspace stacks).
    pub fn new(tos: u8, ttl: u8, interface: u32) -> RecvInfo {
        RecvInfo {
            tos,
            ttl,
            interface,
        }
    }
}

/// Asks the kernel to report (`on`), or to stop reporting, the interface every datagram `fd`
/// (a UDP socket) receives arrived on: Linux `IP_PKTINFO`, macOS `IP_RECVPKTINFO`, and
/// `IPV6_RECVPKTINFO` (an IPv4 socket refuses the IPv6 option; an IPv6 one takes both, the
/// IPv4 one covering IPv4-mapped peers). The `in_pktinfo` / `in6_pktinfo` control message then
/// comes with each datagram ([`RecvInfo::interface`]). Whether either option was accepted.
/// Off by default: only a socket that must tell links apart (an mDNS responder) wants the
/// extra control message on every datagram.
pub fn enable_recv_interface(fd: RawFd, on: bool) -> bool {
    #[cfg(target_os = "linux")]
    let v4 = ffi::IP_PKTINFO;
    #[cfg(target_os = "macos")]
    let v4 = ffi::IP_RECVPKTINFO;
    let v = ffi::c_int::from(on);
    let a = setsockopt_int(fd, ffi::IPPROTO_IP, v4, v).is_ok();
    let b = setsockopt_int(fd, ffi::IPPROTO_IPV6, ffi::IPV6_RECVPKTINFO, v).is_ok();
    a || b
}

/// Sets the "don't fragment" bit of the IPv4 datagrams `fd` (a UDP socket) sends, or clears it
/// (`IP_MTU_DISCOVER` with `IP_PMTUDISC_DO` / `IP_PMTUDISC_DONT` on Linux, `IP_DONTFRAG` on
/// macOS). With it set, a datagram larger than the path MTU the kernel knows is refused with
/// `EMSGSIZE` instead of being fragmented; cleared, it is fragmented and the routers on the
/// way may fragment it further. On an IPv6 socket it also sets `IPV6_DONTFRAG` (IPv6 routers
/// never fragment; the option keeps the sender from doing it). Linux's default (no call) is
/// path MTU discovery: DF set while the datagram fits the known path MTU.
pub fn set_dont_fragment(fd: RawFd, v6_socket: bool, on: bool) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let r4 = setsockopt_int(
        fd,
        ffi::IPPROTO_IP,
        ffi::IP_MTU_DISCOVER,
        if on {
            ffi::IP_PMTUDISC_DO
        } else {
            ffi::IP_PMTUDISC_DONT
        },
    );
    #[cfg(target_os = "macos")]
    let r4 = setsockopt_int(fd, ffi::IPPROTO_IP, ffi::IP_DONTFRAG, ffi::c_int::from(on));
    if !v6_socket {
        return r4;
    }
    let r6 = setsockopt_int(
        fd,
        ffi::IPPROTO_IPV6,
        ffi::IPV6_DONTFRAG,
        ffi::c_int::from(on),
    );
    // An IPv6-only socket may refuse the IPv4 option.
    r6.or(r4)
}

/// Whether `fd` (an IPv4 UDP socket) sets the "don't fragment" bit on every datagram it sends
/// ([`set_dont_fragment`]).
pub fn dont_fragment(fd: RawFd) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    let (name, on) = (ffi::IP_MTU_DISCOVER, ffi::IP_PMTUDISC_DO);
    #[cfg(target_os = "macos")]
    let (name, on) = (ffi::IP_DONTFRAG, 1);
    let mut v: ffi::c_int = 0;
    let mut len = size_of::<ffi::c_int>() as ffi::socklen_t;
    // SAFETY: `v` is valid for `len` bytes of writes; the kernel writes at most `len`.
    cvt(unsafe {
        ffi::getsockopt(
            fd,
            ffi::IPPROTO_IP,
            name,
            (&raw mut v).cast::<ffi::c_void>(),
            &raw mut len,
        )
    })?;
    Ok(v == on)
}

/// The MTU of the path to `dest` as this host knows it: what a datagram to `dest` with the
/// "don't fragment" bit set (see [`set_dont_fragment`]) may carry, IP header included, before
/// the kernel refuses it with `EMSGSIZE`. A UDP socket is connected to `dest` (no packet is
/// sent) and asked: Linux `IP_MTU` / `IPV6_MTU` (the route's MTU, lowered by what path MTU
/// discovery learnt); macOS the MTU of the interface holding the socket's local address
/// (`SIOCGIFMTU`). An error when there is no route to `dest`, or elsewhere. Three or four
/// system calls and a file descriptor: for error paths, not per datagram.
pub fn path_mtu(dest: SocketAddr) -> io::Result<u32> {
    let any: SocketAddr = if dest.is_ipv6() {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    };
    let s = std::net::UdpSocket::bind(any)?;
    s.connect(dest)?;
    path_mtu_of(&s, dest)
}

#[cfg(target_os = "linux")]
fn path_mtu_of(s: &std::net::UdpSocket, dest: SocketAddr) -> io::Result<u32> {
    let (level, name) = if dest.is_ipv6() {
        (ffi::IPPROTO_IPV6, ffi::IPV6_MTU)
    } else {
        (ffi::IPPROTO_IP, ffi::IP_MTU)
    };
    let raw = std::os::fd::AsRawFd::as_raw_fd(s);
    let mut v: ffi::c_int = 0;
    let mut len = size_of::<ffi::c_int>() as ffi::socklen_t;
    // SAFETY: `v` is valid for `len` bytes of writes; the kernel writes at most `len`.
    cvt(unsafe {
        ffi::getsockopt(
            raw,
            level,
            name,
            (&raw mut v).cast::<ffi::c_void>(),
            &raw mut len,
        )
    })?;
    u32::try_from(v).map_err(|_| io::Error::other("negative MTU"))
}

#[cfg(target_os = "macos")]
fn path_mtu_of(s: &std::net::UdpSocket, _dest: SocketAddr) -> io::Result<u32> {
    let local = s.local_addr()?.ip();
    let ifs = crate::interfaces()?;
    let name = ifs
        .iter()
        .find(|i| i.has_addr(local))
        .map(|i| i.name.clone())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no interface holds the local address",
            )
        })?;
    let mut req = ffi::ifreq_mtu {
        ifr_name: [0; ffi::IFNAMSIZ],
        ifr_mtu: 0,
        _pad: [0; 12],
    };
    if name.len() >= ffi::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name too long",
        ));
    }
    for (d, b) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *d = b as ffi::c_char;
    }
    let raw = std::os::fd::AsRawFd::as_raw_fd(s);
    // SAFETY: `req` is a NUL-terminated `ifreq` of the size `SIOCGIFMTU` encodes (32 bytes,
    // checked against `libc` in the layout tests); the kernel writes `ifru_mtu` only.
    cvt(unsafe { ffi::ioctl(raw, ffi::SIOCGIFMTU, (&raw mut req).cast::<ffi::c_void>()) })?;
    u32::try_from(req.ifr_mtu).map_err(|_| io::Error::other("negative MTU"))
}

/// The hop limit of the IPv6 unicast datagrams `socket` sends (see [`set_unicast_hops_v6`]);
/// 0 where the kernel reports the default as unset (macOS: -1).
pub fn unicast_hops_v6(socket: &std::net::UdpSocket) -> io::Result<u32> {
    hops_v6(socket, ffi::IPV6_UNICAST_HOPS)
}

fn set_hops_v6(socket: &std::net::UdpSocket, opt: ffi::c_int, hops: u32) -> io::Result<()> {
    let hops = ffi::c_int::try_from(hops)
        .ok()
        .filter(|h| *h <= 255)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "hop limit above 255"))?;
    let raw = std::os::fd::AsRawFd::as_raw_fd(socket);
    setsockopt_int(raw, ffi::IPPROTO_IPV6, opt, hops)
}

fn hops_v6(socket: &std::net::UdpSocket, opt: ffi::c_int) -> io::Result<u32> {
    let raw = std::os::fd::AsRawFd::as_raw_fd(socket);
    let mut v: ffi::c_int = 0;
    let mut len = size_of::<ffi::c_int>() as ffi::socklen_t;
    // SAFETY: `v` is valid for `len` bytes of writes; the kernel writes at most `len`.
    cvt(unsafe {
        ffi::getsockopt(
            raw,
            ffi::IPPROTO_IPV6,
            opt,
            (&raw mut v).cast::<ffi::c_void>(),
            &raw mut len,
        )
    })?;
    Ok(u32::try_from(v).unwrap_or(0))
}

/// Starts a non-blocking connect. The stream becomes writable when the connect finished; check
/// `TcpStream::take_error` then.
pub fn connect_nonblocking(addr: SocketAddr) -> io::Result<TcpStream> {
    let fd = socket(&addr)?;
    let raw = std::os::fd::AsRawFd::as_raw_fd(&fd);
    let (ss, len) = sockaddr(&addr);
    // SAFETY: `ss` is a valid sockaddr of `len` bytes.
    let r = unsafe { ffi::connect(raw, (&raw const ss).cast::<ffi::sockaddr>(), len) };
    if r < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(ffi::EINPROGRESS) {
            return Err(e);
        }
    }
    Ok(TcpStream::from(fd))
}

/// The `sockaddr_un` of `path` and its length. A path that is empty, has a NUL byte or is
/// longer than `sun_path` holds (107 bytes on Linux, 103 on macOS) is `InvalidInput`; abstract
/// sockets are not supported.
fn unix_sockaddr(path: &std::path::Path) -> io::Result<(ffi::sockaddr_un, ffi::socklen_t)> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: sockaddr_un is plain-old-data; all-zero is a valid value.
    let mut sun: ffi::sockaddr_un = unsafe { mem::zeroed() };
    // One byte is left for the NUL the zeroed array already holds.
    if bytes.is_empty() || bytes.len() >= sun.sun_path.len() || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a Unix-domain socket path: empty, too long or with a NUL byte",
        ));
    }
    for (d, &b) in sun.sun_path.iter_mut().zip(bytes) {
        *d = b as ffi::c_char;
    }
    sun.sun_family = ffi::AF_UNIX as ffi::sa_family_t;
    let len = mem::offset_of!(ffi::sockaddr_un, sun_path) + bytes.len() + 1;
    #[cfg(target_os = "macos")]
    {
        sun.sun_len = len as u8;
    }
    Ok((sun, len as ffi::socklen_t))
}

/// A new non-blocking, close-on-exec `AF_UNIX` stream socket.
fn unix_socket() -> io::Result<OwnedFd> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: plain syscall with valid constant arguments.
        let fd = cvt(unsafe {
            ffi::socket(
                ffi::AF_UNIX,
                ffi::SOCK_STREAM | ffi::SOCK_NONBLOCK | ffi::SOCK_CLOEXEC,
                0,
            )
        })?;
        // SAFETY: `fd` was just created by socket(2) and is owned by no one else.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: plain syscall with valid constant arguments.
        let fd = cvt(unsafe { ffi::socket(ffi::AF_UNIX, ffi::SOCK_STREAM, 0) })?;
        // SAFETY: `fd` was just created by socket(2) and is owned by no one else.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        crate::poller::set_nonblock_cloexec(std::os::fd::AsRawFd::as_raw_fd(&fd))?;
        Ok(fd)
    }
}

/// Starts a non-blocking connect to the Unix-domain stream socket at `path` (ADR-120), as the
/// Docker daemon's `/var/run/docker.sock`. The socket is non-blocking and close-on-exec; as with
/// [`connect_nonblocking`] it becomes writable once connected (a Unix-domain connect usually
/// finishes at once); check `SO_ERROR` then. A path longer than `sun_path` holds (107 bytes on
/// Linux, 103 on macOS), or one with a NUL byte, is `InvalidInput`; a listener whose backlog is
/// full is `WouldBlock`.
pub fn connect_unix_nonblocking(path: &std::path::Path) -> io::Result<OwnedFd> {
    let (sun, len) = unix_sockaddr(path)?;
    let fd = unix_socket()?;
    let raw = std::os::fd::AsRawFd::as_raw_fd(&fd);
    // SAFETY: `sun` is a valid sockaddr_un and `len` does not pass its end.
    let r = unsafe { ffi::connect(raw, (&raw const sun).cast::<ffi::sockaddr>(), len) };
    if r < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(ffi::EINPROGRESS) {
            return Err(e);
        }
    }
    Ok(fd)
}

/// Sets the process umask to `mask` and returns the old one.
fn set_umask(mask: u32) -> u32 {
    // SAFETY: `umask(2)` takes only a mode value and touches no memory.
    #[cfg(target_os = "linux")]
    let old = unsafe { ffi::umask(mask) };
    // SAFETY: `umask(2)` takes only a mode value and touches no memory.
    #[cfg(target_os = "macos")]
    let old = unsafe { u32::from(ffi::umask(mask as u16)) };
    old
}

/// Serializes this crate's umask changes (the umask is process-wide).
static UMASK_LOCK: Mutex<()> = Mutex::new(());

/// A non-blocking, close-on-exec Unix-domain stream socket listening at `path` (ADR-121), held
/// as a `TcpListener` so the backends serve it as any listening socket. With `mode`, `bind`
/// creates the socket file with those permission bits instead of changing the path afterwards
/// (a path-based `chmod` could follow a symlink swapped in by another user), so no one can
/// connect while it has the process umask's bits either. A file already at `path` is
/// `AddrInUse`; the path's rules are [`connect_unix_nonblocking`]'s. The socket file's parent
/// directory must not be writable by untrusted local users (they could otherwise replace the
/// path while it is being set up). Blocking (it temporarily changes the process-wide umask):
/// call it off the I/O threads.
pub fn listen_unix(
    path: &std::path::Path,
    backlog: i32,
    mode: Option<u32>,
) -> io::Result<TcpListener> {
    let (sun, len) = unix_sockaddr(path)?;
    let fd = unix_socket()?;
    let raw = std::os::fd::AsRawFd::as_raw_fd(&fd);
    let bound = if let Some(mode) = mode {
        let guard = UMASK_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        // `bind` creates the socket file as 0777 masked by the umask.
        let old = set_umask(0o777 & !(mode & 0o777));
        // SAFETY: `sun` is a valid sockaddr_un and `len` does not pass its end.
        let r = unsafe { ffi::bind(raw, (&raw const sun).cast::<ffi::sockaddr>(), len) };
        set_umask(old);
        drop(guard);
        r
    } else {
        // SAFETY: `sun` is a valid sockaddr_un and `len` does not pass its end.
        unsafe { ffi::bind(raw, (&raw const sun).cast::<ffi::sockaddr>(), len) }
    };
    cvt(bound)?;
    // SAFETY: plain syscall on an owned fd.
    if let Err(e) = cvt(unsafe { ffi::listen(raw, backlog) }) {
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(TcpListener::from(fd))
}

/// Accepts one TCP connection with its peer's address, already non-blocking and close-on-exec
/// (`accept4(2)` with `SOCK_NONBLOCK | SOCK_CLOEXEC`): one system call where `TcpListener::accept`
/// and `set_nonblocking` take two (ADR-219). `WouldBlock` when none is queued.
#[cfg(target_os = "linux")]
pub fn accept_tcp(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    let raw = std::os::fd::AsRawFd::as_raw_fd(listener);
    // SAFETY: sockaddr_storage is plain-old-data; all-zero is a valid value.
    let mut ss: ffi::sockaddr_storage = unsafe { mem::zeroed() };
    let mut len = size_of::<ffi::sockaddr_storage>() as ffi::socklen_t;
    // SAFETY: plain syscall on a descriptor `listener` keeps open; `ss` and `len` describe a
    // buffer the kernel may fill.
    let fd = cvt(unsafe {
        ffi::accept4(
            raw,
            (&raw mut ss).cast::<ffi::sockaddr>(),
            &raw mut len,
            ffi::SOCK_NONBLOCK | ffi::SOCK_CLOEXEC,
        )
    })?;
    // SAFETY: `fd` was just created by accept4(2) and is owned by no one else.
    let stream = TcpStream::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let peer = parse_addr(&ss).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    Ok((stream, peer))
}

/// Sets `TCP_NODELAY` on a listening TCP socket. On Linux, the connections it accepts inherit
/// the option, so they need no `setsockopt(2)` of their own (ADR-219). `false` when the socket
/// refused it (not TCP, say): its connections then set the option themselves.
#[cfg(target_os = "linux")]
pub fn set_listener_nodelay(listener: &TcpListener) -> bool {
    setsockopt_int(
        std::os::fd::AsRawFd::as_raw_fd(listener),
        ffi::IPPROTO_TCP,
        ffi::TCP_NODELAY,
        1,
    )
    .is_ok()
}

/// Elsewhere than Linux: `accept(2)`, then the stream made non-blocking (ADR-219).
#[cfg(not(target_os = "linux"))]
pub fn accept_tcp(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    let (stream, peer) = listener.accept()?;
    stream.set_nonblocking(true)?;
    Ok((stream, peer))
}

/// Elsewhere than Linux: `false`, accepted connections are not relied on to inherit
/// `TCP_NODELAY` and set it themselves (ADR-219).
#[cfg(not(target_os = "linux"))]
pub fn set_listener_nodelay(_listener: &TcpListener) -> bool {
    false
}

/// Accepts one connection of a listening socket without reading the peer's address (ADR-121):
/// what a Unix-domain listener needs, whose peers have no `SocketAddr`. The stream is
/// non-blocking and close-on-exec. `WouldBlock` when none is queued.
pub fn accept_stream(listener: &TcpListener) -> io::Result<TcpStream> {
    let raw = std::os::fd::AsRawFd::as_raw_fd(listener);
    #[cfg(target_os = "linux")]
    {
        // SAFETY: plain syscall on a descriptor `listener` keeps open; a null address is allowed.
        let fd = cvt(unsafe {
            ffi::accept4(
                raw,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                ffi::SOCK_NONBLOCK | ffi::SOCK_CLOEXEC,
            )
        })?;
        // SAFETY: `fd` was just created by accept4(2) and is owned by no one else.
        Ok(TcpStream::from(unsafe { OwnedFd::from_raw_fd(fd) }))
    }
    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: plain syscall on a descriptor `listener` keeps open; a null address is allowed.
        let fd = cvt(unsafe { ffi::accept(raw, std::ptr::null_mut(), std::ptr::null_mut()) })?;
        // SAFETY: `fd` was just created by accept(2) and is owned by no one else.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        crate::poller::set_nonblock_cloexec(std::os::fd::AsRawFd::as_raw_fd(&fd))?;
        Ok(TcpStream::from(fd))
    }
}

/// Starts a non-blocking connect to `addr` from `local`, bound with `SO_REUSEADDR` and
/// `SO_REUSEPORT` first: several sockets (connections to different peers, a listener) may
/// share the local port, which TCP simultaneous open needs (ICE-TCP `so` candidates, RFC
/// 6544). As [`connect_nonblocking`], the stream becomes writable when the connect finished.
pub fn connect_nonblocking_from(local: SocketAddr, addr: SocketAddr) -> io::Result<TcpStream> {
    let fd = socket(&addr)?;
    let raw = std::os::fd::AsRawFd::as_raw_fd(&fd);
    setsockopt_int(raw, ffi::SOL_SOCKET, ffi::SO_REUSEADDR, 1)?;
    setsockopt_int(raw, ffi::SOL_SOCKET, ffi::SO_REUSEPORT, 1)?;
    let (ls, llen) = sockaddr(&local);
    // SAFETY: `ls` is a valid sockaddr of `llen` bytes.
    cvt(unsafe { ffi::bind(raw, (&raw const ls).cast::<ffi::sockaddr>(), llen) })?;
    let (ss, len) = sockaddr(&addr);
    // SAFETY: `ss` is a valid sockaddr of `len` bytes.
    let r = unsafe { ffi::connect(raw, (&raw const ss).cast::<ffi::sockaddr>(), len) };
    if r < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(ffi::EINPROGRESS) {
            return Err(e);
        }
    }
    Ok(TcpStream::from(fd))
}

/// Sends up to `count` bytes of `file` starting at `offset` to the socket `out` without copying
/// through user space. `Ok(n)` bytes were sent; `WouldBlock` when the socket is full.
pub fn sendfile(out: RawFd, file: RawFd, offset: u64, count: usize) -> io::Result<usize> {
    #[cfg(target_os = "linux")]
    {
        let mut off = offset as ffi::off_t;
        // SAFETY: plain syscall; `off` outlives the call and is the only pointer passed.
        let n = unsafe { ffi::sendfile(out, file, &raw mut off, count) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }
    #[cfg(target_os = "macos")]
    {
        let mut len = count as ffi::off_t;
        // SAFETY: plain syscall; `len` is read and written by the kernel and outlives the call.
        let r = unsafe {
            ffi::sendfile(
                file,
                out,
                offset as ffi::off_t,
                &raw mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if r < 0 {
            let e = io::Error::last_os_error();
            // A full socket with part of the data already sent reports the progress in `len`.
            if len > 0 && e.kind() == io::ErrorKind::WouldBlock {
                return Ok(len as usize);
            }
            return Err(e);
        }
        Ok(len as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ADR-219 rests on Linux behaviour: a connection accepted from a listener with
    /// `TCP_NODELAY` has it too, and `accept_tcp` hands it over non-blocking with its peer.
    #[cfg(target_os = "linux")]
    #[test]
    fn accepted_connections_inherit_nodelay() {
        use std::io::Read;
        for ip in ["127.0.0.1:0", "[::1]:0"] {
            let Ok(l) = TcpListener::bind(ip) else {
                continue; // no IPv6 on this host
            };
            assert!(set_listener_nodelay(&l));
            l.set_nonblocking(true).unwrap();
            assert_eq!(
                accept_tcp(&l).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let (s, peer) = loop {
                match accept_tcp(&l) {
                    Ok(v) => break v,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::yield_now(),
                    Err(e) => panic!("{e}"),
                }
            };
            assert_eq!(peer, c.local_addr().unwrap());
            assert!(s.nodelay().unwrap(), "inherited from the listener");
            assert!(!c.nodelay().unwrap(), "a dialed socket does not have it");
            let e = (&s).read(&mut [0; 8]).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "non-blocking");
        }
    }

    #[test]
    fn path_mtu_of_loopback() {
        // Linux: lo's 65536 (lower when a test container lowered it); macOS: lo0's 16384.
        let v4 = path_mtu("127.0.0.1:9".parse().unwrap()).unwrap();
        assert!((1280..=65536).contains(&v4), "{v4}");
        if cfg!(target_os = "macos") {
            assert_eq!(v4, 16384);
        }
        if let Ok(v6) = path_mtu("[::1]:9".parse().unwrap()) {
            assert!((1280..=65536).contains(&v6), "{v6}");
        }
        // macOS refuses to connect to the unspecified address (Linux takes it for loopback).
        if cfg!(target_os = "macos") {
            assert!(path_mtu("0.0.0.0:0".parse().unwrap()).is_err());
        }
    }

    #[test]
    fn multicast_hops_v6_round_trip() {
        let Ok(s) = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)) else {
            return; // no IPv6 on this host
        };
        assert_eq!(multicast_hops_v6(&s).unwrap(), 1, "kernel default");
        set_multicast_hops_v6(&s, 255).unwrap();
        assert_eq!(multicast_hops_v6(&s).unwrap(), 255);
        set_multicast_hops_v6(&s, 0).unwrap();
        assert_eq!(multicast_hops_v6(&s).unwrap(), 0);
        let e = set_multicast_hops_v6(&s, 256).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            multicast_hops_v6(&s).unwrap(),
            0,
            "unchanged by the refused value"
        );
    }

    #[test]
    fn unicast_hops_v6_round_trip() {
        let Ok(s) = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)) else {
            return; // no IPv6 on this host
        };
        // The default reads as the route's limit on Linux, as 0 (unset, -1) on macOS.
        assert!(unicast_hops_v6(&s).unwrap() <= 255);
        set_unicast_hops_v6(&s, 255).unwrap();
        assert_eq!(unicast_hops_v6(&s).unwrap(), 255);
        assert_eq!(
            multicast_hops_v6(&s).unwrap(),
            1,
            "the multicast limit is apart"
        );
        let e = set_unicast_hops_v6(&s, 256).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(unicast_hops_v6(&s).unwrap(), 255);
    }

    /// A socket's buffers set and read back; a listener's inherited by what it accepts; a
    /// peer that reads nothing then holds back little, where autotuning would let it absorb
    /// up to `tcp_wmem[2]` (akit's A314).
    #[test]
    fn buffer_sizes_set_inherited_and_bounding() {
        use std::io::Write;
        const SMALL: usize = 64 << 10;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        set_buffer_sizes(&l, Some(SMALL), Some(SMALL)).unwrap();
        let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        set_buffer_sizes(&c, Some(SMALL), None).unwrap();
        let (a, _) = l.accept().unwrap();
        if !cfg!(target_os = "linux") {
            set_buffer_sizes(&a, Some(SMALL), Some(SMALL)).unwrap();
        }
        for (what, s) in [
            ("client", buffer_sizes(&c).unwrap()),
            ("accepted", buffer_sizes(&a).unwrap()),
        ] {
            // Linux doubles the value, macOS keeps it; neither grows it past that.
            assert!((SMALL..=2 * SMALL).contains(&s.0), "{what}: send {}", s.0);
        }
        let (_, rcv) = buffer_sizes(&a).unwrap();
        assert!((SMALL..=2 * SMALL).contains(&rcv), "accepted: recv {rcv}");
        // The accepted end reads nothing: the client's writes stop within the two buffers.
        c.set_nonblocking(true).unwrap();
        let chunk = [0u8; 16 << 10];
        let mut sent = 0usize;
        loop {
            match c.write(&chunk) {
                Ok(n) => sent += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("{e}"),
            }
            assert!(
                sent < 16 << 20,
                "the client sent {sent} bytes to a peer that read none"
            );
        }
        // Some kernels also let the unsent tail skb take writes past SO_SNDBUF while the
        // peer's window is shut, up to one skb's page frags (17 of 32 KiB): Docker Desktop's
        // 6.12 on a 64 KiB-MTU loopback queued 535787 unsent bytes against a 131072-byte
        // buffer (ss: w536619, tb131072); gpu51's 7.0 holds to the buffer at the same MTU.
        // Still far below tcp_wmem[2] (4-16 MiB) that an unpinned socket would take.
        const ONE_SKB: usize = 17 * (32 << 10);
        assert!(
            sent <= 8 * SMALL + ONE_SKB,
            "the client sent {sent} bytes to a peer that read none"
        );
        drop(a);
    }

    #[test]
    fn listen_with_options_sets_buffers_and_user_timeout() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let l = listen_with_options(addr, false, 128, Some(16 << 10), Some(16 << 10), None)
            .unwrap();
        let (snd, rcv) = buffer_sizes(&l).unwrap();
        assert!(snd > 0 && rcv > 0);
        let res = set_tcp_user_timeout(&l, std::time::Duration::from_secs(2));
        #[cfg(target_os = "linux")]
        res.unwrap();
        #[cfg(not(target_os = "linux"))]
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::Unsupported);
    }
}
