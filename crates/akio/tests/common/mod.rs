//! Shared by the integration tests.
#![allow(dead_code)]

use akio::{Backend, UringConfig};

/// The backend under test: epoll/kqueue by default, io_uring with `AKIO_TEST_BACKEND=uring`
/// (strict: a kernel without io_uring fails the run instead of silently testing epoll).
pub(crate) fn backend() -> Backend {
    match std::env::var("AKIO_TEST_BACKEND").as_deref() {
        Ok("uring") => Backend::IoUring({
            let mut v = UringConfig::default();
            v.strict = true;
            v
        }),
        _ => Backend::Epoll,
    }
}

/// Listeners that do not choose run on work stealing (the default on epoll/kqueue, unless
/// `AKIO_DEFAULT_SCHEDULING=event-loops`; never with `AKIO_TEST_BACKEND=uring`, ADR-104):
/// tests of what only per-thread loops do (thread resizing, one metrics row per I/O thread)
/// skip, or choose event loops.
pub(crate) fn work_stealing() -> bool {
    std::env::var("AKIO_DEFAULT_SCHEDULING").as_deref() != Ok("event-loops")
        && std::env::var("AKIO_TEST_BACKEND").as_deref() != Ok("uring")
}

/// `read` that retries `EINTR`: with an io_uring ring in the same process, a blocking std read
/// can be interrupted (`read_exact` already retries; a single `read` does not).
pub(crate) fn read_retry(s: &mut impl std::io::Read, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match s.read(buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            r => return r,
        }
    }
}

/// The socket buffer size [`small_buffers`] pins: tests of a peer that stops reading need
/// what the kernel absorbs to stay far below the megabytes they send.
pub(crate) const SMALL_BUFFER: usize = 64 << 10;

/// Pins `fd`'s send and receive buffers to [`SMALL_BUFFER`] (Linux doubles it).
///
/// Tests of a peer that stops reading must not depend on how much the kernel buffers for
/// it. Linux autotunes a TCP send buffer up to `net.ipv4.tcp_wmem[2]`, in steps of twice
/// the congestion window times a segment's truesize, which on loopback (64 KiB segments) is
/// 128 KiB: with gpu51's 16 MiB maximum, a loopback connection to a peer that never reads
/// took ~12 MB, more than these tests' 4–8 MiB replies, so nothing was left queued in the
/// engine (no write timeout, no backpressure) whenever the window had grown. A size set
/// with `SO_SNDBUF` / `SO_RCVBUF` turns autotuning off for that socket, and the sockets a
/// listener accepts inherit its sizes.
pub(crate) fn small_buffers(fd: &impl std::os::fd::AsRawFd) {
    for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
        let v = SMALL_BUFFER as libc::c_int;
        // SAFETY: a valid socket and an `int` of the size given.
        let r = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                opt,
                (&raw const v).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(r, 0, "setsockopt: {}", std::io::Error::last_os_error());
    }
}

/// A fixed [`SMALL_BUFFER`] send buffer and, on Linux, a receive window clamped to it
/// (`TCP_WINDOW_CLAMP`; macOS keeps loopback's window small enough): for a socket that both
/// writes and stops reading for a while. Not [`small_buffers`]: a small fixed `SO_RCVBUF`
/// locks the receive buffer, and on a socket whose reader has stopped Linux then drops
/// in-window segments it has no memory for; the sender, ahead from then on, sends only
/// segments past the window, which Linux 7.0 drops whole with the acknowledgements they
/// carry, and this socket's own writes wait for those (ADR-240's addendum).
pub(crate) fn small_send_buffer_and_window(fd: &impl std::os::fd::AsRawFd) {
    let set = |level: libc::c_int, opt: libc::c_int| {
        let v = SMALL_BUFFER as libc::c_int;
        // SAFETY: a valid socket and an `int` of the size given.
        let r = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                level,
                opt,
                (&raw const v).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(r, 0, "setsockopt: {}", std::io::Error::last_os_error());
    };
    set(libc::SOL_SOCKET, libc::SO_SNDBUF);
    #[cfg(target_os = "linux")]
    set(libc::IPPROTO_TCP, libc::TCP_WINDOW_CLAMP);
}

/// A loopback listener whose accepted connections have [`small_buffers`]: serve it with
/// [`akio::Listener::tcp_from_std`].
pub(crate) fn small_buffer_listener() -> std::net::TcpListener {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    small_buffers(&l);
    l
}

/// An address whose connects hang (their SYNs go unanswered), held open while this lives.
pub(crate) struct BlackHole {
    pub(crate) addr: std::net::SocketAddr,
    _listener: Option<std::net::TcpListener>,
    _held: Vec<std::net::TcpStream>,
}

/// Whether a blocking connect to `at` is still pending after 400 ms.
fn hangs(at: std::net::SocketAddr) -> bool {
    matches!(
        std::net::TcpStream::connect_timeout(&at, std::time::Duration::from_millis(400)),
        Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)
    )
}

/// A black hole for connect-timeout tests: a loopback listener whose accept queue is full
/// (Linux drops the SYNs past it), else a documentation address (TEST-NET, RFC 5737) the
/// network drops (macOS answers a full queue with a reset). `None`, with a message, where
/// every candidate answers at once (no route, a refusing gateway): the caller skips.
pub(crate) fn black_hole() -> Option<BlackHole> {
    if let Ok(l) = akio_sys::listen("127.0.0.1:0".parse().unwrap(), false, 1) {
        if let Ok(at) = l.local_addr() {
            let held: Vec<_> = (0..16)
                .filter_map(|_| akio_sys::connect_nonblocking(at).ok())
                .collect();
            std::thread::sleep(std::time::Duration::from_millis(100));
            if hangs(at) {
                return Some(BlackHole {
                    addr: at,
                    _listener: Some(l),
                    _held: held,
                });
            }
        }
    }
    for at in ["192.0.2.1:81", "198.51.100.1:81", "203.0.113.1:81"] {
        let at: std::net::SocketAddr = at.parse().unwrap();
        if hangs(at) {
            return Some(BlackHole {
                addr: at,
                _listener: None,
                _held: Vec::new(),
            });
        }
    }
    eprintln!("skipped: no black hole here (every candidate answers a connect at once)");
    None
}
