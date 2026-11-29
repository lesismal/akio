//! Shared by the integration tests.
#![allow(dead_code)]

/// Pins `fd`'s send and receive buffers to 64 KiB (Linux doubles it), which turns the
/// kernel's autotuning off for that socket; sockets a listener accepts inherit its sizes.
///
/// Tests of a reader that stops must not depend on how much the kernel buffers for it:
/// Linux grows a loopback TCP send buffer up to `net.ipv4.tcp_wmem[2]` (on gpu51, whose
/// maximum is 16 MiB, a connection to a peer that never reads took 12-16 MB), more than
/// these tests relay to it, so nothing was ever held or dropped in the server.
pub(crate) fn small_buffers(fd: &impl std::os::fd::AsRawFd) {
    for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
        let v: libc::c_int = 64 << 10;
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

/// A loopback listener whose accepted connections have [`small_buffers`]: serve it with
/// [`akio::Listener::tcp_from_std`].
pub(crate) fn small_buffer_listener() -> std::net::TcpListener {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    small_buffers(&l);
    l
}
