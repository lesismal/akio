//! A connection whose reads are held, reset by its peer: the event-loop reactor is
//! level-triggered and the poller reports the error whatever the interest, so left alone the
//! I/O thread spun on it until the hold ended. It is closed with the error instead (epoll), or
//! when its reads resume (kqueue, io_uring: nothing to report while nothing is read).
#![allow(missing_docs)]
#![cfg(unix)]

mod common;

use std::{
    io::Write,
    net::{SocketAddr, TcpStream},
    os::fd::AsRawFd,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use akio::{Config, Conn, Engine, Error, Handler, Listener, Scheduling, fn_acceptor};

type Seen = Arc<Mutex<(Vec<Conn<H>>, Option<Option<String>>)>>;

struct H(Seen);

impl Handler for H {
    fn on_data(&mut self, _c: &Conn<Self>, _d: &[u8]) {}
    fn on_close(&mut self, _c: &Conn<Self>, e: Option<Error>) {
        self.0.lock().unwrap().1 = Some(e.map(|e| e.to_string()));
    }
}

/// `SO_LINGER = 0`: closing sends RST.
fn set_linger0(s: &TcpStream) {
    let l = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: valid fd, and `l` outlives the call with the size passed.
    unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const l).cast(),
            size_of::<libc::linger>() as libc::socklen_t,
        );
    }
}

fn closed(seen: &Seen, within: Duration) -> bool {
    let t = Instant::now();
    while t.elapsed() < within {
        if seen.lock().unwrap().1.is_some() {
            return true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    false
}

#[test]
fn a_reset_on_held_reads_closes_without_spinning() {
    let seen: Seen = Arc::default();
    let s2 = seen.clone();
    let e = Engine::builder()
        .config({
            let mut v = Config::default();
            v.shutdown_timeout = Duration::from_millis(300);
            v
        })
        .listen(
            Listener::tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
                .backend(common::backend())
                .scheduling(Scheduling::EventLoops)
                .threads(1)
                .serve(fn_acceptor(move |c: &Conn<H>| {
                    c.hold_reads(true);
                    s2.lock().unwrap().0.push(c.clone());
                    H(s2.clone())
                })),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let mut s = TcpStream::connect(e.local_addrs()[0]).unwrap();
    s.write_all(b"unread").unwrap();
    let t = Instant::now();
    while seen.lock().unwrap().0.is_empty() {
        assert!(t.elapsed() < Duration::from_secs(5), "never accepted");
        thread::sleep(Duration::from_millis(5));
    }
    thread::sleep(Duration::from_millis(50));
    set_linger0(&s);
    drop(s);
    let epoll =
        cfg!(target_os = "linux") && std::env::var("AKIO_TEST_BACKEND").as_deref() != Ok("uring");
    if epoll {
        // Closed with the reset, reads still held.
        assert!(
            closed(&seen, Duration::from_secs(5)),
            "a reset connection was left spinning"
        );
        let err = seen.lock().unwrap().1.clone().unwrap();
        assert!(err.is_some(), "closed without the reset's error");
    }
    // Elsewhere (and in any case) it closes once its reads resume.
    let c = seen.lock().unwrap().0[0].clone();
    c.hold_reads(false);
    assert!(closed(&seen, Duration::from_secs(5)));
    // The loop still serves.
    let mut s = TcpStream::connect(e.local_addrs()[0]).unwrap();
    s.write_all(b"x").unwrap();
    e.shutdown();
    e.wait();
}
