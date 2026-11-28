//! A download through a paced relay to a client that reads in bursts (ADR-191's measurement):
//! resuming the upstream's reads at half the high watermark against resuming once the client's
//! queue is empty. Linux (CPU from `/proc/stat`).
//!
//! `relay-slow <half|empty> <MiB> <epoll|uring> <pause-us-per-MiB> [high-KiB]`: an L4 relay
//! (`akio::relay::Pending` + `relay::dial`, 2 I/O threads) in front of an upstream that writes
//! `MiB` as fast as it can; the client reads 64 KiB at a time and sleeps `pause-us-per-MiB`
//! microseconds after every MiB. Prints the transfer's throughput and the machine's CPU time per
//! GB.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use akio::relay::{self, Pending, RelayConfig};
use akio::{Backend, Conn, DialOptions, Engine, EngineRef, Handler, Listener, fn_acceptor};

/// Busy jiffies of the whole machine (`/proc/stat`, first line).
fn busy_jiffies() -> u64 {
    let s = std::fs::read_to_string("/proc/stat").unwrap_or_default();
    let v: Vec<u64> = s
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    v.iter().sum::<u64>() - v.get(3).copied().unwrap_or(0) - v.get(4).copied().unwrap_or(0)
}

/// The client's side: everything it reads goes to the upstream once dialed.
struct Client {
    pending: Arc<Pending>,
}

impl Handler for Client {
    fn on_data(&mut self, _c: &Conn<Self>, data: &[u8]) {
        self.pending.forward(data);
    }
    fn on_close(&mut self, _c: &Conn<Self>, _err: Option<akio::Error>) {
        self.pending.closed();
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let arg = |i: usize, d: &str| a.get(i).cloned().unwrap_or_else(|| d.to_owned());
    let mode = arg(1, "half");
    let size = arg(2, "1024").parse::<usize>().expect("MiB") << 20;
    let be = arg(3, "epoll");
    let pause = Duration::from_micros(arg(4, "200").parse().expect("microseconds"));
    let high = arg(5, "256").parse::<usize>().expect("KiB") << 10;
    let cfg = match mode.as_str() {
        "half" => RelayConfig::default().watermark(high),
        "empty" => RelayConfig::default().watermark(high).low(0),
        m => panic!("unknown mode {m}"),
    };

    // The upstream: writes `size` bytes as fast as the socket takes them, then closes.
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = origin.local_addr().unwrap();
    thread::spawn(move || {
        for s in origin.incoming().flatten() {
            thread::spawn(move || {
                let mut s = s;
                let buf = vec![7u8; 256 << 10];
                let mut off = 0;
                while off < size {
                    let n = buf.len().min(size - off);
                    if s.write_all(&buf[..n]).is_err() {
                        return;
                    }
                    off += n;
                }
            });
        }
    });

    let er = EngineRef::new();
    let er2 = er.clone();
    let cfg2 = Mutex::new(cfg);
    let e = Arc::new(
        Engine::builder()
            .listen(
                Listener::tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
                    .backend(if be == "uring" {
                        Backend::IoUring(Default::default())
                    } else {
                        Backend::Epoll
                    })
                    .threads(2)
                    .serve(fn_acceptor(move |c: &Conn<Client>| {
                        let pending = Pending::of(c, cfg2.lock().unwrap().clone());
                        if let Some(e) = er2.get() {
                            relay::dial(
                                &e,
                                target,
                                DialOptions::default(),
                                pending.clone(),
                                |_| {},
                            );
                        }
                        Client { pending }
                    })),
            )
            .build()
            .unwrap(),
    );
    er.set(&e);
    e.start().unwrap();

    let mut client = TcpStream::connect(e.local_addrs()[0]).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let mut buf = vec![0u8; 64 << 10];
    let (b0, t0) = (busy_jiffies(), Instant::now());
    let (mut got, mut since) = (0usize, 0usize);
    loop {
        let n = match client.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => panic!("read: {e}"),
        };
        got += n;
        since += n;
        if since >= 1 << 20 {
            since -= 1 << 20;
            if !pause.is_zero() {
                thread::sleep(pause);
            }
        }
    }
    let wall = t0.elapsed().as_secs_f64();
    let busy = (busy_jiffies() - b0) as f64 / 100.0;
    assert_eq!(got, size, "the whole download");
    let gb = got as f64 / 1e9;
    println!(
        "slow {mode} {be} high={}KiB pause={}us/MiB: {:.2} Gbit/s, {:.3} CPU-s per GB",
        high >> 10,
        pause.as_micros(),
        gb * 8.0 / wall,
        busy / gb
    );
    std::process::exit(0);
}
