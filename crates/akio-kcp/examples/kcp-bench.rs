//! KCP loopback throughput (public API only, so the same program measures any version):
//!
//! ```text
//! kcp-bench bulk MB [SIZE [CRYPT [DATA PARITY]]]   MB megabytes of SIZE-byte messages (default
//!                                                  16384) from a client to a counting server
//! kcp-bench echo SECS CONC [CRYPT [DATA PARITY]]   echoed 64-byte messages per second, CONC in
//!                                                  flight on one session
//! ```
//!
//! Both sides run kcptun's fast3 (nodelay 1, interval 10 ms, resend 2, no congestion control),
//! 1024-segment send and receive windows and 1400-byte datagrams (crypt and FEC headers
//! included), the settings `tools/interop/kcp`'s `bench` gives kcp-go. CRYPT is plain (no crypt
//! layer, the default), none, xor, aes, aes-128 or aes-128-gcm with the interop keys; DATA and
//! PARITY are kcp-go's FEC shards (default 0 0, off). CPU is the process's user + system time
//! over the measured interval (client and server together): /proc/self/stat on Linux, `ps`
//! elsewhere.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use akio::{Engine, Listener};
use akio_kcp::{Crypt, KcpConfig, KcpError, KcpHandler, KcpServer, Session};

#[derive(Clone)]
struct Opts {
    crypt: String,
    data: usize,
    parity: usize,
}

impl Opts {
    fn label(&self) -> String {
        format!("{} fec {}/{}", self.crypt, self.data, self.parity)
    }
}

fn cfg(o: &Opts) -> KcpConfig {
    let mut c = KcpConfig::fast();
    c.send_window = 1024;
    c.recv_window = 1024;
    c.mtu = 1400;
    // `KCP_RESEND=n` overrides fast3's fast-resend threshold (0: off), for diagnosis.
    if let Some(r) = std::env::var("KCP_RESEND")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        c.resend = r;
    }
    let key = match o.crypt.as_str() {
        "plain" => None,
        "none" => Some(vec![]),
        "xor" => Some(b"akio-xor-key".to_vec()),
        "aes" => Some(vec![0x42; 32]),
        _ => Some(vec![0x42; 16]),
    };
    c.crypt = key.map(|k| Arc::new(Crypt::new(&o.crypt, &k).expect("crypt")));
    c.data_shards = o.data;
    c.parity_shards = o.parity;
    c
}

/// The process's user + system CPU seconds.
#[cfg(target_os = "linux")]
fn cpu_secs() -> f64 {
    let s = std::fs::read_to_string("/proc/self/stat").expect("/proc/self/stat");
    // Fields after the parenthesised command: state is the first, utime the 12th, stime the 13th.
    let rest = &s[s.rfind(')').expect("stat") + 2..];
    let f: Vec<u64> = rest
        .split_whitespace()
        .skip(11)
        .take(2)
        .map(|x| x.parse().expect("stat field"))
        .collect();
    (f[0] + f[1]) as f64 / 100.0 // USER_HZ, 100 on every Linux target
}

/// The process's user + system CPU seconds (`ps`' cputime, in centiseconds).
#[cfg(not(target_os = "linux"))]
fn cpu_secs() -> f64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "time=", "-p", &std::process::id().to_string()])
        .output()
        .expect("ps");
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .split(':')
        .fold(0.0, |acc, p| {
            acc * 60.0 + p.parse::<f64>().expect("ps time")
        })
}

struct Count(Arc<AtomicU64>);
impl KcpHandler for Count {
    fn on_message(&mut self, _s: &Session, msg: Vec<u8>) {
        self.0.fetch_add(msg.len() as u64, Ordering::Relaxed);
    }
}

struct Echo;
impl KcpHandler for Echo {
    fn on_message(&mut self, s: &Session, msg: Vec<u8>) {
        let _ = s.send(&msg);
    }
}

fn server<H: KcpHandler>(
    o: &Opts,
    f: impl Fn() -> H + Send + Sync + 'static,
) -> (Engine, std::net::SocketAddr) {
    let mut c = cfg(o);
    c.write_queue = 1 << 16;
    let srv = KcpServer::new(c, move |_s: &Session| f()).expect("server");
    let e = Engine::builder()
        .listen(Listener::udp("127.0.0.1:0".parse().expect("addr")).serve(srv))
        .udp_client_threads(1)
        .build()
        .expect("engine");
    e.start().expect("start");
    let addr = e.local_addrs()[0];
    (e, addr)
}

fn bulk(mb: u64, size: usize, o: &Opts) {
    let got = Arc::new(AtomicU64::new(0));
    let g = got.clone();
    let (e, addr) = server(o, move || Count(g.clone()));
    struct Quiet;
    impl KcpHandler for Quiet {
        fn on_message(&mut self, _s: &Session, _m: Vec<u8>) {}
    }
    let s = akio_kcp::dial(&e, addr, cfg(o), Quiet).expect("dial");
    let msg = vec![0x5au8; size];
    let total = mb << 20;
    let cpu0 = cpu_secs();
    let start = Instant::now();
    let mut sent = 0u64;
    let mut full = 0u64;
    while sent < total {
        match s.send(&msg) {
            Ok(()) => sent += size as u64,
            Err(KcpError::Full) => {
                full += 1;
                std::thread::sleep(Duration::from_micros(50));
            }
            Err(e) => panic!("send: {e}"),
        }
    }
    let end = Instant::now() + Duration::from_secs(120);
    while got.load(Ordering::Relaxed) < sent {
        assert!(Instant::now() < end, "not all delivered");
        std::thread::sleep(Duration::from_micros(200));
    }
    let el = start.elapsed().as_secs_f64();
    let cpu = cpu_secs() - cpu0;
    let st = s.stats();
    println!(
        "kcp bulk: {mb} MB in {size}-byte messages in {el:.2}s = {:.0} Mbit/s ({full} Full, {} sent, {} retransmitted on timeout, {} fast, {} recovered) [{}] cpu {cpu:.2}s = {:.2} ms/MB",
        (sent * 8) as f64 / el / 1e6,
        st.sent,
        st.retransmitted,
        st.fast_retransmitted,
        st.recovered,
        o.label(),
        cpu * 1e3 * 1_048_576.0 / sent as f64
    );
}

fn echo(secs: u64, conc: usize, o: &Opts) {
    let (e, addr) = server(o, || Echo);
    struct Back(mpsc::Sender<()>);
    impl KcpHandler for Back {
        fn on_message(&mut self, _s: &Session, _m: Vec<u8>) {
            let _ = self.0.send(());
        }
    }
    let (tx, rx) = mpsc::channel();
    let s = akio_kcp::dial(&e, addr, cfg(o), Back(tx)).expect("dial");
    let msg = [7u8; 64];
    let cpu0 = cpu_secs();
    for _ in 0..conc {
        s.send(&msg).expect("send");
    }
    let start = Instant::now();
    let end = start + Duration::from_secs(secs);
    let mut n = 0u64;
    while Instant::now() < end {
        assert!(
            rx.recv_timeout(Duration::from_secs(5)).is_ok(),
            "echo stalled"
        );
        n += 1;
        while s.send(&msg).is_err() {
            std::thread::sleep(Duration::from_micros(20));
        }
    }
    let el = start.elapsed().as_secs_f64();
    let cpu = cpu_secs() - cpu0;
    println!(
        "kcp echo: {n} in {el:.1}s = {:.0} msg/s ({conc} in flight) [{}] cpu {cpu:.2}s = {:.2} us/msg",
        n as f64 / el,
        o.label(),
        cpu * 1e6 / n.max(1) as f64
    );
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let arg = |i: usize, d: u64| a.get(i).and_then(|s| s.parse().ok()).unwrap_or(d);
    let o = Opts {
        crypt: a.get(4).cloned().unwrap_or_else(|| "plain".into()),
        data: arg(5, 0) as usize,
        parity: arg(6, 0) as usize,
    };
    match a.get(1).map(String::as_str) {
        Some("bulk") => bulk(arg(2, 512), arg(3, 16384) as usize, &o),
        Some("echo") => echo(arg(2, 5), arg(3, 64) as usize, &o),
        _ => {
            println!(
                "usage: kcp-bench bulk MB [SIZE [CRYPT [DATA PARITY]]] | echo SECS CONC [CRYPT [DATA PARITY]]"
            );
            std::process::exit(2);
        }
    }
}
