//! RTP forwarding for an SFU (ADR-187, akit A260 / A261), for same-run A/B comparisons between
//! a tree before ADR-187 and one with it. The "server" is an `RtcServer` on one UDP listener
//! with one I/O thread (`backend`: `epoll`, default, or `uring`); publishers and viewers are
//! `Endpoint`s on four UDP client threads in the same process, over loopback. Viewers run in
//! RTP mode and count the packets they receive (`on_rtp`, duplicates already dropped), so
//! "packets" below are RTP packets delivered, in every mode and at both commits.
//!
//! ```text
//! rtp-fwd-bench rtp-recv <secs> [backend]
//!     One Endpoint sends VP8 (8000-byte frames, about seven packets each, 16 frames then a
//!     200 us pause, as webrtc-bench's `media`) to a server peer in RTP mode
//!     (`RtcConfig::set_rtp_mode`, `PeerHandler::on_rtp`): the receive path A260 changed
//!     (each packet now also builds an `ExtensionValues` and clones the RID into the
//!     `RtpPacket`), present at both commits. Packets/s the server peer got, machine CPU and
//!     the server thread's CPU per packet.
//! rtp-fwd-bench fwd <secs> <viewers> <rtp|frame> [pps] [backend]
//!     One publisher's VP8 (2500-byte frames, three packets) and Opus (160 bytes), one of each
//!     per step, about `pps` packets a second (default 60000 / viewers, at least 400),
//!     forwarded by the server to `viewers` viewers: `rtp` with `Peer::write_rtp` from the
//!     publisher's `on_rtp` (needs `--cfg akio_new`), `frame` with the stopgap that exists at
//!     both commits (`on_media_data`, then `write_media` per viewer, packetized again).
//!     Packets/s delivered to all viewers, machine CPU and server-thread CPU per packet.
//! rtp-fwd-bench nack <secs> <viewers> [drop_every] [hold_every] [pps] [backend]  (akio_new)
//!     `fwd rtp` with the viewers behind a UDP relay in this process (the server gives them
//!     the relay's address as its host candidate, `RtcServer::set_host_candidates`), which
//!     drops every `drop_every`-th VP8 packet the server sends each viewer (default 10; 0
//!     drops none, the reference, through the same relay). A counter decides, no timer: the
//!     viewers NACK each gap and the server answers from the stream's history with RTX. With
//!     `hold_every` > 0 (default 0) the server also holds back every `hold_every`-th video
//!     packet and writes it about 30 ms of packets later: lookups for it miss until that late
//!     `write_rtp` inserts it into the history (binary search). Also prints the packets the
//!     server re-sent per second (its viewer peers' `packets_sent` from the statistics
//!     events, minus what was written; 500 ms granularity) and the relay's drops per second.
//! rtp-fwd-bench remb <secs> <on|off> [backend]                          (akio_new)
//!     `rtp-recv` with the server peer's `set_receive_bitrate_cap` set (a cap far above the
//!     rate, so it limits nothing: one REMB a second, reported to the publisher as an event)
//!     or not. Packets/s received and the REMBs the publisher saw.
//! ```
//!
//! One line per run: `<mode> ... pkts/s N cpu-us/pkt N srv-cpu-us/pkt N`. CPU is the whole
//! machine's busy jiffies from `/proc/stat` over the measured window (after one second of
//! warm-up); `srv-cpu-us/pkt` is the server's I/O thread alone
//! (`/proc/self/task/<tid>/schedstat`). Both are 0 off Linux. The client threads use epoll
//! unless `AKIO_DEFAULT_BACKEND=uring`.
#![allow(missing_docs)]
#![allow(unexpected_cfgs)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use akio::{Backend, Engine, Listener};
use akio_webrtc::{
    Codec, Direction, Endpoint, Event, Frequency, MediaData, MediaKind, MediaTime, Mid, Peer,
    PeerHandler, Pt, RtcConfig, RtcServer, RtpPacket, rtc_config,
};

const WARM: Duration = Duration::from_secs(1);
const T: Duration = Duration::from_secs(20);

/// Busy jiffies of the whole machine (`/proc/stat`, first line; 0 elsewhere).
fn cpu_jiffies() -> u64 {
    let s = std::fs::read_to_string("/proc/stat").unwrap_or_default();
    let v: Vec<u64> = s
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    let total: u64 = v.iter().sum();
    total - v.get(3).copied().unwrap_or(0) - v.get(4).copied().unwrap_or(0)
}

/// The server's I/O thread: noted by its handlers on their first packet.
static SRV_TID: OnceLock<String> = OnceLock::new();

fn note_thread() {
    if SRV_TID.get().is_none() {
        let tid = std::fs::read_link("/proc/thread-self")
            .ok()
            .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
            .unwrap_or_default();
        let _ = SRV_TID.set(tid);
    }
}

/// CPU time of the server's I/O thread, nanoseconds (0 when unknown).
fn srv_ns() -> u64 {
    let Some(tid) = SRV_TID.get().filter(|t| !t.is_empty()) else {
        return 0;
    };
    std::fs::read_to_string(format!("/proc/self/task/{tid}/schedstat"))
        .ok()
        .and_then(|s| s.split(' ').next().and_then(|x| x.parse().ok()))
        .unwrap_or(0)
}

#[derive(Clone, Copy)]
struct Snap {
    at: Instant,
    pkts: u64,
    jiffies: u64,
    srv: u64,
    resent: i64,
    /// Datagrams the relay dropped so far (`nack`).
    #[cfg_attr(not(akio_new), allow(dead_code))]
    dropped: u64,
}

/// Prints the line for the window between `a` and `b`.
fn report(label: &str, a: Snap, b: Snap, extra: &str) {
    let secs = b.at.duration_since(a.at).as_secs_f64();
    let pkts = (b.pkts - a.pkts).max(1) as f64;
    // USER_HZ is 100 on Linux: a jiffy is 10 ms.
    let cpu = (b.jiffies - a.jiffies) as f64 * 10_000.0 / pkts;
    let srv = b.srv.saturating_sub(a.srv) as f64 / 1e3 / pkts;
    println!(
        "{label} pkts/s {:.0} cpu-us/pkt {cpu:.2} srv-cpu-us/pkt {srv:.2}{extra}",
        (b.pkts - a.pkts) as f64 / secs
    );
}

fn backend(s: Option<&String>) -> Backend {
    match s.map(String::as_str) {
        Some("uring") => Backend::IoUring(Default::default()),
        Some("epoll") | None => Backend::Epoll,
        Some(o) => panic!("backend {o}: epoll or uring"),
    }
}

/// The server on one UDP listener with one I/O thread; every peer's configuration from `cfg`.
fn start(be: Backend, cfg: impl Fn() -> RtcConfig + Send + Sync + 'static) -> (Engine, RtcServer) {
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr: SocketAddr = probe.local_addr().unwrap();
    drop(probe);
    let server = RtcServer::new(vec![addr]).config(cfg).max_peers(0);
    let e = Engine::builder()
        .udp_client_threads(4)
        .listen(
            Listener::udp(addr)
                .backend(be)
                .threads(1)
                .serve(server.clone()),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    (e, server)
}

/// The stream's codecs, as an SFU answers its publisher and viewers.
fn picked() -> RtcConfig {
    rtc_config()
        .clear_codecs()
        .enable_opus(true)
        .enable_vp8(true)
}

/// A client (publisher or viewer): connected, packets received in RTP mode, REMBs seen.
struct Client {
    up: Mutex<Sender<()>>,
    pkts: Arc<AtomicU64>,
    rembs: Arc<AtomicU64>,
}

impl PeerHandler for Client {
    fn on_connected(&mut self, _p: &Peer) {
        let _ = self.up.lock().unwrap().send(());
    }
    fn on_rtp(&mut self, _p: &Peer, _pkt: &RtpPacket) {
        self.pkts.fetch_add(1, Ordering::Relaxed);
    }
    fn on_event(&mut self, _p: &Peer, e: &Event) {
        if format!("{e:?}").contains("RemoteBitrateEstimate") {
            self.rembs.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// A publisher endpoint answered by the server peer served by `h`; returns the endpoint,
/// its peer, the audio and video mids, and the REMB count it sees.
fn publish<H: PeerHandler>(
    e: &Engine,
    server: &RtcServer,
    h: H,
) -> (Endpoint, Peer, Mid, Mid, Arc<AtomicU64>) {
    let ep = Endpoint::bind(e, "127.0.0.1:0".parse().unwrap()).unwrap();
    let (tx, rx) = channel();
    let rembs = Arc::new(AtomicU64::new(0));
    let mut mids = None;
    let (peer, offer) = ep
        .create_offer(
            Client {
                up: Mutex::new(tx),
                pkts: Arc::new(AtomicU64::new(0)),
                rembs: rembs.clone(),
            },
            |api| {
                mids = Some((
                    api.add_media(MediaKind::Audio, Direction::SendOnly, None, None),
                    api.add_media(MediaKind::Video, Direction::SendOnly, None, None),
                ));
            },
        )
        .unwrap();
    let (_sp, answer) = server.accept_offer(&offer, h).unwrap();
    peer.accept_answer(&answer).unwrap();
    rx.recv_timeout(T).expect("publisher connected");
    let (a, v) = mids.unwrap();
    (ep, peer, a, v, rembs)
}

// ---- rtp-recv, remb ----

/// The server peer receiving in RTP mode: counts packets.
struct Recv {
    pkts: Arc<AtomicU64>,
    #[cfg(akio_new)]
    cap: Option<u64>,
}

impl PeerHandler for Recv {
    #[cfg(akio_new)]
    fn on_connected(&mut self, p: &Peer) {
        if self.cap.is_some() {
            p.set_receive_bitrate_cap(self.cap);
        }
    }
    fn on_rtp(&mut self, _p: &Peer, _pkt: &RtpPacket) {
        note_thread();
        self.pkts.fetch_add(1, Ordering::Relaxed);
    }
}

fn recv_bench(label: &str, secs: u64, be: Backend, cap: Option<u64>) {
    let (e, server) = start(be, || picked().set_rtp_mode(true));
    let pkts = Arc::new(AtomicU64::new(0));
    let _ = cap;
    let h = Recv {
        pkts: pkts.clone(),
        #[cfg(akio_new)]
        cap,
    };
    let (ep, peer, _audio, video, rembs) = publish(&e, &server, h);
    let pt = peer.payload_type(video, Codec::Vp8).unwrap();
    let mut f = vec![0x11u8; 8000];
    f[0] = 0x10;
    let snap = || Snap {
        at: Instant::now(),
        pkts: pkts.load(Ordering::Relaxed),
        jiffies: cpu_jiffies(),
        srv: srv_ns(),
        resent: 0,
        dropped: 0,
    };
    let start = Instant::now();
    let (mut a, mut r0) = (None, 0);
    let mut i = 0u64;
    while start.elapsed() < WARM + Duration::from_secs(secs) {
        if a.is_none() && start.elapsed() >= WARM {
            a = Some(snap());
            r0 = rembs.load(Ordering::Relaxed);
        }
        f[1] = i as u8;
        let t = MediaTime::new(i * 3000, Frequency::NINETY_KHZ);
        peer.write_media(video, pt, Instant::now(), t, &f).unwrap();
        f[0] = 0x11;
        i += 1;
        if i % 16 == 0 {
            // Let the receiver keep up (loopback drops what overflows its buffer).
            std::thread::sleep(Duration::from_micros(200));
        }
    }
    let b = snap();
    let rembs = rembs.load(Ordering::Relaxed) - r0;
    report(label, a.expect("warmed up"), b, &format!(" rembs {rembs}"));
    peer.close();
    ep.close();
    e.shutdown();
    e.wait();
}

// ---- fwd, nack ----

/// A viewer's peer on the server, as the forwarder sees it.
struct View {
    peer: Peer,
    audio: Mid,
    video: Mid,
    opus: Pt,
    vp8: Pt,
    /// Packets written with `write_rtp` (server thread only).
    #[cfg(akio_new)]
    writes: Arc<AtomicU64>,
    /// `packets_sent - writes` at the last statistics event.
    resent: Arc<AtomicU64>,
}

type Viewers = Arc<Mutex<Vec<View>>>;

/// Late writes: every `every`-th video packet is held for `delay` video packets.
#[cfg(akio_new)]
struct Hold {
    every: u64,
    delay: u64,
    n: u64,
    held: std::collections::VecDeque<(u64, RtpPacket)>,
}

/// The publisher's peer on the server: forwards to every viewer.
struct Forward {
    viewers: Viewers,
    #[cfg(akio_new)]
    hold: Hold,
}

impl Forward {
    #[cfg(akio_new)]
    fn write(&self, pkt: &RtpPacket) {
        for v in self.viewers.lock().unwrap().iter() {
            let mid = match pkt.codec {
                Some(Codec::Opus) => v.audio,
                _ => v.video,
            };
            v.peer.write_rtp(mid, pkt).unwrap();
            v.writes.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl PeerHandler for Forward {
    #[cfg(akio_new)]
    fn on_rtp(&mut self, _p: &Peer, pkt: &RtpPacket) {
        note_thread();
        let h = &mut self.hold;
        if h.every > 0 && pkt.codec == Some(Codec::Vp8) {
            h.n += 1;
            if h.n % h.every == 0 {
                h.held.push_back((h.n + h.delay, pkt.clone()));
                return;
            }
        }
        self.write(pkt);
        while self.hold.held.front().is_some_and(|x| x.0 <= self.hold.n) {
            let (_, late) = self.hold.held.pop_front().unwrap();
            self.write(&late);
        }
    }
    fn on_media_data(&mut self, _p: &Peer, d: &MediaData) {
        note_thread();
        for v in self.viewers.lock().unwrap().iter() {
            let (mid, pt) = match d.codec {
                Some(Codec::Opus) => (v.audio, v.opus),
                _ => (v.video, v.vp8),
            };
            v.peer
                .write_media(mid, pt, Instant::now(), d.time, &d.data)
                .unwrap();
        }
    }
}

/// A viewer's peer on the server: notes what it re-sent from the statistics events.
struct ViewerSide {
    #[cfg(akio_new)]
    writes: Arc<AtomicU64>,
    resent: Arc<AtomicU64>,
}

impl PeerHandler for ViewerSide {
    fn on_event(&mut self, _p: &Peer, e: &Event) {
        let s = format!("{e:?}");
        let Some(i) = s.find("packets_sent: ") else {
            return;
        };
        let sent: u64 = s[i + 14..]
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|x| x.parse().ok())
            .unwrap_or(0);
        #[cfg(akio_new)]
        let written = self.writes.load(Ordering::Relaxed);
        #[cfg(not(akio_new))]
        let written = sent;
        self.resent
            .store(sent.saturating_sub(written), Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_lines)]
fn fwd_bench(
    label: &str,
    secs: u64,
    n: usize,
    rtp: bool,
    (drop_every, hold_every): (Option<u64>, u64),
    pps: u64,
    be: Backend,
) {
    let stats = hold_every > 0 || drop_every.is_some();
    let (e, server) = start(be, move || {
        let c = picked().set_rtp_mode(rtp);
        if stats {
            c.set_stats_interval(Some(Duration::from_millis(500)))
        } else {
            c
        }
    });
    let viewers: Viewers = Arc::new(Mutex::new(Vec::new()));
    // The viewers reach the server through the relay; the publisher directly.
    #[cfg(akio_new)]
    let relay = drop_every.map(|every| {
        let r = Relay::start(server_addr(&e), every);
        server.set_host_candidates(vec![r.addr]);
        r
    });
    #[cfg(not(akio_new))]
    let _ = drop_every;
    let (tx, rx) = channel();
    let mut eps = Vec::new();
    let mut counts = Vec::new();
    for _ in 0..n {
        let ep = Endpoint::bind(&e, "127.0.0.1:0".parse().unwrap())
            .unwrap()
            .config(|| rtc_config().set_rtp_mode(true));
        let pkts = Arc::new(AtomicU64::new(0));
        let mut mids = None;
        let (peer, offer) = ep
            .create_offer(
                Client {
                    up: Mutex::new(tx.clone()),
                    pkts: pkts.clone(),
                    rembs: Arc::new(AtomicU64::new(0)),
                },
                |api| {
                    mids = Some((
                        api.add_media(MediaKind::Audio, Direction::RecvOnly, None, None),
                        api.add_media(MediaKind::Video, Direction::RecvOnly, None, None),
                    ));
                },
            )
            .unwrap();
        let (audio, video) = mids.unwrap();
        #[cfg(akio_new)]
        let writes = Arc::new(AtomicU64::new(0));
        let resent = Arc::new(AtomicU64::new(0));
        let (sp, answer) = server
            .accept_offer(
                &offer,
                ViewerSide {
                    #[cfg(akio_new)]
                    writes: writes.clone(),
                    resent: resent.clone(),
                },
            )
            .unwrap();
        peer.accept_answer(&answer).unwrap();
        let opus = sp.payload_type(audio, Codec::Opus).unwrap();
        let vp8 = sp.payload_type(video, Codec::Vp8).unwrap();
        #[cfg(akio_new)]
        if let Some(r) = &relay {
            r.vp8.store(vp8.get(), Ordering::Relaxed);
        }
        viewers.lock().unwrap().push(View {
            peer: sp,
            audio,
            video,
            opus,
            vp8,
            #[cfg(akio_new)]
            writes,
            resent,
        });
        eps.push((ep, peer));
        counts.push(pkts);
    }
    for _ in 0..n {
        rx.recv_timeout(T).expect("viewer connected");
    }
    #[cfg(akio_new)]
    if relay.is_some() {
        server.set_host_candidates(vec![server_addr(&e)]);
    }
    // One step is a VP8 frame (three packets) and an Opus frame: about four packets.
    let steps = (pps as f64 / 4.0).max(1.0);
    // Held packets come back after about 30 ms of video packets.
    let _delay = ((steps * 3.0 * 0.03) as u64).max(8);
    let _ = hold_every;
    let h = Forward {
        viewers: viewers.clone(),
        #[cfg(akio_new)]
        hold: Hold {
            every: hold_every,
            delay: _delay,
            n: 0,
            held: std::collections::VecDeque::new(),
        },
    };
    let (ep, peer, audio, video, _) = publish(&e, &server, h);
    let opus = peer.payload_type(audio, Codec::Opus).unwrap();
    let vp8 = peer.payload_type(video, Codec::Vp8).unwrap();
    let mut f = vec![0x55u8; 2500];
    let a = [0xfcu8; 160];
    let snap = || Snap {
        at: Instant::now(),
        pkts: counts.iter().map(|c| c.load(Ordering::Relaxed)).sum(),
        jiffies: cpu_jiffies(),
        srv: srv_ns(),
        resent: viewers
            .lock()
            .unwrap()
            .iter()
            .map(|v| v.resent.load(Ordering::Relaxed) as i64)
            .sum(),
        #[cfg(akio_new)]
        dropped: relay
            .as_ref()
            .map_or(0, |r| r.dropped.load(Ordering::Relaxed)),
        #[cfg(not(akio_new))]
        dropped: 0,
    };
    let start = Instant::now();
    let mut s0 = None;
    let mut i = 0u64;
    while start.elapsed() < WARM + Duration::from_secs(secs) {
        if s0.is_none() && start.elapsed() >= WARM {
            s0 = Some((snap(), i));
        }
        // Paced on the wall clock: step `i` is due at `i / steps` seconds.
        let due = start + Duration::from_secs_f64(i as f64 / steps);
        let now = Instant::now();
        if due > now + Duration::from_millis(1) {
            std::thread::sleep(due - now);
        }
        f[0] = if i == 0 { 0x10 } else { 0x11 };
        f[1] = i as u8;
        let t = MediaTime::new(i * 3000, Frequency::NINETY_KHZ);
        peer.write_media(video, vp8, Instant::now(), t, &f).unwrap();
        let t = MediaTime::new(i * 960, Frequency::FORTY_EIGHT_KHZ);
        peer.write_media(audio, opus, Instant::now(), t, &a)
            .unwrap();
        i += 1;
    }
    let b = snap();
    let (a0, i0) = s0.expect("warmed up");
    let fps = (i - i0) as f64 / b.at.duration_since(a0.at).as_secs_f64();
    let mut extra = format!(" pub-steps/s {fps:.0}");
    if stats {
        let r = (b.resent - a0.resent) as f64 / b.at.duration_since(a0.at).as_secs_f64();
        extra.push_str(&format!(" resent/s {r:.0}"));
    }
    #[cfg(akio_new)]
    if let Some(r) = &relay {
        let d = (r.dropped.load(Ordering::Relaxed) - a0.dropped) as f64
            / b.at.duration_since(a0.at).as_secs_f64();
        extra.push_str(&format!(" dropped/s {d:.0}"));
    }
    report(label, a0, b, &extra);
    peer.close();
    ep.close();
    for (ep, p) in &eps {
        p.close();
        ep.close();
    }
    e.shutdown();
    e.wait();
}

fn needs_new(what: &str) -> ! {
    eprintln!("{what} needs the ADR-187 tree (RUSTFLAGS=\"--cfg akio_new\")");
    std::process::exit(2);
}

/// The server's listening address (the engine's one UDP listener).
#[cfg(akio_new)]
fn server_addr(e: &Engine) -> SocketAddr {
    e.local_addrs()[0]
}

/// A UDP relay between the viewers and the server: each viewer's datagrams go up from a
/// socket of its own (so the server sees one address per viewer), the server's come back
/// through the relay's address; every `every`-th VP8 RTP packet down to each viewer is dropped
/// (0: none). Plain threads with blocking sockets; a counter decides what is dropped.
#[cfg(akio_new)]
struct Relay {
    addr: SocketAddr,
    vp8: Arc<std::sync::atomic::AtomicU8>,
    dropped: Arc<AtomicU64>,
}

#[cfg(akio_new)]
impl Relay {
    fn start(server: SocketAddr, every: u64) -> Relay {
        use std::collections::HashMap;
        use std::net::UdpSocket;
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        let addr = front.local_addr().unwrap();
        let vp8 = Arc::new(std::sync::atomic::AtomicU8::new(0xff));
        let dropped = Arc::new(AtomicU64::new(0));
        let (v, d) = (vp8.clone(), dropped.clone());
        std::thread::spawn(move || {
            let mut ups: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok((len, from)) = front.recv_from(&mut buf) else {
                    return;
                };
                let up = ups.entry(from).or_insert_with(|| {
                    let up = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
                    up.connect(server).unwrap();
                    let (front, up2, v, d) = (front.clone(), up.clone(), v.clone(), d.clone());
                    // Down: the server to this viewer, every `every`-th VP8 packet dropped.
                    std::thread::spawn(move || {
                        let mut buf = vec![0u8; 65536];
                        let mut n = 0u64;
                        while let Ok(len) = up2.recv(&mut buf) {
                            let p = &buf[..len];
                            // RTP (version 2, not RTCP's 200-206) of the VP8 payload type.
                            let media = len > 12
                                && p[0] & 0xc0 == 0x80
                                && !(200..=206).contains(&p[1])
                                && p[1] & 0x7f == v.load(Ordering::Relaxed);
                            if media && every > 0 {
                                n += 1;
                                if n % every == 0 {
                                    d.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                            }
                            let _ = front.send_to(p, from);
                        }
                    });
                    up
                });
                let _ = up.send(&buf[..len]);
            }
        });
        Relay { addr, vp8, dropped }
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let mode = a.get(1).map_or("rtp-recv", String::as_str);
    let secs: u64 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(5);
    let num = |i: usize, d: u64| a.get(i).and_then(|s| s.parse().ok()).unwrap_or(d);
    match mode {
        "rtp-recv" => recv_bench("rtp-recv", secs, backend(a.get(3)), None),
        "fwd" => {
            let n = num(3, 1) as usize;
            let rtp = match a.get(4).map(String::as_str) {
                Some("rtp") => true,
                Some("frame") => false,
                o => panic!("fwd: rtp or frame, not {o:?}"),
            };
            if rtp && !cfg!(akio_new) {
                needs_new("fwd rtp");
            }
            let pps = num(5, (60_000 / n as u64).max(400));
            let label = format!("fwd-{} viewers {n}", if rtp { "rtp" } else { "frame" });
            fwd_bench(&label, secs, n, rtp, (None, 0), pps, backend(a.get(6)));
        }
        "nack" => {
            if !cfg!(akio_new) {
                needs_new("nack");
            }
            let n = num(3, 10) as usize;
            let drop = num(4, 10);
            let hold = num(5, 0);
            let pps = num(6, (60_000 / n as u64).max(400));
            let label = format!("nack viewers {n} drop-every {drop} hold-every {hold}");
            fwd_bench(
                &label,
                secs,
                n,
                true,
                (Some(drop), hold),
                pps,
                backend(a.get(7)),
            );
        }
        "remb" => {
            if !cfg!(akio_new) {
                needs_new("remb");
            }
            let on = match a.get(3).map(String::as_str) {
                Some("on") => true,
                Some("off") => false,
                o => panic!("remb: on or off, not {o:?}"),
            };
            // Far above what is sent: the REMB limits nothing, only its cost shows.
            let cap = on.then_some(10_000_000_000);
            let label = if on { "remb-on" } else { "remb-off" };
            recv_bench(label, secs, backend(a.get(4)), cap);
        }
        o => panic!("mode {o}: rtp-recv, fwd, nack or remb"),
    }
}
