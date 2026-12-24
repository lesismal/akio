//! A peer's own configuration on an `RtcServer` (ADR-187, akit A259), for same-run A/B
//! comparisons: the configuration from the argument (`RtcServer::accept_offer_with` after
//! `picked()`) against the server's configuration closure (`RtcServer::accept_offer` with
//! `RtcServer::config(picked)`). Both make the same peer (VP8 and Opus only), out of the
//! same offer and the same codecs; only where the configuration comes from differs.
//!
//! ```text
//! peer-config-bench [round=1] [peers=2000] [secs=2]
//! ```
//!
//! One round in one process: a server on one UDP listener with one I/O thread
//! (`Listener::udp(addr).threads(1)`) and no peer limit (`max_peers(0)`), whose closure answers
//! with VP8 and Opus only, and a client endpoint that offers every codec. The paths alternate
//! order with the round number (odd rounds: closure first). Prints one line per path and part:
//!
//! ```text
//! BENCH accept closure <round> <us per peer>   `peers` offers accepted through the server's
//! BENCH accept with <round> <us per peer>      closure / the argument, each peer closed
//! BENCH setup closure <round> <ms>             server answer to both sides connected, one call
//! BENCH setup with <round> <ms>
//! BENCH media closure <round> <MB/s>           one 8 kB VP8 stream on that call, media bytes
//! BENCH media with <round> <MB/s>              the server peer got per second (after 1 s warm)
//! BENCH srv-cpu closure <round> <us per MB>    the server's I/O thread, CPU time per media MB
//! BENCH srv-cpu with <round> <us per MB>       delivered (0 off Linux)
//! ```
//!
//! `accept` is timed around the accept call and the close; `setup` from just before the
//! server's accept to both sides' `on_connected`; `media` over the measured second (the
//! frame loop is webrtc-bench's `media`: 8000-byte frames, 16 frames then a 200 us pause);
//! `srv-cpu` is the server's I/O thread (`/proc/thread-self` id noted by its handler, its
//! `/proc/self/task/<tid>/schedstat`) over the same second, per media MB. One untimed call
//! runs before the media part so that the first call in a fresh process (its setup is
//! about twice the second call's) is not one of the two paths measured.
#![allow(missing_docs)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use akio::{Engine, Listener};
use akio_webrtc::{
    Codec, Direction, Endpoint, Frequency, MediaData, MediaKind, MediaTime, Peer, PeerHandler,
    RtcConfig, RtcServer, rtc_config,
};

const T: Duration = Duration::from_secs(20);
const WARM: Duration = Duration::from_secs(1);

/// The stream's codecs: what an SFU answers a publisher and its viewers with.
fn picked() -> RtcConfig {
    rtc_config()
        .clear_codecs()
        .enable_opus(true)
        .enable_vp8(true)
}

/// The server's I/O thread: noted by its handler on its first media byte.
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

/// A handler that never looks at its peer (the accept part).
struct Ignore;
impl PeerHandler for Ignore {}

/// A handler that reports `on_connected` and counts media bytes.
struct Count {
    bytes: Arc<AtomicU64>,
    up: Mutex<Sender<()>>,
}

impl PeerHandler for Count {
    fn on_connected(&mut self, _p: &Peer) {
        let _ = self.up.lock().unwrap().send(());
    }
    fn on_media_data(&mut self, _p: &Peer, d: &MediaData) {
        note_thread();
        self.bytes.fetch_add(d.data.len() as u64, Ordering::Relaxed);
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let round: u32 = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
    let peers: u32 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(2000);
    let secs: u64 = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(2);

    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr: SocketAddr = probe.local_addr().unwrap();
    drop(probe);
    let server = RtcServer::new(vec![addr]).config(picked).max_peers(0);
    let e = Arc::new(
        Engine::builder()
            .udp_client_threads(4)
            .listen(Listener::udp(addr).threads(1).serve(server.clone()))
            .build()
            .unwrap(),
    );
    e.start().unwrap();

    // The accept part's offer: every codec, audio and video, as a publisher's.
    let ep = Endpoint::bind(&e, "127.0.0.1:0".parse().unwrap()).unwrap();
    let (offer_peer, offer) = ep
        .create_offer(Ignore, |api| {
            api.add_media(MediaKind::Audio, Direction::SendOnly, None, None);
            api.add_media(MediaKind::Video, Direction::SendOnly, None, None);
        })
        .unwrap();

    let order = if round % 2 == 0 {
        ["with", "closure"]
    } else {
        ["closure", "with"]
    };

    // The accept part: the same offer, the same answer codecs; each peer closed right away.
    for path in order {
        let t0 = Instant::now();
        for _ in 0..peers {
            let (p, answer) = match path {
                "closure" => server.accept_offer(&offer, Ignore),
                _ => server.accept_offer_with(picked(), &offer, Ignore),
            }
            .unwrap();
            std::hint::black_box(&answer);
            p.close();
        }
        let us = t0.elapsed().as_secs_f64() * 1e6 / f64::from(peers);
        println!("BENCH accept {path} {round} {us:.1}");
    }

    // One untimed call first: the first call of a fresh process pays the endpoint and
    // server setup (about 1.6 ms to connected, half of it after the first call), which would
    // otherwise fall on whichever path runs first in the round.
    {
        let ce = Endpoint::bind(&e, "127.0.0.1:0".parse().unwrap()).unwrap();
        let (tx, rx) = channel();
        let (stx, srx) = channel();
        let (cp, offer) = ce
            .create_offer(
                Count {
                    bytes: Arc::new(AtomicU64::new(0)),
                    up: Mutex::new(tx),
                },
                |api| {
                    api.add_media(MediaKind::Video, Direction::SendOnly, None, None);
                },
            )
            .unwrap();
        let (sp, answer) = server
            .accept_offer(
                &offer,
                Count {
                    bytes: Arc::new(AtomicU64::new(0)),
                    up: Mutex::new(stx),
                },
            )
            .unwrap();
        cp.accept_answer(&answer).unwrap();
        let () = rx.recv_timeout(T).expect("warm-up client connected");
        let () = srx.recv_timeout(T).expect("warm-up server connected");
        cp.close();
        sp.close();
        ce.close();
    }

    // The media part: one call per path, the server peer's handler counting the bytes.
    for path in order {
        let ce = Endpoint::bind(&e, "127.0.0.1:0".parse().unwrap()).unwrap();
        let (tx, rx) = channel();
        let (stx, srx) = channel();
        let bytes = Arc::new(AtomicU64::new(0));
        let mut vid = None;
        let (cp, offer) = ce
            .create_offer(
                Count {
                    bytes: Arc::new(AtomicU64::new(0)),
                    up: Mutex::new(tx),
                },
                |api| {
                    vid = Some(api.add_media(MediaKind::Video, Direction::SendOnly, None, None));
                },
            )
            .unwrap();
        let sh = Count {
            bytes: bytes.clone(),
            up: Mutex::new(stx),
        };
        let t0 = Instant::now();
        let (sp, answer) = match path {
            "closure" => server.accept_offer(&offer, sh),
            _ => server.accept_offer_with(picked(), &offer, sh),
        }
        .unwrap();
        cp.accept_answer(&answer).unwrap();
        rx.recv_timeout(T).expect("client connected");
        srx.recv_timeout(T).expect("server connected");
        println!(
            "BENCH setup {path} {round} {:.2}",
            t0.elapsed().as_secs_f64() * 1e3
        );
        let v = vid.unwrap();
        let pt = cp.payload_type(v, Codec::Vp8).unwrap();
        let mut f = vec![0x11u8; 8000];
        f[0] = 0x10;
        let mut i = 0u64;
        let start = Instant::now();
        let mut base = None;
        while start.elapsed() < WARM + Duration::from_secs(secs) {
            if base.is_none() && start.elapsed() >= WARM {
                base = Some((Instant::now(), bytes.load(Ordering::Relaxed), srv_ns()));
            }
            f[1] = i as u8;
            let t = MediaTime::new(i * 3000, Frequency::NINETY_KHZ);
            cp.write_media(v, pt, Instant::now(), t, &f).unwrap();
            f[0] = 0x11;
            i += 1;
            if i % 16 == 0 {
                // Let the receiver keep up (loopback drops what overflows its buffer).
                std::thread::sleep(Duration::from_micros(200));
            }
        }
        let (t0, b0, ns0) = base.unwrap();
        let n = bytes.load(Ordering::Relaxed) - b0;
        let mib = n as f64 / t0.elapsed().as_secs_f64() / 1048576.0;
        println!("BENCH media {path} {round} {mib:.1}");
        let mb = n as f64 / 1048576.0;
        let cpu = if mb > 0.0 {
            (srv_ns().saturating_sub(ns0)) as f64 / 1e3 / mb
        } else {
            0.0
        };
        println!("BENCH srv-cpu {path} {round} {cpu:.2}");
        cp.close();
        sp.close();
        ce.close();
    }

    offer_peer.close();
    ep.close();
    server.close_all();
    e.shutdown();
    e.wait();
}
