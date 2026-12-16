//! A relay of one WebSocket into another (ADR-183, akit A236), for the M15-T38 benchmark: one
//! WebSocket's messages forwarded into a second WebSocket, the source's reads held while the
//! destination's queue is over a watermark and resumed when it drains (`hold_reads` /
//! `on_drain`), against the same relay dropping messages instead, and against one that just
//! queues them.
//!
//! ```text
//! ws-relay-bench <mode: paced|drops|queue> <round> <secs> <msg_bytes> [sink_us]
//! ```
//!
//! One process: a source WebSocket client sending as fast as its link takes, the relay server
//! (its handler forwards each message into the destination WebSocket the process dialed to the
//! sink server), the destination, and the sink server, which takes `sink_us` per message (the
//! backpressure). `paced`: when the destination's queue is over `WATERMARK`, the source's
//! reads are held and a drain waiter resumes them; nothing is dropped. `drops`: when the
//! destination's queue is over `WATERMARK` the message is dropped instead (the relay without
//! the pacing). `queue`: messages are sent regardless (the queue grows to the engine's
//! watermark and sends are refused). Files, no deflate. Prints one line:
//!
//! ```text
//! BENCH relay <mode> <round> <delivered msgs/s> <accepted msgs/s> <dropped> <send errors>
//!       <holds> <drains> <peak VmRSS MiB> <VmRSS before the window MiB> <window secs>
//! ```
//!
//! `holds` counts the times the relay held the source's reads (`hold_reads(true)`), `drains`
//! the drain waiters that resumed them: the paced mode's mechanism, over the window.
//!
//! ```text
//! ```
#![allow(missing_docs)]

use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use akio::{Config, Engine, Listener};
use akio_http::ws::{MessageRef, WsConfig, WsHandler, WsSender, client::DialOptions};
use akio_http::{Context, HttpConfig, Router, WsOptions, serve_with};

/// The destination queue's watermark: over it the source's reads are held (paced) or the
/// message dropped (drops).
const WATERMARK: usize = 128 << 10;
/// How fast the sink takes a message: the backpressure the relay must handle.
const SINK_US: u64 = 200;

fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.split_whitespace().next()?.parse().ok())
        .unwrap_or(0)
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Paced,
    Drops,
    Queue,
}

struct Noop;
impl WsHandler for Noop {}

/// The sink: takes each message, counts it, and takes `sink_us` to do so.
struct Sink {
    got: Arc<AtomicU64>,
    sink_us: u64,
}
impl WsHandler for Sink {
    fn on_message_ref(&mut self, _ws: &WsSender, _msg: MessageRef<'_>) {
        self.got.fetch_add(1, Ordering::Relaxed);
        thread::sleep(Duration::from_micros(self.sink_us));
    }
}

/// The relay's server handler on the source link: forwards into `dst`.
struct Relay {
    dst: WsSender,
    src: Option<WsSender>,
    held: Arc<AtomicBool>,
    mode: Mode,
    dropped: Arc<AtomicU64>,
    errors: Arc<AtomicU64>,
    holds: Arc<AtomicU64>,
    drains: Arc<AtomicU64>,
}
impl WsHandler for Relay {
    fn on_open(&mut self, ws: &WsSender) {
        self.src = Some(ws.clone());
    }
    fn on_message_ref(&mut self, ws: &WsSender, msg: MessageRef<'_>) {
        let over = self.dst.queued_bytes() > WATERMARK;
        if over {
            match self.mode {
                Mode::Drops => {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Mode::Paced => {
                    if !self.held.swap(true, Ordering::AcqRel) {
                        let src = ws.clone();
                        let held = self.held.clone();
                        let drains = self.drains.clone();
                        src.hold_reads(true);
                        self.holds.fetch_add(1, Ordering::Relaxed);
                        self.dst.on_drain(move || {
                            held.store(false, Ordering::Release);
                            drains.fetch_add(1, Ordering::Relaxed);
                            src.hold_reads(false);
                        });
                    }
                }
                Mode::Queue => {}
            }
        }
        if self.dst.send_binary(msg.as_bytes()).is_err() {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let mode = match a.get(1).map(String::as_str) {
        Some("paced") => Mode::Paced,
        Some("drops") => Mode::Drops,
        Some("queue") => Mode::Queue,
        _ => panic!("mode: paced, drops, queue"),
    };
    let round: u32 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
    let secs: u64 = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(2);
    let size: usize = a.get(4).and_then(|s| s.parse().ok()).unwrap_or(16 << 10);
    let sink_us: u64 = a.get(5).and_then(|s| s.parse().ok()).unwrap_or(SINK_US);

    let got = Arc::new(AtomicU64::new(0));
    let dropped = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));
    let holds = Arc::new(AtomicU64::new(0));
    let drains = Arc::new(AtomicU64::new(0));
    let opts = {
        let mut o = WsOptions::default();
        o.config = {
            let mut v = WsConfig::default();
            v.permessage_deflate = false;
            v
        };
        o
    };
    let dial = {
        let mut o = DialOptions::default();
        o.config.permessage_deflate = false;
        o
    };
    let dst_slot: Arc<std::sync::Mutex<Option<WsSender>>> = Arc::default();
    let app = {
        let (got, dropped, errors) = (got.clone(), dropped.clone(), errors.clone());
        let (holds, drains) = (holds.clone(), drains.clone());
        let slot = dst_slot.clone();
        let opts2 = opts.clone();
        Router::new()
            .get("/sink", move |ctx: &mut Context| {
                ctx.upgrade_websocket(
                    Sink {
                        got: got.clone(),
                        sink_us,
                    },
                    &opts,
                );
            })
            .get("/relay", move |ctx: &mut Context| {
                let dst = slot.lock().unwrap().clone().expect("destination dialed");
                ctx.upgrade_websocket(
                    Relay {
                        dst,
                        src: None,
                        held: Arc::new(AtomicBool::new(false)),
                        mode,
                        dropped: dropped.clone(),
                        errors: errors.clone(),
                        holds: holds.clone(),
                        drains: drains.clone(),
                    },
                    &opts2,
                );
            })
    };
    let e = Arc::new(
        Engine::builder()
            .config(Config::default())
            .listen(
                Listener::tcp("127.0.0.1:0".parse().unwrap())
                    .threads(4)
                    .serve(serve_with(HttpConfig::default(), app)),
            )
            .client_threads(4)
            .build()
            .unwrap(),
    );
    e.start().unwrap();
    let addr = e.local_addrs()[0];
    let dst = akio_http::ws::client::dial_blocking(
        &e,
        &format!("ws://{addr}/sink"),
        &dial,
        Noop,
    )
    .expect("destination");
    *dst_slot.lock().unwrap() = Some(dst.clone());
    let src =
        akio_http::ws::client::dial_blocking(&e, &format!("ws://{addr}/relay"), &dial, Noop)
            .expect("source");

    let msg = vec![0x5a_u8; size];
    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicU64::new(0));
    let (st, s2, src2, m2) = (stop.clone(), sent.clone(), src.clone(), msg.clone());
    let sender = thread::spawn(move || {
        while !st.load(Ordering::Relaxed) {
            if src2.queued_bytes() < 256 << 10 {
                match src2.send_binary(&m2) {
                    Ok(()) => {
                        s2.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => thread::sleep(Duration::from_micros(20)),
                }
            } else {
                thread::sleep(Duration::from_micros(20));
            }
        }
    });

    // Warm up so that the queues and the backpressure are what they will be.
    thread::sleep(Duration::from_millis(500));
    let (g0, s0, d0, e0, h0, r0) = (
        got.load(Ordering::Relaxed),
        sent.load(Ordering::Relaxed),
        dropped.load(Ordering::Relaxed),
        errors.load(Ordering::Relaxed),
        holds.load(Ordering::Relaxed),
        drains.load(Ordering::Relaxed),
    );
    let base_kib = rss_kib();
    let peak = Arc::new(AtomicU64::new(base_kib));
    let mon_stop = Arc::new(AtomicBool::new(false));
    let (ms, pk) = (mon_stop.clone(), peak.clone());
    let monitor = thread::spawn(move || {
        while !ms.load(Ordering::Relaxed) {
            pk.fetch_max(rss_kib(), Ordering::Relaxed);
            thread::sleep(Duration::from_millis(2));
        }
    });
    let t0 = Instant::now();
    thread::sleep(Duration::from_secs(secs));
    let el = t0.elapsed().as_secs_f64();
    let (g1, s1, d1, e1, h1, r1) = (
        got.load(Ordering::Relaxed),
        sent.load(Ordering::Relaxed),
        dropped.load(Ordering::Relaxed),
        errors.load(Ordering::Relaxed),
        holds.load(Ordering::Relaxed),
        drains.load(Ordering::Relaxed),
    );
    stop.store(true, Ordering::Relaxed);
    mon_stop.store(true, Ordering::Relaxed);
    let _ = sender.join();
    let _ = monitor.join();
    let name = match mode {
        Mode::Paced => "paced",
        Mode::Drops => "drops",
        Mode::Queue => "queue",
    };
    println!(
        "BENCH relay {name} {round} {:.0} {:.0} {} {} {} {} {:.1} {:.1} {:.2}",
        (g1 - g0) as f64 / el,
        (s1 - s0) as f64 / el,
        d1 - d0,
        e1 - e0,
        h1 - h0,
        r1 - r0,
        peak.load(Ordering::Relaxed) as f64 / 1024.0,
        base_kib as f64 / 1024.0,
        el
    );
    let _ = src.close(1000, "");
    let _ = dst.close(1000, "");
    let _ = std::io::stdout().flush();
    std::process::exit(0);
}
