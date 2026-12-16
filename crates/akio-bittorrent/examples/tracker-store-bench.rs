//! The tracker store's bound of all peers, settings in place and hooks (ADR-196, akit A285),
//! on a tree that has them: baseline against the variant in one process, same requests.
//!
//! ```text
//! tracker-store-bench <round> <variant: hooks|bound|settings> [announces=50000] [peers=200]
//! ```
//!
//! - `hooks`: the steady compact HTTP announce, no hooks against `allow_fn` and `authorize`
//!   set (trivial closures counting their calls).
//! - `bound`: HTTP announces of a new peer each, `max_peers_per_swarm` 100000 on both, against
//!   `max_total_peers` 100: the bound is full after 100 peers and the rest still get peers
//!   but are not recorded.
//! - `settings`: the steady compact HTTP announce, against the same with another thread
//!   calling `set_config` (swapping between two configurations) while it runs.
//!
//! Prints one line: `BENCH <variant> <round> <baseline announces/s> <variant announces/s> <a> <b>`
//! where a and b are: hooks — the hook calls, 0; bound — `peers()` of baseline and variant;
//! settings — `peers()` of the variant before and after the swaps.
#![allow(missing_docs)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use akio_bittorrent::metainfo::InfoHash;
use akio_bittorrent::tracker::{
    AllowFn, AuthorizeFn, TrackerAuth, TrackerConfig, TrackerServer,
};

fn info_hash() -> [u8; 20] {
    let mut h = [0x11u8; 20];
    h[0] = 0x42;
    h
}

fn peer_id(i: usize) -> [u8; 20] {
    let mut p = [0xAAu8; 20];
    p[1..9].copy_from_slice(&(i as u64).to_be_bytes());
    p
}

fn port_of(i: usize) -> u16 {
    6881 + (i % 40000) as u16
}

fn percent(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for b in bytes {
        s.push_str(&format!("%{b:02X}"));
    }
    s
}

fn http_target(pid: &[u8; 20], port: u16, extra: &str) -> String {
    format!(
        "/announce?info_hash={}&peer_id={}&port={port}{extra}",
        percent(&info_hash()),
        percent(pid)
    )
}

fn from() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
}

/// One pass of `announces` announces over the targets, returning announces per second.
fn run(srv: &TrackerServer, reqs: &[String], announces: usize) -> f64 {
    let t0 = Instant::now();
    let mut bytes = 0u64;
    for i in 0..announces {
        let (_status, body) = srv.handle_http(from(), &reqs[i % reqs.len()]);
        bytes += body.len() as u64;
    }
    let secs = t0.elapsed().as_secs_f64();
    std::hint::black_box(bytes);
    announces as f64 / secs
}

fn steady(peers: usize) -> Vec<String> {
    (0..peers)
        .map(|p| http_target(&peer_id(p), port_of(p), "&left=1&numwant=50&compact=1"))
        .collect()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let round: u32 = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
    let variant = a.get(2).cloned().unwrap_or_else(|| "hooks".to_owned());
    let announces: usize = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(50_000);
    let peers: usize = a.get(4).and_then(|s| s.parse().ok()).unwrap_or(200);
    let reqs = steady(peers);
    match variant.as_str() {
        "hooks" => {
            let base = TrackerServer::new(TrackerConfig::default());
            let calls = Arc::new(AtomicU64::new(0));
            let mut cfg = TrackerConfig::default();
            let c1 = calls.clone();
            cfg.allow_fn = Some(Arc::new(move |_ih: &InfoHash| {
                c1.fetch_add(1, Ordering::Relaxed);
                true
            }) as AllowFn);
            let c2 = calls.clone();
            cfg.authorize = Some(Arc::new(move |_auth: &TrackerAuth| {
                c2.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }) as AuthorizeFn);
            let var = TrackerServer::new(cfg);
            for r in &reqs {
                base.handle_http(from(), r);
                var.handle_http(from(), r);
            }
            let r0 = run(&base, &reqs, announces);
            let r1 = run(&var, &reqs, announces);
            println!(
                "BENCH hooks {round} {r0:.0} {r1:.0} {} 0",
                calls.load(Ordering::Relaxed)
            );
        }
        "bound" => {
            let mut base_cfg = TrackerConfig::default();
            base_cfg.max_peers_per_swarm = 100_000;
            let mut var_cfg = TrackerConfig::default();
            var_cfg.max_peers_per_swarm = 100_000;
            var_cfg.max_total_peers = 100;
            let base = TrackerServer::new(base_cfg);
            let var = TrackerServer::new(var_cfg);
            let reqs: Vec<String> = (0..announces)
                .map(|i| http_target(&peer_id(i), port_of(i), "&left=1&numwant=50&compact=1"))
                .collect();
            let r0 = run(&base, &reqs, announces);
            let p0 = base.peers();
            let r1 = run(&var, &reqs, announces);
            let p1 = var.peers();
            println!("BENCH bound {round} {r0:.0} {r1:.0} {p0} {p1}");
        }
        "settings" => {
            let base = TrackerServer::new(TrackerConfig::default());
            let var = TrackerServer::new(TrackerConfig::default());
            for r in &reqs {
                base.handle_http(from(), r);
                var.handle_http(from(), r);
            }
            let before = var.peers();
            let stop = Arc::new(AtomicBool::new(false));
            let sw = var.clone();
            let s2 = stop.clone();
            let h = thread::spawn(move || {
                let mut n = 0u64;
                while !s2.load(Ordering::Relaxed) {
                    let mut cfg = TrackerConfig::default();
                    if n % 2 == 0 {
                        cfg.max_peers = 60;
                        cfg.default_num_want = 60;
                    }
                    sw.set_config(cfg);
                    n += 1;
                    thread::sleep(Duration::from_micros(200));
                }
            });
            let r0 = run(&base, &reqs, announces);
            let r1 = run(&var, &reqs, announces);
            stop.store(true, Ordering::Relaxed);
            let _ = h.join();
            let after = var.peers();
            println!("BENCH settings {round} {r0:.0} {r1:.0} {before} {after}");
        }
        _ => panic!("variant {variant}: hooks, bound, settings"),
    }
}
