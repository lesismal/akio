//! Tracker store announces per second through `TrackerServer::handle_udp` and `handle_http`
//! (ADR-196, akit A285), for a same-run A/B of the tree before A285 against the tree with it:
//! the same binary source is built against both (only the API both trees have is used).
//!
//! ```text
//! tracker-bench <round> <mode> [announces=50000] [peers=200]
//! ```
//!
//! Modes: `udp` (a set of leecher peers re-announcing over UDP, num_want 50), `udp-churn`
//! (each announce a new peer, the next a stopped for it: a new and a leaving peer alternate),
//! `http-compact` (`compact=1`, `numwant=50`, `left=1`), `http-noncompact` (`compact=0`,
//! `numwant=50`, `left=1`), `http-default` (the bare announce: no compact, numwant or left —
//! the fib's answers of A285) and `http-churn` (the compact announce with new and stopped
//! peers alternating). One fresh `TrackerServer` with the default `TrackerConfig` per run, no
//! hooks set. Prints one line:
//!
//! ```text
//! BENCH <mode> <round> <announces per second> <answer bytes per announce>
//! ```
#![allow(missing_docs)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Instant;

use akio_bittorrent::tracker::{TrackerConfig, TrackerServer};

const PORT: u16 = 39000;

fn from() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), PORT)
}
fn from_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
}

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

/// A UDP connect request; returns the connection id from the answer.
fn udp_connect(srv: &TrackerServer) -> u64 {
    let mut b = Vec::with_capacity(16);
    b.extend_from_slice(&0x0417_2710_1980_u64.to_be_bytes());
    b.extend_from_slice(&0u32.to_be_bytes());
    b.extend_from_slice(&7u32.to_be_bytes());
    let a = srv.handle_udp(from(), &b).expect("udp connect answered");
    assert!(a.len() >= 16);
    u64::from_be_bytes(a[8..16].try_into().unwrap())
}

/// A BEP 15 announce; `event` 0 none, 3 stopped; `num_want` 50.
fn udp_announce(conn: u64, pid: &[u8; 20], port: u16, event: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(98);
    b.extend_from_slice(&conn.to_be_bytes());
    b.extend_from_slice(&1u32.to_be_bytes());
    b.extend_from_slice(&11u32.to_be_bytes());
    b.extend_from_slice(&info_hash());
    b.extend_from_slice(pid);
    b.extend_from_slice(&0u64.to_be_bytes()); // downloaded
    b.extend_from_slice(&1u64.to_be_bytes()); // left: a leecher
    b.extend_from_slice(&0u64.to_be_bytes()); // uploaded
    b.extend_from_slice(&event.to_be_bytes());
    b.extend_from_slice(&0u32.to_be_bytes()); // ip
    b.extend_from_slice(&0u32.to_be_bytes()); // key
    b.extend_from_slice(&50u32.to_be_bytes()); // num_want
    b.extend_from_slice(&port.to_be_bytes());
    b
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let round: u32 = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
    let mode = a.get(2).cloned().unwrap_or_else(|| "udp".to_owned());
    let announces: usize = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(50_000);
    let peers: usize = a.get(4).and_then(|s| s.parse().ok()).unwrap_or(200);
    let srv = TrackerServer::new(TrackerConfig::default());
    let mut bytes = 0u64;
    let t0 = Instant::now();
    match mode.as_str() {
        "udp" | "udp-churn" => {
            let conn = udp_connect(&srv);
            let mut reqs = Vec::new();
            if mode == "udp" {
                for p in 0..peers {
                    reqs.push(udp_announce(conn, &peer_id(p), port_of(p), 0));
                }
            } else {
                for p in 0..peers {
                    reqs.push(udp_announce(conn, &peer_id(p), port_of(p), 0));
                    reqs.push(udp_announce(conn, &peer_id(p), port_of(p), 3));
                }
            }
            for i in 0..announces {
                let req = &reqs[i % reqs.len()];
                if let Some(ans) = srv.handle_udp(from(), req) {
                    bytes += ans.len() as u64;
                }
            }
        }
        _ => {
            let mut reqs = Vec::new();
            let extra = match mode.as_str() {
                "http-compact" => "&left=1&numwant=50&compact=1",
                "http-noncompact" => "&left=1&numwant=50&compact=0",
                "http-default" => "",
                "http-churn" => "&left=1&numwant=50&compact=1",
                _ => panic!(
                    "mode {mode}: udp, udp-churn, http-compact, http-noncompact, http-default, http-churn"
                ),
            };
            if mode == "http-churn" {
                for p in 0..peers {
                    reqs.push(http_target(&peer_id(p), port_of(p), extra));
                    reqs.push(http_target(
                        &peer_id(p),
                        port_of(p),
                        &format!("{extra}&event=stopped"),
                    ));
                }
            } else {
                for p in 0..peers {
                    reqs.push(http_target(&peer_id(p), port_of(p), extra));
                }
            }
            for i in 0..announces {
                let req = &reqs[i % reqs.len()];
                let (_status, body) = srv.handle_http(from_ip(), req);
                bytes += body.len() as u64;
            }
        }
    }
    let secs = t0.elapsed().as_secs_f64();
    println!(
        "BENCH {mode} {round} {:.0} {:.1}",
        announces as f64 / secs,
        bytes as f64 / announces as f64
    );
}
