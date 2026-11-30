//! Micro-benchmark of the timer wheel (ADR-208): the per-timer cost of the three patterns the
//! I/O loops use. Run on the quiet benchmark host:
//!
//! ```text
//! cargo run --release -p akio-timer --example wheel-bench
//! ```
//!
//! - `request`: HttpArena's `async` profile on one worker: about 4,000 timers pending, each
//!   tick 400 new ones 10 ticks out, then the tick advances and fires the 400 due (arm + fire).
//! - `reset`: idle timeouts: 32,000 connections each holding a 60 s timer, re-armed (cancel +
//!   schedule) on every request, the clock stepping one tick per 1,000 requests.
//! - `next`: `next_deadline` with the `request` load pending (once per loop iteration that
//!   would sleep).
//! - `request32k`: as `request` with 32,000 pending (3,200 new per tick).
//! - `deadline`: per-request deadlines 30 s out, 3,200 a tick, each cancelled 5 ticks later
//!   (answered in time): about 16,000 live; also prints how much the resident set grew (Linux).

use std::hint::black_box;
use std::time::Instant;

use akio_timer::{TimerId, Wheel};

fn request(ticks: u64, per_tick: u64) -> f64 {
    let mut w: Wheel<u64> = Wheel::new(0);
    let mut fired = 0u64;
    // Warm-up: fill the pipeline.
    for t in 1..=20 {
        for i in 0..per_tick {
            w.schedule(t + 10, i);
        }
        w.advance(t, |v| fired += black_box(v) & 1);
    }
    let start = Instant::now();
    let base = w.now();
    for t in base + 1..=base + ticks {
        for i in 0..per_tick {
            w.schedule(t + 10, i);
        }
        w.advance(t, |v| fired += black_box(v) & 1);
    }
    let ns = start.elapsed().as_nanos() as f64;
    black_box(fired);
    ns / (ticks * per_tick) as f64
}

fn reset(requests: u64) -> f64 {
    let conns = 32_000usize;
    let mut w: Wheel<u64> = Wheel::new(0);
    let mut ids: Vec<TimerId> = (0..conns).map(|c| w.schedule(60_000, c as u64)).collect();
    let mut s = 0x9E37_79B9_7F4A_7C15u64;
    let start = Instant::now();
    for r in 0..requests {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let c = (s % conns as u64) as usize;
        black_box(w.cancel(ids[c]));
        let now = w.now();
        ids[c] = w.schedule(now + 60_000, c as u64);
        if r % 1_000 == 999 {
            w.advance(now + 1, |v| {
                black_box(v);
            });
        }
    }
    let ns = start.elapsed().as_nanos() as f64;
    ns / requests as f64
}

/// Resident set size in KiB (Linux; 0 elsewhere).
fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
        .map_or(0, |pages| pages * 4)
}

fn deadline(ticks: u64) -> (f64, u64) {
    let per_tick = 3_200u64;
    let mut w: Wheel<u64> = Wheel::new(0);
    let mut live: std::collections::VecDeque<Vec<TimerId>> = std::collections::VecDeque::new();
    let rss0 = rss_kib();
    let start = Instant::now();
    for t in 1..=ticks {
        let mut ids = Vec::with_capacity(per_tick as usize);
        for i in 0..per_tick {
            ids.push(w.schedule(t + 30_000, i));
        }
        live.push_back(ids);
        if live.len() > 5 {
            for id in live.pop_front().unwrap_or_default() {
                black_box(w.cancel(id));
            }
        }
        w.advance(t, |v| {
            black_box(v);
        });
    }
    let ns = start.elapsed().as_nanos() as f64;
    let grew = rss_kib().saturating_sub(rss0);
    black_box(&w);
    (ns / (ticks * per_tick) as f64, grew)
}

fn next(calls: u64) -> f64 {
    let mut w: Wheel<u64> = Wheel::new(0);
    for t in 1..=10u64 {
        for i in 0..400 {
            w.schedule(t + 10, i);
        }
        w.advance(t, drop);
    }
    let start = Instant::now();
    let mut acc = 0u64;
    for _ in 0..calls {
        acc = acc.wrapping_add(black_box(&w).next_deadline().unwrap_or(0));
    }
    let ns = start.elapsed().as_nanos() as f64;
    black_box(acc);
    ns / calls as f64
}

fn main() {
    let rounds = 5;
    let mut out: Vec<(&str, Vec<f64>)> = vec![
        ("request", vec![]),
        ("reset", vec![]),
        ("next", vec![]),
        ("request32k", vec![]),
        ("deadline", vec![]),
    ];
    for _ in 0..rounds {
        out[0].1.push(request(20_000, 400));
        out[1].1.push(reset(8_000_000));
        out[2].1.push(next(20_000_000));
        out[3].1.push(request(2_500, 3_200));
    }
    // Last: a wheel that keeps cancelled entries grows the heap here, which would slow the
    // passes after it.
    let mut grew = 0;
    for _ in 0..rounds {
        let (ns, kib) = deadline(5_000);
        out[4].1.push(ns);
        grew = grew.max(kib);
    }
    for (name, mut v) in out {
        v.sort_by(f64::total_cmp);
        println!(
            "{name:8} ns/op median {:.1}  (min {:.1}, max {:.1})",
            v[v.len() / 2],
            v[0],
            v[v.len() - 1]
        );
    }
    println!("deadline RSS growth (max of passes): {grew} KiB");
}
