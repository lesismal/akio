//! MD4 (ADR-202: NTLM's NT hash), in memory, for a same-run A/B against the OpenSSL reference
//! bench (`bench/results/md4-2026-12-16/tools/openssl-md4-bench.c`):
//!
//! ```text
//! md4-bench [ms=300]
//! ```
//!
//! Prints the RFC 1320 "abc" digest (the reference prints the same check), then two
//! measurements, each over `ms` milliseconds: MD4 of a 16 KiB buffer (the size the crypto
//! table's MD5 row uses) in MB/s, and one MD4 of 32 bytes (a 16-character password in
//! UTF-16LE, one NTLM NT hash) in nanoseconds per digest.
//!
//! ```text
//! BENCH 16384-MB/s <MB/s>
//! BENCH 32-ns <ns>
//! ```
#![allow(missing_docs)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use akio_crypto::hash::Md4;

/// Runs `f` (one digest of `bytes` bytes) for about `ms` milliseconds and returns MB/s.
fn rate(bytes: usize, ms: u64, mut f: impl FnMut()) -> f64 {
    for _ in 0..3 {
        f();
    }
    let start = Instant::now();
    let mut n = 0u64;
    while start.elapsed() < Duration::from_millis(ms) {
        for _ in 0..16 {
            f();
        }
        n += 16;
    }
    (n as f64 * bytes as f64) / start.elapsed().as_secs_f64() / 1e6
}

/// Nanoseconds per call of `f`, over about `ms` milliseconds.
fn ns_each(ms: u64, mut f: impl FnMut()) -> f64 {
    for _ in 0..100 {
        f();
    }
    let start = Instant::now();
    let mut n = 0u64;
    while start.elapsed() < Duration::from_millis(ms) {
        for _ in 0..64 {
            f();
        }
        n += 64;
    }
    start.elapsed().as_nanos() as f64 / n as f64
}

fn main() {
    let ms = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(300u64);
    let abc: String = Md4::digest(b"abc")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    println!("akio MD4(\"abc\") = {abc}");
    let big = vec![0x5au8; 16 * 1024];
    let pw = vec![0x41u8; 32];
    let mbps = rate(big.len(), ms, || {
        black_box(Md4::digest(black_box(&big)));
    });
    let ns = ns_each(ms, || {
        black_box(Md4::digest(black_box(&pw)));
    });
    println!("BENCH 16384-MB/s {mbps:.1}");
    println!("BENCH 32-ns {ns:.1}");
}
