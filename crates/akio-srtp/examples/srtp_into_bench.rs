//! SRTP protect / unprotect cost into reused buffers: the akio side of the libsrtp comparison
//! (M15-T22).
//!
//!   cargo run --release -p akio-srtp --example srtp_into_bench [packets per case] [filter]
//!
//! The same loop, cases and output as `tools/bench-ref/libsrtp-ref/bench.c`: one SSRC, packets
//! in order, batches of 1024, protect and unprotect out of place into reused buffers
//! (`protect_rtp_into` / `unprotect_rtp_into`), best of 5 runs. Prints one line per case:
//!
//! ```text
//! <profile> <payload> B  protect <ns> ns <MB/s> MB/s  unprotect <ns> ns <MB/s> MB/s
//! ```
//!
//! Only the profiles libsrtp also has (AES-CM 128/192/256, AEAD AES-GCM 128/256, NULL); AES-f8
//! and SEED are akio-srtp only. `srtp_bench` measures the allocating `protect_rtp` /
//! `unprotect_rtp`; this one measures the allocation-free path both libraries can run.

use std::hint::black_box;
use std::time::{Duration, Instant};

use akio_srtp::{Context, Profile};

const BATCH: usize = 1024;

fn rtp(seq: u16, payload: usize) -> Vec<u8> {
    let mut p = vec![0x80, 96];
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&(u32::from(seq) * 3000).to_be_bytes());
    p.extend_from_slice(&0x1234_5678u32.to_be_bytes());
    p.resize(p.len() + payload, 0x5a);
    p
}

/// The label the libsrtp side prints for the same profile (its SDP suite name, or the SRTP
/// profile name for the NULL profiles, which have no SDP suite).
fn label(profile: Profile) -> &'static str {
    profile.sdes_name().unwrap_or_else(|| profile.name())
}

/// Best of 5 runs: (protect ns/packet, unprotect ns/packet).
fn run(profile: Profile, payload: usize, n: usize) -> (f64, f64) {
    let key = vec![7u8; profile.key_len()];
    let salt = vec![9u8; profile.salt_len()];
    let mut best = (f64::MAX, f64::MAX);
    for _ in 0..5 {
        let mk = || Context::new(profile, &key, &salt).expect("context");
        let (mut tx, mut rx) = (mk(), mk());
        let (mut tp, mut tu) = (Duration::ZERO, Duration::ZERO);
        let mut seq = 0u16;
        let plain: Vec<Vec<u8>> = (0..BATCH).map(|i| rtp(i as u16, payload)).collect();
        let mut sealed: Vec<Vec<u8>> = (0..BATCH).map(|_| Vec::with_capacity(2048)).collect();
        let mut opened = Vec::with_capacity(2048);
        let mut done = 0;
        while done < n {
            let mut batch = plain.clone();
            for p in &mut batch {
                p[2..4].copy_from_slice(&seq.to_be_bytes());
                seq = seq.wrapping_add(1);
            }
            let t = Instant::now();
            for (p, s) in batch.iter().zip(sealed.iter_mut()) {
                tx.protect_rtp_into(p, s).expect("protect");
            }
            tp += t.elapsed();
            let t = Instant::now();
            for s in &sealed {
                rx.unprotect_rtp_into(s, &mut opened).expect("unprotect");
            }
            tu += t.elapsed();
            black_box(opened.len());
            done += BATCH;
        }
        let per = |d: Duration| d.as_nanos() as f64 / done as f64;
        best = (best.0.min(per(tp)), best.1.min(per(tu)));
    }
    best
}

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(100_000);
    let filter = std::env::args().nth(2).unwrap_or_default();
    let profiles = [
        Profile::AeadAes128Gcm,
        Profile::AeadAes256Gcm,
        Profile::Aes128CmHmacSha1_80,
        Profile::Aes128CmHmacSha1_32,
        Profile::Aes192CmHmacSha1_80,
        Profile::Aes192CmHmacSha1_32,
        Profile::Aes256CmHmacSha1_80,
        Profile::Aes256CmHmacSha1_32,
        Profile::NullHmacSha1_80,
        Profile::NullHmacSha1_32,
    ];
    for profile in profiles {
        for payload in [160usize, 1200] {
            let name = label(profile);
            if !format!("{name} {payload}").contains(&filter) {
                continue;
            }
            let size = 12 + payload;
            let (p, u) = run(profile, payload, n);
            let mbs = |ns: f64| size as f64 / ns * 1e3;
            println!(
                "{name:<24} {payload:>5} B  protect {p:>7.1} ns {:>6.0} MB/s  unprotect {u:>7.1} ns {:>6.0} MB/s",
                mbs(p),
                mbs(u)
            );
        }
    }
}
