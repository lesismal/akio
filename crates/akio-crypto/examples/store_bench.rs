//! fit's store (akit A230, A231): Argon2id, BLAKE2b-512 and XChaCha20-Poly1305 next to the
//! RustCrypto crates (dev-dependencies), with ChaCha20-Poly1305 as the XChaCha baseline:
//!
//! ```text
//! cargo run --release -p akio-crypto --example store_bench [argon2|alloc|blake2b|xchacha]
//! ```
//!
//! With no argument every group runs. Go's `argon2.IDKey`, `blake2b.Sum512` and
//! `chacha20poly1305.NewX` are measured by `bench/results/<run>/tools/gostore` on the same host.

use std::hint::black_box;
use std::time::{Duration, Instant};

/// Runs `f` for about `ms` milliseconds (at least `min` calls after one warm-up call) and
/// returns the mean time of one call in nanoseconds.
fn time_ns(ms: u64, min: u64, mut f: impl FnMut()) -> f64 {
    f();
    let start = Instant::now();
    let mut n = 0u64;
    while n < min || start.elapsed() < Duration::from_millis(ms) {
        f();
        n += 1;
    }
    start.elapsed().as_nanos() as f64 / n as f64
}

/// MB/s of `f` processing `bytes` bytes per call, measured in batches of 64 calls.
fn rate(bytes: usize, mut f: impl FnMut()) -> f64 {
    let ns = time_ns(300, 0, || {
        for _ in 0..64 {
            f();
        }
    }) / 64.0;
    bytes as f64 / ns * 1e3
}

fn argon2() {
    let password = b"correct horse battery staple";
    let salt = [0x5au8; 16];
    // (time, memory KiB, lanes): fit's setting, one lane, and small memories where the
    // per-slice thread start shows.
    let cases: [(u32, u32, u8); 6] = [
        (3, 64 * 1024, 4),
        (3, 64 * 1024, 1),
        (1, 64 * 1024, 4),
        (1, 64 * 1024, 1),
        (1, 1024, 4),
        (1, 64, 4),
    ];
    for (t, m, p) in cases {
        let ms = if m >= 64 * 1024 { 3000 } else { 500 };
        let ours = time_ns(ms, 5, || {
            let mut k = [0u8; 32];
            akio_crypto::kdf::argon2id(password, &salt, t, m, p, &mut k).unwrap();
            black_box(k);
        });
        let params = argon2::Params::new(m, t, u32::from(p), Some(32)).unwrap();
        let rc = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let theirs = time_ns(ms, 5, || {
            let mut k = [0u8; 32];
            rc.hash_password_into(password, &salt, &mut k).unwrap();
            black_box(k);
        });
        println!(
            "argon2id t={t} m={m:>6} KiB p={p}   akio {:>10.3} ms   argon2 {:>10.3} ms   ratio {:>5.2}",
            ours / 1e6,
            theirs / 1e6,
            theirs / ours
        );
    }
}

/// What a 64 MiB Argon2 call pays before its first pass: the allocation zero-filled (as
/// `argon2id` makes it), or zeroed by the kernel and touched once per page.
fn alloc() {
    let n = 64 * 1024;
    let filled = time_ns(2000, 5, || {
        let mut v: Vec<[u64; 128]> = Vec::new();
        v.try_reserve_exact(n).unwrap();
        v.resize(n, [0; 128]);
        black_box(&v);
    });
    let touched = time_ns(2000, 5, || {
        let mut v = vec![[0u64; 128]; n];
        for b in v.iter_mut().step_by(4) {
            b[0] = 1;
        }
        black_box(&v);
    });
    println!(
        "alloc 64 MiB   zero-filled {:>8.3} ms   kernel-zeroed and touched {:>8.3} ms",
        filled / 1e6,
        touched / 1e6
    );
}

fn blake2b() {
    use blake2::Digest;
    for n in [64usize, 256, 1024, 4096, 16 * 1024] {
        let data = vec![0xa5u8; n];
        let ours = rate(n, || {
            let mut h = akio_crypto::hash::Blake2b512::new();
            h.update(black_box(&data));
            black_box(h.finalize());
        });
        let theirs = rate(n, || {
            black_box(blake2::Blake2b512::digest(black_box(&data)));
        });
        println!(
            "blake2b-512 {n:>6} B   akio {ours:>9.1} MB/s   blake2 {theirs:>9.1} MB/s   ratio {:>5.2}",
            ours / theirs
        );
    }
}

fn xchacha() {
    use chacha20poly1305::aead::{AeadInPlace, KeyInit};
    let key = [7u8; 32];
    let x = akio_crypto::chacha::XChaCha20Poly1305::new(&key);
    let c = akio_crypto::chacha::ChaCha20Poly1305::new(&key);
    let rx = chacha20poly1305::XChaCha20Poly1305::new((&key).into());
    let xn = [9u8; 24];
    let cn = [9u8; 12];
    for n in [64usize, 1024, 16 * 1024] {
        let mut buf = vec![0x3cu8; n];
        let seal_x = rate(n, || {
            black_box(x.encrypt_in_place_detached(&xn, &[], black_box(&mut buf)));
        });
        let seal_c = rate(n, || {
            black_box(c.encrypt_in_place_detached(&cn, &[], black_box(&mut buf)));
        });
        let seal_r = rate(n, || {
            black_box(
                rx.encrypt_in_place_detached((&xn).into(), &[], black_box(&mut buf))
                    .unwrap(),
            );
        });
        // Open a sealed message, sealing it again so each call decrypts real ciphertext.
        let mut msg = vec![0x3cu8; n];
        let tag = x.encrypt_in_place_detached(&xn, &[], &mut msg);
        let open_x = rate(n, || {
            x.decrypt_in_place_detached(&xn, &[], black_box(&mut msg), &tag)
                .unwrap();
            x.encrypt_in_place_detached(&xn, &[], &mut msg);
        });
        let ctag = c.encrypt_in_place_detached(&cn, &[], &mut msg);
        let open_c = rate(n, || {
            c.decrypt_in_place_detached(&cn, &[], black_box(&mut msg), &ctag)
                .unwrap();
            c.encrypt_in_place_detached(&cn, &[], &mut msg);
        });
        println!(
            "xchacha seal {n:>6} B   akio-x {seal_x:>9.1} MB/s   akio-chacha {seal_c:>9.1}   rc-x {seal_r:>9.1}   x/chacha {:>5.2}   x/rc {:>5.2}",
            seal_x / seal_c,
            seal_x / seal_r
        );
        println!(
            "xchacha open+seal {n:>6} B   akio-x {open_x:>9.1} MB/s   akio-chacha {open_c:>9.1}   x/chacha {:>5.2}",
            open_x / open_c
        );
    }
}

fn main() {
    println!(
        "akio-crypto hardware paths: [{}]",
        akio_crypto::hardware_features()
    );
    let which = std::env::args().nth(1).unwrap_or_default();
    if which.is_empty() || which == "argon2" {
        argon2();
    }
    if which.is_empty() || which == "alloc" {
        alloc();
    }
    if which.is_empty() || which == "blake2b" {
        blake2b();
    }
    if which.is_empty() || which == "xchacha" {
        xchacha();
    }
}
