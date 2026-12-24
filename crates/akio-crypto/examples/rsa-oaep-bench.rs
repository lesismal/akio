//! RSA encryption with OAEP (ADR-203, akit A329) benchmark, in memory, for a same-run
//! comparison against OpenSSL and Go (`bench/results/rsa-oaep-2026-12-17`) and against
//! akio-crypto's own RSA PKCS#1 v1.5 sign/verify baselines on the same keys:
//!
//! ```text
//! rsa-oaep-bench --check
//! rsa-oaep-bench <case> [ms=500]
//! rsa-oaep-bench [all] [ms=500]
//! ```
//!
//! Cases (32-byte payload, empty label `""`, matching MySQL `caching_sha2_password` /
//! `sha256_password` full authentication):
//! - `rsa2048_enc_sha1`, `rsa2048_enc_sha256`, `rsa2048_dec_sha1`, `rsa2048_dec_sha256`
//! - `rsa4096_enc_sha1`, `rsa4096_enc_sha256`, `rsa4096_dec_sha1`, `rsa4096_dec_sha256`
//! - `rsa2048_pem_enc_sha1` (`PublicKey::from_pem` on SPKI `PUBLIC KEY` PEM + `encrypt_oaep`)
//! - `rsa2048_verify_sha256`, `rsa2048_sign_sha256`, `rsa4096_verify_sha256`, `rsa4096_sign_sha256`
//!   (akio internal baselines on the same keys)
#![allow(missing_docs)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use akio_crypto::hash::Sha256;
use akio_crypto::pkey;
use akio_crypto::rsa::{self, HashAlg};

const DEFAULT_KEY2048_PEM: &[u8] = include_bytes!("../tests/data/rsa2048_test_key.pem");
const DEFAULT_KEY4096_PEM: &[u8] = include_bytes!("../tests/data/rsa4096_test_key.pem");

/// Known Go 1.27 `rsa.EncryptOAEP` ciphertexts from `tests/data/go_rsa_oaep.txt` (lines 4 and 8):
/// `rsa2048_test_key.pem`, empty label, message `b"password\0"`, SHA-1 and SHA-256.
const GO_VEC_2048_SHA1_HEX: &str = "\
5db12eca3c5cb3d2ecd7a0776c64f30a6346f8f326c932ae4e716e4248535663\
59a3b07757b5c9600027a7f03179a7875409cd7b486031bf53657c2f2d0079e2\
da4571e2e1874fb84b2abcedca5a144545a72eb1b2688e2f9fff3231cabf50bc\
6057d97f721bb28b60fe5c7980965daaef5ba455bd0d5d900376f959b1a58914\
9852dbc972c153a94dce6a04e39ca3e674943210deebd984da278eb89ef324fc\
4498435249c0d27a43411727c1c719ed02e69011cd710f87b0aef1e441eb8225\
c40276739c39217b2c3e734a3b604b851fbfe531466c792afed1fe044af4baee\
5cd8e825e1819308afb2d31b41e75f98a198c19d881f388296b3aa5a830f6fe7";

const GO_VEC_2048_SHA256_HEX: &str = "\
7981e4602fb3b506cbb16325f11fe2abb4877359bce5fa4872bdc3f39139db05\
c1163e9168fd35c87e4a35742a08458383cd83094688934edf148c5aa5e9cc01\
6c41bfb1c57418527fd542a02996d20095379bea85ca6dda0fc5e34ab7f96ca6\
7d9e4976bedfa4ab8fe96b94749592237286e6779a927d40dadb51c50e50af21\
cd900447ed53dd98047e5d18816b7a6780431571b1a9e26e62371230131a7af2\
7750e964dd975d6f57d44a776821bd3eb8ff547a65b319a8a17c093f8a5566fe\
90b289efc005f11dac586dbc98293d2e72bbb517f71805510b55666b9fe02570\
20b1830f9118019d4750c336813031d6505326398afd37592afd3e8b8a5c1de9";

const ALL_CASES: &[&str] = &[
    "rsa2048_enc_sha1",
    "rsa2048_enc_sha256",
    "rsa2048_dec_sha1",
    "rsa2048_dec_sha256",
    "rsa4096_enc_sha1",
    "rsa4096_enc_sha256",
    "rsa4096_dec_sha1",
    "rsa4096_dec_sha256",
    "rsa2048_pem_enc_sha1",
    "rsa2048_verify_sha256",
    "rsa2048_sign_sha256",
    "rsa4096_verify_sha256",
    "rsa4096_sign_sha256",
];

fn load_key(env_name: &str, default_pem: &[u8]) -> rsa::PrivateKey {
    let bytes = match std::env::var(env_name) {
        Ok(path) if !path.is_empty() => {
            std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
        }
        _ => default_pem.to_vec(),
    };
    let ders = akio_crypto::pem::decode_label(&bytes, "PRIVATE KEY").expect("decode PRIVATE KEY");
    match pkey::PrivateKey::from_pkcs8_der(&ders[0]).expect("parse PKCS#8 private key") {
        pkey::PrivateKey::Rsa(k) => *k,
        _ => panic!("expected RSA private key"),
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn spki_pem(privk: &rsa::PrivateKey) -> String {
    let spki = pkey::PublicKey::Rsa(privk.public_key().clone()).to_spki_der();
    akio_crypto::pem::encode("PUBLIC KEY", &spki)
}

fn run_check(k2048: &rsa::PrivateKey, k4096: &rsa::PrivateKey, pub2048_pem: &str, msg: &[u8]) {
    let p1 = k2048
        .decrypt_oaep(HashAlg::Sha1, &unhex(GO_VEC_2048_SHA1_HEX), b"")
        .expect("decrypt Go 2048 SHA-1 vector");
    assert_eq!(p1, b"password\0", "Go 2048 SHA-1 vector mismatch");

    let p256 = k2048
        .decrypt_oaep(HashAlg::Sha256, &unhex(GO_VEC_2048_SHA256_HEX), b"")
        .expect("decrypt Go 2048 SHA-256 vector");
    assert_eq!(p256, b"password\0", "Go 2048 SHA-256 vector mismatch");

    for (bits, k) in [(2048usize, k2048), (4096usize, k4096)] {
        assert_eq!(k.public_key().bits(), bits);
        for hash in [HashAlg::Sha1, HashAlg::Sha256] {
            let ct = k
                .public_key()
                .encrypt_oaep(hash, msg, b"")
                .expect("encrypt_oaep");
            let pt = k.decrypt_oaep(hash, &ct, b"").expect("decrypt_oaep");
            assert_eq!(pt, msg, "roundtrip mismatch for rsa{bits} {hash:?}");
        }
        let sig = k
            .sign_pkcs1v15(HashAlg::Sha256, msg)
            .expect("sign_pkcs1v15");
        k.public_key()
            .verify_pkcs1v15(HashAlg::Sha256, msg, &sig)
            .expect("verify_pkcs1v15");
    }

    let parsed = rsa::PublicKey::from_pem(pub2048_pem.as_bytes()).expect("from_pem");
    let ct = parsed
        .encrypt_oaep(HashAlg::Sha1, msg, b"")
        .expect("pem encrypt_oaep");
    let pt = k2048
        .decrypt_oaep(HashAlg::Sha1, &ct, b"")
        .expect("pem decrypt_oaep");
    assert_eq!(pt, msg, "pem roundtrip mismatch");

    let digest = Sha256::digest(pub2048_pem.as_bytes());
    println!(
        "akio check=OK spki_pem_sha256={} rsa2048_bits={} rsa4096_bits={}",
        hex(&digest),
        k2048.public_key().bits(),
        k4096.public_key().bits()
    );
}

fn bench(case: &str, ms: u64, mut f: impl FnMut()) {
    for _ in 0..5 {
        f();
    }
    let target = Duration::from_millis(ms);
    let start = Instant::now();
    let mut ops = 0u64;
    while start.elapsed() < target || ops < 10 {
        f();
        ops += 1;
    }
    let elapsed = start.elapsed().as_secs_f64();
    let ops_per_s = ops as f64 / elapsed;
    let us_per_op = elapsed * 1e6 / ops as f64;
    println!(
        "rsa-oaep-bench tool=akio case={case} ops={ops} elapsed_s={elapsed:.6} ops_per_s={ops_per_s:.1} us_per_op={us_per_op:.3}"
    );
}

fn run_case(
    case: &str,
    ms: u64,
    k2048: &rsa::PrivateKey,
    k4096: &rsa::PrivateKey,
    pub2048_pem: &[u8],
    msg: &[u8],
) {
    match case {
        "rsa2048_enc_sha1" => {
            let pk = k2048.public_key();
            bench(case, ms, || {
                black_box(
                    pk.encrypt_oaep(HashAlg::Sha1, black_box(msg), b"")
                        .expect("enc"),
                );
            });
        }
        "rsa2048_enc_sha256" => {
            let pk = k2048.public_key();
            bench(case, ms, || {
                black_box(
                    pk.encrypt_oaep(HashAlg::Sha256, black_box(msg), b"")
                        .expect("enc"),
                );
            });
        }
        "rsa2048_dec_sha1" => {
            let ct = k2048
                .public_key()
                .encrypt_oaep(HashAlg::Sha1, msg, b"")
                .expect("enc");
            assert_eq!(
                k2048.decrypt_oaep(HashAlg::Sha1, &ct, b"").expect("dec"),
                msg
            );
            bench(case, ms, || {
                black_box(
                    k2048
                        .decrypt_oaep(HashAlg::Sha1, black_box(&ct), b"")
                        .expect("dec"),
                );
            });
        }
        "rsa2048_dec_sha256" => {
            let ct = k2048
                .public_key()
                .encrypt_oaep(HashAlg::Sha256, msg, b"")
                .expect("enc");
            assert_eq!(
                k2048.decrypt_oaep(HashAlg::Sha256, &ct, b"").expect("dec"),
                msg
            );
            bench(case, ms, || {
                black_box(
                    k2048
                        .decrypt_oaep(HashAlg::Sha256, black_box(&ct), b"")
                        .expect("dec"),
                );
            });
        }
        "rsa4096_enc_sha1" => {
            let pk = k4096.public_key();
            bench(case, ms, || {
                black_box(
                    pk.encrypt_oaep(HashAlg::Sha1, black_box(msg), b"")
                        .expect("enc"),
                );
            });
        }
        "rsa4096_enc_sha256" => {
            let pk = k4096.public_key();
            bench(case, ms, || {
                black_box(
                    pk.encrypt_oaep(HashAlg::Sha256, black_box(msg), b"")
                        .expect("enc"),
                );
            });
        }
        "rsa4096_dec_sha1" => {
            let ct = k4096
                .public_key()
                .encrypt_oaep(HashAlg::Sha1, msg, b"")
                .expect("enc");
            assert_eq!(
                k4096.decrypt_oaep(HashAlg::Sha1, &ct, b"").expect("dec"),
                msg
            );
            bench(case, ms, || {
                black_box(
                    k4096
                        .decrypt_oaep(HashAlg::Sha1, black_box(&ct), b"")
                        .expect("dec"),
                );
            });
        }
        "rsa4096_dec_sha256" => {
            let ct = k4096
                .public_key()
                .encrypt_oaep(HashAlg::Sha256, msg, b"")
                .expect("enc");
            assert_eq!(
                k4096.decrypt_oaep(HashAlg::Sha256, &ct, b"").expect("dec"),
                msg
            );
            bench(case, ms, || {
                black_box(
                    k4096
                        .decrypt_oaep(HashAlg::Sha256, black_box(&ct), b"")
                        .expect("dec"),
                );
            });
        }
        "rsa2048_pem_enc_sha1" => {
            bench(case, ms, || {
                let pk = rsa::PublicKey::from_pem(black_box(pub2048_pem)).expect("from_pem");
                black_box(
                    pk.encrypt_oaep(HashAlg::Sha1, black_box(msg), b"")
                        .expect("enc"),
                );
            });
        }
        "rsa2048_verify_sha256" => {
            let pk = k2048.public_key();
            let sig = k2048.sign_pkcs1v15(HashAlg::Sha256, msg).expect("sign");
            bench(case, ms, || {
                pk.verify_pkcs1v15(HashAlg::Sha256, black_box(msg), black_box(&sig))
                    .expect("verify");
            });
        }
        "rsa2048_sign_sha256" => {
            bench(case, ms, || {
                black_box(
                    k2048
                        .sign_pkcs1v15(HashAlg::Sha256, black_box(msg))
                        .expect("sign"),
                );
            });
        }
        "rsa4096_verify_sha256" => {
            let pk = k4096.public_key();
            let sig = k4096.sign_pkcs1v15(HashAlg::Sha256, msg).expect("sign");
            bench(case, ms, || {
                pk.verify_pkcs1v15(HashAlg::Sha256, black_box(msg), black_box(&sig))
                    .expect("verify");
            });
        }
        "rsa4096_sign_sha256" => {
            bench(case, ms, || {
                black_box(
                    k4096
                        .sign_pkcs1v15(HashAlg::Sha256, black_box(msg))
                        .expect("sign"),
                );
            });
        }
        other => {
            eprintln!("rsa-oaep-bench: unknown case '{other}'");
            std::process::exit(2);
        }
    }
}

fn main() {
    let k2048 = load_key("KEY2048", DEFAULT_KEY2048_PEM);
    let k4096 = load_key("KEY4096", DEFAULT_KEY4096_PEM);
    let pub2048_pem = spki_pem(&k2048);
    let msg = [0x5au8; 32];

    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map_or("all", String::as_str);
    if mode == "--check" {
        run_check(&k2048, &k4096, &pub2048_pem, &msg);
        return;
    }
    let ms = args
        .get(2)
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(500);
    if mode == "all" {
        for &case in ALL_CASES {
            run_case(case, ms, &k2048, &k4096, pub2048_pem.as_bytes(), &msg);
        }
    } else {
        run_case(mode, ms, &k2048, &k4096, pub2048_pem.as_bytes(), &msg);
    }
}
