# RSA encryption with OAEP against OpenSSL and Go (M15-T46)

Measured 2026-12-17 on the benchmark host (`gpu51`, `192.168.1.3`, AMD Ryzen 7 7800X3D, 8 cores /
16 threads, Linux 7.0.0-44-generic, x86-64 with AVX-512 IFMA and SHA-NI) in one `quiet.sh` window
(host clock 15:17:02–15:20:12, UTC 07:17:02–07:20:12), akio `81cb26231` (`team/TM1/M15-T46`,
based on `main` `efbb5f58c`). The DEV-PLAN section 4 row (ADR-203, akit A329) had no benchmark;
its left note said: *"None needed: one public-key operation (an exponentiation by `e`, as a
verification) per MySQL full authentication."*

**Answer. None needed, and the numbers confirm it: `akio-crypto` beats both OpenSSL 3.0.13 and
Go 1.27.4 on every measured row — 2.23–2.74× OpenSSL and 3.63–9.38× Go on prepared OAEP
encryption, 1.06–1.08× OpenSSL and 3.80–3.86× Go on prepared OAEP decryption, and 23.86× OpenSSL
/ 2.90× Go on the end-to-end MySQL `caching_sha2_password` full-authentication step (parse a
2048-bit SPKI `PUBLIC KEY` PEM + OAEP-SHA1 encrypt: 116,783 op/s, 8.6 µs/op). Against
`akio-crypto`'s own PKCS#1 v1.5 baselines on the same keys, prepared OAEP encryption runs at
0.79–0.90× verification (6.1–6.3 µs vs 5.0 µs at 2048 bits; 17.1–17.6 µs vs 15.4 µs at 4096 bits)
and OAEP decryption runs at 0.99–1.00× signing (182.8–183.0 µs vs 181.7 µs at 2048 bits;
1,111.1–1,112.1 µs vs 1,107.9 µs at 4096 bits). No production code change.**

## What is compared

ADR-203 (`476a6c286`) added `PublicKey::encrypt_oaep`, `PrivateKey::decrypt_oaep`,
`PublicKey::max_oaep_len`, `PublicKey::from_spki_der`, and `PublicKey::from_pem` without
modifying existing RSA sign/verify code paths, and `crates/akio-crypto/src/rsa.rs` has no
subsequent diff on `main`. This benchmark therefore measures the OAEP paths directly against the
two independent references named in ADR-203 and against `akio-crypto`'s own PKCS#1 v1.5
verify/sign baselines on the same keys:

- **akio**: `crates/akio-crypto/examples/rsa-oaep-bench.rs`, built in release with Rust 1.100.0.
  Single OS thread.
- **openssl**: `tools/openssl-oaep-bench.c` compiled with `gcc 13.3.0 -O2` against the host's
  **OpenSSL 3.0.13** (`30 Jan 2024`, `/usr/lib/x86_64-linux-gnu/libcrypto.so.3`; `libssl-dev`
  headers `apt-get download`ed and unpacked under `/root/m15t46/dev`, nothing installed
  system-wide). Uses `EVP_PKEY_encrypt` / `EVP_PKEY_decrypt` with `RSA_PKCS1_OAEP_PADDING`,
  `EVP_PKEY_CTX_set_rsa_oaep_md`, and `EVP_PKEY_CTX_set_rsa_mgf1_md` (reusing the initialized
  `EVP_PKEY_CTX` on the prepared rows; `BIO_new_mem_buf` + `PEM_read_bio_PUBKEY` + fresh context
  per iteration on `rsa2048_pem_enc_sha1`). Single OS thread.
- **go**: `tools/go-oaep-bench/main.go` built with **Go 1.27.4** (`crypto/rsa`: `rsa.EncryptOAEP`,
  `rsa.DecryptOAEP`, `pem.Decode` + `x509.ParsePKIXPublicKey`, the library `fit`'s MySQL client
  uses), with `runtime.GOMAXPROCS(1)` (Go's runtime still keeps background threads; `akio` and
  `openssl` are strictly single-threaded).

### Inputs, self-check, and method

- **Keys and payload**: the repo's PKCS#8 test keys (`crates/akio-crypto/tests/data/rsa2048_test_key.pem`
  and `rsa4096_test_key.pem`, `e = 65537`), a 32-byte payload (`[0x5a; 32]`), empty label `""`
  (matching MySQL `caching_sha2_password` / `sha256_password`).
- **Build-phase `--check`** ([raw/check.txt](raw/check.txt)): all three tools decrypted the known
  Go 1.27 `rsa.EncryptOAEP` ciphertexts from `crates/akio-crypto/tests/data/go_rsa_oaep.txt`
  (lines 4 and 8: 2048-bit SHA-1 and SHA-256, `b"password\0"`), passed round-trip encrypt/decrypt
  checks on all 2048/4096 × SHA-1/SHA-256 cases and SPKI PEM parse+encrypt, and produced the exact
  same 2048-bit SPKI `PUBLIC KEY` PEM (`spki_pem_sha256=12967cc005acdffc93efbb1448f9e42a737623463998fcf870fc30b3a45a7593`).
- **Like-for-like caveats**: each library is called through its standard public API.
  - `encrypt_oaep` draws its random seed from `getrandom(2)` in `akio-crypto`, from OpenSSL's
    userspace DRBG in OpenSSL, and from `crypto/rand.Reader` in Go.
  - Prepared rows reuse the parsed key (`akio`), the initialized `EVP_PKEY_CTX` (`openssl`), and a
    reused `hash.Hash` (`go`; `rsa.EncryptOAEP`/`DecryptOAEP` resets it per call). On
    `rsa2048_pem_enc_sha1`, all three parse the SPKI PEM and construct fresh key/context state on
    every call.
- **Schedule**: 5 rounds × 31 rows (9 shared OAEP cases × 3 tools + 4 `akio` PKCS#1 v1.5
  baselines) = **155 rows**, each row its own short process (`taskset -c 2-9`, 500 ms timed after
  a 5-op warm-up), tool order alternating per round (odd rounds `akio, openssl, go`; even rounds
  `go, openssl, akio`).

## Results (valid rows; medians, min–max ranges, same-round ratios)

All ratios below are **same-round** medians (`akio / reference` over rounds where both sides are
valid), with `(min–max, n)`. Ratio-of-medians matches to within 0.01× on every prepared row
(23.82× vs 23.86× on `rsa2048_pem_enc_sha1`).

### Shared OAEP cases (ops/s and median µs/op)

| Case | akio ops/s (min–max, n) / µs | OpenSSL 3.0.13 ops/s (min–max, n) / µs | Go 1.27.4 ops/s (min–max, n) / µs | akio / OpenSSL (same-round) | akio / Go (same-round) |
|---|---:|---:|---:|---:|---:|
| `rsa2048_enc_sha1` | 158,681.7 (158,043.8–158,784.8, n=3) / 6.3 µs | 71,262.7 (71,136.7–71,369.2, n=5) / 14.0 µs | 43,580.4 (43,529.5–44,301.1, n=5) / 22.9 µs | **2.23×** (2.22–2.23×, n=3) | **3.63×** (3.59–3.64×, n=3) |
| `rsa2048_enc_sha256` | 165,244.2 (164,818.6–165,346.9, n=5) / 6.1 µs | 72,942.9 (72,769.6–73,116.4, n=5) / 13.7 µs | 44,275.8 (44,262.6–44,438.1, n=4) / 22.6 µs | **2.26×** (2.25–2.27×, n=5) | **3.72×** (3.72–3.74×, n=4) |
| `rsa2048_dec_sha1` | 5,464.7 (5,434.1–5,471.7, n=5) / 183.0 µs | 5,058.7 (5,052.5–5,062.0, n=3) / 197.7 µs | 1,413.0 (1,409.0–1,418.8, n=4) / 707.7 µs | **1.08×** (1.08–1.08×, n=3) | **3.86×** (3.85–3.88×, n=4) |
| `rsa2048_dec_sha256` | 5,469.9 (5,468.5–5,476.4, n=3) / 182.8 µs | 5,066.7 (5,059.9–5,081.3, n=5) / 197.4 µs | 1,421.8 (1,413.1–1,423.5, n=5) / 703.3 µs | **1.08×** (1.08–1.08×, n=3) | **3.86×** (3.85–3.88×, n=3) |
| `rsa4096_enc_sha1` | 56,760.9 (56,691.8–56,851.3, n=4) / 17.6 µs | 21,052.4 (21,024.5–21,070.8, n=5) / 47.5 µs | 6,204.7 (6,196.5–6,216.5, n=5) / 161.2 µs | **2.70×** (2.69–2.70×, n=4) | **9.14×** (9.13–9.17×, n=4) |
| `rsa4096_enc_sha256` | 58,460.7 (58,276.6–58,488.1, n=5) / 17.1 µs | 21,340.7 (21,281.9–21,350.6, n=5) / 46.9 µs | 6,229.2 (6,221.6–6,240.1, n=4) / 160.5 µs | **2.74×** (2.73–2.75×, n=5) | **9.38×** (9.35–9.39×, n=4) |
| `rsa4096_dec_sha1` | 899.2 (898.2–899.8, n=4) / 1,112.1 µs | 846.7 (844.9–847.7, n=4) / 1,181.2 µs | 236.8 (234.6–236.9, n=5) / 4,222.8 µs | **1.06×** (1.06–1.06×, n=3) | **3.80×** (3.79–3.82×, n=4) |
| `rsa4096_dec_sha256` | 900.0 (897.1–900.5, n=5) / 1,111.1 µs | 847.0 (846.6–848.9, n=3) / 1,180.6 µs | 236.6 (236.2–236.8, n=3) / 4,226.7 µs | **1.06×** (1.06–1.06×, n=3) | **3.80×** (3.80–3.81×, n=3) |
| `rsa2048_pem_enc_sha1` | 116,783.1 (116,502.9–117,015.5, n=4) / 8.6 µs | 4,902.0 (4,797.6–4,967.3, n=5) / 204.0 µs | 40,326.9 (40,295.1–40,366.9, n=5) / 24.8 µs | **23.86×** (23.61–24.36×, n=4) | **2.90×** (2.89–2.90×, n=4) |

### `akio` internal baselines (PKCS#1 v1.5 verify/sign on the same keys)

| Case | akio ops/s (min–max, n) | median µs/op |
|---|---:|---:|
| `rsa2048_verify_sha256` | 201,216.4 (200,295.7–201,479.3, n=5) | 5.0 |
| `rsa2048_sign_sha256` | 5,504.9 (5,491.6–5,514.5, n=4) | 181.7 |
| `rsa4096_verify_sha256` | 65,126.1 (64,970.8–65,291.2, n=4) | 15.4 |
| `rsa4096_sign_sha256` | 902.6 (901.8–904.3, n=5) | 1,107.9 |

| Same-round `akio` OAEP / PKCS#1 v1.5 ratio | median (min–max, n) |
|---|---:|
| `rsa2048_enc_sha1 / verify_sha256` | **0.79×** (0.79–0.79×, n=3) |
| `rsa2048_enc_sha256 / verify_sha256` | **0.82×** (0.82–0.83×, n=5) |
| `rsa2048_dec_sha1 / sign_sha256` | **0.99×** (0.99–0.99×, n=4) |
| `rsa2048_dec_sha256 / sign_sha256` | **0.99×** (0.99–1.00×, n=2) |
| `rsa4096_enc_sha1 / verify_sha256` | **0.87×** (0.87–0.87×, n=4) |
| `rsa4096_enc_sha256 / verify_sha256` | **0.90×** (0.90–0.90×, n=4) |
| `rsa4096_dec_sha1 / sign_sha256` | **1.00×** (1.00–1.00×, n=4) |
| `rsa4096_dec_sha256 / sign_sha256` | **1.00×** (0.99–1.00×, n=5) |
| `rsa2048_pem_enc_sha1 / enc_sha1` | **0.74×** (0.74–0.74×, n=2) |

## Reading

- **Prepared OAEP encryption**: `akio-crypto` runs at **158.7k–165.2k op/s** (6.1–6.3 µs) at
  2048 bits and **56.8k–58.5k op/s** (17.1–17.6 µs) at 4096 bits — **2.23–2.74×** OpenSSL 3.0.13
  and **3.63–9.38×** Go 1.27.4. `akio`'s AVX-512 IFMA public exponentiation (`pow_public`) carries
  the whole margin. SHA-256 is slightly faster than SHA-1 across all three implementations because
  MGF1 needs fewer hash iterations for a 32-byte digest than a 20-byte digest (8 vs 12 blocks for
  2048-bit DB; 15 vs 25 for 4096-bit DB), and both use SHA-NI.
- **Checking the DEV-PLAN claim ("an exponentiation by `e`, as a verification")**: at 2048 bits,
  `encrypt_oaep` is **0.79×** (SHA-1, 6.3 µs) and **0.82×** (SHA-256, 6.1 µs) of `verify_pkcs1v15`
  (5.0 µs): the extra ~1.1–1.3 µs is MGF1 hashing, `getrandom(2)` for the seed, and OAEP buffer
  setup. At 4096 bits, the exponentiation dominates further (**0.87–0.90×**, 17.1–17.6 µs vs
  15.4 µs).
- **Prepared OAEP decryption**: `akio-crypto` runs at **5,465–5,470 op/s** (182.8–183.0 µs) at
  2048 bits and **899–900 op/s** (1,111–1,112 µs) at 4096 bits — **1.06–1.08×** OpenSSL 3.0.13
  and **3.80–3.86×** Go 1.27.4, and **0.99–1.00×** `akio`'s own `sign_pkcs1v15` (the constant-time
  OAEP unpadding and MGF1 add ~1.3–4 µs, under 0.8% of the CRT private operation).
- **MySQL `caching_sha2_password` full authentication (`rsa2048_pem_enc_sha1`)**: parsing a
  2048-bit SPKI `PUBLIC KEY` PEM plus OAEP-SHA1 encrypting a 32-byte payload takes **8.6 µs**
  (**116,783 op/s**) in `akio-crypto` — **2.90×** Go 1.27.4 (24.8 µs, 40,327 op/s) and **23.86×**
  OpenSSL 3.0.13 (204.0 µs, 4,902 op/s, where OpenSSL 3's `PEM_read_bio_PUBKEY` runs provider
  decoder lookup and key validation per call). Parsing the SPKI PEM adds ~2.3 µs over prepared
  encryption (`0.74×` the prepared rate).
- **No optimization needed**: `akio-crypto` leads both references on every row and one MySQL full
  authentication costs 8.6 µs on-CPU. No production code change was made.

## Window hygiene

- One `quiet.sh` window (15:17:02–15:20:12 host time): 155/155 rows completed on attempt 1, zero
  failed or zero-rate rows, zero retries.
- `quiet.state` present before and after every row, `fit-llm.service` inactive before and after
  every row (**0 `lost`** rows).
- **19 of 155 rows marked `contended=yes`** (`other_ms_s > 50`: 18 rows at 56.8–79.1 ms/s from
  brief background ticks plus 1 row at 1,363.6 ms/s in round 1 `go rsa4096_enc_sha256`; one
  contended row in round 5 had `engine_ms_s = 19.7`). All 19 are kept in [raw/rows.tsv](raw/rows.tsv)
  and **excluded** from every median and ratio above.
- Over the **136 valid rows** (`n = 3–5` per cell for all 31 cells): `load` 0.42–1.12, `other_ms_s`
  0.0–39.7 ms/s, `engine_ms_s` 0.0 ms/s on every valid row.
- Host cleanup: `/root/m15t46` removed at close ([raw/host-after-clean.txt](raw/host-after-clean.txt));
  `df -h /` 49G available before ([raw/host-before.txt](raw/host-before.txt)) and 49G available
  after; `/dev/shm` empty before and after; `quiet.state` absent and `fit-llm.service` restored;
  no system packages installed.

## Not measured

- Other RSA key sizes (3072-bit, 8192-bit) and non-65537 public exponents (`e = 3`, etc.).
- Other OAEP hashes (`HashAlg::Sha224`, `Sha384`, `Sha512`), non-empty labels, and maximum-length
  or empty payloads (only 32-byte payload and empty label measured).
- `PublicKey::from_spki_der` alone, PKCS#1 `RSA PUBLIC KEY` PEM, and invalid/rejected ciphertext
  or key-parsing error paths (constant-time rejection timing is checked separately by
  `tools/ct-dudect`'s `rsa2048-oaep-decrypt-check`).
- First-call `PrivateKey` blinding initialization (the blinding pair is initialized during the
  5-op warm-up; steady-state decrypt squares it per call).
- Non-AVX-512-IFMA x86-64 CPUs, aarch64, multi-threaded contention on a shared `PrivateKey`'s
  blinding mutex, per-op CPU time separate from wall time, and full MySQL protocol I/O.

## Provenance and reproducing

- Tree: `81cb26231` (`team/TM1/M15-T46`, based on `main` `efbb5f58c`); no library code modified.
- Tools: `crates/akio-crypto/examples/rsa-oaep-bench.rs`, `tools/openssl-oaep-bench.c`,
  `tools/go-oaep-bench/`, `tools/on-host-build.sh`, `tools/row.sh`, `tools/driver.sh`,
  `tools/window.sh`, `tools/go.sh`, `tools/medians.py`.
- Raw data: [raw/rows.tsv](raw/rows.tsv), [raw/summary.md](raw/summary.md),
  [raw/check.txt](raw/check.txt), [raw/env.txt](raw/env.txt),
  [raw/host-before.txt](raw/host-before.txt), [raw/host-after-clean.txt](raw/host-after-clean.txt),
  [raw/row.log](raw/row.log), [raw/driver.log](raw/driver.log), [raw/run.log](raw/run.log),
  [raw/go.log](raw/go.log).
- Reproducing commands are in [README.md](README.md).
