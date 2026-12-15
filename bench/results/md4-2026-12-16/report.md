# MD4 (NTLM's NT hash) against OpenSSL (M15-T30)

Measured 2026-12-16 on the benchmark host (gpu51) in one quiet window (host clock
05:39:25-05:39:44; UTC 21:39:25-21:39:44): AMD Ryzen 7 7800X3D (8 cores / 16 threads), Linux
7.0.0-44-generic, 16 CPUs. akio tree at `f9cc9632` (team/TM1/M15-T30; base `5875b375`),
`crates/akio-crypto/examples/md4-bench.rs`. Reference: **OpenSSL 3.0.13** (30 Jan 2024),
`libcrypto.so.3`, **MD4 through its legacy provider** (the default provider has no MD4):
`bench/results/md4-2026-12-16/tools/openssl-md4-bench.c` (one-shot `EVP_Digest` with
`EVP_md4()` after `OSSL_PROVIDER_load(NULL, "legacy")` and `"default"`). Headers from the
host's `libssl-dev` `3.0.13-0ubuntu3.18` `.deb`, `apt-get download`ed and unpacked under
`/root/m30/dev` (nothing installed):

```
gcc -O2 -o /root/m30/bin/openssl-md4-bench \
  bench/results/md4-2026-12-16/tools/openssl-md4-bench.c \
  -I/root/m30/dev/usr/include -I/root/m30/dev/usr/include/x86_64-linux-gnu \
  /usr/lib/x86_64-linux-gnu/libcrypto.so.3
```

(A first build attempt failed on `openssl/opensslconf.h` — it is in the multiarch include
directory — before any window; the include was added and the clean window is the one
reported.)

## Check and method

- Both sides print the RFC 1320 digest: `raw/akio-check.txt` and `raw/openssl-check.txt` have
  `MD4("abc") = a448017aaf21d8525fc10ae87aa6729d`; the reference also prints
  `OpenSSL 3.0.13 30 Jan 2024`. The build-phase check runs the tools at 50 ms and is not part
  of the timed rows.
- One process per measurement, 300 ms per measurement, two per process (16 KiB then 32
  bytes); tool order alternating by round (odd rounds akio first, even rounds OpenSSL first),
  CPUs 2-9, 7 rounds, inside one `quiet.sh run`.
- **16 KiB**: MD4 of a 16 KiB buffer in MB/s — the size the cryptography table's MD5 row uses.
- **32 bytes**: one MD4 of 32 bytes — a 16-character password in UTF-16LE, one **NTLM NT
  hash** (MS-NLMP NTOWFv2) — in nanoseconds per digest. This is the use the row's
  "None needed: NTLM hashes one password a login" rests on.
- One-shot digest on both sides: `EVP_Digest` and `Md4::digest`.

## Results

Medians and the min-max of the 7 rounds; the ratio of the medians and, in parentheses, the
median (min-max) of the 7 per-round ratios.

| Operation | unit | akio median (min-max) | OpenSSL median (min-max) | medians akio/OpenSSL | per-round akio/OpenSSL |
|---|---:|---:|---:|---:|---:|
| MD4, 16 KiB | MB/s | 646.6 (642.5-647.7) | 1,753.1 (1,751.1-1,756.6) | **0.37** | 0.37 (0.37-0.37) |
| one NTLM NT hash, 32 bytes | ns/digest | 118.0 (117.4-118.8) | 210.4 (207.9-214.7) | **0.56** | 0.56 (0.55-0.57) |

## Reading the numbers

- **At 16 KiB** OpenSSL's C MD4 (legacy provider, hand-written macros) is 2.7x faster than
  akio's portable Rust MD4: 1,753.1 against 646.6 MB/s (akio 0.37x). This is the bulk-hash
  case; MD4 is kept for NTLM only (ADR-202), and no akio path hashes bulk data with it.
- **At the use the row is about** — one password hash per NTLM login — akio's one-shot digest
  is **118.0 ns** against OpenSSL's one-shot **210.4 ns** (akio 0.56x, i.e. faster). Both
  hash the same 32-byte input with the one-shot call; OpenSSL's `EVP_Digest` one-shot
  allocates a fresh `EVP_MD_CTX` and fetches the implementation per call, which dominates at
  32 bytes, while `Md4::digest` is stack-only. A reused `EVP_MD_CTX` was not measured (the
  one-shot call is what a login makes).
- **"None needed"**: NTLM hashes one password a login — 0.12 µs per NT hash here; the
  16 KiB gap is not on that path. That is the evidence the row's optimized cell rests on.

## Not measured

- a reused `EVP_MD_CTX` or streaming MD4 on OpenSSL (one-shot on both sides here);
- MD4 over inputs larger than 16 KiB, HMAC-MD4, NTLMv2's full computation (HMAC-MD5 keyed by
  the NT hash, and the UTF-16LE password conversion);
- CPU time per byte, other CPUs/architectures or OSes;
- RustCrypto's `md-4` crate (not a dev-dependency; OpenSSL is the reference here).

## Window hygiene

- `fit-llm` stopped for the window and inactive at every measurement; `qwen4` active and its
  `strata*` processes used 0.00% of a core at every measurement except the last (round 7,
  openssl: 1.66%, below the 2% threshold — the log records the ticks), so no CONTENDED marks
  (rule: `fit-llm` active OR (`qwen4` active AND strata > 2% of a core)).
- Load: 0.92-0.94 (1-minute), 1.06-1.07 (5-minute), 0.92-0.93 (15-minute) — the build just
  before the window and its decay; each measurement 602 ms, the tools alternating.
- `df -h /` 50G before the work (05:38:58) and 50G after removing `/root/m30` at close;
  `/dev/shm` empty before and after; the build tree and the unpacked headers lived only
  under `/root/m30`.

## Provenance and raw data

- Measured tree `f9cc9632` (team/TM1/M15-T30; base `5875b375`):
  `crates/akio-crypto/examples/md4-bench.rs` and `bench/results/md4-2026-12-16/` (this
  report, README, `tools/run.sh`, `on-host-build.sh`, `on-host.sh`, `medians.py`,
  `openssl-md4-bench.c`).
- `raw/`: `runs.tsv` (tool, op, round, value), `akio-<round>.log` and `openssl-<round>.log`,
  `run.log` (window, host, commit; per measurement the load, `fit-llm`/`qwen4` states, strata
  CPU percent, wall ms, CONTENDED marks), `before.txt` / `after.txt`, `env.txt`,
  `window.log`, `akio-check.txt`, `openssl-check.txt`, `summary.md`.
- One command from the working machine: `bench/results/md4-2026-12-16/tools/run.sh 7`. The
  numbers are summarized in the "MD4 against OpenSSL" section of
  [docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md).
