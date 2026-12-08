# fit's store crypto: Argon2id, BLAKE2b-512, XChaCha20-Poly1305 (M15-T06)

Benchmark host (Linux, 16 threads; AVX2, AVX-512 detected), `crates/akio-crypto/examples/store_bench.rs`
against `tools/gostore` (Go 1.27, golang.org/x/crypto v0.58.0, fit's version). Five alternating
rounds of base (`6080101e` plus the example) and new under `quiet.sh run`; medians
(`tools/medians.py raw/ab.log`, in `raw/medians.txt`). Argon2 runs on CPUs 2-5 (`GOMAXPROCS=4`
for Go; RustCrypto's `argon2` 0.5 is single-threaded without its `parallel` feature), the rest on
CPU 2. `raw/baseline.log` is the first (three-round) run of the base alone; `raw/build.log` the
crate's tests on this host, with and without `AKIO_CRYPTO_PORTABLE=1`.

## What changed

- Argon2's compression G is written on rows of four words (the four columns of `GB`, then the
  diagonals), so that the compiler vectorizes it, and on x86_64 with AVX2 runs that code compiled
  for AVX2 (`hash::hw::argon2_g`, a `#[target_feature]` copy; no intrinsics), as RustCrypto's
  `argon2` does.
- Lanes are filled on threads only when each lane has 1 MiB or more: below that, starting a
  thread for every slice cost more than the segment it filled (64 KiB: 0.230 → 0.045 ms).
- BLAKE2b's compression is written the same way, with the twelve rounds unrolled so that every
  message index is a constant. Compiled for AVX2 it was no faster (1,463 against 1,467 MB/s at
  16 KiB), so it has no hardware copy.

## Argon2id (ms per call, medians)

| time, memory, lanes | base | new | new, portable | RustCrypto `argon2` | Go `IDKey` (loop) |
|---|---:|---:|---:|---:|---:|
| 3, 64 MiB, 4 (fit) | 43.29 | **32.51** | 40.68 | 67.60 | 22.83 |
| 3, 64 MiB, 1 | 100.45 | **59.22** | 92.24 | 67.18 | 64.38 |
| 1, 64 MiB, 4 | 28.33 | **24.99** | 27.85 | 35.57 | 9.89 |
| 1, 64 MiB, 1 | 45.91 | **33.21** | 44.05 | 35.47 | 22.78 |
| 1, 1 MiB, 4 | 0.334 | **0.215** | 0.399 | 0.257 | 0.241 |
| 1, 64 KiB, 4 | 0.230 | **0.045** | 0.056 | 0.044 | 0.070 |

- A pass over 64 MiB ((t=3 − t=1) / 2): one lane 27.3 → 13.0 ms (RustCrypto 15.9, Go 20.8);
  four lanes 7.5 → 3.8 ms (Go 6.5).
- The rest of a 64 MiB call, about 21 ms, is the kernel faulting in and zeroing 64 MiB: the
  `alloc` probe takes 20.8 ms whether the vector is zero-filled (as `argon2id` makes it) or
  zeroed by the kernel and touched once per page. Go's loop reuses its heap after the first call;
  one call in a fresh process, as fit makes when it opens its store, takes 35.4 ms
  (`raw/go-once.log`, five processes), against akio's 32.5 ms.
- Without AVX2 (`AKIO_CRYPTO_PORTABLE=1`, the vectorized code on SSE2) a pass is 8% faster than
  before; at 1 MiB and four lanes the one thread now used is slower than the four threads before
  (0.399 against 0.334 ms) but faster with AVX2.

## BLAKE2b-512 (MB/s, medians)

| Size | base | new | `blake2` 0.10 | Go `Sum512` |
|---:|---:|---:|---:|---:|
| 64 B | 395 | 509 | 577 | 578 |
| 256 B | 868 | 1,205 | 1,381 | 1,208 |
| 1 KiB | 994 | 1,392 | 1,501 | 1,236 |
| 4 KiB | 1,032 | 1,444 | 1,528 | 1,255 |
| 16 KiB | 1,043 | 1,463 | 1,536 | 1,260 |

0.88–0.95 of the `blake2` crate (was 0.63–0.68), above Go from 1 KiB. `AKIO_CRYPTO_PORTABLE=1`
gives the same figures (no hardware path).

## XChaCha20-Poly1305 (MB/s, new; the code did not change)

| Size | XChaCha seal | ChaCha20-Poly1305 seal | XChaCha / ChaCha | RustCrypto XChaCha | Go XChaCha seal | Go XChaCha open |
|---:|---:|---:|---:|---:|---:|---:|
| 64 B | 361 | 591 | 0.61 | 53 | 340 | 350 |
| 1 KiB | 2,357 | 2,822 | 0.84 | 651 | 2,193 | 2,216 |
| 16 KiB | 4,612 | 4,693 | 0.98 | 1,943 | 3,688 | 3,722 |

The HChaCha20 subkey (one ChaCha20 block) per message costs 39% at 64 B and 2% at 16 KiB, as
it does in Go (0.61 of its ChaCha20-Poly1305 at 64 B). Opening runs at the speed of sealing
(open + seal: 179 MB/s at 64 B, half of the seal rate). Above Go at every size.
