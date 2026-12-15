# SRTP against libsrtp (M15-T22)

Measured 2026-12-15 on the benchmark host in one quiet window
(`2026-12-15T12:50:47Z`–`12:52:23Z` by the host clock): AMD Ryzen 7 7800X3D (8 cores / 16
threads), Linux 7.0.0-44-generic, 61 GiB. Load average **0.07 0.09 0.94** at the window start
and 0.81 0.34 0.95 at its end (the benchmark's own two single-thread runs); `fit-llm` inactive
throughout, `gnome-remote-desktop` stopped by `quiet.sh`; pinned to CPU 2. `df -h /` 50G free
before and after (the build under `/root/t22` was removed afterwards). Commit `729ff045`.

## What is compared

The SRTP data path of `akio-srtp` against Cisco's libsrtp, the other widely used implementation
whose wire format `akio-srtp` is already checked against byte for byte (`tools/interop/srtp`).
Same loop, cases and output on both sides, one process per side, alternating rounds on CPU 2:

- akio: `protect_rtp_into` / `unprotect_rtp_into` (`crates/akio-srtp/examples/srtp_into_bench.rs`).
- libsrtp: `srtp_protect` / `srtp_unprotect` out of place (`tools/bench-ref/libsrtp-ref/bench.c`),
  libsrtp main at `052aa2965e2c26f737087492d37a31c3ee09ddba` with its OpenSSL crypto backend
  (OpenSSL 3.0.13, the host's AES-NI / VAES code).

One SSRC, packets in order, batches of 1024, the same 12-byte RTP header, payload 0x5a, key 7
and salt 9; protect out of place into one reused buffer per packet and unprotect out of place
into one reused buffer, so both sides copy the packet once and neither allocates. Best of 5
runs of 100,000 packets (98 batches; 100,352 counted) per process run; 5 alternating rounds
(akio first on odd rounds, libsrtp first on even), medians. Profiles both libraries have: AEAD
AES-128-GCM and AES-256-GCM; AES-CM 128/192/256 with HMAC-SHA1-80 and -32 tags; NULL-HMAC-SHA1-80
and -32. AES-f8 and SEED exist only in `akio-srtp`.

`ns` per packet; a lower number is faster. `MB/s` of the packet (header included, decimal) is in
the raw lines.

## Results (medians of 5 rounds, ns per packet)

| Case | akio protect | libsrtp protect | akio / libsrtp | akio unprotect | libsrtp unprotect | akio / libsrtp |
|---|---:|---:|---:|---:|---:|---:|
| AEAD_AES_128_GCM 160 B | 79.0 | 181.6 | **0.44** | 84.7 | 168.0 | **0.50** |
| AEAD_AES_128_GCM 1200 B | 156.8 | 291.2 | **0.54** | 161.2 | 275.3 | **0.59** |
| AEAD_AES_256_GCM 160 B | 81.9 | 184.1 | **0.44** | 87.8 | 168.2 | **0.52** |
| AEAD_AES_256_GCM 1200 B | 168.2 | 301.2 | **0.56** | 172.0 | 285.6 | **0.60** |
| AES_CM_128_HMAC_SHA1_80 160 B | 190.9 | 313.8 | **0.61** | 204.0 | 311.0 | **0.66** |
| AES_CM_128_HMAC_SHA1_80 1200 B | 676.6 | 809.9 | **0.84** | 681.2 | 806.4 | **0.84** |
| AES_CM_128_HMAC_SHA1_32 160 B | 190.5 | 313.6 | **0.61** | 202.7 | 310.4 | **0.65** |
| AES_CM_128_HMAC_SHA1_32 1200 B | 677.3 | 809.3 | **0.84** | 681.1 | 800.6 | **0.85** |
| AES_192_CM_HMAC_SHA1_80 160 B | 194.2 | 314.5 | **0.62** | 207.1 | 312.3 | **0.66** |
| AES_192_CM_HMAC_SHA1_80 1200 B | 687.0 | 816.0 | **0.84** | 689.7 | 811.8 | **0.85** |
| AES_192_CM_HMAC_SHA1_32 160 B | 193.8 | 314.1 | **0.62** | 206.2 | 313.5 | **0.66** |
| AES_192_CM_HMAC_SHA1_32 1200 B | 687.1 | 815.8 | **0.84** | 689.1 | 806.4 | **0.85** |
| AES_256_CM_HMAC_SHA1_80 160 B | 200.5 | 316.4 | **0.63** | 213.4 | 315.1 | **0.68** |
| AES_256_CM_HMAC_SHA1_80 1200 B | 698.8 | 826.0 | **0.85** | 703.8 | 823.6 | **0.85** |
| AES_256_CM_HMAC_SHA1_32 160 B | 200.1 | 315.4 | **0.63** | 211.5 | 314.0 | **0.67** |
| AES_256_CM_HMAC_SHA1_32 1200 B | 698.7 | 825.5 | **0.85** | 703.1 | 817.4 | **0.86** |
| SRTP_NULL_HMAC_SHA1_80 160 B | 154.9 | 227.7 | **0.68** | 164.6 | 227.6 | **0.72** |
| SRTP_NULL_HMAC_SHA1_80 1200 B | 592.8 | 658.9 | **0.90** | 599.1 | 648.7 | **0.92** |
| SRTP_NULL_HMAC_SHA1_32 160 B | 154.6 | 227.3 | **0.68** | 163.5 | 227.7 | **0.72** |
| SRTP_NULL_HMAC_SHA1_32 1200 B | 592.9 | 659.6 | **0.90** | 598.1 | 647.6 | **0.92** |

Geometric mean of akio / libsrtp over the 20 cases: **0.68** protect (range 0.44–0.90), **0.72**
unprotect (range 0.50–0.92). Per-round spread (min–max as a percentage of the median): akio
protect 0.1–3.3 %, akio unprotect 0.4–8.8 %, libsrtp protect 0.2–7.9 %, libsrtp unprotect
0.1–2.1 %; the widest cells are the small AEAD and NULL protect cases.

## Reading the numbers

- **akio-srtp is faster than libsrtp in all 20 cases and in both directions**: 0.44–0.90 of its
  protect time and 0.50–0.92 of its unprotect time (1.1–2.3× faster), geometric mean 0.68 / 0.72.
- **AEAD AES-GCM**: 0.44–0.60 of libsrtp's time (1.7–2.3×), the largest gap. **AES-CM
  128/192/256 with either tag**: 0.61–0.63 at 160 B and 0.84–0.86 at 1200 B (1.2–1.6×). The
  rows' old note "AES-CM rests on the slower AES-CTR above" no longer holds: after ADR-222's
  AES-CTR loop, AES-CM at 1200 B takes 677–699 ns a packet against libsrtp's 809–826, and at
  160 B 191–201 against 314–316. **NULL-HMAC-SHA1**: 0.68–0.72 at 160 B, 0.90–0.92 at 1200 B.
- **The gap narrows with size** on the HMAC-SHA1 profiles: at 1200 B akio's per-packet work is
  mostly AES-CTR and SHA-1, where libsrtp's OpenSSL backend is close; at 160 B the fixed
  per-packet cost (header parse, SSRC table, key selection, tag) dominates and akio is 1.5–2.3×
  faster. The NULL 1200 B case (593 against 659 ns, 0.90) is the HMAC-SHA1 tag path alone.
- **libsrtp is not handicapped**: its OpenSSL 3.0.13 backend on Zen 4 runs the host's AES-NI /
  VAES code, the same class as `akio-crypto`'s AES kernels.
- **Not measured**: AES-f8 and SEED (akio-srtp only, no libsrtp profile), RTCP, MKI and
  re-keying, RFC 6904 / 9335 header-extension encryption and cryptex, libsrtp's other crypto
  backends (NSS, internal), and non-x86 hosts.

## Provenance and raw data

- The akio example and the libsrtp harness are `729ff045`'s
  (`crates/akio-srtp/examples/srtp_into_bench.rs`, `tools/bench-ref/libsrtp-ref/`); libsrtp at
  `052aa2965e2c26f737087492d37a31c3ee09ddba`, OpenSSL 3.0.13 (`libssl-dev`
  3.0.13-0ubuntu3.18 headers extracted under `/root/t22`, nothing installed system-wide).
- One quiet window, one job; `fit-llm` was stopped by `quiet.sh` and by the runner's in-window
  guard and stayed inactive (the round log says `fit-llm inactive` and would mark an active
  round `CONTENDED`); `gnome-remote-desktop` was stopped and restored by `quiet.sh`.
- Raw: `raw/akio.log` and `raw/libsrtp.log` (100 case lines each: 20 cases × 5 rounds, under
  `# round N` markers), `raw/run.log` (window, host, load and `fit-llm` state per round, commit),
  `raw/before.txt` / `raw/after.txt` (`df -h /` and load before and after), `raw/env.txt`,
  `raw/window.log` (the `quiet.sh` stop/restore lines; the baseline file still lists a container
  removed earlier, so the restore prints "No such container").
- One command, from the working machine: `bench/results/srtp-2026-12-15/tools/run.sh 5 100000`.
  The medians table is [raw/summary.md](raw/summary.md); the numbers are summarized in the "SRTP
  against libsrtp" section of [docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md).
