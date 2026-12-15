# SRTP against libsrtp (M15-T22)

**Status: measured 2026-12-15 on the benchmark host; the figures are in [report.md](report.md).**
This file is the method and the reproduction.

## What is compared

The SRTP data path of `akio-srtp` against Cisco's libsrtp, the other widely used implementation
that the crate's wire format is already checked against byte for byte
(`tools/interop/srtp`). Both sides run the same loop on the same packet pattern, one process per
side, alternating rounds on one pinned CPU:

- akio: `Context::protect_rtp_into` / `unprotect_rtp_into`
  (`crates/akio-srtp/examples/srtp_into_bench.rs`).
- libsrtp: `srtp_protect` / `srtp_unprotect` out of place
  (`tools/bench-ref/libsrtp-ref/bench.c`, libsrtp main with its OpenSSL crypto backend, so the
  host's AES-NI / VAES).

The profiles both libraries have: AEAD AES-128-GCM and AES-256-GCM; AES-CM 128/192/256 with
HMAC-SHA1-80 and -32 tags; NULL-HMAC-SHA1-80/32. AES-f8 and SEED exist only in `akio-srtp` and
are not part of the comparison. Payloads: 160 B (audio-sized) and 1200 B (video-sized), standard
12-byte RTP header, one SSRC, packets in order, batches of 1024.

The measurement is protect and unprotect **into reused buffers**, not the allocating
`protect_rtp` / `unprotect_rtp` that `srtp_bench` (the before/after tool) uses: libsrtp protects
in place, and the `_into` variants are the akio API that corresponds to it (one copy of the packet
plus the crypto on both sides). Best of 5 runs of `N` packets per process run; 5 alternating
rounds per side, the same CPU, medians; `ns` per packet and MB/s of the packet (header included,
decimal).

## Reproduce

One command, from the working machine to the benchmark host (192.168.1.3, `root`, key
`~/.ssh/id_ed25519_llm51`; `DIR=/root/t22`), in one `quiet.sh run` window:

```sh
bench/results/srtp-2026-12-15/tools/run.sh 5 100000
bench/results/srtp-2026-12-15/tools/run.sh clean   # frees the host build
```

It syncs the worktree, builds `srtp_into_bench` and (under `$DIR`) libsrtp with the OpenSSL
headers extracted from `libssl-dev` (nothing installed system-wide), runs 5 rounds with the two
sides alternating on CPU 2, fetches `raw/akio.log`, `raw/libsrtp.log`, `raw/run.log` and
`raw/env.txt` (host, CPUs, load average, commit) and writes the medians table to
`raw/summary.md` ([tools/medians.py](tools/medians.py)). Locally, with libsrtp built from source:

```sh
cargo run --release -p akio-srtp --example srtp_into_bench 100000
tools/bench-ref/libsrtp-ref/run.sh 100000
```

`taskset -c 2` both on a quiet host; the numbers in [report.md](report.md) are only from the
benchmark host under `quiet.sh`, never from a macOS or loaded host (docs/rules.md rule 17).

## Where the numbers went

The DEV-PLAN section 4 row for SRTP (akio-srtp, ADR-040) was **benchmarked: partial** (the
`srtp_bench` A/B of ADR-040) and **optimized: no**, with "No comparison against libsrtp; AES-CM
rests on the slower AES-CTR above" left. This run is the libsrtp comparison: `akio-srtp`'s time
is 0.44–0.90 of libsrtp's protect and 0.50–0.92 of its unprotect across the 10 shared profiles
(geometric mean 0.68 / 0.72), faster in all 20 cases, so the row is now **yes / yes**, with the
left note naming what was not compared (AES-f8 and SEED are akio-srtp only; RTCP, MKI /
re-keying, RFC 6904 / 9335 header-extension encryption and cryptex, libsrtp's other crypto
backends and non-x86 hosts were not measured).
