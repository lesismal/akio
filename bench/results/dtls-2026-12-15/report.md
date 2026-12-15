# DTLS records and handshakes against OpenSSL and pion (M15-T21)

2026-12-15, the benchmark host (`gpu51`, `192.168.1.3`, AMD Ryzen 7 7800X3D, 8 cores / 16 threads,
Linux 7.0.0-44-generic), akio `122bfb34`, one window under `/root/akio-bench/quiet.sh run`
(`gnome-remote-desktop.service` and `fit-llm.service` stopped, performance profile, all restored on
exit). The question, from the DEV-PLAN row for DTLS: there was no reference comparison for
`akio-dtls`'s records and handshakes (OpenSSL, pion).

**Answer: akio-dtls is ahead of both references in every measured case. Records: 1.35–1.99×
OpenSSL 4.1's DTLS 1.2 (1 KiB, AES-128-GCM and ChaCha20) and 1.57–2.89× its DTLS 1.3
(AES-128-GCM at 64 B and 1 KiB, ChaCha20 at 1 KiB), and 4.3–7.7× pion/dtls v3's DTLS 1.2 (1 KiB).
Handshakes: 1.46× OpenSSL's DTLS 1.2 and 2.32× its DTLS 1.3 (ECDSA P-256, ECDHE, no
HelloVerifyRequest), 1.89× pion's DTLS 1.2. Nothing in akio-dtls changed for this row.**

## What is compared

All three are measured the same way: one process, no sockets, one OS thread at a time, an
established connection's records (`client seals, server opens` per record) or fresh handshakes,
in memory. Every tool prints its own rate; the jobs are run in a rotated order every round.

- **akio**: `crates/akio-dtls/examples/dtls-bench.rs` (DTLS 1.2 records: 1 KiB, ECDHE-ECDSA
  P-256, AES-128-GCM and ChaCha20-Poly1305) and `dtls-hs-bench.rs` (DTLS 1.2 and DTLS 1.3 full
  handshakes, DTLS 1.3 resumption, DTLS 1.3 records at 64 B and 1 KiB for both suites), the same
  examples the row's earlier A/Bs used, unchanged. Its handshakes set
  `with_hello_verify(false)`.
- **OpenSSL 4.1.0** (tag `openssl-4.1.0`, built from source into `/root/m15t21/opt`; the host's
  OpenSSL 3.0.13 has no `BIO_s_dgram_mem`): [`tools/openssl-bench.c`](tools/openssl-bench.c) —
  two `SSL` objects on a pair of `BIO_s_dgram_mem` datagram BIOs, an ECDSA P-256 self-signed
  certificate and ECDHE, `ECDHE-ECDSA-AES128-GCM-SHA256` / `ECDHE-ECDSA-CHACHA20-POLY1305` (DTLS
  1.2) and `TLS_AES_128_GCM_SHA256` / `TLS_CHACHA20_POLY1305_SHA256` (DTLS 1.3); both ends run in
  sequence on the one thread; `SSL_OP_COOKIE_EXCHANGE` is off (no HelloVerifyRequest).
- **pion/dtls v3.1.15** (Go 1.27.4): [`tools/pion-bench`](tools/pion-bench) — two pion `Conn`s on
  in-memory `net.PacketConn`s (datagrams through channels), ECDSA P-256 self-signed, the same two
  DTLS 1.2 suites. Its client and server are goroutines on **one OS thread**
  (`runtime.GOMAXPROCS(1)`; the Go runtime keeps its own background threads), and the server sets
  `InsecureSkipVerifyHello` so it sends **no HelloVerifyRequest** — the same handshake shape as
  akio's and OpenSSL's. **pion/dtls v3 has no DTLS 1.3**, so every DTLS 1.3 row is akio against
  OpenSSL.

7 rounds, 200,000 records per record measurement, 300 handshakes per handshake measurement;
medians with the min–max over the rounds, and `akio/ref` is the median of the per-round ratios
with its range. The row's earlier A/Bs are in `bench/results` (not repeated here).

**Host load.** The load average recorded with every row was 0.15–0.44: the host was otherwise
idle (`fit-llm` stopped by `quiet.sh` for the window and restarted afterwards; no container, no
other bench or cargo build). Three earlier runs of this comparison are kept under
[raw/superseded](raw/superseded) and none is averaged with this one: `a-container` (2026-12-15
19:48, load 1.75–2.24, a foreign Docker container running `go mod download`), `b-fit-llm` (19:51,
load 1.12–3.06, `fit-llm`'s inference process came back) and `c-build-tail` (23:37, load
1.50–1.76, the tail of the build that had just finished). The first two also measured pion with a
HelloVerifyRequest and more than one OS thread; the published run is the first with pion's
`InsecureSkipVerifyHello` and `GOMAXPROCS(1)` set (see "What is compared").

## Handshakes per second

| handshake | akio | OpenSSL 4.1 | pion/dtls v3 | akio / OpenSSL | akio / pion |
|---|---:|---:|---:|---:|---:|
| DTLS 1.2 full | 5,012 (4,974–5,085) | 3,441 (3,429–3,464) | 2,659 (2,648–2,666) | **1.457** (1.436–1.468) | **1.885** (1.866–1.917) |
| DTLS 1.3 full | 4,744 (4,730–4,754) | 2,044 (2,034–2,054) | – | **2.320** (2.311–2.326) | – |
| DTLS 1.3 resumed | 8,735 (8,708–8,790) | – | – | – | – |

One full DTLS 1.2 handshake (ECDSA P-256 certificate and signature, ECDHE, no HelloVerifyRequest)
is 199 µs on akio, 291 µs on OpenSSL and 376 µs on pion. DTLS 1.3 is 211 µs on akio and 489 µs on
OpenSSL; the resumed handshake is 114 µs on akio.

## Records per second

| record | payload | akio | OpenSSL 4.1 | pion/dtls v3 | akio / OpenSSL | akio / pion |
|---|---:|---:|---:|---:|---:|---:|
| DTLS 1.2 AES-128-GCM | 1024 | 2,287,405 (2,132,654–2,341,164) | 1,164,489 (1,142,011–1,168,008) | 298,636 (296,258–300,007) | **1.985** (1.839–2.031) | **7.664** (7.121–7.847) |
| DTLS 1.2 ChaCha20-Poly1305 | 1024 | 1,067,420 (1,054,478–1,078,045) | 790,883 (785,889–792,784) | 247,101 (245,527–249,138) | **1.346** (1.342–1.363) | **4.323** (4.267–4.382) |
| DTLS 1.3 AES-128-GCM | 64 | 3,706,240 (3,613,546–3,813,686) | 1,297,924 (1,216,033–1,324,234) | – | **2.888** (2.797–2.983) | – |
| DTLS 1.3 AES-128-GCM | 1024 | 2,117,728 (2,043,389–2,281,397) | 967,588 (949,909–980,210) | – | **2.189** (2.151–2.350) | – |
| DTLS 1.3 ChaCha20-Poly1305 | 64 | 1,883,834 (1,877,131–1,903,679) | – | – | – | – |
| DTLS 1.3 ChaCha20-Poly1305 | 1024 | 889,370 (869,333–898,709) | 567,904 (564,193–570,590) | – | **1.566** (1.527–1.584) | – |

In bytes: DTLS 1.2 AES-128-GCM at 1 KiB is 2,342 MB/s on akio, 1,192 MB/s on OpenSSL and 306 MB/s
on pion; ChaCha20-Poly1305 1,093 / 810 / 253 MB/s; DTLS 1.3 AES-128-GCM at 1 KiB 2,169 / 991 MB/s
(OpenSSL only). Every record includes the seal on the client and the open on the server.

## Reading

- **akio is ahead of OpenSSL everywhere it was measured**, by 1.35× (DTLS 1.2 ChaCha20 records) to
  2.89× (DTLS 1.3 AES-128-GCM 64 B records), and 1.46× / 2.32× on DTLS 1.2 / 1.3 handshakes.
- **pion/dtls v3 is the slowest of the three** on DTLS 1.2: 1.89× akio's handshake time and
  4.3–7.7× akio's record time, once both run on one OS thread and without the HelloVerifyRequest.
  It is the only reference for Go, and it has no DTLS 1.3.
- **DTLS 1.2 against DTLS 1.3 records** are close on akio (2.29M against 2.12M per second at 1 KiB
  AES-128-GCM, inside the rounds' spread) and on OpenSSL (1.16M against 0.97M): DTLS 1.3's
  record-number encryption and the unified header cost a few percent, not a tier.
- **Resumption has no reference here**: akio's DTLS 1.3 resumed handshake is 8,735/s (114 µs);
  OpenSSL 4.1 did not resume from `SSL_set_session` in this harness (`SSL_session_reused` stayed
  0), so its resumption mode was removed, and pion has no DTLS 1.3. DTLS 1.3 resumption stays
  akio-only in the row.

## Not measured

- **The transport path**: everything here is in memory; a loopback UDP comparison (sockets,
  wake-ups, two processes) was not run.
- **Missing rows in the comparison**: DTLS 1.2 records at 64 B (akio's `dtls-bench` measures 1 KiB
  only), DTLS 1.3 ChaCha20-Poly1305 at 64 B for OpenSSL, DTLS 1.3 resumption for the references
  (see above), and any DTLS 1.3 for pion (v3 does not have it).
- **Other handshake shapes**: RSA / Ed25519 identities, P-256 / P-384 key exchange groups, mutual
  authentication and client certificates, PSK, CIDs, and DTLS 1.3's KeyUpdate and post-handshake
  authentication.
- **CPU time per operation**: these are wall times of one thread with both ends in the process;
  the split between the crypto and the record layer is not broken out.

## Reproducing

`bench/results/dtls-2026-12-15/tools/build.sh` builds all three tools on the host (akio's examples
from `$W/src`, `openssl-bench.c` against OpenSSL 4.1 at `$W/opt`, `pion-bench` with Go, and the
P-256 certificate); `tools/run.sh` runs the 7 rounds under `quiet.sh`. The raw rows
([raw/rows.tsv](raw/rows.tsv): round, load average, tool, op, version, suite as one name across
the tools, payload, rate, MB/s), the window's environment ([raw/env.txt](raw/env.txt)) and the
`quiet.sh` log ([raw/run.log](raw/run.log)) are next to this file; the superseded runs are under
[raw/superseded](raw/superseded), each with its own `rows.tsv`, `env.txt` and `run.log`.
