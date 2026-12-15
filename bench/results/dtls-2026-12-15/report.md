# DTLS records and handshakes against OpenSSL and pion (M15-T21)

2026-12-15, the benchmark host (`gpu51`, `192.168.1.3`, AMD Ryzen 7 7800X3D, 8 cores / 16 threads,
Linux 7.0.0-44-generic), akio `122bfb34`, one window under `/root/akio-bench/quiet.sh run`
(`gnome-remote-desktop.service` and `fit-llm.service` stopped, performance profile, all restored on
exit). The question, from the DEV-PLAN row for DTLS: there was no reference comparison for
`akio-dtls`'s records and handshakes (OpenSSL, pion).

**Answer: akio-dtls is ahead of both references in every measured case. Records: 1.35–1.95×
OpenSSL 4.1's DTLS 1.2 and 1.58–2.93× its DTLS 1.3 (1 KiB records, AES-128-GCM and ChaCha20), and
5.6–9.9× pion/dtls v3's DTLS 1.2. Handshakes: 1.47× OpenSSL's DTLS 1.2 and 2.33× its DTLS 1.3
(ECDSA P-256, ECDHE), 2.50× pion's DTLS 1.2. Nothing in akio-dtls changed for this row.**

## What is compared

All three are measured the same way: one process, one thread, no sockets, an established
connection's records (`client seals, server opens` per record) or fresh handshakes, in memory.
Every tool prints its own rate; the jobs are run in a rotated order every round.

- **akio**: `crates/akio-dtls/examples/dtls-bench.rs` (DTLS 1.2 records: 1 KiB, ECDHE-ECDSA
  P-256, AES-128-GCM and ChaCha20-Poly1305) and `dtls-hs-bench.rs` (DTLS 1.2 and DTLS 1.3 full
  handshakes, DTLS 1.3 resumption, DTLS 1.3 records at 64 B and 1 KiB for both suites), the same
  examples the row's earlier A/Bs used, unchanged.
- **OpenSSL 4.1.0** (tag `openssl-4.1.0`, built from source into `/root/m15t21/opt`; the host's
  OpenSSL 3.0.13 has no `BIO_s_dgram_mem`): [`tools/openssl-bench.c`](tools/openssl-bench.c) —
  two `SSL` objects on a pair of `BIO_s_dgram_mem` datagram BIOs, an ECDSA P-256 self-signed
  certificate and ECDHE, `ECDHE-ECDSA-AES128-GCM-SHA256` / `ECDHE-ECDSA-CHACHA20-POLY1305` (DTLS
  1.2) and `TLS_AES_128_GCM_SHA256` / `TLS_CHACHA20_POLY1305_SHA256` (DTLS 1.3).
- **pion/dtls v3.1.15** (Go 1.27.4): [`tools/pion-bench`](tools/pion-bench) — two pion `Conn`s on
  in-memory `net.PacketConn`s (datagrams through channels), ECDSA P-256 self-signed, the same two
  DTLS 1.2 suites. **pion/dtls v3 has no DTLS 1.3**, so every DTLS 1.3 row is akio against OpenSSL.

7 rounds, 200,000 records per record measurement, 300 handshakes per handshake measurement;
medians with the min–max over the rounds, and `akio/ref` is the median of the per-round ratios
with its range. The row's earlier A/Bs are in `bench/results` (not repeated here).

**Host load.** The load average recorded with every row was 1.75–2.24. A Docker container
`infallible_wiles` (cwd `/app`, running `go mod download`, about 1–8% of one CPU, not this run)
was on the host through the window; `fit-llm` was stopped by `quiet.sh` for it and restarted
afterwards; a second 7-round run after the container had left was busier still (`fit-llm`'s
inference process came back during it, load 1.12-3.06; [raw/contended](raw/contended)), so this
first run is the one published. The bench itself is one thread. By `docs/rules.md` rule 17 the
absolute rates below are from a mildly loaded host: the same-run ratios are the comparison, the
absolute numbers carry that caveat.

## Handshakes per second

| handshake | akio | OpenSSL 4.1 | pion/dtls v3 | akio / OpenSSL | akio / pion |
|---|---:|---:|---:|---:|---:|
| DTLS 1.2 full | 5,033 (4,951–5,056) | 3,427 (3,392–3,473) | 2,010 (1,977–2,050) | **1.470** (1.431–1.485) | **2.499** (2.463–2.548) |
| DTLS 1.3 full | 4,749 (4,743–4,756) | 2,036 (2,020–2,044) | – | **2.334** (2.325–2.351) | – |
| DTLS 1.3 resumed | 8,737 (8,729–8,750) | – | – | – | – |

One full DTLS 1.2 handshake (ECDSA P-256 certificate and signature, ECDHE) is 199 µs on akio,
292 µs on OpenSSL and 498 µs on pion. DTLS 1.3 is 211 µs on akio and 491 µs on OpenSSL; the
resumed handshake is 114 µs on akio.

## Records per second

| record | payload | akio | OpenSSL 4.1 | pion/dtls v3 | akio / OpenSSL | akio / pion |
|---|---:|---:|---:|---:|---:|---:|
| DTLS 1.2 AES-128-GCM | 1024 | 2,241,879 (2,212,017–2,307,404) | 1,149,623 (1,097,074–1,167,065) | 226,749 (223,690–235,017) | **1.952** (1.921–2.016) | **9.916** (9.432–10.176) |
| DTLS 1.2 ChaCha20-Poly1305 | 1024 | 1,067,887 (1,049,732–1,070,899) | 791,406 (783,512–794,254) | 189,280 (185,330–193,185) | **1.347** (1.325–1.365) | **5.608** (5.528–5.778) |
| DTLS 1.3 AES-128-GCM | 64 | 3,792,369 (3,719,434–3,907,967) | 1,295,138 (1,290,726–1,298,668) | – | **2.930** (2.882–3.017) | – |
| DTLS 1.3 AES-128-GCM | 1024 | 2,140,405 (2,112,742–2,290,644) | 963,318 (909,417–978,852) | – | **2.227** (2.181–2.340) | – |
| DTLS 1.3 ChaCha20-Poly1305 | 64 | 1,877,034 (1,857,521–1,914,295) | – | – | – | – |
| DTLS 1.3 ChaCha20-Poly1305 | 1024 | 901,026 (867,566–913,720) | 569,043 (565,943–572,058) | – | **1.583** (1.523–1.607) | – |

In bytes: DTLS 1.2 AES-128-GCM at 1 KiB is 2,296 MB/s on akio, 1,177 MB/s on OpenSSL and 232 MB/s
on pion; ChaCha20-Poly1305 1,094 / 810 / 194 MB/s; DTLS 1.3 AES-128-GCM at 1 KiB 2,192 / 986 MB/s
(OpenSSL only). Every record includes the seal on the client and the open on the server.

## Reading

- **akio is ahead of OpenSSL everywhere it was measured**, by 1.35× (DTLS 1.2 ChaCha20 records) to
  2.93× (DTLS 1.3 AES-128-GCM 64 B records), and 1.47× / 2.33× on DTLS 1.2 / 1.3 handshakes.
- **pion/dtls v3 is the slowest of the three** on DTLS 1.2: 2.50× akio's handshake time and 5.6–9.9×
  akio's record time. It is the only reference for Go, and it has no DTLS 1.3.
- **DTLS 1.2 against DTLS 1.3 records** are close on akio (2.24M against 2.14M per second at 1 KiB
  AES-128-GCM, inside the rounds' spread) and on OpenSSL (1.15M against 0.96M): DTLS 1.3's
  record-number encryption and the unified header cost a few percent, not a tier.
- **Resumption has no reference here**: akio's DTLS 1.3 resumed handshake is 8,737/s (114 µs);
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
`quiet.sh` log ([raw/run.log](raw/run.log)) are next to this file.
