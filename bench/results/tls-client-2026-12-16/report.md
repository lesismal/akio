# A TLS client over the caller's blocking transport against the async path (M15-T31)

2026-12-16, the benchmark host (`gpu51`, `192.168.1.3`, AMD Ryzen 7 7800X3D, 8 cores / 16 threads,
Linux 7.0.0-44-generic), akio `08f84d34`, one window under `/root/akio-bench/quiet.sh run`
(`gnome-remote-desktop.service` and `fit-llm.service` stopped, performance profile, all restored on
exit), the benchmark process pinned with `taskset -c 2-9`. The row had no benchmark for the TLS
client over the caller's blocking transport (ADR-201, akit A328); it said the work is the same as
`Tls`, on the caller's thread.

**Answer: the handshake and the 1 KiB records are the same on the caller's thread; the 16 KiB and
64 KiB records are slower than the async path in this harness.** `BlockingTls` (a blocking
`TcpStream`, the caller's thread) against `Tls` (an akio engine's I/O thread), both against the
same in-process echo server, 7 alternating rounds, medians with the range, `blocking/async` as the
median of the per-round ratios: handshakes **2,775.6 against 2,803.9 per second** (ratio **0.989**,
0.979–1.014); 1 KiB records **392.2 against 396.4 MB/s** (ratio **0.991**, 0.967–1.004); 16 KiB
records **2,192.7 against 2,466.1 MB/s** (ratio **0.885**, 0.873–0.950); 64 KiB records **2,070.3
against 2,198.4 MB/s** (ratio **0.962**, 0.937–1.060). Nothing in akio-tls changed for this row;
the 16 KiB gap is reported, with the plausible cause below, not optimised.

## What is compared

- **Harness.** `crates/akio/examples/tls-client-bench.rs` (new example; the `akio` crate, which
  re-exports `akio-tls` as `akio::tls`, the pattern of `guide-tls`). One process holds the server
  and the client under test: an akio engine whose listener serves `Tls::server` with an echo
  handler (`on_data` → `c.send(data)`), so both clients talk to the same server. `[async|blocking]
  [handshakes|records|all]`.
- **Server and profile, the same for both**: one self-signed ECDSA P-256 certificate (verified by
  the client), TLS 1.3, X25519, no session tickets, no resumption, no early data, no ALPN, no
  client certificate; loopback TCP on `127.0.0.1`; the engine's listener on one I/O thread and one
  client I/O thread. Neither client socket sets `TCP_NODELAY` (the listener sets it on accepted
  sockets; a dialed and a `TcpStream` socket do not have it) — the same on both sides.
- **Clients.**
  - async: `Tls::client(cfg, "localhost", acceptor)` dialed with `Engine::dial` on the engine's
    client I/O thread; the handler is created at open (before the handshake ends), `send` during
    the handshake is held back by the transport, the handshake and the records run on the I/O
    thread.
  - blocking: `BlockingTls::client(&cfg, "localhost", TcpStream::connect(addr))` on the benchmark
    thread (the caller's), `handshake()` then `write_all` / `read`; each write is sealed, written
    through and flushed on that thread (`BlockingTls`'s contract).
- **Scenarios and the timed phases.**
  - `handshakes`: 1,000 full handshakes one after another. Time covers, on the async side, from
    `Engine::dial` to the echoed byte (`on_data`) and the close; on the blocking side, from
    `TcpStream::connect` through `BlockingTls::handshake()` and the echoed byte to `close()`. Both
    include the loopback connect and one byte each way; the ratio is of the two rates.
  - `records`: 512 MiB of plaintext echoed back in writes of 1 KiB, 16 KiB and 64 KiB, **8 writes
    in flight**. Async: `send` until 8 writes are in flight (or the engine's queue refuses), and on
    every arrival (`on_data`) send again while `sent − received < 8 × size`; the timer starts at
    the first echo. Blocking: write while `sent − received < 8 × size`, then one `read` (up to
    256 KiB), add what came and write again; the timer starts before the first write. Both phases
    end when the last echoed byte arrives; the timer therefore covers the client's sealing and
    transport work **and the server's echo**, and excludes the handshake on both sides (the async
    client's first write happens during the handshake but its timer starts at the first echo). The
    in-flight shape is the same 8 writes; the blocking client refills after each `read`, the async
    one on each arrival — comparable, not identical (stated because the 16 KiB and 64 KiB gaps
    are where the shapes could matter).
- **Rounds.** 7 rounds, the two clients alternating order per round, the process pinned to CPUs
  2-9 (`taskset -c 2-9`); "other" processes' CPU (every process but the benchmark's,
  `/proc/<pid>/stat`) 0.0–27.8 ms/s and the qwen/strata engine 0.0–4.6 ms/s; no row over the
  50 ms/s threshold, none marked contended; load average 0.37–0.81 (the benchmark's own threads).

## Results

| scenario | async `Tls` (median, range) | blocking `BlockingTls` (median, range) | blocking / async (median, range) |
|---|---:|---:|---:|
| handshakes/s | 2,803.9 (2,773.7–2,830.1) | 2,775.6 (2,758.0–2,811.7) | **0.989** (0.979–1.014) |
| records 1 KiB, MB/s | 396.4 (391.1–405.5) | 392.2 (387.7–394.1) | **0.991** (0.967–1.004) |
| records 16 KiB, MB/s | 2,466.1 (2,170.2–2,525.7) | 2,192.7 (2,061.8–2,203.9) | **0.885** (0.873–0.950) |
| records 64 KiB, MB/s | 2,198.4 (1,948.0–2,211.7) | 2,070.3 (2,027.2–2,221.5) | **0.962** (0.937–1.060) |

MB/s is plaintext echoed (both directions; the server's work is in the time). The rows and their
per-round values are in [raw/rows.tsv](raw/rows.tsv) · [raw/bench-output.log](raw/bench-output.log).

## Reading

- **The handshake is the same on the caller's thread**: 0.989 of the async rate, every round within
  ±2% of the median ratio — the certificate check, the key shares and the transcript work are the
  same protocol code, driven by the caller's thread instead of the I/O thread.
- **The 1 KiB records are the same**: 0.991, 0.967–1.004 — at that size the per-record cost
  (sealing, the loop, the syscalls) dominates and the two drivers are equal.
- **The 16 KiB records are 0.885 (0.873–0.950, every round below 1) and the 64 KiB 0.962
  (0.937–1.060, one round above 1)**: the blocking path is slower at the larger records. Plausible
  cause, **not isolated**: the blocking client seals, writes through and flushes each `write` on
  the caller's thread (a write syscall per record), where the engine batches the writes of one
  event-loop turn; at 16 KiB a 512 MiB transfer is 32,768 client writes. The protocol work is the
  same (both drive `proto::Connection` over the same transport); this is the blocking adapter's
  per-write flush. The async path's own 16 KiB figure is also its best (2,466 against 2,198 MB/s at
  64 KiB), so part of the gap is the async path's better case rather than the blocking one's
  worst. The 64 KiB range includes parity, so that gap is not resolved at 7 rounds.
- **No production change** was made; the handshake and the small records need none, and the larger
  records' gap is reported rather than optimised (a per-write flush is the blocking adapter's
  contract).

## Not measured

- **Other TLS versions and modes**: TLS 1.2, kTLS (the kernel record layer), session tickets and
  resumption, 0-RTT early data, post-quantum key shares (X25519MLKEM768), client certificates,
  revocation (OCSP/CRL), other cipher suites, and RSA/Ed25519 certificates (one ECDSA P-256
  certificate and TLS 1.3 X25519/AES-GCM here).
- **Other record sizes and flows** (below 1 KiB, between 1 KiB and 16 KiB, above 64 KiB; a
  one-direction flow without the echo, and the server's throughput as the subject), other
  in-flight windows, and the write-only / read-only split of the client's time.
- **A real network** (loss, reordering, RTT), other blocking transports (a `Tls` connection read
  through a blocking adapter is not measured; the `TcpStream` is), multiple connections at once,
  and the caller's thread with other work on it.
- **The cause of the 16 KiB gap** (syscall count against engine batching): a hypothesis, not
  isolated by profiling or an A/B of the flush.

## Reproducing

`bench/results/tls-client-2026-12-16/tools/run.sh` runs the 7 rounds under `quiet.sh`
(`ROUNDS=7 CPUS=2-9`, the release example `$W/t/release/examples/tls-client-bench`, `taskset -c
2-9`); the raw rows ([raw/rows.tsv](raw/rows.tsv): round, load average, mode, scenario, value,
other processes' ms/s, engine ms/s, contended), the environment ([raw/env.txt](raw/env.txt): host,
kernel, CPUs, load, df, commit, binary hash, affinity) the bench's output per row
([raw/bench-output.log](raw/bench-output.log)) and the window's `quiet.sh` log
([raw/quiet.log](raw/quiet.log)) are next to this file. The debug-build smoke numbers used to
check the harness are not results and are not kept. The host's `/root/m15t31` (Rust target,
binaries, run directories) was removed at close; no system package was installed.
