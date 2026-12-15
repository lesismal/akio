# M15-T31: a TLS client over the caller's blocking transport against the async path

**Run 2026-12-16 on the benchmark host (`gpu51`, `192.168.1.3`) under `quiet.sh`; results in
[report.md](report.md).** The row (ADR-201, akit A328) had no benchmark for the client over the
caller's blocking transport; this directory holds `tls-client-bench`, the same-run comparison with
the async `Tls` path, the raw rows and the report.

## What was measured

- Harness: `crates/akio/examples/tls-client-bench.rs` (new example), `BlockingTls` over a blocking
  `TcpStream` (the caller's thread) against `Tls` on an akio engine's I/O thread, both against the
  same in-process echo server (`Tls::server` on an engine listener). One ECDSA P-256 certificate,
  TLS 1.3, X25519, no tickets/resumption/early data/ALPN/client certificate.
- Scenarios: `handshakes` (1,000 sequential full handshakes, one echoed byte each, timed from the
  connect/dial to the close) and `records` (512 MiB echoed in writes of 1 KiB, 16 KiB, 64 KiB,
  8 writes in flight, timed to the last echo; the server's echo is inside the time).
- Rounds: 7, the two clients alternating order, the process pinned to CPUs 2-9 (`taskset -c 2-9`),
  `quiet.sh`; "other" processes 0.0–27.8 ms/s, the qwen/strata engine 0.0–4.6 ms/s, no row
  contended.

## Result

Handshake and 1 KiB records at parity; 16 KiB and 64 KiB records slower on the blocking path:
handshakes 2,775.6 vs 2,803.9 /s (blocking/async median 0.989, 0.979–1.014); 1 KiB 392.2 vs
396.4 MB/s (0.991, 0.967–1.004); 16 KiB 2,192.7 vs 2,466.1 MB/s (0.885, 0.873–0.950); 64 KiB
2,070.3 vs 2,198.4 MB/s (0.962, 0.937–1.060). The 16 KiB gap's plausible cause (not isolated): the
blocking client seals, writes through and flushes each write (a syscall per record) where the
engine batches a loop's writes. No production change; table, ranges and caveats in
[report.md](report.md).

## Files

- `tools/run.sh`: the 7 rounds, the alternating modes, `taskset`, the per-row `/proc` measurement.
- `raw/rows.tsv`: round, load average, mode, scenario, value, other ms/s, engine ms/s, contended;
  `raw/env.txt`: host, kernel, CPUs, load, df, commit, binary hash, affinity; `raw/bench-output.log`:
  each row's bench output; `raw/quiet.log`: the window's `quiet.sh` log.

## Reproducing

```sh
# on the host: tree at $W/src, release example built into $W/t, quiet.sh at /root/akio-bench
W=/root/m15t31 /root/akio-bench/quiet.sh run bash -c \
    'cd /root/m15t31 && ROUNDS=7 CPUS=2-9 bash tools/run.sh'
```

Launch detached (`setsid nohup … < /dev/null`) and leave the host alone while it runs, as in T29.

## Not measured

TLS 1.2, kTLS, session tickets/resumption, 0-RTT, post-quantum key shares, client certificates,
revocation, other cipher suites and certificate types; other record sizes and flows (one
direction, the server's throughput as the subject), other in-flight windows, the write/read split
of the client's time; a real network, other blocking transports, many connections, other work on
the caller's thread; the cause of the 16 KiB gap (a hypothesis).
