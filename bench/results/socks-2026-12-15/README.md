# SOCKS5 userspace TCP & UDP ASSOCIATE relay A/B (M15-T18)

**Status: measured 2026-12-14 on `gpu51` under `/root/akio-bench/quiet.sh run`.** The figures,
provenance, and analysis are in [report.md](report.md) and summarized in
[docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md) and
[docs/BENCHMARKS.zh-CN.md](../../../docs/BENCHMARKS.zh-CN.md).

## What is measured

Same-run before/after A/B of the `akio-socks` userspace relay (`crates/akio-socks/examples/socks-bench.rs`,
same binary source compiled against `before` `122bfb34` and `after` `66b8b471` in isolated target
directories with distinct SHA-256s):

- **Process isolation & SMT-safe pinning**: proxy pinned to CPUs `0–3` (SMT siblings `8–11` idle),
  shared `akio` upstream (TCP sink, TCP echo, UDP echo) + client load driver pinned to CPUs
  `4–7,12–15`. Exact proxy CPU time sampled from `/proc/<proxy_pid>/stat` strictly across each 3 s
  measurement window (after 0.5 s warm-up).
- **5 alternating rounds** (`before`/`after` order reversed each round), 9 workloads × 2 metrics
  (throughput + proxy CPU) = **180 TSV rows**, 0 `FAILED`, 0 UDP drops:
  - **TCP bulk** (4 proxy threads, 8 tunnels, 64 KiB writes): `epoll` and `io_uring`.
  - **TCP echo** (4 proxy threads, 32 tunnels): `64 B` ping-pong (`p1`) on `epoll`, `64 B` pipelined
    (`p16`) on `epoll` and `io_uring`, `1 KiB` pipelined (`p8`) on `epoll`.
  - **UDP ASSOCIATE** (1 TCP control + 4 UDP relay threads, 16 associations, 0 drops): `64 B` IPv4
    (`p1`), `1 KiB` IPv4 (`p4`), and `64 B` domain (`ATYP=3`, `p1`).

## Reproduce

One command from the working machine to the benchmark host (`gpu51`, `192.168.1.3`, `DIR=/root/t18`):

```sh
bench/results/socks-2026-12-15/tools/run.sh 5 3
bench/results/socks-2026-12-15/tools/run.sh clean   # frees /root/t18 on the host (rule 19)
```

## Raw files

- `raw/rows.tsv`: 180 TSV rows (`suite`, `case`, `variant`, `round`, `value`), 0 `FAILED`.
- `raw/run.log`: full `quiet.sh run` window output with binary SHA-256s, per-round load averages,
  and raw per-case metrics (including 0 UDP drops across all rounds).
- `raw/env.txt`: host kernel, CPU, Rust toolchain version, load average, and disk space.
- `raw/summary.md`: median table from `tools/bench/summarize.py` plus per-round ratio summary.
