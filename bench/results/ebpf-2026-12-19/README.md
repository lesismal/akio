# M15-T19: eBPF acceleration tuning (steering, sockmap, XDP)

**Status: measured on `gpu51` under `quiet.sh` in one day window on `2026-12-19`
(`13:12:31-13:16:42 +08:00` / `05:12:31-05:16:42 UTC` for the 5-round end-to-end A/B;
the `bpf_stats` program-time sample finished just before), and reported in
[report.md](report.md).** The DEV-PLAN row is **benchmarked yes, optimized yes**. This file is
the method and the reproduction.

## What is compared

- **base** = `dd1bf4fcf` (`main` before this task), **cur** = `ee9035b81` (the code commit:
  `perf(ebpf): trim steering, relay and XDP program paths`). The docs and this directory are
  added after that code commit.
- **The change** (all in `crates/akio-ebpf/src/ebpf.rs`, no public API change):
  `Steering::Hash` reads the port word directly from `sk_reuseport_md.data` and the IPv4
  source address with a 4-byte instead of 20-byte helper load; the non-shared hash tier puts
  the 251-entry slot table into the single value of an `ARRAY` map and reads it through a
  direct map-value pointer instead of `bpf_map_lookup_elem`; CPU steering uses AND for
  power-of-two thread counts; the relay verdict drops an always-taken branch; XDP cap/cost use
  one-instruction immediates when they fit.

## The harness

`tools/run.sh [rounds]` syncs `base` (a `git archive`) and `cur` to
`/root/m15-t19/src-{base,cur}` with `git`'s worktree unchanged, builds both with the shared
`/root/m15-t19/target` (sources are touched between the two builds so cargo cannot reuse the
base objects for cur), uploads these tools and runs `driver.sh` under
`/root/akio-bench/quiet.sh run`. `tools/run.sh fetch` copies `raw/` back and regenerates
`raw/summary.md`; `tools/run.sh clean` removes `/root/m15-t19`.

`driver.sh` runs 5 alternating rounds (even rounds swap the base/cur order) with `SECS=2`,
one row per measurement, appending to `raw/rows.tsv` (columns `round, tree, case, a, b, c`):

| Case | Harness | a / b / c |
|---|---|---|
| `steer-echo-cpu`, `steer-echo-hash` | `bench-server tcp` (4 epoll threads, CPUs 0–3, `AKIO_ACCEL=cpu\|hash`) + `echo-bench` 256 conns × 64 B, 8 threads on CPUs 4–7,12–15, 1 s warm-up | req/s / – / – |
| `steer-udp-hash` | `bench-server udp-dgram` (4 epoll threads, CPUs 0–3) + `echo-bench` 64 conns × 64 B, 8 threads, `udp`, 1 s warm-up | req/s / – / – |
| `socks-userspace`, `socks-sockmap` | `ebpf-bench socks <mode> 2 8 epoll` (2 I/O threads, 8 tunnels) | Gbit/s / CPU-s per GB / CPUs busy |
| `xdp-none`, `xdp-native`, `xdp-generic` | veth pair between `xbench-a`/`xbench-b`; a 2 s XDP limiter (`ebpf-bench xdp vb 2 <mode>`, or `sink` for none) + `ebpf-bench flood ... 2 12` from CPUs 4–15 | flood sent Mpps / dropped Mpps / passed Mpps |

80 rows (5 rounds × 2 trees × 8 cases) were written, `failed=0`. One earlier run (before the
positive-value check) had a zero base TCP row; the 80 rows in `raw/rows.tsv` are the final
clean run (`raw/status.txt`).

The connection-churn (`echo-bench connect`) workload is deliberately not in the end-to-end
table: its one-message connection loop fills the 64k loopback ephemeral ports with TIME_WAIT
entries in about two seconds and then later rows cannot connect. The new hash program's
per-call cost is measured instead by `tools/progstats.sh` (below).

## Program-time sample (`bpf_stats_enabled=1`)

`tools/progstats.sh` saves and restores `/proc/sys/kernel/bpf_stats_enabled`, loads each
program under the same `bench-server`/`ebpf-bench` workloads and writes `progstats.tsv`:
2 alternating rounds × 2 trees × 4 programs (`run_cnt`, `run_time_ns`).

- `akio_steer_cpu` / `akio_steer_hash`: a 1 s `udp-dgram` echo (`echo-bench ... 64 64 1 8 udp`)
  — every datagram goes through the reuseport program.
- `akio_relay`: a 4 s `ebpf-bench socks sockmap 4 8 epoll`, sampled at 2 s.
- `akio_xdp_limit`: a 4 s generic XDP limiter with a 2 s, 12-thread veth flood.

Summing both rounds, `akio_steer_hash` falls from **123.02 to 102.87 ns/call (−16.4%)**;
`akio_steer_cpu` 62.20→62.15, `akio_relay` 114.33→112.55 (−1.6%), `akio_xdp_limit`
130.04→130.41 ns/call (the last three are noise). `bpf_stats_enabled=1` adds per-run
accounting, so the end-to-end rows are measured with it off.

Hash-steering end-to-end throughput is placement-noisy: `Steering::Hash(SrcIpPort)` maps each
new client by its ephemeral port, and every `echo-bench` run has a fresh set of source ports.
Its paired TCP rows span 0.952–1.157 and UDP rows 0.791–0.976, which cannot resolve a
20 ns/call change. The deterministic CPU-steering control is 1.004 (0.972–1.017); the sockmap,
its userspace control, and the XDP rows are neutral. Details and full tables are in
[report.md](report.md) and `raw/summary.md`.

## Reproduce

```sh
bench/results/ebpf-2026-12-19/tools/run.sh 5
PROGSTATS=1 bench/results/ebpf-2026-12-19/tools/run.sh 5
bench/results/ebpf-2026-12-19/tools/run.sh fetch
bench/results/ebpf-2026-12-19/tools/run.sh clean
```

`run.sh` defaults: `BASE=dd1bf4fcf...`, `ROUNDS=5`, `SECS=2`, `HOST=root@192.168.1.3`,
`DIR=/root/m15-t19`; `PROGSTATS=1` adds a short second quiet window (it is not in the default
`run.sh` so end-to-end rows are never measured with `bpf_stats_enabled=1`).
