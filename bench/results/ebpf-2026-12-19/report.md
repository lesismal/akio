# M15-T19: eBPF acceleration tuning (steering, sockmap, XDP)

**Decision: the eBPF `Steering::Hash` program is cheaper and is adopted; the other program
trims are neutral and are kept only because they shorten the program. DEV-PLAN row is `yes` /
`yes`.**

The same-run A/B ran on `gpu51` (Ryzen 7 7800X3D, Linux `7.0.0-44-generic`, root) under
`quiet.sh`, `2026-12-19 13:12:31-13:16:42 +08:00` (`05:12:31-05:16:42 UTC`): **base**
`dd1bf4fcf` (`main`) against **cur** `ee9035b81` (the code commit; the docs and this report
come after it). The 5 alternating rounds are 2 s each (TCP and UDP echo get a 1 s warm-up):
`5 × 2 trees × 8 cases = 80` rows, `0` failed (`raw/rows.tsv`, `raw/status.txt`). The
per-program samples (`raw/progstats.tsv`) ran before that window with
`kernel.bpf_stats_enabled=1` for the duration of the sample only; its previous value is
restored by the script.

## What was tuned

All in `crates/akio-ebpf/src/ebpf.rs` (no public API change):

- **`Steering::Hash` eBPF program**: reads the 4-byte source/destination port word directly
  from the `sk_reuseport_md.data` pointer (direct packet access) instead of a
  `bpf_skb_load_bytes_relative` call, reads the 4-byte IPv4 source address instead of the
  20-byte header, and in the non-shared tier keeps the 251-entry slot table in the single
  value of an `ARRAY` map, read through a direct map-value pointer instead of a
  `bpf_map_lookup_elem` call. The shared tier keeps its pinned per-slot map and gets the same
  direct port/IP path. The hash and `expected_index` are unchanged.
- **`Steering::Cpu`**: an AND instead of a modulo when the thread count is a power of two.
- **Sockmap relay verdict**: drops an always-taken branch (the helper's SK_PASS and SK_DROP
  both end in SK_PASS).
- **XDP rate limiter**: cap/cost use one-instruction immediates when they fit an `i32`.

Tests: `AKIO_TEST_EXPECT_EBPF=1 cargo test -p akio-ebpf` passed (`24` unit with `1`
ignored, `9` linux, `5` shared, `5` xdp — `raw/tests-akio-ebpf.log`), and
`cargo test -p akio --test ebpf` passed (`7`, `raw/tests-akio-engine-ebpf.log`). Local
`cargo test -p akio-ebpf`, `cargo clippy -p akio-ebpf --all-targets -- -D warnings` and a
`x86_64-unknown-linux-gnu` check/clippy of the same crate pass too.

## Results: eBPF program time (`bpf_stats_enabled=1`)

Sum of `run_time_ns / run_cnt` over both alternating rounds; each program was loaded by the
base or cur `bench-server` and driven by the same workload:

| Program | calls base / cur | base ns/call | cur ns/call | cur / base |
|---|---:|---:|---:|---:|
| `akio_steer_hash` (UDP echo) | 1,553,032 / 1,388,936 | 123.02 | **102.87** | **0.836 (−16.4%)** |
| `akio_steer_cpu` (UDP echo) | 1,558,480 / 1,545,544 | 62.20 | 62.15 | 0.999 |
| `akio_relay` (socks sockmap) | 2,103,359 / 2,169,253 | 114.33 | 112.55 | 0.984 |
| `akio_xdp_limit` (generic veth flood) | 20,020,721 / 20,166,640 | 130.04 | 130.41 | 1.003 |

The UDP connectionless echo selects a socket for every datagram, so `akio_steer_hash` runs
~0.7–0.8 M times per 1 s sample; the XDP sample runs ~10 M times per 2 s sample. The
16.4% steering-hash reduction is consistent in both rounds (base 126.36 / 119.77 ns, cur
103.27 / 102.48 ns); the CPU-steering, relay and XDP differences are within the round-to-round
noise (relay −1.6%, XDP +0.3%).

## Results: end-to-end

The numbers are medians of 5 rounds; the paired ratio is the median of the per-round
`cur/base` ratios (min-max). Cases: TCP echo (`bench-server tcp`, 4 epoll threads on CPUs
0–3; `echo-bench` 256 conns × 64 B, 8 threads on CPUs 4–7,12–15); UDP echo
(`bench-server udp-dgram`, same CPUs; `echo-bench` 64 conns × 64 B, 8 threads); SOCKS upload
(`ebpf-bench socks`, 8 tunnels, 2 epoll I/O threads); XDP flood (veth pair between network
namespaces, 12 threads on CPUs 4–15; `sent` is the sender rate, `dropped` the native/generic
limiter's rate).

| Case | a: base median | a: cur median | paired cur/base (min-max) |
|---|---:|---:|---:|
| steer-echo-cpu (req/s) | 731,183 | 732,481 | 1.004 (0.972–1.017) |
| steer-echo-hash (req/s) | 657,199 | 692,826 | 1.069 (0.952–1.157) |
| steer-udp-hash (req/s) | 954,928 | 886,798 | 0.941 (0.791–0.976) |
| socks-userspace (Gbit/s) | 61.70 | 61.46 | 1.001 (0.996–1.003) |
| socks-sockmap (Gbit/s) | 219.98 | 219.55 | 1.002 (0.983–1.003) |
| xdp-none sent (Mpps) | 3.993 | 3.993 | 0.999 (0.986–1.015) |
| xdp-native sent (Mpps) | 6.003 | 5.966 | 0.994 (0.979–1.021) |
| xdp-native dropped (Mpps) | 1.756 | 1.759 | 0.999 (0.994–1.006) |
| xdp-generic sent (Mpps) | 4.736 | 4.718 | 0.996 (0.991–1.001) |
| xdp-generic dropped (Mpps) | 3.934 | 3.915 | 0.996 (0.989–1.000) |

Other columns from `raw/summary.md`: the sockmap's CPU-s/GB median is 0.42 base / 0.43 cur
(paired median 1.000, range 1.000–1.119 — the one 0.47 row is round 5); the userspace relay
is 0.40 / 0.40. `xdp-none` passes 1.497 / 1.495 Mpps to the sink; native/generic pass 0.000
Mpps (the limiter's rate is 1 packet/s and its buckets are per CPU).

**Reading the hash-steering rows.** With `Steering::Hash(SrcIpPort)` the server picks a
thread by the client's ephemeral source port, and every `echo-bench` run creates a new set of
clients. The resulting thread load varies run to run, so the base/cur hash rows are not
comparable at the few-ns-per-call scale: the TCP numbers span 0.952–1.157 and the UDP ones
0.791–0.976 (one round returned 0 for a base TCP run before the driver's positive-value
check was tightened; the zero row is not in the final file). They are still in `rows.tsv` as
observed, but are not used to claim a throughput change. The deterministic control, CPU
steering, is stable (1.004, 0.972–1.017); the sockmap and XDP rows are likewise unchanged.
The program-time table above is the sensitive measurement of the optimization: a 20.15 ns
per-call saving is ~0.4% of the four server threads' CPU at the ~0.9 M datagram/s UDP rate,
below the per-round placement noise.

The connection-churn mode is not part of the data: thousands of one-message connections per
second fill the 64k loopback ephemeral ports with TIME_WAIT entries, and later rows then fail
to connect even with `tcp_tw_reuse=1`. Program cost on that path is measured through
`bpf_stats` on the UDP datagram workload instead.

## Files

- `raw/rows.tsv` — 80 end-to-end rows (columns: round, tree, case, a, b, c).
- `raw/progstats.tsv` — 2 rounds × 2 trees × 4 programs, `run_cnt` and `run_time_ns`.
- `raw/summary.md` — medians and paired ratios, from `tools/medians.py`.
- `raw/tests-akio-ebpf.log`, `raw/tests-akio-engine-ebpf.log` — Linux test logs on gpu51.
- `raw/base.sha`, `raw/cur.sha`, `raw/binaries.sha256`, `raw/meta.txt`, `raw/status.txt`,
  `raw/before.txt`, `raw/after.txt`, `raw/host-after-clean.txt`.
- `tools/run.sh`, `tools/on-host-build.sh`, `tools/driver.sh`, `tools/progstats.sh`,
  `tools/medians.py`, `tools/progstat.py` — reproduction (see [README.md](README.md)).

## Not measured

Real-NIC RSS placement (gpu51's NICs are down, as in the 2026-11-18 run), the shared-steering
migration path's per-connection cost, cBPF (the unprivileged tier) cost, TLS / kTLS traffic,
AF_XDP, and IPv6 traffic for the new direct port read (the VM unit test covers IPv6 and IPv4
options; the kernel data path was not timed separately).
