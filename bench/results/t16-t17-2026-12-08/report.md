# M13-T16 + M13-T17 measured: HttpArena `baseline`, before and after

2026-12-08, the benchmark host (Ryzen 7 7800X3D, Linux 7.0.0-44, perf 7.0), under `quiet.sh run`.
The A/B started only after the host had gone quiet: no `cargo test` process and load average below 1.5 for
two minutes (it waited 1 h 21 min for another session's workspace test run). `raw/ab/*.host`: during
two runs (new-pgo round 1, old-pgo round 2) a short `fit-llm` process was running; neither run is
off its build's other rounds.

The HttpArena `akio-evloop` entry (event loops, epoll, mimalloc, fat LTO, `target-cpu=native`),
built from two akio commits:

- **old**: `547a80a8`, before M13-T16 (`2ab5b20f`, cold paths out of the HTTP/1 hot path) and
  M13-T17 (`8cd3c13d`, a smaller HTTP/1 hot path);
- **new**: `d1565ea0`, after both.

Each is built plain and with PGO trained on `baseline` itself, as in
[M13-T19](../pgo-bolt-2026-12-08/report.md): an instrumented build ran 20 s under the same load
([tools/train.sh](tools/train.sh); old 15.4M requests, new 17.1M), then the build used the merged
profile ([tools/t20.sh](tools/t20.sh)). Only `main` (where the training build adds its exit thread)
mismatched the profile. Binary sizes: old-plain 6.13 MB, new-plain 6.13 MB, old-pgo 5.28 MB,
new-pgo 5.25 MB.

HttpArena `baseline` as in [M13-T15](../l2-misses-2026-12-07/report.md): 4096 connections, the
three request shapes (GET, POST with a length, POST chunked), servers on CPUs 0-3,8-11, gcannon on
4-7,12-15, 20 s per run.

## Results ([tools/ab.sh](tools/ab.sh): same run, three rounds, order rotated; [raw/counters.txt](raw/counters.txt))

| | old-plain | new-plain | old-pgo | new-pgo | viltrum |
|---|---:|---:|---:|---:|---:|
| req/s, round 1 | 1.0465M | 1.0657M | 1.1088M | 1.1045M | 1.1002M |
| req/s, round 2 | 1.0589M | 1.0665M | 1.1089M | 1.1019M | 1.1035M |
| req/s, round 3 | 1.0612M | 1.0573M | 1.1073M | 1.1079M | 1.0945M |
| **req/s, median** | **1.0589M** | **1.0657M** | **1.1088M** | **1.1045M** | **1.1002M** |
| new against old | | **1.006** | | **0.996** | |
| against viltrum | 0.962 | 0.969 | 1.008 | 1.004 | 1.000 |
| user cycles per request | 5,092 | 4,930 | 3,774 | 3,904 | 3,879 |
| user instructions per request | 6,542 | 6,545 | 5,210 | 5,338 | 5,763 |
| kernel cycles per request | 31,305 | 31,249 | 30,995 | 30,978 | 31,140 |
| user L1i misses per request | 427 | 424 | 291 | 299 | 282 |
| user L2 misses per request | 21.1 | 22.0 | 20.4 | 19.5 | 12.8 |
| — instruction fills | 1.69 | 1.29 | 0.95 | 0.83 | 0.66 |
| — data reads | 19.4 | 20.3 | 19.4 | 18.9 | 11.7 |

New against old, round by round: plain 1.018, 1.007, 0.996 (mean 1.007); PGO 0.996, 0.994, 1.001
(mean 0.997).

## What this says

- **Plain, T16 + T17 give +0.6% req/s** (0.962× → 0.969× viltrum), within the rounds' spread
  (old-plain's own rounds span 1.4%). User cycles per request drop 3.2% (5,092 → 4,930). That is a
  real change, but user space is only about 14% of a request's 36K cycles (the kernel's 31K are
  unchanged), so it shows up as 0.5% of the total.
- **Code size alone did not change what the CPU fetches**: the user instructions per request are
  unchanged (6,542 → 6,545) and so are the L1i misses (427 → 424). The request path's functions are
  smaller in bytes, but the bytes run per request are the same; the cold code that was moved out of
  line was being jumped over, not fetched. The cycles saved come from the smaller stack frames and
  the copies M13-T17 removed (`Context`, the request cell), not from the instruction cache.
- **With PGO, T16 + T17 give nothing** (−0.4% req/s, within noise) and cost 128 instructions and
  130 user cycles per request (3,774 → 3,904). PGO already moves cold code out and picks what to
  inline; the hand-placed `#[inline(never)]` / `#[cold]` boundaries take some of those choices
  away from it (the request path's calls that PGO would inline now stay calls).
- **The gap to viltrum is still the one PGO closes** (M13-T19): 1,050 user cycles, 780 instructions
  and 140 L1i misses per request plain, all gone with PGO. Steps 2 and 3 by hand recovered 160
  cycles of it, about an eighth. Getting the rest by hand would mean what PGO did: inlining across
  the request path, block layout by execution counts; the L1i misses do not move until the
  instructions run per request do.
- **Nothing here argues for reverting** T16 or T17: plain gains a little, PGO loses within noise,
  and their other gains (smaller frames for handlers, `process`'s frame 0xea8 → 0x88 bytes) are
  outside what `baseline` measures. `pipelined` and the io_uring event loops were not measured here.
