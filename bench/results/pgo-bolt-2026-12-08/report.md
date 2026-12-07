# M13-T19: PGO and BOLT on the HttpArena entry, HTTP/1 `baseline`

2026-12-08, the benchmark host (Ryzen 7 7800X3D, Linux 7.0.0-44, perf 7.0), under `quiet.sh run`,
the host otherwise idle (`raw/*.host`: nothing else above 20% of a CPU during any run). akio
`547a80a8`, the `akio-evloop` entry (event loops, epoll, mimalloc, fat LTO, `target-cpu=native`).
HttpArena `baseline` as in [M13-T15](../l2-misses-2026-12-07/report.md): 4096 connections, the three
request shapes (GET, POST with a length, POST chunked), servers on CPUs 0-3,8-11, gcannon on
4-7,12-15.

## Builds ([tools/t19.sh](tools/t19.sh), [tools/t19c.sh](tools/t19c.sh))

Built in a `rust:1.99-bookworm` container (rustc 1.99.1, the entry's own base image) with
`-C target-cpu=native -C link-arg=-Wl,--emit-relocs` (relocations kept for BOLT; the code is the
same), run from `debian:bookworm-slim` as the entry is.

- **plain**: the entry as it is.
- **pgo**: trained with an instrumented build (`-Cprofile-generate`) under 20 s of the same
  `baseline` load ([tools/train.sh](tools/train.sh), 17.3M requests), then built with
  `-Cprofile-use`. The training build adds to the entry's `main` only a thread that exits after
  30 s, so the profile is written at a normal exit (`panic = "abort"` and `docker stop` would lose
  it; LLVM's continuous mode left a truncated file). Only `main` mismatched the profile.
- **plain.bolt / pgo.bolt**: `llvm-bolt-16` (Debian bookworm) instrumentation of each build, trained
  the same way (the profile dumped every 5 s), then `-reorder-blocks=ext-tsp
  -reorder-functions=hfsort+ -split-functions -split-all-cold -icf=1`. This CPU records no branch
  stacks (`perf record -j` gives none), so BOLT's sampling mode was not an option. BOLT found a
  profile for 399 functions of plain (267 reordered, 114 KB hot split from 187 KB cold) and 307 of
  pgo; its dumps hold far fewer executions than the run made (`raw/bolt-opt-*.log`), so its numbers
  here are a lower bound.

Binary sizes: plain 7.9 MB, pgo 6.7 MB, plain.bolt 12.1 MB, pgo.bolt 11.3 MB.

## Results ([tools/ab.sh](tools/ab.sh): same run, three rounds, order rotated; [raw/counters.txt](raw/counters.txt))

| | plain | pgo | plain.bolt | pgo.bolt | viltrum |
|---|---:|---:|---:|---:|---:|
| req/s, round 1 | 1.0632M | 1.1113M | 1.0801M | 1.1117M | 1.1074M |
| req/s, round 2 | 1.0617M | 1.1133M | 1.0743M | 1.1126M | 1.1056M |
| req/s, round 3 | 1.0589M | 1.1108M | 1.0716M | 1.1095M | 1.1012M |
| **req/s, median** | **1.0617M** | **1.1113M** | **1.0743M** | **1.1117M** | **1.1056M** |
| against plain | 1.000 | **1.047** | 1.012 | 1.047 | 1.041 |
| against viltrum | 0.960 | **1.005** | 0.972 | 1.006 | 1.000 |
| user cycles per request | 5,123 | 3,807 | 4,667 | 3,811 | 3,875 |
| user instructions per request | 6,515 | 5,205 | 6,449 | 5,200 | 5,750 |
| kernel cycles per request | 31,169 | 30,880 | 31,210 | 30,851 | 30,999 |
| user L1i misses per request | 438 | 290 | 347 | 292 | 278 |
| user L2 misses per request | 20.9 | 20.0 | 20.9 | 20.2 | 11.8 |
| — instruction fills | 1.44 | 0.70 | 0.87 | 0.76 | 0.62 |
| — data reads | 19.7 | 19.3 | 19.7 | 19.2 | 11.2 |

Every round puts pgo and pgo.bolt first (within 0.15% of each other), then viltrum, plain.bolt and plain; the rounds of one build are within 0.6%.

## What this says

- **PGO closes the whole `baseline` gap to viltrum**: +4.7% req/s, 1.005× viltrum. User cycles per
  request drop by a quarter (5,123 → 3,807, viltrum 3,875), instructions by a fifth (6,515 → 5,205,
  fewer than viltrum's 5,750) and L1i misses by a third (438 → 290, viltrum 278). The gap was the
  code's size and layout (M13-T18's pipeline breakdown: fetch latency the largest part), and
  profile-guided inlining, block layout and hot/cold splitting remove it.
- **The data misses stay** (L2 data reads 19.3 against 11.2) and cost nothing measurable: with them,
  pgo matches viltrum. That confirms M13-T18's finding that the cache lines per request are not
  where the time goes; M13-T18's remaining items have nothing left to win on this profile.
- **BOLT alone gives +1.2%** and nothing on top of PGO, with the thin profile BOLT got here.
- **The profile is the benchmark's own**, trained and measured on `baseline`: an upper bound for
  this profile. A build trained on a mix of the HttpArena profiles (or on an application's real
  traffic) would give less here and may move the others; that is the next measurement before an
  entry ships with PGO.
- **For the library (M13-T16, M13-T17)**: PGO shows what layout and inlining can win, about 1,300
  user cycles per request on this path. By hand, the same comes from what PGO did: fewer and
  smaller copies of the request path, the cold parts out of line. Which functions PGO changed the
  most (inlining, splitting) is the list to start from.
