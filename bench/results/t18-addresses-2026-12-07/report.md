# M13-T18: the per-request addresses, and where the user cycles stall

2026-12-07/08, the benchmark host (Ryzen 7 7800X3D, Linux 7.0.0-44, perf 7.0), under
`quiet.sh run`, HttpArena `baseline` as in [M13-T15](../l2-misses-2026-12-07/report.md) (4096
connections, servers on CPUs 0-3,8-11, gcannon on 4-7,12-15). Builds: the `akio-evloop` entry
(event loops, epoll) on akio `be4786f4`.

**The host was not quiet.** Another session's whole-workspace `cargo test --test-threads=1` (a
pre-push run in `/root/akio-push-54266`, started about 23:09) ran through both measurements here;
`quiet.sh` does not stop it, and the counters taken per CPU count whatever runs on the server's
CPUs. The two rounds with 1.6-2.4 times the user instructions are its doing; the others agree with
M13-T15 within 3%. The conclusions below hold at that precision; a quiet rerun should confirm them
before they decide more than this item.

## 1. A/B: not reading `ConnInner`'s addresses per request

M13-T15 found a fifth of the user loads that wait on L2 in `req.peer` / `req.local`, which read the
last two lines of `ConnInner` (and its `attachment`) on every request. Three builds, four rounds of
20 s with the order rotated ([tools/t18ab.sh](tools/t18ab.sh), [raw/counters.txt](raw/counters.txt)):

- **a**: main `be4786f4`.
- **b**: the two lines removed (the addresses are not set at all: a bound, measurement only;
  [tools/variant-b.patch](tools/variant-b.patch)).
- **c**: the addresses read once in `on_open` (where the connection span already reads them) and
  kept in the `Session`, copied into each request ([tools/variant-c.patch](tools/variant-c.patch);
  `Session` 240 → 304 bytes).

| per request (median of 4) | a | b | c |
|---|---:|---:|---:|
| user L2 misses | 22.2 | 18.9 | 19.7 |
| — data reads | 20.1 | 16.9 | 17.7 |
| user cycles | 5,166 | 5,352 | 5,301 |
| user instructions | 6,621 | 6,722 | 6,751 |
| req/s | 1.056M | 1.046M | 1.044M |

| req/s by round | a | b | c |
|---|---:|---:|---:|
| r1 | 1.058M | 1.054M | 1.050M |
| r2 | 1.039M | 1.038M | 1.038M |
| r3 | 1.054M | 1.054M | 1.006M |
| r4 | 1.057M | 0.982M | 1.060M |

b's round 4 and c's round 3 ran with 1.6 and 2.4 times the user instructions on the server's CPUs
(something else ran there); the medians keep them out. Without them the three are within 0.5%.

The misses go (3.3 per request in b, 2.5 in c) and nothing else does: no fewer user cycles, no more
requests. **Not landed**: no gain, and every idle connection would carry 64 more bytes.

## 2. Where the cycles stall (Zen 4 `PipelineL1` / `PipelineL2`)

Two rounds alternating, akio `a` against viltrum, `perf stat --all-user -M PipelineL1,PipelineL2`
for 6 s and the same over user and kernel ([tools/t18td.sh](tools/t18td.sh), `raw/pipeline.*`).
Requests per second in these runs: akio 1.063M / 1.055M, viltrum 1.108M / 1.100M (0.958).

Share of dispatch slots, user space (mean of two rounds), and the same in cycles per request (user
cycles 5,166 against 3,897, from the A/B above and M13-T15):

| | akio | viltrum | akio cycles | viltrum cycles | difference |
|---|---:|---:|---:|---:|---:|
| frontend bound | 47.6% | 48.9% | 2,459 | 1,906 | +553 |
| — latency (fetch stalls) | 34.9% | 34.2% | 1,803 | 1,333 | +470 |
| — bandwidth | 12.8% | 14.7% | 661 | 573 | +88 |
| backend bound, memory | 14.2% | 11.2% | 734 | 436 | +298 |
| backend bound, CPU | 1.6% | 1.9% | 83 | 72 | +11 |
| retiring | 21.2% | 22.3% | 1,095 | 869 | +226 |
| bad speculation | 0.3% | 0.3% | 13 | 10 | +3 |
| SMT contention | 15.3% | 15.5% | 790 | 604 | +186 |

Over user and kernel together both servers look the same (frontend bound 64%, latency 52.5%,
retiring 15%): the kernel's network path, 31K of the 36K cycles per request, dominates either.

## What this means

- **The user-space gap of ~1,270 cycles per request is 3.5% of all the cycles a request costs**
  (36.5K), which is the 0.96-0.97 req/s ratio to viltrum. No user-space change can win more than
  that, and each part of it is under 1.5%.
- **The largest part is fetch latency (+470 cycles, 1.3% of a request)**: akio's code misses L1i
  1.5 times as often (M13-T15). That is code layout and size: M13-T16, M13-T17, and M13-T19 (PGO /
  BOLT, which measures what layout alone can give).
- **Memory stalls are +300 cycles (0.8%)**, spread over the dozen lines M13-T15 found. Removing
  the two address lines took 2.5-3.3 misses and no measurable cycles: each line is worth a few
  tens of cycles at most, below what a same-run A/B resolves (about ±0.5% here). The rest of
  M13-T18 (the connection table as a slab, `Session`'s fields on fewer lines) would each be in the
  same range unless several are combined.
- More instructions (+7%, +226 cycles) and SMT contention (+186, following the longer user path)
  make up the rest.
