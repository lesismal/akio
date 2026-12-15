# A torrent's sequential download: in order against rarest first (M15-T32)

Measured 2026-12-16 on the benchmark host (gpu51) in one quiet window (host clock
06:35:10-06:36:56; UTC 22:35:10-22:36:56): AMD Ryzen 7 7800X3D (8 cores / 16 threads), Linux
7.0.0-44-generic, 16 CPUs. akio tree at `9dd59cbf` (team/TM1/M15-T32; base `08f84d34` = the
T29 merge), `crates/akio-bittorrent/examples/bt-bench.rs` with the two switches added for this
row.

## What is compared

The DEV-PLAN row (section 4): **a torrent's sequential download, each file's bytes had**
(ADR-199, akit A320) — `Torrent::set_sequential(bool)` / `AddOptions::sequential` and the
in-order piece pick, beside `Torrent::file_progress()` (each file's bytes in pieces had and
checked) and `Torrent::pieces()`. Its left note: "None needed when off (one `bool` per pick).
On, `bt-bench` in order against rarest first with one seeder; the cost in the swarm is the
caller's choice, as in fib."

- **Harness**: `bt-bench` (one seeder and one leecher in memory, one fresh leecher per
  transfer, `threads=2`, TCP, plain), extended by environment switches only (the T29 pattern;
  with both unset it prints and behaves as before):
  - `BT_BENCH_SEQUENTIAL=1`: the leecher is added with `AddOptions::sequential = true`, the
    in-order pick; unset is the rarest-first pick it had before.
  - `BT_BENCH_FILES=8`: the 512 MiB payload becomes **8 equal files** (64 MiB = 256 pieces
    each, 256 KiB pieces) instead of one file, and the bench then reports per transfer, from
    the leecher's `PieceVerified` events, how many files had all their bytes in index order
    and at what percent of the transfer file 0's bytes were all had; at completion it
    checks `Torrent::file_progress()` against the file lengths and times `file_progress()`
    per call on the completed torrent.
- **Variants**: rarest first (sequential off: the pick before ADR-199 plus one `bool` read per
  pick) and in order (the switch on). The same 512 MiB payload and the same 8-file torrent;
  one seeder.
- **Run shape**: one `bt-bench` run per variant per round (`512 8 tcp plain`, 8 transfers of
  512 MiB in each), the variant order alternating by round (rarest first on odd rounds), CPUs
  2-9, 7 rounds, one `quiet.sh` run.
- **Metric**: MiB/s of one 512 MiB transfer (the bench prints each transfer and the median of
  the 8); per variant the median of the 7 round medians (a round median is the median of its
  8 transfers), the per-round ratio of those medians; the file order, file 0's completion and
  `file_progress()` over all 56 transfers per variant. `file_progress()` is measured on the
  completed torrent.

## Results

| Metric | rarest first | in order (sequential) | in order / rarest first |
|---|---:|---:|---:|
| MiB/s, median of the 7 round medians (min-max) | 2,248.7 (2,223.5-2,319.1) | 2,327.2 (2,297.2-2,351.5) | **1.035** |
| same-round ratio, median (min-max) | | | 1.033 (0.991-1.040) |
| files completed in index order, median of 56 (min-max) | 5 (3-6) of 8 | **8 (8-8) of 8** | |
| file 0's bytes all had, median % of the transfer (min-max) | 100 (99-100) | **16 (15-17)** | |
| `file_progress()` per call, µs, median (min-max) | 2.8 (2.8-2.9) | 2.8 (2.8-2.9) | |
| `file_progress()` returned every file's length | 56/56 | 56/56 | |

Round medians and medians of medians here are `statistics.median` throughout: a round median is
the median of its 8 transfers (the mean of the two middle values), and the MiB/s row is the
median of the 7 round medians. (`bt-bench` prints the upper middle of its 8 transfers instead;
the medians of its 7 printed round medians are 2,254.9 and 2,334.4 MiB/s — the same ratio
1.035 — and the raw logs keep both.) The same-round ratios are each round's in-order median
over that same round's rarest-first median: 1.034, 1.028, 1.033, 0.991, 1.024, 1.035, 1.040.

## Reading the numbers

- **Throughput with one seeder: in order is not slower.** The median of the round medians is
  2,327.2 MiB/s against 2,248.7 MiB/s (**+3.5%**), the same-round ratios 0.991-1.040 (median
  1.033; round 4 is the one below 1, at 0.991, the other six 1.024-1.040). There is no
  material in-order cost to report;
  the small gain is in its favour (the in-order pick reads the payload in order, which the
  seeder's and leecher's memory paths like). The cost of the in-order pick **in a swarm**
  (with many peers it spreads pieces less) is the caller's choice, as in fib (ADR-199) — not
  measured here.
- **Each file's bytes had.** In order completes the 8 files in index order in every one of
  the 56 transfers (8/8, 8-8), and file 0's bytes are all had at **16% of the transfer**
  (15-17, a file is 1/8 of the payload). Rarest first, with one seeder, picks randomly among
  equal-availability pieces (its first four random too), so files complete in index order in
  5 of 8 on average (3-6) and file 0 only at the end (100%, 99-100). That is what the
  sequential download is for: a file's bytes, in file order.
- **`file_progress()`**: on the completed 8-file torrent it returned every file's length in
  all 56 transfers on each side, at **2.8 µs per call** (8 files, 2048 pieces, walking each
  file's pieces under the torrent's lock once per call, as ADR-199 says). The same cost
  either pick, as expected: it reads the piece state, not the pick.
- **The off path**: rarest first is the same picker as before plus one `bool` read per pick
  (ADR-199); the rarest-first side here is that path: 2,248.7 MiB/s, 5/8 files in order, file
  0 at 100%, `file_progress()` 2.8 µs. That is the "None needed when off" evidence; there is
  no separate off-path cost to measure. Its 2,248.7 MiB/s is not directly comparable with
  T29's base 2,145.7 MiB/s, which was a single-file torrent (this one is 8 equal files).

## Not measured

- multi-seeder swarms (the cost in the swarm), peers with different piece states, choking
  across peers;
- other piece orders with the in-order pick (high-priority files, reader windows — the
  sequential tests cover a high-priority file first);
- real disk storage (in memory here), uTP, RC4, v2/hybrid torrents, magnets;
- files that are not a multiple of the piece length (the 8 files are exactly 256 pieces each),
  empty or padding files, pieces shared by two files;
- `file_progress()` during a download (measured on the completed torrent), the cost of
  `Torrent::pieces()`, turning sequential on or off;
- CPU per byte, other CPUs/architectures/OSes.

## Window hygiene

- `fit-llm` stopped for the window and inactive at every one of the 14 runs; `qwen4` active
  and its `strata*` processes used 0.00% of a core at 10 runs, 0.15% at 3 and 0.29% at 1 —
  all below the 2% threshold, so no CONTENDED marks (rule: `fit-llm` active OR (`qwen4` active
  AND strata > 2% of a core); the log records the ticks).
- Load: 1.43-2.78 (1-minute; the benchmark's own process, one `bt-bench` with its seeder and
  leecher), 0.57-1.28 (5-minute), 0.25-0.54 (15-minute); each run 6.8 s (bt-bench rebuilds
  the 512 MiB payload and its torrent at start, then 8 transfers, then the `file_progress()`
  timing).
- `df -h /` 50G before and 50G after removing `/root/s32`; `/dev/shm` empty throughout;
  `/root/s32` held the synced worktree and the target dir only.

## Decision and the row

Benchmarked: **yes** — in order against rarest first with one seeder: MiB/s 2,327.2 against
2,248.7 (+3.5%; same-round ratios 0.991-1.040, median 1.033, no cost), files completed in
index order 8/8 against
5/8, file 0's bytes all had at 16% against 100% of the transfer, `file_progress()` 2.8 µs
per call and every file's length in all 56 transfers on each side. Optimized: **none
needed** — when off (the rarest-first path) it is one `bool` per pick (ADR-199); when on, the
measured cost with one seeder is nil (in order is slightly faster; the off path's 2,248.7
MiB/s is not directly comparable with T29's single-file 2,145.7); the cost in a swarm is the
caller's choice and is not measured. The left note keeps that sentence and adds the
not-measured list.

## Provenance and raw data

- Measured tree `9dd59cbf` (team/TM1/M15-T32; base `08f84d34`):
  `crates/akio-bittorrent/examples/bt-bench.rs` (the two switches) and
  `bench/results/bittorrent-sequential-2026-12-16/` (this report, README, `tools/run.sh`,
  `on-host.sh`, `medians.py`).
- `raw/`: `runs.tsv` (variant, round, transfer, MiB/s, files in order, file 0's %, `file_progress`
  µs, ok), `rarest-<round>.log` and `sequence-<round>.log` (the bench output), `run.log`
  (window, host, commit; per run the load, `fit-llm`/`qwen4` states, strata CPU percent, wall
  ms, CONTENDED marks), `before.txt` / `after.txt`, `env.txt`, `window.log`, `summary.md`.
- One command from the working machine:
  `bench/results/bittorrent-sequential-2026-12-16/tools/run.sh 7`. The numbers are summarized
  in the "Sequential download (in order) against rarest first" section of
  [docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md).
