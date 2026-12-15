# A torrent's sequential download: in order against rarest first (M15-T32)

**Status: measured 2026-12-16 on the benchmark host in one quiet window; the numbers, the
window hygiene and the decision are in [report.md](report.md).** This file is the method and
the reproduction.

## What is compared

The DEV-PLAN row (section 4): **a torrent's sequential download, each file's bytes had**
(ADR-199, akit A320): `Torrent::set_sequential(bool)` / `AddOptions::sequential` and the
in-order piece pick, beside `Torrent::file_progress()` (each file's bytes in pieces had and
checked) and `Torrent::pieces()`. Its left note: "None needed when off (one `bool` per pick).
On, `bt-bench` in order against rarest first with one seeder; the cost in the swarm is the
caller's choice, as in fib."

The comparison: `crates/akio-bittorrent/examples/bt-bench.rs` (one seeder and one leecher in
memory, one fresh leecher per transfer, `threads=2`, TCP, plain) with two environment switches
added for this row, the same pattern as the T29 switches:

- **rarest first** (the default): the leecher's rarest-first pick, `AddOptions::sequential`
  off — the pick it made before ADR-199, plus one `bool` read per pick;
- **in order**: `BT_BENCH_SEQUENTIAL=1`, the leecher added with `AddOptions::sequential` (the
  in-order pick).
- `BT_BENCH_FILES=8` builds the 512 MiB payload as **8 equal files** (64 MiB, 256 KiB
  pieces) instead of one file, so the bench reports each file's bytes had: the leecher's
  `on_event` records when each file's last piece was verified (the time its bytes were all
  had), and at completion the bench prints how many files completed in index order, when file
  0's bytes were all had (percent of the transfer), and checks
  `Torrent::file_progress()` against the file lengths and times `file_progress()` per call on
  the completed torrent.

One `bt-bench` run per variant per round (8 transfers of 512 MiB: `512 8 tcp plain`), the
variant order alternating by round, CPUs 2-9, 7 rounds, one `quiet.sh` window; the same
torrent and file set for both variants. The metric is the bench's MiB/s (the median of the 8
transfers of a round), and the file order / `file_progress` numbers above; medians, per-round
ratios and ranges are in the report.

## Reproduce

One command, from the working machine to the benchmark host (192.168.1.3, `root`, key
`~/.ssh/id_ed25519_llm51`; `DIR=/root/s32`), in one `quiet.sh run` window:

```sh
bench/results/bittorrent-sequential-2026-12-16/tools/run.sh 7
bench/results/bittorrent-sequential-2026-12-16/tools/run.sh clean   # frees /root/s32
```

It syncs the worktree, builds `bt-bench`, runs the 7 rounds of `rarest` and `sequence`
(`BT_BENCH_FILES=8`, `BT_BENCH_SEQUENTIAL=1` for the latter) pinned to CPUs 2-9 with
`fit-llm` stopped for the window, fetches `raw/runs.tsv`, `raw/{rarest,sequence}-<round>.log`,
`raw/run.log`, `raw/before.txt` / `after.txt`, and writes the medians table
(`tools/medians.py`) to `raw/summary.md`. Locally:

```sh
cargo build --release -p akio-bittorrent --example bt-bench
BT_BENCH_FILES=8 ./target/release/examples/bt-bench 512 8 tcp plain
BT_BENCH_FILES=8 BT_BENCH_SEQUENTIAL=1 ./target/release/examples/bt-bench 512 8 tcp plain
```

`quiet.sh` stops `fit-llm.service` and `gnome-remote-desktop` only: `qwen4.service` and its
`strata*` processes (the external LLM campaign) are not stopped. `on-host.sh` records per run
the load, the `fit-llm` and `qwen4` states, and the strata processes' CPU ticks over the run
(`strata-cpu-pct`); a run is marked `CONTENDED` when `fit-llm` is active or `qwen4` is active
and the strata processes used more than 2% of a core.

Numbers go into docs/BENCHMARKS.md and the DEV-PLAN row only from that host under `quiet.sh`
(docs/rules.md rule 17), never from a macOS or loaded host.

## What the row needs

The row said **benchmarked: no**, **optimized: no**, with "None needed when off (one `bool` per
pick). On, `bt-bench` in order against rarest first with one seeder; the cost in the swarm is
the caller's choice, as in fib." This run benchmarks the in-order pick against rarest first
with one seeder: MiB/s 2,327.2 against 2,248.7 (+3.5%; same-round ratios 0.991-1.040, median
1.033 — one round (4) below 1, no in-order cost, a small gain), files completed in index
order 8/8 against 5/8, file 0's bytes all had at 16% against 100% of the transfer,
`file_progress()` 2.8 µs per call and every file's length in all 56 transfers on each side.
The row is yes/yes: benchmarked from this run, optimized "none needed" (when off, one `bool`
per pick; the rarest-first off path's 2,248.7 MiB/s is not directly comparable with T29's
single-file 2,145.7; the swarm cost is the caller's choice, not measured), with the
not-measured list in its left. Round medians are `statistics.median` of the 8 transfers (the
mean of the two middle values; bt-bench's printed median takes the upper middle — 2,254.9 vs
2,334.4 MiB/s for the medians of its 7 printed round medians, the same ratio 1.035).
