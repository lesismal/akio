# BitTorrent peer filter, connection and dial bounds, disk queue, limits in place (M15-T29)

2026-12-16, the benchmark host (`gpu51`, `192.168.1.3`, AMD Ryzen 7 7800X3D, 8 cores / 16 threads,
Linux 7.0.0-44-generic), akio `29c2dffe`, one window under `/root/akio-bench/quiet.sh run`
(`gnome-remote-desktop.service` and `fit-llm.service` stopped, performance profile, all restored on
exit). The row had no benchmark for the client's peer filter, its connection and dial bounds, the
disk queue bound and limits changed in place (ADR-196, akit A284); it said the costs were a relaxed
load per block request and a compare-and-swap per dial, and the filter one call per connection or
dial.

**Answer: with those features switched on the throughput does not move.** `bt-bench` in memory
(512 MiB torrent, 8 transfers per row, 7 rounds, the same binary every row): base 2,145.7 MiB/s
(medians of the row medians); with an accept-all peer filter 2,137.2, with `max_conns=2`,
`max_half_open=1`, `max_peers_per_torrent=2` 2,142.8, with the leecher's limits and filter replaced
every 10 ms while the transfer ran 2,130.4 (193–197 `set_limits`/`set_filter` calls per row), all
three 2,155.3. The all-row median ratios are 0.9963 / 1.0081 / 0.9943 / 1.0014, but 15 of the 35
rows had another process using more than 50 ms/s (up to 896 ms/s, ~0.9 of a core) and it did not
land evenly: 2/7 base, 2/7 filter, 4/7 bounds, 4/7 inplace, 3/7 all. Excluding every round in
which base or the variant is contended, the median ratios are filter **0.9984** (n=4),
bounds **0.9901** (n=2), inplace **0.9873** (n=2), all **1.0014** (n=3) — the no-cost conclusion
rests on these; the all-row bounds 1.0081 and inplace 0.9943 are biased by contended rows (bounds
even changes sign). Nothing is a visible regression, and the switches demonstrably ran (below).
**The measured cost is a relaxed load per block request (the disk queue bound), one
compare-and-swap per dial, two relaxed loads per connection attempt and one filter call per
connection or dial — none of them per byte or per piece. "None needed" for throughput, as the row
said.**

## What is measured

- **Harness.** `crates/akio-bittorrent/examples/bt-bench.rs` (same args `[MiB] [rounds]
  [tcp|utp] [plain|rc4]`; one seeder and one leecher in this process, the torrent in memory
  (`MemoryStorage`), a fresh leecher per transfer), extended by environment switches only, so the
  exact same binary runs every variant:
  - `BT_BENCH_FILTER=1`: an accept-all `PeerFilter` in `ClientConfig::filter`; its closure counts
    its calls and the count is printed per round.
  - `BT_BENCH_BOUNDS=1`: `max_conns=2`, `max_half_open=1`, `max_peers_per_torrent=2` in
    `ClientConfig` — enough for this one-peer swarm, so every check runs but none refuses; the
    client's `limits()` is printed at start (the seed's: `max_conns=2 max_half_open=1
    max_peers_per_torrent=2 disk_queue_bytes=67108864`).
  - `BT_BENCH_INPLACE=1`: while each transfer runs, a thread on the leecher calls
    `Client::set_limits` (max_conns 2↔3, max_half_open 1↔2, disk_queue_bytes 64↔96 MiB) and
    `Client::set_filter` (an accept-all filter again) every 10 ms, and the bench prints how many
    changes it made per round.
  - `BT_BENCH_DISK_QUEUE=<bytes>`: the disk queue bound (not used here: 64 MiB is the default).
  - Variants: `base` (nothing), `filter`, `bounds`, `inplace`, `all` (all three); 7 rounds, the
    five variants rotating their order every round.
- **Load.** One 512 MiB torrent, 256 KiB pieces, TCP, no encryption
  (`bt-bench 512 8 tcp plain`), 8 transfers per row (each a fresh leecher against the one seeder),
  5 variants × 7 rounds = 35 rows. The metric is the bench's own MiB/s (median of the 8 transfers
  per row; the row's 8 values are in `raw/rows.tsv`), and `variant/base` as the median of the
  per-round ratios with its range. Host: load average 0.85–2.30 in the rows (the bench's own
  threads and whatever else the "other" figure below saw, which reached ~0.9 of a core); a fresh
  process per row.
- **What the switches did** (from the bench's own prints, in `raw/bench-output.log` and
  `raw/rows.tsv`): the filter closure was called 48–50 times per row (≈6 per transfer, one dial and
  its connection among them — the closure's count) and 218–223 times in `inplace` (the re-applied
  filter), 265–271 in `all`; the seed read back `max_conns=2 max_half_open=1
  max_peers_per_torrent=2` in `bounds` and `all`; the in-place thread made 193–197 (inplace) /
  192–197 (all) `set_limits`+`set_filter` changes per row (24–25 per transfer) while the transfers
  were running; the one dial per transfer ran under `max_half_open=1` and the one connection under
  `max_conns=2` (the transfers completed and verified).
- **Contention.** "other" is every other process's CPU (`/proc/<pid>/stat`, utime+stime; the
  benchmark's own pid excluded; the driver's own short-lived commands do not appear in it — they
  are not present in both snapshots — while its long-lived shell does): 6–896 ms/s, 15 of 35 rows
  over the 50 ms/s threshold, by variant 2/7 base, 2/7 filter, 4/7 bounds, 4/7 inplace, 3/7 all
  (marked `contended` in `raw/rows.tsv`). "engine" is the qwen/strata processes' own CPU:
  0.0–1.5 ms/s throughout. The spikes are not the engine, and the metric does not name their
  source. The variants rotate every round, but contention did not land evenly (the counts above),
  so the all-row ratios are biased: **bounds' all-row ratio (1.0081) changes sign against its
  uncontended ratio (0.9901)**, and inplace's 0.9943 is 0.9873 on the uncontended pairs. Both
  the all-row and the uncontended-pair ratios are reported.

## Results

| variant | median MiB/s (range of the row medians) | all-row ratio vs base, median (range) | contended rows | uncontended rows: ratio vs base, median (n); the values | filter calls per row | in-place changes per row |
|---|---:|---:|---:|---|---:|---:|
| base | 2,145.7 (2,122.8–2,171.3) | – | 2/7 | – | 0 | 0 |
| filter | 2,137.2 (2,131.4–2,169.3) | 0.9963 (0.9816–1.0210) | 2/7 | **0.9984** (4): 0.9816, 1.0210, 0.9963, 1.0006 | 48–50 | 0 |
| bounds | 2,142.8 (2,129.0–2,186.0) | 1.0081 (0.9815–1.0167) | 4/7 | **0.9901** (2): 0.9815, 0.9986 | 0 | 0 |
| inplace | 2,130.4 (2,100.1–2,174.6) | 0.9943 (0.9702–1.0118) | 4/7 | **0.9873** (2): 0.9702, 1.0045 | 218–223 | 193–197 |
| all | 2,155.3 (2,104.5–2,174.4) | 1.0014 (0.9809–1.0105) | 3/7 | **1.0014** (3): 1.0014, 1.0042, 0.9977 | 265–271 | 192–197 |

A pair is uncontended when neither base nor the variant in that round is marked `contended`
("other" over 50 ms/s). The all-row ratios are the median over all 7 rounds and are biased by
contended rows (bounds and inplace: see Reading); the uncontended-pair ratios are the ones the
conclusion rests on. The per-round ratios of the uncontended pairs span **0.9702–1.0210**
(−2.98% to +2.10%), the row-median ratios 0.993–1.005. 56 transfers per variant in total; the
medians of all 56 transfers are 2,132.4 / 2,132.8 / 2,140.4 / 2,121.6 / 2,132.3 MiB/s. The rows
and their 8 transfers each are in [raw/rows.tsv](raw/rows.tsv) ·
[raw/bench-output.log](raw/bench-output.log).

## Reading

- **No throughput cost, on the uncontended pairs**: the median ratios excluding the rounds where
  base or the variant was contended are 0.9984 (filter, n=4), 0.9901 (bounds, n=2), 0.9873
  (inplace, n=2) and 1.0014 (all, n=3), i.e. −1.3% to +0.1%; the all-row medians (0.9963, 1.0081,
  0.9943, 1.0014) are biased by contended rows, bounds' all-row ratio changing sign. The
  per-round ratios of the uncontended pairs span 0.9702–1.0210 (−2.98% to +2.10%) and the
  row-median ratios 0.993–1.005 (the ±2.1% figure is not the run's spread: it is only the top of
  the per-round range). There is no visible regression to report as a finding.
- **The cost is where the source puts it**: the disk queue bound is `disk_queued.load(Relaxed) >=
  disk_queue_bytes.load(Relaxed)` (two relaxed loads) per block request in the request scheduler;
  a dial is `reserve_dial`'s compare-and-swap loop (the default 32 and the tight 1 both allow this
  one dial) plus two relaxed loads; a connection attempt checks `conns < max_conns` (two relaxed
  loads); the filter is a `RwLock` read, an `Arc` clone and one `catch_unwind`ed call **per
  connection or dial**, not per block or per piece. None of those is per byte, so a 2 GiB/s
  throughput cannot resolve them; they are the right constant per operation and no cheaper form
  is obvious, hence "none needed".
- **Limits in place** cost a store per changed field and a `refilter` walk of the connected peers
  per `set_filter`; 24–25 changes per transfer leave the throughput unchanged.
- **Where the numbers come from**: an in-memory torrent (`MemoryStorage`), so it is the peer wire
  and block-request path being measured, not a disk. The disk queue bound's cost is the two
  relaxed loads in the block-request path; the bound itself (64 MiB default) never filled — a
  smaller `BT_BENCH_DISK_QUEUE` would throttle requests by design, which is the bound working,
  not a cost.

## Not measured

- **Real disk I/O** and the disk queue bound filling: with `MemoryStorage` the pieces are
  hash-checked and written in memory; a file-storage run with a small `BT_BENCH_DISK_QUEUE`
  would show the bound throttling requests, and the cost of the queue's accounting under a real
  disk is not measured here.
- **Many peers/connections at once** (this swarm is one seeder and one leecher: one dial, one
  connection per transfer), so the bounds are exercised and allowed but never refuse; the
  refusal paths, `max_peers_per_torrent` holding back a swarm, dial retries under `max_half_open`
  and the per-connection filter's rejection path are not measured.
- **Per-dial / per-connection latency** (connect time with and without the filter and the bounds)
  and `refilter` cost with many connected peers.
- **A client on the caller's engine** (the `engine` field), uTP/µTP and encryption variants (the
  T26 numbers cover them), the `stats()` call, and any other disk-queue bound value.

## Reproducing

`bench/results/bittorrent-limits-2026-12-16/tools/run.sh` runs the 7 rounds under `quiet.sh`
(`ROUNDS=7 ARGS="512 8 tcp plain"`, the same binary `$W/t/release/examples/bt-bench` every row,
the environment switches on per variant); the raw rows
([raw/rows.tsv](raw/rows.tsv): round, load average, variant, the client's `limits()` readback,
median MiB/s, the 8 transfer values, in-place changes, filter calls, other processes' ms/s, engine
ms/s, contended), the environment ([raw/env.txt](raw/env.txt): host, kernel, CPUs, load, df,
commit, binary hash), the bench's per-row output ([raw/bench-output.log](raw/bench-output.log)) and
the window's `quiet.sh` log ([raw/quiet.log](raw/quiet.log)) are next to this file. An earlier
window used a machine-wide busy figure (/proc/stat) for "other" which the per-CPU jiffy rounding
made unusable (its difference could be negative); its rows are not kept. Two other runs launched
from an ssh session with `(nohup … &)` died after some rows — the bench had printed its line, no
row was written, the shell reported nothing and `quiet.sh` restored — until the driver was started
with `setsid nohup … < /dev/null` and the host was left alone while it ran (that run finished,
with the `done` file); the rows of the lost runs are not kept. The host's `/root/m15t29`
(Rust target, binaries, run directories) was removed at close; no system package was installed.
