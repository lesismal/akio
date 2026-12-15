# A torrent's own storage directory or opener (M15-T34)

**Status: measured 2026-12-16 on the benchmark host in one quiet window; the numbers, the
window hygiene and the decision are in [report.md](report.md).** This file is the method and
the reproduction.

## What is compared

The DEV-PLAN row (section 4): **a torrent's own storage directory or opener** (ADR-196, akit
A286): `AddOptions::dir` (the directory a torrent's `FileStorage` is made below once its info
dictionary is known, instead of `ClientConfig::data_dir`) and `AddOptions::storage_opener`
(`StorageOpener`, `Arc<dyn Fn(&Info) -> Arc<dyn Storage>>`, for storage other than files).
Both feed the torrent's storage factory; `storage` wins over both, the opener over `dir`; the
opener is called once, under the torrent's lock, and must not block or call the torrent. The
row's left note: "None needed: chosen once per torrent."

- **Harness**: new example `crates/akio-bittorrent/examples/bt-storage-bench.rs`, one round
  per process, the two paths alternating order by round (odd rounds dir first):
  - **dir**: `AddOptions::dir = Some(a fresh directory)`; the client makes a `FileStorage`
    below it.
  - **opener**: `AddOptions::storage_opener = Some(|info| { calls += 1; FileStorage::new(dir,
    info) })`; the same `FileStorage`, made by the caller's closure, which counts its calls.
  Both make the same storage; only where it comes from differs.
- **add** (µs per add): `adds` (2000) small torrents (64 KiB, 16 KiB pieces, distinct info
  hashes), each into a fresh directory, added to one client; measured around the loop of
  `add_torrent` calls (the client is created before the timer). This is the per-torrent
  choice the feature adds.
- **rate** (MiB/s): one `mib` (256) MiB download, one seeder in memory and one leecher whose
  storage is the `FileStorage` below a fresh directory; the written file is checked to equal
  the payload; from `add_torrent` to complete.
- **opener-calls**: the opener closure's calls per round, expected `adds` + 1 (one per
  torrent: the `adds` of the add part and the download's torrent). The dir path's storage
  factory runs once per torrent too — it is what makes the `FileStorage`.
- The files go below `/dev/shm` on the host (tmpfs), so the storage plumbing, not the disk,
  is measured; on a machine without `/dev/shm`, the temp directory (or `BT_STORAGE_DIR`).
- **Metric**: the 7 round values (one process per round): medians for dir and opener, the
  ratio of the medians (opener / dir) and the median (min-max) of the 7 same-round ratios;
  the opener-call counts. Medians are `statistics.median` of the 7 rounds.
- **What "none needed" means**: the storage is chosen once per torrent — the storage factory
  runs when the info dictionary is known (at add, or when a magnet's info arrives) — so its
  cost is per torrent, not per piece or block; the opener is called once per torrent (counted
  here), and both paths make the same `FileStorage`, so the transfer is the same.

## Reproduce

One command, from the working machine to the benchmark host (192.168.1.3, `root`, key
`~/.ssh/id_ed25519_llm51`; `DIR=/root/t34`), in one `quiet.sh run` window:

```sh
bench/results/bittorrent-storage-2026-12-16/tools/run.sh 7
bench/results/bittorrent-storage-2026-12-16/tools/run.sh clean   # frees /root/t34 and /dev/shm/bt-storage-bench
```

It syncs the worktree, builds `bt-storage-bench`, runs `ROUNDS` (7) rounds of one process each
(`ADDS=2000`, `MIB=256`) pinned to CPUs 2-9 with `fit-llm` stopped for the window, fetches
`raw/runs.tsv`, `raw/round-<round>.log`, `raw/run.log`, `raw/before.txt` / `after.txt` (df on
`/` and `/dev/shm`, load, services), and writes the medians table (`tools/medians.py`) to
`raw/summary.md`. Locally:

```sh
cargo build --release -p akio-bittorrent --example bt-storage-bench
./target/release/examples/bt-storage-bench 1 2000 256
```

`quiet.sh` stops `fit-llm.service` and `gnome-remote-desktop` only: `qwen4.service` and its
`strata*` processes (the external LLM campaign) are not stopped. `on-host.sh` records per
round the load, the `fit-llm` and `qwen4` states, the strata processes' CPU ticks over the
round (`strata-cpu-pct`) and every other process's CPU over the round (`other-ms/s`, the
benchmark's own process and the harness shell aside); a round is marked `CONTENDED` when
`fit-llm` is active, or `qwen4` is active and the strata processes used more than 2% of a
core, or another process used more than 50 ms a second.

Numbers go into docs/BENCHMARKS.md and the DEV-PLAN row only from that host under `quiet.sh`
(docs/rules.md rule 17), never from a macOS or loaded host.

## What the row needs

The row said **benchmarked: no**, **optimized: no**, with "None needed: chosen once per
torrent." This run benchmarks the two paths: add 4.7 against 4.6 µs per torrent, download
2,398.2 against 2,411.7 MiB/s, the opener called 2,001 times in every round (2,000 adds + the
download's torrent, once per torrent), both paths making the same `FileStorage`. The row is
yes/yes: benchmarked from this run, optimized "none needed" (chosen once per torrent: one
factory call, microseconds, not per piece or block), with the not-measured list in its left.
