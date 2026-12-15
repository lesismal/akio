# A torrent's own storage directory or opener (M15-T34)

Measured 2026-12-16 on the benchmark host (gpu51) in one quiet window (host clock
07:30:38-07:31:08; UTC 23:30:38-23:31:08): AMD Ryzen 7 7800X3D (8 cores / 16 threads), Linux
7.0.0-44-generic, 16 CPUs. akio tree at `d74feb4e` (team/TM1/M15-T34; base `907aa4db` = the
T32 merge), `crates/akio-bittorrent/examples/bt-storage-bench.rs`.

## What is compared

The DEV-PLAN row (section 4): **a torrent's own storage directory or opener** (ADR-196, akit
A286): `AddOptions::dir` (the directory a torrent's `FileStorage` is made below once its info
dictionary is known, instead of `ClientConfig::data_dir`) and `AddOptions::storage_opener`
(`StorageOpener`, `Arc<dyn Fn(&Info) -> Arc<dyn Storage>>`). Both feed the torrent's storage
factory; `storage` wins over both, the opener over `dir`; the opener is called once, under the
torrent's lock. Its left note: "None needed: chosen once per torrent."

- **dir**: `AddOptions::dir = Some(a fresh directory)`; the client's storage factory makes a
  `FileStorage` below it.
- **opener**: `AddOptions::storage_opener = Some(|info| { calls += 1; FileStorage::new(dir,
  info) })`; the same `FileStorage`, made by the caller's closure, which counts its calls.
- Same payload and torrent for both paths (one file of 256 MiB, 256 KiB pieces), one seeder
  in memory, the leecher's files below `/dev/shm` (tmpfs), so the storage plumbing — not the
  disk — is measured. One process per round, the paths alternating order by round (odd
  rounds dir first), CPUs 2-9, 7 rounds.
- **add** (µs per add): 2000 small torrents (64 KiB, 16 KiB pieces, distinct info hashes),
  each into a fresh directory, added to one client; timed around the loop of `add_torrent`
  calls (the client is created before the timer). Separate from the download.
- **rate** (MiB/s): one 256 MiB download into the `FileStorage` below a fresh directory,
  from `add_torrent` to complete; the written file is checked to equal the payload.
- **opener-calls**: the closure's calls in the round, expected 2001 = 2000 adds + the
  download's torrent (one per torrent); the harness fails if it is not.

## Results

Medians and min-max of the 7 rounds; `medians opener/dir` is the ratio of the two medians, and
the last column the median (min-max) of the 7 same-round ratios (`opener / dir`).

| Part | dir median (min-max) | opener median (min-max) | medians opener/dir | same-round opener/dir, median (min-max) |
|---|---:|---:|---:|---:|
| add, µs per torrent | 4.7 (4.6-4.8) | 4.6 (4.6-4.8) | **0.979** | 0.979 (0.958-1.043) |
| rate, MiB/s | 2,398.2 (2,274.8-2,474.8) | 2,411.7 (2,308.4-2,452.1) | **1.006** | 0.998 (0.938-1.060) |
| opener calls (expected adds + 1) | – | 2,001 in all 7 rounds | – | – |

## Reading the numbers

- **The choice is once per torrent.** The opener was called 2,001 times in every one of the 7
  rounds — the 2000 small torrents and the download's torrent, once each — and the dir path
  uses the same per-torrent storage factory (it makes the `FileStorage`). The storage is
  chosen when the info dictionary is known (at add here, or when a magnet's info arrives); it
  is not a per-piece or per-block decision.
- **`add`: 4.7 against 4.6 µs per torrent** (medians ratio 0.979; same-round 0.958-1.043,
  median 0.979). That is a ~5 µs operation: the difference is at its noise level and no
  material difference is to report. Both paths make the same `FileStorage` (constructing it
  builds the paths; files are opened on first write), and add the same state; the one
  difference is the closure call against the factory's directory closure.
- **`rate`: 2,398.2 against 2,411.7 MiB/s** (medians ratio 1.006; same-round 0.938-1.060,
  median 0.998): the same `FileStorage` underneath, the same 256 MiB payload, one seeder over
  loopback, files on tmpfs — the transfer is the same within the round-to-round spread; no
  material difference.
- **"None needed"**: the storage choice costs one factory call per torrent (microseconds, at
  add or when a magnet's info arrives), not per piece or block, and with the same storage the
  transfer is the same (the measured `rate` difference and the `add` difference are within
  the spread).

## Not measured

- real disk (files below tmpfs here); other storage kinds (other filesystems or a custom
  `Storage` beyond `FileStorage`);
- the precedence `storage` > `storage_opener` > `dir` (by construction; `tests/storage_dir.rs`
  covers the dir and opener paths), and `AddOptions::storage` with an opener;
- magnet links (the info arrives later and the factory runs then; the benchmark adds
  torrents with known info; the tests cover the magnet path);
- many concurrent active torrents (the 2000 adds here are idle, without peers) and a real
  swarm; memory per torrent (the `FileStorage` is lazy: no files are created at add);
- other CPUs, architectures or OSes; the opener running under the torrent's lock with other
  threads contending for it.

## Window hygiene

- `fit-llm` stopped for the window and inactive at every round; `qwen4` active and its
  `strata*` processes used 0.00% of a core at every round; every other process used 0.0-27.8
  ms a second (the limit 50 for a CONTENDED mark) — no round marked CONTENDED.
- Load: 0.70-0.87 (1-minute), 0.67-0.72 (5-minute), 0.39-0.42 (15-minute); each round 1.8 s.
- `df -h /` 50G before and 50G after removing `/root/t34`; `/dev/shm` 31G empty before and
  after (the files lived under `/dev/shm/bt-storage-bench`, 256 MiB for the download's file at
  a time, the 2000 add directories holding no files).

## Decision and the row

Benchmarked: **yes** — the two paths: add 4.7 against 4.6 µs per torrent, download 2,398.2
against 2,411.7 MiB/s, the opener called once per torrent (2,001 in every round = 2000 adds +
the download's torrent), both paths making the same `FileStorage`. Optimized: **none needed**
— the storage is chosen once per torrent (one factory call, microseconds, not per piece or
block), and with the same storage the transfer is the same. The left note keeps "None needed:
chosen once per torrent." and adds the not-measured list.

## Provenance and raw data

- Measured tree `d74feb4e` (team/TM1/M15-T34; base `907aa4db`):
  `crates/akio-bittorrent/examples/bt-storage-bench.rs` and
  `bench/results/bittorrent-storage-2026-12-16/` (this report, README, `tools/run.sh`,
  `on-host.sh`, `medians.py`).
- `raw/`: `runs.tsv` (part, path, round, value), `round-<round>.log` (the bench output),
  `run.log` (window, host, commit; per round the load, `fit-llm`/`qwen4` states, strata CPU
  percent, other-process ms/s, wall ms, CONTENDED marks), `before.txt` / `after.txt`,
  `env.txt`, `window.log`, `summary.md`.
- One command from the working machine:
  `bench/results/bittorrent-storage-2026-12-16/tools/run.sh 7`. The numbers are summarized in
  the "A torrent's own storage directory or opener" section of
  [docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md).
