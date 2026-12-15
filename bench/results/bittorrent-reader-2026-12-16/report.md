# A BitTorrent reader of a torrent's bytes, and file priorities (M15-T33)

2026-12-16, the benchmark host (`gpu51`, `192.168.1.3`, AMD Ryzen 7 7800X3D, 8 cores / 16 threads,
Linux 7.0.0-44-generic), akio `dcd01fce` (main, T32 merged) with this task's harness, one window
under `/root/akio-bench/quiet.sh run` (`gnome-remote-desktop.service` and `fit-llm.service`
stopped, performance profile, all restored on exit), the benchmark process pinned with
`taskset -c 2-9`. The row (ADR-196, akit A287) had no benchmark for the reader and file
priorities; its left said: `bt-bench` A/B against main (no reader, no priorities) — the picker
reads one more map and a `Vec` per candidate piece — and with readers a streaming test of one file
at a paced seeder, the time to the first byte and to each range.

**Answer. (a) The reader/priorities change costs nothing measurable in the no-reader,
no-priorities path: the same `bt-bench` file at `9772e107` (before the feature) and at
`906253d36` (the feature commit) gives 2,541.0 against 2,545.3 MiB/s, median per-round ratio
**1.0048** (0.9669–1.0376). The current tree (main `dcd01fce` plus this harness) runs at 2,457.2
MiB/s — **0.9765** of `9772e107` (0.9531–0.9852) and 0.9766 of `906253d36` (0.9391–0.9889): a
2.4% gap from changes between the feature and main, not from this feature (it is at 1.005).
(b) With a `Reader`, a 32 MiB file at a seeder paced to 16 MiB/s: the **first byte arrives at
2.1 ms** (2.0–2.3) and the 4 MiB ranges at 77.9, 379.1, 579.5, 880.3, 1,081.5, 1,382.3, 1,583.5 and
1,884.8 ms (medians); the whole file with no reader (`wait_complete`) takes 1,883.8 ms
(1,881.9–1,884.8), ratio **0.9995** (0.9981–1.0013) — the pace sets the total, the reader gives
the first byte 897× earlier.** No production change was made.

## What is measured

### (a) `bt-bench` A/B, no reader and no priorities

- **What "against main" means now.** The feature (a reader of a torrent's bytes, file priorities —
  `Torrent::reader`, `Reader::read_at`, `Torrent::set_file_priorities`, ADR-196 akit A287) is
  already on main, commit `906253d36` (`akio-bittorrent: a reader of a torrent's bytes that waits
  for its pieces, and file priorities (akit A287)`), whose parent is `9772e107`. The row's "against
  main" can only be the tree it was written against: **`9772e107` (before the feature) against
  `906253d36` (with it)** — neither is named "main" here. The current tree has the feature and
  later changes, so it cannot be the no-feature side.
- **The same harness file**: `git diff 9772e107 906253d36 -- crates/akio-bittorrent/examples/bt-bench.rs`
  is **empty** (both trees carry the same `bt-bench.rs`), the default inner loop, no reader, no
  priorities, no sequential, no filter: `bt-bench 256 5 tcp plain` (256 MiB in memory, a seeder
  and a fresh leecher per transfer, TCP, no encryption, 5 transfers per call, the median printed).
  Each tree's `bt-bench` was built in release and run from the host (`tb` = `9772e107`, `tf` =
  `906253d36`); a third binary `cur` is the branch's own `bt-bench` (main `dcd01fce` + the harness
  additions; its default path is the same loop, with the T29/T32 switches off).
- **Rounds**: 7 rounds, the three binaries rotating their order every round (so each is first,
  second and third in turn), the process pinned to CPUs 2-9; `quiet.sh`; other processes
  0.0–26.9 ms/s, the qwen/strata engine 0.0–3.4 ms/s, no row over the 50 ms/s threshold (none
  marked contended); load average 0.75–1.24 across the rows (the benchmark's own threads plus
  the other processes reported above).

### (b) With a `Reader`: streaming one file at a paced seeder

- **Harness**: `crates/akio-bittorrent/examples/bt-reader-bench.rs` (new). One file, 32 MiB, in one
  torrent, 64 KiB pieces, in memory both ends (`MemoryStorage`); the seeder's upload is
  rate-limited with `RateLimits::new(Some(16 MiB/s), None)` — the pace; the leecher is added
  paused, gets a `Reader` for file 0 (`Torrent::reader`, readahead left at its default 4 MiB), then
  `resume()` starts the clock.
- **The ranges**: first a 1-byte read at offset 0 (its 64 KiB piece must be downloaded) — that is
  the time to the first byte; then the 4 MiB ranges in order (0..4 MiB, 4..8 MiB, …, 28..32 MiB,
  8 ranges), each read issued only after the previous one has answered. Every completion is
  recorded in ms from `resume()`, so the per-range numbers are cumulative times.
- **The comparison variant**: the same torrent and the same paced seeder, added to a leecher with
  **no reader**, `wait_complete` — its time is the whole file's completion, **not a first byte**.
  The reader's streaming evidence is its first-byte time against the whole-file time, and its
  per-range times; the reader's and the no-reader's whole-file totals are equal because the pace
  — 16 MiB/s, the seeder's upload — sets how long 32 MiB takes whichever order the pieces are
  asked for; the reader only makes the first pieces (and so the first bytes) arrive first. This is
  not a like-for-like throughput claim between the two variants.
- **Rounds**: 7 rounds, the two variants alternating order every round, CPUs 2-9 (`taskset -c
  2-9`); other processes 0.0–19.2 ms/s, the engine 0.0–4.8 ms/s, none contended; load average
  0.82–1.16 across the rows (the benchmark's own threads plus the other processes reported above).

## Results

### (a) `bt-bench` 256 MiB, 5 transfers per call, TCP plain, no reader/priorities (`raw/rows-ab.tsv`)

| binary | tree | median MiB/s (range of the row medians) | per-round ratio vs `9772e107`, median (range) |
|---|---|---:|---:|
| `tb` | `9772e107` (before the reader/priorities) | 2,541.0 (2,491.7–2,578.6) | – |
| `tf` | `906253d36` (the feature) | 2,545.3 (2,484.8–2,596.8) | **1.0048** (0.9669–1.0376) |
| `cur` | main `dcd01fce` + the harness | 2,457.2 (2,390.3–2,503.3) | **0.9765** (0.9531–0.9852) |

`cur` against `906253d36`: **0.9766** (0.9391–0.9889).

### (b) `Reader` streaming, 32 MiB file, 4 MiB ranges, seeder paced at 16 MiB/s (`raw/rows-stream.tsv`)

| | median (range) |
|---|---:|
| time to the first byte (1-byte read at 0) | **2.1 ms** (2.0–2.3) |
| ranges, cumulative ms (per-range medians) | 77.9, 379.1, 579.5, 880.3, 1,081.5, 1,382.3, 1,583.5, **1,884.8** |
| reader's total (last range) | 1,884.8 ms (1,881.7–1,886.3) |
| no reader (`wait_complete`): whole file | 1,883.8 ms (1,881.9–1,884.8) |
| per-round ratio no-reader / reader total | 0.9995 (0.9981–1.0013) |
| per-round ratio no-reader total / reader first byte | 896.6 (818.7–942.0) |

The per-range spacing alternates ~200/~300 ms around the 250 ms 4 MiB range at 16 MiB/s (the rate
limiter's token accounting); the first range completes at 77.9 ms because the reader's readahead
had already asked for the pieces from the start.

## Reading

- **The picker's extra map and `Vec` per candidate piece is not measurable in `bt-bench`**:
  1.0048 (0.9669–1.0376) with the feature against its parent, the same harness, the same torrent —
  the no-reader/no-priorities path is at parity.
- **The current tree is 2.4% below the pre-feature tree** (`cur` 2,457.2 against `tb` 2,541.0,
  0.9765, 0.9531–0.9852; 0.9766 against `906253d36`, 0.9391–0.9889). It is not this feature
  (`tf/base` 1.0048): the changes between `906253d36` and main `dcd01fce` in the same path
  (A284's peer filter, connection and dial bounds and disk queue gate checks per block request,
  A320's sequential pick among them) were added after the feature and are not isolated here; the
  T29 and T32 A/Bs compared their features switched on and off within the tree of the day. It is
  reported as a finding; nothing was changed.
- **Streaming works as designed**: the first byte is available at 2.1 ms while the file takes
  1.88 s to arrive at the 16 MiB/s pace — the reader gets the pieces it asks for first (its
  pieces are urgent, the pieces after them its readahead window, the rest default) and hands the
  bytes back on the disk pool; no-reader waits for the whole torrent. The reader's total equals
  the no-reader total (0.9995) because the pace, not the order, sets the total time.
- **File priorities** are not exercised by these two runs (the reader run uses the default
  `Normal` for all files; no `Skip`/`High`, no multi-file torrent): see Not measured.

## Not measured

- **File priorities**: `Skip`/`High`/`Normal` mixes, pieces shared between files, priorities
  changed during a download, `is_wanted_complete` timing; the streaming run is a single file with
  the default priority.
- **Other torrent and reader shapes**: multiple files, multi-file ranges, other piece sizes and
  reads (other range sizes, reads out of order, several readers, small reads below a piece);
  `Reader::set_readahead` values other than the default 4 MiB; the reader's callbacks on a busy
  pool; `WouldBlock` at 1,024 waiting reads.
- **The picker's cost under other candidate counts** (a large swarm; the `bt-bench` swarm is one
  seeder and one leecher), and the exact source of the current tree's 2.4% (A284's gate checks per
  block request, A320's pick, others): a hypothesis, not isolated.
- **A real network** (loss, RTT, a peer that is not a local seeder), uTP/encryption, a slow disk
  (in-memory storage here), and memory use.

## Reproducing

`bench/results/bittorrent-reader-2026-12-16/tools/ab.sh` runs (a) under `quiet.sh` with the three
release binaries (`$W/tb`, `$W/tf`, `$W/t`; `ROUNDS=7`), `tools/stream.sh` runs (b) (`ROUNDS=7`,
`MIB=32 RANGE_KIB=4096 RATE_KIB=16384`). The raw rows ([raw/rows-ab.tsv](raw/rows-ab.tsv): round,
load average, binary, median MiB/s, other ms/s, engine ms/s, contended; [raw/rows-stream.tsv](raw/rows-stream.tsv):
round, load average, variant, first-byte ms, complete ms, ranges ms, total ms, other ms/s, engine
ms/s, contended), the environments ([raw/env-ab.txt](raw/env-ab.txt) with the binary hashes,
[raw/env-stream.txt](raw/env-stream.txt)), the bench output per row
([raw/bench-output-ab.log](raw/bench-output-ab.log), [raw/bench-output-stream.log](raw/bench-output-stream.log))
and the window's `quiet.sh` log ([raw/quiet.log](raw/quiet.log)) are next to this file. The two old
trees were `git archive`d from `9772e107` and `906253d36` and built with their own `bt-bench.rs`.
The debug-build smoke numbers used to check the harness are not results and are not kept. The
host's `/root/m15t33` (three trees, three targets, binaries, runs) was removed at close; no system
package was installed.
