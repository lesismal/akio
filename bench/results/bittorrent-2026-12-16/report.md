# BitTorrent client against libtorrent (M15-T26)

Measured 2026-12-16 on the benchmark host (gpu51) in two quiet windows (host clock
02:17:58-02:18:31 and 02:18:50-02:19:23; UTC 18:17:58-18:18:31 and 18:18:50-18:19:23 by
`raw/run*/run.log`): AMD Ryzen 7 7800X3D (8 cores / 16 threads), Linux 7.0.0-44-generic, 61 GiB.
akio: the branch's tree at `bda550e1` (`bt-interop` built from it; base `acfc5001`). Reference:
libtorrent 2.0.10.0 through `python3-libtorrent` (`2.0.10-1.1build2`, Ubuntu 24.04),
`libtorrent-rasterbar2.0t64` `2.0.10-1.1build2`, `libboost-python1.83.0` and
`libboost-system1.83.0` `1.83.0-2.1ubuntu3.3`, Python 3.12.3; the four `.deb`s were fetched with
`apt-get download` and unpacked under `/root/t26/lt` (nothing installed system-wide).

## What is compared

`akio-bittorrent`'s client against libtorrent 2.0, in one loopback swarm, same torrent, same
kind of storage, same session settings:

- **Torrent**: one file, 1 GiB of `/dev/urandom`, v1, piece length 256 KiB (info hash
  `31b3061db6a6112212ea06398997e6a884f52181`, made by `bt-interop make`, no tracker). Data is
  in `/dev/shm/t26` (tmpfs): the two seeder directories hold the **same file by hard link**
  (`ln`, one 1 GiB file, two names), and every leecher writes to a fresh, empty leecher
  directory; the directory is deleted between runs.
- **akio side**: `crates/akio-bittorrent/examples/bt-interop.rs` `seed` / `leech` with file
  storage (`--no-utp --mse off --no-dht`); the seeder verifies its pieces at start
  (`Checked { pieces: 4096 }`, then `seeding`).
- **libtorrent side**: `tools/bench-ref/libtorrent-ref/lt-bench.py` `seed` / `leech`, file
  storage, the same session settings as the interop script: listen on 127.0.0.1, TCP only
  (`enable_outgoing_utp` / `enable_incoming_utp` false), encryption disabled
  (`out_enc_policy` / `in_enc_policy` disabled), no DHT, LSD, UPnP or NAT-PMP, no tracker, one
  peer added with `connect_peer`, `user_agent "libtorrent-bench"`; seeding uses
  `lt.torrent_flags.seed_mode` (the files are trusted complete).
- **Run shape**: one akio seeder (127.0.0.1:27100) and one libtorrent seeder (127.0.0.1:27101)
  stay up for the window; each run gets a fresh leecher process on a fresh port. Four pairs
  (seeder -> leecher): `akio-akio`, `lt-lt`, `akio-lt` (akio seeds, libtorrent leeches),
  `lt-akio` (libtorrent seeds, akio leeches); 7 rounds, the order within a round rotated every
  round; both clients pinned to CPUs 2-9.
- **Metric**: MiB/s as the leecher prints it when done (`complete: <bytes> bytes in <secs>s
  (<MiB/s> MiB/s)`): akio's `bt-interop leech` prints it itself; `lt-bench.py` prints the same
  line. Timed from adding the torrent to complete / `is_seeding`, so both sides' work —
  including piece hashing (akio on its logical pool, libtorrent in its disk thread) — is
  inside the time and process startup is outside. 1 GiB; the leecher polls every 20 ms (akio)
  or 5 ms (libtorrent).

The row's earlier 2,180 MiB/s is the `bt-bench` in-memory in-process figure (both peers in one
process, memory storage); it is **not comparable** with these numbers.

## Results

MiB/s; medians and the min-max of the 14 rounds (window 1 and window 2 together). The last
column's leading number is the ratio of the two 14-round medians (pair / `lt-lt`); in
parentheses is the median and min-max of the **14 per-round ratios** (each round's pair
divided by `lt-lt`'s same round and window) — a different estimator, which is why it is not
the same number.

| Pair | window 1 median (min-max) | window 2 median (min-max) | 14-round median (min-max) | / lt-lt: medians; per-round median (min-max) |
|---|---:|---:|---:|---:|
| akio-akio | 1,755.7 (1,754.4-1,756.7) | 1,756.5 (1,697.1-1,757.4) | 1,756.2 (1,697.1-1,757.4) | **2.64**; 2.60 (1.86-2.97) |
| lt-lt | 639.0 (591.7-916.9) | 890.4 (634.3-942.1) | 665.0 (591.7-942.1) | 1.00 |
| akio-lt | 879.9 (749.0-952.4) | 863.1 (751.1-901.0) | 871.5 (749.0-952.4) | **1.31**; 1.22 (0.80-1.45) |
| lt-akio | 1,642.0 (1,108.4-1,818.4) | 1,414.2 (864.3-1,640.8) | 1,457.2 (864.3-1,818.4) | **2.19**; 1.94 (1.00-2.87) |

Per window, with that window's per-round ratio against `lt-lt` (as `tools/medians.py` prints
it); these are the 7-round per-window numbers, not the pooled ones above:

| Pair | window 1 | window 2 |
|---|---:|---:|
| akio-akio | **1,755.7** (1,754.4-1,756.7), 2.75 (1.92-2.97) | **1,756.5** (1,697.1-1,757.4), 1.97 (1.86-2.77) |
| lt-lt | 639.0 (591.7-916.9) | 890.4 (634.3-942.1) |
| akio-lt | 879.9 (749.0-952.4), 1.27 (1.02-1.45) | 863.1 (751.1-901.0), 0.99 (0.80-1.42) |
| lt-akio | 1,642.0 (1,108.4-1,818.4), 2.50 (1.28-2.87) | 1,414.2 (864.3-1,640.8), 1.51 (1.00-2.44) |

## Reading the numbers

- **Same client on both sides**: akio 1,756.2 MiB/s against libtorrent 665.0 MiB/s (14-round
  medians) — **2.64x**. akio's pair is steady (1,697-1,757 over the 14 rounds); libtorrent's
  own pair is not (592-942, 1.6x spread; its two window medians are 639 and 890). The
  reference ran its defaults; it was not tuned.
- **Sender, same leecher**: akio's seeder feeds a libtorrent leecher at 871.5 MiB/s, libtorrent's
  seeder feeds its own leecher at 665.0 — akio's sender 1.31x faster for the same leecher.
- **Leecher, same seeder**: an akio leecher takes 1,457.2 MiB/s from libtorrent's seeder,
  libtorrent's own leecher 665.0 — akio's leecher 2.19x faster for the same seeder (the
  libtorrent seeder is the limit there: its own leecher only gets 592-942, and in the best
  rounds it served an akio leecher 1,818).
- **Data path**: both sides read/write one 1 GiB file in tmpfs (no physical disk), one peer,
  loopback TCP, no uTP, no encryption, no tracker, v1 torrent, 256 KiB pieces. What is measured
  is the peer-wire path (requests, pieces, choking, piece hashing) plus tmpfs I/O.

## Window hygiene

- **The two windows used**: `fit-llm` stopped for the window and inactive in every round (36
  `fit-llm inactive` lines and no `CONTENDED` mark per window; the round log records the load
  and `fit-llm` state after every run), load average 1.10-2.42 (window 1) and 1.57-2.21
  (window 2) — the benchmark's own threads; `quiet.sh` stopped `gnome-remote-desktop`;
  `df -h /` 50G before and after; `/dev/shm` 31G with the 1 GiB seeder data and the leecher's
  copy transiently.
- **For the next windows**: `quiet.sh` stops `fit-llm.service` and
  `gnome-remote-desktop`; it does **not** stop `qwen4.service` (the LLM engine behind the
  external campaign, whose `strata-host` stayed active) nor an unrelated Docker job on the host
  (the `/root/ha-compare` container). Both, and the host's load, need to be checked before a
  window is called quiet; two of the four attempts here failed that check.
- **Two further windows were discarded**, not used, not in `raw/`: the 02:19:51-02:20:40 one
  overlapped an unrelated Docker container on the host (`/root/ha-compare`'s
  `resilience-oom-base-fib` run; its container deactivated at 02:20:43 with 3.5 s CPU) — akio's
  own pair fell to 1,542 and 439 MiB/s; the 02:21:35-02:22:08 one overlapped the external LLM
  campaign that `fit-llm.service`'s restore started: `qwen4.service`'s `strata-host` stayed at
  30-57% CPU during the window (`quiet.sh` stops `fit-llm.service`, not `qwen4.service`) —
  libtorrent's pairs fell (lt-akio 911). Both were retried windows after the two clean ones;
  their logs were removed with the host directory.

## Decision

**The comparison is recorded; no code change in this task.** akio's client is ahead of
libtorrent in both roles (2.64x same-client, 1.31x as sender and 2.19x as leecher with the
same peer), so the row's optimized cell has nothing left behind the reference; the sha-1 piece
hashing (on the pool) is the optimization it already had. The row's left note loses "No
comparison against another client" and gains what stays unmeasured (see below); the Open-todos
line "reference comparisons for media and BitTorrent" drops BitTorrent (en+zh).

## Provenance and raw data

- akio tree `bda550e1` (base `acfc5001`), `crates/akio-bittorrent/examples/bt-interop.rs`
  built with `cargo build --release -p akio-bittorrent --example bt-interop`; libtorrent
  `python3-libtorrent 2.0.10-1.1build2` + its three dependency packages under `/root/t26/lt`.
- `raw/run1/` and `raw/run2/` hold both windows: `runs.tsv` (pair, round, bytes, secs, MiB/s),
  `run.log` (window, host, load and `fit-llm` per round, commit), `before.txt` / `after.txt`
  (`df` and load), `env.txt`, `window.log` (`quiet.sh`'s stop/restore lines; its baseline file
  still lists a container removed earlier), `seed-akio.log`, `seed-lt.log`, the 28
  `leech-*.log` files, `lt-version.txt`, `torrent.hash`, `summary.md` and `packages.txt`.
  Window 2's `akio-akio` round 4 and `lt-akio` round 7 were recovered from their `leech-*.log`
  (the harness's `grep` then treated the binary peer-id bytes in those logs as a binary file;
  `grep -a` is in the committed harness).
- One command per window from the working machine:
  `bench/results/bittorrent-2026-12-16/tools/run.sh 7`. The numbers are summarized in the
  "BitTorrent client against libtorrent" section of
  [docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md).
