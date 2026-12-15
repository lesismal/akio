# BitTorrent client against libtorrent (M15-T26)

**Status: measured 2026-12-16 on the benchmark host in two quiet windows; the numbers, the
method as run, the window hygiene and the decision are in [report.md](report.md).** This file
is the method and the reproduction.

## What is compared

`akio-bittorrent`'s client against libtorrent 2.0 (Ubuntu 24.04's `python3-libtorrent`), in one
loopback swarm, same torrent, same kind of storage, same session settings:

- **Torrent**: one file, 1 GiB of `/dev/urandom`, v1, piece length 256 KiB, made by
  `bt-interop make`. Data lives in `/dev/shm` (tmpfs); the two seeder directories hold the same
  file by hard link, and every leecher writes to a fresh, empty leecher directory.
- **akio side**: `crates/akio-bittorrent/examples/bt-interop.rs` `seed` / `leech` with file
  storage (`--no-utp --mse off --no-dht`).
- **libtorrent side**: `tools/bench-ref/libtorrent-ref/lt-bench.py` `seed` / `leech`, file
  storage, the same settings as the interop script (127.0.0.1, TCP only, encryption disabled,
  no DHT / LSD / UPnP / NAT-PMP, no tracker, one peer address). Seeding uses libtorrent's
  `seed_mode` (files trusted complete).
- **Pairs** (seeder -> leecher): `akio-akio`, `lt-lt`, `akio-lt` (akio seeds, libtorrent
  leeches), `lt-akio` (libtorrent seeds, akio leeches). One akio seeder and one libtorrent
  seeder stay up for the window; each run gets a fresh leecher process. 7 rounds, the pair
  order rotated by round.
- **Metric**: MiB/s as the leecher prints it (`complete: <bytes> bytes in <secs>s (<MiB/s>
  MiB/s)`), timed from the torrent being added to it being complete / seeding, so both include
  the piece hashing and exclude process startup. Payload 1 GiB; the leecher polls every 20 ms
  (akio) or 5 ms (libtorrent).

The row's older figure (2,180 MiB/s) is a different setup: `bt-bench`, both peers in one
process, in-memory storage; not comparable with these numbers.

## Reproduce

One command, from the working machine to the benchmark host (192.168.1.3, `root`, key
`~/.ssh/id_ed25519_llm51`; `DIR=/root/t26`, data in `/dev/shm/t26`), in one `quiet.sh run`
window:

```sh
bench/results/bittorrent-2026-12-16/tools/run.sh 7
bench/results/bittorrent-2026-12-16/tools/run.sh clean   # frees /root/t26 and /dev/shm/t26
```

It syncs the worktree, builds `bt-interop`, fetches `python3-libtorrent` and its libraries from
the Ubuntu archive with `apt-get download` into `/root/t26/lt` (nothing installed
system-wide), makes the 1 GiB payload and the torrent, runs the four pairs on CPUs 2-9 with
`fit-llm` stopped for the window, fetches `raw/runs.tsv`, `raw/run.log`, the leecher logs,
`raw/before.txt` / `raw/after.txt` (df and load) and writes the medians table to
`raw/summary.md` ([tools/medians.py](tools/medians.py)). Locally, the akio side alone:

```sh
cargo build --release -p akio-bittorrent --example bt-interop
bt-interop make FILE torrent - 262144 v1   # then: seed / leech with file storage
```

Numbers go into docs/BENCHMARKS.md and the DEV-PLAN row only from that host under `quiet.sh`
(docs/rules.md rule 17), never from a macOS or loaded host.

## Where the numbers went

The DEV-PLAN section 4 row (BitTorrent) said **benchmarked: partial** (`bt-bench` A/B, 2,180
MiB/s loopback) and **optimized: partial** (SHA-1 piece hashing), with "No comparison against
another client" left. This run is that comparison: same torrent, same kind of storage, four
seeder->leecher pairs; akio-akio 1,756.2 MiB/s against lt-lt 665.0 (2.64x), akio seeding to a
libtorrent leecher 871.5 (1.31x the same leecher), libtorrent seeding to an akio leecher
1,457.2 (2.19x the same seeder); because akio's client is ahead in both roles there is no
optimisation to make here, and the row is now yes/yes with the remaining unmeasured cases and
the "2,180 MiB/s bt-bench is in-process in-memory, not comparable" note in its left. The
Open-todos line "reference comparisons for media and BitTorrent" drops BitTorrent. Two later
windows were discarded: one overlapped an unrelated Docker container on the host, one the
external LLM campaign that `fit-llm.service`'s restore starts (`qwen4.service`'s engine;
`quiet.sh` stops `fit-llm.service`, not `qwen4.service`). **A quiet window therefore needs
`qwen4.service` and any unrelated container job on the host checked as well as `fit-llm`:**
`quiet.sh` stops `fit-llm.service` and `gnome-remote-desktop` only.
