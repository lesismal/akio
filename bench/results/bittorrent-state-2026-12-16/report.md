# A torrent's trackers, peer sources, web seeds, recheck; a build of chosen files (M15-T35)

2026-12-16, the benchmark host (`gpu51`, `192.168.1.3`, AMD Ryzen 7 7800X3D, 8 cores / 16 threads,
Linux 7.0.0-44-generic), akio `9c23cf2f` (main, T33 merged) with this task's harness, one window
under `/root/akio-bench/quiet.sh run` (`gnome-remote-desktop.service` and `fit-llm.service`
stopped, performance profile, all restored on exit), the process pinned with `taskset -c 2-9`. The
row (ADR-196, akit A288) had no benchmark; its left said: "None needed: state read on demand; a
peer's source is one byte more of its address entry; a build checks its stop flag once per 64 KiB
read." These are the numbers behind those three clauses, plus the recheck and the chosen-files
build the row names.

**Answer.** Each clause holds as stated, and the rest of the row's paths measured: **state reads
on demand** — `Torrent::trackers()` 0.18 µs a call with 8 trackers (0.17–0.22), `web_seeds()` 0.15
µs with 8 web seeds (0.15–0.16), `peers()` 0.19 µs with 8 connected peers (0.19–0.21) and 0.02 µs
with none; **a peer's source** — `PeerSource` is 1 byte and the record `peers()` returns
(`PeerInfo`) is 112 bytes; **the stop flag** — a build of 8 × 32 MiB at 2,170 MiB/s without a stop
flag and 2,166 MiB/s with one never set (per-round ratio **0.9982**, 0.988–1.0037), and a flag set
20 ms in stops the build in **36.3 µs** (29.8–45.5) — one 64 KiB read (64 KiB at 2,170 MiB/s is
30 µs); **`build_path_files`** — 8 files chosen 2,170 MiB/s, 2 of 8 chosen 2,169 MiB/s over their
64 MiB; **`recheck()` in place** — 64 MiB rechecked in 28.6 ms (2,234 MiB/s, the median of the seven printed rates; 64 MiB / 28.6 ms is 2,237), against removing the
torrent and adding it again 28.2 ms (per-round ratio 0.983, 0.9825–0.993). No production change.

## What is measured

- **Harness**: `crates/akio-bittorrent/examples/bt-state-bench.rs` (new), three modes, one
  release binary, run 7 times each in 7 rounds under `quiet.sh`, CPUs 2-9:
  - `state`: a paused torrent (1 MiB, 64 KiB pieces, 8 trackers, 8 web seeds, all dead loopback
    addresses so nothing answers) for `trackers()` and `web_seeds()`; a separate torrent with 8
    leechers connected to a holder with no data (no pieces either side, so the connections stay)
    for `peers()`, which is the connected peers; the median of 10,001 calls each (100 warm-up
    calls first), the call timed with `Instant::now()` around it. `size_of` of `PeerInfo`,
    `PeerSource`, `TrackerState` and `WebSeedState`.
  - `build`: 8 files of 32 MiB (sparse: read as zeros) in one directory, 64 KiB pieces, the page
    cache and the builder's first call warmed before the measured builds: `build_path` over the
    directory, `build_path_files` with all 8 files, with 2 of 8, and with all 8 and a
    `stop_flag(Arc<AtomicBool>)` never set. Then a build started on a thread, its flag set 20 ms
    in, and the time from the store to `MetaError::Stopped`. MiB/s is payload bytes over the
    elapsed time.
  - `recheck`: a 64 MiB torrent (64 KiB pieces, 1,024 pieces) in memory (`MemoryStorage`), added
    complete; `Torrent::recheck()` and the time until `stats().pieces_checked` has risen by the
    piece count (polled every 100 µs — up to 0.1 ms of the 28.6), against removing the torrent and
    adding it again and waiting for `wait_complete`; 5 pairs per invocation, the median.
- **Rounds**: 7, three invocations per round (state, build, recheck) = 21 invocations, 91 rows
  (`raw/rows.tsv`: round, load average, mode, metric, value, other ms/s, engine ms/s, contended).
  Other processes 0.0–96.3 ms/s, the qwen/strata engine 0.0 ms/s; **2 of the 21 invocations** had
  other CPU over the 50 ms/s threshold (57.1 in round 2's build, 96.3 in round 5's state), **11 rows
  marked contended**; their values lie inside the ranges of the other rows (round 2's build
  2,174/2,168/2,169/2,168 MiB/s and 32.9 µs; round 5's state 0.220/0.150/0.020/0.190 µs), so the
  medians are not moved by them. Load average 0.82–0.94 across the rows (the benchmark's own
  threads plus the other processes reported).

## Results (medians of 7 rounds, with the range of the per-round values)

### State reads and record sizes (`state`)

| what | N | per call |
|---|---:|---:|
| `Torrent::trackers()` | 8 trackers | **0.18 µs** (0.17–0.22) |
| `Torrent::web_seeds()` | 8 web seeds | **0.15 µs** (0.15–0.16) |
| `Torrent::peers()` | 0 connected | **0.02 µs** (0.02–0.03) |
| `Torrent::peers()` | 8 connected | **0.19 µs** (0.19–0.21) |
| `size_of::<PeerInfo>()` | | **112 bytes** |
| `size_of::<PeerSource>()` | | **1 byte** |
| `size_of::<TrackerState>()` / `size_of::<WebSeedState>()` | | 160 / 88 bytes |

### Builds (`build`, 8 files of 32 MiB, 64 KiB pieces)

| build | payload hashed | MiB/s (median) | per-round ratio, median (range) |
|---|---:|---:|---:|
| `build_path` (all files) | 256 MiB | 2,177 (2,168–2,187) | vs `files_all`: 1.0032 (0.9991–1.0144) |
| `build_path_files`, all 8 chosen | 256 MiB | **2,170** (2,156–2,171) | – |
| `build_path_files`, 2 of 8 chosen | 64 MiB | 2,169 (2,032–2,173) | vs `files_all`: 0.9995 (0.936–1.006) |
| `build_path_files`, all 8, stop flag never set | 256 MiB | **2,166** (2,144–2,169) | vs `files_all`: **0.9982** (0.988–1.0037) |
| time from setting the stop flag to `Stopped` | | **36.3 µs** (29.8–45.5) | |

### Recheck (`recheck`, 64 MiB, 1,024 pieces, in memory)

| | median (range) | per-round ratio, median (range) |
|---|---:|---:|
| `recheck()` in place | **28.6 ms** (28.5–28.7) | 1.0177 vs readd (1.0071–1.0178) |
| remove and add again, `wait_complete` | 28.2 ms (28.1–28.3) | 0.983 (0.9825–0.993) |

## Reading

- **State read on demand**: a `trackers()` / `web_seeds()` / `peers()` call is 0.02–0.19 µs at the
  sizes here — the state is read when the caller asks, and the download path pays nothing for it.
- **A peer's source is one byte**: `PeerSource` is 1 byte; the public `PeerInfo` record is 112
  bytes. The torrent's internal address entry is not public; the 112 bytes are what `peers()`
  copies out per connected peer, not the entry's own size.
- **A build checks its stop flag once per 64 KiB read**: a flag that is never set costs 0.9982 of
  no flag (0.988–1.0037, within noise), and a flag set 20 ms into a 256 MiB build returns `Stopped`
  36.3 µs later — the time of one 64 KiB read and its hash at this rate (30 µs), i.e. the stop is
  seen at the next read, never later than that one chunk.
- **A build of chosen files**: the chosen-files build and the directory build hash at the same
  rate (0.9995, 1.0032 across the per-round pairs); choosing 2 of 8 files hashes 64 MiB and takes
  the proportionate time — the file list does not add a per-file cost the directory walk does not
  have.
- **Recheck in place**: 28.6 ms for 64 MiB, the same hashing work as the check of a fresh add
  (28.2 ms; the in-place one is 1.5% longer, inside the 100 µs poll and the bookkeeping). The
  recheck's point is not speed: it keeps the torrent, its peers/announces/resume state and the
  caller's handles instead of removing and adding it.
- **No production change** was made: every path the row names is a caller-triggered read, one byte
  per record, or a check once per 64 KiB.

## Not measured

- **State reads at scale and in other states**: more than 8 trackers / web seeds / 8 connected
  peers, a hybrid torrent's per-hash tracker entries, a live tracker's announce bookkeeping and a
  failing web seed's backoff state; `PeerSource` values other than the counted `Incoming` (the 8
  connected peers are the holder's inbound leechers; the paused torrent's 512 added peers are
  `Manual` and unconnected) — `Tracker`, `Dht`, `Pex`, `Lsd` were not exercised; the internal
  address entry's size (not public).
- **The tracker, DHT, LSD, PEX and web seed network paths themselves** (announces, peer discovery,
  web seed downloads): their speed was not measured here, only the state reads and the harness's
  peer setup.
- **Disk-backed recheck and builds**: both ran on memory here (the builds on sparse page-cache
  files); a real disk's recheck and a build stopped while waiting on I/O, other piece sizes, file
  counts and sizes, and a recheck with peers connected (the drop and re-dial) or with readers
  woken by it.
- **The 1.5% difference between the in-place recheck and the fresh add's check** (polling, pool
  batching, lock state): not isolated.
