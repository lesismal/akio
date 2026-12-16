# M15-T35: a torrent's trackers, peer sources, web seeds, recheck; a build of chosen files

**Run 2026-12-16 on the benchmark host (`gpu51`, `192.168.1.3`) under `quiet.sh`; results in
[report.md](report.md).** The row (ADR-196, akit A288) had no benchmark; this directory holds the
numbers behind its "none needed" clauses and the rest of the paths it names.

## What was measured

- New example `crates/akio-bittorrent/examples/bt-state-bench.rs`, one release binary, 7 rounds of
  three invocations under `quiet.sh`, CPUs 2-9:
  - `state`: `Torrent::trackers()` / `web_seeds()` per call (8 each, dead loopback URLs), `peers()`
    per call (0 and 8 connected peers), the median of 10,001 calls; `size_of` of `PeerInfo`,
    `PeerSource`, `TrackerState`, `WebSeedState`.
  - `build`: 8 files of 32 MiB, 64 KiB pieces: `build_path`, `build_path_files` (all, 2 of 8), with
    a stop flag never set, and a build stopped 20 ms in (time to `Stopped`).
  - `recheck`: 64 MiB in memory: `recheck()` in place against remove-and-add, 5 pairs, median.

## Result

State reads 0.02–0.19 µs a call; `PeerInfo` 112 B, `PeerSource` 1 B; builds 2,170 MiB/s, with a
stop flag never set 2,166 (ratio 0.9982, 0.988–1.0037), a stop seen 36.3 µs after the flag (one
64 KiB read); recheck in place 28.6 ms against readd 28.2 ms (ratio 0.983). Other processes
0.0–96.3 ms/s, engine 0.0 ms/s, 11 rows (2 of 21 invocations) over 50 ms/s marked contended and
inside the ranges; load 0.82–0.94. No production change; details and caveats in
[report.md](report.md).

## Files

- `tools/run.sh`: the 7 rounds, the three modes, `taskset`, per-row `/proc` measurement.
- `raw/rows.tsv`, `raw/env.txt`, `raw/bench-output.log`, `raw/quiet.log`.

## Reproducing

```sh
W=/root/m15t35 /root/akio-bench/quiet.sh run bash -c 'cd /root/m15t35 && ROUNDS=7 bash tools/run.sh'
```

Launch detached (`setsid nohup … < /dev/null`) and leave the host alone while it runs.

## Not measured

State reads at larger sizes and other states (hybrid per-hash entries, live trackers, failing web
seeds, other `PeerSource` values); the tracker/DHT/LSD/PEX/web seed network paths; disk-backed
recheck and builds, other sizes, a recheck with peers or readers; the 1.5% in-place vs readd
difference.
