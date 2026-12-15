# M15-T33: BitTorrent reader of a torrent's bytes, file priorities

**Run 2026-12-16 on the benchmark host (`gpu51`, `192.168.1.3`) under `quiet.sh`; results in
[report.md](report.md).** The row (ADR-196, akit A287) had no benchmark; this directory holds
both parts it named.

## What was measured

- **(a) `bt-bench` A/B, no reader, no priorities.** The same `bt-bench.rs` file in two trees
  (`git diff 9772e107 906253d36 -- crates/akio-bittorrent/examples/bt-bench.rs` is empty):
  `9772e107` (before the reader and priorities) and `906253d36` (the feature commit), release
  builds, `bt-bench 256 5 tcp plain`, 7 rotating rounds with a third binary `cur` (main `dcd01fce`
  + the harness), CPUs 2-9, `quiet.sh`.
- **(b) With a `Reader`.** New example `crates/akio-bittorrent/examples/bt-reader-bench.rs`: one
  32 MiB file, 64 KiB pieces, in memory; seeder paced at 16 MiB/s (`RateLimits`), leecher paused
  then `resume()`; the reader left at its default 4 MiB readahead reads a byte at 0 first, then
  the 4 MiB ranges in order (each after the previous answer); ms from `resume()`. The comparison
  variant is the same torrent with no reader and `wait_complete` — a whole-file time, not a first
  byte; 7 alternating rounds.

## Result

(a) `9772e107` 2,541.0 MiB/s, `906253d36` 2,545.3 → **1.0048** (0.9669–1.0376): the picker's
extra map and `Vec` per candidate piece costs nothing measurable. The current tree `cur` 2,457.2
→ **0.9765** of `9772e107` (0.9531–0.9852) and 0.9766 of `906253d36` (0.9391–0.9889): a 2.4% gap
from the changes between the feature and main (A284's gate checks per block request, A320's pick,
…), not from this feature; reported, not isolated. (b) First byte **2.1 ms** (2.0–2.3), ranges at
77.9, 379.1, 579.5, 880.3, 1,081.5, 1,382.3, 1,583.5, 1,884.8 ms, total 1,884.8; no reader
1,883.8 ms → ratio **0.9995** (0.9981–1.0013): the 16 MiB/s pace sets the total, the reader gives
the first byte ~897× earlier. Other processes 0.0–26.9 ms/s, engine 0.0–4.8 ms/s, no row
contended. No production change; tables and caveats in [report.md](report.md).

## Files

- `tools/ab.sh` (part a: three binaries, rotating rounds, `taskset`), `tools/stream.sh` (part b:
  reader/plain alternating rounds).
- `raw/rows-ab.tsv`, `raw/rows-stream.tsv`; `raw/env-ab.txt`, `raw/env-stream.txt`;
  `raw/bench-output-ab.log`, `raw/bench-output-stream.log`; `raw/quiet.log`.

## Reproducing

```sh
# on the host: $W/base and $W/feat = git archive 9772e107 / 906253d36; branch tree at $W/src
W=/root/m15t33 /root/akio-bench/quiet.sh run bash -c \
    'cd /root/m15t33 && ROUNDS=7 bash tools/ab.sh && ROUNDS=7 bash tools/stream.sh'
```

Launch detached (`setsid nohup … < /dev/null`) and leave the host alone while it runs.

## Not measured

File priorities (`Skip`/`High`/`Normal`, shared pieces, changes mid-download); other torrent and
reader shapes (multi-file, other piece/range sizes, out-of-order reads, several readers,
`set_readahead` values, `WouldBlock`); the picker's cost under a large swarm; the source of the
current tree's 2.4%; a real network, uTP/encryption, a slow disk, memory.
