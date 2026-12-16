# The hub tells when a stream's slot is free (M15-T45)

2026-12-17, the benchmark host (`gpu51`, `192.168.1.3`, AMD Ryzen 7 7800X3D, 8 cores / 16 threads,
Linux 7.0.0-44-generic), akio `4ba168dba` (main, T44 merged) with this task's harness. The row
(ADR-198, akit A312) had no benchmark; its left said: "None needed: a stream's removal returns a
`bool`; the hook runs only when set, outside the hub's locks."

**Answer. None needed, and the numbers say so: a publish + remove cycle of a hub stream runs at
~4.81–4.87 million cycles a second; `feat` (the hook code present, hook unset) against `base`
(the tree the hook was written against) is 0.989 (0.944–0.991, n=3 after one contended row was
excluded), and with the hook **set** it is 0.994 of the unset run (0.989–1.035, n=4), with the
hook called exactly once per removal: its count equals the harness's cycles count on every row,
while the `per_s` column (cycles ÷ elapsed) reads one below it because the loop's elapsed time is
one cycle over 1 s (4,751,764 where the count is 4,751,765). The check of the unset
hook and the `bool` the removal returns cost nothing measurable; the hook itself is ~0.6% of a
cycle. No production change.**

## What is compared

- **base** = `59b5b1ef2^` (the tree the feature was written against; **not** main), **feat** =
  `59b5b1ef2` ("akio-media: HubConfig::on_stream_removed, a stream's slot freed", ADR-197→198,
  akit A312; on main). The hub's code on main (`...`) equals `59b5b1ef2`'s (the only later change
  to `hub.rs` is the ADR number in comments, `e206fdc2e`), so no separate `cur` binary: the
  branch's own hub code is feat's.
- **The change under test**: `HubConfig::on_stream_removed: Option<PathHook>` is called with the
  path once a stream leaves the hub's table (its last publisher and subscriber gone), once per
  stream, with none of the hub's locks held; the removal path now returns a `bool` (whether the
  stream was removed) and the hook runs only when set.
- **Harness**: `crates/akio-media/examples/hub-bench.rs` (new, the same file in both trees except
  the base one's `hook` mode, which refuses: the base tree has no `on_stream_removed` field — one
  harness difference, stated):
  `hub-bench <cycles|hook> [seconds=1] [paths=1024]`: for `seconds`, a loop takes a publisher on a
  path (rotating over 1024 paths, so the hub's table work is the same every cycle) and drops it —
  each iteration is one publish and one removal; `cycles` leaves the hook unset (the `None` check
  only), `hook` sets `HubConfig::on_stream_removed` to a counting hook (an `Arc<AtomicU64>` bump;
  the hook runs on the caller's thread, outside the hub's locks). Prints cycles/s and the hook's
  calls. One process, CPUs 2-9, 1 s per row.
- **Rows**: 4 rounds × 3 rows (base cycles, feat cycles, feat hook) = 12 rows, tree order
  alternating per round (the order in a round reversed on every other round), each row its own
  short process (~1.5 s) through the resumable split driver (`tools/row.sh`, `driver.sh`,
  `window.sh`, `go.sh`), one quiet window under `/root/akio-bench/quiet.sh run`. All 12 rows on
  attempt 1, no failed row; `quiet.state` present and `fit-llm` inactive before and after every
  row (no `CONTENDED_lost`), the qwen/strata engine 0.0 ms/s.
- **Contention**: **1 of 12 rows contended** (other processes 14,176 ms/s in round 1 — another
  session on the shared host) and **excluded** (the base cycles row of round 1, kept in raw with
  `contended=yes`); the numbers below use the other 11 (the base median from 3 rounds; cycles
  feat/base n=3). Other processes 0.0–49.9 ms/s on the valid rows; load 3.19–3.72 (the benchmark's
  own thread plus other processes).
- **Which part is exercised**: the removal path's `bool`, the unset-hook check (`cycles`, base vs
  feat) and the hook's invocation with the locks released (`hook`, feat; its count = cycles, `per_s`
  the rate one cycle over 1 s, one below), so
  the hook is called once per removal on the caller's thread with the hub's lock not held — the
  counter hook is deliberately minimal so the number is the hub's path, not the callback's work).

## Results (valid rows; medians, per-round ratios)

| run | cycles/s, median (range) | rounds |
|---|---:|---|
| base, hook unset (the tree before A312) | 4,870,658 (4,855,815–4,889,173) | 2–4 (round 1 contended, excluded) |
| feat, hook unset | 4,808,156 (4,615,200–4,815,710) | 1–4 |
| feat, hook set | 4,767,950 (4,751,764–4,812,720; the rate) | 1–4; the hook's count = cycles (4,751,765–4,812,721) |

| ratio | median (range), n |
|---|---:|
| cycles feat / base (hook unset) | **0.9887** (0.9440–0.9912), 3 |
| hook / cycles, feat (the hook's cost) | **0.9943** (0.9889–1.0350), 4 |

## Reading

- **The unset-hook check and the `bool` are free within the noise**: feat's unset-hook cycles run
  at 0.989 of base's (one round at 0.944, the other two 0.989 and 0.991; base's median has 3
  rounds). A publish+remove cycle is ~205 ns on both trees; the removal returns a `bool` either
  way and the `Option` is `None`.
- **The hook's invocation costs ~0.6%**: with `on_stream_removed` set, cycles fall to 0.994 of the
  unset run (0.989–1.035, n=4) and the hook is called exactly once per removal (its count = cycles
  on
  every row) — it runs on the caller's thread, outside the hub's locks (a calling thread can
  publish from the hook, as the feature's test checks).
- **No production change** and nothing to optimise: the left's "None needed" is what the numbers
  say.

## Not measured

- **The other removal triggers and the fan-out**: a stream removed by its last waiting subscriber
  (no publisher), by the timer, or with many subscribers/publishers on one path; packet fan-out to
  subscribers (this harness publishes and drops without packets or sinks).
- **A heavier hook** (the callback doing real work — a reload, a publish): the hook here is an
  atomic increment, so the numbers are the hub's path, not the caller's callback cost.
- **Locks held/contended**: one thread, one hub, no contention between removals; the "outside the
  hub's locks" property is by code and the feature's test, not timed.
- **Many hubs, many threads, other max_streams/limits, memory, failure paths** (`HubError::Limit`
  and the refused publish), and the akio-media server/protocol paths (RTSP/RTMP/HLS) around the
  hub.

## Reproducing

`bench/results/akio-hub-slot-2026-12-17/tools/go.sh <out>` opens `quiet.sh` windows until the
resumable driver has written the 12 rows (each `tools/row.sh`: `taskset -c 2-9 hub-bench <mode> 1
1024`); `tools/on-host-build.sh` (run on the machine with the git checkout, from the repo root)
does the tree setup `go.sh` assumes: `git archive` of base `59b5b1ef2^` and feat `59b5b1ef2`,
this branch's `hub-bench.rs` into both, the base copy's `hook` mode replaced with a refusal (no
`on_stream_removed` in base), the rsync and the two release builds into `$W/tb` and `$W/tf`. Raw rows ([raw/rows.tsv](raw/rows.tsv): round, load, tree, mode, cycles/s, hook calls,
other ms/s, engine ms/s, contended, quiet before/after, fit-llm before/after, lost), the logs
([raw/row.log](raw/row.log), [raw/run.log](raw/run.log), [raw/go.log](raw/go.log),
[raw/driver.log](raw/driver.log)) and [raw/env.txt](raw/env.txt) sit next to this file. The old
trees were `git archive`d from `59b5b1ef2^` and `59b5b1ef2` and built in release. The host's
`/root/m15t45` was removed at close; no system package was installed; df left as found.
