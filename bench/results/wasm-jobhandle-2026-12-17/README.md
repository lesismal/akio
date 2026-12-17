# M15-T50: One job of an instance pool stopped alone (`JobHandle`) (ADR-218, akit A327)

**Status: run and reported in [report.md](report.md) (2026-12-17 14:42:47-14:45:07 local /
06:42:47-06:45:07 UTC on `gpu51` under `quiet.sh`, one window): 105/105 rows, 0
failed/zero-rate rows, 0 retries, 3 rows CONTENDED (kept in `raw`, labels kept, excluded from
the medians/ratios with clean n per cell), 0 CONTENDED_lost, 102 clean rows, clean n 6-7 per
cell, no rerun. The row is benchmarked **yes**, optimized **yes (checked, no further pass; no
production change)**.** This file is the method and the reproduction.

## What is compared

The ADR-218 batch is two commits: **`bf36e27d7`** (`akio-wasm`: `InstancePool::submit` and
`submit_to` return a `JobHandle`; each accepted job has its own interrupt, an `Arc<AtomicBool>` in
its queue entry and its handle, and the handle holds a `Weak` of the pool; `JobHandle::interrupt`
takes a waiting job out unrun or traps its running call; `close` still interrupts every running
job through the job's interrupt; the meter's check per slice still reads one interrupt) and
**`fabefd7a9`** (ADR-218, CHANGELOG, DEV-PLAN, ADR index). **base** = `2d7698620`, the parent of
`bf36e27d7` (the tree before ADR-218); **feat** = `fabefd7a9`, the batch tip; **cur** = the branch
tree (main `efbb5f58c` + this harness). None of the three is called main. The left: "Same-run A/B
against main if akit's `wasm` scenario moves: each accepted job now allocates its interrupt (an
`Arc<AtomicBool>`) and takes a `Weak` of the pool; the meter's check per slice is unchanged."

Later main work is **cur drift, not the batch**: M15-T11's wasm benchmark and interpreter
optimizations (`50b8e563a` + `813748a81`, merged in `476286970`), T25, T44, T45 and the rest of main through `efbb5f58c`. The
change is found with `git log -S'pub struct JobHandle' -- crates/akio-wasm/src/pool.rs` =
`bf36e27d7`; its parent is `2d7698620`.

## Harness and the one difference

- The base-compatible harness — `crates/akio-wasm/examples/wasm_pool_common/mod.rs` and
  `wasm-pool-bench.rs` — uses only API that predates ADR-218, so the same source is built in
  base, feat and cur. It has fit's ABI host and `headers` guest (the wasm scenario's pool
  hand-off), the tiny spin guest, a counting global allocator (live bytes and new blocks), and
  the per-row line `wasm-pool-bench mode=… units=… seconds=… rate=… cpu-us=… errors=… [extras]`.
- The new-API harness — `wasm-pool-job-bench.rs` — is built only for feat and cur, because
  base lacks `JobHandle`, `JobError::Interrupted` and `PoolStats::withdrawn`: **the one harness
  difference**. It has the running stop, the queued withdrawal and the handle-held memory row.
  Both examples install the counting allocator; all trees and rows share it (its two atomics per
  allocation are in every rate; the base/feat/cur A/B is like-for-like).
- The stop's target is the `spin` guest (a loop) whose call has the meter's per-slice interrupt
  check; before the loop it calls the `bench.signal` host function once, which wakes the main
  thread from a condition variable, so the interrupt is raised while the guest is inside the
  call (the stop latency is from the interrupt to the completion; the check per slice is the
  one ADR-218 leaves unchanged). The witness is a job that holds another instance and waits on a
  channel (blocked; no CPU), as in ADR-218's own test; it is never interrupted by a per-job stop.
- `cpu-us` is this process's CPU (all its threads, `/proc/self/task`) per unit, read after the
  warm-up. The bench is in-process (the pool's threads are the process's threads), pinned to
  CPUs 2-9. `pool`, `pool-busy` and `stop-run` are 2 s windows after a warm-up; `accept`,
  `queue-hold` and `stop-queue` are count rows (`JOBS` 524,288 accepted jobs; `QUEUE` 4,096
  queued and `INTERRUPT` 2,048 withdrawn from the back, so each withdrawal scans the queue).

## Scenarios

| Scenario | Trees | What it exercises | What it does not exercise |
|---|---|---|---|
| `pool` | base/feat/cur | fit's `headers` through a 1-instance pool, one job at a time: the wasm scenario's idle hand-off; its acceptance path now allocates the job's interrupt and takes the pool's `Weak`; calls/s and process CPU/call | the stop, the saturated hand-off (next row), the akit end-to-end scenario |
| `pool-busy` | base/feat/cur | the same with 8 jobs in flight, so the worker takes the next job without sleeping: the wasm scenario's saturated hand-off; calls/s and CPU/call | the stop, the idle wake-up (`pool`), the akit end-to-end scenario |
| `accept` | base/feat/cur | one instance held by a waiting job, then `JOBS` trivial jobs accepted and their handles dropped: accepts/s, CPU/accept, live bytes and new blocks per accepted job (the `Arc<AtomicBool>` interrupt and the larger queue entry); none runs while the held job owns the instance | the job's execution (the queued jobs are handed back at the close; the release's teardown may run some), the stop, fit's guest |
| `queue-hold` | feat/cur | the same holding every `JobHandle`: the per-job memory with the handle's `Weak` (the compile-time handle size is reported; its Vec is allocated before the window) | base (no `JobHandle`), the job's execution, the stop |
| `stop-run` | feat/cur | two instances: one holds the waiting witness, the other runs the `spin` guest; the target is interrupted through its `JobHandle` and completes with `Trap::Interrupted`; the witness is not interrupted; stops/s, CPU/stop, stop latency p50/p99/max from the interrupt to the completion (the meter's per-slice check) | the queued withdrawal (next row), base (no `JobHandle`), `close` stopping all, a host call waiting on its budget, the akit end-to-end scenario |
| `stop-queue` | feat/cur | one instance held by the witness; `QUEUE` jobs queued; the last `INTERRUPT` withdrawn through their handles (each withdrawal scans from the front), completions `JobError::Interrupted` on the caller's thread; withdrawals/s, CPU/withdrawal, latency; the remaining run after the witness is released | the front O(1) withdrawal (the ADR tests), the running stop, base (no `JobHandle`) |

- **Hygiene**: each row records the host, commit, 1-minute load, `quiet.state` and the
  `fit-llm`/`qwen4` states before and after, the strata CPU (ms/s) and every other process's CPU
  (ms/s; includes the strata processes as in T40), CONTENDED (fixed rule: fit-llm active, or
  qwen4 active and strata over 2% of a core, or another process over 50 ms/s) and
  CONTENDED_lost (quiet.state missing before/after or fit-llm active before/after). Rows stay in
  `raw` with their labels; CONTENDED and CONTENDED_lost rows are excluded from the medians and
  ratios, and n per cell is the clean rows.
- **Runner**: the T41/T44 split driver (`run.sh` → `go.sh` → `window.sh` → `driver.sh` →
  `row.sh`): short per-row processes, rows appended at once, a no-result row retried up to twice
  (then `raw/failed.txt`; four failed rows stop the driver), rows on disk skipped on a resume,
  `setsid nohup` and `quiet.sh` windows restarted until `ALLDONE`. The window check includes
  `quiet.state` and `/root/bench.lock`; the other session's `httparena-postgres` container and
  `/root/ha-*`/`/root/akio-bench` are not touched. If external interference returns, stop and
  report.

## Reproduce

```sh
bench/results/wasm-jobhandle-2026-12-17/tools/run.sh 7
bench/results/wasm-jobhandle-2026-12-17/tools/run.sh fetch
bench/results/wasm-jobhandle-2026-12-17/tools/run.sh clean
```

It extracts base and feat from git (`git archive`), syncs both and the worktree, copies the
base-compatible sources into base and feat (and the new-API example into feat), builds
`wasm-pool-bench` for all three and `wasm-pool-job-bench` for feat and cur, launches the runner
detached under `quiet.sh`, polls until `ALLDONE`/`STOP`, fetches `raw/` and writes
`raw/summary.md`. The host build is kept at `/root/t50` for a rerun until `run.sh clean`. Local
(akio): `cargo build --release -p akio-wasm --example wasm-pool-bench --example
wasm-pool-job-bench` (the new-API example builds on feat/cur only; the base-compatible one on
base/feat/cur).

## Files

- `tools/run.sh`: extracts base/feat, syncs, builds on the host, launches the runner, polls,
  fetches, writes the medians; `fetch` and `clean` subcommands.
- `tools/on-host-build.sh`: copies the examples and builds the harnesses for base, feat and cur.
- `tools/row.sh`: one row (the bench process pinned to CPUs 2-9, its units/rate/cpu/errors and
  extras, quiet/fit/qwen and other/strata hygiene).
- `tools/driver.sh`: the resumable 7 rounds × 6 scenarios × tree set walk.
- `tools/window.sh`, `tools/go.sh`: restarts the driver until `ALLDONE`/`STOP`, under `quiet.sh`.
- `tools/medians.py`: the tables (rates/CPU, memory per job, stop latency, hygiene).
- `raw/`, `report.md`: added by the run.

## What the row needs

The row says **benchmarked: no**, **optimized: no**. The run measures the wasm scenario's pool
hand-off (`pool`, `pool-busy`), the accepted-job cost and memory (`accept`, `queue-hold`) and
the new per-job stops (`stop-run`, `stop-queue`); the numbers, the window hygiene and the
decision go in [report.md](report.md). The row is benchmarked from the numbers and optimized
only if a measured win appears.

## Not measured

The akit `wasm` end-to-end scenario (the `pool`/`pool-busy` rows are its pool hand-off proxy);
the meter's per-slice check's own cost (ADR-218 leaves it unchanged; the running stop exercises
it); the guest's real work beyond fit's `headers` (the stop rows use the spin guest); queued
withdrawals from the front or the middle (the back is measured; ADR-218's tests cover the
semantics); `close` stopping every job; a host function waiting on its budget and
`Pooled::budget`'s interrupt; `JobHandle` clone/Send/Sync and a handle outliving its pool; the
job closures'/completions' memory; other pool sizes/queues/timeouts; `submit_to`; other
CPUs/OSes/io_uring/networks; the `Denied`/refusal paths; the akit bridge; any production
change.
