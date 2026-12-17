# M15-T50: One job of an instance pool stopped alone (`JobHandle`) (ADR-218, akit A327)

**Reported window: one `quiet.sh` window on the benchmark host (`gpu51`, `192.168.1.3`),
2026-12-17 14:42:47-14:45:07 local (06:42:47-06:45:07 UTC). Final set: 105/105 rows, 0
failed/zero-rate rows, 0 retries, 3 rows CONTENDED (kept in `raw`, labels kept, excluded from
the medians/ratios), 0 CONTENDED_lost, 102 clean rows, clean n per cell 6-7 (minimum 6), no
rerun.** **base** = `2d7698620` (the parent of `bf36e27d7`, the tree before ADR-218), **feat** =
`fabefd7a9` (the ADR-218 batch tip, in main), **cur** = the branch tree (main `efbb5f58c` + this
harness; runner commit `0b90aa094`). None of the three is called `main`. Later main work is cur
drift, not the batch: M15-T11's wasm benchmark and interpreter/instantiation optimizations
(`50b8e563a` + `813748a81`, merged in `476286970`), T25, T44, T45 and the rest of main through `efbb5f58c`.

## What was measured

- The ADR-218 batch is two contiguous commits: **`bf36e27d7`** (`akio-wasm`:
  `InstancePool::submit` and `submit_to` return a `JobHandle`; each accepted job allocates its
  own interrupt, an `Arc<AtomicBool>`, held in both its queue entry and its handle, and the
  handle holds a `Weak<dyn Withdraw>` of the pool; `JobHandle::interrupt` withdraws a waiting
  job unrun with `JobError::Interrupted` on the caller's thread and bumps
  `PoolStats::withdrawn`, or traps a running call with `Trap::Interrupted` and remakes its
  instance; `close` still interrupts every running job through the running job's interrupt; the
  meter's per-slice check still reads one interrupt) and **`fabefd7a9`** (ADR-218, CHANGELOG,
  DEV-PLAN, ADR index).
- 6 scenarios × the trees each runs on × 7 rounds = 105 rows, one run per `(scenario, tree)` per
  round, scenario and tree order rotating, pinned to CPUs 2-9 (`taskset -c 2-9`), one quiet
  window:
  - **base/feat/cur**: **`pool`** (fit's `headers` guest through a 1-instance pool, 1 in flight,
    2 s window after warm-up; calls/s and process CPU/call), **`pool-busy`** (the same with 8
    jobs in flight, 2 s window; saturated pool hand-off), **`accept`** (one instance held by a
    waiting witness job, then `JOBS = 524,288` trivial jobs accepted and their handles dropped;
    accepts/s, CPU/accept, live bytes/job and allocs/job from the counting allocator).
  - **feat/cur only (base lacks `JobHandle`, `JobError::Interrupted`, `PoolStats::withdrawn`)**:
    **`queue-hold`** (`JOBS = 524,288` accepted jobs holding every `JobHandle` in a preallocated
    `Vec`; accepts/s, CPU/accept, bytes/job, allocs/job, compile-time `size_of::<JobHandle>()`),
    **`stop-run`** (2 instances: one holds a blocked witness, the other runs the `spin` guest and
    is interrupted through its `JobHandle` after signalling entry, remaking the instance on each
    trap; 2 s window; stops/s, CPU/stop, stop latency p50/p99/max), **`stop-queue`** (1 instance
    held by a witness, `QUEUE = 4,096` jobs queued, last `INTERRUPT = 2,048` withdrawn from the
    back so each withdrawal scans the queue, then the witness is released so the remaining 2,048
    run; withdrawals/s, CPU/withdrawal, stop latency p50/p99/max).
- **Which scenarios exercise which batch change, and what they do not**:

  | Scenario | Trees | What it exercises | What it does not exercise |
  |---|---|---|---|
  | `pool` | base/feat/cur | fit's `headers` through a 1-instance pool, 1 in flight: the wasm scenario's idle hand-off; its acceptance path now allocates the job's interrupt and takes the pool's `Weak`; calls/s and process CPU/call | the stop, the saturated hand-off (next row), the akit end-to-end scenario |
  | `pool-busy` | base/feat/cur | the same with 8 jobs in flight, so the worker takes the next job without sleeping: the wasm scenario's saturated hand-off; calls/s and CPU/call | the stop, the idle wake-up (`pool`), the akit end-to-end scenario |
  | `accept` | base/feat/cur | one instance held by a waiting job, then 524,288 trivial jobs accepted and their handles dropped: accepts/s, CPU/accept, live bytes and new blocks per accepted job (the `Arc<AtomicBool>` interrupt and the larger queue entry); none runs while the witness holds the instance | the job's execution (the teardown after the witness release may run a few before `close`), the stop, fit's guest |
  | `queue-hold` | feat/cur | the same holding every `JobHandle`: per-job heap memory with the handle's `Weak` and inline `size_of::<JobHandle>()` (its `Vec` is preallocated before the window) | base (no `JobHandle`), the job's execution, the stop |
  | `stop-run` | feat/cur | two instances: one holds the blocked witness, the other runs `spin`; the target is interrupted through its `JobHandle` and completes with `Trap::Interrupted` (instance remade); the witness is never interrupted; stops/s, CPU/stop, stop latency p50/p99/max (the meter's per-slice check) | the queued withdrawal (next row), base (no `JobHandle`), `close` stopping all, a host call waiting on its budget, the akit end-to-end scenario |
  | `stop-queue` | feat/cur | one instance held by the witness; 4,096 jobs queued; the last 2,048 withdrawn from the back through their handles (each scans from the front), completions `JobError::Interrupted` on the caller's thread; remaining 2,048 run after witness release; withdrawals/s, CPU/withdrawal, latency | front O(1) withdrawal, the running stop, base (no `JobHandle`) |

- **Harness and the one difference**: the base-compatible harness
  (`crates/akio-wasm/examples/wasm_pool_common/mod.rs` and `wasm-pool-bench.rs`) uses only API
  that predates ADR-218, so the same source is built in base, feat and cur. The new-API harness
  (`wasm-pool-job-bench.rs`) is built only for feat and cur because base lacks `JobHandle`,
  `JobError::Interrupted` and `PoolStats::withdrawn` — **the one harness difference**. Both
  examples install the counting global allocator so all three trees and all six scenarios share
  the same allocator overhead (like-for-like A/B). The bench is in-process (the pool's worker
  threads are threads of the bench process); `cpu-us` is the process's CPU across all threads
  (`/proc/self/task`) per unit over the measured window.
- **Hygiene and runner**: short per-row processes (`tools/row.sh`) under the T41/T44 resumable
  split driver (`tools/go.sh` with `setsid nohup`, `window.sh`, `driver.sh`), rows appended to
  `raw/rows.tsv` immediately, up to 2 retries on a no-result row (0 occurred). Each row records
  host, commit, 1-minute load, `quiet.state` and `fit-llm`/`qwen4` states before and after,
  `strata` CPU (ms/s), every other process's CPU (ms/s; includes `strata`), CONTENDED (fixed
  rule: `fit-llm` active, or `qwen4` active and `strata > 20 ms/s`, or `other > 50 ms/s`) and
  CONTENDED_lost (`quiet.state` missing or `fit-llm` active before/after). CONTENDED and
  CONTENDED_lost rows remain in `raw/rows.tsv` with their labels and are excluded from the
  medians and ratios; `n` per cell is the clean row count.

## Result

`raw/rows.tsv` (105 rows, 102 clean); the tables below are `raw/summary.md`.

| Scenario | n (base/feat/cur) | base | feat | cur | feat/base ratio of medians | feat/base same-round median (min-max) | cur/base ratio of medians | cur/base same-round median (min-max) | CPU us/unit base / feat / cur |
|---|---:|---:|---:|---:|---:|---|---:|---|---|
| fit headers through a 1-instance pool (calls/s) | 7/7/7 | 90,737 (87,960-91,162) | 91,393 (89,855-92,665) | 93,378 (92,277-94,752) | 1.007 | 1.013 (1.002-1.022) | 1.029 | 1.035 (1.024-1.050) | 14.29 / 14.24 / 13.84 |
| fit headers, 8 in flight, 1 instance (calls/s) | 7/7/7 | 160,116 (157,440-163,336) | 163,549 (158,275-164,956) | 168,284 (162,582-169,357) | 1.021 | 1.010 (0.990-1.048) | 1.051 | 1.040 (0.998-1.069) | 8.70 / 8.64 / 8.43 |
| accept path, one held instance (accepts/s) | 7/6/7 | 20,163,830 (19,432,402-20,532,374) | 11,635,266 (11,367,379-11,843,061) | 11,600,390 (11,407,910-11,912,358) | 0.577 | 0.576 (0.568-0.609) | 0.575 | 0.576 (0.556-0.613) | 0.04 / 0.06 / 0.08 |

| Scenario (new API; feat/cur only) | n (feat/cur) | feat | cur | cur/feat ratio of medians | cur/feat same-round median (min-max) | CPU us/unit feat / cur |
|---|---:|---:|---:|---:|---|---|
| accept + held JobHandles (accepts/s) | 7/7 | 10,796,587 (10,565,087-11,066,366) | 10,762,055 (10,039,215-10,852,032) | 0.997 | 0.993 (0.930-1.023) | 0.08 / 0.08 |
| running job interrupted beside a witness (stops/s) | 6/6 | 40,673 (39,223-42,555) | 46,742 (46,475-46,956) | 1.149 | 1.141 (1.103-1.191) | 31.66 / 27.86 |
| queued jobs withdrawn from the back (withdrawals/s) | 7/7 | 871,305 (830,116-901,597) | 874,192 (852,664-889,016) | 1.003 | 0.994 (0.970-1.071) | 0.00 / 0.00 |

| Scenario | n (base/feat/cur or feat/cur) | bytes/job base/feat/cur | allocs/job base/feat/cur | handle size (B) |
|---|---:|---|---|---:|
| accept path, one held instance (accepts/s) | 7/6/7 | 40.0 / 80.0 / 80.0 | 1.00 / 2.00 / 2.00 | -- |
| accept + held JobHandles (accepts/s) | 7/7 | 80.0 / 80.0 | 2.00 / 2.00 | 32 |

| Scenario | n (feat/cur) | stop p50 us feat/cur | stop p99 us feat/cur | stop max us feat/cur | queue / interrupted |
|---|---:|---|---|---|---|
| running job interrupted beside a witness (stops/s) | 6/6 | 17.98 / 15.04 | 21.38 / 18.34 | 273.17 / 172.48 | -- |
| queued jobs withdrawn from the back (withdrawals/s) | 7/7 | 1.13 / 1.12 | 1.45 / 1.45 | 5.59 / 6.02 | 4096/2048 |

Rates and CPU us/unit use only the 102 clean rows; the 3 CONTENDED rows stay in `raw/rows.tsv`
and are excluded (`n` is the clean row count per cell).

- **Fit `headers` pool hand-off (`pool` and `pool-busy`) shows no measurable cost from ADR-218.**
  Idle hand-off (`pool`, 1 in flight): feat/base **1.007** by ratio of medians, **1.013**
  (1.002-1.022) same-round, CPU 14.29 / 14.24 us/call. Saturated hand-off (`pool-busy`, 8 in
  flight): feat/base **1.021** by ratio of medians, **1.010** (0.990-1.048) same-round, CPU
  8.70 / 8.64 us/call. At ~6-11 us per real guest call, the ~36 ns accept overhead below (~0.3-0.6%
  of a call) is within the noise. **cur** is +2.9% on `pool` (`cur/base` 1.029; same-round
  1.035, 1.024-1.050; CPU 13.84 us/call) and +5.1% on `pool-busy` (`cur/base` 1.051; same-round
  1.040, 0.998-1.069; CPU 8.43 us/call) — that improvement is later **cur drift** from M15-T11's
  wasm optimizations, not ADR-218.
- **Bare `accept` exposes ADR-218's exact per-accepted-job cost**: 20,163,830 → 11,635,266
  accepts/s (feat/base **0.577** by ratio of medians; same-round **0.576**, 0.568-0.609; cur
  11,600,390, cur/base **0.575**, 0.576, 0.556-0.613; ~49.6 → ~85.9 ns/accept, **+36 ns/accept**;
  CPU 0.04 → 0.06 / 0.08 us/accept). Live heap memory doubles from **40.0 → 80.0 B/job**
  (+40.0 B/job) and allocations double from **1.00 → 2.00 allocs/job** (+1.00 alloc/job): on
  base, each queued job is 32 B in `VecDeque<Queued<S>>` (`task` 16 B + `expires` 16 B) plus an
  8 B boxed closure; ADR-218 adds 16 B to `Queued<S>` (`id: u64` + `interrupt: InterruptHandle`)
  plus a 24 B heap `Arc<AtomicBool>` (`InterruptHandle::new()`). On every row `ran-before=0` and
  `witness-ok=1`; `ran-after-teardown` (jobs the worker grabbed between releasing the witness
  and `drop(pool)` closing) is 17-67 of 524,288, outside the timed window.
- **`queue-hold` (feat/cur only)**: holding all 524,288 `JobHandle`s in a preallocated `Vec`
  keeps heap memory at **80.0 B/job** and **2.00 allocs/job** (0 extra heap allocations); each
  handle is **32 B** inline (`id: u64` 8 B + `InterruptHandle` 8 B + `Weak<dyn Withdraw>` 16 B).
  Accept rate is 10,796,587 feat / 10,762,055 cur accepts/s (`cur/feat` **0.997**; same-round
  0.993, 0.930-1.023; CPU 0.08 / 0.08 us/accept; ~7% below `accept` because the handles are
  retained in the `Vec` instead of dropped immediately; `ran-before=0`, `witness-ok=1`,
  `ran-after-teardown` 22,704-27,083 while the `Vec` of handles is dropped before `drop(pool)`).
- **`stop-run` (feat/cur only)**: interrupting a running `spin` job through its `JobHandle`
  beside a blocked witness runs at **40,673 stops/s** on feat (CPU 31.66 us/stop; stop latency
  p50 **17.98** us, p99 **21.38** us, max **273.17** us; range across clean rows p50
  16.91-18.91, p99 20.86-23.29, max 256.56-635.30 us) and **46,742 stops/s** on cur (CPU 27.86
  us/stop; p50 **15.04** us, p99 **18.34** us, max **172.48** us; ranges p50 14.96-15.14, p99
  17.26-18.57, max 58.36-278.50 us). `cur/feat` is **1.149** (same-round **1.141**, 1.103-1.191):
  every trapped call remakes its instance (`traps == remade` on every row, 78,447-85,111 on feat
  and 92,950-93,911 on cur; `withdrawn=0`, `witness-ok=1`), so M15-T11's faster instantiation
  and interpreter entry in `cur` account for the +14.9% gain (cur drift, not ADR-218).
- **`stop-queue` (feat/cur only)**: with 4,096 jobs queued behind a witness, withdrawing the
  last 2,048 from the back (each scanning from the front of the queue) runs at **871,305** feat
  / **874,192** cur withdrawals/s (`cur/feat` **1.003**; same-round **0.994**, 0.970-1.071),
  with stop latency p50 **1.13 / 1.12** us (1.08-1.18 / 1.09-1.17), p99 **1.45 / 1.45** us
  (1.36-1.58 / 1.40-1.70), max **5.59 / 6.02** us (3.99-46.16 / 3.87-12.97). Every row reports
  exact counts (`queue=4096`, `interrupted=2048`, `withdrawn=2048`, `done-interrupted=2048`,
  `ran=2048`, `done-ok=2048`, `witness-ok=1`). Process CPU reads `0.00 / 0.00` us/unit because
  2,048 withdrawals complete in ~2.35 ms total wall time, under one 10 ms Linux `/proc/self/task`
  clock tick (`USER_HZ = 100`); the per-withdrawal wall latency (~1.12 us p50) is the accurate
  cost.
- **Decision**: On fit's `headers` pool hand-off (`pool` and `pool-busy`, the proxy for akit's
  `wasm` scenario), ADR-218 adds no measurable cost (`feat/base` 1.007 and 1.021). The bare
  `accept` microbenchmark quantifies the exact cost of per-job interruption (+40.0 B/job, +1.00
  alloc/job, ~+36 ns/accept, 0.577× bare accept rate; `JobHandle` 32 B inline with 0 extra heap
  allocations), which is inherent to each accepted job owning its own `Arc<AtomicBool>`
  interrupt in both its `JobHandle` and queue entry and is invisible inside real guest calls.
  There is no safe way to recycle the `Arc<AtomicBool>` while callers may retain `JobHandle`
  after a job finishes, and no measured win on the real workload. No production change; no
  further pass. The DEV-PLAN row is benchmarked **yes**, optimized **yes (checked, no further
  pass)**.

## Hygiene and window

| Scenario | rows (base/feat/cur) | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED rows (base/feat/cur) | CONTENDED_lost rows (base/feat/cur) | errors |
|---|---|---:|---:|---:|---:|---:|---|---|---|
| fit headers through a 1-instance pool (calls/s) | 7/7/7 | 0.0-20.6 | -12820.1-4.1 | 21/21 | 0/21 | 21/21 | 0/0/0 | 0/0/0 | 0 |
| fit headers, 8 in flight, 1 instance (calls/s) | 7/7/7 | 0.0-17.0 | 0.0-4.4 | 21/21 | 0/21 | 21/21 | 0/0/0 | 0/0/0 | 0 |
| accept path, one held instance (accepts/s) | 7/7/7 | 0.0-161.3 | 0.0-0.0 | 21/21 | 0/21 | 21/21 | 0/1/0 | 0/0/0 | 0 |
| accept + held JobHandles (accepts/s) | -/7/7 | 0.0-0.0 | 0.0-0.0 | 14/14 | 0/14 | 14/14 | -/0/0 | -/0/0 | 0 |
| running job interrupted beside a witness (stops/s) | -/7/7 | 0.0-367.5 | 0.0-13915.6 | 14/14 | 0/14 | 14/14 | -/1/1 | -/0/0 | 0 |
| queued jobs withdrawn from the back (withdrawals/s) | -/7/7 | 0.0-0.0 | 0.0-0.0 | 14/14 | 0/14 | 14/14 | -/0/0 | -/0/0 | 0 |

- 105 rows, all 7 rounds for every `(scenario, tree)`; 0 failed/zero-rate rows, 0 retries, 0
  errors; 102 clean rows, 3 CONTENDED rows (kept in `raw/rows.tsv`, excluded from medians and
  ratios), 0 CONTENDED_lost; clean `n` per cell is 6-7 (no rerun needed).
- Every row had `quiet.state` present before and after and `fit-llm` inactive before and after;
  `qwen4` was active throughout (105/105). Load1 stayed in 1.05-1.23 (benchmark's own load
  included). Across the 102 clean rows, `other` was 0.0-20.6 ms/s and non-negative `strata` was
  0.0-4.5 ms/s (one clean row, `r=3 cur pool`, had `strata = -12,820.1 ms/s` with `other = 8.4`
  ms/s because a `strata` process exited during the row, reducing the aggregate `strata` tick
  sum).
- The 3 CONTENDED rows (all excluded):
  - `r=2 feat stop-run`: `other = 367.5 ms/s`, `strata = 0.0` (brief host background spike).
  - `r=7 feat accept`: `other = 161.3 ms/s`, `strata = 0.0` (a single 10 ms tick on a ~62 ms
    count row exceeds the 50 ms/s threshold).
  - `r=7 cur stop-run`: `strata = 13,915.6 ms/s`, `other = 0.0` (a `strata` process
    spawned/restarted during the row while `qwen4` was active).
- Host state:
  - `raw/before.txt` (14:42:06 local): AMD Ryzen 7 7800X3D (16 threads), Linux 7.0.0-44-generic,
    `rustc 1.100.0 (0ef1bc386 2026-11-09)`, df 49G avail (89%), load 0.06, `fit-llm` active,
    `qwen4` active, `quiet.state` absent, no Docker containers, `/root/bench.lock` present.
  - `raw/after.txt` (14:45:14 local): df 48G avail, load 1.03, `fit-llm` active, `qwen4` active,
    `quiet.state` absent, conntrack 28.
  - `raw/host-after-clean.txt` (14:46:06 local): `/root/t50` absent, `quiet.state` absent,
    `fit-llm`/`qwen4`/`gnome-remote-desktop` active, no Docker containers, no `/server`, no
    benchmark processes, df 49G avail (89%), load 0.44, conntrack 24. `quiet.sh`'s pre-existing
    `fitconf-control-plane` container start error in `raw/run.log` is not ours.

## Not measured

The akit `wasm` end-to-end scenario (`pool` and `pool-busy` are its pool hand-off proxy); the
meter's per-slice check's own cost (ADR-218 leaves it unchanged; `stop-run` exercises it); real
guests beyond fit's `headers` (`stop-run` and `stop-queue` use the tiny `spin` guest); queued
withdrawals from the front or middle of the queue (the back scan is measured; ADR-218's tests
cover the semantics); `close` stopping every running job; a host function waiting on its budget
and `Pooled::budget`'s interrupt; `JobHandle` clone/`Send`/`Sync` and a handle outliving its
pool; job closures' and completions' memory; other pool sizes, queue depths and timeouts;
`submit_to`; other CPUs, OSes, `io_uring` or networks; `Denied`/refusal paths; the akit bridge;
any production change. The 3 CONTENDED rows stay in `raw/rows.tsv` and are excluded from the
medians and ratios.

## Reproduce

```sh
bench/results/wasm-jobhandle-2026-12-17/tools/run.sh 7
bench/results/wasm-jobhandle-2026-12-17/tools/run.sh fetch
bench/results/wasm-jobhandle-2026-12-17/tools/run.sh clean
```

One command extracts base and feat, syncs both and the branch worktree, builds `wasm-pool-bench`
for base/feat/cur and `wasm-pool-job-bench` for feat/cur on the host, runs the split driver
under `quiet.sh`, polls until `ALLDONE`/`STOP`, fetches `raw/`, and writes `raw/summary.md`.
Local (akio): `cargo build --release -p akio-wasm --example wasm-pool-bench --example
wasm-pool-job-bench`.

## Files

- `tools/run.sh`, `on-host-build.sh`, `row.sh`, `driver.sh`, `window.sh`, `go.sh`, `medians.py`:
  the runner and analysis scripts (medians exclude CONTENDED and CONTENDED_lost and print clean
  `n` per cell).
- `raw/rows.tsv`: 105 rows (102 clean, 3 CONTENDED, 0 CONTENDED_lost); `raw/failed.txt` absent
  (0 failed); `raw/` also contains the 105 per-row `load-*.log` files, `ALLDONE`, `driver.log`,
  `row.log`, `run.log`, `env.txt`, `before.txt`, `after.txt`, and `host-after-clean.txt`.
- `raw/summary.md`: the tables above.
- `README.md`: the method (the measured results and decision are this report).
