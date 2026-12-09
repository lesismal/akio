# M15-T04: what one task costs the logical pool

**Run 2026-12-10 on the benchmark host (gpu51), under `quiet.sh`; results in
[report.md](report.md).** The micro-benchmark is `crates/akio-pool/benches/handoff.rs`; this
directory holds the driver, the raw rows and the report.

The question, from the DEV-PLAN row for the logical pool: there was no same-run micro-bench of
submit/complete cost per task, and the one shared `Mutex` + `Condvar` queue is where contention
would be. `handoff.rs` measures the pool alone — empty jobs, no handler, no I/O and no engine, so
every nanosecond in a row is the pool's own path.

## What the rows are

The bench prints one tab-separated row per scenario and producer count:

```text
scenario  variant  round  threads  producers  jobs  wall_ns  ns_per_job  jobs_per_s
```

| scenario | variant | what the row measures |
|---|---|---|
| `submit` | `new` | Admission only: producers push empty jobs while every pool thread is parked in a job of its own, so nothing runs during the measurement. 1 producer is the cost with no lock contention; 2, 4 and 8 are what the shared lock adds. |
| `submit` | `batch1`, `batch8`, `batch64` | The same through `try_execute_batch` with 1, 8 and 64 jobs per call: the per-job admission cost when hand-offs are batched, i.e. the ceiling of ADR-176's "batched hand-offs" follow-up. |
| `submit` | `resume` | The same through the resumed-work lane (`Pool::resume`, taken first): what the second lane costs on the way in. |
| `drain` | `release` | Completion only: a queue already full of empty jobs, threads released onto it. Pop, run, look again, with no submission in it. |
| `roundtrip` | `spin` | One producer, one thread, submit and wait, back to back: an end-to-end hand-off while the thread is looking for work, no futex. |
| `roundtrip` | `sleep` | The same after an idle gap (default 1 ms, well past the pool's 10 µs spin), so the thread has parked: the wake-up pair a `spawn_blocking` pays when the pool is otherwise idle. |
| `flow` | `steady` | Producers and threads both busy: the steady-state cost of one hand-off, wake-ups included, which is what a server's CPU per request through the pool is made of. |

## How to run it

On the benchmark host, from the tree under test (a clean checkout; `b` is main, `n` a candidate
pool):

```sh
# once per build, in the same window (own CARGO_TARGET_DIR per tag)
/root/akio-bench/quiet.sh run bench/results/pool-2026-12-10/tools/build.sh b /root/m15t04/src-b
/root/akio-bench/quiet.sh run bench/results/pool-2026-12-10/tools/build.sh n /root/m15t04/src-n

# rows: alternating the order every round, alone on the host under quiet.sh
/root/akio-bench/quiet.sh run bench/results/pool-2026-12-10/tools/run.sh 9 b \\
    --iters 200000 --threads 4 --producers 1,2,4,8 --only submit,batch,resume,drain,flow
/root/akio-bench/quiet.sh run bench/results/pool-2026-12-10/tools/run.sh 9 b,n \\
    --iters 200000 --threads 4 --producers 1,2,4,8 --only submit,drain,flow
/root/akio-bench/quiet.sh run bench/results/pool-2026-12-10/tools/run.sh 7 b,n \\
    --only roundtrip --iters 20000 --gap-us 200
```

`quiet.sh` is the host's own harness: it takes `/root/bench.lock` exclusively, stops the model
service and the kind cluster, sets the performance power profile and restores all of it after.
The scripts take no lock of their own, so they must run inside that window (a second, nested
exclusive `flock` on the same file would wait for the outer hold for ever). The round-trip
scenario parks a thread for the whole gap, so it is run on its own with fewer iterations; the
queue scenarios take 200,000 per producer in a couple of seconds.

The bench can also be run on its own for one number without the driver:

```sh
cargo bench -p akio-pool --bench handoff -- --iters 200000 --threads 4 --producers 1,2,4,8
```

`run.sh` refuses to start beside another hand-off bench or a cargo build, records the host, the
load average and the commit of every build in `env.txt` and next to every row, and writes the
bench's own output per run.

## Reproducing the tables

[raw/baseline](raw/baseline) is the clean 7-round baseline (`fast/`: submit, batch, resume,
drain, flow; `roundtrip/`: the round trips). [raw/ab](raw/ab) is the 9-round A/B against the
batched completion. [raw/contended-ab](raw/contended-ab) is the first candidate's A/B from a
window with a kind control plane starting and restarting on the host: ratios only, no absolute
number in the report comes from it. Each has `rows.tsv` (the tag, the driver's round, the load
average the row was taken at, then the bench's own nine columns — its own round column is always
1, one call is one round), `env.txt` (host, kernel, CPUs, load average, free space, commits) and
the bench's output per run. The first rows.tsv the driver wrote had no driver round (the bench's
own column was always 1) and a later one dropped the load, so the committed rows were rebuilt
from the bench's per-run output with the load average from the driver's record; `run.sh` now
writes both.

The A/B's `n` build is the tree committed as `f34cc24d`; `raw/ab/fast/env.txt` names it by the
driver tag `drain-batch-cheap-guard` rather than a commit. Later commits to
`crates/akio-pool/src/lib.rs` only correct comments and add the tests of the batched path, so the
compiled code the numbers were taken from is the code at the tip.
