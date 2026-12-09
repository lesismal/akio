# M15-T04: what one task costs the logical pool

2026-12-10, the benchmark host gpu51 (AMD Ryzen 7 7800X3D, 8 cores / 16 threads, Linux 7.0.0-44),
akio `ba25c1f7` (main) plus the bench of this task, under `quiet.sh`. The question: what does one
job cost to hand to the logical pool, and to get it run — and does anything that cost points at
win?

**Answer: admission of one task costs 12 ns when no other thread submits, and up to 89 ns under
eight submitters; a task's completion costs 115 ns with four threads. The completion is the
expensive half because every job takes the queue's lock twice and touches the completion counter;
the job itself is empty. Batching the completion — a thread takes up to 8 jobs under one lock once
the backlog is past 1,024 — cuts that to 32 ns per task (0.289 against the A/B's own main, 111.5
ns; 0.278 against the 115.3 ns standalone baseline), and 191 → 153 ns per task in the
eight-producer steady state (0.786), with nothing else outside the build-to-build noise. That is
adopted. The shared lock's contention between submitters (12 → 89 ns from one to eight) remains;
a per-thread hand-off, which would cut it, is not done.**

## Setup

One bench, `crates/akio-pool/benches/handoff.rs` (new, `#[bench]`-less: `cargo bench -p
akio-pool --bench handoff`), four producer threads and four pool threads unless a row says
otherwise, empty jobs (a zero-sized closure: no allocation, no handler), 200,000 jobs per
producer for the queue scenarios and 20,000 round trips with a 200 µs idle gap. Scenarios:

| scenario | what the row measures |
|---|---|
| `submit new` | admission alone: producers push while every pool thread is parked in a job of its own |
| `submit batch1/8/64` | the same through `try_execute_batch`, 1, 8 and 64 jobs per call |
| `submit resume` | the same through the resumed-work lane (`Pool::resume`, taken first) |
| `drain` | completion alone: a queue full of empty jobs, the threads released onto it, no submitter |
| `roundtrip spin` | one producer, one thread, submit-and-wait back to back (the thread is looking for work) |
| `roundtrip sleep` | the same after a 200 µs idle gap (the thread has parked: two futex wakes) |
| `flow` | producers and threads both busy: the steady state, wake-ups included |

`tools/build.sh` builds one source tree per tag with its own `CARGO_TARGET_DIR`;
`tools/run.sh` takes rows, alternating the tag order every round, alone on the host inside
`/root/akio-bench/quiet.sh run` (exclusive `/root/bench.lock`, model service and kind cluster
stopped, performance power profile, restored afterwards). A row is `tag`, the driver's round, the
load average the row was taken at, then the bench's own nine columns (its round column is always
1: one call is one round). The rows in [raw](raw/) were rebuilt from the bench's per-run output
with the load average from the driver's own record; the driver writes both itself now.

The host was otherwise idle when each run started (no other bench or build; the load average in
the rows, 0.48-1.63, is the bench's own threads). One earlier window (01:22-01:30) had a kind control
plane starting and restarting on the host; its rows are kept in
[raw/contended-ab](raw/contended-ab) but no absolute number below comes from it. 7 rounds for the
baseline, 9 rounds for the A/B's queue scenarios and 7 for its round trips (the round-trip
scenario parks a thread for each gap and runs shorter).

## Admission and completion per task (main, `b`)

Median of 7 rounds, nanoseconds per task; the range is the rounds' min-max.

| scenario | 1 producer | 2 | 4 | 8 |
|---|---:|---:|---:|---:|
| `submit new` | 12.5 (11.4-14.1) | 54.1 (16.7-62.3) | 69.4 (67.2-70.5) | 89.5 (85.7-92.8) |
| `submit resume` | 12.0 (10.8-16.4) | 48.6 (25.5-60.5) | 55.7 (53.5-59.5) | 79.4 (78.5-87.4) |
| `submit batch8` | 3.0 (2.7-3.1) | 9.4 (6.1-11.7) | 14.4 (12.3-15.2) | 21.2 (19.6-21.7) |
| `submit batch64` | 1.4 (1.3-1.5) | 2.4 (2.0-2.6) | 2.9 (2.7-3.1) | 8.9 (8.7-9.2) |
| `submit batch1` | 14.8 (14.1-15.2) | 67.8 (61.1-80.2) | 97.2 (86.0-104.9) | 124.3 (114.4-127.2) |

| scenario | ns per task |
|---|---:|
| `drain` (completion, 4 threads) | 115.3 (110.0-118.8) |
| `flow` 1 producer | 359.2 (355.2-388.2) |
| `flow` 2 | 256.5 (249.3-269.9) |
| `flow` 4 | 179.1 (172.9-181.6) |
| `flow` 8 | 191.4 (189.5-202.1) |
| `roundtrip spin` | 598.5 (591.0-600.5) |
| `roundtrip sleep` | 4,046 (4,002-4,077) |

What the rows say:

- **Admission is cheap alone and expensive under contention.** 12.5 ns with one submitter is a
  lock, a `VecDeque` push and the atomics around it; four submitters pay 69 ns and eight 90 ns —
  the lock itself, not the queue, is what grows. `try_execute_batch` shows where a batched
  hand-off lands: 3.0 ns at 8 jobs per call and 1.4 ns at 64 with one submitter (the same work,
  one lock per batch), 21 and 8.9 with eight submitters.
- **Batching the queue by hand is much better than `batch1`.** `batch1` (the same call with one
  job) costs 14.8 ns at one submitter and 124 ns at eight: it pays the batch's bookkeeping on
  top of the single-job path, so nothing should route one job through it.
- **The resume lane costs the same as new work on the way in** (12.0 against 12.5 at one
  submitter, 79 against 90 at eight; the two are within the ranges at every count). Taking
  resumed work first costs nothing measurable at admission.
- **Completion costs more than admission.** 115 ns per empty task with four threads is two lock
  acquisitions per job plus the completion counter, the `queued` store and the dispatch, with
  four threads contending for the same two cache lines. The job itself runs nothing.
- **A round trip is ~600 ns when the thread is looking for work, ~4.0 µs when it has parked.**
  The 3.4 µs difference is the two futex wakes per task (submitter → thread, thread → submitter);
  it is why a pool that goes idle between tasks is expensive per task and why the pool tries to
  keep one thread looking for 10 µs before sleeping.
- **The steady state costs between the two halves**: 359 ns per task with one producer (wake-ups
  dominate), 179-191 with four to eight (admission and completion, contending).

`perf` on `flow` (4 producers) agrees: 24.5% of its cycles are in
`<std::sys::sync::mutex::futex::Mutex>::lock_contended` (13.9% on the threads, 9.0% on the
submitters) and 21% in the kernel's futex wake paths.

## The change it points at: a batched completion (adopted)

Every completion takes the queue's lock twice: once to pop, once after the job to look again.
When the pool is behind, nothing a thread takes for itself is missed by another thread — there is
more work queued than the pool can run at once. So a thread that finds the backlog past
`DRAIN_BACKLOG` (1,024 jobs left after the job it just took) takes up to `DRAIN` (8) jobs under
the same lock and runs them in turn. The queue's length is published once per batch instead of
once per job, and the completion counter is still bumped once per job. Below the line — the
steady state of a pool that keeps up — the thread takes one job per look exactly as before.

Same-run A/B, `b` (main) against `n` (the change), alternating order every round, 9 rounds,
load average 0.48-1.63 (the bench's own); `n/b` is the median of the per-round ratios. The `n`
build is the tree committed as `f34cc24d` (its env.txt names it by the driver tag
`drain-batch-cheap-guard`); later commits to `crates/akio-pool/src/lib.rs` only fix comments and
add the tests of this path, so its compiled code is the code measured:

| scenario | `b` ns/task (median) | `n` ns/task (median) | `n/b` | per-round `n/b` |
|---|---:|---:|---:|---|
| `drain` (4 threads) | 111.5 (108.6-116.1) | 32.1 (31.8-32.6) | **0.289** | 0.276-0.297 |
| `flow` 1 producer | 357.3 (353.1-372.3) | 357.3 (350.7-366.0) | 1.005 | 0.942-1.027 |
| `flow` 2 | 257.0 (246.7-268.0) | 258.7 (242.8-267.2) | 1.004 | 0.941-1.074 |
| `flow` 4 | 172.0 (165.6-177.9) | 171.9 (161.7-191.1) | 1.034 | 0.939-1.088 |
| `flow` 8 | 191.0 (186.7-201.3) | 153.4 (145.8-162.8) | **0.786** | 0.747-0.862 |
| `roundtrip spin` | 609.7 (606.3-629.0) | 603.1 (596.5-636.7) | 0.990 | 0.959-1.034 |
| `roundtrip sleep` | 4,113 (4,066-4,140) | 4,088 (4,039-4,371) | 0.993 | 0.982-1.060 |
| `submit new` 1 | 12.3 (11.3-12.9) | 12.2 (11.5-13.7) | 1.006 | 0.934-1.121 |
| `submit new` 2 | 55.9 (52.8-60.5) | 59.6 (56.7-61.3) | 1.070 | 0.952-1.129 |
| `submit new` 4 | 69.9 (68.9-71.0) | 69.4 (66.9-70.7) | 0.989 | 0.963-1.006 |
| `submit new` 8 | 86.8 (83.0-89.2) | 87.2 (82.3-89.5) | 0.998 | 0.966-1.037 |

- **Completion of a backlog: 111.5 → 32.1 ns per task, 0.289, every round 0.276-0.297.** Three
  and a half times, on the half that measured most expensive.
- **The eight-producer steady state: 191 → 153 ns per task, 0.786, every round 0.747-0.862.**
  The likely reason is depth: with eight producers submitting faster than four threads complete,
  the backlog spends time past 1,024, where the batch runs; at one to four producers it does not
  reach it. The bench does not print the queue's depth, so this is the mechanism the numbers
  suggest, not one measured here.
- **One row does not fit cleanly, and it is not a win.** `flow` at four producers has a median
  per-round `n/b` of 1.034 — above the 3% bar — while the ratio of its medians is 0.999 (171.9
  against 172.0 ns) and its per-round ratios run both ways (0.939-1.088). The control is `submit`
  at two producers: the change does not touch the submit path at all, yet that row's median
  per-round ratio is 1.070 in this run. That is the size of the bench's build-to-build spread at
  that point, so the row is read as spread, not as a regression — a judgement on a wide spread,
  not a demonstration that nothing changed.
- **Nothing else moves outside the noise.** `roundtrip` (0.990 / 0.993 for spin / sleep) and
  `flow` at one and two producers (1.005 / 1.004) are within the same spread.

### The iteration before it, and why the threshold (measured, not adopted)

The first version batched whenever the backlog left was deeper than the pool's allowance (4 jobs,
the number of threads), not past 1,024. On the contended host (a kind control plane starting and
restarting, [raw/contended-ab](raw/contended-ab)) its A/B gave `drain` 0.460, but `flow` at four
producers 1.230 and at two 1.062: batching from four jobs on lengthened the lock's hold for the
submitters, and the producer-fed steady state lost more than the completion gained. Gating it on
a real backlog (past 1,024) turned those rows flat and kept the win, which is why the adopted
threshold is 1,024 rather than the allowance. The rows are in the raw directory, ratios only
(the window was not quiet).

## Decision

Kept: `DRAIN_BACKLOG = 1024`, `DRAIN = 8` in `crates/akio-pool/src/lib.rs`, with the batched pop
in `Pool::next_batch_locked`, the single queue-length publication per batch, and `run_locked_job`
(one panic counter and one completion counter per job, as before). No public API change; a
thread's jobs run in the order they were queued. The pool's tests are green
(`cargo test -p akio-pool`), as are `akio-core`'s.

Not done, and why: a per-thread hand-off (the contention that remains: 12.5 → 89.5 ns per
admission from one to eight submitters). `try_execute_batch` already reaches 8.9 ns per job at
eight submitters, so the win is available to callers that have several jobs at hand; the
protocol code that submits one response body at a time does not today, and plumbing a batch
through it is a change per protocol, not of the pool.

## Not measured, for the next window

- h2c and coded file bodies through the pool against main (CPU per request, p99): the row's
  original ask; this bench is the pool alone, with no engine, I/O or handler.
- The pool at other thread counts (this run: 4 threads; the engine's default is
  `cores * 8`), and `DRAIN`/`DRAIN_BACKLOG` above and below 8/1,024 (one point each).
- A batch deeper than 8, and one batch per queue length between 8 and 1,024: where the threshold
  should sit is a curve this run did not take.
- The stand-in threads of `akio::blocking` (`max_blocked_threads`, `blocked_at_ceiling`), the
  pressure watcher (500 ms vs 100 ms, `set_auto_sample`, `sample()` over hundreds of pools), and
  each I/O thread's deepest command batch: all in the DEV-PLAN row's left, none measured here.
- The macOS/arm64 behaviour: rule 17 keeps it out of the numbers.
