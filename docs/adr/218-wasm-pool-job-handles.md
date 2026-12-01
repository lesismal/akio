# ADR-218: One job of a WebAssembly instance pool stopped alone

English | [简体中文](218-wasm-pool-job-handles.zh-CN.md)

Status: accepted (2026-12-01). Answers akit's request A327 (akit I172). Amends ADR-125, section 4.

## Context

An `InstancePool` gave each job a budget made of the pool's call deadline and the interrupt of the
job's slot. Only `close` raised that interrupt, so it stopped every running job at once. A caller
had no way to stop a single job.

akit's sync plugins need that. fit runs each sync plugin call under a Go context: when a pipeline
stops, it cancels the context and wazero stops the guest at once. In akit, a stopping pipeline
stopped waiting for its call, but a guest that computes without calling the host ran on to its
deadline (30 s for a connector by default) and kept its instance busy until then.

There were two ways to answer:

1. `submit` returns a handle that interrupts that job.
2. `Budget` takes several interrupts, so a job adds its own to the pool's.

The second changes `Budget` and its meter, which every call uses. It also leaves the caller to make
an interrupt and pass it into the job, and it cannot reach a job that has not started yet.

## Decision

1. **`submit` and `submit_to` return `Result<JobHandle, Refused<J, D>>`.** They used to return
   `Result<(), …>`. Each accepted job gets an interrupt of its own, held by its queue entry and by
   its handle, and a number. `JobHandle` is `Clone`, `Send` and `Sync`. It holds a `Weak` to the
   pool, so it can outlive the pool. Dropping it changes nothing.
2. **`JobHandle::interrupt` stops that job alone.**
   - It first raises the job's interrupt.
   - It then looks for the job in the pool's queues and takes it out if it is still there. Its
     completion then gets the new `JobError::Interrupted`, on the caller's thread, and
     `PoolStats::withdrawn` counts it.
   - A job already running has the interrupt in its calls' budget. Its call traps with
     `Trap::Interrupted` within a slice of instructions, the instance is remade as after any trap,
     and `TrapStats::interrupted` counts it.
   - A job taken from its queue after the interrupt was raised, but before the handle could
     withdraw it, is failed as `Interrupted` instead of run.
   - A job that has finished is not affected. The interrupt belongs to that job, so the instance's
     next job does not see it.
3. **`close` still interrupts every running job.** Each slot records the running job's interrupt,
   and `close` raises it as well as the slot's own. The slot's interrupt now serves only the
   making of an instance (`init_timeout`, `on_start`).
4. **`Pooled::budget` is the job's interrupt and its deadline.** A host function that waits and
   looks at its budget sees the interrupt the same way.

The cost is one small allocation per accepted job (the job's `Arc<AtomicBool>`), one `Weak`
counter increment for the handle and a number from the pool's lock, which `submit` already holds.
The job and its completion were already boxed. Withdrawing a waiting job scans the queues, which
are bounded (`queue`, `instance_queue`), under the pool's lock. The meter's check per slice is
unchanged: it still reads one interrupt.

## Consequences

- akit's `SyncPool::run_many` can interrupt the calls under way when its pipeline's `Ctx` is done.
  A stopping pipeline then frees its plugin's instances at once, whatever the guest does. This is
  fit's `TestSyncABICancel`.
- `submit` and `submit_to` change their success type from `()` to `JobHandle`. Callers that use `?`,
  `unwrap`, `expect` or `if let Err` compile as before. A caller that matches `Ok(())` must change.
  akio-wasm is still experimental (ADR-125), so this is not a breaking change under
  `docs/api-stability.md`.
- `JobError` and `PoolStats` are `#[non_exhaustive]`, so the new `Interrupted` variant and the
  `withdrawn` counter are additions.
- Tests in `crates/akio-wasm/tests/pool.rs`:
  - `a_job_handle_interrupts_its_running_job_alone`: a guest that spins, with its deadline far
    away, is stopped by its handle. A job running on the other instance at the same time is not
    touched, and that instance keeps its memory. The interrupted instance is remade and serves the
    jobs after it.
  - `a_job_handle_takes_its_waiting_job_out_unrun`: jobs waiting in the shared queue and in an
    instance's own queue are handed back as `Interrupted` at once and never run. A handle used
    after its job finished, or after its pool is dropped, changes nothing.
  - The existing `closing_hands_queued_jobs_back_and_interrupts_the_running_one` checks that
    `close` still reaches a running job through its own interrupt.
