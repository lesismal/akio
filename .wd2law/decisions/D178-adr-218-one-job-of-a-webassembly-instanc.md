---
id: D178
title: 'ADR-218: One job of a WebAssembly instance pool stopped alone'
status: accepted
owner: lesismal
refs:
    - docs/adr/218-wasm-pool-job-handles.md
    - ADR-125
created_at: "2026-12-01T14:10:12+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:31+08:00"
updated_by: lesismal
---

## Context

An InstancePool gave each job a budget made of the pool's call deadline and the interrupt of the job's slot. Only close raised that interrupt, so it stopped every running job at once. A caller had no way to stop a single job.

## Decision

1. **submit and submit_to return Result<JobHandle, Refused<J, D>>.** They used to return Result<(), …>. Each accepted job gets an interrupt of its own, held by its queue entry and by its handle, and a number. JobHandle is Clone, Send and Sync. It holds a Weak to the pool, so it can outlive the pool. Dropping it changes nothing. 2. **JobHandle::interrupt stops that job alone.** - It first raises the job's interrupt. - It then looks for the job in the pool's queues and takes it out if it is still there. Its completion then gets the new JobError::Interrupted, on the caller's thread, and…

## Consequences

- akit's SyncPool::run_many can interrupt the calls under way when its pipeline's Ctx is done. A stopping pipeline then frees its plugin's instances at once, whatever the guest does. This is fit's TestSyncABICancel. - submit and submit_to change their success type from () to JobHandle. Callers that use ?, unwrap, expect or if let Err compile as before. A caller that matches Ok(()) must change. akio-wasm is still experimental (ADR-125), so this is not a breaking change under docs/api-stability.md. - JobError and PoolStats are #[non_exhaustive], so the new Interrupted variant and the withdrawn…
