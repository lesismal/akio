---
id: D141
title: 'ADR-181: A connection''s own bound of its send queue'
status: accepted
owner: lesismal
refs:
    - docs/adr/181-own-send-queue-bound.md
created_at: "2026-11-27T04:53:56+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:29+08:00"
updated_by: lesismal
---

## Context

Config::max_queued_bytes bounds the bytes queued for every connection of an engine (64 MiB by default; rule 7): past it a send fails with Overloaded and queues nothing. An engine serves connections of different kinds with one bound. fit's tunnel raises the bound of each tunnel link to what its tunnels may have in flight (64 tunnels' 4 MiB windows plus control messages, about 260 MiB: SetQueueLimit), so that a link never refuses a send its tunnels' windows allow, while the gateway's clients keep the engine's (akit sets it from limits.max_write_queue_bytes, 32 MiB). The LLM mesh's links carry…

## Decision

1. **Conn::set_max_queued_bytes(Option<usize>)** (and on ConnInner and ConnHandle): the connection's own bound in place of the engine's; None restores the engine's. Conn::max_queued_bytes() reads the bound in force. Callable from any thread at any time; the next send is checked against it. 2. **Kept in the write state**, under the write lock every send takes anyway: None reads the engine's live value (Telemetry::live, so a reload still applies to connections without a bound of their own), Some(n) replaces it. Nothing else on the send path changes. 3. **Every check of the bound goes through…

## Consequences

- akit's tunnel links get fit's LinkQueue and drop their own 8 MiB high water; the LLM mesh's links get their streams' windows times max_inflight. - WriteState is 16 bytes larger per connection (an Option<usize>); a send reads the option before the engine's live value. DEV-PLAN section 4 names the A/B a benchmark task should run. - Tests (crates/akio/tests/queue_bound.rs, on every backend the suites run): a bound of the connection's own just under, at and over it, lowered below what is queued, restored with None through a handle, not inherited by the next connection, and set from a thread…
