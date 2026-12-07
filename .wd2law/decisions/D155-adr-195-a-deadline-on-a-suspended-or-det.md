---
id: D155
title: 'ADR-195: A deadline on a suspended or detached request'
status: accepted
owner: lesismal
refs:
    - docs/adr/195-request-deadline.md
    - ADR-103
    - ADR-154
created_at: "2026-11-29T16:01:43+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

A handler that suspends a request while its work runs elsewhere (akit's media library on its file pool) must answer it 503 once its timeout has passed (fit's vod uses time.AfterFunc). akit asked for "a timer a handler can set on its engine", suggesting Suspended::deadline(d, f) or Context::after(d, f), and ran a thread of its own meanwhile.

## Decision

No new core timer. In akio-http:

## Consequences

- akit's vod sets the deadline on the suspended request and drops its deadline thread. - No cost to a request that does not ask for one: Suspended and Detached are unchanged; a deadline costs an Arc<Mutex>, a boxed job and two messages to the timer thread's shard.
