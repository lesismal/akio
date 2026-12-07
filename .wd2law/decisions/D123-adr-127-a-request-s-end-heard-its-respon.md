---
id: D123
title: 'ADR-127: A request''s end heard: its response sent in full, or its client gone'
status: accepted
owner: lesismal
refs:
    - docs/adr/127-request-end-hooks.md
    - ADR-108
    - ADR-124
    - ADR-125
created_at: "2026-11-25T14:04:53+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:28+08:00"
updated_by: lesismal
---

## Context

fit's concurrency_limit counts a request as under way until its response is sent or its client has gone (fib's OnFinish and OnCancel); its access log and metrics take a streamed response's duration to its end; ADR-125's Proxy-Wasm host runs a plugin's done, log and delete callbacks once a request is over. akio-http told a service neither (akit's request A48):

## Decision

Context::on_end(f: impl FnOnce(End) + Send + 'static) -> bool and Detached::on_end(f), with #[non_exhaustive] enum End { Sent, Gone }. Each f runs exactly once, whatever happens to the request after it is registered (answered, detached, streamed, suspended, upgraded, run on the pool):

## Consequences

- akit's concurrency_limit gives a request's place back on on_end rather than at the response's head; its access log, metrics and tracing take a streamed response's duration to its end; ADR-125's host (milestone W6) calls a plugin's done, log and delete callbacks from it. - Context implements Drop (an unanswered context ends its hooks); suspend carries the hooks to the resumed context.
