---
id: D131
title: 'ADR-158: A listener''s response observer, without an allocation per request'
status: accepted
owner: lesismal
refs:
    - docs/adr/158-response-observer.md
    - ADR-127
    - ADR-128
created_at: "2026-11-26T01:43:37+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:28+08:00"
updated_by: lesismal
---

## Context

An access log and request metrics learn of each response on the thread that sends it, which for a proxied request is the thread its upstream answered on. The only way akio-http offered was a response filter (Context::add_response_filter), a boxed closure: a closure that carries anything (the start time, a metrics slot, a log shard) costs an allocation per request, which rule 12 keeps off the hot path. akit's dispatcher registers one for every request (akit's request A29); akio's own HttpMetrics middleware does the same, and clones an Arc per request.

## Decision

A per-listener observer, set once, and two words a request carries inline:

## Consequences

- akit's dispatcher sets the route's metrics slot and the log shard as the words, and its observer writes the access log line and counts; Dispatcher::track goes. - Finish grows by the handle and the words (48 bytes), and a Context with it.
