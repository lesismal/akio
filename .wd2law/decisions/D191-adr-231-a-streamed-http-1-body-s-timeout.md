---
id: D191
title: 'ADR-231: A streamed HTTP/1 body''s timeout counts from when its held reads are let go'
status: accepted
owner: lesismal
refs:
    - docs/adr/231-held-reads-body-timeout.md
    - ADR-101
created_at: "2026-12-02T21:56:08+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:31+08:00"
updated_by: lesismal
---

## Context

ADR-101 lets a handler hold a streamed request body's reads (BodyReads::hold), and on HTTP/1.1 the body timeout (HttpConfig::body_timeout) "does not fire while reads are held". The server did that by checking the hold when a deadline came due: held, it re-armed the whole timeout; not held, it closed the connection (the service already owns the response).

## Decision

The HTTP/1 hold records when it was let go (H1Reads, under the lock that guards the hold, so a release and an expiry see each other in one order). An expiry on a streamed body (Context::body_timeout_left) then:

## Consequences

- BodyReads::hold's documentation says the timeout counts again from the release. - An I/O thread blocked longer than the timeout after a release (a handler blocking it, which akio reports as a slow callback) still times the body out: the release time is taken on the releasing thread, not when the I/O thread reads again. - Test: a_body_timeout_due_as_held_reads_resume_counts_from_the_resume_http1 (akio-http/tests/stream_bodies.rs). It blocks the connection's I/O thread with another connection's handler so that an expiry posted during the hold is run 60 ms after the release; it fails every…
