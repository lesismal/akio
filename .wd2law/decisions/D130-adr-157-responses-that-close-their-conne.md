---
id: D130
title: 'ADR-157: Responses that close their connection or carry their length, request bodies a middleware bounds'
status: accepted
owner: lesismal
refs:
    - docs/adr/157-http1-close-length-body-limit.md
    - ADR-128
created_at: "2026-11-26T01:42:42+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:28+08:00"
updated_by: lesismal
---

## Context

Four of akit's requests ask akio-http for what fit's Go server gives its handlers:

## Decision

**A response's Connection: close is honoured on HTTP/1 (A24).** Response::encode reports whether the response's own Connection field holds the close token (it already scans the fields; no extra pass on the hot path). Such a response, from respond, a Detached, a held head or a streamed head, closes the connection once it is written, whatever the request asked, and the connection's reads are held (hold_reads): the rest of a body the service refused is not read. A whole response holds the reads as it is sent; a streamed one when it finishes, so a handler that streams its answer while it still…

## Consequences

- A refused body is no longer read: under the old behaviour only the body timeout bounded it. Closing with unread bytes in the receive buffer may make the kernel send a reset that the client sees before the answer; the server does not linger (Go waits half a second): a client that keeps sending without reading may miss the 413. Clients that send the head and wait (or use Expect: 100-continue) get it. - A Detached that answers Connection: close while its request's body still streams holds the connection's reads; the handler's BodyReads::hold(false) could resume them before the close. - Every…
