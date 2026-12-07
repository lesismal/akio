---
id: D183
title: 'ADR-223: Encoding HTTP/1 responses into the send queue (an option, off by default)'
status: accepted
owner: lesismal
refs:
    - docs/adr/223-encode-into-send-queue.md
    - ADR-211
    - ADR-215
created_at: "2026-12-01T22:27:55+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:31+08:00"
updated_by: lesismal
---

## Context

After ADR-215, an HTTP/1 response on the I/O thread still takes three steps once the handler answers:

## Decision

HttpConfig::encode_into_send_queue (default false). When it is on and a handler answers on the I/O thread, the response is encoded by the connection, through a new hidden ResponseSlot::fill_with(hint, encode). encode writes the bytes and returns whether the connection closes after them. ConnInner::fill_with encodes straight into the send queue's tail only when every one of these holds:

## Consequences

- Off: nothing changes. - On, from a local microbench (tests/h1_user_path.rs, no socket, 16 pipelined requests per read, M-series): about 224 → 215 ns per request (−4%), same build, alternating runs. - HttpArena entries turn it on. HttpArena's standard mode allows a non-default setting only where the framework's documentation recommends it for production: the field's documentation says when it helps (many small responses per read, handlers that answer inline) and what it costs. - gpu51 A/B, HttpArena, off against on, 3 rounds: pipelined 1.030× under work stealing, 1.033× under event loops on…
