---
id: D203
title: 'ADR-244: WebSocket echo path trimmed; data callbacks still timed one by one'
status: accepted
owner: lesismal
refs:
    - docs/adr/244-ws-echo-path-trimmed.md
    - ADR-114
    - ADR-207
    - ADR-217
    - ADR-243
created_at: "2026-12-05T03:28:41+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:32+08:00"
updated_by: lesismal
---

## Context

ADR-243 measured the gap at echo-ws-pipeline, 512 connections, 16 messages per read, event loops on io_uring (the akio-tuned entry): akio 20.59M msg/s against aegon 21.58M. A new profile on gpu51 (perf stat and perf record on the server's 8 CPUs, 3 s of load, main a47c2589):

## Decision

1. **The decoder's fast path.** A frame to a server whose first two bytes say FIN, no reserved bits, text or binary, masked, and under 126 bytes, and that fits the size limit and the input, is decoded from those two bytes and its masking key, without the general header parse. Every other frame, and every error, takes the general path as before. emit_data is inlined. 2. **The batch append is inlined into the senders.** send_text and send_binary inline the batch's path: a short message that fits the batch's reservation is a two-byte header written directly and the payload appended. The rest of…

## Consequences

Same-run A/B on gpu51, quiet.sh, 3 rounds, order rotated (forward, reverse, shifted by half); 13 entries from main a47c2589: main, the clock change alone, this change, both, and main with callback timing off (io_uring only). Ratios are the median of the per-round ratios (min–max). Entries: akio-tuned (event loops, io_uring), akio-evloop (event loops, epoll), akio (work stealing, epoll).
