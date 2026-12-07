---
id: D110
title: 'ADR-114: Borrowed WebSocket messages and a lock-free send path'
status: accepted
owner: lesismal
refs:
    - docs/adr/114-borrowed-websocket-messages.md
created_at: "2026-11-23T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

HttpArena's WebSocket profiles (gpu51, gcannon --ws, small text messages) put akio behind Proa, a hyper/tokio entry whose echo loop parses frames in its read buffer, unmasks in place, appends each reply to one output buffer and writes once per read:

## Decision

1. **Borrowed decoding.** Decoder::decode_ref(input, |EventRef| -> bool) hands out each message and control frame borrowed from the decoder's buffers (or from input when it is unmasked), valid for the call. A message buffer is kept between messages (dropped past 64 KiB, as the compressed one is). When input holds a whole unfragmented, uncompressed data frame within the limit, it is unmasked once into that buffer and checked for UTF-8 once; everything else (fragments, compression, frames split across reads, control frames, every error) takes the general path, which reports the same events and…

## Consequences

- Per message on the echo path: no allocation, no lock, one copy in (unmasking), one copy into the batch, one UTF-8 pass; per read, one send to the connection and a few uncontended locks. On gpu51 echo-ws-pipeline gains 12–13% (15.7 M → 17.8 M at 512 connections; Proa 20.4 M), echo-ws 1% (it is held by system calls), echo-ws-limited and HTTP are unchanged. The rest of the gap to Proa is user-space work Proa skips (UTF-8) and, against aegon, sends submitted through io_uring, which akio's io_uring backend does not do yet. Measurements: see docs/BENCHMARKS.md, "WebSocket echo hot path…
