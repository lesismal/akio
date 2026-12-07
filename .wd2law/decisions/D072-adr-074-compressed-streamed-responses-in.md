---
id: D072
title: 'ADR-074: Compressed streamed responses in akio-http'
status: accepted
owner: lesismal
refs:
    - docs/adr/074-compressed-streamed-responses.md
    - ADR-069
created_at: "2026-11-21T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

The compress middleware compresses buffered responses whole, with the one-shot encoders of akio-deflate, akio-brotli and akio-zstd: best ratio, Content-Length known. Streamed responses (Context::stream_response: server-sent events, large generated downloads) went out as written with every coding (ADR-069 section 4). Their heads did pass through the response filters, but the compress filter skipped them because their body was empty. ADR-069 gave both crates streaming encoders (Compressor::compress(input, &mut out, Flush)) and left the HTTP side for later. Constraints:

## Decision

### 1. An opt-in switch, the same negotiation

## Consequences

- Additive API: Compress::stream, StreamCompress (level, brotli, brotli_window_bits, zstd, zstd_window_log, #[non_exhaustive], Default). BodyStream's private field is now named (the snapshot shows BodyStream instead of BodyStream(_)). Nothing changes for buffered responses or with stream unset. - ETag no longer tags streamed responses: the etag filter saw their empty body and gave every streamed 200 the tag of an empty body (and could answer one 304). - Context::stream_response's documentation said response filters do not apply to streamed responses; they see the head, and now say so. -…
