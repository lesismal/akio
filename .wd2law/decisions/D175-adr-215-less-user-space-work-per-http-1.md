---
id: D175
title: 'ADR-215: Less user-space work per HTTP/1.1 request'
status: accepted
owner: lesismal
refs:
    - docs/adr/215-h1-user-path.md
    - ADR-211
created_at: "2026-12-01T05:09:30+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:31+08:00"
updated_by: lesismal
---

## Context

After ADR-211, akio's HTTP/1.1 pipelined profile on HttpArena still trailed viltrum's by about a quarter. Both servers make the same system calls (one recvfrom and one send per 16 requests) and the kernel's cost per request is about the same. The difference is in user space: akio spent about 2.1× viltrum's user cycles per request. Nothing allocates per request (pipelined_allocs.rs), so the remaining cost is plain work in parsing, dispatching and encoding.

## Decision

The scheduling, the parser's grammar and checks, the limits, the header-injection guard and the public API stay as they are. Five changes:

## Consequences

- Tests: names_from_text_and_not (akio-ws) covers text heads, obs-text heads and long names. status_lines_match_the_reason_phrases (akio-http) checks the static lines against reason and push_uint against to_string. inline_tests (akio-core) covers inline positions filled in their scope, after it, from another thread, behind a later position, through seq, streams, parts and close_after_responses. pipelined_allocs.rs still counts 0 allocations per request. - h1_user_path.rs (ignored; run it with --ignored --nocapture): about 257 → 218 ns per request on the same machine in alternating runs…
