---
id: D157
title: 'ADR-197: akio-media for akit''s streaming roles'
status: accepted
owner: lesismal
refs:
    - docs/adr/197-media-streaming-roles.md
created_at: "2026-11-29T16:52:59+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

akit ports fit's streaming gateway (fib's media packages) onto akio-media. Eight things that fit does had no counterpart in akio-media, and akit had a stopgap for each:

## Decision

### 1. RTMP server: a message bound, fit's refusals, a deadline to start (A263)

## Consequences

- akit drops its stopgaps: the RTMP listener sets max_message_bytes and start_timeout, RTSP runs fit's authentication in the request hook, SRT stream IDs with a resource query are taken, httpflv and hls stop rewriting the path and serve both formats from one Hls, WHEP waits (streaming.webrtc.play_wait, a 10 s republish wait), the media library probes kilobytes a file and admits a movie by its estimate, push targets take rtmps:// and read their state from the hooks. - Behaviour that changed without a setting: RTMP hook refusals are Unauthorized / Play.Failed with the bare reason; a refused…
