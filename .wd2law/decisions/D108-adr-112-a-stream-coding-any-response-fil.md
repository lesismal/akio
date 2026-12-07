---
id: D108
title: 'ADR-112: A stream coding any response filter can set, and compressed copies of cached files'
status: accepted
owner: lesismal
refs:
    - docs/adr/112-stream-coding-for-filters-and-compressed-copies.md
    - ADR-074
    - ADR-100
created_at: "2026-11-24T18:48:49+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

akit, a reverse proxy built on akio, ports fit's compress middleware and the compress field of fit's static handler (akit's I47). Its requests A90 and A91 name what akio-http lacked, checked against akio main f6750e93:

## Decision

### A90: Coding, Response::set_stream_coding, Response::keep_until_sent

## Consequences

- akit's compress middleware compresses streamed (proxied) responses and memory bodies as fit's does, with its own negotiation and bound; its static handler takes compress. - No hot-path change for responses that set nothing: one more None word in Response, and the file serving path checks an empty slice.
