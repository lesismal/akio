---
id: D058
title: 'ADR-060: WebSocket over HTTP/2 (RFC 8441)'
status: accepted
owner: lesismal
refs:
    - docs/adr/060-h2-websocket.md
    - ADR-011
created_at: "2026-11-20T23:57:05+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

ADR-011 brought WebSocket to HTTP/3 (RFC 9220) through the existing API: the server accepts an extended CONNECT in Context::upgrade_websocket, a Router answers it with the path's GET route, the client opens one with H3Client::websocket, and akio-ws writes through a hidden WsLink seam. HTTP/2 was left out: upgrade_websocket answered 400 on an HTTP/2 stream, the server did not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL, a request with :protocol was malformed, and H2Client had no WebSocket. Browsers open WebSockets on an HTTP/2 connection they already hold when the server allows it, so an h2…

## Decision

1. **Server: same API as HTTP/1.1 and HTTP/3.** The HTTP/2 server advertises SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441 §3) and accepts :protocol on CONNECT, which then needs :scheme, :path and :authority (§4; anything else, or :protocol on another method, is RST_STREAM PROTOCOL_ERROR). The request reaches the service with Request::protocol set and its stream open, like a streamed request; Router answers an extended CONNECT for websocket with the path's GET route (unchanged from ADR-011), so one .get("/ws", ...) serves WebSocket over HTTP/1.1, HTTP/2 and HTTP/3. Context::upgrade_websocket…

## Consequences

- The server's SETTINGS frame is six bytes longer. Stream gains a flag and its parked context became a two-case enum (8 bytes more per open stream); requests without :protocol go through the same branches as before. h2c A/B on gpu51 against b22519ae (7 interleaved rounds): per-round ratio medians 0.991 (64 × 16) and 1.004 (16 × 128), within the rounds' spread (docs/BENCHMARKS.md, "WebSocket over HTTP/2"). - Interop (tools/interop/h2ws/run.sh): Go's HTTP/2 both ways, over h2c and TLS: net/http's server, and golang.org/x/net/http2's transport as the client (net/http's own transport refuses the…
