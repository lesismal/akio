---
id: D011
title: 'ADR-011: HTTP/3 WebSocket (RFC 9220), QPACK dynamic table and streamed request bodies'
status: accepted
owner: lesismal
refs:
    - docs/adr/011-h3-websocket-qpack-streaming.md
created_at: "2026-11-16T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

akio-h3 served akio-http services over HTTP/3 with three gaps against HTTP/1.1 and HTTP/2 in the same stack and against other HTTP/3 implementations: no WebSocket (RFC 9220 extended CONNECT), QPACK without a dynamic table (capacity 0 advertised, so peers such as nghttp3 could not compress repeated fields), and request bodies always buffered (a service in BodyMode::Stream worked on HTTP/1 and HTTP/2 but not on HTTP/3, and uploads were bounded by max_body_bytes). The client had no way to stream an upload or open a WebSocket. Closing them touches the public API of akio-h3, akio-http and akio-ws.

## Decision

1. **WebSocket over HTTP/3, server side, through the existing API.** Context::upgrade_websocket(handler, &WsOptions) accepts an extended CONNECT with :protocol websocket on HTTP/3: version 13 and the origin policy are checked as on HTTP/1.1, subprotocol and permessage-deflate are negotiated the same way, the answer is 200 (head only) and the request stream carries the WebSocket from then on, framed by akio-ws, with the same WsHandler / WsSender model. The server always advertises SETTINGS_ENABLE_CONNECT_PROTOCOL: a request for an unknown protocol is just a request the service answers. Router…

## Consequences

- Request grows by 24 bytes (protocol). With the encoder off, quic-bench h3 runs at the previous release's speed: two same-run A/Bs of 7 alternating rounds each on gpu51 (CPUs 2-5) gave 0.998x and 1.003x, 1.001x over all 14 rounds (883.2k vs 882.7k req/s); cycles per request are equal and instructions per request +0.8%. The first complete version measured 0.956x. Getting back to parity took static-only decoding for sections without dynamic references; whole frames read in place for requests that arrive whole; boxed side state for uploads, WebSockets, blocked sections and queued requests that…
