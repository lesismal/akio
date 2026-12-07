---
id: D118
title: 'ADR-122: CONNECT on HTTP/2 and HTTP/3 streams, and a connection''s send direction shut down'
status: accepted
owner: lesismal
refs:
    - docs/adr/122-connect-on-h2-h3-streams-half-close.md
    - ADR-113
created_at: "2026-11-25T00:58:28+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:28+08:00"
updated_by: lesismal
---

## Context

fit's forward_proxy tunnels a CONNECT on an HTTP/1.1 connection, on an HTTP/2 stream (RFC 9113 §8.5) and on an HTTP/3 stream (RFC 9114 §4.4). akio-http dispatched an HTTP/2 stream as a tunnel only for an extended CONNECT (:protocol, ADR-113) and refused a plain one, which omits :scheme and :path, as malformed; akio-h3 parsed a plain one but dispatched it only once its stream ended, which a tunnel's never does before the answer. akio-socks's connect_proxy tunnels with Context::upgrade_raw, HTTP/1 only: on a stream it returned false and the request was never answered. akit answers such requests…

## Decision

- **akio-http (HTTP/2).** A CONNECT without :protocol carries :method and :authority alone; :scheme or :path, or no :authority, makes it malformed (RST_STREAM PROTOCOL_ERROR). Its target is the authority, as an HTTP/1.1 CONNECT's. Like an extended CONNECT it is dispatched at once, its DATA the streamed request body (on_body, held with body_reads), and a streamed 2xx makes the stream a tunnel whose halves close separately (ADR-113's linger and reset apply). H2Client sends one in the same shape: a request whose method is CONNECT carries :method and :authority alone, the authority its Host field…

## Consequences

- akit's forward_proxy hands every CONNECT to connect_proxy on all three protocols. - No new unsafe. WriteState gains two flags. - Tests: crates/akio-http/tests/tunnels.rs (a plain CONNECT dispatched at once and tunnelled, malformed ones reset), crates/akio-h3/tests/tunnel.rs (the same on HTTP/3), crates/akio-socks/tests/connect_streams.rs (two tunnels on one HTTP/2 connection carrying 4 MiB each way through the windows and watermarks, the client's END_STREAM, refusals 400, 403 and 502, a reset closing the upstream, an upstream's close ending our half, the idle timeout, H2Client::open as the…
