---
id: D019
title: 'ADR-019: SOCKS client, SOCKS proxies for the HTTP/WebSocket clients, UDP fragment reassembly and SOCKS4 BIND'
status: accepted
owner: lesismal
refs:
    - docs/adr/019-socks-client-fragments-socks4-bind.md
    - ADR-010
created_at: "2026-11-17T23:40:43+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

docs/DEV-PLAN.md (M4, akio-socks) left open: a SOCKS client, UDP fragment reassembly (the server dropped every datagram with a non-zero FRAG, which RFC 1928 allows), SOCKS4 BIND, GSSAPI and a Linux splice relay. ADR-010 gave the HTTP and WebSocket clients HTTP proxies (akio_ws::proxy::Proxy, a CONNECT tunnel as a Transport layered under TLS) and named SOCKS as "not supported, additive later".

## Decision

1. **One sans-io client handshake, in akio-ws** (akio_ws::socks, #[doc(hidden)], next to the HTTP proxy tunnel of ADR-010). Handshake::new(version, cmd, target, auth) refuses what the protocol cannot carry (a name or IPv6 over SOCKS4, IPv6 over SOCKS4a, UDP ASSOCIATE over SOCKS4, names and credentials over 255 bytes, empty SOCKS5 credentials); start writes the greeting (SOCKS5 offers "no authentication" and, with credentials, username/password: the proxy chooses) or the SOCKS4 request; feed consumes the proxy's bytes, writes what must be answered (RFC 1929 credentials, the request), returns…

## Consequences

- socks5:// / socks5h:// work for akio_http::client::Client and akio_ws::client::dial with no new client API; ProxyServer::parse no longer rejects SOCKS schemes, and an unknown scheme's message lists the supported ones. - Behaviour changes: Proxy::from_env now honours ALL_PROXY; a SOCKS5 relay that used to drop fragmented datagrams now relays complete in-order sequences; a SOCKS4 BIND request on a server with bind(true) is served instead of refused. - The datagram path of a UDP association is unchanged for FRAG 0 apart from one branch; the TCP relay is untouched. - Verified by unit tests…
