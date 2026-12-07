---
id: D114
title: 'ADR-118: A request''s peer is the client a trusted PROXY header names'
status: accepted
owner: lesismal
refs:
    - docs/adr/118-http-peer-from-proxy-header.md
    - ADR-095
created_at: "2026-11-24T20:12:44+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

ADR-095 gave akio-mux a listener layer, proxy::ProxyProtocol, that reads a PROXY protocol header (v1 or v2) from the peers it trusts, attaches it to the connection and hands the rest to the next acceptor. It left Conn::peer_addr alone and left akio-http reporting the socket's peer as a request's address: "using proxy::client_addr there is left to the application or a later change".

## Decision

akio-http fills Request::peer with akio_mux::proxy::client_addr(conn): the source of the header the PROXY layer attached, when it attached one naming an address, else the socket's peer as before. The same address names the connection's span and is what HTTP/2 sessions (prior knowledge, over TLS, or upgraded from HTTP/1.1 with h2c) give their streams' requests.

## Consequences

- Behind a trusted load balancer, akio-http applications see the client's address without reading the header themselves. - Tests (crates/akio-http/tests/proxy_peer.rs): the header's source over HTTP/1.1, HTTP/2 with prior knowledge, an h2c upgrade and HTTPS (the header before TLS); the socket's peer for v1 UNKNOWN, v2 LOCAL and an untrusted peer. Epoll and io_uring. - akio-h3 is unchanged: no PROXY header comes over QUIC (ADR-095).
