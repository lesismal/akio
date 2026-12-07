---
id: D115
title: 'ADR-119: A proxy''s tunnel checked once connected, and its connect timeout'
status: accepted
owner: lesismal
refs:
    - docs/adr/119-socks-connected-check-and-connect-timeout.md
    - ADR-118
created_at: "2026-11-24T23:06:11+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

akio-socks decides where its proxies may connect with ProxyConfig::destinations, checked on each address before it is dialed, and an access hook (Socks::allow) that sees the request, a host name as a name. Neither sees both at once: the hook does not know what a name resolves to, and Destinations does not know which name an address came from or which local address the connection was opened from.

## Decision

Two fields of ProxyConfig, both None by default, which keeps every proxy as it was:

## Consequences

- A proxy may decide by the name and the address together, and see the host's own address, without resolving anything itself and without a second lookup DNS could answer differently. - akit's socks listeners and forward_proxy handler apply fit's rules and timeouts as fit does. - Tests (crates/akio-socks/tests/proxy.rs): the check sees the name and both addresses and refuses with SOCKS5 2, SOCKS4 0x5b and HTTP 502, nothing reaching the upstream; the connect timeout answers SOCKS5 4 and HTTP 504 and does not cut a tunnel connected in time. Epoll and io_uring. The access hook behind a PROXY…
