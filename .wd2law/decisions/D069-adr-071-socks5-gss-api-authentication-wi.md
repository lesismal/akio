---
id: D069
title: 'ADR-071: SOCKS5 GSS-API authentication with the mechanism supplied by the application'
status: accepted
owner: lesismal
refs:
    - docs/adr/071-socks-gssapi-pluggable-mechanism.md
    - ADR-005
    - ADR-062
created_at: "2026-11-21T13:45:11+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

RFC 1928 makes GSS-API (method 0x01, RFC 1961) the one authentication method a SOCKS5 implementation "MUST" support; akio-socks had none (DEV-PLAN: "Not done: GSSAPI"). In practice GSS-API means Kerberos (corporate networks behind Dante or a Windows proxy).

## Decision

### 1. The mechanism is the application's: GssContext

## Consequences

- Applications with Kerberos get RFC 1961 interop with Dante and RFC 1961 clients by writing a small adapter over their GSS-API binding; akio-socks stays free of C dependencies and FFI. - Nothing changes for servers and clients without GSS-API: no transport is installed, the relay and the tunnel's data path are untouched (no benchmark needed). - The establishment steps cost a pool task (server) or a thread spawn (client) each: fine for a handshake, and it keeps KDC latency off the I/O threads. - Not done: GSS-API for the HTTP and WebSocket clients' socks5:// proxies (the handshake supports…
