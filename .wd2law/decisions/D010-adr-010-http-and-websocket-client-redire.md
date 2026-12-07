---
id: D010
title: 'ADR-010: HTTP and WebSocket client: redirects, timeouts, resolution, system roots, proxies'
status: accepted
owner: lesismal
refs:
    - docs/adr/010-http-client-gaps.md
created_at: "2026-11-16T23:50:39+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

akio-http's HTTP/1 client (client::Client), its HTTP/2 client (h2client::H2Client) and akio-ws's WebSocket client (client::dial) were usable but left gaps that every real deployment hits: no redirects, no per-request timeout, getaddrinfo on the calling thread (from a callback, that blocked an I/O thread), no default trust store (callers had to find CA files themselves), no proxy support, and a WebSocket client that dropped its connections without a close frame when the engine shut down. Closing them adds public API in four crates and needs a few product decisions, recorded here. The project…

## Decision

1. **Name resolution off the calling thread: akio::dns.** akio::dns::resolve(host, port, done) answers IP literals inline and hands names to a process-wide pool of at most four akio-dns threads, started on demand and leaving after 10 s idle; done runs on the resolver thread with every address in system order (an empty answer is NotFound). Not the engine's logical pool: lookups can take seconds and must not delay application blocking work, and the clients need it before a connection (and so a Conn) exists. Lookups cannot be cancelled; a request that timed out ignores the late answer. The…

## Consequences

- No blocking call is left on the clients' request paths; a redirect issued from an I/O-thread callback no longer resolves on that thread. - https:// and wss:// work without configuration on Linux and macOS; a host without a CA store reports where it looked. macOS keychain trust settings are not honoured; a deployment that needs them sets SSL_CERT_FILE or passes its own RootCerts. - Each Client::with_* returns a client with its own keep-alive pool, as with_tls always did. - Not done, additive later: a cookie jar, HTTPS (TLS) and SOCKS proxies, proxy auto-config, Proxy-Authenticate challenges…
