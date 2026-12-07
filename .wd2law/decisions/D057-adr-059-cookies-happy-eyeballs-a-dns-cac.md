---
id: D057
title: 'ADR-059: Cookies, Happy Eyeballs, a DNS cache and TLS to proxies in the clients; SOCKS fragments and TLS'
status: accepted
owner: lesismal
refs:
    - docs/adr/059-client-cookies-happy-eyeballs-proxy-tls.md
    - ADR-005
    - ADR-009
    - ADR-010
    - ADR-019
created_at: "2026-11-20T23:57:07+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

ADR-010 gave the HTTP/1, HTTP/2 and WebSocket clients redirects, timeouts, name resolution off the calling thread, system roots and HTTP proxies, and listed what it left out: a cookie jar, TLS and SOCKS proxies, PAC, Happy Eyeballs, a DNS cache, macOS trust settings and the Windows store. ADR-019 then added SOCKS proxies (socks5://, socks5h://, socks4://, socks4a://, and ALL_PROXY) and a SOCKS client, leaving out GSSAPI, sending fragmented UDP datagrams and TLS to the proxy. This ADR closes the remaining items except PAC (it needs a JavaScript engine), the Windows certificate store (Windows…

## Decision

1. **Cookie jar** (akio_http::cookie, Client::with_cookies). RFC 6265 storage and retrieval with the RFC 6265bis rules browsers follow: Domain (host-only without it; domain-match; a Domain that is a public suffix is refused unless it is the host itself), Path (default path, path-match), Secure (only set from and sent to https://; an http:// response cannot overwrite or shadow a Secure cookie), __Secure- / __Host- prefixes, HttpOnly (stored and reported: the flag is about scripts), SameSite (None needs Secure; a request reached through a redirect chain that left the first request's site…

## Consequences

- Tests: cookie unit tests (dates, parsing, domain / path / Secure / prefix / SameSite rules, expiry, replacement, limits and eviction) and an integration test across redirect chains (cookies set mid-chain sent on the next hop, cross-site chains without Strict or, for POST, Lax cookies, host-only cookies of an IP not sent to another host, the request's own Cookie field kept first, Max-Age=0 deletes, nothing without a jar); akio::dns cache (inline answers once cached, eviction and expiry); Happy Eyeballs on the engine (fallback from an IPv6 black hole after the attempt delay, a shorter delay,…
