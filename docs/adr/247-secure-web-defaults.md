# ADR-247: Same-origin WebSockets, signed CSRF tokens and a bounded rate limiter by default

English | [简体中文](247-secure-web-defaults.zh-CN.md)

Status: accepted (2026-12-07). akio-http (`WsOptions::origin_allowed`,
`Context::upgrade_websocket`, `middleware::csrf`, the new `middleware::csrf_with_key`,
`middleware::limiter`, the new `middleware::LIMITER_MAX_CLIENTS`). Task M13-T22.

## Context

A security review of the workspace (tasks M13-T21 and M13-T22) found three defaults in akio-http
that leave an application open unless it knows to change them:

- **WebSocket origins.** With `WsOptions::origin_allowed` unset, a WebSocket handshake was
  accepted from any `Origin`. A browser sends the site's cookies with a WebSocket handshake
  whatever page opens it, so any web page could open an authenticated connection to an
  application and read its messages (cross-site WebSocket hijacking).
- **CSRF tokens.** `middleware::csrf` was a plain double-submit cookie: any 32-hex-digit value in
  a `csrf_token` cookie, repeated in `X-CSRF-Token`, passed. Whoever can set a cookie for the
  site (a sibling subdomain, a plain-HTTP page on the same host, a man in the middle of an HTTP
  request) can plant a token of their choosing and then forge requests with it.
- **The rate limiter.** `middleware::limiter` kept one bucket per client address with no bound
  on how many, forgetting idle ones only every 1024 requests per shard; and every IPv6 address
  was its own client, so one host holding a /64 had 2^64 fresh buckets to draw from, and could
  both evade the limit and grow the table without bound.

## Decision

1. **Same-origin WebSockets by default.** With `origin_allowed` unset, a handshake that carries
   an `Origin` is accepted only when the origin names the request's own host and port (its
   `Host`, or `:authority` over HTTP/2 and HTTP/3), compared case-insensitively; the origin's
   scheme only supplies the default port (80 for `http`/`ws`, 443 for `https`/`wss`) and is not
   compared, since TLS may end in front of the server. An opaque origin (`null`), another scheme,
   or an origin with a path is refused with 403. A handshake without `Origin` (a non-browser
   client) is accepted as before. `origin_allowed`, when set, decides alone, as it did.
2. **Signed CSRF tokens in a `__Host-` cookie.** A token is a random 128-bit nonce, a dot and the
   HMAC-SHA256 of the nonce under a key (`nonce.tag`, 32 + 1 + 64 hex digits). `csrf()` draws the
   key at random when it is built, so its tokens last as long as the process;
   `csrf_with_key(key)` takes the key, for tokens that survive restarts and pass on every
   instance sharing it. The cookie is `__Host-csrf_token=<token>; Path=/; Secure;
   SameSite=Lax`: browsers accept a `__Host-` cookie only with `Secure`, `Path=/` and no
   `Domain`, so neither a subdomain nor a plain-HTTP page can set it. Only a token whose tag
   verifies is used; unsafe methods still need the cookie repeated in `X-CSRF-Token`.
3. **A bounded limiter keyed by /64.** A client is an IPv4 address or an IPv6 address's /64 (an
   IPv4-mapped IPv6 address is its IPv4 address). At most `LIMITER_MAX_CLIENTS` (65 536)
   buckets are kept, spread over the 16 shards; a new client arriving at a full shard first
   drops the clients idle long enough to be full again, then, if the shard is still full, the
   eighth heard from longest ago, in one batch.

## Consequences

- **Behavior change for WebSocket servers** whose pages are served from another origin than the
  WebSocket endpoint (another host, port or a front end on its own domain): those handshakes now
  get 403. Such servers set `origin_allowed` to the origins they serve pages from.
- **Behavior change for `csrf()`**: the cookie's name and the token's format change, and the
  cookie is `Secure`, which browsers keep only for HTTPS origins (and `localhost`). Pages served
  over plain HTTP elsewhere lose CSRF protection's cookie and get 403 on unsafe requests; they
  must move to HTTPS. Tokens from earlier versions (the `csrf_token` cookie) are not accepted: a
  form rendered before an upgrade and submitted after it gets 403 once, and the next safe request
  issues a new cookie. With `csrf()`, a restart or another instance behind a load balancer
  invalidates the tokens it did not sign: deployments with several instances use
  `csrf_with_key` with a shared key.
- **Behavior change for `limiter`**: all hosts of one IPv6 /64 share one bucket (as nginx's and
  most CDNs' per-prefix limits do), so many clients behind one /64 (rare: carrier NAT is IPv4)
  are limited together. Past 65 536 recent clients, the oldest are forgotten and start again
  with a full bucket: under a flood of addresses the limiter stays bounded and fails open for
  the forgotten clients rather than growing.
- These are fixes to insecure defaults in 0.x, recorded here and in the changelog as the API
  stability policy asks for behavior changes; no signature changes, two additions
  (`csrf_with_key`, `LIMITER_MAX_CLIENTS`).
