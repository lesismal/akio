---
id: D009
title: 'ADR-009: Safe defaults for engine limits and timeouts'
status: accepted
owner: lesismal
refs:
    - docs/adr/009-safe-defaults.md
created_at: "2026-11-16T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

[docs/rules.md](../rules.md) (rule 10) requires every resource to have a limit with a safe default, so that a configuration that sets nothing is still bounded. An audit of the engine (akio_core::Config) against that rule found three defaults that left a remote peer in control:

## Decision

1. **write_timeout defaults to 60 s** (nginx send_timeout). It only fires when queued output made no progress for a whole period, so a slow but moving reader is not affected. 2. **udp_max_peers defaults to 65536 per listener.** Datagrams from new peers beyond it are dropped and counted in UdpStats::rejected; known peers are unaffected. Servers that expect more concurrent peers per listener raise it. 3. **New Config::connect_timeout: Option<Duration>, default 10 s.** A dial still pending after it is abandoned on its I/O thread (epoll, kqueue and io_uring; the pending poll is cancelled on…

## Consequences

- Configurations built from Config::default() are bounded against stalled readers, spoofed UDP floods and unanswered dials. Code that relied on a dial waiting longer than 10 s, a peer being allowed to stall for more than 60 s, or more than 65536 UDP peers per listener sets the field explicitly. - Config::connect_timeout is additive public API (Config is #[non_exhaustive]). - Protocol crates follow the same rule for their own resources; the defaults chosen in the same change (HTTP, gRPC/arpc, WebSocket, media, QUIC/HTTP/3, KCP, SOCKS, mux, TURN, BitTorrent, DTLS) are listed in the CHANGELOG…
