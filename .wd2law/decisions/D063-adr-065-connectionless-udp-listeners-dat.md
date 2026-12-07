---
id: D063
title: 'ADR-065: Connectionless UDP listeners (DatagramsHandler)'
status: accepted
owner: lesismal
refs:
    - docs/adr/065-connectionless-datagrams.md
    - ADR-001
    - ADR-024
    - ADR-029
created_at: "2026-11-21T00:20:32+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

A UDP listener turns every source address into a connection: a Conn, a handler, an idle timer and an entry in the loop's peer table (Listener::udp, M2), bounded by Config::udp_max_peers and udp_idle_timeout. That is right for protocols with per-peer state (QUIC, DTLS, KCP, game sessions), and the batching of ADR-024 and the M2 UDP work (recvmmsg, replies of a receive batch leaving with sendmmsg and UDP GSO, on_batch_end) lives behind it.

## Decision

1. **A second way to serve a UDP listener**, Listener::udp(addr).serve_datagrams(factory) instead of .serve(acceptor). factory: Fn(&DatagramSender) -> H runs once per I/O thread (one SO_REUSEPORT socket per thread on Linux, as for per-peer listeners; one thread elsewhere), so the handler is per thread and needs no lock: "one handler per listener" in the thread-per-core sense. build refuses it on a TCP listener or together with .serve (InvalidInput). 2. **DatagramsHandler gets batches.** on_datagrams(&mut self, batch: &Datagrams<'_>, out: &mut Replies) runs once per receive batch (one recvmmsg…

## Consequences

- DNS-style servers keep no state per client and cannot be pushed into refusing clients by spoofed sources; a 10,000-peer test shows no growth of the resident set. - The per-peer path is unchanged (the UDP loop gained a branch on its socket token for loops that serve a datagram port); the A/B below shows no regression. - Public API, additive only: akio::{DatagramsHandler, Datagrams, DatagramsIter, Replies, DatagramSender}, Listener::serve_datagrams, Engine::datagram_sender, and the backend constructors UdpGroup::bind_datagrams / UringGroup::bind_datagrams. - Tests:…
