---
id: D138
title: 'ADR-178: An accept filter on UDP listeners, bound sockets and QUIC servers'
status: accepted
owner: lesismal
refs:
    - docs/adr/178-udp-accept-filter.md
    - ADR-065
    - ADR-099
created_at: "2026-11-26T17:45:16+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:29+08:00"
updated_by: lesismal
---

## Context

ADR-099 gave TCP listeners an accept filter: Listener::filter, a Fn(&SocketAddr) -> bool called right after accept, swapped while the engine runs with Engine::set_listener_filter. akit builds its access lists (allow and deny lists of client addresses, its decision 034) on it and swaps the filter on every reload without binding anew. UDP had nothing of the kind: on a UDP or datagram listener Listener::filter failed the build with InvalidInput, and set_listener_filter answered Unsupported.

## Decision

1. **Listener::filter on UDP listeners.** On a per-peer UDP listener (Listener::udp(..).serve) the filter is asked, on the I/O thread, for each datagram from a peer that has no connection yet, before the udp_max_peers check and the acceptor's on_open: false drops the datagram. Nothing is remembered of a refused peer, so its next datagram asks again: a swapped filter applies at once and nothing grows with the peers refused (fit's decision 7 on I195). Peers that already have a connection are not asked again, as TCP connections accepted before a swap are not checked again. The per-peer UDP loop…

## Consequences

- Additive API: Engine::bind_udp_filtered, UdpBinding::set_filter / clear_filter, Conn::filter_allows; Listener::filter and Engine::{set,clear}_listener_filter accept UDP and datagram listeners. Hidden, backend-facing: Group::bind_udp_filtered, UdpBinding::with_filter_cell, DatagramPort::with_filter, FilterCell::allows, FilterView::{current, check, cell}, and a filter argument to ConnInner::new_udp. - A build that set a filter on a UDP listener used to fail; it now runs with the filter. - Cost without a filter: per new UDP peer one atomic load; per datagram listener batch one atomic load; per…
