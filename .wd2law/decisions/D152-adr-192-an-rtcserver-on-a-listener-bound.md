---
id: D152
title: 'ADR-192: An RtcServer on a listener bound to port 0'
status: accepted
owner: lesismal
refs:
    - docs/adr/192-rtc-server-port-0.md
created_at: "2026-11-29T16:01:29+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:29+08:00"
updated_by: lesismal
---

## Context

An answer's host candidates name the address peers reach the server at, so RtcServer::new(addrs) takes them when the server is made, before the listener it serves is bound (Listener::udp(addr) .serve(server)). A listener on port 0 (fit's tests, a configuration of "listen": "127.0.0.1:0") gets its port only when the engine binds it, after the server exists. akit and akio-media's own tests bound a probe socket to find a free port, closed it and bound the listener to it; another process may take the port in between.

## Decision

RtcServer::set_host_candidates(&self, addrs) replaces the server's UDP host candidates of component 1 (those new takes) with addrs, for the peers made from then on. It takes &self, so it works on any clone, after the listener is bound: build the server with no addresses (or port 0 ones, which new leaves out as before), bind the listener (EngineBuilder::listen or Engine::add_listener), read its port from Engine::local_addrs / Engine::listeners, and give the addresses. Unspecified addresses and port 0 are left out as by new; TCP (ICE-TCP), RTCP (component 2), server-reflexive and relayed…

## Consequences

- akit binds its WebRTC listeners as configured and drops the probe socket. - No cost on any path but the call: the candidates were already a Mutex<Vec<_>> read when a peer is made.
