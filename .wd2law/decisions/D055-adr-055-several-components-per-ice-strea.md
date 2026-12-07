---
id: D055
title: 'ADR-055: Several components per ICE stream in akio-ice'
status: accepted
owner: lesismal
refs:
    - docs/adr/055-ice-components.md
    - ADR-044
created_at: "2026-11-20T11:38:02+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

akio_ice::IceAgent (the ICE layer of the in-house WebRTC stack, ADR-044 for its latest additions) handled one component: candidates of any component other than 1 were dropped, and the selection, nomination, consent freshness and lite-agent state were single values. WebRTC always muxes RTP and RTCP (rtcp-mux, BUNDLE), so that was enough for akio-webrtc, but RFC 8445 streams may have several components, and the classic case, RTP on one port and RTCP on the next (SIP endpoints, older RTP stacks, a=rtcp without a=rtcp-mux), needs two. The crate README listed "several components" as not…

## Decision

1. **Components are a property of the stream**: IceConfig::components (default 1, clamped to 1..=256). Local candidates get theirs with Candidate::with_component(n), which rewrites the low byte of the priority (256 - n, RFC 8445 §5.1.2.1) and keeps the foundation; remote candidates carry it in their SDP line as before. Candidates of components the stream does not have are still ignored (add_local_candidate returns false), so a default agent ignores component 2 as it always did. A candidate only pairs with one of its own component. 2. **One checklist, per-component state.** The pairs of every…

## Consequences

- Simulated network (tests/sim.rs): two-component streams connect in every nomination mode and both roles in under a second, Connected only after both selections, and stay Completed for 120 s with data on both components; 12 seeds of 25 % loss, 10 % duplication and 300 ms of reordering over IPv4 and IPv6 (some with a lite remote) all complete with one selection per component; role conflicts resolve; peer-reflexive pairs are found per component through a NAT; the check order shows the Frozen rule (both RTP pairs before the IPv6 RTCP pair that outranks the IPv4 RTP pair, whatever order the…
