---
id: D056
title: 'ADR-058: RTCP on its own ICE component, XR receipt blocks and ULPFEC levels in akio-webrtc'
status: accepted
owner: lesismal
refs:
    - docs/adr/058-webrtc-rtcp-components-xr-ulpfec-levels.md
    - ADR-053
    - ADR-055
    - ADR-085
created_at: "2026-11-20T14:16:38+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

Two sets of lower-layer features landed without being usable from a peer connection:

## Decision

### 1. RTCP on ICE component 2

## Consequences

- Tests (crates/akio-webrtc/src/rtc/tests_mux.rs, simulated network and time): two peers without rtcp-mux, DTLS-SRTP: no a=rtcp-mux, a=rtcp, no BUNDLE, a component-2 candidate of the same foundation and one less priority; two handshakes; audio both ways; RTP only between the component-1 ports, RTCP only between the component-2 ports, DTLS on both; sender reports and RTTs on both sides; an SRTCP packet under component 1's keys refused on component 2 and the same packet under component 2's accepted. The Negotiate policy against a muxing peer (one component, BUNDLE kept, re-offers without…
