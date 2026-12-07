---
id: D075
title: 'ADR-077: ECN-capable RTP, latching media without ICE, and congestion control across transports without BUNDLE'
status: accepted
owner: lesismal
refs:
    - docs/adr/077-webrtc-ecn-latching-unbundled-cc.md
    - ADR-013
    - ADR-035
    - ADR-042
    - ADR-072
    - ADR-073
created_at: "2026-11-22T01:13:20+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

ADR-072 and ADR-073 left three items of akio-webrtc's "not done" list open:

## Decision

### 1. ECN-capable RTP (RtcConfig::set_ecn_marking, rtc/ecn.rs)

## Consequences

- Defaults are unchanged for bundled sessions, browsers and pion. Sessions without BUNDLE now negotiate transport-cc / RFC 8888 and run the estimator, probing and pacing when it is on. - Tests: simulated network (rtc/tests_ecn.rs): a path that keeps marks validates (a quarter of the first packets marked, then all; never RTCP, STUN or DTLS), paths that clear or re-mark them fail after a handful of probes and stop marking, CE marks reach the estimator without failing the path, nothing is marked without RFC 8888 or when off; a gateway latching onto a phone behind a modelled NAT (with and without…
