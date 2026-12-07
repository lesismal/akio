---
id: D070
title: 'ADR-072: Transports without BUNDLE or ICE, SDES variants, data channel priorities and TURN DTLS connection IDs'
status: accepted
owner: lesismal
refs:
    - docs/adr/072-webrtc-transports-sdes-priorities-turn-cids.md
    - ADR-037
    - ADR-054
    - ADR-058
created_at: "2026-11-21T13:31:57+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

Earlier work left gaps in akio-webrtc, akio-turn and akio-ice that the DEV-PLAN listed as not done:

## Decision

### 1. Data channel priorities and the scheduler

## Consequences

- Defaults are unchanged for browsers and pion: BUNDLE offered and accepted, ICE on, DCEP priority 256, weighted fair queueing. Two behaviours change: a remote offer without a=group:BUNDLE and several sections is now answered with a transport per section (it was answered with a BUNDLE group the offer never asked for, which did not work), and the TURN DTLS listener negotiates CIDs with clients that offer them. - Tests: simulated network (rtc/tests_transports.rs): priorities reach the peer, the priority scheduler serves the high channel first, a raised priority takes effect, weighted fair…
