---
id: D071
title: 'ADR-073: A pacer, libwebrtc''s FEC masks and protection policy, ECN in RFC 8888, and more probing'
status: accepted
owner: lesismal
refs:
    - docs/adr/073-webrtc-pacer-fec-policy-ecn.md
    - ADR-013
    - ADR-035
    - ADR-036
    - ADR-039
    - ADR-048
    - ADR-050
    - ADR-053
    - ADR-058
created_at: "2026-11-21T17:07:11+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

The congestion control and FEC work of ADR-036, ADR-039, ADR-048, ADR-050, ADR-053 and ADR-058 left these open (DEV-PLAN, section 3):

## Decision

### 1. Pacer (akio-webrtc, rtc/pacing.rs)

## Consequences

- Tests (simulated time): the pacer spreads a 60 kB keyframe at a 1 Mbps estimate (12 packets at once, the last after 156 ms against 150 ms computed, no 10 ms window over 5 packets) while an Opus packet written 5 ms in leaves at once; no queue without the estimator or with pacing off; queue order, burst arithmetic, the 2 s drain, the bound and padding budgets; send-time extensions patched in both header forms. A maximum raised from 500 kbps to 5 Mbps probes at once and the estimate passes 1.5 Mbps within a second. RFC 8888 feedback carries ECT(0) and one CE in ten to the sender…
