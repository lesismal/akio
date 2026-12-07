---
id: D050
title: 'ADR-050: Bandwidth probing in the akio-rtp estimator'
status: accepted
owner: lesismal
refs:
    - docs/adr/050-bwe-probing.md
    - ADR-036
created_at: "2026-11-19T15:49:21+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

akio_rtp::BandwidthEstimator (ADR-036, the GCC-like send-side estimator fed by transport-wide or RFC 8888 feedback) only grew by its AIMD rules: 8 % per second, additively near the rate of the last decrease, and never above 1.5 times the acknowledged bitrate + 10 kbps. A WebRTC sender starting at 300 kbps therefore needed 23 s to reach 90 % of a 2 Mbps link and 44 s for 10 Mbps, and a sender that is application-limited (an encoder at its top layer, the SFU forwarding one layer) never learned that more was available: against headless Chrome the echo server's estimate stayed at its 1 Mbps start…

## Decision

1. **Probing lives in akio-rtp, sans-io, behind BandwidthEstimator** (a private probe module), on by default; with_probing(false) restores the previous estimator exactly (no probe is ever requested and nothing else changes). - *When* (libwebrtc's ProbeController defaults): on start, clusters at 3 and 6 times the start rate; while waiting for results, a result above 70 % of the last probe starts another at twice the estimate (stops after 1 s without one, or at the upper bound / REMB cap). While application-limited, a probe at twice the estimate every 5 s. After a large drop of the estimate…

## Consequences

- Simulated links (crates/akio-rtp/src/tests_probe.rs: an encoder following the estimate with ±20 % frame sizes, 20 ms each way, a 300 ms drop-tail FIFO, feedback every 100 ms; start 300 kbps), probing on / off: 90 % of 0.5 Mbps after 0.15 s / 5.4 s, of 2 Mbps after 0.25 s / 23.4 s, of 10 Mbps after 0.35 s / 44.3 s; peak estimate 1.12x / 1.03x / 1.01x the capacity (off: 1.08x / 1.01x / 0.30x); largest queueing delay 81 / 32 / 22 ms. A step 10 -> 2 -> 10 Mbps: down to 110 % of 2 Mbps in 0.6 s, back to 90 % of 10 Mbps 3.6 s after the step (off: never in 30 s), peak 1.05x at 2 Mbps. 5 % random…
