---
id: D083
title: 'ADR-085: The codec-side fields of RTCP XR VoIP metrics: G.107 / G.107.1 per codec, the application''s values'
status: accepted
owner: lesismal
refs:
    - docs/adr/085-rtcp-xr-voip-quality-fields.md
    - ADR-058
    - ADR-073
    - ADR-087
created_at: "2026-11-22T12:54:53+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

ADR-058 sends RTCP XR VoIP metrics (RFC 3611 §4.7) about received audio, and ADR-073 added an E-model to fill the R factor, MOS-LQ and MOS-CQ. Its "not done" line kept "codec-side VoIP quality fields", and what was there had three weak points:

## Decision

### 1. The E-model (akio-rtp)

## Consequences

- Tests (akio-rtp tests_voip.rs, emodel.rs): G.107's defaults (No -61.18, Ro 94.77, Is 1.41, R 93.2, MOS 4.41); the ITU-T SG12 G.107.1 calculator's defaults (R 128.8, MOS 4.50); G.109 Table 1's R / MOS pairs; Id by hand from §7.4 at 150 ms (3.82) and 300 ms (20.69), within a point of Cole and Rosenbluth's fit up to 300 ms, monotone; G.113's Ie,eff cases (G.729A at 2 % random and bursty loss, G.711 with and without concealment, G.722 on the wideband scale); the codec ordering under loss; estimate_report's end system delay choices and fill; the VoIP block through the wire and back to the same…
