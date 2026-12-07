---
id: D085
title: 'ADR-087: Fullband and per-bitrate E-model, and an audio jitter buffer in akio-webrtc'
status: accepted
owner: lesismal
refs:
    - docs/adr/087-fullband-emodel-audio-jitter-buffer.md
    - ADR-085
    - ADR-092
created_at: "2026-11-22T18:07:38+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

ADR-085 rates received audio with the E-model for the RTCP XR VoIP metrics. It left four things out: G.107.2 (fullband), codec values that follow the bitrate, G.722's Bpl,wb with its appendix concealment, and a jitter buffer in akio-webrtc, which hands audio frames to the application as they arrive.

## Decision

### 1. The E-model (akio-rtp)

## Consequences

- **Tests, akio-rtp tests_voip.rs**: - G.107.1 defaults: Idle,WB 0.1537, R 128.846, MOS 4.4992. - G.722 with Appendix III PLC at 2 %: Ie,eff,WB 24.78, R 104.07, MOS 4.0491. With Appendix IV PLC: 30.35. - Idd,WB at 200 / 300 ms: 3.9273 / 19.0413. - G.107.2: R 148 → 100 / MOS 4.5; R 129 on the FB scale → MOS 4.2634; Id,FB at 200 / 300 ms: 4.5057 / 21.8458. - EVS 13.2 at 2 %: Ie,eff,FB 33.874, R 114.126, MOS 3.9103. With BurstR 2, Brf 3.28: 36.431. EVS 48 at 1 %: 21.691. - The table lookups by rate, and Opus monotone in its bitrate. - The published documents have no worked examples beyond the…
