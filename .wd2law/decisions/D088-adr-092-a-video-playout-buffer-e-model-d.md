---
id: D088
title: 'ADR-092: A video playout buffer, E-model delay classes and room noise, VoIP packet length and late discards'
status: accepted
owner: lesismal
refs:
    - docs/adr/092-video-playout-emodel-classes.md
    - ADR-087
created_at: "2026-11-23T11:53:11+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

ADR-087 left these items in its "Not done" list:

## Decision

### 1. The video playout buffer (akio-rtp VideoPlayout<T>)

## Consequences

- **Tests, akio-rtp tests_video.rs.** Frames from VP8 packets go through FrameAssembler and the buffer, under simulated jitter, reordering and loss: - 1800 frames under 0..40 ms of jitter: completions spread more than 30 ms, playout spread under 25 ms, at most 1 in 20 frames shown unevenly, delay 30..50 ms. - 1 % loss with retransmission at 60 ms RTT. Without the round trip, the target stays under 30 ms and repaired frames are late. With it, the target is the RTT plus the jitter and late frames fall to a third or fewer. - 40-packet keyframes every 2 s: the target covers their 40 ms. A…
