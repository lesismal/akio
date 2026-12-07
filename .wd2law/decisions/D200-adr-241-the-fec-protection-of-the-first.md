---
id: D200
title: 'ADR-241: The FEC protection of the first frame after a pause'
status: accepted
owner: lesismal
refs:
    - docs/adr/241-fec-after-a-pause.md
    - ADR-073
created_at: "2026-12-04T12:26:55+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:32+08:00"
updated_by: lesismal
---

## Context

A sent stream's FEC protection is evaluated from libwebrtc's policy (ADR-073): the loss maxima of the last 10 s, and the stream's frames over the last second, which give its frame rate and bits per frame. akio-webrtc evaluates it on a receiver report with packets sent since the previous one, and on a frame when the last evaluation is a second old.

## Decision

- **ProtectionPolicy::resumed_protection(now)**: the protection measured on the frames of the second before the stream's last frame (the stream as it ran), with the loss as of now. While the stream runs it equals protection(now). ProtectionPolicy::last_frame says when the last frame went. - **akio-webrtc**: the first frame after a gap of more than a second (FEC_EVALUATION) is evaluated with resumed_protection, whatever the age of the last evaluation, then within the configured bounds as before. The evaluations after it (a second on, or on a report) measure the stream as it now runs.

## Consequences

- Tests: a_stream_resuming_after_a_pause_is_measured_as_it_ran (akio-rtp: idle, zero; resumed, what it had; past the loss's 10 s, zero; running and empty, as protection), and fec_protects_the_first_frame_after_a_pause (akio-webrtc: NACK, about 60 ms of RTT, 15 % loss; after 2 s without a frame the next frame's protection was 0 and is now above it, and the group of the frames after the pause is sent with FEC). - A stream that changes after its pause (a lower bitrate, a different resolution) keeps its old protection for at most a second, until the next evaluation measures it. - akit…
