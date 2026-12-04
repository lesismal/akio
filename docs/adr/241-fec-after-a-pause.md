# ADR-241: The FEC protection of the first frame after a pause

English | [简体中文](241-fec-after-a-pause.zh-CN.md)

Status: accepted (2026-12-04). akio-rtp's `ProtectionPolicy`, akio-webrtc's sent streams; akit
decisions-pending row 68.

## Context

A sent stream's FEC protection is evaluated from libwebrtc's policy (ADR-073): the loss maxima
of the last 10 s, and the stream's frames over the last second, which give its frame rate and
bits per frame. akio-webrtc evaluates it on a receiver report with packets sent since the
previous one, and on a frame when the last evaluation is a second old.

A stream that sent no frame in the last second has no bits per frame. With NACK, libwebrtc's
hybrid turns FEC off for frames under 400 / 700 / 1000 bytes below 200 ms of RTT, so a paused
stream gets none. `policy_measures_the_stream` asserts that on purpose: an idle stream has
nothing to protect. But the first frame after a pause of more than a second found the last
evaluation old, and evaluated the stream as it stood: idle, no FEC. That frame and those of the
next second went out unprotected, over a link whose loss had called for protection a moment
before. A report during the pause did the same when it came more than a second after the last
frame.

## Decision

- **`ProtectionPolicy::resumed_protection(now)`**: the protection measured on the frames of the
  second before the stream's last frame (the stream as it ran), with the loss as of `now`. While
  the stream runs it equals `protection(now)`. `ProtectionPolicy::last_frame` says when the last
  frame went.
- **akio-webrtc**: the first frame after a gap of more than a second (`FEC_EVALUATION`) is
  evaluated with `resumed_protection`, whatever the age of the last evaluation, then within the
  configured bounds as before. The evaluations after it (a second on, or on a report) measure
  the stream as it now runs.

`protection(now)` is unchanged: an idle stream still gets none, so a report during a pause still
turns FEC off, and `policy_measures_the_stream` keeps its idle-stream zero. The loss is not
carried over beyond its 10 s: a stream resuming after the loss has aged out gets the protection
of no loss.

## Consequences

- Tests: `a_stream_resuming_after_a_pause_is_measured_as_it_ran` (akio-rtp: idle, zero; resumed,
  what it had; past the loss's 10 s, zero; running and empty, as `protection`), and
  `fec_protects_the_first_frame_after_a_pause` (akio-webrtc: NACK, about 60 ms of RTT, 15 %
  loss; after 2 s without a frame the next frame's protection was 0 and is now above it, and
  the group of the frames after the pause is sent with FEC).
- A stream that changes after its pause (a lower bitrate, a different resolution) keeps its old
  protection for at most a second, until the next evaluation measures it.
- akit decisions-pending row 68 is closed by this; the row is struck when akit's pin moves.
