---
id: D188
title: 'ADR-228: HTTP/2 sends DATA once a quarter of the peer''s window is open'
status: accepted
owner: lesismal
refs:
    - docs/adr/228-http2-silly-window.md
created_at: "2026-12-02T21:42:28+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:31+08:00"
updated_by: lesismal
---

## Context

akit's stream_upload_to_h2c (an HTTP/1.1 chunked upload proxied to an h2c upstream) took up to 135 s for 64 MiB on gpu51 under load, against 1.4 s at best. Nothing stalled: akit sent the request at once and the upstream saw no gap over 20 ms. The DATA frames shrank instead, from about 600 frames for 4 MiB to 646,500 frames (6.5 bytes each) after 60 MiB.

## Decision

h2::worth_sending(allow, queued, peer_initial) decides whether a stream's queued DATA goes out now. allow is the open window, the smaller of the stream's and the connection's, capped at one frame. Both send loops call it. A frame goes out when:

## Consequences

- Tests: h2_client_frames::per_frame_credit_keeps_upload_frames_large and h2_frames::per_frame_credit_keeps_response_frames_large. A peer credits each frame, against a body written in 64 pieces of 64 KiB + 7 bytes, each written once the last has drained. Before the change, 1,805 of 1,907 upload frames and 829 of 955 response frames were under a quarter of the window. Now at most one per piece is, its last bytes. - akit's h2c stand-in now also credits once a quarter is owed, as real servers do (akit docs/progress.md, 2026-12-02). - Not examined here: akio-quic's stream sends against a peer…
