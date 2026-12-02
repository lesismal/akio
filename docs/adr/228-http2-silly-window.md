# ADR-228: HTTP/2 sends DATA once a quarter of the peer's window is open

English | [简体中文](228-http2-silly-window.zh-CN.md)

Status: accepted (2026-12-02). akio-http's HTTP/2 server and client, flow control.

## Context

akit's `stream_upload_to_h2c` (an HTTP/1.1 chunked upload proxied to an h2c upstream) took up
to 135 s for 64 MiB on gpu51 under load, against 1.4 s at best. Nothing stalled: akit sent the
request at once and the upstream saw no gap over 20 ms. The DATA frames shrank instead, from
about 600 frames for 4 MiB to 646,500 frames (6.5 bytes each) after 60 MiB.

The test's upstream gave the window back one DATA frame at a time, on both the stream and the
connection. akio's client (`send_upload`) and server (`flush_stream`) sent a frame as soon as
any window opened, as large as it allowed. When a frame was cut short (the queue ran out before
the window did, as it does when a proxy paces its reads), its credit came back as two pieces.
Each piece opened its own small window and was sent as its own frame. Once split, frames
stayed split and their parts were split again. This is TCP's silly window syndrome in HTTP/2
form. Peers that credit per frame exist (some proxies and older servers), so this is akio's to
fix, not only the test's.

## Decision

`h2::worth_sending(allow, queued, peer_initial)` decides whether a stream's queued DATA goes out
now. `allow` is the open window, the smaller of the stream's and the connection's, capped at one
frame. Both send loops call it. A frame goes out when:

- everything queued fits in `allow` (a small body or a stream's last bytes are not held back;
  the end of the stream is in this case), or
- `allow` reaches a quarter of the peer's initial stream window, capped at 65,535 / 4.

Otherwise the stream waits for the next WINDOW_UPDATE. No timer is involved.

Waiting cannot stop a stream against a peer that gives the window back before three quarters
of it is used. akio gives it back at a quarter, nghttp2 at half, Go every 4 KiB. While akio
waits, more than three quarters of the window is with the peer. A peer that gives nothing back
until its whole window is used is not served. Such a peer leaves a sender nothing to send
either way.

A peer that sets a small initial window gets a smaller floor (a quarter of that window, so a
100-byte window still moves).

## Consequences

- Tests: `h2_client_frames::per_frame_credit_keeps_upload_frames_large` and
  `h2_frames::per_frame_credit_keeps_response_frames_large`. A peer credits each frame, against
  a body written in 64 pieces of 64 KiB + 7 bytes, each written once the last has drained.
  Before the change, 1,805 of 1,907 upload frames and 829 of 955 response frames were under a
  quarter of the window. Now at most one per piece is, its last bytes.
- akit's h2c stand-in now also credits once a quarter is owed, as real servers do (akit
  `docs/progress.md`, 2026-12-02).
- Not examined here: akio-quic's stream sends against a peer that raises MAX_STREAM_DATA a
  packet at a time.

## Results

Same-run A/B on gpu51, main `509784b4` against this change, the 2026-12-02 HttpArena entry,
2 rounds in turned order in one quiet window; ratios are new/main of the round-averaged req/s.

| Profile (conns) | Work stealing | Event loops (epoll) |
| --- | --- | --- |
| baseline-h2 (256 / 1024) | 0.999 / 1.000 | 0.997 / 1.002 |
| baseline-h2c (256 / 1024 / 4096) | 1.000 / 1.002 / 0.998 | 0.997 / 0.994 / 1.002 |
| json-h2c (1024 / 4096) | 0.996 / 0.998 | 1.001 / 0.999 |
| static-h2 (256 / 1024) | 1.007 / 1.000 | 0.990 / 0.988 |
| unary-grpc (256 / 1024) | 0.998 / 1.000 | 0.998 / 1.002 |
| unary-grpc-tls (256 / 1024) | 1.000 / 1.003 | 0.997 / 1.000 |

static-h2 on event loops was rerun, 3 more rounds: 0.994 at 256 connections (rounds 0.987 /
1.007 / 0.988) and 0.989 at 1024 (0.994 / 0.984 / 0.988). Server CPU per request is equal
within noise (9.79 against 9.99 µs at 256, 10.14 against 10.15 µs at 1024); the first A/B's
4–5% more CPU did not repeat. The change does not act under this load: HttpArena's h2load
keeps its default 1 GiB windows, so the open window is a full 16,384-byte frame, above the
16,383-byte floor, and the gate never closes. Every run sent the same bytes per request
(16,301–16,302, where each extra split frame would add 9). The ~1% at 1024 connections is put
down to code layout, not to waiting. HttpArena has no HTTP/2 upload or streaming profile.
