# WebRTC media path: per-packet allocations (M15-T24)

Measured 2026-12-16 in two quiet windows on the benchmark host (16:37:14–16:42:51Z and
16:44:17–16:49:54Z by the host clock): AMD Ryzen 7 7800X3D (8 cores / 16 threads), Linux
7.0.0-44-generic, 61 GiB. Base `d79ebdb7` (`main`), new `83a23412` (the branch: code
`408837ac` plus this directory's harness). `webrtc-bench` default configuration (no estimator,
no pacing), pinned to
CPUs 2-9, 7 rounds of 5 s per side and mode, a fresh process per run, the order within a round
reversed every other round. `fit-llm` was stopped for the windows and inactive in every round
(the round log would mark an active round `CONTENDED`); `gnome-remote-desktop` stopped by
`quiet.sh`. `df -h /` 50G free before and after. Load average 0.27 0.58 0.39 at the start of the
second window and 0.56 0.70 0.51 at its end (the benchmark's own threads; the first window
started at 3.15 0.78 0.27, the tail of the two builds just before it, and fell to ~1.0 during
the rounds).

## What changed

No public API change. Per-packet work on the default send and receive paths of `akio-webrtc`
and `akio-rtp` (`408837ac`):

- **RTP header extensions** (`RtpHeader::write`, `akio-rtp`): walks the negotiated extension
  map once (its entries are already in id order) and writes each present value from a stack
  value (a borrowed string or up to four bytes), instead of building a `Vec` per extension
  value, a `Vec` of them and sorting. Five heap allocations and the sort per sent packet gone;
  the bytes are the same.
- **Per-frame extension values** (`write_media`): built once per frame instead of per packet
  (the MID / RID `String`s included); the `CodecParams` (with its `fmtp` `String` and `fb`
  `Vec`) is no longer cloned per frame in `write_media` nor per received packet in `deliver`
  — the `Copy` codec, payload type and clock are copied instead.
- **Retransmission history** (`SendStream::write`, `akio-rtp`): the history keeps the
  `RtpHeader` that was sent (one extension clone) instead of cloning the extension values a
  second time; `resend` and `padding` rebuild from the stored header.
- **Transport-wide send log** (`release`): the log (`TwccSender`, a `BTreeMap` insert and prune
  per packet) is kept only when the bandwidth estimator is on and RFC 8888 is not in use. With
  no estimator its feedback results are discarded; the transport-wide sequence numbers still go
  out in the header extension, as negotiated.

The first three remove allocations and copies from the sender thread, which is the limit in
`media` (measured: the sender's sendto syscalls plus per-packet work); the `deliver` change is on
the receive thread.

## Results

`media`, `dc`: MB/s; `audio`, `video`: thousand frames per second and CPU microseconds per
frame (the process's threads; both peers). `new / base` of the medians, and the median
(min–max) of the per-round ratios (above 1.00 = the branch is faster).

Window 1:

| Mode | metric | base | new | new / base | per-round ratio |
|---|---|---:|---:|---:|---:|
| media | MB/s | 163.5 | 169.7 | **1.038** | 1.037 (1.032–1.042) |
| dc | MB/s | 141.4 | 141.5 | 1.001 | 0.998 (0.994–1.011) |
| audio | thousand frames/s | 46.8 | 45.7 | 0.976 | 0.979 (0.972–0.985) |
| audio | CPU us/frame | 9.4 | 9.1 | **0.972** | 0.974 (0.964–0.978) |
| video | thousand frames/s | 47.9 | 48.3 | 1.008 | 1.008 (1.008–1.010) |
| video | CPU us/frame | 9.8 | 9.5 | **0.963** | 0.961 (0.952–0.969) |

Window 2:

| Mode | metric | base | new | new / base | per-round ratio |
|---|---|---:|---:|---:|---:|
| media | MB/s | 163.7 | 169.3 | **1.034** | 1.034 (1.024–1.053) |
| dc | MB/s | 141.8 | 141.2 | 0.996 | 0.996 (0.984–1.005) |
| audio | thousand frames/s | 46.7 | 45.6 | 0.976 | 0.976 (0.970–0.987) |
| audio | CPU us/frame | 9.3 | 9.1 | **0.970** | 0.968 (0.959–0.977) |
| video | thousand frames/s | 47.9 | 48.3 | 1.008 | 1.006 (1.002–1.008) |
| video | CPU us/frame | 9.8 | 9.5 | **0.970** | 0.974 (0.968–1.000) |

## Reading the numbers

- **`media` clears the bar in both windows**: 163.5 → 169.7 MB/s (+3.8 %) and 163.7 → 169.3
  (+3.4 %); the per-round ratios are 1.032–1.042 and 1.024–1.053, i.e. the branch is faster in
  every round. This is the media path's own throughput (one-way VP8 RTP, 8 kB frames, no
  estimator, no pacing), which the earlier passes never touched.
- **CPU per frame is down on both paced modes**: `audio` 9.4 → 9.1 and 9.3 → 9.1 µs (−2.8 %,
  −3.0 %), `video` 9.8 → 9.5 µs (−3.7 %, −3.0 %); `video` frames/s is up 0.8 % in both windows.
- **`audio` frames/s is 0.976 in both windows, and that is the benchmark's pacing, not a cost.**
  The `audio` mode sends at most one frame per 48 kHz tick of the wall clock (its timestamps
  follow the clock and the loop pauses 200 µs every 16 frames); ADR-087 says of it: "the rate is
  paced by the sender, so the column that answers the questions is CPU per frame". With a
  faster sender the loop spends a different share of the wall second asleep, which moves the
  paced rate by a percent or so; the CPU per frame of the same mode fell 3 %. `media`, which is
  throughput-bound and sender-limited, is where the pass shows its gain.
- **`dc` is unchanged** (1.001, 0.996; per-round ranges straddle 1): the pass does not touch
  SCTP or DTLS, and the data channel shows no regression.
- **Not measured / not changed**: TLS or TURN relays, FEC, the estimator-on path (the send log
  is kept there), RTX-heavy loss, memory; no further cut was made on the data channel path.

## Decision

**Kept.** The pass clears the +3 % bar on the media path in two windows (media +3.4 / +3.8 %),
cuts the CPU per frame of the audio and video modes by about 3 % and leaves `dc` and the video
rate unchanged or better; no public API change.

## Provenance and raw data

- Measured tree `83a23412`: code change `408837ac` (`crates/akio-rtp/src/packet.rs`,
  `crates/akio-rtp/src/stream.rs`, `crates/akio-webrtc/src/rtc.rs`,
  `crates/akio-webrtc/src/rtc/pacing.rs`) plus this directory's harness; base `d79ebdb7` (`main`),
  which `raw/run.log` records as `base d79ebdb7, new commit 83a23412`.
- `raw/run1/` and `raw/run2/` hold both windows: `runs.log` (`# round N <mode> <base|new>`
  markers with the `BENCH` lines), `run.log` (window, host, load, `fit-llm` state per round,
  commit, base, pinning), `before.txt` / `after.txt` (`df -h /` and load), `env.txt`,
  `window.log` (`quiet.sh`'s stop/restore lines; the baseline file still lists a container
  removed earlier), `summary.md` (the medians table).
- One command per window, from the working machine:
  `bench/results/webrtc-2026-12-16/tools/run.sh 7 5`. The numbers are summarized in the "WebRTC
  media path: per-packet allocations" section of [docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md).
