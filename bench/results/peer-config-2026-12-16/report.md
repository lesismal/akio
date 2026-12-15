# A peer's own configuration on an RtcServer (M15-T28)

Measured 2026-12-16 on the benchmark host (gpu51) in two windows (host clock 03:36:08-03:36:56
and 03:37:40-03:38:29; UTC 19:36:08-19:36:56 and 19:37:40-19:38:29): AMD Ryzen 7 7800X3D
(8 cores / 16 threads), Linux 7.0.0-44-generic, 16 CPUs. akio tree at `972f117f`
(team/TM1/M15-T28; base `35ec158d`), `crates/akio-webrtc/examples/peer-config-bench.rs`.

## What is compared

The DEV-PLAN row (section 4): a peer's own configuration on an `RtcServer` (ADR-187, akit
A259). `RtcServer::accept_offer_with(config, offer, handler)` and
`create_offer_with(config, handler, f)` (and the same on `Endpoint`) build the peer from
`config` instead of the server's configuration closure (`RtcServer::config`); the ICE mode,
candidates, peer limit and connect timeout stay the server's. The alternative path is the
server's closure.

The comparison: an `RtcServer` whose closure and whose argument are the **same
configuration** (`rtc_config().clear_codecs().enable_opus(true).enable_vp8(true)` — the codecs
a media server answers a publisher and its viewers with) answering the **same full SDP
offer** (audio and video, every codec) from an `Endpoint`. `closure` is `accept_offer` (the
hub locks the server's configuration closure, clones the `Arc` and calls it per peer); `with`
is `accept_offer_with(picked(), ...)` (the caller builds the configuration and passes it).
Both make the same peer; only where the configuration comes from differs.

`peer-config-bench` runs one round per process:

- **accept** (µs/peer): `PEERS` (2000) offers accepted and each peer closed, timed around the
  accept call and the close, per path. This is the path the feature changes. Both paths pay
  what a peer costs otherwise: a fresh DTLS identity, an ICE agent, the SDP answer.
- **setup** (ms): the server's answer to both sides' `on_connected`, one media call per path.
  One untimed call runs before the media part: the first call of a fresh process takes about
  twice as long to connect as the second, and that would fall on whichever path runs first.
- **media** (MB/s) and **srv-cpu** (µs/MB): one 8 kB VP8 stream over `SECS` (2) seconds after
  1 s of warm-up (the frame loop is `webrtc-bench`'s `media`), media bytes the server peer
  received, and the server's I/O thread CPU per media MB (`/proc/thread-self` id noted by its
  handler, `/proc/self/task/<tid>/schedstat`; 0 off Linux).

The paths alternate order with the round number (odd rounds closure first); one `quiet.sh`
run, CPUs 2-9, 7 rounds.

## Results

Window 2, the harness as committed (with the warm-up). MiB/s; medians and the min-max of the
7 rounds; `per-round` is the median (min-max) of the 7 ratios `with / closure` of the same
round.

| Part | unit | closure median (min-max) | with median (min-max) | medians with/closure | per-round with/closure |
|---|---:|---:|---:|---:|---:|
| accept, 2000 peers accepted+closed | µs/peer | 55.50 (55.20-56.40) | 55.60 (55.10-56.90) | **1.00** | 1.00 (0.99-1.03) |
| setup, server answer to both connected | ms | 0.87 (0.73-0.88) | 0.86 (0.80-0.95) | **0.99** | 1.06 (0.91-1.18) |
| media, server peer received | MB/s | 154.20 (153.10-155.20) | 154.40 (153.40-155.80) | **1.00** | 1.00 (1.00-1.00) |
| srv-cpu, server I/O thread | µs/MB | 3,630.14 (3,622.16-3,640.41) | 3,631.34 (3,617.52-3,637.85) | **1.00** | 1.00 (1.00-1.00) |

Rounds 3-7 only (the decaying load tail of the window before was gone by then): accept medians
ratio 1.00 (per-round 0.99-1.02), setup 1.01 (0.95-1.18), media 1.00, srv-cpu 1.00 — the same.

Window 1 was run before the warm-up existed: accept 55.80 vs 55.50 µs/peer (medians 0.99,
per-round 1.00, 0.99-1.01), media 154.90 vs 155.10 MB/s (1.00), srv-cpu 3,644.88 vs 3,645.57
µs/MB (1.00), and **setup closure 1.56 vs with 0.87 ms (0.56)** — an order artifact: the
first call of a fresh process took ~1.6 ms to connect and the second ~0.8 ms, so with the
paths alternating, the 7-round medians split by position (odd rounds: closure 1.56-1.71,
with 0.80-0.87; even rounds: with 1.54-1.72, closure 0.73-0.88), not by path. The example now
runs one untimed call before the media part, and window 2 gives 0.87 vs 0.86 ms. Both windows
are kept: `raw/run1` (no warm-up) and `raw/run2` (with it).

## Reading the numbers

- **The configuration path costs nothing measurable.** `accept_offer_with` 55.60 against the
  server's closure 55.50 µs per peer (2,000 peers per path per round; medians ratio 1.00,
  per-round 0.99-1.03), media 154.4 against 154.2 MB/s, the server's I/O thread 3,631.3
  against 3,630.1 µs/MB, setup 0.86 against 0.87 ms.
- **Why the difference does not show**: the closure path's extra work is one `Arc` clone and
  one call per peer, against an accept that both paths pay with a fresh DTLS identity, an
  ICE agent and the SDP answer (~55 µs, about 18,000 peers/s here). The peer's configuration
  is resolved once, at peer creation, not per packet, and both paths make the same peer — so
  the media path (154 MB/s, ~0.56 core of server I/O thread: 3.63 ms of CPU per MB) is
  identical too.
- **The call exists and works** (the "none needed" evidence): `RtcServer::accept_offer_with` /
  `create_offer_with` and the `Endpoint` pair, covered by
  `crates/akio-webrtc/tests/loopback.rs::a_peers_own_configuration_over_the_servers` (a
  peer's configuration of VP8 and Opus only over the servers, the peer limit still applying),
  and exercised end to end here: peers answered with VP8 and Opus out of a full offer, one of
  them carrying an 8 kB VP8 stream.

## Not measured

- per-peer configurations differing **between** peers at once (a publisher's set, viewers'
  sets, several peers on one server); one peer per path at a time here;
- other codecs (H.264, AV1, H.265) and audio media; data channels (SCTP) with a per-peer
  configuration;
- `create_offer_with` (the offer side of the same call; the accept side is measured);
- ICE/DTLS/TURN over a real network, loss, reordering, renegotiation;
- memory per peer, accepts under many concurrent peers, other CPUs/architectures and OSes
  (the server-CPU number is Linux-only and 0 elsewhere);
- a configuration built once and reused across peers (the argument path could then avoid
  constructing it per peer; here both paths build it per peer, `picked()`).

## Window hygiene

- Both windows: `fit-llm` stopped for the window and inactive in every round. `qwen4.service`
  was active in every round (the external LLM campaign), but its `strata*` processes used
  0.00-0.16% of a core per round (the log records the ticks; the CONTENDED rule is fit-llm
  active, or qwen4 active with strata over 2% of a core) — no CONTENDED marks. `quiet.sh`
  stops `fit-llm.service` and `gnome-remote-desktop` only, not `qwen4.service`.
- Load (window 2): 1-minute 0.87-0.61; the 5- and 15-minute averages were still decaying from
  the previous task's window (5.21 -> 4.54, 5.10 -> 4.87). The raw probes (`raw/run2/before.txt`
  and `after.txt`) record df, load, the fit-llm/qwen4 states and the count of strata processes
  (2), not per-process CPU; the only CPU time the window accounts for is the benchmark's own
  (8 BENCH lines, 6.23 s wall per round). The paths alternate, so a residual tail meets both
  sides, and rounds 3-7 (above) give the same ratios. Window 1 ran under the same decaying
  tail (round loads in `raw/run1/run.log`).
- `df -h /` 50G before the first window and 50G after cleaning `/root/t28`; `/dev/shm` used
  0 in both windows; the build trees and the synced worktree were under `/root/t28`.

## Decision and the row

Benchmarked: **yes** — the two configuration paths measured (accept µs/peer, setup ms, media
MB/s, server CPU µs/MB). Optimized: **yes** — none needed: the call exists (A259) and the
comparison shows it costs the same as the server's closure; there is nothing to optimize.
Left note: "None needed: a call that builds a peer's configuration from the argument instead
of the server's closure." plus the not-measured list above.

## Provenance and raw data

- Measured tree `972f117f` (team/TM1/M15-T28; base `35ec158d`):
  `crates/akio-webrtc/examples/peer-config-bench.rs`, built with `cargo build --release
  -p akio-webrtc --example peer-config-bench`; harness `bench/results/peer-config-2026-12-16/`
  (this README, `tools/run.sh`, `tools/on-host.sh`, `tools/medians.py`). A later commit (the
  review's round 2) fixes the harness's CONTENDED precedence and some doc wording; the
  example's code, the measurement, the raw data and the numbers here are unchanged.
- `raw/run1/` and `raw/run2/` hold both windows: `runs.tsv` (part, path, round, value),
  `round-*.log` (the 8 `BENCH` lines of each round), `run.log` (window, host, commit, and per
  round the load, fit-llm/qwen4 state, strata CPU percent, wall ms, CONTENDED marks),
  `before.txt` / `after.txt` (df and load), `env.txt`, `window.log` (`quiet.sh`'s
  stop/restore lines; its baseline still lists a container removed earlier), `summary.md`.
- One command per window from the working machine:
  `bench/results/peer-config-2026-12-16/tools/run.sh 7`. The numbers are summarized in the
  "A peer's own configuration on an RtcServer" section of
  [docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md).
