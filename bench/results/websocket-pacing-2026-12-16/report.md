# A WebSocket's reads held, its drain heard, its peer's address (M15-T38)

Measured 2026-12-16 on the benchmark host (gpu51) in two quiet windows: window 1 (host clock
09:33:06-09:36:54) the echo A/B and the relay, window 2 (09:47:37-09:48:47) the like-for-like
h1 control. AMD Ryzen 7 7800X3D (8 cores / 16 threads), Linux 7.0.0-44-generic, 16 CPUs.
akio `973583743` (window 1) and `eac595a93` (window 2), team/TM1/M15-T38, base `bb7eac2c2`
(the T36 merge); the crate code is identical in both windows (the two commits differ only in
`bench/` and `examples/`).

## What is compared

The DEV-PLAN row (section 4): **a WebSocket's reads held, its drain heard, its peer's
address** (akio-ws, akio-http, akio-h3, ADR-183, akit A236). The feature is in main: A236 is
commit `c32f75b0e` (2026-11-27), parent `8743e7e81`. Later changes touch the same crates (A238
and others), so the A/B is the tree **before** A236 against the A236 commit, with the current
tree measured too:

- **base**: `8743e7e81` (`c32f75b0e~1`).
- **feat**: `c32f75b0e`, the A236 commit: the HTTP/2 client WebSocket's link keeps a held flag
  and each DATA reads it; over TCP/TLS the connection's own `hold_reads`/`on_drain` are used;
  the HTTP/3 link holds an `Arc` of the connection's drain map. Nothing else on a data path.
- **cur**: the branch tree (main + this harness), to show whether later changes moved the
  paths.
- **The echo A/B**: `crates/akio-h3/examples/wsq-bench.rs` (the branch's file, copied into
  base and feat by `tools/on-host-build.sh`; it uses only API that exists on all three):
  `ws h1|h2|h3 2 32 64 epoll 2` — 32 connections, 64-byte messages, one in flight, 2 I/O
  threads, server and clients in one process, every message echoed, 500 ms warm-up then 2 s;
  msgs/s, CPU per message (the whole machine's busy time), stalled, send errors. One process
  per (proto, tree) per round, the tree order rotating by round, CPUs 2-9, 7 rounds.
- **The h1 A/B with wsq-bench is not a like-for-like throughput comparison**: base gives
  **0 msgs/s, 32 stalled** in all 7 rounds. A236's `dial_blocking` wrapper now forwards
  `on_message_ref` (commit bullet 6: a handler implementing it alone got nothing), and
  wsq-bench's client handler implements `on_message_ref` only; before A236 nothing is ever
  counted. That row is the **handler-dispatch fix**, reported as such.
- **The like-for-like h1 control**: `tools/wsq-bench-onmsg.rs` (copied into all three trees
  as the separate `wsq-bench-onmsg` example; the branch's wsq-bench is untouched): the same
  h1 echo with an `on_message`-only client handler — before A236 the wrapper forwards
  `on_message`, after it the default `on_message_ref` calls `on_message`: the same owned path
  and copy on all three trees. Same settings, one process per tree per round, 7 rounds.
- **The relay**: `crates/akio-http/examples/ws-relay-bench.rs` (new, cur only: it needs the
  A236 API). One process: a source WebSocket client sending as fast as its link takes, the
  relay server forwarding each message into a destination WebSocket (the process's own client
  to the sink server), the sink taking 200 µs per 16 KiB message (the backpressure). Modes:
  `paced` — when the destination's queue is over 128 KiB, hold the source's reads
  (`hold_reads(true)`) and a drain waiter on the destination resumes them (`hold_reads(false)`);
  `drops` — the same relay dropping each message over the watermark; `queue` — always queue
  (sends refused at the engine's 256 KiB watermark). 500 ms warm-up then 2 s; delivered and
  accepted msgs/s, explicit drops, send errors, holds and drains, peak VmRSS in the window and
  before it. One process per (mode, round), 7 rounds, the mode order rotating.

## Results: WebSocket echo

msgs/s medians (min-max); the ratio of the medians and the median (min-max) of the 7
same-round ratios; CPU per message and the stalled/send-error counts over the 7 rounds.

| Protocol | base 8743e7e81 | feat c32f75b0e | cur | feat/base | same-round | cur/base | same-round | CPU us/msg base / feat / cur | stalled + errors |
|---|---:|---:|---:|---:|---|---:|---|---|---|
| h2 | 202,329 (201,184-204,265) | 202,351 (200,094-202,589) | 210,409 (209,307-211,633) | **1.000** | 0.998 (0.988-1.004) | 1.040 | 1.041 (1.028-1.047) | 19.25 / 19.23 / 18.91 | 0 / 0 / 0 |
| h3 | 306,163 (302,635-308,524) | 305,204 (304,008-307,336) | 304,966 (301,227-309,198) | **0.997** | 0.997 (0.994-1.005) | 0.996 | 0.995 (0.987-1.009) | 12.49 / 12.65 / 12.61 | 0 / 0 / 0 |
| h1, like-for-like (`on_message` client) | 381,007 (376,054-390,653) | 380,225 (377,263-390,702) | 377,787 (376,275-393,126) | **0.998** | 1.000 (0.992-1.005) | 0.992 | 0.998 (0.985-1.032) | 10.51 / 10.53 / 10.51 | 0 / 0 / 0 |
| h1, wsq-bench fast path — the A236 handler-dispatch fix | 0 (0-0), 32 stalled every round | 379,674 (376,590-383,331) | 377,451 (366,684-390,947) | -- | -- | -- | -- | -- / 10.56 / 10.50 | 224 / 0 / 0 |

The h1 fast-path row is the fix, not a throughput ratio: base cannot count a message with that
harness (the client handler implements `on_message_ref` only). The like-for-like h1 control is
the `on_message` row above it; the two are not merged into one ratio.

## Results: the relay (cur)

Medians (min-max) of the 7 rounds. `dropped` and `send errors` are counts over the 2 s window;
`delivered` and `accepted` are per second.

| Mode | delivered msgs/s | accepted msgs/s | dropped (2 s) | send errors (2 s) | holds (2 s) | drains (2 s) | peak VmRSS MiB | before MiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| paced | 3,993 (3,990-3,998) | 4,029 (3,966-4,033) | 0 | 0 | 72 | 72 | 13.3 (13.2-13.5) | 12.5 |
| drops | 3,994 (3,990-3,996) | 151,518 (151,201-156,893) | 295,046 | 0 | 0 | 0 | 10.6 (10.5-10.8) | 8.9 |
| queue | 3,991 (3,987-3,994) | 161,659 (158,373-165,797) | 0 | 315,273 | 0 | 0 | 140.5 (122.4-146.5) | 107.5 |

## Reading the numbers

- **The h2 client DATA held-flag read costs nothing measurable**: 202,329 -> 202,351
  (**1.000**, same-round 0.988-1.004; 19.25 -> 19.23 µs per message). One load per DATA frame
  does not show at these 64-byte frames.
- **h3 unchanged** (**0.997**, 0.994-1.005): its link takes the connection's drain map's
  `Arc` at creation, no per-DATA change.
- **The h1 data path is unchanged**, shown by the like-for-like control: 381,007 -> 380,225
  (**0.998**, same-round 1.000, 0.992-1.005). The fast path's 0 -> 379,674/377,451 is A236's
  `dial_blocking` `on_message_ref` forwarding fix; there is no pre-A236 throughput to compare.
- **cur drift**: h2 +4.0% (1.041, 1.028-1.047) from later changes; h1m 0.992 (same-round
  0.998, 0.985-1.032) and h3 0.996 (same-round 0.995) — h1 and h3 did not move.
- **The paced relay's mechanism ran, and what the count implies**: 72 holds = 72 drains in six
  of the seven rounds (71/71 in round 5; the table gives the median), 0 drops, 0 send errors
  in every round. 3,993 delivered/s × 2 s = 7,986 messages; 7,986 / 72 =
  **110.9 messages (1.73 MiB) delivered per hold**. The watermark is 128 KiB = 8 messages, so
  each cycle drains the ~8 messages in the destination's queue plus **~103 messages (~1.6
  MiB) already in flight** when the reads were held — the relay's read batch and the source
  link's buffers — at the sink's pace (3,993 × 16 KiB = 63,888 KiB/s = 62.4 MiB/s): 1.73 MiB /
  62.4 MiB/s = 27.7 ms per cycle, against 2 s / 72 holds = 27.8 ms. The watermark's own 128 KiB
  is ~7% of the bytes each cycle drains; the rest is the in-flight backlog at the moment of the
  hold.
  Accepted 4,029/s against delivered 3,993/s: the window-edge queues (the source's 256 KiB
  link, the destination's ≤176 KiB queue, the sink's read buffer) hold the same messages at
  both ends.
- **drops**: accepted × 2 s = 303,036; delivered (7,988) + dropped (295,046) = 303,034 (2
  messages at the window edges). The relay drops **97.4%** of what it accepts; the delivered
  rate is the sink's pace (3,994/s, the same as paced); peak 10.6 MiB (8.9 before), lower
  than paced's 13.3 (12.5) because what is dropped never queues.
- **queue**: accepted 161,659/s = 323,318 per 2 s; refused sends 315,273 + delivered 7,982 =
  323,255 (63 at the edges); 0 explicit drops. The process grows to **140.5 MiB** (107.5
  before the window: the 500 ms warm-up already grew the queue). This is what the pacing
  replaces: same delivered throughput (3,991/s) with 315,273 refused sends and 140.5 MiB,
  against paced's 0 drops and 13.3 MiB.
- **Optimized, checked, no further pass — cost named**: the A236 change costs nothing
  measurable on the data paths (h2 1.000, h1m 0.998, h3 0.997; the h1 fast path is the fix),
  and the pacing does what it is for — the relay paced by `hold_reads` / `on_drain` delivers
  every message at the sink's pace (3,993/s) with 0 drops and 13.3 MiB peak (12.5 before),
  where the drops relay loses 295,046 messages and the queue relay grows to 140.5 MiB with
  315,273 refused sends. No measured win from a further change.

## Not measured

- real networks (loopback here), TLS/wss (plain h1/h2/h3), permessage-deflate, other message
  sizes (64 B echo, 16 KiB relay), pipelining (one message in flight), backends other than
  epoll (not io_uring), more connections;
- the rest of A236's API: `peer_addr()`, `set_relayed()`, `set_max_queued_bytes()` values and
  behaviour (covered by `tests/ws_pacing.rs`), the HTTP/2 server-side held stream (the
  extended CONNECT hold as a streamed body) and its drain, the HTTP/3 stream's read holding,
  the server's handler path (the echo's server handler implements `on_message_ref` on all
  three trees; only the client path differs), `dial_blocking`'s `on_message_ref` fix beyond
  the echo;
- memory per connection, other CPUs, architectures or OSes.

## Window hygiene

- **Window 1** (09:33:06-09:36:54, commit `973583743`): `fit-llm` inactive every round; `qwen4`
  active with its `strata*` processes at 0.03% of a core every round; other processes 6.0-7.6
  ms a second; no round CONTENDED. Load 2.73-3.09 (1-minute: our own 3-thread echo processes),
  1.10-2.02, 0.46-0.99; 30.1-30.2 s per round.
- **Window 2** (09:47:37-09:48:47, commit `eac595a93`): `fit-llm` inactive every round; `qwen4`
  active, `strata*` at 0.00% (5 rounds) or 0.13% (2 rounds); other processes 5.3-14.6 ms a
  second; no round CONTENDED. Load 3.54-3.83 (1-minute: the h1m runs), 1.20-1.71, 0.81-1.01;
  7.52 s per round.
- `df -h /` 50G before and after removing `/root/t38` in both windows; `/dev/shm` not used;
  RAM 51G used / 10G available before and after window 1 (the relay queues are bounded).

## Decision and the row

Benchmarked: **yes** — the echo A/B for h1/h2/h3 on base `8743e7e81`, feat `c32f75b0e` and cur;
the like-for-like h1 control (h1m); the A236 handler-dispatch fix (h1 fast path 0 ->
379,674/377,451); the relay paced / drops / queue with delivered and accepted throughput,
drops, send errors, holds and drains, and peak memory. Optimized: **yes (checked, no further
pass; cost named)** — the h2 client DATA held-flag read 1.000, h1m 0.998, h3 0.997 (no
measurable data-path cost); the paced relay delivers every message at the sink's pace
(3,993/s) with 0 drops and 13.3 MiB peak, against drops (295,046 lost) and queue (140.5 MiB,
315,273 refused sends). The left note records the measured A/B, the two windows, base/feat/cur
and the not-measured list.

## Provenance and raw data

- Trees: base `8743e7e81` (`c32f75b0e~1`), feat `c32f75b0e` (A236), cur = the branch tree at
  `973583743` (window 1) / `eac595a93` (window 2); the crate code is identical in both.
- Harness: `crates/akio-h3/examples/wsq-bench.rs` (the branch's file, copied into base and
  feat), `tools/wsq-bench-onmsg.rs` (an `on_message`-only client handler, copied into all
  three as the `wsq-bench-onmsg` example), `crates/akio-http/examples/ws-relay-bench.rs`
  (cur only), `tools/run.sh`, `on-host-build.sh`, `on-host.sh`, `medians.py`.
- `raw/` (window 1): `ws.tsv`, `relay.tsv`, the per-run logs, `run.log` (per round the load,
  `fit-llm`/`qwen4` states, strata CPU percent, other-process ms/s, wall ms, CONTENDED
  marks), `before.txt` / `after.txt`, `env.txt`, `window.log`, `summary.md`; `raw-h1m/`
  (window 2): `ws.tsv` (proto h1m), `relay.tsv` (header only: no relay in this window), the
  per-run logs, `run.log`, `before.txt` / `after.txt`, `env.txt`, `window.log`, `summary.md`.
- One command per window: `bench/results/websocket-pacing-2026-12-16/tools/run.sh 7`, then
  `RAW=raw-h1m ONLY=h1m bench/results/websocket-pacing-2026-12-16/tools/run.sh 7`. The numbers
  are summarized in the "A WebSocket's reads held" section of [docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md).
