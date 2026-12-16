# A WebSocket's reads held, its drain heard, its peer's address (M15-T38)

**Status: method and harness — the timed window runs after impl-a's T37 window; the numbers
are in [report.md](report.md) once it exists.**

## What is compared

The DEV-PLAN row (section 4): **a WebSocket's reads held, its drain heard, its peer's address**
(akio-ws, akio-http, akio-h3, ADR-183, akit A236). Its left note: "Same-run A/B against main,
alternating rounds: HTTP/2 client WebSocket echo throughput (each DATA reads the link's held
flag) and HTTP/1.1 and HTTP/3 WebSocket echo (no change expected: nothing else on a data path
changed); a relay of one WebSocket into another paced by `hold_reads` / `on_drain` against the
same relay with drops, for throughput and peak memory."

The feature is on main: A236 is commit `c32f75b0e` (2026-11-27), its parent `8743e7e81`. The
`akio-ws`/`akio-http`/`akio-h3` code has later changes (A238 and others), so "against main"
here is the tree **before** A236 against the A236 commit, with the current tree measured too:

- **base**: `c32f75b0e~1` (= `8743e7e81`), extracted from git by `tools/run.sh`.
- **feat**: `c32f75b0e`, the A236 commit (the change: the HTTP/2 client WebSocket's link keeps a
  held flag and its DATA path reads it; the HTTP/3 link holds an `Arc` of the connection's drain
  map; over TCP/TLS the connection's own `hold_reads`/`on_drain` are used).
- **cur**: the branch tree (main + this harness), to see whether later changes moved the same
  paths. None of the three is called main.
- **The echo A/B**: `crates/akio-h3/examples/wsq-bench.rs` (the branch's file, copied into base
  and feat by `tools/on-host-build.sh`; it uses only API that exists on all three trees):
  `wsq-bench ws <h1|h2|h3> <secs> <conns> <size> <backend> <threads>` with 2 s, 32
  connections, 64-byte messages, one in flight, `epoll`, 2 I/O threads; server and clients in
  one process over loopback, every message echoed. Prints msgs/s, CPU per message (the whole
  machine's busy time from `/proc/stat`), stalled connections and send errors; 500 ms warm-up
  then the window. One process per (proto, tree) per round, the tree order rotating by round,
  CPUs 2-9, 7 rounds, one quiet window.
- **The relay**: `crates/akio-http/examples/ws-relay-bench.rs` (new, built for cur only: it
  needs the A236 API). One process: a source WebSocket client sending as fast as its link
  takes, the relay server forwarding each message into a destination WebSocket (the process's
  own client to the sink server), the sink taking 200 µs per 16 KiB message (the
  backpressure). Modes: `paced` — when the destination's queue is over 128 KiB, hold the
  source's reads (`hold_reads(true)`) and set a drain waiter on the destination that resumes
  them (`hold_reads(false)`); nothing is dropped. `drops` — the same relay dropping each
  message when the destination's queue is over the watermark. `queue` — always queue (sends
  are refused at the engine's 256 KiB watermark). 500 ms warm-up then 2 s; prints delivered
  and accepted msgs/s, explicit drops, send errors, the paced mode's holds (`hold_reads(true)`
  calls) and drains (the waiters that resumed the reads), peak VmRSS in the window and VmRSS
  before it. One process per (mode, round), 7 rounds, the mode order rotating.
- **Metric**: medians and min-max of the 7 rounds, the ratio of the medians and the median
  (min-max) of the 7 same-round ratios; for the relay the medians of the delivered and
  accepted rates, drops, errors and peak memory.

## Reproduce

One command, from the working machine to the benchmark host (192.168.1.3, `root`, key
`~/.ssh/id_ed25519_llm51`; `DIR=/root/t38`), in one `quiet.sh run` window:

```sh
bench/results/websocket-pacing-2026-12-16/tools/run.sh 7
bench/results/websocket-pacing-2026-12-16/tools/run.sh clean   # frees /root/t38
```

It extracts base and feat from git (`git archive`), syncs both and the worktree, builds
`wsq-bench` for all three trees and `ws-relay-bench` for cur, runs `ROUNDS` (7) rounds pinned
to CPUs 2-9 with `fit-llm` stopped for the window, fetches `raw/ws.tsv`, `raw/relay.tsv`, the
logs and `raw/run.log`, `raw/before.txt` / `after.txt`, and writes the medians tables
(`tools/medians.py`) to `raw/summary.md`. Locally (akio only):
`cargo run --release -p akio-h3 --example wsq-bench -- ws h2 2 32 64 epoll 2` and
`cargo run --release -p akio-http --example ws-relay-bench -- paced 1 2 16384 200`.

`quiet.sh` stops `fit-llm.service` and `gnome-remote-desktop` only: `qwen4.service` and its
`strata*` processes (the external LLM campaign) are not stopped. `on-host.sh` records per
round the load, the `fit-llm` and `qwen4` states, the strata processes' CPU ticks over the
round (`strata-cpu-pct`) and every other process's CPU over the round (`other-ms/s`, the
harness shell aside); a round is marked `CONTENDED` when `fit-llm` is active, or `qwen4` is
active and the strata processes used more than 2% of a core, or another process used more
than 50 ms a second.

Numbers go into docs/BENCHMARKS.md and the DEV-PLAN row only from that host under `quiet.sh`
(docs/rules.md rule 17), never from a macOS or loaded host.

## What the row needs

The row says **benchmarked: no**, **optimized: no**, with the same-run A/B and the relay named
in its left. This run measures the echo throughput on the three trees (the H2 client DATA flag
path, H1 and H3 as the unchanged controls) and the paced / drops / queue relay (throughput and
peak memory); what the cells become is decided by the numbers and stated in the report.
