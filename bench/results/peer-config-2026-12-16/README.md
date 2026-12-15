# A peer's own configuration on an RtcServer (M15-T28)

**Status: measured 2026-12-16 on the benchmark host in two quiet windows; the numbers, the
window hygiene and the decision are in [report.md](report.md).** This file is the method and
the reproduction.

## What is compared

The DEV-PLAN row (section 4): a peer's own configuration on an `RtcServer` (ADR-187, akit
A259). `RtcServer::accept_offer_with(config, offer, handler)` and
`create_offer_with(config, handler, f)` (and the same on `Endpoint`) build the peer from
`config` instead of the server's configuration closure (`RtcServer::config`); the ICE mode,
candidates, peer limit and connect timeout stay the server's. The alternative path is the
server's closure.

`crates/akio-webrtc/examples/peer-config-bench.rs` runs one round per process. The server's
closure and the argument are the same configuration (`rtc_config().clear_codecs()
.enable_opus(true).enable_vp8(true)`), answering the same full SDP offer (audio and video,
every codec), from a client `Endpoint`:

- **accept** (`closure` vs `with`): `PEERS` offers accepted and each peer closed, timed
  around the accept and the close, in microseconds per peer. This is the path the feature
  changes: `accept_offer` locks the server's configuration closure, clones the `Arc` and
  calls it per peer; `accept_offer_with` takes the configuration argument. Both pay what a
  peer costs otherwise (a fresh DTLS identity, ICE agent, SDP answer).
- **setup** (`closure` vs `with`): server answer to both sides' `on_connected`, in
  milliseconds, on one media call per path.
- **media** (MB/s) and **srv-cpu** (µs per MB of the server's I/O thread, from
  `/proc/thread-self` and `/proc/self/task/<tid>/schedstat`, 0 off Linux): one 8 kB VP8 stream over
  `SECS` seconds after 1 s of warm-up on that call (the frame loop is `webrtc-bench`'s
  `media`), media bytes the server peer received.
- One untimed call runs before the media part: the first call of a fresh process takes
  about twice as long to connect as the second, and that would fall on whichever path runs
  first in the round. The paths alternate order with the round number (odd rounds closure
  first).

## Reproduce

One command, from the working machine to the benchmark host (192.168.1.3, `root`, key
`~/.ssh/id_ed25519_llm51`; `DIR=/root/t28`), in one `quiet.sh run` window:

```sh
bench/results/peer-config-2026-12-16/tools/run.sh 7
bench/results/peer-config-2026-12-16/tools/run.sh clean   # frees /root/t28
```

It syncs the worktree, builds the example, runs `ROUNDS` (7) rounds of one process each
(`PEERS=2000`, `SECS=2`) pinned to CPUs 2-9 with `fit-llm` stopped for the window, fetches
`raw/runs.tsv`, `raw/round-*.log`, `raw/run.log`, `raw/before.txt` / `raw/after.txt` (df and
load), and writes the medians table (`tools/medians.py`) to `raw/summary.md`.

`quiet.sh` stops `fit-llm.service` and `gnome-remote-desktop` only: `qwen4.service` and its
`strata*` processes (the external LLM campaign) are not stopped. `on-host.sh` records per
round the load, the `fit-llm` and `qwen4` states, and the strata processes' CPU ticks over the
round (`strata-cpu-pct`); a round is marked `CONTENDED` when `fit-llm` is active or `qwen4`
is active and the strata processes used more than 2% of a core.

Numbers go into docs/BENCHMARKS.md and the DEV-PLAN row only from that host under `quiet.sh`
(docs/rules.md rule 17), never from a macOS or loaded host.

## What the row needs

The row said **benchmarked: no**, **optimized: no**, with "None needed: a call that builds a
peer's configuration from the argument instead of the server's closure." This run benchmarks
the two configuration paths: `accept_offer_with` against the server's closure, same
configuration and same offer, both make the same peer — accept 55.60 against 55.50 µs/peer,
setup 0.86 against 0.87 ms, media 154.4 against 154.2 MB/s, server I/O thread 3,631.3 against
3,630.1 µs/MB (medians of 7 rounds; no measurable difference), so "none needed" stands and the
row is now yes/yes. The left note keeps that sentence and adds what stays unmeasured. The
report says why the setup of a first window (no warm-up) split by order.
