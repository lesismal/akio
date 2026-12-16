# Tracker store: a bound of all peers, settings in place, hooks, fib's answers (M15-T36)

**Status: measured 2026-12-16 on the benchmark host in one quiet window; the numbers, the
window hygiene and the decision are in [report.md](report.md).** This file is the method and
the reproduction.

## What is compared

The DEV-PLAN row (section 4): **tracker store: a bound of all peers, settings in place,
hooks, fib's answers** (ADR-196, akit A285). Its left note: "Same-run A/B against main of
announces per second through `handle_udp` and `handle_http` (one `RwLock` read and `Arc` clone
per request, one atomic per new or leaving peer, no hooks set)."

The code is already on main (A285, commit `d6240cd62`, 2026-11-29), like T33's reader feature;
"against main" here is the tree **before** the change against the tree **with** it, and
neither side is called main:

- **base**: `d6240cd62~1` (= `8f165a95`, the A288 commit), extracted from git by `tools/run.sh`.
- **new**: the branch, which is the tree with A285 (the tracker code has not changed since
  `d6240cd62`; `git log d6240cd62..main -- crates/akio-bittorrent/src/tracker.rs` is empty).
- **The harness**: `crates/akio-bittorrent/examples/tracker-bench.rs`, the **same source**
  compiled into both trees, using only the API both have (`TrackerServer::new(
  TrackerConfig::default())`, `handle_udp`, `handle_http`); one fresh server per run, the
  default configuration, **no hooks set**. The base tree gets the file copied in by
  `tools/on-host-build.sh`.
- **Modes** (one process per mode and tree per round, `ANNOUNCES=200000`, `PEERS=200`, CPUs
  2-9, the tree order alternating by round, 7 rounds, one `quiet.sh` window):
  - `udp`: 200 leecher peers re-announcing over UDP (`num_want` 50, no event);
  - `udp-churn`: each announce a new peer, the next a `stopped` for it — one new and one
    leaving peer alternate (the atomics of the bound);
  - `http-compact`: `compact=1`, `numwant=50`, `left=1`;
  - `http-noncompact`: `compact=0`, `numwant=50`, `left=1` (the non-compact answer the old
    tree gave by default);
  - `http-default`: the bare announce (no `compact`, `numwant`, `left`) — the **fib's
    answers** of A285 (compact by default, a missing `left` a leecher);
  - `http-churn`: the compact announce with new and `stopped` peers alternating.
  Each prints announces/s and the answer bytes per announce.
- **What the new per-request work is** (the row's left): the settings sit behind
  `RwLock<Arc<TrackerConfig>>`, read once per request (one `RwLock` read and an `Arc` clone),
  and `max_total_peers` is an atomic moved per new or leaving peer. The default-config A/B is
  where that is measured; no hooks are set on either side.
- **Variants on the new tree only** (the old tree has none of them),
  `crates/akio-bittorrent/examples/tracker-store-bench.rs`, baseline against the variant in
  one process, same requests:
  - `hooks`: `allow_fn` and `authorize` set (trivial counting closures) against none;
  - `bound`: `max_peers_per_swarm` 100000 on both, `max_total_peers` 100 against the default
    500000 — after 100 peers new ones still get peers but are not recorded;
  - `settings`: another thread calls `set_config` swapping two configurations every ~200 µs
    while the announces run, against no swaps (`peers()` before and after show the swarms
    are kept).

## Reproduce

One command, from the working machine to the benchmark host (192.168.1.3, `root`, key
`~/.ssh/id_ed25519_llm51`; `DIR=/root/t36`), in one `quiet.sh run` window:

```sh
bench/results/tracker-store-2026-12-16/tools/run.sh 7
bench/results/tracker-store-2026-12-16/tools/run.sh clean   # frees /root/t36
```

It extracts the base tree from git (`git archive d6240cd62~1`), syncs it and the worktree,
builds `tracker-bench` for both and `tracker-store-bench` for the new tree, runs `ROUNDS` (7)
rounds of the modes and variants pinned to CPUs 2-9 with `fit-llm` stopped for the window,
fetches `raw/bench.tsv`, `raw/variants.tsv`, the run logs and `raw/run.log`, `raw/before.txt`
/ `after.txt`, and writes the medians tables (`tools/medians.py`) to `raw/summary.md`.
Locally (akio only): `cargo run --release -p akio-bittorrent --example tracker-bench --
1 udp` and `cargo run --release -p akio-bittorrent --example tracker-store-bench -- 1 hooks`.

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

The row said **benchmarked: no**, **optimized: no**, with the same-run A/B named in its left.
This run measured announces/s through `handle_udp` and `handle_http` (base `8f165a95`, the
tree before A285, against the branch tree with it, no hooks set): udp 0.969, udp-churn 0.946,
http-compact 0.917, http-noncompact 1.008, http-default 0.644 (fib's answers: the old answer
had no peers, the new 50), http-churn 0.836; the new-tree variants: hooks 0.929 (400,400
calls), bound 0.992 (peers() 100,000 vs 100), settings 1.000 (peers() 200/200). The row is
yes/yes: benchmarked from this run, optimized "no further pass" — the A285 per-request work
costs 3-8% of announces/s and no measured win shows for a further change; the not-measured
list is in the left.
