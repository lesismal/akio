# M15-T27: hooks for a server embedding akio-turn — the server threads' CPU per relayed datagram

**Run 2026-12-16 on the benchmark host (`gpu51`, `192.168.1.3`) under `quiet.sh`; results in
[report.md](report.md).** The DEV-PLAN row said the relay benchmark could not resolve a few percent
of per-datagram work; this directory holds the CPU-per-datagram measurement for the ADR-186 hooks
(`on_relay`, `on_event`) and for the trial that removes the second allocation lookup per datagram.

## What was measured

- Harness: `crates/akio-turn/examples/turn-relay-bench.rs` (unchanged flags `[PAIRS] [SECS]
  [THREADS]`), extended with the server threads' CPU per relayed datagram (sum of
  `/proc/self/task/<tid>/schedstat` run time over the server's threads: the threads taken right
  after `engine.start()`, before the benchmark spawns its own senders/receivers, i.e. the I/O
  thread(s) and the sweep; the TURN timer thread is not in the set — this benchmark's raw
  `Client` uses the sweep thread) and `TURN_BENCH_HOOK=none|relay|event|both` (an
  `on_relay` hook counting payload bytes, an `on_event` hook counting events, both, or none).
- Load: 8 pairs, 100-byte datagrams blasted both ways, one I/O thread, 4 s after 1 s warm-up,
  7 rounds with the variants rotating order. The benchmark's own 32 sender/receiver threads are
  the machine load, so a row records the CPU of every *other* process over the run (12–36 ms/s;
  the strata engine idle up to 2 ms/s) and is marked contended over 50 ms/s — none was.
- A/B: base against a trial binary built from the same tree with
  [tools/second-lookup-trial.patch](tools/second-lookup-trial.patch) (`pass` takes the allocation
  the caller already holds), 7 rounds alternating base/trial, hooks none and both.

## Result

The server threads' CPU per relayed datagram is **9.01 µs** (8 pairs, 1 I/O thread, 87k
datagrams/s; the server threads, I/O + sweep, at ~785 ms/s). The hooks cost nothing measurable: `on_relay`
1.0014, `on_event` 0.9986, both 1.0026 of no hook (per-round medians; rounds 2–7: 0.9998 / 0.9985
/ 1.0018), with the steady-state spread ±0.5%. The second allocation lookup costs **0.5–0.7%** of
the server threads' CPU per datagram (trial/base 0.9947 none, 0.9933 both; rounds 2–7 0.9946 /
0.9936) — below the +3% bar, so the trial was **not kept** and the branch has no akio-turn library
change. The full table, ranges and the clock-ramp note are in [report.md](report.md).

## Files

- `tools/`: `run.sh` (hook matrix), `ab.sh` (base vs trial), `second-lookup-trial.patch` (the trial,
  not applied).
- `raw/rows-hooks.tsv`, `raw/rows-ab.tsv`: round, load average, variant/binary, pairs, threads,
  datagrams/s, µs per datagram, hook bytes, hook events, server ms/s, other processes' ms/s,
  engine ms/s, contended (the A/B has no engine column); `raw/env-hooks.txt`, `raw/env-ab.txt`:
  host, kernel, CPUs, df, commit, gate info, binary hashes; `raw/bench-output-hooks.log`,
  `raw/bench-output-ab.log`: each run's bench line; `raw/quiet-ab.log`: the A/B's `quiet.sh` log
  (the hook matrix ran with the driver's xtrace on for a diagnosis, that log is not included).

## Reproducing

```sh
# on the host: tree at $W/src, release example built into $W/t, quiet.sh at /root/akio-bench
W=/root/m15t27 /root/akio-bench/quiet.sh run bash -c \
    'cd /root/m15t27 && ROUNDS=7 ARGS="8 4 1" bash tools/run.sh'
# the A/B needs the trial binary built from the patched tree at $W/bin/trial and the base at $W/bin/base
W=/root/m15t27 /root/akio-bench/quiet.sh run bash -c \
    'cd /root/m15t27 && ROUNDS=7 ARGS="8 4 1" bash tools/ab.sh'
```

## Not measured

Other pairs/thread counts and datagram sizes; a fixed datagram rate; the per-direction CPU split;
`on_relay` refusing datagrams, the peer filter, TURN-over-TCP allocations (unseen by `on_relay`)
and the `stats()` call; a `TurnCore` driven without akio's engine. The host's `/root/m15t27` was
removed at close; no system package was installed.
