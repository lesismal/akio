# Hooks for a server embedding akio-turn: the server threads' CPU per relayed datagram (M15-T27)

2026-12-16, the benchmark host (`gpu51`, `192.168.1.3`, AMD Ryzen 7 7800X3D, 8 cores / 16 threads,
Linux 7.0.0-44-generic), akio `35ec158d`, one window under `/root/akio-bench/quiet.sh run`
(`gnome-remote-desktop.service` and `fit-llm.service` stopped, performance profile, all restored on
exit). The row said the relay benchmark could not resolve a few percent of per-datagram work; the
hook cost of ADR-186 (`on_relay`, `on_event`) and the second allocation lookup per datagram that
ADR-186 added to count bytes were both measured by throughput, whose spread is ±15%.

**Answer: the server threads' CPU per relayed datagram is 9.01 µs at 8 pairs × 100-byte datagrams
with one I/O thread (87k datagrams/s, the server threads at ~785 ms per second, 78% of a core), and
it resolves the hooks to within ±0.5%: `on_relay` 1.0014, `on_event` 0.9986, both 1.0026 of no hook
(per-round medians over 7 rounds; rounds 2–7: 0.9998 / 0.9985 / 1.0018). A trial that removed the
second allocation lookup per datagram (`pass` looking the client's allocation up again) measured
0.9947 (no hook) and 0.9933 (both hooks) of the base — 0.5–0.7% fewer µs per datagram, below the
+3% bar, so **it was not kept**. The hooks are at parity; there is no cheap win to take.**

## What is measured

- **Harness.** `crates/akio-turn/examples/turn-relay-bench.rs` (same file, same flags: `[PAIRS]
  [SECS] [THREADS]`), extended with:
  - the server threads' CPU per relayed datagram: the server's threads are **every thread of the
    process but the benchmark's own**, taken right after `engine.start()` and before the
    benchmark's sender and receiver threads are spawned — that is the one I/O thread (with
    `THREADS=1`) and the sweep thread; their `/proc/self/task/<tid>/schedstat`
    run-time nanoseconds are summed over the measured window and divided by the datagrams relayed
    (both directions). The TURN timer thread (`akio-turn-timer`) is not in the set: this
    benchmark's raw `Client` uses the sweep thread, and the timer thread is only created by the
    engine-driven TURN client (`crates/akio-turn/src/client/engine.rs`). The datagrams relayed
    are counted by the benchmark's receivers (one per received datagram, both directions), not by
    the server's statistics; the `hook-bytes` field is the payload bytes the `on_relay` hook saw.
    A bench thread's CPU is never in the number (it is not in the tid set).
  - `TURN_BENCH_HOOK=none|relay|event|both`: an `on_relay` hook that counts the payload bytes (what
    an embedding server does), an `on_event` hook that counts the events, both, or neither.
- **Load.** 8 pairs (each a client UDP socket, a peer UDP socket and an allocation with a channel),
  100-byte datagrams blasted both ways (client → ChannelData → peer, peer → relay → ChannelData →
  client), one I/O thread, 4 s measured after 1 s of warm-up. Both directions keep their senders
  full (as `turn-relay-bench` always did), so the benchmark's own 32 sender/receiver threads are
  the load of the machine: the load average is not a contention signal here. Each row records the
  CPU of every *other* process on the host over the run (`/proc/<pid>/stat`, the benchmark's own
  pid excluded): 12–36 ms per second in the hook matrix, 2–14 ms in the A/B, the strata engine
  idle up to 2 ms/s (0.0–2.0 in the hook matrix); no row reached the 50 ms a second that marks it
  contended. `quiet.sh` stops `fit-llm`; the qwen4/strata service stayed idle and is counted in
  "other".
- **Rounds.** 7 rounds; the hook variants rotate their order every round (none, relay, event, both
  / relay, event, both, none / …); the A/B alternates base and trial order per round and runs both
  hooks (`none` and `both`). Medians per variant, and `variant/none` (or `trial/base`) as the
  median of the per-round ratios with its range.
- **Host state.** The first round runs while the CPU is still at its boost clock (107k datagrams/s,
  8.07 µs per datagram on no hook) against the steady 87k/s and 9.01 µs; the rotation spaces that
  over the variants, the medians are unchanged by it, and the ranges show it. No other work ran on
  the host (the other-process CPU above; `quiet.sh` restored afterward).

## Results

Hook matrix (the server threads' CPU per relayed datagram, 8 pairs, 1 I/O thread):

| hook | µs per datagram, median (range) | datagrams/s, median | per-round ratio vs none, median (range) |
|---|---:|---:|---:|
| none | 9.010 (8.074–9.039) | 87,170 | – |
| `on_relay` (counts payload bytes) | 9.019 (8.772–9.036) | 87,105 | **1.0014** (0.9938–1.0865) |
| `on_event` (counts events) | 9.016 (8.997–9.059) | 87,174 | **0.9986** (0.9965–1.1167) |
| both | 9.021 (8.690–9.043) | 87,112 | **1.0026** (0.9617–1.1075) |

Rounds 2–7 alone (steady clock; none 9.011 µs/dgram): `on_relay` 0.9998, `on_event` 0.9985, both
1.0018 — **the hooks are within about ±0.2% of the per-datagram CPU**, and no variant's median
moves past the 0.5% the measurement resolves.

The second-lookup trial (both binaries the same tree, one with `pass` taking the allocation the
caller already holds instead of looking it up a second time; no API change):

| hooks | base µs/dgram | trial µs/dgram | per-round trial/base, median (range) |
|---|---:|---:|---:|
| none | 9.057 | 9.003 | **0.9947** (0.9890–1.0408) |
| both | 9.069 | 9.009 | **0.9933** (0.9885–0.9990) |

Rounds 2–7: none 0.9946 (0.9890–1.0067), both 0.9936 (0.9885–0.9990). The second lookup costs
0.5–0.7% of the server threads' CPU per datagram — real but below the +3% bar, so the trial was
**not kept** (the patch is in [tools/second-lookup-trial.patch](tools/second-lookup-trial.patch) for
the record; the branch has no akio-turn library change).

## Reading

- **The previous run's "a few percent" is now resolved.** The relay throughput benchmark (both
  directions blasted, drops included) has a ±15% spread; the server threads' CPU per datagram has
  a ±0.5% steady-state spread (9.00–9.04 µs, rounds 2–7), and it is the statistic that decides
  per-datagram work.
- **The ADR-186 hooks cost nothing measurable**: `on_relay` (a boxed closure per datagram that
  counts bytes), `on_event` (events only), or both land within ±0.2% of no hook per datagram —
  they are a prediction and some arithmetic next to the packet copy, not a second copy.
- **The second allocation lookup was the candidate and it is 0.5–0.7%**: removing it is real
  (below the bar) and consistent across rounds; the trial was not kept and no public API changed
  (the previously tried removal showed "no difference" only because the throughput metric could
  not see 0.6%).
- **`stats()`** (140 µs over 100k allocations, ADR-186) is not called per datagram and was not
  measured here again.

## Not measured

- Other pairs or I/O-thread counts, a fixed (paced) datagram rate instead of blasting, and other
  datagram sizes; the per-direction split of the CPU (client → peer against peer → client).
- `on_relay` refusing a datagram (the drop path), the peer filter (`peer_allowed`), TURN-over-TCP
  allocations (their bytes are unseen by `on_relay`, RFC 6062), and the `stats()` call itself.
- A `TurnCore` driven directly (the protocol side without akio's engine): the CPU measured is the
  server's threads in `turn-relay-bench`.

## Reproducing

`bench/results/turn-hooks-2026-12-16/tools/run.sh` (the hook matrix) and `tools/ab.sh` (base
against the trial binary) run under `quiet.sh` with `ROUNDS=7 ARGS="8 4 1"`; the raw rows
([raw/rows-hooks.tsv](raw/rows-hooks.tsv): round, load average, variant, pairs, threads,
datagrams/s, µs per datagram, hook bytes, hook events, server ms/s, other processes' ms/s, engine
ms/s, contended; [raw/rows-ab.tsv](raw/rows-ab.tsv): the same for base/trial), the environment
([raw/env-hooks.txt](raw/env-hooks.txt), [raw/env-ab.txt](raw/env-ab.txt): host, kernel, CPUs, df,
commit, binary hashes), the per-run bench output ([raw/bench-output-hooks.log](raw/bench-output-hooks.log),
[raw/bench-output-ab.log](raw/bench-output-ab.log)) and the A/B's `quiet.sh` log
([raw/quiet-ab.log](raw/quiet-ab.log)) are next to this file. The hook matrix's window ran with the
driver's xtrace on (for a diagnosis) and that 1.2 MB log is not included; the two binaries were
built from the same tree (`sha256sum` in `env-ab.txt`), the trial one with
[tools/second-lookup-trial.patch](tools/second-lookup-trial.patch). The host's `/root/m15t27`
(Rust target, binaries, run directories) was removed at close.
