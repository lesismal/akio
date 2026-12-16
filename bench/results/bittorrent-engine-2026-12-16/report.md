# A BitTorrent client on the caller's engine (M15-T37)

2026-12-16, the benchmark host (`gpu51`, `192.168.1.3`, AMD Ryzen 7 7800X3D, 8 cores / 16 threads,
Linux 7.0.0-44-generic), akio `bb7eac2c2` (main, T36 merged) with this task's harness change, one
window under `/root/akio-bench/quiet.sh run` (`gnome-remote-desktop.service` and `fit-llm.service`
stopped, performance profile, all restored on exit), the benchmark process pinned with `taskset -c
2-9`. The row (ADR-196, akit A283) had no benchmark; its left said: "`bt-bench` on the caller's
engine against its own (uTP's first datagram to a peer goes through `UdpBinding::send_to`, the rest
through the peer's connection as before)."

**Answer. TCP: the caller's engine costs nothing measurable — the client on a caller's engine
2,488.5 MiB/s against 2,473.7 on its own, per-round ratio **1.014** (0.962–1.033); the pre-feature
tree against the branch's own engine: 2,489.2 against 2,473.7, **0.995** (0.993–1.056). uTP: both
paths are slow and so variable here (2.6–15.3 MiB/s over all three binaries' rounds) that the comparison is not
resolvable — own engine 7.8 MiB/s (2.6–15.3), caller's engine 5.2 (3.5–10.3), per-round ratio
**0.825** (0.340–3.0); the pre-feature 3.9 (2.9–10.4), 0.757 (0.190–2.42). The uTP rows did run
through the caller engine's bound socket (`engine=true`, data transferred, no failure). No
production change; the harness got one switch.**

## What is compared

- **The three binaries** in one window, 7 rounds, each run in a rotating order per round (so each
  combination is first, middle and last in turn), CPUs 2-9:
  - `base`: `bt-bench` of `55a687f10^`, the tree the feature commit `55a687f10` ("akio-bittorrent:
    the client on the caller's engine", ADR-196, akit A283) was written against — **not** main;
    `git diff 55a687f10^ 55a687f10 -- crates/akio-bittorrent/examples/bt-bench.rs` is empty, so
    the two trees carry the same harness. `base` has no caller's engine.
  - `own`: the branch's `bt-bench`, `BT_BENCH_ENGINE` unset: each client builds and starts its own
    engine (`Client::own_engine`: `Engine::builder().listen(tcp…threads(2))…listen(udp…threads(2))…client_threads(2)`).
  - `caller`: the branch's `bt-bench` with `BT_BENCH_ENGINE=1`: one started engine built by the
    harness — `Engine::builder().udp_client_threads(2).client_threads(2).build()` then
    `start()` — passed as `ClientConfig::engine` to the seeder and to every leecher (the round's
    client). `udp_client_threads` so the client's `Engine::bind_udp` works; `client_threads` for
    its dials — the same thread counts as a client's own engine. This is the branch's only change
    to `bt-bench.rs`: one env read (`BT_BENCH_ENGINE`), the engine built once, `c.engine =
    Some(engine)`; the default run's behaviour and numbers are unchanged (its printed switch line
    gains `engine=false`).
- **What the client does on the caller's engine** (`Client::join_engine`, in the code):
  `Engine::add_listener` (its TCP listener, 2 threads), `Engine::bind_udp` (its UDP socket on the
  same port number) and `UdpPort::attach_binding(engine, binding)`; its dials, tracker client and
  web-seed HTTP client run on that engine; `Client::close` removes the listener and closes the
  UDP socket and leaves the engine running.
- **The uTP path the left names**: a port on a bound socket (`attach_binding`) sends the first
  datagram to an address with no connection yet through `UdpBinding::send_to`; the answer opens
  the peer's connection on the binding, which uTP then uses as before. **Exercised**: the
  `caller-utp` rows ran with `engine=true` and transferred their 3 × 16 MiB (medians 3.5–10.3
  MiB/s, no failure), so the uTP traffic on the caller's engine went through the bound socket's
  binding; the first datagram per peer is by construction the `send_to` one (the caller path has
  no `dial_udp_from`). **No per-datagram count was collected**: the path is by code reading plus
  the uTP rows running, not an instrumented count.
- **Payloads**: TCP `bt-bench 256 5 tcp plain` (256 MiB in memory, 5 transfers per invocation); uTP
  `bt-bench 16 3 utp plain` (16 MiB, 3 transfers). uTP at 256 MiB ran at ~13 MiB/s (a first
  attempt, ~90 s per invocation, was stopped); the kept run uses the shorter uTP payload for all
  three binaries. Same torrent (`bench.bin`, 256 KiB pieces), same loopback swarm (one seeder, one
  leecher per transfer, in memory), TCP plain (no encryption).
- **The kept run**: `run-20261216-092548` (42 rows: 7 rounds × 3 variants × 2 transports). Other
  processes 3.4–20.2 ms/s, the qwen/strata engine 0.0–3.4 ms/s, **no row over the 50 ms/s
  threshold** (none marked contended); load average 0.10–0.96 across the rows (the benchmark's own
  threads plus the other processes reported).

## Results

### TCP (256 MiB, 5 transfers per invocation) — `raw/rows.tsv`

| binary | median MiB/s (range) | per-round ratio, median (range) |
|---|---:|---:|
| `base` (`55a687f10^`, its own engine) | 2,489.2 (2,431.0–2,535.7) | vs `own`: **0.995** (0.993–1.056) |
| `own` (the client's own engine) | 2,473.7 (2,385.2–2,534.6) | – |
| `caller` (`BT_BENCH_ENGINE=1`) | 2,488.5 (2,407.8–2,530.6) | vs `own`: **1.014** (0.962–1.033) |

### uTP (16 MiB, 3 transfers per invocation) — `raw/rows.tsv`

| binary | median MiB/s (range) | per-round ratio, median (range) |
|---|---:|---:|
| `base` (its own engine) | 3.9 (2.9–10.4) | vs `own`: 0.757 (0.190–2.42) |
| `own` (the client's own engine) | 7.8 (2.6–15.3) | – |
| `caller` (`BT_BENCH_ENGINE=1`) | 5.2 (3.5–10.3) | vs `own`: 0.825 (0.340–3.0) |

## Reading

- **TCP: no measurable cost of the caller's engine.** 1.014 (0.962–1.033) caller against own, the
  same payload and rounds; the per-round spread (±3%) is the run's own noise. `base` against `own`
  at 0.995 (0.993–1.056) says the default path did not move from the pre-feature tree either.
  The client's TCP listener on the caller's engine (`add_listener`) and its dials on the engine's
  client threads cost what a client's own engine costs.
- **uTP: not resolvable here.** uTP transfers at 2.6–15.3 MiB/s on this host whatever the engine
  (16 MiB in 1–6 s per round), and the per-round caller/own ratio swings 0.34–3.0; the medians
  (5.2 against 7.8) and base's 3.9 are within that spread. The rows show the caller engine's uTP
  path works (data moved, no failure) and put no number on a difference; a uTP cost or gain of the
  caller's engine is **not** established either way by this run.
- **The uTP path**: `join_engine` binds the UDP socket on the caller's engine and attaches the
  binding; the first datagram to a peer goes through `UdpBinding::send_to`, the rest through the
  peer's connection as before; `client-utp` rows exercised it (by code reading plus the rows
  running; no per-datagram count).
- **No production change** and no optimisation: there is no measured win to chase and no measured
  TCP cost.

## Not measured

- **Other engine configurations**: thread counts other than 2 (`udp_client_threads`,
  `client_threads`, `threads`), an engine with a UDP listener instead of `udp_client_threads`, an
  engine with its own TCP/UDP listeners and other traffic (the engine here only hosts the
  benchmark's clients), other backends/schedulers (epoll default; io_uring, kqueue, UDP
  batching), an engine shared by many clients beyond bt-bench's seeder and leecher (3 in
  `tests/engine.rs`).
- **uTP at a readable size and its variability**: uTP was slow here (2.6–15.3 MiB/s at 16 MiB;
  ~13 MiB/s at 256 MiB) and the cause (window/pacing, timers, the payload size) was not
  investigated; the caller/own difference is unresolved.
- **Other swarms and payloads**: one seeder and one leecher, in memory, loopback; other piece
  sizes, RC4, DHT, trackers, web seeds on the caller's engine (only TCP/uTP peer traffic ran),
  multiple clients on one engine under load, a real network, timing/limits.
- **The client's lifecycle on a caller's engine**: `Client::close` leaving the engine running,
  many clients closing and joining (tests/engine.rs covers the behaviour; not timed here).

## Reproducing

`bench/results/bittorrent-engine-2026-12-16/tools/run.sh` runs the 7 rounds under `quiet.sh`
(`ROUNDS=7`, the script's defaults TCP `256 5` and uTP `16 3`, the three binaries `$W/tb`, `$W/t`; `BT_BENCH_ENGINE=1` for
`caller`). The raw rows ([raw/rows.tsv](raw/rows.tsv): round, load average, variant, transport,
median MiB/s, other ms/s, engine ms/s, contended), the environment
([raw/env.txt](raw/env.txt): host, kernel, CPUs, load, df, commit, the two binaries' hashes), the
bench output per row ([raw/bench-output.log](raw/bench-output.log)) and the window's `quiet.sh`
log ([raw/quiet.log](raw/quiet.log)) are next to this file. The two trees were `git archive`d from
`55a687f10^` and the branch and built in release. The debug-build smoke numbers used to check the
harness are not results and are not kept. The host's `/root/m15t37` (two trees, two targets,
binaries, the stopped 256 MiB uTP attempt's run dir and the kept one) was removed at close; no
system package was installed.
