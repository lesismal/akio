# A connection's own send-queue bound (M15-T39)

2026-12-16, the benchmark host (`gpu51`, `192.168.1.3`, AMD Ryzen 7 7800X3D, 8 cores / 16 threads,
Linux 7.0.0-44-generic), akio `3f04a5360` (main, T38 merged) with this task's harness scripts, one
window under `/root/akio-bench/quiet.sh run` (`gnome-remote-desktop.service` and `fit-llm.service`
stopped, performance profile, all restored on exit). The row (ADR-181, akit A234) had no benchmark;
its left said: "Same-run A/B against main, alternating rounds: TCP echo and HTTP/1.1 pipelined and
keep-alive plaintext (epoll, io_uring, work stealing): every send reads the connection's bound (an
`Option` under the write lock it already holds) before the engine's live value, and `WriteState` is
16 bytes larger (memory per connection at 100k idle connections). No change expected."

**Answer. No cost measurable: 8 of the 9 combinations sit within ±1% of the pre-change tree
(per-round ratios 0.990–1.004); the ninth, HTTP/1.1 pipelined on io_uring, is 1.027 (1.026–1.043,
feat faster) — noted, not an optimisation, and not seen on the other pipelined or io_uring
combinations.** Same-run A/B, alternating rounds: **base** = `d9434ee3e^` (the tree the feature
commit `d9434ee3e` was written against; **not** main), **feat** = `d9434ee3e` ("akio-core, akio: a
connection's own bound of its send queue", A234; already on main), the same harness sources built
in both (`git diff d9434ee3e^ d9434ee3e -- crates/akio/examples/bench-server.rs
crates/akio-http/examples/http-bench.rs tools/echo-bench` is empty). No production change.

## What is compared

- **The two trees**: base `d9434ee3e^` and feat `d9434ee3e`, release builds of `bench-server`
  (akio), `http-bench` (akio-http) and `echo-bench` (tools/echo-bench) from each. The branch tree
  (main + these scripts) is feat plus later main commits; it is not the A/B comparator.
- **The change under test**: `Conn::set_max_queued_bytes(Option<usize>)` stores the connection's
  own bound in `WriteState` (+16 bytes) under the write lock a send already takes; every check of
  the bound (send and its variants, `send_room`, HTTP/1.1's held-back ordered responses, files
  through a transport) reads that `Option` before the engine's live
  `Config::max_queued_bytes`. Neither tree sets a per-connection bound in these runs: the read is
  the `None` branch the feature adds to every send.
- **9 combinations, both binaries, every round; the order of the two trees alternates per round**
  (base first in odd rounds, feat first in even ones), server pinned to CPUs 0-3 and the load to
  CPUs 4-11 (as M15-T01 did), a fresh server and port per run, 0.7 s for the server to come up, an
  unmeasured warm-up, a 2 s measured load:
  - **TCP echo** (64 B, 256 connections): `bench-server tcp 127.0.0.1:$PORT 4 <epoll|uring> echo`
    with `echo-bench 127.0.0.1:$PORT 256 64 2 8 tcp`; warm-up `echo-bench … 16 64 1 4 tcp`.
    **epoll event loops**: `bench-server … 4 epoll echo` with `AKIO_DEFAULT_SCHEDULING=event-loops`;
    **io_uring**: `bench-server … 4 uring echo`; **work stealing**: `bench-server … 4 epoll echo`
    with the default scheduling (epoll TCP listeners default to `Scheduling::WorkStealing`).
  - **HTTP/1.1 plaintext keep-alive** (256 connections): `http-bench 127.0.0.1:$PORT 4
    <epoll|uring|work-stealing>` with `h2load -D 2 -t 8 --h1 -c 256
    http://127.0.0.1:$PORT/plaintext`; warm-up `h2load -D 1 -t 2 -c 16 --h1 …`.
  - **HTTP/1.1 pipelined** (256 connections, 16 in flight): the same server and load with
    `-m 16`.
  - What the ratio covers: req/s (echo replies or HTTP responses) of feat over base in the same
    round, same combination, same CPUs, the server and the load both inside the time; the ratio's
    per-round median and range over the valid rounds.
- **Rounds**: 5 planned; **the run stopped during round 5** (80 of 90 rows: 4 complete rounds, both
  trees on all 9 combinations, plus 8 base-only rows of round 5). The paired numbers below use the
  4 complete rounds (72 rows; `raw/rows.tsv` has the 5th); quiet.sh restored the host correctly;
  the cause of the driver's early stop was not found on the host. Reported, not hidden.
- **Failed runs**: 5 of the 72 rows came back **0 req/s** (the load produced no request: round 1
  base pipe/ws, round 1 feat plain/uring, round 2 feat echo/epoll, round 2 base plain/ws, round 3
  base echo/ws); round 5's base plain/epoll run produced no parseable rate (it is the one missing
  row, and its server was left running). They are reported here, excluded from the medians and
  from the ratios (the ratio's n is given per row).
- **Contention**: other processes 0.0–44.2 ms/s, the qwen/strata engine 0.0–5.0 ms/s, **no row over
  the 50 ms/s threshold** (none marked contended); load average 0.18–4.56 (the benchmark's own
  servers and load tools plus other processes). The ssh link to the host was intermittently
  refusing connections ("Can't assign requested address") outside the window; the run itself was
  unaffected.

## Results (medians of the valid runs, 4 paired rounds; per-round ratio feat / base)

| scenario | backend | base req/s | feat req/s | feat / base, median (range), n |
|---|---|---:|---:|---:|
| TCP echo 64 B × 256 | epoll (event loops) | 630,140 | 633,259 | **1.0019** (0.9670–1.0213), 3 |
| TCP echo 64 B × 256 | io_uring | 710,873 | 716,362 | **1.0039** (0.9950–1.0515), 4 |
| TCP echo 64 B × 256 | work stealing | 629,483 | 627,285 | **0.9902** (0.9741–1.0109), 3 |
| HTTP/1.1 keep-alive, plaintext | epoll (event loops) | 545,659 | 547,504 | **1.0027** (0.9962–1.0150), 4 |
| HTTP/1.1 keep-alive, plaintext | io_uring | 599,758 | 598,664 | **0.9978** (0.9938–1.0035), 3 |
| HTTP/1.1 keep-alive, plaintext | work stealing | 484,883 | 486,002 | **0.9974** (0.9923–1.0148), 3 |
| HTTP/1.1 pipelined (× 16) | epoll (event loops) | 4,124,960 | 4,120,532 | **1.0016** (0.9923–1.0146), 4 |
| HTTP/1.1 pipelined (× 16) | io_uring | 4,608,432 | 4,727,184 | **1.0270** (1.0257–1.0427), 4 |
| HTTP/1.1 pipelined (× 16) | work stealing | 3,845,120 | 3,870,848 | **0.9989** (0.9971–1.0255), 3 |

## Reading

- **The bound read costs nothing measurable** on 8 of the 9 combinations: echo and keep-alive sit
  within ±1% on all three schedulers/backends — every send's extra `Option` load under the write
  lock it already takes, and the 16-byte `WriteState`, do not move req/s.
- **Pipelined HTTP/1.1 on io_uring is the one row above the noise: 1.027 (1.026–1.043), feat
  faster**, consistent over its four rounds. It is reported as a finding; it is not an
  optimisation (the feature is a bound read and a 16-byte field; no code changed), and it is not
  reproduced on pipelined epoll (1.002) or pipelined work stealing (0.999), nor on the other
  io_uring combinations (echo 1.004, keep-alive 0.998). A layout or batching effect of the
  larger `WriteState` on the pipelined uring path would be the place to look; not chased.
- **No production change** and no optimisation: there is no cost to remove and the single +2.7%
  row was not engineered.

## Not measured

- **The memory per connection**: `WriteState` 16 bytes larger is the row's figure from the struct
  (`size_of::<WriteState>()`); the RSS per connection at 100k idle connections was **not**
  measured (no 100k-connection run here).
- **A connection that actually sets its own bound**: these runs leave it `None` for every
  connection (the bound check reads the `Some` branch only when set); raising/lowering a bound in
  place under load, and the `Overloaded` path, were not exercised.
- **Other workloads and engines**: large sends / file sends through a transport, HTTP/1.1
  held-back ordered responses, other payload sizes and connection counts, other threads (4 here),
  other CPU pinning, io_uring with other options, DPDK, kTLS, real networks.
- **The 5 zero-rate runs and the shortened run**: their causes (server not ready within 0.7 s, a
  load tool failing) were not isolated; the round-5 base plain/epoll server left behind.

## Reproducing

`bench/results/akio-queue-bound-2026-12-16/tools/run.sh` runs the rounds under `quiet.sh` (`ROUNDS=5
SECS=2`, plus blocks on CPUs 0-3 and load on 4-11) with the two trees at `$W/tb` and `$W/tf`; the
raw rows ([raw/rows.tsv](raw/rows.tsv): round, load average, variant, scenario, backend, req/s,
other ms/s, engine ms/s, contended), the environment ([raw/env.txt](raw/env.txt): host, kernel,
CPUs, load, df, commit, the six binary hashes), the per-run line
([raw/bench-output.log](raw/bench-output.log)) and the window's `quiet.sh` log
([raw/quiet.log](raw/quiet.log)) are next to this file. The old trees were `git archive`d from
`d9434ee3e^` and `d9434ee3e` and built in release. The host's `/root/m15t39` (two trees, two
targets, binaries, the run) was removed at close; no system package was installed.
