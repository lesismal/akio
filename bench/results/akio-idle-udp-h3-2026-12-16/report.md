# Idle timeout per connection, UDP listener removal, HTTP/3 GOAWAY (M15-T41)

2026-12-16 (evening), the benchmark host (`gpu51`, `192.168.1.3`, AMD Ryzen 7 7800X3D, 8 cores /
16 threads, Linux 7.0.0-44-generic), akio `11dc976fe` (main, T40 merged) with this task's harness,
one window under `/root/akio-bench/quiet.sh run` (services stopped once, restored on exit). The row
(ADR-155, akit A78/A22) had no benchmark; its left said: "Same-run A/B against main, alternating
rounds: HTTP/1.1 keep-alive and pipelined plaintext, TCP echo with `Config::idle_timeout` set
(epoll, io_uring, work stealing), 64 B per-peer UDP echo, and HTTP/3 requests (the request-stream
id check, the QUIC deliver loop's shutdown flag). Reads are unchanged; the loop records are 16
bytes larger per connection (memory per connection)."

**Answer. No cost measurable on any of the ten combinations: per-round `feat`/`base` medians
0.978–1.058; seven within ±1.6% (the largest is h1pi io_uring 0.9845, 1.55% under 1, its range
0.9555–1.0318), the other three within their own spread (echo io_uring 1.020 n=3, UDP io_uring
1.058 with a 0.814–1.115 range, HTTP/3 0.978 with 0.930–1.066). None of the additions —
the per-connection idle-timer bookkeeping, the UDP listener hooks, the HTTP/3 hot-path checks —
moves req/s on these paths. One row of 80 (`2 feat echo uring`) gave no rate in three attempts and
is excluded from its ratio (n=3); no row was lost to external interference this time (the
`quiet.state` and `fit-llm` state were sampled before and after every row: present/present and
inactive/inactive throughout). No production change.**

## What is compared

- **base** = `5a9580286^` (the tree the batch was written against; **not** main), **feat** =
  `9a8c13f94` = the three consecutive main commits: `5a9580286` "akio: an idle timeout per
  connection (A78)", `036b697d3` "akio: UDP listeners added, removed and drained at run time
  (A22)", `9a8c13f94` "akio-quic, akio-h3: GOAWAY when the server's UDP socket drains (A22)".
- **The one harness difference**: `crates/akio/examples/bench-server.rs` in feat carries an
  `AKIO_IDLE_MS` switch that sets `Config::idle_timeout`; the field does not exist in base, so
  base's bench-server is unmodified and its echo runs are the pre-feature behaviour (no idle
  timeout). Feat's echo runs pass `AKIO_IDLE_MS=60000` — armed, and it does not fire during a 2 s
  run. Every other harness file is identical in both trees (`http-bench`, `echo-bench`,
  `quic-bench`; empty diff across the range).
- **Ten combinations × both trees, 4 rounds, tree order alternating per round** (base first in odd
  rounds, feat first in even): server pinned to CPUs 0-3, load to CPUs 4-11, `quic-bench`
  in-process on CPUs 0-7, a fresh server and port per row, 0.7 s for the server to come up, an
  unmeasured warm-up, a 2 s measured load:
  - **HTTP/1.1 plaintext keep-alive** (`h1ka`) and **pipelined × 16** (`h1pi`): `http-bench
    127.0.0.1:$PORT 4 <epoll|uring>` + `h2load -D 2 -t 8 --h1 -c 256 http://…/plaintext` (and
    `-m 16` for pipelined); warm-up `h2load -D 1 -t 2 -c 16 --h1`.
  - **TCP echo 64 B × 256** (`echo`): `bench-server tcp 127.0.0.1:$PORT 4 <epoll|uring> echo` +
    `echo-bench 127.0.0.1:$PORT 256 64 2 8 tcp`; epoll event loops with
    `AKIO_DEFAULT_SCHEDULING=event-loops`, io_uring with `uring`, work stealing with the default
    epoll scheduling; feat adds `AKIO_IDLE_MS=60000`.
  - **64 B per-peer UDP echo** (`udp`): `bench-server udp 127.0.0.1:$PORT 4 <epoll|uring> echo` +
    `echo-bench 127.0.0.1:$PORT 64 64 2 8 udp`.
  - **HTTP/3 requests** (`h3`): `quic-bench h3 2 32` (one connection, 32 requests in flight,
    in-process server and client).
- **The runner**: the stress of the afternoon was other sessions' work on the host killing long
  harness processes, so each row is its **own short process** (`tools/row.sh`, ~4 s) started by a
  resumable driver (`tools/driver.sh` → `tools/window.sh` → `tools/go.sh`): it appends a row to
  `rows.tsv` at once, skips rows already there when it restarts, retries a row that returns no
  rate up to twice, and stops if four rows fail in a run. `/root/akio-bench/quiet.sh` was held as
  one window for the whole run. The driver and row processes were not killed once in this run
  (all 79 rows on attempt 1 except the one failed row). **The two earlier windows are destroyed
  and gone**: the 17:52 and 18:04 runs of the same window design were hit by external interference —
  the driver process was killed by a signal part-way (its `bash -x` trace ends mid-command; the
  shell was signalled, not ended by a failing command) and the shared `/root/akio-bench/
  quiet.state` was reset mid-run by another session — and their run directories were deleted while
  the driver bug was being chased, so **no raw of them was kept and none of their rows is used
  anywhere in this report**. Every row here samples `quiet.state` presence
  and `fit-llm` service state before and after itself: **present/present and inactive/inactive on
  all 79 rows, no `CONTENDED_lost` row**.
- **Host state per row**: load 0.09–6.06 (the benchmark's own servers and load tools plus other
  processes), other processes 0.0–29.6 ms/s, the qwen/strata engine 0.0–5.0 ms/s, **no row over
  the 50 ms/s threshold** (none marked contended). Commit `11dc976fe` (harness) on the branch;
  the eight binaries' SHA-256 in [raw/env.txt](raw/env.txt).
- **Which scenario exercises which change**:
  - *idle timeout per connection (A78)*: the **TCP echo** runs on epoll, io_uring and work
    stealing, with `Config::idle_timeout = 60000 ms` armed in feat (never fires in 2 s) — the
    per-connection idle-timer bookkeeping and its per-send check. The HTTP/1.1 runs leave
    `idle_timeout` at `None` (http-bench does not set it): they exercise the unarmed path only.
  - *UDP listeners added, removed and drained at run time (A22)*: the **per-peer UDP echo** runs
    exercise the UDP listener serving one connection per peer; the **runtime add/remove/drain of
    a UDP listener** (a listener removed while sessions are live) is **not** exercised here — the
    listener is created with the engine in bench-server — and is listed as not measured.
  - *HTTP/3 GOAWAY when the server's UDP socket drains (A22)*: the **HTTP/3** runs are steady
    requests on one connection: they exercise the H3 request path (the request-stream id check,
    the QUIC deliver loop's per-batch shutdown-flag check); they do **not** drain the socket or
    cross the GOAWAY path — **not exercised, not measured**.
- **A shorter timeout that fires**: not run (the optional check); the 60,000 ms value is stated as
  not firing in a 2 s run.

## Results (medians of the valid rounds; per-round ratio feat / base)

| scenario | backend | base req/s | feat req/s | feat / base, median (range), n |
|---|---|---:|---:|---:|
| HTTP/1.1 keep-alive, plaintext | epoll | 548,055 | 550,623 | **0.9997** (0.9888–1.0092), 4 |
| HTTP/1.1 keep-alive, plaintext | io_uring | 602,782 | 598,618 | **0.9933** (0.9905–0.9989), 4 |
| HTTP/1.1 pipelined × 16 | epoll | 4,216,236 | 4,177,444 | **0.9924** (0.9852–1.0029), 4 |
| HTTP/1.1 pipelined × 16 | io_uring | 4,757,720 | 4,682,968 | **0.9845** (0.9555–1.0318), 4 |
| TCP echo 64 B × 256, idle armed | epoll (event loops) | 634,133 | 625,108 | **0.9897** (0.9601–1.0017), 4 |
| TCP echo 64 B × 256, idle armed | io_uring | 712,542 | 722,878 | **1.0197** (0.9961–1.0577), 3 |
| TCP echo 64 B × 256, idle armed | work stealing | 628,884 | 632,345 | **1.0089** (0.9873–1.0189), 4 |
| 64 B per-peer UDP echo | epoll | 674,184 | 679,066 | **1.0072** (0.9570–1.0688), 4 |
| 64 B per-peer UDP echo | io_uring | 701,217 | 722,942 | **1.0582** (0.8140–1.1150), 4 |
| HTTP/3 requests (`quic-bench h3 2 32`) | in-process | 442,544 | 432,727 | **0.9778** (0.9304–1.0661), 4 |

The failed row: `2 feat echo uring` — three attempts, no rate (the load's output had none); its
feat row is absent, the base rows are in [raw/rows.tsv](raw/rows.tsv), and its ratio's n is 3.

## Reading

- **No measurable cost** on plaintext HTTP/1.1 (epoll and io_uring, keep-alive and pipelined) and
  TCP echo on the three schedulers: the per-connection idle-timer bookkeeping and the send-side
  `Option` read are within ±2% of the pre-feature tree (the ones under 1 — 0.9845–0.9997 — and echo
  io_uring 1.0197 (n=3) lie within their own round-to-round spread; the outermost under 1, h1pi
  io_uring 0.9845, is 1.55% under 1).
- **Per-peer UDP echo** sits at 1.007 (epoll) and 1.058 (io_uring, rounds 0.814–1.115): UDP's
  loopback rate here varies round to round; no cost is shown, the io_uring row is too noisy to
  resolve 5%.
- **HTTP/3**: 0.978 (0.930–1.066): the steady-request path is within the noise; the GOAWAY drain
  path was not measured.
- **No production change**; nothing to optimise from these numbers.

## Not measured

- **Runtime UDP listener removal / drain**, and **the drain-triggered HTTP/3 GOAWAY** (the
  `QuicHandler::on_shutdown` → GOAWAY path): not exercised by these runs (stated above).
- **The memory per connection** (the row's "loop records 16 bytes larger per connection"): not
  measured; the 16 bytes are the struct's size from the code.
- **A shorter idle timeout that fires** (behavioural check of the timeout itself): not run.
- **TCP echo with the idle timeout armed on the unset-`idle_timeout` HTTP/1.1 path**: http-bench
  does not set `idle_timeout`, so HTTP/1.1 ran with the unarmed path.
- **Other workloads and engines**: large sends / file sends, other payload sizes, connection
  counts, thread counts and CPU pinning, DPDK, kTLS, real networks, other QUIC/H3 configurations
  (e.g. more connections or 0-RTT), the DHT/LSD paths.

## Reproducing

`bench/results/akio-idle-udp-h3-2026-12-16/tools/go.sh <out>` opens `quiet.sh` windows until the
resumable driver has written all rows (`driver.sh`, `window.sh`, `row.sh`; `started` under
`setsid nohup`); the old single-driver `run.sh` is kept for reference. The raw rows
([raw/rows.tsv](raw/rows.tsv): round, load average, tree, scenario, backend, req/s, other ms/s,
engine ms/s, contended, quiet before/after, fit-llm before/after, lost), the failed row
([raw/failed.txt](raw/failed.txt)), the runner's logs ([raw/driver.log](raw/driver.log),
[raw/row.log](raw/row.log), [raw/go.log](raw/go.log), [raw/run.log](raw/run.log)) and the
environment ([raw/env.txt](raw/env.txt)) sit next to this file. The old trees were `git archive`d
from `5a9580286^` and `9a8c13f94` and built in release. The host's `/root/m15t41` was removed at
close; no system package was installed.
