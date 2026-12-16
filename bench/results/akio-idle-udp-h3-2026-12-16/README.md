# M15-T41: idle timeout per connection, UDP listener removal, HTTP/3 GOAWAY

**Run 2026-12-16 on the benchmark host (`gpu51`, `192.168.1.3`) under `quiet.sh`; results in
[report.md](report.md).** The row (ADR-155, akit A78/A22) had no benchmark; this directory holds
the same-run A/B of base `5a9580286^` against feat `9a8c13f94` (idle timeout per connection, UDP
listeners added/removed/drained at run time, H3 GOAWAY when the server's UDP socket drains).

## What was measured

- 10 combinations × both trees × 4 rounds, tree order alternating: HTTP/1.1 plaintext keep-alive
  and pipelined × 16 (`http-bench` + `h2load --h1 -c 256`, `-m 16`) on epoll and io_uring; TCP
  echo 64 B × 256 (`bench-server` + `echo-bench`) with `AKIO_IDLE_MS=60000` armed in feat on
  epoll, io_uring and work stealing; 64 B per-peer UDP echo (`bench-server udp` + `echo-bench
  udp`) on epoll and io_uring; HTTP/3 requests (`quic-bench h3 2 32`, in-process, CPUs 0-7).
  Server 0-3, load 4-11, 2 s loads, warm-up unmeasured.
- The one harness difference: feat's `bench-server.rs` + `AKIO_IDLE_MS` → `Config::idle_timeout`
  (base lacks the field; base echo = pre-feature behaviour).
- Runner: short per-row processes (~4 s each) driven by a resumable driver (`tools/go.sh`,
  `driver.sh`, `window.sh`, `row.sh`) that appends each row at once, retries a no-rate row up to
  twice and resumes from the rows on disk; one quiet window; `quiet.state`/fit-llm sampled
  before/after every row (all present/inactive; none lost), per-row load/other/strata/contended.
- **Earlier attempts — destroyed, deleted, not used**: two windows before this one (17:52 and
  18:04) were destroyed by external interference (the driver process killed by signal part-way,
  the shared `quiet.state` reset mid-run by another session); their run directories were deleted
  while chasing the driver bug, no raw of them was kept, and **none of their rows is used
  anywhere in this report**. The per-row resumable runner above is the response to that.

## Result

No cost measurable: per-round feat/base medians 0.978–1.058, seven within ±1.6% (h1pi io_uring
0.9845 is 1.55% under 1: HTTP/1.1 keep-alive 0.9997/0.9933, pipelined 0.9924/0.9845, TCP echo
0.9897/1.0197/1.0089, UDP echo
1.0072/1.0582, HTTP/3 0.9778 — epoll/uring/ws as applicable); the other three within their own
spread (echo io_uring 1.020 n=3, UDP io_uring 1.058, HTTP/3 0.978). One row of 80 (`2 feat echo uring`)
gave no rate in three attempts and is excluded from its ratio (n=3). No row lost to interference;
other processes 0.0–29.6 ms/s, strata 0.0–5.0 ms/s, no row contended; load 0.09–6.06. No
production change; details, the which-scenario-exercises-which-change mapping and the not-measured
list (runtime UDP listener removal/drain and the drain-triggered GOAWAY are **not** exercised) in
[report.md](report.md).

## Files

- `tools/`: `row.sh` (one combo, one short process), `driver.sh` (resumable, retries, ALLDONE/STOP),
  `window.sh` (restarts the driver until done), `go.sh` (opens quiet.sh windows until done),
  `run.sh` (the earlier single-driver version, kept for reference).
- `raw/`: `rows.tsv`, `env.txt`, `failed.txt`, `driver.log`, `row.log`, `go.log`, `run.log`.

## Reproducing

```sh
W=/root/m15t41; O=$W/out-1; mkdir -p $O
head -1 tools/../raw/rows.tsv > $O/rows.tsv
setsid nohup bash tools/go.sh $O < /dev/null > /dev/null 2>&1 &
```

(needs the two trees built at `$W/tb` and `$W/tf` as in [report.md](report.md).)

## Not measured

Runtime UDP listener removal/drain and the drain-triggered H3 GOAWAY; the memory per connection
(16 bytes is the struct's size); a shorter idle timeout that fires; HTTP/1.1 with the idle timeout
armed; large sends/file sends, other sizes/threads/CPUs, DPDK, kTLS, real networks, other QUIC/H3
configurations.
