# M15-T39: a connection's own send-queue bound

**Run 2026-12-16 on the benchmark host (`gpu51`, `192.168.1.3`) under `quiet.sh`; results in
[report.md](report.md).** The row (ADR-181, akit A234) had no benchmark; this directory holds the
same-run A/B of every send reading the connection's own bound (an `Option` under the write lock it
already holds; `WriteState` +16 bytes) before the engine's live value.

## What was measured

- base = `d9434ee3e^` (the tree the feature was written against, not main), feat = `d9434ee3e`
  (the feature, already on main); the same harness sources in both (empty diff), release builds of
  `bench-server`, `http-bench`, `echo-bench`.
- 9 combinations, both binaries, the tree order alternating per round, server on CPUs 0-3, load on
  CPUs 4-11, 2 s measured load per run, warm-up unmeasured: TCP echo 64 B × 256 (`bench-server tcp
  … 4 <epoll|uring> echo` + `echo-bench … 256 64 2 8 tcp`; event loops via
  `AKIO_DEFAULT_SCHEDULING=event-loops`, work stealing via the default epoll scheduling), HTTP/1.1
  plaintext keep-alive and pipelined (`http-bench … 4 <epoll|uring|work-stealing>` + `h2load --h1
  -c 256` and `-m 16`).
- 5 rounds planned; the run stopped during round 5 (80 of 90 rows): the table uses the 4 complete
  paired rounds; 5 zero-rate runs are listed in the report and excluded from medians/ratios.

## Result

8 of 9 combinations within ±1% (0.990–1.004); HTTP/1.1 pipelined on io_uring 1.027 (1.026–1.043,
feat faster) — reported, not an optimisation, not seen elsewhere. Other processes 0.0–44.2 ms/s,
strata 0.0–5.0 ms/s, no row contended; load 0.18–4.56. No production change; details in
[report.md](report.md).

## Files

- `tools/run.sh`: the rounds, the 9 combinations, the two trees, the two load tools, CPU pinning,
  per-row `/proc` measurement.
- `raw/rows.tsv`, `raw/env.txt`, `raw/bench-output.log`, `raw/quiet.log`.

## Reproducing

```sh
W=/root/m15t39 /root/akio-bench/quiet.sh run bash -c 'cd /root/m15t39 && ROUNDS=5 bash tools/run.sh'
```

Launch detached (`setsid nohup … < /dev/null`) and leave the host alone while it runs.

## Not measured

The memory per connection at 100k idle connections (the +16 bytes is the struct's size); a
connection that actually sets its own bound (`None` everywhere here); large sends/file sends,
other payload sizes/connection counts/threads/CPUs, io_uring options, DPDK, kTLS, real networks;
the cause of the 5 zero-rate runs and of the shortened run.
