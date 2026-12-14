# Streamed bodies with linked backpressure (M15-T08, ADR-101)

**Status: measured and optimized 2026-12-14 on the benchmark host under `quiet.sh run`.** The
numbers, profile, optimization A/B and analysis are in [report.md](report.md); they are
summarized in the "Streamed bodies with linked backpressure" section of
[docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md).

## What is measured

1. **ADR-101 regression A/B (`60547435e^` vs `60547435e`)**:
   - `client-bench` whole-body HTTP/1.1 client path (`64` loops, `2` threads, `epoll`, 5 s, 5
     alternating rounds).
   - `h2c` (`http-bench` 4 threads on CPUs 0–3, `h2load` 64 connections × 16 streams on CPUs
     4–7, 12–15, 5 s, 5 alternating rounds): checks the extra `waiters.is_empty()` test on
     HTTP/2 core lock release.
2. **Proxy-style HTTP/1.1 relay (`crates/akio-http/examples/stream-relay-bench.rs`)**:
   - Three processes: `upstream` + `client` pinned to CPUs 4–7, 12–15; `proxy` pinned to CPUs
     0–3 (`4` I/O threads, fresh proxy process per run so `VmHWM` is exact).
   - Modes compared:
     - `whole`: buffers each body whole (`BodyMode::Buffer`, `Client::request`, `Context::respond`).
     - `stream-len`: streams with `Content-Length` framing and linked backpressure (`Streaming`,
       `BodyReads::hold`, `Client::request_with`, `RequestBody::on_drain`,
       `ResponseBody::hold_reads`, `BodyStream::on_drain`, 256 KiB watermark).
     - `stream-chunked`: same linked-backpressure streaming with `Transfer-Encoding: chunked`.
   - Workloads (5 rounds × 5 s each, mode order rotated across rounds):
     - `upload-8m-32c`: 32 concurrent connections uploading 8 MiB bodies in 64 KiB chunks.
     - `download-8m-32c`: 32 concurrent connections downloading 8 MiB bodies in 64 KiB chunks.
     - `download-slow-8m-32c`: 32 concurrent slow consumers paced at 2,048 KiB/s per connection
       (64 MiB/s aggregate) to force backpressure engagement and measure peak RSS (`VmHWM`).
3. **Optimization A/B (`e6cb7e6f` before vs `1ada1fc7` after)**:
   - Same-run 5-round alternating A/B of the zero-allocation streamed write pass
     (`ConnInner::send_slices` via `write_vectored`, `ResponseStream::write_slice` /
     `write_slices`, stack-formatted chunk size headers).

## Reproduce

From the working machine to the benchmark host (`192.168.1.3`, `root`, key
`~/.ssh/id_ed25519_llm51`; `DIR=/root/t08`):

```sh
bench/results/stream-bodies-2026-12-14/tools/run.sh 5 5       # Part A (ADR-101 A/B) + Part B (relay)
bench/results/stream-bodies-2026-12-14/tools/ab-opt.sh 5 5    # Part C (before/after optimization A/B)
bench/results/stream-bodies-2026-12-14/tools/run.sh clean     # removes /root/t08 from the host
```

## Raw files

- `raw/raw-ab.tsv`, `raw/run-ab.log`: Part A (`60547435e^` vs `60547435e`).
- `raw/raw-relay.tsv`, `raw/run-relay.log`: Part B (`whole` vs `stream-len` vs `stream-chunked`).
- `raw/raw-opt-ab.tsv`, `raw/run-opt-ab.log`, `raw/run-opt-ab-detail.log`: Part C (before vs
  after zero-allocation streamed writes).
- `raw/run.log`, `raw/env.txt`: window metadata, host hardware, load averages, binary SHA-256s.
