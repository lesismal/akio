# ADR-108: Client header/idle timeouts & cancel, server `on_gone`, live write timeout (M15-T09)

**Status: measured 2026-12-14 on `gpu51` under `quiet.sh run`.** The figures, provenance and analysis are in [report.md](report.md) and summarized in [docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md).

## What is measured

Every cost introduced by [ADR-108](../../../docs/adr/108-client-timeouts-cancel-client-gone.md) is
measured with alternating rounds in a single `quiet.sh run` window:

1. **HTTP/1 client (`client-bench`)**:
   - `13B` (`GET /plaintext`, `c=64`, 2 threads, `epoll` and `uring`): `none` vs `hdr+idle`
     (`response_header_timeout=10s`, `response_idle_timeout=10s`) vs `hdr+idle+cancel` (adds a
     fresh `CancelToken` per request via `cancel_with`).
   - `64KiB` (`AKIO_CLIENT_BODY_BYTES=65536`, `c=32`, 2 threads, `epoll`): `none` vs `hdr+idle`
     to exercise multiple body reads per response (a deadline store per body read).
2. **HTTP/1 pipelined serving (`adr108-bench h1-pipeline`)**:
   - `16` connections × depth `16`, 2 server threads, `epoll` and `uring`: `plain` vs `on-gone`
     (`ctx.on_gone(|| {})` per request) vs `write-timeout` (`Live::set_write_timeout(Some(10s))`
     applied at run time).
3. **HTTP/1 streamed-body serving (`adr108-bench h1-stream`)**:
   - `16` connections, 2 server threads, `epoll`, at `64 B` (per-request registration cost) and
     `64 KiB` in `16 KiB` chunks: `buffered` (`BodyMode::Buffer`) vs `streamed` (`Streaming`,
     which pays `session.rs`'s automatic `on_peer_gone` + `forget_peer_gone` per request) vs
     `streamed-on-gone` (`Streaming` + `ctx.on_gone(|| {})`).
4. **HTTP/2 `h2c` (`adr108-bench h2c`)**:
   - `c=64`, 2 threads, `epoll`: `plain` vs `on-gone` (`ctx.on_gone(|| {})`).
5. **HTTP/3 (`quic-bench h3`)**:
   - `c=64`: `plain` (atomic load fast path in `Gones::forget`) vs `on-gone` (`QB_H3_ON_GONE=1`).

## Reproduce

One command from the working machine to the benchmark host (`192.168.1.3`, `DIR=/root/t09`):

```sh
bench/results/adr108-2026-12-14/tools/run.sh 5 3
bench/results/adr108-2026-12-14/tools/run.sh clean   # frees /root/t09 on the host (rule 19)
```
