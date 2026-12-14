# gRPC server against tonic and grpc-go (M15-T15)

**Status: measured 2026-12-14 on `gpu51` under `quiet.sh run`.** The figures, provenance and
analysis are in [report.md](report.md) and summarized in
[docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md) and
[docs/BENCHMARKS.zh-CN.md](../../../docs/BENCHMARKS.zh-CN.md).

## What is measured

Unary gRPC server throughput (`calls/s`) and server CPU per call (`ns/call` from
`/proc/<server_pid>/stat`) on the exact same `bench.Echo` protobuf service
([`crates/akio-grpc/proto/bench_echo.proto`](../../../crates/akio-grpc/proto/bench_echo.proto)) over
h2c loopback, driven by one shared external client (`grpc-bench client`):

- `akio-epoll` / `akio-uring`: `crates/akio-grpc/examples/grpc-bench.rs` (`akio-protobuf` codec), 4
  event-loop threads.
- `tonic`: `tools/bench-ref/grpc-tonic-ref` (`tonic 0.14.10`, `tonic-prost 0.14.10`, `prost 0.14.6`,
  `tokio 1.54.2`, `hyper 1.13.1`, `h2 0.4.21`), 4 Tokio worker threads, `tcp_nodelay(true)`.
- `grpc-go`: `tools/bench-ref/grpc-go-ref` (`google.golang.org/grpc v1.85.0`,
  `google.golang.org/protobuf v1.36.12`, Go 1.27.4), `GOMAXPROCS=4`.

Cases (16 HTTP/2 connections × 64 concurrent streams, 4 server threads on CPUs `0–3`, 8 client
threads on CPUs `4–7,12–15`, CPUs `8–11` idle, 5 rounds × 4 s after 1 s warm-up, fresh server per
run, rotated server order per round):

- `pb 64B` and `pb 4096B` (`/bench.Echo/Unary`): full protobuf decode of `EchoMessage`, `id += 1`,
  and protobuf encode of the reply.
- `raw 64B` and `raw 4096B` (`/bench.Echo/Raw`): raw byte echo without protobuf decode/encode to
  isolate protobuf codec overhead on the gRPC path.

## Reproduce

One command from the working machine to the benchmark host (`gpu51`, `192.168.1.3`, `DIR=/root/t15`):

```sh
bench/results/grpc-2026-12-14/tools/run.sh 5 4
bench/results/grpc-2026-12-14/tools/run.sh clean   # frees /root/t15 on the host (rule 19)
```

## Raw files

- `raw/rows.tsv`: 160 TSV rows (`suite`, `case`, `server`, `round`, `value`), 0 `FAILED`.
- `raw/run.log`: full `quiet.sh run` window output with per-round load averages and call counts.
- `raw/env.txt`: host kernel, CPU, toolchain versions, load average, and disk space.
- `raw/summary.md`: median table from `tools/bench/summarize.py`.
