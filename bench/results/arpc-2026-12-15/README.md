# arpc server against Go arpc (M15-T17)

**Status: measured 2026-12-14 on `gpu51` under `quiet.sh run`.** The figures, provenance and
analysis are in [report.md](report.md) and summarized in
[docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md) and
[docs/BENCHMARKS.zh-CN.md](../../../docs/BENCHMARKS.zh-CN.md).

## What is measured

RPC server throughput (`calls/s`) and server CPU per call (`ns/call` from
`/proc/<server_pid>/stat`) on the exact same arpc wire format and `/echo` handler over loopback,
driven by one shared external client (`arpc-bench client`):

- `akio-epoll` / `akio-uring`: `crates/akio-arpc/examples/arpc-bench.rs`, 4 event-loop threads,
  inline handler (default `Routes::handlers_on_logical_pool = false`).
- `arpc-go`: `tools/bench-ref/arpc-go-ref` (`github.com/lesismal/arpc v1.2.18`, Go 1.27.4) in
  `--writev` mode (`GOMAXPROCS=4`, `SetAsyncResponse(false)`, `EnablePool(true)`, 64 KiB recv
  buffer, `SetAsyncWritev(true)`, `TCP_NODELAY`, logging disabled) — Go `arpc`'s fastest
  apples-to-apples inline+pooled+batched configuration.
- `arpc-go-default`: same binary in `--default` mode (`GOMAXPROCS=4`, stock `arpc.NewServer()`
  defaults: `AsyncResponse=true` goroutine per request, no buffer pool, 8 KiB recv buffer,
  `SendBufferSize=0`, Nagle enabled, logging disabled).

Cases (16 TCP connections, 4 server threads on CPUs `0–3`, 8 client threads on CPUs `4–7,12–15`,
CPUs `8–11` idle, 5 rounds × 4 s after 1 s warm-up, fresh server per run, rotated server order per
round):

- `64B d=64`: 64-byte payload, 64 pipelined calls in flight per connection (1,024 total).
- `4096B d=64`: 4096-byte payload, 64 pipelined calls in flight per connection (1,024 total).
- `64B d=1`: 64-byte payload, 1 call in flight per connection (unpipelined ping-pong).

## Reproduce

One command from the working machine to the benchmark host (`gpu51`, `DIR=/root/t17`):

```sh
bench/results/arpc-2026-12-15/tools/run.sh 5 4
bench/results/arpc-2026-12-15/tools/run.sh clean   # frees /root/t17 on the host (rule 19)
```

## Raw files

- `raw/rows.tsv`: 120 TSV rows (`suite`, `case`, `server`, `round`, `value`), 0 `FAILED`.
- `raw/run.log`: full `quiet.sh run` window output with per-round load averages and call counts.
- `raw/env.txt`: host kernel, CPU, toolchain versions, load average, and disk space.
- `raw/summary.md`: median table from `tools/bench/summarize.py`.
