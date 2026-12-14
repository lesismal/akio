# arpc server against Go arpc (M15-T17)

Measured 2026-12-14 on the benchmark host (`gpu51`) under `/root/akio-bench/quiet.sh run`, one job
in one window (`2026-12-14T19:23:51Z`–`19:30:05Z` UTC by the host clock): AMD Ryzen 7 7800X3D (8
cores / 16 threads), `Linux 7.0.0-44-generic`, 61 GiB RAM, `rustc 1.100.0 (0ef1bc386 2026-11-09)`,
`go version go1.27.4 linux/amd64`. `gnome-remote-desktop.service` and `fit-llm.service` were
stopped for the window and restored on exit. Load average was `0.31 3.65 5.80` at window start and
`6.51 5.63 5.99` (`1/790` runnable) at window end (driven by the benchmark's own 4 server and 8
client threads).

Server pinned to CPUs `0–3` (4 I/O threads / `GOMAXPROCS=4`); client pinned to CPUs `4–7` and
`12–15` (8 client threads; CPUs `8–11`, the SMT siblings of the server cores, stay idle), matching
the campaign pinning. 16 TCP connections, 1 s warm-up under full load + 4 s timed window, 5 rounds
per case, a fresh server process per run, and the server order rotated every round. Medians
reported; `±` is half the min–max spread as a percentage of the median. All 60 runs completed with
**0 failed calls** and **0 `FAILED` rows**.

## What is compared

Four arpc server configurations serving `/echo` on the exact same arpc wire format over TCP
loopback, all driven by the same external client (`arpc-bench client` with per-call client timers
disabled via `Routes::new().call_timeout(None)` so the driver does not bottleneck on timer
bookkeeping):

- `akio-epoll`: `akio-arpc` (`crates/akio-arpc/examples/arpc-bench.rs`) on `Backend::Epoll` with 4
  event-loop threads, inline handler (default `handlers_on_logical_pool = false`).
- `akio-uring`: same binary on `Backend::IoUring` with 4 event-loop threads.
- `arpc-go`: `tools/bench-ref/arpc-go-ref` pinned in `go.mod` / `go.sum` to
  `github.com/lesismal/arpc v1.2.18` (Go 1.27.4) in `--writev` mode (`GOMAXPROCS=4`,
  `SetAsyncResponse(false)` inline on each connection's read goroutine, `EnablePool(true)` pooled
  messages/contexts/buffers, `SetRecvBufferSize(65536)`, `SetAsyncWritev(true)` batched `writev`
  sends, `TCP_NODELAY`, logging silenced) — Go `arpc`'s fastest apples-to-apples configuration
  matching `akio-arpc`'s inline handler and pooled/batched I/O.
- `arpc-go-default`: same Go binary in `--default` mode (`GOMAXPROCS=4`, stock `arpc.NewServer()`
  defaults: `AsyncResponse=true` goroutine per request, no buffer pool, 8 KiB recv buffer,
  `SendBufferSize=0`, Nagle enabled, logging silenced).

Before timed load starts on each run, connection 0 verifies full wire interoperability: exact
byte-for-byte `/echo` equality on a deterministic non-uniform payload of the target size, a dynamic
probe echo (`"arpc-interop-check"`), and `/missing` returning `CallError::Remote("method not
found")`. During the timed window, every callback verifies `Ok(reply)`, exact reply length, and
boundary bytes. Server CPU per call (`ns/call`) is computed from `/proc/<server_pid>/stat`
(`utime + stime`) sampled across the exact 4 s timed window after warm-up, divided by completed
calls.

Three cases (all at 16 TCP connections):

- `64B d=64`: 64-byte payload, 64 pipelined calls in flight per connection (1,024 total) — framing,
  routing, and per-call overhead at peak rate.
- `4096B d=64`: 4096-byte payload, 64 pipelined calls in flight per connection (1,024 total) —
  medium-payload copy/send throughput.
- `64B d=1`: 64-byte payload, 1 call in flight per connection — unpipelined ping-pong round trips.

## Results

### Throughput (calls/s, median of 5 rounds)

| Case | akio-epoll | akio-uring | arpc-go (tuned) | arpc-go-default | akio-epoll / arpc-go | akio-epoll / default |
|---|---:|---:|---:|---:|---:|---:|
| `64B d=64` | **17,220,598** (±1.2%) | 15,818,586 (±3.1%) | 8,816,333 (±4.1%) | 1,334,016 (±0.9%) | **1.95×** | **12.91×** |
| `4096B d=64` | **3,150,128** (±0.9%) | 2,002,604 (±10.1%) | 2,132,299 (±8.3%) | 253,814 (±7.1%) | **1.48×** | **12.41×** |
| `64B d=1` | 692,747 (±2.1%) | **715,484** (±1.9%) | 433,993 (±0.5%) | 418,422 (±1.0%) | **1.60×** (`uring`: **1.65×**) | **1.66×** (`uring`: **1.71×**) |

### Server CPU per call (ns/call, lower is better, median of 5 rounds)

| Case | akio-epoll | akio-uring | arpc-go (tuned) | arpc-go-default | akio-epoll / arpc-go | akio-epoll / default |
|---|---:|---:|---:|---:|---:|---:|
| `64B d=64` | **228** (±0.7%) | 230 (±1.7%) | 412 (±1.9%) | 2,668 (±0.4%) | **0.55×** | **0.09×** |
| `4096B d=64` | **1,269** (±0.9%) | 1,997 (±12.1%) | 1,577 (±0.2%) | 11,891 (±0.5%) | **0.80×** | **0.11×** |
| `64B d=1` | 5,770 (±1.5%) | **5,465** (±1.1%) | 7,380 (±0.1%) | 7,685 (±0.9%) | **0.78×** (`uring`: **0.74×**) | **0.75×** (`uring`: **0.71×**) |

### Per-round values (calls/s / server CPU ns/call)

`64B d=64`:

| Round | akio-epoll | akio-uring | arpc-go | arpc-go-default |
|---|---:|---:|---:|---:|
| 1 | 16,984,950 / 229 | 15,470,268 / 230 | 8,134,259 / 428 | 1,334,016 / 2,665 |
| 2 | 17,405,899 / 226 | 15,854,231 / 230 | 8,614,288 / 419 | 1,312,095 / 2,685 |
| 3 | 17,231,992 / 228 | 15,818,586 / 230 | 8,816,333 / 412 | 1,314,265 / 2,682 |
| 4 | 17,220,598 / 228 | 16,450,835 / 232 | 8,854,003 / 412 | 1,335,840 / 2,663 |
| 5 | 17,215,623 / 228 | 15,664,424 / 238 | 8,849,994 / 412 | 1,334,515 / 2,668 |

`4096B d=64`:

| Round | akio-epoll | akio-uring | arpc-go | arpc-go-default |
|---|---:|---:|---:|---:|
| 1 | 3,163,056 / 1,265 | 1,887,806 / 2,119 | 2,036,325 / 1,578 | 239,865 / 11,986 |
| 2 | 3,126,738 / 1,279 | 1,640,438 / 2,438 | 2,132,299 / 1,577 | 261,332 / 11,891 |
| 3 | 3,181,435 / 1,257 | 2,002,604 / 1,997 | 2,304,978 / 1,580 | 253,814 / 11,888 |
| 4 | 3,150,128 / 1,269 | 2,029,964 / 1,969 | 1,975,266 / 1,577 | 225,090 / 12,017 |
| 5 | 3,130,002 / 1,278 | 2,045,560 / 1,955 | 2,327,435 / 1,573 | 254,239 / 11,888 |

`64B d=1`:

| Round | akio-epoll | akio-uring | arpc-go | arpc-go-default |
|---|---:|---:|---:|---:|
| 1 | 676,224 / 5,782 | 726,973 / 5,427 | 433,993 / 7,373 | 412,516 / 7,733 |
| 2 | 668,402 / 5,872 | 715,484 / 5,468 | 430,212 / 7,380 | 419,981 / 7,685 |
| 3 | 693,279 / 5,770 | 712,294 / 5,465 | 434,078 / 7,383 | 419,561 / 7,675 |
| 4 | 697,023 / 5,703 | 724,869 / 5,411 | 433,914 / 7,369 | 418,422 / 7,689 |
| 5 | 692,747 / 5,705 | 699,925 / 5,526 | 434,196 / 7,387 | 411,389 / 7,590 |

## Reading the numbers

- **`akio-arpc` leads Go `arpc` comfortably across every case** — both against tuned `arpc-go`
  (inline handler + buffer pool + `AsyncWritev` + `TCP_NODELAY`) and by an order of magnitude on
  pipelined load against stock `arpc-go-default` (`arpc.NewServer()` spawns a goroutine per
  request and does not merge queued sends by default):
  - **`64B d=64`**: `akio-epoll` reaches **17.22M calls/s** at **228 ns/call** server CPU
    (`akio-uring` **15.82M** at **230 ns/call**), **1.95×** tuned `arpc-go` (8.82M at 412 ns/call,
    **0.55×** CPU) and **12.91×** stock `arpc-go-default` (1.33M at 2,668 ns/call, **0.09×** CPU).
    Server CPU utilization (`calls/s × ns/call / 1e9`) is `3.93` CPU-s/s on `akio-epoll` (near full
    4-core saturation), `3.64` on `akio-uring`, `3.63` on `arpc-go`, and `3.56` on
    `arpc-go-default`.
  - **`4096B d=64`**: `akio-epoll` reaches **3.15M calls/s** (~25.8 GB/s full-duplex loopback
    echo payload) at **1,269 ns/call** (`4.00` CPU-s/s), **1.48×** tuned `arpc-go` (2.13M at
    1,577 ns/call, **0.80×** CPU) and **12.41×** stock `arpc-go-default` (254k at 11,891 ns/call).
  - **`64B d=1` (ping-pong)**: `akio-uring` leads at **715k calls/s** (**5,465 ns/call**, `3.91`
    CPU-s/s), ahead of `akio-epoll` (**693k** at **5,770 ns/call**, `4.00` CPU-s/s), **1.65×**
    tuned `arpc-go` (434k at 7,380 ns/call, **0.74×** CPU) and **1.71×** stock `arpc-go-default`
    (418k at 7,685 ns/call).
- **`akio-epoll` vs `akio-uring` at `4096B d=64`:** `akio-uring` reaches 2.00M calls/s at
  1,997 ns/call (`0.94×` tuned `arpc-go` throughput, `4.00` CPU-s/s), trailing `akio-epoll` (3.15M
  at 1,269 ns/call). Each 4096 B arpc reply is 4,117 bytes, above `akio-core`'s `RING_COALESCE`
  threshold (1,024 bytes), so `send_owned` queues each reply as its own `Vec` chunk for individual
  `io_uring` send submissions rather than coalescing the pipelined batch into one tail buffer,
  whereas `epoll` drains queued chunks via `writev` in a single syscall. (`akio-arpc`'s response
  path also allocates a `Vec` per frame instead of using `ConnInner::send_slices`; leaving that for
  a future `io_uring`/send-path pass keeps this change zero-risk while `akio-epoll` already leads
  tuned `arpc-go` by 1.48–1.95×.)
- **Not measured here:** arpc coders (`Gzip`, `Appender`), middleware chains, `handlers_on_logical_pool`,
  bidirectional streams, broadcast, client-side comparison (`akio-arpc` client vs Go `arpc` client),
  TLS, and latency percentiles.

## Provenance and raw data

- Measured commit: `fd2c5c92` (branch `team/TM1/M15-T17`). No crate code changed after measurement;
  only this report, README, raw data, and documentation updates were added.
- Raw files in `bench/results/arpc-2026-12-15/raw/`:
  - `rows.tsv`: all 120 rows (`suite<TAB>case<TAB>server<TAB>round<TAB>value`), 0 `FAILED`.
  - `run.log`: full window log including `quiet.sh` service stop/restore lines, per-round load
    averages, ports, PIDs, total calls, server CPU seconds, and `0 failed` on all 60 runs.
  - `env.txt`: kernel, CPU count, CPU model, `rustc` and `go` versions, loadavg, and `df -h /`.
  - `summary.md`: `tools/bench/summarize.py` output.
- Host cleanup (rule 19): `bench/results/arpc-2026-12-15/tools/run.sh clean` deleted `/root/t17` on
  `gpu51`, leaving `df -h /` at `52G` free and `gnome-remote-desktop.service` and
  `fit-llm.service` active.
- Summarized in [docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md) and
  [docs/BENCHMARKS.zh-CN.md](../../../docs/BENCHMARKS.zh-CN.md), and recorded in
  [docs/DEV-PLAN.md](../../../docs/DEV-PLAN.md) / [docs/DEV-PLAN.zh-CN.md](../../../docs/DEV-PLAN.zh-CN.md).
