# HttpArena `akio` vs `tokio` Performance Analysis & Optimization Report (2026-12-27)

## Environment

- **Host**: Linux `gpu51` (16 logical CPUs; server pinned to `0-3,8-11`, load generator pinned to `4-7,12-15`)
- **Methodology**: Quiet host (`/root/akio-bench/quiet.sh run`), 2-round alternating A/B order (`ws-before -> ws-after -> ws-after-nat -> ur-before -> ur-after -> ur-after-nat -> tokio`, then reversed), `gcannon` (`baseline`, `limited-conn`, `async-8k`) and `zrk` (`lat-250k`, `lat-10k`).
- **Binaries**:
  - `akio-before`: `HEAD` (`901df9531`), `AKIO_LISTENER=inherited` (matching HttpArena `frameworks/akio` `Listener::tcp_from_std(bind_bounded_tcp(...))`)
  - `akio-after`: optimized tree, `AKIO_LISTENER=bounded` (using `Listener::tcp(...).send_buffer(4096).tcp_user_timeout(2s)` preserving `SO_REUSEPORT`)
  - `akio-after-nat`: same as `akio-after` compiled with `RUSTFLAGS="-C target-cpu=native"` (matching HttpArena `frameworks/tokio`)
  - `tokio`: upstream HttpArena `frameworks/tokio` (`RUSTFLAGS="-C target-cpu=native"`)

## 2-Round Alternating A/B Results (Mean of Round 1 & Round 2)

| Profile | `ws-before` | `ws-after` | `ws-after-nat` | `ur-before` | `ur-after` | `ur-after-nat` | `tokio` (`target-cpu=native`) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `baseline` (`1024c`) | 1.06M (p99 `2.69ms`) | 1.06M (p99 `1.57ms`) | 1.06M (p99 `1.48ms`) | 1.25M (p99 `913µs`) | 1.24M (p99 `913µs`) | **1.25M (p99 `911µs`)** | 1.18M (p99 `1.00ms`) |
| `limited-conn` (`1024c, r=10`) | 801.6K (p99 `2.52ms`) | 808.0K (p99 `1.58ms`) | 809.0K (p99 `1.51ms`) | 822.0K (p99 `1.96ms`) | 817.2K (p99 `1.80ms`) | **820.0K (p99 `1.76ms`, 701% CPU)** | 819.2K (p99 `2.52ms`, 711% CPU) |
| `async-8k` (`/delay/10, 8000c`) | 638.1K (p50 `11.7ms`) | **671.1K (p50 `11.2ms`)** | **671.5K (p50 `11.2ms`)** | 496.8K (p50 `16.2ms`, p99 `17.8ms`) | **669.7K (+34.8%, p50 `12.2ms`, p99 `13.9ms`)** | **669.3K (+34.7%, p50 `12.25ms`, p99 `13.8ms`)** | 610.5K (p50 `13.0ms`, p99 `15.3ms`) |
| `lat-250k` (`512c, 250k/s`) | 312.6% CPU (p99 `57µs`) | 298.7% CPU (p99 `66µs`) | 294.2% CPU (p99 `55.5µs`) | 223.2% CPU (p99 `51µs`) | 218.6% CPU (p99 `52µs`) | 218.2% CPU (p99 `52µs`) | 196.4% CPU (p99 `50.5µs`) |
| `lat-10k` (`512c, 10k/s`) | 11.1% CPU | 10.9% CPU | 10.8% CPU | 10.6% CPU | 10.4% CPU | 10.35% CPU | 9.3% CPU |

## Summary of Changes

1. **`akio-uring`**: enabled `IORING_SETUP_TASKRUN_FLAG` alongside `COOP_TASKRUN`/`DEFER_TASKRUN` and added `Ring::submit_and_poll()` for zero-timeout non-blocking polls so deferred `OP_RECV` task work runs immediately between budgeted timer batches (`+34.8%` on `async-8k`, p50 `16.2ms -> 12.2ms`, p99 `17.8ms -> 13.8ms`); batched per-connection ID allocation in thread-local 4096-ID blocks.
2. **`akio-core`**: upgraded loop timer wheel ticks from `1 ms` to `250 µs` with exact nanosecond `next_wait()` and budgeted `fire_budget(max)`; sharded `Telemetry` connection counters across 64 cache-line-padded shards on the unlimited fast path; added `TcpListenOptions` / `ListenSocket::BindWith`.
3. **`akio-epoll` (`work_stealing` & `eventloops`)**: added 128-byte `CachePadded` alignment to `Shard`, `Driver`, `Hub::waiters`, `TableShard`, and `Workers` hot atomics; capped concurrent idle spinners (`(n / 2).clamp(1, 4)`) and worker-scaled default spin passes (`(64 / n).clamp(2, 16)`) to prevent 64-core spin storms; replaced per-steal `VecDeque` allocation with reusable `steal_buf`; replaced 3× `hub.waiters` mutex locks per `hub_wait` with an `AtomicUsize` fast path; batched connection ID allocation in 4096-ID thread-local blocks; wired `fire_budget(64)` into `epoll-eventloops` and `work_stealing`.
4. **`akio-http`**: guarded `DeadlineRegistry::register` `tick.fetch_min` with a relaxed load check and expanded to 64 128-byte-padded shards with O(1) tail pruning; replaced `Request::query_param` UTF-8 split with a byte loop; recycled `ReqCell` shell and `Request` allocations on `Detached::respond`.
5. **`akio-sys` & `akio-rs`**: added `set_tcp_user_timeout`, `listen_with_options`, and `Listener::{send_buffer, recv_buffer, tcp_user_timeout}` so per-loop `SO_REUSEPORT` listeners can configure socket buffer sizes and `TCP_USER_TIMEOUT` without falling back to single-FD `Listener::tcp_from_std`.
