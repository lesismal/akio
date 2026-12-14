# ADR-108: Client header/idle timeouts & cancel, server `on_gone`, live write timeout — Results (M15-T09)

Measured on **2026-12-14** on `gpu51` (`Linux 7.0.0-44-generic`, 16 CPUs, `AMD Ryzen 7 7800X3D 8-Core Processor`, commit `a06b07b4`) inside a single `/root/akio-bench/quiet.sh run` window (5 alternating rounds × 3 s per variant; 0 failures across all 120 runs). Raw rows are in [raw/rows.tsv](raw/rows.tsv), per-round logs in [raw/run.log](raw/run.log), host snapshot in [raw/env.txt](raw/env.txt), and median tables in [raw/summary.md](raw/summary.md).

## Summary of findings

Every hot-path mechanism introduced by [ADR-108](../../../docs/adr/108-client-timeouts-cancel-client-gone.md) is already well-optimized; no crate-level optimization is required:

- **HTTP/1 client `response_header_timeout` + `response_idle_timeout` (`deadline::Watch` relaxed store)**: essentially free — **0.9995×** (`+3 ns/req` CPU) on epoll 13 B, **0.988×** (`+37 ns/req` CPU) on io_uring 13 B, and **0.998×** (`−66 ns/req` CPU, within ±0.5% noise) on epoll 64 KiB (multiple body reads per response).
- **HTTP/1 client `CancelToken` (`cancel_with`, fresh token per request)**: adds **~129–157 ns/req** CPU (`0.978×` on epoll, `0.964×` on io_uring at ~300k req/s) for allocating `Arc<Mutex<TokenState>>` and registering the weak handle.
- **Live write timeout (`Live::set_write_timeout(Some(10s))` applied at run time)**: **zero measurable cost** — **0.998×** (`+1 ns/req`) on epoll and **0.995×** (`+4 ns/req`) on io_uring at 3.8–4.0M req/s pipelined.
- **HTTP/1 `ctx.on_gone` on pipelined requests (16×16)**: opting in costs **+83–88 ns/req** CPU (`0.860×` on epoll, `0.865×` on io_uring at 3.8–4.0M req/s) for `Arc<Hooks>` + boxed closure + `ConnInner::on_peer_gone` / `forget_peer_gone`.
- **HTTP/1 streamed-body serving (`session.rs` automatic `on_peer_gone` per streamed request)**: **0.995×** (`−11 ns/req`, within ±1% noise) against `BodyMode::Buffer` even on tiny 64 B uploads; adding `ctx.on_gone` on top is **0.987×** (`+109 ns/req`). At 64 KiB uploads, streaming (`1.049×`) and `streamed-on-gone` (`1.111×`) are faster and use 2.1–2.5% less CPU than buffering.
- **HTTP/2 `h2c` `ctx.on_gone`**: **0.999×** (`−10 ns/req` CPU, within noise at 330k req/s).
- **HTTP/3 `Gones::forget`**: the `AtomicBool` fast-path guard (`plain`: **834,048 req/s**, ±0.2%) avoids locking `Gones::map` when unused; opting into `ctx.on_gone` on every request (`794,183 req/s`, ±0.5%) is **0.952×** (−4.8%).

## Detailed tables (medians of 5 alternating rounds × 3 s)

### 1. HTTP/1 client (`client-bench`)

| Case | Variant | req/s (spread) | Ratio vs `none` | CPU ns/req (spread) | Δ CPU vs `none` |
|---|---|---:|---:|---:|---:|
| epoll, 13 B, c=64 | `none` | 295,347 (±2.6%) | 1.000× | 12,639 (±0.4%) | — |
| epoll, 13 B, c=64 | `hdr+idle` | 295,206 (±2.0%) | 1.000× | 12,642 (±0.4%) | +3 ns |
| epoll, 13 B, c=64 | `hdr+idle+cancel` | 288,730 (±2.1%) | 0.978× | 12,796 (±0.3%) | +157 ns |
| uring, 13 B, c=64 | `none` | 316,318 (±1.7%) | 1.000× | 11,472 (±0.3%) | — |
| uring, 13 B, c=64 | `hdr+idle` | 312,483 (±6.0%) | 0.988× | 11,509 (±2.1%) | +37 ns |
| uring, 13 B, c=64 | `hdr+idle+cancel` | 304,790 (±7.5%) | 0.964× | 11,601 (±1.6%) | +129 ns |
| epoll, 64 KiB, c=32 | `none` | 130,647 (±0.5%) | 1.000× | 30,240 (±0.5%) | — |
| epoll, 64 KiB, c=32 | `hdr+idle` | 130,333 (±0.4%) | 0.998× | 30,174 (±0.5%) | −66 ns |

### 2. HTTP/1 pipelined serving (`adr108-bench h1-pipeline`, 16 conns × depth 16, 2 threads)

| Case | Variant | req/s (spread) | Ratio vs `plain` | CPU ns/req (spread) | Δ CPU vs `plain` |
|---|---|---:|---:|---:|---:|
| epoll, 16×16 | `plain` | 3,767,261 (±0.5%) | 1.000× | 1,120 (±0.5%) | — |
| epoll, 16×16 | `write-timeout` | 3,758,418 (±0.8%) | 0.998× | 1,121 (±0.6%) | +1 ns |
| epoll, 16×16 | `on-gone` | 3,240,070 (±2.3%) | 0.860× | 1,208 (±1.7%) | +88 ns |
| uring, 16×16 | `plain` | 4,026,166 (±1.8%) | 1.000× | 1,116 (±2.2%) | — |
| uring, 16×16 | `write-timeout` | 4,007,107 (±3.4%) | 0.995× | 1,120 (±3.4%) | +4 ns |
| uring, 16×16 | `on-gone` | 3,480,785 (±1.6%) | 0.865× | 1,199 (±1.3%) | +83 ns |

### 3. HTTP/1 streamed-body serving (`adr108-bench h1-stream`, epoll, 16 conns, 2 threads)

| Case | Variant | req/s (spread) | Ratio vs `buffered` | CPU ns/req (spread) | Δ CPU vs `buffered` |
|---|---|---:|---:|---:|---:|
| epoll, 64 B / 64 B | `buffered` | 233,040 (±1.1%) | 1.000× | 20,098 (±1.1%) | — |
| epoll, 64 B / 64 B | `streamed` | 231,949 (±0.9%) | 0.995× | 20,087 (±1.6%) | −11 ns |
| epoll, 64 B / 64 B | `streamed-on-gone` | 229,913 (±1.2%) | 0.987× | 20,207 (±0.9%) | +109 ns |
| epoll, 64 KiB / 16 KiB | `buffered` | 153,936 (±2.3%) | 1.000× | 46,079 (±0.4%) | — |
| epoll, 64 KiB / 16 KiB | `streamed` | 161,496 (±4.3%) | 1.049× | 45,114 (±0.6%) | −965 ns |
| epoll, 64 KiB / 16 KiB | `streamed-on-gone` | 170,951 (±1.2%) | 1.111× | 44,911 (±1.2%) | −1,168 ns |

### 4. HTTP/2 `h2c` (`adr108-bench h2c`, epoll, c=64, 2 threads)

| Variant | req/s (spread) | Ratio vs `plain` | CPU ns/req (spread) | Δ CPU vs `plain` |
|---|---:|---:|---:|---:|
| `plain` | 329,900 (±1.2%) | 1.000× | 11,279 (±10.9%) | — |
| `on-gone` | 329,641 (±0.9%) | 0.999× | 11,269 (±10.2%) | −10 ns |

### 5. HTTP/3 (`quic-bench h3`, c=64)

| Variant | req/s (spread) | Ratio vs `plain` |
|---|---:|---:|
| `plain` (`Gones::any` atomic load) | 834,048 (±0.2%) | 1.000× |
| `on-gone` (`QB_H3_ON_GONE=1`) | 794,183 (±0.5%) | 0.952× |

## Notes

- All benchmarks ran in-process on loopback (same process for client and server), so CPU ns/req is total process user + system CPU divided by completed requests.
- `CancelToken` reuse across retries and active timeout/cancellation firing paths (error paths) were not benchmarked here (covered functionally by `akio-http/tests/client_cancel.rs`, `akio-http/tests/on_gone.rs`, `akio-h3/tests/on_gone.rs`, and `akio/tests/reload.rs`).
