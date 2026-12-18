# M15-T55: Event-loop memory optimization follow-up (ADR-233)

**Status: measured on `gpu51` under `quiet.sh` (one window, `2026-12-18 00:17:40–00:22:34` local,
120/120 rows, 118 clean, 2 `CONTENDED` excluded, 0 `CONTENDED_lost`, 0 errors; `akio-uring` 12/12
tests + `clippy --all-targets -- -D warnings` green; `/root/t55` cleaned). See
[report.md](report.md) for the numbers and decision (adopted; DEV-PLAN row `yes` / `yes`).**

## What changed (zero public API changes)

Following up on ADR-233 (`bench/results/event-loop-memory-2026-12-17`), three non-breaking
optimizations target the remaining event-loop memory footprint (`Request` stays unchanged because
its public fields require a breaking-change release, as ADR-233 noted):

1. **`LoopConn` / `Slot` shrinkage (`akio-epoll` 136 → 64 B [-53%, exact 1 cache line];
   `akio-uring` 160 → 80 B [-50%])**:
   - Fixes `q_hint` from `Option<u32>` (8 B, accidental tag overhead; also reverses `be4abef14`'s
     `parked: bool` spillover from 128 → 136 B on epoll) to `QHint(u32)` (`u32::MAX` = none, 4 B).
   - Packs connection boolean flags and side-map presence bits into `flags: u16` (2 B) and shrinks
     `lid` to `u16` (`0..65534` inline, `u16::MAX` = `NO_LISTENER`, `u16::MAX - 1` overflow map).
   - Removes `acceptor: Arc<dyn DynAcceptor>` (16 B) from `LoopConn`: server-accepted connections
     look up `self.ears[lid]` on shutdown; only dialed/unregistered-listener connections insert
     into `extra_acceptors`.
   - Moves cold/rare per-connection fields (`own_idle: IdleRule` 16 B, `write_timers: (TimerId,
     u64)` 16 B, `hs_timers: TimerId` 8 B, and `held_in: Vec<u8>` 8 B on io_uring) into loop-local
     `IdMap`s guarded by 1-bit presence flags in `LoopConn::flags` (zero map operations on the
     common path).
   - Replaces `Vec<Sqe>` in `akio-uring`'s `Loop::refresh` with a stack `[Option<Sqe>; 2]`.
   - Adds compile-time `size_of` assertions (`64 B` on epoll, `80 B` on io_uring).
2. **Lower incremental `BufGroup` floor (`akio-uring`, Linux 6.12+)**:
   - When `IOU_PBUF_RING_INC` (`incremental == true`) is active, starts and shrinks down to
     `LIVE_MIN_INC = 16` buffers (256 KiB/loop = 2 MiB across 8 loops, fitting inside each core's
     1 MiB L2 cache) instead of `LIVE_MIN = 64` (1 MiB/loop = 8 MiB across 8 loops), while still
     doubling dynamically (`16 → 32 → ... → 1024`) when a batch uses `>= live / 2` full buffers
     or hits `ENOBUFS`. Pre-6.12 kernels keep `LIVE_MIN = 64`.
3. **Compact crate-private `Params` (136 → 56 B) and `Ranges` (80 → 40 B) (`akio-http` `router`)**:
   - Implements the non-breaking half of ADR-233 item 5: stores up to 6 inline ranges as `(u16,
     u16)` (spilling cleanly for >6 params or >64 KiB paths) and boxes rare `ParamsExtra`
     (`spill`, `decoded`, `matched`), shrinking `Context` by 80 B on every request and `Box<Params>`
     on detached parameterized requests from a 144 B to a 64 B allocator chunk.

## What is compared

- **base** = `c2e27e561` (main before M15-T55).
- **opt** = this branch tree (`team/TM1/M15-T55`).
- Identical harness source (`crates/akio-http/examples/event-loop-mem-bench.rs`) compiled into both
  `base` and `opt`. Separate server (CPUs `0-3,8-11`, 8 loops) and client (CPUs `4-7,12-15`,
  always the `base` binary for 100% identical load generation) processes isolate server `RssAnon`,
  `VmRSS`, `VmHWM` (`/proc/<pid>/status`) and server CPU (`/proc/<pid>/stat`).

## Scenarios (5 rounds × 12 scenarios × 2 trees = 120 rows)

| Scenario | Backends | Conns / Window | What it measures |
|---|---|---|---|
| `*-idle-16k` | `io_uring`, `epoll` | 16,000 idle warmed conns (2,000/loop) | Pure server `RssAnon`, `VmRSS`, `VmHWM` (`LoopConn` + `IdMap` + `BufGroup`) |
| `*-async-8k` | `io_uring`, `epoll` | 8,192 conns × `GET /delay/10` (`/delay/:ms` + `ctx.after(10ms)`), 2.5 s | Throughput, server CPU, `RssAnon`, `VmHWM` (`LoopConn` + `BufGroup` + `Box<Params>`) |
| `*-baseline` | `io_uring`, `epoll` | 256 conns × `GET /plaintext`, 2 s | Throughput, server CPU, `RssAnon` |
| `*-pipelined` | `io_uring`, `epoll` | 256 conns × 16-deep pipelined `GET /plaintext`, 2 s | Throughput, server CPU, `RssAnon` |
| `*-params` | `io_uring`, `epoll` | 256 conns × `GET /users/42/posts/99`, 2 s | Parameterized route throughput, CPU, `RssAnon` (`Params` / `Ranges`) |
| `*-bulk-64k` | `io_uring`, `epoll` | 64 conns × 64 KiB `POST /echo`, 2 s | Heavy receive load verifying `BufGroup` growth from `LIVE_MIN_INC = 16` |

## Reproduce

```sh
bench/results/event-loop-memory-2026-12-17/tools/run.sh 5
bench/results/event-loop-memory-2026-12-17/tools/run.sh fetch
bench/results/event-loop-memory-2026-12-17/tools/run.sh clean
```
