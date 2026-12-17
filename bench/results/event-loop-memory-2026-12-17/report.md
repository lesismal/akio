# M15-T55: Event-loop memory optimization follow-up (ADR-233)

**Decision: adopted; DEV-PLAN row `yes` / `yes`.**
Three non-breaking optimizations (`LoopConn` / `Slot` **136 → 64 B** on `akio-epoll` and
**160 → 80 B** on `akio-uring`, incremental `BufGroup` floor **64 → 16** on Linux 6.12+, and
crate-private `Params` **136 → 56 B** / `Ranges` **80 → 40 B** in `akio-http`) cut server
anonymous memory (`RssAnon`) by **`-7.88 MiB` (`-31.3%`)** in `io_uring` `async` (8k conns),
**`-6.00 to -6.02 MiB` (`-56.9% to -59.3%`)** in `io_uring` `baseline` / `pipelined` / `params`,
**`-2.24 MiB` (`-11.3%`)** in `epoll` `idle` (16k conns), **`-1.75 MiB` (`-10.1%`)** in `epoll`
`async` (8k conns), and **`-1.72 MiB` (`-7.8%`)** in `io_uring` `idle` (16k conns), while
**improving** pipelined throughput by **`+2.2%`** on `io_uring` (`9.84M → 10.06M req/s`) and
**`+2.0%`** on `epoll` (`9.19M → 9.37M req/s`) and **`+1.4%`** on `epoll` 64 KiB bulk upload,
with zero throughput regressions across all 10 active scenarios. `Request` remains unchanged
(breaking public-field change, deferred by ADR-233).

## What changed (zero public API changes)

1. **Smaller `LoopConn` / `Slot` (`akio-epoll` 136 → 64 B [-53%, exact 1 cache line];
   `akio-uring` 160 → 80 B [-50%])**:
   - Replaced `q_hint: Option<u32>` (8 B, accidental tag overhead; also reversed `be4abef14`'s
     `parked: bool` spillover from 128 → 136 B on `akio-epoll`) with `QHint(u32)` (`u32::MAX` =
     none, 4 B).
   - Packed connection boolean flags and cold-map presence bits into `flags: u16` (2 B) and shrunk
     `lid` to `u16` (`0..65534` inline, `u16::MAX` = `NO_LISTENER`, `u16::MAX - 1` overflow map).
   - Removed `acceptor: Arc<dyn DynAcceptor>` (16 B) from `LoopConn`: server-accepted connections
     look up `self.ears[lid]` on shutdown; only dialed/unregistered-listener connections insert
     into `extra_acceptors`.
   - Moved cold/rare per-connection fields (`own_idle: IdleRule` 16 B, `write_timers: (TimerId,
     u64)` 16 B, `hs_timers: TimerId` 8 B, plus `held_in: Vec<u8>` 8 B on `io_uring`) into
     loop-local `IdMap`s guarded by 1-bit presence flags in `LoopConn::flags` (zero map operations
     on the common path).
   - Replaced `Vec<Sqe>` in `akio-uring`'s `Loop::refresh` with stack `[Option<Sqe>; 2]`.
   - Added compile-time 64-bit `size_of` assertions (`64 B` epoll, `80 B` io_uring).
2. **Lower incremental `BufGroup` floor (`akio-uring`, Linux 6.12+)**:
   - Under `IOU_PBUF_RING_INC` (`incremental == true`), starts and shrinks down to
     `LIVE_MIN_INC = 16` buffers (256 KiB/loop = 2 MiB across 8 loops, fitting inside 25% of each
     Ryzen 7800X3D core's 1 MiB L2 cache) instead of `LIVE_MIN = 64` (1 MiB/loop = 8 MiB across
     8 loops), while still doubling dynamically (`16 → 32 → ... → 1024`) when a batch consumes
     `>= live / 2` full buffers or hits `ENOBUFS`. Pre-6.12 kernels keep `LIVE_MIN = 64`.
3. **Compact crate-private `Params` (136 → 56 B) and `Ranges` (80 → 40 B) (`akio-http` `router`)**:
   - Implements the non-breaking half of ADR-233 item 5: stores up to 6 inline ranges as
     `(u16, u16)` (spilling losslessly for >6 params or >64 KiB paths) and boxes rare
     `ParamsExtra` (`spill`, `decoded`, `matched`), saving 80 B on `Context` per request and
     shrinking `Box<Params>` on detached parameterized requests from a 144 B to a 64 B allocator
     chunk (compile-time assertions `40 B` / `56 B`).

## How it was measured

- **Commits**: `base` = `c2e27e561` (`c2e27e561e62778cded37bed07403e6cb5004582`, main before
  M15-T55); `opt` = `3b8106007` (branch tree). Identical harness source
  (`crates/akio-http/examples/event-loop-mem-bench.rs`) compiled into both `base` and `opt`.
- **Linux verification on `gpu51`**: `cargo clippy -p akio-uring -p akio-epoll --all-targets -- -D
  warnings` clean; `cargo test -p akio-uring` passed `12/12` (including `incremental_buffers_take_reads_one_after_the_other` verifying `g.live == 16` on Linux 7.0 and `buf_group_incremental_circulation_floor`).
- **Host & topology**: `gpu51` (AMD Ryzen 7 7800X3D 8-core / 16-thread, Linux `7.0.0-44-generic`,
  `rustc 1.100.0`). Single `quiet.sh` window (`2026-12-18 00:17:40–00:22:34` local / `2026-12-17
  16:17:40–16:22:34` UTC), 5 rounds × 12 scenarios × 2 trees = `120` rows, rotating order. Server
  runs 8 event loops pinned to CPUs `0-3,8-11`; load client is ALWAYS the `base` binary pinned to
  CPUs `4-7,12-15` (100% identical load generation and isolated server `/proc/<pid>/status`
  `RssAnon` / `VmHWM` and `/proc/<pid>/stat` CPU).
- **Hygiene**: `120/120` rows written (`ALLDONE=yes`, `STOP=no`, `0` failed, `0` retries, `0`
  errors), `118` clean (`n = 4–5` per cell), `2` `CONTENDED` excluded, `0` `CONTENDED_lost`
  (`quiet.state` present `120/120`, `fit-llm.service` active `0/120`, `qwen4.service` active
  `120/120`). Post-run host state (`raw/host-after-clean.txt`): `/root/t55` removed
  (`t55=absent`), `quiet=absent`, services restoring (`qwen4`/`gnome-remote-desktop` active,
  `fit-llm` activating), `/` `48 GiB` free.

## Throughput and server CPU

| Scenario | n (base/opt) | base (req/s) | opt (req/s) | opt/base ratio of medians | opt/base same-round median (min-max) | server CPU us/req base / opt |
|---|---:|---:|---:|---:|---|---|
| io_uring async 8k conns /delay/10 (req/s) | 5/5 | 500,088 (496,926-501,017) | 499,832 (497,965-501,569) | 0.999 | 1.002 (0.998-1.003) | 6.86 / 6.86 |
| epoll async 8k conns /delay/10 (req/s) | 5/5 | 538,681 (538,055-544,920) | 543,149 (540,691-544,004) | 1.008 | 1.007 (0.997-1.010) | 7.29 / 7.21 |
| io_uring baseline GET /plaintext (req/s) | 5/5 | 1,144,548 (1,143,408-1,146,680) | 1,145,541 (1,122,926-1,148,227) | 1.001 | 1.001 (0.982-1.004) | 6.87 / 6.84 |
| epoll baseline GET /plaintext (req/s) | 5/5 | 1,072,035 (1,063,976-1,081,020) | 1,076,879 (1,059,003-1,088,512) | 1.005 | 1.005 (0.995-1.014) | 7.41 / 7.37 |
| io_uring pipelined x16 GET /plaintext (req/s) | 5/4 | 9,836,712 (9,811,237-9,918,667) | 10,057,166 (9,964,457-10,214,964) | 1.022 | 1.021 (1.008-1.039) | 0.81 / 0.79 |
| epoll pipelined x16 GET /plaintext (req/s) | 4/5 | 9,187,418 (9,149,663-9,195,653) | 9,371,086 (9,210,546-9,445,738) | 1.020 | 1.022 (1.002-1.028) | 0.87 / 0.85 |
| io_uring params GET /users/:uid/posts/:pid (req/s) | 5/5 | 1,147,168 (1,138,354-1,153,180) | 1,145,481 (1,138,988-1,154,506) | 0.999 | 1.001 (0.996-1.003) | 6.88 / 6.89 |
| epoll params GET /users/:uid/posts/:pid (req/s) | 5/5 | 1,060,946 (1,047,253-1,065,304) | 1,062,486 (1,053,614-1,067,648) | 1.001 | 1.001 (0.997-1.017) | 7.49 / 7.50 |
| io_uring bulk 64 KiB POST /echo (req/s) | 5/5 | 384,097 (369,548-389,353) | 385,175 (372,609-387,432) | 1.003 | 0.995 (0.970-1.044) | 20.73 / 20.66 |
| epoll bulk 64 KiB POST /echo (req/s) | 5/5 | 420,459 (419,102-423,493) | 426,366 (425,362-430,690) | 1.014 | 1.015 (1.007-1.023) | 18.40 / 18.00 |

## Server anonymous memory (`RssAnon`) and peak RSS (`VmHWM`)

| Scenario | n (base/opt) | base RssAnon (KiB) | opt RssAnon (KiB) | delta RssAnon (MiB) | base VmHWM (KiB) | opt VmHWM (KiB) | delta VmHWM (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|
| io_uring idle 16k conns (RssAnon KiB) | 5/5 | 22,472 (22,468-22,504) | 20,712 (20,704-20,732) | -1.72 | 27,880 (27,824-27,916) | 26,108 (26,028-26,172) | -1.73 |
| epoll idle 16k conns (RssAnon KiB) | 5/5 | 20,296 (20,292-20,300) | 18,000 (17,992-18,004) | -2.24 | 24,628 (24,592-24,660) | 22,284 (22,208-22,296) | -2.29 |
| io_uring async 8k conns /delay/10 (req/s) | 5/5 | 25,816 (25,776-25,836) | 17,744 (17,692-17,872) | -7.88 | 31,108 (31,076-31,264) | 23,048 (22,984-23,244) | -7.87 |
| epoll async 8k conns /delay/10 (req/s) | 5/5 | 17,700 (17,680-17,732) | 15,908 (15,860-15,936) | -1.75 | 21,884 (21,860-22,032) | 20,076 (20,028-20,152) | -1.77 |
| io_uring baseline GET /plaintext (req/s) | 5/5 | 10,400 (10,376-10,404) | 4,252 (4,220-4,264) | -6.00 | 15,816 (15,752-15,848) | 9,636 (9,540-9,692) | -6.04 |
| epoll baseline GET /plaintext (req/s) | 5/5 | 1,524 (1,520-1,528) | 1,492 (1,492-1,496) | -0.03 | 5,772 (5,716-5,844) | 5,784 (5,644-5,840) | +0.01 |
| io_uring pipelined x16 GET /plaintext (req/s) | 5/4 | 10,820 (10,816-10,832) | 4,664 (4,656-4,668) | -6.01 | 16,188 (16,152-16,272) | 10,096 (9,960-10,104) | -5.95 |
| epoll pipelined x16 GET /plaintext (req/s) | 4/5 | 1,564 (1,564-1,568) | 1,528 (1,524-1,540) | -0.04 | 5,824 (5,768-5,884) | 5,824 (5,788-5,892) | +0.00 |
| io_uring params GET /users/:uid/posts/:pid (req/s) | 5/5 | 10,396 (10,392-10,416) | 4,236 (4,196-4,252) | -6.02 | 15,752 (15,740-15,860) | 9,636 (9,564-9,732) | -5.97 |
| epoll params GET /users/:uid/posts/:pid (req/s) | 5/5 | 1,532 (1,528-1,536) | 1,492 (1,484-1,496) | -0.04 | 5,796 (5,736-5,868) | 5,836 (5,728-5,980) | +0.04 |
| io_uring bulk 64 KiB POST /echo (req/s) | 5/5 | 18,088 (16,604-18,928) | 18,908 (18,436-19,496) | +0.80 | 23,660 (22,328-24,600) | 24,544 (23,828-24,876) | +0.86 |
| epoll bulk 64 KiB POST /echo (req/s) | 5/5 | 2,540 (2,472-2,664) | 2,612 (2,476-2,724) | +0.07 | 6,872 (6,708-6,980) | 6,908 (6,772-7,148) | +0.04 |

## Analysis

- **Exact match to structural savings**:
  - **`LIVE_MIN_INC = 16` (Linux 6.12+)**: `(64 - 16) × 16 KiB × 8 loops = 6.00 MiB`. Measured
    `io_uring` `RssAnon` drops by **`-6.00 MiB`** (`baseline`), **`-6.01 MiB`** (`pipelined`), and
    **`-6.02 MiB`** (`params`), cutting active `io_uring` server anonymous memory by **57–59%**.
  - **`LoopConn` / `Slot` shrinkage (`136 → 64 B` epoll, `160 → 80 B` io_uring)**: at 16,000 idle
    connections across 8 loops (2,000/loop → 4,096 `IdMap` buckets/loop = 32,768 buckets), epoll's
    `RssAnon` drops by **`-2.24 MiB` (`-11.3%`)** (matches `32,768 × 72 B = 2.25 MiB` to the
    kilobyte) and io_uring's drops by **`-1.72 MiB` (`-7.8%`)** (in `idle-16k` each connection
    sends a single 70 B request so only ~9 incremental buffers/loop are touched in both builds,
    isolating the `LoopConn` `IdMap` savings cleanly).
  - **Combined effect in `async` 8k conns (`/delay/:ms` + `ctx.after(10ms)`)**: `io_uring` drops
    **`-7.88 MiB` (`-31.3%`, `25.8 → 17.7 MiB`)** (`-6.00 MiB` from `LIVE_MIN_INC=16` plus
    `-1.88 MiB` from `LoopConn` + compact `Box<Params>` 144 → 64 B chunks) and `epoll` drops
    **`-1.75 MiB` (`-10.1%`, `17.7 → 15.9 MiB`)** (`LoopConn` + `Box<Params>`).
  - **Dynamic growth under 64 KiB bulk upload (`io_uring` `bulk-64k`)**: `BufGroup` grew cleanly
    from `16` to match the 64 KiB receive bursts with zero throughput cost (`384.1k → 385.2k
    req/s`, `1.003×`, CPU `20.73 → 20.66 µs/req`); `RssAnon` ranges overlapped (`16.6–18.9` vs
    `18.4–19.5 MiB`, `+0.80 MiB` median depending on which loops crossed a doubling threshold).
- **Throughput gains**:
  - `pipelined x16` improved in every clean pair on BOTH backends: **`+2.2%`** on `io_uring`
    (`9.84M → 10.06M req/s`, paired `1.021 [1.008–1.039]`, CPU `0.81 → 0.79 µs/req`) and
    **`+2.0%`** on `epoll` (`9.19M → 9.37M req/s`, paired `1.022 [1.002–1.028]`, CPU
    `0.87 → 0.85 µs/req`) from 80 B smaller `Context` (compact `Params`), 64/80 B `LoopConn`
    cache-line density, and 4× smaller L2 receive working set on `io_uring`.
  - `epoll` `bulk-64k` improved **`+1.4%`** (`420.5k → 426.4k req/s`, paired `1.015 [1.007–1.023]`,
    CPU `18.40 → 18.00 µs/req`), and `epoll` `async-8k` improved **`+0.8%`** (`538.7k → 543.1k
    req/s`, paired `1.007`). All remaining cells stayed level (`0.999–1.005×`).

## Hygiene and contention

| Scenario | rows (base/opt) | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED (base/opt) | CONTENDED_lost (base/opt) | errors |
|---|---|---:|---:|---:|---:|---:|---|---|---:|
| io_uring idle 16k conns (RssAnon KiB) | 5/5 | 0.0-49.5 | 0.0-10.0 | 10/10 | 0/10 | 10/10 | 0/0 | 0/0 | 0 |
| epoll idle 16k conns (RssAnon KiB) | 5/5 | 0.0-29.5 | 0.0-0.0 | 10/10 | 0/10 | 10/10 | 0/0 | 0/0 | 0 |
| io_uring async 8k conns /delay/10 (req/s) | 5/5 | 6.0-23.9 | 0.0-3.0 | 10/10 | 0/10 | 10/10 | 0/0 | 0/0 | 0 |
| epoll async 8k conns /delay/10 (req/s) | 5/5 | 3.0-23.8 | 0.0-0.0 | 10/10 | 0/10 | 10/10 | 0/0 | 0/0 | 0 |
| io_uring baseline GET /plaintext (req/s) | 5/5 | 0.0-15.8 | 0.0-0.0 | 10/10 | 0/10 | 10/10 | 0/0 | 0/0 | 0 |
| epoll baseline GET /plaintext (req/s) | 5/5 | 7.9-19.8 | -23392.6-4.0 | 10/10 | 0/10 | 10/10 | 0/0 | 0/0 | 0 |
| io_uring pipelined x16 GET /plaintext (req/s) | 5/5 | 0.0-19.8 | 0.0-23420.4 | 10/10 | 0/10 | 10/10 | 0/1 | 0/0 | 0 |
| epoll pipelined x16 GET /plaintext (req/s) | 5/5 | 0.0-55.3 | 0.0-0.0 | 10/10 | 0/10 | 10/10 | 1/0 | 0/0 | 0 |
| io_uring params GET /users/:uid/posts/:pid (req/s) | 5/5 | 0.0-19.8 | 0.0-3.9 | 10/10 | 0/10 | 10/10 | 0/0 | 0/0 | 0 |
| epoll params GET /users/:uid/posts/:pid (req/s) | 5/5 | 0.0-23.7 | 0.0-4.0 | 10/10 | 0/10 | 10/10 | 0/0 | 0/0 | 0 |
| io_uring bulk 64 KiB POST /echo (req/s) | 5/5 | 0.0-19.9 | 0.0-0.0 | 10/10 | 0/10 | 10/10 | 0/0 | 0/0 | 0 |
| epoll bulk 64 KiB POST /echo (req/s) | 5/5 | 0.0-27.9 | 0.0-0.0 | 10/10 | 0/10 | 10/10 | 0/0 | 0/0 | 0 |

Excluded `CONTENDED` rows (2 of 120; kept in `raw/rows.tsv`):
- Round 3 `opt` `uring-pipelined`: `strata=23420.4 ms/s`, `other=4.0 ms/s` (`10,064,330 req/s`).
  Right before it, round 3 `opt` `epoll-baseline` saw `strata=-23392.6 ms/s`, `other=7.9 ms/s`
  from a `strata` PID exiting/restarting across the `/proc` snapshot.
- Round 3 `base` `epoll-pipelined`: `other=55.3 ms/s`, `strata=0.0 ms/s` (`9,087,877 req/s`).

## Not measured / Left open

- **Breaking `Request` shrinkage** (ADR-233 item 5: `peer`/`local` 64 B and rare fields
  `trailers`/`protocol`/`peer_certificates`/`absolute` ~104 B behind accessors, ~160 B per waiting
  request): requires a breaking-change release because `Request`'s fields are public.
- Pre-6.12 non-incremental Linux kernels (`LIVE_MIN` remains `64` there by design), 32,000+
  connections in HttpArena cgroups, TLS / kTLS / HTTP/2 / HTTP/3 / WebSocket, work-stealing
  scheduling, `aarch64`, and real networks.
