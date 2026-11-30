# ADR-210: Where an idle server's memory goes, and a worker's read buffer allocated on first read

English | [简体中文](210-resident-memory.zh-CN.md)

Status: accepted (2026-11-30). Item 7 of the 2026-11-30 HttpArena report
([bench/results/httparena-2026-11-30](../../bench/results/httparena-2026-11-30/report.md), section 7).

## Context

In the 2026-11-30 HttpArena run, akio's entry (work stealing) peaked at 91 MiB at `latency-10k` (1024
connections, 10k requests/s, almost idle) and at 139 MiB at `baseline` with 4096 connections.
viltrum peaked at 11 and 40 MiB, and fib at 38 MiB. The entry has five listeners: HTTP/1.1 and
h2c, TLS HTTP/1.1, TLS HTTP/2, and QUIC. Each listener had `.threads(8)`, so on 8 CPUs it ran
42 threads, and it used mimalloc. The report asked how much of this belongs to akio-buf's pools,
the per-listener and per-worker preallocations, QUIC state, thread stacks, and the allocator.

We measured on gpu51 with the entry's image (`httparena-akio-steal`, akio `4eedcbd6`, work
stealing, cpuset `0-3,8-11`). The container's cgroup `memory.stat` and the process's
`AnonHugePages` were sampled every 0.5 s during HttpArena's own runs.

| | anon | of it huge pages | sock | threads |
|---|---:|---:|---:|---:|
| Idle | 77 MiB | 76 MiB | 0 | 42 |
| Idle, `MIMALLOC_ALLOW_THP=0` | 7 MiB | 0 | 0 | 42 |
| `baseline` 4096c | 81–86 MiB | 70–80 MiB | 15 MiB | 42 |
| `baseline` 4096c, THP off, TCP listeners sharing a group | 11–13 MiB | 0 | 15 MiB | 18 |

- **mimalloc's huge pages are most of it.** mimalloc 3.3 (the `mimalloc` crate 0.1) has
  `allow_thp` on by default. It marks its 1 GiB arena `MADV_HUGEPAGE`, and gpu51's kernel has
  THP in `madvise` mode. Each thread's first allocations then fault in whole 2 MiB pages: 76 MiB
  of huge pages held about 6 MiB of heap. Thread count multiplies this, since each thread's heap
  takes pages of its own.
- **Threads.** The entry's `.threads(threads)` on every listener gave each TCP listener its own
  group of 8 workers (ADR-130: an explicit count opts out of sharing). That is 32 TCP workers
  plus 8 QUIC threads, most of them never running a round in a given test. Thread stacks are a
  small part of `anon` (all of akio's heap with stacks is about 6 MiB).
- **Per-worker preallocations.** Each work-stealing worker allocated its 64 KiB read buffer
  (`Config::read_buffer`) when it started. With a THP-backed heap that also faulted in the huge
  page around it, read or not.
- **akio-buf's pools and QUIC state** are within the 6 MiB of heap at idle. The pools fill only
  as connections send (ADR-190 bounds them), and the QUIC listener holds no per-peer state with
  no peers.
- **Socket buffers** (15 MiB at 4096 connections on loopback) are the kernel's, but count in the
  container's memory.
- **Allocator retention.** After the JSON profiles, `anon` stays at its peak (62 MiB with THP
  off) after the load ends, through the next profile's idle start. Idle workers do not call into
  the allocator, which keeps what was freed.

## Decision

1. **A work-stealing worker allocates its read buffer at its first read**, not when it starts.
   `RConn::read` already resized the buffer to the live `read_buffer` (ADR-108), so starting with
   an empty buffer changes only when it is allocated. Event loops keep allocating at start. The
   EventLoops batch can make the same change in `reactor.rs`, where the read path does not yet
   check the size on every read.
2. **No allocator policy in akio.** akio does not choose the global allocator, so it neither turns
   THP off nor calls `mi_collect` on idle. The performance guide gets a section on resident memory
   (book, `performance.md` section 9) explaining the THP effect and how to check it
   (`AnonHugePages`). It also corrects the threads section, which still said every listener gets
   one thread per core: since ADR-130, listeners share a group.
3. **The HttpArena entry** drops `.threads(threads)` on its TCP listeners and sets the engine's
   `io_threads` instead, so the four TCP listeners share one group (42 threads → 18). Its image
   sets `MIMALLOC_ALLOW_THP=0`
   ([bench/results/httparena-ws-memory-2026-11-30/tools](../../bench/results/httparena-ws-memory-2026-11-30/tools)).

The work-stealing scheduling itself is unchanged: the same workers, queues, stealing and drivers.

Not done:
- **Lazy or shared akio-buf pools.** They are already empty until used and bounded per thread
  (ADR-190), so there was nothing to save at idle.
- **Releasing caches when a worker parks.** A worker parks thousands of times a second at 10k
  requests/s, so freeing on every park would cost allocations on the hot path. "Idle for long"
  would need a timer, and timers here would only stand in for the missing signal.
- **QUIC on the shared group.** UDP listeners have their own loop type (ADR-130).

## Consequences

Three rounds of HttpArena's `benchmark.sh` on gpu51, the six variants rotated within each round,
each round alone under `quiet.sh run`. Peak memory is HttpArena's `docker stats` sampling; each
cell is the median of the three rounds' best runs:

| Profile | as run | THP off | shared group | both | lazy buffer | all three |
|---|---:|---:|---:|---:|---:|---:|
| latency-10k 1024c, MiB | 87 | 17 | 71 | 14 | 75 | **14** |
| baseline 4096c, MiB | 130 | 50 | 111 | 47 | 115 | **47** |
| json-comp 4096c, MiB | 155 | 54 | 134 | 53 | 143 | **52** |
| json-comp 16384c, MiB | 278 | 148 | 289 | 160 | 272 | **163** |
| json-tls 4096c, MiB | 186 | 99 | 168 | 95 | 184 | **99** |
| async 32000c, MiB | 418 | 308 | 414 | 298 | 417 | **306** |

Throughput relative to "as run": baseline 0.991–0.996 across the variants, json-comp 4096c
0.989–1.015, json-comp 16384c 1.004–1.020, json-tls 1.023–1.035, async 0.987–1.005, and
latency-10k met its rate in all of them. Each variant's three rounds span about as much
(baseline "as run" 1.027–1.034M). The lazy buffer alone, akio's only code change, saves 12 MiB at
idle and 15 MiB at `baseline` while the heap is THP-backed, and nothing measurable without THP.

- The entry is now level with viltrum's 11 MiB idle and 40 MiB at 4096 connections in order of
  magnitude (14 and 47 MiB). What is left at 4096 connections is mostly socket buffers (15 MiB)
  and about 12 MiB of heap.
- Users of mimalloc 3 on hosts with THP in `madvise` mode see the same effect in any
  many-threaded program; the guide says how to check it.

## Verification

- `cargo test -p akio` under `AKIO_DEFAULT_SCHEDULING=work-stealing` (macOS, kqueue): 41 test
  binaries pass. Linux workspace tests on gpu51 under work stealing, event loops and io_uring.
- Measurements: [bench/results/httparena-ws-memory-2026-11-30](../../bench/results/httparena-ws-memory-2026-11-30)
  (`raw/rows.txt`: per-round best runs; `raw/logs.tar.gz`: logs and cgroup samples, `*.mem`).
