# ADR-217: WebSocket echo under event loops; large queues bypass ring sends

English | [简体中文](217-event-loop-ws-echo-ring-direct.zh-CN.md)

Status: accepted (2026-12-01); Decision (2) superseded by ADR-220 (event loops default to io_uring).
Item 3 of the EventLoops follow-ups to the 2026-12-01 HttpArena
report.

## Context

In the 2026-12-01 HttpArena run ([report](../../bench/results/httparena-2026-12-01/report.md), §4),
akio's event-loop entry (`AKIO_DEFAULT_SCHEDULING=event-loops`, epoll) echoed WebSocket messages at
1.31M/s with 512 connections, against aegon's 1.50M (0.87). `echo-ws-pipeline` was at 0.88. ADR-207
had already cut the shared write path to one `send` per flush.

Profiled on gpu51 (gcannon `--ws`, 512 connections, 8 server CPUs, `perf stat` over 4 s under load):

| Server | msg/s | system calls in 4 s | kernel share of cycles |
|---|---:|---|---:|
| akio, event loops, epoll | 1.30M | 4.94M `recvfrom` + 4.94M `sendto`, 95k `epoll_wait` | 93.6% |
| akio, event loops, io_uring | 1.46M | 179k `io_uring_enter` | 93.8% |
| aegon (io_uring, multishot recv, ring sends) | 1.50M | 151k `io_uring_enter` | 96.3% |

With one small message per connection per round trip, epoll needs one `recvfrom` and one `sendto`
per message: the minimum for readiness I/O. All three servers burn the same cycles. With the SRSO
mitigations of this Zen 4 host, every syscall entry and exit is expensive (`entry_SYSRETQ_unsafe_stack`
was the top kernel symbol on epoll), so the difference is the number of kernel crossings, not
akio's user code (under 7% of the cycles). akio's io_uring backend already batches them like aegon
(multishot recv, ring sends: ADR-106), and the gap there is 2.7%.

A 3-round, 21-profile A/B of the same build on epoll against io_uring (both event loops) showed
io_uring ahead on `echo-ws` (1.07–1.12×), `echo-ws-pipeline` (1.05–1.12×), `baseline` (1.13×) and
`async` (1.36×), but **behind on `static-h2` (0.77–0.80×, with 4× the memory)**, and about 1% behind
on `json-tls` and `static-tls`.

The `static-h2` loss: TLS over HTTP/2, 32 streams per connection, compressed static files. A read
of 32 requests produces about 500 KB of ciphertext. `perf` at 256 connections: same cycles on both
backends, 790k req/s on epoll and 640k on io_uring, where `_copy_from_iter` (the kernel copying
the bytes into the socket) took 9.9% of the cycles against 4.5%, while moving fewer bytes, and RSS
was 470 MB against 160 MB. A ring send is submitted when the loop next enters the kernel, after
every connection of the batch ran. By then the 500 KB that one handler just encrypted, still in
the CPU's cache when it finished, has been pushed out by the other connections' answers, and the
kernel reads them back from memory. On epoll the `sendto` runs right after the handler.
`AKIO_URING_SENDS=write` (writes from the loop, no ring sends) confirmed it: `static-h2` 752k,
`_copy_from_iter` 4.4%; but `echo-ws` fell to 1.38M, since small messages then pay a syscall each.

## Decision

1. **A flush that finds at least 64 KiB queued writes it from the loop at once, even with ring
   sends** (`RING_DIRECT` in `akio_core::conn`). Below that, the flush describes a ring send as
   before. The rest of the ring send logic is unchanged: one send in flight per connection, a
   partial direct write leaves the remainder queued, `EAGAIN` arms the `POLLOUT` poll, and the next
   flush decides again by what is queued. 64 KiB is between what a batch of small answers queues
   (an `echo-ws-pipeline` read: well under 1 KiB) and what a large one does (`static-h2`: hundreds
   of KB); one syscall per 64 KiB or more costs less than reading the bytes back from memory.
2. **The library's default backend for event loops stays epoll.** After (1), io_uring is ahead or
   level on most profiles measured, but about 1% behind epoll on the TLS and HTTP/2 ones
   (`static-h2` 0.98–0.99×, `json-tls` and `static-tls` 0.99×, `baseline-h2` 0.99–1.00×) and on
   `echo-ws-limited` (0.99–1.00×). A default that changes per protocol is not worth that, and
   containers often refuse io_uring (seccomp, `memlock` limits), where the default would quietly
   fall back to epoll anyway. Applications that serve many small messages choose it with
   `.backend(Backend::IoUring(..))` or `AKIO_DEFAULT_BACKEND=uring`.
3. **The HttpArena event-loop entry runs on io_uring** (`AKIO_BACKEND=uring` in its image). With
   (1), that closes the WebSocket gap and costs about 1% on the TLS profiles.

Work stealing is not touched: its connections never use ring sends (`io_uring` always runs event
loops), so (1) changes nothing there.

## Consequences

- Same-run HttpArena A/B, 3 rounds in rotating order (`main` at `478f3d34`). Against `main` on
  io_uring, the change gives `static-h2` 1.22× (256 connections) and 1.27× (1024), and is within
  ±1% on the other 18 profile and connection-count cases measured. Against `main` on epoll (the
  entry before this ADR), the event-loop entry gives:
  - `echo-ws` 1.12× (512c, 1.31M → 1.46M, 0.97 of aegon's 1.50M), 1.11× (4096c), 1.06× (16384c).
  - `echo-ws-pipeline` 1.12× (512c), 1.10× (4096c), 1.06× (16384c).
  - `baseline` 1.13×, `pipelined` 1.06×, `async` 1.35×, `json-comp` 1.04×.
  - `static-h2` 0.98–0.99×, `json-tls` and `static-tls` 0.99×, `baseline-h2` 0.99×,
    `echo-ws-limited` 0.99–1.00×.
- Under work stealing the change is a no-op (see the work-stealing rows in BENCHMARKS).
- Large answers on io_uring now cost one `send` from the loop each, as on epoll. A loop that
  queues large answers for many connections makes that many syscalls; that is the price of copying
  the bytes while they are in cache, and at 64 KiB per call it is small against the copy.
- The test `a_large_queue_is_written_now_with_ring_sends` in `akio-core` holds both sides of the
  threshold.

## Alternatives considered

- **Make io_uring the default for event loops.** Rejected for now; see Decision (2).
- **Submit the ring send immediately for a large queue** (an `io_uring_enter` per large flush).
  The same syscall as a `send`, plus a completion to handle; no gain.
- **`SEND_ZC` for large sends.** Measured earlier (BENCHMARKS, "io_uring features evaluation") and
  not used; a zero-copy send would not read the bytes back through the cache, but it adds a second
  completion per send and holds the buffers until the peer acknowledges them.
- **Reduce epoll's syscalls for small messages.** One `recvfrom` and one `sendto` per message is
  already the minimum for readiness I/O; only a completion API batches across connections.

Details in [BENCHMARKS](../BENCHMARKS.md#websocket-echo-under-event-loops-adr-217-same-run-ab-2026-12-01).
