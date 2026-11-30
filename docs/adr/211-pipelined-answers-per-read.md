# ADR-211: Pipelined answers share one buffer and one clock read per read

English | [简体中文](211-pipelined-answers-per-read.zh-CN.md)

Status: accepted (2026-11-30). Item 4 of the 2026-11-30 HttpArena report's follow-ups.

## Context

In the 2026-11-30 HttpArena run ([report](../../bench/results/httparena-2026-11-30/report.md)),
akio's `pipelined` profile (gcannon, 4096 connections, 16 requests per write, `GET /pipeline`
answered with `ok`) was 6.69M req/s under work stealing and 6.92M under event loops, against
viltrum's 9.37M (−26%). The report asked two questions: do the 16 answers to one read go out in
one write, and does a request still allocate?

Measured on the `akio-steal` image (`main` at `4eedcbd6`) on gpu51, at 6.5M req/s:

- **Writes.** `perf stat` over 5 seconds counted 2,014,976 `recvfrom` and 2,014,974 `writev`,
  with 16.6k `epoll_wait` and 1.7k `futex`: one read and one write per 16 requests. The loop corks
  a connection around `on_data` (ADR-104 for work stealing, the event loops before it), so the
  answers queue and the uncork writes them together. But each answer was its own queued buffer
  from akio-buf's pool, so the `writev` carried 16 iovecs, and the flush returned 16 buffers.
- **Allocations.** None. A counting global allocator measured 0 allocations per pipelined request
  in the steady state under both schedulings (ADR-081 and its follow-ups had removed them).
- **Where the time goes.** The kernel took 55.5% of the server's cycles (the `writev` path
  includes the loopback delivery to the client), akio 40.7%. The largest user symbol was
  `Response::encode` (5.2%), and within it the `Date` field read the clock for every answer:
  `clock_gettime` and the vDSO were about 2.5% of all cycles. Header parsing (`parse_request`,
  `fields`, `head`, `from_utf8` on values) was about 7%; `Session::process` and `dispatch` 6%.

So the write was already batched and nothing allocated. What was left per answer, and fixable
without changing the parser or the scheduling, was a buffer per answer in the queue and a clock
read per answer.

## Decision

1. **Small answers queued inside a callback share one buffer.** In `ConnInner::send_owned`, when
   the connection is corked (inside a loop callback, or by the application) and something is
   queued already, an owned buffer of at most 1 KiB is copied into the queue's tail and goes back
   to the pool at once. When the tail has no room and is itself small (at most 1 KiB: the
   callback's first answer, queued as it was), its bytes move into a new tail of at least 4 KiB
   (one akio-buf size class) together with the new ones, and its buffer goes back to the pool too.
   The first buffer of a callback is queued as it is, so a read with one request copies nothing:
   a first version that copied it as well measured 0.995× on `baseline`. Ring sends (ADR-106)
   already copied small buffers into the tail with `RING_COALESCE` / `RING_TAIL`; the `writev`
   path now does too. Only the `writev` path moves a small tail: under ring sends the kernel may
   be reading it.
   Datagram connections are excluded (each buffer is one datagram); larger buffers are queued
   uncopied. For 16 pipelined answers of 118 bytes: one queued chunk instead of 16, which ADR-207
   writes with one `send` instead of a `writev` of 16 iovecs. Each copied answer's encode buffer
   is the one the previous answer just returned to the pool, still in cache.
2. **One clock read per read for `Date`.** HTTP/1.1's `Session::read` holds a `DatePin` (an
   akio-http internal) for the requests of the read. Under it, the first answer reads the clock
   and the rest reuse the cached second. The answers of one read are produced within one callback,
   microseconds apart; a handler that ran long enough to cross a second (which rules §1 forbids
   on the loop) would stamp the earlier second. Answers produced elsewhere (on the logical pool,
   from a `Detached`, over HTTP/2 and HTTP/3) read the clock as before.

Nothing changes in the scheduling, the order of answers, backpressure (`max_queued_bytes` counts
the same bytes) or the syscalls. The test `crates/akio-http/tests/pipelined_allocs.rs` holds the
pipelined path at zero allocations per request under both schedulings.

## Alternatives

- **Encode the answer straight into the queue's tail.** Saves the copy and the pool round trip,
  but the response slot (`ConnInner::fill`) would have to lend its write state to the HTTP
  encoder across crates, and pipelined answers held behind a slow one (filled out of order) would
  need the old path anyway. The copy of ~120 bytes into a cached buffer costs less than what it
  removes.
- **Skip `from_utf8` on header names**, which `token` already restricted to ASCII. It needs
  `unsafe` in akio-ws's parser for about 1%; left for a parser pass.
- **Cache the `Date` per thread by a timer.** A timer would stand in for logic that is not about
  time, and a thread that sleeps would keep a stale value.

## Consequences

- Event loops get the same change: both are in the connection and HTTP/1.1 paths that every
  scheduling runs. Any protocol that sends several small owned buffers inside a callback now queues
  them in one buffer.
- A queued answer of at most 1 KiB behind another costs a copy into the tail. Sends that do not
  queue (the socket takes them at once, outside a callback) are unchanged.
- Measured (HttpArena with work stealing, 3 rounds against `main` at `6c62a356`): `pipelined`
  1.054× (1.049–1.058), `baseline` 0.995× (0.987–1.004; the same path measured 0.998–1.006 in an
  earlier run, so within noise). The rest of the gap to viltrum is in user space: per request the
  kernel's cost is the same, akio's user cycles about 2.1× viltrum's (header parsing, dispatch,
  encoding). Details in
  [BENCHMARKS](../BENCHMARKS.md#http11-pipelining-answers-per-read-adr-211-same-run-ab-2026-11-30).
- Measured under event loops (2026-12-01, HttpArena `akio-evloop` entry, `ab1ab533` against
  `76cb736f`, 3 rounds): `pipelined` 1.075× (1.073–1.082), `baseline` 0.998× (0.989–1.007, noise).
