# ADR-229: HttpArena `async` at 32000 connections: a boxed `Finish` only when it holds something, one `Date` reading per batch of timers

English | [简体中文](229-async-32k.zh-CN.md)

Status: accepted (2026-12-03). HttpArena 2026-12-02 rerun, `async` 32000c.

## Context

In the 2026-12-02 HttpArena rerun (`bench/results/httparena-2026-12-02/report.md`, section 3),
akio's event-loop entry reached 0.927 of viltrum's 877k requests/s in `async`: 32000
connections, each request answered 10 ms later (`GET /delay/10`). It ran at 772% CPU on
io_uring, and its cgroup peaked at 327 MiB against viltrum's 224 MiB. The entry answers with
`ctx.after(10ms, |d| d.respond(..))`: a loop timer, a detached context, and the response encoded
into the send queue (ADR-223).

Profiles on gpu51 under `quiet.sh` (HttpArena's script, server on CPUs 0-3,8-11, `perf stat` for
5 s and `perf record` for 3 s while the load runs; main, both backends, and viltrum):

| | io_uring | epoll | viltrum |
|---|---:|---:|---:|
| req/s while profiled | 740k | 638k | 797k |
| cycles per request | 51.7K | 61.6K | 49.1K |
| kernel cycles per request | 43.3K | 51.5K | 43.3K |
| user cycles per request (akio + libc + vdso) | 8.4K | 10.1K | 5.8K |
| system calls per request | 1.09 | 2.0 | 1.95 |

All three run the server CPUs at about 100%: the rate is set by cycles per request.

- **io_uring.** The kernel's share equals viltrum's. The gap is about 2.6K user cycles per
  request, spread thin. No symbol is above 1.2% of the samples. Above 0.3%:
  - `Session::on_data`, `process`, `dispatch` and the router;
  - `ConnInner::send_owned`;
  - `Response::with_body` and `encode`;
  - `Context::detach`, `Detached::respond` and `Out::deliver`, plus the drop of `Finish`;
  - `timer::fire`;
  - the clock: about 0.5% in the vdso's `clock_gettime`, 0.2% in `Timespec::sub_timespec`, and
    `read_tsc`.
- **epoll.** Same syscall count as viltrum (a `recv` and a `send` per request), but 8.2K more
  kernel cycles per request. The extra is not in epoll itself. It is spread over the per-packet
  TCP and netfilter paths: `tcp_v4_rcv`, `aa_inet_msg_perm`, `__tcp_transmit_skb`, conntrack,
  `tcp_data_queue`. These are extra segments, which follow from the latency, not from akio's
  writes (Addendum).
- **Memory.** The cgroup's kernel and socket memory are about the same as viltrum's. The gap is
  anonymous memory, akio's own: about 115 MiB on io_uring and 78 MiB on epoll at the peak. It
  splits into:
  - **io_uring provided buffers.** 1024 × 16 KiB per loop, each with its first page touched by a
    receive: about 4 MiB resident per loop, 32 MiB for 8 loops. epoll has none of it.
  - **Heap per connection.** Measured with a counting allocator over the entry's handler on a
    local loop: about 1.3 KiB for an idle keep-alive connection. That is the loop's connection
    entry, `ConnInner`, the HTTP session and its read buffer state. Each request waiting for its
    timer adds about 0.95 KiB: the request, its parameters, the detached context, the timer job
    and the inline `Finish`. With 32000 requests waiting, that is about 30 MiB.

`Detached` carried a `Finish` inline: about 200 bytes holding the response's filters, extra
fields, the `Date`/`Server` choice, a tracing span, the request's async tasks and the observer.
For a plain handler every field is empty. Yet the 200 bytes were moved into the timer job, held
for 10 ms, moved back out, and dropped field by field. The `Date` field was formatted from a
fresh `SystemTime::now()` for every response sent outside a read. A read pins the clock for its
requests (ADR-215), but a timer's response is not sent inside a read.

## Decision

1. **`Finish` boxed, only when it holds something** (akio-http `context`). `Detached.fin` is now
   `Option<Box<Finish>>`. `detach()` boxes the finish only when one of its fields is set. It may
   be set by filters, extra fields, a started response, a time header, a span, async tasks, or an
   observer. `respond` and `stream_response` take it back, or start from `Finish::new()` when it
   is absent. A plain detached request is about 200 bytes smaller while it waits, and the bytes
   moved at detach and respond shrink by the same amount. A request with filters or a span pays
   one allocation, as rare as those features are.
2. **One `Date` reading per batch of loop timers** (akio-core `timer`, akio-http `message`).
   `timer::fire` numbers each batch of due timers it runs on a thread. The new hidden
   `timer::firing()` returns the running batch's number, or 0 outside one. `with_http_date`
   reads the clock again only when outside a batch, when the batch changes, or before the first
   reading. So all the responses of one batch share one `Date`. The timers of a batch run one
   after the other within microseconds, the same window a read's requests share under the pin.
   `Date` has one-second resolution, so a reading can be off by at most the batch's own run time.
   This is the same bound the read pin already accepts. Outside timers nothing changes.

Neither touches the wire format: the responses' bytes are what they were. Nor do they touch the
work-stealing scheduler.

## Alternatives

- **Boxing each connection's `LoopConn` in the event loops' `IdMap`** would save about 130 bytes
  per connection: the map's slots are sized for the largest entry. But every event on every
  connection would follow one more pointer, and `async` is not the only profile. Not done.
- **Fewer resident provided buffers on io_uring** (a smaller ring, or 4 KiB buffers) would save
  up to 32 MiB at 32000 connections. But a ring that runs out answers `ENOBUFS` and the receive
  has to be rearmed. Those buffers were sized for 16 KiB reads and for the `pipelined` and
  `upload` profiles (ADR-217). A change there needs its own A/B over every profile. Left open.
- **A smaller `Request` and `Params`** would trim the 0.95 KiB per waiting request further, but
  they are public types. That is an API change for a later round.
- **A coarse clock for `Date` on every path** (one reading per loop turn) would save more clock
  reads. But a loop turn is not bounded the way a read or a batch of timers is. A long callback
  would stretch it.

## Consequences

Same-run A/B on gpu51 under `quiet.sh`, HttpArena `async` 32000c, main (e2d122ea) against the
change. Both are built as the HttpArena entry, on io_uring and on epoll. Three rounds, in turned
order. Best of each run's three passes; peaks from the server cgroup's `memory.stat`:

| | io_uring main | io_uring ADR-229 | epoll main | epoll ADR-229 |
|---|---:|---:|---:|---:|
| req/s, rounds 1–3 | 760k / 795k / 732k | 803k / 767k / 786k | 649k / 651k / 649k | 651k / 653k / 646k |
| req/s, mean | 762k | **785k (1.030×)** | 650k | 650k (1.000×) |
| anonymous memory peak | 115 / 117 / 115 MiB | **112 / 110 / 114 MiB** | 78 / 79 / 80 MiB | **76 / 76 / 74 MiB** |
| cgroup peak | 342 / 339 / 343 MiB | 332 / 338 / 332 MiB | 293 / 294 / 288 MiB | 300 / 294 / 286 MiB |

- Anonymous memory falls by about 3.7 MiB on both backends. The 200 bytes explain about 1.5 MiB
  of it: at 650k–790k requests/s, about 6,500–7,900 requests wait for their 10 ms timer at any
  instant (Little's law). The rest is the allocator's size classes, since the remaining
  allocations per request fit smaller ones, and run-to-run noise.
- io_uring's rate varies by ±4% between rounds on main. The +3.0% mean is within that spread.
  epoll's rate is flat: its gap is in the kernel (Addendum).
- The x86_64 test matrix (work stealing, epoll event loops, io_uring) passes. One exception is
  akio-uring's `placed_ring_pins_the_sqpoll_thread`. It counts the machine's SQPOLL threads, so
  other processes' rings disturb it under load. It passes 5 of 5 alone, and this change does not
  touch akio-uring.
- `async` remains below viltrum. What is left on io_uring is the breadth of the per-request
  path, not one cost. On epoll it is the delayed-ACK cliff below, which any gain in throughput
  moves away from.

## Addendum: segments per request on epoll

`nstat` around one HttpArena `async` run on gpu51 (loopback, so both ends are counted, and
counted per response of gcannon's measured passes):

| | segments sent per response | delayed ACKs per response | latency mean | req/s |
|---|---:|---:|---:|---:|
| viltrum | 1.019 | 0.002 | 36.6 ms | 868k–879k |
| akio, io_uring | 1.048 | | 37.6–39.5 ms | 807k |
| akio, epoll (main and ADR-229 alike) | 1.474–1.478 | 0.154 | 48.7 ms | 649k–652k |

A packet capture of a keep-alive client on an idle epoll server shows one segment per request
and one per response, with the server's ACK carried by the response. So akio writes each
response in one segment on both backends, and the extra segments come from the kernel's ACKs.

With one request in flight per connection, latency is connections over rate: 32000 / 650k
≈ 49 ms. That is above Linux's 40 ms minimum for a delayed ACK. A request that waits that long
for its response gets a pure ACK from the server's kernel first, and the timer's firing ends
the socket's interactive (ping-pong) mode, so the next requests are acknowledged at once until
that mode returns. The second part is inferred from the kernel's delayed-ACK handler, not
counted: delayed ACKs account for about a third of the extra segments, and the rest are such
quick ACKs. Every extra segment runs the TCP receive and transmit paths and netfilter on both
ends, which is the 8.2K kernel cycles.

It is a cliff, not a cost of epoll: at 32000 connections it starts below about 800k requests/s
(32000 / 40 ms). viltrum's latency (37 ms) stays under the floor, io_uring's (38–40 ms) touches
it, and epoll's (49 ms) is over it, where each extra segment slows the server further. So throughput on the user side is the lever.
Turning delayed ACKs off (`TCP_QUICKACK`) would ACK every request at once, which is the cost
this avoids, and the 40 ms floor can be changed only by BPF or route options a library should
not set.
