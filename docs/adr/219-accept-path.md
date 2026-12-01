# ADR-219: Accepted connections inherit `TCP_NODELAY` and come non-blocking from `accept4`

English | [简体中文](219-accept-path.zh-CN.md)

Status: accepted (2026-12-01). Item 2 of the EventLoops follow-ups to the 2026-12-01 HttpArena
report (the HTTP/1.1 small-request path), on top of ADR-215.

## Context

ADR-215 had already cut the user-space work per HTTP/1.1 request. Profiling what was left on gpu51
(HttpArena `baseline` and `limited-conn`, 4,096 connections, `perf` under load):

- **Per request** there is nothing left to take. On epoll, a request costs one `recvfrom` and one
  `sendto`, the minimum for readiness I/O. On io_uring, akio already beats aegon on both profiles
  (`baseline` 1.26M against 1.21M req/s, `limited-conn` 870k against 858k); akio's user code is
  about 15% of the samples against aegon's 10.5%, and the kernel takes the rest.
- **Per connection** there is some. `limited-conn` closes each connection after 10 requests, so
  connection setup is a real part of its cost. On epoll each accepted connection took `accept4`,
  `ioctl(FIONBIO)` (`set_nonblocking`), `setsockopt(TCP_NODELAY)`, two `epoll_ctl` calls and, at
  the end, `shutdown` and `close`. The `EPOLL_CTL_DEL` and the `shutdown` must stay: a `Conn` the
  application still holds keeps the descriptor open, so `close` alone would neither deregister it
  nor end the connection.
- **The epoll loop allocated its read buffer up front**, even on a loop that never reads (a spare
  of a client-only group, a loop that got no connections). ADR-210 had already made work-stealing
  workers allocate theirs on first read.

## Decision

1. **Listening TCP sockets get `TCP_NODELAY`** (`akio_sys::set_listener_nodelay`). On Linux an
   accepted connection inherits it from the listener, so it needs no `setsockopt` of its own. This
   covers the sockets an I/O group creates later as it grows (`SO_REUSEPORT`), and the listening
   socket of work stealing. When a listener refuses the option, its connections set it themselves,
   as before.
2. **Connections are accepted non-blocking and close-on-exec**: `accept4(SOCK_NONBLOCK |
   SOCK_CLOEXEC)` through `akio_sys::accept_tcp` on epoll (event loops and work stealing), and the
   same flags in the multishot accept SQE on io_uring. No `ioctl(FIONBIO)` afterwards.
3. **A connection skips both calls** only when it came from such a listener (`ready`). Dialed
   connections, Unix-domain sockets and connections handed over between loops from a listener
   without the option do what they did before.
4. **The epoll event loop allocates its read buffer on its first read**, like the work-stealing
   workers (ADR-210). A live `read_buffer` change still takes effect between two batches.

Two system calls fewer per accepted TCP connection on every backend and scheduling. Nothing about
request handling changes. A new test (`accepted_connections_inherit_nodelay`, IPv4 and IPv6) checks
the Linux behaviour the change rests on: the accepted socket has `TCP_NODELAY` and is
non-blocking, while the client side does not inherit anything.

## Results

HttpArena on gpu51, same-run A/B: `main` (`2d769862`) against the change, as event loops on epoll,
event loops on io_uring and work stealing; best of 3 runs per profile, 3 rounds in rotated order, one
`quiet.sh` window. Ratios are the median of the per-round ratios. Full numbers are in BENCHMARKS,
"Accept path".

- `limited-conn`: work stealing **1.012×** (rounds 1.009–1.014), event loops on epoll 1.002×
  (1.000–1.004), on io_uring 1.003× (0.999–1.009).
- `baseline`: 0.997–1.001× in all three modes. Its connections are accepted once.
- `pipelined`: epoll event loops 1.014×, io_uring 0.995×, work stealing 1.002×. These connections
  are also accepted once, so this is the spread between two builds, not the change.
- Container memory under load did not move (within 2 MiB in every mode). The lazy read buffer saves
  one buffer per idle loop, which these profiles, where every loop reads, cannot show.

The gain is small, as the profile predicted: each connection serves ten requests, so on epoll
the calls for ten requests go from 27 to 25. It is kept because it costs nothing on any path and
removes work rather than moving it.

## What remains of item 2

Nothing cheap. Under event loops the per-request cost is now the backend's (one read and one write
per request on epoll, batched on io_uring). Where event loops run on io_uring, akio is ahead of
aegon on both small-request profiles. Whether event loops should default to io_uring is a separate
decision (owned by the follow-up after ADR-217), not made here.

## Alternatives

- **Drop the `EPOLL_CTL_DEL` and `shutdown` before `close`.** Not safe: an application-held `Conn`
  keeps the descriptor open, and the kernel would keep delivering its events and the connection.
- **Set the options on each accepted socket in one batched call.** Linux has none; inheritance
  from the listener is the batch.
