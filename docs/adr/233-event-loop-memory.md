# ADR-233: Event-loop memory: io_uring provided buffers filled in pieces and kept in circulation by load, a smaller `LoopConn`

English | [简体中文](233-event-loop-memory.zh-CN.md)

Status: accepted (2026-12-03). Follow-up of ADR-229 (HttpArena `async` at 32000 connections).

## Context

ADR-229 split akio's anonymous memory in HttpArena `async` (32000 connections, 8 loops) and left
two event-loop items open:

- **io_uring provided buffers.** Each loop registers a ring of `BUF_COUNT` = 1024 buffers of the
  read size (16 KiB), in one anonymous mapping that the kernel fills page by page (since
  27b1ef02, an idle loop holds none of it). But the kernel takes buffers in the ring's order, and
  each one goes back to the ring's tail as soon as its completion is handled. So every one of the
  1024 is written in turn, and every loop ends up holding at least a page of each: 4 MiB per loop
  and 32 MiB for 8, at any load that keeps reading. At 4000 connections per loop, a completion
  batch takes a few dozen to a few hundred buffers.
- **The connection slot.** Both event loops keep their connections in an `IdMap<Slot>`, a
  `HashMap` keyed by the connection id that holds `LoopConn` inline. On x86_64, `LoopConn` was
  152 bytes on epoll and 200 on io_uring. The map sizes its buckets by powers of two at most 7/8
  full: 4000 connections take 8192 buckets, so each connection costs about twice its slot.
  - `Option<TimerId>` was 12 bytes, and a connection has three: idle, write and handshake.
  - `q_hint: Option<usize>` (16 bytes) only carries a count to compare with the write
    watermarks.
  - `lid: usize` is a listener index.
  - On io_uring, `held_in: Vec<u8>` (24 bytes) is used only while reads are paused.

## Decision

1. **Provided buffers consumed in pieces** (akio-uring `BufGroup`, Linux 6.12 on). The group
   registers its ring with `IOU_PBUF_RING_INC`. The kernel then fills a buffer one read after
   the other: each completion takes the bytes after the last one's, and says `BUF_MORE` while the
   kernel keeps the buffer. The loop tracks how much of each buffer the kernel filled (`piece`),
   reads each completion's bytes there, and hands the buffer back only on the completion without
   `BUF_MORE` (`took`). So a thousand 85-byte requests share about 25 pages instead of taking a
   page each. Where the kernel refuses the flag (`EINVAL`, before 6.12), the group registers as
   before and takes whole buffers.
2. **Provided buffers in circulation by load.** The ring and the mapping keep room for 1024
   buffers, but only ids `0..live` circulate:
   - **Start.** `live` starts at 64.
   - **Grow.** `live` doubles, up to 1024, when one batch of completions used up at least half of
     it, or when a recv found the ring empty (`ENOBUFS`, which ends a multishot recv that
     `refresh` then re-arms). It grows at most once per batch, so one batch of `ENOBUFS` doubles
     it once.
   - **Shrink.** After 4096 batches in which none used up a quarter of `live`, it halves (not
     below 64). An id that is out of circulation is not given back to the ring when the kernel
     hands it back. Its pages are returned with `madvise(MADV_DONTNEED)`.
   - **Tracking.** A 1024-bit map records which ids the kernel holds, so growing never gives an
     id twice.
   - **No timer.** Everything is counted in completions. A loop that goes idle keeps what its
     last load needed, until load returns and shows it needs less.
   - **Reload.** A read-buffer reload's new group starts at the old group's `live`.

   On its own, without the incremental ring, circulation did not help `async` at 32000
   connections. One `io_uring_enter` there posts the completions of about a thousand connections
   at once, each with a buffer of its own, so `live` climbs back to 1024. The first A/B (below)
   measured anonymous memory only about 4 MiB lower, and requests/s 0.955×, from the `ENOBUFS`
   re-arms while it climbed. With the incremental ring a batch uses up a few buffers, and
   circulation keeps the ring to what the load fills.
3. **A smaller `LoopConn`**, with no pointer added on the event path:
   - `TimerId`'s generation is a `NonZeroU32` that skips 0 when it wraps (akio-timer), so
     `Option<TimerId>` is 8 bytes, the size of a `TimerId`.
   - `q_hint` is an `Option<u32>`. A queue past `u32::MAX` bytes saturates, which compares with
     the watermarks the same.
   - `lid` is a `u32`, with `u32::MAX` for a dialed connection and read through `lid()`.
   - On io_uring, `held_in` is a one-word `HeldIn(Option<Box<Vec<u8>>>)`, allocated on the first
     held byte.

   `LoopConn` goes from 152 to 128 bytes on epoll and from 200 to 160 on io_uring (x86_64).
   `TimerId` shrinks everywhere it is optional, outside the event loops too.
4. **akio-uring's `placed_ring_pins_the_sqpoll_thread`** compared the SQPOLL threads of its own
   process before and after making its ring. Other tests of the same binary make SQPOLL rings at
   the same time, so under load it saw two new threads; ADR-229 wrongly put it down to other
   processes. It now finds its ring's own thread through the ring's fdinfo (`SqThread`, matched
   against each thread's `NSpid`) and checks that thread's CPUs. Where the id is not visible, as
   in a container's PID namespace, it checks that some new polling thread is pinned there.
5. **Proposed, not done: smaller `Request` and `Params`** (akio-http). On x86_64 a `Request` is
   296 bytes and a route's `Params` 136. Both live as long as a request waits. In `async` that is
   every request.
   - `Request`: `peer` and `local` (64 bytes) can come from the connection on demand. `trailers`
     (48), `protocol` (24), `peer_certificates` (16) and the absolute form (16) are rare and fit
     one `Option<Box<..>>`. That makes about 136 bytes.
   - `Params`: its inline `Ranges` (80) can hold `u16` offsets. `decoded` and `matched` can go
     behind one box. That makes about 48 bytes.

   Together that is about 250 bytes per waiting request, about 1.9 MiB at 7,500 waiting.
   `Request`'s fields are public, so this needs accessors in place of fields: a breaking change
   for a release that allows one. `Params` is crate-private but goes with it.

## Alternatives

- **Boxing `LoopConn` in the map** (`IdMap<Box<..>>`) would cut the map's slack the most: 16-byte
  buckets plus one allocation per connection. But every event would follow one more pointer to a
  separate allocation, on the path every profile runs.
- **A slab of connections indexed from the id** would avoid the hash too. But connection ids are
  global and handed to applications, so an id that encodes a loop's slot index changes what an
  id is, across both backends and the work-stealing poller.
- **A smaller ring (`BUF_COUNT` 256) or 4 KiB buffers.** A fixed smaller ring runs dry under
  bursts that 1024 absorbs, and 4 KiB buffers cost four completions for a 16 KiB read. Circulation
  by load keeps both limits and pays only for what the load uses.
- **Reclaiming on a timer** (a periodic `madvise` of buffers unused for some seconds) would also
  shrink an idle loop. But it needs a timer per loop, and the rule for framework code is to
  prefer an event when there is one. Here the completions are that event.

## Consequences

Same-run A/B on gpu51 under `quiet.sh`: HttpArena's event-loop entry built from main (07e21ec2)
and from this change, on io_uring and on epoll, 3 rounds in turned order. Throughput is the best
of each run's three passes. Peaks come from the server cgroup's `memory.stat`.

| | io_uring main | io_uring ADR-233 | epoll main | epoll ADR-233 |
|---|---:|---:|---:|---:|
| `async` 32000c req/s, rounds 1–3 | 812k / 800k / 814k | 722k / 831k / 785k | 654k / 654k / 652k | 651k / 652k / 653k |
| `async` req/s, mean | 809k | 780k (0.964×) | 653k | 652k (0.998×) |
| `async` anonymous peak | 112 / 108 / 109 MiB | **88 / 88 / 90 MiB** | 77 / 74 / 78 MiB | 68 / 77 / 78 MiB |
| `async` cgroup peak | 336 / 336 / 331 MiB | **310 / 309 / 310 MiB** | 291 / 296 / 294 MiB | 290 / 283 / 285 MiB |
| `baseline` req/s, mean | 1,277k | 1,274k (0.998×) | 1,126k | 1,127k (1.001×) |
| `baseline` anonymous peak | 52 / 55 / – MiB | **31 / 31 / 29 MiB** | – / 10 / 10 MiB | 9 / 9 / 10 MiB |
| `pipelined` req/s, mean | 8,623k | 8,618k (0.999×) | 8,069k | 8,083k (1.002×) |
| `pipelined` anonymous peak | 55 / 53 / 56 MiB | **30 / 29 / 28 MiB** | 10 / 10 / 10 MiB | 9 / 9 / 9 MiB |

The epoll `async` columns come from the first A/B, whose epoll build was the same code. Two
`baseline` readings marked – were out of range (2.5 GiB anonymous and 5.7 GiB kernel memory,
while HttpArena's own reading of the cgroup was 82 MiB and 43 MiB), so they are left out.

- **io_uring's anonymous memory** drops 21 MiB in `async` and 23–26 MiB in `baseline` and
  `pipelined`, of the 32 MiB the rings held. The rest is buffers the kernel is still filling, a
  few per loop, and the pages of the 64 that stay in circulation. The cgroup peak in `async`
  drops 25 MiB (336 → 310 MiB).
- **Throughput** is unchanged in `baseline` and `pipelined` on both backends. io_uring `async`
  averages 0.964×: one low round (722k) against one high one (831k). Main ran 742k–826k in six
  rounds over both A/Bs, and all three rounds of the change fall in that range, so this A/B does
  not separate a cost from the spread. A loop that starts at 64 buffers re-arms after `ENOBUFS`
  a few times while `live` grows, once per loop and burst, not per request. A 6-round re-run
  (below) puts io_uring `async` at 1.003×.
- **epoll** gains only the smaller `LoopConn` and `TimerId`, 24 bytes a slot: about 1.5 MiB in
  `async` at 32000 connections with the map's slack, inside the 74–78 MiB spread between rounds.
- **The first A/B**, with circulation by load but whole buffers, measured io_uring `async` at
  110 / 112 / 113 → 106 / 105 / 109 MiB and 742k / 826k / 801k → 731k / 796k / 736k req/s.
  That is why the ring is now incremental.
- **Kernels before 6.12** register the ring without the flag and take whole buffers. Circulation
  by load still applies there. It keeps an idle or lightly loaded loop below 1024 buffers, but
  under `async`-style bursts `live` climbs back to 1024, as in the first A/B.
- **Tests.** akio-uring adds `buf_group_circulation_follows_the_load` (growth at half, once per
  batch, up to 1024; shrinking after 4096 quiet batches; retired ids skipped and given again)
  and `incremental_buffers_take_reads_one_after_the_other` (three reads land at offsets 0, 3
  and 8 of one buffer where the kernel takes the flag, at 0 each otherwise; checked on 6.12).
  The aarch64 matrix (Docker, kernel 6.12) passed: work stealing, epoll and io_uring event loops.
  `udp` `bound_socket_hears_icmp_errors` failed once under the io_uring suite and passed 5/5
  alone, so it is load-only. The x86_64 matrix passed: clippy, the public API check, work
  stealing, epoll and io_uring event loops. MSRV 1.85 checks the changed crates for
  `x86_64-unknown-linux-gnu`.

### Addendum: io_uring `async`, 6 rounds (2026-12-03)

The 3-round A/B left io_uring `async` at 0.964×, not shown to be neutral. A second same-run A/B
on gpu51 under `quiet.sh`: main (fca358de) against this change (f33b8832), both on io_uring, 6
rounds in turned order. Each of the three passes of a run got a 5 s `perf stat` of the server
CPUs (0-3, 8-11), 3 s into the pass. Per request is the counters over the pass's rate × 5 s,
averaged over the 18 passes:

| | io_uring main | io_uring ADR-233 |
|---|---:|---:|
| req/s, best of a run, rounds 1–6 | 785k / 807k / 796k / 810k / 780k / 811k | 812k / 811k / 796k / 803k / 822k / 761k |
| req/s, mean of best (sd) | 798.0k (13.2k) | **800.6k (21.4k), 1.003×** |
| req/s, mean of all 18 passes | 768.4k | 764.5k (0.995×) |
| cycles per request (user + kernel) | 49.6K | 50.0K |
| instructions per request | 27.8K | 28.1K |
| user cycles per request | 8.66K | 8.61K |
| user instructions per request | 6.67K | 6.67K |
| anonymous peak | 111 / 111 / 109 / 112 / 109 / 113 MiB | **83 / 88 / 82 / 85 / 87 / 83 MiB** |
| cgroup peak | 338 / 339 / 329 / 324 / 347 / 337 MiB | **304 / 307 / 307 / 304 / 305 / 311 MiB** |

Throughput is level: 1.003× on the best passes, 0.995× over all passes, against a spread of
13–21k between rounds. The server CPUs run the same 190G cycles in every 5 s window, so per-request
cost follows the rate. Its user-space part, where the change is, is the same: 6.67K instructions
on both. The kernel's share is 0.3K instructions per request higher (+1%), within the
pass-to-pass spread of the 5 s windows. The 0.964× of the first A/B was noise. Anonymous memory
is 26 MiB lower (110.8 → 84.7 MiB mean) and the cgroup peak 29 MiB lower (336 → 306 MiB). No
change to the grow and shrink rules.
