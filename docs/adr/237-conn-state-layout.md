# ADR-237: A connection's state in the order it is used

English | [简体中文](237-conn-state-layout.zh-CN.md)

Status: accepted (2026-12-04). akio-core's `ConnInner` and `WriteState`; follow-up of ADR-229.

## Context

ADR-229 left akio's event-loop entry on epoll at about 650k requests/s in HttpArena `async`
(32000 connections, each answered 10 ms after its request), against viltrum's 870k. Its addendum
put the cause in throughput itself: with one request in flight per connection, latency is
connections over rate, and below about 800k it passes Linux's 40 ms delayed ACK, which adds
segments. A gain in throughput has to come first.

`perf stat` on the server's CPUs (gpu51, Zen 4, 5 s while the load runs), per request:

| | akio, epoll | viltrum |
|---|---:|---:|
| user cycles | 10.3K | 5.95K |
| user instructions | 6.3K | 6.3K |
| DRAM fills (user) | 39–43 | 13.9 |
| syscalls | a `recvfrom` and a `sendto` | a `recvfrom` and a `sendto` |

The same instructions take 1.7 times the cycles, and the difference is in loads from DRAM, not
in work or syscalls. Kernel cycles
(about 50K per request on akio) are five times the user part and are not changed here.

IBS (`perf record -e ibs_op// -d`, the server's CPUs) says where the loads go:

- akio had 224K user samples against viltrum's 129K, and fewer locked operations (395 against
  1981), so locks are not the cost.
- viltrum's loads served from DRAM are mostly in `Worker_resume`, the switch to a coroutine's
  stack: one place, a few lines a connection.
- akio's are spread over first touches of per-connection state, each a few percent: the loop
  reading its slot's pointer to the connection, the HTTP session's fields in `on_data`, and, in
  `send_owned`, the write lock (`lock cmpxchg`), the connection's flags, `WriteState` and the
  response path behind them.

The response comes 10 ms after the read; at 32000 connections the connection's lines have left
the cache by then and are read back from DRAM. `ConnInner` is 504 bytes (a 640-byte block with
the `Arc`) in declaration order: the addresses and the socket first, then the configuration,
`WriteState` (216 bytes) in the middle and the flags at the end. What a read and a send touch was
spread over all 9 of its cache lines, and `WriteState`'s hot fields sat behind its 80-byte queue.

## Decision

Both structs are `#[repr(C)]`, in the order of use; their sizes are unchanged.

- **`ConnInner`.** The id, the pending limit and the flags first, then the socket, the link, the
  configuration, the ordered-response lock and `WriteState` with its lock; then the drained flag,
  the budget epoch, the idle and close bookkeeping and the attachment; the two addresses, read
  once per request for `Request::peer` and `local`, last. A read and a send touch 5 lines, not 9.
- **`WriteState`.** The flags, the transport, the queued and sent counters and the ring state
  first, right after the lock; the queue, the file bytes and `peer_gone` last.

Nothing else changes. Field drop order follows declaration order: the socket is now dropped
before `WriteState` and the ordered state, which is safe, since the ring releases its references
before the last `Arc` goes and loop slots hold an `Arc<ConnInner>`.

## Consequences

Same-run A/B on gpu51 under `quiet.sh`: main (78d9e2fc) against this change, both backends,
HttpArena `async`, `baseline` and `pipelined`, 3 rounds with the order rotated; `perf stat` for
5 s on the server's CPUs during each pass; memory peaks from the cgroup sampler.

| profile, backend | req/s, main | req/s, change | ratio | anon / cgroup peak MiB, main → change | user cycles per request | DRAM fills per request |
|---|---|---|---:|---|---|---|
| async, epoll | 649k / 651k / 643k | 652k / 650k / 650k | 1.004 | 66–72 / 286–288 → 66–69 / 281–289 | 10.21K → 9.86K | 43.1 → 36.8 |
| async, io_uring | 756k / 820k / 772k | 663k / 786k / 663k | 0.899 | 81–85 / 308–320 → 81–92 / 311–332 | 8.43K → 9.23K | 41.3 → 38.3 |
| baseline, epoll | 1111k / 1116k / 1118k | 1113k / 1117k / 1118k | 1.001 | 9 / 44–45 → 9 / 44–45 | 3.40K → 3.31K | 0.12 → 0.10 |
| baseline, io_uring | 1267k / 1265k / 1264k | 1269k / 1270k / 1276k | 1.005 | 29–31 / 67–68 → 30–33 / 68–70 | 2.89K → 2.82K | 0.26 → 0.36 |
| pipelined, epoll | 8100k / 8124k / 8127k | 8129k / 8139k / 8137k | 1.002 | 9 / 44–45 → 9 / 45 | 1.06K → 1.09K | 0.03 → 0.04 |
| pipelined, io_uring | 8340k / 8576k / 8535k | 8640k / 8618k / 8649k | 1.018 | 28–30 / 64–68 → 29–33 / 65–70 | 1.07K → 1.08K | 0.04 → 0.04 |

Per-request figures are means over the rounds; DRAM fills are `ls_any_fills_from_sys.dram_io_all`
in user mode. Two passes (`async` epoll change round 2, `pipelined` io_uring main round 1)
reported an anonymous peak of 2568 MiB under a cgroup peak of 289 and 66 MiB, a sampler misread,
left out of the ranges.

**io_uring `async`, 6 more rounds.** The 3-round result (0.899×) came from two passes at 663k.
A second same-run A/B, io_uring `async` only, 6 rounds with the order alternated:

| | main | change |
|---|---:|---:|
| req/s, per round | 795k / 687k / 671k / 771k / 779k / 764k | 730k / 672k / 771k / 749k / 750k / 757k |
| req/s, mean (sd) | 744.7k (51.9k) | **738.3k (35.0k), 0.991×** |
| anon / cgroup peak MiB | 83–91 / 300–313 | 82–91 / 303–311 |
| user cycles per request | 8.83K | 9.08K |
| DRAM fills per request | 43.4 | 37.8 (-13%) |

main fell to 671k and 687k too: io_uring `async` at 32000 connections is bimodal, with a spread
of 35–52k between rounds, and the change is level (0.991×; 0.960× over all 9 rounds, inside one
standard deviation). Its user cycles per request follow the rate: the server's CPUs run the same
cycles in every window.

- **Where it shows.** On `async`, DRAM fills per request fall by 15% on epoll (43.1 to 36.8)
  and 7–13% on io_uring, and user cycles by 3.4% on epoll. `baseline` and `pipelined` keep every
  connection hot and see no difference.
- **Why throughput is level.** On epoll the user part is about 10K of 60K cycles per request;
  0.35K less is under 1%, inside the noise, and far from the 20% that would bring `async` past
  the delayed-ACK cliff. The gap to viltrum on epoll is in the kernel (ADR-229's addendum), and
  what is left in user space is the cold reads that remain: the loop's slot, the session and the
  response the handler builds, about 37 DRAM fills against viltrum's 14.
- **Memory** is the same: the structs keep their sizes.
- Tests: the x86_64 matrix (clippy, the public API check, work stealing, epoll event loops,
  io_uring) passes; the aarch64 matrix passes but for akio-http's
  `timeouts::a_stalled_body_gets_408_and_a_moving_one_completes`, a timing assertion that
  failed once under full-suite load and passes 8 of 8 alone. MSRV 1.85 builds.

## Not done

The remaining user-side cost is the session's and the handler's state read back cold, which a
layout of `ConnInner` cannot reach: it would take keeping a connection's request, session and
response state in fewer lines, or touching them less between the read and the response. Neither
would reach the cliff by itself while the kernel's part stays at 50K cycles per request.

## Addendum: the io_uring bimodality is the delayed-ACK cliff (2026-12-04)

io_uring `async` above split into rounds near 760–820k and rounds near 660–690k, while epoll
stayed at 650k. That was looked into on gpu51 (kernel 7.0.0-42), at main `bcc7879e` and
`9cf623aa`, in five sets under `quiet.sh`. The split comes from the kernel's delayed ACKs, not
from io_uring.

- **A mode lasts as long as its server.** benchmark.sh starts the server once and runs gcannon
  three times against it. In the rounds above the three runs mostly share a mode (687 / 657 /
  667k in one, 783 / 795 / 751k in another). A few runs change mode part-way through.
- **A small disturbance pushes it into the low mode.** In one set of 8 servers, the servers
  that ran a sampler (perf stat on io_uring and scheduler tracepoints, pidstat, mpstat) ran at
  640–694k, all 12 of their runs. The others ran at 688–817k.
- **io_uring is not short of anything in the low mode.** 24 runs, every one low, were taken
  with perf stat on the server's CPUs and bpftrace on the completions:
  - CQ overflows, requests punted to io-wq and failed requests: none;
  - no completion had a negative result, so no recv found the provided-buffer ring empty
    (ENOBUFS);
  - the eight loops completed within 7 % of each other;
  - the server's CPUs were fully busy: about 17 % user, 50 % system, 32 % softirq.
- **The extra segments are the server's ACKs.**
  - `nstat` over four rounds of the same image: per data segment, io_uring sent 1.00–1.25
    segments with 0.002–0.07 delayed ACKs; epoll sent 1.500 with 0.16. On epoll that is one
    extra segment per request and response pair.
  - bpftrace (fentry) counted the low mode on both backends. The server sends about one
    `tcp_send_ack` per response and the client none. The server's delayed-ACK timer fires
    for 0.43 of the requests on epoll and 0.28 on io_uring.
- **The kernel caps the wait at 40 ms here.** `tcp_send_delayed_ack` caps the wait at
  `max(srtt, 40 ms)`, and on loopback srtt is microseconds. Latency is 32000 connections
  over the rate, so 40 ms is 800k. io_uring runs at 38–42 ms, right at the cliff. Once
  something slows it, more requests wait past 40 ms, each costs a pure ACK through TCP and
  netfilter on both ends, and the extra work keeps it slow. epoll, at 49 ms, is always past
  the cliff, so it is steady.

**Tried: re-entering ping-pong mode before each send.** `TCP_QUICKACK` set to 0 makes the
kernel delay ACKs again. It was set before every write, behind an environment switch, in four
rounds of 3 runs, the same image on and off:

| | off | on |
|---|---|---|
| epoll req/s | 637–652k | 637–651k |
| epoll segments per data segment | 1.500 | 1.500 |
| io_uring req/s (12 runs each) | 739–807k, mean 769k | 694–819k, mean 780k |

It cannot help past the cliff: a request that waits more than 40 ms is acknowledged anyway. At
the cliff the difference is inside the spread. A system call per response was not worth it,
and the change was not kept.

Nothing in akio sets that 40 ms. The per-socket delayed-ACK bounds are set only from BPF
(`bpf_setsockopt`) or by route options, which a library should not set (ADR-229). What moves
the cliff is throughput: io_uring would leave it at about 850k (37.6 ms) and epoll at 800k.
