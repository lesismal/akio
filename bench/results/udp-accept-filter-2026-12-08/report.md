# M15-T03: what the UDP accept filter costs (ADR-178)

2026-12-08, the benchmark host (Ryzen 7 7800X3D, 16 threads, Linux 7.0.0-44), akio `0bf60f69`
(main). The question: ADR-178 lets a filter refuse UDP peers on per-peer and datagram listeners,
bound sockets and QUIC servers. What does it cost where it allows, and what does it save where it
refuses, against main's way of refusing without it (open the peer, close it in `on_open`)?

**Answer: the filter costs akio about 4-5 ns per datagram it asks about (1% of a saturated
datagram receive path); the rest is the filter's own work (27 ns for a 1,024-address `HashSet`
lookup). Per new peer, per new QUIC connection and on echo workloads it is below what a run can
resolve. Refusing by filter takes 9 times as many refused datagrams per second as main's
open-and-close, at 0.80 of the CPU per datagram, and leaves 18 times fewer in the kernel's drops.
No cheap win in akio: nothing changed in the code.**

## Setup

One build of main ([tools/build.sh](tools/build.sh)): [tools/udp-filter-bench.rs](tools/udp-filter-bench.rs)
(copied into `crates/akio/examples/` for the build only: servers, a fresh-port client and a flood
client), `echo-bench`, and akio-h3's `quic-bench` with `QB_FILTER=allow` putting `|_| true` on
its QUIC server's UDP listener. The filters:

- `none`; `allow`: `|_| true`;
- `lookup`: a `HashSet<IpAddr>` of 1,024 addresses (std's SipHash) that holds 127.0.0.1;
- `deny`: the same set without it, so every client is refused.

The A/B ([tools/ab.sh](tools/ab.sh)) runs every variant of a set once per round, a fresh server
per run, 1 s warm-up, 10 s runs, the order rotated every round, 5 rounds, under
`/root/bench.lock`; server CPU from `/proc/<pid>/stat`. Sets:

| Set | server | load |
|---|---|---|
| `echo` | `serve_datagrams` echo, 4 threads on CPUs 0-3, epoll and io_uring | `echo-bench` 64 sockets x 64 B, 8 threads on CPUs 4-11 |
| `peer` | per-peer listener (4 threads) that closes each peer after its echo, so every exchange is a new peer (the server keeps nothing between them, as for a fresh port); a bound socket (`bind_udp` / `bind_udp_filtered`, one thread) with the same acceptor | as `echo` |
| `fresh` | the per-peer listener of `peer` | 8 threads, each exchange from a fresh socket (new port), 64 B |
| `flood` | per-peer listener, 2 threads on CPUs 0-1: `deny` filter against main's open-and-close (`refuse`: `on_open` closes the peer, no filter) | 64 B datagrams from 64 sockets, 12 threads on CPUs 4-15, no reply |
| `sink` | `serve_datagrams` that only counts, 1 thread on CPU 0 (saturated), epoll and io_uring | as `flood` |
| `quic` | `quic-bench handshakes 10 8` (server and client in one process, CPUs 0-11) | 8 handshakes in flight |

Raw rows: [raw/main/ab.tsv](raw/main/ab.tsv) (`echo`, `peer`, `fresh`, `flood`, `quic`, run
09:11-09:28) and [raw/sink/ab.tsv](raw/sink/ab.tsv) (run 09:33-09:42). The host was otherwise
quiet (load 0.3 before the smoke runs; the kind cluster idle; another session's ct-dudect jobs ran before, not
during, under the same lock). The load average in the rows is these runs' own 12-16 threads.

## Results

Ratios are the median of the per-round ratios to `none` (or to `refuse`), range in brackets.

### The filter's cost per datagram (`sink`, saturated)

| backend | filter | datagrams/s (median, range) | / none | CPU-ns per datagram | / none | added ns |
|---|---|---|---:|---:|---:|---:|
| epoll | none | 2,012,069 (2,007,143-2,015,569) | 1 | 497.0 | 1 | |
| epoll | allow | 1,993,299 (1,991,470-1,995,991) | 0.990 [0.989-0.994] | 501.7 | 1.010 [1.005-1.012] | 4.9 |
| epoll | lookup | 1,906,463 (1,903,889-1,908,294) | 0.947 [0.946-0.949] | 524.2 | 1.056 [1.053-1.057] | 27.7 |
| epoll | deny | 1,926,941 (1,926,565-1,928,575) | 0.958 [0.956-0.960] | 518.6 | 1.043 [1.042-1.046] | 21.5 |
| io_uring | none | 2,002,783 (1,979,809-2,016,459) | 1 | 499.3 | 1 | |
| io_uring | allow | 1,986,103 (1,985,383-1,994,119) | 0.994 [0.985-1.005] | 503.5 | 1.007 [0.994-1.017] | 3.7 |
| io_uring | lookup | 1,899,242 (1,898,049-1,903,800) | 0.950 [0.941-0.962] | 526.5 | 1.054 [1.040-1.063] | 27.0 |
| io_uring | deny | 1,928,465 (1,921,015-1,930,796) | 0.964 [0.953-0.974] | 518.5 | 1.036 [1.027-1.049] | 18.1 |

`datagrams/s` counts what the server took: handed to the handler, or refused (`filtered`). One
I/O thread against a 3.2M/s flood, so the rate is the receive path's capacity.

- **akio's share is the `allow` row**: 4-5 ns per datagram, about 1%. That is one indirect call
  of the filter (two here: the bench wraps an `Arc<dyn Fn>` in the listener's closure), the
  `catch_unwind` frame (free unless it panics) and the branch; the view of the filter is one
  atomic load per batch.
- **The rest is the filter's**: a 1,024-entry `HashSet<IpAddr>` lookup with std's SipHash adds
  27 ns. A refused datagram (`deny`) costs 4-9 ns less than an allowed one, as it is not queued for
  the handler.
- Same on both backends (`DatagramPort` is shared).

### Datagram listener 64 B echo (`echo`)

| backend | filter | req/s (median, range) | / none | CPU-µs per request | / none |
|---|---|---|---:|---:|---:|
| epoll | none | 741,342 (627,109-749,708) | 1 | 4.987 | 1 |
| epoll | allow | 767,343 (665,893-782,048) | 1.041 [0.941-1.224] | 5.010 | 1.013 [0.981-1.023] |
| epoll | lookup | 749,119 (605,252-776,193) | 1.008 [0.855-1.229] | 5.007 | 1.032 [0.965-1.042] |
| io_uring | none | 762,677 (664,530-834,323) | 1 | 4.881 | 1 |
| io_uring | allow | 705,812 (700,542-740,097) | 0.970 [0.841-1.062] | 4.947 | 1.008 [0.968-1.072] |
| io_uring | lookup | 669,644 (663,692-784,236) | 0.870 [0.803-1.180] | 5.030 | 1.045 [0.965-1.056] |

Closed-loop echo with 64 clients on loopback is client-bound and swings by up to 25% between runs
(as in BENCHMARKS' "Connectionless UDP"); every ratio's range spans 1. CPU per request moves by
the same 1% (`allow`) and 3-5% (`lookup`, which also had the slower runs: fewer datagrams per
batch cost more per request) that `sink` resolves cleanly.

### Per-peer new peers (`peer`, `fresh`) and bound sockets

| case | filter | peers/s (median, range) | / none | CPU-µs per peer | / none |
|---|---|---|---:|---:|---:|
| per-peer, echo and close | none | 651,573 (643,392-660,843) | 1 | 5.585 | 1 |
| per-peer, echo and close | allow | 693,494 (537,472-745,107) | 1.075 [0.813-1.144] | 5.506 | 0.995 [0.951-1.053] |
| per-peer, echo and close | lookup | 632,427 (628,305-653,636) | 0.983 [0.954-1.003] | 5.639 | 1.017 [0.993-1.022] |
| per-peer, fresh ports | none | 322,572 (320,773-324,673) | 1 | 8.209 | 1 |
| per-peer, fresh ports | lookup | 321,847 (320,515-323,393) | 0.998 [0.987-1.004] | 8.219 | 1.002 [0.996-1.011] |
| bound socket, echo and close | none | 114,247 (93,870-141,716) | 1 | 5.624 | 1 |
| bound socket, echo and close | allow | 119,425 (94,228-141,639) | 1.136 [0.765-1.272] | 5.529 | 0.981 [0.938-1.051] |

Per new peer the filter is one call among several microseconds of work (a `Conn`, the peer table,
the echo, the close): no difference a run resolves, with fresh client ports (client-bound at
322k peers/s, ranges under 1.5%) or reused ones. The bound socket is one thread and its
closed-loop clients lose 330-400 exchanges per run to their 200 ms timeout in both variants (the
per-peer listener loses none), so its rate swings; CPU per peer is the same within the spread.
`bind_udp_filtered` uses the per-peer loop's code (ADR-178 decision 5), whose `allow` row is
0.995.

### Refused peers: filter against main's open-and-close (`flood`)

| server (2 threads) | datagrams received/s | CPU-µs per datagram received | refused peers handled/s | kernel drops/s |
|---|---:|---:|---:|---:|
| main's way: `on_open` closes the peer | 2,483,663 (2,460,160-2,491,463) | 0.804 | 348,521 peers opened and closed (347,137-372,172) | 668,698 |
| `deny` filter | 3,111,592 (2,991,778-3,138,824) | 0.641 | 3,109,857 datagrams refused (2,989,845-3,136,624) | 36,873 |
| filter / main | 1.253 [1.201-1.275] | 0.796 [0.784-0.829] | 8.9 | 0.055 |

Received = the flood's sent/s (3.15M, both) less the kernel's receive-buffer drops
(`RcvbufErrors`). Main saturated its two threads: each refused peer is a `Conn` opened and closed,
and the datagrams that arrive while it closes go to it and are dropped (about 6 per peer), so it
took 2.48M datagrams/s but turned away only 349k peers/s and left 0.67M/s in the kernel's drops.
The filter refused everything the flood sent (3.11M/s, client-bound: the saturated `sink` shows
1.93M refusals/s on one thread) at 0.64 µs per datagram, nothing made or remembered for a peer.

### QUIC handshakes (`quic`)

| filter | handshakes/s (median, range) | / none |
|---|---:|---:|
| none | 8,236 (8,112-8,309) | 1 |
| allow | 8,161 (8,099-8,266) | 0.997 [0.975-1.009] |

The check per new QUIC connection (one atomic load, a lock to take the filter once one is set) is
below the spread of a full handshake (TLS 1.3 and its key exchange on both sides, 8.2k/s). The refused side
(no TLS for a refused Initial) is covered by `crates/akio-quic/tests/filter.rs` and was not loaded.

## Decision

No change:

- akio's own share is 4-5 ns per datagram on datagram listeners (the only place the filter runs per
  datagram) and nothing measurable per new peer or per new QUIC connection. A per-batch memo of the
  last peer's verdict would save part of the filter's own time under a flood from few peers, but it
  breaks ADR-178's "asked for every datagram" contract for filters with state (a rate limiter) and
  saves nothing for a flood from many peers: not a cheap win.
- What a filter costs is its own code: akit's access list should use a cheap hash (a set keyed by
  `IpAddr` with SipHash costs 27 ns per datagram; an Fx/ahash-style hasher or a prefix trie is the
  lever there) and is worth measuring in akit.
- Refusing by filter is what ADR-178 promised: about 9 times the refused datagrams per second of
  main's open-and-close, at 0.80 of the CPU per datagram, with almost nothing left to the kernel's
  drops.

## Left

- QUIC refusals under load (Initials from refused clients, the TLS work saved) were tested, not
  measured; akit's HTTP/3 access-list task can measure them end to end.
- Observation, not the filter's: a bound socket that closes each peer right after its echo loses
  some closed-loop exchanges (330-400 per 10 s run at 114k/s), the per-peer listener none. Not
  investigated here.
