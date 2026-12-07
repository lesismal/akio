# M13-T15: where the L2 misses are in HTTP/1 `baseline`, akio against viltrum

2026-12-07, the benchmark host (Ryzen 7 7800X3D, 8 cores / 16 threads, Linux 7.0.0-44, perf 7.0),
under `quiet.sh run`. Step 1 of the DEV-PLAN item "HTTP/1 `baseline` against viltrum, the
cache-miss gap": measurement only, no code change.

## Setup

- HttpArena `baseline` (one request per read, 4096 connections, gcannon on CPUs 4-7,12-15, 8
  threads), the servers on CPUs 0-3,8-11.
- akio: the `akio-evloop` entry (event loops, epoll, mimalloc) built from akio `15ed55bf` with
  `debug = "line-tables-only"` added to its release profile, so that samples map to source lines
  (fat LTO keeps no lines for the inlined event loop). HttpArena's script rebuilds the image before
  each run, and the builds differ (two build IDs), but the symbols and every instruction this report
  names are at the same addresses in both. viltrum: the HttpArena `viltrum` image (V
  0.5.2, viltrum v1.18.6, not stripped).
- Counters ([tools/t15.sh](tools/t15.sh)): three rounds in alternating order, 30 s runs; on the
  server's CPUs while the load runs, two `perf stat` passes of 4 s, then `perf record` of the two
  L2-miss events. Per request = counter / (requests per second × 4 s).
- IBS ([tools/t15b.sh](tools/t15b.sh)): two more rounds of 20 s, alternating, `ibs_op//` every
  100,003 ops for 5 s (data address and source) and `ibs_fetch//` every 50,003 fetches for 4 s.
  Parsed by [tools/t15ibs.py](tools/t15ibs.py) and [tools/t15src.py](tools/t15src.py) (source lines
  by `addr2line`, field offsets by `objdump`).
- `l2_cache_req_stat.ic_dc_miss_in_l2` is the sum of `ic_fill_miss` (instruction fetches) and
  `ls_rd_blk_c` (data reads), so the split below is exact.

## Per request (medians of three rounds; [raw/counters.txt](raw/counters.txt))

| | akio | viltrum | akio / viltrum |
|---|---:|---:|---:|
| requests/s (gcannon) | 1.059M | 1.092M | 0.970 |
| user cycles | 5,013 | 3,897 | 1.29 |
| user instructions | 6,285 | 5,792 | 1.09 |
| kernel cycles | 31,340 | 31,424 | 1.00 |
| **user L2 misses** | **20.8** | **12.1** | 1.72 |
| — instruction fills | 1.6 | 1.2 | |
| — data reads | 19.2 | 11.4 | |
| kernel L2 misses | 146.5 | 148.0 | 0.99 |
| user L1i misses | 428 | 287 | 1.49 |
| user L2 hardware prefetches | 31.5 | 15.9 | |

viltrum's third round ran slower (0.98M req/s, 4,416 user cycles); the medians keep it out.
The numbers match the 2026-12-04 profile (akio 5,055 / 21 misses against 3,954 / 12.5).

**The user-space L2 gap is data, not code: 7.8 of the 8.7 extra misses per request are data reads.**
Instruction fetches that miss L2 are 1.6 against 1.2 per request. Code shows up one level higher:
akio's fetches miss L1i 1.5 times as often (IBS: 47% of user fetches against 32%, at 1.09 times the
fetches), and almost all of those hit L2. The kernel side, its L2 misses included, is the same for
both.

## Data: which loads miss L2 (IBS op, user space; [raw/](raw/))

Share of the user loads that missed L2 (served from L3), two rounds together (akio 2,634 samples,
viltrum 1,166). An IBS op sample that waits on a line already in flight is reported as a miss too,
so these are shares of the loads that waited, not counts of lines.

| akio: where | share | what it reads |
|---|---:|---|
| event loop (`EpollGroup::spawn` closure, `Loop` inlined) | 29.7% | the connection table: `IdMap<Slot>` (a `HashMap<u64, _>`): control bytes, the key and the 136-byte slot (`LoopConn`); then through the slot's `Arc<ConnInner>` line 0 of `ConnInner` (flags at 0x24, the socket kind and fd at 0x38/0x3c, before `recv`) |
| `Session::on_data` | 26.8% | `Session` fields on four cache lines, checked on every read: `state` (0x0), `buf` (0x50), `ws` (0x70), `raw` (0x78), `h2` (0x90), `started` (0xe8) |
| `Session::process` → `on_head`, `client_addr` / `local_addr` | 19.9% | the end of `ConnInner` (cache lines 7 and 8): `attachment` (`OnceLock`, 0x1c0), `local`, `peer`, read for `req.peer` and `req.local` on every request (`session.rs` 927-928) |
| `HandlerBox::on_data` | 7.5% | `secured` at 0x110 of the handler box: a fifth line of the box that holds the `Session` |
| `Responder::send_plain` | 8.4% | 0xf0, 0x120, 0x128 of the response's state |
| `ConnInner::check_sendable` | 2.2% | `WriteState::queued` |
| rest of `process` | 2.6% | |
| mimalloc (`_mi_page_malloc_zero`) | 1.6% | page metadata |

| viltrum: where | share |
|---|---:|
| `Loop_on_readable` | 66.9% |
| `Loop_run` | 28.2% |
| `Loop_drain` | 3.3% |

viltrum's misses are the first touches of its one connection record, found by the fd. akio
reaches the same connection through a hash table, a slot, an `Arc<ConnInner>` and a boxed handler,
and reads on every request fields spread over a dozen or so cache lines of those (the table's control bytes and slot, `ConnInner`
lines 0, 7 and 8 and the write state, the handler box's line 4 and `Session` lines 0-3), all cold
again by the next request on the same connection: the kernel's network path between them (85% of
the cycles, 146 L2 misses per request of its own) evicts them.

## Code: where L1i misses (IBS fetch; [raw/akio-t15.r1.ibs-fetch.txt](raw/akio-t15.r1.ibs-fetch.txt))

akio's L1i misses are spread over the request path: no function above 9.4%
(`Session::process`), then the event loop 5.1%, `query_i64` 4.6%, `parse_request_text` 4.4%,
`Session::on_data` 3.9%, `dispatch` 3.8%, `Router::call` 3.8%, `send_plain` 3.7%, `parse::head`
3.4% and twenty more functions above 1%. viltrum's are a fifth in `parse_head` (19.7%), then
`Loop_drain` 10.5%. Only 0.05-0.08% of akio's user fetches and 0.02% of viltrum's miss L2.

## What this means for the plan

- Steps 2 and 3 (cold paths out, a smaller hot path) can cut the L1i misses (428 against 287 per
  request) and their cycles, but not the L2 misses: those are 92% data.
- Step 4 is where the L2 gap is. In the order of the shares above:
  1. **The addresses per request.** `req.peer` and `req.local` read `ConnInner`'s last two lines
     (and its `attachment` `OnceLock`) on every request, a fifth of the waiting loads, for an app
     that never asks. Copy them into the session once per connection, or fill them on demand.
  2. **The connection lookup.** A `HashMap<u64, Slot>` probe and a 136-byte slot per event, before
     `ConnInner` itself; viltrum indexes an array by fd. A dense slab indexed by the token, with
     what the event path reads first in the slot's first line.
  3. **`Session` and its box.** The fields every read checks (`state`, `buf`, `ws`, `raw`, `h2`,
     `started`, `early_probe`, and the box's `secured`) on one line at the start.
  4. **The send path's lines** (`send_plain`'s response state, `check_sendable`'s write state), as
     ADR-237 did for `ConnInner`.
- Each of these is measured on its own (L2 misses per request with the same `perf stat` pass, and
  req/s by the usual same-run A/B) and lands only on a gain.
