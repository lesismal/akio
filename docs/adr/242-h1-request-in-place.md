# ADR-242: HTTP/1 requests parsed in place, plain responses encoded from their parts

English | [简体中文](242-h1-request-in-place.zh-CN.md)

Status: accepted (2026-12-04). akio-http's `parse`, `session`, `context` and `message`; HttpArena
`pipelined` and `baseline` against viltrum and aegon.

## Context

HttpArena (788dd4de, median of 3 at 4096 connections) had akio behind viltrum and aegon on
HTTP/1.1: `pipelined` viltrum 9.32M, aegon 8.87M, akio on io_uring event loops 8.56M, on epoll
event loops 8.11M, with work stealing 7.83M; `baseline` closer (akio on io_uring 1.28M ahead,
epoll event loops 1.12M against viltrum's 1.20M).

`perf stat` on the server's CPUs (gpu51, Zen 4 7800X3D, 5 s within a 20 s run), per request:

| `pipelined` | akio, epoll event loops | viltrum |
|---|---:|---:|
| req/s | 8.00M | 9.21M |
| user cycles | 1854 | 1253 |
| user instructions | 3215 | 2804 |
| user IPC | 1.73 | 2.24 |
| kernel cycles | 2996 | 2956 |
| syscalls | a `recvfrom` and a `sendto` per ~16 requests | the same |

`baseline`: user cycles 5596 against 3936, kernel 30.3K against 30.1K. The kernel does the same
work for both; the gap is all user space, and more in cycles than in instructions.

`perf annotate` of the top user functions (`Out::deliver`, `Session::process`,
`Response::with_body`, `Headers::spare`, `Response::encode`, the head parser) found single
32-byte vector loads taking 30–40% of a function's samples: copies of aggregates written a moment
before by several narrower stores (the `Request` built field by field and then moved, 296 bytes,
into `dispatch` and `Context::new`; the parser's `Head` returned through a slot and copied; the
`Response` (168 bytes) built by `Context::text` and moved through `respond`, `send` and into the
send queue; `Headers` taken from and put back into a thread-local `Cell`). Zen 4 cannot forward
such stores into a wider load: the load waits until the stores commit. The PMU counts it as
`ls_bad_status2.stli_other`; the HTTP/1 user path benchmark (`h1_user_path`, one thread, the
session fed pipelined requests) counted about 180 of them per request. Apple M-series cores
forward these, so the macOS profile did not show the cost.

## Decision

Build each aggregate where it stays, and move pointers or nothing:

- **Requests parsed in place.** The HTTP/1 parser fills in a `Box<Request>` taken from the
  thread's spare one (`h1_request`), not a `Head` returned by value and copied into a new
  `Request`. The session sets the addresses and certificates in it, reads the body into its
  `body`, and hands the box to `Context::new`; the context holds it as `ReqCell::Boxed`. When the
  handler is done, `recycle_request` empties it (target, fields, trailers, body, protocol,
  certificates, absolute form) and keeps it as the thread's spare for the next request parsed
  there. Storage larger than a spare keeps is let go: the target over the existing
  `SPARE_TARGET_MAX`, fields over `Headers::recycle`'s bounds, a body over 4 KiB.
- **Plain responses encoded from their parts.** `Context::text`, `bytes` and so `json` on an
  HTTP/1 context with nothing to apply to the response (no filter, extra field, response time
  header, span, observer, held head or body filter) encode the status line, `Content-Type`,
  `Content-Length`, `Date`, `Connection` and the body straight into the send queue
  (`encode_plain`), without a `Response`. The bytes are those `Response::with_body(..).encode`
  writes; `Response::encode` now shares the same helpers. Otherwise they take the old path.

HTTP/2, HTTP/3, detached and upgraded requests keep `ReqCell::Own` / `Shared` as before.

### Decisions

Made without the user, as the task asked; the user confirmed all four (2026-12-04):

- On by default, without an option: the wire bytes are identical, and the request a handler sees
  is the same (`h1_request_reuse` checks that nothing of one request shows in the next, in one
  read, in several and across connections of a thread).
- The spare request keeps a body buffer up to 4 KiB (`SPARE_BODY_MAX`, the response side's
  bound), so small request bodies do not allocate.
- HTTP/2 and HTTP/3 are left as they are: their requests come from the HPACK / QPACK decoders
  and are shared across tasks; HttpArena's gap was on HTTP/1.
- Not tried further: forcing inlining on `Session::process` (`#[inline(always)]` on the parser
  and dispatch made it larger, with more wide stack loads, and was reverted), building with other
  `target-cpu` flags (the entries build with `native`, as viltrum's), and reusing the whole
  `Context` (856 bytes; ADR-237's layout work is not redone).

## Consequences

HttpArena on gpu51, the same run, three rounds in alternating order (mean req/s; `main` is
origin/main before this change, the HttpArena entries' build). The response change alone is
"plain":

| profile | backend | main | this ADR | ratio | viltrum | ratio to viltrum, before → after |
|---|---|---:|---:|---:|---:|---:|
| `pipelined` | epoll event loops | 7.887M | 8.736M | 1.108× | 9.036M | 0.873 → 0.967 |
| `pipelined` | epoll event loops, plain only | 7.887M | 8.435M | 1.069× | | |
| `pipelined` | io_uring event loops | 8.767M | 10.175M | 1.161× | | 0.970 → 1.126 |
| `pipelined` | work stealing | 7.683M | 8.510M | 1.108× | | 0.850 → 0.942 |
| `baseline` | epoll event loops | 1.0715M | 1.0878M | 1.015× | 1.1374M | 0.942 → 0.956 |
| `baseline` | io_uring event loops | 1.2382M | 1.2667M | 1.023× | | 1.089 → 1.114 |
| `baseline` | work stealing | 1.0205M | 1.0446M | 1.024× | | 0.897 → 0.918 |

Per request on the server's CPUs (epoll event loops): `pipelined` user cycles 1866 → 1403
(viltrum 1269), user instructions 3233 → 2757 (viltrum 2825), kernel cycles unchanged (3056 →
3040); `baseline` user cycles 5612 → 5087 (viltrum 3868), instructions 6792 → 6166. Syscalls
per request and memory (45 MiB) are unchanged. Every round of every pair moved the same way.

`h1_user_path` (one thread, pinned, fat LTO, `target-cpu=native`, three alternating rounds):

| | main | plain | this ADR |
|---|---:|---:|---:|
| ns per request | 264.7 | 214.2 | 170.4 |
| encoded into the send queue (ADR-223) | 253.2 | 198.2 | 157.6 |
| user cycles (whole run) | 45.5G | 36.1G | 28.6G |
| user instructions | 135.8G | 120.9G | 115.0G |
| `ls_bad_status2.stli_other` | 6.52G | 3.66G | 1.26G |

Five sixths of the failed forwards are gone; the rest of the `baseline` gap to viltrum
(user cycles 5087 against 3868) is in the application's `query_i64`, a chunked body's decoder
allocation and the router's second lookup for a body mode, left for later.

- Public API unchanged. `Context::text`, `bytes` and `json` send the same bytes as before.
- A detached request moves into an `Arc` as before (the box is dropped); a suspended one moves
  with its box and becomes the spare of the thread that finishes it.
- One more `Box<Request>` per thread stays allocated between requests, with its spare storage.
