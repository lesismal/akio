# ADR-207: WebSocket echo on epoll: the batch written at the end of the read, `send` for one chunk

English | [简体中文](207-ws-echo-epoll-writes.zh-CN.md)

Status: accepted (2026-11-30). HttpArena 2026-11-30 report, section 7, item 5.

## Context

On the 2026-11-30 HttpArena run (gpu51, 8 server CPUs), akio with work stealing (the default
since ADR-104) was 17–20% behind aegon on echo-ws, and 0.880× akio with event loops at 512
connections. ADR-114 had named the per-message costs (UTF-8 checking, unmasking, one send per
read), and the plan was to send through the io_uring ring.

That plan does not reach work stealing. Work stealing runs only on epoll and kqueue listeners;
io_uring always uses event loops (`bind_one` in `crates/akio/src/lib.rs`), and the HttpArena entry
is on epoll unless `AKIO_BACKEND=uring`. io_uring already sends through the ring (ADR-106).

`perf` on gpu51 (echo-ws-pipeline, 512 connections, 4 s, both schedulings, `main` 4eedcbd6):

| | work stealing | event loops |
|---|---:|---:|
| messages/s | 15.53 M | 17.28 M |
| `recvfrom` / `writev` per read | 1 / 1 | 1 / 1 |
| messages per read | ~16 | ~16 |
| instructions per message | 1853 | 1795 |
| cycles per message | 2323 | 2252 |
| CPUs busy (of 8) | ~7.4 | 8 |
| `futex` / context switches in 4 s | 45 k / 45 k | 100 / 841 |

The two schedulings do almost the same work per message (+3%). Most of the difference is CPU
time work stealing leaves idle while workers park and wake: that is the scheduling mechanism,
which this change leaves alone (load balance and stability come first; the readiness work is its
own item). The frames are about 5 bytes of text, so unmasking and UTF-8 checking cost call
overhead, not bandwidth: SIMD would not help. The user-space symbols were `WsSession::on_data`
3.3%, `WsSender::send_data` 2.0%, `unmask_copy` 1.1%, `from_utf8` 0.9%; the kernel's system call
entry and exit about 10%.

What is left on epoll is per read: the system calls and the copies around them.

## Decision

1. **`send` for one chunk.** `ConnInner::write_queue` writes a queue of one byte chunk with
   `send` instead of `writev`. On a socket `writev` goes through the file write path (the iovec
   import, the write checks, the modify notification) before it reaches the socket; `send` goes
   to the socket directly. An echo's or a batch's answer is one chunk. Two or more chunks keep
   `writev`.
2. **The batch is written at the end of the read.** A plain WebSocket session (ADR-114) collects
   what its handler sends during one read, then gave it to the connection's queue, under the
   loop's cork, and the loop wrote the queue after `on_data`: a copy into a pooled buffer, then
   the write, then the buffer back to the pool. `ConnInner::send_admitted_last` (doc-hidden, for
   the loop thread inside the connection's callback) writes it at once when nothing is queued:
   the loop's cork only gathers what one callback sends, and the batch is the rest of it. Bytes
   already queued keep it behind them, an application's own `cork` holds it, and with ring sends
   (ADR-106) it goes to the queue for the ring as before. What other threads sent during the read
   (the late queue) and a close still follow it, in order.
Considered and not done:
- Skipping `from_utf8` for ASCII text needs `from_utf8_unchecked`, and akio-ws is
  `#![forbid(unsafe_code)]`; the check is 0.9%.
- SIMD unmasking and UTF-8 checking: the messages are too short for it to matter.
- The unmask tail in one word (pad the bytes after the last 8-byte word, XOR once, copy back).
  The branch measured below had it; a microbenchmark afterwards (`rustc -O -C target-cpu=native`,
  Apple M-series) put it at 4.6–7.0 ns for 3–7 bytes against 1.6–2.4 ns for the byte loop, the two
  variable-length copies becoming `memcpy` calls, and `unmask_copy` grew from 1.1% to 1.7% of the
  A/B's profile. It was taken out; the byte loop stays.
- Anything in the work-stealing scheduler (parking, the poller, how rounds are queued).

## Consequences

HttpArena on gpu51, same-run A/B, 3 rounds (`akio-steal` = `main` vs `akio-steal-we` = this
branch, both work stealing on epoll): see docs/BENCHMARKS.md, "WebSocket echo on epoll
(ADR-207)".

| Profile, connections | `main` | this branch | ratio (median) | per round |
|---|---:|---:|---:|---:|
| echo-ws 512 | 1,069,223 | 1,124,816 | 1.052 | 1.038–1.071 |
| echo-ws 4096 | 1,143,325 | 1,193,971 | 1.044 | 1.042–1.046 |
| echo-ws 16384 | 958,876 | 1,015,920 | 1.059 | 1.059–1.087 |
| echo-ws-pipeline 512 | 15,738,310 | 16,402,144 | 1.042 | 1.015–1.052 |
| echo-ws-pipeline 4096 | 16,489,484 | 16,910,406 | 1.026 | 1.023–1.027 |
| echo-ws-pipeline 16384 | 14,040,133 | 14,537,150 | 1.035 | 1.033–1.044 |
| echo-ws-limited 512 | 791,139 | 794,629 | 1.004 | 1.004–1.019 |
| echo-ws-limited 4096 | 796,331 | 808,799 | 1.016 | 1.016–1.026 |

echo-ws (one message per read) gains 4–6%, echo-ws-pipeline 3–4%, echo-ws-limited (which
reconnects every 10 messages and is held by the load generator) 0–2%. Against the 2026-11-30 run's
event loops (1.25 M at 512 connections) work stealing is still behind: the rest is the parking
described above.

`perf stat` on the server's CPUs, 4 s, 512 connections, same images (`main` / ADR-207):

| | echo-ws-pipeline | echo-ws |
|---|---:|---:|
| messages/s | 15.78 M / 16.50 M | 1.09 M / 1.11 M |
| `writev` per read | 1 / 0 | 1 / 0 |
| `sendto` per read | 0 / 1 | 0 / 1 |
| cycles per message | 2359 / 2260 (−4.2%) | 34.3 k / 32.6 k (−4.8%) |
| instructions per message | 1855 / 1814 (−2.2%) | 22.7 k / 21.7 k (−4.5%) |

The A/B and these numbers come from the branch with the one-word unmask tail (see above), which cost a little
of the gain; the code as landed has the byte loop.


- The change is in the write path that both schedulings share and in akio-ws, so event loops
  get it too (the same one receive and one send per read).
- `send` for one chunk applies to every protocol on epoll and kqueue, HTTP/1 responses included.
- `send_admitted_last` is outside the semver promise (`#[doc(hidden)]`, like `send_admitted`).
- Tests: `crates/akio-core/tests/send_last.rs` (written at once under the loop's cork; behind
  queued bytes; an application cork kept; ring mode left to the ring; refused once closing); the akio-ws, akio-http
  WebSocket (ws, ws_abort, ws_pacing, h2_ws) and akio-core tests pass.
