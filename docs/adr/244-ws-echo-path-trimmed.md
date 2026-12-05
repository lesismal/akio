# ADR-244: WebSocket echo path trimmed; data callbacks still timed one by one

English | [简体中文](244-ws-echo-path-trimmed.zh-CN.md)

Status: accepted (2026-12-05). akio-ws (`WsSession::on_data`, the frame decoder, `WsSender`).
Follows ADR-243, which profiled akio's WebSocket gap to aegon on HttpArena and left it.

## Context

ADR-243 measured the gap at `echo-ws-pipeline`, 512 connections, 16 messages per read, event loops
on io_uring (the akio-tuned entry): akio 20.59M msg/s against aegon 21.58M. A new profile on
gpu51 (`perf stat` and `perf record` on the server's 8 CPUs, 3 s of load, `main` `a47c2589`):

| | msg/s | user cycles per message | kernel cycles per message |
|---|---:|---:|---:|
| akio (event loops, io_uring) | 20.65M | 269 | 1609 |
| aegon | 21.58M | 220 | 1575 |

akio's user cycles in the WebSocket code, as a share of all cycles: `WsSession::on_data` 3.07%,
`WsSender::send_data` 2.32%, `unmask_copy` 1.25%, `from_utf8` 1.10%, the `on_data` closure 1.00%,
`emit_data` 0.70%. The clock (vDSO and `Timespec`) took 0.9%. No single hot spot: the cost is the
number of instructions and calls around each message. `send_data` was one large out-of-line
function (six registers saved, a 248-byte frame), built a 14-byte header on the stack and copied
it, then copied the payload through `memcpy`. The decoder ran the general header parse for every
frame. Each read cloned the `WsSender` for the batch guard (two reference counts up, then down).

The user asked for two optimizations:

1. **One clock read per batch of completions or events instead of one per data callback.** Every
   `on_data` is timed for the slow-callback report and `akio_loop_callback_seconds_total`.
2. **Less per-message work in the frame decoder and the send path.** The echoes of one read
   already leave as one write: a plain session collects what its handler sends during a read
   into a batch (ADR-114) and sends it at the end (ADR-207).

## Decision

1. **The decoder's fast path.** A frame to a server whose first two bytes say FIN, no reserved
   bits, text or binary, masked, and under 126 bytes, and that fits the size limit and the
   input, is decoded from those two bytes and its masking key, without the general header parse.
   Every other frame, and every error, takes the general path as before. `emit_data` is inlined.
2. **The batch append is inlined into the senders.** `send_text` and `send_binary` inline the
   batch's path: a short message that fits the batch's reservation is a two-byte header written
   directly and the payload appended. The rest of `send_data` (from another thread, fragmented,
   compressed or masked, or past the reservation) is out of line, unchanged.
3. **The batch guard borrows the session's sender** instead of cloning it.

No API, wire or ordering change: the same frames, in the same order, through the same batch.

**Not done: one clock read per batch.** It was built (data callbacks timed in runs of up to 16,
one clock read when the loop waits or polls; a slow run of several reported once with its number,
then callbacks timed singly for a while) and measured; see Consequences. On its own it was level
(0.994–1.010×), and the upper bound, callback timing switched off entirely, was 1.000–1.012× on
io_uring. That is not worth what it changes: `akio_loop_callback_seconds_total` would count
batches, a slow report could no longer always name the connection, and reports would come after
the batch's replies were sent, not before. The clock read per callback stays (the loops already
chain it: a callback's end is the next one's start, so it is one read per callback, not two).

### Decisions

- **Confirmed by the user (2026-12-05): the per-batch clock read stays not landed.** The
  reasoning first written while the user was away:
- **The per-batch clock read is not landed.** The user asked for it, and said a change of the
  metric's meaning was theirs to decide. It was measured instead of decided: with no measurable
  gain, the metric keeps its meaning (time per callback, every slow callback named). The patch
  is kept outside the repository if the user wants it anyway.

## Consequences

Same-run A/B on gpu51, `quiet.sh`, 3 rounds, order rotated (forward, reverse, shifted by half);
13 entries from `main` `a47c2589`: `main`, the clock change alone, this change, both, and `main`
with callback timing off (io_uring only). Ratios are the median of the per-round ratios
(min–max). Entries: akio-tuned (event loops, io_uring), akio-evloop (event loops, epoll), akio
(work stealing, epoll).

This change against `main`:

| Profile, connections | io_uring | epoll event loops | work stealing |
|---|---:|---:|---:|
| `echo-ws-pipeline` 512 | 1.029 (1.018–1.040) | 1.034 (1.022–1.036) | 1.033 (1.030–1.034) |
| `echo-ws-pipeline` 4096 | 1.029 (1.027–1.031) | 1.025 (1.024–1.026) | 1.030 (1.025–1.031) |
| `echo-ws-pipeline` 16384 | 1.019 (1.006–1.030) | 1.024 (1.022–1.044) | 1.014 (1.004–1.022) |
| `echo-ws` 512 | 1.007 (1.006–1.007) | 0.999 (0.996–1.001) | 1.004 (1.003–1.022) |
| `echo-ws` 4096 | 1.005 (1.003–1.018) | 1.009 (0.996–1.011) | 1.005 (1.004–1.009) |
| `echo-ws` 16384 | 1.002 (0.998–1.003) | 1.008 (0.996–1.013) | 0.994 (0.993–1.010) |
| `baseline` 4096 (guard) | 0.995 (0.995–1.000) | 0.998 (0.985–1.003) | 1.004 (0.996–1.005) |

Medians (msg/s), `main` → this change: `echo-ws-pipeline` 512 on io_uring 20.99M → 21.60M (aegon
21.58M in the 2026-12-03 rerun), on epoll event loops 18.90M → 19.55M, with work stealing 18.14M →
18.71M. `echo-ws` (one message per read) is limited by the kernel's per-read cost and moves
within ±1%. Memory and CPU are unchanged (the server's 8 CPUs are busy either way).

The clock change, for the record:

| Profile, connections | clock change alone (io_uring / epoll / stealing) | timing off (io_uring) |
|---|---|---:|
| `echo-ws-pipeline` 512 | 0.994 / 1.007 / 1.002 | 1.002 |
| `echo-ws-pipeline` 4096 | 1.000 / 1.000 / 1.002 | 1.006 |
| `echo-ws-pipeline` 16384 | 0.997 / 1.003 / 0.998 | 1.003 |
| `echo-ws` 512 | 1.006 / 0.999 / 1.005 | 1.005 |
| `echo-ws` 4096 | 1.004 / 1.005 / 1.002 | 1.012 |
| `echo-ws` 16384 | 0.999 / 1.003 / 0.996 | 1.000 |
| `baseline` 4096 | 0.999 / 0.992 / 1.010 | 1.005 |

Both changes together gave `echo-ws-pipeline` 1.035 / 1.035 / 1.026 on io_uring (512 / 4096 /
16384 connections), within half a percent of this change alone.

- Tests: `short_masked_frames_decode_whole_split_and_back_to_back` (every length up to 125, text
  and binary, whole, split at every byte, back to back; the size limit and invalid UTF-8 still
  refused); the akio-ws suite, and akio-http's WebSocket suites, pass.
- What is left against aegon on `echo-ws-pipeline` is the UTF-8 check, which RFC 6455 requires
  and which `&str` needs without `unsafe`, unmasking, and the kernel's cycles per message (about
  2% more than aegon's). The epoll entries' further gap is one `recvfrom` and one `sendto` per read
  (ADR-217).
