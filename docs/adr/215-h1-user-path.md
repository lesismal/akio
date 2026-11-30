# ADR-215: Less user-space work per HTTP/1.1 request

English | [简体中文](215-h1-user-path.zh-CN.md)

Status: accepted (2026-12-01). Follow-up of ADR-211 and of the 2026-11-30 HttpArena run.

## Context

After ADR-211, akio's HTTP/1.1 `pipelined` profile on HttpArena still trailed viltrum's by about
a quarter. Both servers make the same system calls (one `recvfrom` and one `send` per 16
requests) and the kernel's cost per request is about the same. The difference is in user space:
akio spent about 2.1× viltrum's user cycles per request. Nothing allocates per request
(`pipelined_allocs.rs`), so the remaining cost is plain work in parsing, dispatching and
encoding.

To measure that work alone, `crates/akio-http/tests/h1_user_path.rs` runs the whole HTTP/1.1
session (parse, route, handler, encode, queue) on a connection that has no kernel socket. Like the
loop, it corks the connection around each read, and it reads 16 pipelined requests at a time. On
`main` it measured about 257 ns per request (Apple M-series, release). A sampled profile of that
loop put these costs at the top:

- `core::str::from_utf8`, 8.5%. It ran six times per request on short strings: the method, the
  target and each name in akio-ws's parser, then each value in akio-http.
- `memmove`, 12% of the samples. Small copies of variable length: header fields into `Headers`,
  each piece of the encoded head, `push_uint`'s digits and the `Date` text.
- `Request::path`, about 2%. It used `split('?')`, whose generic searcher is costly for a target
  of a few bytes, and the router calls it for every request.
- `h2c_settings`, 1.6%. It scanned every request's headers for `Upgrade: h2c`, though few
  requests carry an `Upgrade` field at all.
- The ordered response queue, about 3.6%. Each request locked `ConnInner::ordered` twice: once to
  reserve its position and once to fill it, with a `VecDeque` push and pop between them. Yet a
  handler on the I/O thread almost always answers before it returns, while nothing is waiting in
  line.

## Decision

The scheduling, the parser's grammar and checks, the limits, the header-injection guard and the
public API stay as they are. Five changes:

1. **One UTF-8 check per request head.** Method, target and names are ASCII by the parser's own
   checks, so a head is UTF-8 exactly when its values are. akio-ws's `fields` now stores each
   field line raw. Once the head is complete, `split_fields` checks the whole head as text once and
   slices the names from it; a head with obs-text in a value has its names checked one by one, as
   before. A `#[doc(hidden)]` entry point, `parse_request_text`, hands that text to akio-http,
   which slices the values from it instead of checking each one again. A head that is not UTF-8
   is a 400, as before: only a value can make it so. The names are still `&str` and the values
   still bytes, and both crates keep `#![forbid(unsafe_code)]`.
2. **Encoding with fewer, fixed-size copies.** The usual status codes have their whole status line
   as one static string. Header names are told apart by length before they are compared. The
   line-break guard scans bytes instead of `char`s. `Date` is copied as a 29-byte array, and
   `push_uint` writes numbers below 100 directly.
3. **`Request::path` and `query` find `?` with a byte loop.**
4. **The `h2c` upgrade check runs only for a request with an `Upgrade` field.** `on_head` already
   makes one pass over the fields for framing; it now records whether `Upgrade` is among them.
   `dispatch` and `may_take_over` use that flag instead of looking the field up again.
5. **Inline response positions (akio-core).** `Conn::reserve_inline_response` (`#[doc(hidden)]`)
   gives an inline position when nothing is in line (`ordered_empty`, an atomic the ordered lock's
   guard keeps up to date on unlock). It is a sentinel number, and taking it costs no lock. While
   the returned `InlineScope` lives, filling the position on this thread sends it at once, as
   `fill` does for the first in line, with no queue. Any other use first puts it in line in its
   place. That covers another position reserved after it, a fill from another thread or after the
   scope ended, its number asked for (`on_gone`), a stream, or parts. Whichever lock of `ordered`
   comes first does this (a CAS on `ConnInner::inline`), so from then on it is an ordinary
   position. akio-http's `dispatch` uses it for handlers that run on the I/O thread and drops the
   scope when the handler returns. A detached response, a pooled handler (`handlers_on_logical_pool`
   keeps `reserve_response`), a streamed body and `Expect: 100-continue` keep their order exactly as
   before.

   Why the order holds: positions are added only on the I/O thread, in request order. An inline
   position is taken only when the queue is empty, and every position added after it passes
   through the lock, which puts the inline position in line first. A direct send happens only on
   the thread whose callback took the position, within that callback, and only if the CAS from
   `INLINE_OUT` succeeds. In that case nothing was reserved after the position and nothing earlier
   is still waiting, so no other ordered send can run at the same time.

## Alternatives

- **`unsafe` `from_utf8_unchecked` for names.** It would take `unsafe` out of the parser crates'
  `forbid`, for less than the single check gains.
- **Validate the whole read buffer once.** Pipelined bodies may be binary, and a buffer that fails
  would need the per-head path anyway.
- **Encode straight into the connection's queue tail.** This would save the akio-buf round trip
  and one ~120-byte copy per answer. But the slot would have to lend the write state to the
  encoder across crates, as ADR-211 found; left for later.
- **Copy all fields into `Headers` as one block.** This needs a fourth index per field, because
  names and values would no longer be adjacent. It changes the `Headers` storage that every
  protocol shares, for about 2%.

## Consequences

- Tests: `names_from_text_and_not` (akio-ws) covers text heads, obs-text heads and long names.
  `status_lines_match_the_reason_phrases` (akio-http) checks the static lines against `reason`
  and `push_uint` against `to_string`. `inline_tests` (akio-core) covers inline positions filled in
  their scope, after it, from another thread, behind a later position, through `seq`, streams,
  parts and `close_after_responses`. `pipelined_allocs.rs` still counts 0 allocations per request.
- `h1_user_path.rs` (ignored; run it with `--ignored --nocapture`): about 257 → 218 ns per request
  on the same machine in alternating runs (0.85×).
- Measured on HttpArena (gpu51, 3 rounds in alternating order, against `main` at `5870998b`):
  - Work stealing: `pipelined` 1.043× (1.042–1.045), 7.17M → 7.48M req/s. `baseline` 1.010×
    (0.997–1.012).
  - Event loops: `pipelined` 1.051× (1.050–1.058), 7.39M → 7.77M. `baseline` 1.012×
    (0.999–1.012).

  The system calls are unchanged: one `recvfrom` and one `sendto` per 16 requests. akio's share of
  the server's cycles fell from 42.5% at 7.12M req/s to 40.4% at 7.42M, about 9% fewer user cycles
  per request. viltrum (9.24M in the same setup) is still ahead. What remains is mostly
  `Session::process`, `dispatch` and `Response::encode` themselves: the moves of `Context` (856
  bytes) and `Request` (296 bytes), and the copy of each answer into the queue's tail. Details in
  [BENCHMARKS](../BENCHMARKS.md#http11-user-space-path-adr-215-same-run-ab-2026-12-01).
