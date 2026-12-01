# ADR-223: Encoding HTTP/1 responses into the send queue (an option, off by default)

English | [简体中文](223-encode-into-send-queue.zh-CN.md)

Status: accepted (2026-12-01). Follow-up of ADR-215.

## Context

After ADR-215, an HTTP/1 response on the I/O thread still takes three steps once the handler
answers:

1. `Responder::send` takes a buffer from the thread's `akio_buf` pool and encodes the status line,
   the fields and the body into it.
2. `ConnInner::send_owned` queues that buffer. Inside a read's callback (the loop corks the
   connection) the first answer of the read is queued as it is. Every later answer is copied into
   the queue's tail buffer (ADR-211), and its own buffer goes back to the pool.
3. The loop writes the queue once the callback returns: one `send` for the read's answers.

So for 16 pipelined requests per read, 15 answers are written twice: once by the encoder, then by
the copy into the tail. Each one also takes and returns a pooled buffer. The profile after ADR-215
put that copy and the pool's get and put at about 3% of akio's cycles in `pipelined`. viltrum
writes a response straight into its connection's write buffer, and aegon appends it into its
connection's batch buffer.

Encoding into the tail is not a benchmark shortcut. Every response is still encoded from its own
`Response`, with nothing precomputed or cached. Only the place it is encoded into changes. But it
changes when the send queue's memory is written: while the encoder runs, the connection's write
lock is held, and the tail buffer can grow. That is a different trade than the default path, so
it is an option.

## Decision

`HttpConfig::encode_into_send_queue` (default `false`). When it is on and a handler answers on
the I/O thread, the response is encoded by the connection, through a new hidden
`ResponseSlot::fill_with(hint, encode)`. `encode` writes the bytes and returns whether the
connection closes after them. `ConnInner::fill_with` encodes straight into the send queue's tail
only when every one of these holds:

- The position is ADR-215's inline one, filled on the callback that took it, with nothing in line
  before it. Any other position is encoded into a pooled buffer and filled as before, so the
  response order is untouched.
- The loop corks the connection, so the loop writes the queue after the callback and nothing
  writes the queue meanwhile. Uncorked, the response is encoded apart and written at once, as
  before.
- The bytes go out as they are: no transport (TLS seals them), no kernel TLS, not datagrams.
- No ring send is in flight (`ring_inflight == 0`). The encoder may grow the tail, and growing
  moves it, which a send the kernel is still reading cannot allow. With one in flight, the
  response is encoded apart and copied in, as before.

When the tail has room for `hint` bytes, the response is appended to it. If the tail is a small
first answer, it moves into a buffer of `RING_TAIL` with this one, as `push_copy_tail` does
(ADR-211; not with ring sends). Otherwise a new tail of at least `RING_TAIL` is queued. The hint
is 192 bytes plus the fields' bytes plus the body. A larger response grows the tail, which is
safe under the conditions above. A response with a file body (`Part::File`) keeps the old path.

akio-http's `encode` is unchanged and runs on the same `Response`, so the bytes on the wire are
the same with the option on and off. `tests/encode_into_queue.rs` checks that across pipelined
reads of mixed responses: closing, 204, HEAD, a 20 kB body, an odd status, a line break in a field
value, and a response sent later from another thread. The fuzz session runs with the option on,
since every other test runs the default path.

## Alternatives

- **On by default.** The bytes are the same and the saving is general. But while the encoder
  runs, the write lock is held: another thread's send to the same connection waits for one
  response's encoding. And the tail is written while queued, which code that reads the queue may
  not expect. Off by default keeps the path every deployment ran so far, until the option has run
  in production.
- **An exact size from the encoder, so the tail never grows.** That would let the encoder write
  into the tail even with a ring send in flight, but it costs a second pass over the fields.
  Falling back while a send is in flight costs only the copy the option saves, and in
  request-response traffic the next read's answers usually come after the last send completed.
- **Encoding straight into the socket's buffer through `writev` of the pieces.** That saves the
  encoder's copy too, but each response then needs a list of slices. akio-buf's pooled tail
  already keeps the system calls at one per read.

## Consequences

- Off: nothing changes.
- On, from a local microbench (`tests/h1_user_path.rs`, no socket, 16 pipelined requests per
  read, M-series): about 224 → 215 ns per request (−4%), same build, alternating runs.
- HttpArena entries turn it on. HttpArena's standard mode allows a non-default setting only
  where the framework's documentation recommends it for production: the field's documentation
  says when it helps (many small responses per read, handlers that answer inline) and what it
  costs.
- gpu51 A/B, HttpArena, off against on, 3 rounds: `pipelined` 1.030× under work stealing, 1.033×
  under event loops on epoll, 1.027× on io_uring; `baseline` 0.991–1.009× (BENCHMARKS, "Encoding
  into the send queue (ADR-223)").
