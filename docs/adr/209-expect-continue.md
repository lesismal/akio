# ADR-209: `Expect: 100-continue` in the HTTP/1 client, and the server's `100 Continue` in its turn

English | [简体中文](209-expect-continue.zh-CN.md)

Status: accepted (2026-11-30). akit's A332 (I209, Doris and StarRocks Stream Load).

## Context

A Stream Load goes to a frontend, which answers `307` with a backend's address without reading
the body; the client sends the request again, to the backend. With `Expect: 100-continue` a
client sends the head alone and the body only after `100 Continue`, so a load (up to akit's
`max_request_bytes`, 16 MiB) crosses the network once. akio's HTTP/1 client sent the body with the
head whatever the fields said and skipped interim responses, so every load through a frontend sent
its body twice, and the frontend had to read or drop a body it did not want. akit's stopgap sends
the field (the frontends require it) with the body at once. fib's client has
`ExpectContinueTimeout`, as Go's does.

On the server side, akio-http answered `100 Continue` for a buffered body unless the declared
length was over `max_body_bytes` (then `413`, no `100`). For a streamed body it answered it before
the handler ran, so a streaming handler could not answer from the head (a redirect, a refusal)
without inviting the body first. Both sent it with a plain `Conn::send`, outside the connection's
ordered response positions, so with pipelining it could pass the responses of earlier requests.

## Decision

**Client** (`akio_http::client`, HTTP/1):

1. `ClientOptions::expect_continue_timeout: Option<Duration>` (default `None`) and
   `ClientRequest::expect_continue_timeout` / `ClientRequest::expect_continue_timeout(d)`, which
   overrides it per request, as the response header and idle timeouts do.
2. A request whose body is given whole, not empty, with an `Expect` field naming `100-continue`,
   and a wait set: the head is sent alone and the body held. `100 Continue` sends it at once. When
   the wait passes with no answer the body is sent anyway (RFC 9110 §10.1.1: a server may not know
   the expectation; Go's `ExpectContinueTimeout`). The wait is the connection's deadline in a phase
   of its own (`PHASE_CONTINUE`), the same timer as the header and idle timeouts (ADR-108): a
   protocol timeout, not a retry. The response header timeout starts once the body is sent.
3. A final response first ends the request with that response; the body is never sent, and the
   connection is closed after the response rather than reused: the server may still wait for the
   body it was told of. A redirect (`307` / `308` keep the body, as the client's redirect rules have it) then goes to
   its target with the body, which crosses the network once.
4. Not covered: a streamed body (`ClientRequest::streamed`) is the producer's to pace and is not
   held; `H2Client` does not wait (HTTP/2 has no such round trip worth saving here). Without a wait
   set nothing changes, whatever the fields say.

**Server** (`akio_http` HTTP/1 sessions):

5. `100 Continue` takes a response position of its own (`Conn::reserve_response`), so it follows
   the answers of earlier pipelined requests and precedes its own request's.
6. For a buffered body it is sent as before (after the size check: over the limit is `413` with no
   `100`). For a streamed body the handler runs first, on the head; the `100` is sent only if it
   still wants the body: not if it sent a response, stopped the body (`limit_body`) or closes the
   connection. One that took its responder to answer later (`detach`, `suspend`, as a reverse
   proxy streaming the body upstream does) still wants it and gets the `100`. Its position is then filled with nothing. What a client sends anyway is read and
   dropped, as for any body a handler answered before.

## Consequences

- akit's `akit-sync-doris` sets one second (fib's default) and drops its stopgap: a load
  redirected by a frontend sends its body once, to the backend.
- A request with the field and a wait costs one extra timer arm and a copy of the body kept
  until it is sent (the body is copied into the request bytes today anyway); no other request
  changes. The server's change costs a response position per `Expect: 100-continue` request.
- Tests (`crates/akio-http/tests/expect_continue.rs`): the body waits for `100`; a final status
  first skips it and closes; a redirect before the body sends it once, to the target; no answer
  sends it after the wait; no wait set sends it with the head; a streaming handler answering from
  the head sends no `100`, and the connection serves the next request; a reading one gets `100`;
  a pipelined `100` keeps its place; akio's client and server together.

## Related

- [ADR-101](101-streamed-bodies-linked-backpressure.md): bodies written as they are produced
- [ADR-108](108-client-timeouts-cancel-client-gone.md): the client's response timeouts
