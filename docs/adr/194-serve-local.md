# ADR-194: A request made in process, answered by a `Service`

English | [简体中文](194-serve-local.zh-CN.md)

Status: accepted (2026-11-29). akit's A306.

## Context

A member behind NAT dials its manager, and the manager's calls to the member's Admin API arrive over
that WebSocket as messages: a method, a path, header fields and a body (fit's I149). fit answers
them with its Admin API's `http.Handler` called in process. akit's Admin API is an
`akio_http::Service`, whose handler takes a `Context` that only akio-http makes, for a request read
off a connection, so akit relayed each call to its own listener on loopback, which forces the API
to listen on TCP.

akio-http already serves `Service`s over transports outside the crate (HTTP/3 in akio-h3):
`transport::dispatch_conn` runs a service for a `Request` and answers through a `ConnSink`, and
`start_conn` does the same for a body that comes later.

## Decision

`akio_http::serve_local(&service, req: Request, reply: impl FnOnce(Response) + Send)` and
`serve_local_with(.., pool: Option<LocalPool>, ..)`, built on that transport interface with a sink
of their own:

- The handler runs on the calling thread as for a request read whole: `ctx.body()` is `req.body`,
  `Request::peer`/`local` are what the caller set, `Context::connection` is `None`.
- `reply` is called exactly once: with the response the handler gives at once or later from a
  `Detached`/`Suspended` on any thread; `500` for a handler that neither responds nor detaches
  (as on a connection) and for a `Detached` dropped unanswered (the sink's last clone dropped with
  the reply still pending).
- A streamed response is gathered and handed over whole once finished, with its trailers in
  `Response::trailers` (`Content-Length`/`Transfer-Encoding` removed); one dropped or reset
  unfinished answers `500`. A file body (`Response::file`) is read into `Response::body`.
- A service that streams request bodies (`BodyMode::Stream`) gets `req.body` as one chunk and then
  its end.
- `LocalPool` (`Arc<dyn Fn(Job) -> Result<(), Job>>`) is where `detach_to_pool` and
  `Context::executor` run work: the caller passes its connection's `ConnInner::execute`, say.
  Without one, `detach_to_pool` answers `503`, as a full pool does.
- No connection limits apply (body size, timeouts): the caller bounds what it hands in.

The `Request` is the caller's to build (`Request::new` and its public fields), rather than a
`LocalRequest` copy of the same fields.

## Consequences

- akit answers the manager's linked calls with its Admin API in process and drops the loopback hop
  (and the need for the API to listen on TCP).
- No change to any connection's path: a new sink type and two functions.

## Verification

`crates/akio-http/tests/local.rs`: a router answers a request with route parameters, query, header
fields and the peer given; a body echoed; 404; a detached answer from another thread; `500` for a
handler that does nothing and for a dropped `Detached`; a streamed response gathered with its
trailers; a streaming service gets the body as one chunk; `detach_to_pool` answers `503` without a
pool and runs on the one given. Each test checks the reply came exactly once.
