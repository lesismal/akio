# ADR-231: A streamed HTTP/1 body's timeout counts from when its held reads are let go

English | [简体中文](231-held-reads-body-timeout.zh-CN.md)

Status: accepted (2026-12-02). Follows ADR-101 (A21).

## Context

ADR-101 lets a handler hold a streamed request body's reads (`BodyReads::hold`), and on HTTP/1.1
the body timeout (`HttpConfig::body_timeout`) "does not fire while reads are held". The server
did that by checking the hold when a deadline came due: held, it re-armed the whole timeout;
not held, it closed the connection (the service already owns the response).

The hold is let go from any thread, and the I/O thread reads the connection again only once it
gets to it (akio-core's `hold_reads` wakes it). An expiry reaching the I/O thread in between, a
deadline armed while the reads were held, saw them not held and no read since, and closed the
connection: the client, which could not send while the reads were held, was timed out at once.
More generally a deadline re-armed during the hold counted from the re-arm, so after the release
the client had anything from nothing to the whole timeout.

This was the intermittent failure of `server_holds_a_streamed_body_and_paces_by_drains_http1`
on macOS (about one whole-file run in eleven, `Err(Closed)`): a 150 ms body timeout across a
500 ms hold, the hold let go from a thread of the test, the expiry posted before the I/O thread's
next read. A trace showed `hold(false)` and then, on the I/O thread, the expiry with the reads
not held and the connection closed.

## Decision

The HTTP/1 hold records when it was let go (`H1Reads`, under the lock that guards the hold, so a
release and an expiry see each other in one order). An expiry on a streamed body
(`Context::body_timeout_left`) then:

- re-arms the whole timeout while the reads are held (as before);
- re-arms what is left of the timeout since the release, if that was less than the timeout ago;
- otherwise closes the connection (as before).

So the client has the whole body timeout after the release, wherever the release happens. No
retry or polling is added: the deadline already in place is re-armed for the remainder, and a read
re-arms it as before.

HTTP/2 is unchanged: its streamed bodies do not count for the body timeout at all. HTTP/3 holds
go through `ConnSink::hold_reads` and have no server body timeout here.

## Consequences

- `BodyReads::hold`'s documentation says the timeout counts again from the release.
- An I/O thread blocked longer than the timeout after a release (a handler blocking it, which
  akio reports as a slow callback) still times the body out: the release time is taken on the
  releasing thread, not when the I/O thread reads again.
- Test: `a_body_timeout_due_as_held_reads_resume_counts_from_the_resume_http1`
  (`akio-http/tests/stream_bodies.rs`). It blocks the connection's I/O thread with another
  connection's handler so that an expiry posted during the hold is run 60 ms after the release;
  it fails every time without this change (`Closed`).
