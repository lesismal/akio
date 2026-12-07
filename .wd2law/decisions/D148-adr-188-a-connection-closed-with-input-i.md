---
id: D148
title: 'ADR-188: A connection closed with input it did not deliver resets its peer, on io_uring as on epoll'
status: accepted
owner: lesismal
refs:
    - docs/adr/188-close-resets-undelivered-input.md
created_at: "2026-11-28T11:41:49+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:29+08:00"
updated_by: lesismal
---

## Context

akit gives a FastCGI connection up in the middle of a response when its client went: it calls Conn::close while the application is still writing. On epoll the application learns it at once: finalize shuts the socket down (shutdown(Both)) and closes it, Linux finds received data unread and sends a reset, and the application's next write fails, as Go's net.Conn.Close makes it fail in fit. On io_uring, now and then, the application blocked until the kernel dropped akio's orphaned socket (tcp_fin_timeout, 60 s): ss showed akio's side in FIN-WAIT-2 with nothing queued and the application in…

## Decision

1. **Conn::close keeps one meaning on every backend**: a TCP connection closed with input its handler was never given resets its peer, after the FIN the shutdown sends. On epoll that is Linux's own rule for a socket closed with input unread. The io_uring backend now gives the same result: - input read but held (reads paused: held_in), or read after the handler closed but before the loop's finalize ran, sets SO_LINGER {on, 0} on the socket at finalize; - a multishot recv still in flight at finalize keeps the connection's socket open (Loop::reads_ending) until its final completion, with a…

## Consequences

- akit's FastCGI cut_connections passes on io_uring: the application's write is reset as on epoll. Nothing changes in akit. - macOS (kqueue) is unchanged: its stack ends a socket closed with input unread with a FIN, flushes that input, and resets the peer's next segment, so a peer still writing is reset there too, one segment later. Conn::close's documentation says so. - Cost on io_uring: closing a connection whose recv is armed pushes one cancel entry (its completion is ignored) and keeps the socket's Arc in a map until the recv's last completion, which the shutdown brings at once. The data…
