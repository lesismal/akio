---
id: D144
title: 'ADR-184: A WebSocket ended at once, what is queued dropped'
status: accepted
owner: lesismal
refs:
    - docs/adr/184-websocket-abort.md
created_at: "2026-11-27T07:47:08+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:29+08:00"
updated_by: lesismal
---

## Context

A tunnel link closes at once, dropping what it has queued, when the link fails (a frame that does not parse, a breach of its protocol), when a hub kicks a peer or revokes its token, and when a role stops: fit's WebSocket transport calls Abort, as its TCP, TLS and QUIC links call Close. akio-ws's WsSender had close(code, reason) alone, which queues a close frame behind what is queued (a tunnel link may have hundreds of MiB queued) and closes once it is written (a server) or once the peer answers or close_timeout passes (a client). A kicked or failed WebSocket link so went on sending what it…

## Decision

1. **WsSender::abort(&self)**, beside close, callable from any thread and from the handler's callbacks: marks the sender closed (later sends fail with Closed) and aborted (nothing more reaches the handler: WsSession::on_data drops what follows, and an abort inside a callback stops the rest of that read), drops what a plain session's batch or other threads' late queue collected, and has the transport end now. No close frame: the peer sees the transport end, as when a process dies, which is what on_close's 1006 (RFC 6455 section 7.1.5) reports to both ends. A second abort, and a close after it,…

## Consequences

- akit's WsWire::close (a failed link, a kick, a revoked token, a role stopped) aborts, as ConnWire::close closes a TCP link; the LLM mesh's links the same. - Cost: a WebSocket session reads one more atomic flag per read and per message delivered; a QUIC connection's delivering loop reads one more flag per round. DEV-PLAN section 4 names what a benchmark task should measure. - Tests (akio-http tests/ws_abort.rs over HTTP/1.1 plain and TLS and over HTTP/2, akio-h3 tests/ws_abort.rs over HTTP/3, akio-quic tests/control.rs for notify): either side aborting with a backlog queued behind a peer…
