---
id: D143
title: 'ADR-183: A WebSocket''s reads held, its drain heard, and its peer''s address'
status: accepted
owner: lesismal
refs:
    - docs/adr/183-websocket-pacing.md
    - ADR-101
    - ADR-181
created_at: "2026-11-27T05:16:37+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:29+08:00"
updated_by: lesismal
---

## Context

A tunnel link, and a link of an LLM mesh, carries many streams whose bytes come from other connections. When the link's queue passes its high water, what feeds it is held and resumes once the queue drains; when what the link delivers cannot be written on, the link's own reads are held, so that the peer's window stops it (rules 8 and 9; fit's WebSocket links have SetReadPaused and OnDrain as its TCP ones do). akio-ws's WsSender had queued_bytes and nothing else of the kind: no way to stop reading a WebSocket, no callback when its queue drains, no peer address (which a hub's per-address bounds…

## Decision

1. **Methods on WsSender**, the handle an application already keeps and uses from any thread, rather than a WsHandler::on_drain callback: hold_reads(bool), on_drain(FnOnce), peer_addr() -> Option<SocketAddr>, set_relayed(bool) and set_max_queued_bytes(Option<usize>) -> Result<()>. They mirror Conn's, so a relay maps a WebSocket link onto the same wire abstraction as a TCP one; a waiter set per use (the last one wins) needs no watermark configured in the library and no state in idle sessions. 2. **The transport does the work.** akio-ws's doc-hidden WsLink (the non-TCP transports) gets…

## Consequences

- akit's WebSocket links map hold_reads, on_drain, queued and peer onto these, as its TCP links do onto Conn; the LLM mesh holds a link's reads while a stream's reader is slow past its window. - Cost: an HTTP/2 client WebSocket's DATA reads one atomic flag; its link state grows by a flag and a waiter slot; an HTTP/3 WebSocket link holds an Arc of its connection's drain map. Nothing else on a data path. DEV-PLAN section 4 names what a benchmark task should measure. - Tests (akio-http tests/ws_pacing.rs, akio-h3 tests/ws_pacing.rs, on the backends the suites run): over HTTP/1.1, HTTP/2 and…
