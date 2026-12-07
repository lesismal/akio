---
id: D149
title: 'ADR-189: A WebSocket''s late queue is counted by pacing and bounded by its connection'
status: accepted
owner: lesismal
refs:
    - docs/adr/189-websocket-late-queue-pacing.md
    - ADR-184
created_at: "2026-11-28T13:36:33+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:29+08:00"
updated_by: lesismal
---

## Context

A server-side WebSocket over TCP or TLS without compression is "plain" in akio-ws (session.rs, since 26b811df): while its I/O thread is inside on_data, what the handler sends collects in a thread-local batch sent once when the read ends, and what other threads send meanwhile goes to a late queue (TxShared::late) sent right after the batch, so that a message another thread sends because of one the handler sent cannot overtake it.

## Decision

1. **The late queue counts as queued.** On a plain session queued_bytes is the connection's queue, plus the late bytes (kept in an atomic beside the queue, read without its lock), plus, asked from inside the read on the I/O thread, what the handler's batch holds. 2. **on_drain waits for the late bytes.** A waiter set while late bytes are held is kept with them and handed to the connection (ConnInner::on_drain) when they join its queue at the end of the read; it runs once that queue is written. A waiter set while nothing is late goes to the connection as before (the connection's queue does not…

## Consequences

- akit's pacing gate (akit-tunnel/src/pace.rs) holds the console's reads while the late queue fills, and large_transfers_both_ways no longer meets a refused send; akit changes nothing. - A refusal now happens where the connection's own would (default 64 MiB), not at 4 MiB. - Cost: a late send takes the connection's write lock to read send_room (only while a read is in progress); begin_batch and end_batch take the same locks as before; the handler's per-message path inside the read is unchanged (a comparison against its reservation). - on_drain set from inside the read no longer runs at once…
