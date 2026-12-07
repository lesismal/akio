---
id: D199
title: 'ADR-240: An HTTP/2 connection carrying a tunnel is relayed, its tunnels paced on writes'
status: accepted
owner: lesismal
refs:
    - docs/adr/240-h2-tunnel-relayed.md
    - ADR-191
created_at: "2026-12-04T12:26:55+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:32+08:00"
updated_by: lesismal
---

## Context

Every akio connection stops reading while its output queued for the peer is past Config::write_high_watermark (256 KiB by default). A relay's connections opt out (ConnInner::set_relayed, ADR-191): their output is the far side's data, and a peer that reads only once it can write would wait on us while we wait on it. akio-socks marks both ends of its TCP tunnels relayed, but an HTTP/2 connection carrying CONNECT tunnels (A134) was not.

## Decision

- **Relayed.** A stream that becomes a tunnel (a 2xx streamed to a CONNECT, or an accepted extended CONNECT) marks its connection relayed, for the rest of the connection's life. - **Written, not framed.** On HTTP/2, StreamWriter::queued_bytes (and the WebSocket sender's on an extended CONNECT) is the stream's bytes not framed yet plus the connection's send queue, as its documentation always said ("written but not yet on the wire"). on_drain runs once the stream's bytes are framed and the connection's queue is down to its write_high_watermark (ConnInner::on_queued_below), or when either goes…

## Consequences

- Test: h2_a_client_whose_reader_waits_on_its_writer_is_not_deadlocked (akio-socks connect_streams). A client writes its frames under a lock, its reader's WINDOW_UPDATEs included, as Go's does, with 64 KiB socket buffers (loopback's own grow to megabytes and hide the stall), a reader that starts 300 ms late, and 16 MiB through an echo upstream on each of two tunnels. Before the change the client's write times out (the proxy stopped reading) in every run tried; after it, the test passes in 0.7 s (5 runs of 5 on macOS, and the gpu51 matrix). - A file served on HTTP/2 (FilePump) now pauses on…
