# ADR-240: An HTTP/2 connection carrying a tunnel is relayed, its tunnels paced on writes

English | [简体中文](240-h2-tunnel-relayed.zh-CN.md)

Status: accepted (2026-12-04). akio-http's HTTP/2 server, akio-socks' `CONNECT` on a stream;
akit decisions-pending row 67.

## Context

Every akio connection stops reading while its output queued for the peer is past
`Config::write_high_watermark` (256 KiB by default). A relay's connections opt out
(`ConnInner::set_relayed`, ADR-191): their output is the far side's data, and a peer that reads
only once it can write would wait on us while we wait on it. akio-socks marks both ends of its
TCP tunnels relayed, but an HTTP/2 connection carrying `CONNECT` tunnels (A134) was not.

Go's net/http2 Transport is such a peer: its read loop writes WINDOW_UPDATE under the
connection's write lock, which a writer holds while blocked in a write. Once the echo of a
tunnel filled the proxy's output past the watermark, the proxy stopped reading; the client's
writer then blocked holding the lock, its reader blocked on the lock and read nothing more, and
the proxy's output never went down. akio's own test client deadlocked the same way before it was
given a writer thread of its own.

Relaying the connection alone would trade the deadlock for an unbounded queue: the tunnel paced
the upstream on the stream's queue (`StreamWriter::queued_bytes`, `on_drain`), which counts only
bytes not yet framed. With the windows a client usually opens (Go's: 1 GiB for the connection),
everything is framed at once and waits in the connection's send queue, which nothing then
bounded.

## Decision

- **Relayed.** A stream that becomes a tunnel (a `2xx` streamed to a `CONNECT`, or an accepted
  extended `CONNECT`) marks its connection relayed, for the rest of the connection's life.
- **Written, not framed.** On HTTP/2, `StreamWriter::queued_bytes` (and the WebSocket sender's
  on an extended `CONNECT`) is the stream's bytes not framed yet plus the connection's send
  queue, as its documentation always said ("written but not yet on the wire"). `on_drain` runs
  once the stream's bytes are framed and the connection's queue is down to its
  `write_high_watermark` (`ConnInner::on_queued_below`), or when either goes away.

The connection's queue is shared, so a stream may wait behind another's frames; it is the same
queue whose watermark paused the whole connection's reads before, so no producer waits longer
than it did then. akio-socks needs no change: it already paces on `queued_bytes` and `on_drain`.

## Consequences

- Test: `h2_a_client_whose_reader_waits_on_its_writer_is_not_deadlocked` (akio-socks
  `connect_streams`). A client writes its frames under a lock, its reader's WINDOW_UPDATEs
  included, as Go's does, with 64 KiB socket buffers (loopback's own grow to megabytes and hide
  the stall), a reader that starts 300 ms late, and 16 MiB through an echo upstream on each of
  two tunnels. Before the change the client's write times out (the proxy stopped reading) in
  every run tried; after it, the test passes in 0.7 s (5 runs of 5 on macOS, and the gpu51
  matrix).
- A file served on HTTP/2 (`FilePump`) now pauses on the connection's queue too, so a client
  that reads slowly holds at most about 256 KiB of a file in the server's queue, not its
  windows' worth.
- A connection that carried a tunnel stays relayed: its other streams' responses no longer pause
  its reads either. They are paced by HTTP/2 flow control and `max_conn_pending_bytes`, and a
  producer pacing on `queued_bytes` or `on_drain` now sees the connection's queue.
- HTTP/1.1 tunnels and HTTP/3 are unchanged: the first already take the connection over as a
  relay; HTTP/3's streams are paced by QUIC.
- akit decisions-pending row 67 is closed by this; the row is struck when akit's pin moves.

## Addendum: the test's stall under load was the kernel's (2026-12-04)

The test failed about once in 40 to 120 runs on gpu51 with copies running beside it and a CPU
hog, always the same way: the client's write timed out after about 31 s. Snapshots taken during
the stall (`Engine::connections` and `ss`) showed the proxy had read everything the kernel gave
it, echoed it all, and queued nothing; the client's socket, whose receive buffer the test had
fixed at 64 KiB (`SO_RCVBUF`, which locks it), was over that buffer, had acknowledged nothing for
6 s and was backing off its retransmissions. Tracing `skb:kfree_skb` named the drops: in-window
data the locked buffer had no memory for (`PROTO_MEM`), then every later segment from the proxy,
which was now ahead of the client's window, as `TCP_INVALID_SEQUENCE`, `TCP_INVALID_END_SEQUENCE`
or `TCP_OLD_SEQUENCE`: dropped whole by Linux 7.0, their acknowledgements unread. The client's
writer waited for those acknowledgements and its reader waited for the writer. gpu51's `lo` has
an MTU of 1500, which makes the overrun likelier. An unlocked receive buffer grows to take
in-window data instead.

The test no longer locks a receive buffer. Both sides send from a fixed 64 KiB (`SO_SNDBUF`; the
proxy's accepted sockets take its listener's), and on Linux both receive windows are capped at
64 KiB with `TCP_WINDOW_CLAMP`, which limits what is advertised, not what may be held. With the
relay mark taken out it still fails as before (11 runs in 12 on gpu51 across work stealing,
event loops and io_uring, against 10 in 12 for the old settings; 3 in 3 on macOS); with it, it
passed 3600 runs in 3600 under the same load. akio was never the one that stopped.
