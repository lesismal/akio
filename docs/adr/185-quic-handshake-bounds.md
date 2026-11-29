# ADR-185: The QUIC server's handshake bounds

English | [简体中文](185-quic-handshake-bounds.zh-CN.md)

Status: accepted (2026-11-27). akit's A245.

## Context

A QUIC handshake costs the server a connection's state, a TLS handshake (a signature) and up to
three times the bytes it received, for one Initial that costs its sender nothing and may come from a
forged address. fit's tunnel hub bounds what handshakes may hold: `handshake_timeout` (10 s) drops a
connection whose handshake is not done in time, and `max_handshakes` (64) bounds those in progress:
past half of them a client proves its address with a Retry first, so Initials from forged addresses
hold at most half, and past all of them a new client's Initial is dropped (it sends it again and gets
in once a handshake is over). akit's hub, on akio-quic, needs the same. akio-quic had
`ServerConfig::max_connections` (every connection, refused with `CONNECTION_REFUSED`), a Retry from
a fixed 4096 handshakes in progress (and always, behind a hidden switch), and no bound on how long a
handshake may take but the idle timeout, which every packet the client sends renews.

## Decision

1. **`ServerConfig::max_handshakes(n)`** (default `DEFAULT_MAX_HANDSHAKES`, 8192; `usize::MAX`
   lifts it; 0 is taken as 1). The endpoint already counts handshakes in progress (from a new
   connection to its `HandshakeDone` or `Drained` event, shared by a server's clones). For a new
   client's Initial, after the accept filter and `max_connections`: at `n` it is dropped, nothing
   kept and nothing sent, and counted in `QuicServer::refused_connections()`; from `n / 2` on, one
   without a valid token (a Retry's, or NEW_TOKEN's) gets a Retry, as before from 4096. The default
   keeps the old threshold (half of 8192) and adds the cap above it. Dropping rather than
   `CONNECTION_REFUSED`: the overload is brief (a handshake takes milliseconds), and the client's
   own retransmission gets it in once there is room, as fit's listener does; a full server stays
   refused with `CONNECTION_REFUSED` through `max_connections`.
2. **`ServerConfig::handshake_timeout(Option<Duration>)`** (default `DEFAULT_HANDSHAKE_TIMEOUT`,
   10 s; `None`: only the idle timeout). A server connection's deadline is set when it is made and
   cleared when its handshake is confirmed (`confirm`, which also tells the endpoint); it is one more
   timer in `poll_timeout`, and on expiry the connection is drained at once, without a
   `CONNECTION_CLOSE`, as on an idle timeout: the handler's `on_close` gets `TimedOut`, the
   endpoint forgets the connection and its place among `max_handshakes`. A timer about time, not a
   retry. A server setting only (see "Not done").
3. **No new counter.** A dropped Initial counts as refused (a client sending it again counts again);
   the documentation of `refused_connections` says both.

## Consequences

- akit's hub maps its QUIC listener's `handshake_timeout` and `max_handshakes` onto these, with
  fit's defaults (10 s, 64) in its own configuration; the time a connection may go without its
  link's stream after the handshake stays akit's (a timer of its own, as fit's `streamWait`).
- Behaviour change: a server's handshakes now end after 10 s by default (before, only the idle
  timeout of 30 s, renewed by every client packet, ended them); and past 8192 in progress new
  clients wait instead of all being taken.
- Cost: one comparison per new client Initial, one more deadline in a server connection's timer
  until its handshake is confirmed; nothing per packet after it. DEV-PLAN section 4 names what a
  benchmark task should measure.
- Tests: akio-quic's simulation (`handshakes_bounded_with_retry_past_half`: straight in under half,
  a Retry then in from half, dropped unanswered at the limit, room again once handshakes end;
  `handshake_timeout_drops_a_stalled_handshake`: a stalled handshake drained with `TimedOut`
  between 2 and 4 s of a 2 s timeout, a completed one kept past it) and `tests/limits.rs` over UDP
  through a relay that stalls handshakes (a stalled handshake gone within the timeout, a completed
  one kept, none dropped without a timeout; with `max_handshakes(2)`, the second client getting a
  Retry and the third waiting until the stalled ones time out, counted as refused).
- Not done: a separate count of handshakes timed out (they end with `TimedOut` like idle
  connections); `INVALID_TOKEN` for a bad Retry token (it is still dropped, as before); a
  handshake timeout on the client side.

## Update (2026-11-29): a peer's UDP socket closes with its last connection

Measuring this ADR (BENCHMARKS "ADR-184 to 190") showed the server's resident memory rising by
about 2 GB in 30 s under an Initial flood. The flood was not the cause: 300 Initials a second from
1,024 addresses cost 88 MB, bounded by the handshake limits. The 4 legitimate clients were. They
dialed about 9,500 times a second, each from a new port, and every address left a UDP peer on the
server (`QuicServer`'s socket for that address, about 10 KiB with its buffers) that nothing
closed. Each stayed until akio's `udp_idle_timeout` (60 s), up to `udp_max_peers` (65,536). Past
that the listener dropped new clients' datagrams, so a busy server stopped accepting.

The server now counts its connections per peer address. When a connection drains, or migrates
away, and its address has none left, the peer's socket closes; it opens again if the address
sends more. A datagram that reaches the closing socket is still handled. An answer to it can be
lost with the socket, and the peer's retransmission then arrives on a new one.

In the same run with the clients alone: before, 1.36 GB in 10 s; after, 89 MB, flat; the
handshake rate rose from 9,400 to 10,400 a second. Test: `tests/limits.rs`
`a_drained_connection_takes_its_peer_socket_with_it`. It runs 200 short connections from new
ports, then checks that the server engine's open connections return to 0. Without this change it
times out waiting for that.

## Update (2026-11-29): a connection closed before its confirmation frees its handshake slot

A client that closes right after its Finished (inside `on_connected`, as `quic-bench handshakes`
did) ends its connection on the server before the server confirmed the handshake. That
connection then drained for three PTOs at the initial RTT, about 3 s, and stayed in the
endpoint's handshake count all the while. A few thousand such clients a second filled
`max_handshakes`, and later Initials got a Retry or were dropped. A connection that closes or
drains before its confirmation now leaves the count at once (`EndpointEvent::Closing`): what it
holds while draining is its connection IDs, not a handshake's state. Test: `tests/limits.rs`
`closed_handshakes_free_their_slot`. With `max_handshakes(2)`, twenty such clients in a row are
all served and none is refused; before, the third was dropped.

`quic-bench handshakes` now ends each handshake with a one-byte request and the server's answer,
so the server has confirmed it before the close and the run measures handshakes. Before, it
measured how fast the server's tables filled.
