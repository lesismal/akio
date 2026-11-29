# ADR-191: Relays between connections: a pacing helper, read-hold reasons, queue thresholds and half-close

English | [简体中文](191-relay-pacing.zh-CN.md)

Status: phases 1 and 2 implemented (2026-11-29); phase 3 implemented (2026-11-29); akio-socks's
tunnels take it up (akit A312, 2026-11-29)

## Context

akio is a callback (push) model: the framework hands what it read to `on_data`, and `send` queues
from any thread. So relaying what one connection reads to another does not pace itself the way
tokio's pull model does (a task that does not call `read().await` does not read): after each
`send` the relay has to look at the other side's backlog, hold this side's reads past a
watermark, and let them go once the other side drained.

That pairing is written by hand many times over, each copy slightly different:

- `akio-socks`'s `forward` (`HIGH_WATER`, 256 KiB): no "held" flag, so past the watermark every
  read holds again and registers `on_drain` again.
- `akio-turn`'s `tcp::forward`: the same, with `TurnConfig::tcp_relay_buffer` as the watermark.
- `akio-h3`'s interop example.
- A dozen more in akit (`akit-tunnel/src/pace.rs`'s `Gate`, `akit-l4`, `akit-proxy`'s websocket
  and relay, ...), each with a `held` flag and a lock of its own.

All of them work around three limits of akio-core's primitives:

1. **`on_drain` has one slot and fires only once the queue is empty.** A new waiter replaces the
   old one, so a relay that uses it takes it from the application. Resuming only at empty leaves
   the outgoing socket idle while the resumed side reads and its data is written: throughput
   suffers on links with a large bandwidth-delay product. fib's `NotifyOutput(limit, fn)` fires
   at limit/2 and has no such gap.
2. **`hold_reads(bool)` is one flag; holds do not stack.** A relay holds reads, and the
   application may hold them for its own reasons (the client while its upstream is dialed). With
   one flag, the relay's release undoes the application's hold. akit's `Gate` has `hold` and
   `release` over the same flag, and so this problem. akio-core already has several hold reasons
   internally (`hold`, `ordered_hold`, the engine's byte budget), just none for relays.
3. **A TCP connection closes as a whole on EOF** (`close_after_responses`: close once what is
   queued is written). In a relay, a FIN from one side should go on to the other
   (`shutdown_write_after_send`, ADR-122) while the other side's replies keep coming back. Today
   both sides close, so a client that shuts its send direction and then waits for the reply
   (`nc -N`, some HTTP/1.0 clients, RFC 9113 §8.5 CONNECT tunnels) never gets it.

## Decision

Three phases. Phases 1 and 2 touch only akio-core and akio and change no existing behaviour.

### Phase 1: core primitives (akio-core)

1. **Queue threshold notification**: `ConnInner::on_queued_below(low, f) -> bool`, and the same
   on `Conn<H>`.
   - When the queued bytes (as `queued_bytes()` counts them) are already at most `low`, it
     returns `false` and neither keeps nor calls `f` (the caller goes on itself). Otherwise it
     keeps `f` and returns `true`; `f` runs once, when the queued bytes fall to `low` or the
     connection closes.
   - Any number of waiters (a small `Vec`), independent of `on_drain`, which stays as it is.
   - Callbacks run outside the write lock, as `on_drain`'s do (`stash_drain` / `run_drained`).
   - Hot path: with no waiter, one more atomic load after a batch of writes; the comparison runs
     only while a waiter is registered.
2. **A read hold of the relay's own**: `ConnInner` gains `relay_hold: AtomicBool`, part of
   `read_held()` next to `hold`, `ordered_hold` and the budget. It is set with
   `ConnInner::hold_reads_for(HoldBy, bool)`, `HoldBy` a `#[non_exhaustive]` enum: `User` (today's
   `hold_reads`) and `Relay`. The connection is woken only on a change, as with `hold_reads`.
   `hold_reads(bool)` is unchanged and means `hold_reads_for(HoldBy::User, _)`.

### Phase 2: the relay helper (akio-core's `relay` module, re-exported by akio)

```rust
pub struct RelayConfig {
    pub high: usize,               // hold this side's reads past this backlog on the other; 256 KiB
    pub low: usize,                // resume at this backlog; high / 2
    pub idle_timeout: Option<Duration>, // both sides, with sends counted (set_idle_counts_writes)
}

pub enum End { A, B }

pub struct Relay { /* a and b as Arc<ConnInner>; per direction a Mutex<bool> (held) and a byte count */ }

impl Relay {
    /// Marks both sides relayed (set_relayed(true)) and applies the idle settings.
    pub fn new(a: &Arc<ConnInner>, b: &Arc<ConnInner>, cfg: RelayConfig) -> Arc<Relay>;
    /// Sends what `from` read to the other side, holding `from`'s reads as needed. From `from`'s on_data.
    pub fn forward(self: &Arc<Self>, from: End, data: &[u8]);
    /// The zero-copy form, for on_data_owned.
    pub fn forward_owned(self: &Arc<Self>, from: End, data: ChunkMut);
    /// `from` closed (from its on_close): the other side closes once what it has queued is written.
    pub fn closed(&self, from: End, err: Option<&Error>);
    /// Bytes relayed from `from`, for access logs.
    pub fn bytes(&self, from: End) -> u64;
}

/// While the other side is not connected yet: holds a's reads (HoldBy::Relay) and keeps what
/// was read already, up to `high` bytes.
pub struct Pending { /* ... */ }
impl Pending {
    pub fn new(a: &Arc<ConnInner>, cfg: RelayConfig) -> Pending;
    pub fn early(&self, data: &[u8]) -> bool;   // keeps early data; false past `high`
    pub fn open(self, b: &Arc<ConnInner>) -> Arc<Relay>; // sends it on, lets a's reads go
    pub fn fail(self);                          // a closes once what it has queued is written
}
```

`forward`:

```text
to = the other side
if to.send(data) fails { from.close(); return }          // closed or Overloaded
if to.queued_bytes() <= high { return }                  // fast path, no lock
lock(dir.held)
if held { return }
held = true; from.hold_reads_for(Relay, true)
unlock
// registered only once the hold is on, so an immediate callback releases it correctly
if !to.on_queued_below(low, resume) { resume() }
resume: lock(dir.held); held = false; from.hold_reads_for(Relay, false)
```

- One lock per direction, taken only when the backlog crosses the watermark. It orders "set and
  hold" against "clear and release", so a release never undoes a newer hold. This is akit
  `Gate`'s scheme, already proven there.
- `HoldBy::Relay` rather than `hold_reads`, so the application's holds stand; `on_queued_below`
  rather than `on_drain`, so the application's `on_drain` stands, and reads resume at `low`,
  with no gap.
- akio adds a ready `Handler`, `akio::relay::Peer` (`on_data` calls `forward(End::B, ..)`,
  `on_close` calls `closed(End::B, ..)`), and `akio::relay::dial(engine, addr, opts, pending,
  on_error)`, which dials the upstream and calls `pending.open(..)` once it is connected, or
  `pending.fail()`. A SOCKS or L4 relay then needs one line in its client handler's `on_data`
  and one in its `on_close`.
- Kernel splicing (`akio::ebpf::Relay`, akio-socks's `SpliceCtl`) is out of scope: `Relay` relays
  in userspace first; splicing joins later as a `RelayConfig` option.
- WebSocket senders (akit's `Side` also covers `WsSender`) are out of scope for the first
  version, which is `ConnInner` to `ConnInner`; supporting them later means a trait over the
  two ends.

**Migration**: `akio-socks`'s `forward` and `akio-turn`'s `tcp::forward` move to `Relay`, and the
h3 interop example with them. akit migrates in its own repository, outside this record.

### Phase 3: half-close (accepted on its own)

- `Handler` gains `fn on_eof(&mut self, c: &Conn<Self>)`, whose default is today's behaviour
  (`close_after_responses`), so a handler that does not override it is unchanged. EOF is a cold
  path: no cost on the hot one.
- Each backend calls `on_eof` at EOF instead of closing: epoll/kqueue event loops, work stealing,
  io_uring. DPDK and TUN stay as they are for now (documented).
- `Relay` gains `eof(from: End)`, which calls `to.shutdown_write_after_send()`; once both
  directions saw EOF and both queues are written, both sides close. `Peer` overrides `on_eof` to
  call it, and `RelayConfig` gains `half_close: bool` (default `true`).
- As it changes every backend's EOF handling, this phase is measured, accepted and committed
  apart from the first two.

## Implementation of phases 1 and 2 (2026-11-29)

What changed from the design above while implementing it, and why:

- **The read holds are a bit set, not another `AtomicBool`.** `hold` became an `AtomicU8` with one
  bit per `HoldBy` reason, so `read_held()` still loads one atomic for the application's and the
  relay's holds; `hold_reads_for` sets or clears its bit (`fetch_or` / `fetch_and`) and wakes the
  loop only when whether reads are held changes. `ConnInner::reads_held_by(HoldBy)` reports one
  reason. The backends read only `read_held()` and react to `wake_conn` (epoll loops, work
  stealing, io_uring, DPDK, TUN), so none of them changed.
- **The threshold check costs no atomic.** The waiters and their maximum (one more than the
  highest threshold) live in `WriteState` as an `Option<Box<..>>`, `None` without waiters; each
  flush (`write_locked`, `drain_output`, the datagram flushes) tests it under the write lock it
  already holds and, with waiters, compares the queued bytes with the maximum; only a hit takes
  the slow path, which moves the waiters that are due next to the drain waiter (`Drained`, also
  boxed) for `run_drained`. `ConnInner` grows by 16 bytes (496 to 512). `flush()`'s
  "still queued" branch now calls `run_drained` too. `mark_closed` runs every waiter.
- **`Relay::forward` closes `from` with `close_after_send`, not `close`**, when the other side
  refuses the data: `from`'s own queue is what the other side sent last, and still goes out
  (akio-socks did this already).
- **`forward_owned` takes a `Vec<u8>`** (queued with `send_owned`, no copy), not a `ChunkMut`:
  `on_data_owned` is a hidden UDP-only path, and a TCP relay has no `ChunkMut` to pass.
- **`Pending` is shared, so its methods take `&self`.** The client's handler and the dial both
  hold it (`Arc<Pending>`). `open(&self, b) -> Option<Arc<Relay>>` returns `None` when it is
  settled already (failed, opened before) or the client is gone, and the caller closes `b`.
  `Pending::forward(data)` is the one line the client's `on_data` needs: kept while dialing
  (`early`), relayed once open, and the client closed past `high`. `Pending::closed()` is the
  line for its `on_close`. `open` lets the client's reads go before it sends the early data,
  under the `Pending`'s lock: a read coming meanwhile waits for the lock and goes out after the
  early data, and a hold the relay takes because the early data backs `b` up is not undone.
- **Typed constructors**: `Relay::of(&Conn<A>, &Conn<B>, cfg)` and `Pending::of(&Conn<H>, cfg)`,
  so an application needs no hidden `Conn::inner()`. `RelayConfig` is `#[non_exhaustive]` with
  `watermark(high)` (low = high / 2), `low(..)` and `idle_timeout(..)`, so the splicing and
  half-close options can join later. `Relay::conn(End)` and `Relay::holding(End)` serve the
  callers and the tests.
- **akio-socks keeps its own early-data buffer and connect hold.** Its tunnels open the relay
  in the upstream's `on_open` (before the upstream slot is filled, so a client read that finds
  the slot finds the relay), and forward through it; the connect wait stays `hold_reads` (the
  application's reason, which the relay's release no longer lifts), because the SOCKS and
  CONNECT replies, splicing and the watchdog are tied to that flow. The HTTP/2 and HTTP/3
  stream tunnels relay to a stream, not a connection, and are unchanged.
- **akio-turn** opens the relay in ConnectionBind (`tcp::bind`), paced at
  `TurnConfig::tcp_relay_buffer`; the peer's hold while unbound stays the application's.
- **The h3 interop example is not migrated**: what it paces is an HTTP/3 upload stream polled
  with `queued_bytes`, not two connections, like the WebSocket senders left out above.
- loom: two models (a threshold waiter racing a send runs once; holds of two reasons from two
  threads), and `budget_epoch` stays a `std` atomic so that the loom build compiles again.

## Implementation of phase 3 (2026-11-29)

What changed from the design above while implementing it, and why:

- **The type-erased handler has `on_eof` too.** `DynHandler::on_eof(&mut self, &ConnInner)`
  defaults to `close_after_responses`, so a type-erased wrapper that does not forward it keeps
  today's behaviour. akio-core's handler box and the listener hooks forward it, and so do
  akio-mux's sniffing and PROXY-header wrappers once a handler is chosen (still undecided, they
  close).
- **Backends.** The epoll and kqueue event loops, work stealing and io_uring (with its held end of
  stream, replayed after held input, and kernel TLS's `close_notify`) mark the end of stream
  (`ConnInner::note_peer_eof`) and call `on_eof` under `catch_unwind`: a panic closes the
  connection with an error, as one in `on_data` does. The DPDK and TUN stacks still close at the
  end of stream; their virtual connections cannot shut one direction anyway.
- **A connection whose two directions ended closes by itself.** Once the peer's end of stream came
  and the send direction is shut with nothing queued, there is nothing left to do: the connection
  is marked to close after send whichever of the two comes second; when the last write was a send
  from another thread, the loop is woken for it from `run_drained`. So a handler that replies and
  shuts its send direction need not close, and no socket is left that the poller reports as hung
  up with nobody to close it.
- **A hang-up while half-open.** Level-triggered epoll reports `EPOLLHUP`/`EPOLLERR` even with no
  interest registered, so a half-open connection whose peer reset would have woken its loop on
  every wait: the event loops close a half-open connection on a hang-up or error (with the
  socket's error). Work stealing is edge-triggered and its `EPOLLRDHUP` mark stays set (it comes
  back with later edges), so it closes only when `SO_ERROR` reports an error. io_uring arms no
  receive after the end of stream and kqueue enables no filter while nothing is queued: there a
  peer that resets a half-open connection is noticed on the next send, or by the idle timeout.
- **`Relay::eof` falls back where a side cannot half-close.** It passes the end of stream on only
  when `RelayConfig::half_close` is on and the other side `can_half_close()` (a TCP or Unix stream
  socket whose sends kernel TLS did not take over: ADR-122 leaves those unshut); otherwise `from`
  closes once what it owes is written, as before, and its close closes the other side. The two
  sides' ends of stream are an `AtomicU8`; the second one closes both after send.
- **`Pending::eof()`** is the line for the client's `on_eof`: before the relay opens it is kept and
  passed on after the early data (io_uring may deliver an end of stream while reads are held);
  after a failed dial the client is closing already.
- **`close_after_send` after `shutdown_write_after_send`** no longer queues the transport's closing
  message (TLS `close_notify`) a second time.
- **akio-socks and akio-turn do not override `on_eof` yet**: their tunnels close at the end of
  stream as before. Passing it on (RFC 9113 §8.5 CONNECT, `nc -N` through SOCKS) is a follow-up of
  their own.
- On macOS, `shutdown(Both)` fails with `ENOTCONN` once the peer's FIN came, so a closed
  connection's own FIN goes out when its socket is dropped, which a kept `Conn` clone delays (as
  before this phase); the tests do not keep clones where they wait for that FIN.

## Consequences

- Relays need no hand-written pacing, and cannot register callbacks repeatedly for want of a
  "held" flag.
- The application's `hold_reads` and `on_drain` and the relay's pacing no longer interfere.
- Resuming at `low = high / 2` removes the idle gap of waiting for an empty queue, which should
  help throughput on links with a large bandwidth-delay product (to be measured).
- Phases 1 and 2 only add API. Phase 3 changes EOF handling only for handlers that override
  `on_eof`.

## Measurements and tests

- **Tests**:
  - No deadlock with an upstream that reads only once its writes go through (akio-socks's echo).
  - With a peer that never reads, the queued backlog stays within `high` plus one round's reads
    (at most 16 reads).
  - Stacked holds: after the application's `hold_reads(true)`, the relay's release does not lift it.
  - `on_queued_below`: `false` when already under; every waiter runs; runs on close; leaves
    `on_drain` alone.
  - `Pending`: early data goes out in order; a failed dial closes the client once its queue is
    written.
  - Phase 3: after one side half-closes, the other side's reply arrives whole, then both close.
- **Same-run A/B** (gpu51, against main, alternating rounds): a SOCKS tunnel's bulk transfer and
  64 B echo, on epoll event loops, io_uring and work stealing; throughput, CPU per request and
  memory per connection. Also a slow-reading client's large download with `low = high / 2`
  against resuming at empty, to confirm what the threshold notification buys.

### Results of phases 1 and 2 (gpu51, 2026-11-29)

Tests: `crates/akio/tests/relay.rs` covers the list above except phase 3 (an echo upstream that
reads only once its writes go through, 16 MiB each way; a peer that never reads, whose backlog
stays within `high` plus 16 reads while the client is held, then a relay release that leaves an
application hold standing; early data first and in order; a failed dial closing the client after
its reply; `on_queued_below` false when under, every waiter run at its threshold, run at close,
`on_drain` untouched; holds of two reasons stacking), plus the two loom models. They pass on macOS
and on gpu51 with work stealing, event loops and io_uring, with the akio-core, akio, akio-socks,
akio-turn, akio-epoll, akio-uring, akio-http and akio-ws suites.

Same-run A/B against `main` (`006a7945`), 5 alternating rounds, medians (docs/BENCHMARKS.md,
"Relay pacing helper"): SOCKS bulk upload and 64 B echo through akio-socks, now relaying with
`Relay`, at 0.99–1.05× on work stealing, event loops and io_uring, CPU per GB and per round trip
within ±1.2%: no regression. Memory per idle tunnel +155 bytes (+4%): the relay's own state (80
bytes and its `Arc`), which the hand-written pacing did not keep, and 16 bytes per connection. A
first build was +500 bytes (13–16%), and was trimmed before the final rounds (the waiters boxed,
no cache-line padding of the relay's directions, the relay inside akio-socks's upstream slot).

The slow reader's download through `akio::relay` (2 GiB, high 256 KiB) ran at the same speed with
`low = high / 2` and with `low = 0` (resume at empty) on every scheduling: over loopback the
sockets' kernel buffers cover the gap, so what resuming at half buys is not shown by this host. It
should show on a link with a large bandwidth-delay product, which remains to be measured.

### Results of phase 3 (gpu51, 2026-11-29)

Tests: `crates/akio/tests/relay.rs` adds a client that half-closes after a 1 MiB request and
gets an 8 MiB reply whole (paced at a 64 KiB watermark while half-closed), then both sides close
after the upstream's FIN; an upstream that half-closes first while the client goes on sending; an
end of stream that came while dialing, passed on after the early data; and `half_close(false)`
closing both. `crates/akio/tests/eof.rs` covers `on_eof` on plain handlers on each backend: the
default closes after what is queued; an override runs once; a half-open connection replies, shuts
its send direction and closes by itself; a send and shutdown from another thread; a panic in
`on_eof`; a reset of a half-open connection (Linux epoll loops). They pass on macOS (work stealing,
kqueue event loops) and on gpu51 in the whole workspace suite with work stealing, event loops and
io_uring.

Same-run A/B against `main` (`1e31d4fa`), 5 alternating rounds under `quiet.sh`, medians
(docs/BENCHMARKS.md, "Half-close"): SOCKS bulk and 64 B echo (`relay-bench`), connection churn
in which every connection ends at the client's end of stream, and a 64 B echo
(`crates/akio/examples/eof-bench.rs`), on work stealing, event loops and io_uring: −1.4% to +0.9%,
CPU per unit within ±1.6%, every case inside the spread of its rounds: no regression.

## Tunnels pass the half-close on (akit A312, 2026-11-29)

Phase 3 left akio-socks's and akio-turn's tunnels closing at the end of stream. akit's forward
proxy asked for the half-close in akio-socks (its request A312): a client that sends its request
and shuts its send direction behind an HTTP/1 `CONNECT` or SOCKS tunnel got nothing back.

- **akio-http: `RawHandler::on_eof(&mut self, &RawConn)`**, default
  `close_after_responses` (as before). The server session and the client's tunnel state hand
  the end of stream to the raw handler once the connection is taken over; before that, and for
  WebSocket, HTTP/2 and plain HTTP/1, nothing changes. `RawConn::shutdown_write_after_send`
  joins it for raw handlers that answer and shut their own direction.
- **akio-socks: the HTTP/1 `CONNECT` tunnel (`Tunnel`), the SOCKS session and the upstream
  override `on_eof`** and call `Relay::eof` on their side: the other side's send direction is
  shut once what was relayed to it is written, and the reply keeps coming back; after both ends
  of stream both close (as `relay::Peer`). `ProxyConfig::half_close` (and
  `Socks::half_close`), default `true`, sets the relay's `RelayConfig::half_close`; `false`
  closes both sides at the first end of stream, as before. RFC 9110 §9.3.6 has a tunnel closed
  when either side "has closed its connection", which a proxy cannot tell from a half-close by
  a FIN; passing the FIN on is what RFC 9113 §8.5 does on HTTP/2 and what `nc -N` and HTTP/1.0
  clients need, so it is the default. A client that closed rather than half-closed is noticed
  at the first byte sent to it (a reset), or by the tunnel's idle timeout (5 minutes by
  default) when the upstream sends nothing and never closes.
- **Not passed on**: during the SOCKS handshake, on a UDP association's control connection, by
  a BIND that has no peer yet (all close as before), and on a spliced tunnel
  (`ProxyConfig::sockmap`: the kernel's sockmap redirect cannot shut one direction; an end of
  stream that comes while dialing keeps the tunnel in userspace, like early data). The HTTP/2
  and HTTP/3 `CONNECT` streams already passed END_STREAM on as a FIN (A134).
- **The early data moved into the tunnel's slot.** What the client sent behind its request
  before the upstream connected was kept by the client's handler and sent only with its next
  read, so a client that sent its request in the same write as the `CONNECT` (or the SOCKS
  request) and then waited, half-closed or not, never had it delivered. The slot now keeps it,
  with the end of stream when that came first, and the upstream's `on_open` passes both on
  under the slot's lock, before any later read of the client's. An upstream that opens after
  its client went is closed at once.
- **akio-turn's TCP relay (RFC 6062) keeps closing at the end of stream.** RFC 6062 section 5.5
  closes the other connection when one is closed, and a client or peer data connection has no
  idle timeout of its own (it lives as long as its allocation), so a half-open one could stay
  forever. What changed is the close itself: it closed the other side at once (`close`),
  dropping what was queued for it; it now closes it once that is written (`close_after_send`, as
  `Relay::closed`), so a peer (or client) that sends and closes has its bytes delivered whole.

Tests: `crates/akio-socks/tests/proxy.rs` (HTTP `CONNECT` and SOCKS5 each): a client that sends
1 MiB and half-closes gets a 4 MiB reply whole, then its end of stream, and the upstream sees the
proxy close; a request and end of stream sent in the same write as the `CONNECT`, before the
upstream connects; an upstream that half-closes first while the client goes on sending; and
`half_close(false)` closing the tunnel at the client's end of stream with no reply.
`crates/akio-turn/tests/tcp.rs`: a peer and a client data connection each send 8 MiB and close
before the other side reads, and the other side gets all of it (it got less before). The data
path of a relaying tunnel is unchanged (one lock of the slot per client read, as before), so no
A/B was run (rules 16 and 20); the slot gains the early buffer's mutex and a flag (the HTTP
tunnel's own buffer went).
