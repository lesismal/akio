# ADR-191: Relays between connections: a pacing helper, read-hold reasons, queue thresholds and half-close

English | [简体中文](191-relay-pacing.zh-CN.md)

Status: proposed (2026-11-29)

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
