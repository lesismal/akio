# ADR-195: A deadline on a suspended or detached request

English | [简体中文](195-request-deadline.zh-CN.md)

Status: accepted (2026-11-29). akit's A296.

## Context

A handler that suspends a request while its work runs elsewhere (akit's media library on its file
pool) must answer it `503` once its `timeout` has passed (fit's `vod` uses `time.AfterFunc`). akit
asked for "a timer a handler can set on its engine", suggesting `Suspended::deadline(d, f)` or
`Context::after(d, f)`, and ran a thread of its own meanwhile.

akio has had public timers for a while: `akio::timer::after` (ADR-103) runs a closure on the calling
I/O thread's own wheel (no lock, no other thread), and `akio::timer::after_send` (ADR-154) runs a
`Send` closure on the process-wide timer thread from any thread, with `SendTimer::cancel`. A handler
can set either. What neither gives is the part that is easy to get wrong: the request is owned by
whoever answers it (`Suspended::resume` and `Detached::respond` take `self`), so the work and the
timer must race for it, and the loser must find it gone, without a lock held while answering and
without the timer outliving the answer.

## Decision

No new core timer. In akio-http:

- `Suspended::deadline(self, after, on_expiry) -> Deadline<Suspended>` and
  `Detached::deadline(self, after, on_expiry) -> Deadline<Detached>`: the request moves into a slot
  shared by the returned `Deadline` and a timer. `Deadline::take(self) -> Option<T>` gives it to
  the code that finishes the work and cancels the timer; once `after` has passed, the timer takes
  it and calls `on_expiry` with it, and `take` gives `None`. `Deadline::expired` tells which. A
  `Deadline` dropped without `take` leaves the request to `on_expiry`.
- The timer is akio-http's own timer thread (`crate::timer`, the one its client and server
  timeouts use): scheduling and cancelling take no lock shared with other threads (each thread
  queues to a shard of its own), and a cancelled job lets go of what it holds within 10 ms rather
  than at its deadline (akit's A171). `on_expiry` runs on that thread and must be quick: resuming
  the request and answering it (`s.resume(|ctx| ctx.text(503, ..))`, `d.respond(..)`), which
  hands the response to the connection's thread, is.
- The slot is a `Mutex<Option<T>>` taken once by each side; nothing is called under it.

`Context::after(d, f)` for any other timing need is `akio::timer::after` on the handler's I/O
thread, or `after_send` (cancellable, from any thread); the ADR and the docs point there rather than
adding a third.

## Consequences

- akit's `vod` sets the deadline on the suspended request and drops its deadline thread.
- No cost to a request that does not ask for one: `Suspended` and `Detached` are unchanged; a
  deadline costs an `Arc<Mutex>`, a boxed job and two messages to the timer thread's shard.

## Verification

`crates/akio-http/tests/deadline.rs`: over HTTP/1.1, a suspended request whose work never finishes
is answered `503` by its deadline after at least the delay, and the work's side then finds it
expired (`take` is `None`); one whose work takes it first is answered `200` (three times, the
30-second timers cancelled); a detached request under a deadline is answered `504` by it.
