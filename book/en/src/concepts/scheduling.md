# Scheduling: akio compared with tokio, Pingora and fib

An akio TCP listener schedules connections one of two ways: **work stealing**
(`Scheduling::WorkStealing`, the default on epoll and kqueue) and **event loops**
(`Scheduling::EventLoops`, the only way for io_uring, DPDK, BPF steering and UDP listeners). This
chapter sets them next to tokio's multi-thread runtime (which Pingora runs on) and fib (Go): what
the unit of scheduling is, how epoll is used, where blocking work goes, how backpressure forms,
and what each choice costs. The design records are ADR-001 (event loops), ADR-104 (work stealing)
and ADR-191 (relay pacing).

## At a glance

| | akio work stealing | akio event loops | tokio multi-thread (Pingora) | fib (Go) |
|---|---|---|---|---|
| Unit of scheduling | a connection's *round* (flush, read, `on_data`, write) | the connection is pinned to one I/O thread; callbacks run inline | a task (`Future`); a connection is usually one or a few tasks | a goroutine runs a connection's round; each poller is a goroutine of its own |
| Who calls `epoll_wait` | idle workers take turns holding the driver (behind a lock); busy workers poll it without blocking every 61 rounds | each I/O thread its own epoll | idle workers hold the driver (behind a lock); polled every 61 tasks (`event_interval`) | one goroutine per poller; its epoll fd nests in Go's netpoll |
| epoll mode | edge-triggered, registered once, `EPOLLET` for reads and writes | level-triggered; `epoll_ctl(MOD)` toggles `EPOLLOUT` and read holds | edge-triggered (mio), registered once | edge-triggered |
| Reads per turn | at most 16 per round; if not drained, READ goes back into the pending bits and the connection to the back of the queue | at most 16 per event; level triggering reports again | up to the task; the cooperative budget (about 128 operations) forces a yield | until a short read or `EAGAIN` |
| Order within a connection | pending bits plus a `scheduled` flag: at most one worker runs it at a time | serial by construction (one thread) | the task state machine: at most one worker polls it | serial per connection |
| Stealing | a queue per worker; an idle worker steals half; parks after 64 spins | none (ADR-105 balances connection counts at accept only) | a local queue per worker plus a global one, steal half; a LIFO slot | the Go runtime steals goroutines |
| Blocking work | the logical pool (`akio-pool`): up to cores×8 threads, a 65536-entry queue, 30 s keep-alive | same | the `spawn_blocking` pool: up to 512 threads by default, 10 s keep-alive | block the goroutine; the runtime adds threads |
| Backpressure | push: `send` never blocks; reads are held at watermarks (high watermark, `hold_reads`, `Relay`) | same | pull: no `read().await`, no read; it forms by itself | push: `HoldReads`, `NotifyOutput`, `Relay` |

## Work stealing: what akio and tokio share

The skeletons are nearly the same; ADR-104 deliberately took the rules tokio had already proven:

- **No dedicated poller thread.** The epoll instance is a driver behind a lock: a worker with
  nothing to run takes it and blocks in `epoll_wait`; busy workers poll it without blocking every
  61 rounds. ADR-104 measured dedicated poller threads: p99 4.1 ms at 256 connections, 0.92 ms
  once workers polled the driver.
- **A local queue per worker; an idle worker steals half of another's.**
- **Wake-ups:** the first task one poll finds is run by the poller itself, and each further task
  wakes one parked worker; nobody is woken while a worker spins. Under light load a request's
  round wakes no thread at all.
- **No connection is handled by two threads at once.** Events merge into the connection's pending
  bits, and only the side that turns `scheduled` from false to true queues it. Two consecutive
  rounds may run on different threads, but callbacks are always serial, so `Handler` needs
  `Send`, not `Sync`, and its state needs no lock. tokio's task state machine (IDLE / NOTIFIED /
  RUNNING) guarantees the same.

So to "with several workers taking turns at `epoll_wait`, are a fd's I/O, parsing and callbacks
spread across threads and left inconsistent?": spread, yes; concurrent, no; and the hand-over
between threads has a happens-before edge (the queue's synchronisation), so no stale state is
seen. The one limit is that a handler cannot rely on thread-locals across callbacks.

## Work stealing: where akio and tokio differ

| | akio | tokio | Why |
|---|---|---|---|
| What is scheduled | a connection (a fd-level round) | any `Future` | akio is callback-based: a connection's round is the fixed sequence flush, read, `on_data`, write; tokio does not know whether a task has a fd |
| Who decides to read | the framework reads for the handler within a round | the task, when it calls `read().await` | push against pull; see backpressure below |
| Fairness | at most 16 reads and 4 passes per round, then READ goes back to pending and the connection to the back of the queue | I/O returns `Pending` once the cooperative budget (about 128) is spent | both stop one busy connection holding a worker |
| LIFO slot | none | yes: a woken task runs next from the LIFO slot | the slot helps tokio's message-passing pattern (one task waking another); in akio, rounds started on a worker already go to that worker's own queue |
| Accept | a `SO_REUSEPORT` socket per worker; accepting is a job like a round | usually one accepting task in a loop | akio spreads accepting over the workers; neither accept nor close goes through the driver |
| Writes | the round's corked output is written at once at its end | one write per `write().await` (unless the user buffers) | fewer system calls |

Each has an equivalent of the other's parts: tokio's workers and akio's workers are the same kind
(non-blocking work, stealing from each other); tokio's blocking pool and akio's logical pool are
the same kind (may block, grows on demand, reaps idle threads). The defaults differ: akio caps at
cores×8 (at least 8) and returns `Error::Overloaded` once the queue is full, turning work away
under overload instead of queueing without end; tokio caps at 512 threads with an unbounded queue.

### Pingora

Pingora builds one tokio runtime per service. `threads` defaults to 1, so out of the box a
service's I/O, TLS, HTTP parsing and phase callbacks all share one thread, and anything blocking
stalls every connection; production deployments should set `threads` near the core count.
`work_stealing` defaults to true (a multi-thread runtime); set to false, it runs several
single-thread runtimes, each connection pinned to one, which amounts to akio's event loops.

Pingora's work-stealing mode, then, has the driver record each fd's readiness on its task and
queue the task on a worker if it is not running. That is the shape of akio's work stealing; what
differs is in the table above: akio schedules a connection's round, tokio a task.

## How epoll is used

### Can 16 reads per round under edge triggering lose data?

No. The edge-triggered hazard is stopping before the socket is drained while the peer sends
nothing more: no new edge comes, and what is left is never read. akio's work stealing:

- Treats the socket as drained only on a short read (fewer bytes than the buffer) or `EAGAIN`,
  and only then clears `read_ready`.
- When the 16 reads are used up before that, **puts READ back into the connection's pending bits
  and requeues it**, without relying on the kernel to report again. The next round reads on.

tokio's rule is similar: it clears the fd's readiness on `WouldBlock` (or a short read), and
otherwise keeps it, so the next `poll_read` reads straight away; when the cooperative budget is
spent the task yields with the readiness still set. fib reads until a short read or `EAGAIN`,
with no cap.

### Why event loops are level-triggered and work stealing edge-triggered

- **Work stealing**: a connection moves between workers. Level-triggered, each round would have
  to `epoll_ctl` its read interest off (or other workers wake for the same fd again and again)
  and back on at the end: two system calls a round. Edge-triggered, it is registered once, and
  the connection's own `read_ready` records whether it was drained.
- **Event loops**: a connection belongs to one thread, so level triggering causes no cross-thread
  wake-ups. Holding reads and waiting for writability change the interest set with
  `epoll_ctl(MOD)`, which happens only under backpressure and on short writes, off the hot path.
  Level triggering reports again when reads stopped early, so the 16-read cap needs no
  "put back" logic.

Switching event loops to edge triggering would save the `MOD` under backpressure but bring in
work stealing's pending bits and put-back logic; as the `MOD` is not on the hot path, the gain is
small, so they stay level-triggered.

### Why fib does not adopt a work-stealing driver

fib's poller goroutines only collect events and hand the work to goroutines, and the Go runtime
already steals goroutines between Ps, its idle Ps polling netpoll as well. fib has work stealing;
it happens in the runtime. A user-space set of workers and queues would duplicate the runtime's
scheduler, and goroutines cannot hold the epoll lock the way akio's workers do.

## Backpressure: push against pull

tokio is pull: a task that does not call `read().await` does not read; the socket's receive
buffer fills and TCP's window slows the peer. A `copy_bidirectional` that cannot write waits in
`write().await` and so stops reading: backpressure takes no code at all.

akio and fib are push: the framework hands what it read to `on_data`, and `send` never blocks, it
queues. That lets a round merge reading, handling and writing, with no `Future` state machine on
the hot path and no task per connection. The price is that backpressure is explicit:

- One connection: at `Config::write_high_watermark` (256 KiB by default) queued, the framework
  holds the connection's reads and resumes at a quarter of it; past `Config::max_queued_bytes`
  (64 MiB by default) `send` returns `Error::Overloaded`.
- Relaying between two connections: `akio::relay::Relay` (ADR-191). Past `high` on the other side
  it holds this side's reads and resumes at `low` (high/2 by default), with a hold of its own
  (`HoldBy::Relay`) that leaves the application's `hold_reads` and `on_drain` alone. fib's
  counterparts are `fib.Relay`, `HoldReadsFor` and `NotifyOutput(limit, fn)`.

Can push be as natural as tokio's pull? Not entirely: the framework has already read the data.
But with relays going through `Relay` the effect is the same: the backlog is bounded (`high`
plus one round's 16 reads at most) and reads resume once it halves, with no gap. A same-run A/B
on gpu51 measured no difference in throughput or CPU between `Relay` and the hand-written pacing
it replaced.

## Strengths, weaknesses and choosing

**akio work stealing** (the default)

- For: load spreads by work, so a few heavy connections cannot saturate one thread while others
  idle; ADR-104 measured 15–100% more throughput and 2–4× shorter tails with few connections or
  uneven load. A slow callback ties up one worker, and the connections behind it are stolen.
- Against: each round costs a hand-over (queueing, perhaps a wake-up, cache lines moving between
  cores); with many even connections already saturating every CPU under event loops, throughput
  is about 6% lower. No io_uring, UDP or `set_threads`.

**akio event loops**

- For: no hand-over, fastest with many even connections; handlers may rely on thread-locals;
  io_uring, DPDK and UDP run only here.
- Against: a connection cannot move once placed, so load follows the kernel's hash; a slow callback
  stalls every connection on its thread.

**tokio / Pingora**

- For: general: any `Future` can be scheduled, backpressure forms by itself, a large ecosystem.
- Against: at least one task per connection, and each read and write is an `await` and a system
  call; Pingora's `threads` defaults to 1, single-threaded unless raised.

**fib**

- For: borrows the Go runtime's scheduling and stealing; simple to write; edge-triggered, reads
  until drained.
- Against: the runtime decides the granularity, with no control over driver-to-worker ratios as
  in akio; backpressure is explicit too.

**Rationale**: akio defaults to work stealing because real services rarely have even connection
counts and per-connection load (HTTP/2, gRPC, proxy upstreams), and there its gains far outweigh
the 6% hand-over cost; it keeps event loops because io_uring and the other backends need them and
because they are faster with many even connections. To choose:

- Use work stealing by default.
- Choose `Scheduling::EventLoops` for many even connections at peak throughput, or for io_uring,
  DPDK or UDP.
- In both modes, move blocking work to the logical pool ([Blocking work](blocking.md)) and relay
  with `Relay` ([Backpressure](backpressure.md)).
