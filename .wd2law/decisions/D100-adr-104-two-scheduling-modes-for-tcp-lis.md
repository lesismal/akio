---
id: D100
title: 'ADR-104: Two scheduling modes for TCP listeners: event loops and work stealing on a worker pool'
status: proposed
owner: lesismal
refs:
    - docs/adr/104-work-stealing-scheduling.md
    - ADR-001
    - ADR-002
    - ADR-029
    - ADR-094
    - ADR-099
    - ADR-105
    - ADR-108
    - ADR-120
created_at: "2026-11-23T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

ADR-001 made every connection belong to one I/O thread for its whole life: the kernel's SO_REUSEPORT hash picks the thread, and on_data runs inline there. That keeps handler state lock-free and is the fastest arrangement when there are many connections of similar cost, but the load of a thread is whatever its connections happen to bring:

## Decision

1. **A listener chooses its scheduling**: akio::Scheduling::EventLoops (the default, ADR-001 unchanged) or Scheduling::WorkStealing(WorkStealingConfig). Listener::scheduling sets it; the environment variable AKIO_DEFAULT_SCHEDULING=work-stealing sets it for listeners that did not (a test knob, like AKIO_DEFAULT_BACKEND, ADR-029), except where the listener asked for something only event loops do: io_uring (its own choice or AKIO_DEFAULT_BACKEND's) or BPF steering (Accel::Ebpf). 2. **Work-stealing mode** (akio-epoll, epoll on Linux and kqueue on macOS): - **Drivers, polled by the workers** (as…

## Consequences

- Load spreads by work instead of by connection: a heavy connection uses one worker at a time, but the other connections of "its" poller go to other workers. - Every round costs a hand-off: a queue push by the poller, possibly a wake-up of a parked worker, and the connection's state moving between cores. For many small, evenly spread connections, event loops stay the faster choice; that is why they stay the default. - Handler state may be touched by different threads in successive rounds (never at once), so a handler must not rely on thread-locals across callbacks. None of ours does.
