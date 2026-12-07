---
id: D127
title: 'ADR-154: A connect timeout per dial, and timers off the I/O threads'
status: accepted
owner: lesismal
refs:
    - docs/adr/154-dial-options-and-send-timers.md
    - ADR-103
    - ADR-130
created_at: "2026-11-26T01:31:17+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:28+08:00"
updated_by: lesismal
---

## Context

A gateway dials many upstreams on one engine, each with its own connect timeout (fit's connect_timeout per upstream). Engine::dial had one, the engine's Config::connect_timeout, armed by the backends on the I/O thread's wheel when the dial is posted. HappyEyeballs raced two addresses or more within its own connect_timeout, but dialed a lone address (an IP literal, a name with one record) and the addresses of a race the racer was too busy to take with Engine::dial, so the engine's timeout held there. akit set the engine's timeout to the shortest of its upstreams' as a stopgap (akit A12 for…

## Decision

1. **DialOptions** (akio-core, re-exported by akio): #[non_exhaustive], built with DialOptions::new().connect_timeout(d); connect_timeout: None means the engine's. **Engine::dial_with(addr, opts, acceptor, on_error)** is dial with them. 2. The backend-facing Group trait gains dial_with; its default ignores the options and calls dial. The TCP groups implement it: epoll/kqueue event loops and io_uring carry the timeout in their dial command and arm the connect deadline with it in place of Config::connect_timeout; work-stealing scheduling likewise; DPDK uses it in place of its stack's own 10 s.…

## Consequences

- Additive API: DialOptions, Engine::dial_with, timer::{after_send, SendTimer, MAX_SEND_TIMERS}. Group::dial_with is #[doc(hidden)] backend plumbing. - HappyEyeballs::connect_timeout now bounds a lone address; an application that relied on the engine's (longer) timeout there sees its own instead. Both default to 10 s. - No hot path changes: a dial carries one more Option<Duration>; accepted connections are untouched. Nothing to benchmark. - The timer thread takes one lock per set or cancel, shared by every thread of the process: fine for control-plane rates (akit: two timers per probed…
