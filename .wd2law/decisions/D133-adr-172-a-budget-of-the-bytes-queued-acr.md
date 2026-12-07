---
id: D133
title: 'ADR-172: A budget of the bytes queued across an engine''s connections'
status: accepted
owner: lesismal
refs:
    - docs/adr/172-engine-budget-of-queued-bytes.md
created_at: "2026-11-26T08:08:43+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:28+08:00"
updated_by: lesismal
---

## Context

Config::write_high_watermark pauses one connection's reads while its own output is queued past it, and max_queued_bytes refuses a send past a per-connection cap. Neither bounds the sum: at a 256 KiB watermark, 100,000 slow clients may make an engine queue 25 GiB. fit (on fib) has limits.max_pending_bytes, half the memory by default: past it, every connection stops reading until some output drains. akio's roadmap promised an engine-wide max_pending_bytes, but the code had none, and an application cannot build it on top: it would have to hold the reads of every connection from outside the I/O…

## Decision

1. **Config::max_pending_bytes: Option<usize>** (default None; Some(0) is none too), reloadable, also Live::set_max_pending_bytes. While the bytes queued for sending across the engine reach it, every connection's reads pause after its current read; they resume once the sum is back at three quarters of it. 2. **The sum is taken off the I/O threads.** Every I/O thread already keeps its queued bytes in a gauge (LoopStats::queued_bytes, updated as output is queued and written). While a budget is set, a watcher thread (akio-budget, one per engine's telemetry) sums the gauges every millisecond…

## Consequences

- An engine with a budget bounds what many slow peers together hold, as fit does. - One thread per engine while a budget is set, waking 100 to 1,000 times a second; none without. - A handler that asks read_held() sees the budget's pause too (the HTTP client then does not count the time held against its body idle timeout, as for hold_reads). - An application cannot tell a budget pause from a watermark one per connection; the counters tell them apart.
