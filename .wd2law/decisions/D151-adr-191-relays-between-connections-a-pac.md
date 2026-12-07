---
id: D151
title: 'ADR-191: Relays between connections: a pacing helper, read-hold reasons, queue thresholds and half-close'
status: accepted
owner: lesismal
refs:
    - docs/adr/191-relay-pacing.md
    - ADR-122
created_at: "2026-11-29T03:34:26+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:29+08:00"
updated_by: lesismal
---

## Context

akio is a callback (push) model: the framework hands what it read to on_data, and send queues from any thread. So relaying what one connection reads to another does not pace itself the way tokio's pull model does (a task that does not call read().await does not read): after each send the relay has to look at the other side's backlog, hold this side's reads past a watermark, and let them go once the other side drained.

## Decision

Three phases. Phases 1 and 2 touch only akio-core and akio and change no existing behaviour.

## Consequences

- Relays need no hand-written pacing, and cannot register callbacks repeatedly for want of a "held" flag. - The application's hold_reads and on_drain and the relay's pacing no longer interfere. - Resuming at low = high / 2 removes the idle gap of waiting for an empty queue, which should help throughput on links with a large bandwidth-delay product (to be measured). - Phases 1 and 2 only add API. Phase 3 changes EOF handling only for handlers that override on_eof.
