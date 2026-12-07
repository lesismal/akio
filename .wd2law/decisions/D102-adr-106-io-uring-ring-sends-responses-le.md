---
id: D102
title: 'ADR-106: io_uring ring sends: responses leave as SEND entries in the loop''s one io_uring_enter'
status: accepted
owner: lesismal
refs:
    - docs/adr/106-uring-ring-sends.md
created_at: "2026-11-24T13:31:54+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

The io_uring backend received through the ring (multishot recv on a provided-buffer ring, DEFER_TASKRUN) but wrote every response itself: at the end of each callback the loop called write/writev on the socket, through the write path shared with epoll (ConnInner writes straight to the socket from any thread and queues the rest). On loads where one read carries one request or message, that is one system call per request on top of the shared io_uring_enter.

## Decision

- **Ring mode in ConnInner** (akio-core, #[doc(hidden)] backend plumbing): set_ring_sends(true) at registration. The loop's own flushes, uncork_flush_ring and flush_queue_ring, do not write queued bytes: they describe up to 16 leading byte chunks of the queue in a RingSend (address, length) and mark that many bytes in flight (WriteState::ring_inflight). The bytes stay in the queue, counted by queued_bytes, backpressure, max_queued_bytes and on_drain, until the backend reports the completion with ring_sent(res), which consumes what was sent and describes the next send. A short send leaves the…

## Consequences

- No send system call per request on io_uring; the loop's io_uring_enter carries every send of the batch. Measurements below. - A response is on the wire after the loop's next io_uring_enter instead of during the callback: within the same loop iteration, so no added latency beyond the batch. - Output queued on io_uring connections now stays in the queue until its completion: queued_bytes reports in-flight bytes, and the write-timeout check is armed once per timeout period while a connection keeps sending. - One more completion per send to reap; with DEFER_TASKRUN the send runs inline at…
