---
id: D024
title: 'ADR-024: Owned UDP receive buffers and keyed peer tables'
status: accepted
owner: lesismal
refs:
    - docs/adr/024-udp-owned-receive-buffers.md
created_at: "2026-11-17T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

After the QUIC datapath pass (DEV-PLAN, M5) a received QUIC datagram still crossed memory twice: the UDP loop received it into a recvmmsg slot (one contiguous buffer per batch), lent it to the handler as &[u8], and akio-quic copied it into a pooled buffer to decrypt it in place and share it with the Bytes of its frames. on_data(&[u8]) cannot do better: the slot is reused by the next recvmmsg, so whatever outlives the call must be copied out. The peer tables of the UDP loop (HashMap<SocketAddr, u64>, looked up once per datagram) still hashed with SipHash, which the earlier akio-quic profiles…

## Decision

**Receive slabs (akio_buf::slab, #[doc(hidden)]).** One heap allocation viewed through disjoint owned handles: ChunkMut (exclusive, writable range; split_to, truncate, freeze), Chunk (shared, read-only range; Clone is a reference-count increment) and SlabPool (hands out a whole slab as a ChunkMut, reuses a slab once every handle on it has dropped, on any thread; bounded). This is the crate's only unsafe (#![deny(unsafe_code)] with the module allowed): memory is reached only through the allocation's raw pointer, never a reference to the whole slab, and the module invariant (live ChunkMut…

## Consequences

- No change to the public API or its snapshots; akio-buf moves from forbid to deny unsafe_code with one allowed module (docs/unsafe-review.md). - QUIC: no copy of a 1-RTT datagram between the kernel and the frames handed to the application. - Memory: each UDP loop keeps one slab per recvmmsg slot (32 × 2 × read_buffer, 4 MiB with the defaults, untouched pages cost nothing) plus up to half as many for reuse, where it kept one 32 × read_buffer buffer before. Application code that keeps received QUIC Bytes for long pins the slab they came from; copy them (Bytes::copy_from_slice) to keep them…
