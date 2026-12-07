---
id: D003
title: 'ADR-003: Handler and per-connection state'
status: accepted
owner: lesismal
refs:
    - docs/adr/003-handler-and-state.md
created_at: "2026-11-13T16:58:33+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:22+08:00"
updated_by: lesismal
---

## Decision

The per-connection state **is** the handler value: trait Handler: Send + Sized + 'static with on_data(&mut self, &Conn<Self>, &[u8]), on_close, on_hangup. An Acceptor (shared, Sync) creates one Handler per connection in on_open. Conn<H> is generic over the handler type only so that spawn_blocking's completion callback can be typed FnOnce(&mut H, &Conn<H>, R); thanks to PhantomData<fn() -> H> the handle is Send + Sync for any H.

## Consequences

- Handlers may hold Cell and other !Sync data; no Sync bound anywhere on the hot path. - Erased storage inside the engine (Box<dyn ErasedHandler>) lets one Engine serve listeners with different handler types. - Finding: a blanket impl Acceptor for Fn(&Conn<H>) -> H is rejected by coherence (unconstrained H), so closures are wrapped with fn_acceptor.
