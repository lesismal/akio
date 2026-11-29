# ADR-197: The hub tells when a stream's slot is free

English | [简体中文](197-hub-stream-removed.zh-CN.md)

Status: accepted (2026-11-29). akit's A312.

## Context

akio-media's `Hub` bounds its stream table (`HubConfig::max_streams`): a stream holds a slot while
it has a publisher or subscribers, including players that wait (`SubscribeOptions::wait`) on a path
no publisher has come to yet. Past the bound, a publish of a new path fails with `HubError::Limit`.

akit's media channels publish into the hub. A channel the full hub refused waits to be told it may
try again, never on a timer (akit's rules; fit tries every 5 s). It was told through
`on_unpublish`, which fires when a publisher leaves. A slot freed by waiting players giving up on a
path that never got a publisher fires nothing, and neither does a stream whose publisher left
before its last player: `on_unpublish` comes while the slot is still held. The channel then waited
for a reload or an operator's start (akit's decision 043).

## Decision

`HubConfig::on_stream_removed: Option<PathHook>`, called with the path once a stream leaves the
table (its last publisher and subscriber gone), once per stream, after it is out of the table and
with none of the hub's locks held, so the hook may publish or ask the hub. When the stream's
release only gets the hub's lock by `try_lock` and finds it held (the lock order is the hub's then
a stream's), the removal already ran later on the timer, and the hook runs there, after it.

No new type: it is a `PathHook`, as `on_unpublish`.

## Consequences

- A publisher leaving alone fires `on_unpublish`, then `on_stream_removed`; one leaving players
  behind fires `on_unpublish` now and `on_stream_removed` with the last of them; waiting players
  giving up fire `on_stream_removed` alone.
- Nothing changes when the hook is not set: one `bool` returned from the removal and one branch.
- Test: `hub::tests::stream_removed_frees_the_slot` (a waiting player holds the only slot, a
  publish is refused, the player leaves, the hook fires and the publish goes ahead; the hook reads
  the hub from inside).
