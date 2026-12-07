---
id: D098
title: 'ADR-102: Remembered QUIC routes per UDP peer, and the QPACK dynamic table on by default for HTTP/3 servers'
status: accepted
owner: lesismal
refs:
    - docs/adr/102-quic-peer-routes-qpack-server-default.md
    - ADR-061
created_at: "2026-11-24T00:43:02+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

In HttpArena on gpu51, akio trailed fib and fib-tuned on HTTP/3:

## Decision

### akio-quic: remembered routes

## Consequences

- An HTTP/3 server spends a lock per response on its encoder (EncShared, per connection, uncontended) and handles the peer's section acknowledgements. - ADR-061 measured encoders on both ends at 0.83x of the default in quic-bench h3, with akio's own client as the bottleneck. - Here the client decodes cheaper references and takes in about 50 bytes less per response. - Whether that wins for a CPU-bound client is what the A/B decides. If it does not, the default goes back to 0 and this section says so. - Applications that set qpack_encoder_capacity: 0 explicitly keep the old wire format. -…
