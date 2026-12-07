---
id: D105
title: 'ADR-109: bcrypt, the client''s certificate on each request, and requests suspended and resumed'
status: accepted
owner: lesismal
refs:
    - docs/adr/109-bcrypt-client-certificates-suspend.md
created_at: "2026-11-24T16:45:18+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

akit, the gateway built on akio, ports fit's basic_auth and client_cert middleware (its iteration I42, requests A63, A64 and A65):

## Decision

- **akio_crypto::bcrypt**: Hash::parse ($2a$, $2b$, $2y$, $2$, cost 4 to 31, with a ParseError saying why not), Hash::verify (EksBlowfish, the 23 bytes compared in constant time; a password is read to its first 72 bytes, as Go and OpenBSD read it; bits past the salt's and hash's bytes ignored, as Go ignores them), Display (the hash written back), hash (random salt, $2b$, passwords over 72 bytes refused) and hash_with_salt. Blowfish's tables are pi's digits, generated and checked against Go's. Blowfish indexes its S-boxes with key-dependent bytes, as every bcrypt does; a check's time depends…

## Consequences

A gateway can check passwords, certificates and outside authorizations without blocking an I/O thread and without moving its other requests off it. Additive API. The streamed-body limit of suspend is the one cost: akit's basic_auth asks for the body whole (within the listener's body limit) only for a request whose password it has not checked yet; a later version may let a suspended request hold its body's reads instead.
