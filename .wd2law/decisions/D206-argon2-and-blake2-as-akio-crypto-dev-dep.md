---
id: D206
title: argon2 and blake2 as akio-crypto dev-dependencies (benchmark only)
status: accepted
owner: lesismal
refs:
    - M15-T06
created_at: "2026-12-08T23:49:20+08:00"
created_by: lesismal
updated_at: "2026-12-08T23:49:20+08:00"
updated_by: lesismal
---

## Context

M15-T06 compares akio-crypto's Argon2id and BLAKE2b-512 (fit's store) with RustCrypto's crates, as examples/bench.rs already does for the hashes and AEADs it replaced.

## Decision

Add argon2 0.5 (default features off, alloc) and blake2 0.10 to akio-crypto's [dev-dependencies], used only by examples/store_bench.rs; never linked into a library build.

## Consequences

Dev builds and CI fetch two more crates; the published crate's dependencies are unchanged.
