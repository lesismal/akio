---
id: D121
title: 'ADR-125: A WebAssembly runtime for plugins: a safe interpreter in a crate of its own'
status: accepted
owner: lesismal
refs:
    - docs/adr/125-wasm-runtime-for-plugins.md
    - ADR-005
    - ADR-109
    - ADR-116
    - ADR-127
    - ADR-128
created_at: "2026-11-25T00:42:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:28+08:00"
updated_by: lesismal
---

## Context

akit (fit rebuilt in Rust on akio) has two iterations for WebAssembly plugins:

## Decision

### 1. An interpreter, in safe Rust, in a new crate akio-wasm

## Consequences

- akio gains a sandbox for untrusted code with no unsafe in it: a bug in the interpreter is a wrong result or a trap, not memory corruption in the gateway; docs/unsafe-review.md does not change. - Plugins cost more per call than in fit (interpreted against compiled), bounded by the pool and the call's deadline, on plugin routes only; W5 says how much. The path to a compiler stays open and documented, behind its own ADR. - Loading a plugin is linear in its size and done off the loops; a reload of the same code reuses the translated module (shared, keyed by hash and limits, as fit does). - What…
