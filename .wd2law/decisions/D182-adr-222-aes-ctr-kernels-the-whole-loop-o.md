---
id: D182
title: 'ADR-222: AES-CTR kernels: the whole loop on the AES instructions, counters in vector registers, VAES with AVX-512'
status: accepted
owner: lesismal
refs:
    - docs/adr/222-aes-ctr-kernels.md
created_at: "2026-12-01T21:57:59+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:31+08:00"
updated_by: lesismal
---

## Context

Aes::apply_ctr (SRTP AES-CM, KCP and kcptun's block crypt, SRT) ran behind the RustCrypto ctr + aes crates it replaced: 0.91× at 1400 bytes and 0.73× at 16 KiB on gpu51 (BENCHMARKS, "Cryptography"). The AES-NI path already encrypted eight blocks at a time. The cost was around it:

## Decision

1. **The whole buffer is one call into AES-enabled code** (x86_64 AES-NI, aarch64 ARMv8 AES). 2. **Counter blocks are made in a vector register.** The counter is byte-reversed once (pshufb on x86_64, vrev32q_u8 on aarch64); each block then costs one 32-bit add and one shuffle back. The kernel implements GCM's inc32 (the last four bytes count, wrapping), which apply_ctr32 uses directly. apply_ctr keeps its 128-bit big-endian counter by splitting the message where the low 32 bits would wrap and carrying into the rest between the pieces (at most once per 64 GiB). pshufb needs SSSE3, now detected…

## Consequences

Same-run A/B on gpu51 (Ryzen 7 7800X3D) through quiet.sh, --example bench, three rounds of each build in alternation, ratios against RustCrypto measured in the same process:
