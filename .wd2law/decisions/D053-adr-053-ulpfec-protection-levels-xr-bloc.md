---
id: D053
title: 'ADR-053: ULPFEC protection levels, XR blocks from received packets, typed SDES items'
status: accepted
owner: lesismal
refs:
    - docs/adr/053-ulpfec-levels-xr-receipts-sdes-items.md
    - ADR-036
created_at: "2026-11-20T12:01:27+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

The akio-rtp README listed three gaps left by ADR-036:

## Decision

1. **ULPFEC levels, any number, in fec.** - FecHeader gains ulp_levels: Vec<UlpLevel> (offsets, protection length and where the level's payload starts); the parser reads level headers while bytes remain after the level-0 payload (a protection length past the payload still means one level, as before) and rejects a truncated level, a payload past the end or an empty mask. The L bit covers every level; FecHeader::write_level(i) writes a level header. - FecEncoder::encode_ulp(media, fec) builds packets from explicit levels (UlpLevelSpec { mask, protection_len } per level, level 0 first) and…

## Consequences

- Tests (crates/akio-rtp/src/tests_levels.rs): the RFC 5109 §10.2 example byte for byte (with erratum 3461), recovery of each single loss (B and C whole, A and D up to L0 + L1), level 1 arriving before level 0, two losses (starts only, the rest after a late arrival); the level rules; long masks and malformed levels; the level-0 mode on a lossy link (400 frames of 2..12 packets, 10 % loss: every single loss recovered, every packet returned equals the original, fewer repair bytes than whole-packet FEC for L0 = 0, 40, 100). RFC 3611 §4.1 examples (45 packets, two or three losses, T = 0 and T =…
