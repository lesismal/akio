---
id: D166
title: 'ADR-206: gzip''s CRC-32 on CPU instructions and a reset that keeps the hash table'
status: accepted
owner: lesismal
refs:
    - docs/adr/206-deflate-crc-and-reset.md
created_at: "2026-11-30T15:28:40+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

HttpArena's json-comp profile asks for 25, 40 or 50 items of a JSON dataset with Accept-Encoding: gzip, br, 25 requests per connection. The akio entry compresses with akio-http's compress middleware at gzip level 1; aegon, which led the profile, uses libdeflate at level 1. akio-steal answered 222k req/s and aegon 247k (−9%).

## Decision

All in akio-deflate, still #![forbid(unsafe_code)] with no third-party dependency:

## Consequences

- With both changes the entry answered 274.2k / 262.6k req/s at 4096 / 16384 connections against akio-steal's 222.5k / 215.3k (+23.2% / +22.0%, three alternating rounds), above aegon's 247k / 235k in the report. A body takes 3.79 / 5.44 / 6.53 µs instead of 7.37 / 11.18 / 10.15 µs, about half of libdeflate's 8.30 / 10.90 / 12.68 µs, for 25–30% more bytes. - The CRC-32 of a 4–8 KiB body takes 79–130 ns instead of 1.5–3.0 µs, for every gzip user (akio-http, akio-grpc's gzip) and the gzip decoder's check. - A reset costs nothing in the common case; once per 32 KiB of streams the 128 KiB table is…
