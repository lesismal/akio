---
id: D120
title: 'ADR-124: Files as a gateway''s static handler, bounded in memory, and file bodies encoded'
status: accepted
owner: lesismal
refs:
    - docs/adr/124-files-as-a-gateway-static-handler.md
    - ADR-112
created_at: "2026-11-25T00:57:22+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:28+08:00"
updated_by: lesismal
---

## Context

akit serves fit's static handler with akio-http's Files and ports fit's tests. Three akit requests (akit/docs/akio-api-requests.md) remained:

## Decision

**A14**, as builder settings on Files (defaults unchanged where not said):

## Consequences

- akit's static handler takes fit's index lists, default_type and max_cache_bytes, and its compress middleware compresses bodies sent from disk. - Files now bounds its memory by default (64 MiB), where it was bounded only per file: a server with many small files keeps the most used of them. - Tests: files::mime::tests (Go's table, the system files as Go reads them, Go's sniffing cases); files::tests::memory_cache_is_bounded_and_keeps_hot_files and compressed_copies_count_in_the_memory_bound (the rings' invariants after every step); tests/files_gateway.rs (index files, redirects under a route…
