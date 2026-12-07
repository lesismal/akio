---
id: D022
title: 'ADR-022: protobuf groups, extensions, editions, JSON and reflection'
status: accepted
owner: lesismal
refs:
    - docs/adr/022-protobuf-gaps.md
    - ADR-005
created_at: "2026-11-18T03:46:58+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

akio-protobuf / akio-protobuf-build (ADR-005: no third-party dependencies, no protoc) covered proto2 and proto3 messages, enums, maps, oneofs and the common well-known types. Not done (DEV-PLAN): proto2 groups and extensions, editions, the canonical JSON mapping, and runtime reflection, without which gRPC server reflection (grpcurl, grpcui) cannot work.

## Decision

All additive; generated code still names only ::akio_protobuf (and ::akio_grpc for stubs).

## Consequences

Generated packages embed their descriptors (a few KB each; Config::descriptors(false) to drop). Encode / decode code paths are unchanged apart from the closed-enum arms of proto2 fields and a tag-length check; same-run A/B in the CHANGELOG entry. Text format is still not supported.
