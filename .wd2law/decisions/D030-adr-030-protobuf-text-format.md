---
id: D030
title: 'ADR-030: protobuf text format'
status: accepted
owner: lesismal
refs:
    - docs/adr/030-protobuf-text-format.md
    - ADR-022
created_at: "2026-11-18T12:39:20+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

ADR-022 gave akio-protobuf runtime reflection (DescriptorPool, DynamicMessage) and the canonical JSON mapping, and left the text format out: the protobuf conformance runner skipped its 909 text-format cases. The text format is what protoc's --decode, DebugString, test fixtures, configuration files (.textproto, .pbtxt) and many tools read and write.

## Decision

A new module, akio_protobuf::text, on top of reflection, mirroring akio_protobuf::json. All additive; generated code is unchanged.

## Consequences

The text format adds code to the crate but none to encoding and decoding or to generated code. It works on any message with descriptors (the default); Config::descriptors(false) messages can use it only through a DescriptorPool built some other way.
