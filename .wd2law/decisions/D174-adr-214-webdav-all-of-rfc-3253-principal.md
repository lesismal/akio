---
id: D174
title: 'ADR-214: WebDAV: all of RFC 3253, principal resources, SEARCH''s query schema'
status: accepted
owner: lesismal
refs:
    - docs/adr/214-webdav-deltav-principals.md
    - ADR-212
    - ADR-213
created_at: "2026-12-01T04:37:15+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:31+08:00"
updated_by: lesismal
---

## Context

ADR-213 left out: - principal resources; - RFC 3744's principal-match and acl-principal-prop-set reports; - RFC 3253 beyond its core: workspaces, baselines, labels, merge, versioned collections, and the other features; - SEARCH's query schema discovery; - LOCK with Depth: 1.

## Decision

**LOCK with Depth: 1 stays refused (400).** RFC 4918 section 9.10.3 says values other than 0 and infinity "MUST NOT be used" with LOCK. Supporting it would break the standard.

## Consequences

- A DeltaV client can use workspaces, activities, baselines, labels and merges against akio. - Behaviour changes from ADR-213: - versions are at /.webdav/history/<h>/<n>, not ?version=N; - a deleted VCR's history stays; - collections can be put under version control; - the DAV header lists every class. - Not done: - fork control (DAV:checkout-fork, DAV:checkin-fork, which the RFC lets a server leave out); - subactivities; - merging contents; - versioned dead properties (properties belong to the resource, not its versions); - MKWORKSPACE with a baseline body.
