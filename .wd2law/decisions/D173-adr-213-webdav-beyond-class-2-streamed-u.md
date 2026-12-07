---
id: D173
title: 'ADR-213: WebDAV beyond class 2: streamed uploads, region locks, saved state, ACL, versioning, SEARCH'
status: accepted
owner: lesismal
refs:
    - docs/adr/213-webdav-beyond-class-2.md
    - ADR-212
    - ADR-214
created_at: "2026-12-01T03:44:16+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

ADR-212's server had these limits: - PUT bodies were buffered, so HttpConfig::max_body_bytes bounded uploads. - Locks and dead properties lived only in memory. - One RwLock serialized every change across the tree. - Multiple byte ranges were answered in full. - No quota properties, ACL, versioning or SEARCH.

## Decision

**Streamed PUT.** WebDav::body_mode asks for PUT bodies as a stream. - FileSystem::create_writer(path) returns a FileWriter (write, then commit). Its default, None, makes the server gather the body in memory and call write. - LocalFs writes to a temporary file (.~akio-put-<random>, left out of listings) in the target's directory, and commit renames it over the target. - MemFs keeps the bytes and checks its capacity as they arrive. - The request is checked first, on the logical pool, while the body may already be arriving. Chunks are queued on the I/O thread, and a pool job writes them. Only…

## Consequences

- Uploads of any size go straight to disk. A slow upload holds nothing but its own connection until its body has arrived. - Each change rewrites the state file, which costs time in proportion to the state's size; this suits thousands of entries, not millions. Without persist, nothing is written. - SEARCH takes the whole tree shared while it runs, so changes wait for it. - Not done: - principal resources: principal URLs name users in ACLs but are not served; - RFC 3744's principal-match and acl-principal-prop-set reports; - RFC 3253 beyond its core: workspaces, baselines, labels, merge, and…
