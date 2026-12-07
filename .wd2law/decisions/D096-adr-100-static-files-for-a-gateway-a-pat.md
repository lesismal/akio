---
id: D096
title: 'ADR-100: Static files for a gateway: a path the caller names, twins by q value, candidate paths, directory listings'
status: accepted
owner: lesismal
refs:
    - docs/adr/100-static-files-gateway-settings.md
created_at: "2026-11-24T03:10:24+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

akit, a reverse proxy and gateway built on akio, serves files with akio_http::files::Files for its static handler, which must answer as fit's (the gateway akit rebuilds) does. akit's requests A13, A16, A17 and A18 name four things Files could not do:

## Decision

All in akio-http's files.rs.

## Consequences

- akit's static handler can serve strip_prefix and canonical paths, fit's precompressed choice, try_files and browse. The other gaps of akit's A14 and A15 stay open. - A client that sent br;q=0 and got br before now gets the file as it is; one that sent * now gets the preferred twin. Both follow RFC 9110; CHANGELOG lists it under Changed. - Tests: features.rs (twins by q value, configured and none, from the pool and from the cache; serve with a prefix stripped and traversal refused; try_paths with and without a check interval, hidden and unsafe candidates, a resolution that changes on disk,…
