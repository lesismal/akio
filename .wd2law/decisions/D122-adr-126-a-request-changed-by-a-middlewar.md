---
id: D122
title: 'ADR-126: A request changed by a middleware'
status: accepted
owner: lesismal
refs:
    - docs/adr/126-request-changed-by-a-middleware.md
    - ADR-109
    - ADR-125
created_at: "2026-11-25T14:04:53+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:28+08:00"
updated_by: lesismal
---

## Context

A gateway's middleware changes the request before the handler sees it: fit's headers middleware sets, adds and removes request fields, its rewrite middleware changes the path, ForwardAuth copies the auth service's fields into the request, JWT adds its claims as fields, and a Proxy-Wasm plugin's request phase (ADR-125) edits the request's fields and path. akio-http's Context gave its request by shared reference only (req()), so akit kept the changed fields in a context local and the rewritten path in another, and every handler that read the request had to know of both (akit's request A33).

## Decision

Context::req_mut(&mut self) -> Option<&mut Request>: the request, to change its fields, target, method or body. What reads the request afterwards sees the change: path(), header(), the handlers after the middleware, Files' conditional and range fields, the response filters' &Request.

## Consequences

- akit drops its stopgaps: the headers, ForwardAuth and JWT middlewares change the request's fields in place, rewrite its target, and akit-listener's canonical path is the request's target. - Nothing changes on the hot path: req_mut is a match on the owned request, and the parameters' copy is made only when a routed request with parameters is changed.
