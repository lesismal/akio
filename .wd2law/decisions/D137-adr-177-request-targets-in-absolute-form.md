---
id: D137
title: 'ADR-177: Request targets in absolute form, taken as an origin server takes them'
status: accepted
owner: lesismal
refs:
    - docs/adr/177-absolute-form-request-targets.md
created_at: "2026-11-26T15:24:56+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:29+08:00"
updated_by: lesismal
---

## Context

An HTTP/1.1 request may name its target in absolute form, GET http://a.example/admin/x?q HTTP/1.1. RFC 9112 §3.2.2 has an origin server accept it, take the target's authority as the request's host and ignore Host; Go's server does (r.URL.Path is /admin/x, r.Host a.example), and so does fit. akio's HTTP/1 server copied the target as it was: Request::path() was http://a.example/admin/x and Host stayed what the field said. A router that goes by the path, akio-http's or akit's, took the request for no path it knew, while a proxy that sends its upstream the origin form asks for /admin/x. akit's…

## Decision

1. **HTTP/1: a target in absolute form is taken by its path and query.** The head parser recognises scheme "://" authority path-abempty ["?" query] (RFC 3986 §3; any scheme) and gives Request::target its origin form: /admin/x?q, / for an empty path (http://a?q is /?q). The authority's host and port, without user information (a.example:8080 of http://u:p@a.example:8080/x), replace the Host field, as RFC 9112 §3.2.2 asks. Request::path(), query(), the router, middleware and services see an ordinary request. 2. **Request::raw_target()** gives the target as sent: the absolute form for such a…

## Consequences

- A request in absolute form takes the route of its path, with its target's host: what akit's listener rewrote, akio does, and akit's stopgap can go (its RouterRequest::host override included, since Host is replaced). - An application that read the absolute form from Request::target reads it from raw_target(). One that relied on Host over the target's authority now sees the authority. - Requests in a form an origin server cannot take (authority form but for CONNECT, a relative path, * but for OPTIONS) are refused where they were routed by a target that is not a path. - Cost: a request in…
