---
id: D007
title: 'ADR-007: Partial-segment route patterns'
status: accepted
owner: lesismal
refs:
    - docs/adr/007-partial-segment-routes.md
created_at: "2026-11-16T22:17:26+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

akio_http::Router matched whole segments only: static, {id:re}, :id/{id}, *rest. Routes such as /{name}.txt, /v{version}/x or /{owner}/{repo}.git needed a parameter and a check in the handler. Adding them touches the pattern syntax and the matching order, both part of the public behaviour of Router.

## Decision

1. **Syntax.** A segment that mixes literal text with {…} groups is a *partial segment*: {name}.txt, v{major:[0-9]+}.{minor}, pre-{mid}-post. Groups are {name} or {name:regexp}; braces nest inside a group (\d{4}), a backslash escapes, braces inside a […] class are literal. A wildcard cannot share a segment, two parameters must be separated by literal text, and unbalanced braces panic at registration, like other route errors. 2. **Matching, linear and without backtracking inside the segment.** A literal at the start and a literal at the end of the segment are matched there. In between, each…

## Consequences

- Route tables that only use the old kinds match exactly as before (the router benchmark is unchanged, and every old test passes). - A static segment that contains a {…} group is now a pattern, and one with unbalanced braces panics. A whole-segment {…} whose braces cannot be balanced (a regexp with an unescaped brace in an unusual place) keeps its old meaning. - A route needing a different split (the last . instead of the first) uses a regexp parameter over the whole segment or checks in the handler.
