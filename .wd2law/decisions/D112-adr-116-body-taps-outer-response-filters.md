---
id: D112
title: 'ADR-116: Body taps, outer response filters and HTTP-dates in all three formats'
status: accepted
owner: lesismal
refs:
    - docs/adr/116-body-taps-outer-filters-http-dates.md
    - ADR-112
created_at: "2026-11-24T20:16:02+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

akit's response cache (its iteration I67, fit's cache middleware) keeps a response as it goes to the client, and stores it once all of it has gone: it never holds a response back to store it. fit does this with fib's body filter, which sees every write of the body. akit asked for three things (A111, A112, A113), checked against akio main c5cf4353:

## Decision

**A111: Response::tap_body(impl BodyTap).**

## Consequences

- akit's cache keeps proxied (streamed) and whole responses as they go, encoded as the client got them, and stores one only when its body ended Finished. - No cost for a response with no tap and no outer filter: one more None word in Response and in BodyStream, and one more is_empty check of the filters' vector. - A tapped stream takes an uncontended lock per write; the tap's own work (a copy) is the caller's.
