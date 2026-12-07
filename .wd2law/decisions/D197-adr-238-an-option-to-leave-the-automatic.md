---
id: D197
title: 'ADR-238: An option to leave the automatic date out of HTTP/3 responses'
status: accepted
owner: lesismal
refs:
    - docs/adr/238-h3-date-header-option.md
    - ADR-102
    - ADR-235
created_at: "2026-12-04T03:48:04+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:32+08:00"
updated_by: lesismal
---

## Context

An akio HTTP/3 server adds a date field to every response that has none, from a value cached per second. RFC 9110 section 6.6.1 asks an origin server with a clock to send one.

## Decision

H3Config::date_header, default true. With false, the server adds no date; a date the service sets is still sent. This is the user's decision: send Date by default, as the libraries above do, and give an option to leave it out. fib gets the same treatment in its own repository.

## Consequences

- Same-run A/B on gpu51 (3 rounds in turned order, one image with the option read from the environment; BENCHMARKS, "HTTP/3 date option"): baseline-h3 2,038,905 req/s with date, 2,137,906 without (1.049×; fib 2,090,294). static-h3 402,651 and 404,700 (1.005×; fib 400,212). Server CPU per request is 6% lower without it. - Nothing changes for existing users: the default keeps date, and the check per response is a bool already in the connection's sink. - The option is for HTTP/3 only. akio-http's HTTP/1 and HTTP/2 always add date.
