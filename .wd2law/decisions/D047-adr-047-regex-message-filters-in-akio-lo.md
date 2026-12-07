---
id: D047
title: 'ADR-047: /regex message filters in akio-log, on a new internal crate akio-regex'
status: accepted
owner: lesismal
refs:
    - docs/adr/047-log-regex-filters.md
    - ADR-005
    - ADR-007
    - ADR-012
    - ADR-051
created_at: "2026-11-19T03:37:51+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

akio_log::Filter (ADR-012) parses env_logger-style directives but rejected the /regex suffix (RUST_LOG=info/connection reset), which env_logger uses to keep only the records whose message matches. Users coming from env_logger expect it, and it is the quickest way to cut a noisy debug log down to one connection or one error.

## Decision

1. **A new internal crate, akio-regex** (no dependencies, #![forbid(unsafe_code)], version in lockstep, internal tier in docs/api-stability.md): a linear-time engine with a deliberately small API: Regex::new, as_str, is_match(&str), is_match_fmt(fmt::Arguments), FromStr / Display / Debug / Clone / Eq (by pattern text), and Error with position() / message(). - Syntax: a subset of the regex crate's with the same meaning: literals, ., classes with ranges and negation, Unicode \d \w \s and negations, * + ? {m,n} greedy and lazy, alternation, groups (non-capturing; named groups accepted), ^ $ \A…

## Consequences

- Public API: akio-log adds Filter::message_regex, Filter::message_pattern, Filter::matches (additive). "info/foo".parse::<Filter>() now succeeds where it was an error. akio-regex is a new internal crate (published because akio-log depends on it). - Cost (gpu51, CPU 2, docs/BENCHMARKS.md): a filter without a pattern is unchanged (an Option check in FmtLogger::log; disabled statements 0.397 ns before and after). With one, FmtLogger pays one search over the message; Filter::matches with /connection (reset|refused) on a 72-byte message costs 107 ns, formatting included (7.1 ns without a…
